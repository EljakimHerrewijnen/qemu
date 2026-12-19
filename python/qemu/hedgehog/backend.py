"""
Low-level backend interface for qemu.hedgehog.

This module provides:
- a typed backend protocol used by the Hedgehog-compatible wrapper;
- a ctypes-based backend implementation for the in-tree C API.
"""

# Copyright (C) 2026 Red Hat Inc.
#
# This work is licensed under the terms of the GNU GPL, version 2.  See
# the COPYING file in the top-level directory.

from __future__ import annotations

import ctypes
import ctypes.util
import glob
import hashlib
import json
import os
import sys
import threading
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Protocol, Tuple, cast
from typing import runtime_checkable

from .constants import HEDGEHOG_ERR_ARG, HEDGEHOG_ERR_RESOURCE
from .errors import HedgehogError

ExecHookCallback = Callable[[int], bool]


class _ExecHookRange(ctypes.Structure):
    _fields_ = [('begin', ctypes.c_uint64), ('end', ctypes.c_uint64)]

InvalidHookCallback = Callable[[int, int, int, int], bool]
InvalidInsnHookCallback = Callable[[int, bytes, int, int, int], Tuple[int, int]]
MMIOReadCallback = Callable[[int, int], int]
MMIOWriteCallback = Callable[[int, int, int], None]

_INVALID_INSN_PASS = 0
_INVALID_INSN_CONTINUE = 1
_INVALID_INSN_STOP = 2


_VIRTUAL_TIMER_BRIDGE = ctypes.CFUNCTYPE(None, ctypes.c_void_p)

_SYSTEM_CALL_EVENT_REQUEST = 1
_SYSTEM_CALL_EVENT_COMPLETE = 2
_SYSTEM_CALL_SVC = 1
_SYSTEM_CALL_HVC = 2
_SYSTEM_CALL_SMC = 3


class _SystemCallEvent(ctypes.Structure):
    _fields_ = [
        ('sequence', ctypes.c_uint64),
        ('pc', ctypes.c_uint64),
        ('return_pc', ctypes.c_uint64),
        ('x', ctypes.c_uint64 * 8),
        ('source_el', ctypes.c_uint32),
        ('target_el', ctypes.c_uint32),
        ('return_el', ctypes.c_uint32),
        ('immediate', ctypes.c_uint32),
        ('kind', ctypes.c_uint32),
        ('phase', ctypes.c_uint32),
    ]


class _SystemCallObserverState(ctypes.Structure):
    _fields_ = [('version', ctypes.c_uint32), ('size', ctypes.c_uint32),
                ('cpu_count', ctypes.c_uint32), ('reserved', ctypes.c_uint32),
                ('pending_count', ctypes.c_uint64)]


class _SystemCallObserverCore(ctypes.Structure):
    _fields_ = [('version', ctypes.c_uint32), ('size', ctypes.c_uint32),
                ('cpu_index', ctypes.c_uint32), ('observer_enabled', ctypes.c_uint32),
                ('observer_sequence', ctypes.c_uint64), ('dropped_events', ctypes.c_uint64),
                ('dropped_pending', ctypes.c_uint64), ('pending_count', ctypes.c_uint32),
                ('reserved', ctypes.c_uint32)]


class _SystemCallPendingRecord(ctypes.Structure):
    _fields_ = [('request', _SystemCallEvent), ('routed', ctypes.c_uint32),
                ('reserved', ctypes.c_uint32)]


class _SystemCallRequestStatus(ctypes.Structure):
    _fields_ = [('version', ctypes.c_uint32), ('size', ctypes.c_uint32),
                ('cpu_index', ctypes.c_uint32), ('observer_enabled', ctypes.c_uint32),
                ('sequence', ctypes.c_uint64), ('observer_sequence', ctypes.c_uint64),
                ('dropped_events', ctypes.c_uint64), ('dropped_pending', ctypes.c_uint64),
                ('present', ctypes.c_uint32), ('reserved', ctypes.c_uint32),
                ('pending', _SystemCallPendingRecord)]


class _CPUWaitEvent(ctypes.Structure):
    _fields_ = [
        ('pc', ctypes.c_uint64),
        ('current_el', ctypes.c_uint32),
        ('kind', ctypes.c_uint32),
    ]


class _CPUPowerState(ctypes.Structure):
    _fields_ = [
        ('version', ctypes.c_uint32), ('size', ctypes.c_uint32),
        ('cpu_index', ctypes.c_uint32), ('powered_on', ctypes.c_uint32),
        ('power_pending', ctypes.c_uint32), ('pending_powered_on', ctypes.c_uint32),
        ('pending_reset', ctypes.c_uint32), ('reset_pending', ctypes.c_uint32),
        ('instruction_count', ctypes.c_uint64),
        ('instruction_count_valid', ctypes.c_uint32), ('halted', ctypes.c_uint32),
        ('events_pending', ctypes.c_uint32), ('runnable', ctypes.c_uint32),
    ]


class _ArmCPUIdentity(ctypes.Structure):
    _fields_ = [
        ('version', ctypes.c_uint32), ('size', ctypes.c_uint32),
        ('cpu_index', ctypes.c_uint32), ('current_el', ctypes.c_uint32),
        ('affinity', ctypes.c_uint64), ('midr', ctypes.c_uint64),
        ('vmpidr_el2', ctypes.c_uint64),
        ('vpidr_el2', ctypes.c_uint64),
    ]


def _cpu_configuration_argument(
    configurations: Optional[Iterable[Mapping[str, object]]], cpu_type: str,
) -> Optional[List[Dict[str, object]]]:
    if configurations is None:
        return None
    if isinstance(configurations, (str, bytes, Mapping)):
        raise HedgehogError(HEDGEHOG_ERR_ARG, 'cpu_configs must be a sequence of configurations')
    result: List[Dict[str, object]] = []
    for config in configurations:
        if len(result) >= 256 or not isinstance(config, Mapping) or set(config) - {'cpu_type', 'properties', 'address_space'}:
            raise HedgehogError(HEDGEHOG_ERR_ARG, 'invalid CPU configuration array')
        selected = config.get('cpu_type', cpu_type)
        properties = config.get('properties', {})
        if not isinstance(selected, str) or not selected or '\0' in selected or not isinstance(properties, Mapping):
            raise HedgehogError(HEDGEHOG_ERR_ARG, 'invalid CPU type or property dictionary')
        normalized: Dict[str, str] = {}
        for key, value in properties.items():
            if (not isinstance(key, str) or not key or '\0' in key or
                    key in {'memory', 'secure-memory'} or type(value) not in (str, int, bool)):
                raise HedgehogError(HEDGEHOG_ERR_ARG, 'invalid pre-realize CPU property')
            text = ('true' if value else 'false') if type(value) is bool else str(value)
            if '\0' in text:
                raise HedgehogError(HEDGEHOG_ERR_ARG, 'CPU property contains a NUL')
            normalized[key] = text
        space = config.get('address_space', 'shared')
        if space not in ('shared', 'private'):
            raise HedgehogError(HEDGEHOG_ERR_ARG, 'address_space must be shared or private')
        entry: Dict[str, object] = {'cpu_type': selected, 'properties': normalized}
        if 'address_space' in config:
            entry['address_space'] = space
        result.append(entry)
    if not result:
        raise HedgehogError(HEDGEHOG_ERR_ARG, 'CPU configuration array cannot be empty')
    return result


class _DeterministicClockState(ctypes.Structure):
    _fields_ = [
        ('version', ctypes.c_uint32),
        ('size', ctypes.c_uint32),
        ('domain_id', ctypes.c_uint64),
        ('epoch', ctypes.c_uint64),
        ('shift', ctypes.c_uint32),
        ('mode', ctypes.c_uint32),
        ('instruction_count', ctypes.c_int64),
        ('external_instructions', ctypes.c_int64),
        ('idle_ns', ctypes.c_int64),
        ('bias_ns', ctypes.c_int64),
        ('clock_ns', ctypes.c_int64),
    ]


def _clock_integer(value: object, name: str, maximum: int) -> int:
    if type(value) is not int or not 0 <= value <= maximum:
        raise HedgehogError(HEDGEHOG_ERR_ARG, f'{name} must be an unsigned integer <= {maximum}')
    return value


def _clock_state_argument(state: Mapping[str, int]) -> _DeterministicClockState:
    fields = dict(_DeterministicClockState._fields_)
    if not isinstance(state, Mapping) or set(state) != set(fields):
        raise HedgehogError(HEDGEHOG_ERR_ARG, 'incomplete or unknown deterministic clock schema')
    result = _DeterministicClockState()
    for key, field_type in fields.items():
        maximum = (1 << (ctypes.sizeof(field_type) * 8)) - 1
        if field_type is ctypes.c_int64:
            maximum = (1 << 63) - 1
        setattr(result, key, _clock_integer(state[key], key, maximum))
    return result


@dataclass(frozen=True)
class SystemCallEvent:
    """A native AArch64 SVC, HVC, or SMC request or return record."""

    sequence: int
    phase: str
    instruction: str
    pc: int
    return_pc: int
    source_el: int
    target_el: Optional[int]
    return_el: Optional[int]
    immediate: int
    registers: Tuple[int, int, int, int, int, int, int, int]
    cpu_index: int = 0


@dataclass(frozen=True)
class CPUWaitEvent:
    """An accepted native architectural CPU wait observation."""

    pc: int
    current_el: int
    kind: str
    cpu_index: int = 0


@dataclass(frozen=True)
class InvalidMemoryDiagnostic:
    """Bounded native information from the most recent failed memory access."""

    fault_vaddr: int
    physical_address: Optional[int]
    region_base: Optional[int]
    region_name: Optional[str]
    mmu_idx: int
    size: int
    access_type: int
    memtx_result: int
    translation_valid: bool
    region_valid: bool


SystemCallObserverCallback = Callable[[SystemCallEvent], None]
CPUWaitObserverCallback = Callable[[CPUWaitEvent], None]
CPUResetObserverCallback = Callable[[], None]

_SYSTEM_CALL_OBSERVER_BRIDGE = ctypes.CFUNCTYPE(
    None, ctypes.c_void_p, ctypes.POINTER(_SystemCallEvent),
)

_CPU_WAIT_OBSERVER_BRIDGE = ctypes.CFUNCTYPE(
    None, ctypes.c_void_p, ctypes.POINTER(_CPUWaitEvent),
)

_CPU_RESET_OBSERVER_BRIDGE = ctypes.CFUNCTYPE(None, ctypes.c_void_p)

_CPU_OUTPUT_BRIDGE = ctypes.CFUNCTYPE(
    None, ctypes.c_void_p, ctypes.c_uint, ctypes.c_bool,
)

_EXEC_HOOK_BRIDGE = ctypes.CFUNCTYPE(
    ctypes.c_bool,
    ctypes.c_void_p,
    ctypes.c_uint64,
    ctypes.c_void_p,
)

_INVALID_HOOK_BRIDGE = ctypes.CFUNCTYPE(
    ctypes.c_bool,
    ctypes.c_void_p,
    ctypes.c_uint64,
    ctypes.c_uint,
    ctypes.c_uint,
    ctypes.c_uint,
    ctypes.c_void_p,
)


class _InvalidInstructionInfo(ctypes.Structure):
    _fields_ = [
        ('pc', ctypes.c_uint64),
        ('syndrome', ctypes.c_uint64),
        ('exception_index', ctypes.c_int32),
        ('size', ctypes.c_uint8),
        ('bytes_len', ctypes.c_uint8),
        ('bytes', ctypes.c_uint8 * 16),
    ]


class _InvalidMemoryDiagnostic(ctypes.Structure):
    _fields_ = [
        ('addr', ctypes.c_uint64),
        ('physical_address', ctypes.c_uint64),
        ('region_base', ctypes.c_uint64),
        ('size', ctypes.c_uint),
        ('mmu_idx', ctypes.c_int32),
        ('access_type', ctypes.c_int),
        ('response', ctypes.c_uint32),
        ('translation_valid', ctypes.c_bool),
        ('region_valid', ctypes.c_bool),
        ('region_name', ctypes.c_char * 96),
    ]


_INVALID_INSN_HOOK_BRIDGE = ctypes.CFUNCTYPE(
    ctypes.c_int,
    ctypes.c_void_p,
    ctypes.POINTER(_InvalidInstructionInfo),
    ctypes.POINTER(ctypes.c_uint64),
    ctypes.c_void_p,
)

_MMIO_READ_BRIDGE = ctypes.CFUNCTYPE(
    ctypes.c_uint64,
    ctypes.c_void_p,
    ctypes.c_uint64,
    ctypes.c_uint,
)

_MMIO_WRITE_BRIDGE = ctypes.CFUNCTYPE(
    None,
    ctypes.c_void_p,
    ctypes.c_uint64,
    ctypes.c_uint64,
    ctypes.c_uint,
)


_NATIVE_BACKEND_PROCESS_LOCK = threading.Lock()
_NATIVE_BACKEND_PROCESS_SINGLETON: Optional['NativeBackend'] = None

_NATIVE_BACKEND_SINGLETON_ERROR = (
    'qemu.hedgehog native backends can only be initialized once per process; '
    'QEMU TCG teardown is not currently safe for repeated create/close cycles. '
    'Run each native Hedgehog emulator in a separate process.'
)

_NATIVE_BACKEND_CLOSED_ERROR = (
    'this qemu.hedgehog backend has been closed and cannot be reused'
)


class _ArmDiagnostics(ctypes.Structure):
    _fields_ = [
        ('pc', ctypes.c_uint64),
        ('pstate', ctypes.c_uint64),
        ('scr_el3', ctypes.c_uint64),
        ('hcr_el2', ctypes.c_uint64),
        ('hcr_el2_eff', ctypes.c_uint64),
        ('elr_el1', ctypes.c_uint64),
        ('elr_el2', ctypes.c_uint64),
        ('elr_el3', ctypes.c_uint64),
        ('spsr_el1', ctypes.c_uint64),
        ('spsr_el2', ctypes.c_uint64),
        ('spsr_el3', ctypes.c_uint64),
        ('esr_el1', ctypes.c_uint64),
        ('esr_el2', ctypes.c_uint64),
        ('esr_el3', ctypes.c_uint64),
        ('far_el1', ctypes.c_uint64),
        ('far_el2', ctypes.c_uint64),
        ('far_el3', ctypes.c_uint64),
        ('exception_syndrome', ctypes.c_uint64),
        ('exception_vaddress', ctypes.c_uint64),
        ('current_el', ctypes.c_uint32),
        ('cpsr', ctypes.c_uint32),
        ('interrupt_request', ctypes.c_uint32),
        ('halted', ctypes.c_uint32),
        ('exit_request', ctypes.c_uint32),
        ('exception_target_el', ctypes.c_uint32),
        ('exception_index', ctypes.c_int32),
        ('generic_timer_count', ctypes.c_uint32),
        ('generic_timer_counter', ctypes.c_uint64),
        ('generic_timer_cval', ctypes.c_uint64 * 7),
        ('generic_timer_ctl', ctypes.c_uint64 * 7),
        ('generic_timer_enabled', ctypes.c_uint32 * 7),
        ('generic_timer_imask', ctypes.c_uint32 * 7),
        ('generic_timer_istatus', ctypes.c_uint32 * 7),
    ]


class _ArmDiagnosticsV2(_ArmDiagnostics):
    _fields_ = [
        ('ttbr0_el1', ctypes.c_uint64),
        ('ttbr1_el1', ctypes.c_uint64),
        ('tcr_el1', ctypes.c_uint64),
        ('sctlr_el1', ctypes.c_uint64),
        ('tpidr_el1', ctypes.c_uint64),
        ('vbar_el1', ctypes.c_uint64),
        ('ttbr0_el2', ctypes.c_uint64),
        ('tcr_el2', ctypes.c_uint64),
        ('sctlr_el2', ctypes.c_uint64),
        ('vttbr_el2', ctypes.c_uint64),
        ('vtcr_el2', ctypes.c_uint64),
        ('vbar_el2', ctypes.c_uint64),
    ]


class _ArmGenericTimerState(ctypes.Structure):
    _fields_ = [
        ('virtual_clock_ns', ctypes.c_int64),
        ('generic_timer_cval', ctypes.c_uint64 * 7),
        ('generic_timer_ctl', ctypes.c_uint64 * 7),
    ]


class _ArmExecutionState(ctypes.Structure):
    _fields_ = [
        (name, ctypes.c_uint64)
        for name in (
            'ttbr0_el1', 'ttbr1_el1', 'tcr_el1', 'sctlr_el1', 'scr_el3',
            'hcr_el2', 'elr_el1', 'elr_el2', 'elr_el3', 'spsr_el1',
            'spsr_el2', 'spsr_el3', 'esr_el1', 'esr_el2', 'esr_el3',
            'far_el1', 'far_el2', 'far_el3', 'tpidr_el1', 'vbar_el1',
            'ttbr0_el2', 'tcr_el2', 'sctlr_el2', 'vttbr_el2', 'vtcr_el2',
            'vbar_el2',
        )
    ]


class _AArch32InstructionView(ctypes.Structure):
    _fields_ = [
        ('version', ctypes.c_uint32), ('size', ctypes.c_uint32),
        ('pc', ctypes.c_uint64),
        ('physical_address', ctypes.c_uint64 * 4),
        ('length', ctypes.c_uint32), ('thumb', ctypes.c_uint32),
        ('bytes', ctypes.c_uint8 * 4), ('reserved', ctypes.c_uint32),
    ]


class _AArch32RAMWordView(ctypes.Structure):
    _fields_ = [
        ('version', ctypes.c_uint32), ('size', ctypes.c_uint32),
        ('address', ctypes.c_uint64),
        ('physical_address', ctypes.c_uint64 * 4),
        ('bytes', ctypes.c_uint8 * 4), ('reserved', ctypes.c_uint32),
    ]


class _ArmWaitState(ctypes.Structure):
    _fields_ = [
        ('version', ctypes.c_uint32),
        ('size', ctypes.c_uint32),
        ('halted', ctypes.c_uint32),
        ('halt_reason', ctypes.c_uint32),
        ('event_register', ctypes.c_uint32),
        ('power_state', ctypes.c_uint32),
        ('interrupt_request', ctypes.c_uint32),
        ('irq_line_state', ctypes.c_uint32),
        ('virtual_clock_ns', ctypes.c_int64),
        ('wfxt_deadline_ns', ctypes.c_int64),
        ('cntkctl_el1', ctypes.c_uint64),
        ('cnthctl_el2', ctypes.c_uint64),
        ('cntvoff_el2', ctypes.c_uint64),
        ('cntpoff_el2', ctypes.c_uint64),
    ]


def _arm_wait_state_argument(state: Mapping[str, int]) -> _ArmWaitState:
    fields = dict(_ArmWaitState._fields_)
    if not isinstance(state, Mapping) or set(state) != set(fields):
        raise HedgehogError(HEDGEHOG_ERR_ARG, 'incomplete or unknown ARM wait-state schema')
    result = _ArmWaitState()
    for name, field_type in fields.items():
        minimum = -1 if name == 'wfxt_deadline_ns' else 0
        maximum = (1 << (ctypes.sizeof(field_type) * 8)) - 1
        if field_type is ctypes.c_int64:
            maximum = (1 << 63) - 1
        value = state[name]
        if type(value) is not int or not minimum <= value <= maximum:
            raise HedgehogError(HEDGEHOG_ERR_ARG, f'invalid ARM wait-state field: {name}')
        setattr(result, name, value)
    return result


class _AArch64CPRegState(ctypes.Structure):
    _fields_ = [(name, ctypes.c_uint32) for name in
                ('opc0', 'opc1', 'crn', 'crm', 'opc2', 'reserved')] + [
        ('reset_value', ctypes.c_uint64), ('value', ctypes.c_uint64)]


def _aarch64_cp_reg_state_argument(state: Mapping[str, object]):
    if (not isinstance(state, Mapping) or set(state) != {'version', 'registers'} or
            type(state['version']) is not int or state['version'] != 1 or
            not isinstance(state['registers'], (list, tuple)) or
            len(state['registers']) > 65536):
        raise HedgehogError(HEDGEHOG_ERR_ARG, 'invalid stored AArch64 CPREG state schema')
    entries = state['registers']
    result = (_AArch64CPRegState * len(entries))()
    fields = ('opc0', 'opc1', 'crn', 'crm', 'opc2', 'reset_value', 'value')
    limits = (3, 7, 15, 15, 7, (1 << 64) - 1, (1 << 64) - 1)
    previous = None
    for index, entry in enumerate(entries):
        if not isinstance(entry, Mapping) or set(entry) != set(fields):
            raise HedgehogError(HEDGEHOG_ERR_ARG, 'invalid stored AArch64 CPREG entry schema')
        for name, maximum in zip(fields, limits):
            value = entry[name]
            if type(value) is not int or not 0 <= value <= maximum:
                raise HedgehogError(HEDGEHOG_ERR_ARG, f'invalid stored CPREG field: {name}')
            setattr(result[index], name, value)
        encoding = tuple(entry[name] for name in fields[:5])
        if previous is not None and encoding <= previous:
            raise HedgehogError(HEDGEHOG_ERR_ARG, 'stored CPREG encodings must be unique and sorted')
        previous = encoding
    return result


_OBSERVER_REQUEST_KEYS = {'sequence', 'phase', 'instruction', 'pc', 'return_pc',
                          'source_el', 'target_el', 'return_el', 'immediate',
                          'registers', 'routed'}
_OBSERVER_CORE_KEYS = {'cpu_index', 'observer_enabled', 'observer_sequence',
                      'dropped_events', 'dropped_pending', 'pending'}
_OBSERVER_KINDS = {'svc': 1, 'hvc': 2, 'smc': 3}


def _observer_fields(value, keys):
    if not isinstance(value, Mapping) or set(value) != keys:
        raise HedgehogError(HEDGEHOG_ERR_ARG, 'incomplete or unknown observer state schema')


def _observer_integer(value, maximum=(1 << 64) - 1):
    if type(value) is not int or not 0 <= value <= maximum:
        raise HedgehogError(HEDGEHOG_ERR_ARG, 'observer state integer outside its width')
    return value


def _observer_request_argument(value):
    _observer_fields(value, _OBSERVER_REQUEST_KEYS)
    if (value['phase'] != 'request' or type(value['instruction']) is not str
            or value['instruction'] not in _OBSERVER_KINDS
            or type(value['routed']) is not bool or value['return_el'] is not None
            or type(value['registers']) not in (tuple, list) or len(value['registers']) != 8):
        raise HedgehogError(HEDGEHOG_ERR_ARG, 'invalid original observer request')
    result = _SystemCallPendingRecord()
    event = result.request
    event.sequence = _observer_integer(value['sequence'])
    event.pc = _observer_integer(value['pc'])
    event.return_pc = _observer_integer(value['return_pc'])
    if not event.sequence or event.return_pc != ((event.pc + 4) & ((1 << 64) - 1)):
        raise HedgehogError(HEDGEHOG_ERR_ARG, 'invalid original observer request identity')
    event.source_el = _observer_integer(value['source_el'], 3)
    if value['routed']:
        event.target_el = _observer_integer(value['target_el'], 3)
    else:
        if value['target_el'] is not None:
            raise HedgehogError(HEDGEHOG_ERR_ARG, 'unrouted request has a target EL')
        event.target_el = (1 << 32) - 1
    event.return_el = (1 << 32) - 1
    event.immediate = _observer_integer(value['immediate'], 65535)
    event.kind = _OBSERVER_KINDS[value['instruction']]
    event.phase = _SYSTEM_CALL_EVENT_REQUEST
    for index, register in enumerate(value['registers']):
        event.x[index] = _observer_integer(register)
    result.routed = int(value['routed'])
    return result


def _observer_request_value(item, *, immutable=False):
    event = item.request
    if (item.reserved or item.routed not in (0, 1) or event.phase != 1
            or event.return_el != (1 << 32) - 1):
        raise HedgehogError(HEDGEHOG_ERR_RESOURCE, 'incompatible native observer request')
    value = {'sequence': int(event.sequence), 'phase': 'request',
             'instruction': {1: 'svc', 2: 'hvc', 3: 'smc'}.get(event.kind),
             'pc': int(event.pc), 'return_pc': int(event.return_pc),
             'source_el': int(event.source_el),
             'target_el': None if event.target_el == (1 << 32) - 1 else int(event.target_el),
             'return_el': None, 'immediate': int(event.immediate),
             'registers': tuple(int(x) for x in event.x) if immutable else [int(x) for x in event.x],
             'routed': bool(item.routed)}
    _observer_request_argument(value)
    return MappingProxyType(value) if immutable else value


def _observer_state_argument(state, cpu_count):
    _observer_fields(state, {'version', 'cpus'})
    if (type(state['version']) is not int or state['version'] != 1
            or type(state['cpus']) is not list or len(state['cpus']) != cpu_count):
        raise HedgehogError(HEDGEHOG_ERR_ARG, 'incompatible observer topology/version')
    cores = (_SystemCallObserverCore * cpu_count)()
    records = []
    for index, value in enumerate(state['cpus']):
        _observer_fields(value, _OBSERVER_CORE_KEYS)
        if (type(value['observer_enabled']) is not bool
                or _observer_integer(value['cpu_index'], (1 << 32) - 1) != index
                or type(value['pending']) is not list or len(value['pending']) > 4096):
            raise HedgehogError(HEDGEHOG_ERR_ARG, 'invalid observer core identity/configuration')
        core = cores[index]
        core.version, core.size, core.cpu_index = 1, ctypes.sizeof(core), index
        core.observer_enabled = int(value['observer_enabled'])
        core.observer_sequence = _observer_integer(value['observer_sequence'], (1 << 64) - 2)
        core.dropped_events = _observer_integer(value['dropped_events'])
        core.dropped_pending = _observer_integer(value['dropped_pending'])
        core.pending_count = len(value['pending'])
        # FIFO drops require a full retained queue first. Pending and FIFO-
        # evicted requests have not emitted a matching completion event.
        if (core.dropped_pending > max(0, core.observer_sequence - 4096)
                or core.pending_count > core.observer_sequence - core.dropped_pending
                or core.dropped_events > max(0, 2 * core.observer_sequence
                    - core.dropped_pending - core.pending_count - 4096)):
            raise HedgehogError(HEDGEHOG_ERR_ARG, 'observer drop counters exceed bounded FIFO history')
        if not core.observer_enabled and (core.observer_sequence or core.dropped_events
                                         or core.dropped_pending or core.pending_count):
            raise HedgehogError(HEDGEHOG_ERR_ARG, 'disabled observer has request state')
        previous = int(core.dropped_pending)
        for request in value['pending']:
            item = _observer_request_argument(request)
            if not previous < item.request.sequence <= core.observer_sequence:
                raise HedgehogError(HEDGEHOG_ERR_ARG, 'unordered or unknown observer sequence')
            previous = item.request.sequence
            records.append(item)
    header = _SystemCallObserverState(1, ctypes.sizeof(_SystemCallObserverState), cpu_count, 0, len(records))
    pending = (_SystemCallPendingRecord * len(records))(*records)
    return header, cores, pending


class _IOMMUTranslation(ctypes.Structure):
    _fields_ = [('physical_address', ctypes.c_uint64),
                ('page_size', ctypes.c_uint64),
                ('permissions', ctypes.c_uint32), ('reserved', ctypes.c_uint32)]


class _RAMAccessEvent(ctypes.Structure):
    _fields_ = [('version', ctypes.c_uint32), ('size', ctypes.c_uint32),
                ('cpu_index', ctypes.c_uint32), ('is_write', ctypes.c_uint32),
                ('physical_address', ctypes.c_uint64),
                ('ram_address', ctypes.c_uint64), ('length', ctypes.c_uint64)]


_IOMMU_TRANSLATE_BRIDGE = ctypes.CFUNCTYPE(ctypes.c_bool, ctypes.c_void_p,
    ctypes.c_uint64, ctypes.c_uint, ctypes.POINTER(_IOMMUTranslation))
_CHECKED_MMIO_READ_BRIDGE = ctypes.CFUNCTYPE(ctypes.c_bool, ctypes.c_void_p,
    ctypes.c_uint64, ctypes.c_uint, ctypes.POINTER(ctypes.c_uint64))
_CHECKED_MMIO_WRITE_BRIDGE = ctypes.CFUNCTYPE(ctypes.c_bool, ctypes.c_void_p,
    ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint)
_RAM_ACCESS_BRIDGE = ctypes.CFUNCTYPE(None, ctypes.c_void_p,
    ctypes.POINTER(_RAMAccessEvent))


@runtime_checkable
class BackendProtocol(Protocol):
    """
    Common backend protocol consumed by the Hedgehog compatibility wrapper.
    """

    def close(self) -> None:
        """Release backend resources."""
        ...

    def map_ram(self, name: str, addr: int, size: int) -> bool:
        """Map RAM in guest address space."""
        ...

    def map_ram_ptr(self, name: str, addr: int, size: int, ptr: int) -> bool:
        """Map RAM backed by caller-owned host memory."""
        ...

    def private_address_space(self) -> bool:
        """Whether this CPU owns a distinct physical root."""
        ...

    def map_ram_alias(self, name: str, addr: int, size: int,
                      source: 'BackendProtocol', source_addr: int) -> bool:
        ...

    def map_iommu(self, identity: str, addr: int, size: int,
                  target: 'BackendProtocol', translate: Callable) -> bool:
        ...

    def invalidate_memory_view(self) -> bool:
        ...

    def set_coherent_ram(self, enabled: bool) -> bool:
        ...

    def notify_ram_write(self, addr: int, size: int) -> bool:
        ...

    def memory_topology(self) -> bytes:
        ...

    def ram_access_observer_errors(self) -> Tuple[str, ...]:
        ...

    def set_ram_access_observer(self, observer: Callable) -> bool:
        ...

    def map_mmio(
        self,
        name: str,
        addr: int,
        size: int,
        read_fn: MMIOReadCallback,
        write_fn: MMIOWriteCallback,
    ) -> bool:
        """Map MMIO callbacks in guest address space."""
        ...

    def mem_read(self, addr: int, size: int) -> Tuple[int, bytes]:
        """Read guest memory, returning (MemTxResult, data)."""
        ...

    def mem_write(self, addr: int, data: bytes) -> int:
        """Write guest memory, returning MemTxResult."""
        ...

    def unmap(self, addr: int, size: int) -> bool:
        """Unmap guest memory region, returning success."""
        ...

    def reg_read(self, regno: int, buf_size: int) -> Optional[bytes]:
        """Read register bytes, or None on failure."""
        ...

    def reg_write(self, regno: int, data: bytes) -> bool:
        """Write register bytes, returning success."""
        ...

    def set_tb_hook(self, callback: Optional[ExecHookCallback]) -> None:
        """Set or clear translation-block callback."""
        ...

    def set_insn_hook(self, callback: Optional[ExecHookCallback]) -> None:
        """Set or clear instruction callback."""
        ...

    def set_exec_hook_ranges(self, instruction: bool,
                             ranges: Tuple[Tuple[int, int], ...]) -> bool:
        """Optionally filter native callbacks; Python still validates ranges."""
        ...

    def set_instruction_markers(
        self,
        addresses: Tuple[int, ...],
        callback: Optional[ExecHookCallback],
    ) -> bool:
        """Install setup-time exact-PC observers without global stepping."""
        ...

    def set_instruction_marker_aarch64_gpr_filter(
        self,
        address: int,
        gpr_index: int,
        mask: int,
        expected: int,
    ) -> bool:
        """Filter an installed marker using a native AArch64 GPR match."""
        ...

    def set_write_watchpoint(
        self,
        address: int,
        length: int,
        callback: Optional[ExecHookCallback],
    ) -> bool:
        """Install one setup-time virtual-memory write observer."""
        ...

    def get_last_write_watchpoint_address(self) -> Optional[int]:
        """Return the exact address of the most recent write-watchpoint hit."""
        ...

    def set_invalid_insn_hook(
        self,
        callback: Optional[InvalidInsnHookCallback],
    ) -> None:
        """Set or clear undefined-instruction callback."""
        ...

    def set_invalid_mem_hook(
        self,
        callback: Optional[InvalidHookCallback],
    ) -> None:
        """Set or clear invalid-memory callback."""
        ...

    def set_invalid_memory_diagnostic_capture(self, enabled: bool) -> bool:
        """Enable bounded native invalid-memory diagnostics before execution."""
        ...

    def last_invalid_memory_diagnostic(self) -> Optional[InvalidMemoryDiagnostic]:
        """Return the latest native invalid-memory diagnostic, if available."""
        ...

    def reset(self) -> None:
        """Reset CPU state."""
        ...

    def reset_stop(self) -> None:
        """Clear stop state before starting a new run."""
        ...

    def clear_exclusive_reservation(self) -> bool:
        """Clear a standalone ARM reservation at a stopped or owner I/O boundary."""
        ...

    def set_pc(self, addr: int) -> None:
        """Set guest PC."""
        ...

    def get_pc(self) -> int:
        """Get guest PC."""
        ...

    def run(self, max_instructions: int) -> Tuple[int, int]:
        """Run backend, returning (run_result, cpu_exit)."""
        ...

    def run_interruptible(self, max_instructions: int) -> Tuple[int, int]:
        """Run a finite budget with architectural IRQ delivery enabled."""
        ...

    def set_aarch32_nsacr(self, value: int) -> None:
        """Supply explicit architectural NSACR state before execution."""
        ...

    def aarch32_fp_access_state(self) -> Dict[str, int]:
        """Read native NSACR/CPACR/FPEXC without mutation."""
        ...

    def set_arm_security(self, secure: bool) -> bool:
        """Select AArch32 startup security state."""
        ...

    def set_arm_vector(self, monitor: bool, address: int) -> bool:
        """Configure AArch32 VBAR or MVBAR before execution."""
        ...

    def set_cpu_gpio(self, index: int, asserted: bool) -> bool:
        """Drive an exposed native CPU GPIO input."""
        ...

    def write_gicv3_mmio(self, region: int, offset: int, value: int, size: int) -> bool:
        """Write a realized generic GICv3 region without guest overlays."""
        ...

    def set_gicv3_irq(self, intid: int, asserted: bool) -> bool:
        """Drive an exposed generic GICv3 IRQ input."""
        ...

    def stop(self) -> None:
        """Request stop for the current run."""
        ...

    def set_hard_interrupt(self, asserted: bool) -> bool:
        """Drive the CPU's level-triggered hard interrupt input."""
        ...

    def set_aarch64_reset_state(self, current_el: int, secure: bool) -> bool:
        """Set the standalone AArch64 reset/current CPU state."""
        ...

    def add_aarch64_cp_reg(
        self,
        opc0: int,
        opc1: int,
        crn: int,
        crm: int,
        opc2: int,
        min_el: int,
        readable: bool,
        writable: bool,
        reset_value: int,
    ) -> bool:
        """Add one standalone AArch64 system-register overlay."""
        ...

    def set_aarch64_cp_reg_value(
        self,
        opc0: int,
        opc1: int,
        crn: int,
        crm: int,
        opc2: int,
        reset_value: int,
        value: int,
    ) -> bool:
        """Override one existing AArch64 system register's live/reset value."""
        ...

    def system_call_observer_state(self) -> Dict[str, object]: ...
    def validate_system_call_observer_state(self, state: Mapping[str, object]) -> None: ...
    def restore_system_call_observer_state(self, state: Mapping[str, object]) -> None: ...
    def system_call_request_status(self, sequence: int) -> Mapping[str, object]: ...

    def aarch64_cp_reg_state(self) -> Dict[str, object]:
        """Capture registered stored CPREG values for this CPU."""
        ...

    def validate_aarch64_cp_reg_state(self, state: Mapping[str, object]) -> None:
        """Validate stored CPREG configuration without changing live values."""
        ...

    def restore_aarch64_cp_reg_state(self, state: Mapping[str, object]) -> None:
        """Restore only registered CPREG live values while stopped."""
        ...

    def add_chardev(self, chardev_id: str, uri: str) -> bool:
        """Create a named host chardev backend."""
        ...

    def bind_property(self, object_path: str, property_name: str, value: str) -> bool:
        """Bind a string-valued QOM property to a backend or other named object."""
        ...

    def attach_serial_chardev(self, index: int, chardev_id: str) -> bool:
        """Attach a named chardev to a legacy serial slot."""
        ...

    def get_chardev_endpoint(self, chardev_id: str) -> Optional[str]:
        """Return endpoint metadata such as PTY path for a named chardev."""
        ...

    def connect_cpu_output(self, index: int, callback: Callable[[int, bool], None]) -> bool:
        """Connect a standalone CPU output before execution."""
        ...

    def connect_system_call_observer(
        self, callback: SystemCallObserverCallback,
    ) -> bool:
        """Observe standalone AArch64 SVC/HVC/SMC entries and returns."""
        ...

    def connect_cpu_wait_observer(
        self, callback: CPUWaitObserverCallback,
    ) -> bool:
        """Observe accepted standalone architectural CPU waits."""
        ...

    def connect_cpu_reset_observer(
        self, callback: CPUResetObserverCallback,
    ) -> bool:
        """Observe a completed standalone queued architectural CPU reset."""
        ...

    def request_cpu_reset(self) -> bool:
        """Queue a standalone architectural reset at a run boundary."""
        ...

    def connect_virtual_timer(self, callback: Callable[[], None]) -> bool:
        """Register the standalone device deadline callback before execution."""
        ...

    def arm_virtual_timer(self, deadline_ns: int) -> bool:
        """Arm a native virtual deadline, or cancel with a negative value."""
        ...

    def virtual_clock_ns(self) -> int:
        """Observe the native virtual clock without executing instructions."""
        ...

    def native_library_identity(self) -> Dict[str, object]:
        """Return the cached actual native file identity, without install paths."""
        ...

    def deterministic_clock_state(self) -> Dict[str, int]:
        """Observe the process-global functional clock at a safe boundary."""
        ...

    def validate_deterministic_clock(self, state: Mapping[str, int]) -> bool:
        """Validate a stopped clock snapshot without changing guest state."""
        ...

    def restore_deterministic_clock(self, state: Mapping[str, int]) -> bool:
        """Restore a validated stopped clock snapshot without running timers."""
        ...

    def advance_external_clock(self, instructions: int) -> bool:
        """Account actual external functional instructions on the same clock."""
        ...

    def advance_idle_clock(self, external_deadline_ns: int = -1) -> bool:
        """Advance to the earliest deadline after all execution engines wait."""
        ...

    def poll_events(self, block: bool) -> int:
        """Pump the backend event sources and return the number of iterations."""
        ...

    def arm_diagnostics(self) -> Dict[str, object]:
        """Return read-only ARM CPU diagnostic state."""
        ...

    def restore_arm_generic_timers(
        self,
        virtual_clock_ns: int,
        cvals: Iterable[int],
        controls: Iterable[int],
    ) -> bool:
        """Restore the stopped native AArch64 generic-timer state."""
        ...

    def restore_arm_execution_state(self, state: Mapping[str, int]) -> bool:
        """Restore captured AArch64 EL1/EL2/EL3 translation state."""
        ...

    def aarch32_cpu_state(self) -> bytes:
        """Capture a complete opaque native AArch32 checkpoint while stopped."""
        ...

    def validate_aarch32_cpu_state(self, state: bytes) -> bool:
        """Validate without changing live native architectural state."""
        ...

    def aarch32_cpu_state_view(self, state: bytes) -> Dict[str, object]:
        """Inspect validated snapshot fields without restoring historical state."""
        ...

    def aarch32_cpu_state_diagnostics(self, state: bytes) -> Dict[str, object]:
        """Read native-validated active/banked A32 and exact CP15 fault fields."""
        ...

    def aarch32_instruction_view(self) -> Dict[str, object]:
        """Read only the current native instruction from translated RAM."""
        ...

    def aarch32_ram_word_view(self, address: int) -> Dict[str, object]:
        """Read one virtual word through the stopped native CPU's translation."""
        ...

    def restore_aarch32_cpu_state(self, state: bytes) -> bool:
        """Restore at the captured clock after enclosing identity admission."""
        ...

    def reset_cpu(self) -> bool:
        """Reset the selected CPU with its whole standalone group stopped."""
        ...

    def arm_wait_state(self) -> Dict[str, int]:
        """Capture quiescent native ARM wait/event/power and timer state."""
        ...

    def validate_arm_wait_state(self, state: Mapping[str, int]) -> bool:
        """Purely validate a compatible historical ARM wait packet."""
        ...

    def restore_arm_wait_configuration(self, state: Mapping[str, int]) -> bool:
        """Restore four timer/event controls before restoring generic timers."""
        ...

    def restore_arm_wait_state(self, state: Mapping[str, int]) -> bool:
        """Restore captured wait latches after clock/configuration/timers."""
        ...

    def set_dirty_ram_tracking(self, enabled: bool) -> bool:
        """Configure optional native RAM write logging before execution."""
        ...

    def collect_dirty_ram_pages(
        self, *, nonzero_only: bool = False, clear: bool = True,
    ) -> Tuple[int, ...]:
        """Collect dirty pages of stopped native guest execution."""
        ...


@runtime_checkable
class CPUGroupBackendProtocol(BackendProtocol, Protocol):
    """Optional generic capability; one shared machine with per-CPU views."""

    def cpu_count(self) -> int: ...
    def cpu(self, index: int) -> 'CPUGroupBackendProtocol': ...
    def current_cpu_index(self) -> Optional[int]: ...
    def cpu_power_state(self) -> Dict[str, int]: ...
    def request_cpu_power(self, powered_on: bool, reset: bool) -> bool: ...
    def restore_cpu_control_state(self, state: Mapping[str, int]) -> bool: ...
    def validate_cpu_control_state(self, state: Mapping[str, int]) -> bool: ...
    def arm_cpu_identity(self) -> Dict[str, int]: ...
    def validate_arm_cpu_identity(self, state: Mapping[str, int]) -> bool: ...
    def restore_arm_virtual_identity(self, state: Mapping[str, int]) -> bool: ...


class NativeBackend:
    """
    ctypes-backed implementation of the in-tree Hedgehog backend API.

    The shared object path can be provided explicitly, or discovered using:
    - $QEMU_HEDGEHOG_BACKEND_LIBRARY
    - the dynamic linker default search path.
    """

    def __init__(self, lib: ctypes.CDLL, backend_handle: int):
        self._lib = lib
        self._handle = ctypes.c_void_p(backend_handle)
        self._closed = False
        self._cpu_index = 0
        self._memory_bridges: List[object] = []
        self._memory_callback_errors: List[BaseException] = []
        self._memory_observer_errors: List[BaseException] = []
        self._group_owner: Optional[NativeBackend] = None
        self._cpu_views: Dict[int, NativeBackend] = {0: self}
        identity = getattr(lib, '_hedgehog_native_identity', None)
        self._native_library_identity = dict(identity) if isinstance(identity, dict) else None

        self._tb_hook_bridge: Optional[object] = None
        self._insn_hook_bridge: Optional[object] = None
        self._exec_hook_slots: Dict[str, List[Optional[ExecHookCallback]]] = {}
        self._instruction_marker_hook_bridge: Optional[object] = None
        self._write_watchpoint_hook_bridge: Optional[object] = None
        self._invalid_insn_hook_bridge: Optional[object] = None
        self._invalid_hook_bridge: Optional[object] = None
        self._mmio_bridges: List[Tuple[object, object]] = []
        self._cpu_output_bridges: Dict[int, object] = {}
        self._virtual_timer_bridge = None
        self._system_call_observer_bridge: Optional[object] = None
        self._cpu_wait_observer_bridge: Optional[object] = None
        self._cpu_reset_observer_bridge: Optional[object] = None

    @classmethod
    def create(
        cls,
        cpu_type: str,
        machine_type: Optional[str] = None,
        library_path: Optional[str] = None,
        chardevs: Optional[Dict[str, str]] = None,
        property_bindings: Optional[Dict[str, Dict[str, str]]] = None,
        serial_backends: Optional[Dict[int, str]] = None,
        deterministic_clock: Optional[Mapping[str, int]] = None,
        cpu_configs: Optional[Iterable[Mapping[str, object]]] = None,
        *,
        native_selection: Optional[NativeLibrarySelection] = None,
    ) -> 'NativeBackend':
        """
        Create and initialize a backend instance.
        """
        global _NATIVE_BACKEND_PROCESS_SINGLETON

        if not cpu_type:
            raise HedgehogError(HEDGEHOG_ERR_ARG, 'cpu_type is required')

        if native_selection is not None:
            if not isinstance(native_selection, NativeLibrarySelection):
                raise HedgehogError(HEDGEHOG_ERR_ARG, 'invalid native_selection')
            if library_path is not None:
                raise HedgehogError(HEDGEHOG_ERR_ARG, 'native_selection excludes library_path')

        configs = _cpu_configuration_argument(cpu_configs, cpu_type)
        if configs is not None and machine_type not in (None, 'none'):
            raise HedgehogError(HEDGEHOG_ERR_ARG, 'cpu_configs require standalone mode')

        if serial_backends and (machine_type is None or machine_type == 'none'):
            raise HedgehogError(
                HEDGEHOG_ERR_ARG,
                'serial_backends require a board-backed machine_type',
            )
        if property_bindings and (machine_type is None or machine_type == 'none'):
            raise HedgehogError(
                HEDGEHOG_ERR_ARG,
                'property_bindings require a board-backed machine_type',
            )

        with _NATIVE_BACKEND_PROCESS_LOCK:
            if _NATIVE_BACKEND_PROCESS_SINGLETON is not None:
                raise HedgehogError(
                    HEDGEHOG_ERR_RESOURCE,
                    _NATIVE_BACKEND_SINGLETON_ERROR,
                )

            lib = (
                _load_native_library(library_path) if native_selection is None
                else native_selection._validated_library()
            )
            _configure_library_api(lib)
            if configs is not None and not hasattr(lib, 'hedgehog_backend_new_cpus'):
                raise HedgehogError(HEDGEHOG_ERR_RESOURCE,
                                    'native backend does not support CPU groups')

            if deterministic_clock is not None:
                if machine_type not in (None, 'none'):
                    raise HedgehogError(HEDGEHOG_ERR_ARG, 'deterministic clock requires standalone mode')
                if set(deterministic_clock) != {'domain_id', 'epoch', 'shift'}:
                    raise HedgehogError(HEDGEHOG_ERR_ARG, 'clock configuration requires domain_id, epoch and shift')
                domain = _clock_integer(deterministic_clock['domain_id'], 'domain_id', (1 << 64) - 1)
                epoch = _clock_integer(deterministic_clock['epoch'], 'epoch', (1 << 64) - 1)
                shift = _clock_integer(deterministic_clock['shift'], 'shift', 10)
                if not domain or not epoch:
                    raise HedgehogError(HEDGEHOG_ERR_ARG, 'clock domain_id and epoch must be nonzero')
                if not hasattr(lib, 'hedgehog_backend_configure_deterministic_clock'):
                    raise HedgehogError(HEDGEHOG_ERR_RESOURCE, 'native backend does not support deterministic clocks')
                ok, detail = _call_bool_with_error(
                    lib, lib.hedgehog_backend_configure_deterministic_clock,
                    domain, epoch, shift,
                )
                if not ok:
                    raise HedgehogError(HEDGEHOG_ERR_RESOURCE, detail or 'clock configuration rejected')

            for chardev_id, uri in (chardevs or {}).items():
                ok, detail = _call_bool_with_error(
                    lib,
                    lib.hedgehog_backend_chardev_add,
                    chardev_id.encode('ascii'),
                    uri.encode('ascii'),
                )
                if not ok:
                    raise HedgehogError(
                        HEDGEHOG_ERR_RESOURCE,
                        _format_creation_error(
                            f'failed to create chardev {chardev_id}',
                            cpu_type,
                            machine_type,
                            detail,
                        ),
                    )

            for object_path, bindings in (property_bindings or {}).items():
                for property_name, value in bindings.items():
                    ok, detail = _call_bool_with_error(
                        lib,
                        lib.hedgehog_backend_bind_property,
                        object_path.encode('ascii'),
                        property_name.encode('ascii'),
                        value.encode('ascii'),
                    )
                    if not ok:
                        raise HedgehogError(
                            HEDGEHOG_ERR_RESOURCE,
                            _format_creation_error(
                                f'failed to bind {object_path}:{property_name}={value}',
                                cpu_type,
                                machine_type,
                                detail,
                            ),
                        )

            for index, chardev_id in sorted((serial_backends or {}).items()):
                ok, detail = _call_bool_with_error(
                    lib,
                    lib.hedgehog_backend_chardev_attach_serial,
                    ctypes.c_int(index),
                    chardev_id.encode('ascii'),
                )
                if not ok:
                    raise HedgehogError(
                        HEDGEHOG_ERR_RESOURCE,
                        _format_creation_error(
                            f'failed to attach chardev {chardev_id} to serial{index}',
                            cpu_type,
                            machine_type,
                            detail,
                        ),
                    )

            if configs is not None:
                # Group construction supplies the SMP topology and serial
                # accelerator policy before QEMU creates its machine/TCG state.
                initialized, detail = True, None
            elif machine_type and hasattr(lib, 'hedgehog_backend_initialize_for_machine'):
                machine_arg = machine_type.encode('ascii')
                initialized, detail = _call_bool_with_error(
                    lib,
                    lib.hedgehog_backend_initialize_for_machine,
                    machine_arg,
                )
            else:
                initialized, detail = _call_bool_with_error(
                    lib,
                    lib.hedgehog_backend_initialize,
                )

            if not initialized:
                raise HedgehogError(
                    HEDGEHOG_ERR_RESOURCE,
                    _format_creation_error(
                        'failed to initialize qemu hedgehog backend',
                        cpu_type,
                        machine_type,
                        detail,
                    ),
                )

            if machine_type and not hasattr(lib, 'hedgehog_backend_new_with_machine'):
                raise HedgehogError(
                    HEDGEHOG_ERR_RESOURCE,
                    'loaded backend library does not support machine_type selection',
                )

            if configs is not None:
                if not hasattr(lib, 'hedgehog_backend_new_cpus'):
                    raise HedgehogError(HEDGEHOG_ERR_RESOURCE,
                                        'native backend does not support CPU groups')
                backend, detail = _call_pointer_with_error(
                    lib, lib.hedgehog_backend_new_cpus,
                    json.dumps(configs).encode('ascii'),
                )
            elif hasattr(lib, 'hedgehog_backend_new_with_machine'):
                machine_arg = machine_type.encode('ascii') if machine_type else None
                backend, detail = _call_pointer_with_error(
                    lib,
                    lib.hedgehog_backend_new_with_machine,
                    cpu_type.encode('ascii'),
                    machine_arg,
                )
            else:
                backend, detail = _call_pointer_with_error(
                    lib,
                    lib.hedgehog_backend_new,
                    cpu_type.encode('ascii'),
                )
            if backend is None or int(backend) == 0:
                raise HedgehogError(
                    HEDGEHOG_ERR_RESOURCE,
                    _format_creation_error(
                        f'failed to create backend for cpu type {cpu_type}',
                        cpu_type,
                        machine_type,
                        detail,
                        library_name=_library_name(lib),
                    ),
                )

            instance = cls(lib, int(backend))
            _NATIVE_BACKEND_PROCESS_SINGLETON = instance
            return instance

    def close(self) -> None:
        if self._closed:
            return

        if self._group_owner is None:
            for index, view in tuple(self._cpu_views.items()):
                if index:
                    view.close()

        # The embedded QEMU/TCG runtime is process-global and does not currently
        # provide a safe teardown path for repeated create/close cycles. Clear
        # host-side callbacks so the Python objects can be collected, but keep
        # the native backend alive until process exit.
        self._clear_host_callbacks()
        self._closed = True

    def cpu_count(self) -> int:
        self._ensure_open()
        query = getattr(self._lib, 'hedgehog_backend_cpu_count', None)
        return int(query(self._handle)) if query is not None else 1

    def cpu(self, index: int) -> 'NativeBackend':
        self._ensure_open()
        owner = self._group_owner or self
        if type(index) is not int or not 0 <= index < self.cpu_count():
            raise HedgehogError(HEDGEHOG_ERR_ARG, 'CPU index out of bounds')
        if index not in owner._cpu_views:
            native = self._lib.hedgehog_backend_cpu_view(owner._handle, index)
            if not native:
                raise HedgehogError(HEDGEHOG_ERR_RESOURCE, 'native CPU view unavailable')
            child = type(self)(self._lib, int(native))
            child._cpu_index = index
            child._group_owner = owner
            child._cpu_views = owner._cpu_views
            owner._cpu_views[index] = child
        return owner._cpu_views[index]

    def current_cpu_index(self) -> Optional[int]:
        self._ensure_open()
        query = getattr(self._lib, 'hedgehog_backend_current_cpu_index', None)
        if query is None:
            return None
        value = int(query(self._handle))
        return value if value >= 0 else None

    def cpu_power_state(self) -> Dict[str, int]:
        state = _CPUPowerState()
        self._state_operation('cpu_power_state', ctypes.byref(state))
        return {key: int(getattr(state, key)) for key, _ in state._fields_}

    def arm_cpu_identity(self) -> Dict[str, int]:
        state = _ArmCPUIdentity()
        self._state_operation('arm_cpu_identity', ctypes.byref(state), ctypes.sizeof(state))
        if state.version != 1 or state.size != ctypes.sizeof(state):
            raise HedgehogError(HEDGEHOG_ERR_RESOURCE, 'incompatible native ARM CPU identity packet')
        return {key: int(getattr(state, key)) for key, _ in state._fields_}

    @staticmethod
    def _arm_cpu_identity_argument(state: Mapping[str, int]) -> _ArmCPUIdentity:
        fields = dict(_ArmCPUIdentity._fields_)
        if not isinstance(state, Mapping) or set(state) != set(fields):
            raise HedgehogError(HEDGEHOG_ERR_ARG, 'incompatible ARM CPU identity packet')
        result = _ArmCPUIdentity()
        for key, kind in fields.items():
            setattr(result, key, _clock_integer(state[key], key,
                                                 (1 << (ctypes.sizeof(kind) * 8)) - 1))
        return result

    def validate_arm_cpu_identity(self, state: Mapping[str, int]) -> bool:
        native = self._arm_cpu_identity_argument(state)
        self._state_operation('validate_arm_cpu_identity', ctypes.byref(native))
        return True

    def restore_arm_virtual_identity(self, state: Mapping[str, int]) -> bool:
        native = self._arm_cpu_identity_argument(state)
        self._state_operation('restore_arm_virtual_identity', ctypes.byref(native))
        return True

    def request_cpu_power(self, powered_on: bool, reset: bool) -> bool:
        if type(powered_on) is not bool or type(reset) is not bool:
            raise HedgehogError(HEDGEHOG_ERR_ARG, 'power and reset must be booleans')
        self._state_operation('request_cpu_power', powered_on, reset)
        return True

    def restore_cpu_control_state(self, state: Mapping[str, int]) -> bool:
        native = self._cpu_control_argument(state)
        self._state_operation('restore_cpu_control_state', ctypes.byref(native))
        return True

    def validate_cpu_control_state(self, state: Mapping[str, int]) -> bool:
        native = self._cpu_control_argument(state)
        self._state_operation('validate_cpu_control_state', ctypes.byref(native))
        return True

    @staticmethod
    def _cpu_control_argument(state: Mapping[str, int]) -> _CPUPowerState:
        fields = dict(_CPUPowerState._fields_)
        if not isinstance(state, Mapping) or set(state) != set(fields):
            raise HedgehogError(HEDGEHOG_ERR_ARG, 'incompatible CPU control packet')
        native = _CPUPowerState()
        for key, kind in fields.items():
            setattr(native, key, _clock_integer(state[key], key,
                                                (1 << (ctypes.sizeof(kind) * 8)) - 1))
        return native

    def _clear_host_callbacks(self) -> None:
        self._lib.hedgehog_backend_set_tb_hook(self._handle, None, None)
        self._lib.hedgehog_backend_set_insn_hook(self._handle, None, None)
        self._lib.hedgehog_backend_set_invalid_insn_hook(self._handle, None, None)
        self._lib.hedgehog_backend_set_invalid_mem_hook(self._handle, None, None)
        for slot in self._exec_hook_slots.values():
            slot[0] = None
        self._exec_hook_slots.clear()
        self._tb_hook_bridge = None
        self._insn_hook_bridge = None
        # Instruction markers are setup-only. A live native backend may still
        # hold their C callback pointer, so retain this bridge until process
        # exit instead of leaving a dangling ctypes callback behind.
        self._invalid_insn_hook_bridge = None
        self._invalid_hook_bridge = None
        self._mmio_bridges.clear()
        if self._virtual_timer_bridge is not None:
            self._lib.hedgehog_backend_connect_virtual_timer(self._handle, None, None, None)
            self._virtual_timer_bridge = None
        for index in self._cpu_output_bridges:
            self._lib.hedgehog_backend_connect_cpu_output(
                self._handle, ctypes.c_uint(index), None, None, None,
            )
        if self._system_call_observer_bridge is not None:
            self._lib.hedgehog_backend_connect_system_call_observer(
                self._handle, None, None, None,
            )
            self._system_call_observer_bridge = None
        if self._cpu_wait_observer_bridge is not None:
            self._lib.hedgehog_backend_connect_cpu_wait_observer(
                self._handle, None, None, None,
            )
            self._cpu_wait_observer_bridge = None
        if self._cpu_reset_observer_bridge is not None:
            self._lib.hedgehog_backend_connect_cpu_reset_observer(
                self._handle, None, None, None,
            )
            self._cpu_reset_observer_bridge = None
        self._cpu_output_bridges.clear()

    def _ensure_open(self) -> None:
        if self._closed:
            raise HedgehogError(HEDGEHOG_ERR_RESOURCE, _NATIVE_BACKEND_CLOSED_ERROR)

    def _memory_callback_failed(self, error: BaseException) -> None:
        owner = self._group_owner or self
        if not owner._memory_callback_errors:
            owner._memory_callback_errors.append(error)
        index = owner.current_cpu_index()
        active = self._lib.hedgehog_backend_cpu_view(owner._handle, index) if index is not None else self._handle
        self._lib.hedgehog_backend_stop(active)

    def _raise_memory_callback_error(self) -> None:
        errors = (self._group_owner or self)._memory_callback_errors
        if errors:
            error = errors[0]
            errors.clear()
            raise error

    def ram_access_observer_errors(self) -> Tuple[str, ...]:
        return tuple(str(error) for error in (self._group_owner or self)._memory_observer_errors)

    def private_address_space(self) -> bool:
        self._ensure_open()
        query = getattr(self._lib, 'hedgehog_backend_private_address_space', None)
        return bool(query(self._handle)) if query else self._group_owner is None

    def map_ram_alias(self, name: str, addr: int, size: int,
                      source: BackendProtocol, source_addr: int) -> bool:
        if not isinstance(source, NativeBackend) or source._lib is not self._lib:
            raise HedgehogError(HEDGEHOG_ERR_ARG, 'RAM alias source must use the same native library')
        source._ensure_open()
        self._state_operation('map_ram_alias', name.encode('ascii'), addr, size,
                              source._handle, source_addr)
        return True

    def map_iommu(self, identity: str, addr: int, size: int,
                  target: BackendProtocol, translate: Callable) -> bool:
        if not isinstance(target, NativeBackend) or target._lib is not self._lib:
            raise HedgehogError(HEDGEHOG_ERR_ARG, 'IOMMU target must use the same native library')
        target._ensure_open()

        def bridge(_opaque: int, address: int, access: int, result) -> bool:
            try:
                value = translate(int(address), int(access))
                if value is None:
                    return False
                if (type(value) is not tuple or len(value) != 3 or
                        any(type(item) is not int for item in value)):
                    raise ValueError('translation must be (physical_page, page_size, permissions) or None')
                physical, page_size, permissions = value
                if not (0 <= physical < 1 << 64 and 4096 <= page_size < 1 << 64
                        and page_size & (page_size - 1) == 0
                        and physical & (page_size - 1) == 0 and 1 <= permissions <= 3):
                    raise ValueError('invalid native IOMMU translation')
                result[0] = _IOMMUTranslation(physical, page_size, permissions, 0)
                return True
            except BaseException as error:
                self._memory_callback_failed(error)
                return False

        callback = _IOMMU_TRANSLATE_BRIDGE(bridge)
        self._state_operation('map_iommu', identity.encode('utf-8'), addr, size,
                              target._handle, ctypes.cast(callback, ctypes.c_void_p), None)
        (self._group_owner or self)._memory_bridges.append(callback)
        return True

    def invalidate_memory_view(self) -> bool:
        self._state_operation('invalidate_memory_view')
        return True

    def set_coherent_ram(self, enabled: bool) -> bool:
        self._state_operation('set_coherent_ram', enabled)
        return True

    def notify_ram_write(self, addr: int, size: int) -> bool:
        self._state_operation('notify_ram_write', addr, size)
        return True

    def memory_topology(self) -> bytes:
        result = (ctypes.c_uint8 * 32)()
        self._state_operation('memory_topology', result)
        return bytes(result)

    def set_ram_access_observer(self, observer: Callable) -> bool:
        def bridge(_opaque: int, event) -> None:
            try:
                value = event.contents
                observer({key: int(getattr(value, key)) for key, _ in value._fields_})
            except BaseException as error:
                errors = (self._group_owner or self)._memory_observer_errors
                if len(errors) < 4096:
                    errors.append(error)
        callback = _RAM_ACCESS_BRIDGE(bridge)
        self._state_operation('set_ram_access_observer',
                              ctypes.cast(callback, ctypes.c_void_p), None)
        (self._group_owner or self)._memory_bridges.append(callback)
        return True

    def map_ram(self, name: str, addr: int, size: int) -> bool:
        self._ensure_open()
        return bool(
            self._lib.hedgehog_backend_map_ram(
                self._handle,
                name.encode('ascii', 'replace'),
                ctypes.c_uint64(addr),
                ctypes.c_uint64(size),
                None,
            )
        )

    def map_ram_ptr(self, name: str, addr: int, size: int, ptr: int) -> bool:
        self._ensure_open()
        ok, _detail = _call_bool_with_error(
            self._lib,
            self._lib.hedgehog_backend_map_ram_ptr,
            self._handle,
            name.encode('utf-8'),
            ctypes.c_uint64(addr),
            ctypes.c_uint64(size),
            ctypes.c_void_p(ptr),
        )
        return ok

    def map_mmio(
        self,
        name: str,
        addr: int,
        size: int,
        read_fn: MMIOReadCallback,
        write_fn: MMIOWriteCallback,
    ) -> bool:
        self._ensure_open()

        def read_bridge(_opaque: int, io_addr: int, io_size: int) -> int:
            return int(read_fn(int(io_addr), int(io_size))) & 0xFFFFFFFFFFFFFFFF

        def write_bridge(
            _opaque: int,
            io_addr: int,
            io_value: int,
            io_size: int,
        ) -> None:
            write_fn(int(io_addr), int(io_value), int(io_size))

        function = getattr(self._lib, 'hedgehog_backend_map_mmio_checked', None)
        if function is not None:
            def checked_read(opaque, address, width, value) -> bool:
                try:
                    value[0] = read_bridge(opaque, address, width)
                    return True
                except BaseException as error:
                    self._memory_callback_failed(error)
                    return False

            def checked_write(opaque, address, value, width) -> bool:
                try:
                    write_bridge(opaque, address, value, width)
                    return True
                except BaseException as error:
                    self._memory_callback_failed(error)
                    return False
            read_cb = _CHECKED_MMIO_READ_BRIDGE(checked_read)
            write_cb = _CHECKED_MMIO_WRITE_BRIDGE(checked_write)
        else:
            function = self._lib.hedgehog_backend_map_mmio
            read_cb = _MMIO_READ_BRIDGE(read_bridge)
            write_cb = _MMIO_WRITE_BRIDGE(write_bridge)

        ok = bool(
            function(
                self._handle,
                name.encode('ascii', 'replace'),
                ctypes.c_uint64(addr),
                ctypes.c_uint64(size),
                ctypes.cast(read_cb, ctypes.c_void_p),
                ctypes.cast(write_cb, ctypes.c_void_p),
                None,
                None,
            )
        )

        if ok:
            (self._group_owner or self)._mmio_bridges.append((read_cb, write_cb))
        return ok

    def mem_read(self, addr: int, size: int) -> Tuple[int, bytes]:
        self._ensure_open()
        buf = ctypes.create_string_buffer(size)
        result = int(
            self._lib.hedgehog_backend_mem_read(
                self._handle,
                ctypes.c_uint64(addr),
                ctypes.cast(buf, ctypes.c_void_p),
                ctypes.c_uint64(size),
            )
        )
        self._raise_memory_callback_error()
        return result, bytes(buf.raw)

    def mem_write(self, addr: int, data: bytes) -> int:
        self._ensure_open()
        buf = ctypes.create_string_buffer(data, len(data))
        result = int(
            self._lib.hedgehog_backend_mem_write(
                self._handle,
                ctypes.c_uint64(addr),
                ctypes.cast(buf, ctypes.c_void_p),
                ctypes.c_uint64(len(data)),
            )
        )
        self._raise_memory_callback_error()
        return result

    def unmap(self, addr: int, size: int) -> bool:
        self._ensure_open()
        return bool(
            self._lib.hedgehog_backend_mem_unmap(
                self._handle,
                ctypes.c_uint64(addr),
                ctypes.c_uint64(size),
                None,
            )
        )

    def reg_size(self, regno: int) -> Optional[int]:
        """Return the selected CPU's actual GDB width when supported."""
        self._ensure_open()
        query = getattr(self._lib, 'hedgehog_backend_reg_size', None)
        if query is None:
            return None
        size = int(query(self._handle, ctypes.c_int(regno), None))
        return size if size > 0 else None

    def reg_read(self, regno: int, buf_size: int) -> Optional[bytes]:
        self._ensure_open()
        buf = ctypes.create_string_buffer(buf_size)
        nread = int(
            self._lib.hedgehog_backend_reg_read(
                self._handle,
                ctypes.c_int(regno),
                ctypes.cast(buf, ctypes.c_void_p),
                ctypes.c_size_t(buf_size),
                None,
            )
        )
        if nread < 0:
            return None
        return bytes(buf.raw[:nread])

    def reg_write(self, regno: int, data: bytes) -> bool:
        self._ensure_open()
        buf = ctypes.create_string_buffer(data, len(data))
        nwritten = int(
            self._lib.hedgehog_backend_reg_write(
                self._handle,
                ctypes.c_int(regno),
                ctypes.cast(buf, ctypes.c_void_p),
                ctypes.c_size_t(len(data)),
                None,
            )
        )
        return nwritten >= 0

    def set_tb_hook(self, callback: Optional[ExecHookCallback]) -> None:
        self._set_exec_hook('tb', callback)

    def set_insn_hook(self, callback: Optional[ExecHookCallback]) -> None:
        self._set_exec_hook('insn', callback)

    def _set_exec_hook(self, family: str, callback: Optional[ExecHookCallback]) -> None:
        self._ensure_open()
        slot = self._exec_hook_slots.get(family)
        if slot is None:
            slot = [None]
            self._exec_hook_slots[family] = slot
        elif (slot[0] is None) == (callback is None):
            slot[0] = callback
            return
        slot[0] = callback
        attribute = '_' + family + '_hook_bridge'
        bridge = getattr(self, attribute)
        if bridge is None and callback is not None:
            bridge = _wrap_exec_hook_slot(slot)
            setattr(self, attribute, bridge)
        # Retain this trampoline until close: an owner callback may change
        # or remove its own hook while C is still executing that trampoline.
        getattr(self._lib, 'hedgehog_backend_set_' + family + '_hook')(
            self._handle, _callback_pointer(bridge) if callback is not None else None, None)

    def set_exec_hook_ranges(self, instruction: bool,
                             ranges: Tuple[Tuple[int, int], ...]) -> bool:
        self._ensure_open()
        function = getattr(self._lib, 'hedgehog_backend_set_exec_hook_ranges', None)
        if function is None:
            return False
        if any(len(pair) != 2 or any(isinstance(v, bool) or not isinstance(v, int)
                                    or not 0 <= v < 1 << 64 for v in pair)
               for pair in ranges):
            raise HedgehogError(HEDGEHOG_ERR_ARG, 'execution-hook bounds must be uint64 pairs')
        if ranges == ((0, (1 << 64) - 1),):
            ranges = ()
        values = (_ExecHookRange * len(ranges))(*(_ExecHookRange(*r) for r in ranges))
        ok, detail = _call_bool_with_error(
            self._lib, function, self._handle, ctypes.c_bool(instruction),
            values if ranges else None, ctypes.c_size_t(len(ranges)))
        if not ok:
            raise HedgehogError(HEDGEHOG_ERR_RESOURCE,
                                detail or 'native execution-hook filter setup failed')
        return True

    def set_instruction_markers(
        self,
        addresses: Tuple[int, ...],
        callback: Optional[ExecHookCallback],
    ) -> bool:
        """Install fixed exact-PC callbacks before native execution starts."""
        self._ensure_open()
        if not hasattr(self._lib, 'hedgehog_backend_set_instruction_markers'):
            return False

        markers = tuple(sorted({int(address) for address in addresses}))
        if any(address < 0 or address >= 1 << 64 for address in markers):
            raise HedgehogError(HEDGEHOG_ERR_ARG, 'instruction marker address is outside uint64')
        if markers and callback is None:
            raise HedgehogError(HEDGEHOG_ERR_ARG, 'instruction markers require a callback')

        marker_array = (ctypes.c_uint64 * len(markers))(*markers) if markers else None
        bridge = _maybe_wrap_exec_hook(callback)
        ok, _detail = _call_bool_with_error(
            self._lib,
            self._lib.hedgehog_backend_set_instruction_markers,
            self._handle,
            marker_array,
            ctypes.c_size_t(len(markers)),
            _callback_pointer(bridge),
            None,
        )
        if ok:
            self._instruction_marker_hook_bridge = bridge
        return ok

    def set_instruction_marker_aarch64_gpr_filter(
        self,
        address: int,
        gpr_index: int,
        mask: int,
        expected: int,
    ) -> bool:
        """Configure a native mask filter for an installed instruction marker."""
        self._ensure_open()
        if not hasattr(
            self._lib,
            'hedgehog_backend_set_instruction_marker_aarch64_gpr_filter',
        ):
            return False
        values = (int(address), int(gpr_index), int(mask), int(expected))
        if not 0 <= values[0] < 1 << 64 or not 0 <= values[1] < 31:
            raise HedgehogError(HEDGEHOG_ERR_ARG, 'invalid AArch64 marker filter register')
        if any(value < 0 or value > ((1 << 64) - 1) for value in (values[2], values[3])):
            raise HedgehogError(HEDGEHOG_ERR_ARG, 'AArch64 marker filter value is outside uint64')
        if not values[2] or values[3] & ~values[2]:
            raise HedgehogError(HEDGEHOG_ERR_ARG, 'invalid AArch64 marker filter mask')
        ok, _detail = _call_bool_with_error(
            self._lib,
            self._lib.hedgehog_backend_set_instruction_marker_aarch64_gpr_filter,
            self._handle,
            ctypes.c_uint64(values[0]),
            ctypes.c_uint(values[1]),
            ctypes.c_uint64(values[2]),
            ctypes.c_uint64(values[3]),
        )
        return ok

    def set_write_watchpoint(
        self,
        address: int,
        length: int,
        callback: Optional[ExecHookCallback],
    ) -> bool:
        """Install one post-write virtual-memory observer before execution."""
        self._ensure_open()
        if not hasattr(self._lib, 'hedgehog_backend_set_write_watchpoint'):
            return False
        if not 0 <= address < 1 << 64 or not 0 <= length < 1 << 64 or address + length > 1 << 64:
            raise HedgehogError(HEDGEHOG_ERR_ARG, 'write watchpoint range is outside uint64')
        if length and callback is None:
            raise HedgehogError(HEDGEHOG_ERR_ARG, 'write watchpoint requires a callback')

        bridge = _maybe_wrap_exec_hook(callback)
        ok, _detail = _call_bool_with_error(
            self._lib,
            self._lib.hedgehog_backend_set_write_watchpoint,
            self._handle,
            ctypes.c_uint64(address),
            ctypes.c_uint64(length),
            _callback_pointer(bridge),
            None,
        )
        if ok:
            self._write_watchpoint_hook_bridge = bridge
        return ok

    def get_last_write_watchpoint_address(self) -> Optional[int]:
        self._ensure_open()
        if not hasattr(self._lib, 'hedgehog_backend_get_last_write_watchpoint_address'):
            return None
        address = ctypes.c_uint64()
        if not self._lib.hedgehog_backend_get_last_write_watchpoint_address(
            self._handle, ctypes.byref(address)
        ):
            return None
        return int(address.value)

    def set_invalid_insn_hook(
        self,
        callback: Optional[InvalidInsnHookCallback],
    ) -> None:
        self._ensure_open()
        self._invalid_insn_hook_bridge = _maybe_wrap_invalid_insn_hook(callback)
        self._lib.hedgehog_backend_set_invalid_insn_hook(
            self._handle,
            _callback_pointer(self._invalid_insn_hook_bridge),
            None,
        )

    def set_invalid_mem_hook(
        self,
        callback: Optional[InvalidHookCallback],
    ) -> None:
        self._ensure_open()
        self._invalid_hook_bridge = _maybe_wrap_invalid_hook(callback)
        self._lib.hedgehog_backend_set_invalid_mem_hook(
            self._handle,
            _callback_pointer(self._invalid_hook_bridge),
            None,
        )

    def set_invalid_memory_diagnostic_capture(self, enabled: bool) -> bool:
        self._ensure_open()
        if not hasattr(self._lib, 'hedgehog_backend_set_invalid_mem_diagnostic_capture'):
            return False
        ok, _detail = _call_bool_with_error(
            self._lib,
            self._lib.hedgehog_backend_set_invalid_mem_diagnostic_capture,
            self._handle,
            ctypes.c_bool(enabled),
        )
        return ok

    def last_invalid_memory_diagnostic(self) -> Optional[InvalidMemoryDiagnostic]:
        self._ensure_open()
        if not hasattr(self._lib, 'hedgehog_backend_get_last_invalid_mem_diagnostic'):
            return None
        diagnostic = _InvalidMemoryDiagnostic()
        if not self._lib.hedgehog_backend_get_last_invalid_mem_diagnostic(
            self._handle,
            ctypes.byref(diagnostic),
        ):
            return None
        raw_name = bytes(diagnostic.region_name).split(b'\0', 1)[0]
        region_name = raw_name.decode('ascii', errors='replace') or None
        translation_valid = bool(diagnostic.translation_valid)
        region_valid = bool(diagnostic.region_valid)
        return InvalidMemoryDiagnostic(
            fault_vaddr=int(diagnostic.addr),
            physical_address=(
                int(diagnostic.physical_address) if translation_valid else None
            ),
            region_base=int(diagnostic.region_base) if region_valid else None,
            region_name=region_name if region_valid else None,
            mmu_idx=int(diagnostic.mmu_idx),
            size=int(diagnostic.size),
            access_type=int(diagnostic.access_type),
            memtx_result=int(diagnostic.response),
            translation_valid=translation_valid,
            region_valid=region_valid,
        )

    def reset(self) -> None:
        self._ensure_open()
        self._lib.hedgehog_backend_reset(self._handle)

    def reset_stop(self) -> None:
        self._ensure_open()
        self._lib.hedgehog_backend_reset_stop(self._handle)

    def set_pc(self, addr: int) -> None:
        self._ensure_open()
        self._lib.hedgehog_backend_set_pc(self._handle, ctypes.c_uint64(addr))

    def get_pc(self) -> int:
        self._ensure_open()
        return int(self._lib.hedgehog_backend_get_pc(self._handle))

    def run(self, max_instructions: int) -> Tuple[int, int]:
        self._ensure_open()
        cpu_exit = ctypes.c_int(0)
        run_result = int(
            self._lib.hedgehog_backend_run(
                self._handle,
                ctypes.c_uint64(max_instructions),
                ctypes.byref(cpu_exit),
            )
        )
        self._raise_memory_callback_error()
        return run_result, int(cpu_exit.value)

    def run_interruptible(self, max_instructions: int) -> Tuple[int, int]:
        self._ensure_open()
        function = getattr(self._lib, 'hedgehog_backend_run_interruptible', None)
        if function is None:
            raise HedgehogError(HEDGEHOG_ERR_RESOURCE,
                                'native backend lacks interruptible finite execution')
        cpu_exit = ctypes.c_int(0)
        result = function(self._handle, ctypes.c_uint64(max_instructions),
                          ctypes.byref(cpu_exit))
        self._raise_memory_callback_error()
        return int(result), int(cpu_exit.value)

    def stop(self) -> None:
        self._ensure_open()
        self._lib.hedgehog_backend_stop(self._handle)

    def set_hard_interrupt(self, asserted: bool) -> bool:
        """Drive the CPU's level-triggered hard interrupt input."""
        self._ensure_open()
        ok, _detail = _call_bool_with_error(
            self._lib,
            self._lib.hedgehog_backend_set_hard_interrupt,
            self._handle,
            ctypes.c_bool(asserted),
        )
        return ok

    def set_cpu_gpio(self, index: int, asserted: bool) -> bool:
        self._ensure_open()
        function = getattr(self._lib, 'hedgehog_backend_set_cpu_gpio', None)
        if function is None:
            return False
        ok, _detail = _call_bool_with_error(
            self._lib, function, self._handle, ctypes.c_uint(index), ctypes.c_bool(asserted))
        return ok

    def write_gicv3_mmio(self, region: int, offset: int, value: int, size: int) -> bool:
        self._ensure_open()
        function = getattr(self._lib, 'hedgehog_backend_write_gicv3_mmio', None)
        if function is None:
            return False
        ok, _detail = _call_bool_with_error(
            self._lib, function, self._handle, ctypes.c_uint(region),
            ctypes.c_uint64(offset), ctypes.c_uint64(value), ctypes.c_uint(size))
        return ok

    def set_gicv3_irq(self, intid: int, asserted: bool) -> bool:
        self._ensure_open()
        function = getattr(self._lib, 'hedgehog_backend_set_gicv3_irq', None)
        if function is None:
            return False
        ok, _detail = _call_bool_with_error(
            self._lib, function, self._handle, ctypes.c_uint(intid), ctypes.c_bool(asserted))
        return ok

    def set_aarch32_nsacr(self, value: int) -> None:
        self._ensure_open()
        function = getattr(self._lib, 'hedgehog_backend_set_aarch32_nsacr', None)
        if function is None:
            raise HedgehogError(HEDGEHOG_ERR_RESOURCE, 'native backend lacks AArch32 NSACR setup')
        ok, detail = _call_bool_with_error(
            self._lib, function, self._handle, ctypes.c_uint32(value))
        if not ok:
            raise HedgehogError(HEDGEHOG_ERR_RESOURCE, detail or 'native NSACR setup failed')

    def aarch32_fp_access_state(self) -> Dict[str, int]:
        self._ensure_open()
        function = getattr(self._lib, 'hedgehog_backend_aarch32_fp_access_state', None)
        if function is None:
            raise HedgehogError(HEDGEHOG_ERR_RESOURCE, 'native backend lacks AArch32 FP access state')
        values = (ctypes.c_uint32 * 3)()
        ok, detail = _call_bool_with_error(self._lib, function, self._handle, values)
        if not ok:
            raise HedgehogError(HEDGEHOG_ERR_RESOURCE, detail or 'native FP access state read failed')
        return dict(zip(('nsacr', 'cpacr', 'fpexc'), values))

    def set_arm_security(self, secure: bool) -> bool:
        self._ensure_open()
        function = getattr(self._lib, 'hedgehog_backend_set_arm_security', None)
        if function is None:
            return False
        ok, _detail = _call_bool_with_error(
            self._lib, function, self._handle, ctypes.c_bool(secure))
        return ok

    def set_arm_vector(self, monitor: bool, address: int) -> bool:
        """Configure a reset-time AArch32 VBAR or MVBAR register."""
        self._ensure_open()
        function = getattr(self._lib, 'hedgehog_backend_set_arm_vector', None)
        if function is None:
            return False
        ok, _detail = _call_bool_with_error(
            self._lib, function, self._handle, ctypes.c_bool(monitor),
            ctypes.c_uint32(address))
        return ok

    def set_aarch64_reset_state(self, current_el: int, secure: bool) -> bool:
        """Set the standalone AArch64 reset/current CPU state."""
        self._ensure_open()
        ok, detail = _call_bool_with_error(
            self._lib,
            self._lib.hedgehog_backend_set_aarch64_reset_state,
            self._handle,
            ctypes.c_uint(current_el),
            ctypes.c_bool(secure),
        )
        return ok

    def add_aarch64_cp_reg(
        self,
        opc0: int,
        opc1: int,
        crn: int,
        crm: int,
        opc2: int,
        min_el: int,
        readable: bool,
        writable: bool,
        reset_value: int,
    ) -> bool:
        """Add one standalone AArch64 system-register overlay."""
        self._ensure_open()
        ok, _detail = _call_bool_with_error(
            self._lib,
            self._lib.hedgehog_backend_add_aarch64_cp_reg,
            self._handle,
            ctypes.c_uint(opc0),
            ctypes.c_uint(opc1),
            ctypes.c_uint(crn),
            ctypes.c_uint(crm),
            ctypes.c_uint(opc2),
            ctypes.c_uint(min_el),
            ctypes.c_bool(readable),
            ctypes.c_bool(writable),
            ctypes.c_uint64(reset_value),
        )
        return ok

    def set_aarch64_cp_reg_value(
        self,
        opc0: int,
        opc1: int,
        crn: int,
        crm: int,
        opc2: int,
        reset_value: int,
        value: int,
    ) -> bool:
        """Override one existing AArch64 system register's live/reset value."""
        self._ensure_open()
        ok, _detail = _call_bool_with_error(
            self._lib,
            self._lib.hedgehog_backend_set_aarch64_cp_reg_value,
            self._handle,
            ctypes.c_uint(opc0),
            ctypes.c_uint(opc1),
            ctypes.c_uint(crn),
            ctypes.c_uint(crm),
            ctypes.c_uint(opc2),
            ctypes.c_uint64(reset_value),
            ctypes.c_uint64(value),
        )
        return ok

    def _stored_cpreg_operation(self, operation: str, *arguments) -> None:
        self._ensure_open()
        function = getattr(self._lib, 'hedgehog_backend_' + operation, None)
        if function is None:
            raise HedgehogError(HEDGEHOG_ERR_RESOURCE, 'stored AArch64 CPREG state unavailable')
        ok, detail = _call_bool_with_error(self._lib, function, self._handle, *arguments)
        if not ok:
            raise HedgehogError(HEDGEHOG_ERR_RESOURCE, detail or 'stored CPREG state rejected')

    def _require_system_call_observer_api(self) -> None:
        self._ensure_open()
        names = ('system_call_observer_state', 'validate_system_call_observer_state',
                 'restore_system_call_observer_state', 'system_call_request_status')
        if any(not callable(getattr(self._lib, 'hedgehog_backend_' + name, None))
               for name in names):
            raise HedgehogError(HEDGEHOG_ERR_RESOURCE, 'complete native observer state API unavailable')

    def system_call_observer_state(self) -> Dict[str, object]:
        self._require_system_call_observer_api()
        header = _SystemCallObserverState()
        self._state_operation('system_call_observer_state', ctypes.byref(header), None, 0, None, 0)
        count = self.cpu_count()
        if (header.version != 1 or header.size != ctypes.sizeof(header) or header.reserved
                or header.cpu_count != count or header.pending_count > count * 4096):
            raise HedgehogError(HEDGEHOG_ERR_RESOURCE, 'incompatible native observer state header')
        cores = (_SystemCallObserverCore * count)()
        pending = (_SystemCallPendingRecord * header.pending_count)()
        capacity = len(pending)
        self._state_operation('system_call_observer_state', ctypes.byref(header), cores, count,
                              pending, capacity)
        if (header.version != 1 or header.size != ctypes.sizeof(header) or header.reserved
                or header.cpu_count != count or header.pending_count > capacity):
            raise HedgehogError(HEDGEHOG_ERR_RESOURCE, 'native observer state changed during capture')
        result = {'version': 1, 'cpus': []}
        cursor = 0
        for index, core in enumerate(cores):
            if (core.version != 1 or core.size != ctypes.sizeof(core) or core.reserved
                    or core.cpu_index != index or core.observer_enabled not in (0, 1)
                    or core.pending_count > header.pending_count - cursor):
                raise HedgehogError(HEDGEHOG_ERR_RESOURCE, 'incompatible native observer core')
            row = {'cpu_index': index, 'observer_enabled': bool(core.observer_enabled),
                   'observer_sequence': int(core.observer_sequence),
                   'dropped_events': int(core.dropped_events), 'dropped_pending': int(core.dropped_pending),
                   'pending': [_observer_request_value(pending[cursor + j])
                               for j in range(core.pending_count)]}
            result['cpus'].append(row)
            cursor += core.pending_count
        if cursor != header.pending_count:
            raise HedgehogError(HEDGEHOG_ERR_RESOURCE, 'native observer record framing mismatch')
        _observer_state_argument(result, count)
        return result

    def validate_system_call_observer_state(self, state: Mapping[str, object]) -> None:
        self._require_system_call_observer_api()
        header, cores, pending = _observer_state_argument(state, self.cpu_count())
        self._state_operation('validate_system_call_observer_state', ctypes.byref(header),
                              cores, len(cores), pending, len(pending))

    def restore_system_call_observer_state(self, state: Mapping[str, object]) -> None:
        self._require_system_call_observer_api()
        header, cores, pending = _observer_state_argument(state, self.cpu_count())
        self._state_operation('restore_system_call_observer_state', ctypes.byref(header),
                              cores, len(cores), pending, len(pending))

    def system_call_request_status(self, sequence: int) -> Mapping[str, object]:
        self._require_system_call_observer_api()
        sequence = _observer_integer(sequence)
        if not sequence:
            raise HedgehogError(HEDGEHOG_ERR_ARG, 'a nonzero original request ID is required')
        status = _SystemCallRequestStatus()
        self._state_operation('system_call_request_status', sequence, ctypes.byref(status),
                              ctypes.sizeof(status))
        if (status.version != 1 or status.size != ctypes.sizeof(status) or status.reserved
                or status.cpu_index != self._cpu_index or status.sequence != sequence
                or status.observer_enabled not in (0, 1) or status.present not in (0, 1)
                or status.observer_sequence == (1 << 64) - 1):
            raise HedgehogError(HEDGEHOG_ERR_RESOURCE, 'incompatible native request status')
        request = _observer_request_value(status.pending, immutable=True) if status.present else None
        if request is not None and (not status.observer_enabled
                or request['sequence'] != sequence or sequence > status.observer_sequence):
            raise HedgehogError(HEDGEHOG_ERR_RESOURCE, 'incoherent native original request status')
        return MappingProxyType({'version': 1, 'cpu_index': int(status.cpu_index),
            'sequence': sequence, 'observer_enabled': bool(status.observer_enabled),
            'observer_sequence': int(status.observer_sequence),
            'dropped_events': int(status.dropped_events), 'dropped_pending': int(status.dropped_pending),
            'present': bool(status.present), 'request': request})

    def aarch64_cp_reg_state(self) -> Dict[str, object]:
        count = ctypes.c_size_t()
        self._stored_cpreg_operation('aarch64_cp_reg_state', None, 0, ctypes.byref(count))
        if count.value > 65536:
            raise HedgehogError(HEDGEHOG_ERR_RESOURCE, 'invalid native stored CPREG count')
        registers = (_AArch64CPRegState * count.value)()
        if count.value:
            self._stored_cpreg_operation('aarch64_cp_reg_state', registers,
                                         len(registers), ctypes.byref(count))
        names = ('opc0', 'opc1', 'crn', 'crm', 'opc2', 'reset_value', 'value')
        return {'version': 1, 'registers': [
            {name: int(getattr(entry, name)) for name in names}
            for entry in registers[:count.value]]}

    def validate_aarch64_cp_reg_state(self, state: Mapping[str, object]) -> None:
        registers = _aarch64_cp_reg_state_argument(state)
        self._stored_cpreg_operation('validate_aarch64_cp_reg_state', 1,
                                     registers, len(registers))

    def restore_aarch64_cp_reg_state(self, state: Mapping[str, object]) -> None:
        registers = _aarch64_cp_reg_state_argument(state)
        self._stored_cpreg_operation('restore_aarch64_cp_reg_state', 1,
                                     registers, len(registers))

    def add_chardev(self, chardev_id: str, uri: str) -> bool:
        self._ensure_open()
        return bool(
            self._lib.hedgehog_backend_chardev_add(
                chardev_id.encode('ascii', 'replace'),
                uri.encode('ascii', 'replace'),
                None,
            )
        )

    def bind_property(self, object_path: str, property_name: str, value: str) -> bool:
        self._ensure_open()
        return bool(
            self._lib.hedgehog_backend_bind_property(
                object_path.encode('ascii', 'replace'),
                property_name.encode('ascii', 'replace'),
                value.encode('ascii', 'replace'),
                None,
            )
        )

    def attach_serial_chardev(self, index: int, chardev_id: str) -> bool:
        self._ensure_open()
        return bool(
            self._lib.hedgehog_backend_chardev_attach_serial(
                ctypes.c_int(index),
                chardev_id.encode('ascii', 'replace'),
                None,
            )
        )

    def get_chardev_endpoint(self, chardev_id: str) -> Optional[str]:
        self._ensure_open()
        required = int(
            self._lib.hedgehog_backend_chardev_get_endpoint(
                chardev_id.encode('ascii', 'replace'),
                None,
                ctypes.c_size_t(0),
                None,
            )
        )
        if required <= 0:
            return None

        buf = ctypes.create_string_buffer(required)
        final_size = int(
            self._lib.hedgehog_backend_chardev_get_endpoint(
                chardev_id.encode('ascii', 'replace'),
                ctypes.cast(buf, ctypes.c_char_p),
                ctypes.c_size_t(len(buf)),
                None,
            )
        )
        if final_size <= 0:
            return None
        return buf.value.decode('utf-8', errors='replace')

    def connect_cpu_output(self, index: int, callback: Callable[[int, bool], None]) -> bool:
        self._ensure_open()
        if not hasattr(self._lib, 'hedgehog_backend_connect_cpu_output'):
            raise RuntimeError('native backend does not support CPU output connections')
        def output_bridge(_opaque: int, output: int, level: bool) -> None:
            callback(int(output), bool(level))
        bridge = _CPU_OUTPUT_BRIDGE(output_bridge)
        ok = bool(self._lib.hedgehog_backend_connect_cpu_output(
            self._handle, ctypes.c_uint(index),
            ctypes.cast(bridge, ctypes.c_void_p), None, None,
        ))
        if ok:
            self._cpu_output_bridges[index] = bridge
        return ok

    def connect_system_call_observer(
        self, callback: SystemCallObserverCallback,
    ) -> bool:
        self._ensure_open()
        if not hasattr(self._lib, 'hedgehog_backend_connect_system_call_observer'):
            raise RuntimeError('native backend does not support system-call observation')

        def observer_bridge(
            _opaque: int, raw: ctypes.POINTER(_SystemCallEvent),
        ) -> None:
            event = raw.contents
            if event.phase == _SYSTEM_CALL_EVENT_REQUEST:
                phase = 'request'
                target_el: Optional[int] = None
                return_el: Optional[int] = None
            elif event.phase == _SYSTEM_CALL_EVENT_COMPLETE:
                phase = 'complete'
                target_el = int(event.target_el)
                return_el = int(event.return_el)
            else:
                raise RuntimeError(
                    f'unknown native system-call observer phase {event.phase}'
                )
            instruction = {
                _SYSTEM_CALL_SVC: 'svc',
                _SYSTEM_CALL_HVC: 'hvc',
                _SYSTEM_CALL_SMC: 'smc',
            }.get(int(event.kind))
            if instruction is None:
                raise RuntimeError(
                    f'unknown native system-call instruction {event.kind}'
                )
            registers = tuple(int(event.x[index]) for index in range(8))
            callback(SystemCallEvent(
                sequence=int(event.sequence),
                phase=phase,
                instruction=instruction,
                pc=int(event.pc),
                return_pc=int(event.return_pc),
                source_el=int(event.source_el),
                target_el=target_el,
                return_el=return_el,
                immediate=int(event.immediate),
                registers=registers,
                cpu_index=self._cpu_index,
            ))

        bridge = _SYSTEM_CALL_OBSERVER_BRIDGE(observer_bridge)
        ok = bool(self._lib.hedgehog_backend_connect_system_call_observer(
            self._handle, ctypes.cast(bridge, ctypes.c_void_p), None, None,
        ))
        if ok:
            self._system_call_observer_bridge = bridge
        return ok

    def connect_cpu_wait_observer(
        self, callback: CPUWaitObserverCallback,
    ) -> bool:
        self._ensure_open()
        if not hasattr(self._lib, 'hedgehog_backend_connect_cpu_wait_observer'):
            raise RuntimeError('native backend does not support CPU-wait observation')

        def observer_bridge(
            _opaque: int, raw: ctypes.POINTER(_CPUWaitEvent),
        ) -> None:
            event = raw.contents
            kind = {1: 'wfi'}.get(int(event.kind))
            if kind is None:
                raise RuntimeError(f'unknown native CPU-wait kind {event.kind}')
            callback(CPUWaitEvent(
                pc=int(event.pc),
                current_el=int(event.current_el),
                kind=kind,
                cpu_index=self._cpu_index,
            ))

        bridge = _CPU_WAIT_OBSERVER_BRIDGE(observer_bridge)
        ok = bool(self._lib.hedgehog_backend_connect_cpu_wait_observer(
            self._handle, ctypes.cast(bridge, ctypes.c_void_p), None, None,
        ))
        if ok:
            self._cpu_wait_observer_bridge = bridge
        return ok

    def connect_cpu_reset_observer(
        self, callback: CPUResetObserverCallback,
    ) -> bool:
        self._ensure_open()
        if not hasattr(self._lib, 'hedgehog_backend_connect_cpu_reset_observer'):
            raise RuntimeError('native backend does not support CPU-reset observation')

        bridge = _CPU_RESET_OBSERVER_BRIDGE(lambda _opaque: callback())
        ok = bool(self._lib.hedgehog_backend_connect_cpu_reset_observer(
            self._handle, ctypes.cast(bridge, ctypes.c_void_p), None, None,
        ))
        if ok:
            self._cpu_reset_observer_bridge = bridge
        return ok

    def request_cpu_reset(self) -> bool:
        self._ensure_open()
        if not hasattr(self._lib, 'hedgehog_backend_request_cpu_reset'):
            raise RuntimeError('native backend does not support queued CPU reset')
        return bool(self._lib.hedgehog_backend_request_cpu_reset(
            self._handle, None,
        ))

    def connect_virtual_timer(self, callback: Callable[[], None]) -> bool:
        self._ensure_open()
        if not hasattr(self._lib, 'hedgehog_backend_connect_virtual_timer'):
            raise RuntimeError('native backend does not support virtual timer callbacks')
        bridge = _VIRTUAL_TIMER_BRIDGE(lambda _opaque: callback())
        ok = bool(self._lib.hedgehog_backend_connect_virtual_timer(
            self._handle, ctypes.cast(bridge, ctypes.c_void_p), None, None,
        ))
        if ok:
            self._virtual_timer_bridge = bridge
        return ok

    def arm_virtual_timer(self, deadline_ns: int) -> bool:
        self._ensure_open()
        return bool(self._lib.hedgehog_backend_arm_virtual_timer(
            self._handle, ctypes.c_int64(deadline_ns),
        ))

    def virtual_clock_ns(self) -> int:
        self._ensure_open()
        if not hasattr(self._lib, 'hedgehog_backend_virtual_clock_ns'):
            raise RuntimeError('native backend does not expose its virtual clock')
        result = int(self._lib.hedgehog_backend_virtual_clock_ns())
        if result < 0:
            raise HedgehogError(HEDGEHOG_ERR_RESOURCE, 'virtual clock observation requires a safe boundary')
        return result

    def native_library_identity(self) -> Dict[str, object]:
        self._ensure_open()
        if self._native_library_identity is None:
            raise HedgehogError(
                HEDGEHOG_ERR_RESOURCE,
                'loaded native library file identity is unavailable; use an explicit resolved library path',
            )
        return dict(self._native_library_identity)

    def _state_operation(self, name: str, *args: object) -> None:
        self._ensure_open()
        function = getattr(self._lib, 'hedgehog_backend_' + name, None)
        if function is None:
            raise RuntimeError('native backend does not support the requested state operation')
        ok, detail = _call_bool_with_error(self._lib, function, self._handle, *args)
        if not ok:
            raise HedgehogError(HEDGEHOG_ERR_RESOURCE, detail or 'native state operation rejected')

    def clear_exclusive_reservation(self) -> bool:
        """Reject unsupported or unsafe execution without a reset fallback."""
        self._state_operation('clear_exclusive_reservation')
        return True

    def deterministic_clock_state(self) -> Dict[str, int]:
        state = _DeterministicClockState()
        self._state_operation('deterministic_clock_state', ctypes.byref(state))
        return {key: int(getattr(state, key)) for key, _ in state._fields_}

    def validate_deterministic_clock(self, state: Mapping[str, int]) -> bool:
        native_state = _clock_state_argument(state)
        self._state_operation('validate_deterministic_clock', ctypes.byref(native_state))
        return True

    def restore_deterministic_clock(self, state: Mapping[str, int]) -> bool:
        native_state = _clock_state_argument(state)
        self._state_operation('restore_deterministic_clock', ctypes.byref(native_state))
        return True

    def advance_external_clock(self, instructions: int) -> bool:
        count = _clock_integer(instructions, 'instructions', (1 << 63) - 1)
        self._state_operation('advance_external_clock', count)
        return True

    def advance_idle_clock(self, external_deadline_ns: int = -1) -> bool:
        if external_deadline_ns != -1:
            _clock_integer(external_deadline_ns, 'external_deadline_ns', (1 << 63) - 1)
        elif type(external_deadline_ns) is not int:
            raise HedgehogError(HEDGEHOG_ERR_ARG, 'external deadline must be an integer')
        advanced = ctypes.c_bool()
        self._state_operation('advance_idle_clock', external_deadline_ns, ctypes.byref(advanced))
        return bool(advanced.value)

    def arm_wait_state(self) -> Dict[str, int]:
        state = _ArmWaitState()
        self._state_operation('arm_wait_state', ctypes.byref(state))
        return {name: int(getattr(state, name)) for name, _ in state._fields_}

    def validate_arm_wait_state(self, state: Mapping[str, int]) -> bool:
        native = _arm_wait_state_argument(state)
        self._state_operation('validate_arm_wait_state', ctypes.byref(native))
        return True

    def restore_arm_wait_configuration(self, state: Mapping[str, int]) -> bool:
        native = _arm_wait_state_argument(state)
        self._state_operation('restore_arm_wait_configuration', ctypes.byref(native))
        return True

    def restore_arm_wait_state(self, state: Mapping[str, int]) -> bool:
        native = _arm_wait_state_argument(state)
        self._state_operation('restore_arm_wait_state', ctypes.byref(native))
        return True

    def poll_events(self, block: bool) -> int:
        self._ensure_open()
        return int(
            self._lib.hedgehog_backend_poll_events(
                ctypes.c_bool(block),
                None,
            )
        )

    def arm_diagnostics(self) -> Dict[str, object]:
        """Return read-only ARM CPU diagnostic state."""
        self._ensure_open()
        if not hasattr(self._lib, 'hedgehog_backend_arm_diagnostics'):
            return {}
        diagnostics = _ArmDiagnosticsV2()
        has_extended = hasattr(self._lib, 'hedgehog_backend_arm_diagnostics_v2')
        if has_extended:
            ok, _detail = _call_bool_with_error(
                self._lib,
                self._lib.hedgehog_backend_arm_diagnostics_v2,
                self._handle,
                ctypes.byref(diagnostics),
                ctypes.c_size_t(ctypes.sizeof(diagnostics)),
            )
        else:
            ok, _detail = _call_bool_with_error(
                self._lib,
                self._lib.hedgehog_backend_arm_diagnostics,
                self._handle,
                ctypes.cast(ctypes.byref(diagnostics), ctypes.POINTER(_ArmDiagnostics)),
            )
        if not ok:
            return {}
        result: Dict[str, object] = {
            'pc': int(diagnostics.pc),
            'pstate': int(diagnostics.pstate),
            'scr_el3': int(diagnostics.scr_el3),
            'hcr_el2': int(diagnostics.hcr_el2),
            'hcr_el2_eff': int(diagnostics.hcr_el2_eff),
            'elr_el1': int(diagnostics.elr_el1),
            'elr_el2': int(diagnostics.elr_el2),
            'elr_el3': int(diagnostics.elr_el3),
            'spsr_el1': int(diagnostics.spsr_el1),
            'spsr_el2': int(diagnostics.spsr_el2),
            'spsr_el3': int(diagnostics.spsr_el3),
            'esr_el1': int(diagnostics.esr_el1),
            'esr_el2': int(diagnostics.esr_el2),
            'esr_el3': int(diagnostics.esr_el3),
            'far_el1': int(diagnostics.far_el1),
            'far_el2': int(diagnostics.far_el2),
            'far_el3': int(diagnostics.far_el3),
            'exception_syndrome': int(diagnostics.exception_syndrome),
            'exception_vaddress': int(diagnostics.exception_vaddress),
            'current_el': int(diagnostics.current_el),
            'cpsr': int(diagnostics.cpsr),
            'interrupt_request': int(diagnostics.interrupt_request),
            'halted': int(diagnostics.halted),
            'exit_request': int(diagnostics.exit_request),
            'exception_target_el': int(diagnostics.exception_target_el),
            'exception_index': int(diagnostics.exception_index),
            'generic_timer_count': int(diagnostics.generic_timer_count),
            'generic_timer_counter': int(diagnostics.generic_timer_counter),
            'generic_timer_cval': [int(value) for value in diagnostics.generic_timer_cval],
            'generic_timer_ctl': [int(value) for value in diagnostics.generic_timer_ctl],
            'generic_timer_enabled': [int(value) for value in diagnostics.generic_timer_enabled],
            'generic_timer_imask': [int(value) for value in diagnostics.generic_timer_imask],
            'generic_timer_istatus': [int(value) for value in diagnostics.generic_timer_istatus],
        }
        if has_extended:
            result.update({
                name: int(getattr(diagnostics, name))
                for name, _ctype in _ArmDiagnosticsV2._fields_
            })
        return result

    def restore_arm_generic_timers(
        self,
        virtual_clock_ns: int,
        cvals: Iterable[int],
        controls: Iterable[int],
    ) -> bool:
        """Restore native timer deadline/control state before direct running."""
        self._ensure_open()
        if not hasattr(self._lib, 'hedgehog_backend_restore_arm_generic_timers'):
            return False
        cval_values = tuple(int(value) for value in cvals)
        control_values = tuple(int(value) for value in controls)
        if len(cval_values) != 7 or len(control_values) != 7:
            raise ValueError('AArch64 generic-timer restore requires seven timer views')
        state = _ArmGenericTimerState()
        state.virtual_clock_ns = int(virtual_clock_ns)
        for index, value in enumerate(cval_values):
            state.generic_timer_cval[index] = value
        for index, value in enumerate(control_values):
            state.generic_timer_ctl[index] = value
        ok, _detail = _call_bool_with_error(
            self._lib,
            self._lib.hedgehog_backend_restore_arm_generic_timers,
            self._handle,
            ctypes.byref(state),
        )
        return ok

    def restore_arm_execution_state(self, state: Mapping[str, int]) -> bool:
        """Restore the fixed architectural fields exposed by diagnostics."""
        self._ensure_open()
        if not hasattr(self._lib, 'hedgehog_backend_restore_arm_execution_state'):
            return False
        restored = _ArmExecutionState()
        for name, _ctype in restored._fields_:
            value = state.get(name)
            if (isinstance(value, bool) or not isinstance(value, int) or
                    not 0 <= value < 1 << 64):
                raise ValueError(f'AArch64 execution-state field {name} is invalid')
            setattr(restored, name, value)
        ok, _detail = _call_bool_with_error(
            self._lib,
            self._lib.hedgehog_backend_restore_arm_execution_state,
            self._handle,
            ctypes.byref(restored),
        )
        return ok

    def aarch32_instruction_view(self) -> Dict[str, object]:
        view = _AArch32InstructionView()
        self._state_operation('aarch32_instruction_view', ctypes.byref(view))
        if (view.version != 1 or view.size != ctypes.sizeof(view) or
                view.length not in (2, 4) or view.thumb > 1 or view.reserved):
            raise HedgehogError(HEDGEHOG_ERR_RESOURCE,
                                'invalid native current-instruction view')
        return {'version': 1, 'pc': int(view.pc), 'thumb': bool(view.thumb),
                'length': int(view.length), 'bytes': bytes(view.bytes[:view.length]),
                'physical_addresses': [int(p) for p in
                                       view.physical_address[:view.length]]}

    def aarch32_ram_word_view(self, address: int) -> Dict[str, object]:
        if type(address) is not int or not 0 <= address <= 0xfffffffc or address & 3:
            raise HedgehogError(HEDGEHOG_ERR_ARG,
                                'AArch32 word view requires aligned uint32 address')
        view = _AArch32RAMWordView()
        self._state_operation('aarch32_ram_word_view', address, ctypes.byref(view))
        if (view.version != 1 or view.size != ctypes.sizeof(view) or
                view.address != address or view.reserved):
            raise HedgehogError(HEDGEHOG_ERR_RESOURCE,
                                'invalid native RAM word view')
        return {'version': 1, 'address': int(view.address),
                'bytes': bytes(view.bytes),
                'physical_addresses': [int(p) for p in view.physical_address]}

    def aarch32_cpu_state(self) -> bytes:
        self._ensure_open()
        size = ctypes.c_size_t()
        self._state_operation('aarch32_cpu_state', None, 0, ctypes.byref(size))
        if not 0 < size.value <= 1024 * 1024 + 32:
            raise HedgehogError(HEDGEHOG_ERR_RESOURCE,
                                'invalid native AArch32 checkpoint size')
        data = (ctypes.c_uint8 * size.value)()
        capacity = size.value
        self._state_operation('aarch32_cpu_state', data, capacity,
                              ctypes.byref(size))
        if size.value != capacity:
            raise HedgehogError(HEDGEHOG_ERR_RESOURCE,
                                'native AArch32 checkpoint shape changed')
        return bytes(data)

    def _aarch32_cpu_state_argument(self, state: bytes):
        if type(state) is not bytes or not 0 < len(state) <= 1024 * 1024 + 32:
            raise HedgehogError(HEDGEHOG_ERR_ARG,
                                'AArch32 checkpoint requires bounded bytes')
        return (ctypes.c_uint8 * len(state)).from_buffer_copy(state)

    def validate_aarch32_cpu_state(self, state: bytes) -> bool:
        data = self._aarch32_cpu_state_argument(state)
        self._state_operation('validate_aarch32_cpu_state', data, len(state))
        return True

    def aarch32_cpu_state_view(self, state: bytes) -> Dict[str, object]:
        """Decode envelope fields after complete native validation.

        The schema belongs to this SDK/native cohort. Consumers keep the token
        opaque and use this view to cross-check their lifecycle metadata.
        """
        self.validate_aarch32_cpu_state(state)
        native = state[32:]  # The enclosing native memory-topology digest.
        if (len(native) < 784 or native[:8] != b'HHA32CP\0' or
                int.from_bytes(native[8:12], 'big') != 1 or
                int.from_bytes(native[12:16], 'big') != len(native)):
            raise HedgehogError(HEDGEHOG_ERR_RESOURCE,
                                'unsupported AArch32 checkpoint view schema')
        def word(offset: int, width: int = 4, *, signed: bool = False) -> int:
            return int.from_bytes(native[offset:offset + width], 'big',
                                  signed=signed)
        registers = {f'r{index}': word(100 + index * 4) for index in range(13)}
        registers.update(sp=word(152), lr=word(156), pc=word(160), cpsr=word(88))
        irq_lines = word(752)
        return {
            'version': 1,
            'virtual_clock_ns': word(80, 8),
            'registers': registers,
            'pc': registers['pc'],
            'cpsr': registers['cpsr'],
            'irq_line_state': irq_lines,
            'irq_line': bool(irq_lines & 2),  # Native CPU_INTERRUPT_HARD.
            'halt_reason': word(756),
            'event_register': word(760),
            'power_state': word(764),
            'interrupt_request': word(768),
            'halted': word(772),
            'exception_index': word(776, signed=True),
            'exit_request': word(780),
        }

    def aarch32_cpu_state_diagnostics(self, state: bytes) -> Dict[str, object]:
        """Inspect an admitted native token without executing or restoring it."""
        self.validate_aarch32_cpu_state(state)
        from ._aarch32_state import _diagnostic_fields
        try:
            return _diagnostic_fields(state)
        except ValueError as exc:
            raise HedgehogError(HEDGEHOG_ERR_RESOURCE,
                                'unsupported AArch32 diagnostic token schema') from exc

    def restore_aarch32_cpu_state(self, state: bytes) -> bool:
        data = self._aarch32_cpu_state_argument(state)
        self._state_operation('restore_aarch32_cpu_state', data, len(state))
        return True

    def reset_cpu(self) -> bool:
        self._state_operation('reset_cpu')
        return True

    def set_dirty_ram_tracking(self, enabled: bool) -> bool:
        self._ensure_open()
        configure = getattr(self._lib, 'hedgehog_backend_set_dirty_ram_tracking', None)
        if configure is None:
            return False
        ok, _detail = _call_bool_with_error(
            self._lib, configure, self._handle, ctypes.c_bool(enabled),
        )
        return ok

    def collect_dirty_ram_pages(
        self, *, nonzero_only: bool = False, clear: bool = True,
    ) -> Tuple[int, ...]:
        """Collect the standalone backend's optional native RAM dirty log.

        QEMU's TCG stores are not visible to the Python ``mem_write`` API.
        The two-pass ABI avoids a guessed capacity while keeping the sizing
        pass non-mutating, so a successful result advances the native
        dirty-log epoch exactly once.
        """
        self._ensure_open()
        collect = getattr(self._lib, 'hedgehog_backend_collect_dirty_ram_pages', None)
        if collect is None:
            raise HedgehogError(
                HEDGEHOG_ERR_RESOURCE,
                'native backend does not expose dirty-RAM snapshot capture',
            )
        count = ctypes.c_size_t()
        ok, detail = _call_bool_with_error(
            self._lib,
            collect,
            self._handle,
            None,
            ctypes.c_size_t(0),
            ctypes.byref(count),
            ctypes.c_bool(nonzero_only),
            ctypes.c_bool(False),
        )
        if not ok:
            raise HedgehogError(
                HEDGEHOG_ERR_RESOURCE,
                f'failed to size native dirty-RAM snapshot: {detail}',
            )
        if count.value == 0:
            # Clear zero-filled TCG writes too.  They carry no checkpoint
            # payload, but leaving their bitmap set would fold an unbounded
            # history into the next snapshot.
            ok, detail = _call_bool_with_error(
                self._lib,
                collect,
                self._handle,
                None,
                ctypes.c_size_t(0),
                ctypes.byref(count),
                ctypes.c_bool(nonzero_only),
                ctypes.c_bool(clear),
            )
            if not ok or count.value:
                raise HedgehogError(
                    HEDGEHOG_ERR_RESOURCE,
                    f'failed to clear native dirty-RAM snapshot: {detail}',
                )
            return ()
        output = (ctypes.c_uint64 * count.value)()
        actual = ctypes.c_size_t()
        ok, detail = _call_bool_with_error(
            self._lib,
            collect,
            self._handle,
            output,
            ctypes.c_size_t(count.value),
            ctypes.byref(actual),
            ctypes.c_bool(nonzero_only),
            ctypes.c_bool(clear),
        )
        if not ok or actual.value != count.value:
            raise HedgehogError(
                HEDGEHOG_ERR_RESOURCE,
                f'failed to collect native dirty-RAM snapshot: {detail}',
            )
        return tuple(int(output[index]) for index in range(actual.value))

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass


def _callback_pointer(callback: Optional[Any]) -> Optional[ctypes.c_void_p]:
    if callback is None:
        return None
    return ctypes.cast(cast(Any, callback), ctypes.c_void_p)


def _maybe_wrap_exec_hook(callback: Optional[ExecHookCallback]) -> Optional[object]:
    if callback is None:
        return None
    return _wrap_exec_hook_slot([callback])


def _wrap_exec_hook_slot(slot):
    def hook_bridge(_uc_ptr: int, pc: int, _opaque: int) -> bool:
        callback = slot[0]
        return bool(callback(int(pc))) if callback is not None else False

    return _EXEC_HOOK_BRIDGE(hook_bridge)


def _maybe_wrap_invalid_insn_hook(
    callback: Optional[InvalidInsnHookCallback],
) -> Optional[object]:
    if callback is None:
        return None

    def hook_bridge(
        _uc_ptr: int,
        info_ptr: ctypes.POINTER(_InvalidInstructionInfo),
        next_pc_ptr: ctypes.POINTER(ctypes.c_uint64),
        _opaque: int,
    ) -> int:
        try:
            info = info_ptr.contents
            instruction = bytes(info.bytes[:int(info.bytes_len)])
            disposition, next_pc = callback(
                int(info.pc),
                instruction,
                int(info.size),
                int(info.syndrome),
                int(info.exception_index),
            )
            disposition = int(disposition)
            if disposition == _INVALID_INSN_CONTINUE:
                next_pc_ptr[0] = int(next_pc)
            if disposition not in (
                _INVALID_INSN_PASS,
                _INVALID_INSN_CONTINUE,
                _INVALID_INSN_STOP,
            ):
                return _INVALID_INSN_STOP
            return disposition
        except BaseException:
            # ctypes callbacks must never let an exception cross the C ABI.
            return _INVALID_INSN_STOP

    return _INVALID_INSN_HOOK_BRIDGE(hook_bridge)


def _maybe_wrap_invalid_hook(
    callback: Optional[InvalidHookCallback],
) -> Optional[object]:
    if callback is None:
        return None

    def hook_bridge(
        _uc_ptr: int,
        addr: int,
        size: int,
        access_type: int,
        response: int,
        _opaque: int,
    ) -> bool:
        return bool(
            callback(
                int(addr),
                int(size),
                int(access_type),
                int(response),
            )
        )

    return _INVALID_HOOK_BRIDGE(hook_bridge)


def _native_file_stamp(stat):
    return (stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns)


class _NativeLinkMap(ctypes.Structure):
    # Initial public GNU link.h members; only read loader-owned metadata.
    _fields_ = [('address', ctypes.c_void_p), ('name', ctypes.c_void_p),
                ('dynamic', ctypes.c_void_p)]


def _native_loaded_file_id(lib: ctypes.CDLL):
    """Return the actual handle's mapped device/inode, never its pathname."""
    if not sys.platform.startswith('linux'):
        return None
    try:
        dlinfo = ctypes.CDLL(None).dlinfo
        dlinfo.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p]
        dlinfo.restype = ctypes.c_int
        link_map = ctypes.POINTER(_NativeLinkMap)()
        # RTLD_DI_LINKMAP obtains this handle's object, including on dlopen reuse.
        if dlinfo(lib._handle, 2, ctypes.byref(link_map)) != 0 or not link_map:
            return None
        address = link_map.contents.dynamic
        if not address:
            return None
        with open('/proc/self/maps', encoding='utf-8', errors='surrogateescape') as mappings:
            for line in mappings:
                fields = line.split(None, 5)
                start, end = (int(value, 16) for value in fields[0].split('-'))
                if start <= address < end:
                    major, minor = (int(value, 16) for value in fields[3].split(':'))
                    inode = int(fields[4])
                    return (os.makedev(major, minor), inode) if inode else None
    except (AttributeError, OSError, ValueError):
        return None
    return None


def _native_identity_before_load(candidate: str):
    # A bare soname is searched by the dynamic loader, not relative to cwd.
    # Never mistake a same-named cwd file for the object that loader selected.
    if not os.path.dirname(candidate):
        return None
    path = os.path.abspath(candidate)
    identity, stamp = _capture_native_file_identity(path)
    return identity, path, stamp


def _capture_native_file_identity(path: str):
    with open(path, 'rb') as source:
        before = os.fstat(source.fileno())
        digest = hashlib.sha256()
        for block in iter(lambda: source.read(1024 * 1024), b''):
            digest.update(block)
        if _native_file_stamp(before) != _native_file_stamp(os.fstat(source.fileno())):
            raise HedgehogError(HEDGEHOG_ERR_RESOURCE, 'native library changed while reading its identity')
    identity = {'name': os.path.basename(os.path.realpath(path)),
                'size': before.st_size, 'sha256': digest.hexdigest()}
    return identity, _native_file_stamp(before)


def _check_native_library_identity(
    lib: ctypes.CDLL, path: str, before: Tuple[int, int, int, int, int],
    *, phase: str = 'while loading',
) -> None:
    try:
        after = _native_file_stamp(os.stat(path))
    except OSError as error:
        raise HedgehogError(
            HEDGEHOG_ERR_RESOURCE, f'native library identity disappeared {phase}',
        ) from error
    if after != before:
        raise HedgehogError(HEDGEHOG_ERR_RESOURCE, f'native library changed {phase}')
    mapped = _native_loaded_file_id(lib)
    if mapped is None:
        raise HedgehogError(
            HEDGEHOG_ERR_RESOURCE,
            'loaded native library mapping identity is unavailable; '
            'requires Linux ELF loader and mapping metadata',
        )
    if mapped != before[:2]:
        raise HedgehogError(
            HEDGEHOG_ERR_RESOURCE,
            'loaded native library mapping differs from the selected file; '
            'restart the process after replacing a loaded library',
        )


class NativeLibrarySelection:
    """Load one explicit library and bind its identity before engine creation."""

    def __init__(self, library_path: str):
        if not isinstance(library_path, str) or not library_path or '\0' in library_path:
            raise HedgehogError(HEDGEHOG_ERR_ARG, 'an explicit native library path is required')
        try:
            # Preserve path components such as a symlink followed by '..'.
            path = library_path
            if not os.path.isabs(path):
                path = os.path.join(os.getcwd(), path)
            identity, stamp = _capture_native_file_identity(path)
            lib = ctypes.CDLL(path)
        except OSError as error:
            raise HedgehogError(
                HEDGEHOG_ERR_RESOURCE,
                f'cannot load explicit native library {path!r}: {error}',
            ) from error
        _check_native_library_identity(lib, path, stamp)
        self._lib = lib
        self._path = path
        self._stamp = stamp
        self._identity = MappingProxyType(identity)

    def identity(self) -> Dict[str, object]:
        """Return a defensive receipt for the library mapped at selection time."""
        return dict(self._identity)

    def _validated_library(self) -> ctypes.CDLL:
        _check_native_library_identity(self._lib, self._path, self._stamp, phase='before reuse')
        self._lib._hedgehog_native_identity = self.identity()
        return self._lib


def _load_native_library(library_path: Optional[str]) -> ctypes.CDLL:
    candidates: List[str] = []
    if library_path:
        candidates.append(library_path)

    env_path = os.getenv('QEMU_HEDGEHOG_BACKEND_LIBRARY')
    if env_path:
        candidates.append(env_path)

    candidates.extend(_packaged_library_candidates())

    for libname in ('qemu-hedgehog-backend', 'qemu-hedgehog-backend-aarch64'):
        found = ctypes.util.find_library(libname)
        if found:
            candidates.append(found)

    for candidate in candidates:
        try:
            captured = _native_identity_before_load(candidate)
            lib = ctypes.CDLL(candidate)
        except OSError:
            continue
        if captured is not None:
            identity, path, before = captured
            _check_native_library_identity(lib, path, before)
            lib._hedgehog_native_identity = identity
        else:
            lib._hedgehog_native_identity = None
        return lib

    raise HedgehogError(
        HEDGEHOG_ERR_RESOURCE,
        'unable to locate hedgehog backend library; set '
        'QEMU_HEDGEHOG_BACKEND_LIBRARY to a shared object path',
    )


def _packaged_library_candidates() -> List[str]:
    native_dir = os.path.join(os.path.dirname(__file__), '_native')
    if not os.path.isdir(native_dir):
        return []

    matches: List[str] = []
    patterns = (
        'libqemu-hedgehog-backend*.so*',
        'libqemu-hedgehog-backend*.dylib',
        '*qemu-hedgehog-backend*.dll',
    )
    for pattern in patterns:
        matches.extend(sorted(glob.glob(os.path.join(native_dir, pattern))))
    return matches


def _bind_optional_native(lib: ctypes.CDLL, name: str, argtypes, restype) -> None:
    try:
        function = getattr(lib, name)
    except AttributeError:
        return
    function.argtypes = argtypes
    function.restype = restype


def _configure_library_api(lib: ctypes.CDLL) -> None:
    error_ptr_t = ctypes.POINTER(ctypes.c_void_p)

    _bind_optional_native(
        lib,
        "hedgehog_backend_set_exec_hook_ranges",
        [
            ctypes.c_void_p,
            ctypes.c_bool,
            ctypes.POINTER(_ExecHookRange),
            ctypes.c_size_t,
            error_ptr_t,
        ],
        ctypes.c_bool,
    )

    lib.hedgehog_backend_initialize.argtypes = [error_ptr_t]
    _bind_optional_native(
        lib,
        "hedgehog_backend_set_cpu_gpio",
        [ctypes.c_void_p, ctypes.c_uint, ctypes.c_bool, error_ptr_t],
        ctypes.c_bool,
    )

    _bind_optional_native(
        lib,
        "hedgehog_backend_write_gicv3_mmio",
        [
            ctypes.c_void_p,
            ctypes.c_uint,
            ctypes.c_uint64,
            ctypes.c_uint64,
            ctypes.c_uint,
            error_ptr_t,
        ],
        ctypes.c_bool,
    )
    _bind_optional_native(
        lib,
        "hedgehog_backend_set_gicv3_irq",
        [ctypes.c_void_p, ctypes.c_uint, ctypes.c_bool, error_ptr_t],
        ctypes.c_bool,
    )

    _bind_optional_native(
        lib,
        "hedgehog_backend_set_aarch32_nsacr",
        [ctypes.c_void_p, ctypes.c_uint32, error_ptr_t],
        ctypes.c_bool,
    )
    _bind_optional_native(
        lib,
        "hedgehog_backend_aarch32_fp_access_state",
        [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32), error_ptr_t],
        ctypes.c_bool,
    )

    _bind_optional_native(
        lib,
        "hedgehog_backend_set_arm_security",
        [ctypes.c_void_p, ctypes.c_bool, error_ptr_t],
        ctypes.c_bool,
    )

    _bind_optional_native(
        lib,
        "hedgehog_backend_set_arm_vector",
        [ctypes.c_void_p, ctypes.c_bool, ctypes.c_uint32, error_ptr_t],
        ctypes.c_bool,
    )

    lib.hedgehog_backend_initialize.restype = ctypes.c_bool

    _bind_optional_native(
        lib,
        "hedgehog_backend_initialize_for_machine",
        [ctypes.c_char_p, error_ptr_t],
        ctypes.c_bool,
    )

    lib.hedgehog_backend_new.argtypes = [ctypes.c_char_p, error_ptr_t]
    lib.hedgehog_backend_new.restype = ctypes.c_void_p

    lib.hedgehog_backend_chardev_add.argtypes = [
        ctypes.c_char_p,
        ctypes.c_char_p,
        error_ptr_t,
    ]
    lib.hedgehog_backend_chardev_add.restype = ctypes.c_bool

    lib.hedgehog_backend_bind_property.argtypes = [
        ctypes.c_char_p,
        ctypes.c_char_p,
        ctypes.c_char_p,
        error_ptr_t,
    ]
    lib.hedgehog_backend_bind_property.restype = ctypes.c_bool

    lib.hedgehog_backend_chardev_attach_serial.argtypes = [
        ctypes.c_int,
        ctypes.c_char_p,
        error_ptr_t,
    ]
    lib.hedgehog_backend_chardev_attach_serial.restype = ctypes.c_bool

    lib.hedgehog_backend_chardev_get_endpoint.argtypes = [
        ctypes.c_char_p,
        ctypes.c_char_p,
        ctypes.c_size_t,
        error_ptr_t,
    ]
    lib.hedgehog_backend_chardev_get_endpoint.restype = ctypes.c_int

    lib.hedgehog_backend_poll_events.argtypes = [
        ctypes.c_bool,
        error_ptr_t,
    ]
    lib.hedgehog_backend_poll_events.restype = ctypes.c_int

    _bind_optional_native(
        lib,
        "hedgehog_backend_connect_cpu_output",
        [ctypes.c_void_p, ctypes.c_uint, ctypes.c_void_p, ctypes.c_void_p, error_ptr_t],
        ctypes.c_bool,
    )

    _bind_optional_native(
        lib,
        "hedgehog_backend_connect_system_call_observer",
        [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, error_ptr_t],
        ctypes.c_bool,
    )

    _bind_optional_native(
        lib,
        "hedgehog_backend_connect_cpu_wait_observer",
        [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, error_ptr_t],
        ctypes.c_bool,
    )

    _bind_optional_native(
        lib,
        "hedgehog_backend_connect_cpu_reset_observer",
        [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, error_ptr_t],
        ctypes.c_bool,
    )

    _bind_optional_native(
        lib,
        "hedgehog_backend_request_cpu_reset",
        [ctypes.c_void_p, error_ptr_t],
        ctypes.c_bool,
    )

    if hasattr(lib, "hedgehog_backend_connect_virtual_timer"):
        lib.hedgehog_backend_connect_virtual_timer.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
            error_ptr_t,
        ]
        lib.hedgehog_backend_connect_virtual_timer.restype = ctypes.c_bool
        lib.hedgehog_backend_arm_virtual_timer.argtypes = [
            ctypes.c_void_p,
            ctypes.c_int64,
        ]
        lib.hedgehog_backend_arm_virtual_timer.restype = ctypes.c_bool

    _bind_optional_native(lib, "hedgehog_backend_virtual_clock_ns", [], ctypes.c_int64)

    if hasattr(lib, "hedgehog_backend_configure_deterministic_clock"):
        lib.hedgehog_backend_configure_deterministic_clock.argtypes = [
            ctypes.c_uint64,
            ctypes.c_uint64,
            ctypes.c_uint,
            ctypes.c_void_p,
        ]
        lib.hedgehog_backend_configure_deterministic_clock.restype = ctypes.c_bool
        for suffix in (
            "deterministic_clock_state",
            "validate_deterministic_clock",
            "restore_deterministic_clock",
        ):
            function = getattr(lib, "hedgehog_backend_" + suffix)
            function.argtypes = [
                ctypes.c_void_p,
                ctypes.POINTER(_DeterministicClockState),
                ctypes.c_void_p,
            ]
            function.restype = ctypes.c_bool
        lib.hedgehog_backend_advance_external_clock.argtypes = [
            ctypes.c_void_p,
            ctypes.c_uint64,
            ctypes.c_void_p,
        ]
        lib.hedgehog_backend_advance_external_clock.restype = ctypes.c_bool
        lib.hedgehog_backend_advance_idle_clock.argtypes = [
            ctypes.c_void_p,
            ctypes.c_int64,
            ctypes.POINTER(ctypes.c_bool),
            ctypes.c_void_p,
        ]
        lib.hedgehog_backend_advance_idle_clock.restype = ctypes.c_bool

    for suffix in (
        "arm_wait_state",
        "validate_arm_wait_state",
        "restore_arm_wait_configuration",
        "restore_arm_wait_state",
    ):
        function = getattr(lib, "hedgehog_backend_" + suffix, None)
        if function is not None:
            function.argtypes = [
                ctypes.c_void_p,
                ctypes.POINTER(_ArmWaitState),
                ctypes.c_void_p,
            ]
            function.restype = ctypes.c_bool

    _bind_optional_native(
        lib,
        "hedgehog_backend_set_dirty_ram_tracking",
        [ctypes.c_void_p, ctypes.c_bool, error_ptr_t],
        ctypes.c_bool,
    )

    _bind_optional_native(
        lib,
        "hedgehog_backend_collect_dirty_ram_pages",
        [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_uint64),
            ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_size_t),
            ctypes.c_bool,
            ctypes.c_bool,
            error_ptr_t,
        ],
        ctypes.c_bool,
    )

    _bind_optional_native(
        lib,
        "hedgehog_backend_new_with_machine",
        [ctypes.c_char_p, ctypes.c_char_p, error_ptr_t],
        ctypes.c_void_p,
    )

    if hasattr(lib, "hedgehog_backend_new_cpus"):
        lib.hedgehog_backend_new_cpus.argtypes = [ctypes.c_char_p, error_ptr_t]
        lib.hedgehog_backend_new_cpus.restype = ctypes.c_void_p
        lib.hedgehog_backend_cpu_count.argtypes = [ctypes.c_void_p]
        lib.hedgehog_backend_cpu_count.restype = ctypes.c_uint
        lib.hedgehog_backend_cpu_view.argtypes = [ctypes.c_void_p, ctypes.c_uint]
        lib.hedgehog_backend_cpu_view.restype = ctypes.c_void_p
        lib.hedgehog_backend_current_cpu_index.argtypes = [ctypes.c_void_p]
        lib.hedgehog_backend_current_cpu_index.restype = ctypes.c_int
        lib.hedgehog_backend_cpu_power_state.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(_CPUPowerState),
            error_ptr_t,
        ]
        lib.hedgehog_backend_cpu_power_state.restype = ctypes.c_bool
        lib.hedgehog_backend_request_cpu_power.argtypes = [
            ctypes.c_void_p,
            ctypes.c_bool,
            ctypes.c_bool,
            error_ptr_t,
        ]
        lib.hedgehog_backend_request_cpu_power.restype = ctypes.c_bool
        lib.hedgehog_backend_restore_cpu_control_state.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(_CPUPowerState),
            error_ptr_t,
        ]
        lib.hedgehog_backend_restore_cpu_control_state.restype = ctypes.c_bool
        lib.hedgehog_backend_validate_cpu_control_state.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(_CPUPowerState),
            error_ptr_t,
        ]
        lib.hedgehog_backend_validate_cpu_control_state.restype = ctypes.c_bool

    if hasattr(lib, 'hedgehog_backend_arm_cpu_identity'):
        lib.hedgehog_backend_arm_cpu_identity.argtypes = [
            ctypes.c_void_p, ctypes.POINTER(_ArmCPUIdentity), ctypes.c_size_t, error_ptr_t,
        ]
        lib.hedgehog_backend_arm_cpu_identity.restype = ctypes.c_bool
        for name in ('validate_arm_cpu_identity', 'restore_arm_virtual_identity'):
            function = getattr(lib, 'hedgehog_backend_' + name)
            function.argtypes = [ctypes.c_void_p, ctypes.POINTER(_ArmCPUIdentity), error_ptr_t]
            function.restype = ctypes.c_bool

    lib.hedgehog_backend_free.argtypes = [ctypes.c_void_p]
    lib.hedgehog_backend_free.restype = None

    _bind_optional_native(lib, 'hedgehog_backend_private_address_space',
                          [ctypes.c_void_p], ctypes.c_bool)
    _bind_optional_native(lib, 'hedgehog_backend_map_ram_alias',
        [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_uint64, ctypes.c_uint64,
         ctypes.c_void_p, ctypes.c_uint64, error_ptr_t], ctypes.c_bool)
    _bind_optional_native(lib, 'hedgehog_backend_map_iommu',
        [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_uint64, ctypes.c_uint64,
         ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, error_ptr_t], ctypes.c_bool)
    _bind_optional_native(lib, 'hedgehog_backend_memory_topology',
        [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint8), error_ptr_t], ctypes.c_bool)
    _bind_optional_native(lib, 'hedgehog_backend_set_coherent_ram',
        [ctypes.c_void_p, ctypes.c_bool, error_ptr_t], ctypes.c_bool)
    _bind_optional_native(lib, 'hedgehog_backend_notify_ram_write',
        [ctypes.c_void_p, ctypes.c_uint64, ctypes.c_uint64, error_ptr_t], ctypes.c_bool)
    _bind_optional_native(lib, 'hedgehog_backend_invalidate_memory_view',
        [ctypes.c_void_p, error_ptr_t], ctypes.c_bool)
    _bind_optional_native(lib, 'hedgehog_backend_set_ram_access_observer',
        [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, error_ptr_t], ctypes.c_bool)

    lib.hedgehog_backend_map_ram.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_uint64,
        ctypes.c_uint64,
        error_ptr_t,
    ]
    lib.hedgehog_backend_map_ram.restype = ctypes.c_bool

    lib.hedgehog_backend_map_ram_ptr.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_uint64,
        ctypes.c_uint64,
        ctypes.c_void_p,
        error_ptr_t,
    ]
    lib.hedgehog_backend_map_ram_ptr.restype = ctypes.c_bool

    _bind_optional_native(lib, 'hedgehog_backend_map_mmio_checked',
        [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_uint64, ctypes.c_uint64,
         ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, error_ptr_t], ctypes.c_bool)

    lib.hedgehog_backend_map_mmio.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_uint64,
        ctypes.c_uint64,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        error_ptr_t,
    ]
    lib.hedgehog_backend_map_mmio.restype = ctypes.c_bool

    lib.hedgehog_backend_mem_read.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint64,
        ctypes.c_void_p,
        ctypes.c_uint64,
    ]
    lib.hedgehog_backend_mem_read.restype = ctypes.c_uint32

    lib.hedgehog_backend_mem_write.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint64,
        ctypes.c_void_p,
        ctypes.c_uint64,
    ]
    lib.hedgehog_backend_mem_write.restype = ctypes.c_uint32

    lib.hedgehog_backend_mem_unmap.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint64,
        ctypes.c_uint64,
        error_ptr_t,
    ]
    lib.hedgehog_backend_mem_unmap.restype = ctypes.c_bool

    _bind_optional_native(lib, 'hedgehog_backend_reg_size',
                          [ctypes.c_void_p, ctypes.c_int, error_ptr_t], ctypes.c_int)

    lib.hedgehog_backend_reg_read.argtypes = [
        ctypes.c_void_p,
        ctypes.c_int,
        ctypes.c_void_p,
        ctypes.c_size_t,
        error_ptr_t,
    ]
    lib.hedgehog_backend_reg_read.restype = ctypes.c_int

    lib.hedgehog_backend_reg_write.argtypes = [
        ctypes.c_void_p,
        ctypes.c_int,
        ctypes.c_void_p,
        ctypes.c_size_t,
        error_ptr_t,
    ]
    lib.hedgehog_backend_reg_write.restype = ctypes.c_int

    lib.hedgehog_backend_set_tb_hook.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
    ]
    lib.hedgehog_backend_set_tb_hook.restype = None

    lib.hedgehog_backend_set_insn_hook.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
    ]
    lib.hedgehog_backend_set_insn_hook.restype = None

    _bind_optional_native(lib, 'hedgehog_backend_set_instruction_markers',
                          [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint64), ctypes.c_size_t, ctypes.c_void_p, ctypes.c_void_p, error_ptr_t], ctypes.c_bool)

    _bind_optional_native(lib, 'hedgehog_backend_set_instruction_marker_aarch64_gpr_filter',
                          [ctypes.c_void_p, ctypes.c_uint64, ctypes.c_uint, ctypes.c_uint64, ctypes.c_uint64, error_ptr_t], ctypes.c_bool)

    _bind_optional_native(lib, 'hedgehog_backend_set_write_watchpoint',
                          [ctypes.c_void_p, ctypes.c_uint64, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_void_p, error_ptr_t], ctypes.c_bool)

    _bind_optional_native(lib, 'hedgehog_backend_get_last_write_watchpoint_address',
                          [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint64)], ctypes.c_bool)

    lib.hedgehog_backend_set_invalid_insn_hook.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
    ]
    lib.hedgehog_backend_set_invalid_insn_hook.restype = None

    lib.hedgehog_backend_set_invalid_mem_hook.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
    ]
    lib.hedgehog_backend_set_invalid_mem_hook.restype = None

    _bind_optional_native(lib, 'hedgehog_backend_set_invalid_mem_diagnostic_capture',
                          [ctypes.c_void_p, ctypes.c_bool, error_ptr_t], ctypes.c_bool)

    _bind_optional_native(lib, 'hedgehog_backend_get_last_invalid_mem_diagnostic',
                          [ctypes.c_void_p, ctypes.POINTER(_InvalidMemoryDiagnostic)], ctypes.c_bool)

    lib.hedgehog_backend_reset.argtypes = [ctypes.c_void_p]
    lib.hedgehog_backend_reset.restype = None

    lib.hedgehog_backend_reset_stop.argtypes = [ctypes.c_void_p]
    lib.hedgehog_backend_reset_stop.restype = None

    lib.hedgehog_backend_set_pc.argtypes = [ctypes.c_void_p, ctypes.c_uint64]
    lib.hedgehog_backend_set_pc.restype = None

    lib.hedgehog_backend_get_pc.argtypes = [ctypes.c_void_p]
    lib.hedgehog_backend_get_pc.restype = ctypes.c_uint64

    lib.hedgehog_backend_run.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint64,
        ctypes.POINTER(ctypes.c_int),
    ]
    _bind_optional_native(lib, 'hedgehog_backend_run_interruptible',
                          [ctypes.c_void_p, ctypes.c_uint64, ctypes.POINTER(ctypes.c_int)], ctypes.c_int)

    lib.hedgehog_backend_run.restype = ctypes.c_int

    lib.hedgehog_backend_stop.argtypes = [ctypes.c_void_p]
    lib.hedgehog_backend_stop.restype = None

    lib.hedgehog_backend_set_hard_interrupt.argtypes = [
        ctypes.c_void_p,
        ctypes.c_bool,
        error_ptr_t,
    ]
    lib.hedgehog_backend_set_hard_interrupt.restype = ctypes.c_bool

    _bind_optional_native(lib, 'hedgehog_backend_set_aarch64_reset_state',
                          [ctypes.c_void_p, ctypes.c_uint, ctypes.c_bool, error_ptr_t], ctypes.c_bool)

    observer_symbols = ('system_call_observer_state', 'validate_system_call_observer_state',
                        'restore_system_call_observer_state', 'system_call_request_status')
    observer_available = [hasattr(lib, 'hedgehog_backend_' + name) for name in observer_symbols]
    if any(observer_available) and not all(observer_available):
        raise RuntimeError('incomplete native observer state ABI')
    if all(observer_available):
        observer_args = [ctypes.c_void_p, ctypes.POINTER(_SystemCallObserverState),
                         ctypes.POINTER(_SystemCallObserverCore), ctypes.c_size_t,
                         ctypes.POINTER(_SystemCallPendingRecord), ctypes.c_size_t, error_ptr_t]
        for name in ('system_call_observer_state', 'validate_system_call_observer_state',
                     'restore_system_call_observer_state'):
            function = getattr(lib, 'hedgehog_backend_' + name)
            function.argtypes, function.restype = observer_args, ctypes.c_bool
        lib.hedgehog_backend_system_call_request_status.argtypes = [
            ctypes.c_void_p, ctypes.c_uint64, ctypes.POINTER(_SystemCallRequestStatus),
            ctypes.c_size_t, error_ptr_t]
        lib.hedgehog_backend_system_call_request_status.restype = ctypes.c_bool

    if hasattr(lib, 'hedgehog_backend_aarch64_cp_reg_state'):
        lib.hedgehog_backend_aarch64_cp_reg_state.argtypes = [
            ctypes.c_void_p, ctypes.POINTER(_AArch64CPRegState), ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_size_t), error_ptr_t,
        ]
        lib.hedgehog_backend_aarch64_cp_reg_state.restype = ctypes.c_bool
        for name in ('validate_aarch64_cp_reg_state', 'restore_aarch64_cp_reg_state'):
            function = getattr(lib, 'hedgehog_backend_' + name)
            function.argtypes = [ctypes.c_void_p, ctypes.c_uint32,
                                ctypes.POINTER(_AArch64CPRegState), ctypes.c_size_t,
                                error_ptr_t]
            function.restype = ctypes.c_bool

    _bind_optional_native(lib, 'hedgehog_backend_add_aarch64_cp_reg',
                          [ctypes.c_void_p, ctypes.c_uint, ctypes.c_uint, ctypes.c_uint, ctypes.c_uint, ctypes.c_uint, ctypes.c_uint, ctypes.c_bool, ctypes.c_bool, ctypes.c_uint64, error_ptr_t], ctypes.c_bool)

    _bind_optional_native(lib, 'hedgehog_backend_set_aarch64_cp_reg_value',
                          [ctypes.c_void_p, ctypes.c_uint, ctypes.c_uint, ctypes.c_uint, ctypes.c_uint, ctypes.c_uint, ctypes.c_uint64, ctypes.c_uint64, error_ptr_t], ctypes.c_bool)

    _bind_optional_native(lib, 'hedgehog_backend_arm_diagnostics',
                          [ctypes.c_void_p, ctypes.POINTER(_ArmDiagnostics), error_ptr_t], ctypes.c_bool)

    _bind_optional_native(lib, 'hedgehog_backend_restore_arm_generic_timers',
                          [ctypes.c_void_p, ctypes.POINTER(_ArmGenericTimerState), error_ptr_t], ctypes.c_bool)

    _bind_optional_native(lib, 'hedgehog_backend_arm_diagnostics_v2',
                          [ctypes.c_void_p, ctypes.POINTER(_ArmDiagnosticsV2), ctypes.c_size_t, error_ptr_t], ctypes.c_bool)

    _bind_optional_native(lib, 'hedgehog_backend_restore_arm_execution_state',
                          [ctypes.c_void_p, ctypes.POINTER(_ArmExecutionState), error_ptr_t], ctypes.c_bool)

    _bind_optional_native(lib, 'hedgehog_backend_aarch32_cpu_state',
                          [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint8),
                           ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t),
                           error_ptr_t], ctypes.c_bool)
    for name in ('validate_aarch32_cpu_state', 'restore_aarch32_cpu_state'):
        _bind_optional_native(lib, 'hedgehog_backend_' + name,
                              [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint8),
                               ctypes.c_size_t, error_ptr_t], ctypes.c_bool)
    _bind_optional_native(lib, 'hedgehog_backend_reset_cpu',
                          [ctypes.c_void_p, error_ptr_t], ctypes.c_bool)
    _bind_optional_native(lib, 'hedgehog_backend_aarch32_instruction_view',
                          [ctypes.c_void_p, ctypes.POINTER(_AArch32InstructionView),
                           error_ptr_t], ctypes.c_bool)
    _bind_optional_native(lib, 'hedgehog_backend_aarch32_ram_word_view',
                          [ctypes.c_void_p, ctypes.c_uint64,
                           ctypes.POINTER(_AArch32RAMWordView), error_ptr_t],
                          ctypes.c_bool)

    _bind_optional_native(lib, 'hedgehog_backend_clear_exclusive_reservation',
                          [ctypes.c_void_p, error_ptr_t], ctypes.c_bool)

    _bind_optional_native(lib, 'error_get_pretty',
                          [ctypes.c_void_p], ctypes.c_char_p)

    _bind_optional_native(lib, 'error_free',
                          [ctypes.c_void_p], None)


def _call_bool_with_error(
    lib: ctypes.CDLL,
    func: Any,
    *args: Any,
) -> Tuple[bool, Optional[str]]:
    err = ctypes.c_void_p()
    ok = bool(func(*args, ctypes.byref(err)))
    return ok, _consume_error_detail(lib, err)


def _call_pointer_with_error(
    lib: ctypes.CDLL,
    func: Any,
    *args: Any,
) -> Tuple[Optional[int], Optional[str]]:
    err = ctypes.c_void_p()
    result = func(*args, ctypes.byref(err))
    detail = _consume_error_detail(lib, err)
    if result is None:
        return None, detail
    value = int(result)
    if value == 0:
        return None, detail
    return value, detail


def _consume_error_detail(lib: ctypes.CDLL, err: ctypes.c_void_p) -> Optional[str]:
    err_value = int(err.value or 0)
    if err_value == 0:
        return None

    message: Optional[str] = None
    if hasattr(lib, 'error_get_pretty'):
        try:
            pretty = lib.error_get_pretty(ctypes.c_void_p(err_value))
            if pretty:
                message = cast(bytes, pretty).decode('utf-8', errors='replace')
        except Exception:
            message = None

    if hasattr(lib, 'error_free'):
        try:
            lib.error_free(ctypes.c_void_p(err_value))
        except Exception:
            pass

    return message


def _library_name(lib: ctypes.CDLL) -> Optional[str]:
    name = getattr(lib, '_name', None)
    if not name:
        return None
    return os.fspath(name)


def _cpu_library_hint(cpu_type: str) -> Optional[str]:
    cpu = cpu_type.lower()
    arm_markers = ('arm', 'cortex-', 'cpsr', 'v7', 'v8')
    if any(marker in cpu for marker in arm_markers):
        return (
            'for ARM/AArch64 CPU models, use the aarch64 backend library '
            '(for example libqemu-hedgehog-backend-aarch64.so)'
        )
    return None


def _format_creation_error(
    summary: str,
    cpu_type: str,
    machine_type: Optional[str],
    detail: Optional[str],
    library_name: Optional[str] = None,
) -> str:
    pieces = [summary]
    if machine_type:
        pieces.append(f'machine_type={machine_type}')
    if library_name:
        pieces.append(f'library={library_name}')
    if detail:
        pieces.append(f'backend detail: {detail}')
    hint = _cpu_library_hint(cpu_type)
    if hint:
        pieces.append(f'hint: {hint}')
    return '; '.join(pieces)


__all__ = (
    'BackendProtocol',
    'CPUGroupBackendProtocol',
    'ExecHookCallback',
    'InvalidInsnHookCallback',
    'InvalidHookCallback',
    'InvalidMemoryDiagnostic',
    'MMIOReadCallback',
    'MMIOWriteCallback',
    'NativeBackend',
)
