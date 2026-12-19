# SPDX-License-Identifier: GPL-2.0-or-later

import copy
import ctypes
from types import MappingProxyType, SimpleNamespace
from typing import Callable, Dict, List, Optional, Tuple, cast

import pytest

from qemu.hedgehog import (
    Hedgehog,
    HedgehogError,
    InvalidInstruction,
    InvalidMemoryDiagnostic,
)
from qemu.hedgehog.backend import (
    NativeBackend,
    _configure_library_api,
    _maybe_wrap_invalid_hook,
    _observer_state_argument,
)
from qemu.hedgehog.constants import (
    QEMU_MEMTX_DECODE_ERROR,
    QEMU_MEMTX_OK,
    QEMU_HEDGEHOG_MEM_ACCESS_READ,
    QEMU_HEDGEHOG_RUN_BUDGET_EXHAUSTED,
    QEMU_HEDGEHOG_RUN_INVALID_MEMORY,
    QEMU_HEDGEHOG_RUN_STOP_REQUESTED,
    HEDGEHOG_ARCH_ARM64,
    HEDGEHOG_ARCH_X86,
    HEDGEHOG_ERR_READ_UNMAPPED,
    HEDGEHOG_HOOK_CODE,
    HEDGEHOG_HOOK_INSN_INVALID,
    HEDGEHOG_HOOK_MEM_READ_UNMAPPED,
    HEDGEHOG_MODE_ARM,
    HEDGEHOG_MODE_64,
)


class FakeBackend:
    def __init__(self):
        self._mapped: List[Tuple[int, int]] = []
        self._mem: Dict[int, int] = {}
        self._regs: Dict[int, bytes] = {}
        self.chardevs: Dict[str, str] = {}
        self.property_bindings: List[Tuple[str, str, str]] = []
        self.serial_backends: Dict[int, str] = {}
        self.poll_calls: List[bool] = []
        self.aarch64_reset_states: List[Tuple[int, bool]] = []
        self.aarch32_fp_access = {'nsacr': 0, 'cpacr': 0, 'fpexc': 0}
        self.aarch64_cp_regs: List[Tuple[int, int, int, int, int, int, bool, bool, int]] = []
        self.aarch64_cp_reg_values: List[Tuple[int, int, int, int, int, int, int]] = []
        self.events: List[Tuple[object, ...]] = []
        self.reset_stop_calls = 0
        self.hard_interrupt_asserted = False
        self.cpu_wait_observer: Optional[Callable[[object], None]] = None
        self.cpu_reset_observer: Optional[Callable[[], None]] = None
        self.cpu_reset_requests = 0

        self.exec_sequence: List[int] = []
        self.invalid_event: Optional[Tuple[int, int, int, int]] = None
        self.invalid_insn_event: Optional[Tuple[int, bytes, int, int, int]] = None
        self.invalid_memory_diagnostic: Optional[InvalidMemoryDiagnostic] = None
        self.invalid_memory_diagnostic_capture: List[bool] = []
        self.run_result = QEMU_HEDGEHOG_RUN_BUDGET_EXHAUSTED
        self.run_budgets: List[int] = []
        self.unbounded_exec_requires_budget_for_hooks = False
        self._exec_sequence_exhausted = False
        self._last_exec_sequence: List[int] = []

        self.tb_hook: Optional[Callable[[int], bool]] = None
        self.insn_hook: Optional[Callable[[int], bool]] = None
        self.instruction_markers: Tuple[int, ...] = ()
        self.instruction_marker_hook: Optional[Callable[[int], bool]] = None
        self.instruction_marker_aarch64_gpr_filters: Dict[int, Tuple[int, int, int]] = {}
        self.write_watchpoint: Optional[Tuple[int, int]] = None
        self.write_watchpoint_hook: Optional[Callable[[int], bool]] = None
        self.invalid_insn_hook: Optional[
            Callable[[int, bytes, int, int, int], Tuple[int, int]]
        ] = None
        self.invalid_hook: Optional[Callable[[int, int, int, int], bool]] = None

        self.stopped = False
        self.pc = 0

    def close(self) -> None:
        self.events.append(('close',))

    def map_ram(self, name: str, addr: int, size: int) -> bool:
        del name
        self._mapped.append((addr, size))
        return True

    def map_ram_ptr(self, name: str, addr: int, size: int, ptr: int) -> bool:
        del name
        if ptr <= 0:
            return False
        self._mapped.append((addr, size))
        return True

    def private_address_space(self) -> bool:
        return True

    def map_ram_alias(self, name, addr, size, source, source_addr) -> bool:
        self.events.append(('ram-alias', addr, size, source, source_addr))
        self._mapped.append((addr, size))
        return True

    def map_iommu(self, identity, addr, size, target, translate) -> bool:
        self.events.append(('iommu', identity, addr, size, target, translate))
        return True

    def invalidate_memory_view(self) -> bool:
        self.events.append(('invalidate-view',))
        return True

    def set_coherent_ram(self, enabled) -> bool:
        self.events.append(('coherent-ram', enabled))
        return True

    def notify_ram_write(self, addr, size) -> bool:
        self.events.append(('ram-write', addr, size))
        return True

    def memory_topology(self) -> bytes:
        return bytes(32)

    def ram_access_observer_errors(self) -> Tuple[str, ...]:
        return ()

    def set_ram_access_observer(self, observer) -> bool:
        self.events.append(('ram-observer', observer))
        return True

    def map_mmio(
        self,
        name: str,
        addr: int,
        size: int,
        read_fn: Callable[[int, int], int],
        write_fn: Callable[[int, int, int], None],
    ) -> bool:
        del name
        del addr
        del size
        del read_fn
        del write_fn
        return True

    def unmap(self, addr: int, size: int) -> bool:
        self.events.append(('unmap', addr, size))
        self._mapped = [
            (base, region_size)
            for base, region_size in self._mapped
            if not (base == addr and region_size == size)
        ]
        return True

    def mem_read(self, addr: int, size: int) -> Tuple[int, bytes]:
        if not self._is_mapped(addr, size):
            return QEMU_MEMTX_DECODE_ERROR, b''

        data = bytes(self._mem.get(addr + idx, 0) for idx in range(size))
        return QEMU_MEMTX_OK, data

    def mem_write(self, addr: int, data: bytes) -> int:
        if not self._is_mapped(addr, len(data)):
            return QEMU_MEMTX_DECODE_ERROR

        for idx, value in enumerate(data):
            self._mem[addr + idx] = value
        return QEMU_MEMTX_OK

    def reg_read(self, regno: int, buf_size: int) -> Optional[bytes]:
        if regno < 0:
            return None

        raw = self._regs.get(regno, b'\x00')
        return raw[:buf_size]

    def reg_write(self, regno: int, data: bytes) -> bool:
        if regno < 0:
            return False
        self._regs[regno] = bytes(data)
        return True

    def set_tb_hook(self, callback: Optional[Callable[[int], bool]]) -> None:
        self.tb_hook = callback

    def set_insn_hook(self, callback: Optional[Callable[[int], bool]]) -> None:
        self.insn_hook = callback

    def set_instruction_markers(
        self,
        addresses: Tuple[int, ...],
        callback: Optional[Callable[[int], bool]],
    ) -> bool:
        self.instruction_markers = tuple(addresses)
        self.instruction_marker_hook = callback
        return True

    def set_instruction_marker_aarch64_gpr_filter(
        self, address: int, gpr_index: int, mask: int, expected: int,
    ) -> bool:
        self.instruction_marker_aarch64_gpr_filters[address] = (
            gpr_index, mask, expected,
        )
        return True

    def set_write_watchpoint(
        self,
        address: int,
        length: int,
        callback: Optional[Callable[[int], bool]],
    ) -> bool:
        self.write_watchpoint = (address, length)
        self.write_watchpoint_hook = callback
        return True

    def get_last_write_watchpoint_address(self) -> Optional[int]:
        return getattr(self, 'last_write_watchpoint_address', None)

    def set_dirty_ram_tracking(self, enabled: bool) -> bool:
        self.dirty_ram_tracking = enabled
        return True

    def collect_dirty_ram_pages(
        self, *, nonzero_only: bool = False, clear: bool = True,
    ) -> Tuple[int, ...]:
        self.dirty_ram_options = (nonzero_only, clear)
        return (0x2000,)

    def restore_arm_execution_state(self, state: Dict[str, int]) -> bool:
        self.restored_arm_execution_state = dict(state)
        return True

    def aarch32_cpu_state(self) -> bytes:
        return b'native-aarch32-checkpoint'

    def validate_aarch32_cpu_state(self, state: bytes) -> bool:
        self.events.append(('validate_aarch32_cpu_state', state))
        return True

    def aarch32_cpu_state_view(self, state: bytes) -> Dict[str, object]:
        self.events.append(('aarch32_cpu_state_view', state))
        return {'version': 1, 'pc': 4, 'irq_line': False}

    def aarch32_instruction_view(self) -> Dict[str, object]:
        return {'version': 1, 'pc': 4, 'bytes': b'\x00' * 4}

    def aarch32_ram_word_view(self, address: int) -> Dict[str, object]:
        return {'version': 1, 'address': address, 'bytes': b'\x11' * 4}

    def restore_aarch32_cpu_state(self, state: bytes) -> bool:
        self.events.append(('restore_aarch32_cpu_state', state))
        return True

    def reset_cpu(self) -> bool:
        self.events.append(('reset_cpu',))
        return True

    def clear_exclusive_reservation(self) -> bool:
        self.events.append(('clear_exclusive_reservation',))
        return True

    def set_invalid_insn_hook(
        self,
        callback: Optional[Callable[[int, bytes, int, int, int], Tuple[int, int]]],
    ) -> None:
        self.invalid_insn_hook = callback

    def set_invalid_mem_hook(
        self,
        callback: Optional[Callable[[int, int, int, int], bool]],
    ) -> None:
        self.invalid_hook = callback

    def set_invalid_memory_diagnostic_capture(self, enabled: bool) -> bool:
        self.invalid_memory_diagnostic_capture.append(bool(enabled))
        self.invalid_memory_diagnostic = None
        return True

    def last_invalid_memory_diagnostic(self) -> Optional[InvalidMemoryDiagnostic]:
        return self.invalid_memory_diagnostic

    def reset(self) -> None:
        return

    def reset_stop(self) -> None:
        self.reset_stop_calls += 1
        self.stopped = False

    def set_pc(self, addr: int) -> None:
        self.pc = addr

    def get_pc(self) -> int:
        return self.pc

    def run(self, max_instructions: int) -> Tuple[int, int]:
        self.run_budgets.append(max_instructions)

        # Reset exhausted state if the exec_sequence has changed
        if self.exec_sequence != self._last_exec_sequence:
            self._exec_sequence_exhausted = False
            self._last_exec_sequence = list(self.exec_sequence)

        if self.invalid_event is not None and self.invalid_hook is not None:
            stop = self.invalid_hook(*self.invalid_event)
            if stop:
                return QEMU_HEDGEHOG_RUN_INVALID_MEMORY, 0

        if self.invalid_insn_event is not None and self.invalid_insn_hook is not None:
            disposition, next_pc = self.invalid_insn_hook(*self.invalid_insn_event)
            if disposition == 1:
                self.pc = next_pc
                self.invalid_insn_event = None
            elif disposition == 2:
                return QEMU_HEDGEHOG_RUN_STOP_REQUESTED, 0

        # For unbounded execution with hooks: execute sequence on first call only,
        # but skip if max_instructions == 0 (caller should use non-zero budget)
        should_exec_sequence = True
        if max_instructions == 0 and self.unbounded_exec_requires_budget_for_hooks:
            should_exec_sequence = False
        elif self.unbounded_exec_requires_budget_for_hooks and self._exec_sequence_exhausted:
            should_exec_sequence = False

        if should_exec_sequence:
            for pc in self.exec_sequence:
                if self.tb_hook is not None and self.tb_hook(pc):
                    return QEMU_HEDGEHOG_RUN_STOP_REQUESTED, 0
                if (pc in self.instruction_markers and
                        self.instruction_marker_hook is not None and
                        self.instruction_marker_hook(pc)):
                    return QEMU_HEDGEHOG_RUN_STOP_REQUESTED, 0
                if self.insn_hook is not None and self.insn_hook(pc):
                    return QEMU_HEDGEHOG_RUN_STOP_REQUESTED, 0
            # Mark sequence as exhausted after processing
            if self.unbounded_exec_requires_budget_for_hooks:
                self._exec_sequence_exhausted = True

        if self.stopped:
            self.stopped = False
            return QEMU_HEDGEHOG_RUN_STOP_REQUESTED, 0

        # If sequence is exhausted and we would return BUDGET_EXHAUSTED,
        # return the final result instead to break the chunked execution loop
        if self.unbounded_exec_requires_budget_for_hooks and self._exec_sequence_exhausted:
            if self.run_result == QEMU_HEDGEHOG_RUN_BUDGET_EXHAUSTED:
                return QEMU_HEDGEHOG_RUN_STOP_REQUESTED, 0

        return self.run_result, 0

    def stop(self) -> None:
        self.stopped = True

    def set_hard_interrupt(self, asserted: bool) -> bool:
        self.hard_interrupt_asserted = bool(asserted)
        self.events.append(('hard_interrupt', bool(asserted)))
        return True

    def connect_cpu_wait_observer(self, callback: Callable[[object], None]) -> bool:
        self.cpu_wait_observer = callback
        return True

    def request_cpu_reset(self) -> bool:
        self.cpu_reset_requests += 1
        return True

    def connect_cpu_reset_observer(self, callback: Callable[[], None]) -> bool:
        self.cpu_reset_observer = callback
        return True

    def add_chardev(self, chardev_id: str, uri: str) -> bool:
        self.chardevs[chardev_id] = uri
        return True

    def bind_property(self, object_path: str, property_name: str, value: str) -> bool:
        self.property_bindings.append((object_path, property_name, value))
        return True

    def attach_serial_chardev(self, index: int, chardev_id: str) -> bool:
        self.serial_backends[index] = chardev_id
        return True

    def get_chardev_endpoint(self, chardev_id: str) -> Optional[str]:
        if chardev_id not in self.chardevs:
            return None
        return f'endpoint:{chardev_id}'

    def poll_events(self, block: bool) -> int:
        self.poll_calls.append(block)
        return 1

    def set_aarch32_nsacr(self, value: int) -> None:
        self.events.append(('aarch32_nsacr', value))
        self.aarch32_fp_access['nsacr'] = value

    def aarch32_fp_access_state(self) -> Dict[str, int]:
        return dict(self.aarch32_fp_access)

    def set_aarch64_reset_state(self, current_el: int, secure: bool) -> bool:
        self.aarch64_reset_states.append((current_el, secure))
        return True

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
        self.aarch64_cp_regs.append(
            (opc0, opc1, crn, crm, opc2, min_el,
             readable, writable, reset_value)
        )
        return True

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
        self.aarch64_cp_reg_values.append(
            (opc0, opc1, crn, crm, opc2, reset_value, value)
        )
        return True

    def arm_diagnostics(self) -> Dict[str, object]:
        return {}

    def _is_mapped(self, addr: int, size: int) -> bool:
        for base, region_size in self._mapped:
            if addr >= base and (addr + size) <= (base + region_size):
                return True
        return False


def test_mem_map_read_write_roundtrip() -> None:
    backend = FakeBackend()
    uc = Hedgehog(HEDGEHOG_ARCH_X86, HEDGEHOG_MODE_64, backend=backend)

    uc.mem_map(0x1000, 0x1000)
    uc.mem_write(0x1010, b'QEMU')

    assert uc.mem_read(0x1010, 4) == b'QEMU'


def test_setup_instruction_marker_observes_only_its_exact_pc() -> None:
    backend = FakeBackend()
    backend.exec_sequence = [0x1000, 0x1004, 0x1008]
    uc = Hedgehog(HEDGEHOG_ARCH_X86, HEDGEHOG_MODE_64, backend=backend)
    observed: List[int] = []

    uc.qemu_connect_instruction_markers((0x1004,), lambda pc: observed.append(pc) or False)
    uc.qemu_run(0)

    assert backend.instruction_markers == (0x1004,)
    assert backend.insn_hook is None
    assert observed == [0x1004]


def test_setup_instruction_marker_can_use_native_aarch64_gpr_filter() -> None:
    backend = FakeBackend()
    uc = Hedgehog(HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM, backend=backend)

    uc.qemu_connect_instruction_markers((0x1004,), lambda _pc: True)
    uc.qemu_set_instruction_marker_aarch64_gpr_filter(0x1004, 2, 0xF0, 0x20)

    assert backend.instruction_marker_aarch64_gpr_filters == {0x1004: (2, 0xF0, 0x20)}


def test_setup_instruction_markers_keep_independent_native_aarch64_gpr_filters() -> None:
    backend = FakeBackend()
    uc = Hedgehog(HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM, backend=backend)

    uc.qemu_connect_instruction_markers((0x1004, 0x1008), lambda _pc: True)
    uc.qemu_set_instruction_marker_aarch64_gpr_filter(0x1004, 3, 0xF, 0x2)
    uc.qemu_set_instruction_marker_aarch64_gpr_filter(0x1008, 4, 0x3, 0x1)
    uc.qemu_set_instruction_marker_aarch64_gpr_filter(0x1004, 3, 0xF, 0x6)

    assert backend.instruction_marker_aarch64_gpr_filters == {
        0x1004: (3, 0xF, 0x6),
        0x1008: (4, 0x3, 0x1),
    }


def test_setup_write_watchpoint_is_registered_without_memory_remapping() -> None:
    backend = FakeBackend()
    uc = Hedgehog(HEDGEHOG_ARCH_X86, HEDGEHOG_MODE_64, backend=backend)

    uc.qemu_connect_write_watchpoint(0x2000, 8, lambda _pc: False)

    assert backend.write_watchpoint == (0x2000, 8)
    assert backend.write_watchpoint_hook is not None


def test_last_write_watchpoint_address_is_exposed() -> None:
    backend = FakeBackend()
    backend.last_write_watchpoint_address = 0x2004
    uc = Hedgehog(HEDGEHOG_ARCH_X86, HEDGEHOG_MODE_64, backend=backend)

    assert uc.qemu_last_write_watchpoint_address() == 0x2004


def test_dirty_ram_tracking_and_collection_preserve_caller_options() -> None:
    backend = FakeBackend()
    uc = Hedgehog(HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM, backend=backend)
    uc.qemu_set_dirty_ram_tracking()
    assert backend.dirty_ram_tracking
    assert uc.qemu_collect_dirty_ram_pages(nonzero_only=True, clear=False) == (0x2000,)
    assert backend.dirty_ram_options == (True, False)


def test_mem_map_ptr_registers_caller_owned_ram() -> None:
    backend = FakeBackend()
    uc = Hedgehog(HEDGEHOG_ARCH_X86, HEDGEHOG_MODE_64, backend=backend)

    uc.mem_map_ptr(0x2000, 0x1000, 7, 0x12340000)

    assert uc.mem_regions() == ((0x2000, 0x2FFF, 7),)


def test_close_unmaps_host_ram_before_backend_callbacks_are_closed() -> None:
    backend = FakeBackend()
    uc = Hedgehog(HEDGEHOG_ARCH_X86, HEDGEHOG_MODE_64, backend=backend)
    uc.mem_map_ptr(0x2000, 0x1000, 7, 0x12340000)

    uc.close()

    assert backend.events == [('unmap', 0x2000, 0x1000), ('close',)]
    assert uc.mem_regions() == ()


def test_prefired_stop_is_not_reset_by_raw_run() -> None:
    backend = FakeBackend()
    uc = Hedgehog(HEDGEHOG_ARCH_X86, HEDGEHOG_MODE_64, backend=backend)

    uc.qemu_reset_stop()
    uc.emu_stop()
    run_result, _cpu_exit = uc.qemu_run(0)

    assert backend.reset_stop_calls == 1
    assert run_result == QEMU_HEDGEHOG_RUN_STOP_REQUESTED


def test_emu_start_resets_stop_before_starting_a_new_run() -> None:
    backend = FakeBackend()
    backend.stopped = True
    uc = Hedgehog(HEDGEHOG_ARCH_X86, HEDGEHOG_MODE_64, backend=backend)

    uc.emu_start(0x1000, 0, count=1)

    assert backend.reset_stop_calls == 1


def test_hard_interrupt_input_is_forwarded_to_backend() -> None:
    backend = FakeBackend()
    uc = Hedgehog(HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM, backend=backend)

    uc.qemu_set_hard_interrupt(True)
    assert backend.hard_interrupt_asserted is True

    uc.qemu_set_hard_interrupt(False)
    assert backend.hard_interrupt_asserted is False
    assert backend.events == [
        ('hard_interrupt', True),
        ('hard_interrupt', False),
    ]


def test_code_hook_dispatch_and_until_stop() -> None:
    backend = FakeBackend()
    backend.exec_sequence = [0x2000, 0x2004, 0x2008]

    uc = Hedgehog(HEDGEHOG_ARCH_X86, HEDGEHOG_MODE_64, backend=backend)
    seen: List[int] = []

    def code_hook(_uc: Hedgehog, address: int, _size: int, _user_data: object) -> bool:
        seen.append(address)
        return False

    uc.hook_add(HEDGEHOG_HOOK_CODE, code_hook)
    uc.emu_start(0x2000, 0x2004)

    assert seen == [0x2000, 0x2004]


def test_code_hook_dispatch_with_unbounded_run_uses_chunked_budget() -> None:
    backend = FakeBackend()
    backend.exec_sequence = [0x1000, 0x1004, 0x1008, 0x100c]
    backend.unbounded_exec_requires_budget_for_hooks = True

    uc = Hedgehog(HEDGEHOG_ARCH_X86, HEDGEHOG_MODE_64, backend=backend)
    seen: List[int] = []

    def code_hook(_uc: Hedgehog, address: int, _size: int, _user_data: object) -> bool:
        seen.append(address)
        return len(seen) >= 3

    uc.hook_add(HEDGEHOG_HOOK_CODE, code_hook, begin=0x1000, end=0x1010)
    uc.emu_start(0x1000, 0)

    assert seen == [0x1000, 0x1004, 0x1008]
    assert backend.run_budgets
    assert all(budget > 0 for budget in backend.run_budgets)


def test_invalid_mem_raises_ucerror() -> None:
    backend = FakeBackend()
    backend.invalid_event = (0x3000, 4, QEMU_HEDGEHOG_MEM_ACCESS_READ, 0)

    uc = Hedgehog(HEDGEHOG_ARCH_X86, HEDGEHOG_MODE_64, backend=backend)

    def invalid_hook(
        _uc: Hedgehog,
        _access: int,
        _address: int,
        _size: int,
        _value: int,
        _user_data: object,
    ) -> bool:
        return False

    uc.hook_add(HEDGEHOG_HOOK_MEM_READ_UNMAPPED, invalid_hook)

    with pytest.raises(HedgehogError) as exc_info:
        uc.emu_start(0x3000, 0)

    assert exc_info.value.errno == HEDGEHOG_ERR_READ_UNMAPPED


def test_invalid_mem_hook_can_continue() -> None:
    backend = FakeBackend()
    backend.invalid_event = (0x4000, 4, QEMU_HEDGEHOG_MEM_ACCESS_READ, 0)

    uc = Hedgehog(HEDGEHOG_ARCH_X86, HEDGEHOG_MODE_64, backend=backend)

    def invalid_hook(
        _uc: Hedgehog,
        _access: int,
        _address: int,
        _size: int,
        _value: int,
        _user_data: object,
    ) -> bool:
        return True

    uc.hook_add(HEDGEHOG_HOOK_MEM_READ_UNMAPPED, invalid_hook)

    uc.emu_start(0x4000, 0)


def test_invalid_mem_bridge_forwards_response_argument() -> None:
    seen: List[Tuple[int, int, int, int]] = []

    def invalid_hook(addr: int, size: int, access_type: int, response: int) -> bool:
        seen.append((addr, size, access_type, response))
        return True

    bridge = _maybe_wrap_invalid_hook(invalid_hook)
    assert bridge is not None

    result = cast(Callable[..., bool], bridge)(0, 0x1234, 8, 2, 99, 0)

    assert result is True
    assert seen == [(0x1234, 8, 2, 99)]


def test_aarch64_integer_reg_write_pads_core_gdb_register_widths() -> None:
    backend = FakeBackend()
    uc = Hedgehog(HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM, backend=backend)

    uc.reg_write(0, 0x12345678)
    uc.reg_write(31, 0x40)
    uc.reg_write(32, 0x2027380)
    uc.reg_write(33, 0x3c5)

    assert backend._regs[0] == (0x12345678).to_bytes(8, 'little')
    assert backend._regs[31] == (0x40).to_bytes(8, 'little')
    assert backend._regs[32] == (0x2027380).to_bytes(8, 'little')
    assert backend._regs[33] == (0x3c5).to_bytes(4, 'little')


def test_aarch64_integer_reg_write_rejects_values_too_wide_for_register() -> None:
    backend = FakeBackend()
    uc = Hedgehog(HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM, backend=backend)

    with pytest.raises(HedgehogError, match='does not fit register 33'):
        uc.reg_write(33, 1 << 32)


def test_integer_reg_write_uses_backend_width_for_model_specific_banks() -> None:
    class SizedBackend(FakeBackend):
        def reg_size(self, regno: int) -> Optional[int]:
            return {500: 16, 501: 4}.get(regno)

    backend = SizedBackend()
    uc = Hedgehog(HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM, backend=backend)
    for register, size in ((500, 16), (501, 4)):
        uc.reg_write(register, 0)
        assert backend._regs[register] == bytes(size)
        value = (1 << (8 * size - 1)) + 7
        uc.reg_write(register, value)
        assert backend._regs[register] == value.to_bytes(size, 'little')
        with pytest.raises(HedgehogError, match='does not fit register'):
            uc.reg_write(register, 1 << (8 * size))
        assert backend._regs[register] == value.to_bytes(size, 'little')


def test_stored_cpreg_packet_marshalling_and_pure_schema_rejections() -> None:
    from qemu.hedgehog.backend import _aarch64_cp_reg_state_argument

    packet = {'version': 1, 'registers': [dict(
        opc0=3, opc1=7, crn=15, crm=14, opc2=5,
        reset_value=(1 << 64) - 1, value=0)]}
    native = _aarch64_cp_reg_state_argument(packet)
    assert len(native) == 1 and native[0].reserved == 0
    assert native[0].reset_value == (1 << 64) - 1 and native[0].value == 0
    assert len(_aarch64_cp_reg_state_argument({'version': 1, 'registers': []})) == 0
    for malformed in (
        {'version': True, 'registers': []},
        {'version': 2, 'registers': []},
        {'version': 1, 'registers': {}},
        {'version': 1, 'registers': [], 'extra': 0},
        {'version': 1, 'registers': [dict(packet['registers'][0], value=-1)]},
        {'version': 1, 'registers': [dict(packet['registers'][0], opc1=8)]},
        {'version': 1, 'registers': [dict(packet['registers'][0], value=1 << 64)]},
        {'version': 1, 'registers': packet['registers'] * 2},
    ):
        with pytest.raises(HedgehogError):
            _aarch64_cp_reg_state_argument(malformed)


def test_coverage_block_mode_collects_unique_blocks() -> None:
    backend = FakeBackend()
    backend.exec_sequence = [0x1000, 0x1004, 0x1000]
    backend.unbounded_exec_requires_budget_for_hooks = True

    uc = Hedgehog(HEDGEHOG_ARCH_X86, HEDGEHOG_MODE_64, backend=backend, coverage='block')
    uc.emu_start(0x1000, 0)

    cov = uc.get_coverage()
    assert cov['modes'] == ('block',)
    assert cov['blocks'] == {0x1000, 0x1004}
    assert cov['unique_blocks'] == 2


def test_coverage_insn_mode_collects_unique_instructions() -> None:
    backend = FakeBackend()
    backend.exec_sequence = [0x2000, 0x2004, 0x2008, 0x2004]
    backend.unbounded_exec_requires_budget_for_hooks = True

    uc = Hedgehog(HEDGEHOG_ARCH_X86, HEDGEHOG_MODE_64, backend=backend, coverage='insn')
    uc.emu_start(0x2000, 0)

    cov = uc.get_coverage()
    assert cov['modes'] == ('insn',)
    assert cov['insn'] == {0x2000, 0x2004, 0x2008}
    assert cov['unique_insn'] == 3


def test_coverage_digest_and_edge_digest_modes() -> None:
    backend = FakeBackend()
    backend.exec_sequence = [0x3000, 0x3004, 0x3008]
    backend.unbounded_exec_requires_budget_for_hooks = True

    uc = Hedgehog(
        HEDGEHOG_ARCH_X86,
        HEDGEHOG_MODE_64,
        backend=backend,
        coverage=('block', 'digest', 'edge_digest'),
    )
    uc.emu_start(0x3000, 0)

    cov = uc.get_coverage()
    assert cov['unique_blocks'] == 3
    assert cov['unique_edges'] == 2
    assert isinstance(cov['coverage_digest'], str)
    assert isinstance(cov['edge_digest'], str)
    assert len(cov['coverage_digest']) == 32
    assert len(cov['edge_digest']) == 32

    old_cov_digest = uc.get_coverage_digest()
    old_edge_digest = uc.get_edge_digest()

    backend.exec_sequence = [0x3000, 0x3004, 0x3008, 0x3010]
    uc.emu_start(0x3000, 0)

    assert uc.get_coverage_digest() != old_cov_digest
    assert uc.get_edge_digest() != old_edge_digest


def test_clear_coverage_resets_collected_data() -> None:
    backend = FakeBackend()
    backend.exec_sequence = [0x4000, 0x4004]
    backend.unbounded_exec_requires_budget_for_hooks = True

    uc = Hedgehog(
        HEDGEHOG_ARCH_X86,
        HEDGEHOG_MODE_64,
        backend=backend,
        coverage=('block', 'digest', 'edge_digest'),
    )
    uc.emu_start(0x4000, 0)
    assert uc.get_coverage()['unique_blocks'] == 2

    uc.clear_coverage()
    cov = uc.get_coverage()
    assert cov['unique_blocks'] == 0
    assert cov['unique_edges'] == 0


def test_reset_coverage_alias_resets_collected_data() -> None:
    backend = FakeBackend()
    backend.exec_sequence = [0x5000, 0x5004]
    backend.unbounded_exec_requires_budget_for_hooks = True

    uc = Hedgehog(
        HEDGEHOG_ARCH_X86,
        HEDGEHOG_MODE_64,
        backend=backend,
        coverage=('block', 'digest', 'edge_digest'),
    )
    uc.emu_start(0x5000, 0)
    assert uc.get_coverage()['unique_blocks'] == 2

    uc.reset_coverage()
    cov = uc.get_coverage()
    assert cov['unique_blocks'] == 0
    assert cov['unique_edges'] == 0


def test_invalid_coverage_mode_raises() -> None:
    backend = FakeBackend()

    with pytest.raises(HedgehogError):
        Hedgehog(HEDGEHOG_ARCH_X86, HEDGEHOG_MODE_64, backend=backend, coverage='nope')


def test_machine_type_is_forwarded(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: Dict[str, object] = {}
    backend = FakeBackend()

    def fake_create(
        cpu_type: str,
        machine_type: Optional[str] = None,
        library_path: Optional[str] = None,
        chardevs: Optional[Dict[str, str]] = None,
        property_bindings: Optional[Dict[str, Dict[str, str]]] = None,
        serial_backends: Optional[Dict[int, str]] = None,
        deterministic_clock: Optional[Dict[str, int]] = None,
    ) -> FakeBackend:
        captured['cpu_type'] = cpu_type
        captured['machine_type'] = machine_type
        captured['library_path'] = library_path
        captured['chardevs'] = chardevs
        captured['property_bindings'] = property_bindings
        captured['serial_backends'] = serial_backends
        captured['deterministic_clock'] = deterministic_clock
        return backend

    monkeypatch.setattr('qemu.hedgehog.api.NativeBackend.create', fake_create)

    uc = Hedgehog(
        HEDGEHOG_ARCH_X86,
        HEDGEHOG_MODE_64,
        machine_type='none',
        deterministic_clock={'domain_id': 7, 'epoch': 3, 'shift': 2},
    )

    assert captured['machine_type'] == 'none'
    assert captured['deterministic_clock'] == {'domain_id': 7, 'epoch': 3, 'shift': 2}
    uc.close()


def test_native_create_forwards_chardev_configuration(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: Dict[str, object] = {}
    backend = FakeBackend()

    def fake_create(
        cpu_type: str,
        machine_type: Optional[str] = None,
        library_path: Optional[str] = None,
        chardevs: Optional[Dict[str, str]] = None,
        property_bindings: Optional[Dict[str, Dict[str, str]]] = None,
        serial_backends: Optional[Dict[int, str]] = None,
        deterministic_clock: Optional[Dict[str, int]] = None,
    ) -> FakeBackend:
        captured['cpu_type'] = cpu_type
        captured['machine_type'] = machine_type
        captured['library_path'] = library_path
        captured['chardevs'] = chardevs
        captured['property_bindings'] = property_bindings
        captured['serial_backends'] = serial_backends
        return backend

    monkeypatch.setattr('qemu.hedgehog.api.NativeBackend.create', fake_create)

    uc = Hedgehog(
        HEDGEHOG_ARCH_X86,
        HEDGEHOG_MODE_64,
        machine_type='none',
        chardevs={'console': 'pty'},
        property_bindings={'/machine/uart0': {'chardev': 'console'}},
        serial_backends={0: 'console'},
    )

    assert captured['chardevs'] == {'console': 'pty'}
    assert captured['property_bindings'] == {'/machine/uart0': {'chardev': 'console'}}
    assert captured['serial_backends'] == {0: 'console'}
    assert backend.chardevs == {}
    assert backend.property_bindings == []
    assert backend.serial_backends == {}
    uc.close()


def test_injected_backend_applies_chardev_configuration() -> None:
    backend = FakeBackend()

    uc = Hedgehog(
        HEDGEHOG_ARCH_X86,
        HEDGEHOG_MODE_64,
        backend=backend,
        chardevs={'console': 'pty'},
        property_bindings={'/machine/uart0': {'chardev': 'console'}},
        serial_backends={0: 'console'},
    )

    assert backend.chardevs == {'console': 'pty'}
    assert backend.property_bindings == [('/machine/uart0', 'chardev', 'console')]
    assert backend.serial_backends == {0: 'console'}
    uc.close()


def test_qemu_chardev_helpers_delegate_to_backend() -> None:
    backend = FakeBackend()
    uc = Hedgehog(HEDGEHOG_ARCH_X86, HEDGEHOG_MODE_64, backend=backend)

    uc.qemu_chardev_add('console', 'pty')
    uc.qemu_property_bind('/machine/uart0', 'chardev', 'console')
    uc.qemu_chardev_bind('/machine/uart1', 'chardev', 'console')
    uc.qemu_chardev_attach_serial(0, 'console')

    assert uc.qemu_chardev_get_endpoint('console') == 'endpoint:console'
    assert backend.property_bindings == [
        ('/machine/uart0', 'chardev', 'console'),
        ('/machine/uart1', 'chardev', 'console'),
    ]
    assert uc.qemu_events_poll() == 1
    assert uc.qemu_events_poll(block=True) == 1
    assert backend.poll_calls == [False, True]
    uc.close()


def test_aarch64_reset_state_delegates_to_backend() -> None:
    backend = FakeBackend()
    uc = Hedgehog(HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM, backend=backend)

    uc.qemu_set_aarch64_reset_state(current_el=3, secure=True)
    assert backend.aarch64_reset_states == [(3, True)]
    uc.close()


def test_aarch32_fp_access_delegates_without_enabling_other_registers() -> None:
    backend = FakeBackend()
    uc = Hedgehog(HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM, backend=backend)
    uc.qemu_set_aarch32_nsacr(0xC00)
    assert backend.events == [('aarch32_nsacr', 0xC00)]
    observed = uc.qemu_aarch32_fp_access_state()
    assert observed == {'nsacr': 0xC00, 'cpacr': 0, 'fpexc': 0}
    observed['nsacr'] = 0
    assert uc.qemu_aarch32_fp_access_state()['nsacr'] == 0xC00
    uc.close()


@pytest.mark.parametrize('value', [-1, 1 << 32, True, False, None, '3072', 1.5])
def test_aarch32_nsacr_invalid_input_never_reaches_backend(value) -> None:
    backend = FakeBackend()
    uc = Hedgehog(HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM, backend=backend)
    with pytest.raises(HedgehogError, match='unsigned 32-bit'):
        uc.qemu_set_aarch32_nsacr(value)
    assert backend.events == []
    uc.close()


def test_aarch64_cpreg_configuration_delegates_to_backend() -> None:
    backend = FakeBackend()
    uc = Hedgehog(HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM, backend=backend)

    uc.qemu_add_aarch64_cp_reg(
        3, 7, 15, 15, 7,
        min_el=1,
        readable=True,
        writable=True,
        reset_value=0x11,
    )
    uc.qemu_set_aarch64_cp_reg_value(
        3, 3, 0, 0, 1,
        reset_value=0x22,
        value=0x33,
    )

    assert backend.aarch64_cp_regs == [
        (3, 7, 15, 15, 7, 1, True, True, 0x11),
    ]
    assert backend.aarch64_cp_reg_values == [
        (3, 3, 0, 0, 1, 0x22, 0x33),
    ]
    uc.close()


def test_invalid_instruction_hook_can_emulate_and_continue() -> None:
    backend = FakeBackend()
    backend.invalid_insn_event = (0x1000, b'\x00\x00\x00\x00', 4, 0x1234, 1)
    uc = Hedgehog(HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM, backend=backend)
    seen: List[InvalidInstruction] = []

    def invalid_insn_hook(
        _uc: Hedgehog,
        instruction: InvalidInstruction,
        _user_data: object,
    ) -> bool:
        seen.append(instruction)
        return True

    uc.hook_invalid_instruction(invalid_insn_hook)
    uc.emu_start(0x1000, 0, count=1)

    assert seen == [
        InvalidInstruction(
            pc=0x1000,
            data=b'\x00\x00\x00\x00',
            size=4,
            syndrome=0x1234,
            exception_index=1,
        )
    ]
    assert backend.pc == 0x1004
    uc.close()


def test_invalid_instruction_hook_can_choose_next_pc() -> None:
    backend = FakeBackend()
    uc = Hedgehog(HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM, backend=backend)

    uc.hook_add(
        HEDGEHOG_HOOK_INSN_INVALID,
        lambda _uc, _instruction, _user_data: 0x2000,
    )

    assert backend.invalid_insn_hook is not None
    assert backend.invalid_insn_hook(0x1000, b'\x00' * 4, 4, 0, 1) == (1, 0x2000)
    uc.close()


def test_invalid_instruction_hook_can_pass_exception_through() -> None:
    backend = FakeBackend()
    uc = Hedgehog(HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM, backend=backend)

    uc.hook_invalid_instruction(
        lambda _uc, _instruction, _user_data: None,
    )

    assert backend.invalid_insn_hook is not None
    assert backend.invalid_insn_hook(0x1000, b'\x00' * 4, 4, 0, 1) == (0, 0x1000)
    uc.close()


def test_invalid_instruction_hook_exception_stops_and_is_chained() -> None:
    backend = FakeBackend()
    backend.invalid_insn_event = (0x1000, b'\x00' * 4, 4, 0, 1)
    uc = Hedgehog(HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM, backend=backend)

    def invalid_insn_hook(
        _uc: Hedgehog,
        _instruction: InvalidInstruction,
        _user_data: object,
    ) -> bool:
        raise RuntimeError('emulation failed')

    uc.hook_invalid_instruction(invalid_insn_hook)

    with pytest.raises(HedgehogError, match='hook callback raised') as exc_info:
        uc.emu_start(0x1000, 0, count=1)

    assert isinstance(exc_info.value.__cause__, RuntimeError)
    uc.close()


class _FakeNativeFunction:
    def __init__(self, return_value: object = None):
        self.return_value = return_value
        self.calls: List[Tuple[object, ...]] = []
        self.argtypes = None
        self.restype = None

    def __call__(self, *args: object) -> object:
        self.calls.append(args)
        return self.return_value


def _make_fake_native_library() -> SimpleNamespace:
    return SimpleNamespace(
        hedgehog_backend_initialize=_FakeNativeFunction(True),
        hedgehog_backend_new=_FakeNativeFunction(0x1234),
        hedgehog_backend_chardev_add=_FakeNativeFunction(True),
        hedgehog_backend_bind_property=_FakeNativeFunction(True),
        hedgehog_backend_chardev_attach_serial=_FakeNativeFunction(True),
        hedgehog_backend_chardev_get_endpoint=_FakeNativeFunction(0),
        hedgehog_backend_poll_events=_FakeNativeFunction(0),
        hedgehog_backend_map_ram=_FakeNativeFunction(True),
        hedgehog_backend_map_ram_ptr=_FakeNativeFunction(True),
        hedgehog_backend_map_mmio=_FakeNativeFunction(True),
        hedgehog_backend_mem_read=_FakeNativeFunction(QEMU_MEMTX_OK),
        hedgehog_backend_mem_write=_FakeNativeFunction(QEMU_MEMTX_OK),
        hedgehog_backend_mem_unmap=_FakeNativeFunction(True),
        hedgehog_backend_reg_read=_FakeNativeFunction(-1),
        hedgehog_backend_reg_write=_FakeNativeFunction(-1),
        hedgehog_backend_set_tb_hook=_FakeNativeFunction(None),
        hedgehog_backend_set_insn_hook=_FakeNativeFunction(None),
        hedgehog_backend_set_instruction_markers=_FakeNativeFunction(True),
        hedgehog_backend_set_instruction_marker_aarch64_gpr_filter=_FakeNativeFunction(True),
        hedgehog_backend_set_invalid_insn_hook=_FakeNativeFunction(None),
        hedgehog_backend_set_invalid_mem_hook=_FakeNativeFunction(None),
        hedgehog_backend_set_invalid_mem_diagnostic_capture=_FakeNativeFunction(True),
        hedgehog_backend_get_last_invalid_mem_diagnostic=_FakeNativeFunction(False),
        hedgehog_backend_reset=_FakeNativeFunction(None),
        hedgehog_backend_reset_stop=_FakeNativeFunction(None),
        hedgehog_backend_set_pc=_FakeNativeFunction(None),
        hedgehog_backend_get_pc=_FakeNativeFunction(0),
        hedgehog_backend_run=_FakeNativeFunction(QEMU_HEDGEHOG_RUN_BUDGET_EXHAUSTED),
        hedgehog_backend_stop=_FakeNativeFunction(None),
        hedgehog_backend_set_hard_interrupt=_FakeNativeFunction(True),
        hedgehog_backend_connect_cpu_wait_observer=_FakeNativeFunction(True),
        hedgehog_backend_connect_cpu_reset_observer=_FakeNativeFunction(True),
        hedgehog_backend_request_cpu_reset=_FakeNativeFunction(True),
        hedgehog_backend_set_aarch64_reset_state=_FakeNativeFunction(True),
        hedgehog_backend_set_aarch32_nsacr=_FakeNativeFunction(True),
        hedgehog_backend_aarch32_fp_access_state=_FakeNativeFunction(True),
        hedgehog_backend_add_aarch64_cp_reg=_FakeNativeFunction(True),
        hedgehog_backend_set_aarch64_cp_reg_value=_FakeNativeFunction(True),
        hedgehog_backend_free=_FakeNativeFunction(None),
        _name='fake-hedgehog-backend.so',
    )


def test_configure_library_api_configures_stop_signature() -> None:
    fake_lib = _make_fake_native_library()

    _configure_library_api(fake_lib)

    assert fake_lib.hedgehog_backend_stop.argtypes == [ctypes.c_void_p]
    assert fake_lib.hedgehog_backend_stop.restype is None
    assert fake_lib.hedgehog_backend_reset_stop.argtypes == [ctypes.c_void_p]
    assert fake_lib.hedgehog_backend_reset_stop.restype is None
    assert fake_lib.hedgehog_backend_set_hard_interrupt.argtypes == [
        ctypes.c_void_p,
        ctypes.c_bool,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    assert fake_lib.hedgehog_backend_set_hard_interrupt.restype is ctypes.c_bool
    assert fake_lib.hedgehog_backend_set_invalid_insn_hook.restype is None
    assert fake_lib.hedgehog_backend_set_invalid_mem_diagnostic_capture.argtypes == [
        ctypes.c_void_p,
        ctypes.c_bool,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    assert fake_lib.hedgehog_backend_set_invalid_mem_diagnostic_capture.restype is ctypes.c_bool
    assert fake_lib.hedgehog_backend_get_last_invalid_mem_diagnostic.restype is ctypes.c_bool
    assert fake_lib.hedgehog_backend_set_aarch64_reset_state.restype is ctypes.c_bool
    assert fake_lib.hedgehog_backend_set_aarch32_nsacr.argtypes == [
        ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_void_p)]
    assert fake_lib.hedgehog_backend_set_aarch32_nsacr.restype is ctypes.c_bool
    assert fake_lib.hedgehog_backend_aarch32_fp_access_state.argtypes == [
        ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32), ctypes.POINTER(ctypes.c_void_p)]
    assert fake_lib.hedgehog_backend_aarch32_fp_access_state.restype is ctypes.c_bool
    assert fake_lib.hedgehog_backend_add_aarch64_cp_reg.restype is ctypes.c_bool
    assert fake_lib.hedgehog_backend_set_aarch64_cp_reg_value.restype is ctypes.c_bool
    assert fake_lib.hedgehog_backend_set_instruction_marker_aarch64_gpr_filter.argtypes == [
        ctypes.c_void_p,
        ctypes.c_uint64,
        ctypes.c_uint,
        ctypes.c_uint64,
        ctypes.c_uint64,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    assert fake_lib.hedgehog_backend_set_instruction_marker_aarch64_gpr_filter.restype is ctypes.c_bool
    assert fake_lib.hedgehog_backend_connect_cpu_wait_observer.restype is ctypes.c_bool
    assert fake_lib.hedgehog_backend_connect_cpu_reset_observer.restype is ctypes.c_bool
    assert fake_lib.hedgehog_backend_request_cpu_reset.restype is ctypes.c_bool


def test_cpu_wait_and_post_reset_observers_are_exposed() -> None:
    backend = FakeBackend()
    uc = Hedgehog(HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM, backend=backend)
    observed: List[object] = []
    observer = observed.append
    reset_observed: List[str] = []

    uc.qemu_connect_cpu_wait_observer(observer)
    uc.qemu_connect_cpu_reset_observer(lambda: reset_observed.append('reset'))
    uc.qemu_request_cpu_reset()

    assert backend.cpu_wait_observer is observer
    assert backend.cpu_reset_observer is not None
    backend.cpu_reset_observer()
    assert reset_observed == ['reset']
    assert backend.cpu_reset_requests == 1
    uc.close()


def test_invalid_memory_diagnostic_is_setup_only_backend_observation() -> None:
    backend = FakeBackend()
    uc = Hedgehog(HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM, backend=backend)

    assert uc.qemu_last_invalid_memory_diagnostic() is None
    uc.qemu_set_invalid_memory_diagnostic_capture()
    assert backend.invalid_memory_diagnostic_capture == [True]

    backend.invalid_memory_diagnostic = InvalidMemoryDiagnostic(
        fault_vaddr=0xFFFF000012345010,
        physical_address=0x12345010,
        region_base=0,
        region_name='unassigned',
        mmu_idx=3,
        size=4,
        access_type=QEMU_HEDGEHOG_MEM_ACCESS_READ,
        memtx_result=QEMU_MEMTX_DECODE_ERROR,
        translation_valid=True,
        region_valid=True,
    )
    diagnostic = uc.qemu_last_invalid_memory_diagnostic()
    assert diagnostic is not None
    assert diagnostic.physical_address == 0x12345010
    assert diagnostic.region_name == 'unassigned'
    uc.close()


def test_arm_diagnostics_returns_extended_native_fields() -> None:
    backend_diagnostics = {
        'pc': 0x1000,
        'pstate': 0x3C5,
        'scr_el3': 0x501,
        'hcr_el2': 0,
        'hcr_el2_eff': 0,
        'elr_el1': 0,
        'elr_el2': 0,
        'elr_el3': 0x96A8,
        'spsr_el1': 0,
        'spsr_el2': 0,
        'spsr_el3': 0x3C5,
        'esr_el1': 0,
        'esr_el2': 0,
        'esr_el3': 0x5E000000,
        'far_el1': 0,
        'far_el2': 0,
        'far_el3': 0,
        'exception_syndrome': 0x5E000000,
        'exception_vaddress': 0,
        'current_el': 3,
        'cpsr': 0x3C5,
        'interrupt_request': 0,
        'halted': 0,
        'exit_request': 0,
        'exception_target_el': 3,
        'exception_index': 0,
        'generic_timer_count': 7,
        'generic_timer_counter': 0x1234,
        'generic_timer_cval': [0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70],
        'generic_timer_ctl': [0x5, 0, 0, 0x3, 0, 0, 0],
        'generic_timer_enabled': [1, 0, 0, 1, 0, 0, 0],
        'generic_timer_imask': [0, 0, 0, 1, 0, 0, 0],
        'generic_timer_istatus': [1, 0, 0, 0, 0, 0, 0],
        'tpidr_el1': 0x40000,
    }
    backend = FakeBackend()
    backend.arm_diagnostics = lambda: backend_diagnostics  # type: ignore[method-assign]
    uc = Hedgehog(HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM, backend=backend)

    assert uc.qemu_arm_diagnostics() == backend_diagnostics
    uc.close()


def test_legacy_arm_diagnostics_omit_unavailable_extended_state() -> None:
    fake_lib = _make_fake_native_library()
    fake_lib.hedgehog_backend_arm_diagnostics = _FakeNativeFunction(True)
    backend = NativeBackend(fake_lib, 0x1234)
    diagnostics = backend.arm_diagnostics()
    assert diagnostics['pc'] == 0
    assert 'ttbr0_el1' not in diagnostics
    assert 'sctlr_el1' not in diagnostics
    assert 'tpidr_el1' not in diagnostics
    backend.close()


def test_complete_aarch32_checkpoint_and_stopped_reset_delegate() -> None:
    backend = FakeBackend()
    uc = Hedgehog(HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM, backend=backend)
    state = uc.qemu_aarch32_cpu_state()
    assert state == b'native-aarch32-checkpoint'
    assert uc.qemu_validate_aarch32_cpu_state(state)
    assert uc.qemu_restore_aarch32_cpu_state(state)
    uc.qemu_reset_cpu()
    assert backend.events == [
        ('validate_aarch32_cpu_state', state),
        ('restore_aarch32_cpu_state', state), ('reset_cpu',)]
    uc.close()


def test_stopped_aarch32_views_delegate_without_restore_or_run() -> None:
    backend = FakeBackend()
    uc = Hedgehog(HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM, backend=backend)
    state = uc.qemu_aarch32_cpu_state()
    assert uc.qemu_aarch32_cpu_state_view(state)['pc'] == 4
    assert uc.qemu_aarch32_instruction_view()['bytes'] == b'\x00' * 4
    assert uc.qemu_aarch32_ram_word_view(0x1000)['bytes'] == b'\x11' * 4
    assert backend.events == [('aarch32_cpu_state_view', state)]
    uc.close()


@pytest.mark.parametrize('address', [-1, 1, 1 << 32, True, None, '0'])
def test_native_aarch32_word_view_rejects_bad_address_before_ffi(address) -> None:
    library = _make_fake_native_library()
    library.hedgehog_backend_aarch32_ram_word_view = _FakeNativeFunction(True)
    backend = NativeBackend(library, 0x1234)
    with pytest.raises(HedgehogError, match='aligned uint32'):
        backend.aarch32_ram_word_view(address)
    assert not library.hedgehog_backend_aarch32_ram_word_view.calls
    backend.close()


@pytest.mark.parametrize('state', [b'', bytearray(b'abc'), 'abc', None])
def test_native_aarch32_checkpoint_rejects_nonbytes_before_ffi(state) -> None:
    library = _make_fake_native_library()
    library.hedgehog_backend_validate_aarch32_cpu_state = _FakeNativeFunction(True)
    library.hedgehog_backend_restore_aarch32_cpu_state = _FakeNativeFunction(True)
    backend = NativeBackend(library, 0x1234)
    for operation in (backend.validate_aarch32_cpu_state,
                      backend.restore_aarch32_cpu_state):
        with pytest.raises(HedgehogError, match='bounded bytes'):
            operation(state)
    assert not library.hedgehog_backend_validate_aarch32_cpu_state.calls
    assert not library.hedgehog_backend_restore_aarch32_cpu_state.calls
    backend.close()


def test_native_aarch32_checkpoint_keeps_native_bytes_opaque() -> None:
    library = _make_fake_native_library()
    token = b'\x00native\xffstate\x00'
    def capture(_handle, data, capacity, size, _error):
        size._obj.value = len(token)
        if data is not None:
            assert capacity == len(token)
            data[:] = token
        return True
    library.hedgehog_backend_aarch32_cpu_state = capture
    library.hedgehog_backend_validate_aarch32_cpu_state = _FakeNativeFunction(True)
    library.hedgehog_backend_restore_aarch32_cpu_state = _FakeNativeFunction(True)
    library.hedgehog_backend_reset_cpu = _FakeNativeFunction(True)
    backend = NativeBackend(library, 0x1234)
    assert backend.aarch32_cpu_state() == token
    assert backend.validate_aarch32_cpu_state(token)
    assert backend.restore_aarch32_cpu_state(token)
    assert backend.reset_cpu()
    for function in (library.hedgehog_backend_validate_aarch32_cpu_state,
                     library.hedgehog_backend_restore_aarch32_cpu_state):
        arguments = function.calls[0]
        assert bytes(arguments[1]) == token and arguments[2] == len(token)
    backend.close()


@pytest.mark.parametrize('value', [-1, 1 << 64, True])
def test_restore_execution_state_rejects_values_outside_uint64(value: int) -> None:
    from qemu.hedgehog.backend import _ArmExecutionState
    fake_lib = _make_fake_native_library()
    fake_lib.hedgehog_backend_restore_arm_execution_state = _FakeNativeFunction(True)
    backend = NativeBackend(fake_lib, 0x1234)
    state = {name: 0 for name, _ctype in _ArmExecutionState._fields_}
    state['tpidr_el1'] = value
    with pytest.raises(ValueError, match='tpidr_el1 is invalid'):
        backend.restore_arm_execution_state(state)
    assert not fake_lib.hedgehog_backend_restore_arm_execution_state.calls
    backend.close()


def test_native_backend_rejects_second_process_local_create(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_lib = _make_fake_native_library()

    monkeypatch.setattr('qemu.hedgehog.backend._NATIVE_BACKEND_PROCESS_SINGLETON', None)
    monkeypatch.setattr('qemu.hedgehog.backend._load_native_library', lambda _path: fake_lib)
    monkeypatch.setattr('qemu.hedgehog.backend._configure_library_api', lambda _lib: None)
    monkeypatch.setattr(
        'qemu.hedgehog.backend._call_bool_with_error',
        lambda _lib, func, *args: (bool(func(*args)), None),
    )
    monkeypatch.setattr(
        'qemu.hedgehog.backend._call_pointer_with_error',
        lambda _lib, func, *args: (int(func(*args)), None),
    )

    backend = NativeBackend.create('qemu64-x86_64-cpu')

    with pytest.raises(HedgehogError, match='only be initialized once per process'):
        NativeBackend.create('qemu64-x86_64-cpu')

    backend.close()


def test_native_backend_close_detaches_callbacks_without_freeing() -> None:
    fake_lib = _make_fake_native_library()
    backend = NativeBackend(fake_lib, 0x1234)

    backend.close()

    assert fake_lib.hedgehog_backend_free.calls == []
    assert len(fake_lib.hedgehog_backend_set_tb_hook.calls) == 1
    assert len(fake_lib.hedgehog_backend_set_insn_hook.calls) == 1
    assert len(fake_lib.hedgehog_backend_set_invalid_insn_hook.calls) == 1
    assert len(fake_lib.hedgehog_backend_set_invalid_mem_hook.calls) == 1


def test_arm_wait_public_api_forwards_capture_validation_and_restore() -> None:
    backend = FakeBackend()
    packet = {'version': 1, 'size': 80}
    calls = []
    backend.arm_wait_state = lambda: packet
    backend.validate_arm_wait_state = lambda value: calls.append(('validate', value)) or True
    backend.restore_arm_wait_configuration = lambda value: calls.append(('configuration', value)) or True
    backend.restore_arm_wait_state = lambda value: calls.append(('restore', value)) or True
    emu = Hedgehog(HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM, backend=backend)
    assert emu.qemu_arm_wait_state() is packet
    emu.qemu_validate_arm_wait_state(packet)
    emu.qemu_restore_arm_wait_configuration(packet)
    emu.qemu_restore_arm_wait_state(packet)
    assert calls == [('validate', packet), ('configuration', packet), ('restore', packet)]
    backend.restore_arm_wait_state = lambda value: False
    with pytest.raises(HedgehogError, match='restore rejected'):
        emu.qemu_restore_arm_wait_state(packet)
    emu.close()


@pytest.mark.parametrize(('name', 'value'), [
    ('version', True), ('halted', False), ('size', 1 << 32),
    ('virtual_clock_ns', -1), ('wfxt_deadline_ns', -2),
    ('wfxt_deadline_ns', 1 << 63), ('cntvoff_el2', -1),
    ('cntpoff_el2', 1 << 64),
])
def test_arm_wait_sdk_rejects_invalid_representation_before_native(name, value) -> None:
    from qemu.hedgehog.backend import _ArmWaitState
    fake_lib = _make_fake_native_library()
    function = _FakeNativeFunction(True)
    fake_lib.hedgehog_backend_restore_arm_wait_state = function
    backend = NativeBackend(fake_lib, 0x1234)
    packet = {field: 0 for field, _ in _ArmWaitState._fields_}
    packet.update(version=1, size=80, wfxt_deadline_ns=-1)
    packet[name] = value
    with pytest.raises(HedgehogError, match='ARM wait-state field'):
        backend.restore_arm_wait_state(packet)
    assert not function.calls
    backend.close()


def test_arm_wait_sdk_rejects_unknown_or_incomplete_schema() -> None:
    from qemu.hedgehog.backend import _ArmWaitState, _arm_wait_state_argument
    packet = {field: 0 for field, _ in _ArmWaitState._fields_}
    packet.update(version=1, size=80, wfxt_deadline_ns=-1)
    assert ctypes.sizeof(_arm_wait_state_argument(packet)) == 80
    for invalid in ({}, dict(packet, unknown=0),
                    {field: value for field, value in packet.items() if field != 'halted'}):
        with pytest.raises(HedgehogError, match='schema'):
            _arm_wait_state_argument(invalid)


def test_atomic_library_replacement_rejects_reused_loader_mapping(tmp_path) -> None:
    import hashlib
    import shutil
    import subprocess
    import sys
    from qemu.hedgehog.backend import _load_native_library

    compiler = shutil.which('cc')
    if not sys.platform.startswith('linux') or compiler is None:
        pytest.skip('requires Linux ELF loader metadata and a host C compiler')
    installed = tmp_path / 'installed.so'
    replacement = tmp_path / 'replacement.so'
    for version, output in ((1, installed), (2, replacement)):
        source = tmp_path / f'version{version}.c'
        source.write_text(f'int identity_marker(void) {{ return {version}; }}\n')
        subprocess.run([compiler, '-shared', '-fPIC', '-o', str(output), str(source)],
                       check=True, capture_output=True, timeout=10)

    first = _load_native_library(str(installed))
    original = dict(first._hedgehog_native_identity)
    assert first.identity_marker() == 1
    assert original['sha256'] == hashlib.sha256(installed.read_bytes()).hexdigest()
    replacement.replace(installed)
    replacement_hash = hashlib.sha256(installed.read_bytes()).hexdigest()
    assert replacement_hash != original['sha256']

    # dlopen can return the old handle despite a valid atomic installation.
    reused = ctypes.CDLL(str(installed))
    assert reused._handle == first._handle and reused.identity_marker() == 1
    with pytest.raises(HedgehogError, match='mapping differs.*restart the process'):
        _load_native_library(str(installed))
    assert first._hedgehog_native_identity == original
    assert first.identity_marker() == 1

    fresh_path = tmp_path / 'fresh.so'
    shutil.copyfile(installed, fresh_path)
    fresh = _load_native_library(str(fresh_path))
    assert fresh.identity_marker() == 2
    assert fresh._hedgehog_native_identity == {
        'name': fresh_path.name, 'size': fresh_path.stat().st_size,
        'sha256': replacement_hash,
    }



def test_native_file_identity_is_cached_defensive_and_install_path_independent(
    monkeypatch: pytest.MonkeyPatch, tmp_path,
) -> None:
    import hashlib
    from qemu.hedgehog import backend as module
    path = tmp_path / 'synthetic-backend.so'
    original = b'first synthetic native image'
    path.write_bytes(original)
    fake = _make_fake_native_library()
    monkeypatch.delenv('QEMU_HEDGEHOG_BACKEND_LIBRARY', raising=False)
    monkeypatch.setattr(module, '_packaged_library_candidates', lambda: [])
    monkeypatch.setattr(module.ctypes.util, 'find_library', lambda name: None)
    monkeypatch.setattr(module.ctypes, 'CDLL', lambda candidate: fake)
    monkeypatch.setattr(module, '_native_loaded_file_id',
                        lambda lib: (path.stat().st_dev, path.stat().st_ino))
    lib = module._load_native_library(str(path))
    backend = NativeBackend(lib, 0x1234)
    expected = {'name': path.name, 'size': len(original),
                'sha256': hashlib.sha256(original).hexdigest()}
    assert backend.native_library_identity() == expected
    replacement = tmp_path / 'replacement'
    replacement.write_bytes(b'new native image at same installation name')
    replacement.replace(path)
    assert backend.native_library_identity() == expected
    returned = backend.native_library_identity()
    returned['name'] = 'changed by caller'
    assert backend.native_library_identity() == expected
    emu = Hedgehog(HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM, backend=backend)
    assert emu.qemu_native_library_identity() == expected
    emu.close()


def test_unresolved_native_soname_never_hashes_a_cwd_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path,
) -> None:
    from qemu.hedgehog import backend as module
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'synthetic-backend.so').write_bytes(b'unrelated cwd file')
    fake = _make_fake_native_library()
    monkeypatch.delenv('QEMU_HEDGEHOG_BACKEND_LIBRARY', raising=False)
    monkeypatch.setattr(module, '_packaged_library_candidates', lambda: [])
    monkeypatch.setattr(module.ctypes.util, 'find_library', lambda name: None)
    monkeypatch.setattr(module.ctypes, 'CDLL', lambda candidate: fake)
    backend = NativeBackend(module._load_native_library('synthetic-backend.so'), 0x1234)
    with pytest.raises(HedgehogError, match='file identity is unavailable'):
        backend.native_library_identity()
    backend.close()


def test_native_identity_rejects_replacement_during_loader_creation(
    monkeypatch: pytest.MonkeyPatch, tmp_path,
) -> None:
    from qemu.hedgehog import backend as module
    path = tmp_path / 'synthetic-backend.so'
    path.write_bytes(b'original')
    def load(candidate):
        replacement = tmp_path / 'replacement'
        replacement.write_bytes(b'different native bytes')
        replacement.replace(path)
        return _make_fake_native_library()
    monkeypatch.delenv('QEMU_HEDGEHOG_BACKEND_LIBRARY', raising=False)
    monkeypatch.setattr(module, '_packaged_library_candidates', lambda: [])
    monkeypatch.setattr(module.ctypes.util, 'find_library', lambda name: None)
    monkeypatch.setattr(module.ctypes, 'CDLL', load)
    with pytest.raises(HedgehogError, match='changed while loading'):
        module._load_native_library(str(path))


def test_native_identity_rejects_unavailable_mapping_metadata(
    monkeypatch: pytest.MonkeyPatch, tmp_path,
) -> None:
    from qemu.hedgehog import backend as module
    path = tmp_path / 'synthetic-backend.so'
    path.write_bytes(b'immutable native image')
    monkeypatch.setattr(module.ctypes, 'CDLL', lambda candidate: _make_fake_native_library())
    monkeypatch.setattr(module, '_native_loaded_file_id', lambda lib: None)
    with pytest.raises(HedgehogError, match='mapping identity is unavailable'):
        module._load_native_library(str(path))


@pytest.fixture
def strict_library(monkeypatch, tmp_path):
    from qemu.hedgehog import backend as module

    path = tmp_path / 'selected.so'
    path.write_bytes(b'native image')
    fake = _make_fake_native_library()
    attempts = []

    def load(candidate):
        attempts.append(candidate)
        return fake

    def unexpected_discovery(*args):
        pytest.fail('strict selection invoked legacy discovery')

    monkeypatch.setenv('QEMU_HEDGEHOG_BACKEND_LIBRARY', str(tmp_path / 'alternative.so'))
    monkeypatch.setattr(module, '_packaged_library_candidates', unexpected_discovery)
    monkeypatch.setattr(module.ctypes.util, 'find_library', unexpected_discovery)
    monkeypatch.setattr(module.ctypes, 'CDLL', load)
    stat = path.stat()
    monkeypatch.setattr(module, '_native_loaded_file_id', lambda lib: (stat.st_dev, stat.st_ino))
    monkeypatch.setattr(module, '_NATIVE_BACKEND_PROCESS_SINGLETON', None)
    return module, path, fake, attempts


@pytest.mark.parametrize('failure, message', [
    ('missing', 'cannot load explicit native library'),
    ('load', 'fixture loader error'),
    ('unavailable', 'mapping identity is unavailable'),
    ('mismatch', 'mapping differs'),
    ('drift', 'changed while loading'),
])
def test_strict_native_selection_fails_without_fallback(strict_library, monkeypatch, failure, message):
    from qemu.hedgehog import NativeLibrarySelection

    module, path, fake, attempts = strict_library
    if failure == 'missing':
        path.unlink()
    elif failure in ('unavailable', 'mismatch'):
        mapped = None if failure == 'unavailable' else (0, 0)
        monkeypatch.setattr(module, '_native_loaded_file_id', lambda lib: mapped)
    elif failure in ('load', 'drift'):
        def load(candidate):
            attempts.append(candidate)
            if failure == 'load':
                raise OSError('fixture loader error')
            path.write_bytes(b'changed during load')
            return fake

        monkeypatch.setattr(module.ctypes, 'CDLL', load)

    with pytest.raises(HedgehogError, match=message):
        NativeLibrarySelection(str(path))
    assert attempts == ([] if failure == 'missing' else [str(path)])
    assert not fake.hedgehog_backend_initialize.calls


@pytest.mark.parametrize('drift, message', [
    ('file', 'changed before reuse'),
    ('mapping', 'mapping identity is unavailable'),
    ('mismatch', 'mapping differs'),
])
def test_strict_native_selection_rejects_drift_before_engine(
    strict_library, monkeypatch, drift, message,
):
    from qemu.hedgehog import NativeLibrarySelection

    module, path, fake, attempts = strict_library
    selection = NativeLibrarySelection(str(path))
    if drift == 'file':
        path.write_bytes(b'changed after selection')
    else:
        mapped = None if drift == 'mapping' else (0, 0)
        monkeypatch.setattr(module, '_native_loaded_file_id', lambda lib: mapped)

    with pytest.raises(HedgehogError, match=message):
        NativeBackend.create('synthetic-cpu', native_selection=selection)
    assert attempts == [str(path)]
    assert not fake.hedgehog_backend_initialize.calls


def test_strict_native_selection_reuses_handle_and_preserves_configuration(strict_library, monkeypatch):
    import hashlib
    import json
    from qemu.hedgehog import NativeLibrarySelection

    module, path, fake, attempts = strict_library
    fake.hedgehog_backend_configure_deterministic_clock = _FakeNativeFunction(True)
    fake.hedgehog_backend_new_cpus = _FakeNativeFunction(0x1234)
    monkeypatch.setattr(module, '_configure_library_api', lambda lib: None)
    monkeypatch.setattr(module, '_call_bool_with_error',
                        lambda lib, func, *args: (bool(func(*args)), None))
    monkeypatch.setattr(module, '_call_pointer_with_error',
                        lambda lib, func, *args: (int(func(*args)), None))
    monkeypatch.chdir(path.parent)
    selection = NativeLibrarySelection(path.name)
    expected = {'name': path.name, 'size': path.stat().st_size,
                'sha256': hashlib.sha256(path.read_bytes()).hexdigest()}
    assert selection.identity() == expected
    selection.identity()['sha256'] = 'changed'
    assert selection.identity() == expected
    assert not fake.hedgehog_backend_new_cpus.calls
    assert not fake.hedgehog_backend_configure_deterministic_clock.calls

    with pytest.raises(HedgehogError, match='excludes library_path'):
        NativeBackend.create('synthetic-cpu', library_path=str(path), native_selection=selection)
    with pytest.raises(HedgehogError, match='excludes backend'):
        Hedgehog(HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM, backend=FakeBackend(),
                 native_selection=selection)

    monkeypatch.chdir(path.parent.parent)
    emu = Hedgehog(
        HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM, cpu_type='synthetic-cpu',
        native_selection=selection,
        deterministic_clock={'domain_id': 7, 'epoch': 3, 'shift': 2},
        cpu_configs=[{'cpu_type': 'synthetic-cpu'}],
    )
    assert emu._backend._lib is fake
    assert emu.qemu_native_library_identity() == expected
    assert fake.hedgehog_backend_configure_deterministic_clock.calls == [(7, 3, 2)]
    assert json.loads(fake.hedgehog_backend_new_cpus.calls[0][0])[0]['cpu_type'] == 'synthetic-cpu'
    emu.close()
    with pytest.raises(HedgehogError, match='only be initialized once per process'):
        NativeBackend.create('synthetic-cpu', native_selection=selection)
    assert attempts == [str(path)]


def test_native_backend_operations_fail_after_close() -> None:
    fake_lib = _make_fake_native_library()
    backend = NativeBackend(fake_lib, 0x1234)

    backend.close()

    with pytest.raises(HedgehogError, match='has been closed'):
        backend.set_pc(0x1000)


def test_clear_exclusive_reservation_sdk_forwarding_and_rejection() -> None:
    backend = FakeBackend()
    emulator = Hedgehog(HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM, backend=backend)
    assert emulator.qemu_clear_exclusive_reservation() is None
    assert backend.events == [('clear_exclusive_reservation',)]
    backend.clear_exclusive_reservation = lambda: False
    with pytest.raises(HedgehogError, match='exclusive reservation clear rejected'):
        emulator.qemu_clear_exclusive_reservation()
    assert backend.reset_stop_calls == 0
    assert backend.cpu_reset_requests == 0
    emulator.close()


def test_clear_exclusive_reservation_native_signature_errors_and_close() -> None:
    library = _make_fake_native_library()
    function = _FakeNativeFunction(True)
    library.hedgehog_backend_clear_exclusive_reservation = function
    _configure_library_api(library)
    assert function.argtypes == [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
    assert function.restype is ctypes.c_bool
    backend = NativeBackend(library, 0x1234)
    assert backend.clear_exclusive_reservation()
    assert len(function.calls) == 1 and function.calls[0][0] == backend._handle
    function.return_value = False
    with pytest.raises(HedgehogError, match='native state operation rejected'):
        backend.clear_exclusive_reservation()
    backend.close()
    count = len(function.calls)
    with pytest.raises(HedgehogError, match='has been closed'):
        backend.clear_exclusive_reservation()
    assert len(function.calls) == count
    assert not library.hedgehog_backend_reset.calls
    assert not library.hedgehog_backend_reset_stop.calls


def test_clear_exclusive_reservation_missing_symbol_never_resets() -> None:
    library = _make_fake_native_library()
    _configure_library_api(library)
    backend = NativeBackend(library, 0x1234)
    with pytest.raises(RuntimeError, match='does not support'):
        backend.clear_exclusive_reservation()
    assert not library.hedgehog_backend_reset.calls
    assert not library.hedgehog_backend_reset_stop.calls
    backend.close()


def _observer_packet():
    request={'sequence':1,'phase':'request','instruction':'hvc','pc':0x100,
             'return_pc':0x104,'source_el':1,'target_el':2,'return_el':None,
             'immediate':0,'registers':list(range(8)),'routed':True}
    return {'version':1,'cpus':[{'cpu_index':0,'observer_enabled':True,
            'observer_sequence':2,'dropped_events':0,'dropped_pending':0,'pending':[request]}]}


@pytest.mark.parametrize('case',range(15))
def test_observer_schema_rejects_contradictions_before_native(case):
    value=_observer_packet();core=value['cpus'][0];request=core['pending'][0]
    if case==0:value['unknown']=0
    elif case==1:value['version']=True
    elif case==2:value['cpus']=tuple(value['cpus'])
    elif case==3:core['cpu_index']=False
    elif case==4:core['observer_enabled']=1
    elif case==5:core['observer_sequence']=(1<<64)-1
    elif case==6:core['dropped_pending']=3
    elif case==7:core['dropped_events']=5
    elif case==8:request['registers'][0]=True
    elif case==9:request['instruction']=[]
    elif case==10:request['return_el']=0
    elif case==11:request['target_el']=None
    elif case==12:request['sequence']=0
    elif case==13:request['return_pc']=0x108
    elif case==14:core['pending']=[request]*4097
    with pytest.raises(HedgehogError):_observer_state_argument(value,1)


def test_observer_request_order_and_abi_argument_copy():
    from qemu.hedgehog.backend import _SystemCallRequestStatus

    value=_observer_packet();core=value['cpus'][0]
    second=copy.deepcopy(core['pending'][0]);core['pending'].append(second)
    with pytest.raises(HedgehogError):_observer_state_argument(value,1)
    second['sequence']=2
    header,cores,pending=_observer_state_argument(value,1)
    assert ctypes.sizeof(header)==24
    assert ctypes.sizeof(cores[0])==48
    assert ctypes.sizeof(pending[0])==120
    assert ctypes.sizeof(_SystemCallRequestStatus)==176
    value['cpus'][0]['pending'][0]['registers'][0]=99
    assert pending[0].request.x[0]==0
    assert header.pending_count==2 and cores[0].pending_count==2
    core['pending'].reverse()
    with pytest.raises(HedgehogError):_observer_state_argument(value,1)


def test_observer_facade_preserves_native_backend_ownership():
    class ObserverBackend(FakeBackend):
        def system_call_observer_state(self):return _observer_packet()
        def validate_system_call_observer_state(self,value):self.events.append(('validate',value))
        def restore_system_call_observer_state(self,value):self.events.append(('restore',value))
        def system_call_request_status(self,sequence):return MappingProxyType({'sequence':sequence,'present':False})
    backend=ObserverBackend();h=Hedgehog(HEDGEHOG_ARCH_ARM64,0,backend=backend)
    state=h.qemu_system_call_observer_state()
    h.qemu_validate_system_call_observer_state(state);h.qemu_restore_system_call_observer_state(state)
    assert backend.events[-2:]==[('validate',state),('restore',state)]
    status=h.qemu_system_call_request_status(9)
    assert status['sequence']==9 and status['present'] is False
    with pytest.raises(TypeError):status['present']=True
    h.close()


def test_memory_view_public_forwarding_and_validation():
    from qemu.hedgehog.backend import _cpu_configuration_argument
    backend = FakeBackend()
    emulator = Hedgehog(HEDGEHOG_ARCH_ARM64, 0, backend=backend)
    source = Hedgehog(HEDGEHOG_ARCH_ARM64, 0, backend=FakeBackend())
    translate = lambda address, access: (0x10000, 0x1000, 3)
    observer = lambda event: None
    emulator.mem_map_alias(0x1000, 0x1000, source_cpu=source, source_address=0)
    emulator.mem_map_iommu(0x2000, 0x1000, target_cpu=source,
                           identity='synthetic-controller', translate=translate)
    emulator.qemu_set_coherent_ram()
    emulator.qemu_invalidate_memory_view()
    emulator.qemu_notify_ram_write(0x1000, 4)
    emulator.qemu_connect_ram_access_observer(observer)
    assert emulator.qemu_memory_topology() == bytes(32)
    assert ('ram-alias', 0x1000, 0x1000, source._backend, 0) in backend.events
    assert ('iommu', 'synthetic-controller', 0x2000, 0x1000, source._backend, translate) in backend.events
    assert ('coherent-ram', True) in backend.events
    assert ('ram-write', 0x1000, 4) in backend.events
    before = tuple(backend.events)
    for action in (lambda: emulator.qemu_set_coherent_ram(1),
                   lambda: emulator.qemu_notify_ram_write(-1,4),
                   lambda: emulator.mem_map_alias(0,0,source_cpu=source,source_address=0),
                   lambda: emulator.mem_map_iommu(1,0x1000,target_cpu=source,
                           identity='synthetic',translate=translate)):
        with pytest.raises(HedgehogError):
            action()
    assert tuple(backend.events) == before
    configs = _cpu_configuration_argument(
        [{'cpu_type': 'peer', 'address_space': 'private'}], 'primary')
    assert configs[0]['cpu_type'] == 'peer'
    assert configs[0]['address_space'] == 'private'
    with pytest.raises(HedgehogError):
        _cpu_configuration_argument([{'address_space': 'invalid'}], 'primary')
    emulator.close()
    source.close()
