"""
Hedgehog-style Python API on top of QEMU's in-tree backend API.
"""

# Copyright (C) 2026 Red Hat Inc.
#
# This work is licensed under the terms of the GNU GPL, version 2.  See
# the COPYING file in the top-level directory.

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterable, Mapping, Optional, Set, Tuple, Union

from ._hooks import (
    ExecHookIndex, _address_in_range, _exec_hook_ranges,
)
from .backend import (
    BackendProtocol, InvalidMemoryDiagnostic, NativeBackend, NativeLibrarySelection,
)
from .constants import (
    QEMU_MEMTX_ACCESS_ERROR,
    QEMU_MEMTX_DECODE_ERROR,
    QEMU_MEMTX_OK,
    QEMU_HEDGEHOG_MEM_ACCESS_FETCH,
    QEMU_HEDGEHOG_MEM_ACCESS_READ,
    QEMU_HEDGEHOG_MEM_ACCESS_WRITE,
    QEMU_HEDGEHOG_RUN_BUDGET_EXHAUSTED,
    QEMU_HEDGEHOG_RUN_EXCEPTION,
    QEMU_HEDGEHOG_RUN_INVALID_MEMORY,
    HEDGEHOG_ARCH_ARM,
    HEDGEHOG_ARCH_ARM64,
    HEDGEHOG_ARCH_X86,
    HEDGEHOG_ERR_ARCH,
    HEDGEHOG_ERR_ARG,
    HEDGEHOG_ERR_EXCEPTION,
    HEDGEHOG_ERR_FETCH_PROT,
    HEDGEHOG_ERR_FETCH_UNMAPPED,
    HEDGEHOG_ERR_HOOK,
    HEDGEHOG_ERR_MAP,
    HEDGEHOG_ERR_READ_PROT,
    HEDGEHOG_ERR_READ_UNMAPPED,
    HEDGEHOG_ERR_RESOURCE,
    HEDGEHOG_ERR_WRITE_PROT,
    HEDGEHOG_ERR_WRITE_UNMAPPED,
    HEDGEHOG_HOOK_BLOCK,
    HEDGEHOG_HOOK_CODE,
    HEDGEHOG_HOOK_INSN_INVALID,
    HEDGEHOG_HOOK_MEM_FETCH_UNMAPPED,
    HEDGEHOG_HOOK_MEM_INVALID,
    HEDGEHOG_HOOK_MEM_READ,
    HEDGEHOG_HOOK_MEM_READ_UNMAPPED,
    HEDGEHOG_HOOK_MEM_WRITE,
    HEDGEHOG_HOOK_MEM_WRITE_UNMAPPED,
    HEDGEHOG_MODE_16,
    HEDGEHOG_MODE_32,
    HEDGEHOG_MODE_64,
    HEDGEHOG_PROT_ALL,
)
from .errors import HedgehogError

HookCallback = Callable[..., Any]

_MEM_INVALID_MASK = (
    HEDGEHOG_HOOK_MEM_INVALID |
    HEDGEHOG_HOOK_MEM_READ_UNMAPPED |
    HEDGEHOG_HOOK_MEM_WRITE_UNMAPPED |
    HEDGEHOG_HOOK_MEM_FETCH_UNMAPPED
)

_EXEC_HOOK_MASK = (
    HEDGEHOG_HOOK_BLOCK |
    HEDGEHOG_HOOK_CODE
)

_INVALID_INSN_PASS = 0
_INVALID_INSN_CONTINUE = 1
_INVALID_INSN_STOP = 2

_MEM_RW_MASK = (
    HEDGEHOG_HOOK_MEM_READ |
    HEDGEHOG_HOOK_MEM_WRITE
)

_SUPPORTED_HOOK_MASK = (
    _EXEC_HOOK_MASK |
    HEDGEHOG_HOOK_INSN_INVALID |
    _MEM_RW_MASK |
    _MEM_INVALID_MASK
)

_UNBOUNDED_EXEC_HOOK_RUN_CHUNK = 0x1000

_COVERAGE_MODE_BLOCK = 'block'
_COVERAGE_MODE_INSN = 'insn'
_COVERAGE_MODE_DIGEST = 'digest'
_COVERAGE_MODE_EDGE_DIGEST = 'edge_digest'

_COVERAGE_MODES = {
    _COVERAGE_MODE_BLOCK,
    _COVERAGE_MODE_INSN,
    _COVERAGE_MODE_DIGEST,
    _COVERAGE_MODE_EDGE_DIGEST,
}

_DEFAULT_CPU_TYPES = {
    (HEDGEHOG_ARCH_X86, HEDGEHOG_MODE_16): 'qemu64-x86_64-cpu',
    (HEDGEHOG_ARCH_X86, HEDGEHOG_MODE_32): 'qemu64-x86_64-cpu',
    (HEDGEHOG_ARCH_X86, HEDGEHOG_MODE_64): 'qemu64-x86_64-cpu',
    (HEDGEHOG_ARCH_X86, 0): 'qemu64-x86_64-cpu',
}


@dataclass
class _HookRegistration:
    handle: int
    hook_type: int
    callback: HookCallback
    user_data: object
    begin: int
    end: int


@dataclass
class _MappedRegion:
    base: int
    size: int
    perms: int
    kind: str


@dataclass(frozen=True)
class InvalidInstruction:
    """An instruction QEMU could not decode for the selected CPU model."""

    pc: int
    data: bytes
    size: int
    syndrome: int
    exception_index: int


class Hedgehog:
    """
    Hedgehog-compatible emulator object.

    The constructor mirrors Hedgehog's ``Hedgehog(arch, mode)`` and accepts
    optional keyword-only extensions:
    - ``cpu_type`` to override QEMU CPU type selection;
    - ``machine_type`` to choose the QEMU machine type used by the backend;
    - ``cpu_properties`` to set pre-realize CPU properties in machine mode;
    - ``native_selection`` to reuse a validated native library;
    - ``backend`` to inject a custom backend implementation.
    """

    def __init__(
        self,
        arch: int,
        mode: int,
        *,
        cpu_type: Optional[str] = None,
        machine_type: Optional[str] = None,
        chardevs: Optional[Dict[str, str]] = None,
        property_bindings: Optional[Dict[str, Dict[str, str]]] = None,
        serial_backends: Optional[Dict[int, str]] = None,
        cpu_properties: Optional[Dict[str, str]] = None,
        backend: Optional[BackendProtocol] = None,
        library_path: Optional[str] = None,
        coverage: Union[bool, str, Iterable[str]] = False,
        deterministic_clock: Optional[Mapping[str, int]] = None,
        cpu_configs: Optional[Iterable[Mapping[str, object]]] = None,
        native_selection: Optional[NativeLibrarySelection] = None,
    ):
        self.arch = int(arch)
        self.mode = int(mode)
        injected_backend = backend is not None
        if injected_backend and native_selection is not None:
            raise HedgehogError(HEDGEHOG_ERR_ARG, 'native_selection excludes backend')

        if backend is None:
            selected_cpu = cpu_type or _default_cpu_type(self.arch, self.mode)
            if selected_cpu is None:
                raise HedgehogError(
                    HEDGEHOG_ERR_ARCH,
                    'unsupported arch/mode; provide cpu_type explicitly',
                )

            merged_bindings = {
                object_path: dict(bindings)
                for object_path, bindings in (property_bindings or {}).items()
            }

            if cpu_properties:
                cpu_path = '/machine/unattached/cpu'
                if cpu_path not in merged_bindings:
                    merged_bindings[cpu_path] = {}
                merged_bindings[cpu_path].update(cpu_properties)

            creation_options = dict(
                machine_type=machine_type, library_path=library_path,
                chardevs=chardevs,
                property_bindings=merged_bindings if merged_bindings else None,
                serial_backends=serial_backends,
                deterministic_clock=deterministic_clock,
            )
            if cpu_configs is not None:
                creation_options['cpu_configs'] = cpu_configs
            if native_selection is not None:
                creation_options['native_selection'] = native_selection
            backend = NativeBackend.create(selected_cpu, **creation_options)

        self._backend = backend

        if injected_backend:
            if deterministic_clock is not None or cpu_configs is not None:
                raise HedgehogError(HEDGEHOG_ERR_ARG, 'configure deterministic clock when creating the native backend')
            for chardev_id, uri in (chardevs or {}).items():
                if not self._backend.add_chardev(chardev_id, uri):
                    raise HedgehogError(
                        HEDGEHOG_ERR_RESOURCE,
                        f'failed to create chardev {chardev_id}',
                    )
            for object_path, bindings in (property_bindings or {}).items():
                for property_name, value in bindings.items():
                    if not self._backend.bind_property(object_path, property_name, value):
                        raise HedgehogError(
                            HEDGEHOG_ERR_RESOURCE,
                            f'failed to bind {object_path}:{property_name}={value}',
                        )
            for index, chardev_id in sorted((serial_backends or {}).items()):
                if not self._backend.attach_serial_chardev(index, chardev_id):
                    raise HedgehogError(
                        HEDGEHOG_ERR_RESOURCE,
                        f'failed to attach chardev {chardev_id} to serial{index}',
                    )

        self._hooks: Dict[int, _HookRegistration] = {}
        self._next_hook_handle = 1
        self._pending_exception: Optional[BaseException] = None
        self._last_invalid_access: Optional[int] = None
        self._regions: Dict[Tuple[int, int, str], _MappedRegion] = {}
        self._closed = False
        self._cpu_parent: Optional[Hedgehog] = None
        self._cpu_handles: Tuple[Hedgehog, ...] = (self,)

        self._coverage_modes = _normalize_coverage_modes(coverage)
        self._coverage_block_pcs: Set[int] = set()
        self._coverage_insn_pcs: Set[int] = set()
        self._coverage_edges: Set[Tuple[int, int]] = set()
        self._coverage_prev_block_pc: Optional[int] = None
        self._coverage_prev_insn_pc: Optional[int] = None

        self._sync_backend_hooks()

        if (isinstance(backend, NativeBackend) and backend._group_owner is None
                and backend.cpu_count() > 1):
            handles = [self]
            for index in range(1, backend.cpu_count()):
                child = type(self)(self.arch, self.mode, backend=backend.cpu(index),
                                   coverage=coverage)
                child._cpu_parent = self
                if not child._backend.private_address_space():
                    child._regions = self._regions
                handles.append(child)
            self._cpu_handles = tuple(handles)
            for child in handles[1:]:
                child._cpu_handles = self._cpu_handles

    @property
    def cpus(self) -> Tuple['Hedgehog', ...]:
        """Borrowed per-CPU views sharing one native RAM/clock owner."""
        return self._cpu_handles

    @property
    def cpu_count(self) -> int:
        return len(self._cpu_handles)

    @property
    def cpu_index(self) -> int:
        return getattr(self._backend, '_cpu_index', 0)

    def close(self) -> None:
        """Close the backend and release resources."""
        if self._closed:
            return

        if self._cpu_parent is not None:
            self._backend.close()
            self._closed = True
            return
        # Tear down every view's aliases before canonical RAM. Keep all
        # borrowed wrappers and callback bridges alive until the RCU drain.
        views = []
        seen = set()
        for view in self._cpu_handles:
            if id(view._regions) not in seen:
                seen.add(id(view._regions))
                views.append(view)
        for view in views:
            for key, region in tuple(view._regions.items()):
                if region.kind == 'alias':
                    if not view._backend.unmap(region.base, region.size):
                        raise HedgehogError(HEDGEHOG_ERR_MAP, 'unable to unmap RAM alias on close')
                    del view._regions[key]
        for view in views:
            regions = tuple(view._regions.values())
            if regions:
                unmap_base = min(region.base for region in regions)
                unmap_end = max(region.base + region.size for region in regions)
                if not view._backend.unmap(unmap_base, unmap_end - unmap_base):
                    raise HedgehogError(HEDGEHOG_ERR_MAP, 'unable to unmap memory on close')
                view._regions.clear()
        for child in self._cpu_handles[1:]:
            child.close()
        self._backend.close()
        self._closed = True

    def __enter__(self) -> 'Hedgehog':
        return self

    def __exit__(
        self,
        exc_type: Optional[type],
        exc_val: Optional[BaseException],
        exc_tb: Optional[object],
    ) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass

    def mem_map(self, address: int, size: int, perms: int = HEDGEHOG_PROT_ALL) -> None:
        """
        Map RAM into the guest address space.

        The in-tree C backend currently provides RAM mapping only; ``perms`` is
        validated for compatibility but not yet enforced per-page.
        """
        if address < 0 or size <= 0:
            raise HedgehogError(HEDGEHOG_ERR_ARG, 'address and size must be positive')
        if perms & ~HEDGEHOG_PROT_ALL:
            raise HedgehogError(HEDGEHOG_ERR_ARG, 'invalid memory protection flags')

        name = f'uc-ram-{address:x}'
        if not self._backend.map_ram(name, address, size):
            raise HedgehogError(HEDGEHOG_ERR_MAP, 'unable to map RAM region')

        self._regions[(int(address), int(size), 'ram')] = _MappedRegion(
            base=int(address),
            size=int(size),
            perms=int(perms),
            kind='ram',
        )

    def mem_map_ptr(
        self,
        address: int,
        size: int,
        perms: int,
        ptr: int,
    ) -> None:
        """Map caller-owned host memory directly into the guest RAM address space.

        The caller must keep the complete ``size`` byte host allocation alive
        until this mapping is unmapped or the Hedgehog instance is closed.
        """
        if address < 0 or size <= 0 or ptr <= 0:
            raise HedgehogError(
                HEDGEHOG_ERR_ARG,
                'address, size, and host pointer must be positive',
            )
        if perms & ~HEDGEHOG_PROT_ALL:
            raise HedgehogError(HEDGEHOG_ERR_ARG, 'invalid memory protection flags')

        name = f'uc-ram-ptr-{address:x}'
        if not self._backend.map_ram_ptr(name, address, size, ptr):
            raise HedgehogError(HEDGEHOG_ERR_MAP, 'unable to map host-backed RAM region')

        self._regions[(int(address), int(size), 'ram')] = _MappedRegion(
            base=int(address),
            size=int(size),
            perms=int(perms),
            kind='ram',
        )

    def mem_map_alias(self, address: int, size: int, *,
                      source_cpu: 'Hedgehog', source_address: int) -> None:
        """Alias one native RAM span from a CPU in the same standalone group."""
        if (type(address) is not int or type(size) is not int or
                type(source_address) is not int or address < 0 or size <= 0 or
                source_address < 0 or address + size > 1 << 64 or
                source_address + size > 1 << 64 or not isinstance(source_cpu, Hedgehog)):
            raise HedgehogError(HEDGEHOG_ERR_ARG, 'invalid RAM alias span or source CPU')
        if not self._backend.map_ram_alias(f'uc-alias-{address:x}', address, size,
                                           source_cpu._backend, source_address):
            raise HedgehogError(HEDGEHOG_ERR_MAP, 'unable to map native RAM alias')
        self._regions[(address, size, 'alias')] = _MappedRegion(
            address, size, HEDGEHOG_PROT_ALL, 'alias')

    def mem_map_iommu(self, address: int, size: int, *, target_cpu: 'Hedgehog',
                      identity: str, translate: Callable[[int, int], Any]) -> None:
        """Bind physical bus translation to a native target view at setup.

        ``translate(physical_address, access)`` returns a tuple of canonical
        physical page base, page size and permissions (read=1, write=2), or
        ``None`` to deny. Changed controller state requires view invalidation.
        """
        if (type(address) is not int or type(size) is not int or address < 0 or
                size <= 0 or (address | size) & 4095 or address + size > 1 << 64 or
                not isinstance(target_cpu, Hedgehog) or not callable(translate) or
                not isinstance(identity, str) or not identity or '\0' in identity):
            raise HedgehogError(HEDGEHOG_ERR_ARG, 'invalid IOMMU aperture, identity or callback')
        if not self._backend.map_iommu(identity, address, size, target_cpu._backend, translate):
            raise HedgehogError(HEDGEHOG_ERR_MAP, 'unable to map native IOMMU aperture')
        self._regions[(address, size, 'iommu')] = _MappedRegion(
            address, size, HEDGEHOG_PROT_ALL, 'iommu')

    def qemu_invalidate_memory_view(self) -> None:
        """Invalidate setup-bound IOMMU translations at a stopped/owner boundary."""
        if not self._backend.invalidate_memory_view():
            raise HedgehogError(HEDGEHOG_ERR_RESOURCE, 'memory view invalidation rejected')

    def qemu_set_coherent_ram(self, enabled: bool = True) -> None:
        """Select native address-qualified exclusive invalidation before execution."""
        if type(enabled) is not bool:
            raise HedgehogError(HEDGEHOG_ERR_ARG, 'enabled must be bool')
        if not self._backend.set_coherent_ram(enabled):
            raise HedgehogError(HEDGEHOG_ERR_RESOURCE, 'coherent RAM selection rejected')

    def qemu_notify_ram_write(self, address: int, size: int) -> None:
        """Notify a completed direct host-buffer write, including a same-value write.

        The caller must hold the group's serialized admission across both the
        buffer mutation and this notification. mem_write() already notifies.
        """
        if (type(address) is not int or type(size) is not int or address < 0 or
                size <= 0 or address + size > 1 << 64):
            raise HedgehogError(HEDGEHOG_ERR_ARG, 'invalid RAM write notification span')
        if not self._backend.notify_ram_write(address, size):
            raise HedgehogError(HEDGEHOG_ERR_RESOURCE, 'RAM write notification rejected')

    def qemu_memory_topology(self) -> bytes:
        """Return the exact physical-view/topology digest for snapshot binding."""
        return self._backend.memory_topology()

    def qemu_ram_access_observer_errors(self) -> Tuple[str, ...]:
        """Return diagnostic observer failures without changing guest execution."""
        return self._backend.ram_access_observer_errors()

    def qemu_connect_ram_access_observer(self, observer: Callable[[Mapping[str, int]], None]) -> None:
        """Observe successful native RAM accesses after completion; setup only."""
        if not callable(observer):
            raise HedgehogError(HEDGEHOG_ERR_ARG, 'observer must be callable')
        if not self._backend.set_ram_access_observer(observer):
            raise HedgehogError(HEDGEHOG_ERR_RESOURCE, 'RAM observer binding rejected')

    def mem_map_mmio(
        self,
        address: int,
        size: int,
        read_callback: Callable[[int, int], int],
        write_callback: Callable[[int, int, int], None],
    ) -> None:
        """
        Map an MMIO callback range.
        """
        if address < 0 or size <= 0:
            raise HedgehogError(HEDGEHOG_ERR_ARG, 'address and size must be positive')
        if not callable(read_callback) or not callable(write_callback):
            raise HedgehogError(HEDGEHOG_ERR_ARG, 'read_callback/write_callback must be callable')

        name = f'uc-mmio-{address:x}'
        if not self._backend.map_mmio(
            name,
            address,
            size,
            read_callback,
            write_callback,
        ):
            raise HedgehogError(HEDGEHOG_ERR_MAP, 'unable to map MMIO region')

        self._regions[(int(address), int(size), 'mmio')] = _MappedRegion(
            base=int(address),
            size=int(size),
            perms=HEDGEHOG_PROT_ALL,
            kind='mmio',
        )

    def mem_read(self, address: int, size: int) -> bytes:
        """Read bytes from guest memory."""
        if address < 0 or size < 0:
            raise HedgehogError(HEDGEHOG_ERR_ARG, 'address and size must be non-negative')

        result, data = self._backend.mem_read(address, size)
        if result != QEMU_MEMTX_OK:
            raise _memtx_error(result, is_write=False, is_fetch=False)

        self._dispatch_mem_event(
            HEDGEHOG_HOOK_MEM_READ,
            int(address),
            int(size),
            _mem_hook_value(data),
        )
        return data

    def mem_write(self, address: int, data: bytes) -> None:
        """Write bytes to guest memory."""
        if address < 0:
            raise HedgehogError(HEDGEHOG_ERR_ARG, 'address must be non-negative')

        payload = bytes(data)
        result = self._backend.mem_write(address, payload)
        if result != QEMU_MEMTX_OK:
            raise _memtx_error(result, is_write=True, is_fetch=False)

        self._dispatch_mem_event(
            HEDGEHOG_HOOK_MEM_WRITE,
            int(address),
            len(payload),
            _mem_hook_value(payload),
        )

    def mem_unmap(self, address: int, size: int) -> None:
        """Unmap previously mapped guest memory ranges."""
        if address < 0 or size <= 0:
            raise HedgehogError(HEDGEHOG_ERR_ARG, 'address must be >= 0 and size must be > 0')

        if not self._backend.unmap(int(address), int(size)):
            raise HedgehogError(HEDGEHOG_ERR_MAP, 'unable to unmap memory range')

        self._remove_regions(int(address), int(size))

    def mem_regions(self) -> Tuple[Tuple[int, int, int], ...]:
        """
        Return mapped regions in Unicorn-style tuples.

        Each entry is ``(begin, end_inclusive, perms)``.
        """
        regions = []
        for region in self._regions.values():
            begin = int(region.base)
            end_inclusive = int(region.base + region.size - 1)
            regions.append((begin, end_inclusive, int(region.perms)))
        return tuple(sorted(regions, key=lambda entry: entry[0]))

    def reg_read(self, reg_id: int, size: int = 64) -> int:
        """
        Read a register and return an unsigned little-endian integer.
        """
        raw = self.reg_read_bytes(reg_id, size=size)
        return int.from_bytes(raw, byteorder='little', signed=False)

    def reg_read_bytes(self, reg_id: int, size: int = 64) -> bytes:
        """
        Read raw register bytes.
        """
        if reg_id < 0 or size <= 0:
            raise HedgehogError(HEDGEHOG_ERR_ARG, 'invalid register id or size')

        raw = self._backend.reg_read(reg_id, size)
        if raw is None:
            raise HedgehogError(HEDGEHOG_ERR_ARG, f'failed to read register {reg_id}')
        return raw

    def reg_write(self, reg_id: int, value: Union[int, bytes, bytearray, memoryview]) -> None:
        """
        Write a register using either an integer value or raw bytes.
        """
        if reg_id < 0:
            raise HedgehogError(HEDGEHOG_ERR_ARG, 'register id must be non-negative')

        if isinstance(value, int):
            if value < 0:
                raise HedgehogError(HEDGEHOG_ERR_ARG, 'integer register values must be >= 0')
            size_query = getattr(self._backend, 'reg_size', None)
            native_width = size_query(reg_id) if callable(size_query) else None
            nbytes = _integer_register_width(
                self.arch, reg_id, value, target_width=native_width)
            payload = value.to_bytes(nbytes, byteorder='little', signed=False)
        else:
            payload = bytes(value)
            if not payload:
                raise HedgehogError(HEDGEHOG_ERR_ARG, 'register byte payload cannot be empty')

        if not self._backend.reg_write(reg_id, payload):
            raise HedgehogError(HEDGEHOG_ERR_ARG, f'failed to write register {reg_id}')

    def hook_add(
        self,
        hook_type: int,
        callback: HookCallback,
        user_data: object = None,
        begin: int = 1,
        end: int = 0,
        arg1: int = 0,
    ) -> int:
        """
        Register a Hedgehog-style hook and return its handle.

        Supported hook families:
        - HEDGEHOG_HOOK_BLOCK
        - HEDGEHOG_HOOK_CODE
        - HEDGEHOG_HOOK_MEM_READ
        - HEDGEHOG_HOOK_MEM_WRITE
        - HEDGEHOG_HOOK_INSN_INVALID
        - HEDGEHOG_HOOK_MEM_INVALID and unmapped memory subsets
        """
        del arg1

        if not callable(callback):
            raise HedgehogError(HEDGEHOG_ERR_ARG, 'callback must be callable')

        htype = int(hook_type)
        if htype == 0:
            raise HedgehogError(HEDGEHOG_ERR_HOOK, 'hook type cannot be zero')

        unsupported = htype & ~_SUPPORTED_HOOK_MASK
        if unsupported:
            raise HedgehogError(HEDGEHOG_ERR_HOOK, f'unsupported hook mask 0x{unsupported:x}')

        handle = self._next_hook_handle
        self._next_hook_handle += 1

        self._hooks[handle] = _HookRegistration(
            handle=handle,
            hook_type=htype,
            callback=callback,
            user_data=user_data,
            begin=int(begin),
            end=int(end),
        )
        self._sync_backend_hooks()
        return handle

    def hook_del(self, handle: int) -> None:
        """
        Remove a previously registered hook.
        """
        if int(handle) not in self._hooks:
            raise HedgehogError(HEDGEHOG_ERR_ARG, f'unknown hook handle {handle}')

        del self._hooks[int(handle)]
        self._sync_backend_hooks()

    def hook_code(
        self,
        begin: int,
        end: int,
        callback: HookCallback,
        user_data: object = None,
    ) -> int:
        """
        Register an instruction hook over a guest address range.
        """
        return self.hook_add(
            HEDGEHOG_HOOK_CODE,
            callback,
            user_data=user_data,
            begin=int(begin),
            end=int(end),
        )

    def hook_block(
        self,
        begin: int,
        end: int,
        callback: HookCallback,
        user_data: object = None,
    ) -> int:
        """
        Register a basic-block hook over a guest address range.
        """
        return self.hook_add(
            HEDGEHOG_HOOK_BLOCK,
            callback,
            user_data=user_data,
            begin=int(begin),
            end=int(end),
        )

    def hook_invalid_instruction(
        self,
        callback: HookCallback,
        user_data: object = None,
        begin: int = 1,
        end: int = 0,
    ) -> int:
        """Register a callback for instructions rejected by the CPU model.

        The callback receives ``(emu, instruction, user_data)``. Returning
        ``True`` handles the instruction and advances by its decoded size.
        Returning an integer supplies an explicit next PC. Returning ``False``
        or ``None`` leaves the exception to QEMU's normal guest handling.
        """
        return self.hook_add(
            HEDGEHOG_HOOK_INSN_INVALID,
            callback,
            user_data=user_data,
            begin=int(begin),
            end=int(end),
        )

    def hook_mem_read(
        self,
        begin: int,
        end: int,
        callback: HookCallback,
        user_data: object = None,
    ) -> int:
        """
        Register a memory-read hook over a guest address range.

        The callback follows Hedgehog/Unicorn-style memory hook arguments:
        ``callback(emu, access, addr, size, value, user_data)``.
        """
        return self.hook_add(
            HEDGEHOG_HOOK_MEM_READ,
            callback,
            user_data=user_data,
            begin=int(begin),
            end=int(end),
        )

    def hook_mem_write(
        self,
        begin: int,
        end: int,
        callback: HookCallback,
        user_data: object = None,
    ) -> int:
        """
        Register a memory-write hook over a guest address range.

        The callback follows Hedgehog/Unicorn-style memory hook arguments:
        ``callback(emu, access, addr, size, value, user_data)``.
        """
        return self.hook_add(
            HEDGEHOG_HOOK_MEM_WRITE,
            callback,
            user_data=user_data,
            begin=int(begin),
            end=int(end),
        )

    def emu_start(
        self,
        begin: int,
        until: int,
        timeout: int = 0,
        count: int = 0,
    ) -> None:
        """
        Start emulation from begin to until (best-effort), optionally bounded.

        timeout is currently unsupported and must be zero.
        """
        if begin < 0 or until < 0 or timeout < 0 or count < 0:
            raise HedgehogError(HEDGEHOG_ERR_ARG, 'begin/until/timeout/count must be >= 0')
        if timeout != 0:
            raise HedgehogError(HEDGEHOG_ERR_RESOURCE, 'timeout-based execution is unsupported')

        power = self.qemu_cpu_power_state() if self.cpu_count > 1 else None
        if power is not None and not power['powered_on'] and not power['power_pending']:
            # A powered-off core does not accept a host-supplied run PC and
            # ordinary IRQs cannot turn it into a runnable CPU.
            return

        self._backend.reset_stop()
        self._pending_exception = None
        self._last_invalid_access = None
        if power is None or not power['power_pending']:
            self._backend.set_pc(begin)

        until_handle: Optional[int] = None
        if until != 0:
            until_handle = self.hook_add(
                HEDGEHOG_HOOK_CODE,
                lambda _uc, pc, _size, _user_data: bool(pc == until),
            )

        try:
            if count > 0:
                run_result, _cpu_exit = self._backend.run(int(count))
            elif (
                any(reg.hook_type & _EXEC_HOOK_MASK for reg in self._hooks.values()) or
                self._coverage_needs_tb() or
                self._coverage_needs_insn()
            ):
                run_result = QEMU_HEDGEHOG_RUN_BUDGET_EXHAUSTED
                while run_result == QEMU_HEDGEHOG_RUN_BUDGET_EXHAUSTED:
                    run_result, _cpu_exit = self._backend.run(
                        _UNBOUNDED_EXEC_HOOK_RUN_CHUNK,
                    )
            else:
                run_result, _cpu_exit = self._backend.run(0)
        finally:
            if until_handle is not None and until_handle in self._hooks:
                self.hook_del(until_handle)

        if self._pending_exception is not None:
            exc = self._pending_exception
            self._pending_exception = None
            raise HedgehogError(HEDGEHOG_ERR_EXCEPTION, 'hook callback raised an exception') from exc

        if run_result == QEMU_HEDGEHOG_RUN_INVALID_MEMORY:
            raise self._invalid_mem_error()
        if run_result == QEMU_HEDGEHOG_RUN_EXCEPTION:
            raise HedgehogError(HEDGEHOG_ERR_EXCEPTION)

    def emu_stop(self) -> None:
        """
        Request emulation stop.
        """
        self._backend.stop()

    def qemu_set_pc(self, address: int) -> None:
        """QEMU-specific helper to set the guest PC."""
        self._backend.set_pc(address)

    def qemu_get_pc(self) -> int:
        """QEMU-specific helper to get the guest PC."""
        return self._backend.get_pc()

    def qemu_run(self, max_instructions: int = 0) -> Tuple[int, int]:
        """
        Run using the backend-native API and return raw status tuple.
        """
        return self._backend.run(max_instructions)

    def qemu_run_interruptible(self, max_instructions: int = 0) -> Tuple[int, int]:
        """Run a finite instruction budget without masking architectural IRQs."""
        if not isinstance(max_instructions, int) or max_instructions < 0:
            raise HedgehogError(HEDGEHOG_ERR_ARG, 'instruction budget must be nonnegative')
        self._backend.reset_stop()
        return self._backend.run_interruptible(max_instructions)

    def qemu_current_cpu_index(self) -> Optional[int]:
        """Actual source of this group's guest callback; None outside a run."""
        return self._backend.current_cpu_index()

    def qemu_cpu_power_state(self) -> Dict[str, int]:
        """Observe this CPU's power, queued controls and accounted instructions."""
        return self._backend.cpu_power_state()

    def qemu_arm_cpu_identity(self) -> Dict[str, int]:
        """Read actual native affinity, MIDR, VMPIDR and current EL without MRS."""
        return self._backend.arm_cpu_identity()

    def qemu_validate_arm_cpu_identity(self, state: Mapping[str, int]) -> None:
        """Validate historical per-CPU identity without restoring guest state."""
        self._backend.validate_arm_cpu_identity(state)

    def qemu_restore_arm_virtual_identity(self, state: Mapping[str, int]) -> None:
        """Restore captured native VMPIDR/VPIDR only, with the group stopped."""
        self._backend.restore_arm_virtual_identity(state)

    def qemu_request_cpu_power(self, powered_on: bool, reset: bool = True) -> None:
        """Queue device-owned power/reset without supplying a continuation PC.

        Use reset=False for power-off. The next qemu_run on this handle commits
        the transition at a stopped boundary; it never runs inside the caller's
        other CPU's MMIO callback.
        """
        self._backend.request_cpu_power(powered_on, reset)

    def qemu_restore_cpu_control_state(self, state: Mapping[str, int]) -> None:
        """Restore queues/accounting after the captured architectural wait token."""
        self._backend.restore_cpu_control_state(state)

    def qemu_validate_cpu_control_state(self, state: Mapping[str, int]) -> None:
        """Validate a historical CPU control token without changing any state."""
        self._backend.validate_cpu_control_state(state)

    def qemu_connect_instruction_markers(
        self,
        addresses: Iterable[int],
        callback: Callable[[int], bool],
    ) -> None:
        """Observe fixed instruction PCs without enabling a global code hook.

        This standalone, setup-time facility leaves guest memory and control
        flow untouched. The callback runs at the exact instruction boundary
        on the direct-run caller, outside QEMU's BQL, and returns whether the
        run should stop.
        """
        if not callable(callback):
            raise HedgehogError(HEDGEHOG_ERR_ARG, 'instruction marker callback must be callable')
        markers = tuple(sorted({int(address) for address in addresses}))
        if not markers:
            raise HedgehogError(HEDGEHOG_ERR_ARG, 'at least one instruction marker is required')
        if any(address < 0 for address in markers):
            raise HedgehogError(HEDGEHOG_ERR_ARG, 'instruction marker address must be non-negative')
        if not self._backend.set_instruction_markers(markers, callback):
            raise HedgehogError(
                HEDGEHOG_ERR_RESOURCE,
                'native backend does not support setup-time instruction markers',
            )

    def qemu_set_instruction_marker_aarch64_gpr_filter(
        self,
        address: int,
        gpr_index: int,
        mask: int,
        expected: int,
    ) -> None:
        """Restrict an installed marker callback to an AArch64 GPR match.

        Mismatched guest states continue entirely in the native backend.  The
        observation does not alter guest registers, memory, or control flow.
        Each installed marker retains its own filter; calling this again for
        the same marker replaces only that marker's filter.
        """
        values = (int(address), int(gpr_index), int(mask), int(expected))
        if values[0] < 0 or not 0 <= values[1] < 31:
            raise HedgehogError(HEDGEHOG_ERR_ARG, 'invalid AArch64 marker filter register')
        if any(value < 0 or value > ((1 << 64) - 1) for value in (values[2], values[3])):
            raise HedgehogError(HEDGEHOG_ERR_ARG, 'AArch64 marker filter value is outside uint64')
        if not values[2] or values[3] & ~values[2]:
            raise HedgehogError(HEDGEHOG_ERR_ARG, 'invalid AArch64 marker filter mask')
        if not self._backend.set_instruction_marker_aarch64_gpr_filter(*values):
            raise HedgehogError(
                HEDGEHOG_ERR_RESOURCE,
                'native backend does not support this instruction-marker filter',
            )

    def qemu_connect_write_watchpoint(
        self,
        address: int,
        length: int,
        callback: Callable[[int], bool],
    ) -> None:
        """Observe writes to one fixed virtual range without remapping RAM.

        The callback runs outside QEMU's BQL at the post-access debug
        boundary and receives the architectural PC from that boundary. It
        returns ``True`` only to stop the run. Configure the observer before
        execution begins.
        """
        if not callable(callback):
            raise HedgehogError(HEDGEHOG_ERR_ARG, 'write watchpoint callback must be callable')
        if address < 0 or length <= 0:
            raise HedgehogError(HEDGEHOG_ERR_ARG, 'write watchpoint requires a non-empty range')
        if not self._backend.set_write_watchpoint(int(address), int(length), callback):
            raise HedgehogError(
                HEDGEHOG_ERR_RESOURCE,
                'native backend does not support setup-time write watchpoints',
            )

    def qemu_last_write_watchpoint_address(self) -> Optional[int]:
        """Return the address that triggered the latest configured write watchpoint."""
        return self._backend.get_last_write_watchpoint_address()

    def qemu_reset_stop(self) -> None:
        """Clear prior stop state before arming a new asynchronous run."""
        self._backend.reset_stop()

    def qemu_clear_exclusive_reservation(self) -> None:
        """Clear a standalone ARM reservation without running the CPU.

        Admit a stopped CPU or its synchronous owner I/O callback only. The
        caller must serialize external writes, snapshots and resumes. BQL
        contention rejects immediately unless this caller already owns BQL.
        Pending resets and queued work remain pending; admitted scheduler work
        rejects. Success invalidates now without certifying quiescence.
        """
        if not self._backend.clear_exclusive_reservation():
            raise HedgehogError(
                HEDGEHOG_ERR_RESOURCE, 'exclusive reservation clear rejected',
            )

    def qemu_set_hard_interrupt(self, asserted: bool) -> None:
        """Drive the CPU's level-triggered hard interrupt input."""
        if not self._backend.set_hard_interrupt(bool(asserted)):
            raise HedgehogError(
                HEDGEHOG_ERR_RESOURCE,
                "failed to update the CPU hard interrupt input",
            )

    def qemu_chardev_add(self, chardev_id: str, uri: str) -> None:
        """QEMU-specific helper to create a named chardev backend."""
        if not self._backend.add_chardev(chardev_id, uri):
            raise HedgehogError(
                HEDGEHOG_ERR_RESOURCE,
                f'failed to create chardev {chardev_id}',
            )

    def qemu_property_bind(self, object_path: str, property_name: str, value: str) -> None:
        """QEMU-specific helper to set a string-valued property on a QOM object."""
        if not self._backend.bind_property(object_path, property_name, value):
            raise HedgehogError(
                HEDGEHOG_ERR_RESOURCE,
                f'failed to bind {object_path}:{property_name}={value}',
            )

    def qemu_chardev_bind(self, object_path: str, property_name: str, chardev_id: str) -> None:
        """QEMU-specific helper to bind a named chardev to a device property."""
        self.qemu_property_bind(object_path, property_name, chardev_id)

    def qemu_chardev_attach_serial(self, index: int, chardev_id: str) -> None:
        """QEMU-specific helper to bind a chardev to a board serial slot."""
        if index < 0:
            raise HedgehogError(HEDGEHOG_ERR_ARG, 'serial index must be non-negative')
        if not self._backend.attach_serial_chardev(index, chardev_id):
            raise HedgehogError(
                HEDGEHOG_ERR_RESOURCE,
                f'failed to attach chardev {chardev_id} to serial{index}',
            )

    def qemu_chardev_get_endpoint(self, chardev_id: str) -> str:
        """QEMU-specific helper to return endpoint metadata for a chardev."""
        endpoint = self._backend.get_chardev_endpoint(chardev_id)
        if endpoint is None:
            raise HedgehogError(
                HEDGEHOG_ERR_RESOURCE,
                f'failed to query chardev {chardev_id}',
            )
        return endpoint

    def qemu_connect_cpu_output(self, index: int, callback: Callable[[int, bool], None]) -> None:
        """Connect an anonymous CPU output before native execution.

        Events are delivered in order on the direct-run caller, outside BQL.
        The callback receives (output index, asserted level).
        """
        if not self._backend.connect_cpu_output(int(index), callback):
            raise HedgehogError(HEDGEHOG_ERR_RESOURCE, 'failed to connect CPU output')

    def qemu_connect_system_call_observer(
        self, callback: Callable[[Any], None],
    ) -> None:
        """Observe native AArch64 SVC/HVC/SMC request and return events.

        The observer is setup-only. Its callback runs on the direct-run caller
        outside QEMU's BQL and receives a ``backend.SystemCallEvent`` snapshot.
        """
        if not self._backend.connect_system_call_observer(callback):
            raise HedgehogError(
                HEDGEHOG_ERR_RESOURCE,
                'failed to connect system-call observer',
            )

    def qemu_system_call_observer_state(self):
        """Capture all original pending calls for a strictly stopped group."""
        return self._backend.system_call_observer_state()

    def qemu_validate_system_call_observer_state(self, state) -> None:
        """Validate a historical observer packet without mutating native state."""
        self._backend.validate_system_call_observer_state(state)

    def qemu_restore_system_call_observer_state(self, state) -> None:
        """Atomically replace stopped correlation state without event replay."""
        self._backend.restore_system_call_observer_state(state)

    def qemu_system_call_request_status(self, sequence: int):
        """Read exact-ID liveness at a stopped or owned I/O/observer boundary."""
        return self._backend.system_call_request_status(sequence)

    def qemu_connect_cpu_wait_observer(self, callback: Callable[[Any], None]) -> None:
        """Observe accepted native CPU waits before execution blocks.

        The setup-only callback is observational and runs on the direct-run
        caller outside QEMU's BQL.
        """
        if not self._backend.connect_cpu_wait_observer(callback):
            raise HedgehogError(
                HEDGEHOG_ERR_RESOURCE,
                'failed to connect CPU-wait observer',
            )

    def qemu_connect_cpu_reset_observer(self, callback: Callable[[], None]) -> None:
        """Observe a queued reset after QEMU has completed its CPU reset.

        The setup-only callback is a post-reset notification on the direct-run
        caller outside QEMU's BQL. It neither receives nor modifies guest
        architectural state.
        """
        if not self._backend.connect_cpu_reset_observer(callback):
            raise HedgehogError(
                HEDGEHOG_ERR_RESOURCE,
                'failed to connect CPU-reset observer',
            )

    def qemu_request_cpu_reset(self) -> None:
        """Queue a normal standalone architectural CPU reset.

        The reset occurs at the direct-run event boundary; this method never
        supplies a guest PC, register, or memory value.
        """
        if not self._backend.request_cpu_reset():
            raise HedgehogError(
                HEDGEHOG_ERR_RESOURCE,
                'failed to request architectural CPU reset',
            )

    def qemu_connect_virtual_timer(self, callback: Callable[[], None]) -> None:
        """Connect one standalone device deadline callback before execution."""
        if not self._backend.connect_virtual_timer(callback):
            raise HedgehogError(HEDGEHOG_ERR_RESOURCE, 'virtual timer connection failed')

    def qemu_arm_virtual_timer(self, deadline_ns: Optional[int]) -> None:
        """Arm an absolute virtual nanosecond deadline; None cancels it."""
        if not self._backend.arm_virtual_timer(-1 if deadline_ns is None else int(deadline_ns)):
            raise HedgehogError(HEDGEHOG_ERR_RESOURCE, 'virtual timer is not connected')

    def qemu_virtual_clock_ns(self) -> int:
        """Observe native guest nanoseconds; standalone host pauses are frozen."""
        return self._backend.virtual_clock_ns()

    def qemu_native_library_identity(self) -> Dict[str, object]:
        """Return a defensive cached native name/size/hash from actual loading."""
        return dict(self._backend.native_library_identity())

    def qemu_deterministic_clock_state(self) -> Dict[str, int]:
        """Observe QEMU instruction-accounted functional time without a stride."""
        return self._backend.deterministic_clock_state()

    def qemu_validate_deterministic_clock(self, state: Mapping[str, int]) -> None:
        """Validate a stopped clock snapshot without mutation."""
        self._backend.validate_deterministic_clock(state)

    def qemu_restore_deterministic_clock(self, state: Mapping[str, int]) -> None:
        """Restore the stopped process-global clock before restoring CPU timers."""
        self._backend.restore_deterministic_clock(state)

    def qemu_advance_external_clock(self, instructions: int) -> None:
        """Account completed external functional instructions while native CPU stops."""
        self._backend.advance_external_clock(instructions)

    def qemu_advance_idle_clock(self, external_deadline_ns: int = -1) -> bool:
        """Caller certifies all engines wait; advance to earliest actual deadline."""
        return self._backend.advance_idle_clock(external_deadline_ns)

    def qemu_events_poll(self, block: bool = False) -> int:
        """QEMU-specific helper to pump host-backend event sources."""
        return self._backend.poll_events(block)

    def qemu_set_cpu_gpio(self, index: int, asserted: bool) -> None:
        """Drive one realized CPU's hardware input pin."""
        if not isinstance(index, int) or index < 0:
            raise HedgehogError(HEDGEHOG_ERR_ARG, 'invalid CPU GPIO index')
        drive = getattr(self._backend, 'set_cpu_gpio', None)
        if drive is None or not drive(index, bool(asserted)):
            raise HedgehogError(HEDGEHOG_ERR_RESOURCE, 'native CPU GPIO update rejected')

    def qemu_write_gicv3_mmio(self, region: int, offset: int, value: int, size: int) -> None:
        """Write the realized board GIC, even when guest MMIO shadows its alias."""
        if region not in (0, 1) or size not in (1, 2, 4, 8) or offset < 0 or not 0 <= value < 1 << (size * 8):
            raise HedgehogError(HEDGEHOG_ERR_ARG, 'invalid GICv3 MMIO access')
        write = getattr(self._backend, 'write_gicv3_mmio', None)
        if write is None or not write(region, offset, value, size):
            raise HedgehogError(HEDGEHOG_ERR_RESOURCE, 'native GICv3 MMIO write rejected')

    def qemu_set_gicv3_spi(self, intid: int, asserted: bool) -> None:
        """Drive an external INTID; PPIs address the selected primary CPU."""
        if not isinstance(intid, int) or not 16 <= intid < 1020:
            raise HedgehogError(HEDGEHOG_ERR_ARG, 'invalid GICv3 interrupt ID')
        drive = getattr(self._backend, 'set_gicv3_irq', None)
        if drive is None or not drive(intid, bool(asserted)):
            raise HedgehogError(HEDGEHOG_ERR_RESOURCE, 'native GICv3 interrupt update rejected')

    def qemu_set_aarch32_nsacr(self, value: int) -> None:
        """Supply architectural NSACR handoff state before guest execution.

        No access permission is enabled implicitly. Guest CPACR/FPEXC and
        instruction privilege checks retain their normal CPU semantics.
        """
        if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 0xFFFFFFFF:
            raise HedgehogError(HEDGEHOG_ERR_ARG, 'NSACR must be an unsigned 32-bit integer')
        self._backend.set_aarch32_nsacr(value)

    def qemu_aarch32_fp_access_state(self) -> Dict[str, int]:
        """Read actual NSACR/CPACR/FPEXC values without changing the CPU."""
        return self._backend.aarch32_fp_access_state()

    def qemu_set_arm_security_state(self, *, secure: bool) -> None:
        """Select reset-time AArch32 security state, before guest execution."""
        configure = getattr(self._backend, 'set_arm_security', None)
        if configure is None or not configure(bool(secure)):
            raise HedgehogError(HEDGEHOG_ERR_RESOURCE,
                                'native backend rejected AArch32 security configuration')

    def qemu_set_arm_vector(self, address: int, *, monitor: bool = False) -> None:
        """Configure AArch32 vector registers before any guest execution."""
        if not isinstance(address, int) or address < 0 or address > 0xFFFFFFFF or address & 31:
            raise HedgehogError(HEDGEHOG_ERR_ARG, 'AArch32 vector address must be aligned to 32 bytes')
        configure = getattr(self._backend, 'set_arm_vector', None)
        if configure is None or not configure(bool(monitor), address):
            raise HedgehogError(HEDGEHOG_ERR_RESOURCE,
                                'native backend rejected AArch32 vector configuration')

    def qemu_set_arm_mvbar(self, address: int) -> None:
        self.qemu_set_arm_vector(address, monitor=True)

    def qemu_set_arm_vbar(self, address: int) -> None:
        self.qemu_set_arm_vector(address)

    def qemu_set_aarch64_reset_state(
        self,
        *,
        current_el: int = 3,
        secure: bool = True,
    ) -> None:
        """Set standalone AArch64 reset/current state for firmware entry."""
        if not self._backend.set_aarch64_reset_state(int(current_el), bool(secure)):
            raise HedgehogError(
                HEDGEHOG_ERR_RESOURCE,
                (
                    f'failed to set AArch64 reset state '
                    f'EL{current_el} {"secure" if secure else "non-secure"}'
                ),
            )

    def qemu_add_aarch64_cp_reg(
        self,
        opc0: int,
        opc1: int,
        crn: int,
        crm: int,
        opc2: int,
        *,
        min_el: int = 1,
        readable: bool = True,
        writable: bool = True,
        reset_value: int = 0,
    ) -> None:
        """Add a stored standalone AArch64 system register before execution."""
        if not self._backend.add_aarch64_cp_reg(
            int(opc0), int(opc1), int(crn), int(crm), int(opc2),
            int(min_el), bool(readable), bool(writable), int(reset_value),
        ):
            raise HedgehogError(
                HEDGEHOG_ERR_RESOURCE,
                (
                    'failed to add AArch64 CPREG '
                    f'S{opc0}_{opc1}_C{crn}_C{crm}_{opc2}'
                ),
            )

    def qemu_set_aarch64_cp_reg_value(
        self,
        opc0: int,
        opc1: int,
        crn: int,
        crm: int,
        opc2: int,
        *,
        reset_value: int,
        value: Optional[int] = None,
    ) -> None:
        """Override an existing AArch64 CPREG's live and reset values."""
        live_value = int(reset_value if value is None else value)
        if not self._backend.set_aarch64_cp_reg_value(
            int(opc0), int(opc1), int(crn), int(crm), int(opc2),
            int(reset_value), live_value,
        ):
            raise HedgehogError(
                HEDGEHOG_ERR_RESOURCE,
                (
                    'failed to set AArch64 CPREG '
                    f'S{opc0}_{opc1}_C{crn}_C{crm}_{opc2}'
                ),
            )

    def qemu_aarch64_cp_reg_state(self) -> Dict[str, object]:
        """Read this CPU's Hedgehog-owned stored CPREG checkpoint token."""
        return dict(self._backend.aarch64_cp_reg_state())

    def qemu_validate_aarch64_cp_reg_state(self, state: Mapping[str, object]) -> None:
        """Purely validate encoding/reset configuration and packet ranges."""
        self._backend.validate_aarch64_cp_reg_state(state)

    def qemu_restore_aarch64_cp_reg_state(self, state: Mapping[str, object]) -> None:
        """Restore live stored values, without changing register definitions."""
        self._backend.restore_aarch64_cp_reg_state(state)

    def qemu_arm_diagnostics(self) -> Dict[str, object]:
        """Read ARM CPU diagnostic state from the native QEMU backend."""
        return dict(self._backend.arm_diagnostics())

    def qemu_aarch32_cpu_state(self) -> bytes:
        """Capture complete native AArch32 CPU state with the group stopped.

        The enclosing checkpoint must pin the actual loaded native library,
        source/configuration cohort and RAM identity. This opaque token does
        not replace the shared clock, RAM or host control-queue snapshots.
        """
        return self._backend.aarch32_cpu_state()

    def qemu_validate_aarch32_cpu_state(self, state: bytes) -> bool:
        """Preflight native state without changing the live CPU or its timers."""
        return self._backend.validate_aarch32_cpu_state(state)

    def qemu_aarch32_cpu_state_view(self, state: bytes) -> Dict[str, object]:
        """Read validated token GPR/IRQ/wait metadata without restoring it.

        This is a detached token observation, not live CPU state. Exact native
        library/SDK/configuration admission remains the enclosing owner's job.
        """
        return self._backend.aarch32_cpu_state_view(state)

    def qemu_aarch32_cpu_state_diagnostics(self, state: bytes) -> Dict[str, object]:
        """Read active/banked A32 registers and source-mapped CP15 fault state.

        This is a detached, fully native-validated token view; it never restores
        or runs a CPU. Active SP/LR/SPSR are separate from inactive-bank shadows.
        Every CP15 alias identifies its exact storage record/transform. Unknown
        mappings stay unavailable. The enclosing owner admits source/native/RAM
        identity and stopped-cohort access, as for the opaque checkpoint itself.
        """
        return self._backend.aarch32_cpu_state_diagnostics(state)

    def qemu_aarch32_instruction_view(self) -> Dict[str, object]:
        """Read only this stopped CPU's current ARM/Thumb instruction.

        Native execute translation and all page-table/final byte accesses must
        resolve to RAM. No device read, guest exception, TLB fill, access-flag
        update, clock advance or reservation change is performed.
        """
        return self._backend.aarch32_instruction_view()

    def qemu_aarch32_ram_word_view(self, address: int) -> Dict[str, object]:
        """Inspect one aligned virtual word with native data-read permissions.

        The group must be stopped; RAM-only translation and state conservation
        follow the same contract as the current instruction view.
        """
        return self._backend.aarch32_ram_word_view(address)

    def qemu_restore_aarch32_cpu_state(self, state: bytes) -> bool:
        """Restore admitted native state after restoring its shared clock."""
        return self._backend.restore_aarch32_cpu_state(state)

    def qemu_reset_cpu(self) -> None:
        """Reset this CPU with its group stopped, retaining RAM and clock."""
        self._backend.reset_cpu()

    def qemu_set_dirty_ram_tracking(self, enabled: bool = True) -> None:
        """Configure optional standalone RAM write logging before execution."""
        if not self._backend.set_dirty_ram_tracking(bool(enabled)):
            raise HedgehogError(
                HEDGEHOG_ERR_RESOURCE,
                'failed to configure native dirty-RAM tracking',
            )

    def qemu_collect_dirty_ram_pages(
        self, *, nonzero_only: bool = False, clear: bool = True,
    ) -> Tuple[int, ...]:
        """Collect stopped native RAM writes, optionally filtering zero pages."""
        return tuple(self._backend.collect_dirty_ram_pages(
            nonzero_only=nonzero_only, clear=clear,
        ))

    def qemu_restore_arm_generic_timers(
        self,
        *,
        virtual_clock_ns: int,
        cvals: Iterable[int],
        controls: Iterable[int],
    ) -> None:
        """Restore a stopped AArch64 CPU's captured generic-timer state."""
        if not self._backend.restore_arm_generic_timers(
            int(virtual_clock_ns), cvals, controls,
        ):
            raise HedgehogError(
                HEDGEHOG_ERR_RESOURCE,
                'failed to restore AArch64 generic-timer state',
            )

    def qemu_arm_wait_state(self) -> Dict[str, int]:
        """Capture real stopped ARM wait/event/power and pending deadline state."""
        return self._backend.arm_wait_state()

    def qemu_validate_arm_wait_state(self, state: Mapping[str, int]) -> None:
        """Validate a historical wait packet without changing guest state."""
        if not self._backend.validate_arm_wait_state(state):
            raise HedgehogError(HEDGEHOG_ERR_RESOURCE, 'ARM wait-state validation rejected')

    def qemu_restore_arm_wait_configuration(self, state: Mapping[str, int]) -> None:
        """Restore timer/event controls before restoring native generic timers."""
        if not self._backend.restore_arm_wait_configuration(state):
            raise HedgehogError(HEDGEHOG_ERR_RESOURCE, 'ARM wait-configuration restore rejected')

    def qemu_restore_arm_wait_state(self, state: Mapping[str, int]) -> None:
        """Restore captured wait latches last, after matching clock and controls."""
        if not self._backend.restore_arm_wait_state(state):
            raise HedgehogError(HEDGEHOG_ERR_RESOURCE, 'ARM wait-state restore rejected')

    def qemu_restore_arm_execution_state(self, state: Mapping[str, int]) -> None:
        """Restore captured AArch64 translation/system state before running."""
        if not self._backend.restore_arm_execution_state(state):
            raise HedgehogError(
                HEDGEHOG_ERR_RESOURCE,
                'failed to restore AArch64 execution state',
            )

    def qemu_set_invalid_memory_diagnostic_capture(self, enabled: bool = True) -> None:
        """Enable bounded native invalid-memory diagnostics before execution."""
        if not self._backend.set_invalid_memory_diagnostic_capture(bool(enabled)):
            raise HedgehogError(
                HEDGEHOG_ERR_RESOURCE,
                'native backend does not support invalid-memory diagnostics',
            )

    def qemu_last_invalid_memory_diagnostic(self) -> Optional[InvalidMemoryDiagnostic]:
        """Return native details for the most recent failed memory access."""
        return self._backend.last_invalid_memory_diagnostic()

    def clear_coverage(self) -> None:
        """Reset all collected coverage state."""
        self._coverage_block_pcs.clear()
        self._coverage_insn_pcs.clear()
        self._coverage_edges.clear()
        self._coverage_prev_block_pc = None
        self._coverage_prev_insn_pc = None

    def reset_coverage(self) -> None:
        """Alias for clear_coverage()."""
        self.clear_coverage()

    def get_coverage(self) -> Dict[str, Union[Set[int], str, int, Tuple[str, ...]]]:
        """
        Return collected coverage artifacts for enabled coverage modes.
        """
        result: Dict[str, Union[Set[int], str, int, Tuple[str, ...]]] = {
            'modes': tuple(sorted(self._coverage_modes)),
        }

        if _COVERAGE_MODE_BLOCK in self._coverage_modes:
            result['blocks'] = set(self._coverage_block_pcs)
            result['unique_blocks'] = len(self._coverage_block_pcs)

        if _COVERAGE_MODE_INSN in self._coverage_modes:
            result['insn'] = set(self._coverage_insn_pcs)
            result['unique_insn'] = len(self._coverage_insn_pcs)

        if _COVERAGE_MODE_DIGEST in self._coverage_modes:
            result['coverage_digest'] = self.get_coverage_digest()

        if _COVERAGE_MODE_EDGE_DIGEST in self._coverage_modes:
            result['edge_digest'] = self.get_edge_digest()
            result['unique_edges'] = len(self._coverage_edges)

        return result

    def get_coverage_digest(self) -> str:
        """Return a stable digest of covered block addresses."""
        h = hashlib.blake2b(digest_size=16)
        for pc in sorted(self._coverage_block_pcs):
            h.update(int(pc).to_bytes(8, byteorder='little', signed=False))
        return h.hexdigest()

    def get_edge_digest(self) -> str:
        """Return a stable digest of observed execution edges."""
        h = hashlib.blake2b(digest_size=16)
        for src, dst in sorted(self._coverage_edges):
            h.update(int(src).to_bytes(8, byteorder='little', signed=False))
            h.update(int(dst).to_bytes(8, byteorder='little', signed=False))
        return h.hexdigest()

    def _sync_backend_hooks(self) -> None:
        self._exec_hook_indexes = {}
        self._exec_hooks = {
            family: tuple(reg for reg in self._hooks.values() if reg.hook_type & family)
            for family in (HEDGEHOG_HOOK_BLOCK, HEDGEHOG_HOOK_CODE)
        }
        has_invalid_insn = any(
            reg.hook_type & HEDGEHOG_HOOK_INSN_INVALID
            for reg in self._hooks.values()
        )
        has_invalid = any(reg.hook_type & _MEM_INVALID_MASK for reg in self._hooks.values())

        has_tb = bool(self._exec_hooks[HEDGEHOG_HOOK_BLOCK]) or self._coverage_needs_tb()
        has_insn = bool(self._exec_hooks[HEDGEHOG_HOOK_CODE]) or self._coverage_needs_insn()

        self._backend.set_tb_hook(self._dispatch_tb if has_tb else None)
        self._backend.set_insn_hook(self._dispatch_insn if has_insn else None)
        filter_ranges = getattr(self._backend, 'set_exec_hook_ranges', None)
        if filter_ranges is not None:
            for instruction, family, coverage in (
                (False, HEDGEHOG_HOOK_BLOCK, self._coverage_needs_tb()),
                (True, HEDGEHOG_HOOK_CODE, self._coverage_needs_insn()),
            ):
                ranges = ((0, (1 << 64) - 1),) if coverage else _exec_hook_ranges(self._exec_hooks[family])
                filter_ranges(instruction, ranges)
        self._backend.set_invalid_insn_hook(
            self._dispatch_invalid_insn if has_invalid_insn else None,
        )
        self._backend.set_invalid_mem_hook(
            self._dispatch_invalid_mem if has_invalid else None,
        )

    def _dispatch_tb(self, pc: int) -> bool:
        return self._dispatch_exec(HEDGEHOG_HOOK_BLOCK, pc)

    def _dispatch_insn(self, pc: int) -> bool:
        return self._dispatch_exec(HEDGEHOG_HOOK_CODE, pc)

    def _dispatch_exec(self, hook_family: int, pc: int) -> bool:
        if self._coverage_modes:
            self._record_coverage(hook_family, int(pc))

        should_stop = False

        registrations = self._exec_hooks[hook_family]
        indexed = len(registrations) > 16
        if indexed:
            index = self._exec_hook_indexes.get(hook_family)
            if index is None:
                index = ExecHookIndex(registrations)
                self._exec_hook_indexes[hook_family] = index
            registrations = index.find(pc)
        for reg in registrations:
            if not indexed and not _address_in_range(pc, reg.begin, reg.end):
                continue

            try:
                ret = reg.callback(self, pc, 0, reg.user_data)
            except BaseException as err:
                self._pending_exception = err
                return True

            should_stop = should_stop or bool(ret)

        return should_stop

    def _dispatch_mem_event(self, hook_family: int, addr: int, size: int, value: int) -> None:
        for reg in tuple(self._hooks.values()):
            if not (reg.hook_type & hook_family):
                continue
            if not _address_in_range(addr, reg.begin, reg.end):
                continue

            try:
                reg.callback(
                    self,
                    _hook_family_to_access_type(hook_family),
                    addr,
                    size,
                    value,
                    reg.user_data,
                )
            except BaseException as err:
                raise HedgehogError(
                    HEDGEHOG_ERR_EXCEPTION,
                    'hook callback raised an exception',
                ) from err

    def _remove_regions(self, base: int, size: int) -> None:
        end = base + size
        to_delete = []

        for key, region in self._regions.items():
            region_start = int(region.base)
            region_end = int(region.base + region.size)
            if region_start >= base and region_end <= end:
                to_delete.append(key)

        for key in to_delete:
            del self._regions[key]

    def _coverage_needs_tb(self) -> bool:
        return (
            _COVERAGE_MODE_BLOCK in self._coverage_modes or
            (_COVERAGE_MODE_EDGE_DIGEST in self._coverage_modes and
             _COVERAGE_MODE_INSN not in self._coverage_modes)
        )

    def _coverage_needs_insn(self) -> bool:
        return _COVERAGE_MODE_INSN in self._coverage_modes

    def _record_coverage(self, hook_family: int, pc: int) -> None:
        if hook_family == HEDGEHOG_HOOK_BLOCK and _COVERAGE_MODE_BLOCK in self._coverage_modes:
            self._coverage_block_pcs.add(pc)
        if hook_family == HEDGEHOG_HOOK_CODE and _COVERAGE_MODE_INSN in self._coverage_modes:
            self._coverage_insn_pcs.add(pc)

        if _COVERAGE_MODE_EDGE_DIGEST not in self._coverage_modes:
            return

        if _COVERAGE_MODE_INSN in self._coverage_modes:
            if hook_family != HEDGEHOG_HOOK_CODE:
                return
            if self._coverage_prev_insn_pc is not None:
                self._coverage_edges.add((self._coverage_prev_insn_pc, pc))
            self._coverage_prev_insn_pc = pc
            return

        if hook_family != HEDGEHOG_HOOK_BLOCK:
            return
        if self._coverage_prev_block_pc is not None:
            self._coverage_edges.add((self._coverage_prev_block_pc, pc))
        self._coverage_prev_block_pc = pc

    def _dispatch_invalid_mem(
        self,
        addr: int,
        size: int,
        access_type: int,
        response: int,
    ) -> bool:
        self._last_invalid_access = int(access_type)

        access_hook = _access_type_to_hook(int(access_type))
        matched = False
        continue_exec = False

        for reg in tuple(self._hooks.values()):
            if not (reg.hook_type & _MEM_INVALID_MASK):
                continue
            if not (reg.hook_type & access_hook):
                continue
            if not _address_in_range(addr, reg.begin, reg.end):
                continue

            matched = True
            try:
                ret = reg.callback(self, access_type, addr, size, 0, reg.user_data)
            except BaseException as err:
                self._pending_exception = err
                return True

            continue_exec = continue_exec or bool(ret)

        if not matched:
            return False

        del response
        return not continue_exec

    def _dispatch_invalid_insn(
        self,
        pc: int,
        data: bytes,
        size: int,
        syndrome: int,
        exception_index: int,
    ) -> Tuple[int, int]:
        instruction = InvalidInstruction(
            pc=int(pc),
            data=bytes(data),
            size=int(size),
            syndrome=int(syndrome),
            exception_index=int(exception_index),
        )

        for reg in tuple(self._hooks.values()):
            if not (reg.hook_type & HEDGEHOG_HOOK_INSN_INVALID):
                continue
            if not _address_in_range(instruction.pc, reg.begin, reg.end):
                continue

            try:
                result = reg.callback(self, instruction, reg.user_data)
                if result is None or result is False:
                    continue
                if result is True:
                    return (
                        _INVALID_INSN_CONTINUE,
                        instruction.pc + instruction.size,
                    )
                if isinstance(result, int):
                    if result < 0:
                        raise ValueError('invalid-instruction next PC must be non-negative')
                    return _INVALID_INSN_CONTINUE, int(result)
                raise TypeError(
                    'invalid-instruction hook must return None, bool, or an integer PC'
                )
            except BaseException as err:
                self._pending_exception = err
                return _INVALID_INSN_STOP, instruction.pc

        return _INVALID_INSN_PASS, instruction.pc

    def _invalid_mem_error(self) -> HedgehogError:
        if self._last_invalid_access == QEMU_HEDGEHOG_MEM_ACCESS_WRITE:
            return HedgehogError(HEDGEHOG_ERR_WRITE_UNMAPPED)
        if self._last_invalid_access == QEMU_HEDGEHOG_MEM_ACCESS_FETCH:
            return HedgehogError(HEDGEHOG_ERR_FETCH_UNMAPPED)
        return HedgehogError(HEDGEHOG_ERR_READ_UNMAPPED)


def _default_cpu_type(arch: int, mode: int) -> Optional[str]:
    if (arch, mode) in _DEFAULT_CPU_TYPES:
        return _DEFAULT_CPU_TYPES[(arch, mode)]

    if arch == HEDGEHOG_ARCH_X86 and mode & (HEDGEHOG_MODE_16 | HEDGEHOG_MODE_32 | HEDGEHOG_MODE_64):
        return 'qemu64-x86_64-cpu'

    return None


def _target_register_width(arch: int, reg_id: int) -> Optional[int]:
    if arch == HEDGEHOG_ARCH_ARM64:
        if 0 <= reg_id <= 32:
            return 8
        if reg_id == 33:
            return 4

    if arch == HEDGEHOG_ARCH_ARM:
        if 0 <= reg_id <= 15 or reg_id == 25:
            return 4

    return None


def _integer_register_width(arch: int, reg_id: int, value: int,
                            target_width: Optional[int] = None) -> int:
    min_width = max(1, (value.bit_length() + 7) // 8)
    if target_width is None:
        target_width = _target_register_width(arch, reg_id)
    if target_width is None:
        return min_width
    if min_width > target_width:
        raise HedgehogError(
            HEDGEHOG_ERR_ARG,
            f'integer value does not fit register {reg_id} ({target_width} bytes)',
        )
    return target_width


def _access_type_to_hook(access_type: int) -> int:
    if access_type == QEMU_HEDGEHOG_MEM_ACCESS_WRITE:
        return HEDGEHOG_HOOK_MEM_WRITE_UNMAPPED
    if access_type == QEMU_HEDGEHOG_MEM_ACCESS_FETCH:
        return HEDGEHOG_HOOK_MEM_FETCH_UNMAPPED
    return HEDGEHOG_HOOK_MEM_READ_UNMAPPED


def _hook_family_to_access_type(hook_family: int) -> int:
    if hook_family == HEDGEHOG_HOOK_MEM_WRITE:
        return QEMU_HEDGEHOG_MEM_ACCESS_WRITE
    if hook_family == HEDGEHOG_HOOK_MEM_FETCH_UNMAPPED:
        return QEMU_HEDGEHOG_MEM_ACCESS_FETCH
    return QEMU_HEDGEHOG_MEM_ACCESS_READ


def _mem_hook_value(data: bytes) -> int:
    if not data:
        return 0
    return int.from_bytes(data[:8], byteorder='little', signed=False)


def _memtx_error(result: int, is_write: bool, is_fetch: bool) -> HedgehogError:
    if result & QEMU_MEMTX_ACCESS_ERROR:
        if is_write:
            return HedgehogError(HEDGEHOG_ERR_WRITE_PROT)
        if is_fetch:
            return HedgehogError(HEDGEHOG_ERR_FETCH_PROT)
        return HedgehogError(HEDGEHOG_ERR_READ_PROT)

    if result & QEMU_MEMTX_DECODE_ERROR:
        if is_write:
            return HedgehogError(HEDGEHOG_ERR_WRITE_UNMAPPED)
        if is_fetch:
            return HedgehogError(HEDGEHOG_ERR_FETCH_UNMAPPED)
        return HedgehogError(HEDGEHOG_ERR_READ_UNMAPPED)

    if is_write:
        return HedgehogError(HEDGEHOG_ERR_WRITE_UNMAPPED)
    if is_fetch:
        return HedgehogError(HEDGEHOG_ERR_FETCH_UNMAPPED)
    return HedgehogError(HEDGEHOG_ERR_READ_UNMAPPED)


def _normalize_coverage_modes(coverage: Union[bool, str, Iterable[str]]) -> Set[str]:
    if coverage is False:
        return set()

    if coverage is True:
        return {_COVERAGE_MODE_BLOCK}

    if isinstance(coverage, str):
        modes = {coverage}
    else:
        modes = {str(mode) for mode in coverage}

    invalid = modes - _COVERAGE_MODES
    if invalid:
        invalid_str = ', '.join(sorted(invalid))
        raise HedgehogError(
            HEDGEHOG_ERR_ARG,
            f'invalid coverage mode(s): {invalid_str}',
        )

    return modes


__all__ = (
    'Hedgehog',
)
