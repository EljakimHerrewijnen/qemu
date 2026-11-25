# SPDX-License-Identifier: GPL-2.0-or-later

import os
import subprocess
import sys
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[2]


def _backend_library() -> Path:
    configured = os.environ.get('QEMU_HEDGEHOG_BACKEND_LIBRARY')
    if configured:
        return Path(configured)
    return ROOT / 'build' / 'libqemu-hedgehog-backend.so'


def _run_native_script(script: str, timeout: int = 15) -> None:
    backend_library = _backend_library()
    if not backend_library.exists():
        pytest.skip(f'Hedgehog backend library not found: {backend_library}')
    env = os.environ.copy()
    env['PYTHONPATH'] = str(ROOT / 'python')
    env['QEMU_HEDGEHOG_BACKEND_LIBRARY'] = str(backend_library)
    result = subprocess.run(
        [sys.executable, '-c', script], cwd=ROOT, env=env,
        text=True, capture_output=True, check=False, timeout=timeout,
    )
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.parametrize('instruction', ['str', 'dc_zva'])
@pytest.mark.parametrize('permission_fault', [False, True])
@pytest.mark.parametrize('hook_policy', ['none', 'stop', 'continue'])
def test_aarch64_el0_demand_page_retry_ignores_speculative_lookup_failures(
    instruction: str, permission_fault: bool, hook_policy: str,
) -> None:
    _run_native_script(
        f'instruction = {instruction!r}\npermission_fault = {permission_fault!r}\n'
        f'hook_policy = {hook_policy!r}\n' + r'''
import struct
from qemu.hedgehog import Hedgehog, constants

def sysreg(op0, op1, crn, crm, op2, rt, read=False):
    return (0xd5000000 | (int(read) << 21) | (op0 << 19) |
            (op1 << 16) | (crn << 12) | (crm << 8) | (op2 << 5) | rt)

emu = Hedgehog(constants.HEDGEHOG_ARCH_ARM64, 0, cpu_type='max')
emu.qemu_set_aarch64_reset_state(current_el=1, secure=False)
emu.mem_map(0, 0x60000)
emu.mem_map(0x200000, 0x1000)
emu.mem_write(0x200000, b'\xa5' * 0x1000)

# 48-bit stage1 with 4KiB tables. Keep privileged executable code in a
# different VA block from its EL0-writable alias. The target block either
# lacks a translation or is initially read-only at EL0.
emu.mem_write(0x50000, struct.pack('<Q', 0x51003))
emu.mem_write(0x51000, struct.pack('<Q', 0x52003))
emu.mem_write(0x52000, struct.pack('<3Q', 0x701, 0x741,
                                   0x2007c1 if permission_fault else 0))
for reg, value in [(0, 0x400013), (10, 0x30000), (11, 0x50000),
                   (12, 16 | (1 << 23) | (2 << 32)), (13, 0xc54839),
                   (14, 0x211000), (15, 0), (16, 0xff),
                   (17, 0x200741), (18, 0x52010), (20, 0)]:
    emu.reg_write(reg, value)
words = [sysreg(3, 0, 10, 2, 0, 16), sysreg(3, 0, 2, 0, 0, 11),
         sysreg(3, 0, 2, 0, 2, 12), sysreg(3, 0, 12, 0, 0, 10),
         0xd5033fdf, sysreg(3, 0, 1, 0, 0, 13), 0xd5033fdf,
         sysreg(3, 0, 4, 0, 1, 14), sysreg(3, 0, 4, 0, 0, 15),
         0xd69f03e0]
emu.mem_write(0x10000, struct.pack('<10I', *words))
emu.mem_write(0x11000, struct.pack('<4I',
    sysreg(3, 3, 0, 0, 7, 5, read=True),  # MRS DCZID_EL0
    0xd50b7420 if instruction == 'dc_zva' else 0xf900001f,
    0x91000694, 0x14000000))  # ADD X20,X20,#1; B .

# A real EL1 synchronous exception handler installs a writable PTE,
# invalidates the translation and ERETs to retry the original instruction.
emu.mem_write(0x30400, struct.pack('<6I', 0xf9000251, 0xd5033a9f,
                                 0xd508871f, 0xd5033b9f,
                                 0xd5033fdf, 0xd69f03e0))
faults, invalid = [], []
def marker(pc):
    if pc == 0x30400:
        faults.append(emu.qemu_arm_diagnostics())
    return pc == 0x21100c
emu.qemu_connect_instruction_markers([0x30400, 0x21100c], marker)
emu.qemu_set_invalid_memory_diagnostic_capture()
if hook_policy != 'none':
    def invalid_hook(_emu, access, addr, size, _value, _data):
        invalid.append((access, addr, size))
        return hook_policy == 'continue'
    emu.hook_add(constants.HEDGEHOG_HOOK_MEM_INVALID, invalid_hook)
emu.qemu_set_pc(0x10000)
result, _ = emu.qemu_run(0)
assert result == constants.QEMU_HEDGEHOG_RUN_STOP_REQUESTED
assert emu.qemu_get_pc() == 0x21100c
assert emu.reg_read(20, size=8) == 1
assert len(faults) == 1
assert faults[0]['current_el'] == 1
assert faults[0]['elr_el1'] == 0x211004
assert faults[0]['far_el1'] == 0x400013
assert faults[0]['spsr_el1'] == 0
assert faults[0]['esr_el1'] == (0x9200004e if permission_fault else 0x92000046)
assert emu.qemu_arm_diagnostics()['current_el'] == 0
assert invalid == []
assert emu.qemu_last_invalid_memory_diagnostic() is None
assert emu.mem_read(0x52010, 8) == struct.pack('<Q', 0x200741)
expected = bytearray(b'\xa5' * 4096)
if instruction == 'dc_zva':
    dczid = emu.reg_read(5, size=8)
    assert dczid & 16 == 0
    block_size = 4 << (dczid & 15)
    expected[:block_size] = bytes(block_size)
else:
    expected[0x13:0x1b] = bytes(8)
assert emu.mem_read(0x200000, 4096) == expected
emu.close()
''')


@pytest.mark.parametrize('budget', [0, 8])
def test_aarch64_instruction_marker_continue_stop_and_finite_resume(budget: int) -> None:
    _run_native_script('budget = ' + str(budget) + r'''
import struct
from qemu.hedgehog import Hedgehog, HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM
from qemu.hedgehog.constants import (
    QEMU_HEDGEHOG_RUN_BUDGET_EXHAUSTED, QEMU_HEDGEHOG_RUN_STOP_REQUESTED,
)

# mov x1,#0; add x1,x1,#1; add x1,x1,#2; b 4
code = struct.pack('<4I', 0xd2800001, 0x91000421, 0x91000821, 0x17fffffe)
emu = Hedgehog(HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM, cpu_type='cortex-a55')
emu.mem_map(0, 0x1000)
emu.mem_write(0, code)
seen = []
def capture(pc):
    seen.append((pc, emu.reg_read(1, size=8)))
    return len(seen) == 2
emu.qemu_connect_instruction_markers((4,), capture)
assert emu._backend._insn_hook_bridge is None
assert emu.qemu_run(budget)[0] == QEMU_HEDGEHOG_RUN_STOP_REQUESTED
assert seen == [(4, 0), (4, 3)]
assert emu.qemu_get_pc() == 4
emu.qemu_reset_stop()
assert emu.qemu_run(1)[0] == QEMU_HEDGEHOG_RUN_BUDGET_EXHAUSTED
assert emu.qemu_get_pc() == 8
assert emu.reg_read(1, size=8) == 4
assert seen == [(4, 0), (4, 3), (4, 3)]
assert emu.mem_read(0, len(code)) == code
emu.close()
''')


@pytest.mark.parametrize('budget', [0, 8])
@pytest.mark.parametrize('stop', [False, True])
def test_aarch64_write_watchpoint_continue_and_finite_resume(budget: int, stop: bool) -> None:
    _run_native_script('budget = ' + str(budget) + '\nstop = ' + str(stop) + r'''
import struct
from qemu.hedgehog import Hedgehog, HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM
from qemu.hedgehog.constants import (
    QEMU_HEDGEHOG_RUN_BUDGET_EXHAUSTED, QEMU_HEDGEHOG_RUN_STOP_REQUESTED,
)

# mov x0,#0x100; mov w1,#1; str w1,[x0]; add w1,w1,#1; b .
code = struct.pack('<5I', 0xd2802000, 0x52800021, 0xb9000001, 0x11000421, 0x14000000)
emu = Hedgehog(HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM, cpu_type='cortex-a55')
emu.mem_map(0, 0x1000)
emu.mem_write(0, code)
seen = []
def capture(pc):
    seen.append((pc, emu.qemu_last_write_watchpoint_address()))
    if not stop:
        emu.emu_stop()
    return stop
emu.qemu_connect_write_watchpoint(0x100, 4, capture)
assert emu._backend._insn_hook_bridge is None
assert emu.qemu_run(budget)[0] == QEMU_HEDGEHOG_RUN_STOP_REQUESTED
assert seen == [(12, 0x100)]
assert emu.mem_read(0x100, 4) == b'\x01\x00\x00\x00'
emu.qemu_reset_stop()
assert emu.qemu_run(1)[0] == QEMU_HEDGEHOG_RUN_BUDGET_EXHAUSTED
assert emu.qemu_get_pc() == 16
assert emu.reg_read(1, size=8) == 2
assert len(seen) == 1
emu.close()
''')


def test_aarch64_dirty_ram_tracking_is_opt_in_and_collects_complete_epochs() -> None:
    _run_native_script(r'''
import ctypes
import struct
from qemu.hedgehog import Hedgehog, HedgehogError, HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM

# Store at the first and last word of one snapshot page, then zero another.
code = struct.pack('<6I', 0xd2820000, 0x52800541, 0xb9000001, 0xb90ffc01, 0xd2840000, 0xb900001f)
emu = Hedgehog(HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM, cpu_type='cortex-a55')
emu.mem_map(0, 0x4000)
emu.mem_write(0, code)
try:
    emu.qemu_collect_dirty_ram_pages()
except HedgehogError:
    pass
else:
    raise AssertionError('disabled dirty-RAM tracking was accepted')
emu.qemu_set_dirty_ram_tracking()
emu.qemu_collect_dirty_ram_pages()
emu.qemu_run(3)
assert emu.qemu_collect_dirty_ram_pages(clear=False) == (0x1000,)
assert emu.qemu_collect_dirty_ram_pages() == (0x1000,)
assert emu.qemu_collect_dirty_ram_pages() == ()
emu.qemu_run(1)
native = emu._backend
pages = (ctypes.c_uint64 * 1)()
count = ctypes.c_size_t()
assert not native._lib.hedgehog_backend_collect_dirty_ram_pages(
    native._handle, pages, 0, ctypes.byref(count), False, True, None,
)
assert emu.qemu_collect_dirty_ram_pages() == (0x1000,)
emu.qemu_run(2)
assert emu.qemu_collect_dirty_ram_pages(clear=False) == (0x2000,)
assert emu.qemu_collect_dirty_ram_pages(nonzero_only=True) == ()
assert emu.qemu_collect_dirty_ram_pages() == ()
emu.close()
''')


@pytest.mark.parametrize('budget', [0, 8])
def test_aarch64_write_watchpoint_false_return_continues_to_later_marker(budget: int) -> None:
    _run_native_script('budget = ' + str(budget) + r'''
import struct
from qemu.hedgehog import Hedgehog, HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM
from qemu.hedgehog.constants import QEMU_HEDGEHOG_RUN_STOP_REQUESTED

# mov x0,#0x100; mov w1,#1; str w1,[x0]; add w1,w1,#1; nop
emu = Hedgehog(HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM, cpu_type='cortex-a55')
emu.mem_map(0, 0x1000)
emu.mem_write(0, struct.pack('<5I', 0xd2802000, 0x52800021, 0xb9000001,
                             0x11000421, 0xd503201f))
seen = []
emu.qemu_connect_write_watchpoint(0x100, 4, lambda pc: seen.append(pc) or False)
emu.qemu_connect_instruction_markers((16,), lambda _pc: True)
assert emu.qemu_run(budget)[0] == QEMU_HEDGEHOG_RUN_STOP_REQUESTED
assert seen == [12]
assert emu.qemu_get_pc() == 16
assert emu.reg_read(1, size=8) == 2
emu.close()
''')


def test_aarch64_write_watchpoint_counts_retired_store_in_finite_budget() -> None:
    _run_native_script(r'''
import struct
from qemu.hedgehog import Hedgehog, HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM
from qemu.hedgehog.constants import QEMU_HEDGEHOG_RUN_BUDGET_EXHAUSTED

emu = Hedgehog(HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM, cpu_type='cortex-a55')
emu.mem_map(0, 0x1000)
emu.mem_write(0, struct.pack('<4I', 0xd2802000, 0x52800021, 0xb9000001, 0x11000421))
seen = []
emu.qemu_connect_write_watchpoint(0x100, 4, lambda pc: seen.append(pc) or False)
assert emu.qemu_run(3)[0] == QEMU_HEDGEHOG_RUN_BUDGET_EXHAUSTED
assert emu.qemu_get_pc() == 12
assert emu.reg_read(1, size=8) == 1
assert seen == [12]
assert emu.qemu_run(1)[0] == QEMU_HEDGEHOG_RUN_BUDGET_EXHAUSTED
assert emu.qemu_get_pc() == 16
assert emu.reg_read(1, size=8) == 2
emu.close()
''')


def test_aarch64_extended_diagnostics_preserve_legacy_buffer_and_restore_context() -> None:
    _run_native_script(r'''
import ctypes
from qemu.hedgehog import Hedgehog, HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM
from qemu.hedgehog.backend import _ArmDiagnostics, _ArmDiagnosticsV2, _ArmExecutionState

emu = Hedgehog(HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM, cpu_type='cortex-a55')
native = emu._backend
class GuardedLegacy(ctypes.Structure):
    _fields_ = [('diagnostics', _ArmDiagnostics), ('canary', ctypes.c_uint64)]
guarded = GuardedLegacy()
guarded.canary = 0x1122334455667788
assert native._lib.hedgehog_backend_arm_diagnostics(
    native._handle, ctypes.byref(guarded.diagnostics), None,
)
assert guarded.canary == 0x1122334455667788
extended = _ArmDiagnosticsV2()
assert not native._lib.hedgehog_backend_arm_diagnostics_v2(
    native._handle, ctypes.byref(extended), ctypes.sizeof(_ArmDiagnostics), None,
)
before = emu.qemu_arm_diagnostics()
state = {name: before[name] for name, _ctype in _ArmExecutionState._fields_}
state.update(tpidr_el1=0x1234, vbar_el1=0x8000)
emu.qemu_restore_arm_execution_state(state)
after = emu.qemu_arm_diagnostics()
assert {name: after[name] for name in state} == state
emu.mem_map(0, 0x1000)
emu.mem_write(0, bytes.fromhex('1f2003d5'))  # nop
emu.qemu_run(1)
emu.qemu_restore_arm_execution_state(state)
assert emu.qemu_arm_diagnostics()['tpidr_el1'] == 0x1234
emu.close()
''')


def test_aarch64_snapshot_primitives_reject_an_active_direct_run() -> None:
    _run_native_script(r'''
from qemu.hedgehog import Hedgehog, HedgehogError, HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM
from qemu.hedgehog.backend import _ArmExecutionState

emu = Hedgehog(HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM, cpu_type='cortex-a55')
emu.mem_map(0, 0x1000)
emu.mem_write(0, bytes.fromhex('1f2003d5'))  # nop
emu.qemu_set_dirty_ram_tracking()
before = emu.qemu_arm_diagnostics()
state = {name: before[name] for name, _ctype in _ArmExecutionState._fields_}
seen = []
def capture(_pc):
    for operation in (lambda: emu.qemu_collect_dirty_ram_pages(),
                      lambda: emu.qemu_restore_arm_execution_state(state),
                      lambda: emu.qemu_restore_arm_generic_timers(
                          virtual_clock_ns=0, cvals=(0,) * 7, controls=(0,) * 7)):
        try:
            operation()
        except HedgehogError:
            seen.append('rejected')
        else:
            raise AssertionError('active direct-run snapshot primitive was accepted')
    return True
emu.qemu_connect_instruction_markers((0,), capture)
emu.qemu_run(0)
assert seen == ['rejected', 'rejected', 'rejected']
emu.close()
''')


def test_aarch64_snapshot_primitives_reject_board_backed_execution() -> None:
    _run_native_script(r'''
from qemu.hedgehog import Hedgehog, HedgehogError, HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM
from qemu.hedgehog.backend import _ArmExecutionState

emu = Hedgehog(HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM,
               cpu_type='cortex-a55', machine_type='virt')
state = {name: 0 for name, _ctype in _ArmExecutionState._fields_}
for operation in (lambda: emu.qemu_set_dirty_ram_tracking(),
                  lambda: emu.qemu_collect_dirty_ram_pages(),
                  lambda: emu.qemu_restore_arm_execution_state(state)):
    try:
        operation()
    except HedgehogError:
        pass
    else:
        raise AssertionError('board-backed snapshot primitive was accepted')
emu.close()
''')


def test_standalone_virtual_clock_freezes_outside_direct_runs() -> None:
    backend_library = _backend_library()
    if not backend_library.exists():
        pytest.skip(f'Hedgehog backend library not found: {backend_library}')

    script = r'''
import ctypes
import os
import struct
import threading
import time
from qemu.hedgehog import Hedgehog, HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM
from qemu.hedgehog.constants import (
    QEMU_HEDGEHOG_RUN_BUDGET_EXHAUSTED, QEMU_HEDGEHOG_RUN_HALTED,
    QEMU_HEDGEHOG_RUN_STOP_REQUESTED,
)

emu = Hedgehog(HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM, cpu_type='cortex-a55')
emu.qemu_set_aarch64_reset_state(current_el=3, secure=True)
lib = ctypes.CDLL(os.environ['QEMU_HEDGEHOG_BACKEND_LIBRARY'])
lib.qemu_clock_get_ns.argtypes = [ctypes.c_int]
lib.qemu_clock_get_ns.restype = ctypes.c_int64

def frozen():
    before = lib.qemu_clock_get_ns(1)  # QEMU_CLOCK_VIRTUAL
    time.sleep(0.03)
    assert lib.qemu_clock_get_ns(1) == before
    return before

frozen()  # Construction must not start guest time.
emu.mem_map(0x1000, 0x1000)
emu.mem_write(0x1000, struct.pack('<3I', 0xd53be020, 0xd53be021, 0x14000000))
emu.mem_write(0x1100, struct.pack('<I', 0xd503207f))  # wfi
emu.qemu_set_pc(0x1000)
before = frozen()
assert emu.qemu_run(2)[0] == QEMU_HEDGEHOG_RUN_BUDGET_EXHAUSTED
assert emu.reg_read(1, size=8) > emu.reg_read(0, size=8)
assert frozen() > before

# Host timeout stays asynchronous and independent of the frozen guest clock.
emu.qemu_reset_stop()
timer = threading.Timer(0.03, emu.emu_stop)
timer.start()
assert emu.qemu_run(0)[0] == QEMU_HEDGEHOG_RUN_STOP_REQUESTED
timer.join()
frozen()

# A stop requested before entry must not start the clock or lose its state.
before = frozen()
assert emu.qemu_run(0)[0] == QEMU_HEDGEHOG_RUN_STOP_REQUESTED
assert frozen() == before

emu.qemu_reset_stop()
emu.qemu_set_pc(0x1100)
assert emu.qemu_run(1)[0] == QEMU_HEDGEHOG_RUN_HALTED
frozen()
emu.close()
'''
    env = os.environ.copy()
    env['PYTHONPATH'] = str(ROOT / 'python')
    env['QEMU_HEDGEHOG_BACKEND_LIBRARY'] = str(backend_library)
    result = subprocess.run(
        [sys.executable, '-c', script], cwd=ROOT, env=env,
        text=True, capture_output=True, check=False, timeout=15,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_aarch64_cpu_wait_observer_can_queue_architectural_reset() -> None:
    backend_library = _backend_library()
    if not backend_library.exists():
        pytest.skip(f'Hedgehog backend library not found: {backend_library}')

    script = r'''
from qemu.hedgehog import Hedgehog, HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM
from qemu.hedgehog.constants import QEMU_HEDGEHOG_RUN_STOP_REQUESTED

emu = Hedgehog(HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM, cpu_type='cortex-a55')
emu.qemu_set_aarch64_reset_state(current_el=3, secure=True)
emu.mem_map(0, 0x2000)
emu.mem_write(0, bytes.fromhex('7f2003d5'))  # wfi
emu.mem_write(0x1000, bytes.fromhex('7f2003d5'))  # first wfi before reset
emu.qemu_set_pc(0x1000)
seen = []
reset_seen = []

def observe_wait(event):
    seen.append((event.pc, event.kind, event.current_el))
    if len(seen) == 1:
        emu.qemu_request_cpu_reset()
    else:
        emu.emu_stop()

emu.qemu_connect_cpu_wait_observer(observe_wait)
emu.qemu_connect_cpu_reset_observer(
    lambda: reset_seen.append(emu.qemu_arm_diagnostics()['pc'])
)
result, _cpu_exit = emu.qemu_run(0)
assert result == QEMU_HEDGEHOG_RUN_STOP_REQUESTED
# The target reports the next architectural PC after accepting WFI. The first
# wait came from 0x1000, the second from the reset vector at 0x0.
assert seen == [(0x1004, 'wfi', 3), (4, 'wfi', 3)]
assert reset_seen == [0]
emu.close()
'''
    env = os.environ.copy()
    env['PYTHONPATH'] = str(ROOT / 'python')
    env['QEMU_HEDGEHOG_BACKEND_LIBRARY'] = str(backend_library)
    result = subprocess.run(
        [sys.executable, '-c', script], cwd=ROOT, env=env,
        text=True, capture_output=True, check=False, timeout=15,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_aarch64_write_watchpoint_observes_store_without_remapping_ram() -> None:
    backend_library = _backend_library()
    if not backend_library.exists():
        pytest.skip(f'Hedgehog backend library not found: {backend_library}')

    script = r'''
from qemu.hedgehog import Hedgehog, HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM
from qemu.hedgehog.constants import QEMU_HEDGEHOG_RUN_STOP_REQUESTED

# mov x0, #0x100; mov w1, #1; str w1, [x0]; nop
code = bytes.fromhex('002080d221008052010000b91f2003d5')
emu = Hedgehog(HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM, cpu_type='cortex-a55')
emu.mem_map(0, 0x1000)
emu.mem_write(0, code)
seen = []
def capture(pc):
    seen.append((pc, emu.qemu_last_write_watchpoint_address()))
    return True
emu.qemu_connect_write_watchpoint(0x100, 4, capture)
result, _cpu_exit = emu.qemu_run(8)
assert result == QEMU_HEDGEHOG_RUN_STOP_REQUESTED
assert seen == [(0xc, 0x100)]
assert emu.mem_read(0x100, 4) == b'\x01\x00\x00\x00'
emu.close()
'''
    env = os.environ.copy()
    env['PYTHONPATH'] = str(ROOT / 'python')
    env['QEMU_HEDGEHOG_BACKEND_LIBRARY'] = str(backend_library)
    result = subprocess.run(
        [sys.executable, '-c', script], cwd=ROOT, env=env,
        text=True, capture_output=True, check=False, timeout=15,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_aarch64_instruction_marker_gpr_filter_skips_nonmatching_states() -> None:
    backend_library = _backend_library()
    if not backend_library.exists():
        pytest.skip(f'Hedgehog backend library not found: {backend_library}')

    script = r'''
from qemu.hedgehog import Hedgehog, HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM
from qemu.hedgehog.constants import QEMU_HEDGEHOG_RUN_STOP_REQUESTED

# mov x2,#0; nop; mov x2,#0x20; b 0x4
code = bytes.fromhex('020080d21f2003d5020480d2feffff17')
emu = Hedgehog(HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM, cpu_type='cortex-a55')
emu.mem_map(0, 0x1000)
emu.mem_write(0, code)
seen = []
emu.qemu_connect_instruction_markers((4,), lambda pc: seen.append(pc) or True)
emu.qemu_set_instruction_marker_aarch64_gpr_filter(4, 2, 0xf0, 0x20)
result, _cpu_exit = emu.qemu_run(0)
assert result == QEMU_HEDGEHOG_RUN_STOP_REQUESTED
assert seen == [4]
assert emu.reg_read(2, size=8) == 0x20
emu.close()
'''
    env = os.environ.copy()
    env['PYTHONPATH'] = str(ROOT / 'python')
    env['QEMU_HEDGEHOG_BACKEND_LIBRARY'] = str(backend_library)
    result = subprocess.run(
        [sys.executable, '-c', script], cwd=ROOT, env=env,
        text=True, capture_output=True, check=False, timeout=15,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_aarch64_invalid_instruction_hook_emulates_and_continues() -> None:
    backend_library = _backend_library()
    if not backend_library.exists():
        pytest.skip(f'Hedgehog backend library not found: {backend_library}')

    script = r'''
from qemu.hedgehog import Hedgehog, HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM
from qemu.hedgehog.constants import QEMU_HEDGEHOG_RUN_BUDGET_EXHAUSTED

code = bytes.fromhex(
    '00000000'  # permanently undefined in A64
    '01040091'  # add x1, x0, #1
    '1f2003d5'  # nop
)

emu = Hedgehog(HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM, cpu_type='max')
emu.qemu_set_aarch64_reset_state(current_el=3, secure=True)
emu.mem_map(0, 0x1000)
emu.mem_write(0, code)
seen = []

def emulate_invalid(uc, instruction, _user_data):
    seen.append(instruction)
    assert instruction.pc == 0
    assert instruction.data == b'\x00\x00\x00\x00'
    assert instruction.size == 4
    uc.reg_write(0, 0x41)
    return True

emu.hook_invalid_instruction(emulate_invalid)
emu.emu_start(0, 0, count=2)

assert len(seen) == 1
assert emu.reg_read(1) == 0x42
assert emu.qemu_get_pc() == 8
'''
    env = os.environ.copy()
    env['PYTHONPATH'] = str(ROOT / 'python')
    env['QEMU_HEDGEHOG_BACKEND_LIBRARY'] = str(backend_library)

    result = subprocess.run(
        [sys.executable, '-c', script],
        cwd=ROOT,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr


def test_aarch64_invalid_instruction_hook_can_preserve_guest_exception() -> None:
    backend_library = _backend_library()
    if not backend_library.exists():
        pytest.skip(f'Hedgehog backend library not found: {backend_library}')

    script = r'''
from qemu.hedgehog import Hedgehog, HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM

emu = Hedgehog(HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM, cpu_type='max')
emu.qemu_set_aarch64_reset_state(current_el=3, secure=True)
emu.mem_map(0, 0x1000)
emu.mem_write(0, bytes.fromhex('00000000'))
seen = []

def pass_through(_emu, instruction, _user_data):
    seen.append(instruction)
    return False

emu.hook_invalid_instruction(pass_through)
emu.emu_start(0, 0, count=1)

assert len(seen) == 1
assert emu.qemu_get_pc() == 0x200
assert emu.qemu_arm_diagnostics()['esr_el3'] >> 26 == 0
'''
    env = os.environ.copy()
    env['PYTHONPATH'] = str(ROOT / 'python')
    env['QEMU_HEDGEHOG_BACKEND_LIBRARY'] = str(backend_library)

    result = subprocess.run(
        [sys.executable, '-c', script],
        cwd=ROOT,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr


def test_aarch64_invalid_memory_diagnostic_reports_tlb_and_region_metadata() -> None:
    backend_library = _backend_library()
    if not backend_library.exists():
        pytest.skip(f'Hedgehog backend library not found: {backend_library}')

    script = r'''
import struct
from qemu.hedgehog import Hedgehog, HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM
from qemu.hedgehog.constants import (
    HEDGEHOG_HOOK_MEM_INVALID,
    QEMU_HEDGEHOG_MEM_ACCESS_READ,
    QEMU_HEDGEHOG_RUN_INVALID_MEMORY,
    QEMU_MEMTX_DECODE_ERROR,
)

# A canonical high address with no matching root address-space mapping.  QEMU
# reaches cputlb.io_failed() with a full TLB entry for the unassigned region.
TARGET_VA = 0xffffff8012345010

emu = Hedgehog(HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM, cpu_type='cortex-a55')
emu.qemu_set_aarch64_reset_state(current_el=1, secure=False)
emu.mem_map(0, 0x7000)

memory = bytearray(0x7000)
struct.pack_into('<3I', memory, 0,
                 0x58000080,  # ldr x0, #0x10
                 0xb9400001,  # ldr w1, [x0]
                 0x14000000)  # b .
struct.pack_into('<Q', memory, 0x10, TARGET_VA)
emu.mem_write(0, memory)

emu.qemu_set_invalid_memory_diagnostic_capture()

seen = []
emu.hook_add(HEDGEHOG_HOOK_MEM_INVALID,
             lambda _uc, access, addr, size, _value, _data:
                 seen.append((access, addr, size)) or False)
emu.qemu_set_pc(0)
run_result, _cpu_exit = emu.qemu_run(2)
assert run_result == QEMU_HEDGEHOG_RUN_INVALID_MEMORY
assert seen == [(QEMU_HEDGEHOG_MEM_ACCESS_READ, TARGET_VA, 4)]

diagnostic = emu.qemu_last_invalid_memory_diagnostic()
assert diagnostic is not None
assert diagnostic.fault_vaddr == TARGET_VA
assert diagnostic.translation_valid is True
assert diagnostic.physical_address == TARGET_VA
assert diagnostic.region_valid is True
assert diagnostic.region_base == 0
assert diagnostic.mmu_idx >= 0
assert diagnostic.size == 4
assert diagnostic.access_type == QEMU_HEDGEHOG_MEM_ACCESS_READ
assert diagnostic.memtx_result & QEMU_MEMTX_DECODE_ERROR
emu.close()
'''
    env = os.environ.copy()
    env['PYTHONPATH'] = str(ROOT / 'python')
    env['QEMU_HEDGEHOG_BACKEND_LIBRARY'] = str(backend_library)
    result = subprocess.run(
        [sys.executable, '-c', script], cwd=ROOT, env=env,
        text=True, capture_output=True, check=False, timeout=15,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_aarch64_finite_runs_advance_generic_counter() -> None:
    backend_library = _backend_library()
    if not backend_library.exists():
        pytest.skip(f'Hedgehog backend library not found: {backend_library}')

    script = r'''
from qemu.hedgehog import Hedgehog, HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM
from qemu.hedgehog.constants import QEMU_HEDGEHOG_RUN_BUDGET_EXHAUSTED

code = bytes.fromhex(
    '20e03bd5'  # mrs x0, cntpct_el0
    '21e03bd5'  # mrs x1, cntpct_el0
    '42e03bd5'  # mrs x2, cntvct_el0
    '03e03bd5'  # mrs x3, cntfrq_el0
    '1f2003d5'  # nop
)

emu = Hedgehog(HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM, cpu_type='max')
emu.qemu_set_aarch64_reset_state(current_el=3, secure=True)
emu.mem_map(0, 0x1000)
emu.mem_write(0, code)
emu.qemu_set_pc(0)
run_result, cpu_exit = emu.qemu_run(5)

assert run_result == QEMU_HEDGEHOG_RUN_BUDGET_EXHAUSTED, (run_result, cpu_exit)
assert emu.reg_read(3) > 0
assert emu.reg_read(1) > emu.reg_read(0)
assert emu.reg_read(2) > 0
assert emu.qemu_get_pc() == len(code)
'''
    env = os.environ.copy()
    env['PYTHONPATH'] = str(ROOT / 'python')
    env['QEMU_HEDGEHOG_BACKEND_LIBRARY'] = str(backend_library)

    result = subprocess.run(
        [sys.executable, '-c', script],
        cwd=ROOT,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr


def test_aarch64_cpreg_overlay_and_live_reset_values() -> None:
    backend_library = _backend_library()
    if not backend_library.exists():
        pytest.skip(f'Hedgehog backend library not found: {backend_library}')

    script = r'''
from qemu.hedgehog import Hedgehog, HedgehogError, HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM
from qemu.hedgehog.constants import QEMU_HEDGEHOG_RUN_BUDGET_EXHAUSTED

SYNTHETIC_MPIDR = 0x80000042
SYNTHETIC_CTR = 0x8444C004
SYNTHETIC_ERRIDR = 3
SYNTHETIC_CNTFRQ = 10_000_003

code = bytes.fromhex(
    'e0ff3fd5'  # mrs x0, synthetic s3_7_c15_c15_7
    '410480d2'  # mov x1, #0x22
    'e1ff1fd5'  # msr synthetic s3_7_c15_c15_7, x1
    'e2ff3fd5'  # mrs x2, synthetic s3_7_c15_c15_7
    'a30038d5'  # mrs x3, mpidr_el1
    '24003bd5'  # mrs x4, ctr_el0
    '055338d5'  # mrs x5, erridr_el1
    '06e03bd5'  # mrs x6, cntfrq_el0
    '1f2003d5'  # nop
)

emu = Hedgehog(HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM, cpu_type='cortex-a55')
emu.qemu_set_aarch64_reset_state(current_el=3, secure=True)
emu.qemu_add_aarch64_cp_reg(3, 7, 15, 15, 7, reset_value=0x11)
emu.qemu_set_aarch64_cp_reg_value(3, 0, 0, 0, 5, reset_value=SYNTHETIC_MPIDR)
emu.qemu_set_aarch64_cp_reg_value(3, 3, 0, 0, 1, reset_value=SYNTHETIC_CTR)
emu.qemu_set_aarch64_cp_reg_value(3, 0, 5, 3, 0, reset_value=SYNTHETIC_ERRIDR)
emu.qemu_set_aarch64_cp_reg_value(3, 3, 14, 0, 0, reset_value=SYNTHETIC_CNTFRQ)

try:
    emu.qemu_add_aarch64_cp_reg(3, 7, 15, 15, 7)
except HedgehogError:
    pass
else:
    raise AssertionError('duplicate CPREG overlay was accepted')

emu.mem_map(0, 0x1000)
emu.mem_write(0, code)
emu.qemu_set_pc(0)
run_result, cpu_exit = emu.qemu_run(9)
assert run_result == QEMU_HEDGEHOG_RUN_BUDGET_EXHAUSTED, (run_result, cpu_exit)
assert emu.reg_read(0) == 0x11
assert emu.reg_read(2) == 0x22
assert emu.reg_read(3) == SYNTHETIC_MPIDR
assert emu.reg_read(4) == SYNTHETIC_CTR
assert emu.reg_read(5) == SYNTHETIC_ERRIDR
assert emu.reg_read(6) == SYNTHETIC_CNTFRQ

try:
    emu.qemu_add_aarch64_cp_reg(3, 7, 15, 15, 6)
except HedgehogError:
    pass
else:
    raise AssertionError('late CPREG overlay was accepted')

emu._backend.reset()
emu.qemu_reset_stop()
emu.qemu_set_pc(0)
run_result, cpu_exit = emu.qemu_run(1)
assert run_result == QEMU_HEDGEHOG_RUN_BUDGET_EXHAUSTED, (run_result, cpu_exit)
assert emu.reg_read(0) == 0x11
'''
    env = os.environ.copy()
    env['PYTHONPATH'] = str(ROOT / 'python')
    env['QEMU_HEDGEHOG_BACKEND_LIBRARY'] = str(backend_library)

    result = subprocess.run(
        [sys.executable, '-c', script],
        cwd=ROOT,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr


def test_aarch64_unknown_cpreg_still_raises_undefined_exception() -> None:
    backend_library = _backend_library()
    if not backend_library.exists():
        pytest.skip(f'Hedgehog backend library not found: {backend_library}')

    script = r'''
from qemu.hedgehog import Hedgehog, HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM

emu = Hedgehog(HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM, cpu_type='cortex-a55')
emu.qemu_set_aarch64_reset_state(current_el=3, secure=True)
emu.mem_map(0, 0x1000)
emu.mem_write(0, bytes.fromhex('e0f738d51f2003d5'))  # mrs x0,s3_0_c15_c7_7; nop
emu.qemu_set_pc(0)
emu.qemu_run(1)

assert emu.qemu_get_pc() == 0x200
assert emu.qemu_arm_diagnostics()['esr_el3'] >> 26 == 0
'''
    env = os.environ.copy()
    env['PYTHONPATH'] = str(ROOT / 'python')
    env['QEMU_HEDGEHOG_BACKEND_LIBRARY'] = str(backend_library)

    result = subprocess.run(
        [sys.executable, '-c', script],
        cwd=ROOT,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr


def test_aarch64_prefired_stop_is_observed_without_executing_guest() -> None:
    backend_library = _backend_library()
    if not backend_library.exists():
        pytest.skip(f'Hedgehog backend library not found: {backend_library}')

    script = r'''
from qemu.hedgehog import Hedgehog, HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM
from qemu.hedgehog.constants import QEMU_HEDGEHOG_RUN_STOP_REQUESTED

emu = Hedgehog(HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM, cpu_type='max')
emu.qemu_set_aarch64_reset_state(current_el=3, secure=True)
emu.mem_map(0, 0x1000)
emu.mem_write(0, bytes.fromhex('00040091ffffff17'))  # add x0, x0, #1; loop
emu.qemu_set_pc(0)
emu.qemu_reset_stop()
emu.emu_stop()  # Model a zero-delay timer firing before qemu_run().
run_result, cpu_exit = emu.qemu_run(0)

assert run_result == QEMU_HEDGEHOG_RUN_STOP_REQUESTED, (run_result, cpu_exit)
assert emu.qemu_get_pc() == 0
assert emu.reg_read(0) == 0
emu.close()
'''
    env = os.environ.copy()
    env['PYTHONPATH'] = str(ROOT / 'python')
    env['QEMU_HEDGEHOG_BACKEND_LIBRARY'] = str(backend_library)

    result = subprocess.run(
        [sys.executable, '-c', script],
        cwd=ROOT,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr


def test_aarch64_host_backing_survives_until_close_unmaps_it() -> None:
    backend_library = _backend_library()
    if not backend_library.exists():
        pytest.skip(f'Hedgehog backend library not found: {backend_library}')

    script = r'''
import ctypes
import gc
from qemu.hedgehog import Hedgehog, HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM

backing = (ctypes.c_ubyte * 0x1000)()
emu = Hedgehog(HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM, cpu_type='max')
emu.mem_map_ptr(0x1000, 0x1000, 7, ctypes.addressof(backing))
emu.mem_write(0x1000, b'live')
assert bytes(backing[:4]) == b'live'
emu.close()
del backing
gc.collect()
assert emu.mem_regions() == ()
'''
    env = os.environ.copy()
    env['PYTHONPATH'] = str(ROOT / 'python')
    env['QEMU_HEDGEHOG_BACKEND_LIBRARY'] = str(backend_library)

    result = subprocess.run(
        [sys.executable, '-c', script],
        cwd=ROOT,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr


def test_aarch64_many_region_close_drains_flatview_cleanup() -> None:
    backend_library = _backend_library()
    if not backend_library.exists():
        pytest.skip(f'Hedgehog backend library not found: {backend_library}')

    script = r'''
import time

from qemu.hedgehog import Hedgehog, HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM

emu = Hedgehog(HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM, cpu_type='max')
for index in range(512):
    base = index * 0x2000
    emu.mem_map(base, 0x1000)
    emu.mem_map_mmio(
        base + 0x1000,
        0x1000,
        lambda *_args: 0,
        lambda *_args: None,
    )

emu.close()
time.sleep(0.1)
assert emu.mem_regions() == ()
'''
    env = os.environ.copy()
    env['PYTHONPATH'] = str(ROOT / 'python')
    env['QEMU_HEDGEHOG_BACKEND_LIBRARY'] = str(backend_library)

    result = subprocess.run(
        [sys.executable, '-c', script],
        cwd=ROOT,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr


def test_aarch64_finite_runs_handle_tlbi_atomic_step() -> None:
    backend_library = _backend_library()
    if not backend_library.exists():
        pytest.skip(f'Hedgehog backend library not found: {backend_library}')

    script = r'''
from qemu.hedgehog import Hedgehog, HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM
from qemu.hedgehog.constants import QEMU_HEDGEHOG_RUN_BUDGET_EXHAUSTED

code = bytes.fromhex(
    '9f830cd5'  # tlbi alle1is
    '1f2003d5'  # nop
)

emu = Hedgehog(HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM, cpu_type='max')
emu.qemu_set_aarch64_reset_state(current_el=3, secure=True)
emu.mem_map(0, 0x1000)
emu.mem_write(0, code)
emu.qemu_set_pc(0)
run_result, cpu_exit = emu.qemu_run(1)

assert run_result == QEMU_HEDGEHOG_RUN_BUDGET_EXHAUSTED, (run_result, cpu_exit)
assert emu.qemu_get_pc() == 4
'''
    env = os.environ.copy()
    env['PYTHONPATH'] = str(ROOT / 'python')
    env['QEMU_HEDGEHOG_BACKEND_LIBRARY'] = str(backend_library)

    result = subprocess.run(
        [sys.executable, '-c', script],
        cwd=ROOT,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr


def test_aarch64_unbounded_run_resumes_after_tlbi_and_observes_stop() -> None:
    backend_library = _backend_library()
    if not backend_library.exists():
        pytest.skip(f'Hedgehog backend library not found: {backend_library}')

    script = r'''
from threading import Timer

from qemu.hedgehog import Hedgehog, HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM
from qemu.hedgehog.constants import QEMU_HEDGEHOG_RUN_STOP_REQUESTED

code = bytes.fromhex(
    '9f830cd5'  # tlbi alle1is
    '400580d2'  # mov x0, #0x2a
    '00000014'  # b .
)

emu = Hedgehog(HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM, cpu_type='max')
emu.qemu_set_aarch64_reset_state(current_el=3, secure=True)
emu.mem_map(0, 0x1000)
emu.mem_write(0, code)
emu.qemu_set_pc(0)
emu.qemu_reset_stop()
timer = Timer(0.1, emu.emu_stop)
timer.start()
try:
    run_result, cpu_exit = emu.qemu_run(0)
finally:
    timer.cancel()

assert run_result == QEMU_HEDGEHOG_RUN_STOP_REQUESTED, (run_result, cpu_exit)
assert emu.reg_read(0) == 0x2a
assert emu.qemu_get_pc() == 8
'''
    env = os.environ.copy()
    env['PYTHONPATH'] = str(ROOT / 'python')
    env['QEMU_HEDGEHOG_BACKEND_LIBRARY'] = str(backend_library)

    result = subprocess.run(
        [sys.executable, '-c', script],
        cwd=ROOT,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr


def test_aarch64_repeated_tlbi_keeps_direct_run_scheduler_ownership() -> None:
    backend_library = _backend_library()
    if not backend_library.exists():
        pytest.skip(f'Hedgehog backend library not found: {backend_library}')

    script = r'''
from threading import Timer

from qemu.hedgehog import Hedgehog, HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM
from qemu.hedgehog.constants import QEMU_HEDGEHOG_RUN_STOP_REQUESTED

code = bytes.fromhex(
    '000082d2'  # mov x0, #0x1000
    '9f830cd5'  # tlbi alle1is
    '000400f1'  # subs x0, x0, #1
    'c1ffff54'  # b.ne 4
    '410580d2'  # mov x1, #0x2a
    '00000014'  # b .
)

emu = Hedgehog(HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM, cpu_type='max')
emu.qemu_set_aarch64_reset_state(current_el=3, secure=True)
emu.mem_map(0, 0x1000)
emu.mem_write(0, code)
emu.qemu_set_pc(0)
emu.qemu_reset_stop()
timer = Timer(1.0, emu.emu_stop)
timer.start()
try:
    run_result, cpu_exit = emu.qemu_run(0)
finally:
    timer.cancel()

assert run_result == QEMU_HEDGEHOG_RUN_STOP_REQUESTED, (run_result, cpu_exit)
assert emu.reg_read(0) == 0
assert emu.reg_read(1) == 0x2a
assert emu.qemu_get_pc() == 0x14
'''
    env = os.environ.copy()
    env['PYTHONPATH'] = str(ROOT / 'python')
    env['QEMU_HEDGEHOG_BACKEND_LIBRARY'] = str(backend_library)

    result = subprocess.run(
        [sys.executable, '-c', script],
        cwd=ROOT,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr


def test_aarch64_hard_interrupt_wakes_wfi_and_vectors_natively() -> None:
    backend_library = _backend_library()
    if not backend_library.exists():
        pytest.skip(f'Hedgehog backend library not found: {backend_library}')

    script = r'''
from threading import Timer

from qemu.hedgehog import Hedgehog, HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM
from qemu.hedgehog.constants import (
    QEMU_HEDGEHOG_RUN_HALTED,
    QEMU_HEDGEHOG_RUN_STOP_REQUESTED,
)

code = bytearray(0x1000)
code[0x000:0x01c] = bytes.fromhex(
    '01113ed5'  # mrs x1, scr_el3
    '21007fb2'  # orr x1, x1, #2 (route IRQ to EL3)
    '01111ed5'  # msr scr_el3, x1
    'df3f03d5'  # isb
    'ff4203d5'  # msr daifclr, #2
    '7f2003d5'  # wfi
    '1f2003d5'  # nop
)
code[0x280:0x288] = bytes.fromhex(
    '400580d2'  # mov x0, #0x2a
    '00000014'  # b .
)

emu = Hedgehog(HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM, cpu_type='max')
emu.qemu_set_aarch64_reset_state(current_el=3, secure=True)
emu.mem_map(0, 0x1000)
emu.mem_write(0, bytes(code))
emu.qemu_set_pc(0)

run_result, cpu_exit = emu.qemu_run(6)
assert run_result == QEMU_HEDGEHOG_RUN_HALTED, (run_result, cpu_exit)
assert emu.qemu_get_pc() == 0x18
assert emu.qemu_arm_diagnostics()['halted'] == 1

emu.qemu_set_hard_interrupt(True)
assert emu.qemu_arm_diagnostics()['interrupt_request'] != 0

emu.qemu_reset_stop()
timer = Timer(0.1, emu.emu_stop)
timer.start()
try:
    run_result, cpu_exit = emu.qemu_run(0)
finally:
    timer.cancel()

assert run_result == QEMU_HEDGEHOG_RUN_STOP_REQUESTED, (run_result, cpu_exit)
assert emu.reg_read(0) == 0x2a
assert emu.qemu_get_pc() == 0x284

emu.qemu_set_hard_interrupt(False)
assert emu.qemu_arm_diagnostics()['interrupt_request'] == 0
'''
    env = os.environ.copy()
    env['PYTHONPATH'] = str(ROOT / 'python')
    env['QEMU_HEDGEHOG_BACKEND_LIBRARY'] = str(backend_library)

    result = subprocess.run(
        [sys.executable, '-c', script],
        cwd=ROOT,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr


def test_aarch64_hard_interrupt_rejects_board_backed_machine() -> None:
    backend_library = _backend_library()
    if not backend_library.exists():
        pytest.skip(f'Hedgehog backend library not found: {backend_library}')

    script = r'''
from qemu.hedgehog import (
    Hedgehog,
    HedgehogError,
    HEDGEHOG_ARCH_ARM64,
    HEDGEHOG_MODE_ARM,
)

emu = Hedgehog(
    HEDGEHOG_ARCH_ARM64,
    HEDGEHOG_MODE_ARM,
    cpu_type='cortex-a55',
    machine_type='virt',
)
try:
    emu.qemu_set_hard_interrupt(True)
except HedgehogError:
    pass
else:
    raise AssertionError('board-backed hard interrupt input was accepted')
'''
    env = os.environ.copy()
    env['PYTHONPATH'] = str(ROOT / 'python')
    env['QEMU_HEDGEHOG_BACKEND_LIBRARY'] = str(backend_library)

    result = subprocess.run(
        [sys.executable, '-c', script],
        cwd=ROOT,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr


def test_aarch64_yield_hint_resumes_standalone_execution() -> None:
    backend_library = _backend_library()
    if not backend_library.exists():
        pytest.skip(f'Hedgehog backend library not found: {backend_library}')

    script = r'''
from threading import Timer

from qemu.hedgehog import Hedgehog, HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM
from qemu.hedgehog.constants import QEMU_HEDGEHOG_RUN_STOP_REQUESTED

code = bytes.fromhex(
    '3f2003d5'  # yield
    '400580d2'  # mov x0, #0x2a
    '00000014'  # b .
)

emu = Hedgehog(HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM, cpu_type='max')
emu.qemu_set_aarch64_reset_state(current_el=3, secure=True)
emu.mem_map(0, 0x1000)
emu.mem_write(0, code)
emu.qemu_set_pc(0)
emu.qemu_reset_stop()
timer = Timer(0.1, emu.emu_stop)
timer.start()
try:
    run_result, cpu_exit = emu.qemu_run(0)
finally:
    timer.cancel()

assert run_result == QEMU_HEDGEHOG_RUN_STOP_REQUESTED, (run_result, cpu_exit)
assert emu.reg_read(0) == 0x2a
assert emu.qemu_get_pc() == 8
'''
    env = os.environ.copy()
    env['PYTHONPATH'] = str(ROOT / 'python')
    env['QEMU_HEDGEHOG_BACKEND_LIBRARY'] = str(backend_library)

    result = subprocess.run(
        [sys.executable, '-c', script],
        cwd=ROOT,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr


def test_aarch64_arm_diagnostics_capture_smc_eret_state() -> None:
    backend_library = _backend_library()
    if not backend_library.exists():
        pytest.skip(f'Hedgehog backend library not found: {backend_library}')

    script = r'''
from qemu.hedgehog import Hedgehog, HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM
from qemu.hedgehog.constants import QEMU_HEDGEHOG_RUN_BUDGET_EXHAUSTED

code = bytearray(0x1000)
code[0x000:0x004] = bytes.fromhex('030000d4')  # smc #0
code[0x004:0x008] = bytes.fromhex('1f2003d5')  # nop
code[0x400:0x420] = bytes.fromhex(
    '0a113cd5'  # mrs x10, hcr_el2
    '4a0161b2'  # orr x10, x10, #0x80000000
    '0a111cd5'  # msr hcr_el2, x10
    '0a113ed5'  # mrs x10, scr_el3
    '4a0176b2'  # orr x10, x10, #0x400
    '0a111ed5'  # msr scr_el3, x10
    'df3f03d5'  # isb
    'e0039fd6'  # eret
)

emu = Hedgehog(HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM, cpu_type='max')
emu.qemu_set_aarch64_reset_state(current_el=1, secure=False)
emu.mem_map(0, 0x1000)
emu.mem_write(0, bytes(code))
emu.qemu_set_pc(0)

before = emu.qemu_arm_diagnostics()
assert before['current_el'] == 1
assert before['pc'] == 0
assert before['tpidr_el1'] == 0
assert before['generic_timer_count'] == 7
assert len(before['generic_timer_cval']) == 7
assert len(before['generic_timer_ctl']) == 7
assert len(before['generic_timer_enabled']) == 7
assert len(before['generic_timer_imask']) == 7
assert len(before['generic_timer_istatus']) == 7

run_result, cpu_exit = emu.qemu_run(1)
assert run_result == QEMU_HEDGEHOG_RUN_BUDGET_EXHAUSTED, (run_result, cpu_exit)

in_el3 = emu.qemu_arm_diagnostics()
assert in_el3['current_el'] == 3
assert in_el3['pc'] == 0x400
assert in_el3['elr_el3'] == 4
assert in_el3['spsr_el3'] & 0xf == 5
assert in_el3['esr_el3'] >> 26 == 0x17
assert in_el3['exception_syndrome'] >> 26 == 0x17
assert in_el3['exception_target_el'] == 3

run_result, cpu_exit = emu.qemu_run(8)
assert run_result == QEMU_HEDGEHOG_RUN_BUDGET_EXHAUSTED, (run_result, cpu_exit)

after_eret = emu.qemu_arm_diagnostics()
assert after_eret['current_el'] == 1
assert after_eret['pc'] == 4
assert after_eret['elr_el3'] == 4
assert after_eret['scr_el3'] & 0x400
assert after_eret['hcr_el2'] & 0x80000000
'''
    env = os.environ.copy()
    env['PYTHONPATH'] = str(ROOT / 'python')
    env['QEMU_HEDGEHOG_BACKEND_LIBRARY'] = str(backend_library)

    result = subprocess.run(
        [sys.executable, '-c', script],
        cwd=ROOT,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr


def test_standalone_native_timer_queue_runs_during_execution_and_idle() -> None:
    backend_library = _backend_library()
    if not backend_library.exists():
        pytest.skip(f'Hedgehog backend library not found: {backend_library}')
    script = r'''
import struct
import threading
import time
from qemu.hedgehog import Hedgehog, HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM
from qemu.hedgehog.constants import QEMU_HEDGEHOG_RUN_STOP_REQUESTED
emu = Hedgehog(HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM, cpu_type='cortex-a55')
emu.qemu_set_aarch64_reset_state(current_el=3, secure=True)
emu.qemu_set_aarch64_cp_reg_value(3, 3, 14, 0, 0, reset_value=26000000)
emu.mem_map(0x1000, 0x1000)
# Guest writes TVAL/CTL, then loops. A separate guest read observes CTL.
emu.mem_write(0x1000, struct.pack('<3I', 0xd51be202, 0xd51be223, 0x14000000))
emu.mem_write(0x1100, struct.pack('<I', 0xd53be224))
emu.mem_write(0x1200, struct.pack('<2I', 0xd503207f, 0x14000000))
def program(ticks, ctl):
    emu.reg_write(2, ticks)
    emu.reg_write(3, ctl)
    emu.qemu_set_pc(0x1000)
    emu.qemu_reset_stop()
    emu.qemu_run(2)
def control():
    # Until timer outputs are connected, explicitly wake the halted CPU to
    # inspect status. DAIF masks exception entry; this does not prove IRQ wiring.
    halted = emu.qemu_arm_diagnostics()['halted']
    if halted:
        emu.qemu_set_hard_interrupt(True)
    emu.qemu_set_pc(0x1100)
    emu.qemu_reset_stop()
    emu.qemu_run(1)
    if halted:
        emu.qemu_set_hard_interrupt(False)
    return emu.reg_read(4, size=8)
def active(pc):
    emu.qemu_set_pc(pc)
    emu.qemu_reset_stop()
    timer = threading.Timer(0.08, emu.emu_stop)
    timer.start()
    assert emu.qemu_run(0)[0] == QEMU_HEDGEHOG_RUN_STOP_REQUESTED
    timer.join()
program(1300000, 1)  # 50 ms in guest time.
assert control() == 1
before = emu.qemu_virtual_clock_ns()
time.sleep(0.08)
assert emu.qemu_virtual_clock_ns() == before
assert control() == 1
active(0x1008)
assert control() == 5, 'native timer queue must update ISTATUS without explicit polling'
program(1300000, 3)  # Rearm, masked output; ISTATUS still expires.
assert control() == 3
active(0x1200)  # WFI must keep virtual time active and accept external stop.
assert control() == 7
program(1300000, 0)
active(0x1008)
assert control() == 0
# Exercise stop arriving before, during, and immediately after idle entry.
for iteration in range(32):
    emu.qemu_set_pc(0x1200)
    emu.qemu_reset_stop()
    timer = threading.Timer((iteration % 4) * 0.0001, emu.emu_stop)
    timer.start()
    assert emu.qemu_run(0)[0] == QEMU_HEDGEHOG_RUN_STOP_REQUESTED
    timer.join()
before = emu.qemu_virtual_clock_ns()
time.sleep(0.03)
assert emu.qemu_virtual_clock_ns() == before
emu.close()
'''
    env = os.environ.copy()
    env['PYTHONPATH'] = str(ROOT / 'python')
    env['QEMU_HEDGEHOG_BACKEND_LIBRARY'] = str(backend_library)
    result = subprocess.run(
        [sys.executable, '-c', script], cwd=ROOT, env=env,
        text=True, capture_output=True, check=False, timeout=15,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_native_timer_output_wakes_wfi_and_deasserts_outside_dispatcher() -> None:
    backend_library = _backend_library()
    if not backend_library.exists():
        pytest.skip(f'Hedgehog backend library not found: {backend_library}')
    script = r'''
import struct
import threading
from qemu.hedgehog import Hedgehog, HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM
from qemu.hedgehog.constants import QEMU_HEDGEHOG_RUN_STOP_REQUESTED
emu = Hedgehog(HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM, cpu_type='cortex-a55')
emu.qemu_set_aarch64_reset_state(current_el=3, secure=True)
emu.qemu_set_aarch64_cp_reg_value(3, 3, 14, 0, 0, reset_value=26000000)
owner = threading.get_ident()
events = []
def output(index, level):
    assert threading.get_ident() == owner
    events.append((index, level))
    emu.qemu_set_hard_interrupt(level)
emu.qemu_connect_cpu_output(0, output)
code = bytearray(0x1000)
code[:0x24] = struct.pack('<9I',
    0xd53e1101, 0xb27f0021, 0xd51e1101, 0xd5033fdf,
    0xd50342ff, 0xd51be202, 0xd51be223, 0xd503207f, 0x14000000)
code[0x280:0x28c] = struct.pack('<3I', 0xd2800540, 0xd51be23f, 0x14000000)
emu.mem_map(0, 0x1000)
emu.mem_write(0, code)
emu.reg_write(2, 520000)  # Native timer expires after 20 ms.
emu.reg_write(3, 1)
emu.qemu_set_pc(0)
timer = threading.Timer(0.08, emu.emu_stop)
timer.start()
assert emu.qemu_run(0)[0] == QEMU_HEDGEHOG_RUN_STOP_REQUESTED
timer.join()
assert emu.reg_read(0, size=8) == 42
assert emu.qemu_get_pc() == 0x288
assert events == [(0, True), (0, False)], events
try:
    emu.qemu_connect_cpu_output(1, output)
except Exception:
    pass
else:
    raise AssertionError('CPU output connections must be setup-only')
emu.close()
'''
    env = os.environ.copy()
    env['PYTHONPATH'] = str(ROOT / 'python')
    env['QEMU_HEDGEHOG_BACKEND_LIBRARY'] = str(backend_library)
    result = subprocess.run(
        [sys.executable, '-c', script], cwd=ROOT, env=env,
        text=True, capture_output=True, check=False, timeout=15,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_host_counter_frequency_rescales_native_timer_deadlines() -> None:
    backend_library = _backend_library()
    if not backend_library.exists():
        pytest.skip(f'Hedgehog backend library not found: {backend_library}')
    script = r'''
import ctypes, os, struct
from qemu.hedgehog import Hedgehog, HedgehogError, HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM
emu=Hedgehog(HEDGEHOG_ARCH_ARM64,HEDGEHOG_MODE_ARM,cpu_type='cortex-a55')
emu.qemu_set_aarch64_reset_state(current_el=3,secure=True)
emu.qemu_set_aarch64_cp_reg_value(3,3,14,0,0,reset_value=26000000)
# Both invalid live and reset frequency must fail before replacing the bank.
for reset, live in ((0, 26000000), (26000000, 0)):
    try:
        emu.qemu_set_aarch64_cp_reg_value(3, 3, 14, 0, 0,
                                        reset_value=reset, value=live)
    except HedgehogError:
        pass
    else:
        raise AssertionError('zero host frequency accepted')
emu.mem_map(0x1000,0x1000)
emu.mem_write(0x1000,struct.pack('<3I',0xd51be202,0xd51be223,0x14000000))
emu.reg_write(2,26000000);emu.reg_write(3,1);emu.qemu_set_pc(0x1000)
lib=ctypes.CDLL(os.environ['QEMU_HEDGEHOG_BACKEND_LIBRARY'])
lib.qemu_clock_deadline_ns_all.argtypes=[ctypes.c_int,ctypes.c_int]
lib.qemu_clock_deadline_ns_all.restype=ctypes.c_int64
from qemu.hedgehog import HEDGEHOG_HOOK_CODE
values=[]
def observe(*args):
    values.append(lib.qemu_clock_deadline_ns_all(1,-1))
emu.hook_add(HEDGEHOG_HOOK_CODE,observe,begin=0x1008,end=0x1008)
emu.qemu_run(3)

assert len(values)==1 and 800000000 < values[0] < 1050000000, values
# Guest CNTFRQ metadata writes must not retime the physical counter/timers.
emu.mem_write(0x1100, struct.pack('<2I', 0xd51be005, 0xd53be006))
emu.reg_write(5, 1000000)
emu.qemu_set_pc(0x1100)
emu.qemu_run(2)
assert emu.reg_read(6, size=8) == 1000000
emu.qemu_set_pc(0x1000)
emu.qemu_run(3)
assert len(values) == 2 and 800000000 < values[1] < 1050000000, values
emu.close()
'''
    env = os.environ.copy()
    env['PYTHONPATH'] = str(ROOT / 'python')
    env['QEMU_HEDGEHOG_BACKEND_LIBRARY'] = str(backend_library)
    result = subprocess.run(
        [sys.executable, '-c', script], cwd=ROOT, env=env,
        text=True, capture_output=True, check=False, timeout=15,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_standalone_virtual_device_timer_lifecycle() -> None:
    backend_library = _backend_library()
    if not backend_library.exists():
        pytest.skip(f'Hedgehog backend library not found: {backend_library}')
    script = r'''
import struct, threading, time
from qemu.hedgehog import Hedgehog, HedgehogError, HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM
from qemu.hedgehog.constants import QEMU_HEDGEHOG_RUN_STOP_REQUESTED
emu = Hedgehog(HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM, cpu_type='cortex-a55')
emu.mem_map(0, 4096)
emu.mem_write(0, struct.pack('<2I', 0xd503207f, 0x14000000))
owner = threading.get_ident()
events = []
def expired():
    assert threading.get_ident() == owner
    events.append(emu.qemu_virtual_clock_ns())
emu.qemu_connect_virtual_timer(expired)
emu.qemu_arm_virtual_timer(emu.qemu_virtual_clock_ns() + 20_000_000)
time.sleep(0.03)
assert not events
# Cancellation suppresses the pending callback, including across WFI.
emu.qemu_arm_virtual_timer(None)
def run():
    emu.qemu_reset_stop()
    stopper = threading.Timer(0.05, emu.emu_stop)
    stopper.start()
    assert emu.qemu_run(0)[0] == QEMU_HEDGEHOG_RUN_STOP_REQUESTED
    stopper.join()
run()
assert not events
try:
    emu.qemu_connect_virtual_timer(expired)
except HedgehogError:
    pass
else:
    raise AssertionError('late timer connection accepted')
deadline = emu.qemu_virtual_clock_ns() + 10_000_000
emu.qemu_arm_virtual_timer(deadline)
run()  # Callback must be dispatched on the run thread even from halted reentry.
assert len(events) == 1 and events[0] >= deadline
emu.qemu_arm_virtual_timer(emu.qemu_virtual_clock_ns() + 10_000_000)
emu.qemu_arm_virtual_timer(None)
run()
assert len(events) == 1
emu.close()
'''
    env = os.environ.copy()
    env['PYTHONPATH'] = str(ROOT / 'python')
    env['QEMU_HEDGEHOG_BACKEND_LIBRARY'] = str(backend_library)
    result = subprocess.run(
        [sys.executable, '-c', script], cwd=ROOT, env=env,
        text=True, capture_output=True, check=False, timeout=15,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_aarch64_system_call_observer_reports_native_returns() -> None:
    backend_library = _backend_library()
    if not backend_library.exists():
        pytest.skip(f'Hedgehog backend library not found: {backend_library}')

    script = r'''
import struct
import threading
import os
from qemu.hedgehog import Hedgehog, HedgehogError, HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM
from qemu.hedgehog.constants import QEMU_HEDGEHOG_RUN_STOP_REQUESTED

owner = threading.get_ident()
instruction = os.environ['HEDGEHOG_SYSTEM_CALL_INSTRUCTION']
opcode, source_el, target_el, call_pc, vector_pc = {
    'svc': (0xd4001561, 3, 3, 0, 0x200),
    'hvc': (0xd4001562, 3, 3, 0xc, 0x200),
    'smc': (0xd4001563, 3, 3, 0, 0x200),
}[instruction]
emu = Hedgehog(HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM, cpu_type='cortex-a55')
emu.qemu_set_aarch64_reset_state(current_el=3, secure=True)
emu.mem_map(0, 0x1000)
code = bytearray(0x1000)
if instruction == 'hvc':
    # EL3.HCE is consulted by pre_hvc. Configure it architecturally before
    # the HVC so this test observes a delivered call rather than an UNDEF.
    struct.pack_into(
        '<3I', code, 0,
        0xd2802001,  # mov x1, #0x100 (SCR_EL3.HCE)
        0xd51e1101,  # msr scr_el3, x1
        0xd5033fdf,  # isb
    )
struct.pack_into('<3I', code, call_pc, opcode, 0xd503207f, 0x14000000)
struct.pack_into('<2I', code, vector_pc, 0xd2800840, 0xd69f03e0)
emu.mem_write(0, code)
emu.reg_write(0, 0x1234)
events = []
def observe(event):
    assert threading.get_ident() == owner
    events.append(event)
emu.qemu_connect_system_call_observer(observe)
emu.qemu_set_pc(0)
timer = threading.Timer(0.03, emu.emu_stop)
timer.start()
try:
    assert emu.qemu_run(0)[0] == QEMU_HEDGEHOG_RUN_STOP_REQUESTED
finally:
    timer.cancel()
    timer.join()
assert len(events) == 2, (instruction, events)
request, complete = events
assert request.phase == 'request'
assert complete.phase == 'complete'
assert request.instruction == complete.instruction == instruction
assert request.sequence == complete.sequence == 1
assert request.pc == call_pc and request.return_pc == call_pc + 4
assert request.source_el == source_el and request.immediate == 0xab
assert request.target_el is None
assert request.registers[0] == 0x1234
assert complete.target_el == target_el
assert complete.return_el == source_el
assert complete.registers[0] == 0x42
try:
    emu.qemu_connect_system_call_observer(observe)
except HedgehogError:
    pass
else:
    raise AssertionError('late system-call observer connection accepted')
emu.close()
'''
    env = os.environ.copy()
    env['PYTHONPATH'] = str(ROOT / 'python')
    env['QEMU_HEDGEHOG_BACKEND_LIBRARY'] = str(backend_library)
    for instruction in ('svc', 'hvc', 'smc'):
        child_env = env.copy()
        child_env['HEDGEHOG_SYSTEM_CALL_INSTRUCTION'] = instruction
        result = subprocess.run(
            [sys.executable, '-c', script], cwd=ROOT, env=child_env,
            text=True, capture_output=True, check=False, timeout=15,
        )
        assert result.returncode == 0, (
            f'{instruction}: {result.stdout}{result.stderr}'
        )


# Cover every pair of options and both all-disabled/all-enabled paths.
@pytest.mark.parametrize('budget,pair,stop_at_marker,stop_at_write,alias', [
    (0, False, False, False, False),
    (8, True, True, True, True),
    (8, True, True, False, False),
    (8, False, False, True, True),
    (0, True, False, True, False),
    (0, False, True, False, True),
])
def test_aarch64_marker_on_watched_store_retires_once(
    budget: int, pair: bool, stop_at_marker: bool, stop_at_write: bool, alias: bool,
) -> None:
    _run_native_script(
        f'budget={budget}\npair={pair}\nstop_at_marker={stop_at_marker}\n'
        f'stop_at_write={stop_at_write}\nalias={alias}\n' + r'''
import ctypes
import struct
from qemu.hedgehog import Hedgehog, HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM
from qemu.hedgehog.constants import QEMU_HEDGEHOG_RUN_STOP_REQUESTED

emu = Hedgehog(HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM, cpu_type='cortex-a55')
emu.mem_map(0, 0x1000)
address = 0x1000
if alias:
    backing = ctypes.create_string_buffer(0x1000)
    pointer = ctypes.addressof(backing)
    emu.mem_map_ptr(0x1000, 0x1000, 7, pointer)
    emu.mem_map_ptr(0x3000, 0x1000, 7, pointer)
    address = 0x3000
else:
    emu.mem_map(0x1000, 0x1000)
old = struct.pack('<QQ', 0x1122334455667788, 0x99aabbccddeeff00)
new = struct.pack('<QQ', 0x0123456789abcdef, 0xfedcba9876543210)
emu.mem_write(0x1000, old)
emu.reg_write(0, address)
emu.reg_write(2, int.from_bytes(new[:8], 'little'))
emu.reg_write(3, int.from_bytes(new[8:], 'little'))
# LDXP/STXP or LDR/STR; add x7,x7,#1; nop. Mark the watched store itself.
load, store = (0xc87f1404, 0xc8260c02) if pair else (0xf9400004, 0xf9000002)
emu.mem_write(0, struct.pack('<4I', load, store, 0x910004e7, 0xd503201f))
markers, writes = [], []
def marker(pc):
    if pc == 12:
        return True
    markers.append((pc, bytes(emu.mem_read(0x1000, 16))))
    return stop_at_marker and len(markers) == 1

def written(pc):
    writes.append((pc, emu.qemu_last_write_watchpoint_address(),
                   bytes(emu.mem_read(0x1000, 16)), emu.reg_read(6, size=8)))
    return stop_at_write

emu.qemu_connect_instruction_markers((4, 12), marker)
emu.qemu_connect_write_watchpoint(address, 16 if pair else 8, written)
for _ in range(3):
    assert emu.qemu_run(budget)[0] == QEMU_HEDGEHOG_RUN_STOP_REQUESTED
    pc = emu.qemu_get_pc()
    if pc == 12:
        break
    assert pc in (4, 8)
    emu.qemu_reset_stop()
else:
    raise AssertionError('store did not retire after marker/watchpoint resume')
expected = new if pair else new[:8] + old[8:]
assert markers == [(4, old)] * (2 if stop_at_marker else 1)
assert writes == [(8, address, expected, 0)]
assert emu.qemu_get_pc() == 12
assert emu.reg_read(7, size=8) == 1
assert emu.mem_read(0x1000, 16) == expected
assert emu.mem_read(address, 16) == expected
emu.close()
''')
