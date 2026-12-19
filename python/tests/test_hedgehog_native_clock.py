# SPDX-License-Identifier: GPL-2.0-or-later
"""Fresh-process synthetic proofs of the instruction-accounted shared clock."""

import os
from pathlib import Path
import subprocess
import sys

import pytest


ROOT = Path(__file__).resolve().parents[2]


def _run(script: str) -> None:
    library = Path(os.environ.get('QEMU_HEDGEHOG_BACKEND_LIBRARY',
                                  ROOT / 'build/libqemu-hedgehog-backend.so'))
    if not library.exists():
        pytest.skip('native backend has not been built')
    env = dict(os.environ, PYTHONPATH=str(ROOT / 'python'),
               QEMU_HEDGEHOG_BACKEND_LIBRARY=str(library.resolve()))
    result = subprocess.run([sys.executable, '-c', script], cwd=ROOT, env=env,
                            text=True, capture_output=True, timeout=20)
    assert result.returncode == 0, result.stdout + result.stderr


SETUP = r'''
import ctypes, os, struct, threading, time
from qemu.hedgehog import Hedgehog, HedgehogError, constants as c
emu = Hedgehog(c.HEDGEHOG_ARCH_ARM64, 0, cpu_type='max',
               deterministic_clock={'domain_id': 17, 'epoch': 2, 'shift': 2})
emu.qemu_set_aarch64_reset_state(current_el=3, secure=True)
emu.mem_map(0, 4096)
'''


def test_partitions_host_pauses_external_work_and_snapshot_replay() -> None:
    _run(SETUP + r'''
emu.mem_write(0, struct.pack('<4I', 0x91000400, 0x91000800, 0x91000c00, 0x14000000))
initial = emu.qemu_deterministic_clock_state()
assert initial['clock_ns'] == initial['instruction_count'] == 0
for budget in (1, 2):
    assert emu.qemu_run(budget)[0] == c.QEMU_HEDGEHOG_RUN_BUDGET_EXHAUSTED
    state = emu.qemu_deterministic_clock_state()
    time.sleep(0.02)
    assert emu.qemu_deterministic_clock_state() == state
assert state['instruction_count'] == 3 and state['clock_ns'] == 12
emu.qemu_validate_deterministic_clock(initial)  # Historical count need not match.
emu.qemu_restore_deterministic_clock(initial)
emu.qemu_set_pc(0)
emu.reg_write(0, 0)
assert emu.qemu_run(3)[0] == c.QEMU_HEDGEHOG_RUN_BUDGET_EXHAUSTED
assert emu.qemu_deterministic_clock_state() == state
assert emu.reg_read(0, size=8) == 6
emu.qemu_advance_external_clock(7)
external = emu.qemu_deterministic_clock_state()
assert external['instruction_count'] == 3
assert external['external_instructions'] == 7
assert external['clock_ns'] == 40 and external['bias_ns'] == 28
emu.qemu_restore_deterministic_clock(state)
emu.qemu_advance_external_clock(7)
assert emu.qemu_deterministic_clock_state() == external
for key, value in [('version', 0), ('mode', 0), ('domain_id', 18), ('epoch', 1),
                   ('shift', 1), ('size', 8), ('clock_ns', 39), ('bias_ns', 29),
                   ('idle_ns', 1), ('instruction_count', (1 << 63) - 1)]:
    bad = dict(external, **{key: value})
    for operation in (emu.qemu_validate_deterministic_clock,
                       emu.qemu_restore_deterministic_clock):
        try:
            operation(bad)
        except HedgehogError:
            pass
        else:
            raise AssertionError((key, value))
        assert emu.qemu_deterministic_clock_state() == external
for operation in (lambda: emu.qemu_advance_external_clock(1 << 63),
                   lambda: emu.qemu_advance_external_clock(True),
                   lambda: emu.qemu_restore_deterministic_clock({'version': 1})):
    try:
        operation()
    except HedgehogError:
        pass
    else:
        raise AssertionError('malformed clock input accepted')
    assert emu.qemu_deterministic_clock_state() == external
emu.close()
''')


def test_interrupt_entry_does_not_spend_counted_instruction_budget() -> None:
    _run(SETUP + r'''
emu.mem_write(0, bytes.fromhex(
    '01113ed5'  # MRS X1,SCR_EL3
    '21007fb2'  # ORR X1,X1,#2: route IRQ to EL3
    '01111ed5'  # MSR SCR_EL3,X1
    'df3f03d5'  # ISB
    'ff4203d5'  # MSR DAIFClr,#2
))
emu.mem_write(0x280, bytes.fromhex('400580d200000014'))  # MOV X0,#42; B .
assert emu.qemu_run_interruptible(5)[0] == c.QEMU_HEDGEHOG_RUN_BUDGET_EXHAUSTED
before = emu.qemu_deterministic_clock_state()
emu.qemu_set_hard_interrupt(True)
assert emu.qemu_run_interruptible(1)[0] == c.QEMU_HEDGEHOG_RUN_BUDGET_EXHAUSTED
after = emu.qemu_deterministic_clock_state()
assert after['instruction_count'] == before['instruction_count'] + 1
assert after['clock_ns'] == before['clock_ns'] + 4
assert emu.reg_read(0, size=8) == 42
assert emu.qemu_get_pc() == 0x284
emu.close()
''')


def test_mmio_reads_are_observational_and_external_domain_cannot_run_concurrently() -> None:
    _run(SETUP + r'''
samples = []
def read(offset, size):
    one = emu.qemu_deterministic_clock_state()
    time.sleep(0.01)
    assert emu.qemu_deterministic_clock_state() == one
    try:
        emu.qemu_advance_external_clock(1)
    except HedgehogError:
        pass
    else:
        raise AssertionError('concurrent external execution accepted')
    samples.append(one['clock_ns'])
    return one['clock_ns']
emu.mem_map_mmio(0x1000, 4096, read, lambda *args: None)
emu.reg_write(0, 0x1000)
emu.mem_write(0, struct.pack('<4I', 0xf9400001, 0xf9400002, 0xf9400003, 0x14000000))
emu.qemu_run(3)
assert len(samples) == 3
assert samples[1] - samples[0] == samples[2] - samples[1] == 4
assert emu.qemu_deterministic_clock_state()['instruction_count'] == 3
emu.close()
''')


def test_wfi_idle_deadlines_cancellation_and_no_automatic_warp() -> None:
    _run(SETUP + r'''
emu.mem_write(0, struct.pack('<3I', 0xd503201f, 0xd503207f, 0x14000000))
events = []
emu.qemu_connect_virtual_timer(lambda: events.append(emu.qemu_virtual_clock_ns()))
emu.qemu_arm_virtual_timer(1000)
emu.qemu_run(1)
assert emu.qemu_deterministic_clock_state()['clock_ns'] == 4
time.sleep(0.02)
emu.qemu_events_poll()
assert emu.qemu_deterministic_clock_state()['clock_ns'] == 4
assert emu.qemu_run(0)[0] == c.QEMU_HEDGEHOG_RUN_HALTED
waiting = emu.qemu_deterministic_clock_state()
assert waiting['clock_ns'] == 8 and waiting['idle_ns'] == 0
emu.qemu_advance_external_clock(3)
assert emu.qemu_deterministic_clock_state()['clock_ns'] == 20
time.sleep(0.02)
assert emu.qemu_run(0)[0] == c.QEMU_HEDGEHOG_RUN_HALTED
assert emu.qemu_deterministic_clock_state()['clock_ns'] == 20
assert emu.qemu_advance_idle_clock(500)
assert emu.qemu_deterministic_clock_state()['clock_ns'] == 500
assert not events
assert emu.qemu_advance_idle_clock(2000)  # Native timer is earlier.
at_timer = emu.qemu_deterministic_clock_state()
assert at_timer['clock_ns'] == 1000 and at_timer['idle_ns'] == 980
assert emu.qemu_run(0)[0] == c.QEMU_HEDGEHOG_RUN_HALTED
assert events == [1000]
emu.qemu_arm_virtual_timer(1200)
emu.qemu_arm_virtual_timer(None)
assert not emu.qemu_advance_idle_clock()
time.sleep(0.02)
emu.qemu_events_poll()
assert emu.qemu_deterministic_clock_state() == at_timer
assert not emu.qemu_advance_idle_clock()
emu.close()
''')


def test_unbounded_run_delivers_actual_irq_after_idle_and_timeout_cancels() -> None:
    _run(SETUP + r'''
code = bytearray(4096)
code[:0x1c] = bytes.fromhex('01113ed521007fb201111ed5df3f03d5ff4203d57f2003d51f2003d5')
code[0x280:0x288] = bytes.fromhex('400580d200000014')
emu.mem_write(0, code)
emu.qemu_connect_instruction_markers([0x284], lambda pc: True)
assert emu.qemu_run(0)[0] == c.QEMU_HEDGEHOG_RUN_HALTED
wait = emu.qemu_deterministic_clock_state()
assert emu.qemu_advance_idle_clock(1000)
emu.qemu_set_hard_interrupt(True)
assert emu.qemu_run(0)[0] == c.QEMU_HEDGEHOG_RUN_STOP_REQUESTED
assert emu.reg_read(0) == 42 and emu.qemu_get_pc() == 0x284
assert emu.qemu_deterministic_clock_state()['instruction_count'] > wait['instruction_count']
emu.qemu_set_hard_interrupt(False)
emu.qemu_reset_stop()
emu.qemu_set_pc(0x300)
emu.mem_write(0x300, struct.pack('<I', 0x14000000))
stopper = threading.Timer(0.03, emu.emu_stop)
stopper.start()
try:
    assert emu.qemu_run(0)[0] == c.QEMU_HEDGEHOG_RUN_STOP_REQUESTED
finally:
    stopper.cancel()
stopped = emu.qemu_deterministic_clock_state()
time.sleep(0.02)
assert emu.qemu_deterministic_clock_state() == stopped
emu.close()
''')


@pytest.mark.parametrize('wait', [False, True])
def test_architectural_timer_drives_irq_on_shared_instruction_clock(wait: bool) -> None:
    _run(SETUP + f'wait = {wait!r}\n' + r'''
emu.qemu_set_aarch64_cp_reg_value(3, 3, 14, 0, 0, reset_value=26000000)
events = []
def output(index, level):
    events.append((index, level))
    emu.qemu_set_hard_interrupt(level)
emu.qemu_connect_cpu_output(0, output)
code = bytearray(4096)
code[:0x24] = struct.pack('<9I',
    0xd53e1101, 0xb27f0021, 0xd51e1101, 0xd5033fdf,
    0xd50342ff, 0xd51be202, 0xd51be223,
    0xd503207f if wait else 0xd503201f, 0x14000000)
code[0x280:0x28c] = struct.pack('<3I', 0xd2800540, 0xd51be23f, 0x14000000)
emu.mem_write(0, code)
emu.reg_write(2, 26)
emu.reg_write(3, 1)
emu.qemu_connect_instruction_markers([0x288], lambda pc: True)
result, reason = emu.qemu_run(0)
if wait:
    assert result == c.QEMU_HEDGEHOG_RUN_HALTED, (result, reason)
    before = emu.qemu_deterministic_clock_state()
    time.sleep(0.02)
    emu.qemu_events_poll()
    assert emu.qemu_deterministic_clock_state() == before
    assert emu.qemu_advance_idle_clock()
    result, reason = emu.qemu_run(0)
assert result == c.QEMU_HEDGEHOG_RUN_STOP_REQUESTED, (result, reason)
assert emu.reg_read(0, size=8) == 42
assert events == [(0, True), (0, False)], events
state = emu.qemu_deterministic_clock_state()
assert 0 < state['clock_ns'] < 100000
assert bool(state['idle_ns']) == wait
emu.close()
''')


def test_clock_observation_at_safe_block_boundary_and_concurrent_host_rejection() -> None:
    _run(SETUP + r'''
emu.mem_write(0, struct.pack('<I', 0x14000000))
seen = threading.Event()
rejected = []
def hook(uc, pc, size, data):
    if not seen.is_set():
        state = emu.qemu_deterministic_clock_state()
        assert emu.qemu_deterministic_clock_state() == state
        seen.set()
emu.hook_add(c.HEDGEHOG_HOOK_BLOCK, hook)
def other():
    assert seen.wait(2)
    for operation in (emu.qemu_deterministic_clock_state,
                       lambda: emu.qemu_advance_external_clock(1),
                       lambda: emu.qemu_advance_idle_clock(1000)):
        try:
            operation()
        except HedgehogError:
            rejected.append(True)
        else:
            raise AssertionError('concurrent observer/mutator accepted')
    emu.emu_stop()
thread = threading.Thread(target=other)
thread.start()
assert emu.qemu_run(0)[0] == c.QEMU_HEDGEHOG_RUN_STOP_REQUESTED
thread.join()
assert len(rejected) == 3
assert emu.qemu_deterministic_clock_state()['external_instructions'] == 0
emu.close()
''')


def test_clock_owner_setup_and_timer_restore_reject_before_mutation() -> None:
    _run(SETUP + r'''
from qemu.hedgehog.backend import _call_bool_with_error
lib = emu._backend._lib
before = emu.qemu_deterministic_clock_state()
ok, detail = _call_bool_with_error(
    lib, lib.hedgehog_backend_configure_deterministic_clock, 18, 3, 1)
assert not ok and detail
assert emu.qemu_deterministic_clock_state() == before
# Exercise the native C owner guard independently of Python's singleton guard.
error = ctypes.c_void_p()
other = lib.hedgehog_backend_new(b'max', ctypes.byref(error))
assert not other and error.value
lib.error_free(error)
assert emu.qemu_deterministic_clock_state() == before
diagnostics = emu.qemu_arm_diagnostics()
try:
    emu.qemu_restore_arm_generic_timers(
        virtual_clock_ns=1, cvals=[0]*7, controls=[0]*7)
except HedgehogError:
    pass
else:
    raise AssertionError('timer helper changed the master clock')
assert emu.qemu_deterministic_clock_state() == before
assert emu.qemu_arm_diagnostics() == diagnostics
emu.close()
''')


def test_stale_cpu_tls_cannot_admit_a_concurrent_host_observer() -> None:
    _run(SETUP + r'''
emu.mem_write(0, struct.pack('<I', 0x14000000))
seen = threading.Event()
done = threading.Event()
def hook(uc, pc, size, data):
    if not seen.is_set():
        seen.set()
        assert done.wait(2)
emu.hook_add(c.HEDGEHOG_HOOK_BLOCK, hook)
lib = emu._backend._lib
lib.hedgehog_backend_cpu.argtypes = [ctypes.c_void_p]
lib.hedgehog_backend_cpu.restype = ctypes.c_void_p
cpu = lib.hedgehog_backend_cpu(emu._backend._handle)
rejections = []
def other():
    assert seen.wait(2)
    # Simulate stale host TLS without attempting unsupported TCG-thread
    # migration or changing guest architectural state.
    tls = ctypes.c_void_p.in_dll(lib, 'current_cpu')
    previous = tls.value
    tls.value = cpu
    try:
        for operation in (emu.qemu_deterministic_clock_state,
                           emu.qemu_virtual_clock_ns,
                           lambda: emu.qemu_advance_external_clock(1)):
            try:
                operation()
            except HedgehogError:
                rejections.append(True)
            else:
                raise AssertionError('stale CPU TLS admitted a concurrent host')
    finally:
        tls.value = previous
        done.set()
        emu.emu_stop()
thread = threading.Thread(target=other)
thread.start()
assert emu.qemu_run(0)[0] == c.QEMU_HEDGEHOG_RUN_STOP_REQUESTED
thread.join(2)
assert len(rejections) == 3
assert emu.qemu_deterministic_clock_state()['external_instructions'] == 0
emu.close()
''')


@pytest.mark.parametrize('deterministic', [False, True])
def test_broadcast_tlbi_loop_preserves_owner_and_real_guest_results(deterministic) -> None:
    _run(f'deterministic = {deterministic!r}\n' + r'''
import hashlib, os, threading
from qemu.hedgehog import Hedgehog, constants as c
clock = {'domain_id': 41, 'epoch': 1, 'shift': 3} if deterministic else None
emu = Hedgehog(c.HEDGEHOG_ARCH_ARM64, 0, cpu_type='max', deterministic_clock=clock)
emu.qemu_set_aarch64_reset_state(current_el=3, secure=True)
identity = emu.qemu_native_library_identity()
with open(os.environ['QEMU_HEDGEHOG_BACKEND_LIBRARY'], 'rb') as source:
    actual = source.read()
assert identity == {'name': os.path.basename(os.environ['QEMU_HEDGEHOG_BACKEND_LIBRARY']),
                    'size': len(actual), 'sha256': hashlib.sha256(actual).hexdigest()}
identity['name'] = 'caller-owned-copy'
assert emu.qemu_native_library_identity()['name'] != identity['name']
emu.mem_map(0, 4096)
# MOV X0,#4096; TLBI ALLE1IS; SUBS X0,X0,#1; B.NE 4; MOV X1,#42; B .
emu.mem_write(0, bytes.fromhex('000082d29f830cd5000400f1c1ffff54410580d200000014'))
emu.qemu_connect_instruction_markers([20], lambda pc: True)
stopper = threading.Timer(4, emu.emu_stop)
stopper.start()
try:
    assert emu.qemu_run(0)[0] == c.QEMU_HEDGEHOG_RUN_STOP_REQUESTED
finally:
    stopper.cancel()
assert emu.qemu_get_pc() == 20
assert emu.reg_read(0, size=8) == 0 and emu.reg_read(1, size=8) == 42
if deterministic:
    state = emu.qemu_deterministic_clock_state()
    assert state['instruction_count'] == 12290
    assert state['clock_ns'] == 98320 and state['idle_ns'] == 0
emu.close()
''')


@pytest.mark.parametrize('cancel', [False, True])
def test_admitted_real_qemu_work_precedes_direct_claim_or_cancellation(cancel) -> None:
    _run(f'cancel = {cancel!r}\n' + r'''
import ctypes, threading, time
from qemu.hedgehog import Hedgehog, HedgehogError, constants as c
emu = Hedgehog(c.HEDGEHOG_ARCH_ARM64, 0, cpu_type='max',
               deterministic_clock={'domain_id': 43, 'epoch': 1, 'shift': 3})
emu.qemu_set_aarch64_reset_state(current_el=3, secure=True)
emu.mem_map(0, 4096)
emu.mem_write(0, bytes.fromhex('400580d27f2003d5'))  # MOV X0,#42; WFI
initial = emu.qemu_deterministic_clock_state()
lib = emu._backend._lib
lib.hedgehog_backend_cpu.argtypes = [ctypes.c_void_p]
lib.hedgehog_backend_cpu.restype = ctypes.c_void_p
cpu = lib.hedgehog_backend_cpu(emu._backend._handle)
lib.bql_lock_impl.argtypes = [ctypes.c_char_p, ctypes.c_int]
lib.bql_lock_impl.restype = None
lib.bql_unlock.argtypes = []
lib.bql_unlock.restype = None
for name in ('hedgehog_exec_hook_cpu_work_active',
             'hedgehog_exec_hook_direct_run_active'):
    getattr(lib, name).argtypes = [ctypes.c_void_p]
    getattr(lib, name).restype = ctypes.c_bool
lib.qemu_clock_get_ns.argtypes = [ctypes.c_int]
lib.qemu_clock_get_ns.restype = ctypes.c_int64
class WorkData(ctypes.Union):
    _fields_ = [('host_int', ctypes.c_int), ('host_ulong', ctypes.c_ulong),
                ('host_ptr', ctypes.c_void_p), ('target_ptr', ctypes.c_uint64)]
Work = ctypes.CFUNCTYPE(None, ctypes.c_void_p, WorkData)
started, release, finished = threading.Event(), threading.Event(), threading.Event()
errors = []
@Work
def work(actual_cpu, data):
    # Actual queued QEMU maintenance work, held at its normal BQL-free
    # exclusive boundary. It never reads or writes guest architectural state.
    if actual_cpu != cpu:
        errors.append('wrong work CPU')
    started.set()
    if not release.wait(3):
        errors.append('work release timed out')
    finished.set()
lib.async_safe_run_on_cpu.argtypes = [ctypes.c_void_p, Work, WorkData]
lib.async_safe_run_on_cpu.restype = None
lib.bql_lock_impl(b'native-work-test', 1)
try:
    lib.async_safe_run_on_cpu(cpu, work, WorkData())
finally:
    lib.bql_unlock()
assert started.wait(2)
assert lib.hedgehog_exec_hook_cpu_work_active(cpu)
for operation in (emu.qemu_arm_wait_state, emu.qemu_clear_exclusive_reservation,
                   lambda: emu.qemu_validate_deterministic_clock(initial)):
    try:
        operation()
    except HedgehogError:
        pass
    else:
        raise AssertionError('popped in-flight CPU work admitted as quiescent')
def observer():
    try:
        time.sleep(0.02)
        assert lib.hedgehog_exec_hook_cpu_work_active(cpu)
        assert not lib.hedgehog_exec_hook_direct_run_active(cpu)
        assert lib.qemu_clock_get_ns(1) == 0
        if cancel:
            emu.emu_stop()
        else:
            release.set()
    except BaseException as error:
        errors.append(str(error))
        release.set()
        emu.emu_stop()
thread = threading.Thread(target=observer)
thread.start()
result, reason = emu.qemu_run(0)
thread.join(2)
if cancel:
    assert result == c.QEMU_HEDGEHOG_RUN_STOP_REQUESTED, (result, reason)
    assert not lib.hedgehog_exec_hook_direct_run_active(cpu)
    assert emu.qemu_deterministic_clock_state() == initial
    assert emu.qemu_get_pc() == 0 and emu.reg_read(0, size=8) == 0
    release.set()
else:
    assert result == c.QEMU_HEDGEHOG_RUN_HALTED, (result, reason)
assert finished.wait(2)
deadline = time.monotonic() + 2
while lib.hedgehog_exec_hook_cpu_work_active(cpu):
    assert time.monotonic() < deadline
    time.sleep(0.001)
if cancel:
    emu.qemu_reset_stop()
    assert emu.qemu_run(0)[0] == c.QEMU_HEDGEHOG_RUN_HALTED
assert emu.reg_read(0, size=8) == 42 and emu.qemu_get_pc() == 8
assert emu.qemu_deterministic_clock_state()['instruction_count'] == 2
assert not errors, errors
emu.close()
''')
