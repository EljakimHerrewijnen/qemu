"""Exclusive reservation invalidation at stopped and owner I/O boundaries."""

import os
from pathlib import Path
import subprocess
import sys

import pytest


ROOT = Path(__file__).resolve().parents[2]


def run_native(script: str, *, non_arm: bool = False) -> None:
    variable = ('QEMU_HEDGEHOG_TEST_NON_ARM_LIBRARY' if non_arm
                else 'QEMU_HEDGEHOG_BACKEND_LIBRARY')
    configured = os.environ.get(variable)
    if not configured:
        pytest.skip(f'{variable} must select the exact reviewed library')
    library = Path(configured).resolve(strict=True)
    environment = dict(os.environ, PYTHONPATH=str(ROOT / 'python'),
                       PYTHONDONTWRITEBYTECODE='1',
                       QEMU_HEDGEHOG_BACKEND_LIBRARY=str(library))
    result = subprocess.run([sys.executable, '-B', '-c', script], cwd=ROOT,
                            env=environment, capture_output=True, text=True,
                            timeout=20)
    assert result.returncode == 0, result.stdout + result.stderr


SETUP = r'''
import struct, threading, time
from qemu.hedgehog import Hedgehog, HedgehogError, constants
emulator = Hedgehog(constants.HEDGEHOG_ARCH_ARM64, 0, cpu_type='max',
    deterministic_clock={'domain_id': 47, 'epoch': 1, 'shift': 3})
emulator.qemu_set_aarch64_reset_state(current_el=3, secure=True)
emulator.mem_map(0, 0x2000)
emulator.mem_write(0, struct.pack('<3I', 0x885f7c01, 0x88027c03, 0xd503207f))
emulator.mem_write(0x1000, struct.pack('<I', 0x11))
emulator.reg_write(0, 0x1000)
emulator.reg_write(3, 0x22)
deadline = time.monotonic() + 2
while True:
    try:
        emulator.qemu_clear_exclusive_reservation()
        emulator.qemu_arm_wait_state()
        break
    except HedgehogError as error:
        if error.message not in (
            'exclusive reservation clear has active CPU work',
            'exclusive reservation clear requires an uncontended BQL or existing BQL ownership',
            'ARM wait state has pending CPU reset or queued work',
        ):
            raise
        assert time.monotonic() < deadline
        time.sleep(0.001)

def capture():
    return (emulator.qemu_get_pc(),
            tuple(emulator.reg_read(index, size=8) for index in range(32)),
            emulator.reg_read(33, size=4), emulator.mem_read(0, 0x2000),
            emulator.qemu_arm_diagnostics(), emulator.qemu_arm_wait_state(),
            emulator.qemu_deterministic_clock_state())

def run_instructions(count):
    emulator.qemu_reset_stop()
    result = emulator.qemu_run(count)
    assert result[0] == constants.QEMU_HEDGEHOG_RUN_BUDGET_EXHAUSTED, result
'''


@pytest.mark.parametrize('writes', [[],
    [(0x1000, '33000000'), (0x1000, '11000000')],
    [(0x1001, 'ff')]], ids=['no-write', 'aba', 'partial-overlap'])
def test_clear_forces_failure_without_other_mutation_and_new_load_recovers(writes) -> None:
    run_native(SETUP + f'writes = {writes!r}\n' + r'''
run_instructions(1)
assert emulator.qemu_get_pc() == 4
assert emulator.reg_read(1, size=8) == 0x11
for address, payload in writes:
    emulator.mem_write(address, bytes.fromhex(payload))
before = capture()
emulator.qemu_clear_exclusive_reservation()
emulator.qemu_clear_exclusive_reservation()
assert capture() == before
expected = emulator.mem_read(0x1000, 4)
run_instructions(1)
assert emulator.reg_read(2, size=8) == 1
assert emulator.mem_read(0x1000, 4) == expected
emulator.qemu_set_pc(0)
run_instructions(2)
assert emulator.reg_read(2, size=8) == 0
assert emulator.mem_read(0x1000, 4) == struct.pack('<I', 0x22)
emulator.close()
''')


def test_uncleared_control_and_idempotent_empty_clear() -> None:
    run_native(SETUP + r'''
before = capture()
emulator.qemu_clear_exclusive_reservation()
assert capture() == before
run_instructions(1)
run_instructions(1)
assert emulator.reg_read(2, size=8) == 0
assert emulator.mem_read(0x1000, 4) == struct.pack('<I', 0x22)
emulator.close()
''')


@pytest.mark.parametrize('deterministic,aba,owner_clear', [
    (False, False, False),
    (False, True, True),
    (True, False, True),
    (True, True, False),
])
def test_mmio_owner_clear_covers_external_writes(deterministic, aba, owner_clear) -> None:
    setup = SETUP if deterministic else SETUP.replace(
        ",\n    deterministic_clock={'domain_id': 47, 'epoch': 1, 'shift': 3}", '')
    run_native(setup + f'aba = {aba!r}\ndeterministic = {deterministic!r}\nowner_clear = {owner_clear!r}\n' + r'''
errors = []
observed = []
entered, finished = threading.Event(), threading.Event()
rejections = []
def observer():
    try:
        assert entered.wait(3)
        try:
            emulator.qemu_clear_exclusive_reservation()
        except HedgehogError as error:
            assert 'foreign direct-run thread' in str(error), str(error)
            rejections.append(str(error))
        else:
            raise AssertionError('foreign MMIO clear was accepted')
    except BaseException as error:
        errors.append(repr(error))
    finally:
        finished.set()

def observe():
    diagnostics = emulator.qemu_arm_diagnostics()
    if not deterministic:
        diagnostics.pop('generic_timer_counter')
    state = (emulator.qemu_get_pc(),
             tuple(emulator.reg_read(index, size=8) for index in range(32)),
             emulator.reg_read(33, size=4), emulator.mem_read(0x1000, 4),
             diagnostics)
    if deterministic:
        state += (emulator.qemu_deterministic_clock_state(),)
    return state

def write(offset, value, size):
    try:
        assert (offset, size, value) == (0, 4, 0x22), (offset, size, value)
        entered.set()
        assert finished.wait(3), 'foreign clear waited on the callback BQL'
        before = observe()
        if owner_clear:
            emulator.qemu_clear_exclusive_reservation()
        after = observe()
        assert after == before, [
            (index, initial, final) if not isinstance(initial, dict) else
            (index, {key: (initial[key], final[key]) for key in initial
                     if initial[key] != final[key]})
            for index, (initial, final) in enumerate(zip(before, after))
            if initial != final]
        if aba:
            emulator.mem_write(0x1000, struct.pack('<I', 0x33))
        emulator.mem_write(0x1000, struct.pack('<I', 0x11))
        observed.append(threading.get_ident())
    except BaseException as error:
        errors.append(repr(error))
        emulator.emu_stop()

emulator.mem_map_mmio(0x3000, 0x1000, lambda offset, size: 0, write)
emulator.mem_write(0, struct.pack('<4I',
    0x885f7c01, 0xb9000083, 0x88027c03, 0x14000000))
emulator.reg_write(4, 0x3000)
emulator.qemu_connect_instruction_markers([12], lambda program_counter: True)
thread = threading.Thread(target=observer)
thread.start()
result = emulator.qemu_run(0)
thread.join(4)
assert not thread.is_alive()
assert not errors, errors
assert len(rejections) == 1
assert observed == [threading.get_ident()], observed
assert result[0] == constants.QEMU_HEDGEHOG_RUN_STOP_REQUESTED, result
assert emulator.reg_read(2, size=8) == int(owner_clear)
assert emulator.mem_read(0x1000, 4) == struct.pack('<I', 0x11 if owner_clear else 0x22)
emulator.close()
''')


@pytest.mark.parametrize('owner_clear', [False, True])
@pytest.mark.parametrize('deterministic', [False, True])
def test_owner_marker_admission_and_foreign_thread_rejection(owner_clear, deterministic) -> None:
    setup = SETUP if deterministic else SETUP.replace(
        ",\n    deterministic_clock={'domain_id': 47, 'epoch': 1, 'shift': 3}", '')
    run_native(setup + f'owner_clear = {owner_clear!r}\ndeterministic = {deterministic!r}\n' + r'''
entered, finished = threading.Event(), threading.Event()
errors = []
rejections = []
def boundary_capture():
    state = (emulator.qemu_get_pc(), emulator.reg_read(1, size=8),
             emulator.mem_read(0x1000, 4))
    if deterministic:
        state += (emulator.qemu_deterministic_clock_state(),)
    return state

def reject_clear():
    try:
        emulator.qemu_clear_exclusive_reservation()
    except HedgehogError as error:
        assert 'foreign direct-run thread' in str(error), str(error)
        rejections.append(str(error))
    else:
        raise AssertionError('admitted run allowed reservation clear')

def marker(program_counter):
    try:
        assert program_counter == 4
        entered.set()
        assert finished.wait(3)
        if owner_clear:
            before = boundary_capture()
            emulator.qemu_clear_exclusive_reservation()
            assert boundary_capture() == before
    except BaseException as error:
        errors.append(repr(error))
        emulator.emu_stop()
    return False

def observer():
    try:
        assert entered.wait(3)
        reject_clear()
    except BaseException as error:
        errors.append(repr(error))
    finally:
        finished.set()

emulator.qemu_connect_instruction_markers([4, 8],
    lambda program_counter: marker(program_counter) if program_counter == 4 else True)
thread = threading.Thread(target=observer)
thread.start()
result = emulator.qemu_run(0)
thread.join(4)
assert not thread.is_alive() and not errors, errors
assert len(rejections) == 1
assert result[0] == constants.QEMU_HEDGEHOG_RUN_STOP_REQUESTED, result
assert emulator.reg_read(2, size=8) == int(owner_clear)
assert emulator.mem_read(0x1000, 4) == struct.pack('<I', 0x11 if owner_clear else 0x22)
before = boundary_capture()
emulator.qemu_clear_exclusive_reservation()
assert boundary_capture() == before
emulator.close()
''')


@pytest.mark.parametrize('deterministic,boundary,owner_clear', [
    (False, 'mmio', False),
    (False, 'marker', True),
    (True, 'mmio', True),
    (True, 'marker', False),
])
def test_run_start_between_owner_precheck_and_bql_admission(
    deterministic, boundary, owner_clear,
) -> None:
    setup = SETUP if deterministic else SETUP.replace(
        ",\n    deterministic_clock={'domain_id': 47, 'epoch': 1, 'shift': 3}", '')
    run_native(setup + f'boundary = {boundary!r}\nowner_clear = {owner_clear!r}\n' + r'''
import ctypes
library = emulator._backend._lib
library.bql_locked.argtypes = []
library.bql_locked.restype = ctypes.c_bool
library.mutex_is_bql.argtypes = [ctypes.c_void_p]
library.mutex_is_bql.restype = ctypes.c_bool
library.g_atomic_pointer_set.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
library.g_atomic_pointer_set.restype = None
LockFunction = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int)
TryFunction = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int)
lock_slot = ctypes.c_void_p.in_dll(library, 'bql_mutex_lock_func')
try_slot = ctypes.c_void_p.in_dll(library, 'qemu_mutex_trylock_func')
saved_lock, saved_try = lock_slot.value, try_slot.value
original_lock, original_try = LockFunction(saved_lock), TryFunction(saved_try)
precheck_passed = threading.Event()
release_attempt = threading.Event()
finished = threading.Event()
foreign_identity = []
errors, rejection, observations = [], [], []

def pause_foreign(mutex):
    if (foreign_identity == [threading.get_ident()] and
            library.mutex_is_bql(mutex) and not precheck_passed.is_set()):
        precheck_passed.set()
        if not release_attempt.wait(3):
            errors.append('run did not reach the selected callback boundary')

@LockFunction
def lock_gate(mutex, source, line):
    pause_foreign(mutex)
    original_lock(mutex, source, line)

@TryFunction
def try_gate(mutex, source, line):
    pause_foreign(mutex)
    return original_try(mutex, source, line)

def foreign():
    foreign_identity.append(threading.get_ident())
    try:
        emulator.qemu_clear_exclusive_reservation()
    except HedgehogError as error:
        rejection.append(str(error))
    except BaseException as error:
        errors.append(repr(error))
    else:
        errors.append('run-start race admitted foreign clear')
    finally:
        finished.set()

def owner_boundary():
    try:
        assert library.bql_locked() == (boundary == 'mmio')
        assert precheck_passed.is_set()
        release_attempt.set()
        assert finished.wait(2), 'foreign call waited on owner-held BQL'
        assert len(rejection) == 1, rejection
        # A normal QEMU worker may own BQL while the marker releases the
        # foreign trylock. Either strict admission refusal is valid there;
        # MMIO owns BQL itself and must fail at that lock boundary. The STXR
        # assertion below independently proves no reservation was cleared.
        expected = (('uncontended BQL',) if boundary == 'mmio' else
                    ('uncontended BQL', 'owner I/O boundary'))
        assert any(reason in rejection[0] for reason in expected), rejection
        owned_before = library.bql_locked()
        if owner_clear:
            emulator.qemu_clear_exclusive_reservation()
        assert library.bql_locked() == owned_before
        observations.append(boundary)
    except BaseException as error:
        errors.append(repr(error))

def write(offset, value, size):
    if boundary == 'mmio':
        owner_boundary()

def marker(program_counter):
    if program_counter == 4:
        if boundary == 'marker':
            owner_boundary()
        return False
    return True

emulator.mem_map_mmio(0x3000, 0x1000, lambda offset, size: 0, write)
emulator.mem_write(0, struct.pack('<4I',
    0x885f7c01, 0xb9000083, 0x88027c03, 0x14000000))
emulator.reg_write(4, 0x3000)
emulator.qemu_connect_instruction_markers([4, 12], marker)
library.g_atomic_pointer_set(ctypes.byref(lock_slot), ctypes.cast(lock_gate, ctypes.c_void_p))
library.g_atomic_pointer_set(ctypes.byref(try_slot), ctypes.cast(try_gate, ctypes.c_void_p))
thread = threading.Thread(target=foreign)
try:
    thread.start()
    assert precheck_passed.wait(3), errors
    result = emulator.qemu_run(0)
finally:
    release_attempt.set()
    thread.join(4)
    library.g_atomic_pointer_set(ctypes.byref(lock_slot), saved_lock)
    library.g_atomic_pointer_set(ctypes.byref(try_slot), saved_try)
assert not thread.is_alive()
assert not errors, errors
assert observations == [boundary]
assert result[0] == constants.QEMU_HEDGEHOG_RUN_STOP_REQUESTED, result
assert emulator.reg_read(2, size=8) == int(owner_clear)
assert emulator.mem_read(0x1000, 4) == struct.pack('<I', 0x11 if owner_clear else 0x22)
emulator.close()
''')


def test_clear_rejects_null_and_board_backed_backend() -> None:
    run_native(r'''
import ctypes
from qemu.hedgehog import Hedgehog, HedgehogError, constants
emulator = Hedgehog(constants.HEDGEHOG_ARCH_ARM64, 0,
                   cpu_type='cortex-a55', machine_type='virt')
function = emulator._backend._lib.hedgehog_backend_clear_exclusive_reservation
assert not function(None, None)
try:
    emulator.qemu_clear_exclusive_reservation()
except HedgehogError as error:
    assert 'standalone backend' in str(error), str(error)
else:
    raise AssertionError('board-backed clear accepted')
emulator.close()
''')


def test_clear_rejects_non_arm_backend() -> None:
    run_native(r'''
from qemu.hedgehog import Hedgehog, HedgehogError, constants
emulator = Hedgehog(constants.HEDGEHOG_ARCH_X86, constants.HEDGEHOG_MODE_64,
                   cpu_type='qemu64')
try:
    emulator.qemu_clear_exclusive_reservation()
except HedgehogError as error:
    assert 'unavailable' in str(error), str(error)
else:
    raise AssertionError('unsupported CPU clear accepted')
emulator.close()
''', non_arm=True)


def test_aarch32_clear_forces_failure_and_fresh_load_recovers() -> None:
    run_native(r'''
import struct, time
from qemu.hedgehog import Hedgehog, HedgehogError, constants
emulator = Hedgehog(constants.HEDGEHOG_ARCH_ARM, constants.HEDGEHOG_MODE_ARM,
                   cpu_type='cortex-a7',
                   deterministic_clock={'domain_id': 49, 'epoch': 1, 'shift': 3})
emulator.mem_map(0, 0x2000)
emulator.mem_write(0, struct.pack('<3I', 0xe1901f9f, 0xe1802f93, 0xeafffffe))
emulator.mem_write(0x1000, struct.pack('<I', 0x11))
emulator.reg_write(0, struct.pack('<I', 0x1000))
emulator.reg_write(3, struct.pack('<I', 0x22))
assert emulator.qemu_run(1)[0] == constants.QEMU_HEDGEHOG_RUN_BUDGET_EXHAUSTED
assert emulator.qemu_get_pc() == 4
assert emulator.reg_read(1, size=4) == 0x11
# Like the AArch64 fixture, wait only for fail-before-mutation native work
# admission. No guest instruction or memory write is retried.
deadline = time.monotonic() + 2
while True:
    try:
        emulator.qemu_clear_exclusive_reservation()
        break
    except HedgehogError as error:
        if error.message not in (
            'exclusive reservation clear requires an uncontended BQL or existing BQL ownership',
            'exclusive reservation clear has active CPU work',
        ):
            raise
        assert time.monotonic() < deadline
        time.sleep(0.001)
emulator.qemu_reset_stop()
assert emulator.qemu_run(1)[0] == constants.QEMU_HEDGEHOG_RUN_BUDGET_EXHAUSTED
assert emulator.reg_read(2, size=4) == 1
assert emulator.mem_read(0x1000, 4) == struct.pack('<I', 0x11)
emulator.qemu_set_pc(0)
emulator.qemu_reset_stop()
assert emulator.qemu_run(2)[0] == constants.QEMU_HEDGEHOG_RUN_BUDGET_EXHAUSTED
assert emulator.reg_read(2, size=4) == 0
assert emulator.mem_read(0x1000, 4) == struct.pack('<I', 0x22)
emulator.close()
''')


def test_clear_on_each_admission_normalizes_ordinary_snapshot_replay() -> None:
    from test_hedgehog_native_wait import SETUP as WAIT_SETUP

    run_native(WAIT_SETUP + r'''
from qemu.hedgehog import constants
def capture_quiescent():
    before = emu.qemu_deterministic_clock_state()
    deadline = time.monotonic() + 2
    while True:
        try:
            state = capture()
            assert state['clock'] == before
            return state
        except HedgehogError as error:
            if 'pending CPU reset or queued work' not in str(error):
                raise
            assert time.monotonic() < deadline
            time.sleep(0.001)

emu.mem_write(0, struct.pack('<3I', 0x885f7c01, 0x88027c03, 0x14000000))
emu.mem_write(0x100, struct.pack('<I', 0x11))
emu.reg_write(0, 0x100)
emu.reg_write(3, 0x22)
assert emu.qemu_run(1)[0] == constants.QEMU_HEDGEHOG_RUN_BUDGET_EXHAUSTED
saved = capture_quiescent()
saved_ram = emu.mem_read(0, 4096)
emu.qemu_clear_exclusive_reservation()
assert capture_quiescent() == saved
emu.qemu_reset_stop()
assert emu.qemu_run(1)[0] == constants.QEMU_HEDGEHOG_RUN_BUDGET_EXHAUSTED
assert emu.reg_read(2, size=8) == 1
expected = capture_quiescent()
assert emu.mem_read(0, 4096) == saved_ram
restore(saved)
emu.mem_write(0, saved_ram)
capture_quiescent()
emu.qemu_clear_exclusive_reservation()
assert emu.qemu_run(1)[0] == constants.QEMU_HEDGEHOG_RUN_BUDGET_EXHAUSTED
assert capture_quiescent() == expected
assert emu.mem_read(0, 4096) == saved_ram
emu.close()
''')


WORK_SETUP = r'''
import ctypes
library = emulator._backend._lib
library.hedgehog_backend_cpu.argtypes = [ctypes.c_void_p]
library.hedgehog_backend_cpu.restype = ctypes.c_void_p
cpu = library.hedgehog_backend_cpu(emulator._backend._handle)
library.bql_lock_impl.argtypes = [ctypes.c_char_p, ctypes.c_int]
library.bql_lock_impl.restype = None
library.bql_unlock.argtypes = []
library.bql_unlock.restype = None
for symbol in ('hedgehog_exec_hook_cpu_work_active',
               'hedgehog_exec_hook_direct_run_active', 'cpu_work_list_empty'):
    getattr(library, symbol).argtypes = [ctypes.c_void_p]
    getattr(library, symbol).restype = ctypes.c_bool

class WorkData(ctypes.Union):
    _fields_ = [('host_int', ctypes.c_int), ('host_ulong', ctypes.c_ulong),
                ('host_ptr', ctypes.c_void_p), ('target_ptr', ctypes.c_uint64)]

Work = ctypes.CFUNCTYPE(None, ctypes.c_void_p, WorkData)
for symbol in ('async_run_on_cpu', 'async_safe_run_on_cpu'):
    getattr(library, symbol).argtypes = [ctypes.c_void_p, Work, WorkData]
    getattr(library, symbol).restype = None
library.tlb_flush_all_cpus_synced.argtypes = [ctypes.c_void_p]
library.tlb_flush_all_cpus_synced.restype = None

def architecture():
    return (emulator.qemu_get_pc(),
            tuple(emulator.reg_read(index, size=8) for index in range(32)),
            emulator.reg_read(33, size=4), emulator.mem_read(0, 0x2000),
            emulator.qemu_deterministic_clock_state())

def wait_for_work_completion():
    deadline = time.monotonic() + 3
    while True:
        library.bql_lock_impl(b'exclusive-work-test', 1)
        try:
            completed = (library.cpu_work_list_empty(cpu) and
                         not library.hedgehog_exec_hook_cpu_work_active(cpu))
        finally:
            library.bql_unlock()
        if completed:
            return
        assert time.monotonic() < deadline, 'scheduler work did not complete'
        time.sleep(0.001)
'''


def test_pending_reset_survives_clear_until_normal_run_boundary() -> None:
    run_native(SETUP + WORK_SETUP + r'''
observations = []
def reset_observer():
    observations.append((emulator.qemu_get_pc(), emulator.reg_read(0, size=8),
                         emulator.qemu_deterministic_clock_state()))
    emulator.emu_stop()

emulator.qemu_connect_cpu_reset_observer(reset_observer)
run_instructions(1)
before = architecture()
emulator.qemu_request_cpu_reset()
emulator.qemu_clear_exclusive_reservation()
assert architecture() == before
assert not observations
try:
    emulator.qemu_arm_wait_state()
except HedgehogError as error:
    assert error.message == 'ARM wait state has pending CPU reset or queued work'
else:
    raise AssertionError('pending reset was consumed by clear')
emulator.qemu_reset_stop()
result = emulator.qemu_run(0)
assert result[0] == constants.QEMU_HEDGEHOG_RUN_STOP_REQUESTED, result
assert observations == [(0, 0, before[-1])], observations
assert emulator.mem_read(0, 0x2000) == before[3]
assert emulator.qemu_get_pc() == 0
assert emulator.qemu_deterministic_clock_state() == before[-1]
wait_for_work_completion()
emulator.qemu_arm_wait_state()
emulator.close()
''')


@pytest.mark.parametrize('timer_enqueued,aba', [(False, True), (True, False)],
                         ids=['queued-aba', 'idle-timer-same-value'])
def test_pending_work_is_not_drained_and_cannot_restore_cleared_reservation(
    timer_enqueued, aba,
) -> None:
    run_native(SETUP + WORK_SETUP +
               f'timer_enqueued = {timer_enqueued!r}\naba = {aba!r}\n' + r'''
finished = threading.Event()
observations, errors = [], []
@Work
def completed(actual_cpu, data):
    try:
        assert actual_cpu == cpu
        assert not library.hedgehog_exec_hook_direct_run_active(cpu)
        observations.append((emulator.qemu_get_pc(),
                             emulator.qemu_deterministic_clock_state()))
    except BaseException as error:
        errors.append(repr(error))
    finally:
        finished.set()

def enqueue():
    library.tlb_flush_all_cpus_synced(cpu)
    library.async_run_on_cpu(cpu, completed, WorkData())

TimerCallback = ctypes.CFUNCTYPE(None, ctypes.c_void_p)
class NativeTimer(ctypes.Structure):
    _fields_ = [('expire_time', ctypes.c_int64), ('timer_list', ctypes.c_void_p),
                ('callback', TimerCallback), ('opaque', ctypes.c_void_p),
                ('next', ctypes.c_void_p), ('attributes', ctypes.c_int),
                ('scale', ctypes.c_int)]

library.timer_init_full.argtypes = [ctypes.POINTER(NativeTimer), ctypes.c_void_p,
    ctypes.c_int, ctypes.c_int, ctypes.c_int, TimerCallback, ctypes.c_void_p]
library.timer_init_full.restype = None
library.timer_mod_ns.argtypes = [ctypes.POINTER(NativeTimer), ctypes.c_int64]
library.timer_mod_ns.restype = None
library.timer_del.argtypes = [ctypes.POINTER(NativeTimer)]
library.timer_del.restype = None
timer_fired = []
@TimerCallback
def fire(opaque):
    try:
        enqueue()
        timer_fired.append(emulator.qemu_deterministic_clock_state()['clock_ns'])
    except BaseException as error:
        errors.append(repr(error))

run_instructions(1)
wait_for_work_completion()
timer = NativeTimer()
library.bql_lock_impl(b'exclusive-pending-test', 1)
try:
    initial_clock = emulator.qemu_deterministic_clock_state()
    if timer_enqueued:
        library.timer_init_full(ctypes.byref(timer), None, 1, 1, 0, fire, None)
        expiry = initial_clock['clock_ns'] + 100
        library.timer_mod_ns(ctypes.byref(timer), expiry)
        assert emulator.qemu_advance_idle_clock(expiry)
        assert timer_fired == [expiry], timer_fired
        assert not errors, errors
    else:
        enqueue()
    before = architecture()
    assert before[-1]['instruction_count'] == initial_clock['instruction_count']
    assert not library.cpu_work_list_empty(cpu)
    assert not library.hedgehog_exec_hook_cpu_work_active(cpu)
    assert not finished.is_set()
    emulator.qemu_clear_exclusive_reservation()
    assert architecture() == before
    assert not library.cpu_work_list_empty(cpu)
    assert not finished.is_set()
    if aba:
        emulator.mem_write(0x1000, struct.pack('<I', 0x33))
    emulator.mem_write(0x1000, struct.pack('<I', 0x11))
finally:
    if timer_enqueued:
        library.timer_del(ctypes.byref(timer))
    library.bql_unlock()
assert finished.wait(3), 'parked scheduler failed to process pending work'
wait_for_work_completion()
assert not errors, errors
assert observations == [(4, before[-1])], observations
assert architecture() == before
run_instructions(1)
assert emulator.reg_read(2, size=8) == 1
assert emulator.mem_read(0x1000, 4) == struct.pack('<I', 0x11)
emulator.close()
''')


def test_active_work_clear_rejects_promptly_without_mutating_reservation() -> None:
    run_native(SETUP + WORK_SETUP + r'''
started, release, finished = threading.Event(), threading.Event(), threading.Event()
errors = []
@Work
def work(actual_cpu, data):
    try:
        assert actual_cpu == cpu
        started.set()
        assert release.wait(3), 'host did not release active scheduler work'
    except BaseException as error:
        errors.append(repr(error))
    finally:
        finished.set()

run_instructions(1)
before = architecture()
library.bql_lock_impl(b'exclusive-active-test', 1)
try:
    library.async_safe_run_on_cpu(cpu, work, WorkData())
finally:
    library.bql_unlock()
assert started.wait(3)
assert library.hedgehog_exec_hook_cpu_work_active(cpu)
assert library.cpu_work_list_empty(cpu)
started_at = time.monotonic()
try:
    try:
        emulator.qemu_clear_exclusive_reservation()
    except HedgehogError as error:
        assert error.errno == 20
        assert error.message == 'exclusive reservation clear has active CPU work'
    else:
        raise AssertionError('active scheduler work admitted a reservation clear')
    assert time.monotonic() - started_at < 0.5
    assert architecture() == before
    assert not finished.is_set()
finally:
    release.set()
assert finished.wait(3)
wait_for_work_completion()
assert not errors, errors
run_instructions(1)
assert emulator.reg_read(2, size=8) == 0
assert emulator.mem_read(0x1000, 4) == struct.pack('<I', 0x22)
emulator.close()
''')
