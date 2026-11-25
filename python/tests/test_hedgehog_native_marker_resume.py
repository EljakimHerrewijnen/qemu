"""Synthetic marker continuation across host stops and native retries."""

import pytest

from test_hedgehog_native_clock import _run


SETUP = r'''
import threading
from qemu.hedgehog import Hedgehog, constants
configuration = {'domain_id': 47, 'epoch': 1, 'shift': 3} if clocked else None
engine = Hedgehog(constants.HEDGEHOG_ARCH_ARM64, 0, cpu_type='max',
                  deterministic_clock=configuration)
engine.qemu_set_aarch64_reset_state(current_el=3, secure=True)
engine.mem_map(0, 4096)
engine.reg_write(0, 0)
expired = threading.Event()
def expire():
    expired.set()
    engine.emu_stop()
watchdog = threading.Timer(3, expire)
watchdog.start()
def run(budget=0):
    engine.qemu_reset_stop()
    result = engine.qemu_run(budget)
    assert not expired.is_set(), 'native watchdog expired'
    return result[0]
'''


@pytest.mark.parametrize('clocked,stop_kind,captured', [
    (False, 'hook', False),
    (False, 'exit_request', True),
    (True, 'hook', True),
    (True, 'exit_request', False),
])
def test_false_callback_survives_repeated_no_execution_stops(clocked, stop_kind, captured):
    _run(f'clocked={clocked!r}\nstop_kind={stop_kind!r}\ncaptured={captured!r}\n' + SETUP + r'''
engine.mem_write(0, bytes.fromhex('00040091ffffff17'))
markers = []
stops_remaining = 3
def marker(pc):
    markers.append((pc, engine.reg_read(0, size=8)))
    return len(markers) != (2 if captured else 1)
def block(backend, pc, size, opaque):
    global stops_remaining
    if pc == 0 and stops_remaining:
        stops_remaining -= 1
        if stop_kind == 'exit_request':
            backend.emu_stop()
            return False
        return True
    return False
engine.qemu_connect_instruction_markers([0], marker)
engine.hook_add(constants.HEDGEHOG_HOOK_BLOCK, block)
try:
    if captured:
        assert run() == constants.QEMU_HEDGEHOG_RUN_STOP_REQUESTED
        assert markers == [(0, 0)]
    for attempt in range(3):
        assert run() == constants.QEMU_HEDGEHOG_RUN_STOP_REQUESTED
        assert len(markers) == (2 if captured else 1), markers
        assert engine.qemu_get_pc() == 0 and engine.reg_read(0, size=8) == 0
        if clocked:
            assert engine.qemu_deterministic_clock_state()['instruction_count'] == 0
            if attempt == 0:
                engine.qemu_advance_external_clock(444)
    assert stops_remaining == 0
    assert run() == constants.QEMU_HEDGEHOG_RUN_STOP_REQUESTED
    assert len(markers) == (3 if captured else 2) and markers[-1] == (0, 1), markers
    if clocked:
        state = engine.qemu_deterministic_clock_state()
        assert state['instruction_count'] == 2
        assert state['external_instructions'] == 444 and state['clock_ns'] == 3568
finally:
    watchdog.cancel()
    watchdog.join()
    engine.close()
''')


@pytest.mark.parametrize('program,expected_count', [('00000014', 1), ('1f2003d5ffffff17', 2)])
def test_true_same_pc_identical_visit_is_delivered(program, expected_count):
    _run(f'clocked=True\nprogram={program!r}\nexpected_count={expected_count}\n' + SETUP + r'''
engine.mem_write(0, bytes.fromhex(program))
packets = []
def marker(pc):
    packets.append([engine.reg_read(index, size=4 if index == 33 else 8)
                    for index in range(34)])
    return len(packets) != 2
engine.qemu_connect_instruction_markers([0], marker)
try:
    assert run() == constants.QEMU_HEDGEHOG_RUN_STOP_REQUESTED
    assert run() == constants.QEMU_HEDGEHOG_RUN_STOP_REQUESTED
    assert len(packets) == 3 and packets[0] == packets[1] == packets[2]
    assert engine.qemu_deterministic_clock_state()['instruction_count'] == expected_count
finally:
    watchdog.cancel()
    watchdog.join()
    engine.close()
''')


@pytest.mark.parametrize('mutation', ['same_pc', 'register', 'clock_restore', 'reset'])
def test_context_mutation_invalidates_pending_continuation(mutation):
    _run(f'clocked=True\nmutation={mutation!r}\n' + SETUP + r'''
engine.mem_write(0, bytes.fromhex('00040091ffffff17'))
markers = []
yielded = False
def marker(pc):
    markers.append((pc, engine.reg_read(0, size=8)))
    return len(markers) != 2
def block(backend, pc, size, opaque):
    global yielded
    if not yielded:
        yielded = True
        return True
    return False
engine.qemu_connect_instruction_markers([0], marker)
engine.hook_add(constants.HEDGEHOG_HOOK_BLOCK, block)
try:
    assert run() == constants.QEMU_HEDGEHOG_RUN_STOP_REQUESTED
    assert run() == constants.QEMU_HEDGEHOG_RUN_STOP_REQUESTED
    assert markers == [(0, 0), (0, 0)] and yielded
    if mutation == 'same_pc':
        engine.qemu_set_pc(0)
    elif mutation == 'register':
        engine.reg_write(0, 0)
    elif mutation == 'clock_restore':
        engine.qemu_restore_deterministic_clock(engine.qemu_deterministic_clock_state())
    else:
        engine.qemu_request_cpu_reset()
    assert run() == constants.QEMU_HEDGEHOG_RUN_STOP_REQUESTED
    assert len(markers) == 3 and markers[-1] == (0, 0), markers
    assert engine.qemu_deterministic_clock_state()['instruction_count'] == 0
finally:
    watchdog.cancel()
    watchdog.join()
    engine.close()
''')


def test_ack_then_distinct_marker_and_pre_ack_cancellation():
    _run('clocked=True\n' + SETUP + r'''
engine.mem_write(0, bytes.fromhex('000400911f2003d5'))
markers = []
def marker(pc):
    markers.append((pc, engine.reg_read(0, size=8)))
    return len(markers) != 2
engine.qemu_connect_instruction_markers([0, 4], marker)
try:
    assert run() == constants.QEMU_HEDGEHOG_RUN_STOP_REQUESTED
    engine.emu_stop()
    assert engine.qemu_run(0)[0] == constants.QEMU_HEDGEHOG_RUN_STOP_REQUESTED
    assert markers == [(0, 0)]
    assert engine.qemu_deterministic_clock_state()['instruction_count'] == 0
    assert run() == constants.QEMU_HEDGEHOG_RUN_STOP_REQUESTED
    assert markers == [(0, 0), (0, 0), (4, 1)], markers
finally:
    watchdog.cancel()
    watchdog.join()
    engine.close()
''')


def test_exception_attempt_does_not_hide_guest_return_to_marker():
    _run('clocked=True\n' + SETUP + r'''
engine.mem_write(0, bytes.fromhex('00000000'))
engine.mem_write(0x200, (0x17ffff80).to_bytes(4, 'little'))
markers = []
def marker(pc):
    markers.append(pc)
    return len(markers) != 2
engine.qemu_connect_instruction_markers([0], marker)
try:
    assert run() == constants.QEMU_HEDGEHOG_RUN_STOP_REQUESTED
    assert run() == constants.QEMU_HEDGEHOG_RUN_STOP_REQUESTED
    assert markers == [0, 0, 0]
finally:
    watchdog.cancel()
    watchdog.join()
    engine.close()
''')


def test_finite_step_preserves_false_ack_across_pre_tb_stop():
    _run('clocked=True\n' + SETUP + r'''
engine.mem_write(0, bytes.fromhex('00040091ffffff17'))
markers = []
yielded = False
def marker(pc):
    markers.append((pc, engine.reg_read(0, size=8)))
    return len(markers) != 2
def block(backend, pc, size, opaque):
    global yielded
    if not yielded:
        yielded = True
        return True
    return False
engine.qemu_connect_instruction_markers([0], marker)
engine.hook_add(constants.HEDGEHOG_HOOK_BLOCK, block)
try:
    assert run(1) == constants.QEMU_HEDGEHOG_RUN_STOP_REQUESTED
    assert run(1) == constants.QEMU_HEDGEHOG_RUN_STOP_REQUESTED
    assert len(markers) == 2
    assert run(1) == constants.QEMU_HEDGEHOG_RUN_BUDGET_EXHAUSTED
    assert engine.qemu_get_pc() == 4 and engine.reg_read(0, size=8) == 1
    assert run(1) == constants.QEMU_HEDGEHOG_RUN_BUDGET_EXHAUSTED
    assert run(1) == constants.QEMU_HEDGEHOG_RUN_STOP_REQUESTED
    assert markers == [(0, 0), (0, 0), (0, 1)]
finally:
    watchdog.cancel()
    watchdog.join()
    engine.close()
''')
