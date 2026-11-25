# SPDX-License-Identifier: GPL-2.0-or-later
"""Native ordinary-state replay, without inferred wakeups or firmware helpers."""

import pytest

from test_hedgehog_native_clock import _run


SETUP = r'''
import struct, time
from qemu.hedgehog import Hedgehog, HedgehogError, constants as c
from qemu.hedgehog.backend import _ArmExecutionState
emu = Hedgehog(c.HEDGEHOG_ARCH_ARM64, 0, cpu_type='max',
               deterministic_clock={'domain_id': 29, 'epoch': 1, 'shift': 3})
emu.qemu_set_aarch64_reset_state(current_el=3, secure=True)
emu.mem_map(0, 4096)
# Memory mapping may briefly queue normal QEMU CPU setup/TLB work. Establish
# quiescent source admission without executing a guest instruction or a timer.
initial_clock = emu.qemu_deterministic_clock_state()
admission_deadline = time.monotonic() + 2
while True:
    try:
        emu.qemu_arm_wait_state()
        break
    except HedgehogError as error:
        if 'pending CPU reset or queued work' not in str(error):
            raise
        if time.monotonic() >= admission_deadline:
            raise
        time.sleep(0.001)
assert emu.qemu_deterministic_clock_state() == initial_clock

def sysreg(op0, op1, crn, crm, op2, rt, read=False):
    return (0xd5000000 | (int(read) << 21) | (op0 << 19) |
            (op1 << 16) | (crn << 12) | (crm << 8) | (op2 << 5) | rt)

def quiescent_wait_state():
    # Host code writes can queue asynchronous TLB work. Snapshot admission is
    # deliberately strict; retry only its read-only queued-work refusal until
    # the normal CPU worker drains, without running guest code or timers.
    deadline = time.monotonic() + 2
    while True:
        try:
            return emu.qemu_arm_wait_state()
        except HedgehogError as error:
            if ('pending CPU reset or queued work' not in str(error) or
                    time.monotonic() >= deadline):
                raise
            time.sleep(0.001)

def capture():
    wait = quiescent_wait_state()
    diagnostics = emu.qemu_arm_diagnostics()
    return {
        'clock': emu.qemu_deterministic_clock_state(),
        'wait': wait,
        'pc': emu.qemu_get_pc(),
        'regs': [emu.reg_read(i, size=8) for i in range(32)],
        'pstate': emu.reg_read(33, size=4),
        'execution': {name: diagnostics[name] for name, _ in _ArmExecutionState._fields_},
        'cvals': diagnostics['generic_timer_cval'],
        'controls': diagnostics['generic_timer_ctl'],
    }

def restore(saved):
    emu.qemu_validate_deterministic_clock(saved['clock'])
    emu.qemu_validate_arm_wait_state(saved['wait'])
    emu.qemu_restore_deterministic_clock(saved['clock'])
    for index, value in enumerate(saved['regs']):
        emu.reg_write(index, value)
    emu.reg_write(33, struct.pack('<I', saved['pstate']))
    emu.qemu_set_pc(saved['pc'])
    emu.qemu_restore_arm_execution_state(saved['execution'])
    emu.qemu_restore_arm_wait_configuration(saved['wait'])
    emu.qemu_restore_arm_generic_timers(
        virtual_clock_ns=saved['wait']['virtual_clock_ns'],
        cvals=saved['cvals'], controls=saved['controls'])
    # Register/timer restore can queue the same normal native worker activity.
    # Wait for read-only admission before the final wait-state mutation.
    quiescent_wait_state()
    emu.qemu_restore_arm_wait_state(saved['wait'])
    emu.qemu_reset_stop()
'''


def test_real_runnable_and_wfi_packets_restore_in_both_directions() -> None:
    _run(SETUP + r'''
emu.mem_write(0, struct.pack('<3I', 0xd2800020, 0xd503207f, 0x14000000))
runnable = capture()
assert runnable['wait']['halted'] == 0
assert emu.qemu_run(0)[0] == c.QEMU_HEDGEHOG_RUN_HALTED
waiting = capture()
assert waiting['regs'][0] == 1 and waiting['wait']['halted'] == 1
assert waiting['wait']['virtual_clock_ns'] == 16
emu.qemu_validate_arm_wait_state(runnable['wait'])
assert capture() == waiting  # Historical preflight has no effects.
restore(runnable)
assert capture() == runnable
assert emu.qemu_run(0)[0] == c.QEMU_HEDGEHOG_RUN_HALTED
assert capture() == waiting
restore(runnable)
restore(waiting)
assert capture() == waiting
assert emu.qemu_run(0)[0] == c.QEMU_HEDGEHOG_RUN_HALTED
assert capture() == waiting
emu.close()
''')


@pytest.mark.parametrize('instruction', [0xd5031021, 0xd5031001],
                         ids=['wfit', 'wfet'])
def test_real_timed_wait_deadline_and_pending_wake_replay(instruction: int) -> None:
    _run(SETUP + f'instruction = {instruction}\n' + r'''
emu.reg_write(1, 4096)
emu.mem_write(0, struct.pack('<3I', instruction, 0xd2800020, 0xd503207f))
assert emu.qemu_run(0)[0] == c.QEMU_HEDGEHOG_RUN_HALTED
waiting = capture()
assert waiting['pc'] == 4 and waiting['regs'][0] == 0
assert waiting['wait']['wfxt_deadline_ns'] > waiting['wait']['virtual_clock_ns']
assert emu.qemu_advance_idle_clock()
pending = capture()
assert pending['wait']['halted'] == 1
assert pending['wait']['interrupt_request'] & 4  # Actual timeout EXITTB.
assert pending['wait']['wfxt_deadline_ns'] == -1
assert emu.qemu_run(0)[0] == c.QEMU_HEDGEHOG_RUN_HALTED
after = capture()
assert after['regs'][0] == 1 and after['pc'] == 12
restore(waiting)
assert capture() == waiting
assert emu.qemu_advance_idle_clock()
assert capture() == pending
assert emu.qemu_run(0)[0] == c.QEMU_HEDGEHOG_RUN_HALTED
assert capture() == after
restore(pending)
assert capture() == pending
assert emu.qemu_run(0)[0] == c.QEMU_HEDGEHOG_RUN_HALTED
assert capture() == after
emu.close()
''')


def test_event_stream_and_four_divergent_controls_replay_actual_guest_writes() -> None:
    _run(SETUP + r'''
controls = [(3, 0, 14, 1, 0), (3, 4, 14, 1, 0),
            (3, 4, 14, 0, 3), (3, 4, 14, 0, 6)]
for index, value in enumerate((0xc4, 3, 0, 0), start=1):
    emu.reg_write(index, value)
words = [sysreg(*register, index) for index, register in enumerate(controls, 1)]
words += [0xd503205f]  # Genuine WFE arms the configured event stream.
for index, (register, value) in enumerate(zip(controls, (0, 0, 17, 34)), 1):
    words += [0xd2800000 | (value << 5) | index, sysreg(*register, index)]
words += [sysreg(*register, index, read=True)
          for index, register in enumerate(controls, 5)]
marker = len(words) * 4
words += [0x14000000]
emu.mem_write(0, struct.pack('<' + 'I'*len(words), *words))
emu.qemu_connect_instruction_markers([marker], lambda pc: True)
assert emu.qemu_run(0)[0] == c.QEMU_HEDGEHOG_RUN_HALTED
waiting = capture()
assert waiting['wait']['halt_reason'] == 3
assert waiting['wait']['cntkctl_el1'] == 0xc4
assert waiting['wait']['wfxt_deadline_ns'] > waiting['wait']['virtual_clock_ns']
assert emu.qemu_advance_idle_clock()
pending = capture()
assert pending['wait']['halted'] == 1
assert pending['wait']['halt_reason'] == 0
assert pending['wait']['event_register'] == 1
assert pending['wait']['interrupt_request'] & 4
assert emu.qemu_run(0)[0] == c.QEMU_HEDGEHOG_RUN_STOP_REQUESTED
future = capture()
names = ('cntkctl_el1', 'cnthctl_el2', 'cntvoff_el2', 'cntpoff_el2')
assert tuple(future['wait'][name] for name in names) == (0, 0, 17, 34)
assert future['regs'][5:9] == [0, 0, 17, 34]
emu.qemu_validate_arm_wait_state(waiting['wait'])
assert capture() == future
emu.qemu_restore_deterministic_clock(waiting['clock'])
before = capture()
try:
    emu.qemu_restore_arm_wait_state(waiting['wait'])
except HedgehogError:
    pass
else:
    raise AssertionError('final restore accepted divergent event/timer controls')
assert capture() == before
restore(waiting)
assert capture() == waiting
assert emu.qemu_advance_idle_clock()
assert capture() == pending
assert emu.qemu_run(0)[0] == c.QEMU_HEDGEHOG_RUN_STOP_REQUESTED
assert capture() == future
restore(pending)
assert capture() == pending
assert emu.qemu_run(0)[0] == c.QEMU_HEDGEHOG_RUN_STOP_REQUESTED
assert capture() == future
emu.close()
''')


def test_invalid_wait_packets_and_wrong_clock_restore_fail_atomically() -> None:
    _run(SETUP + r'''
emu.mem_write(0, struct.pack('<3I', 0xd2800020, 0xd503207f, 0x14000000))
initial = capture()
emu.qemu_run(0)
waiting = capture()
bad_fields = [('version', 0), ('size', 40), ('halted', 2), ('event_register', 2),
              ('power_state', 2), ('halt_reason', 5), ('wfxt_deadline_ns', -2),
              ('virtual_clock_ns', -1), ('interrupt_request', 0x80),
              ('irq_line_state', 4), ('power_state', 1)]
for key, value in bad_fields:
    bad = dict(waiting['wait'], **{key: value})
    for operation in (emu.qemu_validate_arm_wait_state,
                      emu.qemu_restore_arm_wait_configuration,
                      emu.qemu_restore_arm_wait_state):
        try:
            operation(bad)
        except HedgehogError:
            pass
        else:
            raise AssertionError((key, value))
        assert capture() == waiting
for operation in (emu.qemu_restore_arm_wait_configuration,
                   emu.qemu_restore_arm_wait_state):
    try:
        operation(initial['wait'])
    except HedgehogError:
        pass
    else:
        raise AssertionError('restoration accepted mismatched clock phase')
    assert capture() == waiting
emu.close()
''')


def test_actual_pending_timer_irq_is_captured_and_restored_without_injection() -> None:
    _run(SETUP + r'''
events = []
def output(index, level):
    events.append((index, level))
    emu.qemu_set_hard_interrupt(level)
    if level:
        emu.emu_stop()  # Observe real pending input before guest handler executes.
emu.qemu_connect_cpu_output(0, output)
code = bytearray(4096)
code[:0x24] = struct.pack('<9I',
    0xd53e1101, 0xb27f0021, 0xd51e1101, 0xd5033fdf,
    0xd50342ff, 0xd51be202, 0xd51be223, 0xd503207f, 0x14000000)
code[0x280:0x28c] = struct.pack('<3I', 0xd2800540, 0xd51be23f, 0xd503207f)
emu.mem_write(0, code)
emu.reg_write(2, 100)
emu.reg_write(3, 1)
assert emu.qemu_run(0)[0] == c.QEMU_HEDGEHOG_RUN_HALTED
assert emu.qemu_advance_idle_clock()
assert emu.qemu_run(0)[0] == c.QEMU_HEDGEHOG_RUN_STOP_REQUESTED
pending = capture()
assert pending['wait']['interrupt_request'] & 2
assert pending['wait']['irq_line_state'] == 0  # Embedding HARD API sets request directly.
assert pending['regs'][0] == 0, pending
def finish():
    for _ in range(3):
        emu.qemu_reset_stop()
        result, reason = emu.qemu_run(0)
        if result == c.QEMU_HEDGEHOG_RUN_HALTED:
            return
        assert result == c.QEMU_HEDGEHOG_RUN_STOP_REQUESTED, (result, reason)
    raise AssertionError('real timer IRQ did not reach guest handler')
finish()
after = capture()
assert after['regs'][0] == 42 and after['pc'] == 0x28c
assert after['wait']['interrupt_request'] & 2 == 0
restore(pending)
assert capture() == pending
finish()
assert capture() == after
assert events.count((0, True)) == events.count((0, False)) == 2
emu.close()
''')


def test_active_and_queued_reset_admission_rejects_without_effects() -> None:
    _run(SETUP + r'''
initial = capture()
errors = []
def read(offset, size):
    for operation in (emu.qemu_arm_wait_state,
                       lambda: emu.qemu_validate_arm_wait_state(initial['wait']),
                       lambda: emu.qemu_restore_arm_wait_configuration(initial['wait']),
                       lambda: emu.qemu_restore_arm_wait_state(initial['wait'])):
        try:
            operation()
        except HedgehogError as error:
            assert 'stopped standalone' in str(error)
            errors.append(True)
        else:
            raise AssertionError('active native wait-state operation accepted')
    return 0
emu.mem_map_mmio(0x1000, 4096, read, lambda *args: None)
emu.reg_write(1, 0x1000)
emu.mem_write(0, struct.pack('<2I', 0xf9400020, 0xd503207f))
assert emu.qemu_run(0)[0] == c.QEMU_HEDGEHOG_RUN_HALTED
assert len(errors) == 4
waiting = capture()
emu.qemu_request_cpu_reset()
before_diagnostics = emu.qemu_arm_diagnostics()
before_clock = emu.qemu_deterministic_clock_state()
for operation in (emu.qemu_arm_wait_state,
                   lambda: emu.qemu_validate_arm_wait_state(waiting['wait']),
                   lambda: emu.qemu_restore_arm_wait_configuration(waiting['wait']),
                   lambda: emu.qemu_restore_arm_wait_state(waiting['wait'])):
    try:
        operation()
    except HedgehogError as error:
        assert 'pending CPU reset or queued work' in str(error)
    else:
        raise AssertionError('pending native reset was discarded by wait restore')
    assert emu.qemu_arm_diagnostics() == before_diagnostics
    assert emu.qemu_deterministic_clock_state() == before_clock
emu.close()
''')
