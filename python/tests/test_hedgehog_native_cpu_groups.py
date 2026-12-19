# SPDX-License-Identifier: GPL-2.0-or-later
"""Fresh-process proofs for a shared standalone machine with private CPUs."""
import os
from pathlib import Path
import subprocess
import sys

import pytest


ROOT = Path(__file__).resolve().parents[2]


def run_native(script):
    configured = os.environ.get('QEMU_HEDGEHOG_BACKEND_LIBRARY')
    if not configured:
        pytest.skip('select the built native library explicitly')
    library = Path(configured).resolve(strict=True)
    result = subprocess.run([sys.executable, '-B', '-u', '-c', script],
        cwd=ROOT, env=dict(os.environ, PYTHONPATH=str(ROOT / 'python'),
                          QEMU_HEDGEHOG_BACKEND_LIBRARY=str(library)),
        capture_output=True, text=True, timeout=25)
    assert result.returncode == 0, result.stdout + result.stderr


SETUP = r'''
import struct, time
from qemu.hedgehog import Hedgehog, HedgehogError, constants as c
def create(count, *, off=True, properties=None, clock=True):
    configs = [{'cpu_type': ('max', 'cortex-a53', 'cortex-a55')[i % 3],
                'properties': {'mp-affinity': i, 'start-powered-off': off and i > 0,
                               **(properties or {})}}
               for i in range(count)]
    options = {'deterministic_clock': {'domain_id': 101, 'epoch': 1, 'shift': 3}} if clock else {}
    h = Hedgehog(c.HEDGEHOG_ARCH_ARM64, 0, cpu_type='max', cpu_configs=configs, **options)
    for cpu in h.cpus:
        cpu.qemu_set_aarch64_reset_state(current_el=3, secure=True)
    return h
'''


@pytest.mark.parametrize('count', [2, 8])
def test_initial_power_release_private_state_and_one_clock(count):
    run_native(SETUP + 'count = ' + str(count) + r'''
h = create(count)
assert h.cpu_count == len(h.cpus) == count
h.mem_map(0, 4096)
h.mem_write(0, struct.pack('<I', 0xd503207f))  # architectural WFI
for index, cpu in enumerate(h.cpus):
    assert cpu.cpus is h.cpus and cpu.cpu_index == index
    before = cpu.qemu_cpu_power_state()
    assert before['powered_on'] == (index == 0)
    assert before['instruction_count'] == 0
    assert before['instruction_count_valid']
    if index:
        cpu.qemu_set_hard_interrupt(True)
        assert cpu.qemu_run()[0] == c.QEMU_HEDGEHOG_RUN_HALTED
        cpu.emu_start(128, 0, count=1)
        assert cpu.qemu_get_pc() == 0  # off CPUs never accept a run PC
        assert cpu.qemu_cpu_power_state()['instruction_count'] == 0
        cpu.qemu_set_hard_interrupt(False)
        cpu.qemu_request_cpu_power(True)
        posted = cpu.qemu_cpu_power_state()
        assert not posted['powered_on'] and posted['power_pending']
        assert posted['pending_powered_on'] and posted['pending_reset']
    assert cpu.qemu_run()[0] == c.QEMU_HEDGEHOG_RUN_HALTED
    state = cpu.qemu_cpu_power_state()
    assert state['powered_on'] and state['halted'] and not state['power_pending']
    assert state['instruction_count'] == 1
    cpu.reg_write(0, index + 0x100)
assert [cpu.reg_read(0, size=8) for cpu in h.cpus] == list(range(0x100, 0x100 + count))
clock = h.qemu_deterministic_clock_state()
assert clock['instruction_count'] == count and clock['clock_ns'] == count * 8
assert all(cpu.qemu_deterministic_clock_state() == clock for cpu in h.cpus)
assert h.qemu_current_cpu_index() is None
h.cpus[-1].qemu_request_cpu_power(False, reset=False)
assert h.cpus[-1].qemu_run()[0] == c.QEMU_HEDGEHOG_RUN_HALTED
assert not h.cpus[-1].qemu_cpu_power_state()['powered_on']
assert h.qemu_deterministic_clock_state() == clock
h.close()
''')


def test_registered_gdb_banks_are_per_cpu_and_reject_wrong_write_widths():
    run_native(SETUP + r'''
h = Hedgehog(c.HEDGEHOG_ARCH_ARM64, 0, cpu_type='max', cpu_configs=[
    {'cpu_type': model, 'properties': {'mp-affinity': index}}
    for index, model in enumerate(('cortex-a55', 'cortex-a76'))])
saved = []
for index, cpu in enumerate(h.cpus):
    values = {}
    # These two QEMU models expose 32 128-bit vector registers after their
    # core bank, followed by 32-bit FPSR and FPCR. No native ARM IDs are baked
    # into the generic dispatcher itself.
    for register in range(34, 66):
        value = bytes((index * 53 + register + byte) & 255 for byte in range(16))
        cpu.reg_write(register, value)
        assert cpu.reg_read_bytes(register, size=16) == value
        values[register] = value
    for register, value in ((66, 0x0800001f), (67, 0x00400000)):
        payload = struct.pack('<I', value)
        cpu.reg_write(register, payload)
        assert cpu.reg_read_bytes(register, size=4) == payload
        values[register] = payload
    for register in (34, 65, 66, 67):
        before = values[register]
        for length in (len(before) - 1, len(before) + 1):
            try:
                cpu.reg_write(register, bytes([0xff]) * length)
            except HedgehogError:
                pass
            else:
                raise AssertionError('wrong-width GDB register write accepted')
            assert cpu.reg_read_bytes(register, size=len(before)) == before
        # Integer writes ask the destination CPU for its registered width.
        cpu.reg_write(register, 0)
        assert cpu.reg_read_bytes(register, size=len(before)) == bytes(len(before))
        try:
            cpu.reg_write(register, 1 << (8 * len(before)))
        except HedgehogError:
            pass
        else:
            raise AssertionError('overflowing integer register write accepted')
        assert cpu.reg_read_bytes(register, size=len(before)) == bytes(len(before))
        cpu.reg_write(register, int.from_bytes(before, 'little'))
        assert cpu.reg_read_bytes(register, size=len(before)) == before
    pstate = cpu.reg_read(33, size=4)
    cpu.reg_write(33, pstate)
    assert cpu.reg_read(33, size=4) == pstate
    try:
        cpu.reg_read_bytes(34, size=8)
    except HedgehogError:
        pass
    else:
        raise AssertionError('short vector read accepted')
    saved.append(values)
# Restore each bank from raw packets after independent mutation.
for index, cpu in enumerate(h.cpus):
    for register, payload in saved[index].items():
        cpu.reg_write(register, bytes(len(payload)))
        cpu.reg_write(register, payload)
        assert cpu.reg_read_bytes(register, size=len(payload)) == payload
assert h.reg_read_bytes(34, size=16) != h.cpus[1].reg_read_bytes(34, size=16)
h.close()
''')


def test_shared_mmio_identity_reset_vector_and_per_cpu_wait_events():
    run_native(SETUP + r'''
h = create(2)
h.mem_map(0, 4096)
h.mem_write(0, struct.pack('<I', 0xd503207f))
secondary = h.cpus[1]
# The instruction at the configured zero reset vector performs the read.
h.mem_write(0, struct.pack('<3I', 0xd2820001, 0xf9400020, 0xd503207f))
seen, waits, resets = [], [], []
def read(offset, width):
    seen.append((h.qemu_current_cpu_index(), offset, width))
    return 0x1234
h.mem_map_mmio(0x1000, 4096, read, lambda *args: None)
for cpu in h.cpus:
    cpu.qemu_connect_cpu_wait_observer(lambda event, i=cpu.cpu_index:
        waits.append((i, event.cpu_index, event.pc)))
    cpu.qemu_connect_cpu_reset_observer(lambda i=cpu.cpu_index: resets.append(i))
secondary.qemu_request_cpu_power(True)
assert seen == waits == resets == []
assert secondary.qemu_run()[0] == c.QEMU_HEDGEHOG_RUN_HALTED
assert seen == [(1, 0, 8)] and waits == [(1, 1, 12)] and resets == [1]
assert secondary.reg_read(0, size=8) == 0x1234
assert h.reg_read(0, size=8) == 0
assert h.qemu_current_cpu_index() is None
assert h.qemu_run()[0] == c.QEMU_HEDGEHOG_RUN_HALTED
assert seen[-1] == (0, 0, 8) and waits[-1] == (0, 0, 12)
assert h.mem_read(0, 12) == secondary.mem_read(0, 12)
h.close()
''')


def test_host_reservation_clear_invalidates_every_cpu_and_dirty_ram_is_shared():
    run_native(SETUP + r'''
h = create(3, off=False)
h.qemu_set_dirty_ram_tracking(True)
h.mem_map(0, 8192)
# LDXR w1,[x0]; STXR w2,w3,[x0]; WFI
h.mem_write(0, struct.pack('<3I', 0x885f7c01, 0x88027c03, 0xd503207f))
h.mem_write(0x1000, struct.pack('<I', 0x11))
for cpu in h.cpus:
    cpu.reg_write(0, 0x1000)
    cpu.reg_write(3, 0x22)
    assert cpu.qemu_run(1)[0] == c.QEMU_HEDGEHOG_RUN_BUDGET_EXHAUSTED
    assert cpu.reg_read(1, size=8) == 0x11
# Same-value external writes must not preserve reservations on other cores.
h.mem_write(0x1000, struct.pack('<I', 0x11))
h.cpus[1].qemu_clear_exclusive_reservation()
for cpu in h.cpus:
    assert cpu.qemu_run(1)[0] == c.QEMU_HEDGEHOG_RUN_BUDGET_EXHAUSTED
    assert cpu.reg_read(2, size=8) == 1
# A fresh native reservation and successful secondary store update canonical
# RAM and the one physical dirty bitmap used by the owner snapshot.
cpu = h.cpus[-1]
cpu.qemu_set_pc(0)
assert cpu.qemu_run(2)[0] == c.QEMU_HEDGEHOG_RUN_BUDGET_EXHAUSTED
assert cpu.reg_read(2, size=8) == 0
assert h.mem_read(0x1000, 4) == struct.pack('<I', 0x22)
dirty = h.qemu_collect_dirty_ram_pages(clear=False)
assert 0x1000 in dirty
assert cpu.qemu_collect_dirty_ram_pages(clear=False) == dirty
h.close()
''')


def test_native_reset_vector_and_historical_control_validation():
    run_native(SETUP + r'''
h = create(2, properties={'rvbar': 0x80})
h.mem_map(0, 4096)
h.mem_write(0x80, struct.pack('<2I', 0x91000400, 0xd503207f))
cpu = h.cpus[1]
assert cpu.qemu_get_pc() == 0x80
initial = cpu.qemu_cpu_power_state()
cpu.qemu_validate_cpu_control_state(initial)
cpu.qemu_request_cpu_power(True)
assert cpu.qemu_get_pc() == 0x80 and cpu.qemu_cpu_power_state()['instruction_count'] == 0
assert cpu.qemu_run()[0] == c.QEMU_HEDGEHOG_RUN_HALTED
assert cpu.qemu_get_pc() == 0x88 and cpu.reg_read(0, size=8) == 1
assert cpu.qemu_cpu_power_state()['instruction_count'] == 2
# Historical validation is pure and does not require the current power state.
before = cpu.qemu_cpu_power_state()
cpu.qemu_validate_cpu_control_state(initial)
assert cpu.qemu_cpu_power_state() == before
for field, value in [('size', 0), ('cpu_index', 0), ('version', 0),
                     ('events_pending', 1), ('instruction_count', 1 << 63),
                     ('powered_on', 2), ('pending_reset', 2)]:
    try:
        cpu.qemu_validate_cpu_control_state(dict(initial, **{field: value}))
    except HedgehogError:
        pass
    else:
        raise AssertionError(field)
    assert cpu.qemu_cpu_power_state() == before
try:
    cpu.qemu_restore_cpu_control_state(initial)
except HedgehogError:
    pass
else:
    raise AssertionError('restored controls before matching architectural power')
assert cpu.qemu_cpu_power_state() == before
h.close()
''')


def test_cross_cpu_irq_line_from_mmio_and_guest_code_invalidation():
    run_native(SETUP + r'''
h = create(2, off=False)
first, second = h.cpus
h.mem_map(0, 4096)
# CPU0 reads a device then waits. The device changes CPU1's IRQ line without
# executing CPU1, mutating CPU0's context, or changing the callback source.
h.mem_write(0, struct.pack('<3I', 0xd2820001, 0xf9400020, 0xd503207f))
sources = []
def read(offset, size):
    sources.append(h.qemu_current_cpu_index())
    if offset == 8:
        first.qemu_set_hard_interrupt(False)
        return 0
    second.qemu_set_hard_interrupt(True)
    assert second.qemu_cpu_power_state()['instruction_count'] == 0
    return 0
h.mem_map_mmio(0x1000, 4096, read, lambda *args: None)
assert first.qemu_run()[0] == c.QEMU_HEDGEHOG_RUN_HALTED
assert sources == [0]
assert first.qemu_arm_diagnostics()['interrupt_request'] == 0
assert second.qemu_arm_diagnostics()['interrupt_request'] != 0
second.qemu_set_hard_interrupt(False)
# Translate and execute CPU0's tiny routine, then have CPU1 overwrite its
# instruction through a genuine guest store into the same physical RAM.
h.mem_write(0x40, struct.pack('<4I', 0xd2800020, 0xd2820101,
                            0xf9400023, 0xd503207f))
h.mem_write(0x80, struct.pack('<2I', 0xb9000041, 0xd503207f))
first.qemu_set_pc(0x40)
first.qemu_set_hard_interrupt(True)
assert first.qemu_run()[0] == c.QEMU_HEDGEHOG_RUN_HALTED
first.qemu_set_hard_interrupt(False)
assert first.reg_read(0, size=8) == 1
second.reg_write(1, 0xd2800040)  # MOV x0,#2
second.reg_write(2, 0x40)
second.qemu_set_pc(0x80)
assert second.qemu_run()[0] == c.QEMU_HEDGEHOG_RUN_HALTED
assert h.mem_read(0x40, 4) == struct.pack('<I', 0xd2800040)
# Reasserting power on an already powered-on CPU does not wake its WFI.
before = first.qemu_cpu_power_state()['instruction_count']
first.qemu_request_cpu_power(True, reset=False)
assert first.qemu_run()[0] == c.QEMU_HEDGEHOG_RUN_HALTED
assert first.qemu_cpu_power_state()['instruction_count'] == before
first.qemu_set_pc(0x40)
first.qemu_set_hard_interrupt(True)
assert first.qemu_run()[0] == c.QEMU_HEDGEHOG_RUN_HALTED
first.qemu_set_hard_interrupt(False)
assert first.reg_read(0, size=8) == 2
h.close()
''')


def test_heterogeneous_cpu_properties_keep_native_affinity_and_identity():
    run_native(SETUP + r'''
h = Hedgehog(c.HEDGEHOG_ARCH_ARM64, 0, cpu_type='cortex-a55', cpu_configs=[
    {'cpu_type': 'cortex-a55', 'properties': {'mp-affinity': 0x100,
                                           'start-powered-off': False}},
    {'cpu_type': 'cortex-a76', 'properties': {'mp-affinity': 0x200,
                                           'start-powered-off': True}}],
    deterministic_clock={'domain_id': 303, 'epoch': 1, 'shift': 2})
for cpu in h.cpus:
    cpu.qemu_set_aarch64_reset_state(current_el=3, secure=True)
h.mem_map(0, 4096)
# MRS x0,MPIDR_EL1; MRS x1,MIDR_EL1; WFI
h.mem_write(0, struct.pack('<3I', 0xd53800a0, 0xd5380001, 0xd503207f))
identities = [cpu.qemu_arm_cpu_identity() for cpu in h.cpus]
assert [i['affinity'] for i in identities] == [0x100, 0x200]
assert [i['cpu_index'] for i in identities] == [0, 1]
assert all(i['version'] == 1 and i['size'] == 48 and i['current_el'] == 3
           for i in identities)
assert identities == [cpu.qemu_arm_cpu_identity() for cpu in h.cpus]
for cpu in h.cpus:
    if cpu.cpu_index:
        cpu.qemu_request_cpu_power(True)
    assert cpu.qemu_run()[0] == c.QEMU_HEDGEHOG_RUN_HALTED
assert [cpu.reg_read(0, size=8) & 0xff00ffffff for cpu in h.cpus] == [0x100, 0x200]
assert (h.reg_read(1, size=8) >> 4) & 0xfff == 0xd05
assert (h.cpus[1].reg_read(1, size=8) >> 4) & 0xfff == 0xd0b
assert h.qemu_deterministic_clock_state()['instruction_count'] == 6
h.close()
''')


def test_native_virtual_mpidr_view_and_per_cpu_system_registers():
    run_native(SETUP + r'''
h = Hedgehog(c.HEDGEHOG_ARCH_ARM64, 0, cpu_type='max', cpu_configs=[
    {'properties': {'mp-affinity': 0x100 + i, 'rvbar': i * 0x100,
                    'start-powered-off': i > 0}} for i in range(2)],
    deterministic_clock={'domain_id': 404, 'epoch': 1, 'shift': 3})
h.mem_map(0, 4096)
for index, cpu in enumerate(h.cpus):
    cpu.qemu_set_aarch64_reset_state(current_el=2, secure=False)
    base = index * 0x100
    # Native EL2 code writes VMPIDR/HCR/SPSR/ELR and ERETs to AArch64 EL1.
    words = [0xd2800000 | ((0x400 + index) << 5), 0xd51c00a0,
             0xd2800000 | ((0x5500 + index) << 5), 0xd51c0000,
             0xd2b00000, 0xd51c1100, 0xd28000a0, 0xd51c4000,
             0xd2800000 | ((base + 0x40) << 5), 0xd51c4020, 0xd69f03e0]
    h.mem_write(base, struct.pack('<11I', *words))
    h.mem_write(base + 0x40, struct.pack('<3I', 0xd53800a1, 0xd5380002, 0xd503207f))
    if index:
        cpu.qemu_request_cpu_power(True)
    assert cpu.qemu_run()[0] == c.QEMU_HEDGEHOG_RUN_HALTED
    assert cpu.qemu_arm_diagnostics()['current_el'] == 1
    assert cpu.reg_read(1, size=8) == 0x400 + index
    assert cpu.reg_read(2, size=8) == 0x5500 + index
    identity = cpu.qemu_arm_cpu_identity()
    assert identity['affinity'] == 0x100 + index
    assert identity['vmpidr_el2'] == 0x400 + index and identity['current_el'] == 1
    assert identity['vpidr_el2'] == 0x5500 + index
# Reset mutates both virtual IDs in real native architectural state. Restore
# the captured per-core tokens, then execute guest MRS again to verify them.
saved = [cpu.qemu_arm_cpu_identity() for cpu in h.cpus]
for index, cpu in enumerate(h.cpus):
    cpu.qemu_request_cpu_power(True)
    assert cpu.qemu_run(1)[0] == c.QEMU_HEDGEHOG_RUN_BUDGET_EXHAUSTED
    changed = cpu.qemu_arm_cpu_identity()
    assert changed['vmpidr_el2'] != saved[index]['vmpidr_el2']
    cpu.qemu_validate_arm_cpu_identity(saved[index])
    assert cpu.qemu_arm_cpu_identity() == changed
    for field, value in [('cpu_index', 1 - index), ('affinity', 123), ('midr', 0),
                         ('size', 0), ('version', 0), ('current_el', 4)]:
        try:
            cpu.qemu_restore_arm_virtual_identity(dict(saved[index], **{field: value}))
        except HedgehogError:
            pass
        else:
            raise AssertionError(field)
        assert cpu.qemu_arm_cpu_identity() == changed
    cpu.qemu_restore_arm_virtual_identity(saved[index])
    restored = cpu.qemu_arm_cpu_identity()
    assert restored['affinity'] == changed['affinity'] and restored['midr'] == changed['midr']
    assert restored['current_el'] == changed['current_el'] == 2
    assert restored['vmpidr_el2'] == 0x400 + index and restored['vpidr_el2'] == 0x5500 + index
    # Resume the synthetic EL2 setup after the virtual ID writes. It performs
    # the HCR/SPSR/ELR/ERET sequence and guest MRS from the restored native IDs.
    cpu.qemu_set_pc(index * 0x100 + 16)
    assert cpu.qemu_run()[0] == c.QEMU_HEDGEHOG_RUN_HALTED
    assert cpu.reg_read(1, size=8) == 0x400 + index
    assert cpu.reg_read(2, size=8) == 0x5500 + index
h.close()
''')


def test_all_cpu_checkpoint_restores_pending_release_and_single_clock():
    run_native(SETUP + r'''
def wait_state(cpu):
    # Stopped maintenance may still finish on the native worker. Preserve
    # the pending power command and never execute a guest to capture it.
    deadline = time.monotonic() + 2
    while True:
        try:
            return cpu.qemu_arm_wait_state()
        except HedgehogError as error:
            if ('ARM wait state has pending CPU reset or queued work' not in str(error)
                    or time.monotonic() >= deadline):
                raise
            time.sleep(0.001)
h = create(2)
h.mem_map(0, 4096)
h.mem_write(0, struct.pack('<I', 0xd503207f))
assert h.qemu_run()[0] == c.QEMU_HEDGEHOG_RUN_HALTED
h.cpus[1].qemu_request_cpu_power(True)
clock = h.qemu_deterministic_clock_state()
ram = h.mem_read(0, 4096)
saved = []
for cpu in h.cpus:
    record = {'wait': wait_state(cpu),
              'diagnostics': cpu.qemu_arm_diagnostics(),
              'control': cpu.qemu_cpu_power_state(), 'pc': cpu.qemu_get_pc(),
              'x0': cpu.reg_read(0, size=8)}
    cpu.qemu_validate_cpu_control_state(record['control'])
    saved.append(record)
assert not saved[1]['control']['powered_on'] and saved[1]['control']['power_pending']
assert h.cpus[1].qemu_run()[0] == c.QEMU_HEDGEHOG_RUN_HALTED
after = h.cpus[1].qemu_cpu_power_state()
after_clock = h.qemu_deterministic_clock_state()
h.qemu_request_cpu_power(False, reset=False)
assert h.qemu_run()[0] == c.QEMU_HEDGEHOG_RUN_HALTED
h.mem_write(0x100, b'changed')
# One global owner restores clock/RAM. Each core restores its own captured
# architectural token and posted controls, not a clone of CPU0's state.
h.qemu_restore_deterministic_clock(clock)
h.mem_write(0, ram)
for cpu, record in zip(h.cpus, saved):
    cpu.qemu_set_pc(record['pc'])
    cpu.reg_write(0, record['x0'])
    cpu.qemu_restore_arm_wait_configuration(record['wait'])
    cpu.qemu_restore_arm_generic_timers(
        virtual_clock_ns=record['wait']['virtual_clock_ns'],
        cvals=record['diagnostics']['generic_timer_cval'],
        controls=record['diagnostics']['generic_timer_ctl'])
    cpu.qemu_restore_arm_wait_state(record['wait'])
    cpu.qemu_restore_cpu_control_state(record['control'])
assert h.qemu_deterministic_clock_state() == clock
assert h.mem_read(0, 4096) == ram
assert [cpu.qemu_cpu_power_state() for cpu in h.cpus] == [r['control'] for r in saved]
assert h.cpus[1].qemu_run()[0] == c.QEMU_HEDGEHOG_RUN_HALTED
assert h.cpus[1].qemu_cpu_power_state() == after
assert h.qemu_deterministic_clock_state() == after_clock
h.close()
''')


@pytest.mark.parametrize('clear_view', [0, 1])
def test_sibling_io_boundary_admits_group_clear_before_external_store(clear_view):
    run_native(SETUP + 'clear_view = ' + str(clear_view) + r'''
h = create(2, off=False)
first, second = h.cpus
h.mem_map(0, 8192)
# The primary reserves and then stores. The secondary reserves, reads a
# modeled device, then stores. Both reservations cover the same physical word.
h.mem_write(0, struct.pack('<4I', 0x885f7c01, 0xb94000a4,
                          0x88027c03, 0xd503207f))
h.mem_write(0x40, struct.pack('<3I', 0x885f7c01, 0x88027c03, 0xd503207f))
h.mem_write(0x1000, struct.pack('<I', 0x11))
observations = []
def read(offset, width):
    observations.append(h.qemu_current_cpu_index())
    h.cpus[clear_view].qemu_clear_exclusive_reservation()
    h.mem_write(0x1000, struct.pack('<I', 0x11))
    return 0
h.mem_map_mmio(0x2000, 4096, read, lambda *args: None)
for cpu in h.cpus:
    cpu.reg_write(0, 0x1000)
    cpu.reg_write(3, 0x22)
    cpu.reg_write(5, 0x2000)
first.qemu_set_pc(0x40)
assert first.qemu_run(1)[0] == c.QEMU_HEDGEHOG_RUN_BUDGET_EXHAUSTED
assert second.qemu_run(1)[0] == c.QEMU_HEDGEHOG_RUN_BUDGET_EXHAUSTED
assert second.qemu_run(1)[0] == c.QEMU_HEDGEHOG_RUN_BUDGET_EXHAUSTED
assert observations == [1]
assert first.qemu_run(1)[0] == c.QEMU_HEDGEHOG_RUN_BUDGET_EXHAUSTED
assert second.qemu_run(1)[0] == c.QEMU_HEDGEHOG_RUN_BUDGET_EXHAUSTED
assert first.reg_read(2, size=8) == second.reg_read(2, size=8) == 1
assert h.mem_read(0x1000, 4) == struct.pack('<I', 0x11)
h.close()
''')


def test_group_setup_seals_before_unreleased_sibling_first_execution():
    run_native(SETUP + r'''
h = create(2)
h.mem_map(0, 4096)
h.mem_write(0, struct.pack('<I', 0xd503207f))
assert h.qemu_run()[0] == c.QEMU_HEDGEHOG_RUN_HALTED
secondary = h.cpus[1]
assert secondary.qemu_cpu_power_state()['instruction_count'] == 0
for operation in (lambda: secondary.qemu_connect_cpu_wait_observer(lambda event: None),
                  lambda: secondary.qemu_set_dirty_ram_tracking(True),
                  lambda: secondary.qemu_set_aarch64_cp_reg_value(
                      3, 0, 0, 0, 5, reset_value=0)):
    try:
        operation()
    except HedgehogError:
        pass
    else:
        raise AssertionError('late group setup accepted')
assert secondary.qemu_cpu_power_state()['instruction_count'] == 0
h.close()
''')


def test_off_core_host_events_drain_without_guest_execution():
    run_native(SETUP + r'''
h = create(2)
h.mem_map(0, 4096)
h.mem_write(0, struct.pack('<3I', 0x91000400, 0x91000400, 0xd503207f))
secondary = h.cpus[1]
events = []
def timer():
    assert h.qemu_current_cpu_index() is None
    h.qemu_clear_exclusive_reservation()
    h.mem_write(0x100, b'x')
    events.append('delivered')
secondary.qemu_connect_virtual_timer(timer)
secondary.qemu_arm_virtual_timer(16)
assert h.qemu_run()[0] == c.QEMU_HEDGEHOG_RUN_HALTED
before = h.qemu_deterministic_clock_state()
state = secondary.qemu_cpu_power_state()
assert not state['powered_on'] and state['events_pending']
assert state['instruction_count'] == 0 and events == []
try:
    h.qemu_advance_idle_clock()
except HedgehogError:
    pass
else:
    raise AssertionError('idle advanced past undelivered off-core host work')
assert secondary.qemu_run()[0] == c.QEMU_HEDGEHOG_RUN_HALTED
assert events == ['delivered'] and h.mem_read(0x100, 1) == b'x'
after = secondary.qemu_cpu_power_state()
assert not after['powered_on'] and not after['events_pending']
assert after['instruction_count'] == 0 and h.qemu_deterministic_clock_state() == before
h.qemu_advance_idle_clock()
h.close()
''')


def test_irq_enabled_unbounded_turns_take_secondary_architectural_vector():
    run_native(SETUP + r'''
h = create(2, off=False)
first, second = h.cpus
h.mem_map(0, 8192)
# Secondary configures its EL3 vector and IRQ routing, unmasks IRQ, then loops.
h.mem_write(0, struct.pack('<7I', 0xd2820000, 0xd51ec000,
    0xd2800040, 0xd51e1100, 0xd5033fdf, 0xd50342ff, 0x14000000))
# Primary asserts a device interrupt for the secondary, then waits.
h.mem_write(0x100, struct.pack('<4I', 0xd2840001, 0x52800020,
                              0xb9000020, 0xd503207f))
# The real EL3 IRQ vector records execution, acknowledges the device, ERETs.
h.mem_write(0x1280, struct.pack('<4I', 0xd2800cc6, 0xd2840001,
                               0xb900003f, 0xd69f03e0))
writes = []
def write(offset, value, width):
    source = h.qemu_current_cpu_index()
    writes.append((source, value))
    second.qemu_set_hard_interrupt(bool(value))
h.mem_map_mmio(0x2000, 4096, lambda *args: 0, write)
second.hook_block(24, 24, lambda *args: True)
assert second.qemu_run(0)[0] == c.QEMU_HEDGEHOG_RUN_STOP_REQUESTED
assert second.qemu_get_pc() == 24 and second.reg_read(6, size=8) == 0
first.qemu_set_pc(0x100)
assert first.qemu_run(0)[0] == c.QEMU_HEDGEHOG_RUN_HALTED
assert writes == [(0, 1)] and second.reg_read(6, size=8) == 0
second.qemu_reset_stop()
assert second.qemu_run(0)[0] == c.QEMU_HEDGEHOG_RUN_STOP_REQUESTED
assert writes == [(0, 1), (1, 0)]
assert second.reg_read(6, size=8) == 0x66 and first.reg_read(6, size=8) == 0
assert second.qemu_get_pc() == 24
assert second.qemu_arm_diagnostics()['current_el'] == 3
h.close()
''')


def test_cpu_group_without_instruction_clock_still_returns_at_wait():
    run_native(SETUP + r'''
h = create(2, clock=False)
h.mem_map(0, 4096)
h.mem_write(0, struct.pack('<I', 0xd503207f))
blocks = []
for cpu in h.cpus:
    cpu.hook_block(0, 0, lambda _h, pc, size, data, i=cpu.cpu_index:
        blocks.append(i) or False)
secondary = h.cpus[1]
secondary.qemu_set_hard_interrupt(True)
assert secondary.qemu_run(0)[0] == c.QEMU_HEDGEHOG_RUN_HALTED
assert blocks == [] and not secondary.qemu_cpu_power_state()['powered_on']
secondary.qemu_set_hard_interrupt(False)
assert h.qemu_run(0)[0] == c.QEMU_HEDGEHOG_RUN_HALTED
assert blocks == [0]
secondary.qemu_request_cpu_power(True)
assert secondary.qemu_run(0)[0] == c.QEMU_HEDGEHOG_RUN_HALTED
assert blocks == [0, 1]
assert not secondary.qemu_cpu_power_state()['instruction_count_valid']
h.close()
''')


@pytest.mark.parametrize('wait_instruction', [0xd503207f, 0xd503205f], ids=['wfi', 'wfe'])
def test_armed_timer_wait_returns_while_sibling_is_runnable(wait_instruction):
    run_native(SETUP + 'wait_instruction = ' + str(wait_instruction) + r'''
h = create(2, off=False)
h.mem_map(0, 4096)
h.mem_write(0, struct.pack('<I', wait_instruction))
fired = []
h.qemu_connect_virtual_timer(lambda: fired.append(True))
h.qemu_arm_virtual_timer(1_000_000)
assert h.cpus[1].qemu_cpu_power_state()['runnable']
assert h.qemu_run(0)[0] == c.QEMU_HEDGEHOG_RUN_HALTED
clock = h.qemu_deterministic_clock_state()
assert clock['instruction_count'] == 1 and clock['clock_ns'] == 8
assert clock['idle_ns'] == 0 and fired == []
assert h.cpus[1].qemu_cpu_power_state()['runnable']
try:
    h.qemu_advance_idle_clock()
except HedgehogError:
    pass
else:
    raise AssertionError('advanced idle with a runnable sibling')
assert h.qemu_deterministic_clock_state() == clock
h.close()
''')


HELPERS = r'''
import copy, ctypes
from qemu.hedgehog.backend import _aarch64_cp_reg_state_argument
def sysreg(op0, op1, crn, crm, op2, rt, read=False):
    return (0xd5000000 | (int(read) << 21) | (op0 << 19) |
            (op1 << 16) | (crn << 12) | (crm << 8) | (op2 << 5) | rt)
def state(cpu):
    deadline = time.monotonic() + 2
    while True:
        try:
            return cpu.qemu_aarch64_cp_reg_state()
        except HedgehogError as error:
            if ('stored CPREG state has queued CPU work' not in str(error) or
                    time.monotonic() >= deadline):
                raise
            time.sleep(0.001)
'''


def test_stored_cpreg_guest_write_reset_restore_and_per_cpu_isolation():
    run_native(SETUP + HELPERS + r'''
h = create(3, off=False)
encodings = ((3, 7, 15, 14, 5), (3, 7, 15, 15, 6))
stop_at_entry = [False] * 3
for index, cpu in enumerate(h.cpus):
    for reg, encoding in reversed(list(enumerate(encodings))):
        cpu.qemu_add_aarch64_cp_reg(*encoding, min_el=3,
                                  reset_value=0x100 * (index + 1) + reg)
    cpu.qemu_connect_instruction_markers([0],
        lambda pc, i=index: stop_at_entry[i])
h.mem_map(0, 4096)
h.mem_write(0, struct.pack('<5I',
    sysreg(*encodings[0], 0), sysreg(*encodings[1], 1),
    sysreg(*encodings[0], 2, read=True), sysreg(*encodings[1], 3, read=True),
    0xd503207f))
h.mem_write(0x40, struct.pack('<3I',
    sysreg(*encodings[0], 4, read=True), sysreg(*encodings[1], 5, read=True),
    0xd503207f))
initial = [state(cpu) for cpu in h.cpus]
assert [tuple(reg[name] for name in ('opc0','opc1','crn','crm','opc2'))
        for reg in initial[0]['registers']] == list(encodings)
for index, cpu in enumerate(h.cpus):
    cpu.reg_write(0, 0x1000 + index)
    cpu.reg_write(1, 0x2000 + index)
    assert cpu.qemu_run(0)[0] == c.QEMU_HEDGEHOG_RUN_HALTED
    assert [cpu.reg_read(reg, size=8) for reg in (2,3)] == [0x1000+index,0x2000+index]
saved = [state(cpu) for cpu in h.cpus]
for index, packet in enumerate(saved):
    assert [reg['value'] for reg in packet['registers']] == [0x1000+index,0x2000+index]
    assert [reg['reset_value'] for reg in packet['registers']] == [0x100*(index+1),0x100*(index+1)+1]
    before = state(h.cpus[(index + 1) % 3])
    try:
        h.cpus[(index + 1) % 3].qemu_validate_aarch64_cp_reg_state(packet)
    except HedgehogError:
        pass
    else:
        raise AssertionError('different core reset configuration accepted')
    assert state(h.cpus[(index + 1) % 3]) == before
# A reset restores the original definitions; historical validation accepts
# different live values and has no architectural or clock side effects.
for index, cpu in enumerate(h.cpus):
    stop_at_entry[index] = True
    cpu.qemu_request_cpu_power(True, reset=True)
    assert cpu.qemu_run(0)[0] == c.QEMU_HEDGEHOG_RUN_STOP_REQUESTED
    assert state(cpu) == initial[index]
    before, clock = state(cpu), h.qemu_deterministic_clock_state()
    cpu.qemu_validate_aarch64_cp_reg_state(saved[index])
    assert state(cpu) == before and h.qemu_deterministic_clock_state() == clock
    cpu.qemu_restore_aarch64_cp_reg_state(saved[index])
    assert state(cpu) == saved[index]
    assert h.qemu_deterministic_clock_state() == clock
    stop_at_entry[index] = False
    cpu.qemu_set_pc(0x40)
    cpu.qemu_reset_stop()
    assert cpu.qemu_run(0)[0] == c.QEMU_HEDGEHOG_RUN_HALTED
    assert [cpu.reg_read(reg, size=8) for reg in (4,5)] == [0x1000+index,0x2000+index]
# Native (not only Python) preflight must reject a late configuration error
# before changing an earlier live value; also reject reserved/version fields.
cpu = h.cpus[0]
before = state(cpu)
raw = _aarch64_cp_reg_state_argument(before)
raw[0].value ^= 0xff
raw[1].reset_value ^= 1
lib, handle = cpu._backend._lib, cpu._backend._handle
assert not lib.hedgehog_backend_restore_aarch64_cp_reg_state(handle, 1, raw, len(raw), None)
assert state(cpu) == before
raw = _aarch64_cp_reg_state_argument(before)
raw[1].reserved = 1
assert not lib.hedgehog_backend_validate_aarch64_cp_reg_state(handle, 1, raw, len(raw), None)
assert not lib.hedgehog_backend_restore_aarch64_cp_reg_state(handle, 2, raw, len(raw), None)
assert state(cpu) == before
for transform in (
    lambda p: p['registers'].pop(),
    lambda p: p['registers'].reverse(),
    lambda p: p['registers'][1].update(opc2=p['registers'][0]['opc2'], crm=p['registers'][0]['crm']),
    lambda p: p['registers'][0].update(value=-1),
    lambda p: p['registers'][1].update(reset_value=1 << 64),
    lambda p: p.update(version=True),
):
    malformed = copy.deepcopy(before)
    transform(malformed)
    try:
        cpu.qemu_restore_aarch64_cp_reg_state(malformed)
    except HedgehogError:
        pass
    else:
        raise AssertionError('malformed CPREG token accepted')
    assert state(cpu) == before
h.close()
''')


def test_empty_off_core_bank_and_active_group_refusal():
    run_native(SETUP + HELPERS + r'''
h = create(2)
h.qemu_add_aarch64_cp_reg(3, 7, 15, 14, 5, reset_value=0x12)
initial = state(h)
off = h.cpus[1]
assert state(off) == {'version':1, 'registers':[]}
off.qemu_validate_aarch64_cp_reg_state(state(off))
off.qemu_restore_aarch64_cp_reg_state(state(off))
assert off.qemu_cpu_power_state()['instruction_count'] == 0
seen = []
def read(offset, width):
    for operation in (lambda: h.qemu_aarch64_cp_reg_state(),
                      lambda: off.qemu_restore_aarch64_cp_reg_state({'version':1,'registers':[]})):
        try:
            operation()
        except HedgehogError as error:
            assert 'stopped group' in str(error), str(error)
            seen.append(True)
        else:
            raise AssertionError('active group CPREG checkpoint operation accepted')
    return 0
h.mem_map(0, 4096)
h.mem_map_mmio(0x1000, 4096, read, lambda *args: None)
h.mem_write(0, struct.pack('<3I', 0xd2820001, 0xf9400020, 0xd503207f))
assert h.qemu_run(0)[0] == c.QEMU_HEDGEHOG_RUN_HALTED
assert seen == [True,True] and state(h) == initial
assert off.qemu_cpu_power_state()['instruction_count'] == 0
h.close()
''')


def test_stored_override_restore_does_not_replay_reset_property_side_effects():
    run_native(SETUP + HELPERS + r'''
h = create(2)
# Explicitly stored architectural overrides exercise setup/reset-derived
# properties separately from their guest-writable live bank.
h.qemu_set_aarch64_cp_reg_value(3,0,0,0,5, reset_value=0x44)
h.qemu_set_aarch64_cp_reg_value(3,3,14,0,0, reset_value=1000000)
h.qemu_connect_instruction_markers([0], lambda pc: True)
h.mem_map(0,4096)
h.mem_write(0,struct.pack('<I',0xd503207f))
packet = state(h)
changed = copy.deepcopy(packet)
for reg in changed['registers']:
    reg['value'] = 0x77 if reg['crn'] == 0 else 0
identity, clock = h.qemu_arm_cpu_identity(), h.qemu_deterministic_clock_state()
assert identity['affinity'] == 0x44
h.qemu_restore_aarch64_cp_reg_state(changed)
assert state(h) == changed
assert h.qemu_arm_cpu_identity() == identity
assert h.qemu_deterministic_clock_state() == clock
h.qemu_request_cpu_power(True, reset=True)
assert h.qemu_run(0)[0] == c.QEMU_HEDGEHOG_RUN_STOP_REQUESTED
assert state(h) == packet
assert h.qemu_arm_cpu_identity()['affinity'] == 0x44
assert h.cpus[1].qemu_cpu_power_state()['instruction_count'] == 0
h.close()
''')
