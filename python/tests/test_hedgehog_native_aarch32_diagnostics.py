# SPDX-License-Identifier: GPL-2.0-or-later
"""Read-only first-abort views through the public native SDK."""

import pytest

from test_hedgehog_native_aarch32_state import native


@pytest.mark.parametrize('kind', ('data', 'prefetch'))
@pytest.mark.parametrize('nonsecure', (False, True))
def test_first_abort_diagnostics_match_architectural_fault_reads(kind, nonsecure):
    native(f'kind={kind!r}\nnonsecure={nonsecure!r}\n' + r'''
if nonsecure:
    e.qemu_set_arm_security_state(secure=False)
e.qemu_set_arm_vbar(0x4000)
is_data = kind == 'data'
vector = 0x4010 if is_data else 0x400c
# A setup-time observation stops before the original handler's first MRC.
hits = []
def first_vector(pc):
    hits.append(pc)
    return len(hits) == 1
e.qemu_connect_instruction_markers((vector,), first_vector)
status_mrc = 0xee152f10 | (0 if is_data else 1 << 5)
address_mrc = 0xee163f10 | (0 if is_data else 2 << 5)
e.mem_write(vector, struct.pack('<3I', status_mrc, address_mrc, 0xe320f003))
e.mem_write(0x1000, bytes.fromhex('000091e503f020e3'))
put(0, 0x12345678)
put(1, 0x20000000)
put(13, 0x8000)
e.qemu_set_pc(0x1000 if is_data else 0x20000000)
before_cpsr = get(25)
result, cpu_exit = e.qemu_run_interruptible(100)
assert result == c.QEMU_HEDGEHOG_RUN_STOP_REQUESTED, (result, cpu_exit)
assert get(15) == vector and get(2) == 0 and get(3) == 0
state = capture()
clock = e.qemu_deterministic_clock_state()
control = e.qemu_cpu_power_state()
view = e.qemu_aarch32_cpu_state_diagnostics(state)
assert view['active']['mode'] == 0x17, view
assert view['active']['spsr'] == before_cpsr, view
assert view['active']['lr'] == (0x1008 if is_data else 0x20000004), view
assert view['registers']['pc'] == vector
assert view['registers']['r0'] == 0x12345678
assert view['banked_shadows']['svc']['sp_shadow'] == 0x8000
assert view['banked_shadows']['abt']['spsr_shadow'] != view['active']['spsr']
assert capture() == state
assert e.qemu_deterministic_clock_state() == clock
assert e.qemu_cpu_power_state() == control
# Genuine MRC instructions independently verify both selected fault fields.
assert e.qemu_run_interruptible(100)[0] == c.QEMU_HEDGEHOG_RUN_HALTED
bank = '_NS' if nonsecure else '_S'
assert view['cp15_registers'][('DFSR' if is_data else 'IFSR') + bank]['value'] == get(2) == 8
assert view['cp15_registers'][('DFAR' if is_data else 'IFAR') + bank]['value'] == get(3) == 0x20000000
# The old token is historical; decoding cannot restore it or mutate current state.
current = capture()
assert e.qemu_aarch32_cpu_state_diagnostics(state) == view
assert capture() == current
bad = bytearray(state)
bad[-1] ^= 1
try:
    e.qemu_aarch32_cpu_state_diagnostics(bytes(bad))
except HedgehogError:
    pass
else:
    raise AssertionError('corrupt diagnostic token admitted')
assert capture() == current
''')
