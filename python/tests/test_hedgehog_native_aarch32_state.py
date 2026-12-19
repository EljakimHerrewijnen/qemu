# SPDX-License-Identifier: GPL-2.0-or-later
"""Complete host checkpoints, independent of guest context-switch tests."""

import os
from pathlib import Path
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]


def native(body, *, cpus=('cortex-a32',)):
    library = Path(os.environ.get(
        'QEMU_HEDGEHOG_BACKEND_LIBRARY', ROOT / 'build/libqemu-hedgehog-backend.so'))
    if not library.is_file():
        pytest.skip('optional native library unavailable')
    script = f'cpus={cpus!r}\n' + r'''
import hashlib, struct, time
from qemu.hedgehog import Hedgehog, HedgehogError, constants as c
e = Hedgehog(c.HEDGEHOG_ARCH_ARM, 0, cpu_type=cpus[0], machine_type='none',
             cpu_configs=[{'cpu_type': name, 'properties': {'mp-affinity': i}}
                          for i, name in enumerate(cpus)], coverage=False,
             deterministic_clock={'domain_id': 0x1234, 'epoch': 1, 'shift': 0})
e.mem_map(0, 0x10000)
def put(index, value): e.reg_write(index, struct.pack('<I', value))
def get(index): return e.reg_read(index, size=4)
def mode(value): put(25, 0x1c0 | value)
def stopped(operation, *arguments):
    until = time.monotonic() + 1
    while True:
        try: return operation(*arguments)
        except HedgehogError as exc:
            if ('pending reset or CPU work' not in str(exc) or
                    time.monotonic() >= until): raise
            time.sleep(.001)
def capture(): return stopped(e.qemu_aarch32_cpu_state)
def restore(state): return stopped(e.qemu_restore_aarch32_cpu_state, state)
def reset(): return stopped(e.qemu_reset_cpu)
def execute(raw, count=100):
    e.mem_write(0x1000, raw)
    e.qemu_set_pc(0x1000)
    return e.qemu_run_interruptible(count)
def reject(value):
    before = capture()
    for operation in (e.qemu_validate_aarch32_cpu_state,
                      e.qemu_restore_aarch32_cpu_state):
        try: operation(value)
        except HedgehogError: pass
        else: raise AssertionError('invalid checkpoint accepted')
        assert capture() == before
def edit(state, offset, raw):
    # Opaque format is inspected only to exercise native structural preflight.
    value = bytearray(state)
    value[offset:offset+len(raw)] = raw
    value[80:112] = hashlib.sha256(value[112:]).digest()
    return bytes(value)
try:
''' + '\n'.join('    ' + line for line in body.splitlines()) + r'''
finally: e.close()
'''
    result = subprocess.run(
        [sys.executable, '-c', script], cwd=ROOT, text=True, capture_output=True,
        timeout=30, env=dict(os.environ, PYTHONPATH=str(ROOT / 'python'),
                            QEMU_HEDGEHOG_BACKEND_LIBRARY=str(library)))
    assert result.returncode == 0, result.stdout + result.stderr


def test_native_checkpoint_rejects_corruption_and_invalid_architecture_atomically():
    native(r'''
state = capture()
assert e.qemu_validate_aarch32_cpu_state(state)
assert capture() == state
for value in (b'', state[:-1], state+b'\0', b'\0'*len(state)):
    reject(value)
for offset in (0, 32, 40, 48, 80, 112, len(state)-1):
    value = bytearray(state); value[offset] ^= 0x80
    reject(bytes(value))
# Recompute checksum after deliberately forging an invalid mode and PC.
reject(edit(state, 120, struct.pack('>I', 0)))
reject(edit(state, 192, struct.pack('>I', 1)))  # r15 must be aligned
reject(edit(state, 120, struct.pack('>I', 0x1da)))  # secure Hyp is impossible
reject(edit(state, 120, struct.pack('>I', 0x404001d3)))  # unsupported CPSR.PAN
reject(edit(state, 1328, struct.pack('>I', 0)))  # native FPSID is immutable
reject(edit(state, 1360, struct.pack('>I', 1)))  # stored FPEXC keeps EN only
''')


def test_native_checkpoint_view_reads_historical_registers_and_irq_without_restore():
    native(r'''
for index in range(15):put(index,0x100+index)
e.qemu_set_pc(0x2000)
e.qemu_set_cpu_gpio(0,True)
state=capture()
expected={f'r{i}':get(i) for i in range(13)}
expected.update(sp=get(13),lr=get(14),pc=get(15),cpsr=get(25))
put(0,0xfeed)
e.qemu_set_cpu_gpio(0,False)
before=capture()
clock=e.qemu_deterministic_clock_state()
control=e.qemu_cpu_power_state()
view=e.qemu_aarch32_cpu_state_view(state)
assert view['registers']==expected,view
assert view['irq_line'] is True and view['irq_line_state']&2
assert view['pc']==0x2000 and view['cpsr']==expected['cpsr']
assert view['virtual_clock_ns']==clock['clock_ns']
assert capture()==before
assert e.qemu_cpu_power_state()==control
assert e.qemu_deterministic_clock_state()==clock
bad=bytearray(state);bad[-1]^=1
try:e.qemu_aarch32_cpu_state_view(bytes(bad))
except HedgehogError:pass
else:raise AssertionError('corrupt token view accepted')
assert capture()==before
''')


def test_native_pmcr_configuration_and_cycle_counter_use_virtual_clock():
    native(r'''
# MCR/MRC PMCR are real native CP15 accesses, including write-one reset bits.
put(0,7)
assert execute(bytes.fromhex('1c0f09ee1c1f19ee'),2)[0]==0
pmcr=get(1)
assert pmcr&7==1 and pmcr>>24==0x41,hex(pmcr)
assert e.qemu_get_pc()==0x1008 and get(25)&31==0x13
state=capture();clock=e.qemu_deterministic_clock_state()
reset();restore(state)
assert capture()==state and e.qemu_deterministic_clock_state()==clock
''')


def test_native_current_instruction_and_ram_word_views_preserve_state_and_monitor():
    native(r'''
e.qemu_set_coherent_ram()
put(0,0x6000);put(5,0x12345678)
e.mem_write(0x6000,struct.pack('<I',0xdeadbeef))
assert execute(bytes.fromhex('9f1f90e1954f80e1'),1)[0]==0
state=capture();clock=e.qemu_deterministic_clock_state()
control=e.qemu_cpu_power_state()
instruction=e.qemu_aarch32_instruction_view()
assert instruction=={'version':1,'pc':0x1004,'thumb':False,'length':4,
    'bytes':bytes.fromhex('954f80e1'),'physical_addresses':list(range(0x1004,0x1008))}
word=e.qemu_aarch32_ram_word_view(0x6000)
assert word=={'version':1,'address':0x6000,'bytes':struct.pack('<I',0xdeadbeef),
    'physical_addresses':list(range(0x6000,0x6004))}
assert capture()==state and e.qemu_cpu_power_state()==control
assert e.qemu_deterministic_clock_state()==clock
assert e.qemu_run_interruptible(1)[0]==0 and get(4)==0
assert e.mem_read(0x6000,4)==struct.pack('<I',0x12345678)
# Native Thumb width is determined from the translated instruction bytes.
reset();put(25,get(25)|32)
e.mem_write(0x2000,bytes.fromhex('0120d0e8af2f'))
for pc,length in ((0x2000,2),(0x2002,4)):
    e.qemu_set_pc(pc|1);before=capture()
    view=e.qemu_aarch32_instruction_view()
    assert view['pc']==pc and view['length']==length and view['thumb']
    assert view['bytes']==e.mem_read(pc,length)
    assert capture()==before
''')


def test_native_readonly_views_use_actual_execute_translation_and_reject_mmio():
    native(r'''
seen=[]
e.mem_map_mmio(0x500000,0x4000,lambda a,s:seen.append(('read',a,s)) or 0,
    lambda a,v,s:seen.append(('write',a,v,s)))
e.mem_map(0x200000,0x1000)
e.mem_write(0x8000,struct.pack('<II',0xc02,0x200c02))
e.mem_write(0x200000,bytes.fromhex('7710a0e3'))
put(0,0x8000);put(1,0x100000)
raw=bytes.fromhex('100f02ee0000a0e3500f02ee0100a0e3100f03ee100f11ee'
                  '010080e3100f01ee6ff07ff5002091e5')
assert execute(raw,10)[0]==0
e.qemu_set_pc(0x100000)
before=capture();clock=e.qemu_deterministic_clock_state()
view=e.qemu_aarch32_instruction_view()
assert view['bytes']==bytes.fromhex('7710a0e3')
assert view['physical_addresses']==list(range(0x200000,0x200004))
assert e.qemu_aarch32_ram_word_view(0x100000)['bytes']==view['bytes']
assert capture()==before and e.qemu_deterministic_clock_state()==clock
# XN is an instruction permission failure, even though a data view succeeds.
e.mem_write(0x8004,struct.pack('<I',0x200c12))
before=capture()
try:e.qemu_aarch32_instruction_view()
except HedgehogError:pass
else:raise AssertionError('XN instruction view accepted')
assert e.qemu_aarch32_ram_word_view(0x100000)['bytes']==view['bytes']
assert capture()==before
# MMU-off final MMIO bytes are never read.
reset();e.qemu_set_pc(0x500000);before=capture()
for operation in (e.qemu_aarch32_instruction_view,
                  lambda:e.qemu_aarch32_ram_word_view(0x500000)):
    try:operation()
    except HedgehogError:pass
    else:raise AssertionError('MMIO read-only view accepted')
    assert capture()==before and seen==[]
# A device-backed page table is rejected before its first MMIO callback.
reset();put(0,0x500000)
assert execute(raw[:32],8)[0]==0
before=capture()
for operation in (e.qemu_aarch32_instruction_view,
                  lambda:e.qemu_aarch32_ram_word_view(0x100000)):
    try:operation()
    except HedgehogError:pass
    else:raise AssertionError('MMIO page-table view accepted')
    assert capture()==before and seen==[]
''')


def test_native_checkpoint_restores_all_banked_registers_and_flags():
    native(r'''
banks = (0x10,0x11,0x12,0x13,0x17,0x1b)
expected = {}
for bank in banks:
    mode(bank)
    for index in range(8,15): put(index, bank*0x1000+index)
# r8-r12 share USR state except in FIQ; observe actual architecture.
for bank in banks:
    mode(bank); expected[bank] = [get(i) for i in range(8,15)]
mode(0x13)
state = capture()
for bank in banks:
    mode(bank)
    for index in range(8,15): put(index, 0)
assert restore(state)
assert capture() == state
for bank in banks:
    mode(bank); assert [get(i) for i in range(8,15)] == expected[bank]
''')


def test_native_checkpoint_restores_fp_controls_and_native_vector_bytes():
    native(r'''
# Enable CP10/11 and FPEXC.EN, then execute real FP and SIMD operations.
raw = bytes.fromhex('000000e3f00040e3500f01ee6ff07ff50101a0e3100ae8ee'
                    '000ab7ee000af0ee201a30ee104a11ee512280f2120898f2'
                    '105b56ec03f020e3')
assert execute(raw)[0] == c.QEMU_HEDGEHOG_RUN_HALTED
state = capture()
expected = [e.reg_read(n, size=8) for n in range(26,58)]
for n in range(26,58): e.reg_write(n, b'\0'*8)
e.reg_write(76, struct.pack('<I', 0))
restore(state)
assert capture() == state
assert [e.reg_read(n,size=8) for n in range(26,58)] == expected
assert e.qemu_aarch32_fp_access_state()['fpexc'] == 0x40000700
''')


def test_native_checkpoint_restores_reservation_and_resumed_store_equivalence():
    native(r'''
put(0,0x6000); put(5,0x12345678)
e.mem_write(0x6000,struct.pack('<I',0xdeadbeef))
# LDREX r1,[r0]; STREX r4,r5,[r0]. Stop exactly between the pair.
assert execute(bytes.fromhex('9f1f90e1954f80e1'),1)[0] == 0
clock = e.qemu_deterministic_clock_state()
state = capture()
assert e.qemu_run_interruptible(1)[0] == 0
expected = (get(4), e.mem_read(0x6000,4))
e.mem_write(0x6000,struct.pack('<I',0xdeadbeef))
e.qemu_restore_deterministic_clock(clock)
restore(state)
assert capture() == state
assert e.qemu_run_interruptible(1)[0] == 0
assert (get(4),e.mem_read(0x6000,4)) == expected == (0,struct.pack('<I',0x12345678))
''')


def test_native_checkpoint_restores_wait_irq_and_clock_without_executing():
    native(r'''
e.qemu_set_arm_vbar(0x4000)
e.mem_write(0x4018,bytes.fromhex('7780a0e3feffffea'))
assert execute(bytes.fromhex('800008f103f020e35520a0e3'))[0] == 2
e.qemu_set_hard_interrupt(True)
clock = e.qemu_deterministic_clock_state()
state = capture()
e.qemu_set_hard_interrupt(False)
assert e.qemu_run_interruptible(2)[0] == 2
restore(state)
assert capture() == state
assert e.qemu_deterministic_clock_state() == clock
assert e.qemu_run_interruptible(4)[0] == 0
assert get(8)==0x77 and get(2)==0
assert e.qemu_arm_diagnostics()['cpsr'] & 31 == 0x12
''')


def test_native_checkpoint_restores_live_mmu_and_exception_banks():
    native(r'''
e.mem_map(0x200000,0x1000)
e.qemu_set_arm_vbar(0x4000)
e.mem_write(0x8000,struct.pack('<II',0xc02,0x200c02))
e.mem_write(0x200000,struct.pack('<I',0x13572468))
e.mem_write(0x4010,bytes.fromhex('7780a0e303f020e3'))
put(0,0x8000);put(1,0x100000)
raw=bytes.fromhex('100f02ee0000a0e3500f02ee0000e0e3100f03ee100f11ee'
                  '010080e3100f01ee6ff07ff5002091e503f020e3')
assert execute(raw,10)[0]==0 and get(2)==0x13572468
clock=e.qemu_deterministic_clock_state();state=capture()
reset()
assert e.qemu_arm_diagnostics()['sctlr_el1'] & 1 == 0
restore(state)
assert capture()==state
put(1,0x200000);e.qemu_set_pc(0x1024)
assert e.qemu_run_interruptible(20)[0]==2
assert get(8)==0x77 and e.qemu_arm_diagnostics()['cpsr'] & 31 == 0x17
fault=capture()
reset();restore(fault)
assert capture()==fault
''')


def test_native_checkpoint_restores_both_security_banks_and_monitor_vector():
    native(r'''
e.qemu_set_arm_mvbar(0x5000)
# Monitor clears SCR.NS, reads secure TPIDRPRW and accepts WFI.
e.mem_write(0x5008,bytes.fromhex(
    '0000a0e3110f01ee6ff07ff5903f1dee03f020e3'))
put(0,0x1111);put(1,1);put(2,0x2222)
# Native writes to S then NS TPIDRPRW with a real SCR security transition.
assert execute(bytes.fromhex('900f0dee111f01ee6ff07ff5902f0dee'),4)[0]==0
state=capture()
reset();restore(state)
assert capture()==state
# Resume in NS, read NS TPIDRPRW, SMC to restored MVBAR and read S bank.
assert execute(bytes.fromhex('904f1dee700060e1'),10)[0]==2
assert get(3)==0x1111 and get(4)==0x2222
''')


def test_historical_native_state_validates_but_restore_requires_matching_clock():
    native(r'''
initial=capture();clock=e.qemu_deterministic_clock_state()
assert execute(bytes.fromhex('7700a0e3'),1)[0]==0
current=capture()
assert e.qemu_validate_aarch32_cpu_state(initial)
assert capture()==current
try:restore(initial)
except HedgehogError as exc:assert 'restore matching native clock' in str(exc)
else:raise AssertionError('restore at a different native clock accepted')
assert capture()==current
e.qemu_restore_deterministic_clock(clock)
restore(initial)
assert capture()==initial
''')


def test_native_timer_checkpoint_restores_deadline_and_repeated_expiry():
    native(r'''
put(0,100);put(1,0);put(2,1)
# Secure CNTP_CVAL=100; CNTP_CTL.EN=1; WFI. QEMU timer view3 is S physical.
assert execute(bytes.fromhex('2e0f41ec322f0eee03f020e3'),3)[0]==2
clock=e.qemu_deterministic_clock_state();state=capture()
assert e.qemu_arm_diagnostics()['generic_timer_ctl'][3]==1
assert e.qemu_advance_idle_clock()
assert e.qemu_virtual_clock_ns()==100
assert e.qemu_arm_diagnostics()['generic_timer_ctl'][3]==5
e.qemu_restore_deterministic_clock(clock);restore(state)
assert capture()==state
assert e.qemu_advance_idle_clock()
assert e.qemu_virtual_clock_ns()==100
assert e.qemu_arm_diagnostics()['generic_timer_ctl'][3]==5
''')


@pytest.mark.parametrize('thumb,raw,next_pc',[
    (False,'03f020e3',0x1004),
    (True,'30bf',0x1002),
    (True,'aff30380',0x1004),
])
def test_aarch32_wait_observer_reports_native_next_pc(thumb,raw,next_pc):
    native(f'thumb={thumb!r}\nraw={raw!r}\nnext_pc={next_pc}\n'+r'''
seen=[]
e.qemu_connect_cpu_wait_observer(lambda event:seen.append(event.pc))
e.mem_write(0x1000,bytes.fromhex(raw));e.qemu_set_pc(0x1000 | thumb)
assert e.qemu_run_interruptible(4)[0]==2
assert seen==[next_pc] and e.qemu_get_pc()==next_pc
''')


def test_native_checkpoint_binds_cpu_configuration_and_rejects_aarch64():
    native(r'''
other=e.cpus[1]
# Process each CPU's initialization maintenance at a real finite boundary.
assert execute(bytes.fromhex('0000a0e1'),1)[0]==0
e.mem_write(0x2000,bytes.fromhex('1f2003d5'))
other.qemu_set_pc(0x2000)
assert other.qemu_run_interruptible(1)[0]==0
state=capture()
for operation in (other.qemu_validate_aarch32_cpu_state,
                  other.qemu_restore_aarch32_cpu_state):
    try:operation(state)
    except HedgehogError:pass
    else:raise AssertionError('foreign CPU checkpoint accepted')
assert capture()==state
try:other.qemu_aarch32_cpu_state()
except HedgehogError:pass
else:raise AssertionError('A64 CPU capture accepted')
''', cpus=('cortex-a32', 'max'))


def test_native_checkpoint_rejects_a_different_aarch32_cpu_without_mutation():
    native(r'''
other=e.cpus[1]
assert execute(bytes.fromhex('0000a0e1'),1)[0]==0
e.mem_write(0x2000,bytes.fromhex('0000a0e1'))
other.qemu_set_pc(0x2000);assert other.qemu_run_interruptible(1)[0]==0
state=capture();before=stopped(other.qemu_aarch32_cpu_state)
for operation in (other.qemu_validate_aarch32_cpu_state,
                  other.qemu_restore_aarch32_cpu_state):
    try:stopped(operation,state)
    except HedgehogError:pass
    else:raise AssertionError('foreign AArch32 CPU checkpoint accepted')
    assert stopped(other.qemu_aarch32_cpu_state)==before
assert capture()==state
''',cpus=('cortex-a32','cortex-a7'))


def test_native_spsr_checkpoint_resumes_the_same_architectural_exception_return():
    native(r'''
e.qemu_set_arm_vbar(0x4000)
e.mem_write(0x4008,bytes.fromhex('0ef0b0e1'))  # MOVS pc,lr restores SPSR
mode(0x10)
assert execute(bytes.fromhex('050000ef'),1)[0]==0
assert e.qemu_arm_diagnostics()['cpsr'] & 31 == 0x13
clock=e.qemu_deterministic_clock_state();state=capture()
assert e.qemu_run_interruptible(1)[0]==0
expected=(e.qemu_get_pc(),get(25))
assert expected[0]==0x1004 and expected[1] & 31 == 0x10
reset();e.qemu_restore_deterministic_clock(clock);restore(state)
assert e.qemu_run_interruptible(1)[0]==0
assert (e.qemu_get_pc(),get(25))==expected
''')


def test_native_cpu_reset_retains_shared_clock_ram_and_retirement_cursor():
    native(r'''
assert execute(bytes.fromhex('7700a0e303f020e3'))[0]==2
clock=e.qemu_deterministic_clock_state()
cursor=e.qemu_cpu_power_state()['instruction_count']
e.mem_write(0x6000,b'preserved')
reset()
assert e.qemu_get_pc()==0
assert e.qemu_arm_diagnostics()['cpsr'] & 31 == 0x13
assert e.qemu_deterministic_clock_state()==clock
assert e.qemu_cpu_power_state()['instruction_count']==cursor
assert e.mem_read(0x6000,9)==b'preserved'
''')


def test_native_implementation_controls_use_model_owned_architectural_storage():
    native(r'''
# MRRC p15,0,r0,r1,c15; MRRC p15,1,r2,r3,c15.
raw=bytes.fromhex('0f0f51ec1f2f53ec')
assert execute(raw,2)[0]==0
assert [get(n) for n in range(4)]==[0x090ca000,0,0,0]
# Native MCRR stores legal fields, preserving implementation RES0 masks.
put(0,0xffffffff);put(1,0xffffffff)
put(2,0xffffffff);put(3,0xffffffff)
assert execute(bytes.fromhex('0f0f41ec1f2f43ec0f4f55ec1f6f57ec'),4)[0]==0
assert [get(n) for n in range(4,8)]==[0x7fdeec40,0x1000,0x7f,0]
state=capture();reset()
restore(state)
assert capture()==state
''')
