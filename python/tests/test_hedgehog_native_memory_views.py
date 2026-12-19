# SPDX-License-Identifier: GPL-2.0-or-later
"""Native CPU physical roots, canonical RAM aliases and strong reservations."""
import os
from pathlib import Path
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]


def run_native(body, *, scalable_vectors=False):
    selected = os.environ.get('QEMU_HEDGEHOG_BACKEND_LIBRARY')
    if not selected:
        pytest.skip('an exact candidate native library is required')
    library = Path(selected).resolve(strict=True)
    script = f'scalable_vectors = {scalable_vectors!r}\n' + r'''
import ctypes, struct, time
from qemu.hedgehog import Hedgehog, HedgehogError, constants as c
root_properties = {'mp-affinity': 0}
if not scalable_vectors:
    # Coherent RAM observation requires scalar or fixed-width vector accesses.
    root_properties.update(sve=False, sme=False)
h = Hedgehog(c.HEDGEHOG_ARCH_ARM64, 0, cpu_type='max',
    cpu_configs=[{'properties': root_properties},
                 {'cpu_type':'cortex-a32', 'properties':{'mp-affinity':1},
                  'address_space':'private'}],
    deterministic_clock={'domain_id':71,'epoch':1,'shift':3})
a = h.cpus[1]
h.qemu_set_aarch64_reset_state(current_el=3, secure=True)
h.mem_map(0, 0x10000)
a.mem_map(0, 0x10000)
h.mem_map(0x100000, 0x20000)
a.mem_map_alias(0x200000, 0x20000, source_cpu=h, source_address=0x100000)
def put(cpu, reg, value):
    cpu.reg_write(reg, value.to_bytes(4 if cpu is a else 8,'little'))
def get(cpu, reg):
    return cpu.reg_read(reg, size=4 if cpu is a else 8)
def stopped(operation):
    deadline=time.monotonic()+2
    while True:
        try:return operation()
        except HedgehogError as error:
            if ('pending reset or CPU work' not in str(error) and
                'memory view has active CPU work' not in str(error)):
                raise
            assert time.monotonic()<deadline
            time.sleep(0.001)
def run(cpu, count):
    cpu.qemu_reset_stop()
    result=cpu.qemu_run_interruptible(count)
    assert result[0] == c.QEMU_HEDGEHOG_RUN_BUDGET_EXHAUSTED, result
''' + body + '\nh.close()\n'
    result = subprocess.run([sys.executable, '-B', '-c', script], cwd=ROOT,
        env=dict(os.environ, PYTHONPATH=str(ROOT / 'python'),
                 QEMU_HEDGEHOG_BACKEND_LIBRARY=str(library)),
        capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stdout + result.stderr


def test_private_roots_native_fetch_data_and_same_backing():
    run_native(r'''
h.mem_write(0, bytes.fromhex('41058052'))  # mov w1,#42
a.mem_write(0, bytes.fromhex('5510a0e3'))  # mov r1,#0x55
h.qemu_set_pc(0)
a.qemu_set_pc(0)
run(h,1); run(a,1)
assert get(h,1)==42 and get(a,1)==0x55
h.mem_write(0x100000,b'ABCD')
assert a.mem_read(0x200000,4)==b'ABCD'
a.mem_write(0x200000,b'EFGH')
assert h.mem_read(0x100000,4)==b'EFGH'
assert h.mem_read(0,4)!=a.mem_read(0,4)
''')


@pytest.mark.parametrize('load,store', [
    ('9f1f90e1','954f80e1'),  # LDREX r1,[r0]; STREX r4,r5,[r0]
    ('9f1e90e1','954e80e1'),  # LDAEX; STLEX
])
@pytest.mark.parametrize('writer', ['none','host','peer','buffer','partial','unrelated'])
def test_alias_reservations_invalidate_same_value_writes(load, store, writer):
    run_native(f'load={load!r}\nstore={store!r}\nwriter={writer!r}\n'+r'''
# A second pair of aliases shares one caller-owned canonical allocation.
buffer=ctypes.create_string_buffer(0x1000)
h.mem_map_ptr(0x300000,0x1000,c.HEDGEHOG_PROT_ALL,ctypes.addressof(buffer))
a.mem_map_alias(0x400000,0x1000,source_cpu=h,source_address=0x300000)
h.qemu_set_coherent_ram()
a.mem_write(0x1000,bytes.fromhex(load+store))
h.mem_write(0x1000,bytes.fromhex('010000b9')) # str w1,[x0]
address=0x400000 if writer=='buffer' else 0x200000
canonical=0x300000 if writer=='buffer' else 0x100000
h.mem_write(canonical,struct.pack('<I',0x11))
put(a,0,address); put(a,5,0x22)
a.qemu_set_pc(0x1000); run(a,1)
assert get(a,1)==0x11
if writer=='host':
    h.mem_write(canonical,struct.pack('<I',0x11))
elif writer=='peer':
    put(h,0,canonical); put(h,1,0x11); h.qemu_set_pc(0x1000); run(h,1)
elif writer=='buffer':
    ctypes.memmove(buffer,struct.pack('<I',0x11),4)
    h.qemu_notify_ram_write(canonical,4)
elif writer=='partial':
    h.mem_write(canonical+1,b'\0')
elif writer=='unrelated':
    h.mem_write(canonical+4,struct.pack('<I',0x11))
run(a,1)
failed=writer in ('host','peer','buffer','partial')
assert get(a,4)==int(failed),(writer,get(a,4))
assert h.mem_read(canonical,4)==struct.pack('<I',0x11 if failed else 0x22)
''')


def test_iommu_native_fetch_data_retarget_and_successful_access_receipts():
    run_native(r'''
page=[0x100000]
translations=[]; events=[]
def translate(address, access):
    translations.append((address,access))
    return (page[0]+((address-0x600000)&~0xfff),0x1000,3)
a.mem_map_iommu(0x600000,0x20000,target_cpu=h,
    identity='synthetic-page-controller-v1',translate=translate)
a.qemu_connect_ram_access_observer(events.append)
h.qemu_set_coherent_ram()
h.mem_write(0x100000,bytes.fromhex('7700a0e3')) # code: mov r0,#0x77
h.mem_write(0x110000,bytes.fromhex('8800a0e3')) # code: mov r0,#0x88
a.qemu_set_pc(0x600000)
before=stopped(a.qemu_aarch32_cpu_state);clock=h.qemu_deterministic_clock_state()
view=a.qemu_aarch32_instruction_view()
assert view['bytes']==bytes.fromhex('7700a0e3')
assert view['physical_addresses']==list(range(0x600000,0x600004))
assert a.qemu_aarch32_ram_word_view(0x600000)['bytes']==view['bytes']
assert stopped(a.qemu_aarch32_cpu_state)==before
assert h.qemu_deterministic_clock_state()==clock
run(a,1); assert get(a,0)==0x77
page[0]=0x110000
a.qemu_invalidate_memory_view()
a.qemu_set_pc(0x600000); run(a,1); assert get(a,0)==0x88
# Native STR/LDR access the current bus route and emit completed accesses.
a.mem_write(0x1000,bytes.fromhex('005080e5001090e5'))
put(a,0,0x601000); put(a,5,0x12345678)
a.qemu_set_pc(0x1000); run(a,2)
assert get(a,1)==0x12345678
assert h.mem_read(0x111000,4)==struct.pack('<I',0x12345678)
selected=[event for event in events if event['physical_address']==0x601000]
assert [event['is_write'] for event in selected]==[1,0],selected
assert all(event['cpu_index']==1 and event['length']==4 for event in selected)
assert selected[0]['ram_address']==selected[1]['ram_address']
assert translations
''')


def test_private_mmio_dispatch_exact_bounds_and_rejected_setup_conservation():
    run_native(r'''
seen=[]
h.mem_map_mmio(0x500000,0x1000,lambda addr,size:0x11,
    lambda addr,value,size:seen.append(('root',h.qemu_current_cpu_index(),addr,value,size)))
a.mem_map_mmio(0x500000,0x1000,lambda addr,size:0x22,
    lambda addr,value,size:seen.append(('private',h.qemu_current_cpu_index(),addr,value,size)))
h.mem_write(0x1000,bytes.fromhex('010000b9'))
a.mem_write(0x1000,bytes.fromhex('005080e5'))
put(h,0,0x500000);put(h,1,0x33);h.qemu_set_pc(0x1000)
put(a,0,0x500000);put(a,5,0x44);a.qemu_set_pc(0x1000)
topology=h.qemu_memory_topology()
for action in [lambda:a.mem_map_alias(0,0x1000,source_cpu=h,source_address=0),
               lambda:a.mem_map_alias(0x700000,0x1000,source_cpu=h,source_address=0x500000),
               lambda:a.mem_map_iommu(1,0x1000,target_cpu=h,identity='invalid',translate=lambda a,b:None)]:
    try:action()
    except HedgehogError:pass
    else:raise AssertionError('invalid setup accepted')
    assert h.qemu_memory_topology()==topology
run(h,1);run(a,1)
assert seen==[('root',0,0,0x33,4),('private',1,0,0x44,4)],seen
assert h.qemu_memory_topology()==topology
''')


def test_native_reservation_snapshot_restores_with_topology_binding():
    run_native(r'''
h.qemu_set_coherent_ram()
a.mem_write(0x1000,bytes.fromhex('9f1e90e1954e80e1'))
h.mem_write(0x100000,struct.pack('<I',0x11))
put(a,0,0x200000);put(a,5,0x22);a.qemu_set_pc(0x1000)
run(a,1)
state=stopped(a.qemu_aarch32_cpu_state)
clock=h.qemu_deterministic_clock_state()
a.qemu_validate_aarch32_cpu_state(state)
h.mem_write(0x100000,struct.pack('<I',0x11))
run(a,1);assert get(a,4)==1
# CPU owner restores the native monitor after the RAM/clock owner is stopped.
h.qemu_restore_deterministic_clock(clock)
a.qemu_restore_aarch32_cpu_state(state)
assert a.qemu_aarch32_cpu_state()==state
run(a,1);assert get(a,4)==0
# Memory topology is part of the state envelope and cannot be reinterpreted.
bad=bytearray(state);bad[0]^=1
before=stopped(a.qemu_aarch32_cpu_state)
try:a.qemu_restore_aarch32_cpu_state(bytes(bad))
except HedgehogError:pass
else:raise AssertionError('topology mismatch accepted')
assert a.qemu_aarch32_cpu_state()==before
''')


def test_exact_subpage_ram_tail_fetch_and_exclusive_invalidation():
    run_native(r'''
buffer=ctypes.create_string_buffer(0x1b00)
h.mem_map_ptr(0x300000,0x1b00,c.HEDGEHOG_PROT_ALL,ctypes.addressof(buffer))
a.mem_map_alias(0x400000,0x1b00,source_cpu=h,source_address=0x300000)
h.qemu_set_coherent_ram()
h.mem_write(0x301800,bytes.fromhex('6600a0e3'))
a.qemu_set_pc(0x401800);run(a,1);assert get(a,0)==0x66
assert a.mem_read(0x401aff,1)==b'\0'
try:a.mem_read(0x401b00,1)
except HedgehogError:pass
else:raise AssertionError('RAM tail padded into readable bytes')
a.mem_write(0x1000,bytes.fromhex('9f1e90e1954e80e1'))
h.mem_write(0x301a00,struct.pack('<I',0x11))
put(a,0,0x401a00);put(a,5,0x22);a.qemu_set_pc(0x1000)
run(a,1)
h.mem_write(0x301a00,struct.pack('<I',0x11))
run(a,1)
assert get(a,4)==1
assert h.mem_read(0x301a00,4)==struct.pack('<I',0x11)
a.qemu_set_pc(0x1000);run(a,2)
assert get(a,4)==0
assert h.mem_read(0x301a00,4)==struct.pack('<I',0x22)
''')


@pytest.mark.parametrize('boundary',['clrex','host-clear','exception','reset'])
def test_native_monitor_rearms_after_cleared_or_reset_boundary(boundary):
    run_native(f'boundary={boundary!r}\n'+r'''
h.qemu_set_coherent_ram()
middle='050000ef' if boundary=='exception' else '1ff07ff5'
a.mem_write(0x1000,bytes.fromhex('9f1f90e1'+middle+'9f1f90e1954f80e1'))
a.qemu_set_arm_vbar(0x4000)
a.mem_write(0x4008,bytes.fromhex('1ff07ff50ef0b0e1')) # CLREX; MOVS pc,lr
h.mem_write(0x100000,struct.pack('<I',0x11))
put(a,0,0x200000);put(a,5,0x22);a.qemu_set_pc(0x1000);run(a,1)
if boundary=='clrex':run(a,1)
elif boundary=='exception':run(a,3)
elif boundary=='host-clear':
    a.qemu_clear_exclusive_reservation();a.qemu_set_pc(0x1008)
else:
    stopped(a.qemu_reset_cpu)
    put(a,0,0x200000);put(a,5,0x22);a.qemu_set_pc(0x1008)
assert a.qemu_get_pc()==0x1008
# This write reconciles an inactive monitor, then a later real LDREX rearms it.
h.mem_write(0x100000,struct.pack('<I',0x11))
run(a,1);assert get(a,1)==0x11
h.mem_write(0x100000,struct.pack('<I',0x11))
run(a,1);assert get(a,4)==1
assert h.mem_read(0x100000,4)==struct.pack('<I',0x11)
a.qemu_set_pc(0x1008);run(a,2)
assert get(a,4)==0 and h.mem_read(0x100000,4)==struct.pack('<I',0x22)
''')


def test_restored_native_monitor_is_invalidated_after_prior_negative_scan():
    run_native(r'''
h.qemu_set_coherent_ram()
a.mem_write(0x1000,bytes.fromhex('9f1f90e1954f80e1'))
h.mem_write(0x100000,struct.pack('<I',0x11))
put(a,0,0x200000);put(a,5,0x22);a.qemu_set_pc(0x1000);run(a,1)
token=stopped(a.qemu_aarch32_cpu_state);clock=h.qemu_deterministic_clock_state()
h.mem_write(0x100000,struct.pack('<I',0x11));run(a,1);assert get(a,4)==1
# RAM/clock and CPU are separate native owners in this architectural test.
h.qemu_restore_deterministic_clock(clock)
stopped(lambda:a.qemu_restore_aarch32_cpu_state(token))
h.mem_write(0x100000,struct.pack('<I',0x11));run(a,1)
assert get(a,4)==1 and h.mem_read(0x100000,4)==struct.pack('<I',0x11)
h.qemu_restore_deterministic_clock(clock)
stopped(lambda:a.qemu_restore_aarch32_cpu_state(token))
run(a,1)
assert get(a,4)==0 and h.mem_read(0x100000,4)==struct.pack('<I',0x22)
''')


def test_aarch64_native_monitor_rearms_and_observes_shared_peer_same_value_write():
    run_native(r'''
h.qemu_set_coherent_ram()
h.mem_write(0x2000,struct.pack('<II',0x885f7c01,0x88047c05)) # LDXR/STXR
a.mem_write(0x1000,bytes.fromhex('001080e5'))
h.mem_write(0x100000,struct.pack('<I',0x11))
put(h,0,0x100000);put(h,5,0x22)
put(a,0,0x200000);put(a,1,0x11)
for _ in range(2):
    h.qemu_set_pc(0x2000);run(h,1);assert get(h,1)==0x11
    a.qemu_set_pc(0x1000);run(a,1)
    run(h,1);assert get(h,4)==1
    assert h.mem_read(0x100000,4)==struct.pack('<I',0x11)
h.qemu_set_pc(0x2000);run(h,2)
assert get(h,4)==0 and h.mem_read(0x100000,4)==struct.pack('<I',0x22)
''')


def test_unreserved_writes_preserve_dirty_code_visibility_and_observer_order():
    run_native(r'''
h.qemu_set_coherent_ram()
events=[]
def observe(event):
    if event['is_write'] and event['physical_address']==0x100000:
        events.append((event['length'],h.mem_read(0x100000,4)))
h.qemu_connect_ram_access_observer(observe)
h.qemu_set_dirty_ram_tracking()
h.mem_write(0x100000,struct.pack('<I',0xe3a01011)) # MOV r1,#0x11
h.mem_write(0x1000,struct.pack('<I',0xb9000001)) # STR w1,[x0]
a.qemu_set_pc(0x200000);run(a,1);assert get(a,1)==0x11
h.qemu_collect_dirty_ram_pages()
put(h,0,0x100000);put(h,1,0xe3a01022);h.qemu_set_pc(0x1000);run(h,1)
assert events==[(4,struct.pack('<I',0xe3a01022))],events
assert 0x100000 in h.qemu_collect_dirty_ram_pages()
a.qemu_set_pc(0x200000);run(a,1);assert get(a,1)==0x22
h.mem_write(0x100000,struct.pack('<I',0xe3a01033))
assert 0x100000 in h.qemu_collect_dirty_ram_pages()
a.qemu_set_pc(0x200000);run(a,1);assert get(a,1)==0x33
assert events==[(4,struct.pack('<I',0xe3a01022))]
''')


def test_native_stage1_translation_reaches_private_bus_alias():
    run_native(r'''
h.qemu_set_coherent_ram()
h.mem_write(0x100000,struct.pack('<I',0x13572468))
a.mem_write(0x8000,struct.pack('<II',0xc02,0x200c02))
put(a,0,0x8000);put(a,1,0x100000)
# Real A32 CP15 sequence enables short-descriptor stage1 before LDR.
a.mem_write(0x1000,bytes.fromhex('100f02ee0000a0e3500f02ee0000e0e3100f03ee100f11ee'
    '010080e3100f01ee6ff07ff5002091e5'))
a.qemu_set_pc(0x1000);run(a,10)
assert get(a,2)==0x13572468
assert h.mem_read(0x100000,4)==struct.pack('<I',0x13572468)
''')


def test_checked_mmio_failure_propagates_original_error_without_read_success():
    run_native(r'''
class ModelBoundary(Exception):pass
def fail(address,size):raise ModelBoundary('synthetic device boundary')
a.mem_map_mmio(0x500000,0x1000,fail,lambda a,v,s:None)
a.mem_write(0x1000,bytes.fromhex('001090e5'))
put(a,0,0x500000);put(a,1,0x11223344);a.qemu_set_pc(0x1000)
before=a.qemu_cpu_power_state()['instruction_count']
clock=h.qemu_deterministic_clock_state()
try:a.qemu_run_interruptible(1)
except ModelBoundary as error:assert str(error)=='synthetic device boundary'
else:raise AssertionError('native MMIO exception was swallowed')
assert get(a,1)==0x11223344
# The failed operation must not generate a fabricated load result.
assert a.qemu_arm_diagnostics()['cpsr']&0x1f==0x17
assert a.qemu_cpu_power_state()['instruction_count']==before
assert h.qemu_deterministic_clock_state()==clock
''')


def test_iommu_callback_failure_is_denied_and_propagated():
    run_native(r'''
class TranslationBoundary(Exception):pass
def fail(address,access):raise TranslationBoundary('synthetic translation boundary')
a.mem_map_iommu(0x600000,0x1000,target_cpu=h,
    identity='synthetic-fault-controller',translate=fail)
a.mem_write(0x1000,bytes.fromhex('001090e5'))
put(a,0,0x600000);put(a,1,0x11223344);a.qemu_set_pc(0x1000)
try:a.qemu_run_interruptible(1)
except TranslationBoundary as error:assert str(error)=='synthetic translation boundary'
else:raise AssertionError('native IOMMU exception was swallowed')
assert get(a,1)==0x11223344
''')


def test_native_ram_observer_failure_is_diagnostic_after_real_store():
    run_native(r'''
def observe(event):raise ValueError('synthetic observer diagnostic')
a.qemu_connect_ram_access_observer(observe)
a.mem_write(0x1000,bytes.fromhex('005080e5'))
put(a,0,0x200000);put(a,5,0x42);a.qemu_set_pc(0x1000);run(a,1)
assert h.mem_read(0x100000,4)==struct.pack('<I',0x42)
assert a.qemu_ram_access_observer_errors()==('synthetic observer diagnostic',)
''')


def test_native_peer_zero_by_cacheline_invalidates_a_same_value_reservation():
    run_native(r'''
h.qemu_set_coherent_ram()
a.mem_write(0x1000,bytes.fromhex('9f1e90e1954e80e1'))
h.mem_write(0x1000,struct.pack('<I',0xd50b7420)) # DC ZVA,x0
put(a,0,0x200000);put(a,5,0x22);a.qemu_set_pc(0x1000);run(a,1)
assert get(a,1)==0
put(h,0,0x100000);h.qemu_set_pc(0x1000);run(h,1)
run(a,1);assert get(a,4)==1
assert h.mem_read(0x100000,4)==bytes(4)
''')


def test_iommu_cycles_reject_before_topology_mutation():
    run_native(r'''
a.mem_map_iommu(0x600000,0x1000,target_cpu=h,
    identity='forward-controller',translate=lambda a,r:(0x100000,0x1000,3))
before=h.qemu_memory_topology()
try:h.mem_map_iommu(0x700000,0x1000,target_cpu=a,
    identity='cyclic-controller',translate=lambda a,r:(0x600000,0x1000,3))
except HedgehogError as error:assert 'cycle' in str(error)
else:raise AssertionError('IOMMU view cycle accepted')
assert h.qemu_memory_topology()==before
''')


def test_uncovered_cpu_features_reject_coherence_before_mutation():
    run_native(r'''
before=h.qemu_memory_topology()
try:h.qemu_set_coherent_ram()
except HedgehogError as error:assert 'SVE' in str(error)
else:raise AssertionError('uncovered native helper configuration accepted')
assert h.qemu_memory_topology()==before
''', scalable_vectors=True)


def test_iommu_readonly_route_denies_store_without_mutating_target():
    run_native(r'''
a.mem_map_iommu(0x600000,0x1000,target_cpu=h,
    identity='readonly-controller',translate=lambda a,r:(0x100000,0x1000,1))
h.mem_write(0x100000,struct.pack('<I',0x11223344))
a.mem_write(0x1000,bytes.fromhex('001090e5005080e5'))
put(a,0,0x600000);put(a,5,0x55);a.qemu_set_pc(0x1000);run(a,1)
assert get(a,1)==0x11223344
a.qemu_reset_stop();a.qemu_run_interruptible(1)
assert h.mem_read(0x100000,4)==struct.pack('<I',0x11223344)
assert a.qemu_arm_diagnostics()['cpsr']&0x1f==0x17
''')


@pytest.mark.parametrize('offset',[0,0x3fc])
def test_native_vector_ram_access_observation_covers_aligned_and_page_split(offset):
    run_native(f'offset={offset}\n'+r'''
events=[]
h.qemu_connect_ram_access_observer(events.append)
# MMU-off data is Device memory: an unaligned SIMD transfer correctly faults.
# Use real Normal-memory stage-1 tables for the page-split observation case.
h.mem_write(0x8000,struct.pack('<Q',0x701))
setup=[0xd2801fe2,0xd51ea202,0xd2900002,0xd51e2002,0xd2800402,
       0xd51e2042,0xd53e1002,0xb2400042,0xd51e1002,0xd5033fdf]
h.mem_write(0x2000,struct.pack('<10I',*setup))
h.qemu_set_pc(0x2000);run(h,10)
assert h.qemu_get_pc()==0x2028
events.clear()
data=bytes(range(16));h.mem_write(0x100000+offset,data)
h.mem_write(0x1000,struct.pack('<II',0x3dc00000,0x3d800020)) # LDR/STR q0
put(h,0,0x100000+offset);put(h,1,0x110000);h.qemu_set_pc(0x1000);run(h,2)
assert h.mem_read(0x110000,16)==data
reads=[e for e in events if not e['is_write']]
writes=[e for e in events if e['is_write']]
assert sum(e['length'] for e in reads)==16,events
assert sum(e['length'] for e in writes)==16,events
assert reads[0]['physical_address']==0x100000+offset
assert writes[0]['physical_address']==0x110000
''')


def test_checked_mmio_write_failure_has_no_retirement_or_clock_charge():
    run_native(r'''
class ModelBoundary(Exception):pass
def fail(address,value,size):raise ModelBoundary('synthetic store boundary')
a.mem_map_mmio(0x500000,0x1000,lambda a,s:0,fail)
a.mem_write(0x1000,bytes.fromhex('005080e5'))
put(a,0,0x500000);put(a,5,0x11223344);a.qemu_set_pc(0x1000)
before=a.qemu_cpu_power_state()['instruction_count']
clock=h.qemu_deterministic_clock_state()
try:a.qemu_run_interruptible(1)
except ModelBoundary as error:assert str(error)=='synthetic store boundary'
else:raise AssertionError('native MMIO store failure swallowed')
assert a.qemu_cpu_power_state()['instruction_count']==before
assert h.qemu_deterministic_clock_state()==clock
assert a.qemu_arm_diagnostics()['cpsr']&0x1f==0x17
''')
