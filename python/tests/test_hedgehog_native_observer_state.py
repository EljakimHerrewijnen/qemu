# SPDX-License-Identifier: GPL-2.0-or-later
"""Generic observer transport: original IDs, atomic restore and pure probes."""
import os
from pathlib import Path
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]


def run(script, *, env=None, timeout=35):
    library = os.environ.get('QEMU_HEDGEHOG_BACKEND_LIBRARY')
    if not library:
        pytest.skip('select an immutable matched native cohort')
    result = subprocess.run([sys.executable, '-B', '-u', '-c', COMMON + script],
        cwd=ROOT, env={**os.environ, 'PYTHONPATH': str(ROOT / 'python'), **(env or {})},
        capture_output=True, text=True, timeout=timeout)
    assert result.returncode == 0, result.stdout + result.stderr
    return result.stdout


COMMON = r'''
import copy, ctypes, json, struct, threading, time
from qemu.hedgehog import Hedgehog, HedgehogError, constants as c
from qemu.hedgehog.backend import _ArmExecutionState, _observer_state_argument
def reject(f):
    try: f()
    except (HedgehogError, RuntimeError): return
    raise AssertionError('operation unexpectedly admitted')
def stopped_state(h):
    deadline = time.monotonic() + 2
    while True:
        try: return h.qemu_system_call_observer_state()
        except HedgehogError as e:
            if 'queued work, actions or events' not in str(e) or time.monotonic() >= deadline:
                raise
            time.sleep(.001)
def bounded_run(h):
    timer = threading.Timer(3, h.emu_stop);timer.start()
    try: return h.qemu_run(0)[0]
    finally: timer.cancel();timer.join()
def create(count=1):
    h = Hedgehog(c.HEDGEHOG_ARCH_ARM64, 0, cpu_type='cortex-a55',
        cpu_configs=[{'cpu_type':'cortex-a55','properties':{'mp-affinity':i}}
                     for i in range(count)],
        deterministic_clock={'domain_id':1701,'epoch':1,'shift':3})
    for cpu in h.cpus: cpu.qemu_set_aarch64_reset_state(current_el=3, secure=True)
    h.mem_map(0, 0x5000)
    return h
def invariant(h):
    return ([{i:cpu.reg_read(i,size=4 if i==33 else 8) for i in range(34)}
             for cpu in h.cpus], [cpu.qemu_cpu_power_state() for cpu in h.cpus],
            h.qemu_deterministic_clock_state(), h.mem_read(0,0x5000))
def sysreg(op0,op1,crn,crm,op2,rt):
    return 0xd5000000 | op0<<19 | op1<<16 | crn<<12 | crm<<8 | op2<<5 | rt
'''

NESTED = r'''
h=create();events=[];probes=[];stop_smc=[True]
def observe(event):
    events.append(event)
    if event.phase=='request':
        status=h.qemu_system_call_request_status(event.sequence)
        assert status['present'] and status['request']['routed']
        assert event.target_el is None and status['request']['target_el'] in (2,3)
        assert status['request']['registers']==event.registers
        probes.append(status)
        reject(h.qemu_system_call_observer_state)
        reject(lambda:h.qemu_validate_system_call_observer_state(cold))
        reject(lambda:h.qemu_restore_system_call_observer_state(cold))
        if event.instruction=='smc' and stop_smc[0]:h.emu_stop()
h.qemu_connect_system_call_observer(observe)
h.qemu_connect_instruction_markers([0x3004], lambda pc:True)
cold=stopped_state(h)
for reg,value in [(10,0x501),(11,0x80000000),(12,0x1000),(13,0x2000),
                  (14,0x3000),(15,0x3c5)]:h.reg_write(reg,value)
words=[sysreg(3,6,1,1,0,10),sysreg(3,4,1,1,0,11),
       sysreg(3,4,12,0,0,12),sysreg(3,6,12,0,0,13),
       sysreg(3,6,4,0,1,14),sysreg(3,6,4,0,0,15),0xd5033fdf,0xd69f03e0]
h.mem_write(0,struct.pack('<8I',*words))
h.mem_write(0x3000,struct.pack('<2I',0xd4000002,0xd503207f))
h.mem_write(0x1400,struct.pack('<3I',0xd4000003,0xd2800cc0,0xd69f03e0))
h.mem_write(0x2400,struct.pack('<2I',0xd2800ee0,0xd69f03e0))
assert bounded_run(h)==c.QEMU_HEDGEHOG_RUN_STOP_REQUESTED
assert [e.instruction for e in events]==['hvc','smc'],events
assert h.qemu_get_pc()==0x2400
saved=stopped_state(h)
assert [r['sequence'] for r in saved['cpus'][0]['pending']]==[1,2]
regs={i:h.reg_read(i,size=4 if i==33 else 8) for i in range(34)}
diag=h.qemu_arm_diagnostics()
execution={key:diag[key] for key,_ in _ArmExecutionState._fields_}
clock=h.qemu_deterministic_clock_state();wait=h.qemu_arm_wait_state();power=h.qemu_cpu_power_state()
def restore_arch():
    h.qemu_restore_deterministic_clock(clock)
    for i,value in regs.items():h.reg_write(i,value)
    h.qemu_restore_arm_execution_state(execution)
    deadline=time.monotonic()+2
    while True:
        try:h.qemu_arm_wait_state();break
        except HedgehogError:
            if time.monotonic()>=deadline:raise
            time.sleep(.001)
    h.qemu_restore_arm_wait_configuration(wait)
    h.qemu_restore_arm_wait_state(wait)
    h.qemu_restore_cpu_control_state(power)
'''


def test_real_nested_calls_restore_ids_and_request_probe_purity():
    run(NESTED + r'''
original=invariant(h)
for seq in (1,2,999):
    status=h.qemu_system_call_request_status(seq)
    assert status['present']==(seq!=999)
    try:status['present']=False
    except TypeError:pass
    else:raise AssertionError('mutable status')
    if status['request']:
        try:status['request']['sequence']=99
        except TypeError:pass
        else:raise AssertionError('mutable original request')
assert invariant(h)==original and stopped_state(h)==saved
stop_smc[0]=False;h.qemu_reset_stop();bounded_run(h)
assert [(e.phase,e.sequence) for e in events]==[('request',1),('request',2),('complete',2),('complete',1)]
assert not h.qemu_system_call_request_status(1)['present']
restore_arch();before=invariant(h);old_events=len(events)
h.qemu_validate_system_call_observer_state(saved)
assert invariant(h)==before
h.qemu_restore_system_call_observer_state(saved)
assert invariant(h)==before and len(events)==old_events
assert stopped_state(h)==saved
h.qemu_reset_stop();bounded_run(h)
assert [(e.phase,e.sequence) for e in events[old_events:]]==[('complete',2),('complete',1)]
# Repeated PCs use newly allocated original IDs after historical restore.
h.qemu_set_pc(0x3000);h.reg_write(33,0x3c5);h.qemu_reset_stop();bounded_run(h)
assert [(e.phase,e.sequence) for e in events[-4:]]==[('request',3),('request',4),('complete',4),('complete',3)]
assert stopped_state(h)['cpus'][0]['observer_sequence']==4
h.close()
''')


def test_fresh_destination_restores_original_pending_calls(tmp_path):
    path = str(tmp_path/'state.json')
    run(NESTED + r'''
from pathlib import Path
Path(__import__('os').environ['PACKET']).write_text(json.dumps(
    {'observer':saved,'regs':regs,'execution':execution,'clock':clock,'wait':wait,'power':power}))
h.close()
''', env={'PACKET':path})
    run(r'''
from pathlib import Path
packet=json.loads(Path(__import__('os').environ['PACKET']).read_text())
h=create();events=[]
h.qemu_connect_system_call_observer(events.append)
h.qemu_connect_instruction_markers([0x3004],lambda pc:True)
h.mem_write(0x1404,struct.pack('<2I',0xd2800cc0,0xd69f03e0))
h.mem_write(0x2400,struct.pack('<2I',0xd2800ee0,0xd69f03e0))
h.qemu_restore_deterministic_clock(packet['clock'])
for i,value in packet['regs'].items():h.reg_write(int(i),value)
h.qemu_restore_arm_execution_state(packet['execution'])
deadline=time.monotonic()+2
while True:
    try:h.qemu_arm_wait_state();break
    except HedgehogError:
        if time.monotonic()>=deadline:raise
        time.sleep(.001)
h.qemu_restore_arm_wait_configuration(packet['wait']);h.qemu_restore_arm_wait_state(packet['wait'])
h.qemu_restore_cpu_control_state(packet['power'])
h.qemu_restore_system_call_observer_state(packet['observer']);assert events==[]
bounded_run(h)
assert [(e.phase,e.sequence,e.target_el) for e in events]==[('complete',2,3),('complete',1,2)],events
h.close()
''', env={'PACKET':path})


def test_multicore_late_native_validation_and_reset_invalidation():
    run(r'''
h=create(3);events=[]
for cpu in h.cpus:
    cpu.qemu_connect_system_call_observer(events.append)
    cpu.qemu_connect_instruction_markers([0x200],lambda pc:True)
h.mem_write(0,struct.pack('<I',0xd4000001))
for cpu in h.cpus:bounded_run(cpu)
saved=stopped_state(h)
assert [x['pending'][0]['sequence'] for x in saved['cpus']]==[1,1,1]
before=invariant(h)
for field,value in [('cpu_index',0),('observer_sequence',(1<<64)-1),('observer_enabled',False)]:
    bad=copy.deepcopy(saved);bad['cpus'][-1][field]=value
    reject(lambda:h.qemu_restore_system_call_observer_state(bad))
    assert invariant(h)==before and stopped_state(h)==saved
# Bypass SDK checks: a malformed LAST record must not change earlier cores.
header,cores,pending=_observer_state_argument(saved,3)
pending[-1].request.target_el=0xffffffff
assert not h._backend._lib.hedgehog_backend_restore_system_call_observer_state(
    h._backend._handle,ctypes.byref(header),cores,3,pending,len(pending),None)
assert invariant(h)==before and stopped_state(h)==saved
# Valid but different first core followed by a malformed last record remains atomic.
header,cores,pending=_observer_state_argument(saved,3)
cores[0].observer_sequence=17;pending[-1].reserved=1
assert not h._backend._lib.hedgehog_backend_restore_system_call_observer_state(
    h._backend._handle,ctypes.byref(header),cores,3,pending,len(pending),None)
assert stopped_state(h)==saved
cpu=h.cpus[1];cpu.qemu_request_cpu_power(True,reset=True)
reject(h.qemu_system_call_observer_state)
cpu.qemu_reset_stop();bounded_run(cpu)
assert not cpu.qemu_system_call_request_status(1)['present'] or cpu.qemu_system_call_request_status(1)['observer_sequence']>1
assert stopped_state(h)['cpus'][1]['observer_sequence']>=1
h.close()
''')


def test_real_pending_eviction_exact_id_and_foreign_runner_refusal():
    run(r'''
h=create();events=[];missing=[];foreign=[]
def observe(event):
    if event.sequence in (1,4096,4097):
        status=h.qemu_system_call_request_status(1)
        missing.append((event.sequence,status['present'],status['dropped_pending']))
    if event.sequence==1:
        def worker():
            try:h.qemu_system_call_request_status(1)
            except (HedgehogError,RuntimeError):foreign.append('rejected')
        t=threading.Thread(target=worker);t.start();t.join(2)
        assert not t.is_alive()
    if event.sequence==4097:h.emu_stop()
h.qemu_connect_system_call_observer(observe)
h.mem_write(0,struct.pack('<I',0xd4000001))
h.mem_write(0x200,struct.pack('<I',0x17ffff80)) # branch back without ERET: real nonreturning calls
assert bounded_run(h)==c.QEMU_HEDGEHOG_RUN_STOP_REQUESTED
assert missing==[(1,True,0),(4096,True,0),(4097,False,1)],missing
assert foreign==['rejected']
packet=stopped_state(h);row=packet['cpus'][0]
assert row['observer_sequence']==4097 and row['dropped_pending']==1 and len(row['pending'])==4096
assert row['pending'][0]['sequence']==2 and row['pending'][-1]['sequence']==4097
before=invariant(h)
assert not h.qemu_system_call_request_status(1)['present']
assert h.qemu_system_call_request_status(4097)['present']
assert invariant(h)==before and stopped_state(h)==packet
h.close()
''', timeout=45)


def test_unrouted_queue_delivery_drop_and_exhaustion_are_explicit():
    run(r'''
h=create();events=[];h.qemu_connect_system_call_observer(events.append)
h.qemu_connect_instruction_markers([0],lambda pc:True)
lib=h._backend._lib
report=lib.hedgehog_backend_report_system_call_request
report.argtypes=[ctypes.c_void_p,ctypes.c_int,ctypes.c_uint64,ctypes.c_uint,
                 ctypes.c_uint,ctypes.POINTER(ctypes.c_uint64)]
report.restype=None
regs=(ctypes.c_uint64*8)(*range(8))
# Explicit low-level transport fixture, not a guest-execution claim.
for i in range(4097):report(h._backend._handle,1,0x80,1,0,regs)
reject(h.qemu_system_call_observer_state)
status=h.qemu_system_call_request_status(1)
assert not status['present'] and status['dropped_pending']==status['dropped_events']==1
assert not h.qemu_system_call_request_status(4097)['request']['routed']
bounded_run(h)
packet=stopped_state(h)
assert len(events)==4096 and events[0].sequence==2
empty=copy.deepcopy(packet);empty['cpus'][0].update(observer_sequence=(1<<64)-2,
    dropped_events=0,dropped_pending=0,pending=[])
h.qemu_restore_system_call_observer_state(empty)
report(h._backend._handle,1,0x80,1,0,regs)
reject(lambda:h.qemu_system_call_request_status(1))
reject(h.qemu_system_call_observer_state)
# A valid historical packet can recover an exhausted current observer without ID remapping.
h.qemu_restore_system_call_observer_state(packet)
assert stopped_state(h)==packet
h.close()
''')


def test_owned_mmio_probe_and_strict_checkpoint_separation():
    run(r'''
h=create();events=[];seen=[];h.qemu_connect_system_call_observer(events.append)
h.qemu_connect_instruction_markers([0x204],lambda pc:True)
cold=stopped_state(h)
def read(addr,size):return 0
def write(addr,value,size):
    before=(h.qemu_cpu_power_state(),h.qemu_deterministic_clock_state())
    status=h.qemu_system_call_request_status(1)
    assert status['present'] and status['request']['target_el']==3
    assert status['request']['routed'] and events[0].target_el is None
    reject(h.qemu_system_call_observer_state)
    reject(lambda:h.qemu_validate_system_call_observer_state(cold))
    reject(lambda:h.qemu_restore_system_call_observer_state(cold))
    assert before==(h.qemu_cpu_power_state(),h.qemu_deterministic_clock_state())
    seen.append((addr,size,value))
h.mem_map_mmio(0x6000,0x1000,read,write)
h.reg_write(0,0x51);h.reg_write(1,0x6000)
h.mem_write(0,struct.pack('<I',0xd4000001))
h.mem_write(0x200,struct.pack('<2I',0xb9000020,0xd69f03e0))
bounded_run(h)
assert seen==[(0,4,0x51)],seen
assert stopped_state(h)['cpus'][0]['pending'][0]['sequence']==1
h.close()
''')


def test_staged_allocation_failures_leave_every_core_unchanged():
    shim=os.environ.get('HEDGEHOG_OBSERVER_OOM_SHIM')
    if not shim:pytest.skip('select the local allocation-test interposer')
    run(r'''
h=create(3)
for cpu in h.cpus:
    cpu.qemu_connect_system_call_observer(lambda event:None)
    cpu.qemu_connect_instruction_markers([0x200],lambda pc:True)
h.mem_write(0,struct.pack('<I',0xd4000001))
for cpu in h.cpus:bounded_run(cpu)
saved=stopped_state(h);candidate=copy.deepcopy(saved)
for core in candidate['cpus']:core['observer_sequence']+=100
before=invariant(h)
arm=ctypes.CDLL(None).observer_test_fail_allocation_after
arm.argtypes=[ctypes.c_long];arm.restype=None
for point in range(7):
    arm(point)
    reject(lambda:h.qemu_restore_system_call_observer_state(candidate))
    assert invariant(h)==before and stopped_state(h)==saved
h.qemu_restore_system_call_observer_state(candidate)
assert stopped_state(h)==candidate and invariant(h)==before
h.close()
''',env={'LD_PRELOAD':shim})


def test_missing_native_capability_fails_without_python_fallback():
    old=os.environ.get('HEDGEHOG_OBSERVER_OLD_LIBRARY')
    if not old:pytest.skip('select an older native cohort for explicit capability refusal')
    run(r'''
h=create();h.qemu_connect_system_call_observer(lambda event:None)
before=invariant(h)
reject(h.qemu_system_call_observer_state)
reject(lambda:h.qemu_validate_system_call_observer_state({'version':1,'cpus':[]}))
reject(lambda:h.qemu_restore_system_call_observer_state({'version':1,'cpus':[]}))
reject(lambda:h.qemu_system_call_request_status(1))
assert invariant(h)==before
h.close()
''',env={'QEMU_HEDGEHOG_BACKEND_LIBRARY':old})


def test_real_nested_early_drop_counters_reject_without_mutation():
    run(NESTED + r'''
before=invariant(h)
for field in ('dropped_pending','dropped_events'):
    bad=copy.deepcopy(saved);bad['cpus'][0][field]=1
    reject(lambda:h.qemu_validate_system_call_observer_state(bad))
    reject(lambda:h.qemu_restore_system_call_observer_state(bad))
    header,cores,pending=_observer_state_argument(saved,1)
    setattr(cores[0],field,1)
    for operation in ('validate','restore'):
        assert not getattr(h._backend._lib,'hedgehog_backend_'+operation+'_system_call_observer_state')(
            h._backend._handle,ctypes.byref(header),cores,1,pending,len(pending),None)
    assert invariant(h)==before and stopped_state(h)==saved
assert h.qemu_system_call_request_status(1)['present']
assert h.qemu_system_call_request_status(2)['present']
h.close()
''')


def test_capacity_prefix_underflow_and_uint64_saturation_boundaries():
    run(r'''
h=create();h.qemu_connect_system_call_observer(lambda event:None)
initial=stopped_state(h);before=invariant(h);M=(1<<64)-1;K=4096
# R, Dpending, Devents, pending_count, retained_first_ID, admissible.
cases=[
 (0,0,0,0,1,True),
 (2,1,0,2,1,False),(2,0,1,2,1,False),
 (2048,0,0,0,1,True),(2048,0,1,0,1,False),
 (2049,0,2,0,1,True),(2049,0,3,0,1,False),
 (K-1,0,K-2,0,1,True),(K-1,0,K-1,0,1,False),
 (K,0,0,K,1,True),(K,1,0,K,1,False),(K,0,1,K,1,False),
 (K+1,1,1,K,2,True),(K+1,1,2,K,2,False),
 (K+2,2,0,2,2,False),(K+2,2,0,2,3,True),
 (K+2,3,0,0,1,False),(1,0,0,2,1,False),(1,2,0,0,1,False),
 (M-1,0,M,0,1,True),(M,0,0,0,1,False),
 ((1<<63)+2047,0,M-1,0,1,True),((1<<63)+2047,0,M,0,1,False),
 ((1<<63)+2048,0,M,1,1,True),
 ((1<<63)+2048,0,M,2,1,False),((1<<63)+2048,0,M-1,2,1,True),
 (M-1,M-1-K,M-1-K,K,M-K,True),
 (M-1,M-1-K,M-K,K,M-K,False),
 (M-1,M-1-K,0,K,1,False),
]
request={'sequence':1,'phase':'request','instruction':'svc','pc':0x80,
         'return_pc':0x84,'source_el':3,'target_el':None,'return_el':None,
         'immediate':0,'registers':[0]*8,'routed':False}
for R,DP,DE,P,first,expected in cases:
    base=copy.deepcopy(initial);base['cpus'][0]['observer_sequence']=P
    base['cpus'][0]['pending']=[dict(request,sequence=i+1) for i in range(P)]
    header,cores,pending=_observer_state_argument(base,1)
    candidate=copy.deepcopy(base);row=candidate['cpus'][0]
    row.update(observer_sequence=R,dropped_pending=DP,dropped_events=DE)
    cores[0].observer_sequence=R;cores[0].dropped_pending=DP;cores[0].dropped_events=DE
    for i,item in enumerate(row['pending']):
        item['sequence']=first+i;pending[i].request.sequence=first+i
    admitted=True
    try:h.qemu_validate_system_call_observer_state(candidate)
    except HedgehogError:admitted=False
    assert admitted==expected,(R,DP,DE,P,first,'SDK',admitted)
    native=h._backend._lib.hedgehog_backend_validate_system_call_observer_state(
        h._backend._handle,ctypes.byref(header),cores,1,pending,len(pending),None)
    assert bool(native)==expected,(R,DP,DE,P,first,'C',native)
    if expected:
        h.qemu_restore_system_call_observer_state(candidate)
        assert stopped_state(h)==candidate
        h.qemu_restore_system_call_observer_state(initial)
    else:
        reject(lambda:h.qemu_restore_system_call_observer_state(candidate))
        assert not h._backend._lib.hedgehog_backend_restore_system_call_observer_state(
            h._backend._handle,ctypes.byref(header),cores,1,pending,len(pending),None)
    assert invariant(h)==before and stopped_state(h)==initial
h.close()
''',timeout=45)


def test_malformed_last_core_history_keeps_every_original_core():
    run(r'''
h=create(3)
for cpu in h.cpus:cpu.qemu_connect_system_call_observer(lambda event:None)
initial=stopped_state(h);before=invariant(h)
request={'sequence':1,'phase':'request','instruction':'svc','pc':0x80,
         'return_pc':0x84,'source_el':3,'target_el':None,'return_el':None,
         'immediate':0,'registers':[0]*8,'routed':False}
base=copy.deepcopy(initial);base['cpus'][0]['observer_sequence']=17
base['cpus'][-1].update(observer_sequence=2,pending=[request,dict(request,sequence=2)])
for field in ('dropped_pending','dropped_events'):
    bad=copy.deepcopy(base);bad['cpus'][-1][field]=1
    reject(lambda:h.qemu_restore_system_call_observer_state(bad))
    header,cores,pending=_observer_state_argument(base,3);setattr(cores[-1],field,1)
    for operation in ('validate','restore'):
        assert not getattr(h._backend._lib,'hedgehog_backend_'+operation+'_system_call_observer_state')(
            h._backend._handle,ctypes.byref(header),cores,3,pending,len(pending),None)
    assert stopped_state(h)==initial and invariant(h)==before
# Isolate FIFO-prefix rejection with otherwise capacity-admissible counters.
base['cpus'][-1].update(observer_sequence=4098,dropped_pending=2,
    pending=[dict(request,sequence=3),dict(request,sequence=4)])
header,cores,pending=_observer_state_argument(base,3)
pending[0].request.sequence=2
assert not h._backend._lib.hedgehog_backend_restore_system_call_observer_state(
    h._backend._handle,ctypes.byref(header),cores,3,pending,len(pending),None)
assert stopped_state(h)==initial and invariant(h)==before
h.close()
''')


def test_generated_delivery_limit_reset_and_reconnect_histories():
    run(r'''
h=create();events=[];h.qemu_connect_system_call_observer(events.append)
h.qemu_connect_instruction_markers([0],lambda pc:True)
lib=h._backend._lib;handle=h._backend._handle;regs=(ctypes.c_uint64*8)(*range(8))
request=lib.hedgehog_backend_report_system_call_request
request.argtypes=[ctypes.c_void_p,ctypes.c_int,ctypes.c_uint64,ctypes.c_uint,
                 ctypes.c_uint,ctypes.POINTER(ctypes.c_uint64)];request.restype=None
route=lib.hedgehog_backend_report_system_call_route
route.argtypes=[ctypes.c_void_p,ctypes.c_int,ctypes.c_uint64,ctypes.c_uint];route.restype=None
complete=lib.hedgehog_backend_report_system_call_complete
complete.argtypes=[ctypes.c_void_p,ctypes.c_uint64,ctypes.c_uint,ctypes.c_uint,
                  ctypes.POINTER(ctypes.c_uint64)];complete.restype=None
# Real native transport producer calls; explicitly not an executed-guest claim.
for i in range(2049):
    request(handle,1,0x80,3,0,regs);route(handle,1,0x84,3);complete(handle,0x84,3,3,regs)
status=h.qemu_system_call_request_status(2049)
assert not status['present'] and status['dropped_events']==2 and status['dropped_pending']==0
reject(h.qemu_system_call_observer_state);bounded_run(h)
packet=stopped_state(h);row=packet['cpus'][0]
assert row['observer_sequence']==2049 and row['dropped_events']==2 and not row['pending']
h.qemu_validate_system_call_observer_state(packet)
for i in range(3):request(handle,1,0x80,3,0,regs)
assert h.qemu_system_call_request_status(2052)['present']
h.qemu_request_cpu_power(True,reset=True);h.qemu_reset_stop();bounded_run(h)
reset=stopped_state(h);row=reset['cpus'][0]
assert row['observer_sequence']==2052 and row['dropped_events']==2 and not row['pending']
h.qemu_validate_system_call_observer_state(reset)
h.close()
''')
    run(r'''
h=create();h.qemu_connect_system_call_observer(lambda event:None)
lib=h._backend._lib;request=lib.hedgehog_backend_report_system_call_request
request.argtypes=[ctypes.c_void_p,ctypes.c_int,ctypes.c_uint64,ctypes.c_uint,
                 ctypes.c_uint,ctypes.POINTER(ctypes.c_uint64)];request.restype=None
regs=(ctypes.c_uint64*8)()
for i in range(4097):request(h._backend._handle,1,0x80,3,0,regs)
status=h.qemu_system_call_request_status(1)
assert not status['present'] and status['dropped_pending']==status['dropped_events']==1
# No guest execution has occurred, so a real setup-only reconnect resets all history.
h.qemu_connect_system_call_observer(lambda event:None)
packet=stopped_state(h);row=packet['cpus'][0]
assert row['observer_sequence']==row['dropped_events']==row['dropped_pending']==0
assert row['pending']==[];h.qemu_validate_system_call_observer_state(packet)
h.close()
''')


LOCKS = r'''
lib=h._backend._lib
lib.bql_lock_impl.argtypes=[ctypes.c_char_p,ctypes.c_int]
lib.bql_lock_impl.restype=None
lib.bql_unlock.argtypes=[];lib.bql_unlock.restype=None
def refusal(function):
    started=time.monotonic()
    try:function()
    except HedgehogError as error:
        assert time.monotonic()-started<.5
        return error.message
    raise AssertionError('unsafe operation admitted')
'''


def test_owned_request_status_waits_for_real_bql_peer_without_state_mutation():
    run(r'''
h=create();observed=[];failures=[]
''' + LOCKS + r'''
def observe(event):
    try:
        assert event.phase=='request' and event.instruction=='hvc'
        first=h.qemu_system_call_request_status(event.sequence)
        assert first['present'] and first['request']['target_el']==2
        before=invariant(h);selection=h.qemu_current_cpu_index()
        held,begin,release=threading.Event(),threading.Event(),threading.Event()
        errors=[];foreign=[]
        def peer():
            try:
                lib.bql_lock_impl(b'owned-probe-test',1)
                try:
                    held.set()
                    assert begin.wait(3)
                    # This Python peer needs the GIL to release BQL. The
                    # owner's ctypes native wait must therefore release it.
                    time.sleep(.05)
                    release.set()
                finally:lib.bql_unlock()
            except BaseException as error:errors.append(repr(error))
        worker=threading.Thread(target=peer);worker.start()
        try:
            assert held.wait(3)
            for function in (h.qemu_system_call_observer_state,
                    lambda:h.qemu_validate_system_call_observer_state(cold),
                    lambda:h.qemu_restore_system_call_observer_state(cold)):
                assert refusal(function)=='observer state requires uncontended BQL ownership'
            def outsider():
                try:foreign.append(refusal(lambda:h.qemu_system_call_request_status(event.sequence)))
                except BaseException as error:errors.append(repr(error))
            thread=threading.Thread(target=outsider);thread.start();thread.join(2)
            assert not thread.is_alive() and foreign==['observer state rejects a foreign direct runner']
            begin.set();started=time.monotonic()
            current=h.qemu_system_call_request_status(event.sequence)
            elapsed=time.monotonic()-started
            assert release.is_set() and .035<=elapsed<2
            assert current==first
        finally:
            begin.set();worker.join(3)
        assert not worker.is_alive() and not errors,errors
        assert h.qemu_current_cpu_index()==selection
        assert invariant(h)==before
        assert refusal(h.qemu_system_call_observer_state)=='observer checkpoint requires an inactive stopped group'
        assert h.qemu_system_call_request_status(event.sequence)==first
        observed.append(event.sequence)
    except BaseException as error:failures.append(repr(error))
    finally:h.emu_stop()
h.qemu_connect_system_call_observer(observe)
cold=stopped_state(h)
for reg,value in [(10,0x501),(11,0x80000000),(12,0x1000),(13,0x2000),(14,0x3000),(15,0x3c5)]:
    h.reg_write(reg,value)
words=[sysreg(3,6,1,1,0,10),sysreg(3,4,1,1,0,11),
       sysreg(3,4,12,0,0,12),sysreg(3,6,12,0,0,13),
       sysreg(3,6,4,0,1,14),sysreg(3,6,4,0,0,15),0xd5033fdf,0xd69f03e0]
h.mem_write(0,struct.pack('<8I',*words))
h.mem_write(0x3000,struct.pack('<2I',0xd4000002,0xd503207f))
h.mem_write(0x1400,struct.pack('<2I',0xd4000003,0xd503207f))
assert bounded_run(h)==c.QEMU_HEDGEHOG_RUN_STOP_REQUESTED
assert not failures,failures
assert observed==[1]
state=stopped_state(h)
assert state['cpus'][0]['observer_sequence']==1
assert [p['sequence'] for p in state['cpus'][0]['pending']]==[1]
assert state['cpus'][0]['dropped_pending']==state['cpus'][0]['dropped_events']==0
h.close()
''')


def test_stopped_unowned_status_and_checkpoint_stay_nonblocking_when_bql_busy():
    run(r'''
h=create();h.qemu_connect_system_call_observer(lambda event:None)
state=stopped_state(h);before=invariant(h)
''' + LOCKS + r'''
held,release=threading.Event(),threading.Event();errors=[]
def peer():
    try:
        lib.bql_lock_impl(b'stopped-probe-test',1)
        try:
            held.set();assert release.wait(3)
        finally:lib.bql_unlock()
    except BaseException as error:errors.append(repr(error))
worker=threading.Thread(target=peer);worker.start()
try:
    assert held.wait(3)
    for function in (lambda:h.qemu_system_call_request_status(1),
            h.qemu_system_call_observer_state,
            lambda:h.qemu_validate_system_call_observer_state(state),
            lambda:h.qemu_restore_system_call_observer_state(state)):
        assert refusal(function)=='observer state requires uncontended BQL ownership'
finally:release.set();worker.join(3)
assert not worker.is_alive() and not errors,errors
assert stopped_state(h)==state and invariant(h)==before
assert not h.qemu_system_call_request_status(1)['present']
h.close()
''')


def test_real_host_virtual_timer_owner_waits_for_bql_with_retained_original():
    run(r'''
h=create();events=[];seen=[];failures=[]
''' + LOCKS + r'''
def observe(event):
    events.append((event.phase,event.instruction,event.sequence))
    h.emu_stop()
def timer_callback():
    try:
        first=h.qemu_system_call_request_status(1)
        assert first['present'] and first['request']['instruction']=='hvc'
        before=invariant(h);selection=h.qemu_current_cpu_index();event_count=len(events)
        held,begin,released=threading.Event(),threading.Event(),threading.Event()
        errors=[];foreign=[]
        def peer():
            try:
                lib.bql_lock_impl(b'host-timer-probe-test',1)
                try:
                    held.set();assert begin.wait(3)
                    time.sleep(.05);released.set()
                finally:lib.bql_unlock()
            except BaseException as error:errors.append(repr(error))
        worker=threading.Thread(target=peer);worker.start()
        try:
            assert held.wait(3)
            for function in (h.qemu_system_call_observer_state,
                    lambda:h.qemu_validate_system_call_observer_state(cold),
                    lambda:h.qemu_restore_system_call_observer_state(cold)):
                assert refusal(function)=='observer state requires uncontended BQL ownership'
            def outsider():
                try:foreign.append(refusal(lambda:h.qemu_system_call_request_status(1)))
                except BaseException as error:errors.append(repr(error))
            thread=threading.Thread(target=outsider);thread.start();thread.join(2)
            assert not thread.is_alive() and foreign==['observer state rejects a foreign direct runner']
            begin.set();started=time.monotonic()
            assert h.qemu_system_call_request_status(1)==first
            assert released.is_set() and .035<=time.monotonic()-started<2
        finally:begin.set();worker.join(3)
        assert not worker.is_alive() and not errors,errors
        assert h.qemu_current_cpu_index()==selection
        assert invariant(h)==before and len(events)==event_count
        assert refusal(h.qemu_system_call_observer_state)=='observer checkpoint requires an inactive stopped group'
        seen.append({'real_host_timer':True,'retained_original':1,'selected_cpu':selection})
    except BaseException as error:failures.append(repr(error))
    finally:h.emu_stop()
h.qemu_connect_system_call_observer(observe)
h.qemu_connect_virtual_timer(timer_callback)
cold=stopped_state(h)
for reg,value in [(10,0x501),(11,0x80000000),(12,0x1000),(13,0x2000),(14,0x3000),(15,0x3c5)]:
    h.reg_write(reg,value)
words=[sysreg(3,6,1,1,0,10),sysreg(3,4,1,1,0,11),
       sysreg(3,4,12,0,0,12),sysreg(3,6,12,0,0,13),
       sysreg(3,6,4,0,1,14),sysreg(3,6,4,0,0,15),0xd5033fdf,0xd69f03e0]
h.mem_write(0,struct.pack('<8I',*words))
h.mem_write(0x3000,struct.pack('<2I',0xd4000002,0xd503207f))
h.mem_write(0x1400,struct.pack('<2I',0xd503201f,0xd503207f))
assert bounded_run(h)==c.QEMU_HEDGEHOG_RUN_STOP_REQUESTED
assert events==[('request','hvc',1)] and not seen
saved=stopped_state(h)
h.qemu_arm_virtual_timer(h.qemu_virtual_clock_ns())
h.qemu_reset_stop()
assert bounded_run(h)==c.QEMU_HEDGEHOG_RUN_STOP_REQUESTED
assert not failures,failures
assert seen==[{'real_host_timer':True,'retained_original':1,'selected_cpu':0}],seen
assert events==[('request','hvc',1)]
assert stopped_state(h)==saved
h.close()
''')
