# SPDX-License-Identifier: GPL-2.0-or-later
"""Synthetic A64 code exercises native filtering and exact stop boundaries."""

import os
from pathlib import Path
import subprocess
import sys

import pytest


ROOT = Path(__file__).resolve().parents[2]


def run_native(script):
    library = Path(os.environ.get('QEMU_HEDGEHOG_BACKEND_LIBRARY',
                                  ROOT / 'build/libqemu-hedgehog-backend.so'))
    if not library.is_file():
        pytest.skip('optional native library unavailable')
    result = subprocess.run([sys.executable, '-c', script], cwd=ROOT, text=True,
                            capture_output=True, timeout=15,
                            env=dict(os.environ, PYTHONPATH=str(ROOT / 'python'),
                                     QEMU_HEDGEHOG_BACKEND_LIBRARY=str(library)))
    if result.returncode == 77:
        pytest.skip('optional native execution filters unavailable')
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.parametrize('kind', ['code', 'block'])
@pytest.mark.parametrize('inside', [False, True])
def test_native_gate_skips_python_without_changing_execution(kind, inside):
    run_native(f'kind={kind!r}\ninside={inside!r}\n' + r'''
from qemu.hedgehog import Hedgehog, constants
import sys
e=Hedgehog(constants.HEDGEHOG_ARCH_ARM64,0,cpu_type='max',coverage=False)
try:
    if not hasattr(e._backend._lib,'hedgehog_backend_set_exec_hook_ranges'):
        sys.exit(77)
    e.mem_map(0x1000,0x1000)
    e.mem_write(0x1000,bytes.fromhex('00040091ffffff17'))  # ADD X0,#1; B -4
    dispatches,observed=[],[]
    attribute='_dispatch_insn' if kind=='code' else '_dispatch_tb'
    original=getattr(e,attribute)
    def dispatch(pc):
        dispatches.append(pc)
        return original(pc)
    setattr(e,attribute,dispatch)
    hook=constants.HEDGEHOG_HOOK_CODE if kind=='code' else constants.HEDGEHOG_HOOK_BLOCK
    address=0x1000 if inside else 0x3000
    handle=e.hook_add(hook,lambda _e,pc,*_:observed.append(pc),begin=address,end=address)
    e.qemu_set_pc(0x1000)
    e.qemu_run_interruptible(1000)
    assert e.reg_read(0,size=64)==500
    assert len(dispatches)==len(observed)==(500 if inside else 0)
    e.hook_del(handle)
    e.qemu_run_interruptible(100)
    assert e.reg_read(0,size=64)==550
    assert len(dispatches)==(500 if inside else 0)
finally:
    e.close()
''')


def test_outside_callback_stops_before_first_disallowed_instruction():
    run_native(r'''
from qemu.hedgehog import Hedgehog,constants
import sys
e=Hedgehog(constants.HEDGEHOG_ARCH_ARM64,0,cpu_type='max',coverage=False)
try:
    if not hasattr(e._backend._lib,'hedgehog_backend_set_exec_hook_ranges'):
        sys.exit(77)
    e.mem_map(0x1000,0x2000)
    e.mem_write(0x1000,bytes.fromhex('0004009100040014'))  # ADD; B 0x2004
    e.mem_write(0x2004,bytes.fromhex('00040091'))
    observed=[]
    def outside(_e,pc,*_):
        observed.append(pc)
        return True
    e.hook_add(constants.HEDGEHOG_HOOK_CODE,outside,begin=0,end=0xfff)
    e.hook_add(constants.HEDGEHOG_HOOK_CODE,outside,begin=0x2000,end=(1<<64)-1)
    e.qemu_set_pc(0x1000)
    result,_=e.qemu_run_interruptible(10)
    assert result==constants.QEMU_HEDGEHOG_RUN_STOP_REQUESTED
    assert observed==[0x2004],observed
    assert e.reg_read(0,size=64)==1
finally:
    e.close()
''')
