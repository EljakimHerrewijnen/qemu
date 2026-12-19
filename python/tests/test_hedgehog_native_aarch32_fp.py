# SPDX-License-Identifier: GPL-2.0-or-later
"""Synthetic floating-point access checks on standalone CPUs."""

import os
from pathlib import Path
import subprocess
import sys

import pytest


ROOT = Path(__file__).resolve().parents[2]


def run_native(script):
    library = Path(
        os.environ.get(
            "QEMU_HEDGEHOG_BACKEND_LIBRARY", ROOT / "build/libqemu-hedgehog-backend.so"
        )
    )
    if not library.is_file():
        pytest.skip("optional native library unavailable")
    env = dict(
        os.environ,
        PYTHONPATH=str(ROOT / "python"),
        QEMU_HEDGEHOG_BACKEND_LIBRARY=str(library),
    )
    result = subprocess.run(
        [sys.executable, "-c", script],
        cwd=ROOT,
        env=env,
        text=True,
        capture_output=True,
        timeout=10,
    )
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.parametrize("cpu_type", ["cortex-a7", "cortex-a15"])
@pytest.mark.parametrize(
    "secure,nsacr,cpacr,allowed",
    [
        (False, 0, 0xF00000, False),
        (False, 0, 0x80F00000, False),
        (False, 0xC00, 0, False),
        (False, 0xC00, 0xF00000, True),
        (True, 0, 0xF00000, True),
    ],
)
def test_native_vfp_permissions_and_real_arithmetic(
    cpu_type, secure, nsacr, cpacr, allowed
):
    run_native(
        f"cpu_type={cpu_type!r}\nsecure={secure!r}\nnsacr={nsacr}\n"
        f"cpacr={cpacr}\nallowed={allowed!r}\n"
        + r"""
import struct
from qemu.hedgehog import Hedgehog, constants
e=Hedgehog(constants.HEDGEHOG_ARCH_ARM,0,cpu_type=cpu_type,machine_type='none',
           cpu_configs=[{'cpu_type':cpu_type,'properties':{'has_el3':'on'}}],coverage=False)
try:
    initial=e.qemu_aarch32_fp_access_state()
    assert initial['nsacr']==0, initial
    e.qemu_set_aarch32_nsacr(nsacr)
    configured=e.qemu_aarch32_fp_access_state()
    assert configured==dict(initial,nsacr=nsacr), configured
    e.qemu_set_arm_security_state(secure=secure)
    e.qemu_set_arm_vbar(0x2000)
    e.mem_map(0x1000,0x2000)
    e.reg_write(0,cpacr)
    # Guest writes CPACR, reads it back, reads FPEXC while EN=0, then
    # enables FPEXC and executes actual FP arithmetic: 1.0 + 1.0 = 2.0.
    words=[0xee010f50,0xf57ff06f,0xee116f50,0xeef84a10,
           0xe3844101,0xeee84a10,0xeeb70a00,0xee300a00,0xee105a10,
           0xe3a08002,0xeafffffe]
    e.mem_write(0x1000,struct.pack('<11I',*words))
    e.mem_write(0x2004,struct.pack('<2I',0xe3a08001,0xeafffffe))
    e.qemu_set_pc(0x1000)
    e.qemu_run_interruptible(50)
    assert e.reg_read(8,size=32)==(2 if allowed else 1), e.qemu_arm_diagnostics()
    # An NSACR denial masks only CP10/CP11, not every other CPACR bit.
    expected_cpacr=cpacr if secure or nsacr & (1<<10) else cpacr & ~0xF00000
    assert e.reg_read(6,size=32)==expected_cpacr, hex(e.reg_read(6,size=32))
    state=e.qemu_aarch32_fp_access_state()
    assert state['cpacr']==expected_cpacr, state
    if allowed:
        assert e.reg_read(4,size=32)==(1<<30)
        assert e.reg_read(5,size=32)==0x40000000
        assert state['fpexc'] & (1<<30)
    else:
        assert e.reg_read(5,size=32)==0
    before=e.qemu_aarch32_fp_access_state()
    try:
        e.qemu_set_aarch32_nsacr(0)
        raise AssertionError('setup modified permission state after execution')
    except Exception as error:
        assert 'before guest execution' in str(error), str(error)
    assert e.qemu_aarch32_fp_access_state()==before
finally:
    e.close()
"""
    )


def test_permission_setup_does_not_add_an_unimplemented_fp_feature():
    run_native(r"""
import struct
from qemu.hedgehog import Hedgehog, constants
e=Hedgehog(constants.HEDGEHOG_ARCH_ARM,0,cpu_type='cortex-a15',machine_type='none',
           cpu_configs=[{'cpu_type':'cortex-a15',
                         'properties':{'has_el3':'on','vfp':'off',
                                       'vfp-d32':'off','neon':'off'}}],coverage=False)
try:
    e.qemu_set_aarch32_nsacr(0xC00)
    e.qemu_set_arm_security_state(secure=False)
    e.qemu_set_arm_vbar(0x2000)
    e.mem_map(0x1000,0x2000)
    e.reg_write(0,0xF00000)
    e.mem_write(0x1000,struct.pack('<5I',0xee010f50,0xf57ff06f,
                                 0xeef84a10,0xe3a08002,0xeafffffe))
    e.mem_write(0x2004,struct.pack('<2I',0xe3a08001,0xeafffffe))
    e.qemu_set_pc(0x1000)
    e.qemu_run_interruptible(20)
    assert e.reg_read(8,size=32)==1, 'unsupported feature silently emulated'
finally:
    e.close()
""")


def test_nsacr_setup_rejects_invalid_inputs_without_mutation():
    run_native(r"""
from qemu.hedgehog import Hedgehog, constants, HedgehogError
e=Hedgehog(constants.HEDGEHOG_ARCH_ARM,0,cpu_type='cortex-a15',machine_type='none',coverage=False)
try:
    before=e.qemu_aarch32_fp_access_state()
    for value in [-1,1<<32,True,False,'3072',None,1.5]:
        try:
            e.qemu_set_aarch32_nsacr(value)
            raise AssertionError('invalid value accepted')
        except HedgehogError:
            pass
        assert e.qemu_aarch32_fp_access_state()==before
finally:
    e.close()
""")


@pytest.mark.parametrize("aarch64", [False, True])
def test_nsacr_setup_rejects_inapplicable_cpu_state(aarch64):
    run_native(
        f"aarch64={aarch64!r}\n"
        + r"""
from qemu.hedgehog import Hedgehog, constants, HedgehogError
arch=constants.HEDGEHOG_ARCH_ARM64 if aarch64 else constants.HEDGEHOG_ARCH_ARM
cpu = 'max' if aarch64 else 'cortex-a15'
properties={'has_el3':'off'}
e=Hedgehog(arch,0,cpu_type=cpu,machine_type='none',
           cpu_configs=[{'cpu_type':cpu,'properties':properties}],coverage=False)
try:
    try:
        e.qemu_set_aarch32_nsacr(0xC00)
        raise AssertionError('inapplicable CPU state accepted')
    except HedgehogError as error:
        assert 'A32 CPU with EL3' in str(error), str(error)
finally:
    e.close()
"""
    )
