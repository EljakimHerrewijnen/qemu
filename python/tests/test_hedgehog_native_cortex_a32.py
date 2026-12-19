# SPDX-License-Identifier: GPL-2.0-or-later
"""Synthetic Cortex-A32 architectural execution through the public native API."""

import os
from pathlib import Path
import subprocess
import sys

import pytest


ROOT = Path(__file__).resolve().parents[2]


def run_native(body, *, cpu="cortex-a32", properties=None, cpu_count=1):
    library = Path(os.environ.get(
        "QEMU_HEDGEHOG_BACKEND_LIBRARY", ROOT / "build/libqemu-hedgehog-backend.so"
    ))
    if not library.is_file():
        pytest.skip("optional native library unavailable")
    script = (f"cpu={cpu!r}\nproperties={properties or {}!r}\n"
              f"cpu_count={cpu_count}\n") + r'''
import struct
from qemu.hedgehog import Hedgehog, constants as c
e = Hedgehog(c.HEDGEHOG_ARCH_ARM, 0, cpu_type=cpu, machine_type='none',
             cpu_configs=[{'cpu_type': cpu,
                           'properties': dict(properties, **{'mp-affinity': n})}
                          for n in range(cpu_count)],
             coverage=False)
def put(index, value):
    e.reg_write(index, struct.pack('<I', value))
def get(index):
    return e.reg_read(index, size=4)
def execute(raw, *, thumb=False, count=100):
    e.mem_write(0x1000, raw)
    e.qemu_set_pc(0x1000 | thumb)
    return e.qemu_run_interruptible(count)
e.mem_map(0, 0x10000)
e.qemu_set_arm_vbar(0x4000)
try:
''' + "\n".join("    " + line for line in body.splitlines()) + r'''
finally:
    e.close()
'''
    result = subprocess.run(
        [sys.executable, "-c", script], cwd=ROOT, text=True, capture_output=True,
        timeout=20, env=dict(os.environ, PYTHONPATH=str(ROOT / "python"),
                            QEMU_HEDGEHOG_BACKEND_LIBRARY=str(library)),
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_native_identification_and_architectural_reset():
    run_native(r'''
identity = e.qemu_arm_cpu_identity()
assert identity['midr'] == 0x410fd011, identity
assert identity['current_el'] == 3
# MRC MIDR, ID_PFR0, ID_PFR1, ID_ISAR5; WFI.
raw = bytes.fromhex('100f10ee111f10ee312f10eeb23f10ee03f020e3')
assert execute(raw)[0] == c.QEMU_HEDGEHOG_RUN_HALTED
assert [get(n) for n in range(4)] == [0x410fd011, 0x131, 0x11011, 0x11121]
state = e.qemu_arm_diagnostics()
assert state['sctlr_el1'] == 0xc50838
assert state['cpsr'] & 0x1f == 0x13
assert state['halted'] == 1
''')


def test_aarch64_reset_api_rejects_the_aarch32_only_model():
    run_native(r'''
from qemu.hedgehog import HedgehogError
before = e.qemu_arm_diagnostics()
try:
    e.qemu_set_aarch64_reset_state(current_el=3, secure=True)
except HedgehogError:
    pass
else:
    raise AssertionError('AArch64 reset accepted for AArch32-only CPU')
after = e.qemu_arm_diagnostics()
for field in ('pc', 'cpsr', 'current_el', 'scr_el3', 'hcr_el2'):
    assert after[field] == before[field], field
''')


# Assembled ARMv8-A sequences: load into r1, release r2, load into r1 again.
ORDERED = [
    (False, 1, '9f1cd0e1', '92fcc0e1'),
    (False, 2, '9f1cf0e1', '92fce0e1'),
    (False, 4, '9f1c90e1', '92fc80e1'),
    (True, 1, 'd0e88f1f', 'c0e88f2f'),
    (True, 2, 'd0e89f1f', 'c0e89f2f'),
    (True, 4, 'd0e8af1f', 'c0e8af2f'),
]


@pytest.mark.parametrize("thumb,width,load,store", ORDERED)
def test_acquire_release_widths_in_both_instruction_sets(thumb, width, load, store):
    run_native(f"thumb={thumb!r}\nwidth={width}\nload={load!r}\nstore={store!r}\n" + r'''
put(0, 0x6000)
put(2, 0x89abcdef)
initial = bytes.fromhex('1122334455667788')
e.mem_write(0x6000, initial)
raw = bytes.fromhex(load + store + load)
assert execute(raw, thumb=thumb, count=1)[0] == c.QEMU_HEDGEHOG_RUN_BUDGET_EXHAUSTED
assert get(1) == int.from_bytes(initial[:width], 'little')
assert e.qemu_run_interruptible(2)[0] == c.QEMU_HEDGEHOG_RUN_BUDGET_EXHAUSTED
payload = (0x89abcdef & ((1 << (8 * width)) - 1)).to_bytes(width, 'little')
assert get(1) == int.from_bytes(payload, 'little')
assert e.mem_read(0x6000, 8) == payload + initial[width:]
''')


@pytest.mark.parametrize("thumb,width,load,store", [row for row in ORDERED if row[1] > 1])
def test_unaligned_acquire_takes_a_real_data_abort(thumb, width, load, store):
    run_native(f"thumb={thumb!r}\nload={load!r}\n" + r'''
put(0, 0x6001)
put(1, 0x76543210)
e.mem_write(0x6000, bytes.fromhex('1122334455667788'))
e.mem_write(0x4010, bytes.fromhex('7780a0e303f020e3'))
raw = bytes.fromhex(load + ('30bf' if thumb else '03f020e3'))
assert execute(raw, thumb=thumb)[0] == c.QEMU_HEDGEHOG_RUN_HALTED
assert get(8) == 0x77 and get(1) == 0x76543210
assert e.qemu_arm_diagnostics()['cpsr'] & 0x1f == 0x17
assert e.mem_read(0x6000, 8) == bytes.fromhex('1122334455667788')
''')


EXCLUSIVE = [
    (False, 1, '9f1ed0e1', '954ec0e1', '1ff07ff5'),
    (False, 2, '9f1ef0e1', '954ee0e1', '1ff07ff5'),
    (False, 4, '9f1e90e1', '954e80e1', '1ff07ff5'),
    (False, 8, '9f2eb0e1', '964ea0e1', '1ff07ff5'),
    (True, 1, 'd0e8cf1f', 'c0e8c45f', 'bff32f8f'),
    (True, 2, 'd0e8df1f', 'c0e8d45f', 'bff32f8f'),
    (True, 4, 'd0e8ef1f', 'c0e8e45f', 'bff32f8f'),
    (True, 8, 'd0e8ff23', 'c0e8f467', 'bff32f8f'),
]


@pytest.mark.parametrize("thumb,width,load,store,clear", EXCLUSIVE)
@pytest.mark.parametrize("clear_reservation", [False, True])
def test_native_exclusive_success_and_clrex_failure(
    thumb, width, load, store, clear, clear_reservation
):
    run_native(f"thumb={thumb!r}\nwidth={width}\nload={load!r}\nstore={store!r}\n"
               f"clear={clear!r}\nclear_reservation={clear_reservation!r}\n" + r'''
put(0, 0x6000)
put(5, 0x89abcdef)
put(6, 0x12345678)
put(7, 0x90abcdef)
initial = bytes.fromhex('1122334455667788')
e.mem_write(0x6000, initial)
raw = bytes.fromhex(load + (clear if clear_reservation else '') + store)
count = 3 if clear_reservation else 2
assert execute(raw, thumb=thumb, count=count)[0] == c.QEMU_HEDGEHOG_RUN_BUDGET_EXHAUSTED
assert get(4) == int(clear_reservation)
if width == 8:
    assert [get(2), get(3)] == [0x44332211, 0x88776655]
    payload = struct.pack('<II', 0x12345678, 0x90abcdef)
else:
    assert get(1) == int.from_bytes(initial[:width], 'little')
    payload = (0x89abcdef & ((1 << (8 * width)) - 1)).to_bytes(width, 'little')
expected = initial if clear_reservation else payload + initial[width:]
assert e.mem_read(0x6000, 8) == expected
''')


def test_vfp_neon_and_armv8_narrowing_execute_in_native_cpu():
    run_native(r'''
# Enable CP10/11 and FPEXC.EN in the guest; add 1.0+2.0; narrow four
# 0x100 SIMD lanes to four halfwords with VSHRN.I32 #8.
raw = bytes.fromhex(
    '000000e3f00040e3500f01ee6ff07ff50101a0e3100ae8ee000ab7ee'
    '000af0ee201a30ee104a11ee512280f2120898f2105b56ec03f020e3')
assert execute(raw)[0] == c.QEMU_HEDGEHOG_RUN_HALTED
assert get(4) == 0x40400000
assert get(5) == get(6) == 0x00010001
assert e.qemu_aarch32_fp_access_state()['fpexc'] & (1 << 30)
''')


def test_r0p1_fp_identification_and_fpexc_reserved_one_view():
    run_native(r'''
# Enable CP10/11, read FPSID/MVFR0/1/2 and reset FPEXC, then read FPEXC
# after setting and clearing EN. Reserved-one bits are not writable state.
raw = bytes.fromhex(
    '000000e3f00040e3500f01ee6ff07ff5102af0ee103af7ee104af6ee105af5ee'
    '106af8ee0101a0e3100ae8ee107af8ee0000a0e3100ae8ee108af8ee03f020e3')
assert execute(raw)[0] == c.QEMU_HEDGEHOG_RUN_HALTED
assert [get(n) for n in (2, 3, 4, 5)] == [
    0x41034011, 0x10110222, 0x12111111, 0x43]
assert [get(n) for n in (6, 7, 8)] == [0x700, 0x40000700, 0x700]
assert e.qemu_aarch32_fp_access_state()['fpexc'] == 0x700
# GDB's 26 core +49 Neon registers precede FPSID and FPEXC.
assert e.reg_read(76, size=4) == 0x700
e.reg_write(76, struct.pack('<I', 0xffffffff))
assert e.reg_read(76, size=4) == 0x40000700
assert e.qemu_aarch32_fp_access_state()['fpexc'] == 0x40000700
e.reg_write(76, struct.pack('<I', 0))
assert e.reg_read(76, size=4) == 0x700
''')


def test_svc_entry_and_architectural_return():
    run_native(r'''
e.mem_write(0x4008, bytes.fromhex('7780a0e30ef0b0e1'))  # mov r8,#0x77; movs pc,lr
assert execute(bytes.fromhex('050000ef5520a0e303f020e3'))[0] == c.QEMU_HEDGEHOG_RUN_HALTED
assert get(8) == 0x77 and get(2) == 0x55
assert e.qemu_arm_diagnostics()['cpsr'] & 0x1f == 0x13
''')


def test_wfi_and_real_irq_entry():
    run_native(r'''
e.mem_write(0x4018, bytes.fromhex('7780a0e3feffffea'))  # IRQ: mov r8,#0x77; b .
assert execute(bytes.fromhex('800008f103f020e35520a0e303f020e3'))[0] == c.QEMU_HEDGEHOG_RUN_HALTED
assert e.qemu_arm_diagnostics()['halted'] == 1
e.qemu_set_hard_interrupt(True)
assert e.qemu_run_interruptible(20)[0] == c.QEMU_HEDGEHOG_RUN_BUDGET_EXHAUSTED
assert get(8) == 0x77
assert e.qemu_arm_diagnostics()['cpsr'] & 0x1f == 0x12
assert get(2) == 0
e.qemu_set_hard_interrupt(False)
''')


def test_guest_banked_register_context_switches():
    run_native(r'''
# Set distinct IRQ and SVC stack banks, switch back twice, and observe both.
raw = bytes.fromhex('120002f105daa0e3130002f101d9a0e3120002f10d20a0e1'
                    '130002f10d30a0e103f020e3')
assert execute(raw)[0] == c.QEMU_HEDGEHOG_RUN_HALTED
assert get(2) == 0x5000 and get(3) == get(13) == 0x4000
''')


def test_short_descriptor_translation_and_data_abort():
    run_native(r'''
# Identity-map code and page tables; map VA 1MiB to PA 2MiB. Leave VA2MiB
# faulting. A real guest MCR sequence enables the native stage-1 MMU.
e.mem_map(0x200000, 0x1000)
e.mem_write(0x8000, struct.pack('<II', 0xc02, 0x200c02))
e.mem_write(0x200000, struct.pack('<I', 0x13572468))
e.mem_write(0x4010, bytes.fromhex('7780a0e303f020e3'))  # abort: marker; WFI
put(0, 0x8000)
put(1, 0x100000)
raw = bytes.fromhex('100f02ee0000a0e3500f02ee0000e0e3100f03ee100f11ee'
                    '010080e3100f01ee6ff07ff5002091e503f020e3')
assert execute(raw, count=10)[0] == c.QEMU_HEDGEHOG_RUN_BUDGET_EXHAUSTED
assert get(2) == 0x13572468
# Change only the input VA and re-execute the load on the guest's fault entry.
put(1, 0x200000)
e.qemu_set_pc(0x1024)
assert e.qemu_run_interruptible(20)[0] == c.QEMU_HEDGEHOG_RUN_HALTED
assert get(8) == 0x77
assert e.qemu_arm_diagnostics()['cpsr'] & 0x1f == 0x17
''')


def test_armv7_model_keeps_its_own_architecture():
    run_native(r'''
e.mem_write(0x4004, bytes.fromhex('7780a0e303f020e3'))
put(0, 0x6000)
e.mem_write(0x6000, struct.pack('<I', 0x12345678))
assert execute(bytes.fromhex('9f1c90e103f020e3'))[0] == c.QEMU_HEDGEHOG_RUN_HALTED
assert get(8) == 0x77 and get(1) == 0
assert e.qemu_arm_diagnostics()['cpsr'] & 0x1f == 0x1b
''', cpu="cortex-a7")


def test_cache_identification_uses_the_selected_legal_geometry():
    run_native(r'''
# Select data L1, instruction L1 and unified L2 through guest CSSELR writes.
raw = bytes.fromhex('0000a0e3100f40ee101f30ee0100a0e3100f40ee102f30ee'
                    '0200a0e3100f40ee103f30ee03f020e3')
assert execute(raw)[0] == c.QEMU_HEDGEHOG_RUN_HALTED
for n, ways, capacity in ((1, 4, 32 * 1024), (2, 2, 32 * 1024),
                          (3, 8, 256 * 1024)):
    value = get(n)
    line_bytes = 1 << ((value & 7) + 4)
    actual_ways = ((value >> 3) & 1023) + 1
    sets = ((value >> 13) & 32767) + 1
    assert line_bytes == 64 and actual_ways == ways
    assert sets * actual_ways * line_bytes == capacity
''')


def test_crc32_and_optional_crypto_profile():
    run_native(r'''
put(0, 0x12345678)
put(1, 0xa5)
# CRC32B r2,r0,r1; WFI. Compare with the architectural reflected polynomial.
assert execute(bytes.fromhex('412000e103f020e3'))[0] == c.QEMU_HEDGEHOG_RUN_HALTED
expected = 0x12345678 ^ 0xa5
for _ in range(8):
    expected = (expected >> 1) ^ (0xedb88320 if expected & 1 else 0)
assert get(2) == expected
''')


def test_aes_round_uses_native_simd():
    run_native(r'''
# Enable SIMD access, zero q0 and q1, perform AESE/AESMC. An all-zero AES
# state/key produces sixteen S-box(0)=0x63 bytes after this round.
setup = bytes.fromhex('000000e3f00040e3500f01ee6ff07ff50101a0e3100ae8ee')
simd = bytes.fromhex('0203b0f38003b0f3104b55ec03f020e3')
assert execute(setup + simd)[0] == c.QEMU_HEDGEHOG_RUN_HALTED
assert get(4) == get(5) == 0x63636363
''')


def test_optional_fp_and_neon_can_be_disabled():
    run_native(r'''
e.mem_write(0x4004, bytes.fromhex('7780a0e303f020e3'))
# VADD must enter the undefined-instruction vector when FP is absent.
assert execute(bytes.fromhex('201a30ee03f020e3'))[0] == c.QEMU_HEDGEHOG_RUN_HALTED
assert get(8) == 0x77
assert e.qemu_arm_diagnostics()['cpsr'] & 0x1f == 0x1b
''', properties={"vfp": "off", "neon": "off"})


def test_two_native_cpus_have_private_registers_and_shared_ram():
    run_native(r'''
peer = e.cpus[1]
assert e.cpu_count == 2
for n, cpu in enumerate(e.cpus):
    identity = cpu.qemu_arm_cpu_identity()
    assert identity['midr'] == 0x410fd011 and identity['affinity'] == n
    cpu.reg_write(0, struct.pack('<I', 0x6000))
    cpu.reg_write(5, struct.pack('<I', 0x11111111 * (n + 1)))
e.mem_write(0x6000, struct.pack('<I', 0x11111111))
e.mem_write(0x1000, bytes.fromhex('9f1e90e1954e80e1'))  # LDAEX; STLEX
e.mem_write(0x2000, bytes.fromhex('005080e5'))  # peer STR r5,[r0]
e.qemu_set_pc(0x1000)
assert e.qemu_run_interruptible(1)[0] == c.QEMU_HEDGEHOG_RUN_BUDGET_EXHAUSTED
peer.qemu_set_pc(0x2000)
assert peer.qemu_run_interruptible(1)[0] == c.QEMU_HEDGEHOG_RUN_BUDGET_EXHAUSTED
assert e.mem_read(0x6000, 4) == struct.pack('<I', 0x22222222)
assert get(5) == 0x11111111 and peer.reg_read(5, size=4) == 0x22222222
assert e.qemu_run_interruptible(1)[0] == c.QEMU_HEDGEHOG_RUN_BUDGET_EXHAUSTED
assert get(4) == 1
assert e.mem_read(0x6000, 4) == struct.pack('<I', 0x22222222)
''', cpu_count=2)
