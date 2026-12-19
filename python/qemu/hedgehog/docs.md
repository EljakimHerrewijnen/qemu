# QEMU Hedgehog Python API

This document describes the Python API exposed by `qemu.hedgehog` and the
runtime behavior that matters when embedding QEMU as a library.

## Overview

The Python layer is a Hedgehog-compatible wrapper around QEMU's in-tree C
backend API. The main entry point is `qemu.hedgehog.Hedgehog`.

Each `Hedgehog` instance encapsulates a single CPU and its execution context.
The CPU model, machine type, and backend library are chosen at construction
time and are **fixed for the lifetime of the instance**. There is no concept
of switching backends or machine types on an existing instance.

The wrapper supports two execution models:

- **Board-backed mode** (default): create one CPU with a private address space
  and add RAM or MMIO callback regions yourself. Selected when `machine_type`
  is omitted or `None`.
- **Machine-backed mode**: create a real QEMU machine and use its existing
  memory map and device models. Selected by passing a `machine_type` such as
  `"virt"`.

## Installation

For development from this source tree:

```bash
cd python
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

If you install from a wheel that bundles native backend libraries, the package
auto-discovers them from `qemu/hedgehog/_native`.

You can always override library selection with:

```bash
export QEMU_HEDGEHOG_BACKEND_LIBRARY=/absolute/path/to/libqemu-hedgehog-backend.so
```

Use the `-aarch64` backend library for AArch64 CPU models such as
`cortex-a53` or `cortex-a57`.

## Constructor

```python
from qemu.hedgehog import Hedgehog

emu = Hedgehog(arch, mode)
```

For board-backed mode with an explicit CPU type:

```python
from qemu.hedgehog import Hedgehog, HEDGEHOG_ARCH_X86, HEDGEHOG_MODE_64

emu = Hedgehog(HEDGEHOG_ARCH_X86, HEDGEHOG_MODE_64, cpu_type="qemu64-x86_64-cpu")
```

For machine-backed mode with device endpoints:

```python
from qemu.hedgehog import Hedgehog, HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM

emu = Hedgehog(
    HEDGEHOG_ARCH_ARM64,
    HEDGEHOG_MODE_ARM,
    cpu_type="cortex-a53",
    machine_type="virt",
    chardevs={"console": "pty"},
    property_bindings={
        "/machine/soc/peripherals/uart0": {"chardev": "console"},
    },
)
```

Arguments:

- `arch`: Hedgehog-compatible architecture constant (e.g. `HEDGEHOG_ARCH_X86`).
- `mode`: Hedgehog-compatible mode constant (e.g. `HEDGEHOG_MODE_64`).
- `cpu_type`: QEMU CPU type string. Required when no built-in default exists
  for the given `arch`/`mode` combination.
- `machine_type`: QEMU machine type string. Omit for board-backed mode. Pass a
  machine name such as `"virt"` for machine-backed mode. This is fixed for
  the life of the instance.
- `chardevs`: optional mapping of chardev IDs to QEMU chardev URIs such as
  `"pty"`, `"stdio"`, or `"socket,..."`. Applied during construction before
  the board is realized.
- `property_bindings`: optional mapping from QOM object paths to
  string-valued property assignments. Applied during construction before the
  board is realized. Use this to bind pre-existing machine devices to named
  chardevs or other backends.
- `serial_backends`: optional mapping of legacy serial indices to chardev IDs.
  Applies only to machine-backed mode and must be configured before the board
  is realized. Prefer `property_bindings` when the target device exposes a
  `chardev` property.
- `cpu_properties`: optional mapping of CPU property names to values. These
  are applied before board realization to the machine-created CPU.
- `library_path`: optional explicit shared library path. If omitted, the
  library is discovered via `$QEMU_HEDGEHOG_BACKEND_LIBRARY`, the bundled
  `_native/` directory, or the system linker.
- `native_selection`: optional validated library selection for strict loading.
  Pass it without `library_path` or `backend`.
- `coverage`: enable coverage tracking. Accepts `False` (default, disabled),
  `True` (block-level), a mode string such as `"block"`, or an iterable of
  mode strings. See [Coverage tracking](#coverage-tracking) for details.

The `backend` parameter is reserved for unit-test injection of a custom
`BackendProtocol` implementation and is not intended for production use.

### Strict native library selection

Use `NativeLibrarySelection` to load one explicit filesystem path and obtain
the loaded identity before constructing an engine. Relative paths are resolved
against the current working directory at selection time. Selection requires
Linux ELF loader and mapping metadata. It raises `HedgehogError` on open, load,
or identity failure without trying environment, bundled, or linker candidates.

```python
from qemu.hedgehog import (
    HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM, Hedgehog, NativeLibrarySelection,
)

selection = NativeLibrarySelection("build/libqemu-hedgehog-backend.so")
receipt = selection.identity()
emu = Hedgehog(HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM, native_selection=selection)
```

The selection retains the loaded handle. Each call to `identity()` returns a
copy containing the file name, byte size, and SHA-256. Engine creation checks
the selected file stamp and handle mapping again before configuring the engine
and uses that handle directly. `NativeBackend.create` also accepts
`native_selection`. Clock and CPU configuration are supplied during engine
creation. The one-native-engine-per-process rule still applies.

## AArch32-only Cortex-A32

An ARM TCG-enabled native build provides `cpu_type="cortex-a32"` (r0p1).
Select it explicitly; the default ARM CPU is unchanged:

```python
from qemu.hedgehog import Hedgehog, HEDGEHOG_ARCH_ARM, HEDGEHOG_MODE_ARM

emu = Hedgehog(HEDGEHOG_ARCH_ARM, HEDGEHOG_MODE_ARM,
               cpu_type="cortex-a32", machine_type="none")
```

This is an Armv8-A processor that executes A32 and T32 at every implemented
exception level. It does not expose AArch64 execution. QEMU's ARM translator
executes the instruction families, including acquire/release and exclusive
loads/stores, SIMD/FP and CRC/crypto; Hedgehog adds no instruction allowlist or
per-opcode fallback. A PC with bit zero set selects Thumb using the existing
`qemu_set_pc` API. Native CPU identity is available through
`qemu_arm_cpu_identity`, and guest MRC/VMRS instructions read the model's IDs.

The model uses the public
[Cortex-A32 r0p1 TRM](https://documentation-service.arm.com/static/5e7dc46c0f58e41431c8f07d)
and [SIMD/FP TRM](https://documentation-service.arm.com/static/5e7dca11cbfe76649ba525c5).
It selects one legal cache configuration: 32 KiB four-way data L1, 32 KiB
two-way instruction L1, and 256 KiB eight-way unified L2, with 64-byte lines.
FP/NEON and crypto are present by default. `vfp=off,neon=off` removes FP/SIMD;
there is no independently selectable D16 register-bank option. The optional
integrated GIC system-register interface and ETM are absent and their ID fields
report that choice. IRQ pins remain usable with an external interrupt model.

The model covers functional CPU behavior. Cache timing, power retention and
physical debug are outside its scope. QEMU handles memory translation,
exceptions and exclusive reservations. The embedding application supplies
devices, memory mappings and notifications for external RAM writes.

The model's r0p1 FPSID is 0x41034011. Guest VMRS, GDB and
`qemu_aarch32_fp_access_state` expose the Armv8 FPEXC reserved-one bits [10:8]
consistently; only EN is writable/stored. The generic timer defaults to QEMU's
current 1 GHz frequency; callers can select the existing cntfrq CPU property.

Existing AArch32 register, security, vector and FP access APIs apply.
Use [AArch32 CPU checkpoints](#complete-native-aarch32-cpu-checkpoints) to
save and restore banked and system registers. The separate
`qemu_restore_arm_execution_state` API supports AArch64 only.

Native regression coverage is in `python/tests/test_hedgehog_native_cortex_a32.py`.
Build an ARM-enabled Hedgehog backend, select its exact path through
`QEMU_HEDGEHOG_BACKEND_LIBRARY`, and run that file with `PYTHONPATH=python`.
Each native case uses a fresh process and synthetic architectural instructions.
These tests establish the exercised behavior, not exhaustive ISA conformance.

## Memory API

Board-backed mode provides manual memory mapping:

```python
emu.mem_map(0x1000, 0x1000)
emu.mem_write(0x1000, b"\x90\x90\xf4")
data = emu.mem_read(0x1000, 3)
emu.mem_unmap(0x1000, 0x1000)

# Unicorn-style region query: (begin, end_inclusive, perms)
regions = emu.mem_regions()
```

An optional `perms` argument accepts a bitwise combination of `HEDGEHOG_PROT_*`
constants. It defaults to `HEDGEHOG_PROT_ALL`:

```python
from qemu.hedgehog import HEDGEHOG_PROT_READ, HEDGEHOG_PROT_EXEC

emu.mem_map(0x1000, 0x1000, HEDGEHOG_PROT_READ | HEDGEHOG_PROT_EXEC)
```

Standalone mode can also map caller-owned host memory directly as guest RAM:

```python
import ctypes

backing = (ctypes.c_ubyte * 0x1000)()
emu.mem_map_ptr(
    0x2000,
    len(backing),
    HEDGEHOG_PROT_ALL,
    ctypes.addressof(backing),
)
```

Guest and host accesses then share the same bytes. The caller must retain the
complete backing allocation until the mapping is removed or the Hedgehog
instance is closed. Host-backed RAM is rejected in machine-backed mode, just
like ordinary `mem_map()` RAM.

MMIO callbacks are available in board-backed mode:

```python
def mmio_read(offset: int, size: int) -> int:
    return 0

def mmio_write(offset: int, value: int, size: int) -> None:
    print(hex(offset), hex(value), size)

emu.mem_map_mmio(0x40000000, 0x1000, mmio_read, mmio_write)
```

In machine-backed mode the selected board's real device tree is used instead.
`mem_map()` is not available there, but `mem_map_mmio()` can overlay a
callback-backed MMIO region onto the board system memory map.

## Register API

The wrapper exposes raw and integer register helpers:

```python
value = emu.reg_read(0)                  # returns int (little-endian)
raw   = emu.reg_read_bytes(0, size=8)    # returns bytes
emu.reg_write(0, 0x1234)                 # write int
emu.reg_write(1, b"\x01\x00\x00\x00")   # write bytes
```

Register numbering follows the target's existing QEMU backend encoding.

Integer writes are padded to known target register widths for Arm and AArch64
core registers. For AArch64 gdbstub numbering, `x0..x30`, `sp`, and `pc` are
8-byte writes, while `pstate` is a 4-byte write.

## AArch64 reset state, system registers, and diagnostics

Standalone AArch64 sessions can select their architectural entry state before
guest execution:

```python
emu = Hedgehog(HEDGEHOG_ARCH_ARM64, HEDGEHOG_MODE_ARM, cpu_type="max")

emu.qemu_set_aarch64_reset_state(current_el=3, secure=True)
```

The helper is available only for standalone AArch64 backends. CPU-model and
machine properties should be configured through QEMU's normal CPU selection
and `property_bindings`, rather than by adding machine-specific register
profiles to the Hedgehog API.

Before the first run, callers may add a target-neutral stored AArch64 system
register by its architectural encoding. This example uses a deliberately
synthetic implementation-defined encoding rather than a machine profile:

```python
emu.qemu_add_aarch64_cp_reg(
    3, 7, 15, 15, 7,
    min_el=1,
    readable=True,
    writable=True,
    reset_value=0,
)
```

An existing QEMU system register can instead receive explicit live and reset
values without replacing its architectural access checks:

```python
emu.qemu_set_aarch64_cp_reg_value(
    3, 0, 0, 0, 5,
    reset_value=0,
    value=0,
)
```

Both operations are available only for standalone AArch64 sessions and must
complete before execution begins. Adding a duplicate encoding is rejected;
the value helper requires an encoding already supplied by QEMU. A reset
restores every configured reset value. Unknown encodings retain QEMU's normal
undefined-instruction behavior. Keep board- and product-specific register
profiles in the embedding application rather than in this generic API.

`qemu_arm_diagnostics()` returns read-only ARM CPU state useful for firmware
frontier debugging. The dictionary includes `pc`, `pstate`, `ttbr0_el1`,
`ttbr1_el1`, `tcr_el1`, `sctlr_el1`, `tpidr_el1`, `vbar_el1`,
`ttbr0_el2`, `tcr_el2`, `sctlr_el2`, `vttbr_el2`, `vtcr_el2`, `vbar_el2`, `current_el`,
`scr_el3`, `hcr_el2`, `hcr_el2_eff`, `elr_el1..3`, `spsr_el1..3`,
`esr_el1..3`, `far_el1..3`, `exception_syndrome`, `exception_vaddress`,
`exception_target_el`, `exception_index`, and CPU run/stop flags. It also
includes a read-only generic-timer record: `generic_timer_counter`, plus seven
index-aligned `generic_timer_cval`, `generic_timer_ctl`,
`generic_timer_enabled`, `generic_timer_imask`, and
`generic_timer_istatus` arrays. The index order is QEMU's architectural order:
physical EL1, virtual EL1, EL2 physical, EL3 physical, EL2 virtual, secure-EL2
physical, secure-EL2 virtual. Reading the record does not service a timer,
modify a deadline, drive an output, or inject an interrupt.

The extended fields use the size-checked C entry point
`hedgehog_backend_arm_diagnostics_v2`; the original C diagnostics layout and
entry point remain unchanged. When loading an older backend, the Python helper
omits unavailable extended fields.

### Invalid-memory diagnostic capture

Before execution, an embedding application can enable one bounded,
host-observational record for the next failed memory transaction:

```python
emu.qemu_set_invalid_memory_diagnostic_capture()
# Run normally, then inspect after an invalid-memory terminal result.
diagnostic = emu.qemu_last_invalid_memory_diagnostic()
```

When available, `diagnostic` is an `InvalidMemoryDiagnostic` with the fault
virtual address, translated physical address, MMU index, access size/type,
`MemTxResult`, and the resolved `MemoryRegion` base/name. A failed page-table
walk has no completed TLB or region result, so its translated-address and
region fields are `None` and the respective validity flags are false. A
MemoryRegion without a QOM name likewise returns `region_name=None`.

The record is cleared at reset and at the start of each native run. Capture
does not install a guest hook, add a memory mapping, alter the memory
transaction, or change normal behavior while disabled.

## Execution API

The Hedgehog-compatible entry points are:

```python
emu.emu_start(begin=entry, until=0, count=1000)
emu.emu_stop()
```

`emu_start` sets the PC to `begin`, then runs:

- For `count > 0`: runs at most `count` instructions and returns.
- For `until != 0`: installs a stop-on-PC hook and runs until the PC matches
  `until`, or the budget is exhausted.
- When exec hooks or coverage are active and `count == 0`: runs in chunks of
  `0x1000` instructions until a stop condition is met.
- Otherwise: runs with no instruction budget.

`emu_start` raises a `HedgehogError` for CPU exceptions and invalid-memory
faults. It does not expose backend-specific stop reasons such as
`QEMU_HEDGEHOG_RUN_HALTED`.

Standalone device models can drive the CPU's level-triggered hard interrupt
input with `qemu_set_hard_interrupt(asserted)`.  Asserting the input wakes an
architectural `WFI`/`WFE` halt and leaves delivery, masking, exception routing,
and vector entry to the target CPU model.  The caller must deassert the input
when its interrupt controller no longer has a deliverable interrupt; this API
models the CPU input line and does not acknowledge or synthesize an interrupt.
Board-backed machines must drive their board interrupt controller instead;
calling this standalone input API for such a machine is rejected.

The standalone run loop also consumes QEMU's internal `EXCP_YIELD` scheduler
exit and resumes the same CPU.  A guest `YIELD` hint is therefore an ordinary
executed instruction, as it is in QEMU's system CPU loop; it is not reported as
a guest exception merely because the embedding backend has no second vCPU to
schedule.

QEMU-specific helpers are also exposed:

```python
emu.qemu_set_pc(entry)
pc = emu.qemu_get_pc()
run_result, cpu_exit = emu.qemu_run(max_instructions=1000)
```

`qemu_run` returns the raw backend status as a `(run_result, cpu_exit)` tuple.
The run result is one of:

| Constant | Meaning |
|---|---|
| `QEMU_HEDGEHOG_RUN_BUDGET_EXHAUSTED` | Instruction budget reached |
| `QEMU_HEDGEHOG_RUN_STOP_REQUESTED` | `emu_stop()` was called |
| `QEMU_HEDGEHOG_RUN_HALTED` | CPU entered architectural wait state |
| `QEMU_HEDGEHOG_RUN_EXCEPTION` | Unhandled CPU exception |
| `QEMU_HEDGEHOG_RUN_INVALID_MEMORY` | Guest accessed unmapped or protected memory |

In standalone mode, Hedgehog owns the selected CPU while `qemu_run` is active:
QEMU's normal vCPU scheduler remains parked, and the caller thread drains
queued safe CPU work between execution intervals. This is required for guest
operations such as broadcast TLB maintenance, which queue CPU work even when
only one standalone CPU is present.

With a configured deterministic clock, finite execution does not charge a
debug exit that retired no instruction, such as IRQ entry or an aborted
single-step. The instruction counter remains the progress authority; hooks
observe instruction attempts and can repeat when native execution retries.
See QEMU's [instruction-counting model](https://www.qemu.org/docs/master/devel/tcg-icount.html).

Standalone execution also owns QEMU's shared virtual clock. The clock starts
when a direct run begins and freezes when the last active standalone run ends,
including a halt, instruction budget, exception, or asynchronous stop. Creating
a standalone backend does not start guest time. Host delays between runs and
read-only inspection therefore do not advance architectural counter registers
when no other standalone run is active. Board-backed sessions retain their
existing VM-clock lifecycle. Python permits only one native backend creation
per process; the C lifecycle accounts for shared clock ownership across direct
runs rather than stopping another active run's clock.

This is pause semantics, not deterministic virtual-time scheduling. During an
active run the clock remains host-paced, including time inside callbacks.
Fixed-rate instruction-counted time, deterministic idle advancement, and clock
state capture/restore require separate APIs and are not provided by this change.
External host wall-clock timeouts remain independent of guest time.

Standalone direct execution services QEMU timer queues during active runs and
architectural waits, as described under "Standalone timer dispatch and idle
execution" below. Timer expiration updates architectural status; CPU output
connections and the embedding interrupt-controller model determine IRQ delivery.

Use `qemu_run` directly when you need to inspect or react to
`QEMU_HEDGEHOG_RUN_HALTED`. For example, Arm64 firmware that idles with `WFI`
while waiting for a device interrupt:

```python
from qemu.hedgehog.constants import (
    QEMU_HEDGEHOG_RUN_BUDGET_EXHAUSTED,
    QEMU_HEDGEHOG_RUN_HALTED,
)

emu.qemu_set_pc(entry)

while True:
    run_result, cpu_exit = emu.qemu_run(100_000)

    if run_result == QEMU_HEDGEHOG_RUN_HALTED:
        pc = emu.qemu_get_pc()
        print(f"guest halted/waiting at pc=0x{pc:x}")
        break

    if run_result != QEMU_HEDGEHOG_RUN_BUDGET_EXHAUSTED:
        raise RuntimeError(f"unexpected run result={run_result}, cpu_exit={cpu_exit}")
```

## Host-connected backends

QEMU-specific methods expose the chardev and QOM property binding APIs for
machine-backed sessions. All bindings are applied before the board is realized,
either through the constructor arguments or through explicit calls before the
first `emu_start`.

Constructor-time binding is the reliable path for devices that wire their
properties during board creation:

```python
emu = Hedgehog(
    HEDGEHOG_ARCH_ARM64,
    HEDGEHOG_MODE_ARM,
    cpu_type="cortex-a53",
    machine_type="virt",
    chardevs={"console": "pty"},
    property_bindings={
        "/machine/soc/peripherals/uart0": {"chardev": "console"},
    },
)
pty_path = emu.qemu_chardev_get_endpoint("console")
print(pty_path)
```

Equivalent explicit calls:

```python
emu.qemu_chardev_add("console", "pty")
emu.qemu_property_bind("/machine/soc/peripherals/uart0", "chardev", "console")
pty_path = emu.qemu_chardev_get_endpoint("console")
```

For convenience, `qemu_chardev_bind()` is a thin wrapper around
`qemu_property_bind()` when the target property expects a chardev ID.

The current implementation is intentionally narrow:

- chardev creation is supported;
- generic string-valued device property binding is supported;
- legacy serial slot binding is supported for existing board models;
- endpoint discovery is supported for backends such as PTY;
- event processing is explicit via `qemu_events_poll()`.

Legacy serial slot binding is available via `qemu_chardev_attach_serial()`:

```python
emu.qemu_chardev_attach_serial(0, "console")
```

Prefer `property_bindings` or `qemu_property_bind()` when the target device
exposes an explicit `chardev` property.

Event pumping matters for host-driven backends:

```python
emu.qemu_events_poll()              # non-blocking: process pending events
emu.qemu_events_poll(block=True)    # blocking: wait for host-side activity
```

Use the blocking form when you want to wait for host-side activity. Use the
non-blocking form when integrating into an external event loop.

The current host-backend implementation covers:

- chardev creation (`pty`, `stdio`, `socket,...`)
- generic string-valued QOM property binding
- legacy serial slot binding
- PTY/socket endpoint discovery
- explicit event processing

Other backend families (block, net, USB) are not exposed yet.

## Hooks

Supported hook families:

| Constant | Fires on |
|---|---|
| `HEDGEHOG_HOOK_BLOCK` | Start of each translated basic block |
| `HEDGEHOG_HOOK_CODE` | Each instruction |
| `HEDGEHOG_HOOK_INSN_INVALID` | An instruction rejected by the CPU model |
| `HEDGEHOG_HOOK_MEM_READ` | Python API `mem_read()` operations |
| `HEDGEHOG_HOOK_MEM_WRITE` | Python API `mem_write()` operations |
| `HEDGEHOG_HOOK_MEM_INVALID` | Any unmapped or protected memory access |
| `HEDGEHOG_HOOK_MEM_READ_UNMAPPED` | Unmapped read |
| `HEDGEHOG_HOOK_MEM_WRITE_UNMAPPED` | Unmapped write |
| `HEDGEHOG_HOOK_MEM_FETCH_UNMAPPED` | Unmapped fetch (instruction) |

Example:

```python
from qemu.hedgehog import HEDGEHOG_HOOK_CODE

def on_code(emu, address, size, user_data):
    print(hex(address))
    return False

handle = emu.hook_add(HEDGEHOG_HOOK_CODE, on_code)
emu.hook_del(handle)
```

Unicorn-style convenience helpers are also available:

```python
code_handle = emu.hook_code(0x1000, 0x1fff, on_code)
block_handle = emu.hook_block(0x1000, 0x1fff, on_code)
emu.hook_del(code_handle)
emu.hook_del(block_handle)
```

Unsupported instructions can be handled in Python and execution can continue:

```python
def emulate_instruction(emu, instruction, user_data):
    if instruction.data != bytes.fromhex("00000000"):
        return False  # deliver the original exception to the guest

    emu.reg_write(0, 0)
    return True       # handled; resume at pc + instruction.size

handle = emu.hook_invalid_instruction(emulate_instruction)
```

The `InvalidInstruction` object contains `pc`, `data`, `size`, `syndrome`, and
`exception_index`. Returning `None` or `False` preserves normal QEMU exception
delivery. Returning `True` advances by the instruction size. Returning a
non-boolean integer uses that value as the next PC, which is useful when the
emulation replaces a control-flow instruction. Callback exceptions stop the
run and are re-raised as a `HedgehogError` with the original exception chained.

The callback runs only after the selected CPU model has raised an undefined-
instruction exception; it adds no Python callback to successfully decoded
instructions. This makes it suitable for rare compatibility gaps while CPU
features with general value still belong in QEMU's target implementation.

Explicit helpers are available for region-scoped memory hooks:

```python
def on_mem(emu, access, addr, size, value, user_data):
  print(access, hex(addr), size, hex(value))

read_handle = emu.hook_mem_read(0x1000, 0x1fff, on_mem)
write_handle = emu.hook_mem_write(0x1000, 0x1fff, on_mem)

emu.hook_del(read_handle)
emu.hook_del(write_handle)
```

Optional `begin` and `end` arguments restrict the hook to a guest address
range. Both default to the entire address space.

Code/block ranges are merged per hook family and filtered natively when the
library exports `hedgehog_backend_set_exec_hook_ranges`. Nonmatching PCs then
avoid Python callbacks; older libraries retain Python filtering. Coverage
keeps its required global observations, and overlapping callbacks still run
in registration order. Range or hook changes take effect at the next dispatch;
the current callback list remains a snapshot.

The C setter accepts sorted, disjoint inclusive `HedgehogExecHookRange` pairs;
zero pairs clear the filter. Configure it while stopped or from the active
run's callback thread. Invalid ranges leave the previous filter unchanged.

Hook return behavior:

- Code and block hooks: return `True` to request a stop.
- Mem read/write hooks: return value is ignored.
- Invalid-memory hooks: return `True` to continue execution after the invalid
  access, or `False` to let the backend stop with an invalid-memory result.
- Invalid-instruction hooks: return `True` to advance, an integer to choose the
  next PC, or `False`/`None` to preserve normal exception delivery.

For a small, fixed set of setup-time instruction observations, use
`qemu_connect_instruction_markers(addresses, callback)`. It reaches each
listed PC exactly without installing `HEDGEHOG_HOOK_CODE` globally or changing
guest memory/control flow. The callback runs outside QEMU's BQL and returns
`True` only to stop the run. Markers must be configured before execution.
`qemu_set_instruction_marker_aarch64_gpr_filter(address, gpr_index, mask,
expected)` can restrict any installed AArch64 marker independently; setting a
filter again for the same marker replaces that marker's filter only.
Nonmatching filters stay in native execution and do not enter Python. With no
markers installed, the native execution path retains its ordinary breakpoint
checks; these observers do not enable a global instruction callback.

A true marker result stops before the instruction. Resuming presents that
marker again, allowing the consumer to acknowledge its captured stop with a
false result. After false, native continuation suppresses repeated callbacks
for that unattempted instruction across pre-block stops and translated-block
exits that report no execution. It isolates the continuation to one unchained
instruction without masking guest interrupts. A genuine later visit is
reported again even when the PC and every register have identical values.
Ordinary false callbacks use the same continuation rule without a preceding
captured stop. Finite stepping follows this rule as well.

This is an instruction-attempt contract, not a guarantee of successful
architectural retirement. A return from the isolated instruction or an
execution-helper exception ends the attempt; a guest exception can prevent
retirement. Internal helper retries can therefore begin a new attempt.
Pre-execution block vetoes and no-start translated-block exits retain the
continuation. Reset, exception delivery, explicit PC/register changes,
execution-state or clock restore, and marker replacement discard it, including
changes that retain the same numeric PC. A host stop never forces an
instruction to execute. External clock advancement alone retains continuation.

For one fixed virtual-memory write range, use
`qemu_connect_write_watchpoint(address, length, callback)`. It uses QEMU's
native virtual watchpoint path: it does not replace or remap RAM, and the
callback runs outside QEMU's BQL at the post-access debug boundary. The
callback receives that boundary's architectural PC and returns `True` only to
stop the run. Configure it before execution. Call
`qemu_last_write_watchpoint_address()` from the callback or after the run to
retrieve the exact virtual address that caused the most recent watchpoint hit.

Standalone RAM write logging is disabled by default. Enable it before execution
with `qemu_set_dirty_ram_tracking(True)` when native write capture is needed.
Tracked RAM mappings must have 4 KiB-aligned bases and sizes. After `qemu_run()`
returns, `qemu_collect_dirty_ram_pages(clear=True, nonzero_only=False)` returns
the 4 KiB-aligned physical pages changed since the last clearing collection.
It includes native stores and host API writes; it installs no Python memory
callback. `clear=False` observes the current epoch without clearing it.
`nonzero_only=True` omits pages whose entire current contents are zero while
still clearing their dirty entries when `clear=True`; this option is useful
only when the caller's restore policy recreates omitted pages as zero.

`qemu_restore_arm_execution_state(state)` restores the AArch64 translation,
exception return, and thread/vector fields named by `HedgehogArmExecutionState`
from a prior diagnostics capture. The caller must use the same CPU
configuration and restore general registers, PC, PSTATE, RAM, timers, and
device state separately. This is a partial CPU context primitive. Dirty-page
collection and execution-state restore require a standalone CPU outside any
active `qemu_run()`, including its observation callbacks; board-backed and
running CPUs are rejected.

For this phase, mem read/write hooks are emitted for explicit Python API memory
operations (`mem_read` / `mem_write`). Full guest-memory-access tracing across
all CPU accesses is not part of this slice.

## Coverage tracking

Coverage collection is enabled at construction time and is active for the
lifetime of the instance. It cannot be enabled or disabled after construction.

```python
emu = Hedgehog(HEDGEHOG_ARCH_X86, HEDGEHOG_MODE_64, coverage='block')
```

Available modes:

| Mode | Tracks | Output keys in `get_coverage()` |
|---|---|---|
| `'block'` | Unique basic blocks | `blocks`, `unique_blocks` |
| `'insn'` | Unique instructions | `insn`, `unique_insn` |
| `'digest'` | BLAKE2b hash of covered blocks | `coverage_digest` |
| `'edge_digest'` | BLAKE2b hash of block transitions | `edge_digest`, `unique_edges` |

Pass `coverage=True` to enable block-level tracking. Pass a string or an
iterable of strings to enable multiple modes simultaneously.

```python
emu = Hedgehog(
    HEDGEHOG_ARCH_X86, HEDGEHOG_MODE_64,
    coverage=('block', 'edge_digest'),
)

emu.mem_map(0x1000, 0x1000)
emu.mem_write(0x1000, code)
emu.emu_start(0x1000, until=0, count=10000)

cov = emu.get_coverage()
print(f"unique blocks : {cov['unique_blocks']}")
print(f"edge digest   : {cov['edge_digest']}")
```

Coverage accumulates across multiple `emu_start` calls. Reset between runs:

```python
emu.clear_coverage()     # or emu.reset_coverage() (alias)
```

Standalone digest methods are also available:

```python
digest = emu.get_coverage_digest()  # BLAKE2b of block PCs
edges  = emu.get_edge_digest()      # BLAKE2b of (src, dst) edge pairs
```

See `coverage.md` for full mode details and fuzzing integration guidance.

## Machine-backed device behavior

In machine-backed mode, reads and writes to real device models do not use the
Python MMIO callback API. They go through the board's actual QEMU device model.

That means:

- valid device accesses normally continue execution automatically;
- invalid or faulting accesses can still surface as invalid-memory or exception
  results;
- if firmware polls a device status bit waiting for external input, execution
  can appear to "run indefinitely" even though the backend is still alive and
  simply revisiting the same poll loop.

A blocking UART receive routine, for example, loops until input becomes
available. If no input source is attached or injected, the guest will stay in
that loop until the instruction budget expires.

Another common embedded firmware pattern:

1. Program a device and enable its interrupt.
2. Execute `WFI`/`WFE` in an idle loop.
3. Resume only when the device signals completion.

In that case `qemu_run()` repeatedly returns `QEMU_HEDGEHOG_RUN_HALTED` until
your host-side code injects the expected event:

```python
from qemu.hedgehog.constants import QEMU_HEDGEHOG_RUN_HALTED

while True:
    run_result, _cpu_exit = emu.qemu_run(50_000)

    if run_result == QEMU_HEDGEHOG_RUN_HALTED:
        if device_model.has_pending_rx_data():
            device_model.inject_rx_byte(0x41)
            continue
        # No external event to deliver yet — pump I/O and loop.
        emu.qemu_events_poll(block=True)
        continue

    # Handle other run results as needed.
```

## Lifecycle

Create one native `Hedgehog` instance per process. Release it when done:

```python
emu.close()
```

Context-manager usage is also supported and calls `close()` automatically:

```python
with Hedgehog(HEDGEHOG_ARCH_X86, HEDGEHOG_MODE_64) as emu:
    emu.mem_map(0x1000, 0x1000)
    emu.emu_start(0x1000, until=0, count=100)
```

`close()` first unmaps every RAM, host-backed RAM, and MMIO region, waiting for
QEMU's readers to stop referencing them, and only then detaches Python
callbacks. It does not tear down QEMU's process-global TCG runtime. Keep every
buffer passed to `mem_map_ptr()` alive until `mem_unmap()` or `close()` returns.
If you need multiple independent native emulator sessions, run each one in a
separate subprocess.

## Current limitations

- Only a subset of Hedgehog hooks is implemented (`BLOCK`, `CODE`,
  `INSN_INVALID`, `MEM_READ`, `MEM_WRITE`, `MEM_INVALID` family).
- Native backends can only be initialized once per process.
- Host-connected device support covers chardev-backed connections and
  string-valued property binding. Block, net, and USB backend families are
  not exposed yet.

### `HedgehogError(... only be initialized once per process ...)`

The native backend is a process-local singleton because embedded QEMU TCG
teardown is not currently safe for repeated create/close cycles. Use a fresh
subprocess for each native emulator session.

## Troubleshooting

### `failed to create backend for cpu type ...`

This now includes backend-side detail when available, for example unknown or
abstract CPU model errors returned by QEMU.

Common cause: loading the wrong backend library for the requested CPU
architecture. For ARM and AArch64 CPU models (for example `cortex-a9`), use
the `libqemu-hedgehog-backend-aarch64.so` variant.

If needed, pin the library explicitly:

```bash
QEMU_HEDGEHOG_BACKEND_LIBRARY=/path/to/libqemu-hedgehog-backend-aarch64.so
```

### `HedgehogError(HEDGEHOG_ERR_*_UNMAPPED)`

The guest touched unmapped memory and no invalid-memory hook chose to continue.
In board-backed mode, ensure all guest memory ranges have been mapped with
`mem_map()` before starting execution.

### `property_bindings require a board-backed machine_type`

`property_bindings` and `serial_backends` are only valid when a non-`None`
`machine_type` is provided to the constructor.

### Execution appears to stop without progress

Use `qemu_run()` and `qemu_get_pc()` to inspect the raw backend status:

```python
emu.qemu_reset_stop()
run_result, cpu_exit = emu.qemu_run(2000)
print(run_result, cpu_exit, hex(emu.qemu_get_pc()))
```

For a new asynchronously stopped run, call `qemu_reset_stop()` before arming
the timer or worker that may call `emu_stop()`. `qemu_run()` never clears a
pending stop on entry, so a timeout that fires immediately is still observed.

If the result is `QEMU_HEDGEHOG_RUN_BUDGET_EXHAUSTED` and the PC stays in the
same small range, the guest is still running but polling a device. That is not
the same as a backend stop caused by MMIO.

If the result is `QEMU_HEDGEHOG_RUN_HALTED`, the CPU entered an architectural
wait state (`WFI`/`WFE`). Use the `qemu_run` loop pattern above to drive
execution while delivering host-side events.

### Standalone timer dispatch and idle execution

Standalone direct runs own one process-wide event dispatcher while at least
one run is active. It uses QEMU's main loop and timer queues, with the normal
BQL/replay locking, so virtual timer deadlines run during native execution and
idle. The final run stops and joins the dispatcher before freezing virtual
time. Board-backed execution keeps its existing event-loop ownership.
Explicit event polling does not compete with an active standalone dispatcher.

`qemu_virtual_clock_ns()` observes the native virtual clock without running
instructions or changing counter registers. Host pauses leave this clock
frozen. Active execution remains host-paced; this is not an instruction-count
clock or a deterministic snapshot-clock implementation.

Unbounded standalone execution waits at WFI for native interrupt work or an
external stop instead of returning merely because the CPU is idle. Finite
single-step execution retains its HALTED result. The external stop wakes idle
and dispatcher waits. Timer status expiration alone does not demonstrate IRQ
delivery: standalone CPU output lines must also be connected to the embedding
interrupt-controller model.

### System-call observer

Standalone AArch64 callers may register one read-only observer before the
first execution:

```python
emu.qemu_connect_system_call_observer(on_system_call)
```

The callback receives an immutable `SystemCallEvent` on the direct-run caller
thread, outside QEMU's BQL. A `request` record identifies the decoded `svc`,
`hvc`, or `smc` instruction and includes its PC, source EL, immediate, return
PC, and `x0..x7`. A `complete` record preserves that request metadata and
carries its actual target EL, return EL, and `x0..x7` after an ERET from that
target. Calls handled by the host, blocked by routing, or not returned through
the matching target ERET retain a request row only; the observer never
synthesizes a response. Native pending and delivery queues are bounded to
4,096 records. If the observer falls behind, their oldest records can be
dropped, so consumers must treat sequence gaps as lost data. The observer is
diagnostic only: it does not handle system calls, alter exception routing, or
modify guest state.

`qemu_connect_cpu_output(index, callback)` connects an anonymous native CPU
GPIO output during setup. The target CPU defines the output index; for ARM,
these are the native generic-timer outputs. Native callbacks capture ordered
assert/deassert events and wake the direct runner. Host callbacks execute only
on that runner, outside BQL, so they can safely update an embedding interrupt
controller without a dispatcher-thread BQL/Python-GIL inversion. The embedding
controller remains responsible for level retention, masks, acknowledgment, and
interrupt routing. Connecting new outputs after execution is rejected.

### CPU-wait observer and external reset

Standalone ARM callers may register one CPU-wait observer before the first
execution:

```python
emu.qemu_connect_cpu_wait_observer(on_cpu_wait)
```

The callback receives an immutable `CpuWaitEvent` on the direct-run caller
thread, outside QEMU's BQL, only after an architectural `WFI` was accepted
rather than trapped or bypassed by already-pending CPU work. The event contains
its kind and current exception level and is observational only. An embedding
power controller that has independently established a complete power-collapse
and wake contract may call `qemu_request_cpu_reset()` from a later observer;
the queued reset resumes from the configured reset vector. It never assigns a
guest PC, register, or memory value on behalf of the callback.

This is intended for an embedding power controller that has independently
established a full power-collapse and wake contract. It is not an interrupt
injector, a generic PSCI implementation, or a way to turn arbitrary waits into
resets. Native delivery is bounded to 4,096 queued records; a queue overflow
drops oldest unread observations and callers must not infer a missing wait.
Connecting or replacing the observer after execution begins is rejected.

### Post-reset observer

Standalone ARM callers may register one notification before the first
execution:

```python
emu.qemu_connect_cpu_reset_observer(on_cpu_reset)
```

The zero-argument callback runs on the direct-run caller outside QEMU's BQL,
but only after a prior `qemu_request_cpu_reset()` has crossed its direct-run
boundary, completed QEMU's normal CPU reset, and applied the configured reset
profile. It is a notification, not a reset implementation: it does not expose
or change guest PC, registers, memory, reset cause, timers, or interrupts.
It lets an embedding replay an already-retained host input signal that QEMU's
CPU reset cleared. Connecting or replacing it after execution begins is
rejected.

### Standalone device deadlines

`qemu_connect_virtual_timer(callback)` registers one callback before execution.
`qemu_arm_virtual_timer(deadline_ns)` arms an absolute native virtual-clock
deadline; `None` cancels both queued and scheduled delivery. The embedding
application can multiplex device deadlines onto this one-shot timer. Native
expiry requests a CPU exit or wakes its halted wait; only the direct-run caller
invokes the callback, outside BQL. The callback can service device state and
rearm its next deadline. Expiry alone does not assert a CPU interrupt.
Host pauses freeze this clock; external execution stops remain wall-clock
controlled. Closing disconnects the callback and frees its native timer.
Board-backed sessions do not expose this standalone timer facility.

### Deterministic shared functional clock

Standalone callers may opt into fixed-shift QEMU instruction accounting before
the CPU is created:

```python
emu = Hedgehog(HEDGEHOG_ARCH_ARM64, 0, cpu_type='max',
               deterministic_clock={'domain_id': 17, 'epoch': 1, 'shift': 2})
```

`domain_id` and `epoch` are nonzero unsigned 64-bit caller identities. `shift`
is 0 through 10: one QEMU-accounted instruction contributes `2**shift`
nanoseconds of functional time. This is a deterministic model, not a claim of
hardware cycle accuracy or a precise architectural retired-instruction count.
The mode is QEMU precise icount, with `sleep=off,align=off`. Configuration is
process global and must precede QEMU initialization. One standalone CPU group owns
the domain; board-backed or additional owners are rejected. Ordinary sessions
without this option retain their previous clock behavior.

`qemu_run(0)` retains normal native execution and interrupt handling. The
existing finite instruction-budget API remains a separate single-step debug
facility that suppresses IRQ delivery. Under deterministic mode an accepted
`WFI` returns `QEMU_HEDGEHOG_RUN_HALTED`: an embedding scheduler must check all
its external execution engines before deciding that the whole system waits.
There is no background deterministic-clock dispatcher or automatic idle warp.
Host sleeps and event polling do not advance guest time.

`qemu_deterministic_clock_state()` observes the versioned clock packet. The
packet contains `version`, `size`, `domain_id`, `epoch`, `shift`, `mode` (1 for
precise icount), `instruction_count` (native CPU only),
`external_instructions`, `idle_ns`, `bias_ns` and `clock_ns`. Its identities are:

```
bias_ns = external_instructions * (2**shift) + idle_ns
clock_ns = instruction_count * (2**shift) + bias_ns
```

Observation at a stopped boundary or an owner callback where QEMU permits I/O
accounts already executed native work, without executing another instruction
or adding a read-dependent stride. Unsupported callback or concurrent host
contexts are rejected safely. The older error-less C virtual-clock getter
returns -1 for an unsafe in-instruction read under deterministic mode.

`qemu_advance_external_clock(instructions)` accounts explicitly supplied
completed functional instructions on the same native clock while its owner is
stopped. It dispatches due native timers but does not run the native CPU. It
must be called exactly once by the external execution engine's retirement
owner, not again at slice completion. Each external instruction has the same
fixed functional duration; alternative per-engine rates are not implemented.

After **all** engines genuinely wait,
`qemu_advance_idle_clock(external_deadline_ns=-1)` advances to the earliest
queued native virtual timer or supplied absolute external deadline. It returns
false without changing time when neither exists. It never uses host elapsed
time. Native timer callbacks still deliver on the direct-run caller; a later
`qemu_run(0)` services their queued observations. The scheduler must distinguish
pending work and timer outputs from a fully idle cohort.

`qemu_validate_deterministic_clock(state)` performs pure stopped-state
validation. It rejects unknown/older schemas, domain, epoch, mode or shift
mismatches, missing/extra fields, negative values and overflowing or
inconsistent arithmetic. It accepts a compatible historical counter value;
the current clock need not already equal the saved clock.
`qemu_restore_deterministic_clock(state)` validates again and restores only the
clock, without dispatching timers or changing CPU registers. A complete
embedding checkpoint must preflight all components, restore this master clock
first, then restore architectural/device timers and the external execution
ledger. `qemu_restore_arm_generic_timers()` requires an exact master-clock
match in deterministic mode; it cannot replace or independently rewind the
clock domain. Package/native implementation and component identities belong
in the embedding checkpoint provenance as well as this clock packet.

### ARM wait-state snapshots

Restoring a PC and general registers does not restore whether a CPU can run.
A standalone AArch64 caller can capture the actual native wait state with
`qemu_arm_wait_state()`. This is a separate versioned packet; the existing
`qemu_restore_arm_execution_state()` translation-register ABI is unchanged.

The version-1 packet has an 80-byte native layout and these exact fields:

| Fields | Representation |
| --- | --- |
| `version`, `size` | Unsigned 32-bit; 1 and 80 |
| `halted`, `event_register` | Unsigned 32-bit booleans, 0 or 1 |
| `halt_reason` | Unsigned 32-bit: not halted 0, PSCI 1, WFI 2, WFE 3 |
| `power_state` | Unsigned 32-bit: stable on 0 or off 1 |
| `interrupt_request`, `irq_line_state` | Unsigned 32-bit captured native latches |
| `virtual_clock_ns` | Nonnegative signed 64-bit clock phase reference |
| `wfxt_deadline_ns` | Signed 64-bit actual native expiry; -1 means not pending |
| `cntkctl_el1`, `cnthctl_el2`, `cntvoff_el2`, `cntpoff_el2` | Unsigned 64-bit timer/event controls and offsets |

The WFxT timer also implements event-stream deadlines.
An expired timed WFE can legitimately be captured as halted with reason 0 and
a pending EXITTB request. The packet preserves this wake-pending state, rather
than blindly clearing or asserting the halted flag. WFE's event register is
also retained and is consumed by actual guest WFE execution.

The supported request mask is 0x1b5e: ARM HARD, FIQ, VIRQ, VFIQ, NMI, VINMI,
VFNMI, VSERR and EXITTB. The supported input-line mask is 0x125a: HARD, FIQ,
VIRQ, VFIQ, NMI and VINMI. These are independent captured values; the embedding
HARD-request API does not itself update ARM's GPIO input-line mirror.
Host debug, halt, reset and unknown request bits are unsupported. Power off
requires a halted PSCI state. A powered-on runnable state requires reason 0;
a powered-on halted state requires WFI/WFE or a pending EXITTB timeout wake.

Capture and all wait-state operations require a stopped standalone AArch64
owner, no pending architectural exception, no queued CPU work/reset and stable
power state. Active execution, power-on-pending and unsupported combinations
are explicit errors. A pending deadline requires a native WFxT timer object.
Ordinary setup or memory mapping can briefly leave queued QEMU CPU work;
an embedding may wait for quiescent admission with a bounded host timeout.
Validation does not drain that queue, discard a reset, or execute guest work.

`qemu_validate_arm_wait_state(packet)` performs pure historical validation.
Its clock phase and controls need not already equal the live CPU. Validate
the complete embedding checkpoint, including its clock/CPU/device identities
and cross-component phase references, before making any restoration changes.

Restore in this order:

1. Restore the authoritative deterministic clock, if selected.
2. Restore guest RAM, general registers and translation/execution context.
3. Call `qemu_restore_arm_wait_configuration(packet)` to restore the four
   timer/event controls before generic-timer scheduling is recalculated.
4. Restore captured generic timers with `qemu_restore_arm_generic_timers()`.
5. Call `qemu_restore_arm_wait_state(packet)` last to restore captured power,
   halted/reason/event/interrupt latches and rearm or delete the WFxT timer.

Configuration restore requires the saved clock already restored in icount
mode. In ordinary host-paced mode, generic-timer restore sets the clock phase,
so configuration restore permits a historical phase until that step. Final
wait restoration always requires the exact saved clock and four controls;
all checks occur before it changes any guest state.

A complete embedding checkpoint must also preserve its peripherals,
interrupt routing and observation queues. Standalone firmware-driven PSCI
power transitions have not been exercised by the native replay tests.

### Loaded native library identity

`qemu_native_library_identity()` returns a defensive record with `name`, `size`
and `sha256` for the native library selected when this backend was created.
The name is a stable library basename, without an installation path. The
record is cached at loading time, so replacing a package directory later does
not misidentify an existing engine's mapped native code as the new library.
Mutating a returned record does not change the cached identity.

Explicit and packaged file paths are hashed before loading. Linux ELF loader
metadata verifies that the returned handle maps that file. A reused old mapping,
changed file or missing metadata rejects creation. Native library files must
remain immutable while loaded: replace them atomically.

A bare soname follows the dynamic loader's search rules; the identity method
raises if its file cannot be resolved. Select a resolved native path when
provenance is required.

The record identifies native code only. An embedding checkpoint must also
bind the matching Python SDK sources and its other implementation identities.

### Direct-run CPU work ownership

Standalone direct execution owns CPU work until the native run returns.
Admission waits for scheduler work already in progress before enabling guest
time; cancellation during that wait executes no guest instructions. Snapshots
and stopped clock mutations reject in-flight scheduler work even when its
queue is empty.

### Clearing an exclusive reservation

`qemu_clear_exclusive_reservation()` clears the local exclusive reservations
of a standalone ARM or AArch64 CPU group. Success returns `None`; rejection
raises without mutation.

Admission is checked under BQL, held through the clear. The CPU must be stopped,
or the caller must be the active direct-run owner at a safe synchronous callback:
either `CPU.running` is false, or `CPU.neg.can_do_io` is true. BQL acquisition
is nonblocking; a caller that already held BQL retains it on return.
Foreign running threads, unsupported architectures, board-backed backends and
already-admitted scheduler work are rejected without mutation. Active scheduler
work raises `HedgehogError` with errno 20 and message
`exclusive reservation clear has active CPU work`, even if its queue entry has
already been popped.

Success is a point-in-time invalidation under BQL, not a quiescence certificate.
Pending reset and queued work are neither consumed nor rejected merely because
they are pending. The embedding must serialize migration, saved-state restore,
plugins and custom callbacks that could restore a previous reservation.

Retry contention only at a stopped, serialized host boundary with a host
deadline. Never spin or wait inside a native callback. Wait-state and checkpoint
APIs retain their stronger quiescence checks.

A host DMA writer may call this API in its synchronous MMIO callback, then write
canonical RAM before returning to guest execution. The embedding must serialize
that entire sequence and notify any separately modeled reservation monitors.
`mem_write` itself does not automatically invalidate reservations. Outside a
callback the embedding must also exclude resume between clear and write.

Repeated clears are idempotent. Existing ARM
execution/wait packets do not capture exclusive reservations. An embedding that
normalizes reservations at host boundaries must clear on both ordinary admission
and admission after restore, and identify that policy in its checkpoint contract.
Clearing only on restore would change replay behavior. Exact reservation
preservation requires a separate snapshot contract.

### Standalone CPU groups

`cpu_configs` constructs several native CPUs in one standalone machine. Each
entry accepts `cpu_type` (defaulting to the constructor's type) and a
`properties` dictionary of pre-realization QOM properties. String, integer and
boolean values are accepted. The array contains 1 through 256 entries. Board
machine selection and `cpu_configs` are separate, mutually exclusive modes.
The configuration is passed before native machine/accelerator initialization,
so both counted and uncounted groups use the declared topology with serialized
TCG. The current architectural power and identity adapters are implemented for
ARM; an unsupported target reports that capability as unavailable.

```python
machine = Hedgehog(HEDGEHOG_ARCH_ARM64, 0, cpu_type="max",
    cpu_configs=[
        {"properties": {"mp-affinity": 0, "start-powered-off": False}},
        {"properties": {"mp-affinity": 1, "start-powered-off": True}},
    ], deterministic_clock={"domain_id": 1, "epoch": 1, "shift": 3})
boot, secondary = machine.cpus
for cpu in machine.cpus:
    cpu.qemu_set_aarch64_reset_state(current_el=3, secure=True)
```

The QEMU machine's SMP count is configured before realizing its CPUs. Explicit
per-CPU properties, including `core-count`, remain authoritative. CPU models,
affinity maps, reset vectors and peripheral release policy are caller inputs;
the backend has no target-specific power register or firmware recipe.

`machine.cpus` is a tuple of borrowed Hedgehog-compatible CPU views;
`machine.cpus[0] is machine`. Each view exposes `cpu_index`, `cpu_count`, and
the existing register, execution, reset, hook, IRQ, timer and observer methods.
RAM/MMIO mappings and physical dirty logging have one root owner. Guest stores
from every CPU update that common backing, while registers, translations,
interrupt state and observer queues remain per CPU. Native execution admits
one core at a time using serialized TCG.

Raw register access uses each selected CPU's complete registered GDB banks,
including coprocessor and vector registers. Register IDs and widths are model
specific. Reads require enough output space; byte writes require exactly the
native register width and reject short or oversized packets before mutation.
Integer writes query that CPU's native width, pad with zeros and reject overflow.
Use `reg_read_bytes`/`reg_write` with raw bytes for a vector or other wide
register when building a complete architectural checkpoint.

Use `cpu.qemu_run(...)` to resume the core's current PC. A powered-off core
returns native HALTED without executing; ordinary IRQs do not power it on.
`emu_start` also leaves an off core's PC untouched. A device model may post:

```python
secondary.qemu_request_cpu_power(True, reset=True)
```

This changes only a pending control queue. The next `qemu_run` on that CPU
commits the power/reset at a stopped boundary and follows the CPU's configured
hardware reset path. A reset observer
is delivered on that CPU's run caller outside BQL. Power-off uses
`qemu_request_cpu_power(False, reset=False)`. Reasserting power-on without a
reset on an already on CPU does not wake an architectural wait. The backend
does not implement PSCI or the device's power-state machine.

Per-view system-call and wait events include `cpu_index`; output callbacks
remain per-view `(output_index, asserted)`. A shared MMIO callback may query
`machine.qemu_current_cpu_index()` for its actual guest source, or `None`
outside guest execution. Cross-CPU IRQ input is safe from a modeled callback.
Posting a release never recursively executes the target CPU inside that
callback. A multi-CPU run returns at WFI/WFE so another runnable core can run.
An off CPU's queued host-visible timer/output events are still delivered by
its run caller, without powering it on or executing guest instructions.
The embedding still owns its scheduling policy and external wall deadline.
Positive `qemu_run` instruction budgets retain the existing exact debug-step
behavior, including `SSTEP_NOIRQ`; they are not ordinary interrupt-enabled
scheduling quanta. For interrupt-enabled execution, use `qemu_run(0)` and
an embedding-owned stop/yield boundary. A block hook may request a turn stop;
`qemu_reset_stop()` on that CPU permits its later continuation.

`qemu_cpu_power_state()` exposes a version1, 56-byte native packet with power,
pending power/reset controls, halt/runnable state and pending observer events.
The per-CPU `instruction_count` is valid only when `instruction_count_valid`
is set, currently with the instruction-count clock. All views observe the
same global clock; it counts aggregate native retirements and enrolled external
work once, rather than providing an independent clock per core.

`qemu_arm_cpu_identity()` returns a separate read-only version1, 48-byte packet
containing actual native `affinity` (the CPU's `mp-affinity` property), `midr`,
`vmpidr_el2`, `vpidr_el2` and `current_el`, plus `cpu_index`. It reads target state directly
without executing a guest MRS, changing a stored CPREG or servicing timers.
It therefore distinguishes physical configuration from the guest's virtualized
MPIDR view. Observe it while stopped or at the owning CPU's I/O boundary.
`qemu_validate_arm_cpu_identity(packet)` validates historical schema and
physical CPU identity without mutation. With the entire group stopped,
`qemu_restore_arm_virtual_identity(packet)` restores only the captured native
VMPIDR/VPIDR registers. It does not change physical affinity, MIDR, or current
EL. Include this per-core token in a complete architectural checkpoint; the
legacy unversioned execution-state packet is deliberately unchanged.

`qemu_aarch64_cp_reg_state()` captures the selected CPU's Hedgehog-owned
stored CPREG bank, including explicit stored overrides. It does not enumerate
QEMU's ordinary architectural CPREGs. The token contains `version: 1` and a
`registers` list sorted by encoding, with integer fields `opc0`, `opc1`, `crn`,
`crm`, `opc2`, `reset_value` and `value` for every registered stored entry.
An unconfigured bank has an empty list. Include this token separately for
every CPU when stored registers are part of the embedding's configuration.

`qemu_validate_aarch64_cp_reg_state(token)` purely validates ranges, schema,
ordering and identical registered encodings/reset values; saved live values
may differ from current values. `qemu_restore_aarch64_cp_reg_state(token)`
validates the entire token before changing any live value. It restores only
the stored bank, without redefining access metadata, changing reset values,
or replaying host setup/reset effects on physical CPU properties or clocks.
All three operations require a stopped standalone group without active native
CPU work. BQL protects the bank from queued work while the operation runs;
pending architectural work still requires separate checkpoint admission.

A complete embedding checkpoint owns shared RAM and the global clock once,
plus every core's own register/system/timer/wait state and control packet.
`qemu_validate_cpu_control_state(packet)` purely checks historical packet
compatibility; `qemu_restore_cpu_control_state(packet)` restores only queued
host controls and accounting after matching architectural power/wait state
has been restored. Observer payload queues are not checkpointed: packets with
`events_pending != 0` are rejected, so drain delivery before capture. Never
restore CPU0's register packet into its siblings. Idle clock advance for a
CPU group also requires every core to be powered off or genuinely waiting
without pending work, controls or events.

`qemu_clear_exclusive_reservation()` on any view validates the entire group
before clearing every core's local monitor under one BQL admission. Its
existing failure-before-mutation ownership contract is retained; host or
companion writes must invoke it as required by their coherent-memory contract.
It admits the actual same-group owner I/O boundary, even when a sibling CPU
caused a shared callback. Close the root owner after all native work stops.


### Original system-call observer state

The observer's pending original requests and sequence counters are embedding
transport state, separate from CPU architectural registers. The public helpers
`qemu_system_call_observer_state()`,
`qemu_validate_system_call_observer_state(packet)` and
`qemu_restore_system_call_observer_state(packet)` capture, validate and restore
that state for every configured standalone CPU. Validation and restore do not
run instructions or dispatch callbacks. Restore is atomic across the group;
allocation or schema failure leaves all existing queues unchanged.
Callbacks and opaque host pointers are never serialized or re-registered.

These three operations require a strictly stopped group, no direct runner or
callback, and no queued CPU work, reset/power action or undelivered observer/
output/wait/timer event. They never drain work to satisfy admission. Observer
registration must already match the saved per-core enabled state. Capture does
not consume pending calls. The embedding must restore matching architectural
and device state separately.

The version1 packet is `{'version': 1, 'cpus': [...]}` with ordered core records:
`cpu_index`, `observer_enabled`, `observer_sequence`, `dropped_events`,
`dropped_pending`, and `pending`. Each pending list preserves native order and
contains complete original request records with `sequence`, `phase='request'`,
`instruction`, `pc`, `return_pc`, `source_el`, `target_el`, `return_el=None`,
`immediate`, eight `registers`, and `routed`. A request's current routed/target
state may advance before its initially unknown-target request event is delivered.
Compare original identity/input fields when correlating those observations;
do not require an advanced target EL to equal the initial event's `None`.

Unknown fields, wrong topology/configuration, malformed counts/widths/enums,
contradictory route markers, duplicate/out-of-order IDs and impossible counters
are rejected. Pending storage is bounded to 4,096 entries per core. The native
sequence does not wrap: `UINT64_MAX` is a terminal exhausted sentinel; capture
and probes fail explicitly there. A valid historical restore can recover that
state without fabricating a new request ID. Ordinary CPU reset discards pending
calls while retaining its sequence; setup-only observer reconnection has its
separate clear/reset semantics.

### Exact original-request status

`qemu_system_call_request_status(sequence)` is a distinct read-only operation
at a stopped or proven current group-owner I/O/observer boundary. It returns
an immutable mapping containing `version`, `cpu_index`, queried `sequence`,
`observer_enabled`, `observer_sequence`, `dropped_events`, `dropped_pending`,
`present`, and an immutable original `request` mapping or `None`. Registers in
that request are a tuple. It queries the already bound physical core without
selecting or executing any core. Foreign/unsafe access is rejected.

The current direct-run owner at a proven stopped/I/O callback boundary may
wait for BQL to copy this status. Native host observers run outside BQL; this
wait preserves their group lease and releases Python's GIL in the ctypes call.
Strict full-state operations and stopped callers without that direct-run lease
retain nonblocking BQL admission.

At a leased callback with every CPU out of native execution, queued CPU
maintenance may still be finishing. Request inspection waits for that work to
release BQL and finish before validating and copying status. It does not drain
work or execute a CPU. An executing owner's I/O callback does not wait for
active maintenance, since exclusive work may itself need that CPU to stop.

A missing request remains missing, including one evicted from the bounded
pending queue. Drop counters never reconstruct it or imply a response. A caller
that needs a live original token must check native presence before acting and
invalidate its own mirror on absence/error. The query leaves observer and guest
state unchanged.

All four helpers require the complete native capability. Partial native ABIs
are rejected during SDK binding; older libraries remain usable for legacy APIs.
Use stopped capture and validation to check support, rather than calling restore.

Observer checkpoint counters also obey necessary FIFO-history bounds. For
request high-water R, pending count P and capacity K=4096, pending drops Dp
cannot exceed max(0,R-K); Dp+P cannot exceed R; every retained original ID is
larger than Dp. Matching completions number at most R-Dp-P, so delivery drops
De cannot exceed max(0,2R-Dp-P-K). Native validation computes this mathematical
bound without uint64 wrap, saturating only the final upper bound when it
exceeds the counter width. The SDK uses exact integer arithmetic. Resets clear
pending entries without inventing completions; reconnect clears the counted
history. These are necessary admission bounds, not reconstruction of an
unretained event trace or proof of whole-machine checkpoint coherence.

### AArch32 floating-point access state

`VMRS` and `VMSR` execute through the native CPU implementation. An Undefined
exception can indicate denied architectural access, even for an implemented
instruction. In nonsecure A32 state with A32 EL3, NSACR controls whether
CPACR can grant CP10/CP11 access. Most FP operations additionally require
FPEXC.EN; privileged access to FPEXC itself does not require that bit.
See the [Arm floating-point programmer's model](https://documentation-service.arm.com/static/5e8f07c588295d1e18d3b59f).

`qemu_set_aarch32_nsacr(value)` supplies a caller-selected unsigned 32-bit
NSACR value before execution, on an A/R-profile A32 CPU with EL3. There is no
automatic permission grant and the API rejects changes once execution starts.
It does not change CPACR, FPEXC, guest instructions, or architectural privilege
checks. Startup policy belongs to the embedding application.

`qemu_aarch32_fp_access_state()` returns the actual native `nsacr`, `cpacr`
and `fpexc` values without modifying them. These values help distinguish
instruction support from permission and enable-state failures. The synthetic
native regression tests check allowed and denied access, secure/nonsecure
state, real floating-point arithmetic, CPACR read masking, and setup rejection.

## Complete native AArch32 CPU checkpoints

`qemu_aarch32_cpu_state() -> bytes` captures a stopped AArch32-only VMSA CPU.
`qemu_validate_aarch32_cpu_state(token) -> bool` preflights a historical token
without changing live CPU state. `qemu_restore_aarch32_cpu_state(token) -> bool`
restores it after the process-global native clock has been restored to the
captured time. Every operation requires the whole standalone CPU group stopped,
with no native CPU work or reset pending. M-profile, PMSA/MPU CPUs,
AArch64-capable CPUs and attached native interrupt-controller CPU interfaces
are explicitly rejected.

`qemu_aarch32_cpu_state_view(token)` first performs the same complete native
validation, then returns detached GPR/CPSR, physical IRQ, wait/power/exception
latches and captured clock fields for cross-checking enclosing metadata. Its
`registers` mapping uses `r0` through `r12`, `sp`, `lr`, `pc`, `cpsr`; `irq_line`
is the physical IRQ input level. The view describes the historical token,
never current state. Only the matching SDK/native schema is accepted; clients
must keep the token opaque and retain their library/configuration admission.

`qemu_aarch32_instruction_view()` returns only the stopped CPU's current ARM
or Thumb instruction: `pc`, `thumb`, `length` (2 or 4), raw `bytes` and one
`physical_addresses` entry per byte. Native execute translation enforces the
current CPU's permissions. `qemu_aarch32_ram_word_view(address)` returns one
aligned four-byte virtual word using native data-read permissions. Addresses
must fit AArch32. Both APIs require RAM-backed page tables and final bytes;
device or missing memory is rejected before a device read callback. Returned
physical addresses name the CPU's physical bus after architectural translation;
an optional native IOMMU may then route them to the shared RAMBlock.

These are bounded observations, not guest instructions or a disassembly API.
They do not raise a guest exception, fill its TLB, update table access flags,
clear reservations, advance the clock or change architectural state. Native
IOMMU translation callbacks may still record their ordinary observational route
receipts; they must not invent a successful route. The enclosing owner retains
group admission and source/physical-view identity checks.

Native maintenance may briefly remain queued after a run. A caller that has
not requested a reset may boundedly retry the exact pending-work rejection,
allowing the native worker to finish; it must not execute a dummy guest
instruction to manufacture a checkpoint boundary.

The opaque token contains current and banked GPRs/SPSRs, CPSR/single-step state,
both security banks of the QEMU raw CPREG catalogue (including CP15/MMU,
exception vectors, debug, FP access and PMU), FP/SIMD register/control/status,
pending exceptions, native exclusive reservations, IRQ input/request latches,
event/wait/power state, and all generic-timer/PMU/WFxT deadline records. Native
RAM-monitor reservation spans are included and checked against the exact RAM
topology. It serializes canonical integers, never host pointers, C padding,
host debug objects or Python reconstructions of register banks.

Native coherent-RAM write notification may skip canonical address lookup and
the per-CPU monitor scan when a derived group cache proves that no tracked
reservation can exist. Every exclusive-load record and successful historical
CPU-state restoration conservatively rearms the cache. Only a complete native
monitor scan clears it; CLREX, exception or reset can leave a harmless stale
positive until that scan. The cache is not architectural/checkpoint state.
Existing group admission serializes reservation creation, RAM writes and
restoration. RAM observers still receive every completed event in order, and
dirty tracking, code invalidation, native clock and IRQ behavior are unchanged.

The schema, CPU configuration, native register catalogue, memory topology,
length/checksum, modes, latches, FP state and timer shapes are checked before
any live restore. Native raw-register validation uses detached CPU storage,
private timer lists and disconnected IRQ outputs/EL hooks; it never realizes
or registers a CPU, runs guest instructions or dispatches a timer.

This is an exact native cohort checkpoint, not a cross-version migration
format. The enclosing checkpoint must separately bind the **actual loaded
native library hash, source/configuration cohort and RAM identity** before
calling validation or restore. The token's schema/configuration digest does
not authenticate a native library. RAM bytes, the single shared clock,
per-CPU host control/accounting tokens, and device/host event queues remain
separate snapshot owners. Restore the shared clock once, restore RAM/device
state and every admitted CPU token with all CPUs stopped, then restore host
control/event queues before resuming execution.

`qemu_reset_cpu()` synchronously applies the selected CPU's configured native
reset at the same stopped-group boundary. It retains RAM, the process-global
clock and the lifetime per-CPU instruction cursor. A historical reset token
cannot substitute for reset at a different clock. Queued work, reset and
power-transition conflicts reject before mutation.

Cortex-A32's model-owned `CPUACTLR` and `CPUECTLR` use the r0p1 TRM's reset
values, register encodings and RES0 masks. They participate in native CPREG
checkpointing. TCG supplies coherent functional memory without physical cache
lines, issue pipelines, retention circuits or cache-RAM ECC fault injection;
these controls do not establish cycle, power or ECC-error fidelity.

### Per-CPU physical views and canonical RAM

Standalone `cpu_configs` may select `address_space='private'` for a CPU before
realization. Omitted or `'shared'` entries keep the original group physical root.
Each borrowed CPU handle's memory methods operate on its selected root. A private
root may map different bytes and MMIO at the same physical address without
changing the other CPUs' maps. The group still owns CPU lifetime and one clock;
callers execute handles serially under their existing coordinator.

`cpu.mem_map_alias(address, size, source_cpu=owner,
source_address=canonical_address)` aliases an entire existing native RAM span in
the same group. It shares the RAMBlock and preserves native instruction fetch,
stage-1 translation, dirty tracking and atomic operations. An alias cannot cover
MMIO or an unmapped span, and must be declared before any group CPU executes.
Remove aliases before unmapping their canonical storage. `mem_map_ptr` can bind
a stable caller-owned buffer; the caller must keep its allocation alive and
unresized until all aliases have been removed.

`cpu.mem_map_iommu(address, size, target_cpu=owner, identity='controller-v1',
translate=callback)` declares a page-aligned physical bus aperture. QEMU calls
`callback(bus_address, access)` with access 0 for a full permission query, 1 for
read or 2 for write. Return `(physical_page_base, page_size, permissions)` or
`None` to deny. Permissions are read 1/write 2. The page size must be a power of
two of at least 4096 bytes; the complete source page must fit inside the aperture.
Translation reaches the target CPU's native address space and RAMBlock rather
than an MMIO copy. The callback identity is part of the topology; the caller's
source/configuration cohort must bind the actual controller implementation and
its saved state.

Controller/PTE changes require `cpu.qemu_invalidate_memory_view()` before the
next admitted CPU slice, and at modeled controller invalidation boundaries.
This invalidates IOMMU notifications and native TLB entries, so translations are
read again. The call accepts a stopped group or the current owner's I/O boundary
with its peer stopped. It never schedules a second CPU or charges time.

`owner.qemu_set_coherent_ram(True)` selects the address-qualified functional
exclusive policy before any execution. Successful native exclusive loads retain
the canonical RAM span in native CPU state. Completed scalar/AdvSIMD softmmu RAM
stores and successful native atomic updates invalidate overlapping reservations
across aliases, including same-value stores. Unrelated byte spans retain their
reservations. `mem_write` automatically notifies; a completed direct mutation
of a bound host buffer requires `qemu_notify_ram_write(address,size)` under the
same serialized admission. The notification also marks dirty storage and
invalidates translated code. Reads do not clear reservations. Existing explicit
`qemu_clear_exclusive_reservation` remains available with its original contract.
Setup rejects SVE/SME and M-profile configurations because their direct memory
helpers are outside this completion contract. Native DC ZVA completion is
covered. This functional policy is not a cache, SMP or silicon reservation-granule model.

`cpu.qemu_connect_ram_access_observer(callback)` binds observation before
execution. Completed native RAM accesses report version/size, source `cpu_index`,
CPU `physical_address` (the bus address before the setup IOMMU), canonical
`ram_address`, byte `length` and `is_write`. Translation queries are not completed
transfer events. MMIO callbacks remain the authoritative device operations.
Observer exceptions are diagnostic, available via
`qemu_ram_access_observer_errors()`, and cannot undo a completed guest access.
Checked native MMIO callbacks return transaction failure on a Python exception;
native run methods propagate the original exception after the stopped boundary.
IOMMU callback exceptions deny the route and propagate at that boundary too.

`qemu_memory_topology()` returns a 32-byte SHA256 token binding CPU/root links,
RAM backing allocation offsets, aliases, MMIO spans, aperture identities and
coherence selection. It owns no bytes or clock. Bind it into CPU/cohort packets
before restoring architectural state; a different native RAM allocation layout
is incompatible. A32 opaque CPU state already includes this token and its true
reservation state. RAM and clock remain separate owner tokens.


## Read-only AArch32 token fault diagnostics

`qemu_aarch32_cpu_state_diagnostics(token)` validates the complete stopped-CPU
checkpoint envelope with the same native CPU/configuration and memory topology,
then reads SDK-owned schema fields without restoring or executing that token.
It is a detached historical view, not a live register query.

The returned `active` fields distinguish the actual current-mode SP/LR/SPSR
from `banked_shadows`. Saved shadow slots can be stale for the active bank;
they must not replace the active values. `cp15_registers` carries exact CP15
encoding identities. Explicit migration-storage aliases identify the backing
catalogue record and transformation; unavailable mappings remain unavailable.
The CPREG values are token storage observations. The fault-status/address pairs
are tested against native A32 MRC reads in secure and nonsecure exception entry.

The reader preserves the token, CPU control state and shared virtual clock.
The native validator rejects corrupt or incompatible tokens. A checkpoint
alone cannot establish fault order or whether an exception handler returned.
The enclosing runtime must still admit the precise source/native/RAM cohort
and arrange stopped access, as for the opaque checkpoint itself.
