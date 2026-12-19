# Cortex-A32 native execution

## Source boundary

QEMU's `target/arm/tcg/cpu32.c` registers AArch32 processor models. The shared
translator already implements Armv8 A32/T32 instructions; Cortex-R52 and the
AArch32 state of AArch64 processors exercise that machinery. A Cortex-A32 model
therefore needs its own feature/identification configuration, not a second
instruction interpreter. Hedgehog's existing `cpu_type` path resolves the model
and constructs it before realization, so no additional Python or C ABI selector
is necessary.

The ARM adapter was previously compiled only for `TARGET_AARCH64`. Selecting
it for `TARGET_ARM` also enables the already implemented AArch32 vector,
security, FP, wait and diagnostic operations in a 32-bit ARM backend. Native
tests run against both `arm-softmmu` and `aarch64-softmmu` builds; operations
requiring AArch64 continue to reject an AArch32-only CPU.

The model's source authorities are Arm's public manuals:

- [Cortex-A32 TRM r0p1, 100241_0001](https://documentation-service.arm.com/static/5e7dc46c0f58e41431c8f07d),
  especially identification registers B1.20, cache geometry A6/A7/B1.39,
  PMCR C9.2 and debug identification C6.4–6.
- [Advanced SIMD/FP TRM, 100243](https://documentation-service.arm.com/static/5e7dca11cbfe76649ba525c5),
  r0p1 (100243_0001), especially sections 2.2 and 2.8.

The profile is AArch32-only at EL0–EL3, with SIMD/FP, CRC and crypto, 32 KiB
data/instruction L1 and 256 KiB unified L2. Cache associativity is four/two/eight
ways respectively, with 64-byte lines. Optional ETM and the integrated GIC
system-register interface are absent and their identification fields reflect
that choice. These are model choices among documented options, not observations
of a particular board.

The generic feature checks previously prevented disabling FP/Neon together on
an AArch32-only Armv8 CPU: its D32 default remained set while the separate
`vfp-d32` property is intentionally unavailable. Realization now removes that
register bank when both facilities are absent, before checking their consistency.
The normal default profile and older CPU instruction sets are unchanged.

The matching r0p1 FP identifier is 0x41034011. Its FPEXC bits [10:8] read as
ones. Native guest VMRS, GDB and Hedgehog FP-state observations now present
that Armv8 A/R-profile read view consistently, while canonical stored state
and writes continue to keep EN only. Reset and checkpoint representation are
unchanged. A native regression checks both guest EN transitions and host
read/write observation. The generic timer uses QEMU's current 1 GHz default
unless the caller supplies the existing cntfrq CPU property.

## Validation boundary

`python/tests/test_hedgehog_native_cortex_a32.py` executes synthetic instructions
through the public native API. Cases cover ARM/Thumb acquire/release and
exclusive widths, CLREX failure, alignment aborts, integer/FP/SIMD/CRC/AES,
identification/cache metadata, SVC return, IRQ wake, banked-register switches,
short-descriptor translation and faults, and two CPU handles sharing RAM.
An ARMv7 control must still take undefined-instruction exceptions on Armv8-only
operations. Neighboring API and native tests check existing behavior.

This establishes exercised functional CPU behavior rather than exhaustive ISA
conformance or cycle/cache/power fidelity. The processor remains separate from
any board's memory, interrupt controller and external-write coherence policy.
Model-owned CPUACTLR/CPUECTLR also expose documented architectural storage and
RES0 masks. Physical debug/power/cache-RAM error behavior and timing are outside
the functional model.

Guest context switches run in QEMU. Complete host AArch32 state uses the
separate [native checkpoint contract](aarch32-checkpoints.md), including banked
registers, CPREG/FP/exception/wait state and native reservations. The existing
AArch64 execution-state packet remains separate and cannot represent AArch32.
