# Complete native AArch32 checkpoints

The existing `HedgehogArmExecutionState` restores selected AArch64 control
registers and intentionally excludes GPRs and transient exception bookkeeping.
It cannot represent AArch32 banked registers. The new opaque AArch32 CPU token
has a separate schema and does not change that established AArch64 ABI.

QEMU owns architectural state. The field inventory follows
`target/arm/machine.c:vmstate_arm_cpu`, its A/R-profile subsections and VFP
state, plus the embedding-specific stopped CPU state that migration leaves
to the enclosing machine. `write_cpustate_to_list` and
`write_list_to_cpustate` in `target/arm/helper.c` own raw coprocessor-register
selection and semantics. Their sorted catalogue covers secure/nonsecure banks,
MMU configuration, native timers, PMU, debug and implementation registers.
The PMU uses the same `pmu_op_start`/`pmu_op_finish` protocol as ARM migration.

| Native owner | Serialized state |
| --- | --- |
| ARM migration main | r0-r15, latent xregs/PC, current SPSR, all banked SPSR/r13/r14, user/FIQ r8-r12, ELR/SP banks, exclusives |
| CPSR/PSTATE | CPSR flags/control/IT state and A32 single-step state |
| CPREG migration catalogue | Exact ordered native index/value pairs, including both security banks and native implementation registers |
| VFP migration | 32 128-bit register slots, VFP xregs, canonical FPCR/FPSR; softfloat/QC/short-vector derived state rebuilt by native setters |
| ARM subsections | ThumbEE, SError pending/ESR, IRQ input levels, event latch |
| Stopped CPU | Exception syndrome/FSR/address/target and CPU exception index, IRQ requests, exit latch, halt reason and stable power state |
| Native timing | Captured virtual time plus presence/deadline of every generic timer, PMU and WFxT timer |
| Native RAM monitor | Canonical reservation RAM span, bound to the exact memory topology |

M-profile/PMSA, AArch64-capable CPUs and attached native GIC CPU interfaces
are rejected because they have additional dynamic or separately owned state.
Current A32-only VMSA CPUs have no mutable dynamic architectural arrays beyond
the copied CPREG values. Preflight copies immutable native CPU configuration,
owns CPREG values and private timer objects, disconnects IRQ output pointers
and EL hooks, and creates empty private debug lists. It never realizes a CPU
or registers hooks. Native raw CPREG readback checks run only in that detached
storage. Host CPU/watchpoint objects and memory/device pointers are never on
wire. Commit preserves those live objects, restores native scalar state and
deadlines without running callbacks, and rebuilds debug/hflags/TLB state.

The format uses explicit fixed-width big-endian integers with lengths,
configuration/topology digests and a payload checksum. Exact loaded-library
and source-cohort identity remains an enclosing snapshot admission requirement;
the internal schema digest is not a library identity or an authenticity claim.
RAM bytes, the process-global clock, host queues and native per-CPU lifetime
accounting keep their established owners and tokens.

Cortex-A32 implementation controls follow
[Arm TRM r0p1 100241_0001, B1.42–B1.43](https://documentation-service.arm.com/static/5e7dc46c0f58e41431c8f07d).
Register values and RES0 masks are native CPU behavior. TCG does not implement
physical cache-RAM errors, pipelines or retention circuits, so the register
surface does not claim their timing, power or ECC effects.

Native tests must establish host checkpoint roundtrip and resumed equivalence
for banked/FP/MMU/exception/exclusive/wait/IRQ state, and conservation after
malformed/foreign token rejection. Guest bank switches alone are insufficient
host-checkpoint evidence.
