# Cortex-A32 patch boundaries

The native CPU model uses the existing Hedgehog CPU-selection API and the
standard QEMU translator.

| Area | Classification | Change |
| --- | --- | --- |
| `target/arm/tcg/cpu32.c` | QEMU processor model | Register Cortex-A32 with its own Armv8 AArch32 feature/ID/cache/PMU/FP data and functional L2CTLR readback |
| `target/arm/cpu.c` | QEMU feature realization | Remove fixed D32 default when FP and Neon are both disabled on an Armv8 A/R-profile CPU |
| `target/arm/cpu.h`, `gdbstub.c`, `tcg/translate-vfp.c` | QEMU architectural register view | Preserve Armv8 FPEXC fixed-one read bits without changing stored EN state |
| `accel/hedgehog/hedgehog-arm.c` | Hedgehog observation | Report that same architectural FPEXC read view |
| `accel/hedgehog/meson.build`, `hedgehog-arch-stub.c` | Hedgehog build integration | Select the existing ARM adapter for both 32-bit and 64-bit ARM builds; retain the fallback only for non-ARM targets |
| `python/tests/test_hedgehog_native_cortex_a32.py` | Hedgehog integration | Exercise the model through the existing public native API in fresh processes |
| API docs and feature research | Hedgehog documentation | Explain native selection, model choices, validation and remaining state-adapter limits |

Keep the model and realization changes independent of Hedgehog symbols.
Use synthetic instructions with explicit inputs and expected effects.
Build an ARM native backend, select its exact path, and
run the new native test file plus neighboring API/FP/exclusive/CPU-group tests.
Use the existing QEMU public feature properties and memory/IRQ interfaces.

The separate [AArch32 checkpoint API](aarch32-checkpoints.md) covers banked
registers, CP15, FP, wait and timer state, and exclusive reservations.
