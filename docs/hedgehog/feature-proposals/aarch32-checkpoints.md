# AArch32 native checkpoint boundary

1. Keep the existing AArch64 execution-state ABI unchanged. Add separate opaque
   bytes capture/validate/restore APIs and a guarded selected-CPU reset helper.
2. Keep architecture serialization and CPREG semantics in the ARM native
   adapter. Follow QEMU's migration inventory, not an embedding register list.
   Encode canonical integers and reject unsupported dynamic CPU profiles.
3. Decode into detached native storage and validate all packet/configuration,
   CPREG, timer and latch constraints before live mutation. No temporary CPU
   realization, live raw-register trial writes or Python bank reconstruction.
4. Bind exact native memory topology and reservation spans. Keep process-global
   clock, RAM bytes, host accounting and event queues separately owned.
5. Update C ABI, ctypes, protocol, public API, fake/native/unit tests and docs
   together. Validate rejection conservation, exact roundtrip and resumed
   architecture; retain neighboring AArch64 behavior.

All changes are Hedgehog fork integration except the target-owned native
implementation-register fields and model behavior. This local experiment is
not an upstream QEMU contribution.
