# AArch32 access-state change boundaries

Keep three independent layers:

1. QEMU CPU correctness: the one-line CPACR read-mask correction in
   `target/arm/helper.c` uses no Hedgehog symbol.
2. Hedgehog embedding API: `qemu_set_aarch32_nsacr(value)` accepts an unsigned
   32-bit value before execution on an A/R-profile A32 CPU with EL3.
   `qemu_aarch32_fp_access_state()` observes native NSACR/CPACR/FPEXC. Neither
   operation replaces guest instructions or enables FP implicitly.
3. Application policy: initial CPU permission values remain application input.
   The CPU emulator contains no application-specific register recipe.

The C implementation stays in `accel/hedgehog/`, with architecture-specific
access in its ARM adapter. The public declarations, ctypes signatures,
`BackendProtocol`, `NativeBackend`, Python facade, fake-backend tests, C ABI
assertions, native synthetic tests and API documentation must stay aligned.

Validation checks denied access as well as successful native computation.
Invalid values and unsupported CPU state must fail without mutation. Calls
after execution must fail, leaving guest-owned permission state intact. The
existing debugger stepping API retains its IRQ-masking behavior; the separate
interruptible finite runner permits architectural IRQ delivery.

These are local debugging changes. No upstream submission or publication is
part of this work.
