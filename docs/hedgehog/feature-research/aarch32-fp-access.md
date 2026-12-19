# AArch32 floating-point access

Synthetic A/R-profile CPU programs distinguish instruction support from access
state. Native VMRS/VMSR and FP arithmetic execute when architectural permission
is present, and take Undefined when permission is absent. The decoder already
implements these instructions; no instruction replacement is needed.

For A32 EL3 and nonsecure A32 execution, NSACR controls CP10/CP11 permission.
CPACR and FPEXC remain software-controlled. Privileged FPEXC access can occur
while FPEXC.EN is zero, allowing software to enable subsequent arithmetic.
These rules are described in the
[Arm floating-point programmer's model](https://documentation-service.arm.com/static/5e8f07c588295d1e18d3b59f).

QEMU-owned finding: `cpacr_read()` in `target/arm/helper.c` must mask only the
denied CP10/CP11 fields while preserving the other stored CPACR bits. Assigning
the inverted mask discards the stored value. The correction is independent of
Hedgehog interfaces.

Hedgehog-owned finding: the embedding needs an explicit setup-only NSACR
setter and read-only access-state observation. They belong in the architecture
adapter behind the public C ABI and ctypes bridge. Defaults remain unchanged;
the embedding application supplies any initial access policy.

Regression coverage uses synthetic instructions on two CPU models, with
secure/nonsecure execution, granted/denied permission, native FP arithmetic,
invalid inputs, and rejection of setup after execution. All cases run on
standalone CPUs.
