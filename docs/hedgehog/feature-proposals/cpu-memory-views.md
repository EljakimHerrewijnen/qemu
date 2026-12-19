# Standalone CPU physical views and coherent native RAM

1. Extend CPU configuration with an optional private physical root before
   realization; preserve the default shared root and existing group lifetime.
2. Add validated native RAM aliases and a setup-bound IOMMU region, using normal
   RAMBlocks and explicit controller invalidation rather than RAM callbacks.
3. Record canonical ARM reservations after successful exclusive loads and emit
   native RAM access completion notifications from softmmu/atomic helpers.
4. Extend the C ABI, ctypes/protocol, public methods and fake/native/ABI tests.
5. Bind full CPU state to the exact physical topology while retaining independent
   RAM, clock and host-queue ownership.

Scope is local fork experimentation. Synthetic tests must prove alias bytes,
actual native fetch/data/MMU execution, native exclusive invalidation and rejected
configuration conservation before candidate integration. Generic docs carry the
contract; target composition and artifacts remain outside tracked sources.
