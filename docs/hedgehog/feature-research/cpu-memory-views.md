# Standalone CPU physical views

The standalone backend originally linked every realized CPU's QOM memory input
to the group root. Mapping methods canonicalized borrowed handles to that root;
physical host reads already selected the individual handle's active AddressSpace.
This prevented distinct physical bus maps within a serialized CPU group.

The extension keeps shared roots as the default. A setup-selected private root
is created and linked before CPU realization. RAM aliases resolve a complete
existing RAM span and reference its MemoryRegion, sharing the native RAMBlock.
A setup-bound QEMU IOMMUMemoryRegion translates finite bus apertures into another
view. The owner invalidates translations whenever controller state changes and
before the next admitted CPU slice. CPU stage-1 translation remains in QEMU.

Native ARM exclusives normally compare the saved value at store-exclusive time;
this cannot distinguish a same-value intervening store. The optional functional
policy records canonical RAM offset and width after an architectural exclusive
load succeeds. Ordinary observed RAM accesses use the existing softmmu slow
path, retaining native RAM and atomic lookup. Notifications follow successful
stores; failed compare-exchange operations do not emit store completions.
Overlapping writes clear native monitor state directly, without a Python monitor.
RAM access observers distinguish completed transfers from IOMMU translation.

The generic native topology token binds view links, mappings, backing offsets,
controller identities and coherence selection. It is separate from RAM bytes,
the group clock and host queues. A32 architectural packets bind the token and
include the native monitor fields. Existing owner admission excludes concurrent
execution; callbacks do not create an SMP scheduler.

Changes are Hedgehog fork integration. CPU translator call sites and softmmu
notifications are narrow integration points, not standalone upstream patches.
Synthetic native tests cover different physical address-zero code, shared alias
bytes, same-value host/peer invalidation, unrelated noninvalidation, IOMMU route
changes, source-specific MMIO and topology-bound native snapshots.
