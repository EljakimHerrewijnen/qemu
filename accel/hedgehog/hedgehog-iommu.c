/* Setup-bound standalone CPU bus translation. SPDX-License-Identifier: GPL-2.0-or-later */
#include "qemu/osdep.h"
#include "qemu/module.h"
#include "hedgehog-iommu.h"

static IOMMUTLBEntry hedgehog_iommu_translate(IOMMUMemoryRegion *mr,
    hwaddr addr, IOMMUAccessFlags flags, int index)
{
    HedgehogIOMMU *s = (HedgehogIOMMU *)mr;
    HedgehogIOMMUTranslation result = { 0 };
    IOMMUTLBEntry entry = {
        .target_as = s->target_as, .iova = addr & ~0xfffULL,
        .addr_mask = 0xfff, .perm = IOMMU_NONE,
    };
    uint64_t mask;

    if (!s->translate(s->opaque, s->base + addr, flags, &result)) {
        return entry;
    }
    mask = result.page_size - 1;
    /* The complete returned page must stay inside the declared aperture.
     * A callback cannot manufacture a larger or differently aligned route. */
    if (result.page_size < 4096 || (result.page_size & mask) ||
        (result.physical_address & mask) ||
        result.reserved || (result.permissions & ~IOMMU_RW) ||
        (flags && !(result.permissions & flags)) ||
        (addr & ~mask) + result.page_size > s->size ||
        ((s->base & mask) != 0)) {
        return entry;
    }
    entry.iova = addr & ~mask;
    entry.translated_addr = result.physical_address;
    entry.addr_mask = mask;
    entry.perm = result.permissions;
    return entry;
}

void hedgehog_iommu_invalidate(HedgehogIOMMU *s)
{
    IOMMUTLBEvent event = {
        .type = IOMMU_NOTIFIER_UNMAP,
        .entry = { .target_as = s->target_as, .iova = 0,
                   .addr_mask = UINT64_MAX, .perm = IOMMU_NONE },
    };
    memory_region_notify_iommu(&s->parent_obj, 0, event);
}

static int hedgehog_iommu_attrs_to_index(IOMMUMemoryRegion *mr,
    MemTxAttrs attrs)
{
    return 0;
}

static void hedgehog_iommu_class_init(ObjectClass *klass, const void *data)
{
    IOMMUMemoryRegionClass *imrc = IOMMU_MEMORY_REGION_CLASS(klass);
    imrc->translate = hedgehog_iommu_translate;
    imrc->attrs_to_index = hedgehog_iommu_attrs_to_index;
}

static const TypeInfo hedgehog_iommu_info = {
    .name = TYPE_HEDGEHOG_IOMMU, .parent = TYPE_IOMMU_MEMORY_REGION,
    .instance_size = sizeof(HedgehogIOMMU),
    .class_init = hedgehog_iommu_class_init,
};

static void hedgehog_iommu_register_types(void)
{
    type_register_static(&hedgehog_iommu_info);
}
type_init(hedgehog_iommu_register_types)
