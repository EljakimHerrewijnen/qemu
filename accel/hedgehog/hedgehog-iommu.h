/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef HEDGEHOG_IOMMU_H
#define HEDGEHOG_IOMMU_H

#include "system/memory.h"
#include "system/hedgehog-backend.h"

#define TYPE_HEDGEHOG_IOMMU "hedgehog-iommu"
typedef struct HedgehogIOMMU {
    IOMMUMemoryRegion parent_obj;
    AddressSpace *target_as;
    hwaddr base;
    uint64_t size;
    HedgehogIOMMUTranslateFunc translate;
    void *opaque;
} HedgehogIOMMU;

void hedgehog_iommu_invalidate(HedgehogIOMMU *iommu);
#endif
