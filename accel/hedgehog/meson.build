system_ss.add(files('hedgehog.c', 'hedgehog-mmio-device.c', 'hedgehog-iommu.c'))
specific_ss.add(
  when: 'TARGET_AARCH64',
  if_true: files('hedgehog-arm.c', 'hedgehog-aarch32-state.c'),
)
specific_ss.add(when: 'TARGET_ARM',
                if_true: files('hedgehog-arm.c', 'hedgehog-aarch32-state.c'))
specific_ss.add(files('hedgehog-arch-stub.c'))
