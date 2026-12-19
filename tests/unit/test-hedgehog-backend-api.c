#include "qemu/osdep.h"
#include "system/hedgehog-backend.h"
#include "system/hedgehog-exec-hooks.h"

typedef bool hedgehog_aarch32_cpu_state_sig(
    HedgehogBackend *, uint8_t *, size_t, size_t *, Error **);
typedef bool hedgehog_aarch32_cpu_restore_sig(
    HedgehogBackend *, const uint8_t *, size_t, Error **);
typedef bool hedgehog_reset_cpu_sig(HedgehogBackend *, Error **);
typedef bool hedgehog_aarch32_instruction_view_sig(
    HedgehogBackend *, HedgehogAArch32InstructionView *, Error **);
typedef bool hedgehog_aarch32_ram_word_view_sig(
    HedgehogBackend *, uint64_t, HedgehogAArch32RAMWordView *, Error **);
_Static_assert(sizeof(HedgehogAArch32RAMWordView) == 56,
               "bounded RAM word view ABI size");
_Static_assert(__builtin_types_compatible_p(
    __typeof__(hedgehog_backend_aarch32_ram_word_view),
    hedgehog_aarch32_ram_word_view_sig), "bounded RAM word view ABI");
_Static_assert(sizeof(HedgehogAArch32InstructionView) == 64,
               "bounded instruction view ABI size");
_Static_assert(__builtin_types_compatible_p(
    __typeof__(hedgehog_backend_aarch32_instruction_view),
    hedgehog_aarch32_instruction_view_sig), "bounded instruction view ABI");
_Static_assert(__builtin_types_compatible_p(
    __typeof__(hedgehog_backend_aarch32_cpu_state),
    hedgehog_aarch32_cpu_state_sig), "AArch32 capture ABI");
_Static_assert(__builtin_types_compatible_p(
    __typeof__(hedgehog_backend_validate_aarch32_cpu_state),
    hedgehog_aarch32_cpu_restore_sig), "AArch32 validate ABI");
_Static_assert(__builtin_types_compatible_p(
    __typeof__(hedgehog_backend_restore_aarch32_cpu_state),
    hedgehog_aarch32_cpu_restore_sig), "AArch32 restore ABI");
_Static_assert(__builtin_types_compatible_p(
    __typeof__(hedgehog_backend_reset_cpu),
    hedgehog_reset_cpu_sig), "stopped CPU reset ABI");

typedef bool hedgehog_ram_alias_sig(HedgehogBackend *, const char *,
    hwaddr, uint64_t, HedgehogBackend *, hwaddr, Error **);
typedef bool hedgehog_iommu_map_sig(HedgehogBackend *, const char *,
    hwaddr, uint64_t, HedgehogBackend *, HedgehogIOMMUTranslateFunc, void *,
    Error **);
typedef bool hedgehog_memory_topology_sig(HedgehogBackend *, uint8_t *, Error **);
typedef bool hedgehog_notify_ram_write_sig(HedgehogBackend *, hwaddr,
    uint64_t, Error **);
_Static_assert(sizeof(HedgehogIOMMUTranslation) == 24, "IOMMU translation ABI");
_Static_assert(sizeof(HedgehogRAMAccessEvent) == 40, "RAM access ABI");
_Static_assert(__builtin_types_compatible_p(
    __typeof__(hedgehog_backend_map_ram_alias), hedgehog_ram_alias_sig),
    "native RAM alias ABI");
_Static_assert(__builtin_types_compatible_p(
    __typeof__(hedgehog_backend_map_iommu), hedgehog_iommu_map_sig),
    "native IOMMU aperture ABI");
_Static_assert(__builtin_types_compatible_p(
    __typeof__(hedgehog_backend_memory_topology), hedgehog_memory_topology_sig),
    "physical topology ABI");
_Static_assert(__builtin_types_compatible_p(
    __typeof__(hedgehog_backend_notify_ram_write), hedgehog_notify_ram_write_sig),
    "completed host RAM write ABI");

typedef bool hedgehog_exec_ranges_sig(HedgehogBackend *, bool,
                                      const HedgehogExecHookRange *, size_t,
                                      Error **);
_Static_assert(sizeof(HedgehogExecHookRange) == 16, "execution-hook range ABI");
_Static_assert(offsetof(HedgehogExecHookRange, end) == 8,
               "execution-hook upper-bound ABI");
_Static_assert(__builtin_types_compatible_p(
    __typeof__(hedgehog_backend_set_exec_hook_ranges),
    hedgehog_exec_ranges_sig), "execution-hook filter signature");

typedef bool hedgehog_set_aarch32_nsacr_sig(HedgehogBackend *, uint32_t,
                                          Error **);
typedef bool hedgehog_aarch32_fp_access_state_sig(HedgehogBackend *, uint32_t *,
                                                Error **);
typedef HedgehogRunResult hedgehog_run_interruptible_sig(HedgehogBackend *,
                                                        uint64_t, int *);
_Static_assert(__builtin_types_compatible_p(
    __typeof__(hedgehog_backend_set_aarch32_nsacr),
    hedgehog_set_aarch32_nsacr_sig), "AArch32 NSACR setup ABI");
_Static_assert(__builtin_types_compatible_p(
    __typeof__(hedgehog_backend_aarch32_fp_access_state),
    hedgehog_aarch32_fp_access_state_sig), "AArch32 FP access observation ABI");
_Static_assert(__builtin_types_compatible_p(
    __typeof__(hedgehog_backend_run_interruptible),
    hedgehog_run_interruptible_sig), "interruptible finite run ABI");

typedef int hedgehog_reg_read_sig(HedgehogBackend *uc, int regno,
                                 uint8_t *buf, size_t buf_size,
                                 Error **errp);
typedef bool hedgehog_stored_cpreg_get_sig(
    HedgehogBackend *, HedgehogAArch64CPRegState *, size_t, size_t *, Error **);
typedef bool hedgehog_stored_cpreg_restore_sig(
    HedgehogBackend *, uint32_t, const HedgehogAArch64CPRegState *, size_t,
    Error **);
_Static_assert(sizeof(HedgehogAArch64CPRegState) == 40,
               "stored CPREG entry size mismatch");
_Static_assert(offsetof(HedgehogAArch64CPRegState, reset_value) == 24,
               "stored CPREG reset value offset mismatch");
_Static_assert(offsetof(HedgehogAArch64CPRegState, value) == 32,
               "stored CPREG live value offset mismatch");
_Static_assert(__builtin_types_compatible_p(
                   __typeof__(hedgehog_backend_aarch64_cp_reg_state),
                   hedgehog_stored_cpreg_get_sig), "stored CPREG getter ABI");
_Static_assert(__builtin_types_compatible_p(
                   __typeof__(hedgehog_backend_validate_aarch64_cp_reg_state),
                   hedgehog_stored_cpreg_restore_sig),
               "stored CPREG validation ABI");
_Static_assert(__builtin_types_compatible_p(
                   __typeof__(hedgehog_backend_restore_aarch64_cp_reg_state),
                   hedgehog_stored_cpreg_restore_sig),
               "stored CPREG restore ABI");
typedef int hedgehog_reg_write_sig(HedgehogBackend *uc, int regno,
                                  const uint8_t *buf, size_t buf_size,
                                  Error **errp);
typedef bool hedgehog_map_ram_ptr_sig(HedgehogBackend *uc, const char *name,
                                      hwaddr addr, uint64_t size, void *ptr,
                                      Error **errp);
typedef bool hedgehog_chardev_add_sig(const char *id, const char *uri,
                                      Error **errp);
typedef bool hedgehog_bind_property_sig(const char *object_path,
                                        const char *property,
                                        const char *value,
                                        Error **errp);
typedef bool hedgehog_chardev_attach_serial_sig(int index, const char *id,
                                                Error **errp);
typedef int hedgehog_chardev_get_endpoint_sig(const char *id, char *buf,
                                              size_t buf_size, Error **errp);
typedef int hedgehog_poll_events_sig(bool blocking, Error **errp);
typedef HedgehogBackend *hedgehog_new_with_machine_sig(const char *cpu_type,
                                                      const char *machine_type,
                                                      Error **errp);
typedef void hedgehog_stop_sig(HedgehogBackend *uc);
typedef void hedgehog_reset_stop_sig(HedgehogBackend *uc);
typedef bool hedgehog_clear_exclusive_reservation_sig(HedgehogBackend *uc,
                                                      Error **errp);
typedef HedgehogBackend *hedgehog_new_cpus_sig(const char *configuration,
                                                Error **errp);
typedef unsigned hedgehog_cpu_count_sig(HedgehogBackend *uc);
typedef HedgehogBackend *hedgehog_cpu_view_sig(HedgehogBackend *uc,
                                                unsigned index);
typedef int hedgehog_current_cpu_index_sig(HedgehogBackend *uc);
typedef bool hedgehog_request_cpu_power_sig(HedgehogBackend *uc,
                                             bool powered_on, bool reset,
                                             Error **errp);
typedef bool hedgehog_cpu_power_state_sig(HedgehogBackend *uc,
                                           HedgehogCPUPowerState *state,
                                           Error **errp);
typedef bool hedgehog_cpu_control_state_sig(HedgehogBackend *uc,
                                             const HedgehogCPUPowerState *state,
                                             Error **errp);
typedef bool hedgehog_arm_cpu_identity_sig(HedgehogBackend *uc,
                                            HedgehogArmCPUIdentity *state,
                                            size_t state_size,
                                            Error **errp);
typedef bool hedgehog_arm_cpu_identity_token_sig(
    HedgehogBackend *uc, const HedgehogArmCPUIdentity *state, Error **errp);

_Static_assert(__builtin_types_compatible_p(
    __typeof__(hedgehog_backend_new_cpus), hedgehog_new_cpus_sig),
    "CPU group creation signature");
_Static_assert(__builtin_types_compatible_p(
    __typeof__(hedgehog_backend_cpu_count), hedgehog_cpu_count_sig),
    "CPU group count signature");
_Static_assert(__builtin_types_compatible_p(
    __typeof__(hedgehog_backend_cpu_view), hedgehog_cpu_view_sig),
    "CPU borrowed view signature");
_Static_assert(__builtin_types_compatible_p(
    __typeof__(hedgehog_backend_current_cpu_index),
    hedgehog_current_cpu_index_sig),
    "CPU callback source signature");
_Static_assert(__builtin_types_compatible_p(
    __typeof__(hedgehog_backend_request_cpu_power),
    hedgehog_request_cpu_power_sig),
    "CPU queued power signature");
_Static_assert(__builtin_types_compatible_p(
    __typeof__(hedgehog_backend_cpu_power_state), hedgehog_cpu_power_state_sig),
    "CPU power observation signature");
_Static_assert(__builtin_types_compatible_p(
    __typeof__(hedgehog_backend_restore_cpu_control_state),
    hedgehog_cpu_control_state_sig), "CPU control restore signature");
_Static_assert(__builtin_types_compatible_p(
    __typeof__(hedgehog_backend_validate_cpu_control_state),
    hedgehog_cpu_control_state_sig), "CPU control preflight signature");
_Static_assert(sizeof(HedgehogCPUPowerState) == 56, "CPU power packet size");
_Static_assert(offsetof(HedgehogCPUPowerState, instruction_count) == 32,
               "CPU power packet counter alignment");
_Static_assert(__builtin_types_compatible_p(
    __typeof__(hedgehog_backend_arm_cpu_identity),
    hedgehog_arm_cpu_identity_sig), "ARM CPU identity observation signature");
_Static_assert(sizeof(HedgehogArmCPUIdentity) == 48,
               "ARM CPU identity packet size");
_Static_assert(__builtin_types_compatible_p(
    __typeof__(hedgehog_backend_validate_arm_cpu_identity),
    hedgehog_arm_cpu_identity_token_sig), "ARM identity preflight signature");
_Static_assert(__builtin_types_compatible_p(
    __typeof__(hedgehog_backend_restore_arm_virtual_identity),
    hedgehog_arm_cpu_identity_token_sig),
    "ARM virtual identity restore signature");

_Static_assert(__builtin_types_compatible_p(
    __typeof__(hedgehog_backend_clear_exclusive_reservation),
    hedgehog_clear_exclusive_reservation_sig),
    "exclusive reservation clear signature");
typedef bool hedgehog_set_hard_interrupt_sig(HedgehogBackend *uc,
                                             bool asserted,
                                             Error **errp);
typedef void hedgehog_set_invalid_insn_hook_sig(
    HedgehogBackend *uc,
    HedgehogInvalidInsnHookFunc hook_fn,
    void *opaque);
typedef bool hedgehog_set_instruction_markers_sig(
    HedgehogBackend *uc, const vaddr *markers, size_t marker_count,
    HedgehogExecHookFunc hook_fn, void *opaque, Error **errp);
typedef bool hedgehog_set_instruction_marker_aarch64_gpr_filter_sig(
    HedgehogBackend *uc, vaddr marker, unsigned gpr_index, uint64_t mask,
    uint64_t expected, Error **errp);
typedef bool hedgehog_set_write_watchpoint_sig(
    HedgehogBackend *uc, vaddr address, vaddr length,
    HedgehogExecHookFunc hook_fn, void *opaque, Error **errp);
typedef bool hedgehog_get_last_write_watchpoint_address_sig(
    HedgehogBackend *uc, vaddr *address);
typedef bool hedgehog_set_dirty_ram_tracking_sig(
    HedgehogBackend *uc, bool enabled, Error **errp);
typedef bool hedgehog_collect_dirty_ram_pages_sig(
    HedgehogBackend *uc, hwaddr *pages, size_t capacity, size_t *count,
    bool nonzero_only, bool clear, Error **errp);
typedef bool hedgehog_arm_diagnostics_v2_sig(
    HedgehogBackend *uc, HedgehogArmDiagnosticsV2 *diagnostics,
    size_t diagnostics_size, Error **errp);
typedef bool hedgehog_restore_arm_execution_state_sig(
    HedgehogBackend *uc, const HedgehogArmExecutionState *state,
    Error **errp);
typedef bool hedgehog_set_invalid_mem_diagnostic_capture_sig(
    HedgehogBackend *uc, bool enabled, Error **errp);
typedef bool hedgehog_get_last_invalid_mem_diagnostic_sig(
    HedgehogBackend *uc, HedgehogInvalidMemInfo *info);
typedef bool hedgehog_set_aarch64_reset_state_sig(HedgehogBackend *uc,
                                                  unsigned current_el,
                                                  bool secure,
                                                  Error **errp);
typedef bool hedgehog_add_aarch64_cp_reg_sig(
    HedgehogBackend *uc, unsigned opc0, unsigned opc1, unsigned crn,
    unsigned crm, unsigned opc2, unsigned min_el, bool readable,
    bool writable, uint64_t reset_value, Error **errp);
typedef bool hedgehog_set_aarch64_cp_reg_value_sig(
    HedgehogBackend *uc, unsigned opc0, unsigned opc1, unsigned crn,
    unsigned crm, unsigned opc2, uint64_t reset_value, uint64_t value,
    Error **errp);
typedef bool hedgehog_arm_diagnostics_sig(HedgehogBackend *uc,
                                          HedgehogArmDiagnostics *diagnostics,
                                          Error **errp);
typedef bool hedgehog_connect_system_call_observer_sig(
    HedgehogBackend *uc, HedgehogSystemCallObserverFunc callback,
    void *opaque, Error **errp);
typedef bool hedgehog_connect_cpu_wait_observer_sig(
    HedgehogBackend *uc, HedgehogCPUWaitObserverFunc callback,
    void *opaque, Error **errp);
typedef bool hedgehog_connect_cpu_reset_observer_sig(
    HedgehogBackend *uc, HedgehogCPUResetObserverFunc callback,
    void *opaque, Error **errp);
typedef bool hedgehog_request_cpu_reset_sig(HedgehogBackend *uc,
                                            Error **errp);
typedef bool hedgehog_configure_clock_sig(uint64_t domain, uint64_t epoch,
                                          unsigned shift, Error **errp);
typedef bool hedgehog_clock_state_sig(HedgehogBackend *uc,
                                      HedgehogDeterministicClockState *state,
                                      Error **errp);
typedef bool hedgehog_clock_restore_sig(
    HedgehogBackend *uc, const HedgehogDeterministicClockState *state,
    Error **errp);
typedef bool hedgehog_clock_external_sig(HedgehogBackend *uc, uint64_t count,
                                         Error **errp);
typedef bool hedgehog_clock_idle_sig(HedgehogBackend *uc, int64_t deadline,
                                     bool *advanced, Error **errp);
typedef bool hedgehog_arm_wait_capture_sig(HedgehogBackend *uc,
                                          HedgehogArmWaitState *state,
                                          Error **errp);
typedef bool hedgehog_arm_wait_restore_sig(HedgehogBackend *uc,
                                          const HedgehogArmWaitState *state,
                                          Error **errp);

_Static_assert(sizeof(HedgehogArmWaitState) == 80, "ARM wait-state size ABI");
_Static_assert(HEDGEHOG_ARM_WAIT_STATE_VERSION == 1, "ARM wait version ABI");
_Static_assert(HEDGEHOG_ARM_WAIT_INTERRUPT_MASK == 0x1b5e,
               "ARM wait request ABI");
_Static_assert(HEDGEHOG_ARM_WAIT_IRQ_LINE_MASK == 0x125a, "ARM wait line ABI");
_Static_assert(__builtin_types_compatible_p(
    __typeof__(hedgehog_backend_arm_wait_state), hedgehog_arm_wait_capture_sig),
    "ARM wait-state capture signature");
_Static_assert(__builtin_types_compatible_p(
    __typeof__(hedgehog_backend_validate_arm_wait_state),
    hedgehog_arm_wait_restore_sig), "ARM wait-state validation signature");
_Static_assert(__builtin_types_compatible_p(
    __typeof__(hedgehog_backend_restore_arm_wait_configuration),
    hedgehog_arm_wait_restore_sig), "ARM wait-configuration restore signature");
_Static_assert(__builtin_types_compatible_p(
    __typeof__(hedgehog_backend_restore_arm_wait_state),
    hedgehog_arm_wait_restore_sig), "ARM wait-state restore signature");

_Static_assert(__builtin_types_compatible_p(
    __typeof__(hedgehog_backend_configure_deterministic_clock),
    hedgehog_configure_clock_sig), "deterministic clock configure ABI");
_Static_assert(__builtin_types_compatible_p(
    __typeof__(hedgehog_backend_deterministic_clock_state),
    hedgehog_clock_state_sig), "deterministic clock observation ABI");
_Static_assert(__builtin_types_compatible_p(
    __typeof__(hedgehog_backend_validate_deterministic_clock),
    hedgehog_clock_restore_sig), "deterministic clock validation ABI");
_Static_assert(__builtin_types_compatible_p(
    __typeof__(hedgehog_backend_restore_deterministic_clock),
    hedgehog_clock_restore_sig), "deterministic clock restore ABI");
_Static_assert(__builtin_types_compatible_p(
    __typeof__(hedgehog_backend_advance_external_clock),
    hedgehog_clock_external_sig), "deterministic external execution ABI");
_Static_assert(__builtin_types_compatible_p(
    __typeof__(hedgehog_backend_advance_idle_clock),
    hedgehog_clock_idle_sig), "deterministic idle ABI");

_Static_assert(__builtin_types_compatible_p(__typeof__(hedgehog_backend_reg_read),
                                            hedgehog_reg_read_sig),
               "hedgehog_backend_reg_read signature mismatch");
_Static_assert(__builtin_types_compatible_p(
                   __typeof__(hedgehog_backend_reg_size),
                   int (HedgehogBackend *, int, Error **)),
               "hedgehog_backend_reg_size signature mismatch");
_Static_assert(__builtin_types_compatible_p(__typeof__(hedgehog_backend_reg_write),
                                            hedgehog_reg_write_sig),
               "hedgehog_backend_reg_write signature mismatch");
_Static_assert(__builtin_types_compatible_p(
                   __typeof__(hedgehog_backend_map_ram_ptr),
                   hedgehog_map_ram_ptr_sig),
               "hedgehog_backend_map_ram_ptr signature mismatch");
_Static_assert(__builtin_types_compatible_p(__typeof__(hedgehog_backend_chardev_add),
                                            hedgehog_chardev_add_sig),
               "hedgehog_backend_chardev_add signature mismatch");
_Static_assert(__builtin_types_compatible_p(__typeof__(hedgehog_backend_bind_property),
                                            hedgehog_bind_property_sig),
               "hedgehog_backend_bind_property signature mismatch");
_Static_assert(__builtin_types_compatible_p(
                   __typeof__(hedgehog_backend_chardev_attach_serial),
                   hedgehog_chardev_attach_serial_sig),
               "hedgehog_backend_chardev_attach_serial signature mismatch");
_Static_assert(__builtin_types_compatible_p(
                   __typeof__(hedgehog_backend_chardev_get_endpoint),
                   hedgehog_chardev_get_endpoint_sig),
               "hedgehog_backend_chardev_get_endpoint signature mismatch");
_Static_assert(__builtin_types_compatible_p(__typeof__(hedgehog_backend_poll_events),
                                            hedgehog_poll_events_sig),
               "hedgehog_backend_poll_events signature mismatch");
_Static_assert(__builtin_types_compatible_p(
                   __typeof__(hedgehog_backend_new_with_machine),
                   hedgehog_new_with_machine_sig),
               "hedgehog_backend_new_with_machine signature mismatch");
_Static_assert(__builtin_types_compatible_p(__typeof__(hedgehog_backend_stop),
                                            hedgehog_stop_sig),
               "hedgehog_backend_stop signature mismatch");
_Static_assert(__builtin_types_compatible_p(
                   __typeof__(hedgehog_backend_reset_stop),
                   hedgehog_reset_stop_sig),
               "hedgehog_backend_reset_stop signature mismatch");
_Static_assert(__builtin_types_compatible_p(
                   __typeof__(hedgehog_backend_set_hard_interrupt),
                   hedgehog_set_hard_interrupt_sig),
               "hedgehog_backend_set_hard_interrupt signature mismatch");
_Static_assert(__builtin_types_compatible_p(
                   __typeof__(hedgehog_backend_set_invalid_insn_hook),
                   hedgehog_set_invalid_insn_hook_sig),
               "hedgehog_backend_set_invalid_insn_hook signature mismatch");
_Static_assert(__builtin_types_compatible_p(
                   __typeof__(hedgehog_backend_set_instruction_markers),
                   hedgehog_set_instruction_markers_sig),
               "hedgehog_backend_set_instruction_markers signature mismatch");
_Static_assert(__builtin_types_compatible_p(
                   __typeof__(hedgehog_backend_set_instruction_marker_aarch64_gpr_filter),
                   hedgehog_set_instruction_marker_aarch64_gpr_filter_sig),
               "hedgehog_backend_set_instruction_marker_aarch64_gpr_filter signature mismatch");
_Static_assert(__builtin_types_compatible_p(
                   __typeof__(hedgehog_backend_set_write_watchpoint),
                   hedgehog_set_write_watchpoint_sig),
               "hedgehog_backend_set_write_watchpoint signature mismatch");
_Static_assert(__builtin_types_compatible_p(
                   __typeof__(hedgehog_backend_get_last_write_watchpoint_address),
                   hedgehog_get_last_write_watchpoint_address_sig),
               "hedgehog_backend_get_last_write_watchpoint_address signature mismatch");
_Static_assert(__builtin_types_compatible_p(
                   __typeof__(hedgehog_backend_set_dirty_ram_tracking),
                   hedgehog_set_dirty_ram_tracking_sig),
               "hedgehog_backend_set_dirty_ram_tracking signature mismatch");
_Static_assert(__builtin_types_compatible_p(
                   __typeof__(hedgehog_backend_collect_dirty_ram_pages),
                   hedgehog_collect_dirty_ram_pages_sig),
               "hedgehog_backend_collect_dirty_ram_pages signature mismatch");
_Static_assert(__builtin_types_compatible_p(
                   __typeof__(hedgehog_backend_arm_diagnostics_v2),
                   hedgehog_arm_diagnostics_v2_sig),
               "hedgehog_backend_arm_diagnostics_v2 signature mismatch");
_Static_assert(__builtin_types_compatible_p(
                   __typeof__(hedgehog_backend_restore_arm_execution_state),
                   hedgehog_restore_arm_execution_state_sig),
               "hedgehog_backend_restore_arm_execution_state signature mismatch");
_Static_assert(__builtin_types_compatible_p(
                   __typeof__(hedgehog_backend_set_invalid_mem_diagnostic_capture),
                   hedgehog_set_invalid_mem_diagnostic_capture_sig),
               "hedgehog_backend_set_invalid_mem_diagnostic_capture signature mismatch");
_Static_assert(__builtin_types_compatible_p(
                   __typeof__(hedgehog_backend_get_last_invalid_mem_diagnostic),
                   hedgehog_get_last_invalid_mem_diagnostic_sig),
               "hedgehog_backend_get_last_invalid_mem_diagnostic signature mismatch");
_Static_assert(__builtin_types_compatible_p(
                   __typeof__(hedgehog_backend_set_aarch64_reset_state),
                   hedgehog_set_aarch64_reset_state_sig),
               "hedgehog_backend_set_aarch64_reset_state signature mismatch");
_Static_assert(__builtin_types_compatible_p(
                   __typeof__(hedgehog_backend_add_aarch64_cp_reg),
                   hedgehog_add_aarch64_cp_reg_sig),
               "hedgehog_backend_add_aarch64_cp_reg signature mismatch");
_Static_assert(__builtin_types_compatible_p(
                   __typeof__(hedgehog_backend_set_aarch64_cp_reg_value),
                   hedgehog_set_aarch64_cp_reg_value_sig),
               "hedgehog_backend_set_aarch64_cp_reg_value signature mismatch");
_Static_assert(__builtin_types_compatible_p(
                   __typeof__(hedgehog_backend_arm_diagnostics),
                   hedgehog_arm_diagnostics_sig),
               "hedgehog_backend_arm_diagnostics signature mismatch");
_Static_assert(__builtin_types_compatible_p(
                   __typeof__(hedgehog_backend_connect_system_call_observer),
                   hedgehog_connect_system_call_observer_sig),
               "hedgehog_backend_connect_system_call_observer signature mismatch");
_Static_assert(__builtin_types_compatible_p(
                   __typeof__(hedgehog_backend_connect_cpu_wait_observer),
                   hedgehog_connect_cpu_wait_observer_sig),
               "hedgehog_backend_connect_cpu_wait_observer signature mismatch");
_Static_assert(__builtin_types_compatible_p(
                   __typeof__(hedgehog_backend_connect_cpu_reset_observer),
                   hedgehog_connect_cpu_reset_observer_sig),
               "hedgehog_backend_connect_cpu_reset_observer signature mismatch");
_Static_assert(__builtin_types_compatible_p(
                   __typeof__(hedgehog_backend_request_cpu_reset),
                   hedgehog_request_cpu_reset_sig),
               "hedgehog_backend_request_cpu_reset signature mismatch");
_Static_assert(offsetof(HedgehogArmDiagnostics, pc) == 0,
               "HedgehogArmDiagnostics.pc must stay first");
_Static_assert(sizeof(HedgehogArmDiagnostics) == 392,
               "legacy HedgehogArmDiagnostics size must remain stable");
_Static_assert(offsetof(HedgehogArmDiagnostics, scr_el3) == 16,
               "legacy HedgehogArmDiagnostics offsets must remain stable");
_Static_assert(offsetof(HedgehogArmDiagnosticsV2, ttbr0_el1) ==
               sizeof(HedgehogArmDiagnostics),
               "extended diagnostics must append to the legacy structure");
_Static_assert(offsetof(HedgehogArmDiagnostics, generic_timer_counter) >
               offsetof(HedgehogArmDiagnostics, exception_index),
               "generic timer diagnostics must append to CPU diagnostics");
_Static_assert(offsetof(HedgehogInvalidMemInfo, addr) == 0,
               "HedgehogInvalidMemInfo.addr must stay first");
_Static_assert(offsetof(HedgehogInvalidMemInfo, region_name) >
               offsetof(HedgehogInvalidMemInfo, region_valid),
               "HedgehogInvalidMemInfo validity fields must precede name");

static bool noop_exec_hook(HedgehogBackend *uc, vaddr pc, void *opaque)
{
    return uc != NULL || pc != 0 || opaque != NULL;
}

static bool noop_invalid_hook(HedgehogBackend *uc,
                              vaddr addr,
                              unsigned size,
                              HedgehogMemAccessType access_type,
                              MemTxResult response,
                              void *opaque)
{
    return uc != NULL || addr != 0 || size != 0 ||
           access_type != HEDGEHOG_MEM_ACCESS_READ ||
           response != MEMTX_OK || opaque != NULL;
}

static HedgehogInvalidInsnDisposition noop_invalid_insn_hook(
    HedgehogBackend *uc,
    const HedgehogInvalidInsnInfo *info,
    vaddr *next_pc,
    void *opaque)
{
    if (uc && info && next_pc && opaque) {
        *next_pc = info->pc + info->size;
        return HEDGEHOG_INVALID_INSN_CONTINUE;
    }
    return HEDGEHOG_INVALID_INSN_PASS;
}

static void noop_system_call_observer(
    void *opaque, const HedgehogSystemCallEvent *event)
{
    g_assert_true(opaque == NULL);
    g_assert_nonnull(event);
}

static void noop_cpu_wait_observer(
    void *opaque, const HedgehogCPUWaitEvent *event)
{
    g_assert_true(opaque == NULL);
    g_assert_nonnull(event);
}

static void noop_cpu_reset_observer(void *opaque)
{
    g_assert_true(opaque == NULL);
}

static void test_hedgehog_backend_api_constants(void)
{
    g_assert_cmpint(HEDGEHOG_RUN_BUDGET_EXHAUSTED, ==, 0);
    g_assert_cmpint(HEDGEHOG_RUN_STOP_REQUESTED, ==, 1);
    g_assert_cmpint(HEDGEHOG_RUN_HALTED, ==, 2);
    g_assert_cmpint(HEDGEHOG_RUN_EXCEPTION, ==, 3);
    g_assert_cmpint(HEDGEHOG_RUN_INVALID_MEMORY, ==, 4);

    g_assert_cmpint(HEDGEHOG_MEM_ACCESS_READ, ==, 0);
    g_assert_cmpint(HEDGEHOG_MEM_ACCESS_WRITE, ==, 1);
    g_assert_cmpint(HEDGEHOG_MEM_ACCESS_FETCH, ==, 2);

    g_assert_cmpint(HEDGEHOG_EXEC_STOP_REQUESTED, ==, 0);
    g_assert_cmpint(HEDGEHOG_EXEC_STOP_INVALID_MEMORY, ==, 1);

    g_assert_cmpint(HEDGEHOG_INVALID_INSN_PASS, ==, 0);
    g_assert_cmpint(HEDGEHOG_INVALID_INSN_CONTINUE, ==, 1);
    g_assert_cmpint(HEDGEHOG_INVALID_INSN_STOP, ==, 2);

    g_assert_cmpint(HEDGEHOG_SYSTEM_CALL_SVC, ==, 1);
    g_assert_cmpint(HEDGEHOG_SYSTEM_CALL_HVC, ==, 2);
    g_assert_cmpint(HEDGEHOG_SYSTEM_CALL_SMC, ==, 3);
    g_assert_cmpint(HEDGEHOG_SYSTEM_CALL_EVENT_REQUEST, ==, 1);
    g_assert_cmpint(HEDGEHOG_SYSTEM_CALL_EVENT_COMPLETE, ==, 2);
    g_assert_cmpint(HEDGEHOG_CPU_WAIT_WFI, ==, 1);
}

static void test_hedgehog_backend_api_types(void)
{
    HedgehogExecHookFunc exec_hook = noop_exec_hook;
    HedgehogInvalidMemHookFunc invalid_hook = noop_invalid_hook;
    HedgehogInvalidInsnHookFunc invalid_insn_hook = noop_invalid_insn_hook;
    HedgehogSystemCallObserverFunc observer = noop_system_call_observer;
    HedgehogCPUWaitObserverFunc cpu_wait_observer = noop_cpu_wait_observer;
    HedgehogCPUResetObserverFunc cpu_reset_observer = noop_cpu_reset_observer;
    HedgehogSystemCallEvent system_call = {
        .kind = HEDGEHOG_SYSTEM_CALL_SVC,
        .target_el = UINT32_MAX,
        .phase = HEDGEHOG_SYSTEM_CALL_EVENT_REQUEST,
    };
    HedgehogInvalidMemInfo info = {
        .addr = 0x1000,
        .physical_address = 0x2000,
        .region_base = 0,
        .size = 4,
        .mmu_idx = 3,
        .access_type = HEDGEHOG_MEM_ACCESS_FETCH,
        .response = MEMTX_DECODE_ERROR,
        .translation_valid = true,
        .region_valid = true,
        .region_name = "unassigned",
    };
    HedgehogCPUWaitEvent cpu_wait = {
        .pc = 0x1234,
        .current_el = 3,
        .kind = HEDGEHOG_CPU_WAIT_WFI,
    };

    g_assert_true(exec_hook != NULL);
    g_assert_true(invalid_hook != NULL);
    g_assert_true(invalid_insn_hook != NULL);
    g_assert_true(observer != NULL);
    g_assert_true(cpu_wait_observer != NULL);
    g_assert_true(cpu_reset_observer != NULL);
    g_assert_cmpint(system_call.kind, ==, HEDGEHOG_SYSTEM_CALL_SVC);
    g_assert_cmpuint(system_call.target_el, ==, UINT32_MAX);
    g_assert_cmpint(system_call.phase, ==, HEDGEHOG_SYSTEM_CALL_EVENT_REQUEST);
    g_assert_cmphex(info.addr, ==, 0x1000);
    g_assert_cmphex(info.physical_address, ==, 0x2000);
    g_assert_cmphex(info.region_base, ==, 0);
    g_assert_cmpuint(info.size, ==, 4);
    g_assert_cmpint(info.mmu_idx, ==, 3);
    g_assert_cmpint(info.access_type, ==, HEDGEHOG_MEM_ACCESS_FETCH);
    g_assert_cmpint(info.response, ==, MEMTX_DECODE_ERROR);
    g_assert_true(info.translation_valid);
    g_assert_true(info.region_valid);
    g_assert_cmpstr(info.region_name, ==, "unassigned");
    g_assert_cmphex(cpu_wait.pc, ==, 0x1234);
    g_assert_cmpuint(cpu_wait.current_el, ==, 3);
    g_assert_cmpint(cpu_wait.kind, ==, HEDGEHOG_CPU_WAIT_WFI);
}

static void test_hedgehog_observer_state_types(void)
{
    g_assert_cmpuint(sizeof(HedgehogSystemCallObserverState), ==, 24);
    g_assert_cmpuint(sizeof(HedgehogSystemCallObserverCore), ==, 48);
    g_assert_cmpuint(sizeof(HedgehogSystemCallPendingRecord), ==, 120);
    g_assert_cmpuint(sizeof(HedgehogSystemCallRequestStatus), ==, 176);
    g_assert_cmpuint(offsetof(HedgehogSystemCallObserverCore,
                             observer_sequence), ==, 16);
    g_assert_cmpuint(offsetof(HedgehogSystemCallRequestStatus, pending),
                     ==, 56);
    g_assert_cmpuint(HEDGEHOG_SYSTEM_CALL_OBSERVER_STATE_VERSION, ==, 1);
    g_assert_cmpuint(HEDGEHOG_SYSTEM_CALL_OBSERVER_MAX_PENDING, ==, 4096);
}

int main(int argc, char **argv)
{
    g_test_init(&argc, &argv, NULL);

    g_test_add_func("/hedgehog-backend/api/constants",
                    test_hedgehog_backend_api_constants);
    g_test_add_func("/hedgehog-backend/api/types",
                    test_hedgehog_backend_api_types);

    g_test_add_func("/hedgehog-backend/api/observer-state",
                    test_hedgehog_observer_state_types);

    return g_test_run();
}
