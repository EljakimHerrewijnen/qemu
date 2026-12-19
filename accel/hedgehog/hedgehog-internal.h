/*
 * Hedgehog target architecture adapter
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef ACCEL_HEDGEHOG_INTERNAL_H
#define ACCEL_HEDGEHOG_INTERNAL_H

#include "hw/core/cpu.h"
#include "system/hedgehog-backend.h"

typedef struct HedgehogArchOps {
    bool (*set_aarch32_nsacr)(CPUState *cpu, uint32_t value, Error **errp);
    bool (*aarch32_fp_access_state)(CPUState *cpu, uint32_t values[3],
                                    Error **errp);
    bool (*set_arm_security)(CPUState *cpu, bool secure, Error **errp);
    bool (*set_arm_vector)(CPUState *cpu, bool monitor, uint32_t address, Error **errp);
    bool (*get_invalid_insn)(CPUState *cpu, int exception_index,
                             HedgehogInvalidInsnInfo *info);
    bool (*apply_aarch64_reset_state)(CPUState *cpu, unsigned current_el,
                                      bool secure, Error **errp);
    bool (*add_aarch64_cp_reg)(CPUState *cpu, unsigned opc0,
                               unsigned opc1, unsigned crn, unsigned crm,
                               unsigned opc2, unsigned min_el,
                               bool readable, bool writable,
                               uint64_t reset_value, Error **errp);
    bool (*set_aarch64_cp_reg_value)(CPUState *cpu, unsigned opc0,
                                     unsigned opc1, unsigned crn,
                                     unsigned crm, unsigned opc2,
                                     uint64_t reset_value, uint64_t value,
                                     Error **errp);
    bool (*aarch64_cp_reg_state)(CPUState *cpu,
                                HedgehogAArch64CPRegState *registers,
                                size_t capacity, size_t *count, Error **errp);
    bool (*validate_aarch64_cp_reg_state)(
        CPUState *cpu, const HedgehogAArch64CPRegState *registers,
        size_t count, Error **errp);
    bool (*restore_aarch64_cp_reg_state)(
        CPUState *cpu, const HedgehogAArch64CPRegState *registers,
        size_t count, Error **errp);
    void (*release_cpu)(CPUState *cpu);
    bool (*arm_diagnostics)(CPUState *cpu,
                            HedgehogArmDiagnosticsV2 *diagnostics,
                            Error **errp);
    bool (*restore_arm_generic_timers)(
        CPUState *cpu, const HedgehogArmGenericTimerState *state,
        Error **errp);
    bool (*restore_arm_execution_state)(
        CPUState *cpu, const HedgehogArmExecutionState *state,
        Error **errp);
    bool (*clear_exclusive_reservation)(CPUState *cpu, Error **errp);
    bool (*coherent_ram_supported)(CPUState *cpu, Error **errp);
    void (*record_exclusive_ram)(CPUState *cpu, uint64_t ram_addr,
                                 uint32_t size);
    bool (*invalidate_exclusive_ram)(CPUState *cpu, uint64_t ram_addr,
                                     uint64_t size);
    bool (*aarch32_cpu_state)(CPUState *cpu, uint8_t *data, size_t capacity,
                              size_t *size, Error **errp);
    bool (*aarch32_instruction_view)(CPUState *cpu,
                                     HedgehogAArch32InstructionView *view,
                                     Error **errp);
    bool (*aarch32_ram_word_view)(CPUState *cpu, uint32_t address,
                                  HedgehogAArch32RAMWordView *view,
                                  Error **errp);
    bool (*apply_aarch32_cpu_state)(HedgehogBackend *backend, CPUState *cpu,
                                    const uint8_t *data, size_t size,
                                    bool restore, Error **errp);
    bool (*arm_wait_state)(CPUState *cpu, HedgehogArmWaitState *state,
                           Error **errp);
    bool (*validate_arm_wait_state)(CPUState *cpu,
                                    const HedgehogArmWaitState *state,
                                    Error **errp);
    bool (*restore_arm_wait_configuration)(CPUState *cpu,
                                           const HedgehogArmWaitState *state,
                                           Error **errp);
    bool (*restore_arm_wait_state)(CPUState *cpu,
                                   const HedgehogArmWaitState *state,
                                   Error **errp);
    /* Read-only host-side diagnostic filter support. */
    bool (*read_aarch64_gpr)(CPUState *cpu, unsigned index,
                             uint64_t *value);
    bool (*cpu_powered_on)(CPUState *cpu);
    bool (*set_cpu_power)(CPUState *cpu, bool powered_on, Error **errp);
    bool (*arm_cpu_identity)(CPUState *cpu, HedgehogArmCPUIdentity *state,
                             Error **errp);
    bool (*restore_arm_virtual_identity)(CPUState *cpu, uint64_t vmpidr,
                                         uint64_t vpidr, Error **errp);
} HedgehogArchOps;

const HedgehogArchOps *hedgehog_arch_ops(void);

bool hedgehog_arm_aarch32_cpu_state(CPUState *cpu, uint8_t *data,
                                    size_t capacity, size_t *size,
                                    Error **errp);
bool hedgehog_arm_apply_aarch32_cpu_state(HedgehogBackend *backend,
                                          CPUState *cpu, const uint8_t *data,
                                          size_t size, bool restore,
                                          Error **errp);

#endif
