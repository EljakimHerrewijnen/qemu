/*
 * ARM target adapter for the Hedgehog embedding backend
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "qemu/osdep.h"
#include "exec/icount.h"
#include "exec/cpu-interrupt.h"

#include "qemu/atomic.h"
#include "qemu/main-loop.h"
#include "qemu/timer.h"
#include "exec/cputlb.h"
#include "exec/tb-flush.h"
#include "system/cpu-timers.h"
#include "hw/core/cpu.h"
#include "target/arm/cpu.h"
#include "target/arm/cpregs.h"
#include "target/arm/internals.h"
#include "target/arm/arm-powerctl.h"

#include "hedgehog-internal.h"

typedef struct HedgehogArmCPRegState {
    uint32_t key;
    uint64_t reset_value;
    uint64_t value;
} HedgehogArmCPRegState;

static GHashTable *hedgehog_arm_cpreg_banks;

static GHashTable *hedgehog_arm_cpreg_bank(ARMCPU *cpu, bool create)
{
    GHashTable *bank;

    if (!hedgehog_arm_cpreg_banks) {
        if (!create) {
            return NULL;
        }
        hedgehog_arm_cpreg_banks = g_hash_table_new_full(
            g_direct_hash, g_direct_equal, NULL,
            (GDestroyNotify)g_hash_table_unref);
    }

    bank = g_hash_table_lookup(hedgehog_arm_cpreg_banks, cpu);
    if (!bank && create) {
        bank = g_hash_table_new_full(g_direct_hash, g_direct_equal,
                                     NULL, g_free);
        g_hash_table_insert(hedgehog_arm_cpreg_banks, cpu, bank);
    }
    return bank;
}

static uint32_t hedgehog_arm_cpreg_key(const ARMCPRegInfo *ri)
{
    return ENCODE_AA64_CP_REG(ri->opc0, ri->opc1, ri->crn, ri->crm,
                              ri->opc2);
}

static HedgehogArmCPRegState *hedgehog_arm_cpreg_state(
    CPUARMState *env, const ARMCPRegInfo *ri)
{
    GHashTable *bank = hedgehog_arm_cpreg_bank(env_archcpu(env), false);

    return bank ? g_hash_table_lookup(
                      bank, GUINT_TO_POINTER(hedgehog_arm_cpreg_key(ri)))
                : NULL;
}

static void hedgehog_arm_sync_cpreg_semantics(ARMCPU *cpu, uint32_t key,
                                               uint64_t value)
{
    CPUARMState *env = &cpu->env;

    if (key == ENCODE_AA64_CP_REG(3, 0, 0, 0, 5)) {
        cpu->mp_affinity = value;
    } else if (key == ENCODE_AA64_CP_REG(3, 3, 0, 0, 1)) {
        cpu->ctr = value;
    } else if (key == ENCODE_AA64_CP_REG(3, 3, 14, 0, 0)) {
        cpu->gt_cntfrq_hz = value;
        env->cp15.c14_cntfrq = value;
        /* Host setup/reset only: counter and timer conversions must agree.
         * Guest CNTFRQ writes change the register, not the physical clock.
         * Reset also cancels timers in gt_timer_reset; cancel here before
         * rescaling so CPREG reset iteration order cannot retain old units.
         */
        for (unsigned i = 0; i < ARRAY_SIZE(cpu->gt_timer); i++) {
            if (cpu->gt_timer[i]) {
                timer_del(cpu->gt_timer[i]);
                cpu->gt_timer[i]->scale = gt_cntfrq_period_ns(cpu);
            }
        }
    }
}

static uint64_t hedgehog_arm_cpreg_read(CPUARMState *env,
                                         const ARMCPRegInfo *ri)
{
    HedgehogArmCPRegState *state = hedgehog_arm_cpreg_state(env, ri);

    g_assert(state);
    return state->value;
}

static void hedgehog_arm_cpreg_write(CPUARMState *env,
                                      const ARMCPRegInfo *ri,
                                      uint64_t value)
{
    HedgehogArmCPRegState *state = hedgehog_arm_cpreg_state(env, ri);

    g_assert(state);
    state->value = value;
}

static void hedgehog_arm_cpreg_reset(CPUARMState *env,
                                      const ARMCPRegInfo *ri)
{
    HedgehogArmCPRegState *state = hedgehog_arm_cpreg_state(env, ri);

    g_assert(state);
    state->value = state->reset_value;
    hedgehog_arm_sync_cpreg_semantics(env_archcpu(env), state->key,
                                      state->reset_value);
}

static bool hedgehog_arm_validate_cpreg_tuple(unsigned opc0, unsigned opc1,
                                               unsigned crn, unsigned crm,
                                               unsigned opc2, Error **errp)
{
    if (opc0 > 3 || opc1 > 7 || crn > 15 || crm > 15 || opc2 > 7) {
        error_setg(errp,
                   "invalid AArch64 CPREG tuple (%u,%u,%u,%u,%u)",
                   opc0, opc1, crn, crm, opc2);
        return false;
    }
    return true;
}

static CPAccessRights hedgehog_arm_cpreg_access(unsigned min_el,
                                                 bool readable,
                                                 bool writable)
{
    static const CPAccessRights read_access[] = {
        PL0_R, PL1_R, PL2_R, PL3_R,
    };
    static const CPAccessRights write_access[] = {
        PL0_W, PL1_W, PL2_W, PL3_W,
    };

    return (readable ? read_access[min_el] : 0) |
           (writable ? write_access[min_el] : 0);
}

static bool hedgehog_arm_define_cpreg(CPUState *cpu, unsigned opc0,
                                       unsigned opc1, unsigned crn,
                                       unsigned crm, unsigned opc2,
                                       CPAccessRights access,
                                       uint64_t reset_value, uint64_t value,
                                       bool override_existing, Error **errp)
{
    ARMCPU *arm_cpu;
    CPUARMState *env;
    const ARMCPRegInfo *existing;
    HedgehogArmCPRegState *state;
    GHashTable *bank;
    uint32_t key;
    g_autofree char *name = NULL;
    ARMCPRegInfo reg = { 0 };

    if (!object_dynamic_cast(OBJECT(cpu), TYPE_ARM_CPU)) {
        error_setg(errp, "AArch64 CPREG configuration requires an ARM CPU");
        return false;
    }
    arm_cpu = ARM_CPU(cpu);
    env = &arm_cpu->env;
    if (!arm_feature(env, ARM_FEATURE_AARCH64) || !env->aarch64) {
        error_setg(errp, "AArch64 CPREG configuration requires an AArch64 CPU");
        return false;
    }
    if (!hedgehog_arm_validate_cpreg_tuple(opc0, opc1, crn, crm, opc2,
                                           errp)) {
        return false;
    }

    key = ENCODE_AA64_CP_REG(opc0, opc1, crn, crm, opc2);
    if (key == ENCODE_AA64_CP_REG(3, 3, 14, 0, 0) &&
        (reset_value == 0 || value == 0)) {
        error_setg(errp, "AArch64 host CNTFRQ frequency must be nonzero");
        return false;
    }
    existing = get_arm_cp_reginfo(arm_cpu->cp_regs, key);
    if ((override_existing && !existing) ||
        (!override_existing && existing)) {
        if (override_existing) {
            error_setg(errp,
                       "AArch64 CPREG tuple (%u,%u,%u,%u,%u) is not defined",
                       opc0, opc1, crn, crm, opc2);
        } else {
            error_setg(errp,
                       "AArch64 CPREG tuple (%u,%u,%u,%u,%u) is already defined",
                       opc0, opc1, crn, crm, opc2);
        }
        return false;
    }

    bank = hedgehog_arm_cpreg_bank(arm_cpu, true);
    state = g_new0(HedgehogArmCPRegState, 1);
    state->key = key;
    state->reset_value = reset_value;
    state->value = value;
    g_hash_table_replace(bank, GUINT_TO_POINTER(key), state);

    name = g_strdup_printf("hedgehog-aarch64-cpreg-s%u_%u_c%u_c%u_%u",
                           opc0, opc1, crn, crm, opc2);
    reg.name = name;
    reg.state = ARM_CP_STATE_AA64;
    reg.opc0 = opc0;
    reg.opc1 = opc1;
    reg.crn = crn;
    reg.crm = crm;
    reg.opc2 = opc2;
    reg.access = override_existing ? existing->access : access;
    reg.accessfn = override_existing ? existing->accessfn : NULL;
    reg.fgt = override_existing ? existing->fgt : 0;
    reg.type = ARM_CP_NO_RAW |
               (override_existing ? ARM_CP_OVERRIDE : 0);
    reg.readfn = hedgehog_arm_cpreg_read;
    reg.writefn = hedgehog_arm_cpreg_write;
    reg.resetfn = hedgehog_arm_cpreg_reset;
    define_one_arm_cp_reg(arm_cpu, &reg);
    hedgehog_arm_sync_cpreg_semantics(arm_cpu, key, value);
    return true;
}

static bool hedgehog_arm_add_aarch64_cp_reg(CPUState *cpu, unsigned opc0,
                                             unsigned opc1, unsigned crn,
                                             unsigned crm, unsigned opc2,
                                             unsigned min_el, bool readable,
                                             bool writable,
                                             uint64_t reset_value,
                                             Error **errp)
{
    if (min_el > 3 || (!readable && !writable)) {
        error_setg(errp,
                   "AArch64 CPREG access requires EL0..EL3 and read or write access");
        return false;
    }
    return hedgehog_arm_define_cpreg(
        cpu, opc0, opc1, crn, crm, opc2,
        hedgehog_arm_cpreg_access(min_el, readable, writable),
        reset_value, reset_value, false, errp);
}

static bool hedgehog_arm_set_aarch64_cp_reg_value(
    CPUState *cpu, unsigned opc0, unsigned opc1, unsigned crn,
    unsigned crm, unsigned opc2, uint64_t reset_value, uint64_t value,
    Error **errp)
{
    return hedgehog_arm_define_cpreg(cpu, opc0, opc1, crn, crm, opc2,
                                     0, reset_value, value, true, errp);
}

static uint32_t hedgehog_arm_cpreg_packet_key(
    const HedgehogAArch64CPRegState *reg)
{
    return ENCODE_AA64_CP_REG(reg->opc0, reg->opc1, reg->crn, reg->crm,
                              reg->opc2);
}

static int hedgehog_arm_cpreg_compare(const void *left, const void *right)
{
    uint32_t a = hedgehog_arm_cpreg_packet_key(left);
    uint32_t b = hedgehog_arm_cpreg_packet_key(right);

    return (a > b) - (a < b);
}

static bool hedgehog_arm_cpreg_state_cpu(CPUState *cpu, Error **errp)
{
    if (!object_dynamic_cast(OBJECT(cpu), TYPE_ARM_CPU) ||
        !arm_feature(&ARM_CPU(cpu)->env, ARM_FEATURE_AARCH64)) {
        error_setg(errp, "stored CPREG state requires an AArch64-capable CPU");
        return false;
    }
    return true;
}

static bool hedgehog_arm_aarch64_cp_reg_state(
    CPUState *cpu, HedgehogAArch64CPRegState *registers,
    size_t capacity, size_t *count, Error **errp)
{
    GHashTable *bank;
    GHashTableIter iter;
    gpointer value;
    size_t index = 0;

    if (!count || !hedgehog_arm_cpreg_state_cpu(cpu, errp)) {
        return false;
    }
    bank = hedgehog_arm_cpreg_bank(ARM_CPU(cpu), false);
    *count = bank ? g_hash_table_size(bank) : 0;
    if (!registers && !capacity) {
        return true;
    }
    if (capacity < *count || (!registers && *count)) {
        error_setg(errp, "stored CPREG output buffer is too small");
        return false;
    }
    if (!bank) {
        return true;
    }
    g_hash_table_iter_init(&iter, bank);
    while (g_hash_table_iter_next(&iter, NULL, &value)) {
        HedgehogArmCPRegState *state = value;
        const ARMCPRegInfo *ri = get_arm_cp_reginfo(
            ARM_CPU(cpu)->cp_regs, state->key);

        g_assert(ri && ri->readfn == hedgehog_arm_cpreg_read);
        registers[index++] = (HedgehogAArch64CPRegState) {
            .opc0 = ri->opc0, .opc1 = ri->opc1, .crn = ri->crn,
            .crm = ri->crm, .opc2 = ri->opc2,
            .reset_value = state->reset_value, .value = state->value,
        };
    }
    qsort(registers, *count, sizeof(*registers), hedgehog_arm_cpreg_compare);
    return true;
}

static bool hedgehog_arm_validate_aarch64_cp_reg_state(
    CPUState *cpu, const HedgehogAArch64CPRegState *registers,
    size_t count, Error **errp)
{
    GHashTable *bank;
    uint32_t previous = 0;

    if (!hedgehog_arm_cpreg_state_cpu(cpu, errp)) {
        return false;
    }
    bank = hedgehog_arm_cpreg_bank(ARM_CPU(cpu), false);
    if (count != (bank ? g_hash_table_size(bank) : 0) ||
        (count && !registers)) {
        error_setg(errp, "stored CPREG state does not match registered count");
        return false;
    }
    for (size_t i = 0; i < count; i++) {
        const HedgehogAArch64CPRegState *reg = &registers[i];
        HedgehogArmCPRegState *state;
        uint32_t key;

        if (reg->reserved || !hedgehog_arm_validate_cpreg_tuple(
                reg->opc0, reg->opc1, reg->crn, reg->crm, reg->opc2, errp)) {
            if (reg->reserved) {
                error_setg(errp, "stored CPREG reserved field must be zero");
            }
            return false;
        }
        key = hedgehog_arm_cpreg_packet_key(reg);
        state = g_hash_table_lookup(bank, GUINT_TO_POINTER(key));
        if ((i && key <= previous) || !state ||
            state->reset_value != reg->reset_value) {
            error_setg(errp, "stored CPREG state configuration mismatch");
            return false;
        }
        previous = key;
    }
    return true;
}

static bool hedgehog_arm_restore_aarch64_cp_reg_state(
    CPUState *cpu, const HedgehogAArch64CPRegState *registers,
    size_t count, Error **errp)
{
    GHashTable *bank;

    if (!hedgehog_arm_validate_aarch64_cp_reg_state(
            cpu, registers, count, errp)) {
        return false;
    }
    bank = hedgehog_arm_cpreg_bank(ARM_CPU(cpu), false);
    for (size_t i = 0; i < count; i++) {
        HedgehogArmCPRegState *state = g_hash_table_lookup(
            bank,
            GUINT_TO_POINTER(hedgehog_arm_cpreg_packet_key(&registers[i])));

        /*
         * Guest stored writes change only the live bank value. In particular,
         * do not replay setup/reset effects on physical identity or clocks.
         */
        state->value = registers[i].value;
    }
    /*
     * The registered readfn/writefn access this bank dynamically. Live value
     * restore has the same semantics as a guest stored write: no hflags,
     * translation, reset configuration, or physical property changes.
     */
    return true;
}

static void hedgehog_arm_release_cpu(CPUState *cpu)
{
    if (!hedgehog_arm_cpreg_banks ||
        !object_dynamic_cast(OBJECT(cpu), TYPE_ARM_CPU)) {
        return;
    }
    g_hash_table_remove(hedgehog_arm_cpreg_banks, ARM_CPU(cpu));
    if (g_hash_table_size(hedgehog_arm_cpreg_banks) == 0) {
        g_clear_pointer(&hedgehog_arm_cpreg_banks, g_hash_table_unref);
    }
}

static bool hedgehog_arm_get_invalid_insn(CPUState *cpu, int exception_index,
                                           HedgehogInvalidInsnInfo *info)
{
    ARMCPU *arm_cpu;
    CPUARMState *env;

    if (exception_index != EXCP_UDEF ||
        !object_dynamic_cast(OBJECT(cpu), TYPE_ARM_CPU)) {
        return false;
    }

    arm_cpu = ARM_CPU(cpu);
    env = &arm_cpu->env;
    if (!is_a64(env)) {
        return false;
    }

    memset(info, 0, sizeof(*info));
    info->pc = cpu->cc->get_pc(cpu);
    info->syndrome = env->exception.syndrome;
    info->exception_index = exception_index;
    info->size = 4;
    if (cpu_memory_rw_debug(cpu, info->pc, info->bytes,
                            info->size, false) == 0) {
        info->bytes_len = info->size;
    }
    return true;
}

static bool hedgehog_arm_apply_aarch64_reset_state(CPUState *cpu,
                                                    unsigned current_el,
                                                    bool secure,
                                                    Error **errp)
{
    ARMCPU *arm_cpu;
    CPUARMState *env;

    if (!object_dynamic_cast(OBJECT(cpu), TYPE_ARM_CPU)) {
        error_setg(errp, "AArch64 reset state requires an ARM CPU");
        return false;
    }

    arm_cpu = ARM_CPU(cpu);
    env = &arm_cpu->env;
    if (!arm_feature(env, ARM_FEATURE_AARCH64) || !env->aarch64) {
        error_setg(errp, "AArch64 reset state requires an AArch64 CPU");
        return false;
    }
    if (current_el == 3 && !arm_feature(env, ARM_FEATURE_EL3)) {
        error_setg(errp, "CPU does not implement EL3");
        return false;
    }
    if (current_el == 2 && !arm_feature(env, ARM_FEATURE_EL2)) {
        error_setg(errp, "CPU does not implement EL2");
        return false;
    }

    env->pstate = aarch64_pstate_mode(current_el, true);
    if (secure) {
        env->cp15.scr_el3 &= ~SCR_NS;
    } else {
        env->cp15.scr_el3 |= SCR_NS;
    }
    arm_rebuild_hflags(env);
    return true;
}

static bool hedgehog_arm_diagnostics(CPUState *cpu,
                                     HedgehogArmDiagnosticsV2 *diagnostics,
                                     Error **errp)
{
    ARMCPU *arm_cpu;
    CPUARMState *env;
    unsigned timer_index;

    if (!object_dynamic_cast(OBJECT(cpu), TYPE_ARM_CPU)) {
        error_setg(errp, "ARM diagnostics require an ARM CPU");
        return false;
    }

    arm_cpu = ARM_CPU(cpu);
    env = &arm_cpu->env;

    diagnostics->base.pc = is_a64(env) ? env->pc : env->regs[15];
    diagnostics->base.pstate = pstate_read(env);
    diagnostics->ttbr0_el1 = env->cp15.ttbr0_el[1];
    diagnostics->ttbr1_el1 = env->cp15.ttbr1_el[1];
    diagnostics->tcr_el1 = env->cp15.tcr_el[1];
    diagnostics->sctlr_el1 = env->cp15.sctlr_el[1];
    diagnostics->base.scr_el3 = env->cp15.scr_el3;
    diagnostics->base.hcr_el2 = env->cp15.hcr_el2;
    diagnostics->base.hcr_el2_eff = arm_hcr_el2_eff(env);
    diagnostics->base.elr_el1 = env->elr_el[1];
    diagnostics->base.elr_el2 = env->elr_el[2];
    diagnostics->base.elr_el3 = env->elr_el[3];
    diagnostics->base.spsr_el1 = env->banked_spsr[aarch64_banked_spsr_index(1)];
    diagnostics->base.spsr_el2 = env->banked_spsr[aarch64_banked_spsr_index(2)];
    diagnostics->base.spsr_el3 = env->banked_spsr[aarch64_banked_spsr_index(3)];
    diagnostics->base.esr_el1 = env->cp15.esr_el[1];
    diagnostics->base.esr_el2 = env->cp15.esr_el[2];
    diagnostics->base.esr_el3 = env->cp15.esr_el[3];
    diagnostics->base.far_el1 = env->cp15.far_el[1];
    diagnostics->base.far_el2 = env->cp15.far_el[2];
    diagnostics->base.far_el3 = env->cp15.far_el[3];
    diagnostics->base.exception_syndrome = env->exception.syndrome;
    diagnostics->base.exception_vaddress = env->exception.vaddress;
    diagnostics->base.current_el = arm_current_el(env);
    diagnostics->base.cpsr = cpsr_read(env);
    diagnostics->base.interrupt_request = qatomic_read(&cpu->interrupt_request);
    diagnostics->base.halted = cpu->halted;
    diagnostics->base.exit_request = qatomic_read(&cpu->exit_request);
    diagnostics->base.exception_target_el = env->exception.target_el;
    diagnostics->base.exception_index = cpu->exception_index;
    /*
     * This is deliberately a state snapshot, not a timer service point:
     * reading the architectural counter and c14 records must neither recalc
     * a deadline nor change an output/IRQ level.  QEMU keeps the computed
     * ISTATUS bit in ctl bit 2; enabled and IMASK are ctl bits 0 and 1.
     */
    g_assert(NUM_GTIMERS == HEDGEHOG_ARM_GENERIC_TIMER_COUNT);
    diagnostics->base.generic_timer_count = NUM_GTIMERS;
    diagnostics->base.generic_timer_counter = gt_get_countervalue(env);
    for (timer_index = 0; timer_index < NUM_GTIMERS; timer_index++) {
        uint64_t ctl = env->cp15.c14_timer[timer_index].ctl;

        diagnostics->base.generic_timer_cval[timer_index] =
            env->cp15.c14_timer[timer_index].cval;
        diagnostics->base.generic_timer_ctl[timer_index] = ctl;
        diagnostics->base.generic_timer_enabled[timer_index] = ctl & 1;
        diagnostics->base.generic_timer_imask[timer_index] = (ctl >> 1) & 1;
        diagnostics->base.generic_timer_istatus[timer_index] = (ctl >> 2) & 1;
    }
    diagnostics->tpidr_el1 = env->cp15.tpidr_el[1];
    diagnostics->vbar_el1 = env->cp15.vbar_el[1];
    diagnostics->ttbr0_el2 = env->cp15.ttbr0_el[2];
    diagnostics->tcr_el2 = env->cp15.tcr_el[2];
    diagnostics->sctlr_el2 = env->cp15.sctlr_el[2];
    diagnostics->vttbr_el2 = env->cp15.vttbr_el2;
    diagnostics->vtcr_el2 = env->cp15.vtcr_el2;
    diagnostics->vbar_el2 = env->cp15.vbar_el[2];
    return true;
}

static bool hedgehog_arm_read_aarch64_gpr(CPUState *cpu, unsigned index,
                                          uint64_t *value)
{
    ARMCPU *arm_cpu;
    CPUARMState *env;

    if (!object_dynamic_cast(OBJECT(cpu), TYPE_ARM_CPU) || !value ||
        index >= 31) {
        return false;
    }
    arm_cpu = ARM_CPU(cpu);
    env = &arm_cpu->env;
    if (!is_a64(env)) {
        return false;
    }
    *value = env->xregs[index];
    return true;
}

static bool hedgehog_arm_restore_generic_timers(
    CPUState *cpu, const HedgehogArmGenericTimerState *state,
    Error **errp)
{
    ARMCPU *arm_cpu;
    CPUARMState *env;
    unsigned timer_index;

    if (!object_dynamic_cast(OBJECT(cpu), TYPE_ARM_CPU) || !state) {
        error_setg(errp, "ARM generic-timer restore requires ARM CPU state");
        return false;
    }
    if (state->virtual_clock_ns < 0) {
        error_setg(errp, "ARM generic-timer restore has a negative virtual clock");
        return false;
    }

    arm_cpu = ARM_CPU(cpu);
    env = &arm_cpu->env;
    /* This API is setup/restore-only; BQL is held by the backend wrapper. */
    if (icount_enabled()) {
        /*
         * The process-global clock has its own validated snapshot. Restore
         * it before CPU timers; this legacy helper must not change it.
         */
        if (state->virtual_clock_ns != icount_get()) {
            error_setg(errp, "restore deterministic clock before ARM timers");
            return false;
        }
    } else {
        cpu_set_clock(state->virtual_clock_ns);
    }
    for (timer_index = 0; timer_index < NUM_GTIMERS; timer_index++) {
        gt_restore_timer(env, timer_index,
                         state->generic_timer_cval[timer_index],
                         state->generic_timer_ctl[timer_index]);
    }
    return true;
}

static bool hedgehog_arm_clear_exclusive_reservation(CPUState *cpu,
                                                    Error **errp)
{
    if (!object_dynamic_cast(OBJECT(cpu), TYPE_ARM_CPU)) {
        error_setg(errp, "exclusive reservation clear requires an ARM CPU");
        return false;
    }
    arm_clear_exclusive(&ARM_CPU(cpu)->env);
    ARM_CPU(cpu)->env.hedgehog_exclusive_size = 0;
    return true;
}

static void hedgehog_arm_record_exclusive_ram(CPUState *cpu,
                                              uint64_t ram_addr,
                                              uint32_t size)
{
    CPUARMState *env = &ARM_CPU(cpu)->env;
    env->hedgehog_exclusive_ram_addr = ram_addr;
    env->hedgehog_exclusive_size = size;
}

static bool hedgehog_arm_coherent_ram_supported(CPUState *cpu, Error **errp)
{
    ARMCPU *arm = ARM_CPU(cpu);
    if (arm_feature(&arm->env, ARM_FEATURE_M) ||
        cpu_isar_feature(aa64_sve, arm) || cpu_isar_feature(aa64_sme, arm)) {
        error_setg(errp, "coherent RAM monitoring does not support "
                   "M-profile or SVE/SME CPU configurations");
        return false;
    }
    return true;
}

static bool hedgehog_arm_invalidate_exclusive_ram(CPUState *cpu,
                                                  uint64_t ram_addr,
                                                  uint64_t size)
{
    CPUARMState *env = &ARM_CPU(cpu)->env;
    uint64_t base = env->hedgehog_exclusive_ram_addr;
    uint32_t width = env->hedgehog_exclusive_size;
    if (env->exclusive_addr != UINT64_MAX && width && size &&
        (ram_addr >= base ? ram_addr - base < width : base - ram_addr < size)) {
        arm_clear_exclusive(env);
        env->hedgehog_exclusive_size = 0;
    }
    return env->exclusive_addr != UINT64_MAX && env->hedgehog_exclusive_size;
}

static bool hedgehog_arm_restore_execution_state(
    CPUState *cpu, const HedgehogArmExecutionState *state, Error **errp)
{
    ARMCPU *arm_cpu;
    CPUARMState *env;

    if (!object_dynamic_cast(OBJECT(cpu), TYPE_ARM_CPU) || !state) {
        error_setg(errp, "ARM execution-state restore requires ARM CPU state");
        return false;
    }
    arm_cpu = ARM_CPU(cpu);
    env = &arm_cpu->env;
    if (!is_a64(env)) {
        error_setg(errp, "ARM execution-state restore requires AArch64 state");
        return false;
    }

    env->cp15.ttbr0_el[1] = state->ttbr0_el1;
    env->cp15.ttbr1_el[1] = state->ttbr1_el1;
    env->cp15.tcr_el[1] = state->tcr_el1;
    env->cp15.sctlr_el[1] = state->sctlr_el1;
    env->cp15.scr_el3 = state->scr_el3;
    env->cp15.hcr_el2 = state->hcr_el2;
    env->elr_el[1] = state->elr_el1;
    env->elr_el[2] = state->elr_el2;
    env->elr_el[3] = state->elr_el3;
    env->banked_spsr[aarch64_banked_spsr_index(1)] = state->spsr_el1;
    env->banked_spsr[aarch64_banked_spsr_index(2)] = state->spsr_el2;
    env->banked_spsr[aarch64_banked_spsr_index(3)] = state->spsr_el3;
    env->cp15.esr_el[1] = state->esr_el1;
    env->cp15.esr_el[2] = state->esr_el2;
    env->cp15.esr_el[3] = state->esr_el3;
    env->cp15.far_el[1] = state->far_el1;
    env->cp15.far_el[2] = state->far_el2;
    env->cp15.far_el[3] = state->far_el3;
    env->cp15.tpidr_el[1] = state->tpidr_el1;
    env->cp15.vbar_el[1] = state->vbar_el1;
    env->cp15.ttbr0_el[2] = state->ttbr0_el2;
    env->cp15.tcr_el[2] = state->tcr_el2;
    env->cp15.sctlr_el[2] = state->sctlr_el2;
    env->cp15.vttbr_el2 = state->vttbr_el2;
    env->cp15.vtcr_el2 = state->vtcr_el2;
    env->cp15.vbar_el[2] = state->vbar_el2;
    arm_rebuild_hflags(env);
    tlb_flush(CPU(arm_cpu));
    return true;
}

_Static_assert(sizeof(HedgehogArmWaitState) == 80, "ARM wait-state ABI size");
_Static_assert((CPU_INTERRUPT_HARD | CPU_INTERRUPT_EXITTB | CPU_INTERRUPT_FIQ |
                CPU_INTERRUPT_VIRQ | CPU_INTERRUPT_VFIQ | CPU_INTERRUPT_NMI |
                CPU_INTERRUPT_VINMI | CPU_INTERRUPT_VFNMI | CPU_INTERRUPT_VSERR)
               == HEDGEHOG_ARM_WAIT_INTERRUPT_MASK, "ARM wait request ABI");
_Static_assert((CPU_INTERRUPT_HARD | CPU_INTERRUPT_FIQ | CPU_INTERRUPT_VIRQ |
                CPU_INTERRUPT_VFIQ | CPU_INTERRUPT_NMI | CPU_INTERRUPT_VINMI)
               == HEDGEHOG_ARM_WAIT_IRQ_LINE_MASK, "ARM wait input-line ABI");

static bool hedgehog_arm_validate_wait_state(
    CPUState *cpu, const HedgehogArmWaitState *state, Error **errp)
{
    ARMCPU *arm_cpu;

    if (!object_dynamic_cast(OBJECT(cpu), TYPE_ARM_CPU) ||
        arm_feature(&ARM_CPU(cpu)->env, ARM_FEATURE_M)) {
        error_setg(errp, "ARM wait state requires A/R-profile CPU state");
        return false;
    }
    arm_cpu = ARM_CPU(cpu);
    if (arm_cpu->power_state != PSCI_ON && arm_cpu->power_state != PSCI_OFF) {
        error_setg(errp, "ARM wait state has a transitional live power state");
        return false;
    }
    if ((cpu->interrupt_request & ~HEDGEHOG_ARM_WAIT_INTERRUPT_MASK) ||
        (arm_cpu->env.irq_line_state & ~HEDGEHOG_ARM_WAIT_IRQ_LINE_MASK)) {
        error_setg(errp, "ARM wait state has unsupported live interrupt work");
        return false;
    }
    if (!state || state->version != HEDGEHOG_ARM_WAIT_STATE_VERSION ||
        state->size != sizeof(*state) || state->halted > 1 ||
        state->event_register > 1 || state->power_state > PSCI_OFF ||
        state->halt_reason > HALT_WFE || state->virtual_clock_ns < 0 ||
        state->wfxt_deadline_ns < -1 ||
        (state->interrupt_request & ~HEDGEHOG_ARM_WAIT_INTERRUPT_MASK) ||
        (state->irq_line_state & ~HEDGEHOG_ARM_WAIT_IRQ_LINE_MASK)) {
        error_setg(errp, "invalid or unsupported ARM wait-state packet");
        return false;
    }
    if (state->power_state == PSCI_OFF) {
        if (!state->halted || state->halt_reason != HALT_PSCI) {
            error_setg(errp,
                       "powered-off ARM wait state must be halted for PSCI");
            return false;
        }
    } else if ((!state->halted && state->halt_reason != NOT_HALTED) ||
               (state->halted && state->halt_reason != HALT_WFI &&
                state->halt_reason != HALT_WFE &&
                !(state->halt_reason == NOT_HALTED &&
                  (state->interrupt_request & CPU_INTERRUPT_EXITTB)))) {
        error_setg(errp, "inconsistent powered-on ARM wait state");
        return false;
    }
    if (state->wfxt_deadline_ns >= 0 && !arm_cpu->wfxt_timer) {
        error_setg(errp,
                   "ARM wait-state deadline has no supported native timer");
        return false;
    }
    return true;
}

static bool hedgehog_arm_wait_state(
    CPUState *cpu, HedgehogArmWaitState *state, Error **errp)
{
    ARMCPU *arm_cpu;
    CPUARMState *env;

    if (!object_dynamic_cast(OBJECT(cpu), TYPE_ARM_CPU)) {
        error_setg(errp, "ARM wait-state capture requires ARM CPU state");
        return false;
    }
    arm_cpu = ARM_CPU(cpu);
    env = &arm_cpu->env;
    *state = (HedgehogArmWaitState) {
        .version = HEDGEHOG_ARM_WAIT_STATE_VERSION,
        .size = sizeof(*state),
        .halted = cpu->halted,
        .halt_reason = qatomic_read(&env->halt_reason),
        .event_register = qatomic_read(&env->event_register),
        .power_state = arm_cpu->power_state,
        .interrupt_request = qatomic_read(&cpu->interrupt_request),
        .irq_line_state = env->irq_line_state,
        .virtual_clock_ns = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL),
        .wfxt_deadline_ns = arm_cpu->wfxt_timer &&
                            timer_pending(arm_cpu->wfxt_timer)
            ? timer_expire_time_ns(arm_cpu->wfxt_timer) : -1,
        .cntkctl_el1 = env->cp15.c14_cntkctl,
        .cnthctl_el2 = env->cp15.cnthctl_el2,
        .cntvoff_el2 = env->cp15.cntvoff_el2,
        .cntpoff_el2 = env->cp15.cntpoff_el2,
    };
    return hedgehog_arm_validate_wait_state(cpu, state, errp);
}

static bool hedgehog_arm_restore_wait_configuration(
    CPUState *cpu, const HedgehogArmWaitState *state, Error **errp)
{
    CPUARMState *env;

    if (!hedgehog_arm_validate_wait_state(cpu, state, errp)) {
        return false;
    }
    if (icount_enabled() &&
        qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) != state->virtual_clock_ns) {
        error_setg(errp,
                   "restore deterministic clock before ARM wait configuration");
        return false;
    }
    env = &ARM_CPU(cpu)->env;
    /*
     * Configure before generic-timer restore recalculates its deadlines.
     * Do not invoke guest register-write side effects or dispatch timers.
     */
    env->cp15.c14_cntkctl = state->cntkctl_el1;
    env->cp15.cnthctl_el2 = state->cnthctl_el2;
    env->cp15.cntvoff_el2 = state->cntvoff_el2;
    env->cp15.cntpoff_el2 = state->cntpoff_el2;
    return true;
}

static bool hedgehog_arm_restore_wait_state(
    CPUState *cpu, const HedgehogArmWaitState *state, Error **errp)
{
    ARMCPU *arm_cpu;
    CPUARMState *env;

    if (!hedgehog_arm_validate_wait_state(cpu, state, errp)) {
        return false;
    }
    arm_cpu = ARM_CPU(cpu);
    env = &arm_cpu->env;
    if (qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) != state->virtual_clock_ns ||
        env->cp15.c14_cntkctl != state->cntkctl_el1 ||
        env->cp15.cnthctl_el2 != state->cnthctl_el2 ||
        env->cp15.cntvoff_el2 != state->cntvoff_el2 ||
        env->cp15.cntpoff_el2 != state->cntpoff_el2) {
        error_setg(errp,
                   "restore matching ARM clock and wait configuration first");
        return false;
    }
    /*
     * Every check precedes mutation. This reconstitutes captured latches;
     * it does not initiate a power action, emit an event, or inject an IRQ.
     */
    if (arm_cpu->wfxt_timer) {
        if (state->wfxt_deadline_ns >= 0) {
            timer_mod_ns(arm_cpu->wfxt_timer, state->wfxt_deadline_ns);
        } else {
            timer_del(arm_cpu->wfxt_timer);
        }
    }
    qatomic_set(&arm_cpu->power_state, state->power_state);
    qatomic_set(&env->halt_reason, state->halt_reason);
    qatomic_set(&env->event_register, state->event_register != 0);
    env->irq_line_state = state->irq_line_state;
    qatomic_set(&cpu->interrupt_request, state->interrupt_request);
    cpu->halted = state->halted;
    return true;
}

static bool hedgehog_arm_cpu_powered_on(CPUState *cpu)
{
    return qatomic_read(&ARM_CPU(cpu)->power_state) == PSCI_ON;
}

static bool hedgehog_arm_set_cpu_power(CPUState *cpu, bool powered_on,
                                      Error **errp)
{
    assert(bql_locked());
    arm_set_cpu_power_state(ARM_CPU(cpu), powered_on ? PSCI_ON : PSCI_OFF);
    cpu->halted = !powered_on;
    if (!powered_on) {
        ARM_CPU(cpu)->env.exclusive_addr = -1;
    }
    return true;
}

static bool hedgehog_arm_cpu_identity(CPUState *cpu,
                                      HedgehogArmCPUIdentity *state,
                                      Error **errp)
{
    ARMCPU *arm_cpu;

    if (!object_dynamic_cast(OBJECT(cpu), TYPE_ARM_CPU)) {
        error_setg(errp, "ARM CPU identity requires an ARM target");
        return false;
    }
    arm_cpu = ARM_CPU(cpu);
    state->current_el = arm_current_el(&arm_cpu->env);
    state->affinity = arm_cpu->mp_affinity;
    state->midr = arm_cpu->midr;
    state->vmpidr_el2 = arm_cpu->env.cp15.vmpidr_el2;
    state->vpidr_el2 = arm_cpu->env.cp15.vpidr_el2;
    return true;
}

static bool hedgehog_arm_restore_virtual_identity(CPUState *cpu,
                                                  uint64_t vmpidr,
                                                  uint64_t vpidr,
                                                  Error **errp)
{
    ARMCPU *arm_cpu = ARM_CPU(cpu);

    arm_cpu->env.cp15.vmpidr_el2 = vmpidr;
    arm_cpu->env.cp15.vpidr_el2 = vpidr;
    arm_rebuild_hflags(&arm_cpu->env);
    tb_flush__exclusive_or_serial();
    return true;
}

static bool hedgehog_arm_aarch32_fp_access_state(CPUState *cpu,
                                                uint32_t values[3],
                                                Error **errp)
{
    CPUARMState *env = &ARM_CPU(cpu)->env;

    if (is_a64(env) || arm_feature(env, ARM_FEATURE_M)) {
        error_setg(errp, "AArch32 FP access state requires an A/R-profile A32 CPU");
        return false;
    }
    values[0] = env->cp15.nsacr;
    values[1] = env->cp15.cpacr_el1;
    values[2] = vfp_get_fpexc(env);
    return true;
}

static bool hedgehog_arm_set_aarch32_nsacr(CPUState *cpu, uint32_t value,
                                          Error **errp)
{
    CPUARMState *env = &ARM_CPU(cpu)->env;

    if (is_a64(env) || arm_feature(env, ARM_FEATURE_M) ||
        !arm_feature(env, ARM_FEATURE_EL3)) {
        error_setg(errp, "NSACR setup requires an A/R-profile A32 CPU with EL3");
        return false;
    }
    env->cp15.nsacr = value;
    arm_rebuild_hflags(env);
    return true;
}

static bool hedgehog_arm_set_security(CPUState *cpu, bool secure, Error **errp)
{
    CPUARMState *env = &ARM_CPU(cpu)->env;

    if (is_a64(env) || arm_feature(env, ARM_FEATURE_M)) {
        error_setg(errp, "AArch32 security state requires an A/R-profile A32 CPU");
        return false;
    }
    if (secure && !arm_feature(env, ARM_FEATURE_EL3)) {
        error_setg(errp, "secure state requires an EL3-capable CPU");
        return false;
    }
    if (secure) {
        env->cp15.scr_el3 &= ~SCR_NS;
    } else {
        env->cp15.scr_el3 |= SCR_NS;
    }
    arm_rebuild_hflags(env);
    return true;
}

static bool hedgehog_arm_set_vector(CPUState *cpu, bool monitor,
                                     uint32_t address, Error **errp)
{
    CPUARMState *env = &ARM_CPU(cpu)->env;

    if (arm_feature(env, ARM_FEATURE_M)) {
        error_setg(errp, "AArch32 vector registers require an A/R-profile CPU");
        return false;
    }
    if (address & 31) {
        error_setg(errp, "AArch32 vector base must be 32-byte aligned");
        return false;
    }
    if (monitor) {
        if (!arm_feature(env, ARM_FEATURE_EL3)) {
            error_setg(errp, "MVBAR requires an EL3-capable CPU");
            return false;
        }
        env->cp15.mvbar = address;
    } else {
        env->cp15.vbar_ns = address;
        env->cp15.vbar_s = address;
    }
    return true;
}

static bool hedgehog_arm_aarch32_instruction_view(CPUState *cpu,
    HedgehogAArch32InstructionView *view, Error **errp)
{
    CPUARMState *env = cpu_env(cpu);
    HedgehogAArch32InstructionView result = {
        .version = 1, .size = sizeof(result),
        .pc = env->regs[15], .thumb = env->thumb,
    };
    if (is_a64(env) || arm_feature(env, ARM_FEATURE_AARCH64) ||
        arm_feature(env, ARM_FEATURE_M) ||
        !arm_cpu_read_instruction_ram_debug(cpu, result.bytes,
            result.physical_address, &result.length)) {
        error_setg(errp, "AArch32 current instruction requires native RAM "
                   "and RAM-only executable translation");
        return false;
    }
    *view = result;
    return true;
}

static bool hedgehog_arm_aarch32_ram_word_view(CPUState *cpu, uint32_t address,
    HedgehogAArch32RAMWordView *view, Error **errp)
{
    CPUARMState *env = cpu_env(cpu);
    HedgehogAArch32RAMWordView result = {
        .version = 1, .size = sizeof(result), .address = address,
    };
    if (is_a64(env) || arm_feature(env, ARM_FEATURE_AARCH64) ||
        arm_feature(env, ARM_FEATURE_M) ||
        !arm_cpu_read_ram_word_debug(cpu, address, result.bytes,
                                     result.physical_address)) {
        error_setg(errp, "AArch32 word view requires native RAM "
                   "and RAM-only readable translation");
        return false;
    }
    *view = result;
    return true;
}

const HedgehogArchOps *hedgehog_arch_ops(void)
{
    static const HedgehogArchOps ops = {
        .set_aarch32_nsacr = hedgehog_arm_set_aarch32_nsacr,
        .aarch32_fp_access_state = hedgehog_arm_aarch32_fp_access_state,
        .set_arm_security = hedgehog_arm_set_security,
        .set_arm_vector = hedgehog_arm_set_vector,
        .get_invalid_insn = hedgehog_arm_get_invalid_insn,
        .apply_aarch64_reset_state = hedgehog_arm_apply_aarch64_reset_state,
        .add_aarch64_cp_reg = hedgehog_arm_add_aarch64_cp_reg,
        .set_aarch64_cp_reg_value = hedgehog_arm_set_aarch64_cp_reg_value,
        .aarch64_cp_reg_state = hedgehog_arm_aarch64_cp_reg_state,
        .validate_aarch64_cp_reg_state =
            hedgehog_arm_validate_aarch64_cp_reg_state,
        .restore_aarch64_cp_reg_state =
            hedgehog_arm_restore_aarch64_cp_reg_state,
        .release_cpu = hedgehog_arm_release_cpu,
        .arm_diagnostics = hedgehog_arm_diagnostics,
        .restore_arm_generic_timers = hedgehog_arm_restore_generic_timers,
        .restore_arm_execution_state = hedgehog_arm_restore_execution_state,
        .clear_exclusive_reservation = hedgehog_arm_clear_exclusive_reservation,
        .coherent_ram_supported = hedgehog_arm_coherent_ram_supported,
        .record_exclusive_ram = hedgehog_arm_record_exclusive_ram,
        .invalidate_exclusive_ram = hedgehog_arm_invalidate_exclusive_ram,
        .aarch32_cpu_state = hedgehog_arm_aarch32_cpu_state,
        .aarch32_instruction_view = hedgehog_arm_aarch32_instruction_view,
        .aarch32_ram_word_view = hedgehog_arm_aarch32_ram_word_view,
        .apply_aarch32_cpu_state = hedgehog_arm_apply_aarch32_cpu_state,
        .arm_wait_state = hedgehog_arm_wait_state,
        .validate_arm_wait_state = hedgehog_arm_validate_wait_state,
        .restore_arm_wait_configuration =
            hedgehog_arm_restore_wait_configuration,
        .restore_arm_wait_state = hedgehog_arm_restore_wait_state,
        .read_aarch64_gpr = hedgehog_arm_read_aarch64_gpr,
        .cpu_powered_on = hedgehog_arm_cpu_powered_on,
        .set_cpu_power = hedgehog_arm_set_cpu_power,
        .arm_cpu_identity = hedgehog_arm_cpu_identity,
        .restore_arm_virtual_identity = hedgehog_arm_restore_virtual_identity,
    };

    return &ops;
}
