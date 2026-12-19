/*
 * Native AArch32 stopped-CPU checkpoints.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "qemu/osdep.h"
#include "qemu/atomic.h"
#include "qemu/bswap.h"
#include "qemu/main-loop.h"
#include "qemu/timer.h"
#include "exec/breakpoint.h"
#include "exec/cputlb.h"
#include "exec/cpu-interrupt.h"
#include "exec/tb-flush.h"
#include "exec/watchpoint.h"
#include "target/arm/cpu.h"
#include "target/arm/cpregs.h"
#include "target/arm/internals.h"
#include "hedgehog-internal.h"

/* No native structure, padding, pointer, or floating-point status is on wire. */
#define A32_STATE_VERSION 1
#define A32_STATE_HEADER 80
#define A32_STATE_TIMERS (NUM_GTIMERS + 2)
static const uint8_t a32_magic[8] = { 'H', 'H', 'A', '3', '2', 'C', 'P', 0 };

typedef struct A32Reader {
    const uint8_t *data;
    size_t size;
    size_t offset;
    bool failed;
} A32Reader;

typedef struct A32Staging {
    ARMCPU cpu;
    QEMUTimerListGroup timers;
    int64_t clock;
    int64_t deadline[A32_STATE_TIMERS];
    uint32_t timer_present[A32_STATE_TIMERS];
    uint32_t interrupt_request;
    uint32_t halted;
    int32_t exception_index;
    uint32_t exit_request;
} A32Staging;

static void a32_put32(GByteArray *out, uint32_t value)
{
    uint8_t bytes[4];
    stl_be_p(bytes, value);
    g_byte_array_append(out, bytes, sizeof(bytes));
}

static void a32_put64(GByteArray *out, uint64_t value)
{
    uint8_t bytes[8];
    stq_be_p(bytes, value);
    g_byte_array_append(out, bytes, sizeof(bytes));
}

static uint64_t a32_get(A32Reader *in, size_t width)
{
    const uint8_t *p;
    if (in->failed || width > in->size - in->offset) {
        in->failed = true;
        return 0;
    }
    p = in->data + in->offset;
    in->offset += width;
    return width == 4 ? ldl_be_p(p) : ldq_be_p(p);
}

static void a32_digest(const uint8_t *data, size_t size, uint8_t digest[32])
{
    GChecksum *sum = g_checksum_new(G_CHECKSUM_SHA256);
    size_t length = 32;
    g_checksum_update(sum, data, size);
    g_checksum_get_digest(sum, digest, &length);
    g_checksum_free(sum);
}

static bool a32_supported(CPUState *cs, Error **errp)
{
    ARMCPU *cpu = ARM_CPU(cs);
    CPUARMState *env = &cpu->env;
    if (is_a64(env) || arm_feature(env, ARM_FEATURE_AARCH64) ||
        arm_feature(env, ARM_FEATURE_M) ||
        arm_feature(env, ARM_FEATURE_PMSA) || env->gicv3state ||
        env->gicv5state || env->nvic ||
        (cpu->power_state != PSCI_ON && cpu->power_state != PSCI_OFF)) {
        error_setg(errp, "AArch32 checkpoints require an A32-only VMSA CPU "
                   "without an attached interrupt-controller CPU interface");
        return false;
    }
    return true;
}

/* Exact realized CPU configuration, not a claim about library provenance. */
static void a32_configuration(ARMCPU *cpu, uint8_t digest[32])
{
    g_autoptr(GByteArray) out = g_byte_array_new();
    const char *type = object_get_typename(OBJECT(cpu));
    a32_put32(out, A32_STATE_VERSION);
    a32_put32(out, strlen(type));
    g_byte_array_append(out, (const uint8_t *)type, strlen(type));
    a32_put64(out, cpu->env.features);
    a32_put64(out, cpu->midr);
    a32_put64(out, cpu->mp_affinity);
    a32_put64(out, cpu->ctr);
    a32_put64(out, cpu->gt_cntfrq_hz);
    a32_put64(out, cpu->reset_cbar);
    a32_put64(out, cpu->rvbar_prop);
    a32_put32(out, CPU(cpu)->cpu_index);
    a32_put32(out, cpu->core_count);
    a32_put32(out, cpu->reset_sctlr);
    a32_put32(out, cpu->reset_auxcr);
    a32_put32(out, cpu->reset_fpsid);
    a32_put32(out, cpu->reset_hivecs);
    a32_put32(out, cpu->cfgend);
    a32_put32(out, cpu->isar.mvfr0);
    a32_put32(out, cpu->isar.mvfr1);
    a32_put32(out, cpu->isar.mvfr2);
    a32_put32(out, cpu->isar.dbgdidr);
    a32_put32(out, cpu->isar.dbgdevid);
    a32_put32(out, cpu->isar.dbgdevid1);
    a32_put64(out, cpu->isar.reset_pmcr_el0);
    for (unsigned i = 0; i < ARRAY_SIZE(cpu->isar.idregs); i++) {
        a32_put64(out, cpu->isar.idregs[i]);
    }
    a32_put32(out, cpu->cpreg_array_len);
    for (unsigned i = 0; i < cpu->cpreg_array_len; i++) {
        a32_put64(out, cpu->cpreg_indexes[i]);
    }
    a32_digest(out->data, out->len, digest);
}

static QEMUTimer *a32_timer(ARMCPU *cpu, unsigned index)
{
    if (index < NUM_GTIMERS) {
        return cpu->gt_timer[index];
    }
    return index == NUM_GTIMERS ? cpu->pmu_timer : cpu->wfxt_timer;
}

static bool a32_exception_index(int index)
{
    switch (index) {
    case -1:
    case EXCP_UDEF:
    case EXCP_SWI:
    case EXCP_PREFETCH_ABORT:
    case EXCP_DATA_ABORT:
    case EXCP_IRQ:
    case EXCP_FIQ:
    case EXCP_BKPT:
    case EXCP_HVC:
    case EXCP_HYP_TRAP:
    case EXCP_SMC:
    case EXCP_VIRQ:
    case EXCP_VFIQ:
    case EXCP_VSERR:
    case EXCP_MON_TRAP:
        return true;
    default:
        return false;
    }
}

static void a32_stage_timer(void *opaque)
{
    /* Detached validation never dispatches a timer. */
    g_assert_not_reached();
}

static void a32_stage_init(A32Staging *stage, ARMCPU *live)
{
    ARMCPU *cpu = &stage->cpu;
    *cpu = *live;
    cpu->cpreg_values = g_new0(uint64_t, cpu->cpreg_array_len);
    cpu->cpreg_vmstate_indexes = NULL;
    cpu->cpreg_vmstate_values = NULL;
    QTAILQ_INIT(&CPU(cpu)->breakpoints);
    QTAILQ_INIT(&CPU(cpu)->watchpoints);
    QLIST_INIT(&cpu->pre_el_change_hooks);
    QLIST_INIT(&cpu->el_change_hooks);
    memset(cpu->env.cpu_breakpoint, 0, sizeof(cpu->env.cpu_breakpoint));
    memset(cpu->env.cpu_watchpoint, 0, sizeof(cpu->env.cpu_watchpoint));
    cpu->env.tlb_fi = NULL;
    memset(cpu->gt_timer_outputs, 0, sizeof(cpu->gt_timer_outputs));
    cpu->pmu_interrupt = NULL;
    cpu->gicv3_maintenance_interrupt = NULL;
    timerlistgroup_init(&stage->timers, NULL, NULL);
    for (unsigned i = 0; i < A32_STATE_TIMERS; i++) {
        QEMUTimer *original = a32_timer(live, i);
        QEMUTimer *copy = original ? timer_new_full(
            &stage->timers, QEMU_CLOCK_VIRTUAL, original->scale,
            original->attributes, a32_stage_timer, NULL) : NULL;
        if (i < NUM_GTIMERS) {
            cpu->gt_timer[i] = copy;
        } else if (i == NUM_GTIMERS) {
            cpu->pmu_timer = copy;
        } else {
            cpu->wfxt_timer = copy;
        }
    }
}

static void a32_stage_clear(A32Staging *stage)
{
    ARMCPU *cpu = &stage->cpu;
    for (unsigned i = 0; i < A32_STATE_TIMERS; i++) {
        QEMUTimer *timer = a32_timer(cpu, i);
        if (timer) {
            timer_free(timer);
        }
    }
    timerlistgroup_deinit(&stage->timers);
    /* Raw CPREG accessors must never install host debug objects. */
    g_assert(QTAILQ_EMPTY(&CPU(cpu)->breakpoints));
    g_assert(QTAILQ_EMPTY(&CPU(cpu)->watchpoints));
    g_free(cpu->cpreg_values);
}

static bool a32_encode(ARMCPU *cpu, GByteArray *out, Error **errp)
{
    CPUARMState *env = &cpu->env;
    CPUState *cs = CPU(cpu);
    uint8_t zero[A32_STATE_HEADER] = { 0 };
    uint8_t digest[32];
    g_byte_array_append(out, zero, sizeof(zero));
    a32_put64(out, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL));
    a32_put32(out, cpsr_read(env));
    a32_put64(out, env->pstate & PSTATE_SS);
#define PUT32_ARRAY(a) do { \
    for (unsigned i = 0; i < ARRAY_SIZE(a); i++) { a32_put32(out, (a)[i]); } \
} while (0)
#define PUT64_ARRAY(a) do { \
    for (unsigned i = 0; i < ARRAY_SIZE(a); i++) { a32_put64(out, (a)[i]); } \
} while (0)
    PUT32_ARRAY(env->regs);
    PUT64_ARRAY(env->xregs);
    a32_put64(out, env->pc);
    a32_put32(out, env->spsr);
    PUT64_ARRAY(env->banked_spsr);
    PUT32_ARRAY(env->banked_r13);
    PUT32_ARRAY(env->banked_r14);
    PUT32_ARRAY(env->usr_regs);
    PUT32_ARRAY(env->fiq_regs);
    PUT64_ARRAY(env->elr_el);
    PUT64_ARRAY(env->sp_el);
    a32_put64(out, env->exclusive_addr);
    a32_put64(out, env->exclusive_val);
    a32_put64(out, env->exclusive_high);
    a32_put64(out, env->hedgehog_exclusive_ram_addr);
    a32_put32(out, env->hedgehog_exclusive_size);
    a32_put64(out, env->exception.syndrome);
    a32_put64(out, env->exception.vaddress);
    a32_put32(out, env->exception.fsr);
    a32_put32(out, env->exception.target_el);
    a32_put32(out, env->serror.pending);
    a32_put32(out, env->serror.has_esr);
    a32_put64(out, env->serror.esr);
    a32_put32(out, env->ext_dabt_raised);
    a32_put32(out, env->teecr);
    a32_put32(out, env->teehbr);
    a32_put32(out, env->irq_line_state);
    a32_put32(out, env->halt_reason);
    a32_put32(out, env->event_register);
    a32_put32(out, cpu->power_state);
    a32_put32(out, cs->interrupt_request);
    a32_put32(out, cs->halted);
    a32_put32(out, cs->exception_index);
    a32_put32(out, cs->exit_request);
    for (unsigned i = 0; i < 32; i++) {
        a32_put64(out, env->vfp.zregs[i].d[0]);
        a32_put64(out, env->vfp.zregs[i].d[1]);
    }
    PUT32_ARRAY(env->vfp.xregs);
    a32_put32(out, vfp_get_fpcr(env));
    a32_put32(out, vfp_get_fpsr(env));
    /* Same raw catalogue and PMU accounting protocol as ARM migration. */
    pmu_op_start(env);
    bool cpregs_ok = write_cpustate_to_list(cpu, false);
    a32_put32(out, cpu->cpreg_array_len);
    for (unsigned i = 0; i < cpu->cpreg_array_len; i++) {
        a32_put64(out, cpu->cpreg_indexes[i]);
        a32_put64(out, cpu->cpreg_values[i]);
    }
    pmu_op_finish(env);
    if (!cpregs_ok) {
        error_setg(errp, "AArch32 native CPREG catalogue capture failed");
        return false;
    }
    for (unsigned i = 0; i < A32_STATE_TIMERS; i++) {
        QEMUTimer *timer = a32_timer(cpu, i);
        a32_put32(out, timer != NULL);
        a32_put64(out, timer && timer_pending(timer)
                  ? timer_expire_time_ns(timer) : -1);
    }
    memcpy(out->data, a32_magic, sizeof(a32_magic));
    stl_be_p(out->data + 8, A32_STATE_VERSION);
    stl_be_p(out->data + 12, out->len);
    a32_configuration(cpu, out->data + 16);
    a32_digest(out->data + A32_STATE_HEADER,
               out->len - A32_STATE_HEADER, digest);
    memcpy(out->data + 48, digest, sizeof(digest));
    return true;
#undef PUT32_ARRAY
#undef PUT64_ARRAY
}

static bool a32_decode(ARMCPU *live, const uint8_t *data, size_t size,
                        A32Staging *stage, Error **errp)
{
    ARMCPU *cpu = &stage->cpu;
    CPUARMState *env = &cpu->env;
    A32Reader in = { .data = data, .size = size, .offset = A32_STATE_HEADER };
    uint8_t digest[32];
    uint32_t cpsr, mode, count, pending, has_esr, event, ext_dabt;
    uint32_t fpcr, fpsr;
    if (!data || size < A32_STATE_HEADER || size > 1024 * 1024 ||
        memcmp(data, a32_magic, sizeof(a32_magic)) ||
        ldl_be_p(data + 8) != A32_STATE_VERSION ||
        ldl_be_p(data + 12) != size) {
        error_setg(errp, "invalid AArch32 checkpoint header");
        return false;
    }
    a32_configuration(live, digest);
    if (memcmp(data + 16, digest, sizeof(digest))) {
        error_setg(errp, "AArch32 checkpoint CPU configuration mismatch");
        return false;
    }
    a32_digest(data + A32_STATE_HEADER, size - A32_STATE_HEADER, digest);
    if (memcmp(data + 48, digest, sizeof(digest))) {
        error_setg(errp, "AArch32 checkpoint payload checksum mismatch");
        return false;
    }
    stage->clock = a32_get(&in, 8);
    cpsr = a32_get(&in, 4);
    mode = cpsr & CPSR_M;
    if (stage->clock < 0 ||
        (cpsr & ~aarch32_cpsr_valid_mask(env->features, &cpu->isar)) ||
        (mode != ARM_CPU_MODE_USR && mode != ARM_CPU_MODE_SYS &&
         mode != ARM_CPU_MODE_FIQ && mode != ARM_CPU_MODE_IRQ &&
         mode != ARM_CPU_MODE_SVC && mode != ARM_CPU_MODE_ABT &&
         mode != ARM_CPU_MODE_UND &&
         !(mode == ARM_CPU_MODE_MON && arm_feature(env, ARM_FEATURE_EL3)) &&
         !(mode == ARM_CPU_MODE_HYP && arm_feature(env, ARM_FEATURE_EL2)))) {
        error_setg(errp, "invalid AArch32 checkpoint clock or CPU mode");
        return false;
    }
    env->pstate = a32_get(&in, 8);
    env->aarch64 = false;
    cpsr_write(env, cpsr, UINT32_MAX, CPSRWriteRaw);
#define GET32_ARRAY(a) do { \
    for (unsigned i = 0; i < ARRAY_SIZE(a); i++) { (a)[i] = a32_get(&in, 4); } \
} while (0)
#define GET64_ARRAY(a) do { \
    for (unsigned i = 0; i < ARRAY_SIZE(a); i++) { (a)[i] = a32_get(&in, 8); } \
} while (0)
    GET32_ARRAY(env->regs);
    GET64_ARRAY(env->xregs);
    env->pc = a32_get(&in, 8);
    env->spsr = a32_get(&in, 4);
    GET64_ARRAY(env->banked_spsr);
    GET32_ARRAY(env->banked_r13);
    GET32_ARRAY(env->banked_r14);
    GET32_ARRAY(env->usr_regs);
    GET32_ARRAY(env->fiq_regs);
    GET64_ARRAY(env->elr_el);
    GET64_ARRAY(env->sp_el);
    env->exclusive_addr = a32_get(&in, 8);
    env->exclusive_val = a32_get(&in, 8);
    env->exclusive_high = a32_get(&in, 8);
    env->hedgehog_exclusive_ram_addr = a32_get(&in, 8);
    env->hedgehog_exclusive_size = a32_get(&in, 4);
    env->exception.syndrome = a32_get(&in, 8);
    env->exception.vaddress = a32_get(&in, 8);
    env->exception.fsr = a32_get(&in, 4);
    env->exception.target_el = a32_get(&in, 4);
    pending = a32_get(&in, 4);
    has_esr = a32_get(&in, 4);
    env->serror.esr = a32_get(&in, 8);
    ext_dabt = a32_get(&in, 4);
    env->teecr = a32_get(&in, 4);
    env->teehbr = a32_get(&in, 4);
    env->irq_line_state = a32_get(&in, 4);
    env->halt_reason = a32_get(&in, 4);
    event = a32_get(&in, 4);
    cpu->power_state = a32_get(&in, 4);
    stage->interrupt_request = a32_get(&in, 4);
    stage->halted = a32_get(&in, 4);
    stage->exception_index = a32_get(&in, 4);
    stage->exit_request = a32_get(&in, 4);
    if (pending > 1 || has_esr > 1 || ext_dabt > 1 || event > 1 ||
        (env->pstate & ~PSTATE_SS) ||
        stage->halted > 1 || stage->exit_request > 1 ||
        !a32_exception_index(stage->exception_index) ||
        cpu->power_state > PSCI_OFF || env->halt_reason > HALT_WFE ||
        env->exception.target_el > 3 ||
        (env->irq_line_state & ~HEDGEHOG_ARM_WAIT_IRQ_LINE_MASK) ||
        (stage->interrupt_request & ~HEDGEHOG_ARM_WAIT_INTERRUPT_MASK) ||
        (env->regs[15] & (env->thumb ? 1 : 3)) ||
        (env->hedgehog_exclusive_size &&
         env->hedgehog_exclusive_size != 1 &&
         env->hedgehog_exclusive_size != 2 &&
         env->hedgehog_exclusive_size != 4 &&
         env->hedgehog_exclusive_size != 8) ||
        (cpu->power_state == PSCI_OFF &&
         (!stage->halted || env->halt_reason != HALT_PSCI)) ||
        (cpu->power_state == PSCI_ON && env->halt_reason == HALT_PSCI) ||
        (!stage->halted && env->halt_reason != NOT_HALTED)) {
        error_setg(errp, "invalid AArch32 checkpoint architectural latches");
        return false;
    }
    env->serror.pending = pending;
    env->serror.has_esr = has_esr;
    env->ext_dabt_raised = ext_dabt;
    env->event_register = event;
    for (unsigned i = 0; i < 32; i++) {
        env->vfp.zregs[i].d[0] = a32_get(&in, 8);
        env->vfp.zregs[i].d[1] = a32_get(&in, 8);
    }
    GET32_ARRAY(env->vfp.xregs);
    if (env->vfp.xregs[ARM_VFP_FPSID] != cpu->reset_fpsid ||
        env->vfp.xregs[ARM_VFP_MVFR0] != cpu->isar.mvfr0 ||
        env->vfp.xregs[ARM_VFP_MVFR1] != cpu->isar.mvfr1 ||
        env->vfp.xregs[ARM_VFP_MVFR2] != cpu->isar.mvfr2 ||
        (env->vfp.xregs[ARM_VFP_FPEXC] & ~(1U << 30))) {
        error_setg(errp, "invalid AArch32 checkpoint FP identity or FPEXC");
        return false;
    }
    fpcr = a32_get(&in, 4);
    fpsr = a32_get(&in, 4);
    vfp_set_fpcr(env, fpcr);
    vfp_set_fpsr(env, fpsr);
    if (vfp_get_fpcr(env) != fpcr || vfp_get_fpsr(env) != fpsr) {
        error_setg(errp, "invalid AArch32 checkpoint FP control/status");
        return false;
    }
    count = a32_get(&in, 4);
    if (count != cpu->cpreg_array_len) {
        error_setg(errp, "AArch32 checkpoint CPREG catalogue length mismatch");
        return false;
    }
    for (unsigned i = 0; i < count; i++) {
        uint64_t index = a32_get(&in, 8);
        const ARMCPRegInfo *ri = get_arm_cp_reginfo(
            cpu->cp_regs, kvm_to_cpreg_id(cpu->cpreg_indexes[i]));
        cpu->cpreg_values[i] = a32_get(&in, 8);
        uint64_t value = cpu->cpreg_values[i];
        if (in.failed || index != cpu->cpreg_indexes[i] || !ri) {
            error_setg(errp, "AArch32 checkpoint CPREG index mismatch");
            return false;
        }
        if ((!(ri->type & ARM_CP_64BIT) &&
             ri->state != ARM_CP_STATE_AA64 && value > UINT32_MAX) ||
            ((ri->type & ARM_CP_CONST) && value != ri->resetvalue) ||
            ((ri->fieldoffset == offsetof(CPUARMState, cp15.c9_pmcr) ||
              ri->fieldoffset == offsetoflow32(CPUARMState, cp15.c9_pmcr)) &&
             ((value ^ cpu->isar.reset_pmcr_el0) &
              ~((uint64_t)PMCR_WRITABLE_MASK)))) {
            error_setg(errp, "invalid AArch32 checkpoint native CPREG value");
            return false;
        }
    }
    for (unsigned i = 0; i < A32_STATE_TIMERS; i++) {
        stage->timer_present[i] = a32_get(&in, 4);
        stage->deadline[i] = a32_get(&in, 8);
        if (stage->timer_present[i] != (a32_timer(live, i) != NULL) ||
            stage->deadline[i] < -1 ||
            (!stage->timer_present[i] && stage->deadline[i] != -1)) {
            error_setg(errp, "invalid AArch32 checkpoint timer shape");
            return false;
        }
    }
    if (in.failed || in.offset != size) {
        error_setg(errp, "incomplete or extended AArch32 checkpoint payload");
        return false;
    }
    /* Every raw write and readback below touches detached state only. */
    pmu_op_start(env);
    bool cpregs_ok = write_list_to_cpustate(cpu);
    pmu_op_finish(env);
    if (!cpregs_ok || is_a64(env) ||
        (mode == ARM_CPU_MODE_HYP && arm_feature(env, ARM_FEATURE_EL3) &&
         !(env->cp15.scr_el3 & SCR_NS)) ||
        (mode == ARM_CPU_MODE_MON && !arm_is_secure(env))) {
        error_setg(errp, "AArch32 checkpoint native CPREG validation failed");
        return false;
    }
    return true;
#undef GET32_ARRAY
#undef GET64_ARRAY
}

bool hedgehog_arm_aarch32_cpu_state(CPUState *cs, uint8_t *data,
                                    size_t capacity, size_t *size, Error **errp)
{
    g_autoptr(GByteArray) out = g_byte_array_new();
    if (!size || !a32_supported(cs, errp)) {
        return false;
    }
    if (!a32_encode(ARM_CPU(cs), out, errp)) {
        return false;
    }
    *size = out->len;
    if (!data && !capacity) {
        return true;
    }
    if (!data || capacity < out->len) {
        error_setg(errp, "AArch32 checkpoint output buffer is too small");
        return false;
    }
    memcpy(data, out->data, out->len);
    return true;
}

bool hedgehog_arm_apply_aarch32_cpu_state(HedgehogBackend *backend, CPUState *cs,
                                          const uint8_t *data, size_t size,
                                          bool restore, Error **errp)
{
    ARMCPU *live = ARM_CPU(cs);
    g_autofree A32Staging *stage = g_new0(A32Staging, 1);
    bool ok;
    if (!a32_supported(cs, errp)) {
        return false;
    }
    a32_stage_init(stage, live);
    ok = a32_decode(live, data, size, stage, errp);
    if (ok && stage->cpu.env.exclusive_addr != UINT64_MAX &&
        stage->cpu.env.hedgehog_exclusive_size) {
        ok = hedgehog_backend_validate_exclusive_ram(
            backend, stage->cpu.env.hedgehog_exclusive_ram_addr,
            stage->cpu.env.hedgehog_exclusive_size, errp);
    }
    if (ok && restore &&
        stage->clock != qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL)) {
        error_setg(errp, "restore matching native clock before AArch32 CPU state");
        ok = false;
    }
    if (ok && restore) {
        CPUARMState *env = &live->env;
        /* Preserve the live host debug objects; rebuild their native values. */
        memcpy(stage->cpu.env.cpu_breakpoint, env->cpu_breakpoint,
               sizeof(env->cpu_breakpoint));
        memcpy(stage->cpu.env.cpu_watchpoint, env->cpu_watchpoint,
               sizeof(env->cpu_watchpoint));
        stage->cpu.env.tlb_fi = env->tlb_fi;
        *env = stage->cpu.env;
        qatomic_set(&live->power_state, stage->cpu.power_state);
        qatomic_set(&cs->interrupt_request, stage->interrupt_request);
        qatomic_set(&cs->exit_request, stage->exit_request);
        cs->exception_index = stage->exception_index;
        cs->halted = stage->halted;
        for (unsigned i = 0; i < A32_STATE_TIMERS; i++) {
            QEMUTimer *timer = a32_timer(live, i);
            if (timer) {
                if (stage->deadline[i] < 0) {
                    timer_del(timer);
                } else {
                    timer_mod_ns(timer, stage->deadline[i]);
                }
            }
        }
        hw_breakpoint_update_all(live);
        hw_watchpoint_update_all(live);
        arm_rebuild_hflags(env);
        tlb_flush(cs);
        tb_flush__exclusive_or_serial();
    }
    a32_stage_clear(stage);
    return ok;
}
