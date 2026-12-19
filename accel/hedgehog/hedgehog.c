/*
 * Minimal Hedgehog-like embedding backend
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "qemu/osdep.h"
#include "qemu/accel.h"
#include "qemu/atomic.h"
#include "qemu/config-file.h"
#include "qemu/cutils.h"
#include "qemu/main-loop.h"
#include "qemu/option.h"
#include "qemu/module.h"
#include "qemu/rcu.h"
#include "qemu/seqlock.h"
#include "system/replay.h"
#include "qemu/target-info.h"
#include "qemu/target-info-qom.h"
#include "qemu/timer.h"
#include "qom/object.h"
#include "qom/qom-qobject.h"
#include "qapi/error.h"
#include "qobject/qjson.h"
#include "qobject/qdict.h"
#include "qobject/qlist.h"
#include "qobject/qstring.h"
#include "chardev/char.h"
#include "hw/core/boards.h"
#include "hw/core/qdev.h"
#include "hw/core/qdev-properties.h"
#include "hw/core/cpu.h"
#include "hw/core/sysbus.h"
#include "hw/core/irq.h"
#include "accel/tcg/cpu-loop.h"
#include "accel/tcg/iommu.h"
#include "exec/cpu-common.h"
#include "exec/cputlb.h"
#include "exec/translation-block.h"
#include "exec/cpu-interrupt.h"
#include "exec/gdbstub.h"
#include "exec/icount.h"
#include "exec/target_page.h"
#include "exec/watchpoint.h"
#include "system/cpus.h"
#include "system/cpu-timers.h"
#include "system/hedgehog-exec-hooks.h"
#include "system/address-spaces.h"
#include "system/system.h"
#include "system/memory.h"
#include "system/physmem.h"
#include "system/tcg.h"
#include "system/hedgehog-backend.h"
#include "tcg/startup.h"
#include "accel/tcg/internal-common.h"
#include "accel/tcg/tcg-accel-ops-icount.h"
#include "system/cpu-timers-internal.h"
#include "system/memory-internal.h"
#include "hedgehog-mmio-device.h"
#include "hedgehog-internal.h"
#include "hedgehog-iommu.h"
#include "system/ramblock.h"

typedef struct HedgehogInitState {
    bool runtime_initialized;
    bool opts_initialized;
    bool property_binding_notifier_registered;
    bool initialized;
    bool board_initialized;
    bool board_backend_active;
    /* Protected by BQL; QEMU's virtual clock is shared across backends. */
    unsigned standalone_active_runs;
    GThread *standalone_dispatcher;
    bool standalone_dispatcher_stop;
    unsigned requested_cpu_count;
    bool standalone_cpu_group;
    char *machine_type;
} HedgehogInitState;

static GMutex hedgehog_init_lock;
static GMutex hedgehog_direct_run_lock;
static GPrivate hedgehog_memory_lock_owner = G_PRIVATE_INIT(NULL);
static HedgehogInitState hedgehog_init_state;

/* QEMU's instruction counter and virtual timer lists are process global. */
static struct {
    bool configured;
    bool claimed;
    bool run_active;
    GThread *run_thread;
    uint64_t domain_id;
    uint64_t epoch;
    unsigned shift;
    int64_t external_instructions;
    int64_t idle_ns;
    HedgehogBackend *owner;
} hedgehog_clock;

typedef struct HedgehogChardev {
    char *id;
    char *label;
    Chardev *chr;
} HedgehogChardev;

static GPtrArray *hedgehog_chardevs;

typedef struct HedgehogPropertyBinding {
    char *object_path;
    char *property;
    char *value;
} HedgehogPropertyBinding;

static GPtrArray *hedgehog_property_bindings;
static NotifierWithReturn hedgehog_property_binding_notifier;

typedef struct HedgehogRAMRegion {
    MemoryRegion mr;
    hwaddr base;
    uint64_t size;
    MemoryRegion *alias_source;
} HedgehogRAMRegion;

/* Stable host-facing collection granularity, independent of target pages. */
#define HEDGEHOG_SNAPSHOT_PAGE_SIZE 0x1000

typedef struct HedgehogMMIOMapping {
    HedgehogMMIODevice *dev;
    hwaddr base;
    uint64_t size;
} HedgehogMMIOMapping;

static bool hedgehog_ranges_overlap(hwaddr lhs_base, uint64_t lhs_size,
                                   hwaddr rhs_base, uint64_t rhs_size)
{
    uint64_t lhs_start = lhs_base;
    uint64_t rhs_start = rhs_base;
    uint64_t lhs_end;
    uint64_t rhs_end;

    if (!lhs_size || !rhs_size) {
        return false;
    }

    lhs_end = lhs_start + lhs_size;
    rhs_end = rhs_start + rhs_size;
    if (lhs_end < lhs_start || rhs_end < rhs_start) {
        return true;
    }

    return lhs_start < rhs_end && rhs_start < lhs_end;
}

typedef struct HedgehogCPUOutputLink {
    HedgehogBackend *backend;
    unsigned index;
    int level;
    qemu_irq irq;
    HedgehogCPUOutputFunc callback;
    void *opaque;
} HedgehogCPUOutputLink;

typedef struct HedgehogCPUOutputEvent {
    HedgehogCPUOutputLink *link;
    bool level;
} HedgehogCPUOutputEvent;

#define HEDGEHOG_SYSTEM_CALL_OBSERVER_QUEUE_LIMIT 4096
#define HEDGEHOG_CPU_WAIT_OBSERVER_QUEUE_LIMIT 4096

typedef struct HedgehogSystemCallPending {
    HedgehogSystemCallEvent request;
    bool routed;
} HedgehogSystemCallPending;

typedef struct HedgehogCPUWaitEventNode {
    HedgehogCPUWaitEvent event;
} HedgehogCPUWaitEventNode;

typedef struct HedgehogInstructionMarkerAarch64GprFilter {
    vaddr marker;
    unsigned gpr_index;
    uint64_t mask;
    uint64_t expected;
} HedgehogInstructionMarkerAarch64GprFilter;

static void hedgehog_backend_free_system_call_pending(void *opaque)
{
    g_free(opaque);
}

/*
 * Pending correlation links are owned here, so restore can stage every
 * allocation with g_try_new before committing any live core.
 */
static HedgehogSystemCallPending *hedgehog_backend_pop_system_call_pending(
    GQueue *queue)
{
    GList *link = g_queue_pop_head_link(queue);
    HedgehogSystemCallPending *pending;

    if (!link) {
        return NULL;
    }
    pending = link->data;
    g_free(link);
    return pending;
}

static void hedgehog_backend_clear_system_call_pending(GQueue *queue)
{
    HedgehogSystemCallPending *pending;

    while ((pending = hedgehog_backend_pop_system_call_pending(queue))) {
        hedgehog_backend_free_system_call_pending(pending);
    }
}

struct HedgehogBackend {
    CPUState *cpu;
    /*
     * Every CPU has a backend view; only the root owns maps and the clock.
     * These views are not separate QEMU machines or process-clock owners.
     */
    HedgehogBackend *group_root;
    GPtrArray *group_cpus;
    HedgehogBackend *active_cpu;
    GThread *active_thread;
    GThread *memory_thread;
    unsigned cpu_index;
    bool cpu_power_requested;
    bool cpu_power_on;
    bool cpu_power_reset;
    uint64_t instruction_count;
    int64_t run_instruction_start;
    AddressSpace *active_as;
    HedgehogBackend *memory_owner;
    bool coherent_ram;
    /* Derived cache, not architectural state. CPU work and RAM writes share
     * group admission; only a complete native monitor scan may clear it. */
    bool may_have_exclusive_ram;
    GPtrArray *iommu_mappings;
    bool board_backed;
    bool owns_cpu;
    bool owns_address_space;
    bool owns_memory_root;
    MemoryRegion root;
    AddressSpace as;
    GPtrArray *ram_regions;
    GPtrArray *mmio_mappings;
    GPtrArray *cpu_output_links;
    /* Queues and readiness bits change together under BQL. Atomic reads let
     * the direct runner skip empty queues without taking that lock. */
    GQueue cpu_output_events;
    bool cpu_output_events_pending;
    GQueue system_call_events;
    bool system_call_events_pending;
    GQueue system_call_pending;
    HedgehogSystemCallObserverFunc system_call_observer;
    void *system_call_observer_opaque;
    uint64_t system_call_observer_sequence;
    uint64_t system_call_observer_dropped_events;
    uint64_t system_call_observer_dropped_pending;
    GQueue cpu_wait_events;
    bool cpu_wait_events_pending;
    HedgehogCPUWaitObserverFunc cpu_wait_observer;
    void *cpu_wait_observer_opaque;
    uint64_t cpu_wait_observer_dropped_events;
    HedgehogCPUResetObserverFunc cpu_reset_observer;
    void *cpu_reset_observer_opaque;
    bool cpu_reset_requested;
    QEMUTimer *host_timer;
    HedgehogVirtualTimerFunc host_timer_callback;
    void *host_timer_opaque;
    bool host_timer_pending;
    bool arm64_reset_state_configured;
    unsigned arm64_reset_el;
    bool arm64_reset_secure;
    bool execution_started;
    GThread *direct_run_thread;
    bool stop_requested;
    bool invalid_mem_seen;
    HedgehogInvalidMemInfo invalid_mem_info;
    GArray *instruction_markers;
    GPtrArray *instruction_marker_breakpoints;
    HedgehogExecHookFunc instruction_marker_hook;
    void *instruction_marker_opaque;
    GArray *instruction_marker_aarch64_gpr_filters;
    CPUWatchpoint *write_watchpoint;
    HedgehogExecHookFunc write_watchpoint_hook;
    void *write_watchpoint_opaque;
    bool write_watchpoint_hit;
    vaddr write_watchpoint_address;
    bool dirty_ram_tracking;
};

static HedgehogBackend *hedgehog_backend_group_root(HedgehogBackend *uc)
{
    return uc && uc->group_root ? uc->group_root : uc;
}

static HedgehogBackend *hedgehog_backend_memory_owner(HedgehogBackend *uc)
{
    return uc ? (uc->memory_owner ?: uc) : NULL;
}

unsigned hedgehog_backend_cpu_count(HedgehogBackend *uc)
{
    HedgehogBackend *root = hedgehog_backend_group_root(uc);

    return root ? (root->group_cpus ? root->group_cpus->len : 1) : 0;
}

HedgehogBackend *hedgehog_backend_cpu_view(HedgehogBackend *uc, unsigned index)
{
    HedgehogBackend *root = hedgehog_backend_group_root(uc);

    if (!root || index >= hedgehog_backend_cpu_count(root)) {
        return NULL;
    }
    return root->group_cpus ? g_ptr_array_index(root->group_cpus, index) : root;
}

int hedgehog_backend_current_cpu_index(HedgehogBackend *uc)
{
    HedgehogBackend *root = hedgehog_backend_group_root(uc);
    HedgehogBackend *active;

    if (!root) {
        return -1;
    }
    active = qatomic_read(&root->active_cpu);
    if (!active ||
        qatomic_read(&active->direct_run_thread) != g_thread_self() ||
        current_cpu != active->cpu) {
        return -1;
    }
    return active->cpu_index;
}

static bool hedgehog_backend_group_stopped(HedgehogBackend *uc)
{
    unsigned i;

    for (i = 0; i < hedgehog_backend_cpu_count(uc); i++) {
        CPUState *cpu = hedgehog_backend_cpu_view(uc, i)->cpu;

        if (qatomic_read(&cpu->running) ||
            hedgehog_exec_hook_direct_run_active(cpu) ||
            hedgehog_exec_hook_cpu_work_active(cpu)) {
            return false;
        }
    }
    return true;
}

/* Queued maintenance can still be finishing after direct execution stops. */
static bool hedgehog_backend_group_execution_stopped(HedgehogBackend *uc)
{
    unsigned i;

    for (i = 0; i < hedgehog_backend_cpu_count(uc); i++) {
        CPUState *cpu = hedgehog_backend_cpu_view(uc, i)->cpu;

        if (qatomic_read(&cpu->running) ||
            hedgehog_exec_hook_direct_run_active(cpu)) {
            return false;
        }
    }
    return true;
}

/*
 * The host caller lease includes queued callbacks before/after execution.
 * It is separate from the native direct-run and clock ownership lifetimes.
 */
typedef struct HedgehogGroupRunLease {
    HedgehogBackend *cpu;
} HedgehogGroupRunLease;

static void hedgehog_backend_release_group_run_lease(
    HedgehogGroupRunLease *lease)
{
    HedgehogBackend *root;

    if (!lease->cpu) {
        return;
    }
    BQL_LOCK_GUARD();
    root = hedgehog_backend_group_root(lease->cpu);
    g_assert(qatomic_read(&root->active_cpu) == lease->cpu);
    g_assert(qatomic_read(&root->active_thread) == g_thread_self());
    qatomic_set(&root->active_cpu, NULL);
    qatomic_set(&root->active_thread, NULL);
}

G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC(HedgehogGroupRunLease,
                               hedgehog_backend_release_group_run_lease)

static bool hedgehog_backend_group_execution_started(HedgehogBackend *uc)
{
    unsigned index;

    for (index = 0; index < hedgehog_backend_cpu_count(uc); index++) {
        if (hedgehog_backend_cpu_view(uc, index)->execution_started) {
            return true;
        }
    }
    return false;
}

static void hedgehog_backend_clear_instruction_markers_locked(
    HedgehogBackend *uc);
static void hedgehog_backend_clear_write_watchpoint_locked(
    HedgehogBackend *uc);
static bool hedgehog_backend_instruction_marker_filtered_out(
    HedgehogBackend *uc, CPUState *cpu, vaddr pc, void *opaque);

bool hedgehog_backend_configure_deterministic_clock(
    uint64_t domain_id, uint64_t epoch, unsigned shift, Error **errp)
{
    static QemuOptsList options = {
        .name = "hedgehog-icount",
        .head = QTAILQ_HEAD_INITIALIZER(options.head),
        .desc = {
            { .name = "shift", .type = QEMU_OPT_STRING },
            { .name = "sleep", .type = QEMU_OPT_BOOL },
            { .name = "align", .type = QEMU_OPT_BOOL },
            { }
        },
    };
    QemuOpts *opts;
    g_autofree char *shift_string = g_strdup_printf("%u", shift);
    bool ok;

    g_mutex_lock(&hedgehog_init_lock);
    if (!domain_id || !epoch || shift > 10 || hedgehog_clock.configured ||
        hedgehog_init_state.runtime_initialized || icount_enabled()) {
        error_setg(errp, "deterministic clock requires a unique nonzero domain "
                   "and epoch, shift 0..10, before QEMU initialization");
        g_mutex_unlock(&hedgehog_init_lock);
        return false;
    }
    opts = qemu_opts_create(&options, NULL, false, &error_abort);
    qemu_opt_set(opts, "shift", shift_string, &error_abort);
    qemu_opt_set_bool(opts, "sleep", false, &error_abort);
    qemu_opt_set_bool(opts, "align", false, &error_abort);
    ok = icount_configure(opts, errp);
    qemu_opts_del(opts);
    if (ok) {
        hedgehog_clock.configured = true;
        hedgehog_clock.domain_id = domain_id;
        hedgehog_clock.epoch = epoch;
        hedgehog_clock.shift = shift;
    }
    g_mutex_unlock(&hedgehog_init_lock);
    return ok;
}

/* Caller holds BQL. Observation is also legal at the owner's I/O boundary. */
static bool hedgehog_clock_require_owner(HedgehogBackend *uc, bool stopped,
                                         Error **errp)
{
    HedgehogBackend *root = hedgehog_backend_group_root(uc);
    HedgehogBackend *active = root ? qatomic_read(&root->active_cpu) : NULL;

    if (!uc || !uc->cpu || !hedgehog_clock.configured ||
        hedgehog_clock.owner != root || uc->board_backed) {
        error_setg(errp, "backend does not own the deterministic clock domain");
        return false;
    }
    if (stopped && !hedgehog_backend_group_stopped(root)) {
        error_setg(errp,
                   "deterministic clock operation has admitted scheduler work");
        return false;
    }
    if (hedgehog_clock.run_active &&
        (stopped || hedgehog_clock.run_thread != g_thread_self() ||
         (active && qatomic_read(&active->cpu->running) &&
          !active->cpu->neg.can_do_io))) {
        error_setg(errp, "deterministic clock operation requires a stopped "
                   "owner or an observational I/O boundary");
        return false;
    }
    return true;
}

bool hedgehog_backend_deterministic_clock_state(
    HedgehogBackend *uc, HedgehogDeterministicClockState *state,
    Error **errp)
{
    BQL_LOCK_GUARD();

    if (!state || !hedgehog_clock_require_owner(uc, false, errp)) {
        return false;
    }
    *state = (HedgehogDeterministicClockState) {
        .version = HEDGEHOG_DETERMINISTIC_CLOCK_VERSION,
        .size = sizeof(*state),
        .domain_id = hedgehog_clock.domain_id,
        .epoch = hedgehog_clock.epoch,
        .shift = hedgehog_clock.shift,
        .mode = ICOUNT_PRECISE,
        .instruction_count = icount_get_raw(),
        .external_instructions = hedgehog_clock.external_instructions,
        .idle_ns = hedgehog_clock.idle_ns,
        .bias_ns = qatomic_read(&timers_state.qemu_icount_bias),
    };
    state->clock_ns = icount_get();
    return true;
}

static bool hedgehog_clock_validate_state(
    HedgehogBackend *uc, const HedgehogDeterministicClockState *state,
    Error **errp)
{
    int64_t bias, now;

    if (!hedgehog_clock_require_owner(uc, true, errp)) {
        return false;
    }
    if (!state || state->version != HEDGEHOG_DETERMINISTIC_CLOCK_VERSION ||
        state->size != sizeof(*state) || state->mode != ICOUNT_PRECISE ||
        state->domain_id != hedgehog_clock.domain_id ||
        state->epoch != hedgehog_clock.epoch ||
        state->shift != hedgehog_clock.shift ||
        state->instruction_count < 0 || state->external_instructions < 0 ||
        state->idle_ns < 0 || state->bias_ns < 0 || state->clock_ns < 0 ||
        state->instruction_count > (INT64_MAX >> state->shift) ||
        state->external_instructions > (INT64_MAX >> state->shift) ||
        __builtin_add_overflow(state->external_instructions << state->shift,
                               state->idle_ns, &bias) ||
        bias != state->bias_ns ||
        __builtin_add_overflow(state->instruction_count << state->shift,
                               bias, &now) || now != state->clock_ns) {
        error_setg(errp,
                   "incompatible or inconsistent deterministic clock state");
        return false;
    }
    return true;
}

bool hedgehog_backend_validate_deterministic_clock(
    HedgehogBackend *uc, const HedgehogDeterministicClockState *state,
    Error **errp)
{
    BQL_LOCK_GUARD();
    return hedgehog_clock_validate_state(uc, state, errp);
}

/* Restore does not dispatch callbacks or timers. */
bool hedgehog_backend_restore_deterministic_clock(
    HedgehogBackend *uc, const HedgehogDeterministicClockState *state,
    Error **errp)
{
    BQL_LOCK_GUARD();
    if (!hedgehog_clock_validate_state(uc, state, errp)) {
        return false;
    }
    hedgehog_exec_hook_clear_instruction_marker_resume(uc->cpu);
    seqlock_write_lock(&timers_state.vm_clock_seqlock,
                       &timers_state.vm_clock_lock);
    qatomic_set(&timers_state.qemu_icount, state->instruction_count);
    qatomic_set(&timers_state.qemu_icount_bias, state->bias_ns);
    seqlock_write_unlock(&timers_state.vm_clock_seqlock,
                         &timers_state.vm_clock_lock);
    hedgehog_clock.external_instructions = state->external_instructions;
    hedgehog_clock.idle_ns = state->idle_ns;
    return true;
}

static void hedgehog_clock_run_due_timers(void)
{
    qemu_clock_enable(QEMU_CLOCK_VIRTUAL, true);
    qemu_clock_run_timers(QEMU_CLOCK_VIRTUAL);
    qemu_clock_enable(QEMU_CLOCK_VIRTUAL, false);
}

bool hedgehog_backend_advance_external_clock(
    HedgehogBackend *uc, uint64_t instructions, Error **errp)
{
    int64_t delta, now, external, bias;
    BQL_LOCK_GUARD();

    if (!hedgehog_clock_require_owner(uc, true, errp)) {
        return false;
    }
    if (instructions > (INT64_MAX >> hedgehog_clock.shift) ||
        __builtin_add_overflow(hedgehog_clock.external_instructions,
                               instructions, &external)) {
        error_setg(errp, "external instruction count overflows the clock");
        return false;
    }
    delta = instructions << hedgehog_clock.shift;
    if (__builtin_add_overflow(icount_get(), delta, &now) ||
        __builtin_add_overflow(timers_state.qemu_icount_bias, delta, &bias)) {
        error_setg(errp, "external work overflows deterministic time");
        return false;
    }
    seqlock_write_lock(&timers_state.vm_clock_seqlock,
                       &timers_state.vm_clock_lock);
    qatomic_set(&timers_state.qemu_icount_bias, bias);
    seqlock_write_unlock(&timers_state.vm_clock_seqlock,
                         &timers_state.vm_clock_lock);
    hedgehog_clock.external_instructions = external;
    hedgehog_clock_run_due_timers();
    return true;
}

bool hedgehog_backend_advance_idle_clock(
    HedgehogBackend *uc, int64_t external_deadline_ns, bool *advanced,
    Error **errp)
{
    int64_t now, delta, external_delta, bias, idle;
    BQL_LOCK_GUARD();

    if (!advanced || !hedgehog_clock_require_owner(uc, true, errp)) {
        return false;
    }
    if (external_deadline_ns < -1) {
        error_setg(errp, "invalid external idle deadline");
        return false;
    }
    if (hedgehog_backend_cpu_count(uc) > 1) {
        const HedgehogArchOps *ops = hedgehog_arch_ops();
        unsigned index;

        for (index = 0; index < hedgehog_backend_cpu_count(uc); index++) {
            HedgehogBackend *core = hedgehog_backend_cpu_view(uc, index);

            if (core->cpu_power_requested || core->cpu_reset_requested ||
                core->host_timer_pending ||
                !g_queue_is_empty(&core->cpu_output_events) ||
                !g_queue_is_empty(&core->cpu_wait_events) ||
                !g_queue_is_empty(&core->system_call_events) ||
                (ops && ops->cpu_powered_on && ops->cpu_powered_on(core->cpu) &&
                 (!core->cpu->halted || cpu_has_work(core->cpu)))) {
                error_setg(errp, "idle advance requires every CPU powered off "
                           "or waiting without pending work/events");
                return false;
            }
        }
    }
    *advanced = false;
    now = icount_get();
    qemu_clock_enable(QEMU_CLOCK_VIRTUAL, true);
    delta = qemu_clock_deadline_ns_all(QEMU_CLOCK_VIRTUAL,
                                      QEMU_TIMER_ATTR_ALL);
    qemu_clock_enable(QEMU_CLOCK_VIRTUAL, false);
    external_delta = external_deadline_ns < 0 ? -1 :
        MAX(external_deadline_ns - now, 0);
    delta = qemu_soonest_timeout(delta, external_delta);
    if (delta < 0) {
        return true;
    }
    if (__builtin_add_overflow(now, delta, &now) ||
        __builtin_add_overflow(timers_state.qemu_icount_bias, delta, &bias) ||
        __builtin_add_overflow(hedgehog_clock.idle_ns, delta, &idle)) {
        error_setg(errp, "idle deadline overflows deterministic time");
        return false;
    }
    seqlock_write_lock(&timers_state.vm_clock_seqlock,
                       &timers_state.vm_clock_lock);
    qatomic_set(&timers_state.qemu_icount_bias, bias);
    seqlock_write_unlock(&timers_state.vm_clock_seqlock,
                         &timers_state.vm_clock_lock);
    hedgehog_clock.idle_ns = idle;
    hedgehog_clock_run_due_timers();
    *advanced = true;
    return true;
}

static void hedgehog_backend_capture_virtual_timer(void *opaque)
{
    HedgehogBackend *uc = opaque;
    BQL_LOCK_GUARD();

    uc->host_timer_pending = true;
    qatomic_set(&uc->cpu_output_events_pending, true);
    cpu_exit(uc->cpu);
    qemu_cond_broadcast(uc->cpu->halt_cond);
}

bool hedgehog_backend_connect_virtual_timer(HedgehogBackend *uc,
                                             HedgehogVirtualTimerFunc callback,
                                             void *opaque, Error **errp)
{
    BQL_LOCK_GUARD();

    if (!uc || uc->board_backed ||
        (callback && hedgehog_backend_group_execution_started(uc))) {
        error_setg(errp, "Virtual timer connection requires a fresh standalone backend");
        return false;
    }
    if (uc->host_timer) {
        timer_del(uc->host_timer);
    } else if (callback) {
        uc->host_timer = timer_new_ns(QEMU_CLOCK_VIRTUAL,
                                     hedgehog_backend_capture_virtual_timer, uc);
    }
    uc->host_timer_callback = callback;
    uc->host_timer_opaque = opaque;
    uc->host_timer_pending = false;
    return true;
}

bool hedgehog_backend_arm_virtual_timer(HedgehogBackend *uc, int64_t deadline_ns)
{
    BQL_LOCK_GUARD();

    if (!uc || !uc->host_timer || !uc->host_timer_callback) {
        return false;
    }
    uc->host_timer_pending = false;
    if (deadline_ns < 0) {
        timer_del(uc->host_timer);
    } else {
        timer_mod_ns(uc->host_timer, deadline_ns);
    }
    qemu_notify_event();
    return true;
}

static void hedgehog_backend_capture_cpu_output(void *opaque, int index, int level)
{
    HedgehogCPUOutputLink *link = opaque;
    HedgehogBackend *uc = link->backend;
    HedgehogCPUOutputEvent *event;
    BQL_LOCK_GUARD();

    if (link->level == !!level) {
        return;
    }
    link->level = !!level;
    if (!link->callback) {
        return;
    }
    event = g_new(HedgehogCPUOutputEvent, 1);
    event->link = link;
    event->level = !!level;
    g_queue_push_tail(&uc->cpu_output_events, event);
    qatomic_set(&uc->cpu_output_events_pending, true);
    cpu_exit(uc->cpu);
    qemu_cond_broadcast(uc->cpu->halt_cond);
}

bool hedgehog_backend_connect_cpu_output(HedgehogBackend *uc, unsigned index,
                                         HedgehogCPUOutputFunc callback,
                                         void *opaque, Error **errp)
{
    NamedGPIOList *gpios;
    HedgehogCPUOutputLink *link;
    unsigned i;
    int outputs = 0;
    BQL_LOCK_GUARD();

    if (!uc || uc->board_backed ||
        (callback && hedgehog_backend_group_execution_started(uc))) {
        error_setg(errp, "CPU output connection requires a fresh standalone backend");
        return false;
    }
    for (i = 0; i < uc->cpu_output_links->len; i++) {
        link = g_ptr_array_index(uc->cpu_output_links, i);
        if (link->index == index) {
            link->callback = callback;
            link->opaque = opaque;
            return true;
        }
    }
    QLIST_FOREACH(gpios, &DEVICE(uc->cpu)->gpios, node) {
        if (!gpios->name) {
            outputs = gpios->num_out;
            break;
        }
    }
    if (!callback || index >= outputs) {
        error_setg(errp, "CPU anonymous output index is not available");
        return false;
    }
    link = g_new0(HedgehogCPUOutputLink, 1);
    link->backend = uc;
    link->index = index;
    link->callback = callback;
    link->opaque = opaque;
    link->irq = qemu_allocate_irq(hedgehog_backend_capture_cpu_output, link, index);
    qdev_connect_gpio_out(DEVICE(uc->cpu), index, link->irq);
    g_ptr_array_add(uc->cpu_output_links, link);
    return true;
}

static void hedgehog_backend_dispatch_cpu_outputs(HedgehogBackend *uc)
{
    GQueue events = G_QUEUE_INIT;
    HedgehogCPUOutputEvent *event;
    bool timer_pending;

    /* Only the direct-run caller invokes host callbacks, outside BQL. Native
     * timer dispatch may hold BQL and must never acquire a Python GIL there. */
    if (!qatomic_read(&uc->cpu_output_events_pending)) {
        return;
    }
    g_assert(!bql_locked());
    {
        BQL_LOCK_GUARD();
        events = uc->cpu_output_events;
        g_queue_init(&uc->cpu_output_events);
        timer_pending = uc->host_timer_pending;
        uc->host_timer_pending = false;
        qatomic_set(&uc->cpu_output_events_pending, false);
    }
    if (timer_pending && uc->host_timer_callback) {
        uc->host_timer_callback(uc->host_timer_opaque);
    }
    while ((event = g_queue_pop_head(&events))) {
        HedgehogCPUOutputLink *link = event->link;
        if (link->callback) {
            link->callback(link->opaque, link->index, event->level);
        }
        g_free(event);
    }
}

static void hedgehog_backend_clear_system_call_events_locked(HedgehogBackend *uc)
{
    g_queue_clear_full(&uc->system_call_events, g_free);
    qatomic_set(&uc->system_call_events_pending, false);
    hedgehog_backend_clear_system_call_pending(&uc->system_call_pending);
}

bool hedgehog_backend_connect_system_call_observer(
    HedgehogBackend *uc, HedgehogSystemCallObserverFunc callback,
    void *opaque, Error **errp)
{
    BQL_LOCK_GUARD();

    if (!uc || uc->board_backed ||
        (callback && hedgehog_backend_group_execution_started(uc))) {
        error_setg(errp,
                   "System-call observation requires a fresh standalone backend");
        return false;
    }
    hedgehog_backend_clear_system_call_events_locked(uc);
    uc->system_call_observer = callback;
    uc->system_call_observer_opaque = opaque;
    uc->system_call_observer_sequence = 0;
    uc->system_call_observer_dropped_events = 0;
    uc->system_call_observer_dropped_pending = 0;
    return true;
}

static void hedgehog_backend_queue_system_call_event_locked(
    HedgehogBackend *uc, const HedgehogSystemCallEvent *event)
{
    HedgehogSystemCallEvent *copy = g_new(HedgehogSystemCallEvent, 1);

    if (g_queue_get_length(&uc->system_call_events) >=
        HEDGEHOG_SYSTEM_CALL_OBSERVER_QUEUE_LIMIT) {
        g_free(g_queue_pop_head(&uc->system_call_events));
        if (uc->system_call_observer_dropped_events != UINT64_MAX) {
            uc->system_call_observer_dropped_events++;
        }
    }
    *copy = *event;
    g_queue_push_tail(&uc->system_call_events, copy);
    qatomic_set(&uc->system_call_events_pending, true);
    /* Yield at an instruction boundary so an unbounded direct run can deliver
     * the observer event on its caller thread before resuming guest work. */
    cpu_exit(uc->cpu);
    qemu_cond_broadcast(uc->cpu->halt_cond);
}

void hedgehog_backend_report_system_call_request(
    HedgehogBackend *uc, HedgehogSystemCallKind kind, vaddr pc,
    unsigned source_el, unsigned immediate, const uint64_t x[8])
{
    HedgehogSystemCallEvent event = { 0 };
    HedgehogSystemCallPending *pending;

    if (!uc || !x) {
        return;
    }
    BQL_LOCK_GUARD();
    if (!uc->system_call_observer) {
        return;
    }
    /* UINT64_MAX is an explicit terminal sentinel, never a reused ID. */
    if (uc->system_call_observer_sequence >= UINT64_MAX - 1) {
        uc->system_call_observer_sequence = UINT64_MAX;
        return;
    }
    event.sequence = ++uc->system_call_observer_sequence;
    event.pc = pc;
    event.return_pc = pc + 4;
    memcpy(event.x, x, sizeof(event.x));
    event.source_el = source_el;
    event.target_el = UINT32_MAX;
    event.return_el = UINT32_MAX;
    event.immediate = immediate & 0xffff;
    event.kind = kind;
    event.phase = HEDGEHOG_SYSTEM_CALL_EVENT_REQUEST;
    pending = g_new0(HedgehogSystemCallPending, 1);
    pending->request = event;
    if (g_queue_get_length(&uc->system_call_pending) >=
        HEDGEHOG_SYSTEM_CALL_OBSERVER_QUEUE_LIMIT) {
        hedgehog_backend_free_system_call_pending(
            hedgehog_backend_pop_system_call_pending(&uc->system_call_pending));
        if (uc->system_call_observer_dropped_pending != UINT64_MAX) {
            uc->system_call_observer_dropped_pending++;
        }
    }
    GList *pending_link = g_new0(GList, 1);
    pending_link->data = pending;
    g_queue_push_tail_link(&uc->system_call_pending, pending_link);
    hedgehog_backend_queue_system_call_event_locked(uc, &event);
}

void hedgehog_backend_report_system_call_route(
    HedgehogBackend *uc, HedgehogSystemCallKind kind, vaddr return_pc,
    unsigned target_el)
{
    GList *link;

    if (!uc) {
        return;
    }
    BQL_LOCK_GUARD();
    if (!uc->system_call_observer) {
        return;
    }
    for (link = uc->system_call_pending.tail; link; link = link->prev) {
        HedgehogSystemCallPending *candidate = link->data;

        if (candidate->request.kind == kind &&
            candidate->request.return_pc == return_pc && !candidate->routed) {
            candidate->request.target_el = target_el;
            candidate->routed = true;
            return;
        }
    }
}

void hedgehog_backend_report_system_call_complete(
    HedgehogBackend *uc, vaddr return_pc, unsigned exception_el,
    unsigned return_el, const uint64_t x[8])
{
    HedgehogSystemCallPending *pending = NULL;
    HedgehogSystemCallEvent event;
    GList *link;

    if (!uc || !x) {
        return;
    }
    BQL_LOCK_GUARD();
    if (!uc->system_call_observer) {
        return;
    }
    for (link = uc->system_call_pending.tail; link; link = link->prev) {
        HedgehogSystemCallPending *candidate = link->data;

        if (candidate->routed && candidate->request.return_pc == return_pc &&
            candidate->request.target_el == exception_el) {
            pending = candidate;
            g_queue_unlink(&uc->system_call_pending, link);
            g_free(link);
            break;
        }
    }
    if (!pending) {
        /*
         * Keep a truthful request-only row for host-handled, non-returning,
         * evicted, and ERET-from-the-wrong-EL calls.
         */
        return;
    }
    event = pending->request;
    g_free(pending);
    memcpy(event.x, x, sizeof(event.x));
    event.return_el = return_el;
    event.phase = HEDGEHOG_SYSTEM_CALL_EVENT_COMPLETE;
    hedgehog_backend_queue_system_call_event_locked(uc, &event);
}

/* Observer state never executes, drains events, or changes architecture. */
static bool hedgehog_observer_state_admit(HedgehogBackend *uc, bool strict,
                                         BQLLockAuto **acquired, Error **errp)
{
    HedgehogBackend *root, *active;
    bool owner;
    unsigned i;

    if (!uc || !uc->cpu || uc->board_backed) {
        error_setg(errp, "observer state requires a standalone CPU group");
        return false;
    }
    root = hedgehog_backend_group_root(uc);
    active = qatomic_read(&root->active_cpu);
    if (active && qatomic_read(&root->active_thread) != g_thread_self()) {
        error_setg(errp, "observer state rejects a foreign direct runner");
        return false;
    }
    if (!bql_locked()) {
        /*
         * Host observers run outside BQL. A verified direct-run owner may
         * wait for native bookkeeping to release it without losing its
         * group lease. The same verified caller also owns queued callbacks
         * at the stopped prefix/suffix boundary, outside native execution.
         * Merely observing a stopped group is not ownership. Strict
         * checkpoints and unowned callers remain nonblocking.
         */
        owner = !strict && active &&
            qatomic_read(&root->active_thread) == g_thread_self() &&
            ((hedgehog_exec_hook_direct_run_active(active->cpu) &&
              qatomic_read(&active->direct_run_thread) == g_thread_self() &&
              (!qatomic_read(&active->cpu->running) ||
               active->cpu->neg.can_do_io)) ||
             hedgehog_backend_group_execution_stopped(root));
        if (owner) {
            bql_lock();
        } else if (!bql_trylock()) {
            error_setg(errp,
                       "observer state requires uncontended BQL ownership");
            return false;
        }
        *acquired = (BQLLockAuto *)(uintptr_t)1;
    }
    active = qatomic_read(&root->active_cpu);
    if (!strict && active &&
        qatomic_read(&root->active_thread) == g_thread_self() &&
        hedgehog_backend_group_execution_stopped(root)) {
        /*
         * The caller lease excludes another direct runner, but does not
         * exclude queued maintenance on a parked CPU. Safe work drops BQL
         * while running and takes it again before clearing its active flag.
         * Wait with BQL released rather than draining or rejecting that work.
         * Never do this from an executing CPU's I/O callback: exclusive work
         * may itself be waiting for that CPU to finish execution.
         */
        for (i = 0; i < hedgehog_backend_cpu_count(root);) {
            CPUState *cpu = hedgehog_backend_cpu_view(root, i)->cpu;

            if (hedgehog_exec_hook_cpu_work_active(cpu)) {
                qemu_cond_wait_bql(cpu->halt_cond);
                /* Another core may have begun work while BQL was dropped. */
                i = 0;
            } else {
                i++;
            }
        }
        active = qatomic_read(&root->active_cpu);
    }
    if (strict) {
        if (active || !hedgehog_backend_group_stopped(root)) {
            error_setg(errp,
                       "observer checkpoint requires an inactive stopped group");
            return false;
        }
    } else if (active) {
        owner = qatomic_read(&root->active_thread) == g_thread_self() &&
            ((hedgehog_exec_hook_direct_run_active(active->cpu) &&
              qatomic_read(&active->direct_run_thread) == g_thread_self() &&
              (!qatomic_read(&active->cpu->running) ||
               active->cpu->neg.can_do_io)) ||
             hedgehog_backend_group_stopped(root));
        if (!owner) {
            error_setg(errp,
                       "request status requires a stopped or owner I/O boundary");
            return false;
        }
    } else if (!hedgehog_backend_group_stopped(root)) {
        error_setg(errp, "request status requires a stopped group");
        return false;
    }
    for (i = 0; i < hedgehog_backend_cpu_count(root); i++) {
        HedgehogBackend *core = hedgehog_backend_cpu_view(root, i);
        if (hedgehog_exec_hook_cpu_work_active(core->cpu) ||
            (strict && (!cpu_work_list_empty(core->cpu) ||
                        core->cpu_power_requested ||
                        core->cpu_reset_requested ||
                        core->host_timer_pending ||
                        !g_queue_is_empty(&core->cpu_output_events) ||
                        !g_queue_is_empty(&core->cpu_wait_events) ||
                        !g_queue_is_empty(&core->system_call_events)))) {
            error_setg(errp,
                       "observer checkpoint has queued work, actions or events");
            return false;
        }
    }
    return true;
}

bool hedgehog_backend_system_call_observer_state(
    HedgehogBackend *uc, HedgehogSystemCallObserverState *state,
    HedgehogSystemCallObserverCore *cores, size_t core_capacity,
    HedgehogSystemCallPendingRecord *pending, size_t pending_capacity,
    Error **errp)
{
    g_autoptr(BQLLockAuto) acquired = NULL;
    uint64_t total = 0;
    unsigned i, count;
    size_t cursor = 0;
    GList *link;

    if (!state || !hedgehog_observer_state_admit(uc, true, &acquired, errp)) {
        if (!state) {
            error_setg(errp, "observer state header is required");
        }
        return false;
    }
    count = hedgehog_backend_cpu_count(uc);
    for (i = 0; i < count; i++) {
        HedgehogBackend *core = hedgehog_backend_cpu_view(uc, i);
        if (core->system_call_observer_sequence == UINT64_MAX) {
            error_setg(errp,
                       "system-call observer request sequence is exhausted");
            return false;
        }
        total += g_queue_get_length(&core->system_call_pending);
    }
    *state = (HedgehogSystemCallObserverState) {
        .version = 1, .size = sizeof(*state), .cpu_count = count,
        .pending_count = total,
    };
    if (!cores && !pending && !core_capacity && !pending_capacity) {
        return true;
    }
    if (!cores || core_capacity < count || (total && !pending) ||
        pending_capacity < total) {
        error_setg(errp,
                   "observer state output capacity changed or is insufficient");
        return false;
    }
    for (i = 0; i < count; i++) {
        HedgehogBackend *core = hedgehog_backend_cpu_view(uc, i);
        cores[i] = (HedgehogSystemCallObserverCore) {
            .version = 1, .size = sizeof(cores[i]), .cpu_index = i,
            .observer_enabled = core->system_call_observer != NULL,
            .observer_sequence = core->system_call_observer_sequence,
            .dropped_events = core->system_call_observer_dropped_events,
            .dropped_pending = core->system_call_observer_dropped_pending,
            .pending_count = g_queue_get_length(&core->system_call_pending),
        };
        for (link = core->system_call_pending.head; link; link = link->next) {
            HedgehogSystemCallPending *item = link->data;
            pending[cursor++] = (HedgehogSystemCallPendingRecord) {
                .request = item->request, .routed = item->routed,
            };
        }
    }
    return true;
}

/*
 * Necessary history bounds for the two independent bounded queues. Each
 * request emits one event; each matching completion removes one pending
 * request and emits at most one further event. Reset-cleared requests only
 * make this upper bound looser. Reconnection resets the entire history.
 */
static bool hedgehog_observer_history_valid(uint64_t sequence,
                                            uint64_t dropped_pending,
                                            uint64_t dropped_events,
                                            uint32_t pending_count)
{
    const uint64_t capacity = HEDGEHOG_SYSTEM_CALL_OBSERVER_MAX_PENDING;
    uint64_t completed, max_drops, base;

    if (sequence == UINT64_MAX ||
        dropped_pending > (sequence >= capacity ? sequence - capacity : 0) ||
        pending_count > sequence - dropped_pending) {
        return false;
    }
    completed = sequence - dropped_pending - pending_count;
    if (sequence >= capacity) {
        base = sequence - capacity;
        /*
         * Saturate the mathematical event bound, never its intermediate
         * 2*sequence expression. All representable counters then fit.
         */
        max_drops = completed > UINT64_MAX - base ?
            UINT64_MAX : base + completed;
    } else {
        /* Both terms are below the fixed transport capacity. */
        base = sequence + completed;
        max_drops = base > capacity ? base - capacity : 0;
    }
    return dropped_events <= max_drops;
}

static bool hedgehog_observer_validate_locked(
    HedgehogBackend *uc, const HedgehogSystemCallObserverState *state,
    const HedgehogSystemCallObserverCore *cores, size_t core_count,
    const HedgehogSystemCallPendingRecord *pending, size_t pending_count,
    Error **errp)
{
    size_t cursor = 0;
    unsigned i, j;

    if (!state || !cores || state->version != 1 ||
        state->size != sizeof(*state) || state->reserved ||
        state->cpu_count != hedgehog_backend_cpu_count(uc) ||
        core_count != state->cpu_count ||
        state->pending_count != pending_count ||
        pending_count > (uint64_t)core_count *
                        HEDGEHOG_SYSTEM_CALL_OBSERVER_MAX_PENDING ||
        (pending_count && !pending)) {
        error_setg(errp, "incompatible observer state topology or framing");
        return false;
    }
    for (i = 0; i < core_count; i++) {
        const HedgehogSystemCallObserverCore *core = &cores[i];
        HedgehogBackend *actual = hedgehog_backend_cpu_view(uc, i);
        uint64_t previous = core->dropped_pending;
        if (core->version != 1 || core->size != sizeof(*core) ||
            core->reserved ||
            core->cpu_index != i || core->observer_enabled > 1 ||
            core->observer_enabled != (actual->system_call_observer != NULL) ||
            core->observer_sequence == UINT64_MAX ||
            !hedgehog_observer_history_valid(core->observer_sequence,
                core->dropped_pending, core->dropped_events,
                core->pending_count) ||
            core->pending_count > HEDGEHOG_SYSTEM_CALL_OBSERVER_MAX_PENDING ||
            core->pending_count > pending_count - cursor ||
            (!core->observer_enabled && (core->observer_sequence ||
                core->dropped_events || core->dropped_pending ||
                core->pending_count))) {
            error_setg(errp, "invalid observer core configuration or sequence");
            return false;
        }
        for (j = 0; j < core->pending_count; j++, cursor++) {
            const HedgehogSystemCallPendingRecord *item = &pending[cursor];
            const HedgehogSystemCallEvent *event = &item->request;
            if (item->reserved || item->routed > 1 || !event->sequence ||
                event->sequence <= previous ||
                event->sequence > core->observer_sequence ||
                event->phase != HEDGEHOG_SYSTEM_CALL_EVENT_REQUEST ||
                event->kind < HEDGEHOG_SYSTEM_CALL_SVC ||
                event->kind > HEDGEHOG_SYSTEM_CALL_SMC ||
                event->source_el > 3 ||
                event->return_el != UINT32_MAX ||
                event->immediate > UINT16_MAX ||
                event->return_pc != event->pc + 4 ||
                (item->routed ? event->target_el > 3 :
                                event->target_el != UINT32_MAX)) {
                error_setg(errp, "invalid ordered original observer request");
                return false;
            }
            previous = event->sequence;
        }
    }
    if (cursor != pending_count) {
        error_setg(errp, "observer pending counts do not consume their packet");
        return false;
    }
    return true;
}

bool hedgehog_backend_validate_system_call_observer_state(
    HedgehogBackend *uc, const HedgehogSystemCallObserverState *state,
    const HedgehogSystemCallObserverCore *cores, size_t core_count,
    const HedgehogSystemCallPendingRecord *pending, size_t pending_count,
    Error **errp)
{
    g_autoptr(BQLLockAuto) acquired = NULL;
    return hedgehog_observer_state_admit(uc, true, &acquired, errp) &&
        hedgehog_observer_validate_locked(uc, state, cores, core_count,
                                          pending, pending_count, errp);
}

bool hedgehog_backend_restore_system_call_observer_state(
    HedgehogBackend *uc, const HedgehogSystemCallObserverState *state,
    const HedgehogSystemCallObserverCore *cores, size_t core_count,
    const HedgehogSystemCallPendingRecord *pending, size_t pending_count,
    Error **errp)
{
    g_autoptr(BQLLockAuto) acquired = NULL;
    GQueue *replacement;
    size_t cursor = 0;
    unsigned i, j;

    if (!hedgehog_observer_state_admit(uc, true, &acquired, errp) ||
        !hedgehog_observer_validate_locked(uc, state, cores, core_count,
                                           pending, pending_count, errp)) {
        return false;
    }
    replacement = g_try_new0(GQueue, core_count);
    if (!replacement) {
        error_setg(errp, "observer state staging allocation failed");
        return false;
    }
    for (i = 0; i < core_count; i++) {
        for (j = 0; j < cores[i].pending_count; j++, cursor++) {
            HedgehogSystemCallPending *item =
                g_try_new0(HedgehogSystemCallPending, 1);
            GList *node = g_try_new0(GList, 1);
            if (!item || !node) {
                g_free(item);
                g_free(node);
                for (unsigned k = 0; k <= i; k++) {
                    hedgehog_backend_clear_system_call_pending(&replacement[k]);
                }
                g_free(replacement);
                error_setg(errp, "observer request staging allocation failed");
                return false;
            }
            item->request = pending[cursor].request;
            item->routed = pending[cursor].routed;
            node->data = item;
            g_queue_push_tail_link(&replacement[i], node);
        }
    }
    for (i = 0; i < core_count; i++) {
        HedgehogBackend *core = hedgehog_backend_cpu_view(uc, i);
        GQueue previous = core->system_call_pending;
        core->system_call_pending = replacement[i];
        replacement[i] = previous;
        core->system_call_observer_sequence = cores[i].observer_sequence;
        core->system_call_observer_dropped_events = cores[i].dropped_events;
        core->system_call_observer_dropped_pending = cores[i].dropped_pending;
    }
    for (i = 0; i < core_count; i++) {
        hedgehog_backend_clear_system_call_pending(&replacement[i]);
    }
    g_free(replacement);
    return true;
}

bool hedgehog_backend_system_call_request_status(
    HedgehogBackend *uc, uint64_t sequence,
    HedgehogSystemCallRequestStatus *state, size_t state_size, Error **errp)
{
    g_autoptr(BQLLockAuto) acquired = NULL;
    GList *link;

    if (!state || state_size != sizeof(*state) || !sequence ||
        !hedgehog_observer_state_admit(uc, false, &acquired, errp)) {
        if (!state || state_size != sizeof(*state) || !sequence) {
            error_setg(errp,
                       "request status needs a compatible packet and nonzero ID");
        }
        return false;
    }
    if (uc->system_call_observer_sequence == UINT64_MAX) {
        error_setg(errp, "system-call observer request sequence is exhausted");
        return false;
    }
    *state = (HedgehogSystemCallRequestStatus) {
        .version = 1, .size = sizeof(*state), .cpu_index = uc->cpu_index,
        .observer_enabled = uc->system_call_observer != NULL,
        .sequence = sequence,
        .observer_sequence = uc->system_call_observer_sequence,
        .dropped_events = uc->system_call_observer_dropped_events,
        .dropped_pending = uc->system_call_observer_dropped_pending,
    };
    for (link = uc->system_call_pending.head; link; link = link->next) {
        HedgehogSystemCallPending *item = link->data;
        if (item->request.sequence == sequence) {
            state->present = 1;
            state->pending.request = item->request;
            state->pending.routed = item->routed;
            break;
        }
    }
    return true;
}

static void hedgehog_backend_dispatch_system_call_events(HedgehogBackend *uc)
{
    GQueue events = G_QUEUE_INIT;
    HedgehogSystemCallObserverFunc callback;
    void *opaque;
    HedgehogSystemCallEvent *event;

    /* Python/ctypes callbacks must never run while QEMU owns BQL. */
    if (!qatomic_read(&uc->system_call_events_pending)) {
        return;
    }
    g_assert(!bql_locked());
    {
        BQL_LOCK_GUARD();
        events = uc->system_call_events;
        g_queue_init(&uc->system_call_events);
        qatomic_set(&uc->system_call_events_pending, false);
        callback = uc->system_call_observer;
        opaque = uc->system_call_observer_opaque;
    }
    while ((event = g_queue_pop_head(&events))) {
        if (callback) {
            callback(opaque, event);
        }
        g_free(event);
    }
}

static void hedgehog_backend_clear_cpu_wait_events_locked(HedgehogBackend *uc)
{
    g_queue_clear_full(&uc->cpu_wait_events, g_free);
    qatomic_set(&uc->cpu_wait_events_pending, false);
}

bool hedgehog_backend_connect_cpu_wait_observer(
    HedgehogBackend *uc, HedgehogCPUWaitObserverFunc callback,
    void *opaque, Error **errp)
{
    BQL_LOCK_GUARD();

    if (!uc || uc->board_backed ||
        (callback && hedgehog_backend_group_execution_started(uc))) {
        error_setg(errp,
                   "CPU-wait observation requires a fresh standalone backend");
        return false;
    }
    hedgehog_backend_clear_cpu_wait_events_locked(uc);
    uc->cpu_wait_observer = callback;
    uc->cpu_wait_observer_opaque = opaque;
    uc->cpu_wait_observer_dropped_events = 0;
    return true;
}

void hedgehog_backend_report_cpu_wait(
    HedgehogBackend *uc, HedgehogCPUWaitKind kind, vaddr pc,
    unsigned current_el)
{
    HedgehogCPUWaitEventNode *node;

    if (!uc) {
        return;
    }
    BQL_LOCK_GUARD();
    if (!uc->cpu_wait_observer) {
        return;
    }
    if (g_queue_get_length(&uc->cpu_wait_events) >=
        HEDGEHOG_CPU_WAIT_OBSERVER_QUEUE_LIMIT) {
        g_free(g_queue_pop_head(&uc->cpu_wait_events));
        uc->cpu_wait_observer_dropped_events++;
    }
    node = g_new0(HedgehogCPUWaitEventNode, 1);
    node->event.pc = pc;
    node->event.current_el = current_el;
    node->event.kind = kind;
    g_queue_push_tail(&uc->cpu_wait_events, node);
    qatomic_set(&uc->cpu_wait_events_pending, true);
    /* Deliver the observation before standalone idle wait blocks. */
    cpu_exit(uc->cpu);
    qemu_cond_broadcast(uc->cpu->halt_cond);
}

static void hedgehog_backend_dispatch_cpu_wait_events(HedgehogBackend *uc)
{
    GQueue events = G_QUEUE_INIT;
    HedgehogCPUWaitObserverFunc callback;
    void *opaque;
    HedgehogCPUWaitEventNode *node;

    /* Host callbacks execute only on the direct-run caller, outside BQL. */
    if (!qatomic_read(&uc->cpu_wait_events_pending)) {
        return;
    }
    g_assert(!bql_locked());
    {
        BQL_LOCK_GUARD();
        events = uc->cpu_wait_events;
        g_queue_init(&uc->cpu_wait_events);
        qatomic_set(&uc->cpu_wait_events_pending, false);
        callback = uc->cpu_wait_observer;
        opaque = uc->cpu_wait_observer_opaque;
    }
    while ((node = g_queue_pop_head(&events))) {
        if (callback) {
            callback(opaque, &node->event);
        }
        g_free(node);
    }
}

bool hedgehog_backend_connect_cpu_reset_observer(
    HedgehogBackend *uc, HedgehogCPUResetObserverFunc callback,
    void *opaque, Error **errp)
{
    BQL_LOCK_GUARD();

    if (!uc || uc->board_backed ||
        (callback && hedgehog_backend_group_execution_started(uc))) {
        error_setg(errp,
                   "CPU-reset observation requires a fresh standalone backend");
        return false;
    }
    uc->cpu_reset_observer = callback;
    uc->cpu_reset_observer_opaque = opaque;
    return true;
}

static void hedgehog_backend_dispatch_cpu_reset_observer(HedgehogBackend *uc)
{
    HedgehogCPUResetObserverFunc callback;
    void *opaque;

    /* The caller applies the queued reset before this notification and is
     * outside BQL, so an embedding can replay its own retained input level. */
    g_assert(!bql_locked());
    {
        BQL_LOCK_GUARD();
        callback = uc->cpu_reset_observer;
        opaque = uc->cpu_reset_observer_opaque;
    }
    if (callback) {
        callback(opaque);
    }
}

static void hedgehog_backend_process_queued_cpu_work(CPUState *cpu)
{
    /* A normal single-step exit has no queued work. The queue's atomic
     * predicate and cpu_exit() preserve wakeups arriving after this check. */
    if (!qatomic_read(&cpu->exit_request) && cpu_work_list_empty(cpu)) {
        return;
    }
    BQL_LOCK_GUARD();

    /*
     * Mirror qemu_process_cpu_events(): cpu_exit() is also QEMU's wakeup
     * mechanism for queued CPU work, so its exit_request is consumed before
     * that work runs.  Leaving it set makes every later cpu_exec() return
     * EXCP_INTERRUPT; this is observable after broadcast TLB maintenance,
     * which queues work even for a standalone CPU.  Hedgehog's asynchronous
     * stop remains authoritative in the separate stop_requested flag.
     */
    qatomic_set(&cpu->exit_request, false);
    process_queued_cpu_work(cpu);
}

static void hedgehog_backend_keep_standalone_cpu_stopped(HedgehogBackend *uc)
{
    if (!uc || uc->board_backed || !uc->cpu || !uc->cpu->created ||
        qemu_cpu_is_self(uc->cpu)) {
        return;
    }

    /*
     * Standalone Hedgehog owns execution by calling cpu_exec() directly. Keep
     * QEMU's scheduler thread parked so queued CPU work cannot race the direct
     * runner and observe this CPU as already running.
     */
    uc->cpu->stopped = true;
    if (qatomic_read(&uc->cpu->running)) {
        uc->cpu->stop = true;
        cpu_exit(uc->cpu);
        while (qatomic_read(&uc->cpu->running)) {
            g_usleep(1000);
        }
        uc->cpu->stop = false;
        uc->cpu->stopped = true;
    }
}

static gpointer hedgehog_standalone_dispatch_events(gpointer unused)
{
    rcu_register_thread();
    replay_mutex_lock();
    bql_lock();
    while (!hedgehog_init_state.standalone_dispatcher_stop) {
        main_loop_wait(false);
    }
    bql_unlock();
    replay_mutex_unlock();
    rcu_unregister_thread();
    return NULL;
}

static bool hedgehog_backend_begin_direct_run(HedgehogBackend *uc)
{
    if (uc->board_backed) {
        return true;
    }
    /* Wake an explicit blocking event poll before taking loop ownership. */
    qemu_notify_event();
    g_mutex_lock(&hedgehog_direct_run_lock);
    bql_lock();
    /*
     * A scheduler may already have admitted exclusive CPU work and dropped
     * BQL. Wait for that ownership before claiming direct execution.
     */
    while (hedgehog_exec_hook_cpu_work_active(uc->cpu) &&
           !qatomic_read(&uc->stop_requested)) {
        qemu_cond_wait_bql(uc->cpu->halt_cond);
    }
    if (qatomic_read(&uc->stop_requested)) {
        if (hedgehog_clock.owner == hedgehog_backend_group_root(uc)) {
            hedgehog_clock.run_active = false;
            hedgehog_clock.run_thread = NULL;
        }
        bql_unlock();
        g_mutex_unlock(&hedgehog_direct_run_lock);
        return false;
    }
    qatomic_set(&uc->direct_run_thread, g_thread_self());
    if (hedgehog_clock.configured) {
        uc->run_instruction_start = icount_get_raw();
    }
    hedgehog_exec_hook_set_direct_run(uc->cpu, true);
    if (hedgehog_init_state.standalone_active_runs++ == 0) {
        cpu_enable_ticks();
        qemu_clock_enable(QEMU_CLOCK_VIRTUAL, true);
        if (!hedgehog_clock.configured) {
            hedgehog_init_state.standalone_dispatcher_stop = false;
            hedgehog_init_state.standalone_dispatcher = g_thread_new(
                "hedgehog-events", hedgehog_standalone_dispatch_events, NULL);
        }
    }
    bql_unlock();
    g_mutex_unlock(&hedgehog_direct_run_lock);
    return true;
}

static void hedgehog_backend_end_direct_run(HedgehogBackend *uc)
{
    GThread *dispatcher = NULL;

    if (uc->board_backed) {
        return;
    }
    g_mutex_lock(&hedgehog_direct_run_lock);
    bql_lock();
    if (hedgehog_clock.configured) {
        uc->instruction_count += icount_get_raw() - uc->run_instruction_start;
    }
    hedgehog_exec_hook_set_direct_run(uc->cpu, false);
    qatomic_set(&uc->direct_run_thread, NULL);
    g_assert(hedgehog_init_state.standalone_active_runs > 0);
    if (--hedgehog_init_state.standalone_active_runs == 0) {
        dispatcher = hedgehog_init_state.standalone_dispatcher;
        hedgehog_init_state.standalone_dispatcher_stop = true;
        qemu_notify_event();
        if (hedgehog_clock.configured) {
            cpu_disable_ticks();
            qemu_clock_enable(QEMU_CLOCK_VIRTUAL, false);
            hedgehog_clock.run_active = false;
            hedgehog_clock.run_thread = NULL;
        }
    }
    bql_unlock();
    /* Never join while holding BQL: the dispatcher needs it to exit. */
    if (dispatcher) {
        g_thread_join(dispatcher);
        bql_lock();
        hedgehog_init_state.standalone_dispatcher = NULL;
        cpu_disable_ticks();
        qemu_clock_enable(QEMU_CLOCK_VIRTUAL, false);
        bql_unlock();
    }
    g_mutex_unlock(&hedgehog_direct_run_lock);
}

int64_t hedgehog_backend_virtual_clock_ns(void)
{
    BQL_LOCK_GUARD();

    if (hedgehog_clock.run_active &&
        hedgehog_clock.run_thread != g_thread_self()) {
        return -1;
    }
    if (hedgehog_clock.configured && current_cpu &&
        qatomic_read(&current_cpu->running) && !current_cpu->neg.can_do_io) {
        /*
         * This older ABI has no Error parameter; never enter icount's fatal
         * unsafe-read path from an unsupported callback context.
         */
        return -1;
    }
    return qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
}

static void hedgehog_backend_wait_for_interrupt(HedgehogBackend *uc)
{
    BQL_LOCK_GUARD();

    while (!qatomic_read(&uc->stop_requested) && uc->cpu->halted &&
           !cpu_has_work(uc->cpu) && !uc->host_timer_pending &&
           g_queue_is_empty(&uc->cpu_output_events)) {
        qemu_cond_wait_bql(uc->cpu->halt_cond);
    }
}


static bool hedgehog_backend_apply_arm64_reset_state(HedgehogBackend *uc,
                                                     Error **errp)
{
    const HedgehogArchOps *ops = hedgehog_arch_ops();

    if (!uc->arm64_reset_state_configured) {
        return true;
    }
    if (!ops || !ops->apply_aarch64_reset_state) {
        error_setg(errp, "AArch64 reset state is unavailable for this target");
        return false;
    }
    return ops->apply_aarch64_reset_state(uc->cpu, uc->arm64_reset_el,
                                          uc->arm64_reset_secure, errp);
}

static void hedgehog_backend_free_property_binding(void *opaque)
{
    HedgehogPropertyBinding *binding = opaque;

    if (!binding) {
        return;
    }

    g_free(binding->object_path);
    g_free(binding->property);
    g_free(binding->value);
    g_free(binding);
}

static char *hedgehog_backend_normalize_object_path(const char *object_path)
{
    return object_path[0] == '/' ?
        g_strdup(object_path) : g_strconcat("/", object_path, NULL);
}

static HedgehogChardev *hedgehog_backend_find_chardev(const char *id)
{
    guint i;

    if (!hedgehog_chardevs || !id) {
        return NULL;
    }

    for (i = 0; i < hedgehog_chardevs->len; i++) {
        HedgehogChardev *entry = g_ptr_array_index(hedgehog_chardevs, i);

        if (g_strcmp0(entry->id, id) == 0) {
            return entry;
        }
    }

    return NULL;
}

static HedgehogPropertyBinding *hedgehog_backend_find_property_binding(
    const char *object_path,
    const char *property)
{
    guint i;

    if (!hedgehog_property_bindings) {
        return NULL;
    }

    for (i = 0; i < hedgehog_property_bindings->len; i++) {
        HedgehogPropertyBinding *binding =
            g_ptr_array_index(hedgehog_property_bindings, i);

        if (g_strcmp0(binding->object_path, object_path) == 0 &&
            g_strcmp0(binding->property, property) == 0) {
            return binding;
        }
    }

    return NULL;
}

static bool hedgehog_backend_set_property_string_locked(const char *object_path,
                                                        const char *property,
                                                        const char *value,
                                                        Error **errp)
{
    Object *obj;
    bool ambiguous = false;

    obj = object_resolve_path(object_path, &ambiguous);
    if (!obj) {
        if (ambiguous) {
            error_setg(errp, "object path '%s' is ambiguous", object_path);
        } else {
            error_setg(errp, "object path '%s' was not found", object_path);
        }
        return false;
    }

    if (!object_property_find_err(obj, property, errp)) {
        return false;
    }

    /* QAPI struct properties (such as machine memory) require a QObject,
     * rather than string coercion. Scalars retain their existing behavior. */
    if (value[0] == '{' || value[0] == '[') {
        QObject *parsed = qobject_from_json(value, errp);
        bool result;

        if (!parsed) {
            return false;
        }
        result = object_property_set_qobject(obj, property, parsed, errp);
        qobject_unref(parsed);
        return result;
    }

    /* Try string first; fall back to bool for boolean properties. */
    {
        Error *local_err = NULL;
        if (object_property_set_str(obj, property, value, &local_err)) {
            return true;
        }
        error_free(local_err);
    }
    if (g_strcmp0(value, "true") == 0 || g_strcmp0(value, "on") == 0) {
        return object_property_set_bool(obj, property, true, errp);
    }
    if (g_strcmp0(value, "false") == 0 || g_strcmp0(value, "off") == 0) {
        return object_property_set_bool(obj, property, false, errp);
    }
    {
        uint64_t uint_value;

        if (parse_uint_full(value, 0, &uint_value) == 0 &&
            uint_value <= INT64_MAX) {
            Error *local_err = NULL;

            if (object_property_set_int(obj, property, (int64_t)uint_value,
                                        &local_err)) {
                return true;
            }
            error_free(local_err);
        }
    }
    return object_property_set_str(obj, property, value, errp);
}

static bool hedgehog_backend_apply_available_property_bindings(Error **errp)
{
    gint i;

    if (!hedgehog_property_bindings || hedgehog_property_bindings->len == 0) {
        return true;
    }

    for (i = hedgehog_property_bindings->len - 1; i >= 0; i--) {
        HedgehogPropertyBinding *binding =
            g_ptr_array_index(hedgehog_property_bindings, i);
        bool ambiguous = false;

        if (!object_resolve_path(binding->object_path, &ambiguous)) {
            if (ambiguous) {
                error_setg(errp, "object path '%s' is ambiguous",
                           binding->object_path);
                return false;
            }
            continue;
        }

        if (!hedgehog_backend_set_property_string_locked(binding->object_path,
                                                         binding->property,
                                                         binding->value,
                                                         errp)) {
            error_prepend(errp, "failed to bind property %s:%s=%s: ",
                          binding->object_path, binding->property,
                          binding->value);
            return false;
        }

        g_ptr_array_remove_index(hedgehog_property_bindings, i);
    }

    return true;
}

static bool hedgehog_backend_require_all_property_bindings_resolved(Error **errp)
{
    HedgehogPropertyBinding *binding;

    if (!hedgehog_property_bindings || hedgehog_property_bindings->len == 0) {
        return true;
    }

    binding = g_ptr_array_index(hedgehog_property_bindings, 0);
    error_setg(errp,
               "property binding %s:%s=%s was not resolved during machine initialization",
               binding->object_path, binding->property, binding->value);
    return false;
}

static int hedgehog_backend_apply_bindings_to_object(Object *obj, void *opaque)
{
    Error **errp = opaque;
    g_autofree char *path = object_get_canonical_path(obj);
    gint i;

    if (!path || !hedgehog_property_bindings || hedgehog_property_bindings->len == 0) {
        return 0;
    }

    for (i = hedgehog_property_bindings->len - 1; i >= 0; i--) {
        HedgehogPropertyBinding *binding =
            g_ptr_array_index(hedgehog_property_bindings, i);

        if (g_strcmp0(binding->object_path, path) != 0) {
            continue;
        }

        if (!object_property_find_err(obj, binding->property, errp)) {
            error_prepend(errp, "failed to bind property %s:%s=%s: ",
                          binding->object_path, binding->property,
                          binding->value);
            return -1;
        }

        if (!object_property_set_str(obj, binding->property,
                                     binding->value, errp)) {
            error_prepend(errp, "failed to bind property %s:%s=%s: ",
                          binding->object_path, binding->property,
                          binding->value);
            return -1;
        }

        g_ptr_array_remove_index(hedgehog_property_bindings, i);
    }

    return 0;
}

static int hedgehog_backend_on_object_initialized(NotifierWithReturn *notifier,
                                                  void *data,
                                                  Error **errp)
{
    ObjectInitializeChildEvent *event = data;

    if (!hedgehog_property_bindings || hedgehog_property_bindings->len == 0) {
        return 0;
    }

    (void)notifier;

    if (hedgehog_backend_apply_bindings_to_object(event->child, errp) != 0) {
        return -1;
    }

    if (object_child_foreach_recursive(event->child,
                                       hedgehog_backend_apply_bindings_to_object,
                                       errp) != 0) {
        return -1;
    }

    if (!hedgehog_backend_apply_available_property_bindings(errp)) {
        return -1;
    }

    return 0;
}

static bool hedgehog_backend_ensure_runtime_initialized(Error **errp)
{
    Error *local_err = NULL;

    g_mutex_lock(&hedgehog_init_lock);
    if (hedgehog_init_state.runtime_initialized) {
        g_mutex_unlock(&hedgehog_init_lock);
        return true;
    }

    module_call_init(MODULE_INIT_TARGET_INFO);
    target_info_qom_set_target();
    qemu_init_subsystems();
    if (!hedgehog_init_state.opts_initialized) {
        qemu_add_opts(&qemu_chardev_opts);
        qemu_add_opts(&qemu_device_opts);
        qemu_add_opts(&qemu_global_opts);
        qemu_add_opts(&qemu_semihosting_config_opts);
        hedgehog_init_state.opts_initialized = true;
    }
    if (!hedgehog_init_state.property_binding_notifier_registered) {
        hedgehog_property_binding_notifier.notify =
            hedgehog_backend_on_object_initialized;
        object_add_initialize_child_notifier(&hedgehog_property_binding_notifier);
        hedgehog_init_state.property_binding_notifier_registered = true;
    }
    if (qemu_init_main_loop(&local_err) < 0) {
        bql_unlock();
        g_mutex_unlock(&hedgehog_init_lock);
        if (local_err) {
            error_propagate(errp, local_err);
        } else {
            error_setg(errp, "failed to initialize qemu main loop");
        }
        return false;
    }
    bql_unlock();

    hedgehog_init_state.runtime_initialized = true;
    g_mutex_unlock(&hedgehog_init_lock);
    return true;
}

static void hedgehog_backend_request_stop_from_hook(void *opaque,
                                                   HedgehogExecStopReason reason,
                                                   const HedgehogInvalidMemInfo *info)
{
    HedgehogBackend *uc = opaque;

    if (reason == HEDGEHOG_EXEC_STOP_INVALID_MEMORY) {
        uc->invalid_mem_seen = true;
        if (info) {
            uc->invalid_mem_info = *info;
        }
    }

    hedgehog_backend_stop(uc);
}

static void hedgehog_backend_create_machine_containers(Object *machine)
{
    static const char *const containers[] = {
        "unattached",
        "peripheral",
        "peripheral-anon",
    };
    unsigned int i;

    for (i = 0; i < ARRAY_SIZE(containers); i++) {
        if (!object_resolve_path_component(machine, containers[i])) {
            object_property_add_new_container(machine, containers[i]);
        }
    }

    if (!object_resolve_path_component(machine_get_container("unattached"),
                                       "sysbus")) {
        object_property_add_child(machine_get_container("unattached"),
                                  "sysbus", OBJECT(sysbus_get_default()));
    }
}

static char *hedgehog_backend_canonicalize_machine_type(const char *machine_type)
{
    const char *type = machine_type && machine_type[0] ? machine_type : "none";
    size_t suffix_len = strlen(TYPE_MACHINE_SUFFIX);
    size_t type_len = strlen(type);

    if (type_len > suffix_len &&
        g_str_has_suffix(type, TYPE_MACHINE_SUFFIX)) {
        return g_strndup(type, type_len - suffix_len);
    }

    return g_strdup(type);
}

static char *hedgehog_backend_machine_type_from_obj(Object *obj)
{
    const char *qom_type = object_get_typename(obj);

    return hedgehog_backend_canonicalize_machine_type(qom_type);
}

static MachineClass *hedgehog_backend_find_machine_class(const char *name)
{
    g_autoptr(GSList) machines =
        object_class_get_list(TYPE_MACHINE, false);
    GSList *el;

    for (el = machines; el; el = el->next) {
        MachineClass *mc = el->data;

        if (!strcmp(mc->name, name) || !g_strcmp0(mc->alias, name)) {
            return mc;
        }
    }

    return NULL;
}

static void hedgehog_backend_set_cpu_topology(MachineState *machine,
                                               unsigned count)
{
    machine->smp.cpus = count;
    machine->smp.max_cpus = count;
    machine->smp.sockets = 1;
    machine->smp.dies = 1;
    machine->smp.clusters = 1;
    machine->smp.cores = count;
    machine->smp.threads = 1;
}

static bool hedgehog_backend_create_machine(const char *machine_type,
                                            Error **errp)
{
    g_autofree char *requested = NULL;
    g_autofree char *existing = NULL;
    Object *machine;
    MachineClass *machine_class;

    requested = hedgehog_backend_canonicalize_machine_type(machine_type);
    machine = object_resolve_path_component(object_get_root(), "machine");

    if (machine) {
        if (!object_dynamic_cast(machine, TYPE_MACHINE)) {
            error_setg(errp, "existing /machine object is not a MachineState");
            return false;
        }

        if (!current_machine) {
            current_machine = MACHINE(machine);
        }

        hedgehog_backend_create_machine_containers(machine);

        existing = hedgehog_backend_machine_type_from_obj(machine);
        if (g_strcmp0(existing, requested) != 0) {
            error_setg(errp,
                       "requested machine '%s' but existing machine is '%s'",
                       requested, existing);
            return false;
        }
        return true;
    }

    machine_class = hedgehog_backend_find_machine_class(requested);
    if (!machine_class) {
        error_setg(errp, "unknown machine type '%s'", requested);
        return false;
    }

    object_set_machine_compat_props(machine_class->compat_props);

    current_machine =
        MACHINE(object_new_with_class(OBJECT_CLASS(machine_class)));
    if (hedgehog_init_state.standalone_cpu_group) {
        hedgehog_backend_set_cpu_topology(
            current_machine, hedgehog_init_state.requested_cpu_count);
    }
    object_property_add_child(object_get_root(), "machine", OBJECT(current_machine));
    hedgehog_backend_create_machine_containers(OBJECT(current_machine));

    return true;
}

static void hedgehog_backend_init_tcg_accel(void)
{
    AccelClass *ac;
    AccelState *accel;
    int ret;

    if (current_machine && current_machine->accelerator) {
        return;
    }

    if (!current_machine) {
        Object *machine = object_resolve_path_component(object_get_root(), "machine");

        if (machine && object_dynamic_cast(machine, TYPE_MACHINE)) {
            current_machine = MACHINE(machine);
        }
    }

    g_assert(current_machine);

    ac = accel_find("tcg");
    g_assert(ac);

    accel = ACCEL(object_new_with_class(OBJECT_CLASS(ac)));
    if (hedgehog_init_state.standalone_cpu_group) {
        object_property_set_str(OBJECT(accel), "thread", "single",
                                &error_abort);
    }
    ret = accel_init_machine(accel, current_machine);
    g_assert(ret == 0);

    accel_init_interfaces(ACCEL_GET_CLASS(current_machine->accelerator));
}

static void hedgehog_backend_advance_machine_phase(MachineInitPhase phase)
{
    if (!phase_check(phase)) {
        phase_advance(phase);
    }
}

static void hedgehog_backend_advance_machine_phases(void)
{
    hedgehog_backend_advance_machine_phase(PHASE_MACHINE_CREATED);
    hedgehog_backend_advance_machine_phase(PHASE_ACCEL_CREATED);
    hedgehog_backend_advance_machine_phase(PHASE_LATE_BACKENDS_CREATED);
}

static bool hedgehog_backend_is_board_machine(const char *machine_type)
{
    g_autofree char *canonical = hedgehog_backend_canonicalize_machine_type(machine_type);

    return strcmp(canonical, "none") != 0;
}

static CPUState *hedgehog_backend_first_realized_cpu(void)
{
    CPUState *cpu;

    CPU_FOREACH(cpu) {
        if (DEVICE(cpu)->realized) {
            return cpu;
        }
    }

    return NULL;
}

static ObjectClass *hedgehog_backend_lookup_cpu_class(const char *cpu_type,
                                                      Error **errp)
{
    ObjectClass *cpu_class;

    cpu_class = module_object_class_by_name(cpu_type);
    if (!cpu_class) {
        cpu_class = cpu_class_by_name(target_cpu_type(), cpu_type);
    }
    if (!cpu_class) {
        error_setg(errp, "unknown cpu type '%s' for target '%s'",
                   cpu_type, target_cpu_type());
        return NULL;
    }
    if (object_class_is_abstract(cpu_class)) {
        error_setg(errp, "cpu type '%s' is abstract; use a concrete model",
                   cpu_type);
        return NULL;
    }

    return cpu_class;
}

static bool hedgehog_backend_realize_board_machine(const char *cpu_type,
                                                   Error **errp)
{
    const char *default_cpu_type;
    CPUState *cpu;
    ObjectClass *cpu_class;
    Error *local_err = NULL;

    if (!current_machine) {
        error_setg(errp, "failed to realize board machine: no current machine");
        return false;
    }

    if (!current_machine->cpu_type) {
        if (cpu_type && cpu_type[0]) {
            /* Prefer the user-provided CPU type over the machine default. */
            cpu_class = hedgehog_backend_lookup_cpu_class(cpu_type, errp);
            if (!cpu_class) {
                return false;
            }
            current_machine->cpu_type = object_class_get_name(cpu_class);
        } else {
            default_cpu_type = machine_default_cpu_type(current_machine);
            if (default_cpu_type) {
                current_machine->cpu_type = default_cpu_type;
            } else {
                error_setg(errp,
                           "machine '%s' does not provide a default CPU type",
                           object_get_typename(OBJECT(current_machine)));
                return false;
            }
        }
    }

    /*
     * Apply CPU properties as QEMU globals so they take effect before
     * the board init realizes the CPU.
     */
    if (hedgehog_property_bindings) {
        for (guint bi = hedgehog_property_bindings->len; bi > 0; bi--) {
            HedgehogPropertyBinding *binding =
                g_ptr_array_index(hedgehog_property_bindings, bi - 1);

            if (current_machine->cpu_type &&
                g_strcmp0(binding->object_path,
                          "/machine/unattached/cpu") == 0) {
                /*
                 * Set the property directly on the MachineState object.
                 * The virt board reads these from the machine at init.
                 */
                Error *perr = NULL;
                if (object_property_find(OBJECT(current_machine),
                                          binding->property)) {
                    object_property_set_str(OBJECT(current_machine),
                                            binding->property,
                                            binding->value, &perr);
                    if (perr) {
                        error_free(perr);
                        perr = NULL;
                    }
                }
                /* Also register as a global for the CPU type. */
                GlobalProperty *prop = g_new0(GlobalProperty, 1);
                prop->driver = g_strdup(current_machine->cpu_type);
                prop->property = g_strdup(binding->property);
                prop->value = g_strdup(binding->value);
                qdev_prop_register_global(prop);
                g_ptr_array_remove_index(hedgehog_property_bindings, bi - 1);
            }
        }
    }

    machine_run_board_init(current_machine, NULL, &local_err);
    if (local_err) {
        error_propagate(errp, local_err);
        return false;
    }

    if (!hedgehog_backend_require_all_property_bindings_resolved(errp)) {
        return false;
    }

    cpu = hedgehog_backend_first_realized_cpu();
    if (!cpu) {
        error_setg(errp, "machine '%s' realized without a CPU",
                   object_get_typename(OBJECT(current_machine)));
        return false;
    }

    return true;
}

bool hedgehog_backend_initialize(Error **errp)
{
    return hedgehog_backend_initialize_for_machine(NULL, errp);
}

bool hedgehog_backend_initialize_for_machine(const char *machine_type,
                                             Error **errp)
{
    g_autofree char *requested = hedgehog_backend_canonicalize_machine_type(machine_type);

    if (!hedgehog_backend_ensure_runtime_initialized(errp)) {
        return false;
    }

    g_mutex_lock(&hedgehog_init_lock);

    if (hedgehog_init_state.initialized) {
        if (g_strcmp0(requested, hedgehog_init_state.machine_type) != 0) {
            error_setg(errp,
                       "hedgehog backend is already initialized for machine '%s' "
                       "and cannot switch to '%s'",
                       hedgehog_init_state.machine_type, requested);
            g_mutex_unlock(&hedgehog_init_lock);
            return false;
        }
        g_mutex_unlock(&hedgehog_init_lock);
        return true;
    }

    if (!hedgehog_backend_create_machine(requested, errp)) {
        g_mutex_unlock(&hedgehog_init_lock);
        return false;
    }

    if (!hedgehog_backend_apply_available_property_bindings(errp)) {
        g_mutex_unlock(&hedgehog_init_lock);
        return false;
    }

    machine_memory_init();
    hedgehog_backend_init_tcg_accel();
    hedgehog_backend_advance_machine_phases();

    if (!tcg_enabled()) {
        error_setg(errp, "the hedgehog backend requires initialized TCG support");
        g_mutex_unlock(&hedgehog_init_lock);
        return false;
    }

    hedgehog_init_state.initialized = true;
    hedgehog_init_state.machine_type = g_steal_pointer(&requested);
    g_mutex_unlock(&hedgehog_init_lock);

    return true;
}

bool hedgehog_backend_chardev_add(const char *id, const char *uri,
                                  Error **errp)
{
    HedgehogChardev *entry;
    Chardev *chr;

    if (!id || !id[0]) {
        error_setg(errp, "chardev id is required");
        return false;
    }

    if (!uri || !uri[0]) {
        error_setg(errp, "chardev uri is required");
        return false;
    }

    if (!hedgehog_backend_ensure_runtime_initialized(errp)) {
        return false;
    }

    BQL_LOCK_GUARD();

    if (hedgehog_backend_find_chardev(id)) {
        error_setg(errp, "hedgehog chardev '%s' already exists", id);
        return false;
    }

    if (!hedgehog_chardevs) {
        hedgehog_chardevs = g_ptr_array_new();
    }

    chr = qemu_chr_new_noreplay(id, uri, false, NULL);
    if (!chr) {
        error_setg(errp, "failed to create hedgehog chardev '%s' from '%s'",
                   id, uri);
        return false;
    }

    entry = g_new0(HedgehogChardev, 1);
    entry->id = g_strdup(id);
    entry->label = g_strdup(id);
    entry->chr = chr;
    g_ptr_array_add(hedgehog_chardevs, entry);
    return true;
}

bool hedgehog_backend_bind_property(const char *object_path,
                                    const char *property,
                                    const char *value,
                                    Error **errp)
{
    g_autofree char *normalized_path = NULL;
    HedgehogPropertyBinding *binding;
    bool ambiguous = false;

    if (!object_path || !object_path[0]) {
        error_setg(errp, "object_path is required");
        return false;
    }

    if (!property || !property[0]) {
        error_setg(errp, "property is required");
        return false;
    }

    if (!value || !value[0]) {
        error_setg(errp, "value is required");
        return false;
    }

    if (!hedgehog_backend_ensure_runtime_initialized(errp)) {
        return false;
    }

    normalized_path = hedgehog_backend_normalize_object_path(object_path);

    BQL_LOCK_GUARD();

    if (object_resolve_path(normalized_path, &ambiguous)) {
        return hedgehog_backend_set_property_string_locked(normalized_path,
                                                           property,
                                                           value,
                                                           errp);
    }
    if (ambiguous) {
        error_setg(errp, "object path '%s' is ambiguous", normalized_path);
        return false;
    }

    g_mutex_lock(&hedgehog_init_lock);
    if (!hedgehog_init_state.board_initialized) {
        if (!hedgehog_property_bindings) {
            hedgehog_property_bindings =
                g_ptr_array_new_with_free_func(hedgehog_backend_free_property_binding);
        }

        binding = hedgehog_backend_find_property_binding(normalized_path, property);
        if (binding) {
            g_mutex_unlock(&hedgehog_init_lock);
            error_setg(errp, "property binding '%s:%s' already exists",
                       normalized_path, property);
            return false;
        }

        binding = g_new0(HedgehogPropertyBinding, 1);
        binding->object_path = g_strdup(normalized_path);
        binding->property = g_strdup(property);
        binding->value = g_strdup(value);
        g_ptr_array_add(hedgehog_property_bindings, binding);
        g_mutex_unlock(&hedgehog_init_lock);
        return true;
    }
    g_mutex_unlock(&hedgehog_init_lock);

    return hedgehog_backend_set_property_string_locked(normalized_path, property,
                                                       value, errp);
}

bool hedgehog_backend_chardev_attach_serial(int index, const char *id,
                                            Error **errp)
{
    HedgehogChardev *entry;

    if (index < 0) {
        error_setg(errp, "serial index must be >= 0");
        return false;
    }

    if (!id || !id[0]) {
        error_setg(errp, "chardev id is required");
        return false;
    }

    if (!hedgehog_backend_ensure_runtime_initialized(errp)) {
        return false;
    }

    BQL_LOCK_GUARD();

    entry = hedgehog_backend_find_chardev(id);
    if (!entry) {
        error_setg(errp, "unknown hedgehog chardev '%s'", id);
        return false;
    }

    g_mutex_lock(&hedgehog_init_lock);
    if (hedgehog_init_state.board_initialized) {
        g_mutex_unlock(&hedgehog_init_lock);
        error_setg(errp,
                   "serial backends must be attached before the board machine is realized");
        return false;
    }
    g_mutex_unlock(&hedgehog_init_lock);

    serial_hd_set(index, entry->chr);
    return true;
}

int hedgehog_backend_chardev_get_endpoint(const char *id, char *buf,
                                          size_t buf_size, Error **errp)
{
    g_autofree char *endpoint = NULL;
    HedgehogChardev *entry;
    size_t required;

    if (!id || !id[0]) {
        error_setg(errp, "chardev id is required");
        return -1;
    }

    if (!hedgehog_backend_ensure_runtime_initialized(errp)) {
        return -1;
    }

    BQL_LOCK_GUARD();

    entry = hedgehog_backend_find_chardev(id);
    if (!entry) {
        error_setg(errp, "unknown hedgehog chardev '%s'", id);
        return -1;
    }

    endpoint = qemu_chr_get_pty_name(entry->chr);
    if (!endpoint) {
        endpoint = qemu_chr_get_filename(entry->chr);
    }
    if (!endpoint) {
        error_setg(errp, "hedgehog chardev '%s' has no endpoint information", id);
        return -1;
    }

    required = strlen(endpoint) + 1;
    if (buf && buf_size >= required) {
        g_strlcpy(buf, endpoint, buf_size);
    }
    return required;
}

int hedgehog_backend_poll_events(bool blocking, Error **errp)
{
    int count = 0;

    if (!hedgehog_backend_ensure_runtime_initialized(errp)) {
        return -1;
    }

    g_mutex_lock(&hedgehog_direct_run_lock);
    if (hedgehog_init_state.standalone_active_runs) {
        g_mutex_unlock(&hedgehog_direct_run_lock);
        return 0; /* The standalone dispatcher owns this event loop. */
    }
    if (blocking && g_main_context_iteration(NULL, true)) {
        count++;
    }
    while (g_main_context_iteration(NULL, false)) {
        count++;
    }

    {
        BQL_LOCK_GUARD();
        qemu_clock_run_all_timers();
    }
    g_mutex_unlock(&hedgehog_direct_run_lock);
    return count;
}

HedgehogBackend *hedgehog_backend_new(const char *cpu_type, Error **errp)
{
    return hedgehog_backend_new_with_machine(cpu_type, NULL, errp);
}

static HedgehogBackend *hedgehog_backend_new_cpu(
    const char *cpu_type, const char *machine_type, QDict *properties,
    HedgehogBackend *group_root, bool private_space, Error **errp)
{
    Error *local_err = NULL;
    g_autofree char *requested_machine =
        hedgehog_backend_canonicalize_machine_type(machine_type);
    bool board_backed = hedgehog_backend_is_board_machine(requested_machine);
    bool board_initialized = false;
    CPUState *cpu = NULL;
    HedgehogBackend *uc;
    Object *cpuobj;
    ObjectClass *cpu_class;

    BQL_LOCK_GUARD();

    if (hedgehog_clock.configured &&
        (board_backed || (hedgehog_clock.claimed && !group_root))) {
        error_setg(errp,
                   "deterministic clock requires one standalone CPU owner");
        return NULL;
    }

    if (!cpu_type && !board_backed) {
        error_setg(errp, "a concrete CPU type is required");
        return NULL;
    }

    if (!hedgehog_backend_initialize_for_machine(machine_type, &local_err)) {
        error_propagate(errp, local_err);
        return NULL;
    }

    if (board_backed) {
        g_mutex_lock(&hedgehog_init_lock);
        if (hedgehog_init_state.board_backend_active) {
            error_setg(errp,
                       "only one board-backed hedgehog backend can be active at a time");
            g_mutex_unlock(&hedgehog_init_lock);
            return NULL;
        }
        board_initialized = hedgehog_init_state.board_initialized;
        g_mutex_unlock(&hedgehog_init_lock);

        if (!board_initialized) {
            if (!hedgehog_backend_realize_board_machine(cpu_type, &local_err)) {
                error_propagate(errp, local_err);
                return NULL;
            }

            g_mutex_lock(&hedgehog_init_lock);
            hedgehog_init_state.board_initialized = true;
            g_mutex_unlock(&hedgehog_init_lock);
        }

        cpu = hedgehog_backend_first_realized_cpu();
        if (!cpu) {
            error_setg(errp, "failed to find a realized board CPU");
            return NULL;
        }
    }

    uc = g_new0(HedgehogBackend, 1);
    uc->group_root = group_root ?: uc;
    if (!group_root) {
        uc->group_cpus = g_ptr_array_new();
        g_ptr_array_add(uc->group_cpus, uc);
    } else {
        uc->cpu_index = group_root->group_cpus->len;
    }
    uc->memory_owner = !group_root || private_space ? uc : group_root;
    uc->board_backed = board_backed;
    uc->iommu_mappings = g_ptr_array_new();
    uc->ram_regions = g_ptr_array_new();
    uc->mmio_mappings = g_ptr_array_new();
    uc->cpu_output_links = g_ptr_array_new_with_free_func(g_free);
    uc->instruction_markers = g_array_new(false, false, sizeof(vaddr));
    uc->instruction_marker_breakpoints = g_ptr_array_new();
    uc->instruction_marker_aarch64_gpr_filters = g_array_new(
        false, false, sizeof(HedgehogInstructionMarkerAarch64GprFilter));
    g_queue_init(&uc->cpu_output_events);
    g_queue_init(&uc->system_call_events);
    g_queue_init(&uc->system_call_pending);
    g_queue_init(&uc->cpu_wait_events);

    if (board_backed) {
        uc->cpu = cpu;
        uc->active_as = &address_space_memory;
    } else {
        if (!group_root || private_space) {
            memory_region_init(&uc->root, NULL, "hedgehog-memory", UINT64_MAX);
            uc->owns_memory_root = true;
            address_space_init(&uc->as, &uc->root, "hedgehog-memory");
            uc->owns_address_space = true;
            uc->active_as = &uc->as;
        } else {
            uc->active_as = group_root->active_as;
        }

        cpu_class = hedgehog_backend_lookup_cpu_class(cpu_type, errp);
        if (!cpu_class) {
            hedgehog_backend_free(uc);
            return NULL;
        }

        cpuobj = object_new_with_class(cpu_class);
        if (object_property_find(cpuobj, "apic-id")) {
            object_property_set_int(cpuobj, "apic-id", 0, &local_err);
            if (local_err) {
                error_propagate(errp, local_err);
                object_unref(cpuobj);
                hedgehog_backend_free(uc);
                return NULL;
            }
        }

        if (properties) {
            const QDictEntry *entry;

            for (entry = qdict_first(properties); entry;
                 entry = qdict_next(properties, entry)) {
                const char *value = qstring_get_str(
                    qobject_to(QString, qdict_entry_value(entry)));

                object_property_parse(cpuobj, qdict_entry_key(entry), value,
                                       &local_err);
                if (local_err) {
                    error_propagate(errp, local_err);
                    object_unref(cpuobj);
                    hedgehog_backend_free(uc);
                    return NULL;
                }
            }
        }
        object_property_set_link(cpuobj, "memory",
                                  OBJECT(&uc->memory_owner->root), &local_err);
        if (local_err) {
            error_propagate(errp, local_err);
            object_unref(cpuobj);
            hedgehog_backend_free(uc);
            return NULL;
        }

        if (!qdev_realize(DEVICE(cpuobj), NULL, &local_err)) {
            error_propagate(errp, local_err);
            object_unref(cpuobj);
            hedgehog_backend_free(uc);
            return NULL;
        }

        uc->cpu = CPU(cpuobj);
        uc->owns_cpu = true;
    }

    {
        const HedgehogArchOps *ops = hedgehog_arch_ops();

        hedgehog_exec_hook_register_backend(
            uc->cpu, uc, hedgehog_backend_request_stop_from_hook, uc,
            ops ? ops->get_invalid_insn : NULL);
    }

    if (board_backed) {
        g_mutex_lock(&hedgehog_init_lock);
        hedgehog_init_state.board_backend_active = true;
        g_mutex_unlock(&hedgehog_init_lock);
    }

    hedgehog_backend_reset(uc);
    hedgehog_backend_keep_standalone_cpu_stopped(uc);
    /* No asynchronous caller can exist before the handle is returned. */
    hedgehog_backend_reset_stop(uc);
    if (hedgehog_clock.configured && !group_root) {
        hedgehog_clock.owner = uc;
        hedgehog_clock.claimed = true;
    }
    /* Standalone clocks run only during direct execution. Board-backed
     * sessions retain their existing VM-clock lifecycle. */
    if (board_backed) {
        cpu_enable_ticks();
        qemu_clock_enable(QEMU_CLOCK_VIRTUAL, true);
    }
    return uc;
}

HedgehogBackend *hedgehog_backend_new_with_machine(const char *cpu_type,
                                                   const char *machine_type,
                                                   Error **errp)
{
    return hedgehog_backend_new_cpu(cpu_type, machine_type, NULL, NULL, false, errp);
}

HedgehogBackend *hedgehog_backend_new_cpus(const char *configuration,
                                           Error **errp)
{
    QObject *parsed = NULL;
    QList *configs;
    const QListEntry *entry;
    HedgehogBackend *root = NULL;

    if (!configuration) {
        error_setg(errp, "CPU configuration array is required");
        goto out;
    }
    parsed = qobject_from_json(configuration, errp);
    configs = qobject_to(QList, parsed);
    if (!configs || qlist_empty(configs) || qlist_size(configs) > 256) {
        if (parsed) {
            error_setg(errp, "CPU configuration must contain 1..256 entries");
        }
        goto out;
    }
    /*
     * Validate shape before creating any native CPU. QOM validates each
     * property against the actual requested CPU type before realization.
     */
    QLIST_FOREACH_ENTRY(configs, entry) {
        QDict *config = qobject_to(QDict, qlist_entry_obj(entry));
        QDict *properties = config ?
            qobject_to(QDict, qdict_get(config, "properties")) : NULL;
        const QDictEntry *property;

        if (!config || !qdict_get_try_str(config, "cpu_type") ||
            !*qdict_get_str(config, "cpu_type") ||
            (qdict_size(config) != 2 &&
             !(qdict_size(config) == 3 && qdict_haskey(config, "address_space"))) ||
            !properties || qdict_size(config) > 3 ||
            (qdict_haskey(config, "address_space") &&
             (!qdict_get_try_str(config, "address_space") ||
              (strcmp(qdict_get_str(config, "address_space"), "shared") &&
               strcmp(qdict_get_str(config, "address_space"), "private"))))) {
            error_setg(errp,
                       "each CPU needs cpu_type and a property dictionary");
            goto out;
        }
        for (property = qdict_first(properties); property;
             property = qdict_next(properties, property)) {
            if (!qobject_to(QString, qdict_entry_value(property)) ||
                !strcmp(qdict_entry_key(property), "memory") ||
                !strcmp(qdict_entry_key(property), "secure-memory")) {
                error_setg(errp, "CPU properties require strings and cannot "
                           "replace the group's memory links");
                goto out;
            }
        }
    }
    g_mutex_lock(&hedgehog_init_lock);
    if (hedgehog_init_state.runtime_initialized) {
        g_mutex_unlock(&hedgehog_init_lock);
        error_setg(errp,
                   "construct the CPU group before native initialization");
        goto out;
    }
    hedgehog_init_state.standalone_cpu_group = true;
    hedgehog_init_state.requested_cpu_count = qlist_size(configs);
    g_mutex_unlock(&hedgehog_init_lock);
    if (!hedgehog_backend_initialize(errp)) {
        goto out;
    }
    {
        MachineState *machine = MACHINE(qdev_get_machine());
        BQL_LOCK_GUARD();

        if (first_cpu) {
            error_setg(errp, "construct the standalone CPU group before any "
                       "CPU is realized in the native machine");
            goto out;
        }
        hedgehog_backend_set_cpu_topology(machine, qlist_size(configs));
    }
    QLIST_FOREACH_ENTRY(configs, entry) {
        QDict *config = qobject_to(QDict, qlist_entry_obj(entry));
        HedgehogBackend *cpu = hedgehog_backend_new_cpu(
            qdict_get_str(config, "cpu_type"), NULL,
            qdict_get_qdict(config, "properties"), root,
            !g_strcmp0(qdict_get_try_str(config, "address_space"), "private"),
            errp);

        if (!cpu) {
            hedgehog_backend_free(root);
            root = NULL;
            goto out;
        }
        if (!root) {
            root = cpu;
        } else {
            g_ptr_array_add(root->group_cpus, cpu);
        }
    }
out:
    qobject_unref(parsed);
    return root;
}

void hedgehog_backend_free(HedgehogBackend *uc)
{
    guint i;
    bool wait_for_rcu = false;

    BQL_LOCK_GUARD();

    if (!uc) {
        return;
    }

    if (uc->group_root && uc->group_root != uc &&
        hedgehog_backend_cpu_view(uc->group_root, uc->cpu_index) == uc) {
        /* Borrowed handles are owned by the root group. */
        return;
    }
    if (uc->group_cpus) {
        for (unsigned c = 0; c < uc->group_cpus->len; c++) {
            HedgehogBackend *view = g_ptr_array_index(uc->group_cpus, c);
            for (unsigned r = view->ram_regions->len; r > 0; r--) {
                HedgehogRAMRegion *region = g_ptr_array_index(view->ram_regions, r - 1);
                if (region->alias_source) {
                    memory_region_del_subregion(&view->root, &region->mr);
                    drain_call_rcu();
                    object_unparent(OBJECT(&region->mr));
                    g_ptr_array_remove_index(view->ram_regions, r - 1);
                    g_free(region);
                }
            }
        }
        for (i = 1; i < uc->group_cpus->len; i++) {
            HedgehogBackend *child = g_ptr_array_index(uc->group_cpus, i);

            child->group_root = NULL;
            hedgehog_backend_free(child);
        }
        g_ptr_array_free(uc->group_cpus, true);
        uc->group_cpus = NULL;
    }

    if (hedgehog_clock.owner == uc) {
        hedgehog_clock.owner = NULL;
    }

    if (uc->host_timer) {
        timer_free(uc->host_timer);
    }
    if (uc->cpu) {
        hedgehog_backend_clear_instruction_markers_locked(uc);
        hedgehog_backend_clear_write_watchpoint_locked(uc);
        for (i = 0; i < uc->cpu_output_links->len; i++) {
            HedgehogCPUOutputLink *link = g_ptr_array_index(uc->cpu_output_links, i);
            qdev_connect_gpio_out(DEVICE(uc->cpu), link->index, NULL);
            qemu_free_irq(link->irq);
        }
        g_queue_clear_full(&uc->cpu_output_events, g_free);
        hedgehog_backend_clear_cpu_wait_events_locked(uc);
        hedgehog_exec_hook_unregister_backend(uc->cpu);
        if (uc->owns_cpu && qemu_tcg_mttcg_enabled()) {
            cpu_remove_sync(uc->cpu);
        } else {
            cpu_exit(uc->cpu);
        }
        if (uc->owns_cpu && DEVICE(uc->cpu)->realized) {
            qdev_unrealize(DEVICE(uc->cpu));
        }
        {
            const HedgehogArchOps *ops = hedgehog_arch_ops();

            if (ops && ops->release_cpu) {
                ops->release_cpu(uc->cpu);
            }
        }
        if (uc->owns_cpu) {
            object_unref(OBJECT(uc->cpu));
        }
        uc->cpu = NULL;
    }

    for (i = 0; i < uc->mmio_mappings->len; i++) {
        HedgehogMMIOMapping *mapping = g_ptr_array_index(uc->mmio_mappings, i);

        if (uc->owns_memory_root) {
            memory_region_del_subregion(&uc->root,
                                        hedgehog_mmio_device_region(mapping->dev));
            wait_for_rcu = true;
        } else if (uc->board_backed) {
            MemoryRegion *sysmem = get_system_memory();
            memory_region_del_subregion(
                sysmem, hedgehog_mmio_device_region(mapping->dev));
            wait_for_rcu = true;
        }
    }

    for (i = 0; i < uc->ram_regions->len; i++) {
        HedgehogRAMRegion *region = g_ptr_array_index(uc->ram_regions, i);

        if (uc->owns_memory_root) {
            memory_region_del_subregion(&uc->root, &region->mr);
        }
    }

    for (i = 0; i < uc->iommu_mappings->len; i++) {
        HedgehogIOMMU *iommu = g_ptr_array_index(uc->iommu_mappings, i);
        memory_region_del_subregion(&uc->root, MEMORY_REGION(iommu));
        wait_for_rcu = true;
    }

    if (uc->owns_address_space) {
        address_space_destroy(&uc->as);
        wait_for_rcu = true;
    }

    if (wait_for_rcu) {
        /*
         * address_space_destroy() and subregion removals defer FlatView cleanup
         * to RCU callbacks. Keep all MemoryRegion-backed QOM objects alive
         * until those callbacks complete.
         */
        drain_call_rcu();
    }

    for (i = 0; i < uc->mmio_mappings->len; i++) {
        HedgehogMMIOMapping *mapping = g_ptr_array_index(uc->mmio_mappings, i);

        if (DEVICE(mapping->dev)->realized) {
            qdev_unrealize(DEVICE(mapping->dev));
        }
        object_unref(OBJECT(mapping->dev));
        g_free(mapping);
    }

    for (i = 0; i < uc->ram_regions->len; i++) {
        HedgehogRAMRegion *region = g_ptr_array_index(uc->ram_regions, i);

        object_unparent(OBJECT(&region->mr));
        g_free(region);
    }

    for (i = 0; i < uc->iommu_mappings->len; i++) {
        HedgehogIOMMU *iommu = g_ptr_array_index(uc->iommu_mappings, i);
        object_unparent(OBJECT(iommu));
        g_free(iommu);
    }
    g_ptr_array_free(uc->iommu_mappings, true);

    if (uc->owns_memory_root) {
        object_unparent(OBJECT(&uc->root));
    }

    g_ptr_array_free(uc->cpu_output_links, true);
    g_ptr_array_free(uc->instruction_marker_breakpoints, true);
    g_array_free(uc->instruction_markers, true);
    g_array_free(uc->instruction_marker_aarch64_gpr_filters, true);
    g_ptr_array_free(uc->mmio_mappings, true);
    hedgehog_backend_clear_system_call_events_locked(uc);
    g_ptr_array_free(uc->ram_regions, true);

    if (uc->board_backed) {
        g_mutex_lock(&hedgehog_init_lock);
        hedgehog_init_state.board_backend_active = false;
        g_mutex_unlock(&hedgehog_init_lock);
    }

    g_free(uc);
}

/* All physical-view setup and host notifications use the group's existing
 * serialized direct-run admission. A modeled I/O callback may maintain an
 * idle peer view; foreign callers never enter an executing group. */
/* Reuse the direct runner's existing admission lock for stopped memory work.
 * Owner callbacks may nest host RAM writes without reacquiring that lock. */
typedef GMutex HedgehogMemoryLock;
static void hedgehog_memory_lock_free(HedgehogMemoryLock *lock)
{
    HedgehogBackend *root = g_private_get(&hedgehog_memory_lock_owner);
    qatomic_set(&root->memory_thread, NULL);
    g_private_set(&hedgehog_memory_lock_owner, NULL);
    g_mutex_unlock(lock);
}
G_DEFINE_AUTOPTR_CLEANUP_FUNC(HedgehogMemoryLock, hedgehog_memory_lock_free)

static bool hedgehog_backend_memory_acquire(HedgehogBackend *uc,
    BQLLockAuto **lock, HedgehogMemoryLock **run_guard, Error **errp)
{
    HedgehogBackend *root = hedgehog_backend_group_root(uc);
    if (!root || (qatomic_read(&root->active_cpu) &&
                  qatomic_read(&root->active_thread) != g_thread_self())) {
        error_setg(errp, "memory view rejects a foreign direct-run thread");
        return false;
    }
    if (!qatomic_read(&root->active_cpu) &&
        g_private_get(&hedgehog_memory_lock_owner) != root) {
        if (!g_mutex_trylock(&hedgehog_direct_run_lock)) {
            error_setg(errp, "memory view has another admitted direct run");
            return false;
        }
        *run_guard = &hedgehog_direct_run_lock;
        g_private_set(&hedgehog_memory_lock_owner, root);
    }
    if (!bql_locked()) {
        bql_lock();
        *lock = (BQLLockAuto *)(uintptr_t)1;
    }
    if (*run_guard) {
        qatomic_set(&root->memory_thread, g_thread_self());
    }
    return true;
}

static bool hedgehog_backend_memory_boundary(HedgehogBackend *uc, Error **errp)
{
    HedgehogBackend *root = hedgehog_backend_group_root(uc);
    HedgehogBackend *active = root ? qatomic_read(&root->active_cpu) : NULL;

    if (!uc || uc->board_backed || !uc->cpu) {
        error_setg(errp, "memory view requires a standalone CPU");
        return false;
    }
    if (active && (qatomic_read(&root->active_thread) != g_thread_self() ||
                   (qatomic_read(&active->cpu->running) &&
                    !active->cpu->neg.can_do_io))) {
        error_setg(errp, "memory view requires a stopped or owner I/O boundary");
        return false;
    }
    for (unsigned i = 0; i < hedgehog_backend_cpu_count(root); i++) {
        CPUState *cpu = hedgehog_backend_cpu_view(root, i)->cpu;
        if (hedgehog_exec_hook_cpu_work_active(cpu) ||
            (cpu != (active ? active->cpu : NULL) &&
             (qatomic_read(&cpu->running) ||
              hedgehog_exec_hook_direct_run_active(cpu)))) {
            error_setg(errp, "memory view has active CPU work");
            return false;
        }
    }
    return true;
}

static bool hedgehog_backend_mapping_available(HedgehogBackend *uc,
    hwaddr addr, uint64_t size, Error **errp)
{
    if (!size || addr + size < addr) {
        error_setg(errp, "memory mapping has empty or overflowing range");
        return false;
    }
    for (unsigned i = 0; i < uc->ram_regions->len; i++) {
        HedgehogRAMRegion *r = g_ptr_array_index(uc->ram_regions, i);
        if (hedgehog_ranges_overlap(addr, size, r->base, r->size)) {
            error_setg(errp, "memory mapping overlaps RAM");
            return false;
        }
    }
    for (unsigned i = 0; i < uc->mmio_mappings->len; i++) {
        HedgehogMMIOMapping *r = g_ptr_array_index(uc->mmio_mappings, i);
        if (hedgehog_ranges_overlap(addr, size, r->base, r->size)) {
            error_setg(errp, "memory mapping overlaps MMIO");
            return false;
        }
    }
    for (unsigned i = 0; i < uc->iommu_mappings->len; i++) {
        HedgehogIOMMU *r = g_ptr_array_index(uc->iommu_mappings, i);
        if (hedgehog_ranges_overlap(addr, size, r->base, r->size)) {
            error_setg(errp, "memory mapping overlaps an IOMMU aperture");
            return false;
        }
    }
    return true;
}

bool hedgehog_backend_private_address_space(HedgehogBackend *uc)
{
    return uc && uc->memory_owner == uc;
}

bool hedgehog_backend_map_ram_alias(HedgehogBackend *uc, const char *name,
    hwaddr addr, uint64_t size, HedgehogBackend *source, hwaddr source_addr,
    Error **errp)
{
    HedgehogBackend *owner = hedgehog_backend_memory_owner(uc);
    HedgehogRAMRegion *region;
    MemoryRegion *mr;
    hwaddr xlat, length = size;
    g_autoptr(HedgehogMemoryLock) run_guard = NULL;
    g_autoptr(BQLLockAuto) acquired_bql = NULL;
    if (!hedgehog_backend_memory_acquire(uc, &acquired_bql, &run_guard, errp)) {
        return false;
    }

    if (!hedgehog_backend_memory_boundary(uc, errp) || !source ||
        hedgehog_backend_group_root(uc) != hedgehog_backend_group_root(source) ||
        hedgehog_backend_group_execution_started(uc)) {
        if (errp && !*errp) {
            error_setg(errp, "RAM aliases require fresh CPUs in the same group");
        }
        return false;
    }
    if (!hedgehog_backend_mapping_available(owner, addr, size, errp) ||
        source_addr + size < source_addr) {
        return false;
    }
    mr = address_space_translate(source->active_as, source_addr, &xlat,
                                &length, false, MEMTXATTRS_UNSPECIFIED);
    if (!memory_region_is_ram(mr) || !length) {
        error_setg(errp, "RAM alias source must be one complete native RAM span");
        return false;
    }
    /* A subpage edge can split FlatView translations within one RAMBlock. */
    for (uint64_t offset = length; offset < size;) {
        hwaddr next_xlat, next_length = size - offset;
        MemoryRegion *next = address_space_translate(source->active_as,
            source_addr + offset, &next_xlat, &next_length, false,
            MEMTXATTRS_UNSPECIFIED);
        if (next != mr || !next_length || next_xlat != xlat + offset) {
            error_setg(errp,
                       "RAM alias source must be one complete native RAM span");
            return false;
        }
        offset += next_length;
    }
    region = g_new0(HedgehogRAMRegion, 1);
    region->base = addr;
    region->size = size;
    region->alias_source = mr;
    memory_region_init_alias(&region->mr, NULL, name ?: "hedgehog-ram-alias",
                             mr, xlat, size);
    memory_region_add_subregion(&owner->root, addr, &region->mr);
    g_ptr_array_add(owner->ram_regions, region);
    return true;
}

static bool hedgehog_backend_iommu_reaches(HedgehogBackend *root,
    HedgehogBackend *from, HedgehogBackend *goal, bool visited[256])
{
    from = hedgehog_backend_memory_owner(from);
    if (from == goal) {
        return true;
    }
    if (visited[from->cpu_index]) {
        return false;
    }
    visited[from->cpu_index] = true;
    for (unsigned i = 0; i < from->iommu_mappings->len; i++) {
        HedgehogIOMMU *iommu = g_ptr_array_index(from->iommu_mappings, i);
        for (unsigned c = 0; c < hedgehog_backend_cpu_count(root); c++) {
            HedgehogBackend *target = hedgehog_backend_cpu_view(root, c);
            if (target->active_as == iommu->target_as &&
                hedgehog_backend_iommu_reaches(root, target, goal, visited)) {
                return true;
            }
        }
    }
    return false;
}

bool hedgehog_backend_map_iommu(HedgehogBackend *uc, const char *identity,
    hwaddr addr, uint64_t size, HedgehogBackend *target,
    HedgehogIOMMUTranslateFunc translate, void *opaque, Error **errp)
{
    HedgehogBackend *owner = hedgehog_backend_memory_owner(uc);
    HedgehogIOMMU *iommu;
    g_autoptr(HedgehogMemoryLock) run_guard = NULL;
    g_autoptr(BQLLockAuto) acquired_bql = NULL;
    if (!hedgehog_backend_memory_acquire(uc, &acquired_bql, &run_guard, errp)) {
        return false;
    }

    if (!hedgehog_backend_memory_boundary(uc, errp) || !target || !translate ||
        !identity || !*identity || ((addr | size) & 4095) ||
        hedgehog_backend_group_root(uc) != hedgehog_backend_group_root(target) ||
        owner == hedgehog_backend_memory_owner(target) ||
        hedgehog_backend_group_execution_started(uc)) {
        if (errp && !*errp) {
            error_setg(errp, "IOMMU setup requires distinct fresh views, a callback and page-aligned aperture");
        }
        return false;
    }
    if (!hedgehog_backend_mapping_available(owner, addr, size, errp)) {
        return false;
    }
    bool visited[256] = { false };
    if (hedgehog_backend_iommu_reaches(hedgehog_backend_group_root(uc),
                                      target, owner, visited)) {
        error_setg(errp, "IOMMU view routing cannot contain a cycle");
        return false;
    }
    iommu = g_new0(HedgehogIOMMU, 1);
    memory_region_init_iommu(&iommu->parent_obj, sizeof(*iommu),
                            TYPE_HEDGEHOG_IOMMU, NULL, identity, size);
    iommu->target_as = target->active_as;
    iommu->base = addr;
    iommu->size = size;
    iommu->translate = translate;
    iommu->opaque = opaque;
    memory_region_add_subregion(&owner->root, addr, MEMORY_REGION(iommu));
    g_ptr_array_add(owner->iommu_mappings, iommu);
    return true;
}

bool hedgehog_backend_invalidate_memory_view(HedgehogBackend *uc, Error **errp)
{
    HedgehogBackend *owner = hedgehog_backend_memory_owner(uc);
    g_autoptr(HedgehogMemoryLock) run_guard = NULL;
    g_autoptr(BQLLockAuto) acquired_bql = NULL;
    if (!hedgehog_backend_memory_acquire(uc, &acquired_bql, &run_guard, errp)) {
        return false;
    }
    if (!hedgehog_backend_memory_boundary(uc, errp)) {
        return false;
    }
    for (unsigned i = 0; i < owner->iommu_mappings->len; i++) {
        hedgehog_iommu_invalidate(g_ptr_array_index(owner->iommu_mappings, i));
    }
    for (unsigned i = 0; i < hedgehog_backend_cpu_count(uc); i++) {
        HedgehogBackend *cpu = hedgehog_backend_cpu_view(uc, i);
        if (cpu->memory_owner == owner) {
            tlb_flush(cpu->cpu);
        }
    }
    return true;
}

bool hedgehog_backend_set_ram_access_observer(HedgehogBackend *uc,
    HedgehogRAMAccessFunc observer, void *opaque, Error **errp)
{
    g_autoptr(HedgehogMemoryLock) run_guard = NULL;
    g_autoptr(BQLLockAuto) acquired_bql = NULL;
    if (!hedgehog_backend_memory_acquire(uc, &acquired_bql, &run_guard, errp)) {
        return false;
    }
    if (!hedgehog_backend_memory_boundary(uc, errp) ||
        hedgehog_backend_group_execution_started(uc)) {
        if (errp && !*errp) {
            error_setg(errp, "RAM observers must be bound before execution");
        }
        return false;
    }
    const HedgehogArchOps *ops = hedgehog_arch_ops();
    if (!ops || !ops->coherent_ram_supported ||
        !ops->coherent_ram_supported(uc->cpu, errp)) {
        return false;
    }
    hedgehog_exec_hook_set_ram_access_observer(uc->cpu, observer, opaque);
    tlb_flush(uc->cpu);
    return true;
}

bool hedgehog_backend_set_coherent_ram(HedgehogBackend *uc, bool enabled,
    Error **errp)
{
    const HedgehogArchOps *ops = hedgehog_arch_ops();
    HedgehogBackend *root = hedgehog_backend_group_root(uc);
    g_autoptr(HedgehogMemoryLock) run_guard = NULL;
    g_autoptr(BQLLockAuto) acquired_bql = NULL;
    if (!hedgehog_backend_memory_acquire(uc, &acquired_bql, &run_guard, errp)) {
        return false;
    }
    if (!hedgehog_backend_memory_boundary(uc, errp) ||
        hedgehog_backend_group_execution_started(uc) ||
        !ops || !ops->record_exclusive_ram || !ops->invalidate_exclusive_ram) {
        if (errp && !*errp) {
            error_setg(errp, "coherent RAM requires a supported fresh CPU group");
        }
        return false;
    }
    if (!ops->coherent_ram_supported) {
        error_setg(errp, "native coherent RAM capability is unavailable");
        return false;
    }
    for (unsigned i = 0; i < hedgehog_backend_cpu_count(root); i++) {
        if (!ops->coherent_ram_supported(
                hedgehog_backend_cpu_view(root, i)->cpu, errp)) {
            return false;
        }
    }
    root->coherent_ram = enabled;
    for (unsigned i = 0; i < hedgehog_backend_cpu_count(root); i++) {
        HedgehogBackend *cpu = hedgehog_backend_cpu_view(root, i);
        hedgehog_exec_hook_set_coherent_ram(cpu->cpu, enabled);
        tlb_flush(cpu->cpu);
    }
    return true;
}

void *hedgehog_backend_ram_pointer(HedgehogBackend *uc, uint64_t address,
    uint64_t size, bool write)
{
    hwaddr xlat, length = size;
    MemoryRegion *mr = address_space_translate(uc->active_as, address,
        &xlat, &length, write, MEMTXATTRS_UNSPECIFIED);
    if (!memory_region_is_ram(mr) || length < size) {
        return NULL;
    }
    return (uint8_t *)memory_region_get_ram_ptr(mr) + xlat;
}

void hedgehog_backend_record_exclusive_ram(HedgehogBackend *uc,
    void *host, uint32_t size)
{
    const HedgehogArchOps *ops = hedgehog_arch_ops();
    HedgehogBackend *root = hedgehog_backend_group_root(uc);
    if (root->coherent_ram) {
        /* Even an unavailable canonical pointer cannot justify a false cache. */
        qatomic_set(&root->may_have_exclusive_ram, true);
    }
    if (root->coherent_ram && host &&
        ops && ops->record_exclusive_ram) {
        ops->record_exclusive_ram(uc->cpu,
                                 qemu_ram_addr_from_host_nofail(host), size);
    }
}

void hedgehog_backend_native_ram_write(HedgehogBackend *uc,
    void *host, uint64_t size)
{
    HedgehogBackend *root = hedgehog_backend_group_root(uc);
    const HedgehogArchOps *ops = hedgehog_arch_ops();
    uint64_t ram_addr;
    bool active = false;
    if (!root->coherent_ram || !qatomic_read(&root->may_have_exclusive_ram) ||
        !host || !size) {
        return;
    }
    ram_addr = qemu_ram_addr_from_host_nofail(host);
    for (unsigned i = 0; i < hedgehog_backend_cpu_count(root); i++) {
        active |= ops->invalidate_exclusive_ram(
            hedgehog_backend_cpu_view(root, i)->cpu, ram_addr, size);
    }
    qatomic_set(&root->may_have_exclusive_ram, active);
}

bool hedgehog_backend_validate_exclusive_ram(HedgehogBackend *uc,
    uint64_t ram_addr, uint32_t size, Error **errp)
{
    for (unsigned i = 0; i < hedgehog_backend_cpu_count(uc); i++) {
        HedgehogBackend *view = hedgehog_backend_cpu_view(uc, i);
        for (unsigned j = 0; j < view->ram_regions->len; j++) {
            HedgehogRAMRegion *r = g_ptr_array_index(view->ram_regions, j);
            uint64_t base;
            if (r->alias_source) {
                continue;
            }
            base = memory_region_get_ram_addr(&r->mr);
            if (size && size <= 16 && is_power_of_2(size) && ram_addr >= base &&
                ram_addr - base <= r->size && size <= r->size - (ram_addr - base)) {
                return true;
            }
        }
    }
    error_setg(errp, "exclusive reservation does not match canonical native RAM");
    return false;
}

bool hedgehog_backend_notify_ram_write(HedgehogBackend *uc, hwaddr addr,
    uint64_t size, Error **errp)
{
    hwaddr cursor = addr, remaining = size;
    g_autoptr(HedgehogMemoryLock) run_guard = NULL;
    g_autoptr(BQLLockAuto) acquired_bql = NULL;
    if (!hedgehog_backend_memory_acquire(uc, &acquired_bql, &run_guard, errp)) {
        return false;
    }
    if (!hedgehog_backend_memory_boundary(uc, errp) || !size || addr + size < addr) {
        return false;
    }
    /* Preflight the entire span before changing any reservation or dirty bit. */
    while (remaining) {
        hwaddr xlat, length = remaining;
        MemoryRegion *mr = address_space_translate(uc->active_as, cursor,
            &xlat, &length, true, MEMTXATTRS_UNSPECIFIED);
        if (!memory_region_is_ram(mr) || !length) {
            error_setg(errp, "RAM write notification requires mapped native RAM");
            return false;
        }
        cursor += length;
        remaining -= length;
    }
    cursor = addr;
    remaining = size;
    while (remaining) {
        hwaddr xlat, length = remaining;
        MemoryRegion *mr = address_space_translate(uc->active_as, cursor,
            &xlat, &length, true, MEMTXATTRS_UNSPECIFIED);
        void *host = (uint8_t *)memory_region_get_ram_ptr(mr) + xlat;
        hedgehog_backend_native_ram_write(uc, host, length);
        memory_region_set_dirty(mr, xlat, length);
        tb_invalidate_phys_range(uc->cpu, memory_region_get_ram_addr(mr) + xlat,
                                 memory_region_get_ram_addr(mr) + xlat + length - 1);
        cursor += length;
        remaining -= length;
    }
    return true;
}

static void hedgehog_memory_hash_u64(GChecksum *hash, uint64_t value)
{
    uint64_t encoded = cpu_to_le64(value);
    g_checksum_update(hash, (const guchar *)&encoded, sizeof(encoded));
}

bool hedgehog_backend_memory_topology(HedgehogBackend *uc,
    uint8_t digest[32], Error **errp)
{
    g_autoptr(GChecksum) hash = g_checksum_new(G_CHECKSUM_SHA256);
    HedgehogBackend *root = hedgehog_backend_group_root(uc);
    size_t length = 32;
    g_autoptr(HedgehogMemoryLock) run_guard = NULL;
    g_autoptr(BQLLockAuto) acquired_bql = NULL;
    if (!hedgehog_backend_memory_acquire(uc, &acquired_bql, &run_guard, errp)) {
        return false;
    }
    if (!digest || !hedgehog_backend_memory_boundary(uc, errp)) {
        return false;
    }
    hedgehog_memory_hash_u64(hash, 1);
    hedgehog_memory_hash_u64(hash, hedgehog_backend_cpu_count(root));
    hedgehog_memory_hash_u64(hash, root->coherent_ram);
    for (unsigned i = 0; i < hedgehog_backend_cpu_count(root); i++) {
        HedgehogBackend *view = hedgehog_backend_cpu_view(root, i);
        hedgehog_memory_hash_u64(hash, view->memory_owner->cpu_index);
        hedgehog_memory_hash_u64(hash, view->ram_regions->len);
        for (unsigned j = 0; j < view->ram_regions->len; j++) {
            HedgehogRAMRegion *r = g_ptr_array_index(view->ram_regions, j);
            hedgehog_memory_hash_u64(hash, r->base);
            hedgehog_memory_hash_u64(hash, r->size);
            hedgehog_memory_hash_u64(hash, !!r->alias_source);
            hedgehog_memory_hash_u64(hash, memory_region_get_ram_addr(
                r->alias_source ?: &r->mr));
            hedgehog_memory_hash_u64(hash, r->alias_source ? r->mr.alias_offset : 0);
        }
        hedgehog_memory_hash_u64(hash, view->mmio_mappings->len);
        for (unsigned j = 0; j < view->mmio_mappings->len; j++) {
            HedgehogMMIOMapping *r = g_ptr_array_index(view->mmio_mappings, j);
            hedgehog_memory_hash_u64(hash, r->base);
            hedgehog_memory_hash_u64(hash, r->size);
        }
        hedgehog_memory_hash_u64(hash, view->iommu_mappings->len);
        for (unsigned j = 0; j < view->iommu_mappings->len; j++) {
            HedgehogIOMMU *r = g_ptr_array_index(view->iommu_mappings, j);
            const char *name = memory_region_name(MEMORY_REGION(r));
            hedgehog_memory_hash_u64(hash, r->base);
            hedgehog_memory_hash_u64(hash, r->size);
            for (unsigned k = 0; k < hedgehog_backend_cpu_count(root); k++) {
                HedgehogBackend *target = hedgehog_backend_cpu_view(root, k);
                if (target->active_as == r->target_as) {
                    hedgehog_memory_hash_u64(hash, target->memory_owner->cpu_index);
                    break;
                }
            }
            g_checksum_update(hash, (const guchar *)name, strlen(name) + 1);
        }
    }
    g_checksum_get_digest(hash, digest, &length);
    return true;
}

static bool hedgehog_backend_map_ram_common(HedgehogBackend *uc,
                                            const char *name,
                                            hwaddr addr, uint64_t size,
                                            void *ptr, Error **errp)
{
    HedgehogRAMRegion *region;
    guint i;

    uc = hedgehog_backend_memory_owner(uc);
    BQL_LOCK_GUARD();

    if (!uc || !size) {
        error_setg(errp, "RAM mapping requires a backend and non-zero size");
        return false;
    }

    if (uc->board_backed) {
        error_setg(errp,
                   "RAM mapping is not supported for board-backed hedgehog backends");
        return false;
    }

    if (uc->dirty_ram_tracking &&
        ((addr | size) & (HEDGEHOG_SNAPSHOT_PAGE_SIZE - 1))) {
        error_setg(errp, "dirty-RAM tracking requires 4 KiB-aligned RAM mappings");
        return false;
    }

    for (i = 0; i < uc->ram_regions->len; i++) {
        HedgehogRAMRegion *existing = g_ptr_array_index(uc->ram_regions, i);

        if (hedgehog_ranges_overlap(existing->base, existing->size, addr, size)) {
            error_setg(errp, "RAM mapping overlaps an existing region");
            return false;
        }
    }

    for (i = 0; i < uc->mmio_mappings->len; i++) {
        HedgehogMMIOMapping *existing = g_ptr_array_index(uc->mmio_mappings, i);

        if (hedgehog_ranges_overlap(existing->base, existing->size, addr, size)) {
            error_setg(errp, "RAM mapping overlaps an existing MMIO mapping");
            return false;
        }
    }

    if (!hedgehog_backend_mapping_available(uc, addr, size, errp)) {
        return false;
    }
    region = g_new0(HedgehogRAMRegion, 1);
    if (ptr) {
        memory_region_init_ram_ptr(&region->mr, NULL,
                                   name ?: "hedgehog-ram-ptr", size, ptr);
    } else {
        if (!memory_region_init_ram_flags_nomigrate(&region->mr, NULL,
                                                    name ?: "hedgehog-ram",
                                                    size, 0, errp)) {
            g_free(region);
            return false;
        }
    }

    region->base = addr;
    region->size = size;
    memory_region_add_subregion(&uc->root, addr, &region->mr);
    if (uc->dirty_ram_tracking) {
        memory_region_set_log(&region->mr, true, DIRTY_MEMORY_VGA);
    }
    g_ptr_array_add(uc->ram_regions, region);
    return true;
}

static bool hedgehog_backend_ram_page_is_nonzero(
    const uint8_t *data, size_t size)
{
    size_t index;

    for (index = 0; index < size; index++) {
        if (data[index]) {
            return true;
        }
    }
    return false;
}

bool hedgehog_backend_set_dirty_ram_tracking(
    HedgehogBackend *uc, bool enabled, Error **errp)
{
    guint i;

    uc = hedgehog_backend_group_root(uc);
    BQL_LOCK_GUARD();
    if (!uc || uc->board_backed ||
        hedgehog_backend_group_execution_started(uc)) {
        error_setg(errp, "dirty-RAM tracking requires a fresh standalone backend");
        return false;
    }
    if (enabled) {
        for (i = 0; i < uc->ram_regions->len; i++) {
            HedgehogRAMRegion *region = g_ptr_array_index(uc->ram_regions, i);

            if (region->alias_source) {
                continue;
            }
            if ((region->base | region->size) &
                (HEDGEHOG_SNAPSHOT_PAGE_SIZE - 1)) {
                error_setg(errp, "dirty-RAM tracking requires 4 KiB-aligned RAM mappings");
                return false;
            }
        }
    }
    for (i = 0; i < uc->ram_regions->len; i++) {
        HedgehogRAMRegion *region = g_ptr_array_index(uc->ram_regions, i);

        if (region->alias_source) {
            continue;
        }
        /* VGA logging is QEMU's independent per-region RAM dirty client. */
        memory_region_set_log(&region->mr, enabled, DIRTY_MEMORY_VGA);
    }
    uc->dirty_ram_tracking = enabled;
    return true;
}

bool hedgehog_backend_collect_dirty_ram_pages(
    HedgehogBackend *uc, hwaddr *pages, size_t capacity, size_t *count,
    bool nonzero_only, bool clear, Error **errp)
{
    size_t total = 0;
    guint i;

    uc = hedgehog_backend_group_root(uc);
    BQL_LOCK_GUARD();

    if (!uc || !count || uc->board_backed || !uc->dirty_ram_tracking) {
        error_setg(errp,
                   "dirty-RAM collection requires enabled standalone tracking and count");
        return false;
    }
    if (!hedgehog_backend_group_stopped(uc)) {
        error_setg(errp, "dirty-RAM collection requires a stopped CPU");
        return false;
    }
    for (i = 0; i < uc->ram_regions->len; i++) {
        HedgehogRAMRegion *region = g_ptr_array_index(uc->ram_regions, i);
        if (region->alias_source) {
            continue;
        }
        ram_addr_t ram_base = memory_region_get_ram_addr(&region->mr);
        const uint8_t *ram = memory_region_get_ram_ptr(&region->mr);
        hwaddr offset;

        for (offset = 0; offset < region->size;
             offset += HEDGEHOG_SNAPSHOT_PAGE_SIZE) {
            hwaddr page_size = MIN((hwaddr)HEDGEHOG_SNAPSHOT_PAGE_SIZE,
                                   region->size - offset);
            hwaddr dirty_offset;
            bool dirty = false;

            for (dirty_offset = 0; dirty_offset < page_size;
                 dirty_offset += TARGET_PAGE_SIZE) {
                if (physical_memory_get_dirty_flag(
                        ram_base + offset + dirty_offset,
                        DIRTY_MEMORY_VGA)) {
                    dirty = true;
                    break;
                }
            }
            if (!dirty) {
                continue;
            }
            if (nonzero_only && !hedgehog_backend_ram_page_is_nonzero(
                                    ram + offset,
                                    page_size)) {
                continue;
            }
            if (pages) {
                if (total >= capacity) {
                    error_setg(errp, "dirty-RAM output buffer is too small");
                    return false;
                }
                pages[total] = region->base + offset;
            }
            total++;
        }
    }

    if (clear && !pages && total) {
        error_setg(errp, "clearing non-empty dirty RAM requires an output buffer");
        return false;
    }

    if (clear) {
        for (i = 0; i < uc->ram_regions->len; i++) {
            HedgehogRAMRegion *region = g_ptr_array_index(uc->ram_regions, i);
            if (region->alias_source) {
                continue;
            }
            memory_region_reset_dirty(&region->mr, 0, region->size,
                                      DIRTY_MEMORY_VGA);
        }
    }
    *count = total;
    return true;
}

bool hedgehog_backend_map_ram(HedgehogBackend *uc, const char *name,
                             hwaddr addr, uint64_t size, Error **errp)
{
    return hedgehog_backend_map_ram_common(uc, name, addr, size, NULL, errp);
}

bool hedgehog_backend_map_ram_ptr(HedgehogBackend *uc, const char *name,
                                 hwaddr addr, uint64_t size, void *ptr,
                                 Error **errp)
{
    if (!ptr) {
        error_setg(errp, "host-backed RAM mapping requires a non-NULL pointer");
        return false;
    }
    return hedgehog_backend_map_ram_common(uc, name, addr, size, ptr, errp);
}

static bool hedgehog_backend_map_mmio_common(HedgehogBackend *uc, const char *name,
                              hwaddr addr, uint64_t size,
                              HedgehogMMIOReadFunc read_fn,
                              HedgehogMMIOWriteFunc write_fn,
                              void *opaque,
                              HedgehogMMIOCheckedReadFunc checked_read,
                              HedgehogMMIOCheckedWriteFunc checked_write,
                              Error **errp)
{
    HedgehogMMIOMapping *mapping;
    Object *obj;
    guint i;

    uc = hedgehog_backend_memory_owner(uc);
    BQL_LOCK_GUARD();

    if (!uc || !size) {
        error_setg(errp, "MMIO mapping requires a backend and non-zero size");
        return false;
    }

    if (!uc->board_backed) {
        for (i = 0; i < uc->ram_regions->len; i++) {
            HedgehogRAMRegion *existing = g_ptr_array_index(uc->ram_regions, i);

            if (hedgehog_ranges_overlap(existing->base, existing->size,
                                         addr, size)) {
                error_setg(errp,
                           "MMIO mapping overlaps an existing RAM region");
                return false;
            }
        }
    }

    for (i = 0; i < uc->mmio_mappings->len; i++) {
        HedgehogMMIOMapping *existing = g_ptr_array_index(uc->mmio_mappings, i);

        if (hedgehog_ranges_overlap(existing->base, existing->size, addr, size)) {
            error_setg(errp, "MMIO mapping overlaps an existing MMIO mapping");
            return false;
        }
    }

    if (!uc->board_backed &&
        !hedgehog_backend_mapping_available(uc, addr, size, errp)) {
        return false;
    }
    obj = object_new(TYPE_HEDGEHOG_MMIO_DEVICE);
    hedgehog_mmio_device_configure(HEDGEHOG_MMIO_DEVICE(obj),
                                  name ?: "hedgehog-mmio",
                                  size, read_fn, write_fn, opaque);
    hedgehog_mmio_device_configure_checked(HEDGEHOG_MMIO_DEVICE(obj),
                                           checked_read, checked_write);

    if (!sysbus_realize(SYS_BUS_DEVICE(obj), errp)) {
        object_unref(obj);
        return false;
    }

    mapping = g_new0(HedgehogMMIOMapping, 1);
    mapping->dev = HEDGEHOG_MMIO_DEVICE(obj);
    mapping->base = addr;
    mapping->size = size;

    /*
     * For board-backed machines, add MMIO sub-regions to the system memory
     * root with priority 1 so they override the board's default flat view.
     * For standalone backends, use the hedgehog-owned root at priority 0.
     */
    if (uc->board_backed) {
        MemoryRegion *sysmem = get_system_memory();
        memory_region_add_subregion_overlap(
            sysmem, addr, hedgehog_mmio_device_region(mapping->dev), 1);
    } else {
        memory_region_add_subregion(&uc->root, addr,
                                    hedgehog_mmio_device_region(mapping->dev));
    }
    g_ptr_array_add(uc->mmio_mappings, mapping);
    return true;
}

bool hedgehog_backend_map_mmio(HedgehogBackend *uc, const char *name,
    hwaddr addr, uint64_t size, HedgehogMMIOReadFunc read_fn,
    HedgehogMMIOWriteFunc write_fn, void *opaque, Error **errp)
{
    return hedgehog_backend_map_mmio_common(uc, name, addr, size,
        read_fn, write_fn, opaque, NULL, NULL, errp);
}

bool hedgehog_backend_map_mmio_checked(HedgehogBackend *uc, const char *name,
    hwaddr addr, uint64_t size, HedgehogMMIOCheckedReadFunc read_fn,
    HedgehogMMIOCheckedWriteFunc write_fn, void *opaque, Error **errp)
{
    if (!read_fn || !write_fn) {
        error_setg(errp, "checked MMIO requires read and write callbacks");
        return false;
    }
    return hedgehog_backend_map_mmio_common(uc, name, addr, size,
        NULL, NULL, opaque, read_fn, write_fn, errp);
}

bool hedgehog_backend_mem_unmap(HedgehogBackend *uc, hwaddr addr,
                               uint64_t size, Error **errp)
{
    g_autoptr(GPtrArray) removed_ram = g_ptr_array_new();
    g_autoptr(GPtrArray) removed_mmio = g_ptr_array_new();
    g_autoptr(GPtrArray) removed_iommu = g_ptr_array_new();
    guint i;
    uint64_t end;

    uc = hedgehog_backend_memory_owner(uc);
    BQL_LOCK_GUARD();

    if (!uc || !size) {
        error_setg(errp, "memory unmap requires a backend and non-zero size");
        return false;
    }

    end = addr + size;
    if (end < addr) {
        error_setg(errp, "memory unmap range overflow");
        return false;
    }

    /* Validate the complete operation before mutating the address space. */
    for (i = 0; i < uc->ram_regions->len; i++) {
        HedgehogRAMRegion *region = g_ptr_array_index(uc->ram_regions, i);
        uint64_t region_start = region->base;
        uint64_t region_end = region_start + region->size;

        if (region_end < region_start) {
            error_setg(errp, "invalid RAM mapping range bookkeeping");
            return false;
        }

        if (!(region_start >= addr && region_end <= end) &&
            hedgehog_ranges_overlap(region_start, region->size, addr, size)) {
            error_setg(errp, "partial RAM unmap is unsupported");
            return false;
        }
    }

    for (i = 0; i < uc->mmio_mappings->len; i++) {
        HedgehogMMIOMapping *mapping = g_ptr_array_index(uc->mmio_mappings, i);
        uint64_t mapping_start = mapping->base;
        uint64_t mapping_end = mapping_start + mapping->size;

        if (mapping_end < mapping_start) {
            error_setg(errp, "invalid MMIO mapping range bookkeeping");
            return false;
        }

        if (!(mapping_start >= addr && mapping_end <= end) &&
            hedgehog_ranges_overlap(mapping_start, mapping->size, addr, size)) {
            error_setg(errp, "partial MMIO unmap is unsupported");
            return false;
        }
    }

    for (i = 0; i < uc->iommu_mappings->len; i++) {
        HedgehogIOMMU *r = g_ptr_array_index(uc->iommu_mappings, i);
        if (hedgehog_ranges_overlap(addr, size, r->base, r->size) &&
            !(r->base >= addr && r->base + r->size <= end)) {
            error_setg(errp, "partial IOMMU unmap is unsupported");
            return false;
        }
    }
    for (unsigned c = 0; c < hedgehog_backend_cpu_count(uc); c++) {
        HedgehogBackend *view = hedgehog_backend_cpu_view(uc, c);
        for (unsigned a = 0; a < view->ram_regions->len; a++) {
            HedgehogRAMRegion *alias = g_ptr_array_index(view->ram_regions, a);
            if (!alias->alias_source) {
                continue;
            }
            for (i = 0; i < uc->ram_regions->len; i++) {
                HedgehogRAMRegion *source = g_ptr_array_index(uc->ram_regions, i);
                if (alias->alias_source == &source->mr && source->base >= addr &&
                    source->base + source->size <= end &&
                    !(view == uc && alias->base >= addr &&
                      alias->base + alias->size <= end)) {
                    error_setg(errp, "unmap RAM aliases before their canonical backing");
                    return false;
                }
            }
        }
    }
    for (i = 0; i < uc->iommu_mappings->len; i++) {
        HedgehogIOMMU *r = g_ptr_array_index(uc->iommu_mappings, i);
        if (r->base >= addr && r->base + r->size <= end) {
            if (!hedgehog_backend_memory_boundary(uc, errp)) {
                return false;
            }
            /* CPU notifier records hold a pointer to their IOMMU region.
             * Unregister before destroying any such region. Native CPU
             * teardown will subsequently see the new empty list. */
            for (unsigned c = 0; c < hedgehog_backend_cpu_count(uc); c++) {
                CPUState *cpu = hedgehog_backend_cpu_view(uc, c)->cpu;
                if (cpu->iommu_notifiers) {
                    tcg_iommu_free_notifier_list(cpu);
                    tcg_iommu_init_notifier_list(cpu);
                    tlb_flush(cpu);
                }
            }
            break;
        }
    }

    for (i = uc->iommu_mappings->len; i > 0; i--) {
        HedgehogIOMMU *r = g_ptr_array_index(uc->iommu_mappings, i - 1);
        if (r->base >= addr && r->base + r->size <= end) {
            memory_region_del_subregion(&uc->root, MEMORY_REGION(r));
            g_ptr_array_add(removed_iommu, r);
            g_ptr_array_remove_index(uc->iommu_mappings, i - 1);
        }
    }

    for (i = uc->ram_regions->len; i > 0; i--) {
        HedgehogRAMRegion *region = g_ptr_array_index(uc->ram_regions, i - 1);

        if (region->base >= addr && region->base + region->size <= end) {
            memory_region_del_subregion(&uc->root, &region->mr);
            g_ptr_array_add(removed_ram, region);
            g_ptr_array_remove_index(uc->ram_regions, i - 1);
        }
    }

    for (i = uc->mmio_mappings->len; i > 0; i--) {
        HedgehogMMIOMapping *mapping = g_ptr_array_index(uc->mmio_mappings, i - 1);

        if (mapping->base >= addr && mapping->base + mapping->size <= end) {
            MemoryRegion *parent = uc->board_backed ? get_system_memory() : &uc->root;

            memory_region_del_subregion(
                parent, hedgehog_mmio_device_region(mapping->dev));
            g_ptr_array_add(removed_mmio, mapping);
            g_ptr_array_remove_index(uc->mmio_mappings, i - 1);
        }
    }

    if (removed_ram->len == 0 && removed_mmio->len == 0 && removed_iommu->len == 0) {
        error_setg(errp, "unmap range does not match any mapping");
        return false;
    }

    /*
     * FlatViews are reclaimed by deferred RCU callbacks.  A grace period alone
     * does not guarantee that those callbacks have run, so drain them before
     * releasing MemoryRegions, MMIO callbacks, or caller-owned map_ram_ptr()
     * backing.
     */
    drain_call_rcu();

    for (i = 0; i < removed_iommu->len; i++) {
        HedgehogIOMMU *r = g_ptr_array_index(removed_iommu, i);
        object_unparent(OBJECT(r));
        g_free(r);
    }
    for (i = 0; i < removed_ram->len; i++) {
        HedgehogRAMRegion *region = g_ptr_array_index(removed_ram, i);

        object_unparent(OBJECT(&region->mr));
        g_free(region);
    }
    for (i = 0; i < removed_mmio->len; i++) {
        HedgehogMMIOMapping *mapping = g_ptr_array_index(removed_mmio, i);

        if (DEVICE(mapping->dev)->realized) {
            qdev_unrealize(DEVICE(mapping->dev));
        }
        object_unref(OBJECT(mapping->dev));
        g_free(mapping);
    }

    return true;
}

MemTxResult hedgehog_backend_mem_read(HedgehogBackend *uc, hwaddr addr,
                                     void *buf, hwaddr len)
{
    g_assert(uc);
    g_assert(uc->active_as);
    return address_space_read(uc->active_as, addr, MEMTXATTRS_UNSPECIFIED,
                              buf, len);
}

MemTxResult hedgehog_backend_mem_write(HedgehogBackend *uc, hwaddr addr,
                                      const void *buf, hwaddr len)
{
    g_assert(uc);
    g_assert(uc->active_as);
    g_autoptr(HedgehogMemoryLock) run_guard = NULL;
    g_autoptr(BQLLockAuto) acquired_bql = NULL;
    if (hedgehog_backend_group_root(uc)->coherent_ram &&
        (!hedgehog_backend_memory_acquire(uc, &acquired_bql, &run_guard, NULL) ||
         !hedgehog_backend_memory_boundary(uc, NULL))) {
        return MEMTX_ERROR;
    }
    MemTxResult result = address_space_write(uc->active_as, addr,
                                              MEMTXATTRS_UNSPECIFIED, buf, len);
    if (result == MEMTX_OK && hedgehog_backend_group_root(uc)->coherent_ram) {
        hedgehog_backend_notify_ram_write(uc, addr, len, NULL);
    }
    return result;
}

int hedgehog_backend_reg_size(HedgehogBackend *uc, int regno, Error **errp)
{
    g_autoptr(GByteArray) reg = NULL;
    int reg_len;

    if (!uc || !uc->cpu || regno < 0 || !uc->cpu->cc->gdb_read_register) {
        error_setg(errp, "register size requires a CPU and readable register");
        return -1;
    }
    reg = g_byte_array_new();
    reg_len = gdb_read_register(uc->cpu, reg, regno);
    if (reg_len <= 0 || reg->len < reg_len) {
        error_setg(errp, "failed to get size of register %d", regno);
        return -1;
    }
    return reg_len;
}

int hedgehog_backend_reg_read(HedgehogBackend *uc, int regno,
                             uint8_t *buf, size_t buf_size,
                             Error **errp)
{
    const CPUClass *cc;
    g_autoptr(GByteArray) reg = NULL;
    int reg_len;

    if (!uc || !buf) {
        error_setg(errp, "register read requires backend and output buffer");
        return -1;
    }
    if (regno < 0) {
        error_setg(errp, "register read requires non-negative register id");
        return -1;
    }

    cc = uc->cpu->cc;
    if (!cc->gdb_read_register) {
        error_setg(errp, "target does not expose gdb register read callback");
        return -1;
    }

    reg = g_byte_array_new();
    reg_len = gdb_read_register(uc->cpu, reg, regno);
    if (reg_len <= 0 || reg->len < reg_len) {
        error_setg(errp, "failed to read register %d", regno);
        return -1;
    }
    if ((size_t)reg_len > buf_size) {
        error_setg(errp, "buffer too small for register %d (%d bytes needed)",
                   regno, reg_len);
        return -1;
    }

    memcpy(buf, reg->data, reg_len);
    return reg_len;
}

int hedgehog_backend_reg_write(HedgehogBackend *uc, int regno,
                              const uint8_t *buf, size_t buf_size,
                              Error **errp)
{
    const CPUClass *cc;
    g_autoptr(GByteArray) current = NULL;
    g_autofree uint8_t *tmp = NULL;
    int expected_len;
    int reg_len;

    if (!uc || !buf) {
        error_setg(errp, "register write requires backend and input buffer");
        return -1;
    }
    if (regno < 0) {
        error_setg(errp, "register write requires non-negative register id");
        return -1;
    }

    cc = uc->cpu->cc;
    if (!cc->gdb_read_register || !cc->gdb_write_register) {
        error_setg(errp, "target does not expose gdb register callbacks");
        return -1;
    }

    /*
     * Registered coprocessor banks can be wider than a core register. Query
     * the selected CPU's own bank before giving a setter any input, so a
     * short or oversized packet cannot mutate state or trigger an overread.
     */
    current = g_byte_array_new();
    expected_len = gdb_read_register(uc->cpu, current, regno);
    if (expected_len <= 0 || current->len < expected_len ||
        buf_size != (size_t)expected_len) {
        error_setg(errp, "invalid input width for register %d", regno);
        return -1;
    }

    tmp = g_memdup2(buf, buf_size);
    hedgehog_exec_hook_clear_instruction_marker_resume(uc->cpu);
    reg_len = gdb_write_register(uc->cpu, tmp, regno);
    if (reg_len != expected_len) {
        error_setg(errp, "failed to write register %d", regno);
        return -1;
    }

    return reg_len;
}

void hedgehog_backend_set_tb_hook(HedgehogBackend *uc,
                                 HedgehogExecHookFunc hook_fn,
                                 void *opaque)
{
    if (!uc) {
        return;
    }

    hedgehog_exec_hook_set_tb(uc, hook_fn, opaque);
}

bool hedgehog_backend_set_exec_hook_ranges(
    HedgehogBackend *uc, bool instruction,
    const HedgehogExecHookRange *ranges, size_t count, Error **errp)
{
    HedgehogBackend *root;
    BQL_LOCK_GUARD();
    if (!uc || !uc->cpu) {
        error_setg(errp, "execution-hook backend is not initialized");
        return false;
    }
    root = hedgehog_backend_group_root(uc);
    if (qatomic_read(&root->active_cpu) &&
        qatomic_read(&root->active_thread) != g_thread_self()) {
        error_setg(errp, "execution-hook filters require a stopped or owner boundary");
        return false;
    }
    return hedgehog_exec_hook_set_ranges(uc, instruction, ranges, count, errp);
}

void hedgehog_backend_set_insn_hook(HedgehogBackend *uc,
                                   HedgehogExecHookFunc hook_fn,
                                   void *opaque)
{
    if (!uc) {
        return;
    }

    hedgehog_exec_hook_set_insn(uc, hook_fn, opaque);
}

static void hedgehog_backend_clear_instruction_markers_locked(
    HedgehogBackend *uc)
{
    guint i;

    if (!uc) {
        return;
    }
    hedgehog_exec_hook_clear_instruction_marker_resume(uc->cpu);
    if (uc->cpu && uc->instruction_marker_breakpoints) {
        for (i = 0; i < uc->instruction_marker_breakpoints->len; i++) {
            CPUBreakpoint *bp = g_ptr_array_index(
                uc->instruction_marker_breakpoints, i);

            cpu_breakpoint_remove_by_ref(uc->cpu, bp);
        }
    }
    if (uc->instruction_marker_breakpoints) {
        g_ptr_array_set_size(uc->instruction_marker_breakpoints, 0);
    }
    if (uc->instruction_markers) {
        g_array_set_size(uc->instruction_markers, 0);
    }
    uc->instruction_marker_hook = NULL;
    uc->instruction_marker_opaque = NULL;
    if (uc->instruction_marker_aarch64_gpr_filters) {
        g_array_set_size(uc->instruction_marker_aarch64_gpr_filters, 0);
    }
    hedgehog_exec_hook_set_instruction_marker_filter(uc, NULL, NULL);
}

static bool hedgehog_backend_has_instruction_marker(
    const HedgehogBackend *uc, vaddr pc)
{
    guint i;

    if (!uc || !uc->instruction_markers) {
        return false;
    }
    for (i = 0; i < uc->instruction_markers->len; i++) {
        if (g_array_index(uc->instruction_markers, vaddr, i) == pc) {
            return true;
        }
    }
    return false;
}

static HedgehogInstructionMarkerAarch64GprFilter *
hedgehog_backend_find_instruction_marker_aarch64_gpr_filter(
    HedgehogBackend *uc, vaddr marker)
{
    guint i;

    if (!uc || !uc->instruction_marker_aarch64_gpr_filters) {
        return NULL;
    }
    for (i = 0; i < uc->instruction_marker_aarch64_gpr_filters->len; i++) {
        HedgehogInstructionMarkerAarch64GprFilter *filter =
            &g_array_index(uc->instruction_marker_aarch64_gpr_filters,
                           HedgehogInstructionMarkerAarch64GprFilter, i);

        if (filter->marker == marker) {
            return filter;
        }
    }
    return NULL;
}

static bool hedgehog_backend_instruction_marker_filter_matches(
    HedgehogBackend *uc, CPUState *cpu, vaddr pc)
{
    const HedgehogInstructionMarkerAarch64GprFilter *filter;
    const HedgehogArchOps *ops;
    uint64_t gpr_value;

    filter = hedgehog_backend_find_instruction_marker_aarch64_gpr_filter(
        uc, pc);
    if (!filter) {
        return true;
    }
    ops = hedgehog_arch_ops();
    if (!ops || !ops->read_aarch64_gpr ||
        !ops->read_aarch64_gpr(cpu, filter->gpr_index, &gpr_value)) {
        /* Do not silently suppress an observation if the diagnostic read fails. */
        return true;
    }
    return (gpr_value & filter->mask) == filter->expected;
}

bool hedgehog_backend_set_instruction_markers(
    HedgehogBackend *uc, const vaddr *markers, size_t marker_count,
    HedgehogExecHookFunc hook_fn, void *opaque, Error **errp)
{
    size_t i;

    BQL_LOCK_GUARD();

    if (!uc || uc->board_backed ||
        hedgehog_backend_group_execution_started(uc)) {
        error_setg(errp,
                   "Instruction markers require a fresh standalone backend");
        return false;
    }
    if (marker_count && (!markers || !hook_fn)) {
        error_setg(errp,
                   "Instruction markers require addresses and a callback");
        return false;
    }

    hedgehog_backend_clear_instruction_markers_locked(uc);
    for (i = 0; i < marker_count; i++) {
        CPUBreakpoint *bp;
        vaddr pc = markers[i];

        if (hedgehog_backend_has_instruction_marker(uc, pc)) {
            continue;
        }
        if (cpu_breakpoint_insert(uc->cpu, pc,
                                  BP_GDB | BP_HEDGEHOG_MARKER, &bp)) {
            hedgehog_backend_clear_instruction_markers_locked(uc);
            error_setg(errp, "failed to install instruction marker");
            return false;
        }
        g_array_append_val(uc->instruction_markers, pc);
        g_ptr_array_add(uc->instruction_marker_breakpoints, bp);
    }
    uc->instruction_marker_hook = hook_fn;
    uc->instruction_marker_opaque = opaque;
    return true;
}

bool hedgehog_backend_set_instruction_marker_aarch64_gpr_filter(
    HedgehogBackend *uc, vaddr marker, unsigned gpr_index, uint64_t mask,
    uint64_t expected, Error **errp)
{
    const HedgehogArchOps *ops;
    uint64_t gpr_value;
    HedgehogInstructionMarkerAarch64GprFilter *filter;
    HedgehogInstructionMarkerAarch64GprFilter new_filter = {
        .marker = marker,
        .gpr_index = gpr_index,
        .mask = mask,
        .expected = expected,
    };

    BQL_LOCK_GUARD();

    if (!uc || uc->board_backed ||
        hedgehog_backend_group_execution_started(uc)) {
        error_setg(errp,
                   "Instruction-marker filters require a fresh standalone backend");
        return false;
    }
    if (!uc->instruction_marker_hook ||
        !hedgehog_backend_has_instruction_marker(uc, marker)) {
        error_setg(errp,
                   "Instruction-marker filters require an installed marker");
        return false;
    }
    ops = hedgehog_arch_ops();
    if (!ops || !ops->read_aarch64_gpr ||
        !ops->read_aarch64_gpr(uc->cpu, gpr_index, &gpr_value)) {
        error_setg(errp,
                   "Instruction-marker filters require an AArch64 CPU backend");
        return false;
    }
    if (gpr_index >= 31) {
        error_setg(errp, "AArch64 instruction-marker filter register is invalid");
        return false;
    }
    if (!mask || (expected & ~mask)) {
        error_setg(errp, "AArch64 instruction-marker filter mask is invalid");
        return false;
    }

    filter = hedgehog_backend_find_instruction_marker_aarch64_gpr_filter(
        uc, marker);
    if (filter) {
        *filter = new_filter;
    } else {
        g_array_append_val(uc->instruction_marker_aarch64_gpr_filters,
                           new_filter);
    }
    hedgehog_exec_hook_set_instruction_marker_filter(
        uc, hedgehog_backend_instruction_marker_filtered_out, NULL);
    return true;
}

static void hedgehog_backend_clear_write_watchpoint_locked(
    HedgehogBackend *uc)
{
    if (!uc) {
        return;
    }
    if (uc->cpu && uc->write_watchpoint) {
        if (uc->cpu->watchpoint_hit == uc->write_watchpoint) {
            uc->cpu->watchpoint_hit = NULL;
        }
        cpu_watchpoint_remove_by_ref(uc->cpu, uc->write_watchpoint);
    }
    uc->write_watchpoint = NULL;
    uc->write_watchpoint_hook = NULL;
    uc->write_watchpoint_opaque = NULL;
    uc->write_watchpoint_hit = false;
    uc->write_watchpoint_address = 0;
}

bool hedgehog_backend_set_write_watchpoint(
    HedgehogBackend *uc, vaddr address, vaddr length,
    HedgehogExecHookFunc hook_fn, void *opaque, Error **errp)
{
    CPUWatchpoint *watchpoint;

    BQL_LOCK_GUARD();

    if (!uc || uc->board_backed ||
        hedgehog_backend_group_execution_started(uc)) {
        error_setg(errp,
                   "Write watchpoints require a fresh standalone backend");
        return false;
    }
    if (length && !hook_fn) {
        error_setg(errp, "Write watchpoints require a callback");
        return false;
    }

    hedgehog_backend_clear_write_watchpoint_locked(uc);
    if (!length) {
        return true;
    }
    if (cpu_watchpoint_insert(uc->cpu, address, length,
                              BP_GDB | BP_HEDGEHOG_MARKER | BP_MEM_WRITE,
                              &watchpoint)) {
        error_setg(errp, "failed to install write watchpoint");
        return false;
    }
    uc->write_watchpoint = watchpoint;
    uc->write_watchpoint_hook = hook_fn;
    uc->write_watchpoint_opaque = opaque;
    return true;
}

bool hedgehog_backend_get_last_write_watchpoint_address(
    HedgehogBackend *uc, vaddr *address)
{
    BQL_LOCK_GUARD();

    if (!uc || !address || !uc->write_watchpoint_hit) {
        return false;
    }
    *address = uc->write_watchpoint_address;
    return true;
}

void hedgehog_backend_set_invalid_insn_hook(
    HedgehogBackend *uc,
    HedgehogInvalidInsnHookFunc hook_fn,
    void *opaque)
{
    if (!uc) {
        return;
    }

    hedgehog_exec_hook_set_invalid_insn(uc, hook_fn, opaque);
}

void hedgehog_backend_set_invalid_mem_hook(HedgehogBackend *uc,
                                          HedgehogInvalidMemHookFunc hook_fn,
                                          void *opaque)
{
    if (!uc) {
        return;
    }

    hedgehog_exec_hook_set_invalid(uc, hook_fn, opaque);
}

bool hedgehog_backend_set_invalid_mem_diagnostic_capture(
    HedgehogBackend *uc, bool enabled, Error **errp)
{
    BQL_LOCK_GUARD();

    if (!uc) {
        error_setg(errp, "invalid-memory diagnostic capture requires backend");
        return false;
    }
    if (hedgehog_backend_group_execution_started(uc)) {
        error_setg(errp,
                   "invalid-memory diagnostic capture must be configured before execution");
        return false;
    }

    hedgehog_exec_hook_set_invalid_mem_diagnostic_capture(uc, enabled);
    return true;
}

bool hedgehog_backend_get_last_invalid_mem_diagnostic(
    HedgehogBackend *uc, HedgehogInvalidMemInfo *info)
{
    return hedgehog_exec_hook_get_last_invalid_mem_diagnostic(uc, info);
}

void hedgehog_backend_reset(HedgehogBackend *uc)
{
    BQL_LOCK_GUARD();

    g_assert(uc);
    hedgehog_backend_keep_standalone_cpu_stopped(uc);
    hedgehog_exec_hook_clear_instruction_marker_resume(uc->cpu);
    cpu_reset(uc->cpu);
    hedgehog_backend_apply_arm64_reset_state(uc, &error_abort);
    /*
     * A reset cannot complete a call issued before it. Keep any delivery queue
     * intact for the direct runner, but discard stale correlation candidates.
     */
    hedgehog_backend_clear_system_call_pending(&uc->system_call_pending);
    hedgehog_backend_keep_standalone_cpu_stopped(uc);
    hedgehog_backend_reset_stop(uc);
    uc->invalid_mem_seen = false;
    hedgehog_exec_hook_clear_invalid_mem_diagnostic(uc);
}

bool hedgehog_backend_request_cpu_reset(HedgehogBackend *uc, Error **errp)
{
    BQL_LOCK_GUARD();

    if (!uc || !uc->cpu || uc->board_backed) {
        error_setg(errp,
                   "architectural CPU reset requires a standalone backend");
        return false;
    }
    if (!uc->execution_started) {
        error_setg(errp,
                   "architectural CPU reset requires an executing backend");
        return false;
    }

    /*
     * Apply the reset only at the direct-run event boundary.  Callers may use
     * this from an observer, but cannot mutate guest architectural state.
     */
    qatomic_set(&uc->cpu_reset_requested, true);
    cpu_exit(uc->cpu);
    qemu_cond_broadcast(uc->cpu->halt_cond);
    return true;
}

bool hedgehog_backend_request_cpu_power(HedgehogBackend *uc, bool powered_on,
                                        bool reset, Error **errp)
{
    const HedgehogArchOps *ops = hedgehog_arch_ops();
    BQL_LOCK_GUARD();

    if (!uc || !uc->cpu || uc->board_backed || !ops ||
        !ops->cpu_powered_on || !ops->set_cpu_power) {
        error_setg(errp, "CPU power requires a supported standalone CPU");
        return false;
    }
    if (!powered_on && reset) {
        error_setg(errp, "power-off cannot request a power-on reset");
        return false;
    }
    /*
     * An identical posted device command is idempotent; conflicting commands
     * cannot silently overwrite an uncommitted power transition.
     */
    if (uc->cpu_power_requested &&
        (uc->cpu_power_on != powered_on || uc->cpu_power_reset != reset)) {
        error_setg(errp, "CPU already has a different pending power request");
        return false;
    }
    uc->cpu_power_on = powered_on;
    uc->cpu_power_reset = reset;
    uc->cpu_power_requested = true;
    cpu_exit(uc->cpu);
    qemu_cond_broadcast(uc->cpu->halt_cond);
    return true;
}

bool hedgehog_backend_cpu_power_state(HedgehogBackend *uc,
                                      HedgehogCPUPowerState *state,
                                      Error **errp)
{
    const HedgehogArchOps *ops = hedgehog_arch_ops();
    uint64_t instructions;
    BQL_LOCK_GUARD();

    if (!uc || !state || !ops || !ops->cpu_powered_on || uc->board_backed) {
        error_setg(errp, "CPU power state requires a supported standalone CPU");
        return false;
    }
    if (qatomic_read(&uc->direct_run_thread) &&
        qatomic_read(&uc->direct_run_thread) != g_thread_self()) {
        error_setg(errp, "CPU power observation rejects foreign execution");
        return false;
    }
    instructions = uc->instruction_count;
    if (hedgehog_clock.configured &&
        qatomic_read(&uc->direct_run_thread) == g_thread_self()) {
        instructions += icount_get_raw() - uc->run_instruction_start;
    }
    *state = (HedgehogCPUPowerState) {
        .version = 1, .size = sizeof(*state), .cpu_index = uc->cpu_index,
        .powered_on = ops->cpu_powered_on(uc->cpu),
        .power_pending = uc->cpu_power_requested,
        .pending_powered_on = uc->cpu_power_on,
        .pending_reset = uc->cpu_power_reset,
        .reset_pending = uc->cpu_reset_requested,
        .instruction_count = instructions,
        .instruction_count_valid = hedgehog_clock.configured,
        .halted = uc->cpu->halted,
        .events_pending = !g_queue_is_empty(&uc->cpu_output_events) ||
            !g_queue_is_empty(&uc->system_call_events) ||
            !g_queue_is_empty(&uc->cpu_wait_events) || uc->host_timer_pending,
        .runnable = ops->cpu_powered_on(uc->cpu) &&
            (!uc->cpu->halted || cpu_has_work(uc->cpu)),
    };
    return true;
}

bool hedgehog_backend_arm_cpu_identity(HedgehogBackend *uc,
                                       HedgehogArmCPUIdentity *state,
                                       size_t state_size,
                                       Error **errp)
{
    const HedgehogArchOps *ops = hedgehog_arch_ops();
    BQL_LOCK_GUARD();

    if (!uc || !uc->cpu || !state || state_size != sizeof(*state) ||
        !ops || !ops->arm_cpu_identity) {
        error_setg(errp, "ARM CPU identity is unavailable");
        return false;
    }
    if (qatomic_read(&uc->cpu->running) &&
        (qatomic_read(&uc->direct_run_thread) != g_thread_self() ||
         !uc->cpu->neg.can_do_io)) {
        error_setg(errp,
                   "ARM identity needs a stopped CPU or owner I/O boundary");
        return false;
    }
    *state = (HedgehogArmCPUIdentity) {
        .version = 1, .size = sizeof(*state), .cpu_index = uc->cpu_index,
    };
    return ops->arm_cpu_identity(uc->cpu, state, errp);
}

bool hedgehog_backend_validate_arm_cpu_identity(
    HedgehogBackend *uc, const HedgehogArmCPUIdentity *state, Error **errp)
{
    HedgehogArmCPUIdentity actual;
    BQL_LOCK_GUARD();

    if (!state || !hedgehog_backend_arm_cpu_identity(
                       uc, &actual, sizeof(actual), errp)) {
        if (!state) {
            error_setg(errp, "ARM CPU identity packet is required");
        }
        return false;
    }
    if (state->version != 1 || state->size != sizeof(*state) ||
        state->cpu_index != actual.cpu_index || state->current_el > 3 ||
        state->affinity != actual.affinity || state->midr != actual.midr) {
        error_setg(errp, "ARM identity token does not match this physical CPU");
        return false;
    }
    return true;
}

bool hedgehog_backend_restore_arm_virtual_identity(
    HedgehogBackend *uc, const HedgehogArmCPUIdentity *state, Error **errp)
{
    const HedgehogArchOps *ops = hedgehog_arch_ops();
    BQL_LOCK_GUARD();

    if (!hedgehog_backend_validate_arm_cpu_identity(uc, state, errp)) {
        return false;
    }
    if (!hedgehog_backend_group_stopped(uc) ||
        qatomic_read(&hedgehog_backend_group_root(uc)->active_cpu)) {
        error_setg(errp,
                   "ARM virtual identity restore requires a stopped group");
        return false;
    }
    if (!ops->restore_arm_virtual_identity) {
        error_setg(errp, "ARM virtual identity restore is unavailable");
        return false;
    }
    return ops->restore_arm_virtual_identity(uc->cpu, state->vmpidr_el2,
                                               state->vpidr_el2, errp);
}

bool hedgehog_backend_validate_cpu_control_state(
    HedgehogBackend *uc, const HedgehogCPUPowerState *state, Error **errp)
{
    BQL_LOCK_GUARD();

    if (!uc || !state) {
        error_setg(errp, "CPU control validation needs a CPU and packet");
        return false;
    }
    if (state->version != 1 || state->size != sizeof(*state) ||
        state->cpu_index != uc->cpu_index || state->powered_on > 1 ||
        state->power_pending > 1 || state->pending_powered_on > 1 ||
        state->pending_reset > 1 || state->reset_pending > 1 ||
        state->halted > 1 ||
        state->events_pending > 1 || state->runnable > 1 ||
        state->events_pending ||
        state->instruction_count_valid != hedgehog_clock.configured ||
        state->instruction_count > INT64_MAX ||
        (!state->instruction_count_valid && state->instruction_count) ||
        (!state->powered_on && (!state->halted || state->runnable)) ||
        (state->power_pending && !state->pending_powered_on &&
         state->pending_reset)) {
        error_setg(errp, "incompatible historical CPU control state");
        return false;
    }
    return true;
}

bool hedgehog_backend_restore_cpu_control_state(
    HedgehogBackend *uc, const HedgehogCPUPowerState *state, Error **errp)
{
    HedgehogCPUPowerState actual;
    BQL_LOCK_GUARD();

    if (!hedgehog_backend_validate_cpu_control_state(uc, state, errp)) {
        return false;
    }
    if (!hedgehog_backend_group_stopped(uc)) {
        error_setg(errp, "CPU control restore requires a stopped group");
        return false;
    }
    if (!hedgehog_backend_cpu_power_state(uc, &actual, errp)) {
        return false;
    }
    if (state->powered_on != actual.powered_on ||
        state->halted != actual.halted || actual.events_pending) {
        error_setg(errp, "restore matching architectural CPU power/wait state "
                   "before its compatible control state");
        return false;
    }
    uc->cpu_power_requested = state->power_pending;
    uc->cpu_power_on = state->pending_powered_on;
    uc->cpu_power_reset = state->pending_reset;
    qatomic_set(&uc->cpu_reset_requested, state->reset_pending);
    uc->instruction_count = state->instruction_count;
    qatomic_set(&hedgehog_backend_group_root(uc)->may_have_exclusive_ram, true);
    return true;
}

static bool hedgehog_backend_apply_pending_cpu_power(HedgehogBackend *uc)
{
    const HedgehogArchOps *ops = hedgehog_arch_ops();
    bool powered_on, reset;
    BQL_LOCK_GUARD();

    if (!uc->cpu_power_requested) {
        return false;
    }
    powered_on = uc->cpu_power_on;
    reset = uc->cpu_power_reset;
    uc->cpu_power_requested = false;
    if (reset) {
        hedgehog_backend_reset(uc);
    }
    if (reset || !powered_on || !ops->cpu_powered_on(uc->cpu)) {
        ops->set_cpu_power(uc->cpu, powered_on, &error_abort);
    }
    if (reset) {
        /* The observer is delivered outside BQL by the direct runner. */
        qatomic_set(&uc->cpu_reset_requested, false);
    }
    return reset;
}

static bool hedgehog_backend_apply_pending_cpu_reset(HedgehogBackend *uc)
{
    bool requested;
    const HedgehogArchOps *ops;
    bool powered_on;

    if (!qatomic_read(&uc->cpu_reset_requested)) {
        return false;
    }
    {
        BQL_LOCK_GUARD();
        requested = uc->cpu_reset_requested;
        qatomic_set(&uc->cpu_reset_requested, false);
    }
    if (!requested) {
        return false;
    }
    ops = hedgehog_arch_ops();
    powered_on = ops && ops->cpu_powered_on && ops->cpu_powered_on(uc->cpu);
    hedgehog_backend_reset(uc);
    if (ops && ops->set_cpu_power) {
        BQL_LOCK_GUARD();
        ops->set_cpu_power(uc->cpu, powered_on, &error_abort);
    }
    hedgehog_backend_dispatch_cpu_reset_observer(uc);
    return true;
}

bool hedgehog_backend_clear_exclusive_reservation(HedgehogBackend *uc,
                                                 Error **errp)
{
    const HedgehogArchOps *ops = hedgehog_arch_ops();
    g_autoptr(BQLLockAuto) acquired_bql = NULL;
    HedgehogBackend *root = hedgehog_backend_group_root(uc);
    HedgehogBackend *active;
    bool callback_owner = false;
    unsigned index;

    if (!uc || !uc->cpu || uc->board_backed) {
        error_setg(errp,
                   "exclusive reservation clear requires a standalone backend");
        return false;
    }
    if (!ops || !ops->clear_exclusive_reservation) {
        error_setg(errp, "exclusive reservation clear is unavailable");
        return false;
    }
    active = qatomic_read(&root->active_cpu);
    if (active && qatomic_read(&root->active_thread) != g_thread_self()) {
        error_setg(errp,
                   "exclusive reservation clear rejects a foreign direct-run thread");
        return false;
    }
    if (!bql_locked()) {
        if (!bql_trylock()) {
            error_setg(errp, "exclusive reservation clear requires an "
                       "uncontended BQL or existing BQL ownership");
            return false;
        }
        acquired_bql = (BQLLockAuto *)(uintptr_t)1;
    }
    if (active) {
        callback_owner = hedgehog_exec_hook_direct_run_active(active->cpu) &&
            qatomic_read(&active->direct_run_thread) == g_thread_self() &&
            (!qatomic_read(&active->cpu->running) ||
             active->cpu->neg.can_do_io);
        if (!callback_owner &&
            qatomic_read(&root->active_thread) == g_thread_self() &&
            hedgehog_backend_group_stopped(root)) {
            /*
             * Host-only observer delivery on a powered-off/stopped core.
             * The group lease still excludes any other direct caller.
             */
            callback_owner = true;
        }
    }
    if (active && !callback_owner) {
        error_setg(errp,
                   "exclusive reservation clear requires a stopped CPU or owner I/O boundary");
        return false;
    }
    /*
     * Validate every core before clearing any monitor. A host/companion write
     * into shared RAM can invalidate a reservation on any group member.
     */
    for (index = 0; index < hedgehog_backend_cpu_count(root); index++) {
        CPUState *cpu = hedgehog_backend_cpu_view(root, index)->cpu;

        if (hedgehog_exec_hook_cpu_work_active(cpu)) {
            error_setg(errp, "exclusive reservation clear has active CPU work");
            return false;
        }
        if ((qatomic_read(&cpu->running) ||
             hedgehog_exec_hook_direct_run_active(cpu)) &&
            (!active || cpu != active->cpu || !callback_owner)) {
            error_setg(errp,
                       "exclusive reservation clear requires a stopped CPU or owner I/O boundary");
            return false;
        }
    }
    for (index = 0; index < hedgehog_backend_cpu_count(root); index++) {
        if (!ops->clear_exclusive_reservation(
                hedgehog_backend_cpu_view(root, index)->cpu, errp)) {
            return false;
        }
    }
    return true;
}

void hedgehog_backend_reset_stop(HedgehogBackend *uc)
{
    g_assert(uc);
    qatomic_set(&uc->stop_requested, false);
    qatomic_set(&uc->cpu->exit_request, false);
}

void hedgehog_backend_set_pc(HedgehogBackend *uc, vaddr addr)
{
    g_assert(uc);
    hedgehog_exec_hook_clear_instruction_marker_resume(uc->cpu);
    cpu_set_pc(uc->cpu, addr);
}

vaddr hedgehog_backend_get_pc(HedgehogBackend *uc)
{
    g_assert(uc);
    return uc->cpu->cc->get_pc(uc->cpu);
}

/*
 * The normal direct runner observes a marker through QEMU's exact-PC
 * breakpoint path.  Bounded runs deliberately enable QEMU single-step, which
 * suppresses breakpoints, so they ask here before executing their next guest
 * instruction instead.  In both cases the host callback runs after
 * cpu_exec_end(), never from translated guest code or while BQL is held.
 */
static bool hedgehog_backend_dispatch_instruction_marker(HedgehogBackend *uc,
                                                          bool resume_guest)
{
    vaddr pc;
    bool stop;

    if (!uc || !uc->instruction_marker_hook) {
        return false;
    }
    pc = hedgehog_backend_get_pc(uc);
    if (!hedgehog_backend_has_instruction_marker(uc, pc)) {
        return false;
    }
    if (!resume_guest &&
        hedgehog_exec_hook_instruction_marker_resume_pending(uc->cpu, pc)) {
        return false;
    }

    if (!hedgehog_backend_instruction_marker_filter_matches(uc, uc->cpu, pc)) {
        hedgehog_exec_hook_resume_instruction_marker(uc->cpu, pc);
        return resume_guest;
    }

    stop = uc->instruction_marker_hook(uc, pc, uc->instruction_marker_opaque);
    if (stop) {
        /*
         * The exact-PC observer is a host breakpoint, not a guest debug
         * exception.  cpu_exec() has already reported EXCP_DEBUG by the time
         * this callback runs.  Consume that synthetic stop now: retaining it
         * makes a later finite debugger step return immediately at the same
         * PC without retiring an instruction.
         */
        uc->cpu->exception_index = -1;
        qatomic_set(&uc->stop_requested, true);
        cpu_exit(uc->cpu);
    } else {
        hedgehog_exec_hook_resume_instruction_marker(uc->cpu, pc);
    }
    return true;
}

static bool hedgehog_backend_instruction_marker_filtered_out(
    HedgehogBackend *uc, CPUState *cpu, vaddr pc, void *opaque)
{
    (void)opaque;
    return !hedgehog_backend_instruction_marker_filter_matches(uc, cpu, pc);
}

static bool hedgehog_backend_dispatch_write_watchpoint(HedgehogBackend *uc)
{
    CPUWatchpoint *watchpoint;
    vaddr pc;
    bool stop;

    if (!uc || !uc->cpu || !uc->write_watchpoint_hook) {
        return false;
    }
    watchpoint = uc->cpu->watchpoint_hit;
    if (watchpoint != uc->write_watchpoint ||
        !(watchpoint->flags & BP_WATCHPOINT_HIT_WRITE)) {
        return false;
    }

    /* BP_GDB deliberately keeps the debug stop out of guest exception state. */
    uc->write_watchpoint_address = watchpoint->hitaddr;
    uc->write_watchpoint_hit = true;
    watchpoint->flags &= ~BP_WATCHPOINT_HIT;
    uc->cpu->watchpoint_hit = NULL;
    /*
     * Single-step may report the retired instruction before QEMU consumes
     * the watchpoint's queued host debug interrupt. Consume that synthetic
     * interrupt too, so the next finite step executes an instruction.
     */
    bql_lock();
    cpu_reset_interrupt(uc->cpu, CPU_INTERRUPT_DEBUG);
    bql_unlock();
    pc = hedgehog_backend_get_pc(uc);
    stop = uc->write_watchpoint_hook(uc, pc,
                                     uc->write_watchpoint_opaque);
    if (stop) {
        qatomic_set(&uc->stop_requested, true);
        cpu_exit(uc->cpu);
    }
    return true;
}

static HedgehogRunResult hedgehog_backend_translate_run_result(int cpu_exit)
{
    switch (cpu_exit) {
    case EXCP_HLT:
    case EXCP_HALTED:
        return HEDGEHOG_RUN_HALTED;
    case EXCP_DEBUG:
        return HEDGEHOG_RUN_BUDGET_EXHAUSTED;
    default:
        return HEDGEHOG_RUN_EXCEPTION;
    }
}

static int hedgehog_backend_exec(HedgehogBackend *uc)
{
    int ret;

    if (hedgehog_clock.configured) {
        /*
         * No dispatcher thread may own the replay mutex while this direct
         * caller accounts instructions. Timers run at native boundaries.
         */
        {
            BQL_LOCK_GUARD();
            /*
             * main_loop_wait() can invoke icount_start_warp_timer(), whose
             * all-QEMU-CPUs-idle test cannot see external execution engines.
             * Only the embedding's explicit idle API may advance idle time.
             */
            while (g_main_context_iteration(NULL, false)) {
                /* Drain ready I/O without waiting for host time. */
            }
            qemu_clock_run_all_timers();
        }
        current_cpu = uc->cpu;
        icount_prepare_for_run(uc->cpu, INT32_MAX);
    }
    cpu_exec_start(uc->cpu);
    ret = cpu_exec(uc->cpu);
    cpu_exec_end(uc->cpu);
    if (hedgehog_clock.configured) {
        icount_process_data(uc->cpu);
    }
    return ret;
}

static HedgehogRunResult hedgehog_backend_run_mode(HedgehogBackend *uc,
                                                    uint64_t max_instructions,
                                                    int *cpu_exit,
                                                    bool interruptible)
{
    g_auto(HedgehogGroupRunLease) lease = { 0 };
    int ret = EXCP_DEBUG;
    uint64_t i;

    g_assert(uc);

    /*
     * Stop state is reset explicitly by the caller before it arms any
     * asynchronous timeout.  Never clear it here: a stop may arrive after
     * the caller's loop check but before this function begins executing.
     */
    if (qatomic_read(&uc->stop_requested)) {
        if (cpu_exit) {
            *cpu_exit = EXCP_INTERRUPT;
        }
        return HEDGEHOG_RUN_STOP_REQUESTED;
    }

    {
        const HedgehogArchOps *ops = hedgehog_arch_ops();
        HedgehogBackend *root = hedgehog_backend_group_root(uc);
        bool reset;

        {
            BQL_LOCK_GUARD();
            unsigned index;

            if (qatomic_read(&root->active_cpu) ||
                qatomic_read(&root->memory_thread) ||
                g_private_get(&hedgehog_memory_lock_owner)) {
                if (cpu_exit) {
                    *cpu_exit = EXCP_INTERRUPT;
                }
                return HEDGEHOG_RUN_EXCEPTION;
            }
            qatomic_set(&root->active_cpu, uc);
            qatomic_set(&root->active_thread, g_thread_self());
            lease.cpu = uc;
            for (index = 0; index < hedgehog_backend_cpu_count(root); index++) {
                CPUState *other = hedgehog_backend_cpu_view(root, index)->cpu;

                while (hedgehog_exec_hook_cpu_work_active(other) &&
                       !qatomic_read(&uc->stop_requested)) {
                    qemu_cond_wait_bql(other->halt_cond);
                }
            }
            if (qatomic_read(&uc->stop_requested)) {
                if (cpu_exit) {
                    *cpu_exit = EXCP_INTERRUPT;
                }
                return HEDGEHOG_RUN_STOP_REQUESTED;
            }
            reset = hedgehog_backend_apply_pending_cpu_power(uc);
        }
        if (reset) {
            hedgehog_backend_dispatch_cpu_reset_observer(uc);
        }
        hedgehog_backend_apply_pending_cpu_reset(uc);
        /*
         * A powered-off CPU can still own host-visible timer/output events.
         * Deliver those without executing it, so its embedding can drain
         * pending work and reach whole-machine quiescence.
         */
        hedgehog_backend_dispatch_cpu_outputs(uc);
        hedgehog_backend_dispatch_system_call_events(uc);
        hedgehog_backend_dispatch_cpu_wait_events(uc);
        {
            BQL_LOCK_GUARD();
            if (ops && ops->cpu_powered_on &&
                !ops->cpu_powered_on(uc->cpu)) {
                if (cpu_exit) {
                    *cpu_exit = EXCP_HALTED;
                }
                return HEDGEHOG_RUN_HALTED;
            }
            /*
             * Only one directly executing CPU is admitted in the group.
             * The process-level lock protects queued-work handoffs; this
             * group lease additionally excludes simultaneous host callers.
             */
        }
    }

    if (hedgehog_clock.configured) {
        BQL_LOCK_GUARD();
        if (hedgehog_clock.owner != hedgehog_backend_group_root(uc) ||
            hedgehog_clock.run_active) {
            if (cpu_exit) {
                *cpu_exit = EXCP_INTERRUPT;
            }
            return HEDGEHOG_RUN_EXCEPTION;
        }
        hedgehog_clock.run_active = true;
        hedgehog_clock.run_thread = g_thread_self();
    }

    hedgehog_backend_keep_standalone_cpu_stopped(uc);
    uc->execution_started = true;
    uc->invalid_mem_seen = false;
    hedgehog_exec_hook_clear_invalid_mem_diagnostic(uc);

    if (!hedgehog_backend_begin_direct_run(uc)) {
        if (cpu_exit) {
            *cpu_exit = EXCP_INTERRUPT;
        }
        return HEDGEHOG_RUN_STOP_REQUESTED;
    }

    if (max_instructions == 0) {
        do {
            hedgehog_backend_dispatch_cpu_outputs(uc);
            hedgehog_backend_dispatch_system_call_events(uc);
            hedgehog_backend_dispatch_cpu_wait_events(uc);
            if (hedgehog_backend_apply_pending_cpu_reset(uc)) {
                ret = EXCP_INTERRUPT;
                continue;
            }
            ret = hedgehog_backend_exec(uc);
            hedgehog_backend_process_queued_cpu_work(uc->cpu);
            if (ret == EXCP_DEBUG &&
                (hedgehog_backend_dispatch_write_watchpoint(uc) ||
                 hedgehog_backend_dispatch_instruction_marker(uc, true))) {
                /* The marker callback chose whether to stop; otherwise run
                 * the unchanged instruction on the next direct-run pass. */
                ret = EXCP_INTERRUPT;
            }
            hedgehog_backend_dispatch_cpu_outputs(uc);
            hedgehog_backend_dispatch_system_call_events(uc);
            hedgehog_backend_dispatch_cpu_wait_events(uc);
            if (hedgehog_backend_apply_pending_cpu_reset(uc)) {
                ret = EXCP_INTERRUPT;
                continue;
            }
            if (!uc->board_backed && (ret == EXCP_HLT || ret == EXCP_HALTED) &&
                !qatomic_read(&uc->stop_requested)) {
                /*
                 * An external scheduler owns the all-engines-idle decision.
                 * Never advance past runnable external execution engines.
                 */
                if (hedgehog_clock.configured ||
                    hedgehog_backend_cpu_count(uc) > 1) {
                    break;
                }
                hedgehog_backend_wait_for_interrupt(uc);
                ret = EXCP_INTERRUPT;
            }
            if (ret == EXCP_ATOMIC && !qatomic_read(&uc->stop_requested) &&
                !uc->invalid_mem_seen) {
                cpu_exec_step_atomic(uc->cpu);
            }
        } while (!qatomic_read(&uc->stop_requested) && !uc->invalid_mem_seen &&
                 (ret == EXCP_INTERRUPT || ret == EXCP_ATOMIC ||
                  ret == EXCP_YIELD));
        hedgehog_backend_end_direct_run(uc);
        hedgehog_backend_dispatch_cpu_outputs(uc);
        hedgehog_backend_dispatch_system_call_events(uc);
        hedgehog_backend_dispatch_cpu_wait_events(uc);
        if (hedgehog_backend_apply_pending_cpu_reset(uc)) {
            ret = EXCP_INTERRUPT;
        }
        if (cpu_exit) {
            *cpu_exit = ret;
        }
        if (uc->invalid_mem_seen) {
            return HEDGEHOG_RUN_INVALID_MEMORY;
        }
        if (qatomic_read(&uc->stop_requested)) {
            return HEDGEHOG_RUN_STOP_REQUESTED;
        }
        return hedgehog_backend_translate_run_result(ret);
    }

    /*
     * Bound finite runs with single-step mode. Counted-clock runs retry debug
     * exits that retired no instruction (for example, interrupt entry).
     * Keep QEMU's virtual clock enabled for architectural timer reads.
     */
    cpu_single_step(uc->cpu, SSTEP_ENABLE | (interruptible ? 0 : SSTEP_NOIRQ));
    for (i = 0; i < max_instructions;) {
        int64_t instruction_before = hedgehog_clock.configured ?
            icount_get_raw() : 0;

        if (hedgehog_backend_dispatch_instruction_marker(uc, false) &&
            qatomic_read(&uc->stop_requested)) {
            ret = EXCP_INTERRUPT;
            break;
        }
        ret = hedgehog_backend_exec(uc);
        hedgehog_backend_process_queued_cpu_work(uc->cpu);
        if (ret == EXCP_DEBUG &&
            hedgehog_backend_dispatch_write_watchpoint(uc)) {
            /* This observer fires after the watched instruction retired. */
            i++;
            ret = EXCP_INTERRUPT;
        }
        hedgehog_backend_dispatch_cpu_outputs(uc);
        hedgehog_backend_dispatch_system_call_events(uc);
        hedgehog_backend_dispatch_cpu_wait_events(uc);
        if (hedgehog_backend_apply_pending_cpu_reset(uc)) {
            ret = EXCP_INTERRUPT;
            continue;
        }

        if (ret == EXCP_ATOMIC && !qatomic_read(&uc->stop_requested) &&
            !uc->invalid_mem_seen) {
            cpu_exec_step_atomic(uc->cpu);
            i++;
            continue;
        }

        if (ret == EXCP_INTERRUPT && !qatomic_read(&uc->stop_requested) &&
            !uc->invalid_mem_seen) {
            continue;
        }

        if (ret == EXCP_YIELD && !qatomic_read(&uc->stop_requested) &&
            !uc->invalid_mem_seen) {
            continue;
        }

        if (qatomic_read(&uc->stop_requested) || ret != EXCP_DEBUG) {
            break;
        }
        if (hedgehog_clock.configured &&
            icount_get_raw() == instruction_before) {
            continue;
        }
        i++;
    }
    cpu_single_step(uc->cpu, 0);
    hedgehog_backend_end_direct_run(uc);
    hedgehog_backend_dispatch_cpu_outputs(uc);
    hedgehog_backend_dispatch_system_call_events(uc);
    hedgehog_backend_dispatch_cpu_wait_events(uc);
    if (hedgehog_backend_apply_pending_cpu_reset(uc)) {
        ret = EXCP_INTERRUPT;
    }

    if (cpu_exit) {
        *cpu_exit = ret;
    }

    if (uc->invalid_mem_seen) {
        return HEDGEHOG_RUN_INVALID_MEMORY;
    }
    if (qatomic_read(&uc->stop_requested)) {
        return HEDGEHOG_RUN_STOP_REQUESTED;
    }
    if ((ret == EXCP_DEBUG || ret == EXCP_INTERRUPT || ret == EXCP_ATOMIC ||
         ret == EXCP_YIELD) &&
        i == max_instructions) {
        return HEDGEHOG_RUN_BUDGET_EXHAUSTED;
    }
    return hedgehog_backend_translate_run_result(ret);
}

HedgehogRunResult hedgehog_backend_run(HedgehogBackend *uc,
                                      uint64_t max_instructions, int *cpu_exit)
{
    return hedgehog_backend_run_mode(uc, max_instructions, cpu_exit, false);
}

HedgehogRunResult hedgehog_backend_run_interruptible(HedgehogBackend *uc,
                                                    uint64_t max_instructions,
                                                    int *cpu_exit)
{
    return hedgehog_backend_run_mode(uc, max_instructions, cpu_exit, true);
}

void hedgehog_backend_stop(HedgehogBackend *uc)
{
    g_assert(uc);
    qatomic_set(&uc->stop_requested, true);
    cpu_exit(uc->cpu);
    {
        /* Match the idle predicate lock: a stop cannot be lost between the
         * predicate check and the condition wait releasing BQL. */
        BQL_LOCK_GUARD();
        qemu_cond_broadcast(uc->cpu->halt_cond);
    }
    qemu_notify_event();
}

bool hedgehog_backend_set_hard_interrupt(HedgehogBackend *uc,
                                         bool asserted,
                                         Error **errp)
{
    BQL_LOCK_GUARD();

    if (!uc || !uc->cpu) {
        error_setg(errp, "backend or CPU is not initialized");
        return false;
    }
    if (uc->board_backed) {
        error_setg(errp,
                   "hard interrupt input is only supported for standalone backends");
        return false;
    }

    if (asserted) {
        /*
         * Let the accelerator perform its normal wakeup/exit handling.  The
         * target CPU remains responsible for interrupt masks, routing, and
         * architectural exception entry.
         */
        cpu_interrupt(uc->cpu, CPU_INTERRUPT_HARD);
    } else {
        cpu_reset_interrupt(uc->cpu, CPU_INTERRUPT_HARD);
    }
    return true;
}

bool hedgehog_backend_set_cpu_gpio(HedgehogBackend *uc, unsigned index,
                                   bool asserted, Error **errp)
{
    g_autofree char *property = g_strdup_printf("unnamed-gpio-in[%u]", index);

    BQL_LOCK_GUARD();
    if (!uc || !uc->cpu || !object_property_find(OBJECT(uc->cpu), property)) {
        error_setg(errp, "CPU does not expose requested GPIO input");
        return false;
    }
    qemu_set_irq(qdev_get_gpio_in(DEVICE(uc->cpu), index), asserted);
    return true;
}

static SysBusDevice *hedgehog_backend_board_gicv3(HedgehogBackend *uc,
                                                  Error **errp)
{
    bool ambiguous = false;
    Object *gic;

    if (!uc || !uc->cpu || !uc->board_backed) {
        error_setg(errp, "GICv3 control requires a board-backed CPU");
        return NULL;
    }
    gic = object_resolve_path_type("", "arm-gicv3", &ambiguous);
    if (!gic || ambiguous) {
        error_setg(errp, "board does not expose one unambiguous GICv3");
        return NULL;
    }
    return SYS_BUS_DEVICE(gic);
}

bool hedgehog_backend_write_gicv3_mmio(HedgehogBackend *uc, unsigned region,
                                      uint64_t offset, uint64_t value,
                                      unsigned size, Error **errp)
{
    SysBusDevice *gic;
    MemoryRegion *mr;
    MemTxResult result;

    BQL_LOCK_GUARD();
    if (region > 1 || (size != 1 && size != 2 && size != 4 && size != 8)) {
        error_setg(errp, "invalid GICv3 MMIO region or access width");
        return false;
    }
    gic = hedgehog_backend_board_gicv3(uc, errp);
    if (!gic) {
        return false;
    }
    mr = sysbus_mmio_get_region(gic, region);
    if (offset > memory_region_size(mr) ||
        size > memory_region_size(mr) - offset) {
        error_setg(errp, "GICv3 MMIO access is outside the region");
        return false;
    }
    result = memory_region_dispatch_write(mr, offset, value, size_memop(size),
                                           MEMTXATTRS_UNSPECIFIED);
    if (result != MEMTX_OK) {
        error_setg(errp, "native GICv3 rejected MMIO write");
        return false;
    }
    return true;
}

bool hedgehog_backend_set_gicv3_irq(HedgehogBackend *uc, unsigned intid,
                                   bool asserted, Error **errp)
{
    SysBusDevice *gic;
    uint64_t count;
    unsigned input;

    BQL_LOCK_GUARD();
    gic = hedgehog_backend_board_gicv3(uc, errp);
    if (!gic) {
        return false;
    }
    count = object_property_get_uint(OBJECT(gic), "num-irq", errp);
    if (!count) {
        return false;
    }
    if (intid < 16 || intid >= count) {
        error_setg(errp, "invalid external GICv3 interrupt ID");
        return false;
    }
    /* The SDK CPU is CPU 0: PPIs follow the SPI GPIO bank. */
    input = intid < 32 ? count - 32 + intid : intid - 32;
    qemu_set_irq(qdev_get_gpio_in(DEVICE(gic), input), asserted);
    return true;
}

bool hedgehog_backend_set_aarch32_nsacr(HedgehogBackend *uc, uint32_t value,
                                       Error **errp)
{
    const HedgehogArchOps *ops = hedgehog_arch_ops();

    BQL_LOCK_GUARD();
    if (!uc || !uc->cpu || !ops || !ops->set_aarch32_nsacr) {
        error_setg(errp, "backend does not support AArch32 NSACR setup");
        return false;
    }
    if (hedgehog_backend_group_execution_started(uc)) {
        error_setg(errp, "NSACR setup must complete before guest execution");
        return false;
    }
    return ops->set_aarch32_nsacr(uc->cpu, value, errp);
}

bool hedgehog_backend_aarch32_fp_access_state(HedgehogBackend *uc,
                                             uint32_t values[3], Error **errp)
{
    const HedgehogArchOps *ops = hedgehog_arch_ops();

    BQL_LOCK_GUARD();
    if (!uc || !uc->cpu || !values || !ops || !ops->aarch32_fp_access_state) {
        error_setg(errp, "backend does not expose AArch32 FP access state");
        return false;
    }
    return ops->aarch32_fp_access_state(uc->cpu, values, errp);
}

bool hedgehog_backend_set_arm_security(HedgehogBackend *uc, bool secure,
                                       Error **errp)
{
    const HedgehogArchOps *ops = hedgehog_arch_ops();

    BQL_LOCK_GUARD();
    if (!uc || !uc->cpu || !ops || !ops->set_arm_security) {
        error_setg(errp, "backend does not support AArch32 security configuration");
        return false;
    }
    if (hedgehog_backend_group_execution_started(uc)) {
        error_setg(errp, "AArch32 security state must be configured before execution");
        return false;
    }
    return ops->set_arm_security(uc->cpu, secure, errp);
}

bool hedgehog_backend_set_arm_vector(HedgehogBackend *uc, bool monitor,
                                     uint32_t address, Error **errp)
{
    const HedgehogArchOps *ops = hedgehog_arch_ops();

    if (!uc || !uc->cpu || !ops || !ops->set_arm_vector) {
        error_setg(errp, "backend does not support AArch32 vector configuration");
        return false;
    }
    BQL_LOCK_GUARD();
    if (hedgehog_backend_group_execution_started(uc)) {
        error_setg(errp, "AArch32 reset vectors must be configured before execution");
        return false;
    }
    return ops->set_arm_vector(uc->cpu, monitor, address, errp);
}

bool hedgehog_backend_set_aarch64_reset_state(HedgehogBackend *uc,
                                              unsigned current_el,
                                              bool secure,
                                              Error **errp)
{
    bool previous_configured;
    unsigned previous_el;
    bool previous_secure;

    if (!uc || !uc->cpu) {
        error_setg(errp, "backend or CPU is not initialized");
        return false;
    }
    if (current_el < 1 || current_el > 3) {
        error_setg(errp, "AArch64 reset current_el must be 1, 2, or 3");
        return false;
    }
    if (uc->board_backed) {
        error_setg(errp,
                   "AArch64 reset state is only supported for standalone backends");
        return false;
    }

    BQL_LOCK_GUARD();

    previous_configured = uc->arm64_reset_state_configured;
    previous_el = uc->arm64_reset_el;
    previous_secure = uc->arm64_reset_secure;

    uc->arm64_reset_state_configured = true;
    uc->arm64_reset_el = current_el;
    uc->arm64_reset_secure = secure;

    hedgehog_exec_hook_clear_instruction_marker_resume(uc->cpu);
    if (!hedgehog_backend_apply_arm64_reset_state(uc, errp)) {
        uc->arm64_reset_state_configured = previous_configured;
        uc->arm64_reset_el = previous_el;
        uc->arm64_reset_secure = previous_secure;
        return false;
    }

    return true;
}

static bool hedgehog_backend_aarch64_cpreg_configurable(
    HedgehogBackend *uc, Error **errp)
{
    if (!uc || !uc->cpu) {
        error_setg(errp, "backend or CPU is not initialized");
        return false;
    }
    if (uc->board_backed) {
        error_setg(errp,
                   "AArch64 CPREG configuration is only supported for standalone backends");
        return false;
    }
    if (hedgehog_backend_group_execution_started(uc)) {
        error_setg(errp,
                   "AArch64 CPREG configuration must happen before guest execution");
        return false;
    }
    return true;
}

bool hedgehog_backend_add_aarch64_cp_reg(HedgehogBackend *uc,
                                         unsigned opc0,
                                         unsigned opc1,
                                         unsigned crn,
                                         unsigned crm,
                                         unsigned opc2,
                                         unsigned min_el,
                                         bool readable,
                                         bool writable,
                                         uint64_t reset_value,
                                         Error **errp)
{
    const HedgehogArchOps *ops = hedgehog_arch_ops();

    if (!hedgehog_backend_aarch64_cpreg_configurable(uc, errp)) {
        return false;
    }
    if (!ops || !ops->add_aarch64_cp_reg) {
        error_setg(errp, "AArch64 CPREG overlays are unavailable in this backend");
        return false;
    }

    BQL_LOCK_GUARD();
    return ops->add_aarch64_cp_reg(uc->cpu, opc0, opc1, crn, crm, opc2,
                                   min_el, readable, writable, reset_value,
                                   errp);
}

bool hedgehog_backend_set_aarch64_cp_reg_value(HedgehogBackend *uc,
                                               unsigned opc0,
                                               unsigned opc1,
                                               unsigned crn,
                                               unsigned crm,
                                               unsigned opc2,
                                               uint64_t reset_value,
                                               uint64_t value,
                                               Error **errp)
{
    const HedgehogArchOps *ops = hedgehog_arch_ops();

    if (!hedgehog_backend_aarch64_cpreg_configurable(uc, errp)) {
        return false;
    }
    if (!ops || !ops->set_aarch64_cp_reg_value) {
        error_setg(errp,
                   "AArch64 CPREG live/reset values are unavailable in this backend");
        return false;
    }

    BQL_LOCK_GUARD();
    return ops->set_aarch64_cp_reg_value(
        uc->cpu, opc0, opc1, crn, crm, opc2, reset_value, value, errp);
}

static bool hedgehog_backend_stored_cpreg_state_ready(HedgehogBackend *uc,
                                                     Error **errp)
{
    if (!uc || !uc->cpu || uc->board_backed ||
        qatomic_read(&hedgehog_backend_group_root(uc)->active_cpu) ||
        !hedgehog_backend_group_stopped(uc)) {
        error_setg(errp, "AArch64 stored CPREG state requires a stopped group");
        return false;
    }
    for (unsigned i = 0; i < hedgehog_backend_cpu_count(uc); i++) {
        CPUState *cpu = hedgehog_backend_cpu_view(uc, i)->cpu;

        if (hedgehog_exec_hook_cpu_work_active(cpu)) {
            error_setg(errp, "AArch64 stored CPREG state has queued CPU work");
            return false;
        }
    }
    return true;
}

bool hedgehog_backend_aarch64_cp_reg_state(
    HedgehogBackend *uc, HedgehogAArch64CPRegState *registers,
    size_t capacity, size_t *count, Error **errp)
{
    const HedgehogArchOps *ops = hedgehog_arch_ops();
    BQL_LOCK_GUARD();

    if (!hedgehog_backend_stored_cpreg_state_ready(uc, errp)) {
        return false;
    }
    if (!count || !ops || !ops->aarch64_cp_reg_state) {
        error_setg(errp, "AArch64 stored CPREG state is unavailable");
        return false;
    }
    return ops->aarch64_cp_reg_state(uc->cpu, registers, capacity, count, errp);
}

bool hedgehog_backend_validate_aarch64_cp_reg_state(
    HedgehogBackend *uc, uint32_t version,
    const HedgehogAArch64CPRegState *registers, size_t count, Error **errp)
{
    const HedgehogArchOps *ops = hedgehog_arch_ops();
    BQL_LOCK_GUARD();

    if (!hedgehog_backend_stored_cpreg_state_ready(uc, errp)) {
        return false;
    }
    if (version != HEDGEHOG_AARCH64_CP_REG_STATE_VERSION ||
        !ops || !ops->validate_aarch64_cp_reg_state) {
        error_setg(errp, "unsupported AArch64 stored CPREG state version");
        return false;
    }
    return ops->validate_aarch64_cp_reg_state(uc->cpu, registers, count, errp);
}

bool hedgehog_backend_restore_aarch64_cp_reg_state(
    HedgehogBackend *uc, uint32_t version,
    const HedgehogAArch64CPRegState *registers, size_t count, Error **errp)
{
    const HedgehogArchOps *ops = hedgehog_arch_ops();
    BQL_LOCK_GUARD();

    if (!hedgehog_backend_validate_aarch64_cp_reg_state(
            uc, version, registers, count, errp)) {
        return false;
    }
    if (!ops->restore_aarch64_cp_reg_state) {
        error_setg(errp, "AArch64 stored CPREG restore is unavailable");
        return false;
    }
    return ops->restore_aarch64_cp_reg_state(uc->cpu, registers, count, errp);
}

bool hedgehog_backend_arm_diagnostics(HedgehogBackend *uc,
                                      HedgehogArmDiagnostics *diagnostics,
                                      Error **errp)
{
    HedgehogArmDiagnosticsV2 extended;

    if (!diagnostics) {
        error_setg(errp, "diagnostics buffer is not initialized");
        return false;
    }
    if (!hedgehog_backend_arm_diagnostics_v2(
            uc, &extended, sizeof(extended), errp)) {
        return false;
    }
    *diagnostics = extended.base;
    return true;
}

bool hedgehog_backend_arm_diagnostics_v2(
    HedgehogBackend *uc, HedgehogArmDiagnosticsV2 *diagnostics,
    size_t diagnostics_size, Error **errp)
{
    const HedgehogArchOps *ops = hedgehog_arch_ops();

    if (!uc || !uc->cpu || !diagnostics ||
        diagnostics_size < sizeof(*diagnostics)) {
        error_setg(errp,
                   "backend, CPU, or extended diagnostics buffer is invalid");
        return false;
    }
    if (!ops || !ops->arm_diagnostics) {
        error_setg(errp, "ARM diagnostics are unavailable in this backend");
        return false;
    }

    BQL_LOCK_GUARD();
    memset(diagnostics, 0, sizeof(*diagnostics));
    return ops->arm_diagnostics(uc->cpu, diagnostics, errp);
}

bool hedgehog_backend_restore_arm_generic_timers(
    HedgehogBackend *uc, const HedgehogArmGenericTimerState *state,
    Error **errp)
{
    const HedgehogArchOps *ops = hedgehog_arch_ops();

    if (!uc || !uc->cpu || !state || uc->board_backed) {
        error_setg(errp,
                   "generic-timer restore requires a stopped standalone backend");
        return false;
    }
    if (!ops || !ops->restore_arm_generic_timers) {
        error_setg(errp, "ARM generic-timer restore is unavailable in this backend");
        return false;
    }

    BQL_LOCK_GUARD();
    if (qatomic_read(&uc->cpu->running) ||
        hedgehog_exec_hook_direct_run_active(uc->cpu)) {
        error_setg(errp,
                   "generic-timer restore requires a stopped standalone backend");
        return false;
    }
    return ops->restore_arm_generic_timers(uc->cpu, state, errp);
}

bool hedgehog_backend_restore_arm_execution_state(
    HedgehogBackend *uc, const HedgehogArmExecutionState *state,
    Error **errp)
{
    const HedgehogArchOps *ops = hedgehog_arch_ops();

    if (!uc || !uc->cpu || !state || uc->board_backed) {
        error_setg(errp, "execution-state restore requires a stopped standalone backend");
        return false;
    }
    if (!ops || !ops->restore_arm_execution_state) {
        error_setg(errp, "ARM execution-state restore is unavailable");
        return false;
    }

    BQL_LOCK_GUARD();
    if (qatomic_read(&uc->cpu->running) ||
        hedgehog_exec_hook_direct_run_active(uc->cpu)) {
        error_setg(errp, "execution-state restore requires a stopped standalone backend");
        return false;
    }
    hedgehog_exec_hook_clear_instruction_marker_resume(uc->cpu);
    if (!ops->restore_arm_execution_state(uc->cpu, state, errp)) {
        return false;
    }
    qatomic_set(&hedgehog_backend_group_root(uc)->may_have_exclusive_ram, true);
    return true;
}

static bool hedgehog_backend_wait_state_ready(HedgehogBackend *uc,
                                              Error **errp)
{
    if (!uc || !uc->cpu || uc->board_backed ||
        qatomic_read(&uc->cpu->running) ||
        hedgehog_exec_hook_direct_run_active(uc->cpu) ||
        (hedgehog_clock.owner == hedgehog_backend_group_root(uc) &&
         hedgehog_clock.run_active)) {
        error_setg(errp,
                   "ARM wait state requires a stopped standalone backend");
        return false;
    }
    if (uc->cpu_reset_requested ||
        hedgehog_exec_hook_cpu_work_active(uc->cpu) ||
        !cpu_work_list_empty(uc->cpu)) {
        error_setg(errp, "ARM wait state has pending CPU reset or queued work");
        return false;
    }
    if (uc->cpu->exception_index != -1) {
        error_setg(errp,
                   "ARM wait state has a pending architectural exception");
        return false;
    }
    return true;
}

bool hedgehog_backend_arm_wait_state(
    HedgehogBackend *uc, HedgehogArmWaitState *state, Error **errp)
{
    const HedgehogArchOps *ops = hedgehog_arch_ops();
    BQL_LOCK_GUARD();

    if (!hedgehog_backend_wait_state_ready(uc, errp)) {
        return false;
    }
    if (!ops || !ops->arm_wait_state || !state) {
        error_setg(errp, "ARM wait-state capture is unavailable");
        return false;
    }
    return ops->arm_wait_state(uc->cpu, state, errp);
}

bool hedgehog_backend_validate_arm_wait_state(
    HedgehogBackend *uc, const HedgehogArmWaitState *state, Error **errp)
{
    const HedgehogArchOps *ops = hedgehog_arch_ops();
    BQL_LOCK_GUARD();

    if (!hedgehog_backend_wait_state_ready(uc, errp)) {
        return false;
    }
    if (!ops || !ops->validate_arm_wait_state) {
        error_setg(errp, "ARM wait-state validation is unavailable");
        return false;
    }
    return ops->validate_arm_wait_state(uc->cpu, state, errp);
}

bool hedgehog_backend_restore_arm_wait_configuration(
    HedgehogBackend *uc, const HedgehogArmWaitState *state, Error **errp)
{
    const HedgehogArchOps *ops = hedgehog_arch_ops();
    BQL_LOCK_GUARD();

    if (!hedgehog_backend_wait_state_ready(uc, errp)) {
        return false;
    }
    if (!ops || !ops->restore_arm_wait_configuration) {
        error_setg(errp, "ARM wait-configuration restore is unavailable");
        return false;
    }
    hedgehog_exec_hook_clear_instruction_marker_resume(uc->cpu);
    if (!ops->restore_arm_wait_configuration(uc->cpu, state, errp)) {
        return false;
    }
    qatomic_set(&hedgehog_backend_group_root(uc)->may_have_exclusive_ram, true);
    return true;
}

bool hedgehog_backend_restore_arm_wait_state(
    HedgehogBackend *uc, const HedgehogArmWaitState *state, Error **errp)
{
    const HedgehogArchOps *ops = hedgehog_arch_ops();
    BQL_LOCK_GUARD();

    if (!hedgehog_backend_wait_state_ready(uc, errp)) {
        return false;
    }
    if (!ops || !ops->restore_arm_wait_state) {
        error_setg(errp, "ARM wait-state restore is unavailable");
        return false;
    }
    hedgehog_exec_hook_clear_instruction_marker_resume(uc->cpu);
    if (!ops->restore_arm_wait_state(uc->cpu, state, errp)) {
        return false;
    }
    qatomic_set(&hedgehog_backend_group_root(uc)->may_have_exclusive_ram, true);
    return true;
}

CPUState *hedgehog_backend_cpu(HedgehogBackend *uc)
{
    return uc ? uc->cpu : NULL;
}

AddressSpace *hedgehog_backend_address_space(HedgehogBackend *uc)
{
    return uc ? uc->active_as : NULL;
}

/* Complete architecture checkpoints are whole-group stopped operations. */
static bool hedgehog_backend_aarch32_state_ready(HedgehogBackend *uc,
                                                 Error **errp)
{
    HedgehogBackend *root = hedgehog_backend_group_root(uc);
    if (!uc || !uc->cpu || uc->board_backed ||
        !hedgehog_backend_group_stopped(root) ||
        qatomic_read(&root->active_cpu) ||
        (hedgehog_clock.owner == root && hedgehog_clock.run_active)) {
        error_setg(errp, "CPU checkpoint requires a stopped standalone group");
        return false;
    }
    for (unsigned i = 0; i < hedgehog_backend_cpu_count(root); i++) {
        HedgehogBackend *cpu = hedgehog_backend_cpu_view(root, i);
        if (cpu->cpu_reset_requested || !cpu_work_list_empty(cpu->cpu)) {
            error_setg(errp, "CPU checkpoint rejects pending reset or CPU work");
            return false;
        }
    }
    return true;
}

bool hedgehog_backend_aarch32_cpu_state(HedgehogBackend *uc, uint8_t *data,
                                        size_t capacity, size_t *size,
                                        Error **errp)
{
    const HedgehogArchOps *ops = hedgehog_arch_ops();
    uint8_t topology[32];
    size_t native_size;
    BQL_LOCK_GUARD();
    if (!hedgehog_backend_aarch32_state_ready(uc, errp)) {
        return false;
    }
    if (!size || !ops || !ops->aarch32_cpu_state) {
        error_setg(errp, "AArch32 CPU checkpoint is unavailable");
        return false;
    }
    if (!hedgehog_backend_memory_topology(uc, topology, errp) ||
        !ops->aarch32_cpu_state(uc->cpu, NULL, 0, &native_size, errp)) {
        return false;
    }
    *size = sizeof(topology) + native_size;
    if (!data && !capacity) {
        return true;
    }
    if (!data || capacity < *size) {
        error_setg(errp, "AArch32 CPU checkpoint output buffer is too small");
        return false;
    }
    if (!ops->aarch32_cpu_state(uc->cpu, data + sizeof(topology),
                                capacity - sizeof(topology), &native_size,
                                errp)) {
        return false;
    }
    memcpy(data, topology, sizeof(topology));
    return true;
}

bool hedgehog_backend_aarch32_instruction_view(HedgehogBackend *uc,
    HedgehogAArch32InstructionView *view, Error **errp)
{
    const HedgehogArchOps *ops = hedgehog_arch_ops();
    BQL_LOCK_GUARD();
    if (!hedgehog_backend_aarch32_state_ready(uc, errp)) {
        return false;
    }
    if (!view || !ops || !ops->aarch32_instruction_view) {
        error_setg(errp, "AArch32 current instruction observation unavailable");
        return false;
    }
    return ops->aarch32_instruction_view(uc->cpu, view, errp);
}

bool hedgehog_backend_aarch32_ram_word_view(HedgehogBackend *uc,
    uint64_t address, HedgehogAArch32RAMWordView *view, Error **errp)
{
    const HedgehogArchOps *ops = hedgehog_arch_ops();
    BQL_LOCK_GUARD();
    if (!hedgehog_backend_aarch32_state_ready(uc, errp)) {
        return false;
    }
    if (!view || address > UINT32_MAX || (address & 3) ||
        !ops || !ops->aarch32_ram_word_view) {
        error_setg(errp, "AArch32 word view requires one aligned virtual word");
        return false;
    }
    return ops->aarch32_ram_word_view(uc->cpu, address, view, errp);
}

static bool hedgehog_backend_apply_aarch32_cpu_state(
    HedgehogBackend *uc, const uint8_t *data, size_t size, bool restore,
    Error **errp)
{
    const HedgehogArchOps *ops = hedgehog_arch_ops();
    uint8_t topology[32];
    BQL_LOCK_GUARD();
    if (!hedgehog_backend_aarch32_state_ready(uc, errp)) {
        return false;
    }
    if (!ops || !ops->apply_aarch32_cpu_state || !data ||
        size < sizeof(topology)) {
        error_setg(errp, "AArch32 CPU checkpoint input is unavailable");
        return false;
    }
    if (!hedgehog_backend_memory_topology(uc, topology, errp)) {
        return false;
    }
    if (memcmp(data, topology, sizeof(topology))) {
        error_setg(errp, "AArch32 CPU checkpoint memory topology mismatch");
        return false;
    }
    if (!ops->apply_aarch32_cpu_state(uc, uc->cpu, data + sizeof(topology),
                                      size - sizeof(topology), restore, errp)) {
        return false;
    }
    if (restore) {
        /* A historical token may reinstate a monitor after a negative scan. */
        qatomic_set(&hedgehog_backend_group_root(uc)->may_have_exclusive_ram, true);
        hedgehog_exec_hook_clear_instruction_marker_resume(uc->cpu);
    }
    return true;
}

bool hedgehog_backend_validate_aarch32_cpu_state(
    HedgehogBackend *uc, const uint8_t *data, size_t size, Error **errp)
{
    return hedgehog_backend_apply_aarch32_cpu_state(uc, data, size, false, errp);
}

bool hedgehog_backend_restore_aarch32_cpu_state(
    HedgehogBackend *uc, const uint8_t *data, size_t size, Error **errp)
{
    return hedgehog_backend_apply_aarch32_cpu_state(uc, data, size, true, errp);
}

bool hedgehog_backend_reset_cpu(HedgehogBackend *uc, Error **errp)
{
    BQL_LOCK_GUARD();
    if (!hedgehog_backend_aarch32_state_ready(uc, errp)) {
        return false;
    }
    if (uc->cpu_power_requested) {
        error_setg(errp, "CPU reset rejects a pending power transition");
        return false;
    }
    hedgehog_backend_reset(uc);
    return true;
}
