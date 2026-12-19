/*
 * Minimal Hedgehog-like embedding backend
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef SYSTEM_HEDGEHOG_BACKEND_H
#define SYSTEM_HEDGEHOG_BACKEND_H

#include "qapi/error.h"
#include "exec/hwaddr.h"
#include "exec/vaddr.h"
#include "exec/memattrs.h"
#include "system/memory.h"
#include <stddef.h>

typedef struct CPUState CPUState;
typedef struct AddressSpace AddressSpace;
typedef struct HedgehogBackend HedgehogBackend;

/* ARM's generic timer target has seven architectural timer views.  This
 * fixed-size read-only diagnostic record intentionally mirrors that target
 * contract without exposing the mutable QEMUTimer objects themselves. */
#define HEDGEHOG_ARM_GENERIC_TIMER_COUNT 7

/*
 * A read-only record of an AArch64 SVC, HVC, or SMC that executed on a
 * standalone CPU. Request records carry instruction inputs before routing.
 * Complete records are emitted only after an ERET from the exception level
 * that actually took the call, and carry x0..x7 after that return. Sequence
 * is observer correlation only.
 */
typedef enum HedgehogSystemCallKind {
    HEDGEHOG_SYSTEM_CALL_SVC = 1,
    HEDGEHOG_SYSTEM_CALL_HVC,
    HEDGEHOG_SYSTEM_CALL_SMC,
} HedgehogSystemCallKind;

typedef enum HedgehogSystemCallEventPhase {
    HEDGEHOG_SYSTEM_CALL_EVENT_REQUEST = 1,
    HEDGEHOG_SYSTEM_CALL_EVENT_COMPLETE,
} HedgehogSystemCallEventPhase;

typedef struct HedgehogSystemCallEvent {
    uint64_t sequence;
    uint64_t pc;
    uint64_t return_pc;
    uint64_t x[8];
    uint32_t source_el;
    uint32_t target_el;
    uint32_t return_el;
    uint32_t immediate;
    uint32_t kind;
    uint32_t phase;
} HedgehogSystemCallEvent;

typedef void (*HedgehogSystemCallObserverFunc)(
    void *opaque, const HedgehogSystemCallEvent *event);

/* Setup-only standalone observer. Delivery happens on the direct-run caller
 * outside BQL. A bounded queue may drop its oldest unread records. */
bool hedgehog_backend_connect_system_call_observer(
    HedgehogBackend *uc, HedgehogSystemCallObserverFunc callback,
    void *opaque, Error **errp);

/* Target adapters report already executing AArch64 instructions through these
 * queueing entry points. They never invoke host callbacks in ARM helper code. */
void hedgehog_backend_report_system_call_request(
    HedgehogBackend *uc, HedgehogSystemCallKind kind, vaddr pc,
    unsigned source_el, unsigned immediate, const uint64_t x[8]);
void hedgehog_backend_report_system_call_route(
    HedgehogBackend *uc, HedgehogSystemCallKind kind, vaddr return_pc,
    unsigned target_el);
void hedgehog_backend_report_system_call_complete(
    HedgehogBackend *uc, vaddr return_pc, unsigned exception_el,
    unsigned return_el, const uint64_t x[8]);

/* Copied observer transport state, independent of architectural CPU state. */
#define HEDGEHOG_SYSTEM_CALL_OBSERVER_STATE_VERSION 1
#define HEDGEHOG_SYSTEM_CALL_OBSERVER_MAX_PENDING 4096

typedef struct HedgehogSystemCallObserverState {
    uint32_t version, size, cpu_count, reserved;
    uint64_t pending_count;
} HedgehogSystemCallObserverState;

typedef struct HedgehogSystemCallObserverCore {
    uint32_t version, size, cpu_index, observer_enabled;
    uint64_t observer_sequence, dropped_events, dropped_pending;
    uint32_t pending_count, reserved;
} HedgehogSystemCallObserverCore;

typedef struct HedgehogSystemCallPendingRecord {
    HedgehogSystemCallEvent request;
    uint32_t routed, reserved;
} HedgehogSystemCallPendingRecord;

typedef struct HedgehogSystemCallRequestStatus {
    uint32_t version, size, cpu_index, observer_enabled;
    uint64_t sequence, observer_sequence, dropped_events, dropped_pending;
    uint32_t present, reserved;
    HedgehogSystemCallPendingRecord pending;
} HedgehogSystemCallRequestStatus;

bool hedgehog_backend_system_call_observer_state(
    HedgehogBackend *uc, HedgehogSystemCallObserverState *state,
    HedgehogSystemCallObserverCore *cores, size_t core_capacity,
    HedgehogSystemCallPendingRecord *pending, size_t pending_capacity,
    Error **errp);
bool hedgehog_backend_validate_system_call_observer_state(
    HedgehogBackend *uc, const HedgehogSystemCallObserverState *state,
    const HedgehogSystemCallObserverCore *cores, size_t core_count,
    const HedgehogSystemCallPendingRecord *pending, size_t pending_count,
    Error **errp);
bool hedgehog_backend_restore_system_call_observer_state(
    HedgehogBackend *uc, const HedgehogSystemCallObserverState *state,
    const HedgehogSystemCallObserverCore *cores, size_t core_count,
    const HedgehogSystemCallPendingRecord *pending, size_t pending_count,
    Error **errp);
/* Separate read-only exact-ID inspection at stopped/owner I/O boundaries. */
bool hedgehog_backend_system_call_request_status(
    HedgehogBackend *uc, uint64_t sequence,
    HedgehogSystemCallRequestStatus *state, size_t state_size, Error **errp);

/* A read-only record emitted only when the target accepts an architectural
 * wait. It never supplies or modifies guest architectural state. */
typedef enum HedgehogCPUWaitKind {
    HEDGEHOG_CPU_WAIT_WFI = 1,
} HedgehogCPUWaitKind;

typedef struct HedgehogCPUWaitEvent {
    uint64_t pc;
    uint32_t current_el;
    uint32_t kind;
} HedgehogCPUWaitEvent;

typedef void (*HedgehogCPUWaitObserverFunc)(
    void *opaque, const HedgehogCPUWaitEvent *event);

/* Setup-only standalone observer. It runs on the direct-run caller outside
 * BQL and is observational only. */
bool hedgehog_backend_connect_cpu_wait_observer(
    HedgehogBackend *uc, HedgehogCPUWaitObserverFunc callback,
    void *opaque, Error **errp);

/* Target helpers report an accepted wait through this queueing entry point;
 * they never invoke host callbacks while executing guest instructions. */
void hedgehog_backend_report_cpu_wait(
    HedgehogBackend *uc, HedgehogCPUWaitKind kind, vaddr pc,
    unsigned current_el);

typedef void (*HedgehogCPUResetObserverFunc)(void *opaque);

/* Setup-only standalone observer emitted after a queued architectural CPU
 * reset has completed. It runs on the direct-run caller outside BQL and is a
 * notification only: it neither exposes nor modifies guest state. */
bool hedgehog_backend_connect_cpu_reset_observer(
    HedgehogBackend *uc, HedgehogCPUResetObserverFunc callback,
    void *opaque, Error **errp);

typedef void (*HedgehogVirtualTimerFunc)(void *opaque);
bool hedgehog_backend_connect_virtual_timer(HedgehogBackend *uc,
                                             HedgehogVirtualTimerFunc callback,
                                             void *opaque, Error **errp);
bool hedgehog_backend_arm_virtual_timer(HedgehogBackend *uc, int64_t deadline_ns);

typedef void (*HedgehogCPUOutputFunc)(void *opaque, unsigned index, bool level);
bool hedgehog_backend_connect_cpu_output(HedgehogBackend *uc, unsigned index,
                                         HedgehogCPUOutputFunc callback,
                                         void *opaque, Error **errp);


typedef uint64_t (*HedgehogMMIOReadFunc)(void *opaque, hwaddr addr,
                                        unsigned size);
typedef void (*HedgehogMMIOWriteFunc)(void *opaque, hwaddr addr,
                                     uint64_t value, unsigned size);
typedef bool (*HedgehogExecHookFunc)(HedgehogBackend *uc, vaddr pc,
                                    void *opaque);

/* Inclusive, sorted, disjoint callback ranges. NULL/zero clears the filter. */
typedef struct HedgehogExecHookRange {
    uint64_t begin;
    uint64_t end;
} HedgehogExecHookRange;

bool hedgehog_backend_set_exec_hook_ranges(
    HedgehogBackend *uc, bool instruction,
    const HedgehogExecHookRange *ranges, size_t count, Error **errp);

/*
 * Observe writes to one fixed virtual-memory range without changing its
 * MemoryRegion or guest mappings.  The callback runs on the direct-run caller
 * after QEMU reaches its post-access debug boundary; @pc is that boundary's
 * architectural PC.  Configure or clear this standalone observer before the
 * first execution; pass length zero to clear it.
 */
bool hedgehog_backend_set_write_watchpoint(
    HedgehogBackend *uc, vaddr address, vaddr length,
    HedgehogExecHookFunc hook_fn, void *opaque, Error **errp);

/*
 * Return the exact virtual address from the most recent configured write
 * watchpoint hit. The result is available only after a hit and is cleared
 * when the observer is reconfigured or removed.
 */
bool hedgehog_backend_get_last_write_watchpoint_address(
    HedgehogBackend *uc, vaddr *address);

/* Opt in to standalone RAM write logging before the first execution. */
bool hedgehog_backend_set_dirty_ram_tracking(
    HedgehogBackend *uc, bool enabled, Error **errp);

/*
 * Enumerate standalone-RAM pages written by native guest execution since the
 * previous successful clearing collection. Tracking must first be enabled.
 * ``pages == NULL`` with ``clear == false`` is a non-mutating sizing query;
 * otherwise ``capacity`` must accommodate the
 * complete result.  Page addresses are 4 KiB-aligned guest physical snapshot
 * pages, independent of QEMU's target-internal dirty bitmap granularity.
 * With @nonzero_only, all dirty entries are still cleared
 * but only pages whose current contents differ from reset-zero are returned;
 * this keeps sparse reset-based snapshots bounded.  This is intentionally a
 * stopped-CPU snapshot primitive, not a live memory observer.
 */
bool hedgehog_backend_collect_dirty_ram_pages(
    HedgehogBackend *uc, hwaddr *pages, size_t capacity, size_t *count,
    bool nonzero_only, bool clear, Error **errp);

#define HEDGEHOG_INVALID_INSN_MAX_BYTES 16

typedef struct HedgehogInvalidInsnInfo {
    vaddr pc;
    uint64_t syndrome;
    int32_t exception_index;
    uint8_t size;
    uint8_t bytes_len;
    uint8_t bytes[HEDGEHOG_INVALID_INSN_MAX_BYTES];
} HedgehogInvalidInsnInfo;

typedef enum HedgehogInvalidInsnDisposition {
    HEDGEHOG_INVALID_INSN_PASS = 0,
    HEDGEHOG_INVALID_INSN_CONTINUE,
    HEDGEHOG_INVALID_INSN_STOP,
} HedgehogInvalidInsnDisposition;

typedef HedgehogInvalidInsnDisposition (*HedgehogInvalidInsnHookFunc)(
    HedgehogBackend *uc,
    const HedgehogInvalidInsnInfo *info,
    vaddr *next_pc,
    void *opaque);

typedef enum HedgehogMemAccessType {
    HEDGEHOG_MEM_ACCESS_READ = 0,
    HEDGEHOG_MEM_ACCESS_WRITE,
    HEDGEHOG_MEM_ACCESS_FETCH,
} HedgehogMemAccessType;

/*
 * Bounded, post-failure information for a CPU memory transaction.
 *
 * ``addr`` is always the fault VA. Translation and MemoryRegion fields are
 * valid only when a TLB entry reached a memory transaction. A failed page
 * table walk leaves both validity flags clear. ``region_base`` is relative to
 * the active address space. The fixed name buffer retains no QOM pointer.
 */
#define HEDGEHOG_INVALID_MEM_REGION_NAME_MAX 96

typedef struct HedgehogInvalidMemInfo {
    vaddr addr;
    hwaddr physical_address;
    hwaddr region_base;
    unsigned size;
    int32_t mmu_idx;
    HedgehogMemAccessType access_type;
    MemTxResult response;
    bool translation_valid;
    bool region_valid;
    char region_name[HEDGEHOG_INVALID_MEM_REGION_NAME_MAX];
} HedgehogInvalidMemInfo;

typedef bool (*HedgehogInvalidMemHookFunc)(HedgehogBackend *uc,
                                          vaddr addr,
                                          unsigned size,
                                          HedgehogMemAccessType access_type,
                                          MemTxResult response,
                                          void *opaque);

typedef struct HedgehogArmDiagnostics {
    uint64_t pc;
    uint64_t pstate;
    uint64_t scr_el3;
    uint64_t hcr_el2;
    uint64_t hcr_el2_eff;
    uint64_t elr_el1;
    uint64_t elr_el2;
    uint64_t elr_el3;
    uint64_t spsr_el1;
    uint64_t spsr_el2;
    uint64_t spsr_el3;
    uint64_t esr_el1;
    uint64_t esr_el2;
    uint64_t esr_el3;
    uint64_t far_el1;
    uint64_t far_el2;
    uint64_t far_el3;
    uint64_t exception_syndrome;
    uint64_t exception_vaddress;
    uint32_t current_el;
    uint32_t cpsr;
    uint32_t interrupt_request;
    uint32_t halted;
    uint32_t exit_request;
    uint32_t exception_target_el;
    int32_t exception_index;
    uint32_t generic_timer_count;
    uint64_t generic_timer_counter;
    uint64_t generic_timer_cval[HEDGEHOG_ARM_GENERIC_TIMER_COUNT];
    uint64_t generic_timer_ctl[HEDGEHOG_ARM_GENERIC_TIMER_COUNT];
    uint32_t generic_timer_enabled[HEDGEHOG_ARM_GENERIC_TIMER_COUNT];
    uint32_t generic_timer_imask[HEDGEHOG_ARM_GENERIC_TIMER_COUNT];
    uint32_t generic_timer_istatus[HEDGEHOG_ARM_GENERIC_TIMER_COUNT];
} HedgehogArmDiagnostics;

/* Keep the original diagnostics structure and entry point ABI unchanged. */
typedef struct HedgehogArmDiagnosticsV2 {
    HedgehogArmDiagnostics base;
    /* Read-only translation configuration for stopped guest inspection. */
    uint64_t ttbr0_el1;
    uint64_t ttbr1_el1;
    uint64_t tcr_el1;
    uint64_t sctlr_el1;
    /* Read-only architectural per-CPU/thread offset at EL1. */
    uint64_t tpidr_el1;
    /* EL1 exception-vector base needed to resume pending synchronous faults. */
    uint64_t vbar_el1;
    /* EL2 translation state required when HCR_EL2 enables stage 2. */
    uint64_t ttbr0_el2;
    uint64_t tcr_el2;
    uint64_t sctlr_el2;
    uint64_t vttbr_el2;
    uint64_t vtcr_el2;
    uint64_t vbar_el2;
} HedgehogArmDiagnosticsV2;

/*
 * Restorable generic-timer state. The virtual clock is captured separately
 * from the visible tick counter so its sub-tick phase is retained. Timer
 * control bits 0..1 are restored; bit 2 is recomputed by QEMU from cval.
 */
typedef struct HedgehogArmGenericTimerState {
    int64_t virtual_clock_ns;
    uint64_t generic_timer_cval[HEDGEHOG_ARM_GENERIC_TIMER_COUNT];
    uint64_t generic_timer_ctl[HEDGEHOG_ARM_GENERIC_TIMER_COUNT];
} HedgehogArmGenericTimerState;

/*
 * Architectural state required to resume a stopped AArch64 translation
 * context.  This deliberately excludes transient exception bookkeeping and
 * general-purpose registers, which the embedding API restores separately.
 */
typedef struct HedgehogArmExecutionState {
    uint64_t ttbr0_el1;
    uint64_t ttbr1_el1;
    uint64_t tcr_el1;
    uint64_t sctlr_el1;
    uint64_t scr_el3;
    uint64_t hcr_el2;
    uint64_t elr_el1;
    uint64_t elr_el2;
    uint64_t elr_el3;
    uint64_t spsr_el1;
    uint64_t spsr_el2;
    uint64_t spsr_el3;
    uint64_t esr_el1;
    uint64_t esr_el2;
    uint64_t esr_el3;
    uint64_t far_el1;
    uint64_t far_el2;
    uint64_t far_el3;
    uint64_t tpidr_el1;
    uint64_t vbar_el1;
    uint64_t ttbr0_el2;
    uint64_t tcr_el2;
    uint64_t sctlr_el2;
    uint64_t vttbr_el2;
    uint64_t vtcr_el2;
    uint64_t vbar_el2;
} HedgehogArmExecutionState;

/* Stable standalone ARM wait state; not an instruction or power action. */
#define HEDGEHOG_ARM_WAIT_STATE_VERSION 1
#define HEDGEHOG_ARM_WAIT_INTERRUPT_MASK 0x1b5e
#define HEDGEHOG_ARM_WAIT_IRQ_LINE_MASK 0x125a
typedef struct HedgehogArmWaitState {
    uint32_t version;
    uint32_t size;
    uint32_t halted;
    uint32_t halt_reason; /* NOT_HALTED=0, PSCI=1, WFI=2, WFE=3 */
    uint32_t event_register;
    uint32_t power_state; /* Stable ON=0 or OFF=1; never ON_PENDING. */
    uint32_t interrupt_request;
    uint32_t irq_line_state;
    int64_t virtual_clock_ns;
    int64_t wfxt_deadline_ns; /* -1 if the WFxT/event-stream timer is absent. */
    uint64_t cntkctl_el1;
    uint64_t cnthctl_el2;
    uint64_t cntvoff_el2;
    uint64_t cntpoff_el2;
} HedgehogArmWaitState;

bool hedgehog_backend_arm_wait_state(
    HedgehogBackend *uc, HedgehogArmWaitState *state, Error **errp);
bool hedgehog_backend_validate_arm_wait_state(
    HedgehogBackend *uc, const HedgehogArmWaitState *state, Error **errp);
bool hedgehog_backend_restore_arm_wait_configuration(
    HedgehogBackend *uc, const HedgehogArmWaitState *state, Error **errp);
bool hedgehog_backend_restore_arm_wait_state(
    HedgehogBackend *uc, const HedgehogArmWaitState *state, Error **errp);

/* Process-global, fixed-shift functional time for one standalone CPU owner. */
#define HEDGEHOG_DETERMINISTIC_CLOCK_VERSION 1
typedef struct HedgehogDeterministicClockState {
    uint32_t version;
    uint32_t size;
    uint64_t domain_id;
    uint64_t epoch;
    uint32_t shift;
    uint32_t mode;
    int64_t instruction_count;
    int64_t external_instructions;
    int64_t idle_ns;
    int64_t bias_ns;
    int64_t clock_ns;
} HedgehogDeterministicClockState;

/* Configure before any QEMU initialization; sleep=off and align=off. */
bool hedgehog_backend_configure_deterministic_clock(
    uint64_t domain_id, uint64_t epoch, unsigned shift, Error **errp);
bool hedgehog_backend_deterministic_clock_state(
    HedgehogBackend *uc, HedgehogDeterministicClockState *state,
    Error **errp);
bool hedgehog_backend_validate_deterministic_clock(
    HedgehogBackend *uc, const HedgehogDeterministicClockState *state,
    Error **errp);
bool hedgehog_backend_restore_deterministic_clock(
    HedgehogBackend *uc, const HedgehogDeterministicClockState *state,
    Error **errp);
bool hedgehog_backend_advance_external_clock(
    HedgehogBackend *uc, uint64_t instructions, Error **errp);
/*
 * Caller certifies all execution engines wait. Negative means no external
 * deadline. Return advanced=false if no native or external deadline exists.
 */
bool hedgehog_backend_advance_idle_clock(
    HedgehogBackend *uc, int64_t external_deadline_ns, bool *advanced,
    Error **errp);

typedef enum HedgehogRunResult {
    HEDGEHOG_RUN_BUDGET_EXHAUSTED = 0,
    HEDGEHOG_RUN_STOP_REQUESTED,
    HEDGEHOG_RUN_HALTED,
    HEDGEHOG_RUN_EXCEPTION,
    HEDGEHOG_RUN_INVALID_MEMORY,
} HedgehogRunResult;

bool hedgehog_backend_initialize(Error **errp);
bool hedgehog_backend_initialize_for_machine(const char *machine_type,
                                             Error **errp);

bool hedgehog_backend_chardev_add(const char *id, const char *uri,
                                  Error **errp);
bool hedgehog_backend_bind_property(const char *object_path,
                                    const char *property,
                                    const char *value,
                                    Error **errp);
bool hedgehog_backend_chardev_attach_serial(int index, const char *id,
                                            Error **errp);
int hedgehog_backend_chardev_get_endpoint(const char *id, char *buf,
                                          size_t buf_size, Error **errp);
int hedgehog_backend_poll_events(bool blocking, Error **errp);
int64_t hedgehog_backend_virtual_clock_ns(void);

HedgehogBackend *hedgehog_backend_new(const char *cpu_type, Error **errp);
HedgehogBackend *hedgehog_backend_new_with_machine(const char *cpu_type,
                                                   const char *machine_type,
                                                   Error **errp);
/*
 * A standalone group has one memory/clock owner and borrowed per-CPU handles.
 * Configuration is a JSON array of {cpu_type, properties}; properties are
 * generic pre-realization QOM property strings. No platform boot policy lives
 * here. Free only the returned root, never a borrowed CPU handle.
 */
HedgehogBackend *hedgehog_backend_new_cpus(const char *configuration,
                                           Error **errp);
unsigned hedgehog_backend_cpu_count(HedgehogBackend *uc);
HedgehogBackend *hedgehog_backend_cpu_view(HedgehogBackend *uc, unsigned index);
int hedgehog_backend_current_cpu_index(HedgehogBackend *uc);

typedef struct HedgehogCPUPowerState {
    uint32_t version;
    uint32_t size;
    uint32_t cpu_index;
    uint32_t powered_on;
    uint32_t power_pending;
    uint32_t pending_powered_on;
    uint32_t pending_reset;
    uint32_t reset_pending;
    uint64_t instruction_count;
    uint32_t instruction_count_valid;
    uint32_t halted;
    uint32_t events_pending;
    uint32_t runnable;
} HedgehogCPUPowerState;

typedef struct HedgehogArmCPUIdentity {
    uint32_t version;
    uint32_t size;
    uint32_t cpu_index;
    uint32_t current_el;
    uint64_t affinity;
    uint64_t midr;
    uint64_t vmpidr_el2;
    uint64_t vpidr_el2;
} HedgehogArmCPUIdentity;

/*
 * Read-only actual target state, independent of the guest's virtual MPIDR
 * view or any embedding metadata. This does not execute an MRS instruction.
 */
bool hedgehog_backend_arm_cpu_identity(HedgehogBackend *uc,
                                       HedgehogArmCPUIdentity *state,
                                       size_t state_size,
                                       Error **errp);
bool hedgehog_backend_validate_arm_cpu_identity(
    HedgehogBackend *uc, const HedgehogArmCPUIdentity *state, Error **errp);
/*
 * Checkpoint restore only: physical affinity/MIDR and current EL are not
 * changed. The compatible token supplies the two native virtual ID registers.
 */
bool hedgehog_backend_restore_arm_virtual_identity(
    HedgehogBackend *uc, const HedgehogArmCPUIdentity *state, Error **errp);

bool hedgehog_backend_cpu_power_state(HedgehogBackend *uc,
                                      HedgehogCPUPowerState *state,
                                      Error **errp);
/*
 * Only queue power/reset, including from a modeled callback. The transition
 * commits at this CPU's next direct-run boundary using its configured reset
 * path. No guest PC/register continuation is supplied by this operation.
 */
bool hedgehog_backend_request_cpu_power(HedgehogBackend *uc, bool powered_on,
                                        bool reset, Error **errp);
/*
 * Restore only host control queues and accounting, after architectural CPU
 * wait/power state has been restored through its existing target token.
 */
bool hedgehog_backend_restore_cpu_control_state(
    HedgehogBackend *uc, const HedgehogCPUPowerState *state, Error **errp);
bool hedgehog_backend_validate_cpu_control_state(
    HedgehogBackend *uc, const HedgehogCPUPowerState *state, Error **errp);
void hedgehog_backend_free(HedgehogBackend *uc);

typedef struct HedgehogRAMAccessEvent {
    uint32_t version, size, cpu_index, is_write;
    uint64_t physical_address, ram_address, length;
} HedgehogRAMAccessEvent;
typedef void (*HedgehogRAMAccessFunc)(void *opaque,
    const HedgehogRAMAccessEvent *event);
bool hedgehog_backend_set_ram_access_observer(HedgehogBackend *uc,
    HedgehogRAMAccessFunc observer, void *opaque, Error **errp);

/* Setup-bound physical views retain native RAM semantics across aliases. */
typedef struct HedgehogIOMMUTranslation {
    uint64_t physical_address;
    uint64_t page_size;
    uint32_t permissions; /* 1 read, 2 write */
    uint32_t reserved;
} HedgehogIOMMUTranslation;
typedef bool (*HedgehogIOMMUTranslateFunc)(void *opaque, uint64_t address,
    unsigned access, HedgehogIOMMUTranslation *translation);
bool hedgehog_backend_private_address_space(HedgehogBackend *uc);
bool hedgehog_backend_map_ram_alias(HedgehogBackend *uc, const char *name,
    hwaddr addr, uint64_t size, HedgehogBackend *source, hwaddr source_addr,
    Error **errp);
bool hedgehog_backend_map_iommu(HedgehogBackend *uc, const char *identity,
    hwaddr addr, uint64_t size, HedgehogBackend *target,
    HedgehogIOMMUTranslateFunc translate, void *opaque, Error **errp);
bool hedgehog_backend_invalidate_memory_view(HedgehogBackend *uc, Error **errp);
bool hedgehog_backend_set_coherent_ram(HedgehogBackend *uc, bool enabled,
    Error **errp);
bool hedgehog_backend_notify_ram_write(HedgehogBackend *uc, hwaddr addr,
    uint64_t size, Error **errp);
bool hedgehog_backend_memory_topology(HedgehogBackend *uc,
    uint8_t digest[32], Error **errp);
bool hedgehog_backend_validate_exclusive_ram(HedgehogBackend *uc,
    uint64_t ram_addr, uint32_t size, Error **errp);
void *hedgehog_backend_ram_pointer(HedgehogBackend *uc, uint64_t address,
    uint64_t size, bool write);
void hedgehog_backend_record_exclusive_ram(HedgehogBackend *uc,
    void *host, uint32_t size);
void hedgehog_backend_native_ram_write(HedgehogBackend *uc,
    void *host, uint64_t size);

bool hedgehog_backend_map_ram(HedgehogBackend *uc, const char *name,
                             hwaddr addr, uint64_t size, Error **errp);
bool hedgehog_backend_map_ram_ptr(HedgehogBackend *uc, const char *name,
                                 hwaddr addr, uint64_t size, void *ptr,
                                 Error **errp);
typedef bool (*HedgehogMMIOCheckedReadFunc)(void *opaque, hwaddr address,
    unsigned size, uint64_t *value);
typedef bool (*HedgehogMMIOCheckedWriteFunc)(void *opaque, hwaddr address,
    uint64_t value, unsigned size);
bool hedgehog_backend_map_mmio_checked(HedgehogBackend *uc, const char *name,
    hwaddr addr, uint64_t size, HedgehogMMIOCheckedReadFunc read_fn,
    HedgehogMMIOCheckedWriteFunc write_fn, void *opaque, Error **errp);

bool hedgehog_backend_map_mmio(HedgehogBackend *uc, const char *name,
                              hwaddr addr, uint64_t size,
                              HedgehogMMIOReadFunc read_fn,
                              HedgehogMMIOWriteFunc write_fn,
                              void *opaque, Error **errp);
bool hedgehog_backend_mem_unmap(HedgehogBackend *uc, hwaddr addr,
                               uint64_t size, Error **errp);

MemTxResult hedgehog_backend_mem_read(HedgehogBackend *uc, hwaddr addr,
                                     void *buf, hwaddr len);
MemTxResult hedgehog_backend_mem_write(HedgehogBackend *uc, hwaddr addr,
                                      const void *buf, hwaddr len);

int hedgehog_backend_reg_size(HedgehogBackend *uc, int regno, Error **errp);
int hedgehog_backend_reg_read(HedgehogBackend *uc, int regno,
                             uint8_t *buf, size_t buf_size,
                             Error **errp);
int hedgehog_backend_reg_write(HedgehogBackend *uc, int regno,
                              const uint8_t *buf, size_t buf_size,
                              Error **errp);

void hedgehog_backend_set_tb_hook(HedgehogBackend *uc,
                                 HedgehogExecHookFunc hook_fn,
                                 void *opaque);
void hedgehog_backend_set_insn_hook(HedgehogBackend *uc,
                                   HedgehogExecHookFunc hook_fn,
                                   void *opaque);
/*
 * Observe a fixed set of instruction addresses without enabling global
 * single-step mode.  Markers are setup-only standalone observations: QEMU
 * stops at the exact instruction boundary, calls hook_fn on the direct-run
 * caller, then resumes the unchanged guest instruction stream.
 */
bool hedgehog_backend_set_instruction_markers(
    HedgehogBackend *uc, const vaddr *markers, size_t marker_count,
    HedgehogExecHookFunc hook_fn, void *opaque, Error **errp);

/*
 * Restrict callbacks at an existing instruction marker to an AArch64 GPR
 * bit-mask match.  Each marker retains its own filter; configuring the same
 * marker again replaces only that marker's filter. This is host-only
 * diagnostic filtering: non-matches resume the unchanged guest instruction
 * and never enter the host callback. It must be configured before execution
 * and the marker must already be installed.
 */
bool hedgehog_backend_set_instruction_marker_aarch64_gpr_filter(
    HedgehogBackend *uc, vaddr marker, unsigned gpr_index, uint64_t mask,
    uint64_t expected, Error **errp);
void hedgehog_backend_set_invalid_insn_hook(
    HedgehogBackend *uc,
    HedgehogInvalidInsnHookFunc hook_fn,
    void *opaque);
void hedgehog_backend_set_invalid_mem_hook(HedgehogBackend *uc,
                                          HedgehogInvalidMemHookFunc hook_fn,
                                          void *opaque);

/* Setup-only, host-observational invalid-memory diagnostics. */
bool hedgehog_backend_set_invalid_mem_diagnostic_capture(
    HedgehogBackend *uc, bool enabled, Error **errp);
/* Returns false until a diagnostic has been captured for the current run. */
bool hedgehog_backend_get_last_invalid_mem_diagnostic(
    HedgehogBackend *uc, HedgehogInvalidMemInfo *info);

void hedgehog_backend_reset(HedgehogBackend *uc);
/* Queue a standalone architectural reset for the direct-run boundary.  This
 * API never assigns guest PC, register, or memory state. */
bool hedgehog_backend_request_cpu_reset(HedgehogBackend *uc, Error **errp);
void hedgehog_backend_reset_stop(HedgehogBackend *uc);
bool hedgehog_backend_clear_exclusive_reservation(HedgehogBackend *uc,
                                                 Error **errp);
void hedgehog_backend_set_pc(HedgehogBackend *uc, vaddr addr);
vaddr hedgehog_backend_get_pc(HedgehogBackend *uc);

/* Finite native instruction budget with architectural IRQ delivery enabled. */
HedgehogRunResult hedgehog_backend_run_interruptible(HedgehogBackend *uc,
                                                    uint64_t max_instructions,
                                                    int *cpu_exit);

HedgehogRunResult hedgehog_backend_run(HedgehogBackend *uc,
                                     uint64_t max_instructions,
                                     int *cpu_exit);
void hedgehog_backend_stop(HedgehogBackend *uc);
bool hedgehog_backend_set_hard_interrupt(HedgehogBackend *uc,
                                         bool asserted,
                                         Error **errp);

bool hedgehog_backend_set_cpu_gpio(HedgehogBackend *uc, unsigned index,
                                   bool asserted, Error **errp);

/* Access the realized board GIC directly, independently of guest overlays. */
bool hedgehog_backend_write_gicv3_mmio(HedgehogBackend *uc, unsigned region,
                                      uint64_t offset, uint64_t value,
                                      unsigned size, Error **errp);
bool hedgehog_backend_set_gicv3_irq(HedgehogBackend *uc, unsigned intid,
                                   bool asserted, Error **errp);

/* Configure caller-supplied NSACR state before guest execution. */
bool hedgehog_backend_set_aarch32_nsacr(HedgehogBackend *uc, uint32_t value,
                                       Error **errp);
/* Read native NSACR, CPACR and FPEXC without changing guest state. */
bool hedgehog_backend_aarch32_fp_access_state(HedgehogBackend *uc,
                                             uint32_t values[3], Error **errp);

/* Select AArch32 reset security state before guest execution. */
bool hedgehog_backend_set_arm_security(HedgehogBackend *uc, bool secure,
                                      Error **errp);

/* Configure AArch32 reset vector registers before any guest execution. */
bool hedgehog_backend_set_arm_vector(HedgehogBackend *uc, bool monitor,
                                     uint32_t address, Error **errp);

bool hedgehog_backend_set_aarch64_reset_state(HedgehogBackend *uc,
                                              unsigned current_el,
                                              bool secure,
                                              Error **errp);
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
                                         Error **errp);
bool hedgehog_backend_set_aarch64_cp_reg_value(HedgehogBackend *uc,
                                               unsigned opc0,
                                               unsigned opc1,
                                               unsigned crn,
                                               unsigned crm,
                                               unsigned opc2,
                                               uint64_t reset_value,
                                               uint64_t value,
                                               Error **errp);
/*
 * Live values of Hedgehog-owned stored registers only. Configuration remains
 * immutable; entries are sorted by architectural encoding.
 */
#define HEDGEHOG_AARCH64_CP_REG_STATE_VERSION 1
typedef struct HedgehogAArch64CPRegState {
    uint32_t opc0, opc1, crn, crm, opc2;
    uint32_t reserved;
    uint64_t reset_value;
    uint64_t value;
} HedgehogAArch64CPRegState;

bool hedgehog_backend_aarch64_cp_reg_state(
    HedgehogBackend *uc, HedgehogAArch64CPRegState *registers,
    size_t capacity, size_t *count, Error **errp);
bool hedgehog_backend_validate_aarch64_cp_reg_state(
    HedgehogBackend *uc, uint32_t version,
    const HedgehogAArch64CPRegState *registers, size_t count, Error **errp);
bool hedgehog_backend_restore_aarch64_cp_reg_state(
    HedgehogBackend *uc, uint32_t version,
    const HedgehogAArch64CPRegState *registers, size_t count, Error **errp);
bool hedgehog_backend_arm_diagnostics(HedgehogBackend *uc,
                                      HedgehogArmDiagnostics *diagnostics,
                                      Error **errp);
bool hedgehog_backend_arm_diagnostics_v2(
    HedgehogBackend *uc, HedgehogArmDiagnosticsV2 *diagnostics,
    size_t diagnostics_size, Error **errp);
bool hedgehog_backend_restore_arm_generic_timers(
    HedgehogBackend *uc, const HedgehogArmGenericTimerState *state,
    Error **errp);
bool hedgehog_backend_restore_arm_execution_state(
    HedgehogBackend *uc, const HedgehogArmExecutionState *state,
    Error **errp);

/*
 * Opaque complete native AArch32 CPU checkpoint. RAM, process-global clock,
 * and host control/event queues use their separate APIs. Callers must bind
 * the enclosing checkpoint to the exact loaded native library/source cohort
 * and memory topology. Tokens are not a cross-build migration format.
 *
 * Capture with data=NULL/capacity=0 to query the required size. All operations
 * require the entire standalone CPU group stopped. Validation never changes
 * live architectural state; restore also requires the captured native clock.
 */
bool hedgehog_backend_aarch32_cpu_state(
    HedgehogBackend *uc, uint8_t *data, size_t capacity, size_t *size,
    Error **errp);
bool hedgehog_backend_validate_aarch32_cpu_state(
    HedgehogBackend *uc, const uint8_t *data, size_t size, Error **errp);
bool hedgehog_backend_restore_aarch32_cpu_state(
    HedgehogBackend *uc, const uint8_t *data, size_t size, Error **errp);
/* Current instruction only; no MMIO/page-table callback reads or CPU changes. */
typedef struct HedgehogAArch32InstructionView {
    uint32_t version;
    uint32_t size;
    uint64_t pc;
    uint64_t physical_address[4];
    uint32_t length;
    uint32_t thumb;
    uint8_t bytes[4];
    uint32_t reserved;
} HedgehogAArch32InstructionView;
bool hedgehog_backend_aarch32_instruction_view(
    HedgehogBackend *uc, HedgehogAArch32InstructionView *view, Error **errp);
typedef struct HedgehogAArch32RAMWordView {
    uint32_t version;
    uint32_t size;
    uint64_t address;
    uint64_t physical_address[4];
    uint8_t bytes[4];
    uint32_t reserved;
} HedgehogAArch32RAMWordView;
/* One aligned virtual word with native data-read permissions, RAM only. */
bool hedgehog_backend_aarch32_ram_word_view(
    HedgehogBackend *uc, uint64_t address, HedgehogAArch32RAMWordView *view,
    Error **errp);
/* Reset only the selected stopped CPU; RAM and shared clock are untouched. */
bool hedgehog_backend_reset_cpu(HedgehogBackend *uc, Error **errp);

CPUState *hedgehog_backend_cpu(HedgehogBackend *uc);
AddressSpace *hedgehog_backend_address_space(HedgehogBackend *uc);

#endif
