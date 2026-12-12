// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
// NOTE: tune the constants below to suit your system
#include "vmlinux.h"
#include "bpf_helpers.h"
unsigned long tgidpid = 0;
unsigned long cgid = 0;
unsigned long allret = 0;
unsigned long max_exec_slice = 0;
/*
 * Optional rotating scan-start cursor for the destination search (spreads
 * consecutive searches from the same source across different targets).
 * Currently unused: the search starts from the source CPU's own index.
 */
unsigned long ivh_rr_cursor = 0;
#define fits_capacity(cap, max)   ((cap) * 1280 < (max) * 1024)
#define SCHED_FIXEDPOINT_SHIFT    10
#define SCHED_FIXEDPOINT_SCALE    (1L << SCHED_FIXEDPOINT_SHIFT)

/* Increase resolution of cpu_capacity calculations */
#define SCHED_CAPACITY_SHIFT      SCHED_FIXEDPOINT_SHIFT
#define SCHED_CAPACITY_SCALE      (1L << SCHED_CAPACITY_SHIFT)

#define debug(args...)

extern const struct rq runqueues __ksym; /* struct type global var. */
char LICENSE[] SEC("license") = "Dual BSD/GPL";

/*
 * Dynamic JIT-process banlist, populated by detect_jit kprobe and by
 * the comm banlist in test().  Key: TGID (process group ID).
 *
 * Keying by TGID instead of TID is critical: JIT runtimes have many
 * threads sharing the same mm (e.g. a Bun process has HeapHelper and
 * JITWorker threads plus its main thread and an "HTTP Client" thread).
 * ANY thread in the process spreads mm->cpu_bitmap to new CPUs — so we
 * must block ALL threads in a JIT process, not just the named JIT ones.
 */
#define PROT_EXEC  0x4
#define JIT_MAP_MAX 4096
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, JIT_MAP_MAX);
    __type(key, u32);   /* TGID */
    __type(value, u8);
} jit_tgids SEC(".maps");

/*
 * Per-CPU record of the last accepted migration.  Userspace polls this
 * every few seconds and writes to /var/log/ivh_migrations.log with fsync.
 * Using a map instead of bpf_trace_printk avoids routing output through
 * trace_pipe — a reader process for trace_pipe would itself become an IVH
 * migration candidate on throttled CPUs, creating a feedback loop that
 * floods the spinlock path and triggers TLB IPI soft lockups.
 */
struct ivh_migration_event {
    char  comm[16];
    int   src_cpu;
    int   dst_cpu;
    unsigned long mm_bits;
    u64   timestamp;
    u64   count;       /* total migrations accepted on this CPU */
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, u32);
    __type(value, struct ivh_migration_event);
} last_migration SEC(".maps");


//Function used to determine if CPU is idle
//If the only processes running on a CPU are sched-IDLE, core is considered idle
static int idle_cpu(struct rq *rq)
{
    if (rq->nr_running && rq->curr->policy == 5)
        return 1;
    if (rq->curr != rq->idle)
        return 0;
    if (rq->nr_running)
        return 0;
    if (rq->ttwu_pending)
        return 0;
    return 1;
}

//Function to check if a cpu is preempted
//Returns 1 if the vCPU heartbeat is stale (the hypervisor is not running it),
//0 if the heartbeat is fresh (CPU is running normally).
static int is_cpu_preempted(struct rq *rq, u64 now_time)
{
    u64 ref = rq->last_idle_tp > rq->clock_preempt
              ? rq->last_idle_tp : rq->clock_preempt;

    if (ref > now_time)
        return 0;

    /*
     * 6ms = 1.5x the HZ=250 tick period. A threshold below the tick period
     * false-fires on busy-but-healthy CPUs (whose heartbeat is refreshed only
     * at the tick) by sampling phase alone. A tight threshold is not needed
     * as steal protection: the capacity gate runs first and has already
     * excluded stolen candidates.
     */
    return now_time - ref > 6000000ULL;
}

/*
 * Per-CPU counters: why did process_cpu() reject a candidate, or how did it
 * accept one?  Read with: bpftool map dump name reject_reasons
 */
#define REJ_CPUMASK       0  /* not in task's own cpus_ptr */
#define REJ_CLAIMED       1  /* already claimed by another IVH thread this tick */
#define REJ_LOCKHOLDER    2  /* target's curr is inside a critical section */
#define REJ_SPINNER       3  /* target's curr is already an MCS waiter */
#define REJ_CAPACITY_LOW  4  /* fails the capacity gate */
#define REJ_NOT_BETTER    5  /* target capacity <= source capacity */
#define REJ_PREEMPTED     6  /* target heartbeat stale (hypervisor stole it) */
/* 7, 8: unused */
#define ACC_TIER1_ACTIVE  9  /* accepted: active (non-idle) worker */
#define ACC_TIER2_IDLE    10 /* accepted (fallback record): idle vCPU */
#define REJ_USER_LOCKHOLDER 11 /* target's curr holds a USERSPACE lock (rseq cr_counter) */
#define REJ_DEST_MARGIN   12 /* rejected by the ivh_cfg[1] relative destination margin */
#define REJ_DEST_FRESH    13 /* target has < ivh_cfg[2] us of active window remaining */
#define DBG_EWMA_ZERO     14 /* diagnostic: BPF read ewma_act_ns == 0 */
#define DBG_EWMA_LIVE     15 /* diagnostic: BPF read ewma_act_ns  > 0 */
#define REJ_MAX           16

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, REJ_MAX);
    __type(key, u32);
    __type(value, u64);
} reject_reasons SEC(".maps");

/*
 * Diagnostic: per-candidate capacity sums and counts, keyed by *candidate*
 * cpu index (0-15), summed across all CPUs that evaluate it -- best-effort,
 * not atomic-safe against every race, good enough for an average. Dump with:
 *   bpftool map dump name cap_sum ; bpftool map dump name cap_cnt
 */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 16);
    __type(key, u32);
    __type(value, u64);
} cap_sum SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 16);
    __type(key, u32);
    __type(value, u64);
} cap_cnt SEC(".maps");

static __always_inline void bump_reason(u32 reason)
{
    u64 *val = bpf_map_lookup_elem(&reject_reasons, &reason);
    if (val)
        (*val)++;
}

/*
 * Runtime capacity-source switch.
 *
 * ivh_cfg[0] is the capacity source, using the SAME numbering as the kernel's
 * /proc/sys/kernel/ivh_cap_source:
 *     0 = vcap             -> rq->cpu_capacity        (default)
 *     3 = ivh_uc_capacity  -> rq->ivh_uc_capacity     (the in-kernel signal)
 * Values 1 and 2 are kernel-side-only concepts and map to vcap here,
 * deliberately: this program has no consumer for them.
 *
 * Keys 1-3 configure the destination gates below, so changing them costs a
 * map update and not a reload.
 *
 * Flip:     bpftool map update name ivh_cfg key 0 0 0 0 value 3 0 0 0
 * Rollback: bpftool map update name ivh_cfg key 0 0 0 0 value 0 0 0 0
 */
#define IVH_CFG_CAP_SOURCE   0
/*
 * ivh_cfg[1]: destination-quality margin, as a PERCENT of source capacity.
 * 0 (default) = inactive. N = a destination must read at least
 * src*(100+N)/100.
 *
 * RELATIVE on purpose: a fixed constant on the capacity scale cannot be right
 * in every contention regime, because the absolute capacity of the same vCPUs
 * drifts with guest and host load. A percentage of the source survives that
 * drift.
 *   set:  bpftool map update name ivh_cfg key 1 0 0 0 value 15 0 0 0
 *   off:  bpftool map update name ivh_cfg key 1 0 0 0 value 0 0 0 0
 */
#define IVH_CFG_DEST_MARGIN_PCT  1
/*
 * ivh_cfg[2]: destination FRESHNESS floor, in MICROSECONDS.
 *
 * A destination passes only if its expected active run (ewma_act_ns) is at
 * least this long; see the GATE_DEST_FRESH block in process_cpu().
 *
 * GATE_PREEMPTED only asks "is the target off-CPU right now"; it does NOT ask
 * how much runway is left. This gate adds that test.
 *
 * Runtime-tunable on purpose: a rebuild requires a daemon restart, and a
 * restart resets ivh_cfg[0], so a compile-time constant is both slow to change
 * and error-prone.
 *
 *   set 1ms: bpftool map update name ivh_cfg key 2 0 0 0 value 232 3 0 0
 *   off:     bpftool map update name ivh_cfg key 2 0 0 0 value 0 0 0 0
 *
 * 0 = inactive, so the gate is off until the key is set.
 */
#define IVH_CFG_DEST_FRESH_US    2
#define IVH_CFG_TSC_KHZ          3   /* set from userspace from /proc/ivh_cpu_stats */
#define GATE_DEST_FRESH          1
#define IVH_CAP_SRC_VCAP     0
#define IVH_CAP_SRC_UC       3

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 4);          /* key 0 = cap_source, 1-3 reserved */
    __type(key, u32);
    __type(value, u32);
} ivh_cfg SEC(".maps");

/*
 * The ONLY way this program is allowed to read a CPU's capacity.
 *
 * `src` must be resolved ONCE per scan and stashed in the per-scan context --
 * never re-read per candidate.  A mid-scan map write would otherwise produce a
 * half-vcap, half-uc candidate set, i.e. an unreproducible decision.  See
 * task_ctx.cap_source and its initialiser in test3().
 */
static __always_inline unsigned long ivh_cap_of(struct rq *rq, u32 src)
{
    return src == IVH_CAP_SRC_UC ? rq->ivh_uc_capacity : rq->cpu_capacity;
}

/* Read ivh_cfg[1] once, at the top of a scan (same reason as cap_source:
 * a mid-scan change would produce a half-strict candidate set). */
static __always_inline u32 ivh_dest_margin_pct_now(void)
{
    u32 key = IVH_CFG_DEST_MARGIN_PCT;
    u32 *v = bpf_map_lookup_elem(&ivh_cfg, &key);

    return v ? *v : 0;
}

/* Read ivh_cfg[3] (tsc_khz) once per scan. 0 => dest-fresh gate stays inert. */
static __always_inline u32 ivh_tsc_khz_now(void)
{
    u32 key = IVH_CFG_TSC_KHZ;
    u32 *v = bpf_map_lookup_elem(&ivh_cfg, &key);

    return v ? *v : 0;
}

/* Read ivh_cfg[2] once, at the top of a scan (same reason as cap_source). */
static __always_inline u32 ivh_dest_fresh_us_now(void)
{
    u32 key = IVH_CFG_DEST_FRESH_US;
    u32 *v = bpf_map_lookup_elem(&ivh_cfg, &key);

    return v ? *v : 0;
}

/* Read ivh_cfg[0] once, at the top of a scan. */
static __always_inline u32 ivh_cap_source_now(void)
{
    u32 key = IVH_CFG_CAP_SOURCE;
    u32 *v = bpf_map_lookup_elem(&ivh_cfg, &key);

    return v ? *v : IVH_CAP_SRC_VCAP;
}

/*
 * Compile-time gate toggles for process_cpu(). Set to 0 to disable a gate.
 * (CPUMASK and CLAIMED are not toggleable: CPUMASK is a hard correctness
 * requirement, CLAIMED prevents two IVH threads racing onto the same
 * target — neither is a tunable policy decision.)
 */
#define GATE_LOCKHOLDER    1
#define GATE_SPINNER    0
#define GATE_CAPACITY_LOW    1
#define GATE_NOT_BETTER    1
#define GATE_PREEMPTED    1

/*
 * Absolute destination capacity floor: defined but NOT READ by any gate.
 *
 * A single absolute constant on the capacity scale is not meaningful for
 * rq->ivh_uc_capacity, whose absolute level for the same vCPUs shifts with
 * guest load (saturated, idle and busy guests read very different values under
 * the same host contention). The gates below use relative tests instead.
 */
#define IVH_CAP_FLOOR    850   /* unused, see above */

/*
 * Capacity gate shape.
 *
 * The capacity signal carries reliable ORDINAL information but has no stable
 * scale ORIGIN, so both capacity gates read the ordering rather than the
 * absolute value:
 *
 *   GATE_CAPACITY_LOW  -> population-normalised top-band test against scan_max
 *   GATE_NOT_BETTER    -> relative test with a fixed absolute margin
 *
 * Both margins sit above the per-sample dispersion, so no single-sample
 * perturbation can flip a verdict. Under full host contention the per-CPU
 * capacity spread is mostly noise, so the top band is wide (IVH_CAP_TOPBAND)
 * and the absolute rail low (IVH_CAP_HARDFLOOR): a tight band would keep
 * rejecting on noise in that regime.
 */
#define IVH_CAP_TOPBAND    250   /* K: dest must be within K of the best CPU in this scan */
#define IVH_CAP_MARGIN      20   /* D: dest must beat source by at least D            */
/* D must sit above the per-vCPU capacity sampling noise; otherwise, under
 * uniform contention, destinations that are better only by noise are
 * accepted. */

/*
 * Optional SCALE-FREE margin (IVH_CAP_MARGIN_REL).
 *
 * The absolute D above is only correct for a signal whose dynamic range is
 * stable. Some capacity sources are not: their contended/clean spread wanders
 * with recent load history, so no single D is right in every regime. The
 * relative form normalises to the population actually observed in this scan
 * instead of to a constant.
 *
 * Form: the destination must close at least half the gap between the source
 * and the best CPU seen this scan.  Written as `2*dcap >= src + scan_max` so
 * there is no subtraction to underflow when scan_max < src (which happens
 * whenever the source is itself the healthiest CPU in the scan).
 *
 * IVH_CAP_MARGIN_MIN remains as a pure noise rail: under uniform contention
 * scan_max collapses onto src, the midpoint collapses onto src too, and a
 * single LSB of jitter would otherwise flip the verdict and cause a
 * migration storm.
 *
 * IVH_CAP_MARGIN_REL == 0 uses the plain absolute D.
 */
#define IVH_CAP_MARGIN_REL   0
#define IVH_CAP_MARGIN_MIN  20   /* noise rail under the relative form */
#define IVH_CAP_MARGIN_NUM   1   /* dest must close NUM/DEN of the src..scan_max gap */
#define IVH_CAP_MARGIN_DEN   3

/*
 * Absolute rail -- deliberately far from the operating point, and it
 * is a RAIL, NOT A CALIBRATION.  It exists so a scan in which every CPU is
 * deeply stolen cannot promote one of them to "best tier" and migrate onto it
 * (a saturated guest's low-capacity cluster).  It is not meant to be the
 * binding constraint in normal operation.
 *
 * If reject_reasons[REJ_CAPACITY_LOW] approaches 100%, this rail has become
 * the binding gate, which indicates a miscalibrated capacity signal rather
 * than a rail set too high.
 */
#define IVH_CAP_HARDFLOOR  500

struct task_ctx {
    struct task_struct *curr;          /* task that is to be moved */
    int *target_cpu_ptr;               /* result - where should the task be moved? */
    u64 now;
    int start;                         /* scan start offset (rotated, NOT necessarily the source CPU) */
    int source_cpu;                    /* actual source CPU -- never migrate here */
    int source_capacity;               /* capacity of the source vCPU, on cap_source's scale */
    int total_cpus;                    /* total number of CPUs in system */
    int average_capacity;              /* system average capacity */
    int *found_active_worker_ptr;      /* 1 once a Tier 1 (active worker) target is found */
    u32 cap_source;                    /* ivh_cfg[0], resolved ONCE per scan (see ivh_cap_of) */
    u32 scan_max;                      /* max capacity over all CPUs, resolved ONCE per scan */
    u32 dest_margin_pct;               /* ivh_cfg[1], resolved ONCE per scan; 0 = inactive */
    u32 dest_fresh_us;                 /* ivh_cfg[2], resolved ONCE per scan; 0 = inactive */
    u32 tsc_khz;                       /* ivh_cfg[3], for the TSC<->ns conversion */
};

/*
 * scan_max resolution pass.
 *
 * MUST be computed once, before the candidate bpf_loop(), and stashed in
 * task_ctx -- the same discipline as cap_source, for the same reason plus
 * one more:
 *
 *   - reproducibility: scan_max is a live, unsynchronised read of 16 rqs.  Two
 *     evaluations microseconds apart would otherwise compute different
 *     scan_max values and reach different verdicts for the SAME candidate.
 *   - self-consistency: recomputing per candidate would let the top-band test
 *     compare candidate i against a population snapshot that candidate j never
 *     saw, i.e. a candidate set that is half-old and half-new.
 *
 * The max is taken over ALL CPUs including the source.
 */
struct scan_max_ctx {
    u32 max;
    u32 cap_source;
};

static int scan_max_cpu(u32 iter, void *data)
{
    struct scan_max_ctx *c = data;
    struct rq *rq_i = bpf_per_cpu_ptr(&runqueues, iter);
    unsigned long cap;

    if (!rq_i)
        return 0;

    cap = ivh_cap_of(rq_i, c->cap_source);
    if (cap > c->max)
        c->max = (u32)cap;

    return 0;
}

static int process_cpu(u32 iter, void *data)
{
    struct task_ctx *ctx = data;

    struct task_struct *curr = ctx->curr;

    //Current CPU
    int cpu = (iter + ctx->start) % ctx->total_cpus;

    /* Never migrate a task to the CPU it's already on. */
    if (cpu == ctx->source_cpu)
        return 0;

    //cpumask of curr cpu
    const cpumask_t *cpumask = curr->cpus_ptr;
    unsigned long cpumask_bits = *(cpumask->bits);

    //is valid cpu for task?
    if (!(cpumask_bits & (1UL << cpu))) {
        bump_reason(REJ_CPUMASK);
        return 0;
    }

    int *target_cpu_ptr = ctx->target_cpu_ptr;

    //RQ for current cpu
    struct rq *select_rq = bpf_per_cpu_ptr(&runqueues, cpu);

    //if RQ invalid, return
    if (!select_rq)
        return 0;

    /* Diagnostic capacity sampling (see cap_sum/cap_cnt above). */
    {
        u32 key = (u32)cpu;
        u64 *sum = bpf_map_lookup_elem(&cap_sum, &key);
        u64 *cnt = bpf_map_lookup_elem(&cap_cnt, &key);
        if (sum && cnt) {
            __sync_fetch_and_add(sum, ivh_cap_of(select_rq, ctx->cap_source));
            __sync_fetch_and_add(cnt, 1);
        }
    }

    //has this cpu been selected by other IVH threads?
    if (select_rq->prmpt_flags.counter & (1 << 2)) {
        bump_reason(REJ_CLAIMED);
        return 0;
    }

#if GATE_LOCKHOLDER
    /* Skip lockholders: vCPU is inside a CS; adding more work hurts. */
    if (select_rq->curr->lock_depth > 0) {
        bump_reason(REJ_LOCKHOLDER);
        return 0;
    }

    /*
     * USERSPACE lockholder gate.
     *
     * task->lock_depth is only maintained by the KERNEL spinlock wrappers
     * (kernel/locking/spinlock.c).  A userspace CS holder marks its critical
     * section in rseq->cr_counter (bits [31:2] = nesting depth, set by
     * inc_extend() in userspace) — its lock_depth stays 0 the whole time.  So
     * the gate above NEVER protects the userspace holder: migrants land on the
     * holder's CPU, the enqueue path's wakeup preemption sets a HARD
     * need-resched (which the rseq extension cannot defer), and the holder
     * loses the CPU mid-CS for a full slice.
     *
     * cr_counter lives in USER memory.  bpf_probe_read_user() reads the
     * CALLING task's address space, so the check is only valid when the
     * target's curr shares the caller's mm (same process — the case that
     * matters: one thread evaluating a CPU running a sibling thread).  For
     * foreign-mm targets, skip the check.  copy_from_user_nofault semantics:
     * safe in atomic context, returns -EFAULT instead of faulting.
     */
    {
        struct task_struct *tcurr = select_rq->curr;

        if (tcurr->mm && ctx->curr->mm && tcurr->mm == ctx->curr->mm) {
            struct rseq *urseq = tcurr->rseq;

            if (urseq) {
                u32 cr = 0;

                if (!bpf_probe_read_user(&cr, sizeof(cr), &urseq->cr_counter)
                    && (cr & ~3u)) {
                    bump_reason(REJ_USER_LOCKHOLDER);
                    return 0;
                }
            }
        }
    }
#endif

#if GATE_SPINNER
    /*
     * Skip spinners: already queued in an MCS waiter list.
     * - lock free:  spinner already judged this vCPU safe for itself —
     *               migrating here risks thrashing.
     * - lock held:  migrated task joins queue behind existing waiter,
     *               the waiter preemption problem.
     */
    if (select_rq->curr->wait_depth > 0) {
        bump_reason(REJ_SPINNER);
        return 0;
    }
#endif

#if GATE_CAPACITY_LOW
    /* Population-normalised top-band test, plus an absolute rail.
     * Asking "is this destination in the healthiest tier currently
     * observable" is scale-free by construction, so drift in the signal's
     * absolute level moves the threshold WITH the population. */
    {
        unsigned long dcap = ivh_cap_of(select_rq, ctx->cap_source);

        /* Rail first: never migrate onto a catastrophically stolen vCPU, even
         * if it happens to be the best one in this scan. */
        if (dcap <= IVH_CAP_HARDFLOOR) {
            bump_reason(REJ_CAPACITY_LOW);
            return 0;
        }

        /* Top band: within IVH_CAP_TOPBAND of the best CPU seen this scan.
         * Written as an addition on the left rather than a subtraction on the
         * right so it cannot underflow when scan_max < IVH_CAP_TOPBAND. */
        if (dcap + IVH_CAP_TOPBAND < ctx->scan_max) {
            bump_reason(REJ_CAPACITY_LOW);
            return 0;
        }
    }
#endif

#if GATE_NOT_BETTER
    /* Target must beat the source by a fixed absolute MARGIN, not merely be
     * strictly greater.
     *
     * A bare `>` is flipped by a single LSB of noise, which produces migration
     * storms.  A margin wider than the signal's per-sample dispersion is not.
     *
     * It also handles the uniform-contention case: if every CPU is equally
     * stolen, nothing clears src + D, the destination set empties, and IVH
     * correctly does nothing -- by construction. */
#if IVH_CAP_MARGIN_REL
    {
        unsigned long dcap = ivh_cap_of(select_rq, ctx->cap_source);
        unsigned long src  = (unsigned long)ctx->source_capacity;

        /* Relative rail (ivh_cfg[1], percent of src). 0 => inactive.
         * Checked FIRST because it is the strictest when enabled. */
        if (ctx->dest_margin_pct &&
            dcap * 100 < src * (100 + (unsigned long)ctx->dest_margin_pct)) {
            bump_reason(REJ_NOT_BETTER);
            return 0;
        }
        /* Noise rail -- cheap, and it is the binding one under uniform
         * contention where the midpoint test degenerates. */
        if (dcap < src + IVH_CAP_MARGIN_MIN) {
            bump_reason(REJ_NOT_BETTER);
            return 0;
        }
        /* Close at least IVH_CAP_MARGIN_NUM/IVH_CAP_MARGIN_DEN of the
         * src..scan_max gap.  Multiplied out so there is no subtraction to
         * underflow when scan_max < src. */
        if (dcap * IVH_CAP_MARGIN_DEN <
            src * (IVH_CAP_MARGIN_DEN - IVH_CAP_MARGIN_NUM)
            + (unsigned long)ctx->scan_max * IVH_CAP_MARGIN_NUM) {
            bump_reason(REJ_NOT_BETTER);
            return 0;
        }
    }
#else
    /* Relative destination rail (ivh_cfg[1], percent of source capacity).
     * 0 => inactive.  Lives HERE, in the compiled-in branch: the
     * IVH_CAP_MARGIN_REL arm above is compiled out (REL == 0).  It has its
     * own counter (REJ_DEST_MARGIN) so its firing is directly observable. */
    if (ctx->dest_margin_pct) {
        unsigned long dcap = ivh_cap_of(select_rq, ctx->cap_source);
        unsigned long src  = (unsigned long)ctx->source_capacity;

        if (dcap * 100 < src * (100 + (unsigned long)ctx->dest_margin_pct)) {
            bump_reason(REJ_DEST_MARGIN);
            return 0;
        }
    }
    if (ivh_cap_of(select_rq, ctx->cap_source)
        < (unsigned long)ctx->source_capacity + IVH_CAP_MARGIN) {
        bump_reason(REJ_NOT_BETTER);
        return 0;
    }
#endif
#endif

#if GATE_PREEMPTED
    /* Skip if the vCPU heartbeat is stale — hypervisor has already preempted it. */
    if (is_cpu_preempted(select_rq, ctx->now)) {
        bump_reason(REJ_PREEMPTED);
        return 0;
    }
#endif

#if GATE_DEST_FRESH
    /*
     * Destination runway floor. Reject a target that has less than
     * ivh_cfg[2] microseconds of its expected active window left, so the task
     * does not land on a vCPU that is about to be preempted.
     *
     * ewma_act_ns is the EWMA of how long the target runs before the
     * hypervisor preempts it.
     * Guarded on ewma_act_ns > 0 so a cold estimator leaves the gate INERT
     * rather than rejecting every candidate.
     */
    if (ctx->dest_fresh_us) {
        /*
         * Remaining runway is NOT estimated as ewma_act_ns - elapsed_in_burst.
         * Sampling a vCPU at an arbitrary lock acquisition is LENGTH-BIASED,
         * so `elapsed` exceeds the mean most of the time by the inspection
         * paradox, and that subtraction is negative by construction.
         *
         * Treat the EWMA as the expected REMAINING run (memoryless
         * approximation) and ask a question about the vCPU rather than about
         * the instant we happened to sample it:
         *
         *     reject if this vCPU's typical uninterrupted run < need
         *
         * Healthy vCPUs have long typical runs and contended vCPUs short ones,
         * so a floor of a few ms separates them.
         *
         * budget == 0 means the estimator is cold; leave the gate INERT
         * there rather than rejecting.
         */
        u64 budget_ns = select_rq->ewma_act_ns;
        u64 need_ns = (u64)ctx->dest_fresh_us * 1000ULL;

        /* Diagnostic: count whether the BPF read of ewma_act_ns is live
         * (non-zero), so an inert gate is distinguishable from a zero read. */
        if (budget_ns == 0)
            bump_reason(DBG_EWMA_ZERO);
        else
            bump_reason(DBG_EWMA_LIVE);

        if (budget_ns > 0 && budget_ns < need_ns) {
            bump_reason(REJ_DEST_FRESH);
            return 0;
        }
    }
#endif

    if (idle_cpu(select_rq)) {
        /*
         * Tier 1 (preferred): idle vCPU. Migrating a spinner onto a busy
         * clean CPU just stacks it behind whoever's already running there
         * — including, sometimes, the very holder we're trying to protect.
         * An idle target costs a hypervisor wake-up, but the thread runs
         * immediately instead of queuing. Stop search.
         */
        bump_reason(ACC_TIER2_IDLE);
        *target_cpu_ptr = (int)(cpu);
        *(ctx->found_active_worker_ptr) = 1;
        return 1;
    }

    /* Tier 2 (fallback): active/busy vCPU. No wake-up cost, but the thread
     * queues behind existing work. Keep searching for a Tier 1 idle target
     * first; only settle for this if none exists. */
    if (!*(ctx->found_active_worker_ptr)) {
        bump_reason(ACC_TIER1_ACTIVE);
        *target_cpu_ptr = (int)(cpu);
    }

    return 0;
}

/*
 * JIT-worker comm banlist — do not migrate these thread classes.
 *
 * These runtimes interleave spinlock-protected kernel work with heavy
 * mmap/mprotect/madvise calls (JIT code emission, GC, shader compilation).
 * IVH migration spreads their mm->cpu_bitmap; future TLB shootdowns then
 * target CPUs that may be in IRQ-disabled spinlock slowpaths, which can
 * produce TLB-IPI soft lockups.
 *
 * Checked via task->comm (char[16], always present, no CO-RE needed):
 *   "Bun Pool"   Bun thread pool workers (pool 0–N)
 *   "JITWorker"  JavaScriptCore JIT compiler threads
 *   "HeapHelper" JSC GC / heap helper threads
 *   "JS Helper"  gjs / gnome-shell SpiderMonkey helpers
 *   "gjs"        GNOME JavaScript runtime (SpiderMonkey)
 *   "llvmpipe-"  Mesa llvmpipe shader JIT (LLVM)
 *
 * comm comparisons use the minimum prefix that is unique across all thread
 * names on the system (checked against a ps -eLo comm survey).
 */
static __always_inline int is_jit_worker(struct task_struct *t)
{
    char c0 = t->comm[0];
    char c1 = t->comm[1];
    char c2 = t->comm[2];
    char c3 = t->comm[3];

    /* "Bun " — Bun Pool 0..N */
    if (c0 == 'B' && c1 == 'u' && c2 == 'n' && c3 == ' ')
        return 1;
    /* "JITW" — JITWorker */
    if (c0 == 'J' && c1 == 'I' && c2 == 'T' && c3 == 'W')
        return 1;
    /* "Heap" — HeapHelper */
    if (c0 == 'H' && c1 == 'e' && c2 == 'a' && c3 == 'p')
        return 1;
    /* "JS H" — JS Helper */
    if (c0 == 'J' && c1 == 'S' && c2 == ' ' && c3 == 'H')
        return 1;
    /* "gjs\0" — GNOME JS runtime */
    if (c0 == 'g' && c1 == 'j' && c2 == 's' && c3 == '\0')
        return 1;
    /* "llvm" — llvmpipe shader JIT */
    if (c0 == 'l' && c1 == 'l' && c2 == 'v' && c3 == 'm')
        return 1;
    /* "snap" — snapd / snap-update-ns; heavy mount-namespace operations
     * (clone(CLONE_NEWNS), mount, umount) while being migrated at high
     * rate can cause hypervisor hard-resets. */
    if (c0 == 's' && c1 == 'n' && c2 == 'a' && c3 == 'p')
        return 1;

    return 0;
}

/*
 * Debug switches (both 0 in normal operation).
 *
 * EXPERIMENT_NO_MOVE: set to 1 to make test3() return -1 (running_migration
 * fires and BPF decides yes, but no task ever actually moves).
 *
 * EXPERIMENT_FIXED_CPU: set to 1 to make test3() return a trivial fixed
 * target ((rq->cpu + 1) % total_cpus) instead of running the full CPU
 * search algorithm. Separates faults in the selection logic from faults in
 * migrate_task_to_async_fair itself.
 */
#define EXPERIMENT_NO_MOVE    0
#define EXPERIMENT_FIXED_CPU  0

SEC("sched/cfs_sched_tick_end")
int BPF_PROG(test, struct rq *rq, u64 now_time, unsigned int num_of_idle,
             int curr_lock_depth, int curr_kernel_lockholder,
             int curr_user_lockholder, int curr_lockholder, int curr_waiter)
{
    if (!curr_lockholder)
        return 0;

    struct task_struct *curr_task = rq->curr;
    u32 tgid = curr_task->tgid;

    /*
     * Comm banlist: fast check for known JIT thread names.  On first hit,
     * seed jit_tgids with the process TGID so all sibling threads (main
     * thread, HTTP Client, fs.watch, etc.) sharing the same mm are also
     * blocked.  BPF_NOEXIST avoids redundant writes on every subsequent
     * tick — after the first insertion this becomes a no-op.
     */
    if (is_jit_worker(curr_task)) {
        if (!bpf_map_lookup_elem(&jit_tgids, &tgid)) {
            u8 one = 1;
            bpf_map_update_elem(&jit_tgids, &tgid, &one, BPF_NOEXIST);
        }
        return 0;
    }

    /* Dynamic map: block any sibling thread in a known JIT process. */
    if (bpf_map_lookup_elem(&jit_tgids, &tgid))
        return 0;

    return 1;
}

//Hook to decide on which core to land on
SEC("sched/cfs_select_run_cpu_spin")
int BPF_PROG(test3, struct rq *rq, struct task_struct *curr, u64 now_time, int average_capacity, int total_cpus)
{
#if EXPERIMENT_NO_MOVE
    return -1; /* decision made but no task moves */
#endif
#if EXPERIMENT_FIXED_CPU
    /* Bypass the test3 search logic entirely — migrate to the next CPU.
     * Separates CPU-selection bugs from migrate_task_to_async_fair bugs. */
    int next = (rq->cpu + 1) % total_cpus;
    return next;
#endif
    /*
     * JIT banlist: block migration of JIT worker threads and all siblings
     * sharing the same mm.  Mirrors the identical check in test() (tick path).
     *
     * Without this, the pre-lock path bypasses the tick-time banlist: a JIT
     * helper thread migrated across all CPUs expands mm->cpu_bitmap, later
     * JIT TLB flushes send IPIs to all of them, and CPUs in IRQ-disabled
     * spinlock sections cannot respond → soft lockup.
     */
    u32 tgid = curr->tgid;
    if (is_jit_worker(curr)) {
        if (!bpf_map_lookup_elem(&jit_tgids, &tgid)) {
            u8 one = 1;
            bpf_map_update_elem(&jit_tgids, &tgid, &one, BPF_NOEXIST);
        }
        return -1;
    }
    if (bpf_map_lookup_elem(&jit_tgids, &tgid))
        return -1;

    int start = 0;
    u32 nr_loops = total_cpus - 1;
    int target_cpu = -1;

    int found_active_worker = 0;

    /* Resolve the capacity source ONCE, here, before the bpf_loop().
     * Both the source's own capacity and every candidate's capacity are then
     * read on the same scale for the whole scan. */
    u32 cap_src = ivh_cap_source_now();

    /* Resolve the population maximum
     * ONCE, here, before the candidate bpf_loop() -- see scan_max_cpu(). */
    struct scan_max_ctx smc = { .max = 0, .cap_source = cap_src };

    bpf_loop(total_cpus, &scan_max_cpu, &smc, 0);

    struct task_ctx task_context = {
        .curr = curr,
        .target_cpu_ptr = &target_cpu,
        .now = now_time,
        .start = rq->cpu,
        .source_cpu = rq->cpu,
        .source_capacity = ivh_cap_of(rq, cap_src),
        .total_cpus = total_cpus,
        .average_capacity = average_capacity,
        .found_active_worker_ptr = &found_active_worker,
        .cap_source = cap_src,
        .scan_max = smc.max,
        .dest_margin_pct = ivh_dest_margin_pct_now(),
        .dest_fresh_us = ivh_dest_fresh_us_now(),
        .tsc_khz = ivh_tsc_khz_now()
    };

    unsigned long mm_bits = curr->mm ? curr->mm->cpu_bitmap[0] : 0UL;

    /* Early out: both capacity gates are monotone in dcap, and
     * dcap <= scan_max for every candidate by construction, so if scan_max
     * itself cannot clear GATE_CAPACITY_LOW's hard rail or GATE_NOT_BETTER's
     * margin, NO candidate can -- the whole per-candidate loop is provably
     * dead work. */
    /* The early-out must DOMINATE the per-candidate gate: it may only reject
     * scans in which no candidate could possibly pass.  Under the relative
     * margin the per-candidate test at dcap == scan_max reduces to
     * scan_max >= src (implied), so the binding term is the noise rail. */
#if IVH_CAP_MARGIN_REL
    if (smc.max <= IVH_CAP_HARDFLOOR ||
        smc.max < (u32)ivh_cap_of(rq, cap_src) + IVH_CAP_MARGIN_MIN)
        return -1;
#else
    if (smc.max <= IVH_CAP_HARDFLOOR ||
        smc.max < (u32)ivh_cap_of(rq, cap_src) + IVH_CAP_MARGIN)
        return -1;
#endif

    bpf_loop(nr_loops, &process_cpu, &task_context, 0);

    if (target_cpu >= 0) {
        /* Record to map — userspace polls and fsync's; no trace_pipe. */
        u32 key = 0;
        struct ivh_migration_event *ev =
            bpf_map_lookup_elem(&last_migration, &key);
        if (ev) {
            __builtin_memcpy(ev->comm, curr->comm, 16);
            ev->src_cpu   = rq->cpu;
            ev->dst_cpu   = target_cpu;
            ev->mm_bits   = mm_bits;
            ev->timestamp = now_time;
            ev->count    += 1;
        }
    }

    return target_cpu;
}

SEC("sched/cfs_should_spinlock")
int test4(int test)
{
    return 1;
}

SEC("sched/cfs_should_bias")
int test6(int test)
{
    return 1;
}

/*
 * Kprobe on do_mprotect_pkey — the internal mprotect implementation.
 * Signature: do_mprotect_pkey(unsigned long start, size_t len,
 *                              unsigned long prot, int pkey)
 * On x86-64: rdi=start, rsi=len, rdx=prot, rcx=pkey.
 *
 * Any thread requesting PROT_EXEC is a JIT compiler.  Record its TGID
 * in jit_tgids so all threads sharing the same mm are blocked from IVH
 * migration.  This catches every runtime without hardcoded thread names.
 */
SEC("kprobe/do_mprotect_pkey")
int detect_jit(struct pt_regs *ctx)
{
    unsigned long prot = ctx->dx; /* rdx = 3rd arg on x86-64 */
    if (!(prot & PROT_EXEC))
        return 0;

    u32 tgid = (u32)(bpf_get_current_pid_tgid() >> 32);
    u8 one = 1;
    bpf_map_update_elem(&jit_tgids, &tgid, &one, BPF_NOEXIST);
    return 0;
}
