/* SPDX-License-Identifier: GPL-2.0 */
/*
 * SLO-aware scheduler (scx-slo)
 *
 * This scheduler enforces service-level latency budgets at the kernel level.
 * All tasks share one queue ordered by virtual deadline, which is computed
 * from the SLO budget and importance of the task's cgroup.
 *
 * Features:
 * - Per-cgroup SLO configuration, inherited by descendant cgroups
 * - Earliest-deadline-first ordering, with wakeup preemption for tasks that
 *   have an SLO
 * - Deadline miss detection and reporting
 * - Default budget for tasks without SLO configuration
 *
 * Based on scx_simple scheduler framework.
 */
#include <scx/common.bpf.h>
/* Note: struct cgroup and other kernel types come from vmlinux.h,
 * which is included by scx/common.bpf.h */
#include "scx_slo.h"
#include "scx_slo_logic.h"

char _license[] SEC("license") = "GPL";

/* Map sizing constants */
#define MAX_CGROUPS 10000
#define MAX_TASKS 100000
#define SLO_MAX_CPUS 1024
#define RINGBUF_SIZE (1 << 20)   /* 1MB */
#define RATE_LIMIT_MAP_ENTRIES 2 /* [event_count, window_start] */

#define SHARED_DSQ 0

/* Deepest cgroup level searched for an SLO. A container is usually level 4. */
#define MAX_CGROUP_DEPTH 16

/* Bounds the preemption scan, which runs in the wakeup path */
#define PREEMPT_SCAN_CPUS 32

/* Only preempt when it brings the deadline forward by at least this much */
#define PREEMPT_MARGIN_NS (1 * 1000000ULL)

/* Map: cgroup_id -> SLO configuration. Pinned: the K8s watcher writes to it. */
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(key_size, sizeof(u64));
  __uint(value_size, sizeof(struct slo_cfg));
  __uint(max_entries, MAX_CGROUPS);
  __uint(pinning, LIBBPF_PIN_BY_NAME);
} slo_map SEC(".maps");

/* Map: task PID -> per-task scheduling context */
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(key_size, sizeof(u32));
  __uint(value_size, sizeof(struct slo_task_ctx));
  __uint(max_entries, MAX_TASKS);
} task_ctx_map SEC(".maps");

/* Map: CPU -> what it is running. Read from other CPUs, so not per-CPU. */
struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(key_size, sizeof(u32));
  __uint(value_size, sizeof(struct slo_cpu_state));
  __uint(max_entries, SLO_MAX_CPUS);
} cpu_state_map SEC(".maps");

/* Rate limiting state for ring buffer events */
struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(key_size, sizeof(u32));
  __uint(value_size, sizeof(u64));
  __uint(max_entries, RATE_LIMIT_MAP_ENTRIES);
} rate_limit_state SEC(".maps");

/* Ring buffer for deadline miss events */
struct {
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, RINGBUF_SIZE);
} deadline_events SEC(".maps");

UEI_DEFINE(uei);

/* Counters, indexed by enum slo_stat */
struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(key_size, sizeof(u32));
  __uint(value_size, sizeof(u64));
  __uint(max_entries, SLO_NR_STATS);
} stats SEC(".maps");

static __always_inline void stat_add(u32 idx, u64 val) {
  u64 *cnt_p = bpf_map_lookup_elem(&stats, &idx);
  if (cnt_p)
    *cnt_p += val;
}

/* Rate limit ring buffer events to prevent spam attacks */
static __always_inline bool is_rate_limited(u64 now) {
  u32 count_idx = 0, window_idx = 1;

  u64 *event_count = bpf_map_lookup_elem(&rate_limit_state, &count_idx);
  u64 *window_start = bpf_map_lookup_elem(&rate_limit_state, &window_idx);

  if (!event_count || !window_start)
    return true; /* Fail closed on map errors */

  return slo_rate_limited(event_count, window_start, now);
}

/* Get or create task context */
static __always_inline struct slo_task_ctx *get_task_ctx(u32 pid) {
  struct slo_task_ctx *ctx = bpf_map_lookup_elem(&task_ctx_map, &pid);
  if (ctx)
    return ctx;

  struct slo_task_ctx new_ctx = {};

  if (bpf_map_update_elem(&task_ctx_map, &pid, &new_ctx, BPF_ANY) == 0)
    return bpf_map_lookup_elem(&task_ctx_map, &pid);

  return NULL;
}

/*
 * Find the SLO that applies to a cgroup: its own, or that of the nearest
 * ancestor that has a valid one. SLOs are set on pod cgroups while tasks run
 * in the container cgroups below them.
 *
 * Leaves the outputs untouched and returns false if there is none.
 */
static __always_inline bool find_slo(struct cgroup *cgrp, u64 *budget_ns,
                                     u32 *importance) {
  int level = cgrp->level;
  bool found = false;
  int i;

  bpf_for(i, 0, MAX_CGROUP_DEPTH) {
    struct cgroup *ancestor;
    struct slo_cfg *cfg;
    u64 id;

    if (i > level)
      break;

    ancestor = bpf_cgroup_ancestor(cgrp, level - i);
    if (!ancestor)
      break;
    id = ancestor->kn->id;
    bpf_cgroup_release(ancestor);

    cfg = bpf_map_lookup_elem(&slo_map, &id);
    if (!cfg || slo_validate_cfg(cfg) != 0)
      continue;

    *budget_ns = cfg->budget_ns;
    *importance = cfg->importance;
    found = true;
    break;
  }

  return found;
}

/*
 * Kick the CPU running the task with the latest deadline, if that is later
 * than @deadline. The kicked CPU then takes the head of the shared queue.
 * Without this a waking task could wait a full slice for a CPU.
 */
static __always_inline void try_preempt(struct task_struct *p, u64 deadline,
                                        u64 now) {
  u64 latest = slo_deadline(deadline, PREEMPT_MARGIN_NS);
  u32 nr_cpus = scx_bpf_nr_cpu_ids();
  u32 task_cpu = scx_bpf_task_cpu(p);
  struct slo_cpu_state *cs;
  s32 victim = -1;
  u32 key;
  int i;

  /* An idle CPU was picked and will take the task without help. */
  cs = bpf_map_lookup_elem(&cpu_state_map, &task_cpu);
  if (!cs || !READ_ONCE(cs->running_deadline))
    return;

  bpf_for(i, 0, PREEMPT_SCAN_CPUS) {
    u32 cpu = task_cpu + i;
    u64 running;

    if (i >= nr_cpus)
      break;
    if (cpu >= nr_cpus)
      cpu -= nr_cpus;

    cs = bpf_map_lookup_elem(&cpu_state_map, &cpu);
    if (!cs || !READ_ONCE(cs->running_deadline) || READ_ONCE(cs->preempted))
      continue;

    running = slo_running_deadline(cs, now, SCX_SLICE_DFL);
    if (running <= latest || !bpf_cpumask_test_cpu(cpu, p->cpus_ptr))
      continue;

    latest = running;
    victim = cpu;
  }

  if (victim < 0)
    return;

  key = victim;
  cs = bpf_map_lookup_elem(&cpu_state_map, &key);
  if (!cs)
    return;

  WRITE_ONCE(cs->preempted, 1);
  scx_bpf_kick_cpu(victim, SCX_KICK_PREEMPT);
}

s32 BPF_STRUCT_OPS(simple_select_cpu, struct task_struct *p, s32 prev_cpu,
                   u64 wake_flags) {
  bool is_idle = false;
  s32 cpu;

  cpu = scx_bpf_select_cpu_dfl(p, prev_cpu, wake_flags, &is_idle);
  /* Let enqueue handle placement; avoid double-insert. */
  return cpu;
}

void BPF_STRUCT_OPS(simple_enqueue, struct task_struct *p, u64 enq_flags) {
  u64 now = bpf_ktime_get_ns();
  u64 budget_ns = DEFAULT_BUDGET_NS;
  u32 importance = DEFAULT_IMPORTANCE;
  bool wakeup = enq_flags & SCX_ENQ_WAKEUP;
  bool has_slo = false;
  u64 cg_id = 0;
  u64 effective_budget, deadline;
  struct slo_task_ctx *task_ctx;
  struct cgroup *cgrp;

  stat_add(SLO_STAT_GLOBAL, 1);

  task_ctx = get_task_ctx(p->pid);
  if (task_ctx && task_ctx->valid && task_ctx->keep_deadline && !wakeup) {
    task_ctx->keep_deadline = 0;
    scx_bpf_dsq_insert_vtime(p, SHARED_DSQ, SCX_SLICE_DFL, task_ctx->deadline,
                             enq_flags);
    return;
  }

  cgrp = scx_bpf_task_cgroup(p);
  if (cgrp) {
    cg_id = cgrp->kn->id;
    has_slo = find_slo(cgrp, &budget_ns, &importance);
    bpf_cgroup_release(cgrp);
  }

  effective_budget = slo_effective_budget(budget_ns, importance);
  deadline = slo_deadline(now, effective_budget);

  if (task_ctx) {
    task_ctx->deadline = deadline;
    task_ctx->slo_deadline = slo_deadline(now, budget_ns);
    task_ctx->start_time = 0; /* Set when the task starts running */
    task_ctx->budget_ns = budget_ns;
    task_ctx->effective_budget = effective_budget;
    task_ctx->cgroup_id = cg_id;
    task_ctx->missed = 0;
    task_ctx->keep_deadline = 0;
    task_ctx->valid = 1;
  }

  /*
   * Always insert by vtime, even without a context: a DSQ can't mix FIFO and
   * vtime-ordered tasks, and the kernel ejects a scheduler that tries.
   */
  scx_bpf_dsq_insert_vtime(p, SHARED_DSQ, SCX_SLICE_DFL, deadline, enq_flags);

  /* Wakeups only, so CPU-bound tasks can't preempt at every slice end. */
  if (has_slo && wakeup)
    try_preempt(p, deadline, now);
}

void BPF_STRUCT_OPS(simple_dispatch, s32 cpu, struct task_struct *prev) {
  scx_bpf_dsq_move_to_local(SHARED_DSQ);
}

void BPF_STRUCT_OPS(simple_running, struct task_struct *p) {
  u32 pid = p->pid;
  u32 cpu = scx_bpf_task_cpu(p);
  u64 now = bpf_ktime_get_ns();
  struct slo_task_ctx *task_ctx = bpf_map_lookup_elem(&task_ctx_map, &pid);
  struct slo_cpu_state *cs = bpf_map_lookup_elem(&cpu_state_map, &cpu);

  if (cs) {
    WRITE_ONCE(cs->running_deadline, 0);
    WRITE_ONCE(cs->preempted, 0);
  }

  if (!task_ctx || !task_ctx->valid)
    return;

  task_ctx->start_time = now;

  if (cs) {
    WRITE_ONCE(cs->running_since, now);
    WRITE_ONCE(cs->running_budget, task_ctx->effective_budget);
    WRITE_ONCE(cs->running_deadline, task_ctx->deadline);
  }
}

void BPF_STRUCT_OPS(simple_stopping, struct task_struct *p, bool runnable) {
  u32 pid = p->pid;
  u32 cpu = scx_bpf_task_cpu(p);
  u64 now = bpf_ktime_get_ns();
  struct slo_task_ctx *task_ctx = bpf_map_lookup_elem(&task_ctx_map, &pid);
  struct slo_cpu_state *cs = bpf_map_lookup_elem(&cpu_state_map, &cpu);
  bool preempted = false;

  if (cs) {
    preempted = READ_ONCE(cs->preempted);
    WRITE_ONCE(cs->running_deadline, 0);
    WRITE_ONCE(cs->preempted, 0);
  }

  if (!task_ctx || !task_ctx->valid)
    return;

  /*
   * A miss is judged against the configured budget, not the importance-scaled
   * deadline used for ordering, and counted once per enqueue. The counters are
   * exact; only the ring buffer events are rate limited.
   */
  if (!task_ctx->missed && slo_deadline_missed(now, task_ctx->slo_deadline)) {
    u64 miss_duration = now - task_ctx->slo_deadline;

    task_ctx->missed = 1;
    stat_add(SLO_STAT_DEADLINE_MISSES, 1);
    stat_add(SLO_STAT_MISS_DURATION_NS, miss_duration);

    if (!is_rate_limited(now)) {
      struct deadline_event *event;
      event = bpf_ringbuf_reserve(&deadline_events, sizeof(*event), 0);
      if (event) {
        event->cgroup_id = task_ctx->cgroup_id;
        event->deadline_miss_ns = miss_duration;
        event->timestamp = now;
        bpf_ringbuf_submit(event, 0);
      }
    }
  }

  task_ctx->keep_deadline = slo_keep_deadline(
      runnable, preempted, now - task_ctx->start_time, SCX_SLICE_DFL);

  /* Clean up task context when task stops */
  if (!runnable)
    bpf_map_delete_elem(&task_ctx_map, &pid);
}

void BPF_STRUCT_OPS(simple_enable, struct task_struct *p) {
  /* Initialize task context for new tasks */
  u32 pid = p->pid;
  (void)get_task_ctx(pid); /* Pre-allocate context, initialized in enqueue */
}

s32 BPF_STRUCT_OPS_SLEEPABLE(simple_init) {
  return scx_bpf_create_dsq(SHARED_DSQ, -1);
}

void BPF_STRUCT_OPS(simple_exit, struct scx_exit_info *ei) {
  UEI_RECORD(uei, ei);
}

SCX_OPS_DEFINE(slo_ops, .select_cpu = (void *)simple_select_cpu,
               .enqueue = (void *)simple_enqueue,
               .dispatch = (void *)simple_dispatch,
               .running = (void *)simple_running,
               .stopping = (void *)simple_stopping,
               .enable = (void *)simple_enable, .init = (void *)simple_init,
               .exit = (void *)simple_exit, .name = "scx_slo");
