/* SPDX-License-Identifier: GPL-2.0 */
/*
 * SLO-aware scheduler (scx-slo) - shared definitions
 *
 * Included by the BPF scheduler, the userspace agent and the tests. BPF code
 * must include vmlinux.h (via scx/common.bpf.h) first, which provides the
 * __u32/__u64 types.
 */
#ifndef __SCX_SLO_H
#define __SCX_SLO_H

#if defined(__linux__) && !defined(__bpf__)
#include <linux/types.h>
#elif !defined(__bpf__)
/* Lets the unit tests build on non-Linux development machines */
typedef unsigned int __u32;
typedef unsigned long long __u64;
#endif

/* SLO configuration per cgroup */
struct slo_cfg {
	__u64 budget_ns;      /* Latency budget in nanoseconds */
	__u32 importance;     /* Relative importance (1-100) */
	__u32 flags;          /* SLO_FLAG_* */
};

/* Entry is owned by the K8s watcher, which may prune it (see main.go) */
#define SLO_FLAG_WATCHER (1U << 0)

/* Per-task scheduling context */
struct slo_task_ctx {
	__u64 deadline;         /* Importance-scaled deadline, orders the queue */
	__u64 slo_deadline;     /* Enqueue time + full budget, for miss detection */
	__u64 start_time;       /* When task started running */
	__u64 budget_ns;        /* Task's allocated budget */
	__u64 effective_budget; /* Importance-scaled budget */
	__u64 cgroup_id;        /* Task's cgroup at enqueue */
	__u32 valid;            /* Whether this context is initialized */
	__u32 missed;           /* Miss already counted for this deadline */
	__u32 keep_deadline;    /* Preempted early: keep the deadline on re-enqueue */
	__u32 pad;
};

/* What each CPU is running, used to pick a CPU to preempt */
struct slo_cpu_state {
	__u64 running_deadline; /* 0 when no SLO-tracked task is running */
	__u64 running_budget;   /* Effective budget of the running task */
	__u64 running_since;
	__u32 preempted;        /* A preemption is in flight for this CPU */
	__u32 pad;
};

/* Deadline event structure for ring buffer */
struct deadline_event {
	__u64 cgroup_id;
	__u64 deadline_miss_ns;
	__u64 timestamp;
};

/* Indexes into the per-CPU stats map */
enum slo_stat {
	SLO_STAT_LOCAL = 0,
	SLO_STAT_GLOBAL,
	SLO_STAT_DEADLINE_MISSES,
	SLO_STAT_MISS_DURATION_NS,
	SLO_NR_STATS,
};

/* SLO budget constants with validation bounds */
#define DEFAULT_BUDGET_NS (100 * 1000000ULL)  /* 100ms default */
#define MIN_BUDGET_NS     (1 * 1000000ULL)    /* 1ms minimum */
#define MAX_BUDGET_NS     (10 * 1000000000ULL) /* 10s maximum */

/* Importance value bounds */
#define MIN_IMPORTANCE 1
#define MAX_IMPORTANCE 100
#define DEFAULT_IMPORTANCE 50

/* Rate limiting for ring buffer events */
#define MAX_EVENTS_PER_SEC 1000
#define RATE_LIMIT_WINDOW_NS (1 * 1000000000ULL)

#endif /* __SCX_SLO_H */
