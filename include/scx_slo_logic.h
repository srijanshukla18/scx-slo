/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Pure scheduling logic, free of BPF helpers and maps, so that the scheduler
 * and the userspace tests compile the same code.
 */
#ifndef __SCX_SLO_LOGIC_H
#define __SCX_SLO_LOGIC_H

#include "scx_slo.h"

#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif

/* Returns 0 if the configuration is within bounds, -1 otherwise. */
static __always_inline int slo_validate_cfg(const struct slo_cfg *cfg)
{
	if (!cfg)
		return -1;
	if (cfg->budget_ns < MIN_BUDGET_NS || cfg->budget_ns > MAX_BUDGET_NS)
		return -1;
	if (cfg->importance < MIN_IMPORTANCE || cfg->importance > MAX_IMPORTANCE)
		return -1;
	return 0;
}

/*
 * Scale a budget by importance. Higher importance gives a shorter effective
 * budget and so an earlier position in the queue. Both inputs must already be
 * validated.
 */
static __always_inline __u64 slo_effective_budget(__u64 budget_ns, __u32 importance)
{
	return budget_ns * (MAX_IMPORTANCE + 1 - importance) / 100;
}

/* now + budget, saturating instead of wrapping. */
static __always_inline __u64 slo_deadline(__u64 now, __u64 budget_ns)
{
	if (budget_ns > ~0ULL - now)
		return ~0ULL;
	return now + budget_ns;
}

static __always_inline int slo_deadline_missed(__u64 now, __u64 deadline)
{
	return now > deadline;
}

/*
 * Deadline to compare against when considering preempting a running task. A
 * task alone on its CPU keeps running without being re-enqueued, so its stored
 * deadline goes stale. Once it has had a full slice, judge it by the deadline
 * it would get if it were enqueued now.
 */
static __always_inline __u64 slo_running_deadline(const struct slo_cpu_state *cs,
						  __u64 now, __u64 slice_ns)
{
	if (now > cs->running_since && now - cs->running_since >= slice_ns)
		return slo_deadline(now, cs->running_budget);
	return cs->running_deadline;
}

/*
 * A task preempted before using its slice keeps its deadline, so repeated
 * preemption can't push it back forever.
 */
static __always_inline int slo_keep_deadline(int runnable, int preempted,
					     __u64 ran_ns, __u64 slice_ns)
{
	return runnable && preempted && ran_ns < slice_ns;
}

/* Fixed-window limiter. Returns 1 if the event should be dropped. */
static __always_inline int slo_rate_limited(__u64 *count, __u64 *window_start,
					    __u64 now)
{
	if (now - *window_start > RATE_LIMIT_WINDOW_NS) {
		*window_start = now;
		*count = 0;
	}
	if (*count >= MAX_EVENTS_PER_SEC)
		return 1;
	(*count)++;
	return 0;
}

#endif /* __SCX_SLO_LOGIC_H */
