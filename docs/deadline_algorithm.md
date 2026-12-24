# SLO Deadline Detection Algorithm

This document describes the corrected deadline miss detection algorithm implemented in scx-slo.

## Overview

The SLO scheduler enforces service-level latency budgets by tracking when tasks must complete to meet their deadlines. The deadline miss detection is critical for accurate SLO monitoring and enforcement.

## Algorithm Description

### 1. Deadline Calculation

When a task is enqueued, two deadlines are calculated:

```
slo_deadline = enqueue_time + budget_ns
deadline     = enqueue_time + budget_ns * (101 - importance) / 100
```

`deadline` orders the run queue, so more important tasks run sooner. `slo_deadline` is the configured budget and is what misses are judged against.

Where:
- `enqueue_time`: When the task was added to the runqueue (nanoseconds since epoch)
- `budget_ns`: The task's allocated latency budget in nanoseconds
- `importance`: The cgroup's relative importance (1-100, default 50)

The budget and importance come from the task's own cgroup, or from its nearest ancestor that has an SLO. Kubernetes SLOs are set on the pod cgroup and reach its containers this way.

### 2. Deadline Miss Detection

A deadline miss occurs when:

```
current_time > slo_deadline
```

**Key Point**: We check if the current time exceeds the original deadline, NOT whether the task's runtime exceeds its budget. Each enqueue counts at most one miss.

### 3. Why This Matters

The corrected algorithm properly accounts for scheduling delays and preemption:

#### Incorrect Approach (Original Implementation)
```c
// WRONG: Only checks runtime vs budget
u64 runtime = now - task_start_time;
if (runtime > cfg->budget_ns) {
    // This misses deadline violations due to scheduling delays
}
```

#### Correct Approach (Fixed Implementation)
```c
// CORRECT: Checks current time vs original deadline
if (now > ctx->deadline) {
    u64 miss_duration = now - ctx->deadline;
    // Reports actual deadline miss regardless of cause
}
```

### 4. Preemption

When a task with an SLO wakes and its CPU is busy, the scheduler looks at up to 32 CPUs, starting from that one, and preempts the running task with the latest deadline, provided that deadline is at least 1ms later than its own. Without this the task could wait a full 20ms slice.

- Only wakeups preempt, so CPU-bound tasks can't do it at the end of every slice.
- A task preempted before using its slice keeps its deadline, so it can't be pushed back forever.
- A task that has run for a full slice is judged by the deadline it would get if enqueued now, since its stored one is stale.

## Examples

### Example 1: Preemption-Induced Miss
- Task enqueued at: `t=1000ms`
- Budget: `100ms`
- Deadline: `t=1100ms`
- Task gets preempted until: `t=1150ms`
- Task runs for: `50ms` (completes at `t=1200ms`)

**Result**: Deadline miss of `100ms` (1200ms - 1100ms)
- The task only consumed 50ms of CPU but missed its deadline due to preemption
- The correct algorithm detects this; the incorrect one would not

### Example 2: CPU-Bound Miss
- Task enqueued at: `t=1000ms`
- Budget: `100ms`
- Deadline: `t=1100ms`
- Task starts immediately and runs for: `150ms` (completes at `t=1150ms`)

**Result**: Deadline miss of `50ms` (1150ms - 1100ms)
- Both algorithms would detect this, but for different reasons

### Example 3: No Miss Despite High CPU Usage
- Task enqueued at: `t=1000ms`
- Budget: `100ms`
- Deadline: `t=1100ms`
- Task starts immediately and runs for: `90ms` (completes at `t=1090ms`)

**Result**: No deadline miss
- Task completed before deadline despite using 90% of its budget

## Implementation Details

### Task Context Structure
```c
struct slo_task_ctx {
    u64 deadline;         /* Importance-scaled deadline, orders the queue */
    u64 slo_deadline;     /* Enqueue time + full budget, for miss detection */
    u64 start_time;       /* When task started running */
    u64 budget_ns;        /* Task's allocated budget */
    u64 effective_budget; /* Importance-scaled budget */
    u64 cgroup_id;        /* Task's cgroup at enqueue */
    u32 valid;            /* Context validity flag */
    u32 missed;           /* Miss already counted for this deadline */
    u32 keep_deadline;    /* Preempted early: keep the deadline */
};
```

The arithmetic lives in `include/scx_slo_logic.h`, shared by the scheduler and the unit tests.

### Key Functions

#### Deadline Calculation (in `enqueue`)
```c
u64 now = bpf_ktime_get_ns();
ctx->deadline = slo_deadline(now, slo_effective_budget(budget_ns, importance));
ctx->slo_deadline = slo_deadline(now, budget_ns);
```

#### Deadline Miss Detection (in `stopping`)
```c
u64 now = bpf_ktime_get_ns();
if (!ctx->missed && slo_deadline_missed(now, ctx->slo_deadline)) {
    u64 miss_duration = now - ctx->slo_deadline;
    // Count the miss and report a deadline miss event
}
```

## Benefits of the Correct Algorithm

1. **Accurate SLO Monitoring**: Detects all deadline violations, regardless of cause
2. **Preemption Awareness**: Accounts for scheduling delays beyond task control
3. **Resource Contention Detection**: Identifies when system load affects latency
4. **Fair Assessment**: Doesn't penalize tasks for system-level delays

## Rate Limiting

To prevent spam attacks, deadline miss events are rate-limited to 1000 events per second per CPU. The miss counters behind `/metrics` are kept separately and are not rate-limited.

## Validation Bounds

- **Minimum Budget**: 1ms (prevents DoS attacks with zero/tiny budgets)
- **Maximum Budget**: 10s (prevents overflow attacks)
- **Default Budget**: 100ms (reasonable default for most workloads)

## Security Considerations

The deadline algorithm includes several security measures:

1. **Input Validation**: All budget values are bounded and validated
2. **Rate Limiting**: Prevents deadline miss event flooding
3. **Overflow Protection**: Uses safe arithmetic for deadline calculations
4. **Context Cleanup**: Properly manages task context lifecycle

This corrected algorithm provides accurate, secure, and reliable deadline miss detection for SLO enforcement.