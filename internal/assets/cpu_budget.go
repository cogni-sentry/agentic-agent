package assets

import (
	"context"
	"sync"
	"time"
)

// Leave enough measurement margin for Windows CPU-time quantization and final
// serialization so a configured 3% scan still reports at or below 3%.
const cpuBudgetSafetyFactor = 0.85

// CPUBudget enforces a cumulative average CPU budget for the current process
// and its reaped children. It complements the discovery engine's inner pacer
// by accounting for local transcript adapters and post-processing that run
// outside the engine's individual scan phases.
type CPUBudget struct {
	mu            sync.Mutex
	targetPercent float64
	started       time.Time
	baselineCPU   float64
	readCPU       func() (float64, error)
	now           func() time.Time
	wait          func(context.Context, time.Duration)
}

func NewCPUBudget(percent float64) *CPUBudget {
	if percent <= 0 {
		percent = DefaultCPUBudgetPercent
	}
	budget := &CPUBudget{
		targetPercent: percent * cpuBudgetSafetyFactor,
		readCPU:       ProcessCPUSeconds,
		now:           time.Now,
		wait:          waitCPUContext,
	}
	budget.Reset()
	return budget
}

// Reset starts a new measurement window while keeping the configured target.
// Long-lived in-process scanners call this at the beginning of each scan so
// proxy and UI CPU outside discovery periods does not accumulate into an
// unbounded cooldown.
func (budget *CPUBudget) Reset() {
	if budget == nil {
		return
	}
	budget.mu.Lock()
	defer budget.mu.Unlock()
	budget.started = budget.now()
	budget.baselineCPU, _ = budget.readCPU()
}

// Pace waits until the cumulative CPU time used since construction is again
// within the configured average budget. The baseline is deliberately never
// reset: unlike a long-lived Guard process, a one-shot scan must account for
// every phase in the CPU percentage it reports.
func (budget *CPUBudget) Pace(ctx context.Context) {
	if budget == nil || budget.targetPercent <= 0 {
		return
	}
	budget.mu.Lock()
	defer budget.mu.Unlock()

	for attempts := 0; attempts < 3; attempts++ {
		if ctx != nil && ctx.Err() != nil {
			return
		}
		currentCPU, err := budget.readCPU()
		if err != nil || currentCPU < budget.baselineCPU {
			return
		}
		now := budget.now()
		elapsed := now.Sub(budget.started)
		if elapsed < 0 {
			return
		}
		used := currentCPU - budget.baselineCPU
		allowed := elapsed.Seconds() * budget.targetPercent / 100
		if used <= allowed {
			return
		}
		targetElapsed := time.Duration(used / (budget.targetPercent / 100) * float64(time.Second))
		delay := targetElapsed - elapsed
		if delay <= 0 {
			return
		}
		budget.wait(ctx, delay)
	}
}

func waitCPUContext(ctx context.Context, delay time.Duration) {
	if delay <= 0 {
		return
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	if ctx == nil {
		<-timer.C
		return
	}
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
}
