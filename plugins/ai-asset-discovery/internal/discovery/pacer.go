package discovery

import (
	"context"
	"sync"
	"time"
)

// Keep most of Guard's 0.1-CPU product budget available for the proxy,
// telemetry, ADR and UI. Slow scans are preferred over starving interactive
// traffic; Guard extends the scan deadline so full discovery can still finish.
// Leave a small measurement margin below the 1% target because CPU counters
// are sampled and a scan may finish between two pacing checkpoints.
const lowImpactCPUBudgetPercent = 0.9
const maximumCPUBudgetPercent = 3.0

type cpuPacer struct {
	waitForTimer       func(context.Context, time.Duration)
	readCPU            func() (float64, error)
	now                func() time.Time
	started            time.Time
	baselineCPU        float64
	target             float64
	resetAfterCooldown bool
	mu                 sync.Mutex
}

func newCPUPacer(enabled, dedicated bool, configuredBudget float64) *cpuPacer {
	if !enabled {
		return nil
	}
	target := lowImpactCPUBudgetPercent
	if configuredBudget > 0 {
		target = min(configuredBudget, maximumCPUBudgetPercent)
	}
	pacer := &cpuPacer{
		waitForTimer:       waitContext,
		readCPU:            processCPUSeconds,
		now:                time.Now,
		target:             target,
		resetAfterCooldown: !dedicated,
	}
	pacer.started = pacer.now()
	pacer.baselineCPU, _ = pacer.readCPU()
	return pacer
}

func waitContext(ctx context.Context, delay time.Duration) {
	if delay <= 0 {
		return
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
}

// pace uses actual process CPU time, including reaped child commands, instead
// of assuming every wall-time interval consumed a full core. It delays only
// enough to keep the cumulative scan average at or below the target budget.
// The busy argument remains for call-site compatibility; actual CPU usage is
// the only reliable measure for I/O-heavy and subprocess-heavy phases.
func (pacer *cpuPacer) pace(ctx context.Context, _ time.Duration) {
	if pacer == nil {
		return
	}
	if ctx != nil && ctx.Err() != nil {
		return
	}
	pacer.mu.Lock()
	defer pacer.mu.Unlock()

	currentCPU, err := pacer.readCPU()
	if err != nil || pacer.target <= 0 || currentCPU < pacer.baselineCPU {
		return
	}
	now := pacer.now()
	elapsed := now.Sub(pacer.started)
	if elapsed < 0 {
		return
	}
	used := currentCPU - pacer.baselineCPU
	budgetSeconds := elapsed.Seconds() * pacer.target / 100
	if used <= budgetSeconds {
		return
	}
	targetElapsed := time.Duration(used / (pacer.target / 100) * float64(time.Second))
	delay := targetElapsed - elapsed
	if delay > 0 {
		pacer.waitForTimer(ctx, delay)
		if !pacer.resetAfterCooldown {
			return
		}
		// Reset after each enforced cooldown. Long-lived Guard processes also
		// serve proxy, telemetry, and ADR traffic; carrying that unrelated CPU
		// usage into subsequent scan phases makes the calculated delay grow
		// without bound until the asset scan deadline expires.
		pacer.started = pacer.now()
		pacer.baselineCPU, _ = pacer.readCPU()
	}
}
