package assets

import (
	"context"
	"testing"
	"time"
)

func TestCPUBudgetWaitsForCumulativeAverage(t *testing.T) {
	now := time.Now()
	cpu := 10.0
	var waits []time.Duration
	budget := &CPUBudget{
		targetPercent: 3,
		started:       now,
		baselineCPU:   10,
		readCPU:       func() (float64, error) { return cpu, nil },
		now:           func() time.Time { return now },
		wait: func(_ context.Context, delay time.Duration) {
			waits = append(waits, delay)
			now = now.Add(delay)
		},
	}
	now = now.Add(10 * time.Second)
	cpu += 0.6
	budget.Pace(context.Background())
	if len(waits) != 1 {
		t.Fatalf("waits = %v, want one cooldown", waits)
	}
	if waits[0] < 9*time.Second || waits[0] > 11*time.Second {
		t.Fatalf("cooldown = %s, want about 10s", waits[0])
	}
	current, _ := budget.readCPU()
	elapsed := budget.now().Sub(budget.started)
	if actual := (current - budget.baselineCPU) / elapsed.Seconds() * 100; actual > 3.01 {
		t.Fatalf("cumulative CPU = %.3f%%, want at most 3%%", actual)
	}
}

func TestCPUBudgetDisabledWhenPercentIsZero(t *testing.T) {
	budget := NewCPUBudget(0)
	if budget.targetPercent != 0 {
		t.Fatalf("zero CPU budget target = %.2f, want disabled", budget.targetPercent)
	}
	budget.Pace(context.Background())
}

func TestCPUBudgetDoesNotResetAfterCooldown(t *testing.T) {
	now := time.Now()
	cpu := 5.0
	var waits []time.Duration
	budget := &CPUBudget{
		targetPercent: 3,
		started:       now,
		baselineCPU:   5,
		readCPU:       func() (float64, error) { return cpu, nil },
		now:           func() time.Time { return now },
		wait: func(_ context.Context, delay time.Duration) {
			waits = append(waits, delay)
			now = now.Add(delay)
		},
	}
	now = now.Add(10 * time.Second)
	cpu += 0.6
	budget.Pace(context.Background())
	cpu += 0.03
	budget.Pace(context.Background())
	if len(waits) != 2 {
		t.Fatalf("waits = %v, want two cumulative checks", waits)
	}
	if waits[1] < 900*time.Millisecond || waits[1] > 1100*time.Millisecond {
		t.Fatalf("second cooldown = %s, want about 1s", waits[1])
	}
}

func TestCPUBudgetResetStartsANewScanWindow(t *testing.T) {
	now := time.Now()
	cpu := 100.0
	var waits []time.Duration
	budget := &CPUBudget{
		targetPercent: 3,
		readCPU:       func() (float64, error) { return cpu, nil },
		now:           func() time.Time { return now },
		wait: func(_ context.Context, delay time.Duration) {
			waits = append(waits, delay)
			now = now.Add(delay)
		},
	}
	budget.Reset()
	now = now.Add(time.Second)
	cpu += 0.03

	budget.Reset()
	cpu += 0.10
	now = now.Add(time.Second)
	budget.Pace(context.Background())

	if len(waits) != 1 {
		t.Fatalf("waits = %v, want one cooldown for the new scan window", waits)
	}
	if waits[0] < 2*time.Second || waits[0] > 3*time.Second {
		t.Fatalf("cooldown = %s, want about 2.33s", waits[0])
	}
}
