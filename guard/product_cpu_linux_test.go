//go:build linux

package main

import (
	"os"
	"path/filepath"
	"testing"

	"agentic-agent/internal/telemetry"
)

func TestGuardUsesTenSecondDesktopCPUReconcilePeriod(t *testing.T) {
	if linuxGuardCPUReconcilePeriod != productCPUReconcileInterval {
		t.Fatalf(
			"Guard reconcile period = %s, want %s",
			linuxGuardCPUReconcilePeriod,
			productCPUReconcileInterval,
		)
	}
	if productCPUReconcileInterval.Seconds() != 10 {
		t.Fatalf("product CPU reconcile interval = %s, want 10s", productCPUReconcileInterval)
	}
}

func TestLinuxProductCPUReusesTelemetryProcessSnapshot(t *testing.T) {
	want := []telemetry.ProcessInfo{{
		PID: 4242, Name: "AgenticGuard", Executable: "/opt/agenticguard/desktop/AgenticGuard",
	}}
	calls := 0
	got, err := linuxProductCPUProcesses(func() []telemetry.ProcessInfo {
		calls++
		return want
	})
	if err != nil {
		t.Fatal(err)
	}
	if calls != 1 || len(got) != 1 || got[0].PID != want[0].PID {
		t.Fatalf("process snapshot calls=%d processes=%#v", calls, got)
	}
}

func TestProductCPUCgroupIsLeafBelowSharedSlice(t *testing.T) {
	slice, err := resolveProductSliceCgroup(
		"/sys/fs/cgroup",
		"/agenticguard.slice/agenticguard-product.slice/agenticguard-guard.service",
	)
	if err != nil {
		t.Fatal(err)
	}
	got := filepath.Join(slice, linuxProductAppsCgroup)
	const want = "/sys/fs/cgroup/agenticguard.slice/agenticguard-product.slice/product-apps"
	if got != want {
		t.Fatalf("product application cgroup = %q, want %q", got, want)
	}
	if _, err := resolveProductSliceCgroup(
		"/sys/fs/cgroup",
		"/agenticguard.slice/agenticguard-guard.service",
	); err == nil {
		t.Fatal("cgroup outside the product slice was accepted")
	}
}

func TestEnableLinuxCgroupControllerDelegatesCPUToProductLeaf(t *testing.T) {
	directory := t.TempDir()
	if err := os.WriteFile(
		filepath.Join(directory, "cgroup.controllers"),
		[]byte("cpu memory pids\n"),
		0o644,
	); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(
		filepath.Join(directory, "cgroup.subtree_control"),
		[]byte("memory\n"),
		0o644,
	); err != nil {
		t.Fatal(err)
	}
	if err := enableLinuxCgroupController(directory, "cpu"); err != nil {
		t.Fatal(err)
	}
	subtree, err := os.ReadFile(filepath.Join(directory, "cgroup.subtree_control"))
	if err != nil {
		t.Fatal(err)
	}
	if got := string(subtree); got != "+cpu\n" {
		t.Fatalf("cgroup.subtree_control = %q, want +cpu", got)
	}
	// A second reconciliation is idempotent and must not rewrite the file.
	if err := os.WriteFile(
		filepath.Join(directory, "cgroup.subtree_control"),
		[]byte("cpu memory\n"),
		0o644,
	); err != nil {
		t.Fatal(err)
	}
	if err := enableLinuxCgroupController(directory, "cpu"); err != nil {
		t.Fatal(err)
	}
}

func TestValidateProductCPUQuotaRequiresAtMostOneTenthCore(t *testing.T) {
	for _, valid := range []string{
		"100000 1000000\n",
		"10000 100000\n",
	} {
		if err := validateProductCPUQuota([]byte(valid)); err != nil {
			t.Fatalf("valid quota %q rejected: %v", valid, err)
		}
	}
	for _, invalid := range []string{
		"max 100000\n",
		"200000 1000000\n",
		"not-a-quota\n",
	} {
		if err := validateProductCPUQuota([]byte(invalid)); err == nil {
			t.Fatalf("unbounded or excessive quota %q accepted", invalid)
		}
	}
}

func TestGuardAndProductSlicesAreSiblings(t *testing.T) {
	guard, err := resolveSliceCgroup(
		"/sys/fs/cgroup",
		"/agenticguard.slice/agenticguard-guard.slice/agenticguard-guard.service",
		linuxGuardSliceName,
	)
	if err != nil {
		t.Fatal(err)
	}
	product, err := resolveProductSliceCgroup(
		"/sys/fs/cgroup",
		"/agenticguard.slice/agenticguard-product.slice/product-cpu-sync.service",
	)
	if err != nil {
		t.Fatal(err)
	}
	const wantGuard = "/sys/fs/cgroup/agenticguard.slice/agenticguard-guard.slice"
	const wantProduct = "/sys/fs/cgroup/agenticguard.slice/agenticguard-product.slice"
	if guard != wantGuard || product != wantProduct {
		t.Fatalf("slice paths = Guard %q product %q", guard, product)
	}
}

func TestValidateGuardCPUSliceRequiresAtMostOneCore(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "cpu.max")
	if err := os.WriteFile(path, []byte("100000 100000\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := validateGuardCPUSlice(directory); err != nil {
		t.Fatalf("one-core Guard quota rejected: %v", err)
	}
	if err := os.WriteFile(path, []byte("200000 100000\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := validateGuardCPUSlice(directory); err == nil {
		t.Fatal("Guard quota above one core was accepted")
	}
}
