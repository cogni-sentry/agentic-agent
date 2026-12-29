package storagepolicy

import "testing"

func TestProductStorageAllocationsStayWithinTheTotalBudget(t *testing.T) {
	if SQLiteBytes+CaptureBytes != TotalBytes {
		t.Fatalf(
			"SQLite=%d + capture=%d does not equal product budget %d",
			SQLiteBytes, CaptureBytes, TotalBytes,
		)
	}
	if SQLiteBytes != 768<<20 || CaptureBytes != 256<<20 {
		t.Fatalf("unexpected allocations: SQLite=%d capture=%d", SQLiteBytes, CaptureBytes)
	}
	if CleanupDivisor != 5 {
		t.Fatalf("cleanup divisor = %d, want one fifth", CleanupDivisor)
	}
}
