// Package storagepolicy defines the product-wide local data retention budget.
package storagepolicy

const (
	// TotalBytes is the hard budget for AgenticGuard-owned terminal data.
	TotalBytes = int64(1 << 30)

	// SQLiteBytes and CaptureBytes partition TotalBytes without overlap. The
	// SQLite budget covers the primary database, its WAL and the analytics
	// database plus its WAL. The capture budget covers the complete capture
	// directory, including staged bytes and pending outbox documents.
	SQLiteBytes  = int64(768 << 20)
	CaptureBytes = int64(256 << 20)

	// CleanupDivisor makes each pressure-triggered cleanup remove the oldest
	// fifth of the eligible data. The calculation rounds up so a nonempty
	// category still makes progress, while small cleanup batches never get
	// multiplied into an unbounded loop in a single maintenance cycle.
	CleanupDivisor = 5
)
