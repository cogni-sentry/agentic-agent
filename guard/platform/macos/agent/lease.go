package agent

import "agentic-agent/internal/lease"

// The lease format is shared with the Windows agent so operators can read the
// same JSON from either platform; the macOS installer keeps its own manifest.
type Lease = lease.Lease

var (
	WriteLease  = lease.Write
	LoadLease   = lease.Load
	LeaseHealth = lease.Health
	RemoveLease = lease.Remove
)
