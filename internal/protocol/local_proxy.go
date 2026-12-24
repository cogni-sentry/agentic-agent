package protocol

import "sync/atomic"

// Guard keeps its self-originated sockets below the operating system's
// ephemeral range (49152-65535 on macOS). Applications therefore do not receive
// these ports through normal ephemeral allocation, while Guard can still carry
// its own origin traffic without re-entering PF.
const (
	GuardInternalSourcePortMin = 33000
	GuardInternalSourcePortMax = 37095

	// The two adjacent 2048-port pools are reported separately in diagnostics
	// and tests, but PF only needs the contiguous union above.
	LocalProxyEgressSourcePortMin = 33000
	LocalProxyEgressSourcePortMax = 35047

	GuardDirectSourcePortMin = 35048
	GuardDirectSourcePortMax = 37095
)

var (
	localProxySourcePortCounter  atomic.Uint32
	guardDirectSourcePortCounter atomic.Uint32
	fallbackSourcePortCounter    atomic.Uint32
)

// NextSourcePortInRange shares one allocator for each canonical Guard pool
// across the transparent bridge, explicit MITM, origin relay and macOS VPN
// helper. Independent counters at the same starting port otherwise collide
// unnecessarily under connection bursts.
func NextSourcePortInRange(minimum, maximum int) int {
	if minimum <= 0 || maximum < minimum || maximum > 65535 {
		return 0
	}
	counter := &fallbackSourcePortCounter
	switch {
	case minimum == LocalProxyEgressSourcePortMin &&
		maximum == LocalProxyEgressSourcePortMax:
		counter = &localProxySourcePortCounter
	case minimum == GuardDirectSourcePortMin &&
		maximum == GuardDirectSourcePortMax:
		counter = &guardDirectSourcePortCounter
	}
	portCount := maximum - minimum + 1
	return minimum + int(counter.Add(1)-1)%portCount
}
