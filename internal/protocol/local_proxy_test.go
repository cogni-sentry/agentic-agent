package protocol

import "testing"

func TestGuardSourcePortPoolsStayBelowEphemeralRangeAndAreBounded(t *testing.T) {
	for name, bounds := range map[string][2]int{
		"local proxy":   {LocalProxyEgressSourcePortMin, LocalProxyEgressSourcePortMax},
		"direct origin": {GuardDirectSourcePortMin, GuardDirectSourcePortMax},
	} {
		minimum, maximum := bounds[0], bounds[1]
		if minimum <= 0 || maximum < minimum || maximum >= 49152 {
			t.Fatalf("%s pool %d-%d is invalid or overlaps the macOS ephemeral range", name, minimum, maximum)
		}
		seen := make(map[int]struct{}, maximum-minimum+1)
		for range maximum - minimum + 1 {
			port := NextSourcePortInRange(minimum, maximum)
			if port < minimum || port > maximum {
				t.Fatalf("%s allocated %d outside %d-%d", name, port, minimum, maximum)
			}
			if _, duplicate := seen[port]; duplicate {
				t.Fatalf("%s allocator reused %d before exhausting the pool", name, port)
			}
			seen[port] = struct{}{}
		}
	}
}
