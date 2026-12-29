package flowid

import "testing"

func TestNewFlowID(t *testing.T) {
	first, err := New()
	if err != nil {
		t.Fatal(err)
	}
	second, err := New()
	if err != nil {
		t.Fatal(err)
	}
	if len(first) != 32 || first == second {
		t.Fatalf("flow IDs = %q, %q", first, second)
	}
}

func TestNewFallbackFlowIDsAreUniqueAndKeep128BitShape(t *testing.T) {
	const count = 10_000
	seen := make(map[string]struct{}, count)
	for range count {
		id := NewFallback()
		if len(id) != 32 {
			t.Fatalf("fallback flow ID %q has length %d, want 32", id, len(id))
		}
		if _, duplicate := seen[id]; duplicate {
			t.Fatalf("duplicate fallback flow ID %q", id)
		}
		seen[id] = struct{}{}
	}
}
