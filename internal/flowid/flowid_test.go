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
