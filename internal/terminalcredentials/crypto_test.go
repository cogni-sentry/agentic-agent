package terminalcredentials

import "testing"

func TestDistributionPasswordMinimumLength(t *testing.T) {
	if err := ValidatePassword("12345"); err == nil {
		t.Fatal("five-character distribution password was accepted")
	}
	if err := ValidatePassword("123456"); err != nil {
		t.Fatalf("six-character distribution password was rejected: %v", err)
	}
}
