//go:build darwin

package macos

import (
	"errors"
	"testing"
)

func TestVerifyRuntimeRootCATrustUsesDirectVerification(t *testing.T) {
	consoleCalls := 0
	err := verifyRuntimeRootCA(
		true,
		func() error { return nil },
		func() error {
			consoleCalls++
			return nil
		},
	)
	if err != nil {
		t.Fatalf("verifyRuntimeRootCA() error = %v", err)
	}
	if consoleCalls != 0 {
		t.Fatalf("console verification calls = %d, want 0", consoleCalls)
	}
}

func TestVerifyRuntimeRootCATrustFallsBackToConsoleUserForRootGuard(t *testing.T) {
	consoleCalls := 0
	err := verifyRuntimeRootCA(
		true,
		func() error { return errors.New("root Security session unavailable") },
		func() error {
			consoleCalls++
			return nil
		},
	)
	if err != nil {
		t.Fatalf("verifyRuntimeRootCA() error = %v", err)
	}
	if consoleCalls != 1 {
		t.Fatalf("console verification calls = %d, want 1", consoleCalls)
	}
}

func TestVerifyRuntimeRootCATrustDoesNotMaskUntrustedCertificate(t *testing.T) {
	directErr := errors.New("root not trusted")
	consoleErr := errors.New("console reports root not trusted")
	err := verifyRuntimeRootCA(
		true,
		func() error { return directErr },
		func() error { return consoleErr },
	)
	if !errors.Is(err, directErr) || !errors.Is(err, consoleErr) {
		t.Fatalf("verifyRuntimeRootCA() error = %v, want both verification failures", err)
	}
}
