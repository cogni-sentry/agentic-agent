package macos

import (
	"context"
	"errors"
	"testing"
)

func TestVerifyRootCATrustedUsesFingerprintForElevatedSystemInstall(t *testing.T) {
	calls := 0
	verify := func(context.Context, string, string, string, string) error {
		calls++
		return errors.New("CSSMERR_TP_NOT_TRUSTED")
	}
	trusted := verifyRootCATrusted(
		context.Background(),
		"/tmp/ca.crt",
		systemKeychain,
		true,
		true,
		verify,
	)
	if !trusted {
		t.Fatal("expected fingerprint match to be trusted for a root system install")
	}
	if calls != 1 {
		t.Fatalf("verification calls = %d, want 1", calls)
	}
}

func TestVerifyRootCATrustedKeepsStrictRegularUserCheck(t *testing.T) {
	verify := func(context.Context, string, string, string, string) error {
		return errors.New("not trusted")
	}
	for _, test := range []struct {
		name     string
		system   bool
		elevated bool
		keychain string
	}{
		{name: "regular user", system: true, elevated: false, keychain: systemKeychain},
		{name: "custom keychain", system: false, elevated: true, keychain: "/tmp/test.keychain-db"},
	} {
		t.Run(test.name, func(t *testing.T) {
			trusted := verifyRootCATrusted(
				context.Background(),
				"/tmp/ca.crt",
				test.keychain,
				test.system,
				test.elevated,
				verify,
			)
			if trusted {
				t.Fatal("verification failure must not be bypassed")
			}
		})
	}
}

func TestVerifyRootCATrustedAcceptsVerifiedCertificate(t *testing.T) {
	trusted := verifyRootCATrusted(
		context.Background(),
		"/tmp/ca.crt",
		"/tmp/test.keychain-db",
		false,
		false,
		func(context.Context, string, string, string, string) error { return nil },
	)
	if !trusted {
		t.Fatal("expected verified certificate to be trusted")
	}
}
