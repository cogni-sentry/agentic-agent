//go:build darwin

package macos

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"agentic-agent/internal/pki"
)

// SystemRootCATrustStatus is the runtime view of the exact terminal CA in the
// macOS System keychain. It is intentionally separate from installation
// helpers: a package transaction may treat a fingerprint match as sufficient
// to avoid a non-interactive authorization prompt, while a running Guard must
// verify the effective SSL trust before continuing MITM interception.
type SystemRootCATrustStatus struct {
	Present bool
	Trusted bool
}

// CheckSystemRootCATrust verifies the certificate currently used by
// AgenticGuard. The Security command is evaluated as the signed-in user when
// Guard runs as root because a root LaunchDaemon can lack the Security session
// required to resolve System.keychain trust settings.
func CheckSystemRootCATrust(
	ctx context.Context,
	certificatePath string,
) (SystemRootCATrustStatus, error) {
	if err := validateCertificatePath(certificatePath); err != nil {
		return SystemRootCATrustStatus{}, err
	}
	certificate, err := pki.ReadCertificate(certificatePath)
	if err != nil {
		return SystemRootCATrustStatus{}, err
	}
	fingerprint := strings.ToLower(pki.CertificateSHA1(certificate))
	present, err := certificatePresent(
		ctx,
		fingerprint,
		[]string{"find-certificate", "-a", "-Z", "-p", systemKeychain},
	)
	if err != nil {
		return SystemRootCATrustStatus{}, err
	}
	if !present {
		return SystemRootCATrustStatus{Present: false, Trusted: false}, nil
	}

	direct := func() error {
		return VerifyRootCA(ctx, certificatePath, "", "", systemKeychain)
	}
	consoleUser := func() error {
		return verifyRootCAAsConsoleUser(ctx, certificatePath)
	}
	err = verifyRuntimeRootCA(os.Geteuid() == 0, direct, consoleUser)
	return SystemRootCATrustStatus{Present: true, Trusted: err == nil}, err
}

func verifyRuntimeRootCA(
	elevated bool,
	direct func() error,
	consoleUser func() error,
) error {
	directErr := direct()
	if directErr == nil {
		return nil
	}
	if !elevated {
		return directErr
	}
	if consoleErr := consoleUser(); consoleErr == nil {
		return nil
	} else {
		return errors.Join(directErr, consoleErr)
	}
}

func verifyRootCAAsConsoleUser(ctx context.Context, certificatePath string) error {
	certificatePEM, err := os.ReadFile(certificatePath)
	if err != nil {
		return fmt.Errorf("read MITM CA for console verification: %w", err)
	}
	uid, err := darwinConsoleUserID(ctx)
	if err != nil {
		return err
	}
	directory, err := os.MkdirTemp("/tmp", "agenticguard-ca-health-")
	if err != nil {
		return fmt.Errorf("create public CA verification directory: %w", err)
	}
	defer os.RemoveAll(directory)
	if err := os.Chmod(directory, 0o755); err != nil {
		return fmt.Errorf("expose public CA verification directory: %w", err)
	}
	publicCertificate := filepath.Join(directory, "local-mitm-ca.crt")
	if err := os.WriteFile(publicCertificate, certificatePEM, 0o644); err != nil {
		return fmt.Errorf("write public CA verification copy: %w", err)
	}
	command := exec.CommandContext(
		ctx,
		"/bin/launchctl",
		"asuser",
		strconv.Itoa(uid),
		"/usr/bin/security",
		"verify-cert",
		"-c",
		publicCertificate,
		"-p",
		"ssl",
		"-l",
		"-L",
		"-k",
		systemKeychain,
	)
	output, err := command.CombinedOutput()
	if err != nil {
		return fmt.Errorf(
			"console-user system CA verification failed: %w: %s",
			err,
			strings.TrimSpace(string(output)),
		)
	}
	return nil
}

func darwinConsoleUserID(ctx context.Context) (int, error) {
	output, err := exec.CommandContext(ctx, "/usr/bin/stat", "-f", "%u", "/dev/console").Output()
	if err != nil {
		return 0, fmt.Errorf("read console user: %w", err)
	}
	uid, err := strconv.Atoi(strings.TrimSpace(string(output)))
	if err != nil || uid <= 0 {
		return 0, fmt.Errorf("console user is unavailable: %q", strings.TrimSpace(string(output)))
	}
	return uid, nil
}
