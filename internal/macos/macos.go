package macos

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"agentic-agent/internal/pki"
)

const systemKeychain = "/Library/Keychains/System.keychain"

// TrustOptions describe how a root certificate is installed. System scope
// requires an administrator prompt. A custom keychain is useful for isolated
// integration tests and does not modify the host's trust settings.
type TrustOptions struct {
	CertificatePath string
	Keychain        string
	System          bool
	Prompt          bool
}

type RemoveTrustOptions struct {
	CertificatePath string
	Keychain        string
	System          bool
	Prompt          bool
}

func InstallRootCA(ctx context.Context, options TrustOptions) error {
	if err := validateCertificatePath(options.CertificatePath); err != nil {
		return err
	}
	args := []string{"add-trusted-cert", "-r", "trustRoot", "-p", "ssl"}
	if options.System {
		args = append(args, "-d", "-k", systemKeychain)
	} else if options.Keychain != "" {
		args = append(args, "-k", options.Keychain)
	}
	args = append(args, options.CertificatePath)

	if options.System && options.Prompt {
		return RunAdministrator(ctx, append([]string{"/usr/bin/security"}, args...))
	}
	return runCommand(ctx, "/usr/bin/security", args...)
}

// RootCATrusted reports whether the exact certificate is already present and
// verified in the requested trust store. Package scripts are non-interactive,
// so an idempotent upgrade must not rewrite an existing system trust setting.
func RootCATrusted(ctx context.Context, options TrustOptions) (bool, error) {
	if err := validateCertificatePath(options.CertificatePath); err != nil {
		return false, err
	}
	certificate, err := pki.ReadCertificate(options.CertificatePath)
	if err != nil {
		return false, err
	}
	fingerprint := strings.ToLower(pki.CertificateSHA1(certificate))
	keychain := options.Keychain
	findArgs := []string{"find-certificate", "-a", "-Z", "-p"}
	if options.System {
		keychain = systemKeychain
	}
	if keychain != "" {
		findArgs = append(findArgs, keychain)
	}
	present, err := certificatePresent(ctx, fingerprint, findArgs)
	if err != nil || !present {
		return false, err
	}
	return verifyRootCATrusted(
		ctx,
		options.CertificatePath,
		keychain,
		options.System,
		os.Geteuid() == 0,
		VerifyRootCA,
	), nil
}

// verifyRootCATrusted keeps the strict keychain verification for the normal
// path. Non-interactive package scripts run guard install as root, whose
// Security session cannot resolve System.keychain trust through verify-cert
// and reports CSSMERR_TP_NOT_TRUSTED. In that context, a fingerprint match in
// System.keychain means a previous install or upgrade already wrote the trust
// setting; retrying would only fail with an authorization prompt that cannot be
// presented. The install manifest records the exact certificate fingerprint,
// and the package postinstall separately validates the System.keychain entry.
func verifyRootCATrusted(
	ctx context.Context,
	certificatePath string,
	keychain string,
	system bool,
	elevated bool,
	verify func(context.Context, string, string, string, string) error,
) bool {
	if err := verify(ctx, certificatePath, "", "", keychain); err == nil {
		return true
	}
	return system && elevated && keychain == systemKeychain
}

// RemoveRootCA removes only the certificate whose SHA-1 fingerprint matches
// the supplied PEM file. This avoids deleting another CA with the same name.
func RemoveRootCA(ctx context.Context, options RemoveTrustOptions) (bool, error) {
	certificate, err := pki.ReadCertificate(options.CertificatePath)
	if err != nil {
		return false, err
	}
	fingerprint := strings.ToLower(pki.CertificateSHA1(certificate))
	findArgs := []string{"find-certificate", "-a", "-Z", "-p"}
	keychain := options.Keychain
	if options.System {
		keychain = systemKeychain
	}
	if keychain != "" {
		findArgs = append(findArgs, keychain)
	}
	found, err := certificatePresent(ctx, fingerprint, findArgs)
	if err != nil {
		return false, err
	}
	if !found {
		return false, nil
	}

	deleteArgs := []string{"delete-certificate", "-Z", fingerprint}
	if keychain != "" {
		deleteArgs = append(deleteArgs, keychain)
	}
	if options.System && options.Prompt {
		return true, RunAdministrator(ctx, append([]string{"/usr/bin/security"}, deleteArgs...))
	}
	return true, runCommand(ctx, "/usr/bin/security", deleteArgs...)
}

func VerifyRootCA(
	ctx context.Context,
	certificatePath string,
	leafPath string,
	host string,
	keychain string,
) error {
	if err := validateCertificatePath(certificatePath); err != nil {
		return err
	}
	args := []string{"verify-cert", "-c", certificatePath, "-p", "ssl", "-L"}
	if leafPath != "" {
		if err := validateCertificatePath(leafPath); err != nil {
			return err
		}
		args[2] = leafPath
		args = append(args, "-r", certificatePath)
	}
	if host != "" {
		args = append(args, "-n", host)
	}
	if keychain != "" {
		args = append(args, "-k", keychain)
	}
	return runCommand(ctx, "/usr/bin/security", args...)
}

// RunAdministrator invokes SecurityAgent through osascript. The command is
// passed as an AppleScript argument rather than interpolated into the script.
func RunAdministrator(ctx context.Context, command []string) error {
	if len(command) == 0 {
		return errors.New("administrator command is required")
	}
	argv, err := AdministratorCommand(command)
	if err != nil {
		return err
	}
	return runCommand(ctx, argv[0], argv[1:]...)
}

func AdministratorCommand(command []string) ([]string, error) {
	script := "on run argv\n" +
		"do shell script (item 1 of argv) with administrator privileges\n" +
		"end run"
	commandLine, err := shellJoin(command)
	if err != nil {
		return nil, err
	}
	return []string{"osascript", "-e", script, "--", commandLine}, nil
}

func Confirm(question string) (bool, error) {
	if strings.TrimSpace(question) == "" {
		return false, errors.New("confirmation question is required")
	}
	script := "button returned of (display dialog (item 1 of argv) " +
		"buttons {\"Cancel\", \"Allow\"} default button \"Allow\" " +
		"with title \"AgenticGuard\")"
	output, err := exec.Command("/usr/bin/osascript", "-e", "on run argv\n"+
		script+"\nend run", "--", question).Output()
	if err != nil {
		var exitError *exec.ExitError
		if errors.As(err, &exitError) {
			return false, nil
		}
		return false, err
	}
	return strings.TrimSpace(string(output)) == "Allow", nil
}

func CreateIsolatedKeychain(ctx context.Context, path, password string) error {
	if path == "" {
		return errors.New("keychain path is required")
	}
	_ = os.Remove(path)
	if err := runCommand(ctx, "/usr/bin/security", "create-keychain", "-p", password, path); err != nil {
		return err
	}
	return runCommand(ctx, "/usr/bin/security", "unlock-keychain", "-p", password, path)
}

func DeleteIsolatedKeychain(ctx context.Context, path string) error {
	if path == "" {
		return nil
	}
	return runCommand(ctx, "/usr/bin/security", "delete-keychain", path)
}

func certificatePresent(ctx context.Context, fingerprint string, arguments []string) (bool, error) {
	command := exec.CommandContext(ctx, "/usr/bin/security", arguments...)
	var stdout bytes.Buffer
	command.Stdout = &stdout
	command.Stderr = &bytes.Buffer{}
	err := command.Run()
	if err != nil {
		var exitError *exec.ExitError
		if errors.As(err, &exitError) && exitError.ExitCode() == 44 {
			return false, nil
		}
		return false, fmt.Errorf("security find-certificate: %w", err)
	}
	normalized := strings.NewReplacer(" ", "", ":", "", "\n", "", "\r", "", "\t", "")
	output := strings.ToLower(normalized.Replace(stdout.String()))
	return strings.Contains(output, strings.ToLower(fingerprint)), nil
}

func validateCertificatePath(path string) error {
	if path == "" {
		return errors.New("certificate path is required")
	}
	if !filepath.IsAbs(path) {
		return errors.New("certificate path must be absolute")
	}
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("stat certificate: %w", err)
	}
	if !info.Mode().IsRegular() {
		return errors.New("certificate path is not a regular file")
	}
	return nil
}

func shellJoin(command []string) (string, error) {
	if len(command) == 0 {
		return "", errors.New("command is required")
	}
	quoted := make([]string, 0, len(command))
	for _, argument := range command {
		if strings.ContainsAny(argument, "\x00\r\n") {
			return "", errors.New("command argument contains an unsupported control character")
		}
		quoted = append(quoted, "'"+strings.ReplaceAll(argument, "'", "'\"'\"'")+"'")
	}
	return strings.Join(quoted, " "), nil
}

func runCommand(ctx context.Context, name string, arguments ...string) error {
	command := exec.CommandContext(ctx, name, arguments...)
	output, err := command.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s failed: %w: %s", name, err, strings.TrimSpace(string(output)))
	}
	return nil
}
