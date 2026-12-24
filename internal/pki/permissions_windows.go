//go:build windows

package pki

import (
	"fmt"
	"os/exec"
	"strings"

	"golang.org/x/sys/windows"
)

func restrictPrivateFile(path string) error {
	// os.Chmod only changes the read-only attribute on Windows and can fail
	// when an elevated installer has a read-only ACL on an existing key.
	// Set an explicit DACL instead: only SYSTEM, Administrators and the user
	// managing this terminal can access private key material.
	grants := []string{
		"*S-1-5-18:(F)",     // NT AUTHORITY\SYSTEM
		"*S-1-5-32-544:(F)", // BUILTIN\Administrators
	}
	if user, err := windows.GetCurrentProcessToken().GetTokenUser(); err == nil &&
		user != nil && user.User.Sid != nil {
		sid := user.User.Sid.String()
		if !strings.EqualFold(sid, "S-1-5-18") &&
			!strings.EqualFold(sid, "S-1-5-32-544") {
			grants = append(grants, "*"+sid+":(F)")
		}
	}
	arguments := []string{path, "/inheritance:r", "/grant:r"}
	arguments = append(arguments, grants...)
	output, err := exec.Command("icacls", arguments...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("apply private-key ACL: %w: %s", err, strings.TrimSpace(string(output)))
	}
	return nil
}
