//go:build darwin

package assetdiscovery

import (
	"os"
	"os/exec"
	"os/user"
	"strings"
)

func platformHomeDirectories() []string {
	if os.Geteuid() != 0 {
		home, _ := os.UserHomeDir()
		return []string{home}
	}
	output, err := exec.Command("/usr/bin/stat", "-f", "%Su", "/dev/console").Output()
	if err != nil {
		return nil
	}
	username := strings.TrimSpace(string(output))
	if username == "" || username == "root" {
		return nil
	}
	account, err := user.Lookup(username)
	if err != nil {
		return nil
	}
	return []string{account.HomeDir}
}
