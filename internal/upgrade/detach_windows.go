//go:build windows

package upgrade

import "os/exec"

func configureDetached(command *exec.Cmd) {
	command.SysProcAttr = nil
}
