//go:build windows

package main

import (
	"os"
	"path/filepath"
	"strings"
)

// readHookToken loads the token shared with the Windows hook DLL. The hook adds
// it to every CONNECT request together with the client identity headers, which
// is how guard recognises processes whose sockets live in another network
// compartment (Chromium's sandboxed network service). The deployment writes the
// token file next to guard's state file.
func readHookToken(stateFile string) string {
	data, err := os.ReadFile(filepath.Join(filepath.Dir(stateFile), "hook.token"))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}
