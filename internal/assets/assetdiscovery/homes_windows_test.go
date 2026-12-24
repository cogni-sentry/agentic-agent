//go:build windows

package assetdiscovery

import "testing"

func TestWindowsProfileFilterExcludesSystemAndSharedProfiles(t *testing.T) {
	for _, path := range []string{
		`C:\Users\Public`,
		`C:\Users\Default`,
		`C:\Windows\system32\config\systemprofile`,
		`C:\Windows\ServiceProfiles\LocalService`,
		`C:\Windows\ServiceProfiles\NetworkService`,
		`C:\Windows\ServiceProfiles\ksnproxy`,
	} {
		if !isSystemOrSharedProfile(path) {
			t.Errorf("system profile accepted: %s", path)
		}
	}
	for _, path := range []string{
		`C:\Users\Administrator`,
		`D:\MyConfiguration\TCLXUSER`,
	} {
		if isSystemOrSharedProfile(path) {
			t.Errorf("interactive profile rejected: %s", path)
		}
	}
}
