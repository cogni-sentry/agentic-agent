//go:build windows

package scanner

import (
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// trustedInstallerSID is the well-known fixed Windows SID for NT SERVICE\TrustedInstaller.
const trustedInstallerSID = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"

func isCurrentProcessPrivileged() bool {
	token := windows.GetCurrentProcessToken()
	if token.IsElevated() {
		return true
	}
	if user, err := token.GetTokenUser(); err == nil && user != nil && user.User.Sid != nil {
		for _, wellKnown := range []windows.WELL_KNOWN_SID_TYPE{
			windows.WinLocalSystemSid,
			windows.WinLocalServiceSid,
			windows.WinNetworkServiceSid,
		} {
			if sid, sidErr := windows.CreateWellKnownSid(wellKnown); sidErr == nil && user.User.Sid.Equals(sid) {
				return true
			}
		}
	}
	// Pass Token(0) (NULL) so CheckTokenMembership impersonates the calling
	// process/thread token instead of failing with ERROR_NO_IMPERSONATION_TOKEN
	// on the primary pseudo-handle.
	if adminSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid); err == nil {
		if member, memErr := windows.Token(0).IsMember(adminSID); memErr == nil && member {
			return true
		}
	}
	return false
}

func trustedCommandDir() string {
	if sysDir, err := windows.GetSystemWindowsDirectory(); err == nil && strings.TrimSpace(sysDir) != "" {
		return filepath.Clean(sysDir)
	}
	if sysRoot := strings.TrimSpace(os.Getenv("SystemRoot")); sysRoot != "" {
		return filepath.Clean(sysRoot)
	}
	return `C:\Windows`
}

const defaultWindowsPathExt = ".COM;.EXE;.BAT;.CMD"

var privilegedWindowsPathExts = []string{".COM", ".EXE", ".BAT", ".CMD"}

// privilegedPlatformEnvVars constructs Windows system variables from Win32 API
// system roots rather than inheriting potentially spoofed ComSpec/PATHEXT/
// SystemRoot values from a caller shell.
func privilegedPlatformEnvVars() []string {
	sysDir := trustedCommandDir()
	env := []string{
		"SystemRoot=" + sysDir,
		"WINDIR=" + sysDir,
		"ComSpec=" + filepath.Join(sysDir, "System32", "cmd.exe"),
		"PATHEXT=" + defaultWindowsPathExt,
	}
	if vol := filepath.VolumeName(sysDir); vol != "" {
		env = append(env, "SystemDrive="+vol)
	}
	for _, key := range []string{"OS", "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE"} {
		if val := os.Getenv(key); val != "" {
			env = append(env, key+"="+val)
		}
	}
	return env
}

func isExecutableFile(path string) bool {
	return isExecutableFileForPolicy(path, false)
}

func isExecutableFileForPolicy(path string, privileged bool) bool {
	info, err := os.Stat(path)
	if err != nil || info.IsDir() || !info.Mode().IsRegular() {
		return false
	}
	return hasWindowsExecutableExt(path, privileged)
}

func lookupExecutableInDir(dir, command string) (string, bool) {
	return lookupExecutableInDirForPolicy(dir, command, false)
}

func lookupExecutableInDirForPolicy(dir, command string, privileged bool) (string, bool) {
	// Only treat command as already having an executable extension if its
	// extension is in PATHEXT; dotted names like "python3.12" must still probe
	// PATHEXT suffixes (e.g. "python3.12.exe").
	if hasWindowsExecutableExt(command, privileged) {
		candidate := filepath.Join(dir, command)
		if isExecutableFileForPolicy(candidate, privileged) {
			if abs, err := filepath.Abs(candidate); err == nil {
				return filepath.Clean(abs), true
			}
			return candidate, true
		}
		return "", false
	}
	for _, ext := range windowsPathExts(privileged) {
		candidate := filepath.Join(dir, command+ext)
		if isExecutableFileForPolicy(candidate, privileged) {
			if abs, err := filepath.Abs(candidate); err == nil {
				return filepath.Clean(abs), true
			}
			return candidate, true
		}
	}
	return "", false
}

func resolveAndValidatePrivilegedExecutable(absPath string, isUserHome func(string) bool) (string, bool) {
	if isUserHome(absPath) || !isWithinTrustedWindowsRoot(absPath) || isInWindowsTempDir(absPath) {
		return "", false
	}
	resolved, err := filepath.EvalSymlinks(absPath)
	if err != nil {
		return "", false
	}
	resolved, err = filepath.Abs(resolved)
	if err != nil {
		return "", false
	}
	resolved = filepath.Clean(resolved)
	if isUserHome(resolved) || !isWithinTrustedWindowsRoot(resolved) || isInWindowsTempDir(resolved) {
		return "", false
	}
	if !isExecutableFileForPolicy(resolved, true) {
		return "", false
	}
	if !isWindowsACLRestrictedToAdmins(resolved) ||
		!windowsAncestorsRestrictedToAdmins(filepath.Dir(resolved)) ||
		!windowsAncestorsRestrictedToAdmins(filepath.Dir(absPath)) {
		return "", false
	}
	return resolved, true
}

func isTrustedPrivilegedDir(dir string) bool {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return false
	}
	abs = filepath.Clean(abs)
	if !isWithinTrustedWindowsRoot(abs) || isInWindowsTempDir(abs) {
		return false
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return false
	}
	resolved = filepath.Clean(resolved)
	return isWithinTrustedWindowsRoot(resolved) &&
		!isInWindowsTempDir(resolved) &&
		windowsAncestorsRestrictedToAdmins(abs) &&
		windowsAncestorsRestrictedToAdmins(resolved)
}

func windowsAncestorsRestrictedToAdmins(dir string) bool {
	current := filepath.Clean(dir)
	for {
		if !isWindowsACLRestrictedToAdmins(current) {
			return false
		}
		if isTrustedWindowsRootExact(current) {
			return true
		}
		parent := filepath.Dir(current)
		if parent == current {
			return false
		}
		current = parent
	}
}

func isTrustedWindowsRootExact(path string) bool {
	for _, root := range trustedWindowsRoots() {
		if strings.EqualFold(filepath.Clean(path), filepath.Clean(root)) {
			return true
		}
	}
	return false
}

func isWithinTrustedWindowsRoot(path string) bool {
	for _, root := range trustedWindowsRoots() {
		if pathWithinDirectory(path, root) {
			return true
		}
	}
	return false
}

// trustedWindowsRoots resolves canonical Windows OS and Program Files roots
// through Win32 APIs rather than trusting spoofable environment variables.
func trustedWindowsRoots() []string {
	var candidates []string
	if sysDir, err := windows.GetSystemWindowsDirectory(); err == nil && strings.TrimSpace(sysDir) != "" {
		candidates = append(candidates, sysDir)
	} else {
		candidates = append(candidates, os.Getenv("SystemRoot"), os.Getenv("WINDIR"))
	}
	if pf, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0); err == nil && strings.TrimSpace(pf) != "" {
		candidates = append(candidates, pf)
	} else {
		candidates = append(candidates, os.Getenv("ProgramFiles"))
	}
	if pf86, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFilesX86, 0); err == nil && strings.TrimSpace(pf86) != "" {
		candidates = append(candidates, pf86)
	} else {
		candidates = append(candidates, os.Getenv("ProgramFiles(x86)"))
	}

	seen := make(map[string]bool, len(candidates))
	roots := make([]string, 0, len(candidates))
	for _, candidate := range candidates {
		candidate = strings.TrimSpace(candidate)
		if candidate == "" {
			continue
		}
		cleaned := filepath.Clean(candidate)
		key := strings.ToLower(cleaned)
		if seen[key] {
			continue
		}
		seen[key] = true
		roots = append(roots, cleaned)
	}
	return roots
}

func isInWindowsTempDir(path string) bool {
	candidates := []string{os.Getenv("TEMP"), os.Getenv("TMP")}
	if sysDir, err := windows.GetSystemWindowsDirectory(); err == nil && strings.TrimSpace(sysDir) != "" {
		candidates = append(candidates, filepath.Join(sysDir, "Temp"))
	} else if sysRoot := strings.TrimSpace(os.Getenv("SystemRoot")); sysRoot != "" {
		candidates = append(candidates, filepath.Join(sysRoot, "Temp"))
	}
	for _, candidate := range candidates {
		candidate = strings.TrimSpace(candidate)
		if candidate != "" && pathWithinDirectory(path, candidate) {
			return true
		}
	}
	return false
}

// isWindowsACLRestrictedToAdmins enforces an allowlist on both the object's
// owner and every write/delete/ACL-modifying ALLOW ACE. Only SYSTEM,
// BUILTIN\Administrators, and NT SERVICE\TrustedInstaller may own or modify a
// binary (or any of its ancestor directories) executed by a privileged scan.
func isWindowsACLRestrictedToAdmins(path string) bool {
	sd, err := windows.GetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil {
		return false
	}
	trustedSIDs := trustedAdminSIDs()
	if len(trustedSIDs) == 0 {
		return false
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || !sidInAllowlist(owner, trustedSIDs) {
		return false
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return false
	}

	// FILE_DELETE_CHILD (0x00000040 in winnt.h) is not exported by x/sys/windows.
	const fileDeleteChildMask = 0x00000040
	const writeOrModifyMask = windows.FILE_WRITE_DATA |
		windows.FILE_APPEND_DATA |
		windows.FILE_WRITE_ATTRIBUTES |
		windows.FILE_WRITE_EA |
		fileDeleteChildMask |
		windows.DELETE |
		windows.WRITE_DAC |
		windows.WRITE_OWNER |
		windows.GENERIC_WRITE |
		windows.GENERIC_ALL

	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil || ace == nil {
			return false
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			continue
		}
		// Inherit-only ACEs (such as the default `CREATOR OWNER:(OI)(CI)(IO)(F)`
		// template on C:\Program Files and C:\Windows) do not grant access on
		// the directory itself; any permissions inherited onto an actual child
		// file or directory appear as effective ACEs with the real user SID.
		if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 {
			continue
		}
		if ace.Mask&writeOrModifyMask == 0 {
			continue
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !sidInAllowlist(sid, trustedSIDs) {
			return false
		}
	}
	return true
}

func trustedAdminSIDs() []*windows.SID {
	sids := make([]*windows.SID, 0, 3)
	for _, sidType := range []windows.WELL_KNOWN_SID_TYPE{
		windows.WinLocalSystemSid,
		windows.WinBuiltinAdministratorsSid,
	} {
		if sid, err := windows.CreateWellKnownSid(sidType); err == nil && sid != nil {
			sids = append(sids, sid)
		}
	}
	if tiSID, err := windows.StringToSid(trustedInstallerSID); err == nil && tiSID != nil {
		sids = append(sids, tiSID)
	}
	return sids
}

func sidInAllowlist(sid *windows.SID, allowlist []*windows.SID) bool {
	if sid == nil {
		return false
	}
	for _, allowed := range allowlist {
		if sid.Equals(allowed) {
			return true
		}
	}
	return false
}

func hasWindowsExecutableExt(path string, privileged bool) bool {
	ext := strings.ToLower(filepath.Ext(path))
	if ext == "" {
		return false
	}
	for _, allowed := range windowsPathExts(privileged) {
		if strings.EqualFold(ext, allowed) {
			return true
		}
	}
	return false
}

func windowsPathExts(privileged bool) []string {
	if privileged {
		return privilegedWindowsPathExts
	}
	raw := strings.TrimSpace(os.Getenv("PATHEXT"))
	if raw == "" {
		raw = defaultWindowsPathExt
	}
	parts := strings.Split(raw, ";")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part != "" {
			if !strings.HasPrefix(part, ".") {
				part = "." + part
			}
			out = append(out, part)
		}
	}
	return out
}

func openRegularFileNonBlocking(path string) (*os.File, error) {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil, os.ErrInvalid
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	openedInfo, err := f.Stat()
	if err != nil || !openedInfo.Mode().IsRegular() {
		_ = f.Close()
		return nil, os.ErrInvalid
	}
	return f, nil
}
