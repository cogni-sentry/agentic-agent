//go:build !windows

package scanner

import (
	"os"
	"path/filepath"
	"syscall"
)

const maxSymlinkHops = 40

func isCurrentProcessPrivileged() bool {
	return os.Geteuid() == 0 || os.Getuid() == 0
}

func trustedCommandDir() string {
	return "/"
}

func privilegedPlatformEnvVars() []string {
	env := make([]string, 0, 5)
	for _, key := range []string{"LANG", "LC_ALL", "LC_CTYPE", "TZ"} {
		if val := os.Getenv(key); val != "" {
			env = append(env, key+"="+val)
		}
	}
	// Prevent sudo-preserved user HOME from causing pip/npm/gem to load
	// user-controlled .pth, .npmrc, or .gemrc files as root.
	env = append(env, "HOME=/nonexistent")
	return env
}

func isExecutableFileForPolicy(path string, _ bool) bool {
	return isExecutableFile(path)
}

func isExecutableFile(path string) bool {
	info, err := os.Stat(path)
	if err != nil {
		return false
	}
	return info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0
}

func lookupExecutableInDirForPolicy(dir, command string, _ bool) (string, bool) {
	return lookupExecutableInDir(dir, command)
}

func lookupExecutableInDir(dir, command string) (string, bool) {
	candidate := filepath.Join(dir, command)
	if !isExecutableFile(candidate) {
		return "", false
	}
	abs, err := filepath.Abs(candidate)
	if err != nil {
		return candidate, true
	}
	return filepath.Clean(abs), true
}

// resolveAndValidatePrivilegedExecutable walks symlinks hop-by-hop, rejecting
// any intermediate symlink, ancestor directory, or final target that is inside
// a user home, not owned by root, or group/world writable.
func resolveAndValidatePrivilegedExecutable(absPath string, isUserHome func(string) bool) (string, bool) {
	current := filepath.Clean(absPath)
	for hop := 0; hop < maxSymlinkHops; hop++ {
		if isUserHome(current) {
			return "", false
		}
		if !ancestorsRootOwnedAndNotWritable(filepath.Dir(current)) {
			return "", false
		}
		linfo, err := os.Lstat(current)
		if err != nil {
			return "", false
		}
		if linfo.Mode()&os.ModeSymlink != 0 {
			if !isRootOwnedInfo(linfo) {
				return "", false
			}
			target, err := os.Readlink(current)
			if err != nil {
				return "", false
			}
			next, ok := resolveRelativeSymlinkTarget(current, target)
			if !ok {
				return "", false
			}
			current = next
			continue
		}
		if !linfo.Mode().IsRegular() || linfo.Mode().Perm()&0o111 == 0 {
			return "", false
		}
		if !isRootOwnedAndNotWritable(linfo) {
			return "", false
		}
		// Resolve any symlinked ancestor directories (e.g. /var -> /private/var)
		// and confirm the final canonical path is also trusted and outside homes.
		canonical, err := filepath.EvalSymlinks(current)
		if err != nil {
			return "", false
		}
		canonical = filepath.Clean(canonical)
		if isUserHome(canonical) {
			return "", false
		}
		if !ancestorsRootOwnedAndNotWritable(filepath.Dir(canonical)) {
			return "", false
		}
		finalInfo, err := os.Stat(canonical)
		if err != nil || !finalInfo.Mode().IsRegular() || finalInfo.Mode().Perm()&0o111 == 0 {
			return "", false
		}
		if !isRootOwnedAndNotWritable(finalInfo) {
			return "", false
		}
		return canonical, true
	}
	return "", false
}

func isTrustedPrivilegedDir(dir string) bool {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return false
	}
	abs = filepath.Clean(abs)
	if !ancestorsRootOwnedAndNotWritable(abs) {
		return false
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return false
	}
	return ancestorsRootOwnedAndNotWritable(filepath.Clean(resolved))
}

func ancestorsRootOwnedAndNotWritable(dir string) bool {
	return ancestorsRootOwnedAndNotWritableDepth(dir, 0)
}

func ancestorsRootOwnedAndNotWritableDepth(dir string, depth int) bool {
	if depth >= maxSymlinkHops {
		return false
	}
	current := filepath.Clean(dir)
	for {
		linfo, err := os.Lstat(current)
		if err != nil {
			return false
		}
		if linfo.Mode()&os.ModeSymlink != 0 {
			if !isRootOwnedInfo(linfo) {
				return false
			}
			target, err := os.Readlink(current)
			if err != nil {
				return false
			}
			if !filepath.IsAbs(target) {
				parent := filepath.Dir(current)
				if !ancestorsRootOwnedAndNotWritableDepth(parent, depth+1) {
					return false
				}
				resolvedTarget, ok := resolveRelativeSymlinkTarget(current, target)
				if !ok {
					return false
				}
				target = resolvedTarget
			}
			if !ancestorsRootOwnedAndNotWritableDepth(filepath.Clean(target), depth+1) {
				return false
			}
		} else {
			if !linfo.IsDir() || !isRootOwnedAndNotWritable(linfo) {
				return false
			}
		}
		parent := filepath.Dir(current)
		if parent == current {
			return true
		}
		current = parent
	}
}

// resolveRelativeSymlinkTarget resolves a symlink target against the canonical
// parent directory of linkPath (matching kernel resolution when linkPath sits
// inside a symlinked directory such as usrmerge /bin -> /usr/bin). Callers must
// validate filepath.Dir(linkPath) before calling this helper.
func resolveRelativeSymlinkTarget(linkPath, target string) (string, bool) {
	if filepath.IsAbs(target) {
		return filepath.Clean(target), true
	}
	baseDir, err := filepath.EvalSymlinks(filepath.Dir(linkPath))
	if err != nil {
		return "", false
	}
	return filepath.Clean(filepath.Join(baseDir, target)), true
}

func isRootOwnedAndNotWritable(info os.FileInfo) bool {
	if !isRootOwnedInfo(info) {
		return false
	}
	return info.Mode().Perm()&0o022 == 0
}

func isRootOwnedInfo(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	return stat.Uid == 0
}

// openRegularFileNonBlocking opens path with O_NONBLOCK and O_NOFOLLOW so
// neither a swapped-in FIFO nor a final-component symlink swap can block or
// escape the validated home boundary.
func openRegularFileNonBlocking(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, os.ErrInvalid
	}
	return f, nil
}
