package assetdiscovery

import (
	"reflect"
	"testing"
)

func TestParseLinuxUserHomes(t *testing.T) {
	passwd := stringsJoin(
		"root:x:0:0:root:/root:/bin/bash",
		"service:x:999:999:service:/var/lib/service:/usr/sbin/nologin",
		"alice:x:1000:1000:Alice:/home/alice:/bin/bash",
		"bob:x:1001:1001:Bob:/home/bob:/bin/zsh",
		"nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin",
		"duplicate:x:1002:1002:Duplicate:/home/alice:/bin/bash",
	)
	got := parseLinuxUserHomes(passwd, func(path string) bool {
		return path == "/home/alice" || path == "/home/bob"
	})
	want := []string{"/home/alice", "/home/bob"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("home directories = %#v, want %#v", got, want)
	}
}

func stringsJoin(lines ...string) string {
	result := ""
	for _, line := range lines {
		result += line + "\n"
	}
	return result
}
