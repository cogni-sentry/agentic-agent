package scanner

import "testing"

func TestParseAPTInstalledListExtractsVersionNotRepositoryTag(t *testing.T) {
	packages := parseAptList("qwen-code/stable,now 0.11.1 arm64 [installed]\n")
	if len(packages) != 1 || packages[0].Name != "qwen-code" ||
		packages[0].Version != "0.11.1" {
		t.Fatalf("APT packages = %#v", packages)
	}
}

func TestParseTabSeparatedPackageList(t *testing.T) {
	packages := parseTabSeparatedList("qwen-code\t0.11.1\nbroken line\n")
	if len(packages) != 1 || packages[0].Name != "qwen-code" ||
		packages[0].Version != "0.11.1" {
		t.Fatalf("tab packages = %#v", packages)
	}
}
