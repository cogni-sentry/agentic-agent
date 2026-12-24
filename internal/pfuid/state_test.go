package pfuid

import "testing"

func TestParseOriginalDestination(t *testing.T) {
	output := []byte(`
all tcp 127.0.0.1:54321 -> 127.0.0.1:18082       ESTABLISHED:ESTABLISHED
all tcp 127.0.0.1:18082 <- 127.0.0.1:54321       ESTABLISHED:ESTABLISHED
all tcp 127.0.0.1:54321 (192.0.2.10:50123) -> 203.0.113.9:443       ESTABLISHED:ESTABLISHED
all tcp ::1[18082] <- ::1[59697]       TIME_WAIT:TIME_WAIT
all tcp ::1[59697] -> ::1[9905]       TIME_WAIT:TIME_WAIT
ALL tcp 127.0.0.2:18082 <- 203.0.113.20:443 <- 192.0.2.10:63543       CLOSED:SYN_SENT
ALL tcp 127.0.0.2:18082 <- 127.0.0.1:7890 <- 127.0.0.1:62627       TIME_WAIT:TIME_WAIT
ALL tcp [::1]:18082 <- 2001:db8::10[443] <- 2001:db8::20[55321]       SYN_SENT:SYN_SENT
`)
	target, err := ParseOriginalDestination(output, "192.0.2.10", 50123)
	if err != nil {
		t.Fatal(err)
	}
	if target != "203.0.113.9:443" {
		t.Fatalf("target = %q", target)
	}
	target, err = ParseOriginalDestination(output, "::1", 59697)
	if err != nil {
		t.Fatal(err)
	}
	if target != "[::1]:9905" {
		t.Fatalf("IPv6 loopback target = %q", target)
	}
	target, err = ParseOriginalDestination(output, "192.0.2.10", 63543)
	if err != nil {
		t.Fatal(err)
	}
	if target != "203.0.113.20:443" {
		t.Fatalf("redirected public target = %q", target)
	}
	target, err = ParseOriginalDestination(output, "127.0.0.1", 62627)
	if err != nil {
		t.Fatal(err)
	}
	if target != "127.0.0.1:7890" {
		t.Fatalf("redirected local proxy target = %q", target)
	}
	target, err = ParseOriginalDestination(output, "2001:db8::20", 55321)
	if err != nil {
		t.Fatal(err)
	}
	if target != "[2001:db8::10]:443" {
		t.Fatalf("redirected IPv6 target = %q", target)
	}
}

func TestParseOriginalSourceFromSourceNATState(t *testing.T) {
	output := []byte(`
ALL tcp 10.20.30.40:63556 -> 192.0.2.10:40790 -> 203.0.113.20:443       ESTABLISHED:ESTABLISHED
ALL tcp 127.0.0.2:18082 <- 203.0.113.20:443 <- 192.0.2.10:40790       ESTABLISHED:ESTABLISHED
ALL tcp [fd00:177::20]:63556 -> [fd00:177::10]:40790 -> [fd00:177::30]:443       ESTABLISHED:ESTABLISHED
`)
	source, err := ParseOriginalSource(output, "192.0.2.10", 40790)
	if err != nil {
		t.Fatal(err)
	}
	if source != "10.20.30.40:63556" {
		t.Fatalf("source = %q", source)
	}
	source, err = ParseOriginalSource(output, "fd00:177::10", 40790)
	if err != nil {
		t.Fatal(err)
	}
	if source != "[fd00:177::20]:63556" {
		t.Fatalf("IPv6 source = %q", source)
	}
}
