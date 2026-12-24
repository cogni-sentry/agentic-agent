package pfuid

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

type CommandRunner func(ctx context.Context, name string, arguments []string, stdin string) ([]byte, error)

type ManagerConfig struct {
	Anchor     string
	PFCTL      string
	Sysctl     string
	Runner     CommandRunner
	EnableIPv6 bool
	Geteuid    func() int
	// RedirectIPv4 is the dedicated loopback destination used by PF
	// redirection. Non-127.0.0.1 values allow state cleanup to target only
	// AgenticGuard-created states.
	RedirectIPv4 string
}

type Manager struct {
	config      ManagerConfig
	token       uint64
	forwardIPv4 bool
	forwardIPv6 bool
	closeOnce   sync.Once
	closeErr    error
}

func NewManager(config ManagerConfig) (*Manager, error) {
	if !validAnchor(config.Anchor) {
		return nil, fmt.Errorf("invalid PF anchor %q", config.Anchor)
	}
	if config.PFCTL == "" {
		config.PFCTL = "/sbin/pfctl"
	}
	if config.Sysctl == "" {
		config.Sysctl = "/usr/sbin/sysctl"
	}
	if config.Runner == nil {
		config.Runner = runCommand
	}
	if config.Geteuid == nil {
		config.Geteuid = os.Geteuid
	}
	return &Manager{config: config}, nil
}

func (manager *Manager) Apply(ctx context.Context, rules string) error {
	if manager.config.Geteuid() != 0 {
		return errors.New("loading network-wide PF rules requires root")
	}
	if strings.TrimSpace(rules) == "" {
		return errors.New("PF rules are required")
	}
	if output, err := manager.config.Runner(ctx, manager.config.PFCTL, []string{"-n", "-a", manager.config.Anchor, "-f", "-"}, rules); err != nil {
		return fmt.Errorf("validate PF rules: %w: %s", err, strings.TrimSpace(string(output)))
	}
	if err := manager.ensureParentAnchor(ctx); err != nil {
		return err
	}
	if err := manager.enableForwarding(ctx); err != nil {
		_ = manager.Close(context.Background())
		return err
	}
	if _, err := manager.config.Runner(ctx, manager.config.PFCTL, []string{"-a", manager.config.Anchor, "-f", "-"}, rules); err != nil {
		_ = manager.Close(context.Background())
		return fmt.Errorf("load PF anchor: %w", err)
	}
	output, err := manager.config.Runner(ctx, manager.config.PFCTL, []string{"-E"}, "")
	if err != nil {
		_ = manager.Close(context.Background())
		return fmt.Errorf("enable PF: %w", err)
	}
	token, err := parsePFToken(output)
	if err != nil {
		_ = manager.Close(context.Background())
		return err
	}
	manager.token = token
	active, err := manager.RulesActive(ctx)
	if err != nil {
		_ = manager.Close(context.Background())
		return fmt.Errorf("verify loaded PF rules: %w", err)
	}
	if !active {
		_ = manager.Close(context.Background())
		return errors.New("PF accepted the rule load but the managed anchor is not active")
	}
	return nil
}

func (manager *Manager) UpdateRules(ctx context.Context, rules string) error {
	if manager.config.Geteuid() != 0 {
		return errors.New("updating network-wide PF rules requires root")
	}
	if output, err := manager.config.Runner(ctx, manager.config.PFCTL, []string{"-n", "-a", manager.config.Anchor, "-f", "-"}, rules); err != nil {
		return fmt.Errorf("validate PF rules: %w: %s", err, strings.TrimSpace(string(output)))
	}
	if _, err := manager.config.Runner(ctx, manager.config.PFCTL, []string{"-a", manager.config.Anchor, "-f", "-"}, rules); err != nil {
		return fmt.Errorf("load PF anchor: %w", err)
	}
	active, err := manager.RulesActive(ctx)
	if err != nil {
		return fmt.Errorf("verify updated PF rules: %w", err)
	}
	if !active {
		return errors.New("PF accepted the update but the managed anchor is not active")
	}
	return nil
}

// RulesActive verifies the macOS parent anchor reference plus both managed
// child-anchor rule tables. PF stores redirections separately from filter
// rules; checking only -sr can report healthy interception while rdr was
// removed, leaving all traffic on the native path without a recorded downgrade.
func (manager *Manager) RulesActive(ctx context.Context) (bool, error) {
	output, err := manager.config.Runner(ctx, manager.config.PFCTL, []string{"-sr"}, "")
	if err != nil {
		return false, fmt.Errorf("inspect PF main ruleset: %w", err)
	}
	if !pfMainRulesReferenceAppleAnchors(output) {
		return false, nil
	}
	output, err = manager.config.Runner(
		ctx,
		manager.config.PFCTL,
		[]string{"-a", manager.config.Anchor, "-sr"},
		"",
	)
	if err != nil {
		return false, fmt.Errorf("inspect PF anchor: %w", err)
	}
	if !hasPFAnchorRules(output) {
		return false, nil
	}
	output, err = manager.config.Runner(
		ctx,
		manager.config.PFCTL,
		[]string{"-a", manager.config.Anchor, "-sn"},
		"",
	)
	if err != nil {
		return false, fmt.Errorf("inspect PF anchor redirection rules: %w", err)
	}
	return hasPFAnchorRules(output), nil
}

// pfctl writes these diagnostics to stdout even when the requested anchor is
// empty. Treating that output as a rule makes drift detection permanently
// blind: Guard reports ready while the kernel has no interception rules.
func hasPFAnchorRules(output []byte) bool {
	for _, line := range strings.Split(string(output), "\n") {
		line = strings.TrimSpace(line)
		if line == "" ||
			line == "No ALTQ support in kernel" ||
			line == "ALTQ related functions disabled" {
			continue
		}
		return true
	}
	return false
}

// RestoreRules repairs a missing parent reference and reloads the expected
// rules without acquiring another PF reference token. It is used by the
// periodic drift check after an independent cleanup process has emptied PF.
func (manager *Manager) RestoreRules(ctx context.Context, rules string) error {
	if manager.config.Geteuid() != 0 {
		return errors.New("restoring network-wide PF rules requires root")
	}
	if strings.TrimSpace(rules) == "" {
		return errors.New("PF rules are required")
	}
	if output, err := manager.config.Runner(ctx, manager.config.PFCTL, []string{"-n", "-a", manager.config.Anchor, "-f", "-"}, rules); err != nil {
		return fmt.Errorf("validate PF rules: %w: %s", err, strings.TrimSpace(string(output)))
	}
	if err := manager.ensureParentAnchor(ctx); err != nil {
		return err
	}
	if _, err := manager.config.Runner(ctx, manager.config.PFCTL, []string{"-a", manager.config.Anchor, "-f", "-"}, rules); err != nil {
		return fmt.Errorf("restore PF anchor: %w", err)
	}
	active, err := manager.RulesActive(ctx)
	if err != nil {
		return fmt.Errorf("verify restored PF rules: %w", err)
	}
	if !active {
		return errors.New("PF accepted the restore but the managed anchor is not active")
	}
	return nil
}

// ClearRules removes the active translation/forwarding rules while keeping PF
// enabled for other system owners. It is used when policy pauses auditing so
// queued traffic returns to the native network path.
func (manager *Manager) ClearRules(ctx context.Context) error {
	if manager.config.Geteuid() != 0 {
		return errors.New("clearing network-wide PF rules requires root")
	}
	if _, err := manager.config.Runner(ctx, manager.config.PFCTL, []string{"-a", manager.config.Anchor, "-F", "all"}, ""); err != nil {
		return fmt.Errorf("clear PF anchor: %w", err)
	}
	return manager.clearRedirectStates(ctx)
}

func (manager *Manager) ensureParentAnchor(ctx context.Context) error {
	output, err := manager.config.Runner(ctx, manager.config.PFCTL, []string{"-sr"}, "")
	if err != nil {
		return fmt.Errorf("inspect PF main ruleset: %w", err)
	}
	if pfMainRulesReferenceAppleAnchors(output) {
		return nil
	}
	// The child anchor can be populated without being evaluated when the main
	// pf.conf anchor calls were flushed, for example by `pfctl -F all`. In that
	// state pfctl -s Anchors still lists Apple anchors, so listing anchors is not
	// sufficient evidence that interception is active.
	if _, loadErr := manager.config.Runner(
		ctx,
		manager.config.PFCTL,
		[]string{"-f", "/etc/pf.conf"},
		"",
	); loadErr != nil {
		return fmt.Errorf("restore macos PF parent anchors: %w", loadErr)
	}
	output, err = manager.config.Runner(ctx, manager.config.PFCTL, []string{"-sr"}, "")
	if err != nil {
		return fmt.Errorf("verify restored PF main ruleset: %w", err)
	}
	if !pfMainRulesReferenceAppleAnchors(output) {
		return errors.New("macos PF main ruleset does not evaluate Apple anchors after reloading /etc/pf.conf")
	}
	return nil
}

func pfMainRulesReferenceAppleAnchors(rules []byte) bool {
	for _, line := range strings.Split(string(rules), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, `anchor "com.apple/`) ||
			strings.HasPrefix(line, `anchor "com.apple"`) {
			return true
		}
	}
	return false
}

func (manager *Manager) Close(ctx context.Context) error {
	manager.closeOnce.Do(func() {
		var failures []error
		if _, err := manager.config.Runner(ctx, manager.config.PFCTL, []string{"-a", manager.config.Anchor, "-F", "all"}, ""); err != nil {
			failures = append(failures, fmt.Errorf("flush PF anchor: %w", err))
		}
		if err := manager.clearRedirectStates(ctx); err != nil {
			failures = append(failures, err)
		}
		if manager.token > 0 {
			if _, err := manager.config.Runner(ctx, manager.config.PFCTL, []string{"-X", strconv.FormatUint(manager.token, 10)}, ""); err != nil {
				failures = append(failures, fmt.Errorf("release PF reference: %w", err))
			}
			manager.token = 0
		}
		if manager.forwardIPv4 {
			if _, err := manager.config.Runner(ctx, manager.config.Sysctl, []string{"-w", "net.inet.ip.forwarding=0"}, ""); err != nil {
				failures = append(failures, fmt.Errorf("restore IPv4 forwarding: %w", err))
			}
			manager.forwardIPv4 = false
		}
		if manager.forwardIPv6 {
			if _, err := manager.config.Runner(ctx, manager.config.Sysctl, []string{"-w", "net.inet6.ip6.forwarding=0"}, ""); err != nil {
				failures = append(failures, fmt.Errorf("restore IPv6 forwarding: %w", err))
			}
			manager.forwardIPv6 = false
		}
		manager.closeErr = errors.Join(failures...)
	})
	return manager.closeErr
}

func (manager *Manager) clearRedirectStates(ctx context.Context) error {
	var failures []error
	if redirect := strings.TrimSpace(manager.config.RedirectIPv4); redirect != "" &&
		redirect != "127.0.0.1" {
		if _, err := manager.config.Runner(
			ctx,
			manager.config.PFCTL,
			[]string{"-k", "0.0.0.0/0", "-k", redirect},
			"",
		); err != nil {
			failures = append(failures, fmt.Errorf("clear redirected IPv4 states: %w", err))
		}
		if _, err := manager.config.Runner(
			ctx,
			manager.config.PFCTL,
			[]string{"-k", redirect},
			"",
		); err != nil {
			failures = append(failures, fmt.Errorf("clear redirected IPv4 source states: %w", err))
		}
	}
	if manager.config.EnableIPv6 {
		if _, err := manager.config.Runner(
			ctx,
			manager.config.PFCTL,
			[]string{"-k", "::/0", "-k", "::1"},
			"",
		); err != nil {
			failures = append(failures, fmt.Errorf("clear redirected IPv6 states: %w", err))
		}
	}
	return errors.Join(failures...)
}

func (manager *Manager) enableForwarding(ctx context.Context) error {
	changed, err := manager.enableSysctl(ctx, "net.inet.ip.forwarding")
	if err != nil {
		return err
	}
	manager.forwardIPv4 = changed
	if !manager.config.EnableIPv6 {
		return nil
	}
	changed, err = manager.enableSysctl(ctx, "net.inet6.ip6.forwarding")
	if err != nil {
		return err
	}
	manager.forwardIPv6 = changed
	return nil
}

func (manager *Manager) enableSysctl(ctx context.Context, name string) (bool, error) {
	output, err := manager.config.Runner(ctx, manager.config.Sysctl, []string{"-n", name}, "")
	if err != nil {
		return false, fmt.Errorf("read %s: %w", name, err)
	}
	switch strings.TrimSpace(string(output)) {
	case "1":
		return false, nil
	case "0":
		if _, err := manager.config.Runner(ctx, manager.config.Sysctl, []string{"-w", name + "=1"}, ""); err != nil {
			return false, fmt.Errorf("enable %s: %w", name, err)
		}
		return true, nil
	default:
		return false, fmt.Errorf("unexpected %s value %q", name, strings.TrimSpace(string(output)))
	}
}

var pfTokenPattern = regexp.MustCompile(`(?m)^Token\s*:\s*([0-9]+)\s*$`)

func parsePFToken(output []byte) (uint64, error) {
	match := pfTokenPattern.FindSubmatch(output)
	if len(match) != 2 {
		return 0, fmt.Errorf("PF did not return an enable token: %s", strings.TrimSpace(string(output)))
	}
	token, err := strconv.ParseUint(string(match[1]), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("parse PF enable token: %w", err)
	}
	return token, nil
}

// Every PF write and cleanup must stay inside the anchor allocated to this
// terminal. In particular, never fall back to a product-wide shared anchor:
// one terminal's watchdog must not be able to remove another PF owner's rules.
var anchorPattern = regexp.MustCompile(`^com\.apple/agenticguard-[0-9a-f]{16}$`)

func validAnchor(anchor string) bool {
	return anchorPattern.MatchString(anchor)
}

func runCommand(ctx context.Context, name string, arguments []string, stdin string) ([]byte, error) {
	command := exec.CommandContext(ctx, name, arguments...)
	if stdin != "" {
		command.Stdin = strings.NewReader(stdin)
	}
	return command.CombinedOutput()
}
