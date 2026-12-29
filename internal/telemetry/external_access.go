package telemetry

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"sort"
	"strings"
	"time"

	"agentic-agent/internal/protocol"
	"agentic-agent/internal/proxypolicy"
)

const maxExternalAccessObservations = 5000

type ExternalAccessDecision struct {
	Action string `json:"action"`
	RuleID string `json:"rule_id,omitempty"`
	Source string `json:"source"`
}

type ExternalAccessObservation struct {
	ID             string    `json:"id"`
	AgentID        string    `json:"agent_id"`
	AgentName      string    `json:"agent_name"`
	Host           string    `json:"host"`
	Method         string    `json:"method"`
	APIPath        string    `json:"api_path"`
	Action         string    `json:"action"`
	RuleID         string    `json:"rule_id,omitempty"`
	DecisionSource string    `json:"decision_source"`
	RequestCount   uint64    `json:"request_count"`
	RequestBytes   int64     `json:"request_bytes"`
	FirstSeen      time.Time `json:"first_seen"`
	LastSeen       time.Time `json:"last_seen"`
}

type ExternalAccessSnapshot struct {
	Enabled       bool                             `json:"enabled"`
	DefaultAction string                           `json:"default_action"`
	ForceOverride bool                             `json:"force_override"`
	PolicySource  string                           `json:"policy_source"`
	Rules         []proxypolicy.ExternalAccessRule `json:"rules"`
	Observations  []ExternalAccessObservation      `json:"observations"`
	GeneratedAt   time.Time                        `json:"generated_at"`
}

type externalAccessObservationState struct {
	public   ExternalAccessObservation
	sequence uint64
}

func externalAgentID(process ProcessInfo) string {
	process = ApplicationIdentity(process)
	if appID := strings.TrimSpace(process.AppID); appID != "" {
		return "app:" + appID
	}
	if path := proxypolicy.CanonicalProcessPath(process.Executable); path != "" {
		return "path:" + path
	}
	return "name:" + strings.ToLower(strings.TrimSpace(process.Name))
}

func externalObservationID(agentID, host, method, apiPath string) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{
		strings.ToLower(strings.TrimSpace(agentID)),
		strings.ToLower(strings.TrimSpace(host)),
		strings.ToUpper(strings.TrimSpace(method)),
		proxypolicy.CanonicalAPIPath(apiPath),
	}, "\x00")))
	return "external:" + hex.EncodeToString(sum[:12])
}

func canonicalExternalAccessHost(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	if host, _, err := net.SplitHostPort(value); err == nil {
		value = host
	}
	value = strings.TrimSuffix(strings.TrimPrefix(value, "["), "]")
	// Keep observation keys and connection-time domain blocks aligned with
	// the equivalent absolute FQDN presented in TLS SNI. Normalization must
	// be idempotent because policy matching normalizes the host again;
	// stripping all root labels keeps malformed input fail-closed.
	return strings.TrimRight(value, ".")
}

// EvaluateExternalAccess records every observable request from a protected AI
// agent and returns the local policy decision. When no local override exists,
// the versioned platform policy is used. A local override is deliberately
// authoritative so an offline decision remains stable after reconnecting.
func (store *Store) EvaluateExternalAccess(
	process ProcessInfo,
	host, method, apiPath string,
	requestBytes int64,
) ExternalAccessDecision {
	if store == nil {
		return ExternalAccessDecision{Action: proxypolicy.ExternalAccessObserve, Source: "disabled"}
	}
	now := time.Now().UTC()
	host = canonicalExternalAccessHost(host)
	method = strings.ToUpper(strings.TrimSpace(method))
	apiPath = proxypolicy.CanonicalAPIPath(apiPath)
	if apiPath == "" {
		apiPath = "/"
	}
	agentID := externalAgentID(process)
	store.mu.Lock()
	defer store.mu.Unlock()
	if !store.externalAccessProcessEligibleLocked(process) {
		return ExternalAccessDecision{Action: proxypolicy.ExternalAccessObserve, Source: "ineligible"}
	}
	decision, effective, source := store.externalAccessDecisionLocked(
		agentID, host, method, apiPath,
	)
	if store.externalAccessObservations == nil {
		store.externalAccessObservations = make(map[string]*externalAccessObservationState)
	}
	id := externalObservationID(agentID, host, method, apiPath)
	item := store.externalAccessObservations[id]
	if item == nil {
		if len(store.externalAccessObservations) >= maxExternalAccessObservations {
			store.evictOldestExternalAccessObservationLocked()
		}
		store.externalAccessSequence++
		item = &externalAccessObservationState{
			public: ExternalAccessObservation{
				ID: id, AgentID: agentID, AgentName: externalAgentName(process),
				Host: host, Method: method, APIPath: apiPath, FirstSeen: now,
			},
			sequence: store.externalAccessSequence,
		}
		store.externalAccessObservations[id] = item
	}
	item.public.RequestCount++
	if requestBytes > 0 {
		item.public.RequestBytes += requestBytes
	}
	item.public.LastSeen = now
	item.public.AgentName = externalAgentName(process)
	if effective {
		item.public.Action = decision.Action
		item.public.RuleID = decision.RuleID
		item.public.DecisionSource = source + ":" + decision.Source
	} else {
		item.public.Action = proxypolicy.ExternalAccessObserve
		item.public.RuleID = ""
		item.public.DecisionSource = source
	}
	return ExternalAccessDecision{
		Action: item.public.Action, RuleID: item.public.RuleID,
		Source: item.public.DecisionSource,
	}
}

// ObserveExternalAccessDomain records a connection that could not be inspected
// as plaintext HTTP/HTTPS. It never guesses an API path, method or default
// decision: only an explicit domain rule can produce allow/block here.
func (store *Store) ObserveExternalAccessDomain(
	process ProcessInfo,
	host string,
) ExternalAccessDecision {
	if store == nil {
		return ExternalAccessDecision{Action: proxypolicy.ExternalAccessObserve, Source: "disabled"}
	}
	now := time.Now().UTC()
	host = canonicalExternalAccessHost(host)
	agentID := externalAgentID(process)
	store.mu.Lock()
	defer store.mu.Unlock()
	if !store.externalAccessProcessEligibleLocked(process) {
		return ExternalAccessDecision{Action: proxypolicy.ExternalAccessObserve, Source: "ineligible"}
	}
	policy, enabled := store.externalAccessPolicyLocked()
	decision := ExternalAccessDecision{
		Action: proxypolicy.ExternalAccessObserve, Source: "domain-only:no-domain-rule",
	}
	if !enabled {
		decision.Source = "disabled"
	} else if action, ruleID, matched := proxypolicy.ExternalAccessDomainDecision(
		policy, agentID, host,
	); matched {
		decision.Action, decision.RuleID = action, ruleID
		decision.Source = "external-access-domain"
		if store.externalAccessLocal != nil && store.externalAccessSource != "platform" {
			decision.Source = "local:" + decision.Source
		} else {
			decision.Source = "platform:" + decision.Source
		}
	}
	if store.externalAccessObservations == nil {
		store.externalAccessObservations = make(map[string]*externalAccessObservationState)
	}
	id := externalObservationID(agentID, host, "CONNECT", "/")
	item := store.externalAccessObservations[id]
	if item == nil {
		if len(store.externalAccessObservations) >= maxExternalAccessObservations {
			store.evictOldestExternalAccessObservationLocked()
		}
		store.externalAccessSequence++
		item = &externalAccessObservationState{
			public: ExternalAccessObservation{
				ID: id, AgentID: agentID, AgentName: externalAgentName(process),
				Host: host, Method: "CONNECT", APIPath: "/", FirstSeen: now,
			},
			sequence: store.externalAccessSequence,
		}
		store.externalAccessObservations[id] = item
	}
	item.public.RequestCount++
	item.public.LastSeen = now
	item.public.AgentName = externalAgentName(process)
	item.public.Action = decision.Action
	item.public.RuleID = decision.RuleID
	item.public.DecisionSource = decision.Source
	return decision
}

func (store *Store) externalAccessProcessEligibleLocked(process ProcessInfo) bool {
	if strings.TrimSpace(process.AppID) == protocol.NetworkWideAppID {
		return false
	}
	agentID := externalAgentID(process)
	return agentID != "app:" && agentID != "path:" && agentID != "name:"
}

func externalAgentName(process ProcessInfo) string {
	process = ApplicationIdentity(process)
	for _, value := range []string{process.Name, process.AppID, process.Executable} {
		if value = strings.TrimSpace(value); value != "" {
			return value
		}
	}
	return "未知应用或进程"
}

func (store *Store) externalAccessDecisionLocked(
	agentID, host, method, apiPath string,
) (ExternalAccessDecision, bool, string) {
	var policy proxypolicy.ExternalAccessPolicy
	source := "disabled"
	if store.externalAccessLocal != nil {
		policy = *store.externalAccessLocal
		source = store.externalAccessSource
		if source == "" {
			source = "local"
		}
	} else if store.gatewayPolicy != nil && store.gatewayPolicy.Configured &&
		store.gatewayPolicy.ExternalAccess.ForceOverride {
		policy = store.gatewayPolicy.ExternalAccess
		source = "platform"
	}
	if !policy.Enabled {
		return ExternalAccessDecision{Action: proxypolicy.ExternalAccessObserve, Source: source}, false, source
	}
	action, ruleID, decisionSource := proxypolicy.ExternalAccessDecision(
		policy, agentID, host, method, apiPath,
	)
	return ExternalAccessDecision{
		Action: action, RuleID: ruleID, Source: decisionSource,
	}, true, source
}

// ExternalAccessConnectionBlocked applies explicit agent-wide or domain
// blocks before TLS interception. Allow rules never override that block.
func (store *Store) ExternalAccessConnectionBlocked(process ProcessInfo, host string) bool {
	if store == nil {
		return false
	}
	store.mu.RLock()
	defer store.mu.RUnlock()
	if !store.externalAccessProcessEligibleLocked(process) {
		return false
	}
	policy, enabled := store.externalAccessPolicyLocked()
	return enabled && proxypolicy.ExternalAccessDomainBlocked(
		policy, externalAgentID(process), host,
	)
}

func (store *Store) externalAccessPolicyLocked() (proxypolicy.ExternalAccessPolicy, bool) {
	if store.externalAccessLocal != nil {
		policy := *store.externalAccessLocal
		return policy, policy.Enabled
	}
	if store.gatewayPolicy != nil && store.gatewayPolicy.Configured &&
		store.gatewayPolicy.ExternalAccess.ForceOverride &&
		store.gatewayPolicy.ExternalAccess.Enabled {
		return store.gatewayPolicy.ExternalAccess, true
	}
	return proxypolicy.ExternalAccessPolicy{}, false
}

func (store *Store) evictOldestExternalAccessObservationLocked() {
	var oldestID string
	var oldest uint64
	for id, item := range store.externalAccessObservations {
		if oldestID == "" || item.sequence < oldest {
			oldestID, oldest = id, item.sequence
		}
	}
	if oldestID != "" {
		delete(store.externalAccessObservations, oldestID)
	}
}

func (store *Store) refreshExternalAccessDecisionsLocked() {
	for _, item := range store.externalAccessObservations {
		if item.public.Method == "CONNECT" && item.public.APIPath == "/" {
			store.refreshExternalAccessDomainDecisionLocked(item)
			continue
		}
		decision, effective, source := store.externalAccessDecisionLocked(
			item.public.AgentID, item.public.Host, item.public.Method, item.public.APIPath,
		)
		if effective {
			item.public.Action = decision.Action
			item.public.RuleID = decision.RuleID
			item.public.DecisionSource = source + ":" + decision.Source
		} else {
			item.public.Action = proxypolicy.ExternalAccessObserve
			item.public.RuleID = ""
			item.public.DecisionSource = source
		}
	}
}

func (store *Store) refreshExternalAccessDomainDecisionLocked(item *externalAccessObservationState) {
	if item == nil {
		return
	}
	policy, enabled := store.externalAccessPolicyLocked()
	if !enabled {
		item.public.Action = proxypolicy.ExternalAccessObserve
		item.public.RuleID = ""
		item.public.DecisionSource = "disabled"
		return
	}
	action, ruleID, matched := proxypolicy.ExternalAccessDomainDecision(
		policy, item.public.AgentID, item.public.Host,
	)
	if !matched {
		item.public.Action = proxypolicy.ExternalAccessObserve
		item.public.RuleID = ""
		item.public.DecisionSource = "domain-only:no-domain-rule"
		return
	}
	source := "platform:external-access-domain"
	if store.externalAccessLocal != nil && store.externalAccessSource != "platform" {
		source = "local:external-access-domain"
	}
	item.public.Action = action
	item.public.RuleID = ruleID
	item.public.DecisionSource = source
}

func (store *Store) SetExternalAccessLocal(
	policy proxypolicy.ExternalAccessPolicy,
) (ExternalAccessSnapshot, error) {
	if store == nil {
		return ExternalAccessSnapshot{}, errors.New("external access store is unavailable")
	}
	policy.ForceOverride = false
	normalized, err := proxypolicy.NormalizeExternalAccess(policy, time.Now().UTC())
	if err != nil {
		return ExternalAccessSnapshot{}, err
	}
	encoded, err := json.Marshal(normalized)
	if err != nil {
		return ExternalAccessSnapshot{}, err
	}
	store.mu.RLock()
	database := store.persistence
	store.mu.RUnlock()
	if database != nil {
		if err := database.SaveExternalAccessPolicy(encoded, normalized.UpdatedAt); err != nil {
			return ExternalAccessSnapshot{}, err
		}
		if err := database.SaveExternalAccessPolicyOrigin("local", ""); err != nil {
			return ExternalAccessSnapshot{}, err
		}
	}
	store.mu.Lock()
	store.externalAccessLocal = &normalized
	store.externalAccessSource = "local"
	store.externalAccessRevision = ""
	store.refreshExternalAccessDecisionsLocked()
	store.mu.Unlock()
	return store.ExternalAccessSnapshot(), nil
}

func (store *Store) ClearExternalAccessLocal() (ExternalAccessSnapshot, error) {
	if store == nil {
		return ExternalAccessSnapshot{}, errors.New("external access store is unavailable")
	}
	store.mu.RLock()
	database := store.persistence
	store.mu.RUnlock()
	if database != nil {
		if err := database.ClearExternalAccessPolicy(); err != nil {
			return ExternalAccessSnapshot{}, err
		}
	}
	store.mu.Lock()
	store.externalAccessLocal = nil
	store.externalAccessSource = ""
	store.externalAccessRevision = ""
	store.refreshExternalAccessDecisionsLocked()
	store.mu.Unlock()
	return store.ExternalAccessSnapshot(), nil
}

func (store *Store) ExternalAccessSnapshot() ExternalAccessSnapshot {
	if store == nil {
		return ExternalAccessSnapshot{
			DefaultAction: proxypolicy.ExternalAccessAllow,
			PolicySource:  "disabled",
			Rules:         []proxypolicy.ExternalAccessRule{},
			Observations:  []ExternalAccessObservation{},
		}
	}
	store.mu.RLock()
	defer store.mu.RUnlock()
	return store.externalAccessSnapshotLocked(time.Now().UTC())
}

func (store *Store) externalAccessSnapshotLocked(now time.Time) ExternalAccessSnapshot {
	snapshot := ExternalAccessSnapshot{
		DefaultAction: proxypolicy.ExternalAccessAllow,
		PolicySource:  "disabled",
		Rules:         []proxypolicy.ExternalAccessRule{},
		Observations:  []ExternalAccessObservation{},
	}
	var policy proxypolicy.ExternalAccessPolicy
	if store.externalAccessLocal != nil {
		policy = *store.externalAccessLocal
		snapshot.PolicySource = store.externalAccessSource
		if snapshot.PolicySource == "" {
			snapshot.PolicySource = "local"
		}
	} else if store.gatewayPolicy != nil && store.gatewayPolicy.Configured &&
		store.gatewayPolicy.ExternalAccess.ForceOverride {
		policy = store.gatewayPolicy.ExternalAccess
		snapshot.PolicySource = "platform"
	}
	snapshot.Enabled = policy.Enabled
	snapshot.ForceOverride = policy.ForceOverride
	if policy.DefaultAction != "" {
		snapshot.DefaultAction = policy.DefaultAction
	}
	snapshot.Rules = append(snapshot.Rules, policy.Rules...)
	snapshot.Observations = make([]ExternalAccessObservation, 0, len(store.externalAccessObservations))
	for _, item := range store.externalAccessObservations {
		snapshot.Observations = append(snapshot.Observations, item.public)
	}
	sort.Slice(snapshot.Observations, func(i, j int) bool {
		return snapshot.Observations[i].LastSeen.After(snapshot.Observations[j].LastSeen)
	})
	snapshot.GeneratedAt = now
	return snapshot
}
