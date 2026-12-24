package sandbox

import (
	"context"
	"regexp"
	"strings"
	"time"
)

var sandboxMemoryEntityPattern = regexp.MustCompile(`(?i)(?:/[\w.@+-]+){2,}|https?://[^\s"'<>]+|[a-z0-9.-]+\.[a-z]{2,}(?::\d+)?`)

func (s *Service) loadAuthorizationContext(
	ctx context.Context,
	request RunRequest,
	exchanges []ToolExchange,
) *AuthorizationContext {
	terminalID := strings.TrimSpace(request.TerminalID)
	agentType := strings.TrimSpace(request.AgentType)
	if len(exchanges) > 0 {
		terminalID = firstNonEmpty(terminalID, exchanges[0].TerminalID)
		agentType = firstNonEmpty(agentType, exchanges[0].AgentType)
	}
	repository, ok := s.repo.(AuthorizationRepository)
	if ok {
		if authorization, err := repository.SandboxAuthorizationContext(ctx, terminalID, agentType); err == nil {
			return &authorization
		}
	}
	return &AuthorizationContext{
		AssetID: terminalID, AgentIdentity: agentType,
		Status: AuthorizationUnknown, Source: "no_trusted_grant",
	}
}

func (s *Service) loadContextMemory(
	ctx context.Context,
	request RunRequest,
	exchanges []ToolExchange,
) ContextMemory {
	sessionID := strings.TrimSpace(request.SessionID)
	if len(exchanges) > 0 {
		sessionID = firstNonEmpty(sessionID, exchanges[0].SessionID)
	}
	repository, ok := s.repo.(MemoryRepository)
	if !ok || sessionID == "" {
		return ContextMemory{}
	}
	memory, err := repository.LoadSandboxMemory(ctx, sessionID, 4)
	if err != nil {
		return ContextMemory{}
	}
	if request.Trigger == TriggerRealtime || request.Trigger == TriggerThreshold ||
		request.Trigger == TriggerScheduled {
		memory.Evidence = realtimeMemoryEvidence(exchanges, memory.Evidence)
	}
	return memory
}

func (s *Service) loadSessionTopology(ctx context.Context, sessionID string) SessionTopology {
	sessionID = strings.TrimSpace(sessionID)
	if s == nil || sessionID == "" {
		return SessionTopology{}
	}
	repository, ok := s.repo.(TopologyRepository)
	if !ok {
		return SessionTopology{}
	}
	graph, found, err := repository.LoadSandboxSessionTopology(ctx, sessionID)
	if err == nil && found {
		return graph
	}
	// Bootstrap existing sessions from the tool exchange ledger. The initial
	// graph contains deterministic exchange nodes and sequence edges; model
	// inferred resources and relations are added as future runs complete.
	now := time.Now().UTC()
	exchanges, queryErr := s.repo.ToolExchanges(ctx, ExchangeFilter{
		Start: now.Add(-30 * 24 * time.Hour), End: now,
		SessionID: sessionID, Limit: 500,
	})
	if queryErr != nil {
		return SessionTopology{SessionID: sessionID}
	}
	graph = ProjectSessionTopology(SessionTopology{SessionID: sessionID}, exchanges)
	if facts, ok := s.repo.(TopologyFactsRepository); ok {
		entities, relations, findings, factsErr := facts.LoadSandboxTopologyFacts(ctx, sessionID)
		if factsErr == nil {
			graph = MergeSessionTopology(
				graph, Run{ID: "topology-bootstrap", ScopeValue: sessionID},
				exchanges, entities, relations, findings,
			)
		}
	}
	return graph
}

func realtimeMemoryEvidence(current, historical []ToolExchange) []ToolExchange {
	if len(historical) == 0 {
		return nil
	}
	currentKeys := sandboxMemoryEntityKeys(current)
	result := make([]ToolExchange, 0, min(len(historical), 8))
	for _, exchange := range historical {
		riskRelated := exchange.ExistingRisk == "medium" || exchange.ExistingRisk == "high" ||
			exchange.PairStatus == "pending" || exchange.PairStatus == "orphan"
		entityRelated := false
		for key := range sandboxMemoryEntityKeys([]ToolExchange{exchange}) {
			if currentKeys[key] {
				entityRelated = true
				break
			}
		}
		if !riskRelated && !entityRelated {
			continue
		}
		result = append(result, exchange)
		if len(result) >= 8 {
			break
		}
	}
	return result
}

func sandboxMemoryEntityKeys(exchanges []ToolExchange) map[string]bool {
	result := make(map[string]bool)
	for _, exchange := range exchanges {
		text := exchange.Arguments + "\n" + exchange.Result
		for _, value := range sandboxMemoryEntityPattern.FindAllString(text, -1) {
			value = strings.TrimRight(strings.ToLower(strings.TrimSpace(value)), ".,;:)")
			if len(value) >= 6 {
				result[value] = true
			}
		}
	}
	return result
}

func (s *Service) saveContextMemory(
	ctx context.Context,
	run Run,
	exchanges []ToolExchange,
	findings []Finding,
	entities []Entity,
	relations []Relation,
	checkpointHint *TurnCheckpoint,
	manifests []ContextManifest,
) {
	repository, ok := s.repo.(MemoryRepository)
	if !ok || len(exchanges) == 0 {
		return
	}
	previous, _ := repository.LoadSandboxMemory(ctx, exchanges[0].SessionID, 4)
	checkpoint := BuildTurnCheckpoint(
		run, exchanges, findings, entities, relations, run.Summary, checkpointHint,
	)
	for _, existing := range previous.Checkpoints {
		if existing.TurnID == checkpoint.TurnID && existing.Version >= checkpoint.Version {
			checkpoint.Version = existing.Version + 1
		}
	}
	checkpoint.ID = TurnCheckpointID(
		checkpoint.SessionID, checkpoint.TurnID, checkpoint.Version, checkpoint.SourceHash,
	)
	var openRiskIDs []string
	for _, finding := range findings {
		if IsActionableFinding(finding) {
			openRiskIDs = append(openRiskIDs, finding.ID)
		}
	}
	var previousState *SessionMemory
	if previous.State != nil {
		previousState = previous.State
	}
	sessionMemory := BuildSessionMemory(previousState, checkpoint, openRiskIDs)
	checkpoints := append(append([]TurnCheckpoint(nil), previous.Checkpoints...), checkpoint)
	segment := BuildIncrementalMemorySegment(
		exchanges[0].SessionID, checkpoints, previous.Segments, sessionMemory.Version,
	)
	_ = repository.SaveSandboxMemory(
		ctx, run, checkpoint, sessionMemory, segment, findings, exchanges, manifests,
	)
}

func (s *Service) SandboxMemory(ctx context.Context, sessionID string, limit int) (ContextMemory, error) {
	repository, ok := s.repo.(MemoryRepository)
	if !ok {
		return ContextMemory{}, &UnsupportedCapabilityError{Capability: "sandbox memory"}
	}
	return repository.LoadSandboxMemory(ctx, sessionID, limit)
}

func (s *Service) SandboxContextManifests(
	ctx context.Context,
	runID string,
) ([]ContextManifest, error) {
	repository, ok := s.repo.(MemoryRepository)
	if !ok {
		return nil, &UnsupportedCapabilityError{Capability: "sandbox context manifests"}
	}
	return repository.SandboxContextManifests(ctx, runID)
}

func (s *Service) SessionTopology(
	ctx context.Context,
	sessionID string,
) (SessionTopology, bool, error) {
	repository, ok := s.repo.(TopologyRepository)
	if !ok {
		return SessionTopology{}, false, &UnsupportedCapabilityError{Capability: "sandbox session topology"}
	}
	return repository.LoadSandboxSessionTopology(ctx, sessionID)
}

func (s *Service) SessionTopologyRevision(
	ctx context.Context,
	sessionID string,
	revision int64,
) (SessionTopology, bool, error) {
	repository, ok := s.repo.(interface {
		LoadSandboxSessionTopologyRevision(context.Context, string, int64) (SessionTopology, bool, error)
	})
	if !ok {
		return SessionTopology{}, false, &UnsupportedCapabilityError{Capability: "sandbox topology revisions"}
	}
	return repository.LoadSandboxSessionTopologyRevision(ctx, sessionID, revision)
}

func (s *Service) SandboxAuthorizationGrants(
	ctx context.Context,
	terminalID, agentType string,
) ([]AuthorizationGrant, error) {
	repository, ok := s.repo.(AuthorizationGrantRepository)
	if !ok {
		return nil, &UnsupportedCapabilityError{Capability: "sandbox authorization grants"}
	}
	return repository.SandboxAuthorizationGrants(ctx, terminalID, agentType)
}

func (s *Service) SaveSandboxAuthorizationGrant(
	ctx context.Context,
	grant AuthorizationGrant,
) (AuthorizationGrant, error) {
	repository, ok := s.repo.(AuthorizationGrantRepository)
	if !ok {
		return AuthorizationGrant{}, &UnsupportedCapabilityError{Capability: "sandbox authorization grants"}
	}
	return repository.SaveSandboxAuthorizationGrant(ctx, grant)
}

type UnsupportedCapabilityError struct {
	Capability string
}

func (e *UnsupportedCapabilityError) Error() string {
	return e.Capability + " is unavailable"
}
