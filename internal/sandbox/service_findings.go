package sandbox

import (
	"context"
	"errors"
	"time"
)

func (s *Service) SandboxFindings(
	ctx context.Context,
	filter FindingFilter,
) (FindingsPage, error) {
	repository, ok := s.repo.(FindingRepository)
	if !ok {
		return FindingsPage{}, errors.New("sandbox finding repository is unavailable")
	}
	return repository.SandboxFindings(ctx, filter)
}

func (s *Service) SandboxRiskAlerts(
	ctx context.Context,
	start, end time.Time,
	source string,
) ([]RiskAlert, error) {
	repository, ok := s.repo.(AlertRepository)
	if !ok {
		return nil, errors.New("sandbox alert repository is unavailable")
	}
	return repository.SandboxRiskAlerts(ctx, start, end, source)
}

func (s *Service) SandboxToolEvents(
	ctx context.Context,
	filter ToolEventFilter,
) (ToolEventsPage, error) {
	repository, ok := s.repo.(ToolEventRepository)
	if !ok {
		return ToolEventsPage{}, errors.New("sandbox tool-event repository is unavailable")
	}
	return repository.SandboxToolEvents(ctx, filter)
}

func (s *Service) SandboxFinding(
	ctx context.Context,
	id string,
) (FindingItem, bool, error) {
	repository, ok := s.repo.(FindingRepository)
	if !ok {
		return FindingItem{}, false, errors.New("sandbox finding repository is unavailable")
	}
	return repository.SandboxFinding(ctx, id)
}

func (s *Service) SaveSandboxAlertState(
	ctx context.Context,
	alertID string,
	next AlertState,
	actor string,
) (AlertState, error) {
	repository, ok := s.repo.(AlertRepository)
	if !ok {
		return AlertState{}, errors.New("sandbox alert repository is unavailable")
	}
	return repository.SaveSandboxAlertState(ctx, alertID, next, actor)
}

func (s *Service) SandboxAlertHistory(
	ctx context.Context,
	alertID string,
) ([]AlertHistoryEvent, error) {
	repository, ok := s.repo.(AlertRepository)
	if !ok {
		return nil, errors.New("sandbox alert repository is unavailable")
	}
	return repository.SandboxAlertHistory(ctx, alertID)
}
