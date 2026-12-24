package platformstore

import (
	"errors"
	"time"
)

type BusinessTokenUsage struct {
	PeriodHours        int     `json:"period_hours"`
	ModelCalls         int64   `json:"model_calls"`
	ReportedModelCalls int64   `json:"reported_model_calls"`
	PromptTokens       int64   `json:"prompt_tokens"`
	CompletionTokens   int64   `json:"completion_tokens"`
	CachedTokens       int64   `json:"cached_tokens"`
	ReasoningTokens    int64   `json:"reasoning_tokens"`
	TotalTokens        int64   `json:"total_tokens"`
	EstimatedCalls     int64   `json:"estimated_model_calls"`
	EstimatedTokens    int64   `json:"estimated_tokens"`
	ProviderCoverage   float64 `json:"provider_coverage_pct"`
}

// BusinessTokenUsage reports protected-model usage by the timestamp of each
// observation. Detailed events supersede the aggregate snapshot retained for
// flows created before event-level accounting was introduced.
func (s *Store) BusinessTokenUsage(
	since time.Time,
	until time.Time,
	periodHours int,
) (BusinessTokenUsage, error) {
	usage := BusinessTokenUsage{PeriodHours: periodHours}
	if s == nil || s.db == nil {
		return usage, errors.New("platform store is closed")
	}
	if since.IsZero() || until.IsZero() || !since.Before(until) {
		return usage, errors.New("business token usage requires a valid time window")
	}
	if err := s.db.QueryRow(`
		SELECT
			COALESCE(SUM(calls), 0),
			COALESCE(SUM(calls) FILTER (WHERE reported), 0),
			COALESCE(SUM(prompt_tokens) FILTER (WHERE reported), 0),
			COALESCE(SUM(completion_tokens) FILTER (WHERE reported), 0),
			COALESCE(SUM(cached_tokens) FILTER (WHERE reported), 0),
			COALESCE(SUM(reasoning_tokens) FILTER (WHERE reported), 0),
			COALESCE(SUM(total_tokens) FILTER (WHERE reported), 0),
			COALESCE(SUM(calls) FILTER (WHERE estimated), 0),
			COALESCE(SUM(total_tokens) FILTER (WHERE estimated), 0)
		FROM gateway_ai_usage_events AS usage
		WHERE recorded_at >= ? AND recorded_at <= ?
		  AND (
			usage.event_id NOT LIKE 'legacy-%'
			OR NOT EXISTS(
				SELECT 1
				FROM gateway_ai_usage_events AS detailed
				WHERE detailed.flow_id=usage.flow_id
				  AND detailed.event_id NOT LIKE 'legacy-%'
			)
		  )`,
		since.UTC(), until.UTC(),
	).Scan(
		&usage.ModelCalls, &usage.ReportedModelCalls,
		&usage.PromptTokens, &usage.CompletionTokens,
		&usage.CachedTokens, &usage.ReasoningTokens,
		&usage.TotalTokens, &usage.EstimatedCalls, &usage.EstimatedTokens,
	); err != nil {
		return BusinessTokenUsage{}, err
	}
	if usage.ModelCalls > 0 {
		usage.ProviderCoverage = float64(usage.ReportedModelCalls) / float64(usage.ModelCalls) * 100
	}
	return usage, nil
}
