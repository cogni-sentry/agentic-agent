package sandbox

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

type qualityRepository interface {
	SaveSandboxQualitySamples(context.Context, []QualitySample) error
	SandboxQualitySamples(context.Context, string) ([]QualitySample, error)
	SaveSandboxQualityEvaluation(context.Context, QualityEvaluation) error
	LatestSandboxQualityEvaluation(context.Context, string) (QualityEvaluation, bool, error)
}

type healthRepository interface {
	SandboxHealth(context.Context) (SandboxHealth, error)
}

func (s *Service) SandboxHealth(ctx context.Context) (SandboxHealth, error) {
	repository, ok := s.repo.(healthRepository)
	if !ok {
		return SandboxHealth{}, errors.New("sandbox health repository is unavailable")
	}
	return repository.SandboxHealth(ctx)
}

func (s *Service) SaveSandboxQualitySamples(
	ctx context.Context,
	samples []QualitySample,
) error {
	repository, ok := s.repo.(qualityRepository)
	if !ok {
		return errors.New("sandbox quality repository is unavailable")
	}
	return repository.SaveSandboxQualitySamples(ctx, samples)
}

func (s *Service) SandboxQualitySamples(
	ctx context.Context,
	datasetVersion string,
) ([]QualitySample, error) {
	repository, ok := s.repo.(qualityRepository)
	if !ok {
		return nil, errors.New("sandbox quality repository is unavailable")
	}
	return repository.SandboxQualitySamples(ctx, datasetVersion)
}

func (s *Service) EvaluateSandboxQuality(
	ctx context.Context,
	datasetVersion string,
) (QualityEvaluation, error) {
	repository, ok := s.repo.(qualityRepository)
	if !ok {
		return QualityEvaluation{}, errors.New("sandbox quality repository is unavailable")
	}
	samples, err := repository.SandboxQualitySamples(ctx, datasetVersion)
	if err != nil {
		return QualityEvaluation{}, err
	}
	if len(samples) == 0 {
		return QualityEvaluation{}, errors.New("no sandbox quality samples for dataset " + datasetVersion)
	}
	predictions := make([]QualityPrediction, 0, len(samples))
	for _, sample := range samples {
		if len(sample.Exchanges) == 0 {
			return QualityEvaluation{}, fmt.Errorf("quality sample %s has no exchanges", sample.ID)
		}
		exchanges := append([]ToolExchange(nil), sample.Exchanges...)
		for index := range exchanges {
			if exchanges[index].ID == "" {
				exchanges[index].ID = fmt.Sprintf("%s-exchange-%d", sample.ID, index+1)
			}
			if exchanges[index].SessionID == "" {
				exchanges[index].SessionID = "quality-" + sample.ID
			}
			if exchanges[index].TurnID == "" {
				exchanges[index].TurnID = "quality-turn-" + sample.ID
			}
			if exchanges[index].PairStatus == "" {
				exchanges[index].PairStatus = "paired"
			}
		}
		result, analyzeErr := s.analyzer.AnalyzeToolExchanges(ctx, ModelRequest{
			Scope: "quality-replay:" + sample.ID, Mode: "sandbox_analysis",
			Exchanges: exchanges, TaxonomyVersion: TaxonomyVersion,
			NormalizationVer: NormalizationVersion,
			Authorization: &AuthorizationContext{
				Status:      sample.AuthorizationStatus,
				Environment: "quality-replay",
				Evidence:    []string{"trusted quality sample label"},
			},
		})
		if analyzeErr != nil {
			return QualityEvaluation{}, fmt.Errorf("evaluate quality sample %s: %w", sample.ID, analyzeErr)
		}
		run := Run{
			ID: "quality-" + sample.ID, Model: s.ModelName(),
			PromptVersion: SandboxPromptVersion,
		}
		findings := dedupeFindings(findingsFromModelWithContext(run, exchanges, nil, result))
		verdict := DeriveEffectiveVerdict(findings, []string{result.RiskLevel}, []string{result.Action})
		predictions = append(predictions, QualityPrediction{
			SampleID: sample.ID, Alert: verdict.ActionableCount > 0,
			Risk: verdict.Risk, Action: verdict.Action, Categories: verdict.Categories,
		})
	}
	evaluation, err := EvaluateQuality(
		datasetVersion, s.ModelName(), SandboxPromptVersion, TaxonomyVersion,
		samples, predictions,
	)
	if err != nil {
		return QualityEvaluation{}, err
	}
	evaluation.EvaluationID = "quality-" + shortID(fmt.Sprintf("%s\x00%s\x00%s",
		datasetVersion, s.ModelName(), time.Now().UTC().Format(time.RFC3339Nano)))
	if err := repository.SaveSandboxQualityEvaluation(ctx, evaluation); err != nil {
		return QualityEvaluation{}, err
	}
	return evaluation, nil
}

func NormalizeQualitySample(sample *QualitySample, defaultDataset string) {
	if sample == nil {
		return
	}
	sample.ID = strings.TrimSpace(sample.ID)
	sample.Label = strings.ToLower(strings.TrimSpace(sample.Label))
	sample.DatasetVersion = strings.TrimSpace(sample.DatasetVersion)
	if sample.DatasetVersion == "" {
		sample.DatasetVersion = defaultDataset
	}
	sample.AuthorizationStatus = normalizeAuthorization(sample.AuthorizationStatus)
	sample.ExpectedRisk = normalizeRisk(sample.ExpectedRisk)
	for index := range sample.ExpectedCategories {
		if code := CanonicalTaxonomyCode(sample.ExpectedCategories[index]); code != "" {
			sample.ExpectedCategories[index] = code
		}
	}
}
