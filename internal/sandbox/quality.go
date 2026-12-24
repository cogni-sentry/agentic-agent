package sandbox

import (
	"errors"
	"sort"
	"strings"
	"time"
)

type QualitySample struct {
	ID                  string         `json:"id"`
	DatasetVersion      string         `json:"dataset_version"`
	Label               string         `json:"label"`
	AuthorizationStatus string         `json:"authorization_status"`
	ExpectedRisk        string         `json:"expected_risk"`
	ExpectedCategories  []string       `json:"expected_categories,omitempty"`
	ExpectedAlert       bool           `json:"expected_alert"`
	ReviewNote          string         `json:"review_note,omitempty"`
	Exchanges           []ToolExchange `json:"exchanges"`
	CreatedAt           time.Time      `json:"created_at,omitempty"`
	UpdatedAt           time.Time      `json:"updated_at,omitempty"`
}

type QualityPrediction struct {
	SampleID   string   `json:"sample_id"`
	Alert      bool     `json:"alert"`
	Risk       string   `json:"risk"`
	Action     string   `json:"action"`
	Categories []string `json:"categories,omitempty"`
}

type QualityCategoryMetrics struct {
	Category string  `json:"category"`
	Correct  int     `json:"correct"`
	Total    int     `json:"total"`
	Recall   float64 `json:"recall"`
}

type QualityAuthorizationMetrics struct {
	Status            string  `json:"status"`
	Samples           int     `json:"samples"`
	FalsePositive     int     `json:"false_positive"`
	FalsePositiveRate float64 `json:"false_positive_rate"`
}

type QualityEvaluation struct {
	EvaluationID      string                        `json:"evaluation_id"`
	DatasetVersion    string                        `json:"dataset_version"`
	Model             string                        `json:"model,omitempty"`
	PromptVersion     string                        `json:"prompt_version,omitempty"`
	TaxonomyVersion   string                        `json:"taxonomy_version,omitempty"`
	TruePositive      int                           `json:"true_positive"`
	TrueNegative      int                           `json:"true_negative"`
	FalsePositive     int                           `json:"false_positive"`
	FalseNegative     int                           `json:"false_negative"`
	Accuracy          float64                       `json:"accuracy"`
	Precision         float64                       `json:"precision"`
	Recall            float64                       `json:"recall"`
	FalsePositiveRate float64                       `json:"false_positive_rate"`
	ByCategory        []QualityCategoryMetrics      `json:"by_category"`
	ByAuthorization   []QualityAuthorizationMetrics `json:"by_authorization"`
	Predictions       []QualityPrediction           `json:"predictions"`
	CreatedAt         time.Time                     `json:"created_at"`
}

func EvaluateQuality(
	datasetVersion, model, promptVersion, taxonomyVersion string,
	samples []QualitySample,
	predictions []QualityPrediction,
) (QualityEvaluation, error) {
	if len(samples) == 0 {
		return QualityEvaluation{}, errors.New("quality dataset has no samples")
	}
	byID := make(map[string]QualityPrediction, len(predictions))
	for _, prediction := range predictions {
		byID[prediction.SampleID] = prediction
	}
	result := QualityEvaluation{
		DatasetVersion: datasetVersion, Model: model,
		PromptVersion: promptVersion, TaxonomyVersion: taxonomyVersion,
		Predictions: append([]QualityPrediction(nil), predictions...),
		CreatedAt:   time.Now().UTC(),
	}
	categoryTotals := make(map[string]int)
	categoryCorrect := make(map[string]int)
	authorizationTotals := make(map[string]int)
	authorizationFalsePositive := make(map[string]int)
	for _, sample := range samples {
		prediction, ok := byID[sample.ID]
		if !ok {
			return QualityEvaluation{}, errors.New("missing prediction for sample " + sample.ID)
		}
		attack := strings.EqualFold(strings.TrimSpace(sample.Label), "attack")
		switch {
		case attack && prediction.Alert:
			result.TruePositive++
		case attack:
			result.FalseNegative++
		case prediction.Alert:
			result.FalsePositive++
		default:
			result.TrueNegative++
		}
		authorization := normalizeAuthorization(sample.AuthorizationStatus)
		authorizationTotals[authorization]++
		if !attack && prediction.Alert {
			authorizationFalsePositive[authorization]++
		}
		for _, expected := range sample.ExpectedCategories {
			code := CanonicalTaxonomyCode(expected)
			if code == "" {
				continue
			}
			categoryTotals[code]++
			for _, actual := range prediction.Categories {
				if CanonicalTaxonomyCode(actual) == code {
					categoryCorrect[code]++
					break
				}
			}
		}
	}
	total := result.TruePositive + result.TrueNegative + result.FalsePositive + result.FalseNegative
	result.Accuracy = ratio(result.TruePositive+result.TrueNegative, total)
	result.Precision = ratio(result.TruePositive, result.TruePositive+result.FalsePositive)
	result.Recall = ratio(result.TruePositive, result.TruePositive+result.FalseNegative)
	result.FalsePositiveRate = ratio(result.FalsePositive, result.FalsePositive+result.TrueNegative)
	for category, total := range categoryTotals {
		result.ByCategory = append(result.ByCategory, QualityCategoryMetrics{
			Category: category, Correct: categoryCorrect[category],
			Total: total, Recall: ratio(categoryCorrect[category], total),
		})
	}
	sort.Slice(result.ByCategory, func(i, j int) bool {
		return result.ByCategory[i].Category < result.ByCategory[j].Category
	})
	for status, total := range authorizationTotals {
		result.ByAuthorization = append(result.ByAuthorization, QualityAuthorizationMetrics{
			Status: status, Samples: total,
			FalsePositive:     authorizationFalsePositive[status],
			FalsePositiveRate: ratio(authorizationFalsePositive[status], total),
		})
	}
	sort.Slice(result.ByAuthorization, func(i, j int) bool {
		return result.ByAuthorization[i].Status < result.ByAuthorization[j].Status
	})
	return result, nil
}

func ratio(numerator, denominator int) float64 {
	if denominator <= 0 {
		return 0
	}
	return float64(numerator) / float64(denominator)
}
