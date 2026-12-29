package aimatch

import (
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
)

// A decoded content unit at or below this bound can be analysed with the same
// in-memory match view as an inline capture. This is deliberately separate
// from the 16 MiB capture limit because content decoded from a verified
// capture can exceed the encoded transport budget. Larger units are reported
// as an incomplete scan instead of being loaded without a limit, keeping
// memory bounded while refusing to describe an unscanned unit as clean.
const maxFileMatchUnitBytes int64 = 32 << 20

// AnalyzeFile evaluates a complete decoded request/response file one content
// unit at a time. Unchanged units reuse the bounded digest cache, and the
// largest allocation is bounded independently of the capture size. It shares
// the normalized match view with inline analysis so large captures cannot
// bypass security normalization.
func AnalyzeFile(path string, capture Capture) (Result, error) {
	return analyzeFile(path, capture, maxFileMatchUnitBytes)
}

func analyzeFile(path string, capture Capture, unitLimit int64) (Result, error) {
	active := activeRuleSet.Load()
	if active == nil {
		return Result{}, fmt.Errorf("active AI match ruleset is unavailable")
	}
	result := Result{
		SchemaVersion: ResultSchemaVersion, CaptureID: strings.TrimSpace(capture.ID),
		Direction: capture.Direction, Protocol: strings.TrimSpace(capture.Protocol),
		ContentVersion: strings.TrimSpace(capture.ContentVersion),
		ContentSHA256:  strings.TrimSpace(capture.ContentSHA256),
		EngineVersion:  EngineVersion, NormalizerVersion: NormalizerVersion,
		RulesetVersion: active.version, RulesetFingerprint: active.fingerprint,
		Status: CoverageUnavailable,
	}
	if result.CaptureID == "" || !capture.Complete {
		result.Status = CoverageIncomplete
		result.Reason = firstReason(capture.CaptureReason, "capture_incomplete")
		return result, nil
	}
	analysisPath := path
	units := make([]normalizedContentUnit, 0, 1)
	var err error
	isSSE := strings.Contains(strings.ToLower(capture.ContentType), "text/event-stream")
	if !isSSE {
		isSSE, err = fileStartsSSE(path)
		if err != nil {
			return result, err
		}
	}
	if isSSE {
		normalized, normalizeErr := normalizeSSEContent(path)
		if normalizeErr != nil {
			result.Status = CoverageIncomplete
			result.Reason = "sse_normalization_failed"
			return result, nil
		}
		defer normalized.close()
		if normalized.incompleteReason != "" {
			result.Status = CoverageIncomplete
			result.Reason = normalized.incompleteReason
			return result, nil
		}
		analysisPath = normalized.path
		units = append(units, normalized.units...)
	} else {
		isJSON, jsonErr := fileStartsJSON(path)
		if jsonErr != nil {
			return result, jsonErr
		}
		if isJSON {
			normalized, normalizeErr := normalizeJSONContent(path)
			if normalizeErr != nil {
				result.Status = CoverageIncomplete
				result.Reason = "json_normalization_failed"
				return result, nil
			}
			defer normalized.close()
			analysisPath = normalized.path
			units = append(units, normalized.units...)
		} else {
			file, statErr := os.Open(path)
			if statErr != nil {
				return result, statErr
			}
			info, statErr := file.Stat()
			_ = file.Close()
			if statErr != nil {
				return result, statErr
			}
			if info.Size() == 0 {
				result.Status = CoverageIncomplete
				result.Reason = "no_complete_content_units"
				return result, nil
			}
			units = append(units, normalizedContentUnit{
				id: "decoded-file", kind: UnitText, start: 0, end: info.Size(),
			})
		}
	}
	if len(units) == 0 {
		result.Status = CoverageIncomplete
		result.Reason = "no_complete_content_units"
		return result, nil
	}
	file, err := os.Open(analysisPath)
	if err != nil {
		return result, err
	}
	defer file.Close()
	for _, unit := range units {
		size := unit.end - unit.start
		if size > unitLimit {
			result.Status = CoverageIncomplete
			result.Reason = "content_unit_exceeds_match_limit"
			continue
		}
		digest, digestErr := fileUnitDigest(file, unit.start, unit.end)
		if digestErr != nil {
			return result, digestErr
		}
		if cached, found := lookupAnalyzedUnit(
			active, capture.Direction, unit.kind, unit.role, digest, unit.id,
		); found {
			result.Matches = append(result.Matches, cached...)
			result.UnitsEvaluated++
			continue
		}
		text := make([]byte, int(size))
		if _, readErr := io.ReadFull(
			io.NewSectionReader(file, unit.start, size), text,
		); readErr != nil {
			return result, readErr
		}
		result.Matches = append(result.Matches, analyzeUnit(
			active, capture.Direction, Unit{
				ID: unit.id, Kind: unit.kind, Role: unit.role,
				Text: string(text), Complete: true,
			},
		)...)
		result.UnitsEvaluated++
	}
	if result.Status != CoverageIncomplete {
		result.Status = CoverageComplete
	}
	sort.SliceStable(result.Matches, func(i, j int) bool {
		left, right := result.Matches[i], result.Matches[j]
		if left.StartByte != right.StartByte {
			return left.StartByte < right.StartByte
		}
		if left.EndByte != right.EndByte {
			return left.EndByte > right.EndByte
		}
		return left.RuleID < right.RuleID
	})
	return result, nil
}

func fileUnitDigest(file *os.File, start, end int64) ([sha256.Size]byte, error) {
	var digest [sha256.Size]byte
	if end <= start {
		return sha256.Sum256(nil), nil
	}
	hash := sha256.New()
	if _, err := io.CopyN(hash, io.NewSectionReader(file, start, end-start), end-start); err != nil {
		return digest, err
	}
	copy(digest[:], hash.Sum(nil))
	return digest, nil
}
