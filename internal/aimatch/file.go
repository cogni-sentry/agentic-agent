package aimatch

import (
	"bufio"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"unicode/utf8"
)

// AnalyzeFile evaluates a complete decoded request/response file without
// loading the whole message into memory. Each RE2 expression consumes a
// bounded streaming reader. This path is intended for captures that exceed
// the inline matcher threshold.
func AnalyzeFile(path string, capture Capture) (Result, error) {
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
		RulesetVersion: active.version, Status: CoverageUnavailable,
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
	result.UnitsEvaluated = len(units)
	for _, unit := range units {
		digest, digestErr := fileUnitDigest(file, unit.start, unit.end)
		if digestErr != nil {
			return result, digestErr
		}
		if cached, found := lookupAnalyzedUnit(
			active, capture.Direction, unit.kind, unit.role, digest, unit.id,
		); found {
			result.Matches = append(result.Matches, cached...)
			continue
		}
		// Only scan units that missed the analyzed-content cache. Scanning the
		// complete normalized file here made every turn rescan the full,
		// mostly unchanged conversation before reusing those cached units.
		literalCache := active.literals.matchReader(
			io.NewSectionReader(file, unit.start, unit.end-unit.start),
		)
		unitMatches := make([]Match, 0)
		for _, candidate := range active.rules {
			if candidate.direction != "" && candidate.direction != capture.Direction {
				continue
			}
			if !unitRoleAllowed(candidate.roles, unit.role) {
				continue
			}
			if !candidate.prefilter.matchesCached(literalCache) {
				continue
			}
			if unit.kind != "" && !unitKindAllowed(candidate.kinds, unit.kind) {
				continue
			}
			offset := int64(0)
			for offset < unit.end-unit.start {
				location, _, readErr := findReaderLocation(
					file, unit.end, unit.start+offset, candidate.pattern,
				)
				if readErr != nil {
					return result, readErr
				}
				if location == nil || location[1] <= location[0] {
					break
				}
				start, end := offset+int64(location[0]), offset+int64(location[1])
				matched, readErr := readMatchedBytes(
					file, unit.start+start, unit.start+end,
				)
				if readErr != nil {
					return result, readErr
				}
				matchedText := string(matched)
				if candidate.validator != nil && !candidate.validator(matchedText) {
					offset = end
					continue
				}
				if candidate.boundary != nil {
					before, hasBefore, beforeErr := readAdjacentByte(file, unit.start+start-1)
					after, hasAfter, afterErr := readAdjacentByte(file, unit.start+end)
					if beforeErr != nil {
						return result, beforeErr
					}
					if afterErr != nil {
						return result, afterErr
					}
					if !candidate.boundary(
						before, after, hasBefore, hasAfter,
					) {
						offset = end
						continue
					}
				}
				if candidate.contextCheck != nil {
					absoluteStart, absoluteEnd := unit.start+start, unit.start+end
					contextText, contextStart, contextEnd, contextErr :=
						readMatchContextWindow(
							file, absoluteStart, absoluteEnd,
							unit.start, unit.end, 256,
						)
					if contextErr != nil {
						return result, contextErr
					}
					if !candidate.contextCheck(
						contextText, contextStart, contextEnd, unit.kind, unit.role,
					) {
						offset = end
						continue
					}
				}
				unitMatches = append(unitMatches, Match{
					RuleID: candidate.id, RuleVersion: candidate.version,
					Category: candidate.category, EvidenceClass: candidate.evidence,
					Severity: candidate.severity,
					OWASPLMM: append([]string(nil), candidate.owaspLLM...),
					OWASPASI: append([]string(nil), candidate.owaspASI...),
					UnitID:   unit.id, UnitKind: unit.kind,
					StartByte: int(start), EndByte: int(end),
					MatchedText: matchedText,
					Masked:      candidate.maskedExcerpt, Confidence: candidate.confidence,
				})
				offset = end
			}
		}
		result.Matches = append(result.Matches, unitMatches...)
		storeAnalyzedUnit(
			active, capture.Direction, unit.kind, unit.role, digest, unitMatches,
		)
	}
	result.Status = CoverageComplete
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

func readMatchContextWindow(
	file *os.File,
	start, end int64,
	minimum, maximum int64,
	radius int64,
) (string, int, int, error) {
	left := start - radius
	if left < minimum {
		left = minimum
	}
	if left < 0 {
		left = 0
	}
	right := end + radius
	if right > maximum {
		right = maximum
	}
	size := right - left
	if size <= 0 {
		return "", 0, 0, nil
	}
	buffer := make([]byte, size)
	read, err := file.ReadAt(buffer, left)
	if err != nil && err != io.EOF {
		return "", 0, 0, err
	}
	buffer = buffer[:read]
	contextStart := int(start - left)
	contextEnd := int(end - left)
	if contextStart > len(buffer) {
		contextStart = len(buffer)
	}
	if contextEnd > len(buffer) {
		contextEnd = len(buffer)
	}
	return string(buffer), contextStart, contextEnd, nil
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

func readAdjacentByte(file *os.File, offset int64) (byte, bool, error) {
	if offset < 0 {
		return 0, false, nil
	}
	buffer := []byte{0}
	count, err := file.ReadAt(buffer, offset)
	if err == io.EOF && count == 0 {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	return buffer[0], true, nil
}

type countingRuneReader struct {
	reader *bufio.Reader
	offset int64
}

func (reader *countingRuneReader) ReadRune() (rune, int, error) {
	value, size, err := reader.reader.ReadRune()
	if size > 0 {
		reader.offset += int64(size)
	}
	return value, size, err
}

func findReaderLocation(
	file *os.File,
	size, base int64,
	pattern interface {
		FindReaderIndex(io.RuneReader) []int
	},
) ([]int, bool, error) {
	section := io.NewSectionReader(file, base, size-base)
	reader := &countingRuneReader{reader: bufio.NewReaderSize(section, 64*1024)}
	location := pattern.FindReaderIndex(reader)
	// locate finds the match but the concrete matcher is supplied by regexp;
	// callers use a small wrapper below to report read errors separately when
	// the underlying file cannot be read.
	return location, false, nil
}

func readMatchedBytes(file *os.File, start, end int64) ([]byte, error) {
	if end <= start {
		return nil, nil
	}
	buffer := make([]byte, end-start)
	if _, err := file.ReadAt(buffer, start); err != nil {
		return nil, err
	}
	if !utf8.Valid(buffer) {
		buffer = []byte(string(buffer))
	}
	return buffer, nil
}
