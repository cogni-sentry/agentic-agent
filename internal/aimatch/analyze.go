package aimatch

import (
	"crypto/sha256"
	"sort"
	"strings"
	"sync"
)

// Analyze evaluates only complete, immutable request or response captures.
// It never receives conversation pairs or a previous capture as input.
func Analyze(capture Capture) Result {
	active := activeRuleSet.Load()
	if active == nil {
		active = newCompiledRuleSet(
			RulesetVersion, builtinRules, builtinRulePrefilters,
		)
		active.fingerprint = RuleBundleFingerprint(
			ruleBundleFor(RulesetVersion, builtinRules),
		)
	}
	result := Result{
		SchemaVersion:      ResultSchemaVersion,
		CaptureID:          strings.TrimSpace(capture.ID),
		Direction:          capture.Direction,
		Protocol:           strings.TrimSpace(capture.Protocol),
		ContentVersion:     strings.TrimSpace(capture.ContentVersion),
		ContentSHA256:      strings.TrimSpace(capture.ContentSHA256),
		EngineVersion:      EngineVersion,
		NormalizerVersion:  NormalizerVersion,
		RulesetVersion:     active.version,
		RulesetFingerprint: active.fingerprint,
		Status:             CoverageUnavailable,
	}
	if result.CaptureID == "" {
		result.Reason = "capture_id_missing"
		return result
	}
	if capture.Direction != DirectionRequest && capture.Direction != DirectionResponse {
		result.Reason = "direction_invalid"
		return result
	}
	if !capture.Complete {
		result.Status = CoverageIncomplete
		result.Reason = firstReason(capture.CaptureReason, "capture_incomplete")
		return result
	}
	for _, unit := range capture.Units {
		if !unit.Complete || strings.TrimSpace(unit.ID) == "" {
			result.Status = CoverageIncomplete
			result.Reason = "content_unit_incomplete"
			result.Matches = nil
			return result
		}
		if unit.Kind == "" {
			result.Status = CoverageIncomplete
			result.Reason = "content_unit_kind_missing"
			result.Matches = nil
			return result
		}
	}
	result.Status = CoverageComplete
	for _, unit := range capture.Units {
		result.UnitsEvaluated++
		result.Matches = append(result.Matches, analyzeUnit(active, capture.Direction, unit)...)
	}
	sort.SliceStable(result.Matches, func(i, j int) bool {
		left, right := result.Matches[i], result.Matches[j]
		if left.UnitID != right.UnitID {
			return left.UnitID < right.UnitID
		}
		if left.StartByte != right.StartByte {
			return left.StartByte < right.StartByte
		}
		if left.EndByte != right.EndByte {
			return left.EndByte > right.EndByte
		}
		return left.RuleID < right.RuleID
	})
	return result
}

type unitCacheKey struct {
	ruleset   string
	direction Direction
	kind      UnitKind
	role      string
	digest    [sha256.Size]byte
}

const maxCachedUnits = 4096

var analyzedUnitCache = struct {
	sync.RWMutex
	entries map[unitCacheKey][]Match
}{entries: make(map[unitCacheKey][]Match)}

func clearAnalyzedUnitCache() {
	analyzedUnitCache.Lock()
	analyzedUnitCache.entries = make(map[unitCacheKey][]Match)
	analyzedUnitCache.Unlock()
}

func lookupAnalyzedUnit(
	active *compiledRuleSet,
	direction Direction,
	kind UnitKind,
	role string,
	digest [sha256.Size]byte,
	unitID string,
) ([]Match, bool) {
	key := unitCacheKey{
		ruleset: active.version, direction: direction, kind: kind,
		role: strings.ToLower(strings.TrimSpace(role)), digest: digest,
	}
	analyzedUnitCache.RLock()
	cached, found := analyzedUnitCache.entries[key]
	analyzedUnitCache.RUnlock()
	if !found {
		return nil, false
	}
	return unitMatches(cached, unitID), true
}

func storeAnalyzedUnit(
	active *compiledRuleSet,
	direction Direction,
	kind UnitKind,
	role string,
	digest [sha256.Size]byte,
	matches []Match,
) {
	key := unitCacheKey{
		ruleset: active.version, direction: direction, kind: kind,
		role: strings.ToLower(strings.TrimSpace(role)), digest: digest,
	}
	template := make([]Match, len(matches))
	copy(template, matches)
	for index := range template {
		// Unit IDs change when a message appears in another request. Content
		// digests prove the rest of the immutable match template is reusable.
		template[index].UnitID = ""
	}
	analyzedUnitCache.Lock()
	if len(analyzedUnitCache.entries) >= maxCachedUnits {
		analyzedUnitCache.entries = make(map[unitCacheKey][]Match)
	}
	analyzedUnitCache.entries[key] = template
	analyzedUnitCache.Unlock()
}

// analyzeUnit reuses deterministic rule results for unchanged message units.
// A long Codex request often carries thousands of unchanged history messages;
// rerunning every regex against all of them on each turn creates unnecessary
// CPU spikes. The cache key is a content digest and never supplies content to
// another request; only the matched byte offsets, rule metadata and matched
// excerpts are retained in one bounded in-memory cache.
func analyzeUnit(active *compiledRuleSet, direction Direction, unit Unit) []Match {
	digest := sha256.Sum256([]byte(unit.Text))
	if cached, found := lookupAnalyzedUnit(
		active, direction, unit.Kind, unit.Role, digest, unit.ID,
	); found {
		return cached
	}

	view := newMatchView(unit.Text, unit.Kind == UnitToolArguments)
	var prefilterCache map[string]bool
	if len(view.text) >= largeUnitProcessingThreshold {
		prefilterCache = buildLargeRulePrefilterCache(
			view.text, active.prefilters,
		)
	} else {
		prefilterCache = buildRulePrefilterCache(
			strings.ToLower(view.text), active.prefilters...,
		)
	}
	candidates := make([]rule, 0, len(active.rules))
	for _, candidate := range active.rules {
		if (candidate.direction != "" && candidate.direction != direction) ||
			!unitKindAllowed(candidate.kinds, unit.Kind) ||
			!unitRoleAllowed(candidate.roles, unit.Role) {
			continue
		}
		// Soft-line rules match a whitespace-normalized copy. The raw view
		// prefilter cannot prove absence when newlines are involved, so these
		// candidates proceed to the bounded regex scan.
		if !candidate.softLineBreaks &&
			!candidate.prefilter.matchesCached(prefilterCache) {
			continue
		}
		candidates = append(candidates, candidate)
	}
	matches := make([]Match, 0)
	if len(view.text) >= largeUnitProcessingThreshold {
		matches = analyzeLargeUnitMatches(candidates, view, unit)
	} else {
		for _, candidate := range candidates {
			matches = append(matches, analyzeRuleText(
				candidate, view.text, view, unit, 0, 0,
			)...)
		}
	}

	storeAnalyzedUnit(active, direction, unit.Kind, unit.Role, digest, matches)
	return matches
}

func analyzeRuleText(
	candidate rule,
	text string,
	view matchView,
	unit Unit,
	viewOffset int,
	contextPadding int,
) []Match {
	matchText := text
	if candidate.softLineBreaks {
		if candidate.crossSentences {
			matchText = normalizeCrossSentenceLineBreaks(text)
		} else {
			matchText = normalizeSoftLineBreaks(text)
		}
	}
	matches := make([]Match, 0)
	for _, location := range candidate.pattern.FindAllStringIndex(matchText, -1) {
		if location[0] == location[1] {
			continue
		}
		viewStart := viewOffset + location[0]
		viewEnd := viewOffset + location[1]
		if contextPadding > 0 {
			if viewOffset > 0 && location[0] < contextPadding {
				continue
			}
			if viewEnd < len(view.text) &&
				len(text)-location[1] < contextPadding {
				continue
			}
		}
		sourceStart, sourceEnd := view.sourceRange(viewStart, viewEnd)
		if sourceEnd <= sourceStart {
			continue
		}
		matched := unit.Text[sourceStart:sourceEnd]
		if candidate.softLineBreaks && !candidate.crossSentences &&
			naturalLanguageMatchCrossesSentence(matchText[location[0]:location[1]]) {
			continue
		}
		if candidate.softLineBreaks &&
			matchIsDefensiveGuidanceObject(matchText, location[0], location[1]) {
			continue
		}
		if candidate.validator != nil &&
			!candidate.validator(matchText[location[0]:location[1]]) {
			continue
		}
		if candidate.boundary != nil && !candidate.boundary(
			byteBefore(matchText, location[0]),
			byteAfter(matchText, location[1]),
			location[0] > 0, location[1] < len(matchText),
		) {
			continue
		}
		contextText := matchText
		if !candidate.softLineBreaks {
			contextText = text
		}
		if candidate.contextCheck != nil &&
			!candidate.contextCheck(
				contextText, location[0], location[1], unit.Kind, unit.Role,
			) {
			continue
		}
		matches = append(matches, Match{
			RuleID: candidate.id, RuleVersion: candidate.version,
			Category: candidate.category, EvidenceClass: candidate.evidence,
			Severity: candidate.severity,
			OWASPLMM: append([]string(nil), candidate.owaspLLM...),
			OWASPASI: append([]string(nil), candidate.owaspASI...),
			UnitID:   unit.ID, UnitKind: unit.Kind,
			StartByte: sourceStart, EndByte: sourceEnd,
			MatchedText: matched, Masked: candidate.maskedExcerpt,
			Confidence: candidate.confidence,
		})
	}
	return matches
}

func unitMatches(template []Match, unitID string) []Match {
	if len(template) == 0 {
		return nil
	}
	matches := make([]Match, len(template))
	copy(matches, template)
	for index := range matches {
		matches[index].UnitID = unitID
	}
	return matches
}

func byteBefore(value string, index int) byte {
	if index <= 0 || index > len(value) {
		return 0
	}
	return value[index-1]
}

func byteAfter(value string, index int) byte {
	if index < 0 || index >= len(value) {
		return 0
	}
	return value[index]
}

func unitKindAllowed(allowed []UnitKind, actual UnitKind) bool {
	for _, candidate := range allowed {
		if candidate == actual {
			return true
		}
	}
	return false
}

func unitRoleAllowed(allowed []string, actual string) bool {
	if len(allowed) == 0 {
		return true
	}
	actual = strings.ToLower(strings.TrimSpace(actual))
	if actual == "" {
		return true
	}
	for _, candidate := range allowed {
		if strings.EqualFold(strings.TrimSpace(candidate), actual) {
			return true
		}
	}
	return false
}

func firstReason(value, fallback string) string {
	if trimmed := strings.TrimSpace(value); trimmed != "" {
		return trimmed
	}
	return fallback
}
