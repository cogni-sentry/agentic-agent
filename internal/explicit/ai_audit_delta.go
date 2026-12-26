package explicit

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"agentic-agent/internal/aimatch"
	"agentic-agent/internal/aitraffic"
	"agentic-agent/internal/protocol"
	"agentic-agent/internal/telemetry"
)

const (
	aiAuditDeltaMaxSessions    = 512
	aiAuditDeltaStateTTL       = 24 * time.Hour
	aiAuditDeltaMaxMessages    = 16 << 10
	aiAuditKnownFingerprintMax = 32 << 10
)

type aiAuditDeltaState struct {
	messageCount      int
	prefixDigest      [sha256.Size]byte
	knownFingerprints map[[sha256.Size]byte]int
	updatedAt         time.Time
	pending           int
	failed            bool
	aiClassification  aitraffic.Result
}

// aiRequestIncrementInspection is a cheap structural view of one complete JSON
// request. It copies only the top-level message array so unchanged history can
// be fingerprinted without decoding its message bodies.
type aiRequestIncrementInspection struct {
	envelope     map[string]json.RawMessage
	body         []byte
	bodyBytes    int
	sessionID    string
	messageKey   string
	stateKey     string
	messages     []json.RawMessage
	fingerprints [][sha256.Size]byte
	messageIDs   []string
	messageCount int
}

type aiRequestIncrementPlan struct {
	body           []byte
	analysisBody   []byte
	incremental    bool
	hasReport      bool
	messageCount   int
	stateKey       string
	classification aitraffic.Result
	analysisIDs    []string
	reportIDs      []string
}

func inspectAIRequestIncrement(
	request *http.Request,
	host string,
	body []byte,
) (*aiRequestIncrementInspection, bool) {
	return inspectAIRequestIncrementWithIdentity(request, host, body, "")
}

func inspectAIRequestIncrementWithIdentity(
	request *http.Request,
	host string,
	body []byte,
	identity string,
) (*aiRequestIncrementInspection, bool) {
	if request == nil {
		return nil, false
	}
	if encoding := strings.ToLower(strings.TrimSpace(request.Header.Get("Content-Encoding"))); encoding != "" && encoding != "identity" {
		return nil, false
	}
	return inspectDecodedAIRequestIncrementWithIdentity(
		request, host, body, identity,
	)
}

// inspectDecodedAIRequestIncrementWithIdentity inspects a body after the
// caller has removed HTTP Content-Encoding. The public helper above retains
// the transport guard for callers that operate on raw wire bytes. Local MITM
// uses this form after its bounded transport decoder has produced a decoded
// inspection copy.
func inspectDecodedAIRequestIncrementWithIdentity(
	request *http.Request,
	host string,
	body []byte,
	identity string,
) (*aiRequestIncrementInspection, bool) {
	if request == nil || len(body) == 0 ||
		!bytes.HasPrefix(bytes.TrimSpace(body), []byte("{")) {
		return nil, false
	}
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(body, &envelope); err != nil {
		return nil, false
	}
	messageKey := ""
	var messages []json.RawMessage
	for _, key := range []string{"messages", "input", "contents"} {
		raw, found := envelope[key]
		if !found || json.Unmarshal(raw, &messages) != nil {
			continue
		}
		messageKey = key
		break
	}
	path := ""
	if request.URL != nil {
		path = strings.TrimSpace(request.URL.Path)
	}
	sessionID := explicitAIChatSessionID(request, envelope)
	if sessionID == "" && messageKey != "" {
		sessionID = stableAIChatSessionID(
			identity,
			host,
			path,
			firstAIUserMessageAnchor(messages),
		)
	}
	if sessionID == "" || messageKey == "" {
		return nil, false
	}
	if len(messages) > aiAuditDeltaMaxMessages {
		return nil, false
	}
	fingerprints := make([][sha256.Size]byte, len(messages))
	messageIDs := make([]string, len(messages))
	occurrences := make(map[[sha256.Size]byte]int, len(messages))
	for index := range messages {
		fingerprints[index] = sha256.Sum256(bytes.TrimSpace(messages[index]))
		occurrences[fingerprints[index]]++
		messageIDs[index] = hex.EncodeToString(fingerprints[index][:]) +
			fmt.Sprintf(":%d", occurrences[fingerprints[index]])
	}
	stateKey := strings.Join([]string{
		sessionID,
		strings.ToLower(strings.TrimSpace(host)),
		path,
		messageKey,
	}, "\x00")
	return &aiRequestIncrementInspection{
		envelope: envelope, body: append([]byte(nil), body...), bodyBytes: len(body),
		sessionID: sessionID, messageKey: messageKey,
		stateKey: stateKey, messages: messages, fingerprints: fingerprints,
		messageIDs:   messageIDs,
		messageCount: len(messages),
	}, true
}

func (inspection *aiRequestIncrementInspection) hasPrefix(
	messageCount int,
	prefixDigest [sha256.Size]byte,
) bool {
	return inspection != nil &&
		messageCount > 0 &&
		messageCount <= len(inspection.fingerprints) &&
		computeAIPrefixDigest(
			inspection.fingerprints[:messageCount],
		) == prefixDigest
}

// tryAcquireAIIncrementalRequest atomically claims a verified suffix for an
// already confirmed AI session. It does not modify state when no safe suffix
// can be established.
func (p *Proxy) tryAcquireAIIncrementalRequest(
	inspection *aiRequestIncrementInspection,
) (aiRequestIncrementPlan, bool) {
	if p == nil || inspection == nil || inspection.stateKey == "" ||
		inspection.messageCount == 0 {
		return aiRequestIncrementPlan{}, false
	}
	p.ensureAIAuditDeltaStateLoaded(inspection.stateKey)
	now := time.Now().UTC()
	p.aiAuditDeltaMu.Lock()
	defer p.aiAuditDeltaMu.Unlock()
	previous, found := p.aiAuditDeltaStates[inspection.stateKey]
	if !found || previous.failed ||
		previous.aiClassification.Class != aitraffic.ClassAI {
		return aiRequestIncrementPlan{}, false
	}
	plan, ok := p.planAIRequestMessageLedger(
		inspection,
		previous.aiClassification,
	)
	if !ok {
		// Test and embedded proxies without an attached durable store retain
		// the in-memory prefix algorithm.
		delta, deltaOK := aiIncrementalDeltaMessages(inspection, previous)
		if !deltaOK {
			return aiRequestIncrementPlan{}, false
		}
		deltaBody, err := buildIncrementalAIAuditBody(
			inspection.envelope, inspection.messageKey, delta,
		)
		if err != nil || len(deltaBody) >= inspection.bodyBytes {
			return aiRequestIncrementPlan{}, false
		}
		plan = aiRequestIncrementPlan{
			body:           deltaBody,
			analysisBody:   deltaBody,
			incremental:    true,
			hasReport:      true,
			messageCount:   inspection.messageCount,
			stateKey:       inspection.stateKey,
			classification: previous.aiClassification,
			analysisIDs:    append([]string(nil), inspection.messageIDs...),
			reportIDs:      append([]string(nil), inspection.messageIDs...),
		}
	}
	if p.aiAuditDeltaStates == nil {
		p.aiAuditDeltaStates = make(map[string]aiAuditDeltaState)
	}
	p.aiAuditDeltaStates[inspection.stateKey] = aiAuditDeltaState{
		messageCount: inspection.messageCount,
		prefixDigest: computeAIPrefixDigest(inspection.fingerprints),
		knownFingerprints: mergeAIKnownFingerprints(
			previous.knownFingerprints, inspection.fingerprints,
		),
		updatedAt:        now,
		pending:          previous.pending + 1,
		failed:           previous.failed,
		aiClassification: previous.aiClassification,
	}
	p.pruneAIAuditDeltaStatesLocked(now)
	return plan, true
}

// reserveFullAIAuditBaseline records the full observed request before a
// baseline report is submitted. Later in-flight requests may still send only
// their suffix; the combined watermark is persisted only after every reserved
// delivery succeeds.
func (p *Proxy) reserveFullAIAuditBaseline(
	inspection *aiRequestIncrementInspection,
	classification aitraffic.Result,
) (string, int) {
	if p == nil || inspection == nil || inspection.stateKey == "" ||
		len(inspection.fingerprints) == 0 {
		return "", 0
	}
	now := time.Now().UTC()
	p.aiAuditDeltaMu.Lock()
	defer p.aiAuditDeltaMu.Unlock()
	previous := p.aiAuditDeltaStates[inspection.stateKey]
	if p.aiAuditDeltaStates == nil {
		p.aiAuditDeltaStates = make(map[string]aiAuditDeltaState)
	}
	p.aiAuditDeltaStates[inspection.stateKey] = aiAuditDeltaState{
		messageCount: inspection.messageCount,
		prefixDigest: computeAIPrefixDigest(inspection.fingerprints),
		knownFingerprints: mergeAIKnownFingerprints(
			previous.knownFingerprints, inspection.fingerprints,
		),
		updatedAt:        now,
		pending:          previous.pending + 1,
		failed:           previous.failed,
		aiClassification: classification,
	}
	p.pruneAIAuditDeltaStatesLocked(now)
	return inspection.stateKey, inspection.messageCount
}

// incrementalAIAuditRequest keeps the previous message sequence reported for
// this terminal session and sends only unseen messages. Branching, compacted
// or shorter histories are compared against the persistent local fingerprint
// set instead of forcing a complete upload.
func (p *Proxy) incrementalAIAuditRequest(
	request *http.Request,
	host string,
	body []byte,
) ([]byte, bool, int, string) {
	if p == nil || request == nil || len(body) == 0 {
		return body, false, 0, ""
	}
	inspection, ok := inspectAIRequestIncrementWithIdentity(
		request,
		host,
		body,
		p.aiChatSessionIdentity(request, telemetry.ProcessInfo{}),
	)
	if !ok {
		return body, false, 0, ""
	}
	p.ensureAIAuditDeltaStateLoaded(inspection.stateKey)
	now := time.Now().UTC()
	p.aiAuditDeltaMu.Lock()
	previous, found := p.aiAuditDeltaStates[inspection.stateKey]
	var deltaMessages []json.RawMessage
	incremental := false
	if found && !previous.failed {
		deltaMessages, incremental = aiIncrementalDeltaMessages(
			inspection, previous,
		)
	}
	if p.aiAuditDeltaStates == nil {
		p.aiAuditDeltaStates = make(map[string]aiAuditDeltaState)
	}
	p.aiAuditDeltaStates[inspection.stateKey] = aiAuditDeltaState{
		messageCount: inspection.messageCount,
		prefixDigest: computeAIPrefixDigest(inspection.fingerprints),
		knownFingerprints: mergeAIKnownFingerprints(
			previous.knownFingerprints, inspection.fingerprints,
		),
		updatedAt:        now,
		pending:          previous.pending + 1,
		failed:           previous.failed,
		aiClassification: previous.aiClassification,
	}
	p.pruneAIAuditDeltaStatesLocked(now)
	p.aiAuditDeltaMu.Unlock()

	if !incremental {
		return body, false, inspection.messageCount, inspection.stateKey
	}
	deltaBody, err := buildIncrementalAIAuditBody(
		inspection.envelope, inspection.messageKey, deltaMessages,
	)
	if err != nil || len(deltaBody) >= len(body) {
		return body, false, inspection.messageCount, inspection.stateKey
	}
	return deltaBody, true, inspection.messageCount, inspection.stateKey
}

func buildIncrementalAIAuditBody(
	envelope map[string]json.RawMessage,
	messageKey string,
	messages []json.RawMessage,
) ([]byte, error) {
	deltaEnvelope := make(map[string]json.RawMessage, 5)
	for _, key := range []string{
		"model",
		"stream",
		"chat_session_id",
		"conversation_id",
	} {
		if value, found := envelope[key]; found {
			deltaEnvelope[key] = value
		}
	}
	encodedMessages, err := json.Marshal(messages)
	if err != nil {
		return nil, err
	}
	deltaEnvelope[messageKey] = encodedMessages
	return json.Marshal(deltaEnvelope)
}

func computeAIPrefixDigest(fingerprints [][sha256.Size]byte) [sha256.Size]byte {
	var digest [sha256.Size]byte
	var input [sha256.Size * 2]byte
	for _, fingerprint := range fingerprints {
		copy(input[:sha256.Size], digest[:])
		copy(input[sha256.Size:], fingerprint[:])
		digest = sha256.Sum256(input[:])
	}
	return digest
}

func aiIncrementalDeltaMessages(
	inspection *aiRequestIncrementInspection,
	previous aiAuditDeltaState,
) ([]json.RawMessage, bool) {
	if inspection == nil {
		return nil, false
	}
	if len(previous.knownFingerprints) > 0 {
		remaining := make(map[[sha256.Size]byte]int, len(previous.knownFingerprints))
		for fingerprint, count := range previous.knownFingerprints {
			remaining[fingerprint] = count
		}
		delta := make([]json.RawMessage, 0)
		for index, fingerprint := range inspection.fingerprints {
			if remaining[fingerprint] > 0 {
				remaining[fingerprint]--
				continue
			}
			delta = append(delta, inspection.messages[index])
		}
		return delta, true
	}
	if inspection.hasPrefix(previous.messageCount, previous.prefixDigest) {
		return append(
			[]json.RawMessage(nil), inspection.messages[previous.messageCount:]...,
		), true
	}
	return nil, false
}

func mergeAIKnownFingerprints(
	previous map[[sha256.Size]byte]int,
	fingerprints [][sha256.Size]byte,
) map[[sha256.Size]byte]int {
	merged := make(map[[sha256.Size]byte]int, len(previous)+len(fingerprints))
	for fingerprint, count := range previous {
		if count > 0 {
			merged[fingerprint] = count
		}
	}
	current := make(map[[sha256.Size]byte]int, len(fingerprints))
	for _, fingerprint := range fingerprints {
		current[fingerprint]++
	}
	for fingerprint, count := range current {
		if count > merged[fingerprint] {
			merged[fingerprint] = count
		}
	}
	if len(merged) > aiAuditKnownFingerprintMax {
		for fingerprint := range merged {
			delete(merged, fingerprint)
			if len(merged) <= aiAuditKnownFingerprintMax {
				break
			}
		}
	}
	return merged
}

func encodeAIKnownFingerprints(
	known map[[sha256.Size]byte]int,
) map[string]int {
	if len(known) == 0 {
		return nil
	}
	encoded := make(map[string]int, len(known))
	for fingerprint, count := range known {
		if count > 0 {
			encoded[hex.EncodeToString(fingerprint[:])] = count
		}
	}
	return encoded
}

func decodeAIKnownFingerprints(
	encoded map[string]int,
) (map[[sha256.Size]byte]int, error) {
	if len(encoded) == 0 {
		return nil, nil
	}
	known := make(map[[sha256.Size]byte]int, len(encoded))
	for value, count := range encoded {
		if count <= 0 {
			continue
		}
		decoded, err := hex.DecodeString(value)
		if err != nil || len(decoded) != sha256.Size {
			return nil, errors.New("invalid AI audit fingerprint history")
		}
		var fingerprint [sha256.Size]byte
		copy(fingerprint[:], decoded)
		known[fingerprint] = count
	}
	return known, nil
}

func (p *Proxy) pruneAIAuditDeltaStatesLocked(now time.Time) {
	for key, state := range p.aiAuditDeltaStates {
		if !state.updatedAt.IsZero() && now.Sub(state.updatedAt) > aiAuditDeltaStateTTL {
			delete(p.aiAuditDeltaStates, key)
		}
	}
	for len(p.aiAuditDeltaStates) > aiAuditDeltaMaxSessions {
		var oldestKey string
		var oldest time.Time
		for key, state := range p.aiAuditDeltaStates {
			if oldestKey == "" || state.updatedAt.Before(oldest) {
				oldestKey = key
				oldest = state.updatedAt
			}
		}
		if oldestKey == "" {
			return
		}
		delete(p.aiAuditDeltaStates, oldestKey)
	}
}

func (p *Proxy) invalidateIncrementalAIAuditSession(report protocol.AIAuditReport) {
	if p == nil {
		return
	}
	sessionID := strings.TrimSpace(report.ChatSessionID)
	host := strings.ToLower(strings.TrimSpace(report.TargetHost))
	if sessionID == "" || host == "" {
		return
	}
	prefix := sessionID + "\x00" + host + "\x00"
	p.aiAuditDeltaMu.Lock()
	for key := range p.aiAuditDeltaStates {
		if strings.HasPrefix(key, prefix) {
			delete(p.aiAuditDeltaStates, key)
		}
	}
	p.aiAuditDeltaMu.Unlock()
}

// resetIncrementalAIAuditStates drops only the process-local reservations.
// Confirmed SQLite watermarks remain available after a gateway reconnect or
// Guard restart, so unacknowledged messages are re-sent as a delta.
func (p *Proxy) resetIncrementalAIAuditStates() {
	if p == nil {
		return
	}
	p.aiAuditDeltaMu.Lock()
	p.aiAuditDeltaStates = make(map[string]aiAuditDeltaState)
	p.aiAuditDeltaMu.Unlock()
}

// clearIncrementalAIAuditStates drops unacknowledged in-memory reservations
// after a rule bundle change. Confirmed SQLite watermarks remain authoritative:
// the platform already owns the historical messages, so a rule change must not
// force the terminal to upload that history again. Any requested re-audit is
// driven from the platform's stored session history.
func (p *Proxy) clearIncrementalAIAuditStates() {
	if p == nil {
		return
	}
	p.resetIncrementalAIAuditStates()
}

// finishIncrementalAIAudit records the delivery result for one tracked
// request. Only a fully acknowledged state is persisted. A failed delivery
// drops the tentative in-memory state so the next request reloads the last
// confirmed SQLite watermark and retries the unacknowledged delta.
func (p *Proxy) finishIncrementalAIAudit(
	stateKey string,
	delivered bool,
) {
	if p == nil || strings.TrimSpace(stateKey) == "" {
		return
	}
	now := time.Now().UTC()
	p.aiAuditDeltaMu.Lock()
	state, found := p.aiAuditDeltaStates[stateKey]
	if !found {
		p.aiAuditDeltaMu.Unlock()
		return
	}
	if !delivered {
		delete(p.aiAuditDeltaStates, stateKey)
		p.aiAuditDeltaMu.Unlock()
		return
	}
	if state.pending > 0 {
		state.pending--
	}
	state.updatedAt = now
	p.aiAuditDeltaStates[stateKey] = state
	persist := state.pending == 0
	p.aiAuditDeltaMu.Unlock()
	if persist {
		p.persistAIAuditDeltaState(stateKey, state)
	}
}

func (p *Proxy) ensureAIAuditDeltaStateLoaded(stateKey string) {
	if p == nil || strings.TrimSpace(stateKey) == "" ||
		p.config.Telemetry == nil {
		return
	}
	p.aiAuditDeltaMu.Lock()
	_, found := p.aiAuditDeltaStates[stateKey]
	p.aiAuditDeltaMu.Unlock()
	if found {
		return
	}
	watermark, ok, err := p.config.Telemetry.LoadAIAuditWatermark(stateKey)
	if err != nil {
		log.Printf("load persisted AI audit watermark: %v", err)
		return
	}
	if !ok || watermark.MessageCount <= 0 ||
		len(watermark.PrefixDigest) != sha256.Size ||
		watermark.ClassificationClass != string(aitraffic.ClassAI) {
		return
	}
	var digest [sha256.Size]byte
	copy(digest[:], watermark.PrefixDigest)
	knownFingerprints, err := decodeAIKnownFingerprints(
		watermark.KnownFingerprints,
	)
	if err != nil {
		log.Printf("decode persisted AI audit fingerprint history: %v", err)
		return
	}
	loaded := aiAuditDeltaState{
		messageCount:      watermark.MessageCount,
		prefixDigest:      digest,
		knownFingerprints: knownFingerprints,
		updatedAt:         watermark.UpdatedAt,
		aiClassification: aitraffic.Result{
			Class:      aitraffic.Class(watermark.ClassificationClass),
			Confidence: aitraffic.Confidence(watermark.ClassificationConfidence),
			Reason:     watermark.ClassificationReason,
			Evidence: append(
				[]string(nil), watermark.ClassificationEvidence...,
			),
			Provider: watermark.ClassificationProvider,
			Protocol: watermark.ClassificationProtocol,
		},
	}
	p.aiAuditDeltaMu.Lock()
	if p.aiAuditDeltaStates == nil {
		p.aiAuditDeltaStates = make(map[string]aiAuditDeltaState)
	}
	if _, exists := p.aiAuditDeltaStates[stateKey]; !exists {
		p.aiAuditDeltaStates[stateKey] = loaded
	}
	p.aiAuditDeltaMu.Unlock()
}

func (p *Proxy) persistAIAuditDeltaState(
	stateKey string,
	state aiAuditDeltaState,
) {
	if p == nil || p.config.Telemetry == nil ||
		state.messageCount <= 0 || state.pending != 0 || state.failed ||
		state.aiClassification.Class != aitraffic.ClassAI {
		return
	}
	if err := p.config.Telemetry.SaveAIAuditWatermark(
		stateKey,
		telemetry.AIAuditWatermark{
			MessageCount:             state.messageCount,
			PrefixDigest:             append([]byte(nil), state.prefixDigest[:]...),
			KnownFingerprints:        encodeAIKnownFingerprints(state.knownFingerprints),
			ClassificationClass:      string(state.aiClassification.Class),
			ClassificationConfidence: string(state.aiClassification.Confidence),
			ClassificationReason:     state.aiClassification.Reason,
			ClassificationEvidence: append(
				[]string(nil), state.aiClassification.Evidence...,
			),
			ClassificationProvider: state.aiClassification.Provider,
			ClassificationProtocol: state.aiClassification.Protocol,
			RulesetVersion:         aimatch.CurrentRulesetVersion(),
			UpdatedAt:              state.updatedAt,
		},
	); err != nil {
		log.Printf("persist AI audit watermark: %v", err)
	}
}
