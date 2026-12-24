package telemetry

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

const aiAuditWatermarkLimit = 512

// AIAuditWatermark is the last successfully acknowledged request prefix for
// one terminal conversation. It is stored in the terminal's SQLite history so
// a Guard restart can continue sending only unacknowledged messages.
type AIAuditWatermark struct {
	MessageCount             int
	PrefixDigest             []byte
	KnownFingerprints        map[string]int
	ClassificationClass      string
	ClassificationConfidence string
	ClassificationReason     string
	ClassificationEvidence   []string
	ClassificationProvider   string
	ClassificationProtocol   string
	RulesetVersion           string
	UpdatedAt                time.Time
}

func (store *Store) LoadAIAuditWatermark(
	stateKey string,
) (AIAuditWatermark, bool, error) {
	database := store.aiAuditWatermarkDatabase()
	if database == nil || strings.TrimSpace(stateKey) == "" {
		return AIAuditWatermark{}, false, nil
	}
	var watermark AIAuditWatermark
	var evidenceJSON, fingerprintsJSON, updatedAt string
	err := database.QueryRow(`
		SELECT message_count, prefix_digest, known_fingerprints_json,
		       classification_class, classification_confidence,
		       classification_reason, classification_evidence_json,
		       classification_provider, classification_protocol,
		       ruleset_version, updated_at
		  FROM ai_audit_watermarks
		 WHERE state_key=?`,
		aiAuditWatermarkKey(stateKey),
	).Scan(
		&watermark.MessageCount,
		&watermark.PrefixDigest,
		&fingerprintsJSON,
		&watermark.ClassificationClass,
		&watermark.ClassificationConfidence,
		&watermark.ClassificationReason,
		&evidenceJSON,
		&watermark.ClassificationProvider,
		&watermark.ClassificationProtocol,
		&watermark.RulesetVersion,
		&updatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return AIAuditWatermark{}, false, nil
	}
	if err != nil {
		return AIAuditWatermark{}, false, err
	}
	if err := json.Unmarshal([]byte(evidenceJSON), &watermark.ClassificationEvidence); err != nil {
		return AIAuditWatermark{}, false, err
	}
	if err := json.Unmarshal([]byte(fingerprintsJSON), &watermark.KnownFingerprints); err != nil {
		return AIAuditWatermark{}, false, err
	}
	parsed, err := time.Parse(time.RFC3339Nano, updatedAt)
	if err != nil {
		return AIAuditWatermark{}, false, err
	}
	watermark.UpdatedAt = parsed.UTC()
	return watermark, true, nil
}

func (store *Store) SaveAIAuditWatermark(
	stateKey string,
	watermark AIAuditWatermark,
) error {
	database := store.aiAuditWatermarkDatabase()
	if database == nil || strings.TrimSpace(stateKey) == "" {
		return nil
	}
	if watermark.MessageCount <= 0 || len(watermark.PrefixDigest) != sha256.Size {
		return errors.New("invalid AI audit watermark")
	}
	updatedAt := watermark.UpdatedAt.UTC()
	if updatedAt.IsZero() {
		updatedAt = time.Now().UTC()
	}
	evidence, err := json.Marshal(watermark.ClassificationEvidence)
	if err != nil {
		return err
	}
	fingerprints, err := json.Marshal(watermark.KnownFingerprints)
	if err != nil {
		return err
	}
	if _, err := database.Exec(`
		INSERT INTO ai_audit_watermarks(
			state_key,message_count,prefix_digest,known_fingerprints_json,
			classification_class,classification_confidence,classification_reason,
			classification_evidence_json,classification_provider,
			classification_protocol,ruleset_version,updated_at
		) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(state_key) DO UPDATE SET
			message_count=excluded.message_count,
			prefix_digest=excluded.prefix_digest,
			known_fingerprints_json=excluded.known_fingerprints_json,
			classification_class=excluded.classification_class,
			classification_confidence=excluded.classification_confidence,
			classification_reason=excluded.classification_reason,
			classification_evidence_json=excluded.classification_evidence_json,
			classification_provider=excluded.classification_provider,
			classification_protocol=excluded.classification_protocol,
			ruleset_version=excluded.ruleset_version,
			updated_at=excluded.updated_at`,
		aiAuditWatermarkKey(stateKey),
		watermark.MessageCount,
		append([]byte(nil), watermark.PrefixDigest...),
		string(fingerprints),
		strings.TrimSpace(watermark.ClassificationClass),
		strings.TrimSpace(watermark.ClassificationConfidence),
		strings.TrimSpace(watermark.ClassificationReason),
		string(evidence),
		strings.TrimSpace(watermark.ClassificationProvider),
		strings.TrimSpace(watermark.ClassificationProtocol),
		strings.TrimSpace(watermark.RulesetVersion),
		updatedAt.Format(time.RFC3339Nano),
	); err != nil {
		return err
	}
	_, err = database.Exec(`
		DELETE FROM ai_audit_watermarks
		 WHERE state_key IN (
			SELECT state_key FROM ai_audit_watermarks
			 ORDER BY updated_at ASC
			 LIMIT -1 OFFSET ?
		 )`,
		aiAuditWatermarkLimit,
	)
	return err
}

func (store *Store) ClearAIAuditWatermarks() error {
	database := store.aiAuditWatermarkDatabase()
	if database == nil {
		return nil
	}
	_, err := database.Exec(`DELETE FROM ai_audit_watermarks`)
	return err
}

func (store *Store) aiAuditWatermarkDatabase() *sql.DB {
	if store == nil {
		return nil
	}
	store.mu.RLock()
	database := store.persistence
	store.mu.RUnlock()
	if database == nil {
		return nil
	}
	return database.db
}

func aiAuditWatermarkKey(stateKey string) string {
	sum := sha256.Sum256([]byte("v1\x00" + stateKey))
	return hex.EncodeToString(sum[:])
}
