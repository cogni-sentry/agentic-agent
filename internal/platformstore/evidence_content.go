package platformstore

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"agentic-agent/internal/securityaudit"
)

const (
	evidenceEncodingPlaintext = "plaintext-v1"
	evidenceEncodingAESGCM    = "aes-256-gcm-v1"
)

type evidenceContentCipher struct {
	keys       map[string]cipher.AEAD
	keyVersion string
}

func NewEvidenceCipher(secret []byte, keyVersion string) (*evidenceContentCipher, error) {
	key, err := decodeEvidenceKey(secret)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("initialize evidence cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("initialize evidence AES-GCM: %w", err)
	}
	if strings.TrimSpace(keyVersion) == "" {
		keyVersion = "v1"
	}
	return &evidenceContentCipher{
		keys:       map[string]cipher.AEAD{strings.TrimSpace(keyVersion): aead},
		keyVersion: strings.TrimSpace(keyVersion),
	}, nil
}

func (s *Store) ConfigureEvidenceEncryption(secret []byte, keyVersion string) error {
	if s == nil {
		return errors.New("platform store is closed")
	}
	contentCipher, err := NewEvidenceCipher(secret, keyVersion)
	if err != nil {
		return err
	}
	if s.contentCipher == nil {
		s.contentCipher = contentCipher
		return nil
	}
	for version, aead := range contentCipher.keys {
		s.contentCipher.keys[version] = aead
	}
	s.contentCipher.keyVersion = contentCipher.keyVersion
	return nil
}

func (s *Store) ConfigureEvidenceEncryptionFile(path, keyVersion string) error {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil
	}
	secret, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read evidence encryption key: %w", err)
	}
	return s.ConfigureEvidenceEncryption(secret, keyVersion)
}

func (s *Store) EncryptTerminalCredentialKey(credentialID string, key []byte) (
	encoding string,
	keyVersion string,
	nonce []byte,
	ciphertext []byte,
	err error,
) {
	if s == nil || s.contentCipher == nil {
		return "", "", nil, nil, errors.New("evidence encryption key is not configured")
	}
	keyVersion = s.contentCipher.keyVersion
	aead := s.contentCipher.keys[keyVersion]
	if aead == nil {
		return "", "", nil, nil, errors.New("evidence encryption key is unavailable")
	}
	nonce = make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", "", nil, nil, err
	}
	aad := []byte("terminal-credential:" + strings.TrimSpace(credentialID))
	ciphertext = aead.Seal(nil, nonce, key, aad)
	return evidenceEncodingAESGCM, keyVersion, nonce, ciphertext, nil
}

func (s *Store) DecryptTerminalCredentialKey(
	credentialID string,
	encoding string,
	keyVersion string,
	nonce []byte,
	ciphertext []byte,
) ([]byte, error) {
	if s == nil || s.contentCipher == nil {
		return nil, errors.New("evidence encryption key is not configured")
	}
	if encoding != evidenceEncodingAESGCM {
		return nil, fmt.Errorf("unsupported terminal credential key encoding %q", encoding)
	}
	aead := s.contentCipher.keys[strings.TrimSpace(keyVersion)]
	if aead == nil {
		return nil, fmt.Errorf("terminal credential key version %q is unavailable", keyVersion)
	}
	aad := []byte("terminal-credential:" + strings.TrimSpace(credentialID))
	plaintext, err := aead.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, errors.New("terminal credential key integrity check failed")
	}
	return plaintext, nil
}

func (s *Store) EncryptTerminalDistributionPassword(credentialID string, password []byte) (
	encoding string,
	keyVersion string,
	nonce []byte,
	ciphertext []byte,
	err error,
) {
	if s == nil || s.contentCipher == nil {
		return "", "", nil, nil, errors.New("evidence encryption key is not configured")
	}
	keyVersion = s.contentCipher.keyVersion
	aead := s.contentCipher.keys[keyVersion]
	if aead == nil {
		return "", "", nil, nil, errors.New("evidence encryption key is unavailable")
	}
	nonce = make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", "", nil, nil, err
	}
	aad := []byte("terminal-distribution-password:" + strings.TrimSpace(credentialID))
	ciphertext = aead.Seal(nil, nonce, password, aad)
	return evidenceEncodingAESGCM, keyVersion, nonce, ciphertext, nil
}

func (s *Store) DecryptTerminalDistributionPassword(
	credentialID string,
	encoding string,
	keyVersion string,
	nonce []byte,
	ciphertext []byte,
) ([]byte, error) {
	if len(ciphertext) == 0 {
		return nil, nil
	}
	if s == nil || s.contentCipher == nil {
		return nil, errors.New("evidence encryption key is not configured")
	}
	if encoding != evidenceEncodingAESGCM {
		return nil, fmt.Errorf("unsupported distribution password encoding %q", encoding)
	}
	aead := s.contentCipher.keys[strings.TrimSpace(keyVersion)]
	if aead == nil {
		return nil, fmt.Errorf("distribution password key version %q is unavailable", keyVersion)
	}
	aad := []byte("terminal-distribution-password:" + strings.TrimSpace(credentialID))
	plaintext, err := aead.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, errors.New("distribution password integrity check failed")
	}
	return plaintext, nil
}

func (s *Store) AddEvidenceEncryptionKeyFile(path, keyVersion string) error {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil
	}
	secret, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read previous evidence encryption key: %w", err)
	}
	contentCipher, err := NewEvidenceCipher(secret, keyVersion)
	if err != nil {
		return err
	}
	if s.contentCipher == nil {
		s.contentCipher = contentCipher
		return nil
	}
	for version, aead := range contentCipher.keys {
		s.contentCipher.keys[version] = aead
	}
	return nil
}

func decodeEvidenceKey(value []byte) ([]byte, error) {
	text := strings.TrimSpace(string(value))
	if decoded, err := base64.StdEncoding.DecodeString(text); err == nil && len(decoded) == 32 {
		return decoded, nil
	}
	if decoded, err := hex.DecodeString(text); err == nil && len(decoded) == 32 {
		return decoded, nil
	}
	if len(value) == 32 {
		return append([]byte(nil), value...), nil
	}
	digest := sha256.Sum256(value)
	if len(text) < 32 {
		return nil, errors.New("evidence encryption key must contain at least 32 characters")
	}
	return digest[:], nil
}

func contentObjectHash(content string) string {
	digest := sha256.Sum256([]byte(content))
	return hex.EncodeToString(digest[:])
}

func (s *Store) saveContentObject(
	tx *platformTx,
	content string,
	cache map[string]bool,
) (string, error) {
	if tx == nil || content == "" {
		return "", nil
	}
	hash := contentObjectHash(content)
	if cache != nil && cache[hash] {
		return hash, nil
	}
	if _, ok := s.contentHashes.Load(hash); ok {
		if cache != nil {
			cache[hash] = true
		}
		return hash, nil
	}
	encoding := evidenceEncodingPlaintext
	keyVersion := ""
	var nonce []byte
	stored := []byte(content)
	if s != nil && s.contentCipher != nil {
		encoding = evidenceEncodingAESGCM
		keyVersion = s.contentCipher.keyVersion
		aead := s.contentCipher.keys[keyVersion]
		nonce = make([]byte, aead.NonceSize())
		if _, err := rand.Read(nonce); err != nil {
			return "", err
		}
		stored = aead.Seal(nil, nonce, []byte(content), []byte(hash))
	}
	now := time.Now().UTC()
	_, err := tx.Exec(
		`INSERT INTO security_audit_content_objects(
			object_hash, encoding, key_version, nonce, content,
			byte_length, ref_count, created_at, last_seen_at
		) VALUES(?,?,?,?,?,?,1,?,?)
		ON CONFLICT(object_hash) DO UPDATE SET
			ref_count=security_audit_content_objects.ref_count+1,
			last_seen_at=excluded.last_seen_at`,
		hash, encoding, keyVersion, nonce, stored, len([]byte(content)), now, now,
	)
	if err != nil {
		return "", err
	}
	if cache != nil {
		cache[hash] = true
	}
	return hash, nil
}

func (s *Store) primeContentHashCache() error {
	if s == nil || s.db == nil {
		return errors.New("platform store is closed")
	}
	var primeErr error
	s.contentHashesOnce.Do(func() {
		rows, err := s.db.Query(`SELECT object_hash FROM security_audit_content_objects`)
		if err != nil {
			primeErr = err
			return
		}
		defer rows.Close()
		for rows.Next() {
			var hash string
			if err := rows.Scan(&hash); err != nil {
				primeErr = err
				return
			}
			s.contentHashes.Store(hash, true)
		}
		primeErr = rows.Err()
	})
	return primeErr
}

func (s *Store) rememberContentHashes(cache map[string]bool) {
	if s == nil {
		return
	}
	for hash := range cache {
		s.contentHashes.Store(hash, true)
	}
}

func (s *Store) loadContentObjects(hashes []string) (map[string]string, error) {
	result := make(map[string]string, len(hashes))
	hashes = uniqueStoreStrings(hashes)
	if len(hashes) == 0 {
		return result, nil
	}
	if len(hashes) > 200000 {
		return nil, fmt.Errorf("too many content objects requested: %d", len(hashes))
	}
	const hashChunk = 5000
	for offset := 0; offset < len(hashes); offset += hashChunk {
		end := min(offset+hashChunk, len(hashes))
		chunk := hashes[offset:end]
		params := strings.TrimRight(strings.Repeat("?,", len(chunk)), ",")
		args := make([]any, 0, len(chunk))
		for _, hash := range chunk {
			args = append(args, hash)
		}
		rows, err := s.db.Query(
			`SELECT object_hash, encoding, key_version, nonce, content
			 FROM security_audit_content_objects
			 WHERE object_hash IN (`+params+`)`,
			args...,
		)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var hash, encoding, keyVersion string
			var nonce, content []byte
			if err := rows.Scan(&hash, &encoding, &keyVersion, &nonce, &content); err != nil {
				rows.Close()
				return nil, err
			}
			plaintext, err := s.decodeContentObject(hash, encoding, keyVersion, nonce, content)
			if err != nil {
				rows.Close()
				return nil, err
			}
			result[hash] = plaintext
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, err
		}
		if err := rows.Close(); err != nil {
			return nil, err
		}
	}
	return result, nil
}

func (s *Store) decodeContentObject(
	hash, encoding, keyVersion string,
	nonce, content []byte,
) (string, error) {
	switch encoding {
	case "", evidenceEncodingPlaintext:
		return string(content), nil
	case evidenceEncodingAESGCM:
		if s == nil || s.contentCipher == nil {
			return "", errors.New("evidence encryption key is not configured")
		}
		if keyVersion == "" {
			keyVersion = s.contentCipher.keyVersion
		}
		aead := s.contentCipher.keys[keyVersion]
		if aead == nil {
			return "", fmt.Errorf("unsupported evidence key version %q", keyVersion)
		}
		plaintext, err := aead.Open(nil, nonce, content, []byte(hash))
		if err != nil {
			return "", fmt.Errorf("decrypt evidence object %s: %w", hash, err)
		}
		return string(plaintext), nil
	default:
		return "", fmt.Errorf("unsupported evidence object encoding %q", encoding)
	}
}

func uniqueStoreStrings(values []string) []string {
	seen := make(map[string]bool, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value != "" && !seen[value] {
			seen[value] = true
			result = append(result, value)
		}
	}
	return result
}

func (s *Store) RecordSecurityAuditEvidenceAccess(
	auditID, actor, remoteAddress, purpose string,
) error {
	if s == nil || s.db == nil {
		return errors.New("platform store is closed")
	}
	if strings.TrimSpace(auditID) == "" {
		return errors.New("audit ID is required")
	}
	_, err := s.db.Exec(
		`INSERT INTO security_audit_evidence_access(
			audit_id, actor, remote_address, purpose, accessed_at
		) VALUES(?,?,?,?,?)`,
		auditID, safePostgresText(actor), safePostgresText(remoteAddress),
		defaultEvidenceAccessPurpose(purpose), time.Now().UTC(),
	)
	return err
}

type SecurityAuditEvidenceAccess struct {
	AuditID       string    `json:"audit_id"`
	Actor         string    `json:"actor"`
	RemoteAddress string    `json:"remote_address"`
	Purpose       string    `json:"purpose"`
	AccessedAt    time.Time `json:"accessed_at"`
}

func (s *Store) LoadSecurityAuditEvidenceAccess(
	auditID string,
	limit int,
) ([]SecurityAuditEvidenceAccess, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("platform store is closed")
	}
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	rows, err := s.db.Query(
		`SELECT audit_id, actor, remote_address, purpose, accessed_at
		 FROM security_audit_evidence_access
		 WHERE audit_id=? ORDER BY accessed_at DESC LIMIT ?`,
		strings.TrimSpace(auditID), limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]SecurityAuditEvidenceAccess, 0)
	for rows.Next() {
		var item SecurityAuditEvidenceAccess
		if err := rows.Scan(
			&item.AuditID, &item.Actor, &item.RemoteAddress,
			&item.Purpose, &item.AccessedAt,
		); err != nil {
			return nil, err
		}
		result = append(result, item)
	}
	return result, rows.Err()
}

// PruneSecurityAuditContentObjects removes unreferenced encrypted objects after
// the retention boundary. References are checked against every table and
// summary hash column that can materialize an object.
func (s *Store) PruneSecurityAuditContentObjects(
	olderThan time.Time,
) (int64, error) {
	if s == nil || s.db == nil {
		return 0, errors.New("platform store is closed")
	}
	if olderThan.IsZero() {
		return 0, errors.New("content object retention boundary is required")
	}
	result, err := s.db.Exec(
		`WITH candidates AS (
			SELECT o.object_hash
			FROM security_audit_content_objects o
			WHERE o.last_seen_at < ?
			  AND NOT EXISTS (
				SELECT 1 FROM security_audit_messages m WHERE m.content_hash=o.object_hash
			  )
			  AND NOT EXISTS (
				SELECT 1 FROM security_audit_evidence e WHERE e.content_hash=o.object_hash
			  )
			  AND NOT EXISTS (
				SELECT 1 FROM security_audit_finding_evidence_refs r WHERE r.quote_hash=o.object_hash
			  )
			  AND NOT EXISTS (
				SELECT 1 FROM security_audit_results a
				WHERE a.latest_prompt_hash=o.object_hash
				   OR a.latest_response_hash=o.object_hash
				   OR a.evidence_preview_hash=o.object_hash
			  )
			LIMIT 1000
		)
		DELETE FROM security_audit_content_objects o
		USING candidates c
		WHERE o.object_hash=c.object_hash`,
		olderThan.UTC(),
	)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

func defaultEvidenceAccessPurpose(value string) string {
	if strings.TrimSpace(value) == "" {
		return "audit_detail"
	}
	return strings.TrimSpace(value)
}

func projectAuditContentForStorage(
	s *Store,
	tx *platformTx,
	result securityaudit.AuditResult,
	cache map[string]bool,
) (securityaudit.AuditResult, error) {
	projected := result
	projected.StorageVersion = 2
	projected.LatestPrompt = ""
	projected.LatestResponse = ""
	var err error
	projected.Conversation, err = projectMessagesForStorage(s, tx, result.Conversation, cache)
	if err != nil {
		return projected, err
	}
	projected.AuditInputConversation, err = projectMessagesForStorage(s, tx, result.AuditInputConversation, cache)
	if err != nil {
		return projected, err
	}
	projected.NormalizedConversation, err = projectMessagesForStorage(s, tx, result.NormalizedConversation, cache)
	if err != nil {
		return projected, err
	}
	projected.Evidence = append([]securityaudit.Evidence(nil), result.Evidence...)
	for index := range projected.Evidence {
		item := &projected.Evidence[index]
		contentHash, err := s.saveContentObject(tx, item.Text, cache)
		if err != nil {
			return projected, err
		}
		item.ContentHash = contentHash
		item.Text = ""
	}
	projected.Findings = append([]securityaudit.Finding(nil), result.Findings...)
	for index := range projected.Findings {
		finding := &projected.Findings[index]
		finding.EvidenceRefs = append([]securityaudit.FindingEvidenceRef(nil), finding.EvidenceRefs...)
		for refIndex := range finding.EvidenceRefs {
			ref := &finding.EvidenceRefs[refIndex]
			if ref.Quote == "" {
				continue
			}
			hash, err := s.saveContentObject(tx, ref.Quote, cache)
			if err != nil {
				return projected, err
			}
			ref.QuoteHash = hash
			ref.Quote = ""
		}
	}
	return projected, nil
}

func projectMessagesForStorage(
	s *Store,
	tx *platformTx,
	messages []securityaudit.Message,
	cache map[string]bool,
) ([]securityaudit.Message, error) {
	result := append([]securityaudit.Message(nil), messages...)
	for index := range result {
		hash, err := s.saveContentObject(tx, result[index].Content, cache)
		if err != nil {
			return nil, err
		}
		result[index].ContentHash = hash
		result[index].Content = ""
	}
	return result, nil
}

func (s *Store) hydrateAuditContent(result *securityaudit.AuditResult) error {
	if s == nil || result == nil {
		return nil
	}
	hashes := auditResultContentHashes(*result)
	objects, err := s.loadContentObjects(hashes)
	if err != nil {
		return err
	}
	s.applyAuditContentObjects(result, objects)
	return nil
}

// hydrateAuditResults loads all content objects for a set of audits in one
// batch. Session views can contain hundreds of small per-turn snapshots; doing
// one content-object query per snapshot turns a few milliseconds of database
// work into several seconds of round trips.
func (s *Store) hydrateAuditResults(results []securityaudit.AuditResult) error {
	if s == nil || len(results) == 0 {
		return nil
	}
	hashes := make([]string, 0, len(results)*4)
	for index := range results {
		hashes = append(hashes, auditResultContentHashes(results[index])...)
	}
	objects, err := s.loadContentObjects(hashes)
	if err != nil {
		return err
	}
	for index := range results {
		s.applyAuditContentObjects(&results[index], objects)
	}
	return nil
}

func auditResultContentHashes(result securityaudit.AuditResult) []string {
	hashes := make([]string, 0, len(result.Conversation)+len(result.Evidence)+4)
	collectMessageHashes := func(messages []securityaudit.Message) {
		for _, message := range messages {
			hashes = append(hashes, message.ContentHash)
		}
	}
	collectMessageHashes(result.Conversation)
	collectMessageHashes(result.AuditInputConversation)
	collectMessageHashes(result.NormalizedConversation)
	for _, evidence := range result.Evidence {
		hashes = append(hashes, evidence.ContentHash)
	}
	for _, finding := range result.Findings {
		for _, ref := range finding.EvidenceRefs {
			if ref.Quote == "" {
				hashes = append(hashes, ref.QuoteHash)
			}
		}
	}
	return hashes
}

func (s *Store) applyAuditContentObjects(
	result *securityaudit.AuditResult,
	objects map[string]string,
) {
	if s == nil || result == nil {
		return
	}
	hydrateMessages := func(messages []securityaudit.Message) {
		for index := range messages {
			if messages[index].Content == "" && messages[index].ContentHash != "" {
				messages[index].Content = objects[messages[index].ContentHash]
			}
		}
	}
	hydrateMessages(result.Conversation)
	hydrateMessages(result.AuditInputConversation)
	hydrateMessages(result.NormalizedConversation)
	for index := range result.Evidence {
		if result.Evidence[index].Text == "" && result.Evidence[index].ContentHash != "" {
			result.Evidence[index].Text = objects[result.Evidence[index].ContentHash]
		}
	}
	for findingIndex := range result.Findings {
		for refIndex := range result.Findings[findingIndex].EvidenceRefs {
			ref := &result.Findings[findingIndex].EvidenceRefs[refIndex]
			if ref.Quote == "" && ref.QuoteHash != "" {
				ref.Quote = objects[ref.QuoteHash]
			}
		}
	}
	if result.LatestPrompt == "" {
		_, _, result.LatestPrompt, result.LatestResponse = auditConversationSummary(*result)
	}
	normalizeLegacyOperationalFields(result)
}

// RotateSecurityAuditContentObjects re-encrypts a bounded number of objects
// under the primary key. Legacy key versions remain readable until rotation is
// complete.
func (s *Store) RotateSecurityAuditContentObjects(limit int) (int, error) {
	if s == nil || s.db == nil || s.contentCipher == nil {
		return 0, errors.New("evidence encryption key is not configured")
	}
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	if err := s.primeContentHashCache(); err != nil {
		return 0, err
	}
	rows, err := s.db.Query(
		`SELECT object_hash, encoding, key_version, nonce, content
		 FROM security_audit_content_objects
		 WHERE encoding=? AND key_version<>?
		 ORDER BY created_at LIMIT ?`,
		evidenceEncodingAESGCM, s.contentCipher.keyVersion, limit,
	)
	if err != nil {
		return 0, err
	}
	type object struct {
		hash, encoding, keyVersion string
		nonce, content             []byte
	}
	objects := make([]object, 0, limit)
	for rows.Next() {
		var item object
		if err := rows.Scan(
			&item.hash, &item.encoding, &item.keyVersion,
			&item.nonce, &item.content,
		); err != nil {
			rows.Close()
			return 0, err
		}
		objects = append(objects, item)
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}
	for _, item := range objects {
		plaintext, err := s.decodeContentObject(
			item.hash, item.encoding, item.keyVersion, item.nonce, item.content,
		)
		if err != nil {
			return 0, err
		}
		nonce := make([]byte, s.contentCipher.keys[s.contentCipher.keyVersion].NonceSize())
		if _, err := rand.Read(nonce); err != nil {
			return 0, err
		}
		sealed := s.contentCipher.keys[s.contentCipher.keyVersion].Seal(
			nil, nonce, []byte(plaintext), []byte(item.hash),
		)
		if _, err := s.db.Exec(
			`UPDATE security_audit_content_objects
			 SET key_version=?, nonce=?, content=?, last_seen_at=?
			 WHERE object_hash=?`,
			s.contentCipher.keyVersion, nonce, sealed, time.Now().UTC(), item.hash,
		); err != nil {
			return 0, err
		}
	}
	return len(objects), nil
}

// CompactSecurityAuditEvidence rewrites a bounded number of legacy audit rows
// into content-addressed storage. The operation is idempotent and preserves
// alert identity and lifecycle state.
func (s *Store) CompactSecurityAuditEvidence(limit int) (int, error) {
	if s == nil || s.db == nil {
		return 0, errors.New("platform store is closed")
	}
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.db.Query(
		`SELECT audit_id FROM security_audit_results
		 WHERE storage_version < 2
		 ORDER BY audited_at LIMIT ?`,
		limit,
	)
	if err != nil {
		return 0, err
	}
	ids := make([]string, 0, limit)
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, err
		}
		ids = append(ids, id)
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}
	if len(ids) == 0 {
		return 0, nil
	}
	results := make([]securityaudit.AuditResult, 0, len(ids))
	for _, id := range ids {
		result, found, err := s.LoadSecurityAudit(id)
		if err != nil {
			return 0, err
		}
		if found {
			results = append(results, result)
		}
	}
	if err := s.saveCompactedSecurityAudits(results); err != nil {
		return 0, err
	}
	return len(results), nil
}

func (s *Store) saveCompactedSecurityAudits(results []securityaudit.AuditResult) error {
	if len(results) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	objectCache := make(map[string]bool)
	for index := range results {
		if err := s.saveSecurityAuditTxMode(tx, &results[index], false, objectCache); err != nil {
			return err
		}
	}
	if err := bumpStatRevision(tx, securityStatsScope); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.rememberContentHashes(objectCache)
	return nil
}
