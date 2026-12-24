package telemetry

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"strings"
	"time"
)

const localConversationStateLimit = 1024

// LocalConversationIngestionState records the last content digest and rule
// version processed for one local app transcript. It is keyed by a digest of
// the adapter, profile, application and conversation identity so no path or
// conversation title is written to this state table.
type LocalConversationIngestionState struct {
	Digest         [sha256.Size]byte
	RulesetVersion string
	UpdatedAt      time.Time
}

func (store *Store) LoadLocalConversationState(
	stateKey string,
) (LocalConversationIngestionState, bool, error) {
	database := store.aiAuditWatermarkDatabase()
	if database == nil || strings.TrimSpace(stateKey) == "" {
		return LocalConversationIngestionState{}, false, nil
	}
	key := localConversationStateStorageKey(stateKey)
	var state LocalConversationIngestionState
	var digest []byte
	var updatedAt string
	err := database.QueryRow(`
		SELECT content_digest, ruleset_version, updated_at
		  FROM local_conversation_state
		 WHERE state_key=?`,
		key,
	).Scan(&digest, &state.RulesetVersion, &updatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return LocalConversationIngestionState{}, false, nil
	}
	if err != nil {
		return LocalConversationIngestionState{}, false, err
	}
	if len(digest) != sha256.Size {
		return LocalConversationIngestionState{}, false, errors.New("invalid local conversation digest")
	}
	copy(state.Digest[:], digest)
	state.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updatedAt)
	return state, true, nil
}

func (store *Store) SaveLocalConversationState(
	stateKey string,
	state LocalConversationIngestionState,
) error {
	database := store.aiAuditWatermarkDatabase()
	if database == nil || strings.TrimSpace(stateKey) == "" {
		return nil
	}
	updatedAt := state.UpdatedAt.UTC()
	if updatedAt.IsZero() {
		updatedAt = time.Now().UTC()
	}
	key := localConversationStateStorageKey(stateKey)
	_, err := database.Exec(`
		INSERT INTO local_conversation_state(
			state_key,content_digest,ruleset_version,updated_at
		) VALUES(?,?,?,?)
		ON CONFLICT(state_key) DO UPDATE SET
			content_digest=excluded.content_digest,
			ruleset_version=excluded.ruleset_version,
			updated_at=excluded.updated_at`,
		key,
		append([]byte(nil), state.Digest[:]...),
		strings.TrimSpace(state.RulesetVersion),
		updatedAt.Format(time.RFC3339Nano),
	)
	if err != nil {
		return err
	}
	_, err = database.Exec(`
		DELETE FROM local_conversation_state
		 WHERE state_key IN (
			SELECT state_key FROM local_conversation_state
			 ORDER BY updated_at ASC
			 LIMIT -1 OFFSET ?
		 )`,
		localConversationStateLimit,
	)
	return err
}

func localConversationStateStorageKey(stateKey string) string {
	sum := sha256.Sum256([]byte("local-conversation-v1\x00" + stateKey))
	return hex.EncodeToString(sum[:])
}
