package telemetry

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	AIConversationDirectionRequest  = "request"
	AIConversationDirectionResponse = "response"

	aiConversationMessageBatchSize = 200
)

// AIConversationMessage is one complete decoded model message stored by the
// terminal. Content is never a preview or fingerprint substitute: it retains
// the complete message bytes needed for later local analysis after a restart.
type AIConversationMessage struct {
	StateKey             string
	Direction            string
	SourceID             string
	ContentHash          string
	Occurrence           int
	Role                 string
	Event                string
	ToolName             string
	ToolUseID            string
	Content              []byte
	AnalysisComplete     bool
	AnalysisRuleset      string
	AnalysisCheckedAt    time.Time
	ReportAcknowledged   bool
	ReportAcknowledgedAt time.Time
	FirstSeenAt          time.Time
	LastSeenAt           time.Time
}

func (store *Store) AIConversationStorageAvailable() bool {
	return store != nil && store.aiAuditWatermarkDatabase() != nil
}

func (message AIConversationMessage) ID() string {
	return fmt.Sprintf("%s:%d", strings.TrimSpace(message.ContentHash), message.Occurrence)
}

func NormalizeAIConversationMessage(message AIConversationMessage) AIConversationMessage {
	message.StateKey = strings.TrimSpace(message.StateKey)
	message.Direction = strings.ToLower(strings.TrimSpace(message.Direction))
	message.SourceID = strings.TrimSpace(message.SourceID)
	message.ContentHash = strings.ToLower(strings.TrimSpace(message.ContentHash))
	message.Role = strings.ToLower(strings.TrimSpace(message.Role))
	message.Event = strings.ToLower(strings.TrimSpace(message.Event))
	message.ToolName = strings.TrimSpace(message.ToolName)
	message.ToolUseID = strings.TrimSpace(message.ToolUseID)
	message.Content = append([]byte(nil), message.Content...)
	return message
}

func validAIConversationMessage(message AIConversationMessage) bool {
	if message.StateKey == "" || message.ContentHash == "" ||
		message.Occurrence <= 0 || len(message.Content) == 0 {
		return false
	}
	return message.Direction == AIConversationDirectionRequest ||
		message.Direction == AIConversationDirectionResponse
}

// SaveAIConversationMessages inserts complete messages without overriding an
// already completed local analysis or upstream acknowledgement. Re-observing a
// message only advances last_seen_at.
func (store *Store) SaveAIConversationMessages(
	messages []AIConversationMessage,
) error {
	database := store.aiAuditWatermarkDatabase()
	if database == nil || len(messages) == 0 {
		return nil
	}
	transaction, err := database.Begin()
	if err != nil {
		return err
	}
	defer transaction.Rollback()
	now := time.Now().UTC()
	for index := range messages {
		message := NormalizeAIConversationMessage(messages[index])
		if !validAIConversationMessage(message) {
			return errors.New("invalid AI conversation message")
		}
		if message.FirstSeenAt.IsZero() {
			message.FirstSeenAt = now
		}
		if message.LastSeenAt.IsZero() {
			message.LastSeenAt = message.FirstSeenAt
		}
		if _, err := transaction.Exec(`
			INSERT INTO ai_conversation_messages(
				state_key,direction,source_id,content_hash,occurrence,role,event,
				tool_name,tool_use_id,content,analysis_complete,
				analysis_ruleset_version,report_acked,first_seen_at,last_seen_at
			) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
			ON CONFLICT(state_key,direction,content_hash,occurrence) DO UPDATE SET
				last_seen_at=CASE
					WHEN excluded.last_seen_at>ai_conversation_messages.last_seen_at
					THEN excluded.last_seen_at
					ELSE ai_conversation_messages.last_seen_at END`,
			message.StateKey,
			message.Direction,
			message.SourceID,
			message.ContentHash,
			message.Occurrence,
			message.Role,
			message.Event,
			message.ToolName,
			message.ToolUseID,
			message.Content,
			boolInt(message.AnalysisComplete),
			message.AnalysisRuleset,
			boolInt(message.ReportAcknowledged),
			message.FirstSeenAt.UTC().Format(time.RFC3339Nano),
			message.LastSeenAt.UTC().Format(time.RFC3339Nano),
		); err != nil {
			return err
		}
	}
	return transaction.Commit()
}

func (store *Store) LoadAIConversationMessages(
	stateKey, direction string,
) ([]AIConversationMessage, error) {
	database := store.aiAuditWatermarkDatabase()
	if database == nil || strings.TrimSpace(stateKey) == "" {
		return nil, nil
	}
	direction = strings.ToLower(strings.TrimSpace(direction))
	rows, err := database.Query(`
		SELECT state_key,direction,source_id,content_hash,occurrence,role,event,
		       tool_name,tool_use_id,content,analysis_complete,
		       analysis_ruleset_version,analysis_checked_at,
		       report_acked,report_acknowledged_at,first_seen_at,last_seen_at
		  FROM ai_conversation_messages
		 WHERE state_key=? AND direction=?
		 ORDER BY occurrence,first_seen_at,content_hash`,
		strings.TrimSpace(stateKey),
		direction,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]AIConversationMessage, 0)
	for rows.Next() {
		var message AIConversationMessage
		var analysisComplete, reportAcknowledged int
		var analysisChecked, reportAcknowledgedAt, firstSeen, lastSeen string
		if err := rows.Scan(
			&message.StateKey,
			&message.Direction,
			&message.SourceID,
			&message.ContentHash,
			&message.Occurrence,
			&message.Role,
			&message.Event,
			&message.ToolName,
			&message.ToolUseID,
			&message.Content,
			&analysisComplete,
			&message.AnalysisRuleset,
			&analysisChecked,
			&reportAcknowledged,
			&reportAcknowledgedAt,
			&firstSeen,
			&lastSeen,
		); err != nil {
			return nil, err
		}
		message.AnalysisComplete = analysisComplete != 0
		message.AnalysisCheckedAt, _ = time.Parse(time.RFC3339Nano, analysisChecked)
		message.ReportAcknowledged = reportAcknowledged != 0
		message.ReportAcknowledgedAt, _ = time.Parse(time.RFC3339Nano, reportAcknowledgedAt)
		message.FirstSeenAt, _ = time.Parse(time.RFC3339Nano, firstSeen)
		message.LastSeenAt, _ = time.Parse(time.RFC3339Nano, lastSeen)
		result = append(result, message)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return result, nil
}

func (store *Store) MarkAIConversationMessagesAnalyzed(
	stateKey, direction, rulesetVersion string,
	messageIDs []string,
	at time.Time,
) error {
	return store.updateAIConversationMessageFlags(
		stateKey, direction, messageIDs,
		"analysis_complete=1,analysis_ruleset_version=?,analysis_checked_at=?",
		[]any{strings.TrimSpace(rulesetVersion), at.UTC().Format(time.RFC3339Nano)},
	)
}

func (store *Store) MarkAIConversationMessagesAcknowledged(
	stateKey, direction string,
	messageIDs []string,
) error {
	return store.updateAIConversationMessageFlags(
		stateKey, direction, messageIDs,
		"report_acked=1,report_acknowledged_at=?",
		[]any{time.Now().UTC().Format(time.RFC3339Nano)},
	)
}

func (store *Store) updateAIConversationMessageFlags(
	stateKey, direction string,
	messageIDs []string,
	assignment string,
	prefixArguments []any,
) error {
	database := store.aiAuditWatermarkDatabase()
	if database == nil || len(messageIDs) == 0 {
		return nil
	}
	parsed := make(map[string]struct{}, len(messageIDs))
	for _, id := range messageIDs {
		id = strings.TrimSpace(id)
		if id != "" {
			parsed[id] = struct{}{}
		}
	}
	if len(parsed) == 0 {
		return nil
	}
	transaction, err := database.Begin()
	if err != nil {
		return err
	}
	defer transaction.Rollback()
	rows, err := transaction.Query(`
		SELECT content_hash,occurrence
		  FROM ai_conversation_messages
		 WHERE state_key=? AND direction=?`,
		strings.TrimSpace(stateKey), strings.ToLower(strings.TrimSpace(direction)),
	)
	if err != nil {
		return err
	}
	type key struct {
		hash       string
		occurrence int
	}
	keys := make([]key, 0, len(parsed))
	for rows.Next() {
		var hash string
		var occurrence int
		if err := rows.Scan(&hash, &occurrence); err != nil {
			rows.Close()
			return err
		}
		if _, wanted := parsed[fmt.Sprintf("%s:%d", hash, occurrence)]; wanted {
			keys = append(keys, key{hash: hash, occurrence: occurrence})
		}
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for start := 0; start < len(keys); start += aiConversationMessageBatchSize {
		end := min(start+aiConversationMessageBatchSize, len(keys))
		for _, item := range keys[start:end] {
			arguments := append([]any(nil), prefixArguments...)
			arguments = append(
				arguments,
				strings.TrimSpace(stateKey),
				strings.ToLower(strings.TrimSpace(direction)),
				item.hash,
				item.occurrence,
			)
			if _, err := transaction.Exec(
				`UPDATE ai_conversation_messages SET `+assignment+`
				  WHERE state_key=? AND direction=?
				    AND content_hash=? AND occurrence=?`,
				arguments...,
			); err != nil {
				return err
			}
		}
	}
	return transaction.Commit()
}

func boolInt(value bool) int {
	if value {
		return 1
	}
	return 0
}
