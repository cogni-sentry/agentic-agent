package protocol

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"time"
)

const (
	PathSkillScanPolicy   = "/agenticguard/api/skill-scan/policy"
	PathSkillScanCommands = "/agenticguard/api/skill-scan/commands"
	PathSkillScanUpload   = "/agenticguard/api/skill-scan/upload"
	PathSkillScanStatus   = "/agenticguard/api/skill-scan/status"

	HeaderSkillID        = "X-AgenticGuard-Skill-ID"
	HeaderSkillAgentID   = "X-AgenticGuard-Skill-Agent-ID"
	HeaderSkillAgent     = "X-AgenticGuard-Skill-Agent"
	HeaderSkillName      = "X-AgenticGuard-Skill-Name"
	HeaderSkillPath      = "X-AgenticGuard-Skill-Path"
	HeaderSkillDigest    = "X-AgenticGuard-Skill-Digest"
	HeaderSkillType      = "X-AgenticGuard-Skill-Type"
	HeaderSkillActive    = "X-AgenticGuard-Skill-Active"
	HeaderSkillFetchOnly = "X-AgenticGuard-Skill-Fetch-Only"

	SkillCommandScan  = "scan"
	SkillCommandFetch = "fetch"
)

type SkillScanPolicy struct {
	TerminalID       string `json:"terminal_id"`
	AutoScan         bool   `json:"auto_scan"`
	SyncIntervalSecs int    `json:"sync_interval_seconds"`
	Revision         string `json:"revision"`
}

type SkillScanCommand struct {
	SkillID   string    `json:"skill_id"`
	RequestID string    `json:"request_id"`
	Force     bool      `json:"force"`
	Mode      string    `json:"mode,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

type SkillScanFinding struct {
	Title          string   `json:"title"`
	Severity       string   `json:"severity"`
	Evidence       []string `json:"evidence,omitempty"`
	Recommendation string   `json:"recommendation,omitempty"`
}

type SkillScanResult struct {
	SkillID       string             `json:"skill_id"`
	TerminalID    string             `json:"terminal_id"`
	AgentID       string             `json:"agent_id"`
	AgentName     string             `json:"agent_name"`
	Name          string             `json:"name"`
	FilePath      string             `json:"file_path"`
	SkillType     string             `json:"skill_type"`
	Digest        string             `json:"digest"`
	Status        string             `json:"status"`
	RiskLevel     string             `json:"risk_level,omitempty"`
	RiskScore     int                `json:"risk_score"`
	Summary       string             `json:"summary,omitempty"`
	Findings      []SkillScanFinding `json:"findings,omitempty"`
	Model         string             `json:"model,omitempty"`
	ArchiveBytes  int64              `json:"archive_bytes"`
	Error         string             `json:"error,omitempty"`
	Message       string             `json:"message,omitempty"`
	AutoScan      bool               `json:"auto_scan"`
	RequestMode   string             `json:"request_mode,omitempty"`
	ArchiveCached bool               `json:"archive_cached"`
	CachedAt      *time.Time         `json:"cached_at,omitempty"`
	RequestedAt   *time.Time         `json:"requested_at,omitempty"`
	ScannedAt     *time.Time         `json:"scanned_at,omitempty"`
	UpdatedAt     time.Time          `json:"updated_at"`
	ArchiveSHA256 string             `json:"archive_sha256,omitempty"`
	FindingCount  int                `json:"finding_count,omitempty"`
}

type SkillScanStatusUpdate struct {
	TerminalID   string             `json:"terminal_id"`
	SkillID      string             `json:"skill_id"`
	Digest       string             `json:"digest,omitempty"`
	Status       string             `json:"status"`
	RiskLevel    string             `json:"risk_level,omitempty"`
	RiskScore    int                `json:"risk_score,omitempty"`
	Summary      string             `json:"summary,omitempty"`
	Error        string             `json:"error,omitempty"`
	Message      string             `json:"message,omitempty"`
	ArchiveBytes int64              `json:"archive_bytes,omitempty"`
	Findings     []SkillScanFinding `json:"findings,omitempty"`
	ScannedAt    *time.Time         `json:"scanned_at,omitempty"`
}

func SkillID(terminalID, agentID, path string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(terminalID) + "\x00" +
		strings.TrimSpace(agentID) + "\x00" + strings.TrimSpace(path)))
	return hex.EncodeToString(sum[:12])
}
