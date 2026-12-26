package telemetry

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"
	"time"
)

type SkillSummary struct {
	ID              string           `json:"id"`
	AgentID         string           `json:"agent_id"`
	AgentName       string           `json:"agent_name"`
	Name            string           `json:"name"`
	Description     string           `json:"description,omitempty"`
	FilePath        string           `json:"file_path"`
	Tools           []string         `json:"tools,omitempty"`
	Content         string           `json:"content,omitempty"`
	Identity        string           `json:"identity,omitempty"`
	HostAssetID     string           `json:"host_asset_id,omitempty"`
	HostName        string           `json:"host_name,omitempty"`
	Files           []AssetSkillFile `json:"files,omitempty"`
	ScanStatus      string           `json:"scan_status"`
	RiskLevel       string           `json:"risk_level,omitempty"`
	RiskScore       int              `json:"risk_score"`
	ScanSummary     string           `json:"scan_summary,omitempty"`
	ScanError       string           `json:"scan_error,omitempty"`
	ScannedAt       *time.Time       `json:"scanned_at,omitempty"`
	AutoScan        bool             `json:"auto_scan"`
	Engine          string           `json:"engine,omitempty"`
	ScanID          string           `json:"scan_id,omitempty"`
	BranchID        string           `json:"branch_id,omitempty"`
	Source          string           `json:"source,omitempty"`
	CacheHit        bool             `json:"cache_hit,omitempty"`
	Confidence      *float64         `json:"primary_confidence,omitempty"`
	Alerts          []SkillScanAlert `json:"alerts,omitempty"`
	Stats           *SkillScanStats  `json:"stats,omitempty"`
	Message         string           `json:"scan_message,omitempty"`
	ScanDescription string           `json:"scan_description,omitempty"`
}

type SkillQuery struct {
	Search   string
	Page     int
	PageSize int
	Sort     string
	Order    string
}

type SkillPage struct {
	Items    []SkillSummary `json:"items"`
	Total    int            `json:"total"`
	Page     int            `json:"page"`
	PageSize int            `json:"page_size"`
	Pages    int            `json:"pages"`
}

func (store *Store) QuerySkills(query SkillQuery) SkillPage {
	if query.Page <= 0 {
		query.Page = 1
	}
	if query.PageSize <= 0 {
		query.PageSize = 25
	}
	if query.PageSize > 100 {
		query.PageSize = 100
	}
	search := strings.ToLower(strings.TrimSpace(query.Search))
	store.mu.RLock()
	scanByPath := make(map[string]SkillScanItem, len(store.skillScan.Items))
	for _, item := range store.skillScan.Items {
		scanByPath[item.Path] = item
	}
	candidates := make(map[string]SkillSummary)
	for _, asset := range store.assets {
		for _, skill := range asset.Skills {
			key := skillDedupKey(asset, skill)
			item := SkillSummary{
				ID:          skillID(asset.ID, skill.FilePath),
				AgentID:     asset.ID,
				AgentName:   asset.DisplayName,
				Name:        skill.Name,
				Description: skill.Description,
				FilePath:    skill.FilePath,
				Tools:       append([]string(nil), skill.Tools...),
				Content:     "",
				Identity:    skill.Identity,
				HostAssetID: firstNonEmptyValue(skill.HostAssetID, asset.ID),
				HostName:    firstNonEmptyValue(skill.HostName, asset.DisplayName),
				Files:       skillFileMetadata(skill.Files),
				ScanStatus:  "unscanned",
				AutoScan:    store.skillScan.AutoScan,
			}
			if scan, ok := scanByPath[skill.FilePath]; ok {
				item.ScanStatus = scan.Status
				item.RiskLevel = scan.RiskLevel
				item.RiskScore = scan.RiskScore
				item.ScanSummary = scan.Summary
				item.ScanError = scan.Error
				item.ScannedAt = scan.ScannedAt
				item.Engine = scan.Engine
				item.ScanID = scan.ScanID
				item.BranchID = scan.BranchID
				item.Source = scan.Source
				item.CacheHit = scan.CacheHit
				item.Confidence = scan.Confidence
				item.Alerts = append([]SkillScanAlert(nil), scan.Alerts...)
				item.Stats = scan.Stats
				item.Message = scan.Message
				item.ScanDescription = scan.UnitDescription
			}
			if existing, ok := candidates[key]; !ok || preferSkillSummary(item, existing) {
				candidates[key] = item
			}
		}
	}
	var skills []SkillSummary
	for _, item := range candidates {
		if search != "" && !strings.Contains(strings.ToLower(strings.Join([]string{
			item.AgentID,
			item.AgentName,
			item.Name,
			item.Description,
			item.FilePath,
			strings.Join(item.Tools, " "),
		}, " ")), search) {
			continue
		}
		skills = append(skills, item)
	}
	store.mu.RUnlock()
	sortKey := strings.ToLower(strings.TrimSpace(query.Sort))
	descending := strings.EqualFold(strings.TrimSpace(query.Order), "desc")
	sort.SliceStable(skills, func(i, j int) bool {
		comparison := 0
		switch sortKey {
		case "name":
			comparison = strings.Compare(strings.ToLower(skills[i].Name), strings.ToLower(skills[j].Name))
		case "path":
			comparison = strings.Compare(strings.ToLower(skills[i].FilePath), strings.ToLower(skills[j].FilePath))
		case "scan":
			comparison = compareInt(skillScanRank(skills[i].ScanStatus), skillScanRank(skills[j].ScanStatus))
		case "risk":
			comparison = compareInt(skillRiskRank(skills[i].RiskLevel), skillRiskRank(skills[j].RiskLevel))
		case "tools":
			comparison = compareInt(len(skills[i].Tools), len(skills[j].Tools))
		case "scanned":
			if (skills[i].ScannedAt == nil) != (skills[j].ScannedAt == nil) {
				return skills[i].ScannedAt != nil
			}
			if skills[i].ScannedAt != nil && skills[j].ScannedAt != nil {
				comparison = skills[i].ScannedAt.Compare(*skills[j].ScannedAt)
			}
		case "agent", "":
			comparison = strings.Compare(strings.ToLower(skills[i].AgentName), strings.ToLower(skills[j].AgentName))
		}
		if comparison == 0 {
			comparison = strings.Compare(strings.ToLower(skills[i].AgentName), strings.ToLower(skills[j].AgentName))
		}
		if comparison == 0 {
			comparison = strings.Compare(strings.ToLower(skills[i].Name), strings.ToLower(skills[j].Name))
		}
		if descending {
			return comparison > 0
		}
		return comparison < 0
	})
	total := len(skills)
	pages := (total + query.PageSize - 1) / query.PageSize
	if pages > 0 && query.Page > pages {
		query.Page = pages
	}
	start := (query.Page - 1) * query.PageSize
	if start > total {
		start = total
	}
	end := start + query.PageSize
	if end > total {
		end = total
	}
	return SkillPage{
		Items:    skills[start:end],
		Total:    total,
		Page:     query.Page,
		PageSize: query.PageSize,
		Pages:    pages,
	}
}

func compareInt(left, right int) int {
	switch {
	case left < right:
		return -1
	case left > right:
		return 1
	default:
		return 0
	}
}

func skillScanRank(status string) int {
	switch strings.ToLower(status) {
	case "completed":
		return 0
	case "partial":
		return 1
	case "unscanned", "":
		return 2
	case "queued":
		return 3
	case "scanning":
		return 4
	case "too_large":
		return 5
	case "failed":
		return 6
	case "error":
		return 7
	default:
		return 8
	}
}

func skillRiskRank(level string) int {
	switch strings.ToLower(level) {
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

func skillFileMetadata(files []AssetSkillFile) []AssetSkillFile {
	if files == nil {
		return nil
	}
	result := make([]AssetSkillFile, len(files))
	for index, file := range files {
		file.Content = ""
		result[index] = file
	}
	return result
}

func (store *Store) Skill(id string) (SkillSummary, bool) {
	store.mu.RLock()
	defer store.mu.RUnlock()
	for _, asset := range store.assets {
		for _, skill := range asset.Skills {
			if skillID(asset.ID, skill.FilePath) == id || skill.StableID() == id {
				item := SkillSummary{
					ID:          id,
					AgentID:     asset.ID,
					AgentName:   asset.DisplayName,
					Name:        skill.Name,
					Description: skill.Description,
					FilePath:    skill.FilePath,
					Tools:       append([]string(nil), skill.Tools...),
					Content:     skill.Content,
					Identity:    skill.Identity,
					HostAssetID: firstNonEmptyValue(skill.HostAssetID, asset.ID),
					HostName:    firstNonEmptyValue(skill.HostName, asset.DisplayName),
					Files:       append([]AssetSkillFile(nil), skill.Files...),
					ScanStatus:  "unscanned",
					AutoScan:    store.skillScan.AutoScan,
				}
				for _, scan := range store.skillScan.Items {
					if scan.Path == skill.FilePath {
						item.ScanStatus = scan.Status
						item.RiskLevel = scan.RiskLevel
						item.RiskScore = scan.RiskScore
						item.ScanSummary = scan.Summary
						item.ScanError = scan.Error
						item.ScannedAt = scan.ScannedAt
						item.Engine = scan.Engine
						item.ScanID = scan.ScanID
						item.BranchID = scan.BranchID
						item.Source = scan.Source
						item.CacheHit = scan.CacheHit
						item.Confidence = scan.Confidence
						item.Alerts = append([]SkillScanAlert(nil), scan.Alerts...)
						item.Stats = scan.Stats
						item.Message = scan.Message
						item.ScanDescription = scan.UnitDescription
						break
					}
				}
				return item, true
			}
		}
	}
	return SkillSummary{}, false
}

func skillID(agentID, path string) string {
	sum := sha256.Sum256([]byte(agentID + "\x00" + path))
	return hex.EncodeToString(sum[:12])
}

// skillDedupKey prefers the SKILL.md path. Discovery can populate the folder
// identity on the standalone skill but not on the same skill embedded in its
// host, while both always share the file path.
func skillDedupKey(asset AssetSummary, skill AssetSkill) string {
	path := strings.ToLower(strings.TrimSpace(skill.FilePath))
	if path != "" {
		return path
	}
	if identity := strings.ToLower(strings.TrimSpace(skill.Identity)); identity != "" {
		return identity
	}
	return skillID(asset.ID, skill.Name)
}

// preferSkillSummary keeps the materialized standalone skill asset over the
// same skill embedded in its host. The standalone record carries the host
// reference explicitly and does not depend on whichever map entry is visited
// first during iteration.
func preferSkillSummary(candidate, existing SkillSummary) bool {
	candidateStandalone := candidate.AgentID != candidate.HostAssetID
	existingStandalone := existing.AgentID != existing.HostAssetID
	if candidateStandalone != existingStandalone {
		return candidateStandalone
	}
	if candidate.HostAssetID != existing.HostAssetID {
		return candidate.HostAssetID < existing.HostAssetID
	}
	return candidate.AgentID < existing.AgentID
}

func (skill AssetSkill) StableID() string {
	if identity := strings.ToLower(strings.TrimSpace(skill.Identity)); identity != "" {
		sum := sha256.Sum256([]byte(identity))
		return hex.EncodeToString(sum[:12])
	}
	return ""
}

func firstNonEmptyValue(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}
