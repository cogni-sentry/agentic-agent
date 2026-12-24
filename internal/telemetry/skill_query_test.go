package telemetry

import (
	"testing"
	"time"
)

func TestQuerySkillsDeduplicatesStandaloneAndHostEmbeddedSkill(t *testing.T) {
	store := NewStore(1, time.Now(), "gateway:8443", "gateway", "", "", nil)
	path := "/home/alice/.codex/skills/review/SKILL.md"
	identity := "/home/alice/.codex/skills/review"
	store.ReplaceAssets([]AssetSummary{
		{
			ID: "codex", Name: "codex", DisplayName: "Codex", Confidence: "confirmed",
			AssetType: "process", Category: "cli_agent", SkillCount: 1,
			Skills: []AssetSkill{{
				Name: "review", FilePath: path,
				Tools: []string{"search"}, HostAssetID: "codex", HostName: "Codex",
			}},
		},
		{
			ID: "skill:review:abc123", Name: "skill:review:abc123", DisplayName: "review",
			Confidence: "confirmed", AssetType: "skill", Category: "skill", SkillCount: 1,
			Skills: []AssetSkill{{
				Name: "review", FilePath: path, Identity: identity,
				Description: "Review code changes", Tools: []string{"search"},
				HostAssetID: "codex", HostName: "Codex",
			}},
		},
	}, time.Now())

	page := store.QuerySkills(SkillQuery{Page: 1, PageSize: 25})
	if page.Total != 1 || len(page.Items) != 1 {
		t.Fatalf("skill dedup = %#v", page)
	}
	item := page.Items[0]
	if item.AgentID != "skill:review:abc123" || item.Description != "Review code changes" {
		t.Fatalf("standalone skill did not win dedup = %#v", item)
	}
	if item.HostAssetID != "codex" || item.HostName != "Codex" {
		t.Fatalf("standalone host metadata = %#v", item)
	}
}

func TestQuerySkillsSortsAcrossPages(t *testing.T) {
	store := NewStore(1, time.Now(), "", "", "", "", nil)
	store.ReplaceAssets([]AssetSummary{
		{
			ID: "agent-z", Name: "agent-z", DisplayName: "Zulu", Confidence: "confirmed",
			AssetType: "process", Category: "cli_agent", SkillCount: 2,
			Skills: []AssetSkill{
				{Name: "beta", FilePath: "/skills/beta/SKILL.md", Tools: []string{"read"}},
				{Name: "delta", FilePath: "/skills/delta/SKILL.md", Tools: []string{"read", "shell"}},
			},
		},
		{
			ID: "agent-a", Name: "agent-a", DisplayName: "Alpha", Confidence: "confirmed",
			AssetType: "process", Category: "cli_agent", SkillCount: 1,
			Skills: []AssetSkill{{Name: "alpha", FilePath: "/skills/alpha/SKILL.md"}},
		},
	}, time.Now())

	descending := store.QuerySkills(SkillQuery{Page: 1, PageSize: 2, Sort: "name", Order: "desc"})
	if len(descending.Items) != 2 || descending.Items[0].Name != "delta" || descending.Items[1].Name != "beta" {
		t.Fatalf("descending skills = %#v", descending)
	}
	tools := store.QuerySkills(SkillQuery{Page: 1, PageSize: 10, Sort: "tools", Order: "desc"})
	if len(tools.Items) != 3 || len(tools.Items[0].Tools) != 2 {
		t.Fatalf("tool-sorted skills = %#v", tools)
	}
}
