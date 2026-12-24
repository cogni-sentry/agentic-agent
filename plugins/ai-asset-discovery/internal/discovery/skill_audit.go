package discovery

import (
	"strings"

	"github.com/ai-asset-discovery/internal/model"
	skillpkg "github.com/ai-asset-discovery/internal/skill"
)

// attachAuditRisk delegates to the non-executing Skill auditor while keeping
// the discovery package free of another public dependency edge.
func attachAuditRisk(agent *model.DiscoveredAgent, skillFile string) {
	if agent == nil || strings.TrimSpace(skillFile) == "" {
		return
	}
	skillpkg.AttachAuditRisk(agent, skillFile)
}
