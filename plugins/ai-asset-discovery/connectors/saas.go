package connectors

import "strings"

type slackApprovedApp struct {
	App    slackApp `json:"app"`
	Scopes []struct {
		Name string `json:"name"`
	} `json:"scopes"`
}

type slackApp struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	HomepageURL string `json:"app_homepage_url"`
	IsInternal  bool   `json:"is_internal"`
}

type slackApprovedExport struct {
	ApprovedApps []slackApprovedApp `json:"approved_apps"`
}

type githubInstallation struct {
	AppSlug     string            `json:"app_slug"`
	Permissions map[string]string `json:"permissions"`
	SuspendedAt any               `json:"suspended_at"`
}

type githubInstallations struct {
	Installations []githubInstallation `json:"installations"`
}

// Verified vendors whose Slack apps delegate work and act through write
// scopes. AI chat-only domains stay LLM-tier.
var slackAgentDomains = map[string]bool{
	"zapier.com": true, "salesforce.com": true, "devin.ai": true,
	"lindy.ai": true, "sierra.ai": true, "glean.com": true, "claude.ai": true,
}

var slackReadScopes = map[string]bool{"chat:write": false, "files:read": false, "channels:read": false, "users:read": false, "im:history": false, "channels:history": false, "users:read.email": false, "app_mentions:read": false}

var slackWriteScopes = map[string]bool{"files:write": true, "im:write": true, "reactions:write": true, "channels:manage": true, "chat:write": true, "commands": true}

var githubAgentApps = map[string]bool{
	"claude": true, "copilot-swe-agent": true, "coderabbitai": true,
	"devin-ai-integration": true, "cursor": true, "chatgpt-codex-connector": true,
	"google-labs-jules": true, "sweep-ai": true, "ellipsis-dev": true, "qodo-merge-pro": true,
}

var githubLLMApps = map[string]bool{"greptile-apps": true, "ai-release-notes": true, "pr-summary-ai": true}

func scanSaaS(root string) (Result, error) {
	result := newResult()
	found := false
	if data, present, err := readOptional(root, "slack/admin.apps.approved.list.json"); err != nil {
		result.issue("read Slack approved apps: %v", err)
	} else if present {
		found = true
		result.ScannedFiles = append(result.ScannedFiles, "slack/admin.apps.approved.list.json")
		if err := scanSlackApps(data, &result); err != nil {
			result.issue("parse Slack approved apps: %v", err)
		}
	}
	if data, present, err := readOptional(root, "github/installations.json"); err != nil {
		result.issue("read GitHub installations: %v", err)
	} else if present {
		found = true
		result.ScannedFiles = append(result.ScannedFiles, "github/installations.json")
		if err := scanGitHubInstallations(data, &result); err != nil {
			result.issue("parse GitHub installations: %v", err)
		}
	}
	if !found {
		result.issue("SaaS export contains no supported Slack or GitHub files")
	}
	return result.finish(), nil
}

func scanSlackApps(data []byte, result *Result) error {
	var export slackApprovedExport
	if err := decodeJSON(data, &export); err != nil {
		return err
	}
	for _, item := range export.ApprovedApps {
		domain := hostname(item.App.HomepageURL)
		scopes := make([]string, 0, len(item.Scopes))
		write := false
		for _, scope := range item.Scopes {
			scopes = append(scopes, scope.Name)
			if slackWriteScopes[lowerTrim(scope.Name)] || scope.Name == "files:write" || scope.Name == "im:write" || scope.Name == "reactions:write" || scope.Name == "channels:manage" {
				write = true
			}
		}
		label, evidence := "", ""
		if slackAgentDomains[domain] && write {
			label, evidence = LabelAgent, "verified agent vendor "+domain+" with write-capable scopes"
		} else if item.App.IsInternal && write && descriptionShowsAutonomousAction(item.App.Description) {
			label, evidence = LabelAgent, "internal assistant description shows autonomous action and write scopes"
		} else if identityLLMDomains[domain] || domain == "openai.com" {
			label, evidence = LabelLLM, "verified AI chat or transcription vendor "+domain
		}
		if label != "" {
			result.add(Entity{
				Key: "app:" + item.App.ID, Kind: "app", Label: label, Name: item.App.Name,
				Platform: "slack", Evidence: evidence, Details: map[string]string{"scopes": strings.Join(scopes, ",")},
			})
		}
	}
	return nil
}

func scanGitHubInstallations(data []byte, result *Result) error {
	var export githubInstallations
	if err := decodeJSON(data, &export); err != nil {
		return err
	}
	for _, installation := range export.Installations {
		slug := lowerTrim(installation.AppSlug)
		write := githubWritePermissions(installation.Permissions)
		label := ""
		evidence := ""
		if githubAgentApps[slug] && write {
			label, evidence = LabelAgent, "coding agent app with write-capable repository permissions"
		} else if githubLLMApps[slug] && !write {
			label, evidence = LabelLLM, "AI review app limited to read permissions"
		}
		if label != "" {
			result.add(Entity{
				Key: "app:" + slug, Kind: "app", Label: label, Name: slug,
				Platform: "github", Evidence: evidence,
				Details: map[string]string{"permissions": permissionKeys(installation.Permissions)},
			})
		}
	}
	return nil
}

func githubWritePermissions(permissions map[string]string) bool {
	for _, permission := range permissions {
		if strings.EqualFold(strings.TrimSpace(permission), "write") {
			return true
		}
	}
	return false
}

func permissionKeys(permissions map[string]string) string {
	values := make([]string, 0, len(permissions))
	for key, value := range permissions {
		if strings.EqualFold(value, "write") {
			values = append(values, key)
		}
	}
	sortStrings(values)
	return strings.Join(values, ",")
}

func descriptionShowsAutonomousAction(description string) bool {
	value := lowerTrim(description)
	return (strings.Contains(value, "gpt") || strings.Contains(value, "llm") || strings.Contains(value, "ai ")) &&
		(strings.Contains(value, "file") || strings.Contains(value, "files") || strings.Contains(value, "ticket") || strings.Contains(value, "create") || strings.Contains(value, "send") || strings.Contains(value, "update") || strings.Contains(value, "autonomous") || strings.Contains(value, "assistant"))
}
