package connectors

import (
	"net/url"
	"path/filepath"
	"sort"
	"strings"
)

var identityAgentDomains = map[string]bool{
	"zapier.com":                  true,
	"glean.com":                   true,
	"copilotstudio.microsoft.com": true,
	"relevanceai.com":             true,
	"lindy.ai":                    true,
	"devin.ai":                    true,
	"sierra.ai":                   true,
}

var identityLLMDomains = map[string]bool{
	"chatgpt.com":   true,
	"claude.ai":     true,
	"otter.ai":      true,
	"fireflies.ai":  true,
	"perplexity.ai": true,
	"read.ai":       true,
	"grammarly.com": true,
}

var agentFrameworkMarkers = []string{
	"langgraph", "langchain", "crewai", "semantic kernel", "autogen",
	"openai agents sdk", "mcp", "bedrock agent", "agent sdk",
}

type oktaExportApp struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Label      string `json:"label"`
	Status     string `json:"status"`
	SignOnMode string `json:"signOnMode"`
	Settings   struct {
		OAuthClient struct {
			ApplicationType string   `json:"application_type"`
			GrantTypes      []string `json:"grant_types"`
			RedirectURIs    []string `json:"redirect_uris"`
		} `json:"oauthClient"`
	} `json:"settings"`
}

type entraServicePrincipal struct {
	ID                       string   `json:"id"`
	AppID                    string   `json:"appId"`
	DisplayName              string   `json:"displayName"`
	ServicePrincipalType     string   `json:"servicePrincipalType"`
	PublisherName            string   `json:"publisherName"`
	Homepage                 string   `json:"homepage"`
	ReplyURLs                []string `json:"replyUrls"`
	Notes                    *string  `json:"notes"`
	Description              *string  `json:"description"`
	Tags                     []string `json:"tags"`
	AgentIdentityBlueprintID string   `json:"agentIdentityBlueprintId"`
}

type entraApplication struct {
	ID                       string   `json:"id"`
	AppID                    string   `json:"appId"`
	DisplayName              string   `json:"displayName"`
	Description              *string  `json:"description"`
	Notes                    *string  `json:"notes"`
	Tags                     []string `json:"tags"`
	AgentIdentityBlueprintID string   `json:"agentIdentityBlueprintId"`
	SignInAudience           string   `json:"signInAudience"`
}

type entraGrant struct {
	ClientID string `json:"clientId"`
	Scope    string `json:"scope"`
}

type entraRoleAssignment struct {
	PrincipalID string `json:"principalId"`
	AppRoleID   string `json:"appRoleId"`
}

type graphCollection[T any] struct {
	Value []T `json:"value"`
}

func scanIdentity(root string) (Result, error) {
	result := newResult()
	oktaApps, oktaFound, err := readOptional(root, "okta/apps.json")
	if err != nil {
		result.issue("read Okta applications: %v", err)
	}
	if oktaFound {
		result.ScannedFiles = append(result.ScannedFiles, "okta/apps.json")
		if err := scanOktaApps(root, oktaApps, &result); err != nil {
			result.issue("parse Okta applications: %v", err)
		}
	}

	entraFound := false
	for _, name := range []string{
		"entra/servicePrincipals.json", "entra/applications.json",
		"entra/oauth2PermissionGrants.json", "entra/appRoleAssignments.json",
	} {
		if data, found, err := readOptional(root, name); err != nil {
			result.issue("read %s: %v", name, err)
		} else if found {
			entraFound = true
			result.ScannedFiles = append(result.ScannedFiles, name)
			_ = data
		}
	}
	if entraFound {
		if err := scanEntra(root, &result); err != nil {
			result.issue("parse Entra export: %v", err)
		}
	}
	if !oktaFound && !entraFound {
		result.issue("identity export contains no supported Okta or Entra files")
	}
	return result.finish(), nil
}

func scanOktaApps(root string, data []byte, result *Result) error {
	var apps []oktaExportApp
	if err := decodeJSON(data, &apps); err != nil {
		return err
	}
	for _, app := range apps {
		if !strings.EqualFold(strings.TrimSpace(app.Status), "ACTIVE") || strings.TrimSpace(app.ID) == "" {
			continue
		}
		label, agentEvidence, llmEvidence := classifyOktaApp(app)
		if label == "" {
			continue
		}
		result.add(Entity{
			Key: "app:" + strings.TrimSpace(app.ID), Kind: "app", Label: label,
			Name: firstNonEmpty(labelName(app.Label), app.ID), Platform: "okta",
			Evidence: firstNonEmpty(agentEvidence, llmEvidence),
			Details:  map[string]string{"label": app.Label, "sign_on_mode": app.SignOnMode},
		})
	}
	return nil
}

func classifyOktaApp(app oktaExportApp) (label, agentEvidence, llmEvidence string) {
	grants := app.Settings.OAuthClient.GrantTypes
	if app.Settings.OAuthClient.ApplicationType == "service" ||
		(containsFold(grants, "client_credentials") && !containsFold(grants, "authorization_code")) {
		for _, grant := range grants {
			if strings.Contains(lowerTrim(grant), "token-exchange") {
				return LabelAgent, "OAuth token exchange on a non-human service client", ""
			}
		}
	}
	for _, redirect := range app.Settings.OAuthClient.RedirectURIs {
		domain := hostname(redirect)
		if identityAgentDomains[domain] {
			return LabelAgent, "OAuth redirect to AI agent vendor " + domain, ""
		}
	}
	if strings.Contains(lowerTrim(app.Label), "agentforce") {
		return LabelAgent, "Salesforce Agentforce application", ""
	}
	for _, redirect := range app.Settings.OAuthClient.RedirectURIs {
		domain := hostname(redirect)
		if identityLLMDomains[domain] {
			return LabelLLM, "", "OAuth redirect to AI chat or transcription vendor " + domain
		}
	}
	return "", "", ""
}

func scanEntra(root string, result *Result) error {
	grants := make(map[string]bool)
	if data, found, err := readOptional(root, "entra/oauth2PermissionGrants.json"); err != nil {
		return err
	} else if found {
		var collection graphCollection[entraGrant]
		if err := decodeJSON(data, &collection); err != nil {
			return err
		}
		for _, grant := range collection.Value {
			if strings.TrimSpace(grant.Scope) != "" {
				grants[lowerTrim(grant.ClientID)] = true
			}
		}
	}
	roles := make(map[string]bool)
	if data, found, err := readOptional(root, "entra/appRoleAssignments.json"); err != nil {
		return err
	} else if found {
		var collection graphCollection[entraRoleAssignment]
		if err := decodeJSON(data, &collection); err != nil {
			return err
		}
		for _, role := range collection.Value {
			if strings.TrimSpace(role.AppRoleID) != "" {
				roles[lowerTrim(role.PrincipalID)] = true
			}
		}
	}

	appDescriptions := make(map[string]string)
	appTags := make(map[string][]string)
	appBlueprints := make(map[string]string)
	if data, found, err := readOptional(root, "entra/applications.json"); err != nil {
		return err
	} else if found {
		var collection graphCollection[entraApplication]
		if err := decodeJSON(data, &collection); err != nil {
			return err
		}
		for _, app := range collection.Value {
			if app.AppID != "" {
				appDescriptions[lowerTrim(app.AppID)] = strings.TrimSpace(deref(app.Description) + " " + deref(app.Notes))
				appTags[lowerTrim(app.AppID)] = app.Tags
				appBlueprints[lowerTrim(app.AppID)] = strings.TrimSpace(app.AgentIdentityBlueprintID)
			}
		}
	}

	data, found, err := readOptional(root, "entra/servicePrincipals.json")
	if err != nil {
		return err
	}
	if !found {
		return nil
	}
	var collection graphCollection[entraServicePrincipal]
	if err := decodeJSON(data, &collection); err != nil {
		return err
	}
	for _, sp := range collection.Value {
		appID := strings.TrimSpace(sp.AppID)
		if appID == "" || !boolPtrValue(sp.ServicePrincipalType, "Application") {
			continue
		}
		label, evidence := classifyEntraServicePrincipal(sp, grants, roles, appDescriptions, appTags, appBlueprints)
		if label == "" {
			continue
		}
		result.add(Entity{
			Key: "app:" + appID, Kind: "app", Label: label,
			Name: firstNonEmpty(sp.DisplayName, appID), Platform: "entra",
			Evidence: evidence,
			Details: map[string]string{
				"label": sp.DisplayName, "publisher": sp.PublisherName,
				"service_principal_type": sp.ServicePrincipalType,
			},
		})
	}
	return nil
}

func classifyEntraServicePrincipal(
	sp entraServicePrincipal,
	grants, roles map[string]bool,
	appDescriptions map[string]string,
	appTags map[string][]string,
	blueprints map[string]string,
) (string, string) {
	appID := lowerTrim(sp.AppID)
	if strings.TrimSpace(sp.AgentIdentityBlueprintID) != "" || strings.TrimSpace(blueprints[appID]) != "" {
		return LabelAgent, "Entra Agent ID blueprint is present"
	}
	tags := append(append([]string(nil), sp.Tags...), appTags[appID]...)
	if containsFold(tags, "AgentIdentity") || containsFold(tags, "AgentIdentityBlueprint") {
		return LabelAgent, "Entra Agent Identity tag is present"
	}
	if hostname(sp.Homepage) == "copilotstudio.microsoft.com" {
		return LabelAgent, "Copilot Studio homepage and agent registration"
	}
	for _, redirect := range sp.ReplyURLs {
		if hostname(redirect) == "copilotstudio.microsoft.com" {
			return LabelAgent, "Copilot Studio redirect URI"
		}
	}
	domains := []string{hostname(sp.Homepage)}
	for _, reply := range sp.ReplyURLs {
		domains = append(domains, hostname(reply))
	}
	description := strings.ToLower(strings.Join([]string{deref(sp.Description), deref(sp.Notes), appDescriptions[appID]}, " "))
	if strings.Contains(lowerTrim(sp.DisplayName)+" "+description, "agentforce") {
		return LabelAgent, "Salesforce Agentforce service principal"
	}
	framework := ""
	for _, marker := range agentFrameworkMarkers {
		if strings.Contains(description, marker) {
			framework = marker
			break
		}
	}
	hasDelegation := grants[lowerTrim(sp.ID)] || grants[appID]
	hasAppOnly := roles[lowerTrim(sp.ID)] || roles[appID]
	for _, domain := range domains {
		if identityAgentDomains[domain] {
			return LabelAgent, "verified AI agent vendor " + domain + " with delegated permissions"
		}
	}
	if framework != "" && (hasAppOnly || hasDelegation) {
		return LabelAgent, "app-only grant plus " + framework + " agent framework evidence"
	}
	for _, domain := range domains {
		if identityLLMDomains[domain] {
			return LabelLLM, "verified AI SaaS vendor " + domain
		}
	}
	return "", ""
}

func boolPtrValue(_ string, target string) bool {
	return target == "Application"
}

func deref(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}

func labelName(value string) string {
	return strings.TrimSpace(value)
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func hostname(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.TrimSuffix(strings.ToLower(parsed.Hostname()), ".")
}

func sortedKeys(values map[string]bool) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func isJSONFile(path string) bool {
	return strings.EqualFold(filepath.Ext(path), ".json")
}
