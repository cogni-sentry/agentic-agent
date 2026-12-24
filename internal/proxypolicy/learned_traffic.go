package proxypolicy

import (
	"strings"
	"time"
)

// LearnedTrafficDecision returns the strongest unexpired learned state for an
// application and destination. Audit or mixed state always wins over direct.
func LearnedTrafficDecision(
	policy *Policy,
	processPath, appID, host string,
	port int,
	now time.Time,
) (decision, confidence, reason string, ok bool) {
	return LearnedTrafficDecisionForTarget(policy, processPath, appID, host, "", port, now)
}

func LearnedTrafficDecisionForTarget(
	policy *Policy,
	processPath, appID, host, targetIP string,
	port int,
	now time.Time,
) (decision, confidence, reason string, ok bool) {
	if policy == nil {
		return "", "", "", false
	}
	processPath = CanonicalProcessPath(processPath)
	appID = strings.TrimSpace(appID)
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if port <= 0 {
		port = 443
	}
	targetIP = normalizeTargetIP(targetIP)
	for _, rule := range policy.LearnedTrafficTargets {
		if !rule.ExpiresAt.IsZero() && !rule.ExpiresAt.After(now) {
			continue
		}
		ruleAppID := strings.TrimSpace(rule.AppID)
		rulePath := CanonicalProcessPath(rule.ProcessPath)
		if ruleAppID != "" {
			if appID != "" && !strings.EqualFold(ruleAppID, appID) {
				continue
			}
			if appID == "" && (processPath == "" || rulePath != processPath) {
				continue
			}
		} else if rulePath != "" && rulePath != processPath {
			continue
		} else if rulePath == "" && rule.TargetIP == "" {
			continue
		}
		rulePort := rule.Port
		if rulePort <= 0 {
			rulePort = 443
		}
		if rulePort != port {
			continue
		}
		hostMatches := strings.EqualFold(
			strings.TrimSuffix(strings.TrimSpace(rule.Host), "."), host,
		)
		targetMatches := targetIP != "" && rule.TargetIP != "" &&
			strings.EqualFold(rule.TargetIP, targetIP)
		matches := hostMatches
		if rule.TargetIP != "" && targetIP != "" {
			matches = hostMatches && targetMatches
		}
		if !matches {
			continue
		}
		if !ok || rule.Decision == "audit" || rule.Confidence == "mixed" {
			decision = strings.ToLower(strings.TrimSpace(rule.Decision))
			confidence = strings.ToLower(strings.TrimSpace(rule.Confidence))
			reason = strings.TrimSpace(rule.Reason)
			ok = true
		}
	}
	return decision, confidence, reason, ok
}
