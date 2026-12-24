package protocol

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestPlatformAuditDecodeRetainsConcreteReasons(t *testing.T) {
	const secret = "model-generated explanation containing a credential value"
	var response PlatformAuditResultsResponse
	if err := json.Unmarshal([]byte(`{
		"items": [{
			"id": "audit-1",
			"risk_level": "high",
			"decision_action": "block",
			"categories": ["credential"],
			"reason": "`+secret+`",
			"findings": [{
				"category": "credential",
				"severity": "high",
				"source_kind": "ai_regex",
				"reason": "`+secret+`"
			}]
		}]
	}`), &response); err != nil {
		t.Fatalf("decode platform audit: %v", err)
	}
	encoded, err := json.Marshal(response)
	if err != nil {
		t.Fatalf("encode bounded platform audit: %v", err)
	}
	if !strings.Contains(string(encoded), secret) || !strings.Contains(string(encoded), `"reason"`) {
		t.Fatalf("audit result lost concrete reason: %s", encoded)
	}
	if len(response.Items) != 1 ||
		response.Items[0].Reason != secret ||
		len(response.Items[0].Categories) != 1 ||
		len(response.Items[0].Findings) != 1 ||
		response.Items[0].Findings[0].Reason != secret ||
		response.Items[0].Findings[0].SourceKind != "ai_regex" {
		t.Fatalf("audit fields were not retained: %#v", response.Items)
	}
}
