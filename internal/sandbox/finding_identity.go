package sandbox

import (
	"crypto/sha256"
	"encoding/hex"
)

// FindingAlertID returns the stable alert identity used by the sandbox alert
// ledger. Threat-hunt details use it to exclude the triggering seed from
// newly-discovered findings.
func FindingAlertIdentity(finding Finding) (string, string) {
	sum := sha256.Sum256([]byte(SandboxFindingSemanticKey(finding)))
	encoded := hex.EncodeToString(sum[:])
	return "sandbox:finding:" + encoded[:24], encoded
}

func FindingAlertID(finding Finding) string {
	alertID, _ := FindingAlertIdentity(finding)
	return alertID
}
