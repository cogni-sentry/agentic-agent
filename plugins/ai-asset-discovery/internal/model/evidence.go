package model

// EvidenceChannel identifies an independent source of proof. Confidence is
// based on distinct channels, not on how many times one scanner repeats the
// same observation.
type EvidenceChannel string

const (
	EvidenceFilesystem  EvidenceChannel = "filesystem"
	EvidenceConfig      EvidenceChannel = "config"
	EvidenceRuntime     EvidenceChannel = "runtime"
	EvidencePackage     EvidenceChannel = "package"
	EvidenceApplication EvidenceChannel = "installed_software"
	EvidenceExtension   EvidenceChannel = "extension"
	EvidenceProbe       EvidenceChannel = "probe"
	EvidenceNetwork     EvidenceChannel = "network"
)

// Evidence makes an inventory claim reviewable without storing credentials.
type Evidence struct {
	Channel    EvidenceChannel `json:"channel"`
	Source     string          `json:"source,omitempty"`
	Path       string          `json:"path,omitempty"`
	Proof      string          `json:"proof,omitempty"`
	Confidence Confidence      `json:"confidence,omitempty"`
}

// RiskInfo carries supply-chain and configuration facts that are useful even
// when the asset itself is correctly identified.
type RiskInfo struct {
	Pinned      *bool    `json:"pinned,omitempty"`
	Factors     []string `json:"factors,omitempty"`
	EnvNames    []string `json:"env_names,omitempty"`
	HeaderNames []string `json:"header_names,omitempty"`
	Transport   string   `json:"transport,omitempty"`
	// Static audit findings are derived from bounded, non-executing content
	// inspection. They never carry the inspected body itself.
	AuditSignals []string `json:"audit_signals,omitempty"`
	AuditHash    string   `json:"audit_hash,omitempty"`
}

// ScanIssue records a surface that could not be scanned completely. A clean
// empty result and an unreadable surface are deliberately different facts.
type ScanIssue struct {
	Surface string `json:"surface"`
	Path    string `json:"path,omitempty"`
	Status  string `json:"status"`
	Reason  string `json:"reason,omitempty"`
}

// ScanCoverage travels with an inventory snapshot. Complete means no known
// surface was unreadable or truncated; it is not a claim that nothing exists.
type ScanCoverage struct {
	Complete     bool        `json:"complete"`
	ScannedRoots []string    `json:"scanned_roots,omitempty"`
	Issues       []ScanIssue `json:"issues,omitempty"`
	OutOfScope   []string    `json:"out_of_scope,omitempty"`
}

// ReviewItem is probable AI that did not reach a conclusive catalog match.
// It is triage input, never a trusted finding.
type ReviewItem struct {
	Name    string   `json:"name"`
	Path    string   `json:"path,omitempty"`
	Score   int      `json:"score"`
	Signals []string `json:"signals,omitempty"`
}
