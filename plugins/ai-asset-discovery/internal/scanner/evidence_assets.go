package scanner

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/ai-asset-discovery/internal/config"
	"github.com/ai-asset-discovery/internal/model"
)

const (
	evidenceTextMaxBytes   = 2 << 20
	evidenceProbeMaxBytes  = 64 << 10
	evidenceModelMaxBytes  = 1 << 20
	evidenceMaxFiles       = 200
	evidenceMaxFindings    = 500
	evidenceMaxSecretsFile = 20
)

// EvidenceAssetScanner inventories credentials and model artifacts that are
// evidence of AI use even when no agent binary or MCP declaration exists. It
// never persists a credential value: findings carry only family, line, path
// and a stable digest of the matched value.
type EvidenceAssetScanner struct {
	config model.DiscoveryConfig
}

func NewEvidenceAssetScanner() *EvidenceAssetScanner { return &EvidenceAssetScanner{} }

func (scanner *EvidenceAssetScanner) Configure(config model.DiscoveryConfig) {
	scanner.config = config
}

type secretFinding struct {
	Family string
	Line   int
	Digest string
	Path   string
}

type modelArtifact struct {
	Path     string
	Format   string
	Size     int64
	Metadata map[string]any
}

func (scanner *EvidenceAssetScanner) Scan(rules []model.AgentRule) ([]model.DiscoveredAgent, []model.ScanIssue) {
	if len(scanner.config.Evidence.Paths) == 0 && len(scanner.config.Evidence.ModelPaths) == 0 {
		return nil, nil
	}
	var assets []model.DiscoveredAgent
	var issues []model.ScanIssue
	limit := scanner.config.Evidence.MaxFiles
	if limit <= 0 {
		limit = evidenceMaxFiles
	}
	for _, path := range scanner.config.Evidence.Paths {
		if !PlatformPathEligible(path.OS, path.Path) {
			continue
		}
		files, truncated, err := boundedEvidenceFiles(path.Path, limit)
		if err != nil {
			issues = append(issues, model.ScanIssue{Surface: "ai_evidence", Path: path.Path, Status: "unavailable", Reason: err.Error()})
			continue
		}
		if truncated {
			issues = append(issues, model.ScanIssue{Surface: "ai_evidence", Path: path.Path, Status: "truncated", Reason: "evidence file budget reached"})
		}
		for _, file := range files {
			findings, fileIssue := scanSecretFile(file, limit)
			if fileIssue != "" {
				issues = append(issues, model.ScanIssue{Surface: "ai_evidence", Path: file, Status: "degraded", Reason: fileIssue})
			}
			if len(findings) > 0 {
				assets = append(assets, buildSecretAsset(file, findings, scanner.config))
			}
		}
	}
	for _, path := range scanner.config.Evidence.ModelPaths {
		if !PlatformPathEligible(path.OS, path.Path) {
			continue
		}
		files, truncated, err := boundedEvidenceFiles(path.Path, limit)
		if err != nil {
			issues = append(issues, model.ScanIssue{Surface: "model_artifacts", Path: path.Path, Status: "unavailable", Reason: err.Error()})
			continue
		}
		if truncated {
			issues = append(issues, model.ScanIssue{Surface: "model_artifacts", Path: path.Path, Status: "truncated", Reason: "model artifact budget reached"})
		}
		for _, file := range files {
			artifact, ok, reason := inspectModelArtifact(file)
			if reason != "" {
				issues = append(issues, model.ScanIssue{Surface: "model_artifacts", Path: file, Status: "degraded", Reason: reason})
			}
			if ok {
				assets = append(assets, buildModelArtifactAsset(artifact, scanner.config))
			}
		}
	}
	result := deduplicateEvidenceAssets(assets)
	if len(result) > evidenceMaxFindings {
		result = result[:evidenceMaxFindings]
		issues = append(issues, model.ScanIssue{Surface: "ai_evidence", Status: "truncated", Reason: "asset output budget reached"})
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Name < result[j].Name })
	return result, issues
}

func boundedEvidenceFiles(pattern string, limit int) ([]string, bool, error) {
	expanded, err := config.ExpandPath(pattern)
	if err != nil {
		return nil, false, err
	}
	if !strings.ContainsAny(expanded, "*?[") {
		info, statErr := os.Stat(expanded)
		if statErr != nil {
			if os.IsNotExist(statErr) {
				return nil, false, nil
			}
			return nil, false, statErr
		}
		if !info.Mode().IsRegular() {
			return nil, false, fmt.Errorf("evidence path is not a regular file")
		}
		return []string{expanded}, false, nil
	}
	budget := newFileScanBudget(model.FileRule{MaxFiles: limit})
	results, err := expandRecursiveGlobWithBudget(expanded, 8, budget)
	if err != nil {
		return nil, false, err
	}
	truncated := budget.truncated
	var files []string
	for _, path := range results {
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() {
			files = append(files, path)
		}
	}
	sort.Strings(files)
	return files, truncated, nil
}

func scanSecretFile(path string, limit int) ([]secretFinding, string) {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil, "evidence file is unavailable"
	}
	if info.Size() > evidenceTextMaxBytes {
		return nil, "evidence file exceeds 2 MiB scan budget"
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, "evidence file could not be read"
	}
	if bytes.IndexByte(data, 0) >= 0 {
		return nil, "binary evidence file was skipped"
	}
	var findings []secretFinding
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 4096), evidenceTextMaxBytes)
	line := 0
	for scanner.Scan() && len(findings) < limit {
		line++
		text := scanner.Text()
		for _, family := range secretFamilies(text) {
			value := secretValueForFamily(text, family)
			if value == "" || isPlaceholderSecret(value) {
				continue
			}
			sum := sha256.Sum256([]byte(family + "\x00" + value))
			findings = append(findings, secretFinding{
				Family: family, Line: line, Digest: hex.EncodeToString(sum[:8]), Path: path,
			})
			if len(findings) >= limit {
				break
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return findings, "credential scan ended at read budget"
	}
	return findings, ""
}

func secretFamilies(line string) []string {
	lower := strings.ToLower(line)
	var families []string
	// Exact provider prefixes first. These are high-confidence, low-FP.
	// The order is deterministic so that overlapping prefixes are classified
	// once. Anthropic keys also contain "sk-"; prefer the more specific family.
	for _, candidate := range []struct{ family, prefix string }{
		{"anthropic", "sk-ant-"}, {"github_pat", "github_pat_"},
		{"github", "ghp_"}, {"huggingface", "hf_"}, {"aws_access_key", "akia"},
		{"google_api", "aiza"}, {"groq", "gsk_"}, {"slack_bot", "xoxb-"},
		{"slack_user", "xoxp-"}, {"stripe", "sk_live_"}, {"openai", "sk-"},
	} {
		if !strings.Contains(lower, candidate.prefix) {
			continue
		}
		if candidate.family == "openai" && strings.Contains(lower, "sk-ant-") {
			continue
		}
		families = append(families, candidate.family)
	}
	// Assignment-shaped keys are accepted only when the value is long enough
	// and has credential-like entropy; names such as "tokenizer" do not match.
	for _, family := range []string{"api_key", "access_token", "secret_key"} {
		if strings.Contains(lower, family) || strings.Contains(lower, strings.ReplaceAll(family, "_", " ")) {
			families = append(families, family)
		}
	}
	return uniqueSorted(families)
}

func secretValueForFamily(line, family string) string {
	lower := strings.ToLower(line)
	separators := []string{"=", ":", "=>"}
	for _, separator := range separators {
		index := strings.Index(lower, separator)
		if index < 0 {
			continue
		}
		value := strings.TrimSpace(line[index+len(separator):])
		value = strings.Trim(value, "\"'`,;)}] ")
		if fields := strings.Fields(value); len(fields) > 0 {
			value = fields[0]
		}
		return value
	}
	return ""
}

func isPlaceholderSecret(value string) bool {
	value = strings.TrimSpace(strings.ToLower(value))
	if len(value) < 12 {
		return true
	}
	for _, marker := range []string{"placeholder", "example", "replace", "your_", "your-", "${", "{{", "<", "xxxx", "dummy", "test_"} {
		if strings.Contains(value, marker) {
			return true
		}
	}
	unique := make(map[rune]bool)
	for _, char := range value {
		unique[char] = true
	}
	return len(unique) < 5
}

func buildSecretAsset(path string, findings []secretFinding, config model.DiscoveryConfig) model.DiscoveredAgent {
	identity := "ai-secret|" + canonicalConfigPath(path)
	families := make([]string, 0, len(findings))
	lineNumbers := make([]int, 0, len(findings))
	var digestParts []string
	for _, finding := range findings {
		families = append(families, finding.Family)
		lineNumbers = append(lineNumbers, finding.Line)
		digestParts = append(digestParts, finding.Family+":"+finding.Digest)
	}
	sort.Strings(families)
	return model.DiscoveredAgent{
		Name:         evidenceAssetName("ai-secret", identity),
		DisplayName:  filepath.Base(path) + " AI credential",
		Confidence:   model.ConfidenceConfirmed,
		AssetType:    model.AssetTypeArtifact,
		Category:     "ai_secret_exposure",
		Identity:     identity,
		Liveness:     "declared_only",
		InstallPath:  path,
		Capabilities: uniqueSorted(families),
		Evidence: []model.Evidence{{
			Channel: model.EvidenceFilesystem, Source: "secret", Path: path,
			Proof:      fmt.Sprintf("%d AI credential-shaped value(s) in %s", len(findings), artifactScope(path, config.Scope)),
			Confidence: model.ConfidenceConfirmed,
		}},
		Risk: &model.RiskInfo{Factors: []string{"credential_exposure", "values_redacted"}},
		Metadata: map[string]any{
			"finding_kind": "credential", "families": uniqueSorted(families),
			"line_numbers": lineNumbers, "value_digests": digestParts,
			"config_scope": artifactScope(path, config.Scope), "values_redacted": true,
		},
	}
}

func inspectModelArtifact(path string) (modelArtifact, bool, string) {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return modelArtifact{}, false, "model artifact is unavailable"
	}
	extension := strings.ToLower(filepath.Ext(path))
	format := ""
	switch extension {
	case ".gguf":
		format = "gguf"
	case ".safetensors":
		format = "safetensors"
	case ".onnx":
		format = "onnx"
	case ".pt", ".pth", ".bin":
		format = "torch"
	case ".mlmodel", ".mlpackage", ".mlmodelc":
		format = "coreml"
	case ".tflite":
		format = "tflite"
	case ".rkllm", ".ggml":
		format = strings.TrimPrefix(extension, ".")
	case ".json":
		format = "manifest"
	default:
		return modelArtifact{}, false, ""
	}
	if format == "manifest" && !modelManifestName(filepath.Base(path)) {
		return modelArtifact{}, false, ""
	}
	metadata := map[string]any{"format": format, "size_bytes": info.Size()}
	if info.Size() <= evidenceModelMaxBytes {
		file, err := os.Open(path)
		if err != nil {
			return modelArtifact{}, false, "model header could not be read"
		}
		defer file.Close()
		header := make([]byte, evidenceProbeMaxBytes)
		count, _ := io.ReadFull(file, header)
		header = header[:count]
		switch format {
		case "gguf":
			metadata["magic"] = string(header[:min(4, len(header))])
			if len(header) >= 8 {
				metadata["version"] = binary.LittleEndian.Uint32(header[4:8])
			}
		case "safetensors":
			if len(header) >= 8 {
				length := binary.LittleEndian.Uint64(header[:8])
				metadata["tensor_schema_bytes"] = length
			}
		case "onnx":
			metadata["magic"] = string(header[:min(8, len(header))])
		case "torch":
			metadata["magic"] = string(header[:min(4, len(header))])
		case "manifest":
			var manifest map[string]any
			if json.Unmarshal(header, &manifest) != nil {
				return modelArtifact{}, false, "model manifest is not valid JSON"
			}
			for _, key := range []string{"architecture", "model_type", "model_name", "family"} {
				if value, ok := manifest[key].(string); ok && strings.TrimSpace(value) != "" {
					metadata[key] = value
				}
			}
		}
	} else {
		metadata["header_inspected"] = false
	}
	return modelArtifact{Path: path, Format: format, Size: info.Size(), Metadata: metadata}, true, ""
}

func modelManifestName(name string) bool {
	lower := strings.ToLower(name)
	for _, marker := range []string{"config.json", "modelfile", "manifest.json", "model_index.json"} {
		if lower == marker {
			return true
		}
	}
	return false
}

func buildModelArtifactAsset(artifact modelArtifact, config model.DiscoveryConfig) model.DiscoveredAgent {
	identity := "model-artifact|" + canonicalConfigPath(artifact.Path)
	metadata := map[string]any{
		"artifact_kind": "model", "format": artifact.Format,
		"size_bytes": artifact.Size, "config_scope": artifactScope(artifact.Path, config.Scope),
	}
	for key, value := range artifact.Metadata {
		metadata[key] = value
	}
	return model.DiscoveredAgent{
		Name:         evidenceAssetName("model-artifact", identity),
		DisplayName:  filepath.Base(artifact.Path),
		Confidence:   model.ConfidenceConfirmed,
		AssetType:    model.AssetTypeArtifact,
		Category:     "model_artifact",
		Identity:     identity,
		Liveness:     "declared_only",
		InstallPath:  artifact.Path,
		Capabilities: []string{"model:" + artifact.Format},
		Evidence: []model.Evidence{{
			Channel: model.EvidenceFilesystem, Source: "model_artifact", Path: artifact.Path,
			Proof: "model artifact file is present", Confidence: model.ConfidenceConfirmed,
		}},
		Metadata: metadata,
	}
}

func evidenceAssetName(kind, identity string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(identity)))
	return kind + ":" + hex.EncodeToString(sum[:8])
}

func deduplicateEvidenceAssets(assets []model.DiscoveredAgent) []model.DiscoveredAgent {
	seen := make(map[string]bool)
	result := assets[:0]
	for _, asset := range assets {
		if asset.Identity == "" || seen[asset.Identity] {
			continue
		}
		seen[asset.Identity] = true
		result = append(result, asset)
	}
	return result
}
