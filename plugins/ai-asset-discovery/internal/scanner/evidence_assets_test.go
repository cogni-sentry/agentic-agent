package scanner

import (
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ai-asset-discovery/internal/model"
)

func TestEvidenceScannerFindsSecretsWithoutPersistingValues(t *testing.T) {
	root := t.TempDir()
	configPath := filepath.Join(root, "settings.json")
	if err := os.WriteFile(configPath, []byte(`{
  "openai_api_key": "sk-proj-AbCdEf0123456789xyzABCDEF",
  "placeholder": "your_api_key_here",
  "tokenizer": "sentencepiece"
}`), 0o600); err != nil {
		t.Fatal(err)
	}
	scanner := NewEvidenceAssetScanner()
	scanner.Configure(model.DiscoveryConfig{Evidence: model.EvidenceDiscoveryConfig{
		Paths: []model.EvidencePath{{Path: configPath}},
	}})
	assets, issues := scanner.Scan(nil)
	if len(issues) != 0 || len(assets) != 1 {
		t.Fatalf("assets=%#v issues=%#v", assets, issues)
	}
	asset := assets[0]
	if asset.Category != "ai_secret_exposure" || asset.Risk == nil ||
		!containsFold(asset.Capabilities, "openai") {
		t.Fatalf("secret asset = %#v", asset)
	}
	encoded, _ := json.Marshal(asset)
	if strings.Contains(string(encoded), "sk-proj-AbCdEf0123456789xyzABCDEF") ||
		strings.Contains(string(encoded), "your_api_key_here") {
		t.Fatalf("credential value leaked: %s", encoded)
	}
}

func TestEvidenceScannerRejectsPlaceholderOnlyAndLowEntropy(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "settings.env")
	if err := os.WriteFile(path, []byte(`OPENAI_API_KEY=your_api_key_here
GITHUB_TOKEN=ghp_xxxxxxxxxxxxxxxx
API_KEY=REPLACE_ME
`), 0o600); err != nil {
		t.Fatal(err)
	}
	scanner := NewEvidenceAssetScanner()
	scanner.Configure(model.DiscoveryConfig{Evidence: model.EvidenceDiscoveryConfig{
		Paths: []model.EvidencePath{{Path: path}},
	}})
	assets, _ := scanner.Scan(nil)
	if len(assets) != 0 {
		t.Fatalf("placeholders produced assets: %#v", assets)
	}
}

func TestEvidenceScannerInventoriesModelArtifactsAndManifests(t *testing.T) {
	root := t.TempDir()
	gguf := filepath.Join(root, "model.gguf")
	header := make([]byte, 16)
	copy(header, []byte("GGUF"))
	binary.LittleEndian.PutUint32(header[4:8], 3)
	if err := os.WriteFile(gguf, header, 0o600); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(root, "config.json")
	if err := os.WriteFile(configPath, []byte(`{"model_type":"llama","architecture":"LlamaForCausalLM"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	scanner := NewEvidenceAssetScanner()
	scanner.Configure(model.DiscoveryConfig{Evidence: model.EvidenceDiscoveryConfig{
		ModelPaths: []model.EvidencePath{{Path: filepath.Join(root, "*.gguf")}, {Path: configPath}},
	}})
	assets, issues := scanner.Scan(nil)
	if len(issues) != 0 || len(assets) != 2 {
		t.Fatalf("assets=%#v issues=%#v", assets, issues)
	}
	var formats []string
	for _, asset := range assets {
		if asset.Category != "model_artifact" {
			t.Fatalf("asset = %#v", asset)
		}
		formats = append(formats, asset.Capabilities[0])
	}
	if !containsFold(formats, "model:gguf") || !containsFold(formats, "model:manifest") {
		t.Fatalf("formats = %#v", formats)
	}
}

func TestEvidenceScannerSkipsBinaryTextAndOversizedFiles(t *testing.T) {
	root := t.TempDir()
	binaryPath := filepath.Join(root, "weights.bin")
	if err := os.WriteFile(binaryPath, append([]byte{0, 0}, []byte("OPENAI_API_KEY=sk-realish-but-binary-1234567890")...), 0o600); err != nil {
		t.Fatal(err)
	}
	largePath := filepath.Join(root, "large.txt")
	if err := os.WriteFile(largePath, []byte(strings.Repeat("a", evidenceTextMaxBytes+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	scanner := NewEvidenceAssetScanner()
	scanner.Configure(model.DiscoveryConfig{Evidence: model.EvidenceDiscoveryConfig{
		Paths: []model.EvidencePath{{Path: binaryPath}, {Path: largePath}},
	}})
	assets, issues := scanner.Scan(nil)
	if len(assets) != 0 {
		t.Fatalf("assets = %#v", assets)
	}
	if len(issues) == 0 {
		t.Fatal("oversized file did not report a coverage issue")
	}
}

func TestEvidenceScannerSecretsInMixedFileAreStillFound(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "settings.json")
	if err := os.WriteFile(path, []byte(`{
  "doc": "placeholder example",
  "openai_api_key": "sk-proj-AbCdEf0123456789xyzABCDEF"
}`), 0o600); err != nil {
		t.Fatal(err)
	}
	scanner := NewEvidenceAssetScanner()
	scanner.Configure(model.DiscoveryConfig{Evidence: model.EvidenceDiscoveryConfig{
		Paths: []model.EvidencePath{{Path: path}},
	}})
	assets, _ := scanner.Scan(nil)
	if len(assets) != 1 {
		t.Fatalf("assets = %#v", assets)
	}
}

func TestSecretFamiliesDoNotDoubleCountAnthropicPrefix(t *testing.T) {
	families := secretFamilies(`ANTHROPIC_API_KEY=sk-ant-api03-AbCdEf0123456789xyz`)
	if !containsFold(families, "anthropic") || containsFold(families, "openai") {
		t.Fatalf("families = %#v", families)
	}
}
