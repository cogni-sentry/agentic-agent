package terminalcredentials

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type PackageManifest struct {
	Version           int      `json:"version"`
	PackageID         string   `json:"package_id"`
	TerminalID        string   `json:"terminal_id"`
	GatewayAddress    string   `json:"gateway_address"`
	GatewayServerName string   `json:"gateway_server_name"`
	IssuedAt          string   `json:"issued_at"`
	ExpiresAt         string   `json:"expires_at"`
	CertificateSHA256 string   `json:"certificate_sha256"`
	CABundle          []string `json:"ca_bundle"`
	Files             []string `json:"files"`
}

func WritePackageFiles(payload PackagePayload, outputDirectory string) (PackageManifest, error) {
	if strings.TrimSpace(outputDirectory) == "" {
		return PackageManifest{}, errors.New("output directory is required")
	}
	if err := os.MkdirAll(outputDirectory, 0o700); err != nil {
		return PackageManifest{}, fmt.Errorf("create credential output directory: %w", err)
	}
	if err := os.Chmod(outputDirectory, 0o700); err != nil {
		return PackageManifest{}, err
	}
	clientCertificate, err := tls.X509KeyPair(
		[]byte(payload.ClientCertPEM),
		[]byte(payload.ClientKeyPEM),
	)
	if err != nil {
		return PackageManifest{}, fmt.Errorf("validate client certificate and key: %w", err)
	}
	if len(clientCertificate.Certificate) == 0 {
		return PackageManifest{}, errors.New("client certificate chain is empty")
	}
	leaf, err := x509.ParseCertificate(clientCertificate.Certificate[0])
	if err != nil {
		return PackageManifest{}, fmt.Errorf("parse client certificate: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(payload.TransportCAPEM)) {
		return PackageManifest{}, errors.New("transport CA PEM is invalid")
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:     roots,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return PackageManifest{}, fmt.Errorf("verify client certificate chain: %w", err)
	}
	mtlsPEM := strings.TrimRight(payload.ClientCertPEM, "\n") + "\n" +
		strings.TrimRight(payload.ClientKeyPEM, "\n") + "\n"
	files := map[string]struct {
		content []byte
		mode    os.FileMode
	}{
		"ca.pem":           {[]byte(payload.CABundlePEM), 0o644},
		"transport-ca.crt": {[]byte(payload.TransportCAPEM), 0o644},
		"mitm-ca.crt":      {[]byte(payload.MITMCAPEM), 0o644},
		"guard-client.crt": {[]byte(payload.ClientCertPEM), 0o644},
		"guard-client.key": {[]byte(payload.ClientKeyPEM), 0o600},
		"mtls.pem":         {[]byte(mtlsPEM), 0o600},
		"credentials.env":  {[]byte(connectionEnv(payload)), 0o600},
	}
	for name, file := range files {
		path := filepath.Join(outputDirectory, name)
		if err := os.WriteFile(path, file.content, file.mode); err != nil {
			return PackageManifest{}, fmt.Errorf("write %s: %w", name, err)
		}
		if err := os.Chmod(path, file.mode); err != nil {
			return PackageManifest{}, err
		}
	}
	manifest := PackageManifest{
		Version:           payload.Version,
		PackageID:         payload.PackageID,
		TerminalID:        payload.TerminalID,
		GatewayAddress:    payload.GatewayAddress,
		GatewayServerName: payload.GatewayServerName,
		IssuedAt:          payload.IssuedAt.UTC().Format("2006-01-02T15:04:05Z07:00"),
		ExpiresAt:         payload.ExpiresAt.UTC().Format("2006-01-02T15:04:05Z07:00"),
		CertificateSHA256: certificateFingerprint(leaf),
		CABundle:          []string{"mitm-ca.crt", "transport-ca.crt"},
		Files: []string{
			"ca.pem", "transport-ca.crt", "mitm-ca.crt",
			"guard-client.crt", "guard-client.key", "mtls.pem",
			"credentials.env",
		},
	}
	encoded, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return PackageManifest{}, err
	}
	manifestPath := filepath.Join(outputDirectory, "manifest.json")
	if err := os.WriteFile(manifestPath, append(encoded, '\n'), 0o600); err != nil {
		return PackageManifest{}, fmt.Errorf("write manifest: %w", err)
	}
	return manifest, nil
}

func connectionEnv(payload PackagePayload) string {
	return "GUARD_GATEWAY='" + shellSingleQuoted(payload.GatewayAddress) + "'\n" +
		"GUARD_GATEWAY_SERVER_NAME='" + shellSingleQuoted(payload.GatewayServerName) + "'\n" +
		"GUARD_TRANSPORT_CA='transport-ca.crt'\n" +
		"GUARD_CLIENT_CERT='guard-client.crt'\n" +
		"GUARD_CLIENT_KEY='guard-client.key'\n"
}

func shellSingleQuoted(value string) string {
	return strings.ReplaceAll(value, "'", "'\"'\"'")
}

func certificateFingerprint(certificate *x509.Certificate) string {
	if certificate == nil {
		return ""
	}
	sum := sha256.Sum256(certificate.Raw)
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}
