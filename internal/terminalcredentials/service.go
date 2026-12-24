package terminalcredentials

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"agentic-agent/internal/pki"
	"agentic-agent/internal/platformstore"
)

type Service struct {
	store  *platformstore.Store
	bundle *pki.Bundle
	now    func() time.Time
}

type IssueRequest struct {
	TerminalID        string `json:"terminal_id"`
	DisplayName       string `json:"display_name"`
	GatewayAddress    string `json:"gateway_address"`
	GatewayServerName string `json:"gateway_server_name"`
	ValidityDays      int    `json:"validity_days"`
	Password          string `json:"password"`
	CreatedBy         string `json:"-"`
}

type RevealedSecret struct {
	ID                   string    `json:"id"`
	TerminalID           string    `json:"terminal_id"`
	Status               string    `json:"status"`
	CertificatePEM       string    `json:"client_certificate_pem"`
	ClientKeyPEM         string    `json:"client_key_pem"`
	CABundlePEM          string    `json:"ca_bundle_pem"`
	TransportCAPEM       string    `json:"transport_ca_pem"`
	MITMCAPEM            string    `json:"mitm_ca_pem"`
	CertificateSHA256    string    `json:"certificate_sha256"`
	EncryptedKeyStorage  string    `json:"encrypted_key_storage"`
	DistributionPassword string    `json:"distribution_password,omitempty"`
	PasswordAvailable    bool      `json:"distribution_password_available"`
	RetainedAt           time.Time `json:"retained_at"`
}

func NewService(store *platformstore.Store, bundle *pki.Bundle) (*Service, error) {
	if store == nil {
		return nil, errors.New("terminal credential store is required")
	}
	if bundle == nil || bundle.TransportCA == nil || bundle.TransportKey == nil {
		return nil, errors.New("transport CA is required for terminal credential issuance")
	}
	return &Service{store: store, bundle: bundle, now: time.Now}, nil
}

func (s *Service) Issue(request IssueRequest) (platformstore.TerminalCredential, error) {
	request.TerminalID = strings.TrimSpace(request.TerminalID)
	request.DisplayName = strings.TrimSpace(request.DisplayName)
	request.GatewayAddress = strings.TrimSpace(request.GatewayAddress)
	request.GatewayServerName = strings.TrimSpace(request.GatewayServerName)
	request.CreatedBy = strings.TrimSpace(request.CreatedBy)
	if err := validateTerminalID(request.TerminalID); err != nil {
		return platformstore.TerminalCredential{}, err
	}
	if request.DisplayName == "" {
		request.DisplayName = request.TerminalID
	}
	if len([]rune(request.DisplayName)) > 128 {
		return platformstore.TerminalCredential{}, errors.New("display_name must not exceed 128 characters")
	}
	if err := validateGatewayAddress(request.GatewayAddress); err != nil {
		return platformstore.TerminalCredential{}, err
	}
	if err := validateServerName(request.GatewayServerName); err != nil {
		return platformstore.TerminalCredential{}, err
	}
	if request.ValidityDays == 0 {
		request.ValidityDays = 365
	}
	if request.ValidityDays < 1 || request.ValidityDays > 730 {
		return platformstore.TerminalCredential{}, errors.New("validity_days must be between 1 and 730")
	}
	if err := ValidatePassword(request.Password); err != nil {
		return platformstore.TerminalCredential{}, err
	}
	packageID, err := randomHexID(16)
	if err != nil {
		return platformstore.TerminalCredential{}, err
	}
	now := s.now().UTC()
	validity := time.Duration(request.ValidityDays) * 24 * time.Hour
	issued, err := pki.IssueClientCertificate(s.bundle, request.TerminalID, validity)
	if err != nil {
		return platformstore.TerminalCredential{}, err
	}
	defer clearBytes(issued.PrivateKeyPEM)
	expiresAt := issued.Certificate.NotAfter.UTC()
	mitmPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.bundle.MITMCA.Raw})
	transportPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.bundle.TransportCA.Raw})
	payload := PackagePayload{
		Version:           FormatVersion,
		PackageID:         packageID,
		TerminalID:        request.TerminalID,
		GatewayAddress:    request.GatewayAddress,
		GatewayServerName: request.GatewayServerName,
		IssuedAt:          now,
		ExpiresAt:         expiresAt,
		CABundlePEM:       string(mitmPEM) + string(transportPEM),
		TransportCAPEM:    string(transportPEM),
		MITMCAPEM:         string(mitmPEM),
		ClientCertPEM:     string(issued.CertificatePEM),
		ClientKeyPEM:      string(issued.PrivateKeyPEM),
	}
	encrypted, err := EncryptPackage(payload, request.Password)
	if err != nil {
		return platformstore.TerminalCredential{}, err
	}
	keyEncoding, keyVersion, keyNonce, encryptedClientKey, err := s.store.EncryptTerminalCredentialKey(packageID, issued.PrivateKeyPEM)
	if err != nil {
		return platformstore.TerminalCredential{}, err
	}
	passwordEncoding, passwordVersion, passwordNonce, encryptedPassword, err :=
		s.store.EncryptTerminalDistributionPassword(packageID, []byte(request.Password))
	if err != nil {
		return platformstore.TerminalCredential{}, err
	}
	digest := sha256.Sum256(encrypted)
	record := platformstore.TerminalCredential{
		ID:                            packageID,
		TerminalID:                    request.TerminalID,
		DisplayName:                   request.DisplayName,
		GatewayAddress:                request.GatewayAddress,
		GatewayServerName:             request.GatewayServerName,
		CertificateSerial:             issued.Certificate.SerialNumber.Text(16),
		CertificateFingerprint:        strings.ToUpper(pki.CertificateSHA256(issued.Certificate)),
		Status:                        "active",
		CreatedBy:                     request.CreatedBy,
		CreatedAt:                     now,
		ExpiresAt:                     issued.Certificate.NotAfter.UTC(),
		PackageSHA256:                 hex.EncodeToString(digest[:]),
		PackageSize:                   int64(len(encrypted)),
		ClientCertificatePEM:          string(issued.CertificatePEM),
		ClientKeyEncoding:             keyEncoding,
		ClientKeyVersion:              keyVersion,
		ClientKeyNonce:                keyNonce,
		EncryptedClientKey:            encryptedClientKey,
		DistributionPasswordAvailable: true,
		DistributionPasswordEncoding:  passwordEncoding,
		DistributionPasswordVersion:   passwordVersion,
		DistributionPasswordNonce:     passwordNonce,
		EncryptedDistributionPassword: encryptedPassword,
	}
	if err := s.store.CreateTerminalCredential(record, encrypted); err != nil {
		return platformstore.TerminalCredential{}, err
	}
	return record, nil
}

func (s *Service) List(query, status string, page, pageSize int) (platformstore.TerminalCredentialPage, error) {
	result, err := s.store.QueryTerminalCredentials(query, status, page, pageSize)
	if err != nil {
		return result, err
	}
	now := s.now().UTC()
	for index := range result.Items {
		if result.Items[index].Status == "active" && !result.Items[index].ExpiresAt.After(now) {
			result.Items[index].Status = "expired"
		}
	}
	return result, nil
}

func (s *Service) Download(id string) (platformstore.TerminalCredentialPackage, bool, error) {
	return s.store.DownloadTerminalCredential(strings.TrimSpace(id))
}

func (s *Service) Revoke(id, actor, reason string) (bool, error) {
	return s.store.RevokeTerminalCredential(strings.TrimSpace(id), actor, reason)
}

func (s *Service) Delete(id string) (bool, error) {
	return s.store.DeleteTerminalCredential(strings.TrimSpace(id))
}

func (s *Service) Reveal(id string) (RevealedSecret, bool, error) {
	record, found, err := s.store.LoadTerminalCredentialSecret(strings.TrimSpace(id))
	if err != nil || !found {
		return RevealedSecret{}, found, err
	}
	keyPEM, err := s.store.DecryptTerminalCredentialKey(
		record.ID,
		record.ClientKeyEncoding,
		record.ClientKeyVersion,
		record.ClientKeyNonce,
		record.EncryptedClientKey,
	)
	if err != nil {
		return RevealedSecret{}, false, err
	}
	password, err := s.store.DecryptTerminalDistributionPassword(
		record.ID,
		record.DistributionPasswordEncoding,
		record.DistributionPasswordVersion,
		record.DistributionPasswordNonce,
		record.EncryptedDistributionPassword,
	)
	if err != nil {
		return RevealedSecret{}, false, err
	}
	transportPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.bundle.TransportCA.Raw})
	mitmPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.bundle.MITMCA.Raw})
	return RevealedSecret{
		ID:                   record.ID,
		TerminalID:           record.TerminalID,
		Status:               record.Status,
		CertificatePEM:       record.ClientCertificatePEM,
		ClientKeyPEM:         string(keyPEM),
		CABundlePEM:          string(mitmPEM) + string(transportPEM),
		TransportCAPEM:       string(transportPEM),
		MITMCAPEM:            string(mitmPEM),
		CertificateSHA256:    record.CertificateFingerprint,
		EncryptedKeyStorage:  "AES-256-GCM / evidence key " + record.ClientKeyVersion,
		DistributionPassword: string(password),
		PasswordAvailable:    len(password) > 0,
		RetainedAt:           record.CreatedAt,
	}, true, nil
}

func (s *Service) AuthorizeCertificate(certificate *x509.Certificate) error {
	if certificate == nil {
		return errors.New("terminal client certificate is missing")
	}
	if s.now().UTC().After(certificate.NotAfter) {
		return errors.New("terminal client certificate has expired")
	}
	fingerprint := strings.ToUpper(pki.CertificateSHA256(certificate))
	active, err := s.store.TerminalCredentialCertificateActive(fingerprint)
	if err != nil {
		return fmt.Errorf("check terminal credential status: %w", err)
	}
	if !active {
		return errors.New("terminal client certificate is revoked, superseded, or unknown")
	}
	return nil
}

func validateTerminalID(value string) error {
	if value == "" || len(value) > 128 {
		return errors.New("terminal_id must contain 1-128 characters")
	}
	for _, character := range value {
		if (character >= 'a' && character <= 'z') ||
			(character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') ||
			strings.ContainsRune("._:-", character) {
			continue
		}
		return errors.New("terminal_id may contain only letters, digits, dot, underscore, colon, and hyphen")
	}
	return nil
}

func validateGatewayAddress(value string) error {
	host, port, err := net.SplitHostPort(value)
	if err != nil || strings.TrimSpace(host) == "" || strings.TrimSpace(port) == "" {
		return errors.New("gateway_address must be host:port")
	}
	return nil
}

func validateServerName(value string) error {
	if value == "" || len(value) > 253 || strings.ContainsAny(value, " \t\r\n/\\") {
		return errors.New("gateway_server_name is invalid")
	}
	return nil
}

func randomHexID(size int) (string, error) {
	value := make([]byte, size)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return hex.EncodeToString(value), nil
}
