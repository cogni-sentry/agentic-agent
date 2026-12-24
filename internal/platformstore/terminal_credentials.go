package platformstore

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

type TerminalCredential struct {
	ID                            string     `json:"id"`
	TerminalID                    string     `json:"terminal_id"`
	DisplayName                   string     `json:"display_name"`
	GatewayAddress                string     `json:"gateway_address"`
	GatewayServerName             string     `json:"gateway_server_name"`
	CertificateSerial             string     `json:"certificate_serial"`
	CertificateFingerprint        string     `json:"certificate_fingerprint"`
	Status                        string     `json:"status"`
	CreatedBy                     string     `json:"created_by"`
	CreatedAt                     time.Time  `json:"created_at"`
	ExpiresAt                     time.Time  `json:"expires_at"`
	LastDownloadedAt              *time.Time `json:"last_downloaded_at,omitempty"`
	DownloadCount                 int64      `json:"download_count"`
	RevokedAt                     *time.Time `json:"revoked_at,omitempty"`
	RevokedBy                     string     `json:"revoked_by,omitempty"`
	RevokeReason                  string     `json:"revoke_reason,omitempty"`
	PackageSHA256                 string     `json:"package_sha256"`
	PackageSize                   int64      `json:"package_size"`
	ClientCertificatePEM          string     `json:"-"`
	ClientKeyEncoding             string     `json:"-"`
	ClientKeyVersion              string     `json:"-"`
	ClientKeyNonce                []byte     `json:"-"`
	EncryptedClientKey            []byte     `json:"-"`
	DistributionPasswordAvailable bool       `json:"distribution_password_available"`
	DistributionPasswordEncoding  string     `json:"-"`
	DistributionPasswordVersion   string     `json:"-"`
	DistributionPasswordNonce     []byte     `json:"-"`
	EncryptedDistributionPassword []byte     `json:"-"`
}

type TerminalCredentialPackage struct {
	TerminalCredential
	EncryptedPackage []byte
}

type TerminalCredentialSecret struct {
	TerminalCredential
	ClientCertificatePEM          string
	ClientKeyEncoding             string
	ClientKeyVersion              string
	ClientKeyNonce                []byte
	EncryptedClientKey            []byte
	DistributionPasswordEncoding  string
	DistributionPasswordVersion   string
	DistributionPasswordNonce     []byte
	EncryptedDistributionPassword []byte
}

type TerminalCredentialPage struct {
	Items    []TerminalCredential `json:"items"`
	Total    int                  `json:"total"`
	Page     int                  `json:"page"`
	PageSize int                  `json:"page_size"`
	Pages    int                  `json:"pages"`
}

func (s *Store) CreateTerminalCredential(credential TerminalCredential, encryptedPackage []byte) error {
	if credential.ID == "" || credential.TerminalID == "" || credential.CertificateFingerprint == "" {
		return errors.New("terminal credential identity is incomplete")
	}
	if len(encryptedPackage) == 0 {
		return errors.New("encrypted terminal credential package is empty")
	}
	if len(credential.EncryptedClientKey) == 0 || credential.ClientKeyEncoding == "" {
		return errors.New("platform-retained client key is not encrypted")
	}
	if len(credential.EncryptedDistributionPassword) == 0 || credential.DistributionPasswordEncoding == "" {
		return errors.New("platform-retained distribution password is not encrypted")
	}
	if credential.CreatedAt.IsZero() {
		credential.CreatedAt = time.Now().UTC()
	}
	if credential.Status == "" {
		credential.Status = "active"
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(
		`UPDATE terminal_credentials
		 SET status='superseded'
		 WHERE terminal_id=? AND status='active'`,
		credential.TerminalID,
	); err != nil {
		return fmt.Errorf("supersede previous terminal credential: %w", err)
	}
	if _, err := tx.Exec(
		`INSERT INTO terminal_credentials(
			credential_id, terminal_id, display_name, gateway_address,
			gateway_server_name, certificate_serial, certificate_fingerprint,
			status, created_by, created_at, expires_at, package_sha256,
			package_size, client_certificate_pem, client_key_encoding,
			client_key_version, client_key_nonce, client_key_ciphertext,
			distribution_password_encoding, distribution_password_version,
			distribution_password_nonce, distribution_password_ciphertext,
			encrypted_package
		) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		credential.ID, credential.TerminalID, credential.DisplayName,
		credential.GatewayAddress, credential.GatewayServerName,
		credential.CertificateSerial, credential.CertificateFingerprint,
		credential.Status, credential.CreatedBy, credential.CreatedAt,
		credential.ExpiresAt, credential.PackageSHA256, len(encryptedPackage),
		credential.ClientCertificatePEM, credential.ClientKeyEncoding,
		credential.ClientKeyVersion, credential.ClientKeyNonce,
		credential.EncryptedClientKey, credential.DistributionPasswordEncoding,
		credential.DistributionPasswordVersion, credential.DistributionPasswordNonce,
		credential.EncryptedDistributionPassword, encryptedPackage,
	); err != nil {
		return fmt.Errorf("insert terminal credential: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit terminal credential: %w", err)
	}
	return nil
}

func (s *Store) QueryTerminalCredentials(query, status string, page, pageSize int) (TerminalCredentialPage, error) {
	query = strings.ToLower(strings.TrimSpace(query))
	status = strings.ToLower(strings.TrimSpace(status))
	if page <= 0 {
		page = 1
	}
	if pageSize <= 0 {
		pageSize = 20
	}
	if pageSize > 100 {
		pageSize = 100
	}
	where := []string{"1=1"}
	args := []any{}
	if query != "" {
		where = append(where, `LOWER(terminal_id || ' ' || display_name || ' ' || certificate_fingerprint) LIKE ?`)
		args = append(args, "%"+query+"%")
	}
	if status != "" {
		if status == "expired" {
			where = append(where, "status='active' AND expires_at <= ?")
			args = append(args, time.Now().UTC())
		} else {
			where = append(where, "status=?")
			args = append(args, status)
		}
	}
	whereSQL := strings.Join(where, " AND ")
	result := TerminalCredentialPage{Page: page, PageSize: pageSize, Items: []TerminalCredential{}}
	if err := s.db.QueryRow(
		`SELECT COUNT(*) FROM terminal_credentials WHERE `+whereSQL,
		args...,
	).Scan(&result.Total); err != nil {
		return TerminalCredentialPage{}, fmt.Errorf("count terminal credentials: %w", err)
	}
	result.Pages = (result.Total + pageSize - 1) / pageSize
	if result.Pages > 0 && page > result.Pages {
		page = result.Pages
		result.Page = page
	}
	offset := (page - 1) * pageSize
	rows, err := s.db.Query(
		`SELECT credential_id, terminal_id, display_name, gateway_address,
			gateway_server_name, certificate_serial, certificate_fingerprint,
			status, created_by, created_at, expires_at, last_downloaded_at,
			download_count, revoked_at, revoked_by, revoke_reason,
			package_sha256, package_size,
			length(distribution_password_ciphertext) > 0
		 FROM terminal_credentials
		 WHERE `+whereSQL+`
		 ORDER BY created_at DESC, credential_id DESC
		 LIMIT ? OFFSET ?`,
		append(args, pageSize, offset)...,
	)
	if err != nil {
		return TerminalCredentialPage{}, fmt.Errorf("query terminal credentials: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		item, err := scanTerminalCredential(rows)
		if err != nil {
			return TerminalCredentialPage{}, err
		}
		result.Items = append(result.Items, item)
	}
	if err := rows.Err(); err != nil {
		return TerminalCredentialPage{}, err
	}
	return result, nil
}

type rowScanner interface {
	Scan(...any) error
}

func scanTerminalCredential(scanner rowScanner) (TerminalCredential, error) {
	var item TerminalCredential
	var downloadedAt, revokedAt sql.NullTime
	if err := scanner.Scan(
		&item.ID, &item.TerminalID, &item.DisplayName, &item.GatewayAddress,
		&item.GatewayServerName, &item.CertificateSerial,
		&item.CertificateFingerprint, &item.Status, &item.CreatedBy,
		&item.CreatedAt, &item.ExpiresAt, &downloadedAt, &item.DownloadCount,
		&revokedAt, &item.RevokedBy, &item.RevokeReason,
		&item.PackageSHA256, &item.PackageSize,
		&item.DistributionPasswordAvailable,
	); err != nil {
		return TerminalCredential{}, err
	}
	if downloadedAt.Valid {
		item.LastDownloadedAt = &downloadedAt.Time
	}
	if revokedAt.Valid {
		item.RevokedAt = &revokedAt.Time
	}
	return item, nil
}

func (s *Store) DownloadTerminalCredential(id string) (TerminalCredentialPackage, bool, error) {
	row := s.db.QueryRow(
		`SELECT credential_id, terminal_id, display_name, gateway_address,
			gateway_server_name, certificate_serial, certificate_fingerprint,
			status, created_by, created_at, expires_at, last_downloaded_at,
			download_count, revoked_at, revoked_by, revoke_reason,
			package_sha256, package_size, encrypted_package
		 FROM terminal_credentials
		 WHERE credential_id=? AND status='active' AND expires_at > ?`,
		id, time.Now().UTC(),
	)
	item, err := scanTerminalCredentialPackage(row)
	if errors.Is(err, sql.ErrNoRows) {
		return TerminalCredentialPackage{}, false, nil
	}
	if err != nil {
		return TerminalCredentialPackage{}, false, err
	}
	if _, err := s.db.Exec(
		`UPDATE terminal_credentials
		 SET download_count=download_count+1, last_downloaded_at=?
		 WHERE credential_id=?`,
		time.Now().UTC(), id,
	); err != nil {
		return TerminalCredentialPackage{}, false, fmt.Errorf("record terminal credential download: %w", err)
	}
	return item, true, nil
}

func scanTerminalCredentialPackage(scanner rowScanner) (TerminalCredentialPackage, error) {
	var item TerminalCredentialPackage
	var downloadedAt, revokedAt sql.NullTime
	if err := scanner.Scan(
		&item.ID, &item.TerminalID, &item.DisplayName, &item.GatewayAddress,
		&item.GatewayServerName, &item.CertificateSerial,
		&item.CertificateFingerprint, &item.Status, &item.CreatedBy,
		&item.CreatedAt, &item.ExpiresAt, &downloadedAt, &item.DownloadCount,
		&revokedAt, &item.RevokedBy, &item.RevokeReason,
		&item.PackageSHA256, &item.PackageSize, &item.EncryptedPackage,
	); err != nil {
		return TerminalCredentialPackage{}, err
	}
	if downloadedAt.Valid {
		item.LastDownloadedAt = &downloadedAt.Time
	}
	if revokedAt.Valid {
		item.RevokedAt = &revokedAt.Time
	}
	return item, nil
}

func (s *Store) RevokeTerminalCredential(id, actor, reason string) (bool, error) {
	now := time.Now().UTC()
	result, err := s.db.Exec(
		`UPDATE terminal_credentials
		 SET status='revoked', revoked_at=?, revoked_by=?, revoke_reason=?
		 WHERE credential_id=? AND status IN ('active','superseded')`,
		now, strings.TrimSpace(actor), strings.TrimSpace(reason), id,
	)
	if err != nil {
		return false, fmt.Errorf("revoke terminal credential: %w", err)
	}
	updated, err := result.RowsAffected()
	return updated > 0, err
}

func (s *Store) DeleteTerminalCredential(id string) (bool, error) {
	result, err := s.db.Exec(
		`DELETE FROM terminal_credentials
		 WHERE credential_id=? AND (status<>'active' OR expires_at<=?)`,
		id, time.Now().UTC(),
	)
	if err != nil {
		return false, fmt.Errorf("delete terminal credential: %w", err)
	}
	deleted, err := result.RowsAffected()
	return deleted > 0, err
}

func (s *Store) LoadTerminalCredentialSecret(id string) (TerminalCredentialSecret, bool, error) {
	row := s.db.QueryRow(
		`SELECT credential_id, terminal_id, display_name, gateway_address,
			gateway_server_name, certificate_serial, certificate_fingerprint,
			status, created_by, created_at, expires_at, last_downloaded_at,
			download_count, revoked_at, revoked_by, revoke_reason,
			package_sha256, package_size, client_certificate_pem,
			client_key_encoding, client_key_version, client_key_nonce,
			client_key_ciphertext, distribution_password_encoding,
			distribution_password_version, distribution_password_nonce,
			distribution_password_ciphertext
		 FROM terminal_credentials WHERE credential_id=?`,
		id,
	)
	var item TerminalCredentialSecret
	var downloadedAt, revokedAt sql.NullTime
	err := row.Scan(
		&item.ID, &item.TerminalID, &item.DisplayName, &item.GatewayAddress,
		&item.GatewayServerName, &item.CertificateSerial,
		&item.CertificateFingerprint, &item.Status, &item.CreatedBy,
		&item.CreatedAt, &item.ExpiresAt, &downloadedAt, &item.DownloadCount,
		&revokedAt, &item.RevokedBy, &item.RevokeReason,
		&item.PackageSHA256, &item.PackageSize, &item.ClientCertificatePEM,
		&item.ClientKeyEncoding, &item.ClientKeyVersion, &item.ClientKeyNonce,
		&item.EncryptedClientKey, &item.DistributionPasswordEncoding,
		&item.DistributionPasswordVersion, &item.DistributionPasswordNonce,
		&item.EncryptedDistributionPassword,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return TerminalCredentialSecret{}, false, nil
	}
	if err != nil {
		return TerminalCredentialSecret{}, false, err
	}
	if downloadedAt.Valid {
		item.LastDownloadedAt = &downloadedAt.Time
	}
	if revokedAt.Valid {
		item.RevokedAt = &revokedAt.Time
	}
	return item, true, nil
}

func (s *Store) TerminalCredentialCertificateActive(fingerprint string) (bool, error) {
	fingerprint = strings.ToUpper(strings.TrimSpace(fingerprint))
	if fingerprint == "" {
		return false, nil
	}
	var active bool
	err := s.db.QueryRow(
		`SELECT EXISTS(
			SELECT 1 FROM terminal_credentials
			WHERE certificate_fingerprint=? AND status='active' AND expires_at > ?
		)`,
		fingerprint, time.Now().UTC(),
	).Scan(&active)
	return active, err
}
