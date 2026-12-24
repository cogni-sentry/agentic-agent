package terminalcredentials

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	FormatVersion          = 1
	DefaultKDFIterations   = 310_000
	minimumPasswordRunes   = 6
	maximumPasswordBytes   = 256
	maximumPackageBytes    = 4 << 20
	maximumHeaderBytes     = 64 << 10
	credentialPackageMagic = "AGCRED1\n"
)

type PackagePayload struct {
	Version           int       `json:"version"`
	PackageID         string    `json:"package_id"`
	TerminalID        string    `json:"terminal_id"`
	GatewayAddress    string    `json:"gateway_address"`
	GatewayServerName string    `json:"gateway_server_name"`
	IssuedAt          time.Time `json:"issued_at"`
	ExpiresAt         time.Time `json:"expires_at"`
	CABundlePEM       string    `json:"ca_bundle_pem"`
	TransportCAPEM    string    `json:"transport_ca_pem"`
	MITMCAPEM         string    `json:"mitm_ca_pem"`
	ClientCertPEM     string    `json:"client_cert_pem"`
	ClientKeyPEM      string    `json:"client_key_pem"`
}

type wireHeader struct {
	Version    int    `json:"version"`
	Cipher     string `json:"cipher"`
	KDF        string `json:"kdf"`
	Iterations int    `json:"iterations"`
	Salt       string `json:"salt"`
	Nonce      string `json:"nonce"`
}

func ValidatePassword(password string) error {
	if len([]rune(password)) < minimumPasswordRunes {
		return fmt.Errorf("distribution password must contain at least %d characters", minimumPasswordRunes)
	}
	if len(password) > maximumPasswordBytes {
		return fmt.Errorf("distribution password must not exceed %d bytes", maximumPasswordBytes)
	}
	return nil
}

func EncryptPackage(payload PackagePayload, password string) ([]byte, error) {
	if err := ValidatePassword(password); err != nil {
		return nil, err
	}
	if err := validatePayload(payload); err != nil {
		return nil, err
	}
	plaintext, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("encode terminal credential payload: %w", err)
	}
	defer clearBytes(plaintext)
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("generate package salt: %w", err)
	}
	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("generate package nonce: %w", err)
	}
	header := wireHeader{
		Version:    FormatVersion,
		Cipher:     "AES-256-GCM",
		KDF:        "PBKDF2-HMAC-SHA256",
		Iterations: DefaultKDFIterations,
		Salt:       base64.RawStdEncoding.EncodeToString(salt),
		Nonce:      base64.RawStdEncoding.EncodeToString(nonce),
	}
	headerJSON, err := json.Marshal(header)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(pbkdf2SHA256([]byte(password), salt, header.Iterations, 32))
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	ciphertext := aead.Seal(nil, nonce, plaintext, headerJSON)
	var output bytes.Buffer
	output.WriteString(credentialPackageMagic)
	if err := binary.Write(&output, binary.BigEndian, uint32(len(headerJSON))); err != nil {
		return nil, err
	}
	output.Write(headerJSON)
	output.Write(ciphertext)
	if output.Len() > maximumPackageBytes {
		return nil, errors.New("encrypted terminal credential package exceeds 4 MiB")
	}
	return output.Bytes(), nil
}

func DecryptPackage(encoded []byte, password string) (PackagePayload, error) {
	if len(encoded) > maximumPackageBytes {
		return PackagePayload{}, errors.New("terminal credential package exceeds 4 MiB")
	}
	if len(encoded) < len(credentialPackageMagic)+4 ||
		string(encoded[:len(credentialPackageMagic)]) != credentialPackageMagic {
		return PackagePayload{}, errors.New("not an AgenticGuard credential package")
	}
	offset := len(credentialPackageMagic)
	headerLength := int(binary.BigEndian.Uint32(encoded[offset : offset+4]))
	offset += 4
	if headerLength <= 0 || headerLength > maximumHeaderBytes || offset+headerLength >= len(encoded) {
		return PackagePayload{}, errors.New("terminal credential package header is invalid")
	}
	headerJSON := encoded[offset : offset+headerLength]
	offset += headerLength
	var header wireHeader
	if err := json.Unmarshal(headerJSON, &header); err != nil {
		return PackagePayload{}, errors.New("terminal credential package header is invalid")
	}
	if header.Version != FormatVersion ||
		!strings.EqualFold(header.Cipher, "AES-256-GCM") ||
		!strings.EqualFold(header.KDF, "PBKDF2-HMAC-SHA256") ||
		header.Iterations < 100_000 || header.Iterations > 2_000_000 {
		return PackagePayload{}, errors.New("unsupported terminal credential package format")
	}
	salt, err := base64.RawStdEncoding.DecodeString(header.Salt)
	if err != nil || len(salt) < 16 {
		return PackagePayload{}, errors.New("terminal credential package salt is invalid")
	}
	nonce, err := base64.RawStdEncoding.DecodeString(header.Nonce)
	if err != nil || len(nonce) != 12 {
		return PackagePayload{}, errors.New("terminal credential package nonce is invalid")
	}
	block, err := aes.NewCipher(pbkdf2SHA256([]byte(password), salt, header.Iterations, 32))
	if err != nil {
		return PackagePayload{}, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return PackagePayload{}, err
	}
	plaintext, err := aead.Open(nil, nonce, encoded[offset:], headerJSON)
	if err != nil {
		return PackagePayload{}, errors.New("terminal credential password is incorrect or the package is corrupted")
	}
	defer clearBytes(plaintext)
	var payload PackagePayload
	if err := json.Unmarshal(plaintext, &payload); err != nil {
		return PackagePayload{}, errors.New("terminal credential package payload is invalid")
	}
	if err := validatePayload(payload); err != nil {
		return PackagePayload{}, err
	}
	return payload, nil
}

func validatePayload(payload PackagePayload) error {
	if payload.Version != FormatVersion || payload.PackageID == "" ||
		payload.TerminalID == "" || payload.GatewayAddress == "" ||
		payload.GatewayServerName == "" {
		return errors.New("terminal credential package metadata is incomplete")
	}
	for name, value := range map[string]string{
		"CA bundle": payload.CABundlePEM, "transport CA": payload.TransportCAPEM,
		"MITM CA": payload.MITMCAPEM, "client certificate": payload.ClientCertPEM,
		"client key": payload.ClientKeyPEM,
	} {
		if !strings.Contains(value, "-----BEGIN ") {
			return fmt.Errorf("terminal credential package is missing %s PEM", name)
		}
	}
	return nil
}

func pbkdf2SHA256(password, salt []byte, rounds, length int) []byte {
	result := make([]byte, 0, length)
	var block uint32 = 1
	saltBlock := make([]byte, len(salt)+4)
	copy(saltBlock, salt)
	for len(result) < length {
		binary.BigEndian.PutUint32(saltBlock[len(salt):], block)
		mac := hmac.New(sha256.New, password)
		_, _ = mac.Write(saltBlock)
		u := mac.Sum(nil)
		value := append([]byte(nil), u...)
		for iteration := 1; iteration < rounds; iteration++ {
			mac.Reset()
			_, _ = mac.Write(u)
			u = mac.Sum(nil)
			for index := range value {
				value[index] ^= u[index]
			}
		}
		result = append(result, value...)
		block++
	}
	return result[:length]
}

func clearBytes(value []byte) {
	for index := range value {
		value[index] = 0
	}
}
