package processproof

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const MaxAge = 2 * time.Minute

type Identity struct {
	AID            string `json:"aid,omitempty"`
	TerminalID     string `json:"terminal_id"`
	AppID          string `json:"app_id,omitempty"`
	TeamID         string `json:"team_id,omitempty"`
	ProcessPath    string `json:"process_path,omitempty"`
	ProcessStart   string `json:"process_start,omitempty"`
	PID            int    `json:"pid,omitempty"`
	ExecutableHash string `json:"executable_sha256,omitempty"`
	BootID         string `json:"boot_id,omitempty"`
	IssuedAt       int64  `json:"iat"`
}

type Signer struct {
	key crypto.Signer
	now func() time.Time
}

func NewSigner(key crypto.Signer) (*Signer, error) {
	if key == nil {
		return nil, errors.New("process proof private key is required")
	}
	switch key.Public().(type) {
	case *rsa.PublicKey, *ecdsa.PublicKey, ed25519.PublicKey:
	default:
		return nil, fmt.Errorf("unsupported process proof key type %T", key.Public())
	}
	return &Signer{key: key, now: func() time.Time { return time.Now().UTC() }}, nil
}

func (s *Signer) Sign(identity Identity) (string, string, error) {
	if s == nil || s.key == nil {
		return "", "", errors.New("process proof signer is unavailable")
	}
	identity.TerminalID = strings.TrimSpace(identity.TerminalID)
	if identity.TerminalID == "" {
		return "", "", errors.New("process proof requires terminal identity")
	}
	identity.IssuedAt = s.now().Unix()
	payload, err := json.Marshal(identity)
	if err != nil {
		return "", "", err
	}
	signature, err := sign(s.key, payload)
	if err != nil {
		return "", "", err
	}
	return base64.RawURLEncoding.EncodeToString(signature),
		time.Unix(identity.IssuedAt, 0).UTC().Format(time.RFC3339), nil
}

func Verify(certificate *x509.Certificate, identity Identity, proof, issuedAt string, now time.Time) error {
	if certificate == nil {
		return errors.New("process proof requires a client certificate")
	}
	issued, err := time.Parse(time.RFC3339, strings.TrimSpace(issuedAt))
	if err != nil {
		return errors.New("process proof issue time is invalid")
	}
	if issued.After(now.Add(30*time.Second)) || now.Sub(issued) > MaxAge {
		return errors.New("process proof is expired or not yet valid")
	}
	signature, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(proof))
	if err != nil || len(signature) == 0 {
		return errors.New("process proof signature is invalid")
	}
	identity.TerminalID = strings.TrimSpace(identity.TerminalID)
	identity.IssuedAt = issued.Unix()
	payload, err := json.Marshal(identity)
	if err != nil {
		return err
	}
	switch publicKey := certificate.PublicKey.(type) {
	case *rsa.PublicKey:
		digest := sha256.Sum256(payload)
		if err := rsa.VerifyPSS(publicKey, crypto.SHA256, digest[:], signature, &rsa.PSSOptions{
			SaltLength: rsa.PSSSaltLengthEqualsHash,
			Hash:       crypto.SHA256,
		}); err != nil {
			return errors.New("process proof signature does not match terminal certificate")
		}
	case *ecdsa.PublicKey:
		digest := sha256.Sum256(payload)
		if !ecdsa.VerifyASN1(publicKey, digest[:], signature) {
			return errors.New("process proof signature does not match terminal certificate")
		}
	case ed25519.PublicKey:
		if !ed25519.Verify(publicKey, payload, signature) {
			return errors.New("process proof signature does not match terminal certificate")
		}
	default:
		return fmt.Errorf("unsupported process proof certificate key type %T", certificate.PublicKey)
	}
	return nil
}

func sign(key crypto.Signer, payload []byte) ([]byte, error) {
	switch key.Public().(type) {
	case *rsa.PublicKey:
		digest := sha256.Sum256(payload)
		return key.Sign(rand.Reader, digest[:], &rsa.PSSOptions{
			SaltLength: rsa.PSSSaltLengthEqualsHash,
			Hash:       crypto.SHA256,
		})
	case *ecdsa.PublicKey:
		digest := sha256.Sum256(payload)
		return key.Sign(rand.Reader, digest[:], crypto.SHA256)
	case ed25519.PublicKey:
		return key.Sign(rand.Reader, payload, crypto.Hash(0))
	default:
		return nil, fmt.Errorf("unsupported process proof key type %T", key.Public())
	}
}
