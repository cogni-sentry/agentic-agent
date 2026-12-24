package processproof

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"testing"
	"time"
)

func TestSignAndVerifyProcessProof(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := NewSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	signer.now = func() time.Time { return now }
	identity := Identity{
		AID: "ag:a:managed", TerminalID: "terminal-a", AppID: "com.example.agent",
		ProcessPath: "/usr/local/bin/agent", ProcessStart: "start-1",
		PID: 42, ExecutableHash: "hash", BootID: "boot-a",
	}
	proof, issuedAt, err := signer.Sign(identity)
	if err != nil {
		t.Fatal(err)
	}
	certificate := &x509.Certificate{PublicKey: &key.PublicKey}
	if err := Verify(certificate, identity, proof, issuedAt, now); err != nil {
		t.Fatal(err)
	}
	tampered := identity
	tampered.ProcessPath = "/usr/local/bin/other"
	if err := Verify(certificate, tampered, proof, issuedAt, now); err == nil {
		t.Fatal("tampered process identity was accepted")
	}
	if err := Verify(certificate, identity, proof, issuedAt, now.Add(MaxAge+time.Second)); err == nil {
		t.Fatal("expired proof was accepted")
	}
}
