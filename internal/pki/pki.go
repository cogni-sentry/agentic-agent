package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	MITMCertFile          = "mitm-ca.crt"
	MITMKeyFile           = "mitm-ca.key"
	LocalMITMCertFile     = "local-mitm-ca.crt"
	LocalMITMKeyFile      = "local-mitm-ca.key"
	TransportCACertFile   = "transport-ca.crt"
	TransportCAKeyFile    = "transport-ca.key"
	GatewayServerCertFile = "gateway-server.crt"
	GatewayServerKeyFile  = "gateway-server.key"
	WebServerCertFile     = "web-server.crt"
	WebServerKeyFile      = "web-server.key"
	GuardClientCertFile   = "guard-client.crt"
	GuardClientKeyFile    = "guard-client.key"
)

// Bundle contains the two independent trust domains used by AgenticGuard.
// The MITM CA must be exported to managed endpoints. Its private key must
// remain on the gateway. The transport CA only protects guard-to-gateway mTLS.
type Bundle struct {
	Directory string

	MITMCA       *x509.Certificate
	MITMCAKey    *ecdsa.PrivateKey
	TransportCA  *x509.Certificate
	TransportKey *ecdsa.PrivateKey

	GatewayCertificate tls.Certificate
	GuardCertificate   tls.Certificate
}

type IssuedClientCertificate struct {
	CertificatePEM []byte
	PrivateKeyPEM  []byte
	Certificate    *x509.Certificate
}

// IssueClientCertificate creates a per-terminal client identity signed by the
// transport CA. The returned private key is intended to be encrypted directly
// into an onboarding package and must not be persisted in plaintext.
func IssueClientCertificate(bundle *Bundle, commonName string, validity time.Duration) (*IssuedClientCertificate, error) {
	if bundle == nil || bundle.TransportCA == nil || bundle.TransportKey == nil {
		return nil, errors.New("transport CA and private key are required")
	}
	commonName = strings.TrimSpace(commonName)
	if commonName == "" {
		return nil, errors.New("client certificate common name is required")
	}
	if validity <= 0 {
		return nil, errors.New("client certificate validity must be positive")
	}
	if validity > 2*365*24*time.Hour {
		return nil, errors.New("client certificate validity must not exceed two years")
	}
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate client key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	name := []rune(commonName)
	if len(name) > 64 {
		name = name[:64]
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   string(name),
			Organization: []string{"AgenticGuard"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(validity),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		URIs: []*url.URL{{
			Scheme: "agenticguard",
			Host:   "terminal",
			Path:   "/" + commonName,
		}},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, bundle.TransportCA, privateKey.Public(), bundle.TransportKey)
	if err != nil {
		return nil, fmt.Errorf("sign client certificate: %w", err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parse client certificate: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		return nil, fmt.Errorf("marshal client key: %w", err)
	}
	return &IssuedClientCertificate{
		CertificatePEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		PrivateKeyPEM:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
		Certificate:    certificate,
	}, nil
}

// EnsureWebCertificate creates a transport-CA signed HTTPS certificate for the
// management UI. Browsers must trust the transport CA, just as guards do.
func EnsureWebCertificate(directory string, hosts []string) (tls.Certificate, error) {
	if directory == "" {
		return tls.Certificate{}, errors.New("pki directory is required")
	}
	bundle, err := Ensure(directory)
	if err != nil {
		return tls.Certificate{}, err
	}
	certPath := filepath.Join(directory, WebServerCertFile)
	keyPath := filepath.Join(directory, WebServerKeyFile)
	var dnsNames []string
	var ips []net.IP
	seen := make(map[string]bool)
	for _, host := range hosts {
		host = normalizeHost(host)
		if host == "" || seen[host] {
			continue
		}
		seen[host] = true
		if ip := net.ParseIP(host); ip != nil {
			ips = append(ips, ip)
		} else {
			dnsNames = append(dnsNames, host)
		}
	}
	if len(dnsNames) == 0 && len(ips) == 0 {
		return tls.Certificate{}, errors.New("web certificate requires at least one host")
	}

	reissue := !filesExist(certPath, keyPath)
	if !reissue {
		certificate, err := ReadCertificate(certPath)
		if err != nil {
			return tls.Certificate{}, err
		}
		for host := range seen {
			if certificate.VerifyHostname(host) != nil {
				reissue = true
				break
			}
		}
		if time.Now().After(certificate.NotAfter.Add(-30 * 24 * time.Hour)) {
			reissue = true
		}
	}
	if reissue {
		if err := issueAndWrite(
			certPath,
			keyPath,
			&authority{cert: bundle.TransportCA, key: bundle.TransportKey},
			"gateway-web",
			dnsNames,
			ips,
			[]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		); err != nil {
			return tls.Certificate{}, err
		}
	}
	return tls.LoadX509KeyPair(certPath, keyPath)
}

type authority struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

// LocalAuthority is a per-terminal MITM CA managed on the endpoint. Its
// private key never leaves the terminal and is distinct from the platform
// transport CA.
type LocalAuthority struct {
	Certificate *x509.Certificate
	PrivateKey  *ecdsa.PrivateKey
	CertPath    string
	KeyPath     string
}

// EnsureLocalAuthority loads or creates a per-terminal MITM CA. The certificate
// is intended for the endpoint trust store; the private key must remain mode
// 0600 and accessible only to the Guard service identity.
func EnsureLocalAuthority(directory, terminalID string) (*LocalAuthority, error) {
	if strings.TrimSpace(directory) == "" {
		return nil, errors.New("local MITM directory is required")
	}
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return nil, fmt.Errorf("create local MITM directory: %w", err)
	}
	terminalID = strings.TrimSpace(terminalID)
	if terminalID == "" {
		terminalID, _ = os.Hostname()
	}
	if terminalID == "" {
		terminalID = "terminal"
	}
	certPath := filepath.Join(directory, LocalMITMCertFile)
	keyPath := filepath.Join(directory, LocalMITMKeyFile)
	value, err := ensureAuthority(
		certPath,
		keyPath,
		"AgenticGuard MITM Root CA",
	)
	if err != nil {
		return nil, err
	}
	if err := restrictPrivateFile(keyPath); err != nil {
		return nil, fmt.Errorf("restrict local MITM key: %w", err)
	}
	return &LocalAuthority{
		Certificate: value.cert,
		PrivateKey:  value.key,
		CertPath:    certPath,
		KeyPath:     keyPath,
	}, nil
}

func Ensure(directory string) (*Bundle, error) {
	if directory == "" {
		return nil, errors.New("pki directory is required")
	}
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return nil, fmt.Errorf("create pki directory: %w", err)
	}

	mitmCert, err := ensureAuthority(
		filepath.Join(directory, MITMCertFile),
		filepath.Join(directory, MITMKeyFile),
		"AgenticGuard MITM Root CA",
	)
	if err != nil {
		return nil, fmt.Errorf("ensure MITM CA: %w", err)
	}
	transportCert, err := ensureAuthority(
		filepath.Join(directory, TransportCACertFile),
		filepath.Join(directory, TransportCAKeyFile),
		"AgenticGuard Transport Root CA",
	)
	if err != nil {
		return nil, fmt.Errorf("ensure transport CA: %w", err)
	}

	gatewayCertPath := filepath.Join(directory, GatewayServerCertFile)
	gatewayKeyPath := filepath.Join(directory, GatewayServerKeyFile)
	if !filesExist(gatewayCertPath, gatewayKeyPath) {
		if err := issueAndWrite(
			gatewayCertPath,
			gatewayKeyPath,
			transportCert,
			"gateway",
			[]string{"localhost", "gateway"},
			[]net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
			[]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		); err != nil {
			return nil, fmt.Errorf("issue gateway certificate: %w", err)
		}
	}
	guardCertPath := filepath.Join(directory, GuardClientCertFile)
	guardKeyPath := filepath.Join(directory, GuardClientKeyFile)
	if !filesExist(guardCertPath, guardKeyPath) {
		if err := issueAndWrite(
			guardCertPath,
			guardKeyPath,
			transportCert,
			"guard",
			nil,
			nil,
			[]x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		); err != nil {
			return nil, fmt.Errorf("issue guard client certificate: %w", err)
		}
	}

	gatewayCertificate, err := tls.LoadX509KeyPair(gatewayCertPath, gatewayKeyPath)
	if err != nil {
		return nil, fmt.Errorf("load gateway certificate: %w", err)
	}
	guardCertificate, err := tls.LoadX509KeyPair(guardCertPath, guardKeyPath)
	if err != nil {
		return nil, fmt.Errorf("load guard certificate: %w", err)
	}

	return &Bundle{
		Directory:          directory,
		MITMCA:             mitmCert.cert,
		MITMCAKey:          mitmCert.key,
		TransportCA:        transportCert.cert,
		TransportKey:       transportCert.key,
		GatewayCertificate: gatewayCertificate,
		GuardCertificate:   guardCertificate,
	}, nil
}

func (b *Bundle) MITMCertPath() string {
	return filepath.Join(b.Directory, MITMCertFile)
}

func (b *Bundle) TransportCACertPath() string {
	return filepath.Join(b.Directory, TransportCACertFile)
}

func (b *Bundle) GuardCertificatePaths() (certPath, keyPath string) {
	return filepath.Join(b.Directory, GuardClientCertFile), filepath.Join(b.Directory, GuardClientKeyFile)
}

func (b *Bundle) GatewayTLSCertificate() tls.Certificate {
	return b.GatewayCertificate
}

func (b *Bundle) GuardTLSCertificate() tls.Certificate {
	return b.GuardCertificate
}

func (b *Bundle) TransportCertPool() (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: b.TransportCA.Raw,
	})) {
		return nil, errors.New("append transport CA to pool")
	}
	return pool, nil
}

func (b *Bundle) MITMCertPool() (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: b.MITMCA.Raw,
	})) {
		return nil, errors.New("append MITM CA to pool")
	}
	return pool, nil
}

func ReadCertificate(path string) (*x509.Certificate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read certificate: %w", err)
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("certificate file does not contain a CERTIFICATE PEM block")
	}
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse certificate: %w", err)
	}
	return certificate, nil
}

func CertificateSHA256(certificate *x509.Certificate) string {
	if certificate == nil {
		return ""
	}
	sum := sha256.Sum256(certificate.Raw)
	return hex.EncodeToString(sum[:])
}

func CertificateSHA1(certificate *x509.Certificate) string {
	if certificate == nil {
		return ""
	}
	sum := sha1.Sum(certificate.Raw)
	return hex.EncodeToString(sum[:])
}

// Issuer creates short-lived target certificates signed by the gateway-owned
// MITM CA. Certificates are cached by normalized host name or IP.
type Issuer struct {
	ca      *x509.Certificate
	key     *ecdsa.PrivateKey
	mu      sync.Mutex
	cache   map[string]*tls.Certificate
	configs map[string]*tls.Config
}

func NewIssuer(ca *x509.Certificate, key *ecdsa.PrivateKey) (*Issuer, error) {
	if ca == nil || key == nil {
		return nil, errors.New("MITM CA certificate and key are required")
	}
	if !ca.IsCA {
		return nil, errors.New("MITM certificate is not a CA")
	}
	return &Issuer{
		ca: ca, key: key,
		cache:   make(map[string]*tls.Certificate),
		configs: make(map[string]*tls.Config),
	}, nil
}

func (i *Issuer) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"h2", "http/1.1"},
		// This is the terminal-local TLS leg that Guard terminates itself.
		// Use the fast, hardware-accelerated classical key exchanges here;
		// the separate origin connection keeps Go's default curve selection,
		// including post-quantum-capable options, for data leaving the host.
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			host := normalizeHost(hello.ServerName)
			if host == "" || host == "<nil>" {
				return nil, errors.New("TLS target host is unavailable")
			}
			return i.Certificate(host)
		},
	}
}

func (i *Issuer) TLSConfigForHost(fallbackHost string) (*tls.Config, error) {
	host := normalizeHost(fallbackHost)
	fallback, err := i.Certificate(host)
	if err != nil {
		return nil, err
	}
	i.mu.Lock()
	if config := i.configs[host]; config != nil {
		i.mu.Unlock()
		return config, nil
	}
	config := i.TLSConfig()
	config.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		serverName := normalizeHost(hello.ServerName)
		if serverName == "" {
			return fallback, nil
		}
		return i.Certificate(serverName)
	}
	// Reusing one Config per target keeps the server's session-ticket keys
	// stable, allowing resumed TLS connections instead of a fresh full
	// (including post-quantum) key exchange on every browser reconnect.
	i.configs[host] = config
	i.mu.Unlock()
	return config, nil
}

func (i *Issuer) Certificate(host string) (*tls.Certificate, error) {
	host = normalizeHost(host)
	if host == "" {
		return nil, errors.New("certificate host is required")
	}

	i.mu.Lock()
	defer i.mu.Unlock()
	if certificate, ok := i.cache[host]; ok {
		return certificate, nil
	}
	certificate, err := i.issue(host)
	if err != nil {
		return nil, err
	}
	i.cache[host] = certificate
	return certificate, nil
}

func (i *Issuer) issue(host string) (*tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate leaf key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   host,
			Organization: []string{"AgenticGuard"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(7 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	if ip := net.ParseIP(host); ip != nil {
		template.IPAddresses = []net.IP{ip}
	} else {
		template.DNSNames = []string{host}
	}

	der, err := x509.CreateCertificate(rand.Reader, template, i.ca, key.Public(), i.key)
	if err != nil {
		return nil, fmt.Errorf("sign target certificate: %w", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parse target certificate: %w", err)
	}
	return &tls.Certificate{
		Certificate: [][]byte{der, i.ca.Raw},
		PrivateKey:  key,
		Leaf:        leaf,
	}, nil
}

func ensureAuthority(certPath, keyPath, commonName string) (*authority, error) {
	if filesExist(certPath, keyPath) {
		return loadAuthority(certPath, keyPath)
	}
	if fileExists(certPath) || fileExists(keyPath) {
		return nil, errors.New("certificate and key must either both exist or both be absent")
	}

	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate CA key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   commonName,
			Organization: []string{"AgenticGuard"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, privateKey.Public(), privateKey)
	if err != nil {
		return nil, fmt.Errorf("create CA certificate: %w", err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parse CA certificate: %w", err)
	}
	if err := writePEM(certPath, 0o644, "CERTIFICATE", der); err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		return nil, fmt.Errorf("marshal CA key: %w", err)
	}
	if err := writePEM(keyPath, 0o600, "PRIVATE KEY", keyDER); err != nil {
		return nil, err
	}
	return &authority{cert: certificate, key: privateKey}, nil
}

func loadAuthority(certPath, keyPath string) (*authority, error) {
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, fmt.Errorf("read CA certificate: %w", err)
	}
	certBlock, _ := pem.Decode(certPEM)
	if certBlock == nil {
		return nil, errors.New("invalid CA certificate PEM")
	}
	certificate, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse CA certificate: %w", err)
	}

	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("read CA key: %w", err)
	}
	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return nil, errors.New("invalid CA key PEM")
	}
	keyValue, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse CA key: %w", err)
	}
	privateKey, ok := keyValue.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("unsupported CA key type %T", keyValue)
	}
	return &authority{cert: certificate, key: privateKey}, nil
}

func issueAndWrite(
	certPath string,
	keyPath string,
	ca *authority,
	commonName string,
	dnsNames []string,
	ips []net.IP,
	usage []x509.ExtKeyUsage,
) error {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("generate leaf key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return err
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   commonName,
			Organization: []string{"AgenticGuard"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.AddDate(2, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           usage,
		BasicConstraintsValid: true,
		DNSNames:              dnsNames,
		IPAddresses:           ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.cert, privateKey.Public(), ca.key)
	if err != nil {
		return fmt.Errorf("sign leaf certificate: %w", err)
	}
	if err := writePEM(certPath, 0o644, "CERTIFICATE", der); err != nil {
		return err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		return fmt.Errorf("marshal leaf key: %w", err)
	}
	return writePEM(keyPath, 0o600, "PRIVATE KEY", keyDER)
}

func writePEM(path string, mode os.FileMode, blockType string, der []byte) error {
	encoded := pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der})
	if encoded == nil {
		return errors.New("encode PEM")
	}
	if err := os.WriteFile(path, encoded, mode); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	if mode&0o077 == 0 {
		return restrictPrivateFile(path)
	}
	return os.Chmod(path, mode)
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, fmt.Errorf("generate certificate serial: %w", err)
	}
	return serial, nil
}

func normalizeHost(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func filesExist(paths ...string) bool {
	for _, path := range paths {
		if !fileExists(path) {
			return false
		}
	}
	return true
}
