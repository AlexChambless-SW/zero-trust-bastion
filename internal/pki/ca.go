package pki

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"math/big"
	"net"
	"time"
)

// Custom OIDs (Object Identifiers) to embed authorization metadata directly
// into the X.509 certificate extensions.
var (
	OIDTargetHost = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1, 1}
	OIDRole       = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1, 2}
	OIDSessionID  = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1, 3}
)

// Authority holds the Root and Intermediate Certificate Authorities.
type Authority struct {
	RootCert         *x509.Certificate
	RootKey          ed25519.PrivateKey
	IntermediateCert *x509.Certificate
	IntermediateKey  ed25519.PrivateKey
	Clock            Clock
}

// NewAuthority generates an offline Root CA and signs an Intermediate CA.
func NewAuthority(clock Clock) (*Authority, error) {
	if clock == nil {
		clock = RealClock{}
	}
	now := clock.Now()

	// 1. Generate Root CA
	rootPub, rootPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate root key: %w", err)
	}

	rootTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Zero-Trust Root CA", Organization: []string{"Capstone Security"}},
		NotBefore:             now.Add(-1 * time.Minute),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
	}

	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, rootPub, rootPriv)
	if err != nil {
		return nil, fmt.Errorf("create root cert: %w", err)
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		return nil, fmt.Errorf("parse root cert: %w", err)
	}

	// 2. Generate Intermediate CA signed by Root CA
	intPub, intPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate intermediate key: %w", err)
	}

	intTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "Zero-Trust Intermediate CA", Organization: []string{"Capstone Security"}},
		NotBefore:             now.Add(-1 * time.Minute),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}

	intDER, err := x509.CreateCertificate(rand.Reader, intTemplate, rootCert, intPub, rootPriv)
	if err != nil {
		return nil, fmt.Errorf("create intermediate cert: %w", err)
	}
	intCert, err := x509.ParseCertificate(intDER)
	if err != nil {
		return nil, fmt.Errorf("parse intermediate cert: %w", err)
	}

	return &Authority{
		RootCert:         rootCert,
		RootKey:          rootPriv,
		IntermediateCert: intCert,
		IntermediateKey:  intPriv,
		Clock:            clock,
	}, nil
}

// MintClientCert issues a short-lived client X.509 certificate with embedded ABAC claims.
func (a *Authority) MintClientCert(userEmail, targetHost, role, sessionID string, ttl time.Duration) (*x509.Certificate, ed25519.PrivateKey, error) {
	now := a.Clock.Now()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate client key: %w", err)
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, fmt.Errorf("generate serial: %w", err)
	}

	hostBytes, _ := asn1.Marshal(targetHost)
	roleBytes, _ := asn1.Marshal(role)
	sessBytes, _ := asn1.Marshal(sessionID)

	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: userEmail},
		NotBefore:    now.Add(-10 * time.Second), // Small buffer for minor clock jitter
		NotAfter:     now.Add(ttl),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		ExtraExtensions: []pkix.Extension{
			{Id: OIDTargetHost, Critical: false, Value: hostBytes},
			{Id: OIDRole, Critical: false, Value: roleBytes},
			{Id: OIDSessionID, Critical: false, Value: sessBytes},
		},
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, a.IntermediateCert, pub, a.IntermediateKey)
	if err != nil {
		return nil, nil, fmt.Errorf("sign client cert: %w", err)
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, nil, fmt.Errorf("parse client cert: %w", err)
	}

	return cert, priv, nil
}

// MintServerCert issues a TLS server certificate for the Data Plane proxy.
func (a *Authority) MintServerCert(dnsNames []string, ipAddresses []net.IP, ttl time.Duration) (*x509.Certificate, ed25519.PrivateKey, error) {
	now := a.Clock.Now()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate server key: %w", err)
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, fmt.Errorf("generate serial: %w", err)
	}

	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "Zero-Trust Data Plane Proxy"},
		NotBefore:    now.Add(-10 * time.Second),
		NotAfter:     now.Add(ttl),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
		IPAddresses:  ipAddresses,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, a.IntermediateCert, pub, a.IntermediateKey)
	if err != nil {
		return nil, nil, fmt.Errorf("sign server cert: %w", err)
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, nil, fmt.Errorf("parse server cert: %w", err)
	}

	return cert, priv, nil
}