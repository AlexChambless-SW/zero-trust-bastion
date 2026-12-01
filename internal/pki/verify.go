package pki

import (
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
)

// VerifiedClaims holds the cryptographically authenticated identity and authorization
// metadata extracted from a valid ephemeral client certificate.
type VerifiedClaims struct {
	UserEmail  string
	TargetHost string
	Role       string
	SessionID  string
}

// Verifier validates incoming ephemeral client certificates against the trusted
// Root and Intermediate CAs.
type Verifier struct {
	Roots         *x509.CertPool
	Intermediates *x509.CertPool
	Clock         Clock
}

// NewVerifier initializes a certificate verifier using the CA public certificates.
func NewVerifier(rootCert, intermediateCert *x509.Certificate, clock Clock) *Verifier {
	if clock == nil {
		clock = RealClock{}
	}
	roots := x509.NewCertPool()
	roots.AddCert(rootCert)

	intermediates := x509.NewCertPool()
	intermediates.AddCert(intermediateCert)

	return &Verifier{
		Roots:         roots,
		Intermediates: intermediates,
		Clock:         clock,
	}
}

// VerifyClientCert cryptographically verifies the certificate chain, checks expiration
// against the injected clock, and extracts custom OID claims.
func (v *Verifier) VerifyClientCert(cert *x509.Certificate) (*VerifiedClaims, error) {
	if cert == nil {
		return nil, errors.New("nil client certificate")
	}

	opts := x509.VerifyOptions{
		Roots:         v.Roots,
		Intermediates: v.Intermediates,
		CurrentTime:   v.Clock.Now(),
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}

	if _, err := cert.Verify(opts); err != nil {
		return nil, fmt.Errorf("certificate verification failed: %w", err)
	}

	claims := &VerifiedClaims{
		UserEmail: cert.Subject.CommonName,
	}

	for _, ext := range cert.Extensions {
		switch {
		case ext.Id.Equal(OIDTargetHost):
			if _, err := asn1.Unmarshal(ext.Value, &claims.TargetHost); err != nil {
				return nil, fmt.Errorf("invalid target host extension: %w", err)
			}
		case ext.Id.Equal(OIDRole):
			if _, err := asn1.Unmarshal(ext.Value, &claims.Role); err != nil {
				return nil, fmt.Errorf("invalid role extension: %w", err)
			}
		case ext.Id.Equal(OIDSessionID):
			if _, err := asn1.Unmarshal(ext.Value, &claims.SessionID); err != nil {
				return nil, fmt.Errorf("invalid session ID extension: %w", err)
			}
		}
	}

	if claims.TargetHost == "" || claims.Role == "" || claims.SessionID == "" {
		return nil, errors.New("certificate missing required authorization OID extensions")
	}

	return claims, nil
}