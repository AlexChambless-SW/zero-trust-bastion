package pki

import (
	"sync"
	"testing"
	"time"
)

// MockClock lets us fast-forward time in tests to simulate certificate expiration
// and clock skew between nodes.
type MockClock struct {
	mu  sync.RWMutex
	now time.Time
}

func NewMockClock(t time.Time) *MockClock {
	return &MockClock{now: t.UTC()}
}

func (m *MockClock) Now() time.Time {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.now
}

func (m *MockClock) Advance(d time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.now = m.now.Add(d)
}

func TestEphemeralCertLifecycleAndFailureModes(t *testing.T) {
	startTime := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	caClock := NewMockClock(startTime)
	dataPlaneClock := NewMockClock(startTime)

	// 1. Initialize CA and Verifier
	ca, err := NewAuthority(caClock)
	if err != nil {
		t.Fatalf("failed to create authority: %v", err)
	}
	verifier := NewVerifier(ca.RootCert, ca.IntermediateCert, dataPlaneClock)

	// 2. Mint a 5-minute ephemeral certificate
	cert, _, err := ca.MintClientCert(
		"engineer@company.com",
		"prod-db-01.internal",
		"readonly",
		"sess-98765",
		5*time.Minute,
	)
	if err != nil {
		t.Fatalf("failed to mint client cert: %v", err)
	}

	// 3. Test Happy Path: Valid certificate within 5-minute window
	claims, err := verifier.VerifyClientCert(cert)
	if err != nil {
		t.Fatalf("expected valid cert to pass, got error: %v", err)
	}
	if claims.UserEmail != "engineer@company.com" || claims.TargetHost != "prod-db-01.internal" || claims.Role != "readonly" || claims.SessionID != "sess-98765" {
		t.Fatalf("extracted claims mismatch: %+v", claims)
	}

	// 4. Failure Mode 1: Clock Skew / Expiration (Fast-forward Data Plane clock by 6 minutes)
	dataPlaneClock.Advance(6 * time.Minute)
	if _, err := verifier.VerifyClientCert(cert); err == nil {
		t.Fatal("SECURITY FAILURE: expired certificate passed verification after clock skew")
	}

	// Reset Data Plane clock back to valid window
	dataPlaneClock = NewMockClock(startTime.Add(2 * time.Minute))
	verifier = NewVerifier(ca.RootCert, ca.IntermediateCert, dataPlaneClock)

	// 5. Failure Mode 2: Rogue CA Forgery Attack
	rogueCA, err := NewAuthority(caClock)
	if err != nil {
		t.Fatalf("failed to create rogue CA: %v", err)
	}
	forgedCert, _, err := rogueCA.MintClientCert(
		"attacker@evil.com",
		"prod-db-01.internal",
		"admin",
		"sess-evil",
		5*time.Minute,
	)
	if err != nil {
		t.Fatalf("failed to mint forged cert: %v", err)
	}
	if _, err := verifier.VerifyClientCert(forgedCert); err == nil {
		t.Fatal("SECURITY FAILURE: certificate signed by untrusted rogue CA passed verification")
	}
}