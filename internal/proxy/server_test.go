package proxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log/slog"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/AlexChambless-SW/Project/internal/pki"
	"github.com/AlexChambless-SW/Project/internal/policy"
)

type mockClock struct {
	mu  sync.RWMutex
	now time.Time
}

func (m *mockClock) Now() time.Time {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.now
}

func (m *mockClock) Advance(d time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.now = m.now.Add(d)
}

func TestMTLSProxyEndToEndAndSecurityRejections(t *testing.T) {
	startTime := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	clock := &mockClock{now: startTime}

	// 1. Spin up a mock internal target service
	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to start mock backend: %v", err)
	}
	defer backendLn.Close()
	backendAddr := backendLn.Addr().String()

	go func() {
		for {
			conn, err := backendLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()

	// 2. Initialize PKI Authority, Verifier, Policy Engine, and Server Cert
	ca, err := pki.NewAuthority(clock)
	if err != nil {
		t.Fatalf("failed to create CA: %v", err)
	}
	verifier := pki.NewVerifier(ca.RootCert, ca.IntermediateCert, clock)

	pol := policy.NewEngine([]policy.Rule{
		{
			Name:            "allow-db-admin",
			AllowedRoles:    []string{"db-admin"},
			TargetPrefix:    "127.0.0.1:",
			BusinessHours:   true,
			RequireCorpMail: true,
		},
	}, clock)

	serverCert, serverKey, err := ca.MintServerCert(
		[]string{"localhost"},
		[]net.IP{net.ParseIP("127.0.0.1")},
		1*time.Hour,
	)
	if err != nil {
		t.Fatalf("failed to mint server cert: %v", err)
	}
	tlsServerCert := tls.Certificate{
		Certificate: [][]byte{serverCert.Raw, ca.IntermediateCert.Raw},
		PrivateKey:  serverKey,
	}

	// 3. Start the Zero-Trust Data Plane Proxy
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv := NewServer("127.0.0.1:0", tlsServerCert, verifier, pol, logger)
	go func() {
		_ = srv.Start(ctx)
	}()

	var proxyAddr string
	for i := 0; i < 50; i++ {
		if addr := srv.Addr(); addr != "" {
			proxyAddr = addr
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if proxyAddr == "" {
		t.Fatal("proxy failed to bind listener address")
	}

	rootPool := x509.NewCertPool()
	rootPool.AddCert(ca.RootCert)

	// 4. Test Happy Path: Valid cert + matching policy relays data
	clientCert, clientKey, err := ca.MintClientCert(
		"alex@company.com",
		backendAddr,
		"db-admin",
		"sess-001",
		5*time.Minute,
	)
	if err != nil {
		t.Fatalf("failed to mint client cert: %v", err)
	}

	validClientTLS := &tls.Config{
		RootCAs:    rootPool,
		ServerName: "localhost",
		Time:       clock.Now,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{clientCert.Raw, ca.IntermediateCert.Raw},
			PrivateKey:  clientKey,
		}},
	}

	conn, err := tls.Dial("tcp", proxyAddr, validClientTLS)
	if err != nil {
		t.Fatalf("valid mTLS connection failed: %v", err)
	}
	defer conn.Close()

	payload := []byte("SELECT * FROM audit_logs;")
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("failed writing to proxy: %v", err)
	}

	reply := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatalf("failed reading echoed response from proxy: %v", err)
	}
	if !bytes.Equal(payload, reply) {
		t.Fatalf("expected echoed payload %q, got %q", payload, reply)
	}
	_ = conn.Close()

	// 5. Policy Rejection: Valid cert with unauthorized role is rejected at handshake
	unauthCert, unauthKey, err := ca.MintClientCert(
		"intern@company.com",
		backendAddr,
		"guest-viewer",
		"sess-002",
		5*time.Minute,
	)
	if err != nil {
		t.Fatalf("failed to mint unauth client cert: %v", err)
	}
	unauthClientTLS := &tls.Config{
		RootCAs:    rootPool,
		ServerName: "localhost",
		Time:       clock.Now,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{unauthCert.Raw, ca.IntermediateCert.Raw},
			PrivateKey:  unauthKey,
		}},
	}
	if polConn, err := tls.Dial("tcp", proxyAddr, unauthClientTLS); err == nil {
		buf := make([]byte, 1)
		if _, readErr := polConn.Read(buf); readErr == nil {
			polConn.Close()
			t.Fatal("SECURITY FAILURE: connection violating ABAC policy succeeded")
		}
		polConn.Close()
	}

	// 6. Security Rejection: Connection with NO client certificate fails
	noCertTLS := &tls.Config{
		RootCAs:    rootPool,
		ServerName: "localhost",
		Time:       clock.Now,
	}
	if badConn, err := tls.Dial("tcp", proxyAddr, noCertTLS); err == nil {
		buf := make([]byte, 1)
		if _, readErr := badConn.Read(buf); readErr == nil {
			badConn.Close()
			t.Fatal("SECURITY FAILURE: connection without client certificate succeeded")
		}
		badConn.Close()
	}

	// 7. Security Rejection: Expired certificate (advance clock 6 minutes) fails
	clock.Advance(6 * time.Minute)
	if expConn, err := tls.Dial("tcp", proxyAddr, validClientTLS); err == nil {
		buf := make([]byte, 1)
		if _, readErr := expConn.Read(buf); readErr == nil {
			expConn.Close()
			t.Fatal("SECURITY FAILURE: expired client certificate succeeded")
		}
		expConn.Close()
	}
}