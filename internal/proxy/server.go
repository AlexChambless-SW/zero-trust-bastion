package proxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/AlexChambless-SW/Project/internal/pki"
	"github.com/AlexChambless-SW/Project/internal/policy"
)

// Server is the Zero-Trust Data Plane proxy that terminates mTLS connections,
// verifies ephemeral client certificates, enforces ABAC policies, and relays authorized TCP streams.
type Server struct {
	ListenAddr string
	ServerCert tls.Certificate
	Verifier   *pki.Verifier
	Policy     *policy.Engine
	Logger     *slog.Logger

	// DialBackend allows tests to inject mock targets or custom dialers.
	DialBackend func(ctx context.Context, network, addr string) (net.Conn, error)

	listener net.Listener
	mu       sync.Mutex
}

// NewServer configures a hardened mTLS Data Plane proxy.
func NewServer(listenAddr string, serverCert tls.Certificate, verifier *pki.Verifier, pol *policy.Engine, logger *slog.Logger) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	return &Server{
		ListenAddr: listenAddr,
		ServerCert: serverCert,
		Verifier:   verifier,
		Policy:     pol,
		Logger:     logger,
		DialBackend: func(ctx context.Context, network, addr string) (net.Conn, error) {
			d := net.Dialer{Timeout: 5 * time.Second}
			return d.DialContext(ctx, network, addr)
		},
	}
}

// Start binds the TLS listener and begins accepting mTLS connections.
func (s *Server) Start(ctx context.Context) error {
	tlsConfig := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{s.ServerCert},
		ClientAuth:   tls.RequireAnyClientCert,
		// VerifyPeerCertificate executes during the TLS 1.3 handshake.
		// If this returns an error, the TLS handshake aborts immediately.
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("no client certificate provided")
			}
			cert, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return fmt.Errorf("parse client cert: %w", err)
			}
			claims, err := s.Verifier.VerifyClientCert(cert)
			if err != nil {
				return err
			}
			if s.Policy != nil {
				if err := s.Policy.Evaluate(claims); err != nil {
					return err
				}
			}
			return nil
		},
	}

	ln, err := tls.Listen("tcp", s.ListenAddr, tlsConfig)
	if err != nil {
		return fmt.Errorf("listen mTLS on %s: %w", s.ListenAddr, err)
	}

	s.mu.Lock()
	s.listener = ln
	s.mu.Unlock()

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil // Graceful shutdown
			}
			s.Logger.Warn("failed to accept connection", "error", err)
			continue
		}
		go s.handleConn(ctx, conn)
	}
}

// Addr returns the bound network address (useful when binding to port :0 in tests).
func (s *Server) Addr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listener == nil {
		return ""
	}
	return s.listener.Addr().String()
}

func (s *Server) handleConn(ctx context.Context, rawConn net.Conn) {
	defer rawConn.Close()

	tlsConn, ok := rawConn.(*tls.Conn)
	if !ok {
		return
	}

	// Explicitly drive the handshake with a deadline to prevent slowloris attacks.
	_ = tlsConn.SetDeadline(time.Now().Add(10 * time.Second))
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		s.Logger.Warn("mTLS handshake rejected", "remote_addr", rawConn.RemoteAddr().String(), "error", err)
		return
	}
	_ = tlsConn.SetDeadline(time.Time{}) // Clear deadline once authenticated

	state := tlsConn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return
	}

	claims, err := s.Verifier.VerifyClientCert(state.PeerCertificates[0])
	if err != nil {
		s.Logger.Warn("post-handshake claim extraction failed", "error", err)
		return
	}

	if s.Policy != nil {
		if err := s.Policy.Evaluate(claims); err != nil {
			s.Logger.Warn("session blocked by policy", "session_id", claims.SessionID, "user", claims.UserEmail, "error", err)
			return
		}
	}

	s.Logger.Info("session started",
		"session_id", claims.SessionID,
		"user", claims.UserEmail,
		"role", claims.Role,
		"target_host", claims.TargetHost,
		"remote_addr", rawConn.RemoteAddr().String(),
	)

	backendConn, err := s.DialBackend(ctx, "tcp", claims.TargetHost)
	if err != nil {
		s.Logger.Error("backend dial failed", "session_id", claims.SessionID, "target_host", claims.TargetHost, "error", err)
		return
	}
	defer backendConn.Close()

	// Bidirectional TCP stream relay
	errCh := make(chan error, 2)
	go func() {
		_, err := io.Copy(backendConn, tlsConn)
		errCh <- err
	}()
	go func() {
		_, err := io.Copy(tlsConn, backendConn)
		errCh <- err
	}()

	<-errCh
	s.Logger.Info("session ended", "session_id", claims.SessionID, "user", claims.UserEmail)
}