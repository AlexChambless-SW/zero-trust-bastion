package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/AlexChambless-SW/Project/internal/pki"
	"github.com/AlexChambless-SW/Project/internal/policy"
	"github.com/AlexChambless-SW/Project/internal/proxy"
)

	
func main() {
	
	// Initialize logging and load the root and intermediate CA cerificates needed to verify clients and build chains
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	rootCert := loadCert("certs/root.crt", logger)
	intCert := loadCert("certs/intermediate.crt", logger)

	serverTLSCert, err := tls.LoadX509KeyPair("certs/dataplane.crt", "certs/dataplane.key")
	if err != nil {
		logger.Error("failed to load data plane server cert/key", "error", err)
		os.Exit(1)
	}
	serverTLSCert.Certificate = append(serverTLSCert.Certificate, intCert.Raw)

	verifier := pki.NewVerifier(rootCert, intCert, pki.RealClock{})
	pol := policy.NewEngine([]policy.Rule{
		{
			Name:            "prod-and-local-access",
			AllowedRoles:    []string{"db-admin", "sre"},
			TargetPrefix:    "127.0.0.1:",
			BusinessHours:   false,
			RequireCorpMail: true,
		},
	}, pki.RealClock{})

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	srv := proxy.NewServer("127.0.0.1:8443", serverTLSCert, verifier, pol, logger)
	logger.Info("Zero-Trust Data Plane Proxy listening", "addr", "127.0.0.1:8443")

	if err := srv.Start(ctx); err != nil {
		logger.Error("data plane proxy error", "error", err)
		os.Exit(1)
	}
}

func loadCert(path string, logger *slog.Logger) *x509.Certificate {
	raw, err := os.ReadFile(path)
	if err != nil {
		logger.Error("failed to read cert file", "path", path, "error", err)
		os.Exit(1)
	}
	block, _ := pem.Decode(raw)
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		logger.Error("failed to parse cert", "path", path, "error", err)
		os.Exit(1)
	}
	return cert
}
