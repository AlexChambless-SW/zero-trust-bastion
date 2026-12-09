// Package main implements the local control plane for PKI and certificate issuance.
package main

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/AlexChambless-SW/Project/internal/pki"
	"github.com/AlexChambless-SW/Project/internal/policy"
)

// IssueRequest is the certificate issuance request contract.
type IssueRequest struct {
	UserEmail  string `json:"user_email"`
	TargetHost string `json:"target_host"`
	Role       string `json:"role"`
}

// IssueResponse contains an ephemeral client identity and its expiration.
type IssueResponse struct {
	ClientCertPEM string `json:"client_cert_pem"`
	ClientKeyPEM  string `json:"client_key_pem"`
	ExpiresAt     string `json:"expires_at"`
}

// main bootstraps the PKI, policy engine, and loopback control-plane server.
func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	ca, err := pki.NewAuthority(pki.RealClock{})
	if err != nil {
		logger.Error("failed to initialize PKI authority", "error", err)
		os.Exit(1)
	}

	// Publish trust anchors for the data plane and CLI.
	_ = os.MkdirAll("certs", 0755)
	writeCertPEM("certs/root.crt", ca.RootCert.Raw)
	writeCertPEM("certs/intermediate.crt", ca.IntermediateCert.Raw)

	srvCert, srvKey, err := ca.MintServerCert(
		[]string{"localhost"},
		[]net.IP{net.ParseIP("127.0.0.1")},
		24*time.Hour,
	)
	if err != nil {
		logger.Error("failed to mint data plane cert", "error", err)
		os.Exit(1)
	}
	writeCertPEM("certs/dataplane.crt", srvCert.Raw)
	srvKeyBytes, _ := x509.MarshalPKCS8PrivateKey(srvKey)
	// Restrict the data-plane private key to the owner.
	writeKeyPEM("certs/dataplane.key", srvKeyBytes)

	pol := policy.NewEngine([]policy.Rule{
		{
			Name:            "prod-and-local-access",
			AllowedRoles:    []string{"db-admin", "sre"},
			TargetPrefix:    "127.0.0.1:",
			BusinessHours:   false,
			RequireCorpMail: true,
		},
	}, pki.RealClock{})

	mux := http.NewServeMux()

	mux.HandleFunc("POST /issue-cert", func(w http.ResponseWriter, r *http.Request) {
		var req IssueRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid JSON payload", http.StatusBadRequest)
			return
		}

		sessionID := fmt.Sprintf("sess-%d", time.Now().UnixNano())
		claims := &pki.VerifiedClaims{
			UserEmail:  req.UserEmail,
			TargetHost: req.TargetHost,
			Role:       req.Role,
			SessionID:  sessionID,
		}

		if err := pol.Evaluate(claims); err != nil {
			logger.Warn("certificate issuance denied by policy", "user", req.UserEmail, "role", req.Role, "target", req.TargetHost)
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		// Keep issued identities short-lived to limit replay exposure.
		ttl := 5 * time.Minute
		cert, privKey, err := ca.MintClientCert(req.UserEmail, req.TargetHost, req.Role, sessionID, ttl)
		if err != nil {
			http.Error(w, "failed to mint certificate", http.StatusInternalServerError)
			return
		}
		privBytes, err := x509.MarshalPKCS8PrivateKey(privKey)
		if err != nil {
			http.Error(w, "failed to encode private key", http.StatusInternalServerError)
			return
		}

		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privBytes})
		logger.Info("ephemeral certificate issued",
			"session_id", sessionID,
			"user", req.UserEmail,
			"role", req.Role,
			"target_host", req.TargetHost,
			"ttl", ttl.String(),
		)

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(IssueResponse{
			ClientCertPEM: string(certPEM),
			ClientKeyPEM:  string(keyPEM),
			ExpiresAt:     cert.NotAfter.Format(time.RFC3339),
		})
	})
	// Restrict certificate issuance to loopback so remote hosts cannot call it directly.
	logger.Info("Control Plane listening", "addr", "127.0.0.1:8080")
	if err := http.ListenAndServe("127.0.0.1:8080", mux); err != nil {
		logger.Error("control plane stopped", "error", err)
		os.Exit(1)
	}
}

func writeCertPEM(path string, der []byte) {
	f, _ := os.Create(path)
	defer f.Close()
	_ = pem.Encode(f, &pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func writeKeyPEM(path string, der []byte) {
	f, _ := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	defer f.Close()
	_ = pem.Encode(f, &pem.Block{Type: "PRIVATE KEY", Bytes: der})
}
