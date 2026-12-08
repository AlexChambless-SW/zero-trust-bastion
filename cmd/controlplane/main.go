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

// Define the JSON wire contract between the CLI client and the control plane
type IssueRequest struct {
	UserEmail  string `json:"user_email"`
	TargetHost string `json:"target_host"`
	Role       string `json:"role"`
}

type IssueResponse struct {
	ClientCertPEM string `json:"client_cert_pem"`
	ClientKeyPEM  string `json:"client_key_pem"`
	ExpiresAt     string `json:"expires_at"`
}

// Bootstrap the PKI authority at startup and write the CA trust bundle and data plane server cert
func main() {
	
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	
	ca, err := pki.NewAuthority(pki.RealClock{})
	if err != nil {
		logger.Error("failed to initialize PKI authority", "error", err)
		os.Exit(1)
	}

	// Write public CA bundle so the Data Plane and CLI can verify trust
	_ = os.MkdirAll("certs", 0755)
	writeCertPEM("certs/root.crt", ca.RootCert.Raw)
	writeCertPEM("certs/intermediate.crt", ca.IntermediateCert.Raw)

	// Mint Data Plane server certificate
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
	writeKeyPEM("certs/dataplane.key", srvKeyBytes)

	// Configure ABAC Policy Engine
	pol := policy.NewEngine([]policy.Rule{
		{
			Name:            "prod-and-local-access",
			AllowedRoles:    []string{"db-admin", "sre"},
			TargetPrefix:    "127.0.0.1:",
			BusinessHours:   false, // Set to true in production to enforce 08:00-18:00 UTC
			RequireCorpMail: true,
		},
	}, pki.RealClock{})

	// Creates an HTTP router to handle incoming request to the control plane
	mux := http.NewServeMux()

	// Registers the HTTP handler for minting short lived client certificates
	mux.HandleFunc("POST /issue-cert", func(w http.ResponseWriter, r *http.Request) {
		var req IssueRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid JSON payload", http.StatusBadRequest)
			return
		}

		// Generates a unique session ID and bundles the user's email, target, role, and session ID into claims for policy evaluation
		sessionID := fmt.Sprintf("sess-%d", time.Now().UnixNano())
		claims := &pki.VerifiedClaims{
			UserEmail:  req.UserEmail,
			TargetHost: req.TargetHost,
			Role:       req.Role,
			SessionID:  sessionID,
		}

		// Pre-screen request against ABAC policy before issuing credentials
		if err := pol.Evaluate(claims); err != nil {
			logger.Warn("certificate issuance denied by policy", "user", req.UserEmail, "role", req.Role, "target", req.TargetHost)
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		// Sets a short 5 minute liftime on the isssued client certificate
		ttl := 5 * time.Minute
		cert, privKey, err := ca.MintClientCert(req.UserEmail, req.TargetHost, req.Role, sessionID, ttl)
		if err != nil {
			http.Error(w, "failed to mint certificate", http.StatusInternalServerError)
			return
		}


		// Encodes the private key into PKCS#8 
		
		privBytes, err := x509.MarshalPKCS8PrivateKey(privKey)
		if err != nil {
			http.Error(w, "failed to encode private key", http.StatusInternalServerError)
			return
		}

		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privBytes})


		// Records log entry
		logger.Info("ephemeral certificate issued",
			"session_id", sessionID,
			"user", req.UserEmail,
			"role", req.Role,
			"target_host", req.TargetHost,
			"ttl", ttl.String(),
		)

		// Sends back the temporary cert
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(IssueResponse{
			ClientCertPEM: string(certPEM),
			ClientKeyPEM:  string(keyPEM),
			ExpiresAt:     cert.NotAfter.Format(time.RFC3339),
		})
	})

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
