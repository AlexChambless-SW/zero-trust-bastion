package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
)

	// Defines the request structure with three fields
type IssueRequest struct {
	UserEmail  string `json:"user_email"`
	TargetHost string `json:"target_host"`
	Role       string `json:"role"`
}

	//Defines the expected JSON response from the control plane
type IssueResponse struct {
	ClientCertPEM string `json:"client_cert_pem"`
	ClientKeyPEM  string `json:"client_key_pem"`
	ExpiresAt     string `json:"expires_at"`
}

	
func main() {

	// CLI options
	user := flag.String("user", "alex@company.com", "Corporate user email")
	role := flag.String("role", "db-admin", "Requested RBAC/ABAC role")
	target := flag.String("target", "127.0.0.1:9000", "Internal target host:port")
	msg := flag.String("msg", "PING_ZERO_TRUST_BASTION", "Payload to send over mTLS tunnel")
	flag.Parse()

	// Request short-lived certificate from Control Plane
	reqBody, _ := json.Marshal(IssueRequest{
		UserEmail:  *user,
		TargetHost: *target,
		Role:       *role,
	})

	// Ask the control plane for a short lived cert
	resp, err := http.Post("http://127.0.0.1:8080/issue-cert", "application/json", bytes.NewReader(reqBody))
	if err != nil {
		fmt.Fprintf(os.Stderr, "Control Plane unreachable: %v\n", err)
		os.Exit(1)
	}
	defer resp.Body.Close()

	// This rejects non ok responses
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		fmt.Fprintf(os.Stderr, "Access Denied by Control Plane (%d): %s\n", resp.StatusCode, string(body))
		os.Exit(1)
	}

	// Decode the issued cert payload
	var issued IssueResponse
	if err := json.NewDecoder(resp.Body).Decode(&issued); err != nil {
		fmt.Fprintf(os.Stderr, "Invalid Control Plane response: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("[+] Minted ephemeral certificate for %s (role=%s, target=%s, expires=%s)\n",
		*user, *role, *target, issued.ExpiresAt)

	// Load Root CA and Intermediate CA to verify the Data Plane proxy
	rootPEM, err := os.ReadFile("certs/root.crt")
	if err != nil {
		fmt.Fprintf(os.Stderr, "Missing certs/root.crt: %v\n", err)
		os.Exit(1)
	}
	//Reads the intermediate CA file from disk.
	intPEM, err := os.ReadFile("certs/intermediate.crt")
	if err != nil {
		fmt.Fprintf(os.Stderr, "Missing certs/intermediate.crt: %v\n", err)
		os.Exit(1)
	}
	//Creates a CertPool and adds the root CA into it
	rootPool := x509.NewCertPool()
	rootPool.AppendCertsFromPEM(rootPEM)


	// Turns the certificate into a tls certificate that will prove identity
	clientCert, err := tls.X509KeyPair([]byte(issued.ClientCertPEM), []byte(issued.ClientKeyPEM))
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to parse minted keypair: %v\n", err)
		os.Exit(1)
	}
	if intBlock, _ := pem.Decode(intPEM); intBlock != nil {
		clientCert.Certificate = append(clientCert.Certificate, intBlock.Bytes)
	}

	tlsCfg := &tls.Config{
		RootCAs:      rootPool,
		ServerName:   "localhost",
		Certificates: []tls.Certificate{clientCert},
	}

	// Dial the Data Plane mTLS Proxy
	conn, err := tls.Dial("tcp", "127.0.0.1:8443", tlsCfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "mTLS handshake failed: %v\n", err)
		os.Exit(1)
	}
	defer conn.Close()

	fmt.Printf("[+] mTLS tunnel established to Data Plane -> %s\n", *target)
	if _, err := conn.Write([]byte(*msg + "\n")); err != nil {
		fmt.Fprintf(os.Stderr, "Write failed: %v\n", err)
		os.Exit(1)
	}

	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if err != nil && err != io.EOF {
		fmt.Fprintf(os.Stderr, "Read failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("[+] Response from target: %s", string(buf[:n]))
}
