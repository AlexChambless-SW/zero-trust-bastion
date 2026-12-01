# Zero-Trust Bastion & Ephemeral mTLS Proxy

A cloud-native Zero-Trust access proxy written in Go. Eliminates static SSH keys and long-lived credentials by issuing short-lived (5-minute) X.509/Ed25519 client certificates embedded with custom Attribute-Based Access Control (ABAC) OIDs, enforced at the TLS 1.3 handshake layer.

## Architecture

* **Control Plane (`cmd/controlplane`, `internal/pki`, `internal/policy`):**
  * Generates an isolated offline Root CA and Intermediate CA using Ed25519 cryptography.
  * Evaluates access requests against a default-deny ABAC policy engine (validating role, target host prefix, corporate email domain, and business-hours windows).
  * Mints 5-minute ephemeral client certificates embedding `TargetHost`, `Role`, and `SessionID` as custom X.509 ASN.1 OID extensions.
* **Data Plane (`cmd/dataplane`, `internal/proxy`):**
  * Terminates mutual TLS (TLS 1.3 `RequireAnyClientCert`) and validates certificate chains and custom OID claims inside `VerifyPeerCertificate` before accepting application bytes.
  * Enforces ABAC policies and strict target-host binding to prevent lateral movement.
  * Relays authorized bidirectional TCP streams with structured JSON session audit logging.
* **Client CLI (`cmd/cli`):**
  * Authenticates to the Control Plane, retrieves an ephemeral certificate/keypair in memory, and establishes an mTLS tunnel through the Data Plane to internal targets.

## Security Guarantees & Threat Model

1. **Zero Static Secrets:** Client certificates expire after 5 minutes (`TTL = 5m`), eliminating credential theft persistence.
2. **Fail-Closed Handshake Enforcement:** Unauthenticated, expired, forged (rogue CA), or policy-violating connections are terminated during the TLS 1.3 handshake before reaching backend infrastructure.
3. **Deterministic Clock-Skew Testing:** Time-dependent cryptographic verification and policy windows are abstracted behind an injectable `pki.Clock` interface, enabling deterministic race-tested verification of expiration boundaries.

## Verification & Testing

Run the full unit and end-to-end integration test suite with Go's race detector:

```bash
go test -v -race ./...