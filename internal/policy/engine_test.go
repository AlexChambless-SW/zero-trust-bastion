package policy

import (
	"testing"
	"time"

	"github.com/AlexChambless-SW/Project/internal/pki"
)

type staticClock struct {
	t time.Time
}

func (s staticClock) Now() time.Time { return s.t }

func TestPolicyEngineEvaluation(t *testing.T) {
	// Tuesday, Dec 1, 2026 at 10:00 AM UTC (inside business hours)
	businessTime := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	// Tuesday, Dec 1, 2026 at 11:00 PM UTC (outside business hours)
	afterHoursTime := time.Date(2026, 12, 1, 23, 0, 0, 0, time.UTC)

	rules := []Rule{
		{
			Name:            "prod-db-access",
			AllowedRoles:    []string{"db-admin", "sre"},
			TargetPrefix:    "prod-db-",
			BusinessHours:   true,
			RequireCorpMail: true,
		},
		{
			Name:            "staging-open-access",
			AllowedRoles:    []string{"developer", "db-admin"},
			TargetPrefix:    "staging-",
			BusinessHours:   false,
			RequireCorpMail: true,
		},
	}

	t.Run("allows valid prod admin during business hours", func(t *testing.T) {
		eng := NewEngine(rules, staticClock{businessTime})
		claims := &pki.VerifiedClaims{
			UserEmail:  "alex@company.com",
			TargetHost: "prod-db-01.internal",
			Role:       "db-admin",
			SessionID:  "sess-1",
		}
		if err := eng.Evaluate(claims); err != nil {
			t.Fatalf("expected allow, got deny: %v", err)
		}
	})

	t.Run("denies prod admin outside business hours", func(t *testing.T) {
		eng := NewEngine(rules, staticClock{afterHoursTime})
		claims := &pki.VerifiedClaims{
			UserEmail:  "alex@company.com",
			TargetHost: "prod-db-01.internal",
			Role:       "db-admin",
			SessionID:  "sess-2",
		}
		if err := eng.Evaluate(claims); err == nil {
			t.Fatal("expected policy denial outside business hours, but got allow")
		}
	})

	t.Run("denies developer role on production host (default-deny)", func(t *testing.T) {
		eng := NewEngine(rules, staticClock{businessTime})
		claims := &pki.VerifiedClaims{
			UserEmail:  "dev@company.com",
			TargetHost: "prod-db-01.internal",
			Role:       "developer",
			SessionID:  "sess-3",
		}
		if err := eng.Evaluate(claims); err == nil {
			t.Fatal("expected policy denial for unauthorized role on prod, but got allow")
		}
	})

	t.Run("denies external email domain even with valid role", func(t *testing.T) {
		eng := NewEngine(rules, staticClock{businessTime})
		claims := &pki.VerifiedClaims{
			UserEmail:  "contractor@gmail.com",
			TargetHost: "staging-api-01.internal",
			Role:       "developer",
			SessionID:  "sess-4",
		}
		if err := eng.Evaluate(claims); err == nil {
			t.Fatal("expected policy denial for non-corporate email, but got allow")
		}
	})
}