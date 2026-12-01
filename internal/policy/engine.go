package policy

import (
	"fmt"
	"strings"
	"time"

	"github.com/AlexChambless-SW/Project/internal/pki"
)

// Rule defines a declarative Attribute-Based Access Control (ABAC) policy.
type Rule struct {
	Name            string
	AllowedRoles    []string
	TargetPrefix    string
	BusinessHours   bool // If true, restricts access to 08:00–18:00 UTC Mon–Fri
	RequireCorpMail bool // If true, requires @company.com email domain
}

// Engine evaluates verified certificate claims against a set of security policies.
type Engine struct {
	Rules []Rule
	Clock pki.Clock
}

// NewEngine initializes a policy engine with default-deny semantics.
func NewEngine(rules []Rule, clock pki.Clock) *Engine {
	if clock == nil {
		clock = pki.RealClock{}
	}
	return &Engine{
		Rules: rules,
		Clock: clock,
	}
}

// Evaluate checks if the incoming session claims satisfy at least one policy rule.
// Default-deny: if no rule matches, access is rejected.
func (e *Engine) Evaluate(claims *pki.VerifiedClaims) error {
	if claims == nil {
		return fmt.Errorf("policy denied: missing claims")
	}

	now := e.Clock.Now().UTC()

	for _, rule := range e.Rules {
		if !e.matchesRule(rule, claims, now) {
			continue
		}
		return nil // Allowed by matching rule
	}

	return fmt.Errorf("policy denied: user=%s role=%s target=%s did not satisfy any active policy",
		claims.UserEmail, claims.Role, claims.TargetHost)
}

func (e *Engine) matchesRule(rule Rule, claims *pki.VerifiedClaims, now time.Time) bool {
	// 1. Check TargetHost prefix match
	if rule.TargetPrefix != "" && !strings.HasPrefix(claims.TargetHost, rule.TargetPrefix) {
		return false
	}

	// 2. Check Role membership
	roleMatched := false
	for _, r := range rule.AllowedRoles {
		if r == claims.Role {
			roleMatched = true
			break
		}
	}
	if !roleMatched {
		return false
	}

	// 3. Check corporate email requirement
	if rule.RequireCorpMail && !strings.HasSuffix(claims.UserEmail, "@company.com") {
		return false
	}

	// 4. Check business hours window (Mon–Fri, 08:00–18:00 UTC)
	if rule.BusinessHours {
		weekday := now.Weekday()
		if weekday == time.Saturday || weekday == time.Sunday {
			return false
		}
		hour := now.Hour()
		if hour < 8 || hour >= 18 {
			return false
		}
	}

	return true
}