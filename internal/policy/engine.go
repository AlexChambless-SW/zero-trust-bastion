package policy

import (
	"fmt"
	"strings"
	"time"

	"github.com/AlexChambless-SW/Project/internal/pki"
)

// Rule defines a declarative ABAC policy.
type Rule struct {
	Name            string
	AllowedRoles    []string
	TargetPrefix    string
	BusinessHours   bool
	RequireCorpMail bool
}

// Engine evaluates verified claims against security rules.
type Engine struct {
	Rules []Rule
	Clock pki.Clock
}

// NewEngine creates a default-deny policy engine.
func NewEngine(rules []Rule, clock pki.Clock) *Engine {
	if clock == nil {
		clock = pki.RealClock{}
	}
	return &Engine{
		Rules: rules,
		Clock: clock,
	}
}

// Evaluate allows a session only when at least one rule matches.
func (e *Engine) Evaluate(claims *pki.VerifiedClaims) error {
	if claims == nil {
		return fmt.Errorf("policy denied: missing claims")
	}

	now := e.Clock.Now().UTC()

	for _, rule := range e.Rules {
		if !e.matchesRule(rule, claims, now) {
			continue
		}
		return nil
	}

	return fmt.Errorf("policy denied: user=%s role=%s target=%s did not satisfy any active policy",
		claims.UserEmail, claims.Role, claims.TargetHost)
}

func (e *Engine) matchesRule(rule Rule, claims *pki.VerifiedClaims, now time.Time) bool {
	if rule.TargetPrefix != "" && !strings.HasPrefix(claims.TargetHost, rule.TargetPrefix) {
		return false
	}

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

	if rule.RequireCorpMail && !strings.HasSuffix(claims.UserEmail, "@company.com") {
		return false
	}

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
