package pki

import "time"

// Clock provides the current time for certificate and policy checks.
type Clock interface {
	Now() time.Time
}

// RealClock uses the system UTC clock.
type RealClock struct{}

func (RealClock) Now() time.Time {
	return time.Now().UTC()
}
