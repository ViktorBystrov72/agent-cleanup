// Package policy classifies disk pressure and checks cleanup prerequisites.
package policy

// Decide reports disk pressure and whether a resource passes the safety gate.
// verified requires positive evidence of ownership and identity. No pressure
// tier overrides a veto. Callers still enforce resource-specific requirements.
func Decide(freeGiB uint64, verified, finished, active, shared, protected bool) (tier string, eligible bool) {
	switch {
	case freeGiB < 40:
		tier = "emergency"
	case freeGiB < 70:
		tier = "low"
	case freeGiB < 100:
		tier = "watch"
	default:
		tier = "normal"
	}
	return tier, verified && finished && !active && !shared && !protected
}
