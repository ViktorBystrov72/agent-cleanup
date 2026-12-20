// Package rattle embeds the reference cleanup policy.
package rattle

import _ "embed"

//go:embed policy.rt
var policy string

// Policy returns the unmodified Rattle decision function.
func Policy() string { return policy }
