package model

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"
)

// ErrUnconfirmed marks a failure after mutation may have started. The
// collector must leave the pending record intact until manual inspection.
var ErrUnconfirmed = errors.New("removal outcome unconfirmed")

// Observation is read-only inventory. Its presence never authorizes cleanup.
// A negative Allocated value means the measurement was unavailable.
type Observation struct {
	Root, Kind, Path, Identity, Task             string
	Branch, Origin, SHA, MergeURL, Target, State string
	Issue, Agent, Evidence                       string
	TaskOverride, ExpectedTarget                 string
	Allocated                                    int64
	Seen, Checked, QueuedAt                      time.Time
	Stale                                        bool
}

// Key identifies a specific object at a path, independently of its current revision.
func (o Observation) Key() string {
	h := sha256.Sum256([]byte(o.Kind + "\x00" + o.Path + "\x00" + o.Identity))
	return hex.EncodeToString(h[:16])
}

// Outcome is one collection decision. A negative byte count means unknown.
type Outcome struct {
	Resource, Kind, Agent, Action, Reason string
	Recorded                              time.Time
	Allocated, Recovered                  int64
}

// Totals aggregates only successful, durably recorded removals.
type Totals struct {
	Removed, Allocated, Recovered, UnknownAllocated, UnknownRecovered int64
}

// Summary separates the latest decisions from interrupted operations.
type Summary struct {
	Totals  Totals
	Latest  []Outcome
	Pending []Outcome
}

// Activity combines a registry snapshot with local, report-only evidence.
type Activity struct {
	Observations []Observation
	Resources    []Resource
	Summary      Summary
	Warnings     []string
}
