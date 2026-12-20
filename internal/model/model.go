// Package model defines the on-disk ownership contract for managed resources.
package model

import "time"

// Resource links one disposable object to the session that created it.
// Empty timestamps mean the corresponding event has not occurred.
type Resource struct {
	ID, Task, Agent, Session, Kind, Path, Purpose      string
	MergeURL, SHA, Branch, Target, Origin, Identity    string
	Created, LastUsed, LeaseUntil, Finished, Completed time.Time
	Failed, Shared                                     bool
}
