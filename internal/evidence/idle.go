package evidence

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// IdleThread retains both original Unix millisecond timestamps for revalidation.
type IdleThread struct {
	ID              string
	StatusChangedAt int64
	UpdatedAt       int64
}

var (
	idleID      = regexp.MustCompile(`^thr_[a-z0-9]+$`)
	idleIDAlias = regexp.MustCompile(`(?i)^thr_[a-z0-9]+$`)
)

// idleKeys maps the case-folded spelling of every field read here to its exact
// name in the BB listing.
var idleKeys = map[string]string{
	"id":                    "id",
	"deletedat":             "deletedAt",
	"status":                "status",
	"environmenthostid":     "environmentHostId",
	"queuedwork":            "queuedWork",
	"haspendinginteraction": "hasPendingInteraction",
	"statuschangedat":       "statusChangedAt",
	"updatedat":             "updatedAt",
}

// rowKind classifies a listing row before any field is trusted.
type rowKind int

const (
	// rowUnknown is not a JSON object and cannot name a thread.
	rowUnknown rowKind = iota
	// rowAmbiguous carries duplicate or differently cased keys, so it may
	// describe any thread in the listing.
	rowAmbiguous
	rowOK
)

// IdleThreads returns only confirmed idle threads from a complete BB listing.
func IdleThreads(ctx context.Context, hostID, nodeDir string, now time.Time) (map[string]IdleThread, error) {
	if !identifier.MatchString(hostID) || (nodeDir != "" && (!filepath.IsAbs(nodeDir) || filepath.Clean(nodeDir) != nodeDir || strings.ContainsAny(nodeDir, ":\x00"))) {
		return nil, unavailable
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	cutoff := now.Add(-24 * time.Hour).UnixMilli()
	result := make(map[string]IdleThread)
	skipped := 0
	args := []string{"thread", "list", "--include-hidden", "--include-archived", "--json"}
	err := list(ctx, nodeDir, args, func(raw json.RawMessage) (string, error) {
		fields, kind := idleFields(raw)
		if kind == rowAmbiguous {
			// An unreadable row cannot be attributed to one thread, and it may
			// be the active half of a pair; refuse instead of guessing.
			return "", unavailable
		}
		var t IdleThread
		if kind == rowUnknown || json.Unmarshal(fields["id"], &t.ID) != nil || !identifier.MatchString(t.ID) {
			// list requires unique keys even for rows without a usable ID.
			skipped++
			return "skip-" + strconv.Itoa(skipped), nil
		}
		if !idleID.MatchString(t.ID) {
			if idleIDAlias.MatchString(t.ID) {
				// A differently cased thread ID resolves to the same storage
				// path on a case-insensitive volume.
				return "", unavailable
			}
			skipped++
			return "skip-" + strconv.Itoa(skipped), nil
		}
		var status, host, queued string
		if string(fields["deletedAt"]) == "null" && string(fields["hasPendingInteraction"]) == "false" &&
			json.Unmarshal(fields["status"], &status) == nil && status == "idle" &&
			json.Unmarshal(fields["environmentHostId"], &host) == nil && host == hostID &&
			json.Unmarshal(fields["queuedWork"], &queued) == nil && queued == "none" &&
			oldMillis(fields["statusChangedAt"], cutoff, &t.StatusChangedAt) &&
			oldMillis(fields["updatedAt"], cutoff, &t.UpdatedAt) {
			result[t.ID] = t
		}
		// Returning the ID lets list refuse a thread seen twice in any state.
		return t.ID, nil
	})
	if err != nil || ctx.Err() != nil {
		return nil, unavailable
	}
	return result, nil
}

func oldMillis(raw json.RawMessage, cutoff int64, dst *int64) bool {
	// Require 13-digit milliseconds; Unix seconds would look falsely old.
	return json.Unmarshal(raw, dst) == nil && *dst >= 1_000_000_000_000 && *dst <= cutoff && *dst < 10_000_000_000_000
}

// idleFields decodes exact key names from a row that list already validated.
// Duplicate keys and keys that differ from a known field only by case make the
// row ambiguous rather than silently dropping it.
func idleFields(raw json.RawMessage) (map[string]json.RawMessage, rowKind) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, rowUnknown
	}
	fields := make(map[string]json.RawMessage)
	seen := make(map[string]bool)
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return nil, rowAmbiguous
		}
		name, ok := key.(string)
		if !ok {
			return nil, rowAmbiguous
		}
		var value json.RawMessage
		if dec.Decode(&value) != nil {
			return nil, rowAmbiguous
		}
		folded := strings.ToLower(name)
		if seen[folded] || (idleKeys[folded] != "" && idleKeys[folded] != name) {
			return nil, rowAmbiguous
		}
		seen[folded] = true
		fields[name] = value
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return nil, rowAmbiguous
	}
	return fields, rowOK
}
