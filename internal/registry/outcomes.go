package registry

import (
	"database/sql"
	"encoding/json"
	"errors"
	"maps"
	"strings"
	"time"

	"github.com/ViktorBystrov72/agent-cleanup/internal/model"
)

const outcomeSchema = `
CREATE TABLE IF NOT EXISTS pending (
 resource TEXT PRIMARY KEY, registration BLOB NOT NULL, data BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS latest (
 seq INTEGER PRIMARY KEY, resource TEXT NOT NULL UNIQUE, data BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS totals (
 slot INTEGER PRIMARY KEY CHECK(slot=1),
 removed INTEGER NOT NULL, allocated INTEGER NOT NULL, recovered INTEGER NOT NULL,
 unknown_allocated INTEGER NOT NULL, unknown_recovered INTEGER NOT NULL,
 CHECK(typeof(allocated)='integer' AND typeof(recovered)='integer')
);
INSERT OR IGNORE INTO totals VALUES(1,0,0,0,0,0);
`

func checkPending(tx *sql.Tx, id string) error {
	var pending bool
	if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM pending WHERE resource=?)", id).Scan(&pending); err != nil {
		return err
	}
	if pending {
		return errors.New("resource has a pending removal")
	}
	return nil
}

// Scope is the set of protected paths and identities included in a local
// filesystem inspection. A concurrent registration can add another object
// that has since been moved inside the candidate.
type Scope map[string]string

func ProtectedScope(rows []model.Resource) Scope {
	result := make(Scope)
	for _, r := range rows {
		if !strings.HasPrefix(r.Kind, "docker-") {
			result[r.Path] = r.Identity
		}
	}
	return result
}

// ErrScopeChanged means the filesystem must be checked against a new snapshot.
var ErrScopeChanged = errors.New("new registered paths require another inspection")

func (scope Scope) Check(rows []model.Resource) error {
	for _, r := range rows {
		if !strings.HasPrefix(r.Kind, "docker-") && scope[r.Path] != r.Identity {
			return ErrScopeChanged
		}
	}
	return nil
}

// BeginRemoval durably records an attempt before the external operation.
// The original registration binds completion to this exact object.
func (s *Store) BeginRemoval(r model.Resource, now time.Time) error {
	return s.BeginCheckedRemoval(r, now, nil)
}

// BeginCheckedRemoval atomically compares the registration and the set of
// protected objects before recording the attempt.
func (s *Store) BeginCheckedRemoval(r model.Resource, now time.Time, scope Scope) error {
	r = normalize(r)
	return s.write(func(tx *sql.Tx) error {
		var raw []byte
		if err := tx.QueryRow("SELECT data FROM resources WHERE id=?", r.ID).Scan(&raw); err != nil {
			return err
		}
		var stored model.Resource
		if json.Unmarshal(raw, &stored) != nil || !valid(stored) || stored != r {
			return errors.New("registration changed before removal")
		}
		if r.Kind == "task-worktree" || scope != nil {
			others, err := list(tx)
			if err != nil {
				return err
			}
			if scope != nil {
				if err := scope.Check(others); err != nil {
					return err
				}
			}
			for _, other := range others {
				if r.Kind == "task-worktree" && other.Task == r.Task && other.Kind != "task-worktree" {
					return errors.New("new task resource prevents final cleanup")
				}
			}
		}
		return beginAttempt(tx, r, raw, now, false)
	})
}

func validBBTrim(r model.Resource) bool {
	return valid(r) && r.Kind == "cache" && r.Agent == "bb" && r.Purpose == "bb-go-trim" &&
		!r.Shared && !r.Created.IsZero() && !r.Finished.IsZero()
}

// BeginBBTrim reserves a temporary cache registration and records its attempt
// together. The caller supplies the inspected scope before adding r.
func (s *Store) BeginBBTrim(r model.Resource, now time.Time, scope Scope) error {
	if !validBBTrim(r) {
		return errors.New("invalid BB trim registration")
	}
	return s.write(func(tx *sql.Tx) error {
		all, err := list(tx)
		if err != nil {
			return err
		}
		if scope == nil || !maps.Equal(scope, ProtectedScope(all)) {
			return ErrScopeChanged
		}
		raw, err := insertResource(tx, all, r)
		if err != nil {
			return err
		}
		return beginAttempt(tx, r, raw, now, true)
	})
}

// Keep the marker private to pending. A normal registration may have the
// same purpose, and existing attempts have no marker.
type pendingAttempt struct {
	model.Outcome
	BBTrim bool `json:"bb_trim,omitempty"`
}

func beginAttempt(tx *sql.Tx, r model.Resource, raw []byte, now time.Time, trim bool) error {
	o := model.Outcome{Resource: r.ID, Kind: r.Kind, Agent: r.Agent, Action: "attempt", Reason: "no confirmed outcome after removal started", Recorded: now.UTC(), Allocated: -1, Recovered: -1}
	data, err := json.Marshal(pendingAttempt{Outcome: o, BBTrim: trim})
	if err != nil {
		return err
	}
	if _, err = tx.Exec("INSERT INTO pending(resource,registration,data) VALUES(?,?,?)", r.ID, raw, data); err != nil {
		return err
	}
	_, err = appendJournal(tx, r.ID, o.Action, o.Reason, now)
	return err
}

// FinishOutcome records a decision and resolves an attempt only on explicit
// refusal or confirmed success. A failed transaction leaves the attempt pending.
func (s *Store) FinishOutcome(o model.Outcome) error {
	if o.Resource == "" || o.Allocated < -1 || o.Recovered < -1 {
		return errors.New("invalid outcome")
	}
	o.Recorded = o.Recorded.UTC()
	return s.write(func(tx *sql.Tx) error {
		switch o.Action {
		case "plan":
		case "keep":
			if err := refuseAttempt(tx, o); err != nil {
				return err
			}
		case "removed":
			if err := confirmRemoval(tx, o); err != nil {
				return err
			}
			if _, err := tx.Exec("DELETE FROM pending WHERE resource=?", o.Resource); err != nil {
				return err
			}
		default:
			return errors.New("invalid outcome action")
		}
		data, err := json.Marshal(o)
		if err != nil {
			return err
		}
		seq, err := appendJournal(tx, o.Resource, o.Action, o.Reason, o.Recorded)
		if err != nil {
			return err
		}
		_, err = tx.Exec(`INSERT INTO latest(seq,resource,data) VALUES(?,?,?)
 ON CONFLICT(resource) DO UPDATE SET seq=excluded.seq,data=excluded.data`, seq, o.Resource, data)
		if err != nil {
			return err
		}
		_, err = tx.Exec("DELETE FROM latest WHERE seq=(SELECT min(seq) FROM latest) AND (SELECT count(*) FROM latest)>?", journalLimit)
		return err
	})
}

func refuseAttempt(tx *sql.Tx, o model.Outcome) error {
	var raw, data []byte
	err := tx.QueryRow("DELETE FROM pending WHERE resource=? RETURNING registration,data", o.Resource).Scan(&raw, &data)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	var attempt pendingAttempt
	if err := json.Unmarshal(data, &attempt); err != nil {
		return err
	}
	if !attempt.BBTrim {
		return nil
	}
	var r model.Resource
	if json.Unmarshal(raw, &r) != nil || !validBBTrim(r) || r.ID != o.Resource || r.Kind != o.Kind || r.Agent != o.Agent {
		return errors.New("refusal does not match BB trim registration")
	}
	return tx.QueryRow("DELETE FROM resources WHERE id=? AND data=? RETURNING id", r.ID, raw).Scan(new(string))
}

func confirmRemoval(tx *sql.Tx, o model.Outcome) error {
	var raw []byte
	err := tx.QueryRow(`DELETE FROM resources WHERE id=? AND data=(
 SELECT registration FROM pending WHERE resource=resources.id) RETURNING data`, o.Resource).Scan(&raw)
	if err != nil {
		return err
	}
	var r model.Resource
	if json.Unmarshal(raw, &r) != nil || !valid(r) || r.ID != o.Resource || r.Kind != o.Kind || r.Agent != o.Agent {
		return errors.New("removal does not match registration")
	}
	if _, err = tx.Exec("DELETE FROM observations WHERE path=? AND identity=?", r.Path, r.Identity); err != nil {
		return err
	}
	if _, err = tx.Exec("DELETE FROM hints WHERE path=? AND identity=?", r.Path, r.Identity); err != nil {
		return err
	}
	return tx.QueryRow(`UPDATE totals SET removed=removed+1, allocated=allocated+max(0,?),
 recovered=recovered+max(0,?),unknown_allocated=unknown_allocated+?,
 unknown_recovered=unknown_recovered+? WHERE slot=1 RETURNING removed`,
		o.Allocated, o.Recovered, o.Allocated < 0, o.Recovered < 0).Scan(new(int64))
}

// Summary reads a consistent snapshot. Latest decisions are newest first;
// unresolved attempts are listed separately in resource order.
func (s *Store) Summary() (model.Summary, error) {
	var out model.Summary
	err := s.write(func(tx *sql.Tx) error {
		t := &out.Totals
		err := tx.QueryRow("SELECT removed,allocated,recovered,unknown_allocated,unknown_recovered FROM totals WHERE slot=1").Scan(&t.Removed, &t.Allocated, &t.Recovered, &t.UnknownAllocated, &t.UnknownRecovered)
		if err != nil {
			return err
		}
		out.Latest, err = readOutcomes(tx, "SELECT data FROM latest ORDER BY seq DESC")
		if err != nil {
			return err
		}
		out.Pending, err = readOutcomes(tx, "SELECT data FROM pending ORDER BY resource")
		return err
	})
	if err != nil {
		return model.Summary{}, err
	}
	return out, nil
}

func readOutcomes(tx *sql.Tx, query string) ([]model.Outcome, error) {
	rows, err := tx.Query(query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Outcome
	for rows.Next() {
		var data []byte
		if err := rows.Scan(&data); err != nil {
			return nil, err
		}
		var o model.Outcome
		if err := json.Unmarshal(data, &o); err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}
