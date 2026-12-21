package registry

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/ViktorBystrov72/agent-cleanup/internal/model"
)

const observationSchema = `
CREATE TABLE IF NOT EXISTS observations (
 path TEXT PRIMARY KEY, root TEXT NOT NULL, kind TEXT NOT NULL,
 identity TEXT NOT NULL, stale INTEGER NOT NULL, data BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS observations_root ON observations(root,path);
CREATE TABLE IF NOT EXISTS scans (
 root TEXT PRIMARY KEY, kind TEXT NOT NULL, complete INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS hints (
 path TEXT NOT NULL, identity TEXT NOT NULL, agent TEXT NOT NULL,
 source TEXT NOT NULL, seen INTEGER NOT NULL, PRIMARY KEY(path,identity,agent)
);
CREATE INDEX IF NOT EXISTS hints_seen ON hints(seen);
CREATE TRIGGER IF NOT EXISTS forget_hints AFTER DELETE ON observations
BEGIN DELETE FROM hints WHERE path=OLD.path AND identity=OLD.identity; END;
`

const hintTTL = 30 * 24 * time.Hour
const hintLimit = 4096

// Observations overlays recent activity without changing ownership or last use.
func (s *Store) Observations() ([]model.Observation, error) {
	return s.ObservationsOf("")
}

// ObservationsOf limits interactive lookups to a single kind when requested.
func (s *Store) ObservationsOf(kind string) ([]model.Observation, error) {
	rows, err := s.db.Query(`SELECT o.data,o.stale,count(h.agent),min(h.agent),min(h.source),max(h.source)
 FROM observations o LEFT JOIN hints h ON h.path=o.path AND h.identity=o.identity AND h.seen>=?
 WHERE (?='' OR o.kind=?)
 GROUP BY o.root,o.path ORDER BY o.root,o.path`, time.Now().Add(-hintTTL).UnixNano(), kind, kind)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Observation
	for rows.Next() {
		var data []byte
		var stale bool
		var n int
		var agent, first, last sql.NullString
		if err := rows.Scan(&data, &stale, &n, &agent, &first, &last); err != nil {
			return nil, err
		}
		var o model.Observation
		if err := json.Unmarshal(data, &o); err != nil {
			return nil, err
		}
		o.Stale = stale
		o.Agent, o.Evidence = agent.String, first.String
		if n > 1 {
			o.Agent = "multiple"
		}
		if first != last {
			o.Evidence = "multiple"
		}
		out = append(out, o)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// Hint keeps only the newest evidence per agent for an exact object.
func (s *Store) Hint(path, identity, agent, source string, now time.Time) error {
	if path == "" || identity == "" || agent == "" || (source != "hook" && source != "cli") || now.IsZero() {
		return errors.New("invalid activity hint")
	}
	return s.write(func(tx *sql.Tx) error {
		_, err := tx.Exec(`INSERT INTO hints(path,identity,agent,source,seen) VALUES(?,?,?,?,?)
 ON CONFLICT(path,identity,agent) DO UPDATE SET source=excluded.source,seen=excluded.seen
 WHERE excluded.seen>hints.seen`, path, identity, agent, source, now.UnixNano())
		if err != nil {
			return err
		}
		if _, err = tx.Exec("DELETE FROM hints WHERE seen<?", time.Now().Add(-hintTTL).UnixNano()); err != nil {
			return err
		}
		_, err = tx.Exec("DELETE FROM hints WHERE rowid IN (SELECT rowid FROM hints ORDER BY seen DESC,rowid DESC LIMIT -1 OFFSET ?)", hintLimit)
		return err
	})
}

// Observe refreshes one object without invalidating sibling observations.
func (s *Store) Observe(o model.Observation) error {
	return s.ObserveBatch(context.Background(), []model.Observation{o})
}

// ObserveBatch applies verified responses without changing unrelated observations.
func (s *Store) ObserveBatch(ctx context.Context, rows []model.Observation) error {
	return s.writeContext(ctx, func(tx *sql.Tx) error {
		for _, o := range rows {
			if err := saveObservation(ctx, tx, o); err != nil {
				return err
			}
		}
		return nil
	})
}

func saveObservation(ctx context.Context, tx *sql.Tx, o model.Observation) error {
	if o.Path == "" || o.Root == "" || o.Kind == "" {
		return errors.New("invalid observation")
	}
	// Never persist report-only attribution, including live activity overlays.
	o.Agent, o.Evidence = "", ""
	o.Checked, o.Seen = o.Checked.UTC(), o.Seen.UTC()
	data, err := json.Marshal(o)
	if err != nil {
		return err
	}
	// A delayed response can mark the old identity stale after the new
	// checkout already supplied its first hook. Never erase that hint.
	if !o.Stale {
		if _, err = tx.ExecContext(ctx, "DELETE FROM hints WHERE path=? AND identity<>? AND (? OR seen<=?)", o.Path, o.Identity, o.Seen.IsZero(), o.Seen.UnixNano()); err != nil {
			return err
		}
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO observations(path,root,kind,identity,stale,data) VALUES(?,?,?,?,?,?)
 ON CONFLICT(path) DO UPDATE SET root=excluded.root,kind=excluded.kind,identity=excluded.identity,
 stale=excluded.stale,data=excluded.data`, o.Path, o.Root, o.Kind, o.Identity, o.Stale, data)
	return err
}

// ReplaceObservations commits a whole scan or preserves the prior snapshot.
func (s *Store) ReplaceObservations(ctx context.Context, root, kind string, rows []model.Observation, complete bool) error {
	return s.ReconcileObservations(ctx, root, kind, rows, complete, nil)
}

// ReconcileObservations retains unseen rows during incomplete scans, except
// when a full listing independently confirmed the absence of an exact object.
func (s *Store) ReconcileObservations(ctx context.Context, root, kind string, rows []model.Observation, complete bool, absent []model.Observation) error {
	return s.writeContext(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "INSERT OR REPLACE INTO scans VALUES(?,?,?)", root, kind, complete); err != nil {
			return err
		}
		// Use 2 only inside this transaction so even explicitly stale rows
		// supplied by the caller are distinguishable from missing rows.
		if _, err := tx.ExecContext(ctx, "UPDATE observations SET stale=2 WHERE root=? AND kind=?", root, kind); err != nil {
			return err
		}
		for _, o := range rows {
			if err := ctx.Err(); err != nil {
				return err
			}
			if o.Root != root || o.Kind != kind {
				return errors.New("observation outside scan scope")
			}
			if err := saveObservation(ctx, tx, o); err != nil {
				return err
			}
		}
		for _, o := range absent {
			if o.Root != root || o.Kind != kind || kind != "worktree" || o.Identity == "" {
				return errors.New("invalid directory membership evidence")
			}
			if _, err := tx.ExecContext(ctx, "DELETE FROM observations WHERE root=? AND kind=? AND stale=2 AND path=? AND identity=?", root, kind, o.Path, o.Identity); err != nil {
				return err
			}
		}
		query := "UPDATE observations SET stale=1 WHERE root=? AND kind=? AND stale=2"
		if complete {
			query = "DELETE FROM observations WHERE root=? AND kind=? AND stale=2"
		}
		_, err := tx.ExecContext(ctx, query, root, kind)
		return err
	})
}

// DropRoots discards inventory for removed or reconfigured roots.
func (s *Store) DropRoots(roots map[string]string) error {
	return s.write(func(tx *sql.Tx) error {
		rows, err := tx.Query("SELECT root,kind FROM observations UNION SELECT root,kind FROM scans")
		if err != nil {
			return err
		}
		defer rows.Close()
		var drop [][2]string
		for rows.Next() {
			var root, kind string
			if err := rows.Scan(&root, &kind); err != nil {
				return err
			}
			if roots[root] != kind {
				drop = append(drop, [2]string{root, kind})
			}
		}
		if err := rows.Err(); err != nil {
			return err
		}
		for _, pair := range drop {
			if _, err = tx.Exec("DELETE FROM scans WHERE root=? AND kind=?", pair[0], pair[1]); err != nil {
				return err
			}
			if _, err = tx.Exec("DELETE FROM observations WHERE root=? AND kind=?", pair[0], pair[1]); err != nil {
				return err
			}
		}
		return nil
	})
}

// IncompleteScans includes unavailable roots with no prior observations.
func (s *Store) IncompleteScans() ([]string, error) {
	rows, err := s.db.Query("SELECT root FROM scans WHERE complete=0 ORDER BY root")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var paths []string
	for rows.Next() {
		var path string
		if err := rows.Scan(&path); err != nil {
			return nil, err
		}
		paths = append(paths, path)
	}
	return paths, rows.Err()
}

// ObservationCount avoids loading the full package inventory during diagnostics.
func (s *Store) ObservationCount() (int, error) {
	var n int
	err := s.db.QueryRow("SELECT count(*) FROM observations").Scan(&n)
	return n, err
}
