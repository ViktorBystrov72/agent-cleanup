// Package registry persists exclusive resource ownership and lifecycle events.
// Callers hold the application lock across verification and external operations.
package registry

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/ViktorBystrov72/agent-cleanup/internal/model"
	_ "github.com/mattn/go-sqlite3"
)

const journalLimit = 1000

// Store serializes read-modify-write transactions across SQLite connections.
type Store struct{ db *sql.DB }

// Open creates a private database or opens an existing private regular file.
// The containing directory must belong to the caller and deny writes by other users.
func Open(path string) (*Store, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	dir := filepath.Dir(path)
	if err = os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	if err = checkPrivate(dir, true); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err == nil {
		if err = f.Close(); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	if err = checkPrivate(path, false); err != nil {
		return nil, err
	}
	u := url.URL{Scheme: "file", Path: path, RawQuery: "mode=rw&_busy_timeout=5000&_txlock=immediate"}
	db, err := sql.Open("sqlite3", u.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	_, err = db.Exec(`
 CREATE TABLE IF NOT EXISTS resources (id TEXT PRIMARY KEY, data BLOB NOT NULL);
 CREATE TABLE IF NOT EXISTS native_policy (
 slot INTEGER PRIMARY KEY CHECK(slot=1), digest BLOB NOT NULL, image BLOB NOT NULL
 );
 CREATE TABLE IF NOT EXISTS journal (
 seq INTEGER PRIMARY KEY, resource TEXT NOT NULL, action TEXT NOT NULL,
 reason TEXT NOT NULL, recorded TEXT NOT NULL
 );`)
	if err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db: db}, nil
}

func checkPrivate(path string, dir bool) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(stat.Uid) != os.Geteuid() || info.Mode().Perm()&0022 != 0 ||
		(dir && !info.IsDir()) || (!dir && (!info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || stat.Nlink != 1)) {
		return errors.New("unsafe registry permissions, owner or file type")
	}
	return nil
}

// Close releases the database connection.
func (s *Store) Close() error { return s.db.Close() }

func (s *Store) write(fn func(*sql.Tx) error) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// List returns an independent snapshot ordered by resource ID.
func (s *Store) List() ([]model.Resource, error) { return list(s.db) }

func list(q interface {
	Query(string, ...any) (*sql.Rows, error)
}) ([]model.Resource, error) {
	rows, err := q.Query("SELECT id,data FROM resources ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.Resource{}
	for rows.Next() {
		var id string
		var data []byte
		if err = rows.Scan(&id, &data); err != nil {
			return nil, err
		}
		var r model.Resource
		if json.Unmarshal(data, &r) != nil || id != r.ID || !valid(r) {
			return nil, errors.New("invalid registry entry")
		}
		for _, previous := range out {
			if overlaps(previous, r) {
				return nil, errors.New("overlapping registry entries")
			}
		}
		out = append(out, r)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func valid(r model.Resource) bool {
	for _, v := range []string{r.ID, r.Task, r.Agent, r.Session, r.Kind, r.Path, r.Identity} {
		if strings.TrimSpace(v) == "" || strings.ContainsRune(v, 0) || !utf8.ValidString(v) {
			return false
		}
	}
	switch r.Kind {
	case "docker-container", "docker-volume", "docker-image":
		return true
	case "scratch", "test", "review", "build", "log", "cache", "go-module", "worktree", "task-worktree":
		return filepath.IsAbs(r.Path) && filepath.Clean(r.Path) == r.Path && r.Path != "/"
	}
	return false
}

func association(r model.Resource) model.Resource {
	r.Created = time.Time{}
	r.LastUsed = time.Time{}
	r.LeaseUntil = time.Time{}
	r.Finished = time.Time{}
	r.Completed = time.Time{}
	r.Failed = false
	return r
}

func normalize(r model.Resource) model.Resource {
	if r.Kind == "docker-image" {
		r.Path = strings.TrimPrefix(r.Path, "sha256:")
	}
	return r
}
func overlaps(a, b model.Resource) bool {
	a, b = normalize(a), normalize(b)
	if a.Path == b.Path || a.Identity == b.Identity {
		return true
	}
	if strings.HasPrefix(a.Kind, "docker-") || strings.HasPrefix(b.Kind, "docker-") {
		return false
	}
	left, right := strings.ToLower(a.Path), strings.ToLower(b.Path)
	return left == right || strings.HasPrefix(left, right+"/") || strings.HasPrefix(right, left+"/")
}

// Put registers a resource. Replaying the same association never changes its
// timestamps, ownership, failure status or lease, even after a restart.
func (s *Store) Put(r model.Resource) error {
	r = normalize(r)
	if !valid(r) {
		return errors.New("invalid resource association")
	}
	return s.write(func(tx *sql.Tx) error {
		all, err := list(tx)
		if err != nil {
			return err
		}
		for _, old := range all {
			if old.ID == r.ID {
				if association(old) == association(r) {
					return nil
				}
				return errors.New("resource association is immutable")
			}
		}
		for _, old := range all {
			if overlaps(old, r) {
				return errors.New("resource overlaps an existing registration")
			}
			if old.Session == r.Session && (old.Agent != r.Agent || !old.Finished.IsZero()) {
				return errors.New("session is closed or belongs to another agent")
			}
		}
		data, err := json.Marshal(r)
		if err != nil {
			return err
		}
		_, err = tx.Exec("INSERT INTO resources(id,data) VALUES(?,?)", r.ID, data)
		return err
	})
}

func (s *Store) update(change func(*model.Resource) error) error {
	return s.write(func(tx *sql.Tx) error {
		all, err := list(tx)
		if err != nil {
			return err
		}
		for _, r := range all {
			old := r
			if err = change(&r); err != nil {
				return err
			}
			if old == r {
				continue
			}
			data, err := json.Marshal(r)
			if err != nil {
				return err
			}
			if _, err = tx.Exec("UPDATE resources SET data=? WHERE id=?", data, r.ID); err != nil {
				return err
			}
		}
		return nil
	})
}

// Renew extends only the named session's unfinished leases. A delayed
// heartbeat cannot shorten a newer lease or move the last access backwards.
func (s *Store) Renew(session string, now, until time.Time) error {
	if session == "" || now.IsZero() || !until.After(now) {
		return errors.New("invalid heartbeat")
	}
	return s.update(func(r *model.Resource) error {
		if r.Session != session {
			return nil
		}
		if !r.Finished.IsZero() {
			return errors.New("session already finished")
		}
		if now.After(r.LastUsed) {
			r.LastUsed = now.UTC()
		}
		if until.After(r.LeaseUntil) {
			r.LeaseUntil = until.UTC()
		}
		return nil
	})
}

// Finish releases the session's leases once, preserving the first outcome.
func (s *Store) Finish(session string, failed bool, now time.Time) error {
	if session == "" || now.IsZero() {
		return errors.New("invalid session finish")
	}
	return s.update(func(r *model.Resource) error {
		if r.Session != session || !r.Finished.IsZero() {
			return nil
		}
		if now.Before(r.LastUsed) || now.Before(r.Created) {
			return errors.New("stale session finish")
		}
		r.Finished = now.UTC()
		r.Failed = failed
		r.LeaseUntil = time.Time{}
		return nil
	})
}

// Complete records task completion independently of session activity.
func (s *Store) Complete(task string, now time.Time) error {
	if task == "" || now.IsZero() {
		return errors.New("invalid task completion")
	}
	return s.update(func(r *model.Resource) error {
		if r.Task == task && r.Completed.IsZero() && !now.Before(r.Created) {
			r.Completed = now.UTC()
		}
		return nil
	})
}

// Forget drops only the registration. The caller verifies safe removal first.
func (s *Store) Forget(id string) error {
	_, err := s.db.Exec("DELETE FROM resources WHERE id=?", id)
	return err
}

// Record appends a sanitized decision supplied by the caller and retains the
// most recent journalLimit decisions in insertion order.
func (s *Store) Record(id, action, reason string, now time.Time) error {
	if len(id) > 1024 || action == "" || len(action) > 128 || len(reason) > 4096 || now.IsZero() {
		return errors.New("invalid journal entry")
	}
	return s.write(func(tx *sql.Tx) error {
		_, err := tx.Exec("INSERT INTO journal(resource,action,reason,recorded) VALUES(?,?,?,?)", id, action, reason, now.UTC().Format(time.RFC3339Nano))
		if err != nil {
			return err
		}
		_, err = tx.Exec("DELETE FROM journal WHERE seq <= (SELECT seq FROM journal ORDER BY seq DESC LIMIT 1 OFFSET ?)", journalLimit)
		return err
	})
}
