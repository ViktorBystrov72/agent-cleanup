package registry

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ViktorBystrov72/agent-cleanup/internal/model"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func openTest(t *testing.T, path string) *Store {
	t.Helper()
	s, err := Open(path)
	must(t, err)
	t.Cleanup(func() { must(t, s.Close()) })
	return s
}

func fixture(dir, id string) model.Resource {
	now := time.Unix(1000, 0).UTC()
	return model.Resource{ID: id, Task: "task", Agent: "agent", Session: "session", Kind: "scratch", Path: filepath.Join(dir, id), Purpose: "test", Identity: "1:" + id, Created: now, LastUsed: now, LeaseUntil: now.Add(time.Hour)}
}

func snapshot(t *testing.T, s *Store, n int) []model.Resource {
	t.Helper()
	rows, err := s.List()
	must(t, err)
	if len(rows) != n {
		t.Fatalf("got %d registrations, want %d", len(rows), n)
	}
	return rows
}

func TestLifecycleAfterRestart(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state", "registry ?#.db")
	s := openTest(t, path)
	a, b, c := fixture(dir, "1"), fixture(dir, "2"), fixture(dir, "3")
	c.Session = "new"
	c.Kind = "task-worktree"
	c.Agent = "another"
	for _, r := range []model.Resource{a, b, c} {
		must(t, s.Put(r))
	}
	now := a.Created.Add(time.Minute)
	until := now.Add(3 * time.Hour)
	must(t, s.Renew(c.Session, now, until))
	must(t, s.Close())
	s = openTest(t, path)
	must(t, s.Renew(c.Session, a.Created, a.LeaseUntil))
	must(t, s.Renew("other", now, until.Add(time.Hour)))
	must(t, s.Finish(a.Session, true, now))
	must(t, s.Finish(a.Session, false, until))
	must(t, s.Complete(a.Task, now))
	must(t, s.Complete(a.Task, until))
	must(t, s.Put(b))
	if s.Renew(a.Session, now, until) == nil {
		t.Fatal("renewed finished session")
	}
	rows := snapshot(t, s, 3)
	for _, r := range rows[:2] {
		if !r.Failed || r.Finished != now || !r.LeaseUntil.IsZero() || r.Completed != now {
			t.Fatalf("wrong finish: %+v", r)
		}
	}
	c.LastUsed = now
	c.LeaseUntil = until
	c.Completed = now
	if rows[2] != c {
		t.Fatalf("new lease changed: %+v", rows[2])
	}
	must(t, s.Forget(a.ID))
	must(t, s.Forget(a.ID))
	snapshot(t, s, 2)
}

func TestConflicts(t *testing.T) {
	dir := t.TempDir()
	s := openTest(t, filepath.Join(dir, "db"))
	a := fixture(dir, "1")
	a.Path = filepath.Join(a.Path, "nested")
	must(t, s.Put(a))
	b := fixture(dir, "2")
	for _, change := range []func(*model.Resource){
		func(r *model.Resource) { r.ID = a.ID },
		func(r *model.Resource) { r.Path = a.Path },
		func(r *model.Resource) { r.Path = filepath.Dir(a.Path) },
		func(r *model.Resource) { r.Path = filepath.Join(a.Path, "child") },
		func(r *model.Resource) { r.Path = "relative" },
		func(r *model.Resource) { r.Identity = a.Identity },
		func(r *model.Resource) { r.Identity = "" },
		func(r *model.Resource) { r.Agent = "other" },
		func(r *model.Resource) { *r = a; r.Session = "other" },
		func(r *model.Resource) { *r = a; r.SHA = "changed" },
		func(r *model.Resource) { *r = a; r.Shared = true },
	} {
		r := b
		change(&r)
		if s.Put(r) == nil {
			t.Fatalf("accepted conflict: %+v", r)
		}
	}
	if snapshot(t, s, 1)[0] != a {
		t.Fatal("conflict modified original")
	}
	b.Path = a.Path + "-other"
	must(t, s.Put(b))
	b.LastUsed = b.LeaseUntil.Add(time.Hour)
	must(t, s.Renew(a.Session, b.LastUsed, b.LastUsed.Add(time.Hour)))
	if s.Finish(a.Session, false, a.Created) == nil {
		t.Fatal("accepted stale finish")
	}
	if !snapshot(t, s, 2)[0].Finished.IsZero() {
		t.Fatal("stale finish released lease")
	}
}

func TestContention(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "db")
	first, second := openTest(t, path), openTest(t, path)
	a, b := fixture(dir, "1"), fixture(dir, "2")
	a.Kind = "docker-volume"
	a.Path = "volume"
	b.Kind = a.Kind
	b.Path = a.Path
	done := make(chan error, 2)
	go func() { done <- first.Put(a) }()
	go func() { done <- second.Put(b) }()
	if (<-done == nil) == (<-done == nil) {
		t.Fatal("expected exactly one winner")
	}
	snapshot(t, first, 1)
}

func TestPrivateState(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "private", "db")
	s := openTest(t, path)
	must(t, s.Close())
	for _, p := range []string{filepath.Dir(path), path} {
		info, err := os.Stat(p)
		must(t, err)
		if info.Mode().Perm()&0077 != 0 {
			t.Fatal("state is not private")
		}
	}
	link := filepath.Join(dir, "link")
	must(t, os.Symlink(path, link))
	must(t, os.Chmod(path, 0644))
	for _, p := range []string{path, link} {
		if db, err := Open(p); err == nil {
			db.Close()
			t.Fatal("opened unsafe state")
		}
	}
}

func TestJournalRetention(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db")
	s := openTest(t, path)
	now := time.Unix(1000, 0).UTC()
	for i := 0; i < journalLimit+2; i++ {
		must(t, s.Record("1", "skip", "active", now))
	}
	must(t, s.Close())
	s = openTest(t, path)
	var n, oldest int
	must(t, s.db.QueryRow("SELECT count(*),min(seq) FROM journal").Scan(&n, &oldest))
	if n != journalLimit || oldest != 3 {
		t.Fatalf("count=%d oldest=%d", n, oldest)
	}
}

func TestFinishRollsBackOnStaleResource(t *testing.T) {
	dir := t.TempDir()
	s := openTest(t, filepath.Join(dir, "db"))
	a, b := fixture(dir, "1"), fixture(dir, "2")
	b.LastUsed = b.Created.Add(time.Minute)
	must(t, s.Put(a))
	must(t, s.Put(b))
	if err := s.Finish(a.Session, false, a.Created); err == nil {
		t.Fatal("expected stale finish error")
	}
	rows := snapshot(t, s, 2)
	if rows[0] != a || rows[1] != b {
		t.Fatal("partial finish persisted")
	}
}

func TestUnreadableEntryBlocksSnapshotAndRegistration(t *testing.T) {
	dir := t.TempDir()
	s := openTest(t, filepath.Join(dir, "db"))
	must(t, s.Put(fixture(dir, "1")))
	_, err := s.db.Exec("INSERT INTO resources(id,data) VALUES('2','{}')")
	must(t, err)
	if rows, err := s.List(); err == nil || rows != nil {
		t.Fatal("returned partial snapshot")
	}
	if s.Put(fixture(dir, "3")) == nil {
		t.Fatal("registered without checking all owners")
	}
}

func TestAliasesConflict(t *testing.T) {
	dir := t.TempDir()
	s := openTest(t, filepath.Join(dir, "db"))
	a, b := fixture(dir, "1"), fixture(dir, "2")
	a.Kind = "docker-image"
	b.Kind = a.Kind
	a.Path = "sha256:012345"
	b.Path = "012345"
	b.Shared = true
	must(t, s.Put(a))
	if s.Put(b) == nil {
		t.Fatal("duplicate Docker image")
	}
	a, b = fixture(dir, "3"), fixture(dir, "4")
	a.Path = filepath.Join(dir, "Session")
	b.Path = filepath.Join(dir, "session", "nested")
	must(t, s.Put(a))
	if s.Put(b) == nil {
		t.Fatal("case alias")
	}
}
