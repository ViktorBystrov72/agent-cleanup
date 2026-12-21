package registry

import (
	"crypto/sha256"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/ViktorBystrov72/agent-cleanup/internal/model"
)

func summaryRows(t *testing.T, s *Store) model.Summary {
	t.Helper()
	out, err := s.Summary()
	must(t, err)
	return out
}

func TestAdditiveMigration(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "db")
	s := openTest(t, path)
	r := fixture(root, "old")
	must(t, s.Put(r))
	image := []byte("fixture")
	must(t, s.Activate(image, sha256.Sum256(image)))
	must(t, s.Record(r.ID, "removed", "legacy", r.Created))
	_, err := s.db.Exec("DROP TABLE observations; DROP TABLE hints; DROP TABLE pending; DROP TABLE latest; DROP TABLE totals")
	must(t, err)
	must(t, s.Close())
	for range 2 {
		s = openTest(t, path)
		if snapshot(t, s, 1)[0] != r {
			t.Fatal("registration changed")
		}
		data, err := s.Native()
		must(t, err)
		if string(data) != string(image) {
			t.Fatal("policy changed")
		}
		var count int
		must(t, s.db.QueryRow("SELECT count(*) FROM journal WHERE reason='legacy'").Scan(&count))
		if count != 1 || summaryRows(t, s).Totals.Removed != 0 {
			t.Fatal("history changed or counted")
		}
		must(t, s.Close())
	}
}

func TestAttemptRestartAndRollback(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "db")
	s := openTest(t, path)
	r := fixture(root, "a")
	must(t, s.Put(r))
	a := model.Observation{Kind: "test", Root: root, Path: r.Path, Identity: r.Identity}
	must(t, s.Observe(a))
	o := model.Outcome{Resource: r.ID, Kind: r.Kind, Agent: r.Agent, Action: "removed", Recorded: r.Created, Allocated: 42, Recovered: -1}
	if s.FinishOutcome(o) == nil {
		t.Fatal("success without pending attempt")
	}
	must(t, s.BeginRemoval(r, r.Created))
	must(t, s.Close())
	s = openTest(t, path)
	if s.BeginRemoval(r, r.Created) == nil {
		t.Fatal("repeated attempt")
	}
	_, err := s.db.Exec("CREATE TRIGGER fail BEFORE INSERT ON latest BEGIN SELECT RAISE(ABORT,'fixture'); END")
	must(t, err)
	if s.FinishOutcome(o) == nil {
		t.Fatal("injected failure ignored")
	}
	_, err = s.db.Exec("DROP TRIGGER fail")
	must(t, err)
	snapshot(t, s, 1)
	inventoryRows(t, s, 1)
	if got := summaryRows(t, s); len(got.Pending) != 1 || got.Pending[0].Recovered != -1 || got.Totals != (model.Totals{}) || len(got.Latest) != 0 {
		t.Fatal(got)
	}
	must(t, s.FinishOutcome(o))
	if s.FinishOutcome(o) == nil {
		t.Fatal("duplicate success")
	}
	inventoryRows(t, s, 0)
	snapshot(t, s, 0)
	must(t, s.Close())
	s = openTest(t, path)
	want := model.Totals{Removed: 1, Allocated: 42, UnknownRecovered: 1}
	if got := summaryRows(t, s); len(got.Pending) != 0 || got.Totals != want || len(got.Latest) != 1 || got.Latest[0] != o {
		t.Fatal(got)
	}
}

func TestOutcomeIsolation(t *testing.T) {
	root := t.TempDir()
	s := openTest(t, filepath.Join(root, "db"))
	a, b := fixture(root, "a"), fixture(root, "b")
	for _, r := range []model.Resource{a, b} {
		must(t, s.Put(r))
		must(t, s.BeginRemoval(r, r.Created))
	}
	o := model.Outcome{Resource: a.ID, Kind: a.Kind, Agent: a.Agent, Recorded: a.Created, Action: "plan"}
	must(t, s.FinishOutcome(o))
	if len(summaryRows(t, s).Pending) != 2 {
		t.Fatal("plan cleared pending")
	}
	o.Action = "keep"
	must(t, s.FinishOutcome(o))
	replacement := model.Observation{Root: root, Path: b.Path, Kind: "test", Identity: "replacement"}
	must(t, s.Observe(replacement))
	o.Resource, o.Action, o.Allocated, o.Recovered = b.ID, "removed", -1, 12
	must(t, s.FinishOutcome(o))
	if got := inventoryRows(t, s, 1)[0]; got != replacement {
		t.Fatal(got)
	}
	got := summaryRows(t, s)
	if got.Totals != (model.Totals{Removed: 1, UnknownAllocated: 1, Recovered: 12}) || len(got.Pending) != 0 || len(got.Latest) != 2 || got.Latest[0] != o || got.Latest[1].Action != "keep" {
		t.Fatal(got)
	}
	must(t, s.BeginRemoval(a, a.Created))
	must(t, s.Forget(a.ID))
	o.Resource = a.ID
	if s.FinishOutcome(o) == nil || len(summaryRows(t, s).Pending) != 1 {
		t.Fatal("inferred success from absence")
	}
}

func TestDecisionRetention(t *testing.T) {
	root := t.TempDir()
	s := openTest(t, filepath.Join(root, "db"))
	now := fixture(root, "a").Created
	for i := 0; i <= journalLimit; i++ {
		must(t, s.FinishOutcome(model.Outcome{Action: "keep", Recorded: now, Resource: strconv.Itoa(i)}))
	}
	got := summaryRows(t, s)
	if len(got.Latest) != journalLimit || got.Latest[journalLimit-1].Resource != "1" {
		t.Fatal("unexpected latest decisions")
	}
	var count int
	must(t, s.db.QueryRow("SELECT count(*) FROM journal").Scan(&count))
	if count != journalLimit {
		t.Fatal(count)
	}
}

func TestConcurrentConfirmation(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "db")
	first, second := openTest(t, path), openTest(t, path)
	r := fixture(root, "one")
	must(t, first.Put(r))
	must(t, first.BeginRemoval(r, r.Created))
	o := model.Outcome{Resource: r.ID, Kind: r.Kind, Agent: r.Agent, Action: "removed", Recorded: r.Created, Allocated: 1, Recovered: 1}
	done := make(chan error, 2)
	for _, s := range []*Store{first, second} {
		go func() { done <- s.FinishOutcome(o) }()
	}
	if (<-done == nil) == (<-done == nil) {
		t.Fatal("expected one successful confirmation")
	}
	if got := summaryRows(t, first); got.Totals != (model.Totals{Removed: 1, Allocated: 1, Recovered: 1}) {
		t.Fatal(got)
	}
}

func TestLateRegistrationChanges(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "db")
	s, other := openTest(t, path), openTest(t, path)
	cache := fixture(root, "cache")
	cache.Kind = "go-module"
	must(t, s.Put(cache))
	now := cache.Created.Add(time.Hour)
	must(t, other.MarkUsed(cache.ID, cache.Identity, now))
	if s.BeginRemoval(cache, now) == nil {
		t.Fatal("started removal using stale last use")
	}
	current := snapshot(t, s, 1)[0]
	must(t, s.BeginRemoval(current, now))
	if other.MarkUsed(cache.ID, cache.Identity, now.Add(time.Hour)) == nil {
		t.Fatal("modified a reserved resource")
	}
	if other.Renew(cache.Session, now.Add(time.Hour), now.Add(2*time.Hour)) == nil {
		t.Fatal("renewed reserved resource")
	}
	unrelated := fixture(root, "unrelated")
	unrelated.Session = "another"
	must(t, other.Put(unrelated))
	must(t, other.Renew(unrelated.Session, now, now.Add(time.Hour)))
	must(t, s.FinishOutcome(model.Outcome{Action: "keep", Resource: current.ID, Recorded: now}))
	must(t, other.MarkUsed(cache.ID, cache.Identity, now.Add(time.Hour)))
	if len(summaryRows(t, s).Pending) != 0 {
		t.Fatal("refusal left an active attempt")
	}
}

func TestLateTaskDependency(t *testing.T) {
	root := t.TempDir()
	s := openTest(t, filepath.Join(root, "db"))
	tree, dependency := fixture(root, "tree"), fixture(root, "consumer")
	tree.Kind = "task-worktree"
	must(t, s.Put(tree))
	must(t, s.Put(dependency))
	if s.BeginRemoval(tree, tree.Created) == nil {
		t.Fatal("ignored new dependency")
	}
	must(t, s.Forget(dependency.ID))
	must(t, s.BeginRemoval(tree, tree.Created))
	if s.Put(dependency) == nil {
		t.Fatal("allowed new dependency after removal started")
	}
}
