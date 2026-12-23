package registry

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ViktorBystrov72/agent-cleanup/internal/model"
)

// bbTrim builds the transient registration of one verified BB Go cache.
func bbTrim(dir, id string) model.Resource {
	now := time.Unix(2000, 0).UTC()
	return model.Resource{
		ID: id, Task: "task", Agent: "bb", Session: "bb-trim-" + id, Kind: "cache",
		Path: filepath.Join(dir, id), Purpose: "bb-go-trim", Identity: "1:" + id,
		Created: now, LastUsed: now, Finished: now.Add(time.Minute),
	}
}

func currentScope(t *testing.T, s *Store) Scope {
	t.Helper()
	rows, err := s.List()
	must(t, err)
	return ProtectedScope(rows)
}

func journalRows(t *testing.T, s *Store) int {
	t.Helper()
	var n int
	must(t, s.db.QueryRow("SELECT count(*) FROM journal").Scan(&n))
	return n
}

// rejected requires a refused trim to leave no registration, attempt,
// decision, total or journal entry behind.
func rejected(t *testing.T, s *Store, want []model.Resource, journal int, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("accepted an invalid trim")
	}
	rows, listErr := s.List()
	must(t, listErr)
	if len(rows) != len(want) {
		t.Fatalf("got %d registrations, want %d", len(rows), len(want))
	}
	for i := range rows {
		if rows[i] != want[i] {
			t.Fatalf("registration %d changed: %+v", i, rows[i])
		}
	}
	got := summaryRows(t, s)
	if len(got.Pending) != 0 || len(got.Latest) != 0 || got.Totals != (model.Totals{}) {
		t.Fatalf("rejected trim recorded state: %+v", got)
	}
	if n := journalRows(t, s); n != journal {
		t.Fatalf("got %d journal rows, want %d", n, journal)
	}
}

func TestBBTrimValidation(t *testing.T) {
	now := time.Unix(3000, 0).UTC()
	for name, change := range map[string]func(*model.Resource){
		"other kind":     func(r *model.Resource) { r.Kind = "go-module" },
		"scratch kind":   func(r *model.Resource) { r.Kind = "scratch" },
		"docker kind":    func(r *model.Resource) { r.Kind = "docker-volume" },
		"other agent":    func(r *model.Resource) { r.Agent = "agent" },
		"no agent":       func(r *model.Resource) { r.Agent = "" },
		"padded agent":   func(r *model.Resource) { r.Agent = " bb" },
		"other purpose":  func(r *model.Resource) { r.Purpose = "bb-trim" },
		"padded purpose": func(r *model.Resource) { r.Purpose = " bb-go-trim" },
		"shared":         func(r *model.Resource) { r.Shared = true },
		"no created":     func(r *model.Resource) { r.Created = time.Time{} },
		"no finished":    func(r *model.Resource) { r.Finished = time.Time{} },
		"relative path":  func(r *model.Resource) { r.Path = "cache" },
		"unclean path":   func(r *model.Resource) { r.Path = filepath.Dir(r.Path) + "/trim/../other" },
		"root path":      func(r *model.Resource) { r.Path = "/" },
		"no identity":    func(r *model.Resource) { r.Identity = "" },
		"no task":        func(r *model.Resource) { r.Task = "" },
		"no session":     func(r *model.Resource) { r.Session = "" },
		"no id":          func(r *model.Resource) { r.ID = "" },
		"auto merge":     func(r *model.Resource) { r.AutoMerge = true },
		"control byte":   func(r *model.Resource) { r.Identity = "1:\x00x" },
		"invalid utf8":   func(r *model.Resource) { r.Identity = "\xff" },
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			s := openTest(t, filepath.Join(root, "db"))
			r := bbTrim(root, "trim")
			change(&r)
			rejected(t, s, nil, 0, s.BeginBBTrim(r, now, Scope{}))
		})
	}
	t.Run("zero decision time", func(t *testing.T) {
		root := t.TempDir()
		s := openTest(t, filepath.Join(root, "db"))
		rejected(t, s, nil, 0, s.BeginBBTrim(bbTrim(root, "trim"), time.Time{}, Scope{}))
	})
	t.Run("valid", func(t *testing.T) {
		root := t.TempDir()
		s := openTest(t, filepath.Join(root, "db"))
		r := bbTrim(root, "trim")
		must(t, s.BeginBBTrim(r, now, Scope{}))
		if got := snapshot(t, s, 1)[0]; got != r {
			t.Fatalf("unexpected registration: %+v", got)
		}
		got := summaryRows(t, s)
		if len(got.Pending) != 1 || got.Pending[0].Resource != r.ID || got.Pending[0].Kind != r.Kind ||
			got.Pending[0].Agent != r.Agent || got.Pending[0].Action != "attempt" ||
			got.Pending[0].Allocated != -1 || got.Pending[0].Recovered != -1 ||
			len(got.Latest) != 0 || got.Totals != (model.Totals{}) || journalRows(t, s) != 1 {
			t.Fatalf("unexpected attempt: %+v", got)
		}
	})
}

func TestBBTrimScope(t *testing.T) {
	setup := func(t *testing.T) (*Store, string, model.Resource) {
		t.Helper()
		root := t.TempDir()
		s := openTest(t, filepath.Join(root, "db"))
		reg := fixture(root, "reg")
		reg.Kind = "cache"
		must(t, s.Put(reg))
		docker := fixture(root, "volume")
		docker.Kind, docker.Path = "docker-volume", "volume"
		must(t, s.Put(docker))
		return s, root, reg
	}
	for name, scope := range map[string]func(*Store, string, model.Resource) Scope{
		"nil":   func(*Store, string, model.Resource) Scope { return nil },
		"empty": func(*Store, string, model.Resource) Scope { return Scope{} },
		"extra": func(s *Store, root string, reg model.Resource) Scope {
			return Scope{reg.Path: reg.Identity, filepath.Join(root, "other"): "1:other"}
		},
		"wrong identity": func(s *Store, root string, reg model.Resource) Scope { return Scope{reg.Path: "replaced"} },
		"no identity":    func(s *Store, root string, reg model.Resource) Scope { return Scope{reg.Path: ""} },
		"docker included": func(s *Store, root string, reg model.Resource) Scope {
			return Scope{reg.Path: reg.Identity, "volume": "1:volume"}
		},
	} {
		t.Run(name, func(t *testing.T) {
			s, root, reg := setup(t)
			trim := bbTrim(root, "trim")
			before := snapshot(t, s, 2)
			err := s.BeginBBTrim(trim, trim.Finished, scope(s, root, reg))
			if !errors.Is(err, ErrScopeChanged) {
				t.Fatalf("want ErrScopeChanged, got %v", err)
			}
			rejected(t, s, before, 0, err)
		})
	}
	t.Run("exact", func(t *testing.T) {
		s, root, _ := setup(t)
		trim := bbTrim(root, "trim")
		must(t, s.BeginBBTrim(trim, trim.Finished, currentScope(t, s)))
		snapshot(t, s, 3)
		if got := summaryRows(t, s); len(got.Pending) != 1 {
			t.Fatal(got)
		}
	})
	t.Run("docker only allows empty scope", func(t *testing.T) {
		root := t.TempDir()
		s := openTest(t, filepath.Join(root, "db"))
		docker := fixture(root, "volume")
		docker.Kind, docker.Path = "docker-volume", "volume"
		must(t, s.Put(docker))
		trim := bbTrim(root, "trim")
		must(t, s.BeginBBTrim(trim, trim.Finished, Scope{}))
		snapshot(t, s, 2)
	})
	t.Run("late registration", func(t *testing.T) {
		root := t.TempDir()
		path := filepath.Join(root, "db")
		s, other := openTest(t, path), openTest(t, path)
		trim := bbTrim(root, "trim")
		stale := currentScope(t, s)
		late := fixture(root, "late")
		late.Session = "late"
		must(t, other.Put(late))
		err := s.BeginBBTrim(trim, trim.Finished, stale)
		if !errors.Is(err, ErrScopeChanged) {
			t.Fatalf("want ErrScopeChanged, got %v", err)
		}
		rejected(t, s, []model.Resource{late}, 0, err)
		must(t, s.BeginBBTrim(trim, trim.Finished, currentScope(t, s)))
		snapshot(t, s, 2)
	})
}

func TestBBTrimConflicts(t *testing.T) {
	root := t.TempDir()
	s := openTest(t, filepath.Join(root, "db"))
	existing := fixture(root, "cache")
	existing.Kind = "cache"
	must(t, s.Put(existing))
	scope := currentScope(t, s)
	base := bbTrim(root, "trim")
	for name, change := range map[string]func(*model.Resource){
		"same path":      func(r *model.Resource) { r.Path = existing.Path },
		"parent path":    func(r *model.Resource) { r.Path = filepath.Dir(existing.Path) },
		"child path":     func(r *model.Resource) { r.Path = filepath.Join(existing.Path, "child") },
		"case alias":     func(r *model.Resource) { r.Path = strings.ToUpper(existing.Path) },
		"same identity":  func(r *model.Resource) { r.Identity = existing.Identity },
		"same id":        func(r *model.Resource) { r.ID = existing.ID },
		"closed session": func(r *model.Resource) { r.Session = existing.Session },
	} {
		r := base
		change(&r)
		t.Run(name, func(t *testing.T) {
			rejected(t, s, []model.Resource{existing}, 0, s.BeginBBTrim(r, base.Finished, scope))
		})
	}
	// A reserved identifier stays reserved until the attempt is resolved.
	must(t, s.BeginBBTrim(base, base.Finished, scope))
	if s.BeginBBTrim(base, base.Finished, currentScope(t, s)) == nil {
		t.Fatal("repeated attempt for a reserved identifier")
	}
	if got := snapshot(t, s, 2); got[0] != existing || got[1] != base {
		t.Fatalf("registrations changed: %+v", got)
	}
	if got := summaryRows(t, s); len(got.Pending) != 1 || journalRows(t, s) != 1 {
		t.Fatal(got)
	}
	if s.MarkUsed(base.ID, base.Identity, base.Finished.Add(time.Hour)) == nil {
		t.Fatal("modified a reserved trim registration")
	}
	if s.Renew(base.Session, base.Finished, base.Finished.Add(time.Hour)) == nil {
		t.Fatal("renewed a finished transient registration")
	}
	if got := snapshot(t, s, 2)[1]; got != base {
		t.Fatalf("reservation changed: %+v", got)
	}
}

func TestBBTrimConcurrentBegin(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "db")
	first, second := openTest(t, path), openTest(t, path)
	trim := bbTrim(root, "trim")
	done := make(chan error, 2)
	go func() { done <- first.BeginBBTrim(trim, trim.Finished, Scope{}) }()
	go func() { done <- second.BeginBBTrim(trim, trim.Finished, Scope{}) }()
	if (<-done == nil) == (<-done == nil) {
		t.Fatal("expected exactly one winner")
	}
	snapshot(t, first, 1)
	if got := summaryRows(t, first); len(got.Pending) != 1 || journalRows(t, first) != 1 {
		t.Fatal(got)
	}
}

func TestBBTrimRollback(t *testing.T) {
	root := t.TempDir()
	s := openTest(t, filepath.Join(root, "db"))
	base := fixture(root, "base")
	must(t, s.Put(base))
	scope := currentScope(t, s)
	trim := bbTrim(root, "trim")
	for _, table := range []string{"resources", "pending", "journal"} {
		t.Run(table, func(t *testing.T) {
			_, err := s.db.Exec("CREATE TRIGGER fail BEFORE INSERT ON " + table + " BEGIN SELECT RAISE(ABORT,'fixture'); END")
			must(t, err)
			rejected(t, s, []model.Resource{base}, 0, s.BeginBBTrim(trim, trim.Finished, scope))
			_, err = s.db.Exec("DROP TRIGGER fail")
			must(t, err)
		})
	}
	must(t, s.BeginBBTrim(trim, trim.Finished, scope))
	snapshot(t, s, 2)
}

func TestBBTrimPendingSurvivesRestart(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "db")
	s := openTest(t, path)
	trim := bbTrim(root, "trim")
	must(t, s.BeginBBTrim(trim, trim.Finished, Scope{}))
	// A plan never resolves an attempt or drops the transient registration.
	must(t, s.FinishOutcome(model.Outcome{Resource: trim.ID, Kind: trim.Kind, Agent: trim.Agent, Action: "plan", Recorded: trim.Finished}))
	if got := summaryRows(t, s); len(got.Pending) != 1 || len(got.Latest) != 1 {
		t.Fatal(got)
	}
	snapshot(t, s, 1)
	must(t, s.Close())
	s = openTest(t, path)
	got := summaryRows(t, s)
	if len(got.Pending) != 1 || got.Pending[0].Resource != trim.ID || got.Pending[0].Action != "attempt" {
		t.Fatalf("attempt lost: %+v", got)
	}
	if row := snapshot(t, s, 1)[0]; row != trim {
		t.Fatalf("registration lost: %+v", row)
	}
	if s.BeginBBTrim(trim, trim.Finished, Scope{}) == nil {
		t.Fatal("repeated attempt after restart")
	}
	// The private marker is durable, so a refusal still drops the reservation.
	keep := model.Outcome{Resource: trim.ID, Kind: trim.Kind, Agent: trim.Agent, Action: "keep", Recorded: trim.Finished}
	must(t, s.FinishOutcome(keep))
	snapshot(t, s, 0)
	if got := summaryRows(t, s); len(got.Pending) != 0 || len(got.Latest) != 1 || got.Latest[0] != keep {
		t.Fatal(got)
	}
}

func TestBBTrimKeepTemporaryAndPermanent(t *testing.T) {
	root := t.TempDir()
	s := openTest(t, filepath.Join(root, "db"))
	// A permanent registration may carry the same purpose and must survive keep.
	perm := bbTrim(root, "perm")
	must(t, s.Put(perm))
	must(t, s.BeginRemoval(perm, perm.Finished))
	keep := model.Outcome{Resource: perm.ID, Kind: perm.Kind, Agent: perm.Agent, Action: "keep", Recorded: perm.Finished}
	must(t, s.FinishOutcome(keep))
	if got := snapshot(t, s, 1)[0]; got != perm {
		t.Fatalf("keep dropped a permanent registration: %+v", got)
	}
	if got := summaryRows(t, s); len(got.Pending) != 0 || len(got.Latest) != 1 || journalRows(t, s) != 2 {
		t.Fatal(got)
	}
	// The transient registration of the same purpose is dropped by keep.
	temp := bbTrim(root, "temp")
	must(t, s.BeginBBTrim(temp, temp.Finished, currentScope(t, s)))
	for name, outcome := range map[string]model.Outcome{
		"wrong kind":  {Resource: temp.ID, Kind: "go-module", Agent: temp.Agent, Action: "keep", Recorded: temp.Finished},
		"wrong agent": {Resource: temp.ID, Kind: temp.Kind, Agent: "other", Action: "keep", Recorded: temp.Finished},
	} {
		t.Run(name, func(t *testing.T) {
			if s.FinishOutcome(outcome) == nil {
				t.Fatal("accepted a refusal for another object")
			}
			if got := snapshot(t, s, 2); got[0] != perm || got[1] != temp {
				t.Fatalf("registrations changed: %+v", got)
			}
			if got := summaryRows(t, s); len(got.Pending) != 1 || len(got.Latest) != 1 || journalRows(t, s) != 3 {
				t.Fatal(got)
			}
		})
	}
	keep.Resource = temp.ID
	must(t, s.FinishOutcome(keep))
	if got := snapshot(t, s, 1)[0]; got != perm {
		t.Fatalf("unexpected registrations: %+v", got)
	}
	// A repeated refusal is harmless and never resurrects the reservation.
	must(t, s.FinishOutcome(keep))
	snapshot(t, s, 1)
	if got := summaryRows(t, s); len(got.Pending) != 0 || len(got.Latest) != 2 || got.Latest[0] != keep {
		t.Fatal(got)
	}
	// A refusal only ever drops the exact registration it reserved.
	swapped := bbTrim(root, "swapped")
	must(t, s.BeginBBTrim(swapped, swapped.Finished, currentScope(t, s)))
	permanent := swapped
	permanent.Path, permanent.Identity = filepath.Join(root, "permanent"), "1:permanent"
	data, err := json.Marshal(permanent)
	must(t, err)
	_, err = s.db.Exec("UPDATE resources SET data=? WHERE id=?", data, swapped.ID)
	must(t, err)
	keep.Resource = swapped.ID
	if s.FinishOutcome(keep) == nil {
		t.Fatal("accepted a refusal without its own registration")
	}
	if got := snapshot(t, s, 2)[1]; got != permanent {
		t.Fatalf("refusal removed a different registration: %+v", got)
	}
	if got := summaryRows(t, s); len(got.Pending) != 1 || len(got.Latest) != 2 || journalRows(t, s) != 6 {
		t.Fatal(got)
	}
	// A refusal without any registration of its own stays fail closed: the
	// attempt is kept for inspection instead of being cleared silently.
	must(t, s.Forget(swapped.ID))
	if s.FinishOutcome(keep) == nil {
		t.Fatal("cleared an attempt without its registration")
	}
	snapshot(t, s, 1)
	if got := summaryRows(t, s); len(got.Pending) != 1 || len(got.Latest) != 2 || journalRows(t, s) != 6 {
		t.Fatal(got)
	}
}

func TestBBTrimRemovedCountsOnce(t *testing.T) {
	root := t.TempDir()
	s := openTest(t, filepath.Join(root, "db"))
	trim := bbTrim(root, "trim")
	other := model.Observation{Root: root, Kind: "cache", Path: filepath.Join(root, "other"), Identity: "1:other"}
	must(t, s.Observe(model.Observation{Root: root, Kind: "cache", Path: trim.Path, Identity: trim.Identity}))
	must(t, s.Observe(other))
	must(t, s.Hint(trim.Path, trim.Identity, "bb", "cli", trim.Finished))
	must(t, s.BeginBBTrim(trim, trim.Finished, Scope{}))
	o := model.Outcome{Resource: trim.ID, Kind: trim.Kind, Agent: trim.Agent, Action: "removed", Recorded: trim.Finished, Allocated: 10, Recovered: 4}
	for name, outcome := range map[string]model.Outcome{
		"wrong kind":   {Resource: trim.ID, Kind: "go-module", Agent: trim.Agent, Action: "removed", Recorded: trim.Finished},
		"wrong agent":  {Resource: trim.ID, Kind: trim.Kind, Agent: "other", Action: "removed", Recorded: trim.Finished},
		"no pending":   {Resource: "unknown", Kind: trim.Kind, Agent: trim.Agent, Action: "removed", Recorded: trim.Finished},
		"bad counters": {Resource: trim.ID, Kind: trim.Kind, Agent: trim.Agent, Action: "removed", Recorded: trim.Finished, Allocated: -2},
	} {
		t.Run(name, func(t *testing.T) {
			if s.FinishOutcome(outcome) == nil {
				t.Fatal("accepted an unconfirmed removal")
			}
			if got := summaryRows(t, s); len(got.Pending) != 1 || got.Totals != (model.Totals{}) || journalRows(t, s) != 1 {
				t.Fatal(got)
			}
		})
	}
	must(t, s.FinishOutcome(o))
	if s.FinishOutcome(o) == nil {
		t.Fatal("duplicate success")
	}
	snapshot(t, s, 0)
	if got := inventoryRows(t, s, 1); got[0] != other {
		t.Fatalf("unexpected inventory: %+v", got)
	}
	var hints int
	must(t, s.db.QueryRow("SELECT count(*) FROM hints WHERE path=?", trim.Path).Scan(&hints))
	want := model.Totals{Removed: 1, Allocated: 10, Recovered: 4}
	if got := summaryRows(t, s); got.Totals != want || len(got.Pending) != 0 || len(got.Latest) != 1 || got.Latest[0] != o || hints != 0 {
		t.Fatalf("unexpected summary: %+v hints=%d", got, hints)
	}
	// An attempt whose registration vanished is never counted as success.
	lost := bbTrim(root, "lost")
	must(t, s.BeginBBTrim(lost, lost.Finished, Scope{}))
	must(t, s.Forget(lost.ID))
	if s.FinishOutcome(model.Outcome{Resource: lost.ID, Kind: lost.Kind, Agent: lost.Agent, Action: "removed", Recorded: lost.Finished, Allocated: -1, Recovered: -1}) == nil {
		t.Fatal("inferred success from absence")
	}
	if got := summaryRows(t, s); got.Totals != want || len(got.Pending) != 1 {
		t.Fatal(got)
	}
	// Unknown byte counts are counted once as unknown, never as zero.
	unknown := bbTrim(root, "unknown")
	must(t, s.BeginBBTrim(unknown, unknown.Finished, Scope{}))
	must(t, s.FinishOutcome(model.Outcome{Resource: unknown.ID, Kind: unknown.Kind, Agent: unknown.Agent, Action: "removed", Recorded: unknown.Finished, Allocated: -1, Recovered: -1}))
	want = model.Totals{Removed: 2, Allocated: 10, Recovered: 4, UnknownAllocated: 1, UnknownRecovered: 1}
	if got := summaryRows(t, s); got.Totals != want || len(got.Pending) != 1 {
		t.Fatal(got)
	}
	// A success only ever deletes the exact registration it reserved.
	swapped := bbTrim(root, "swapped")
	must(t, s.BeginBBTrim(swapped, swapped.Finished, Scope{}))
	permanent := swapped
	permanent.Path, permanent.Identity = filepath.Join(root, "permanent"), "1:permanent"
	data, err := json.Marshal(permanent)
	must(t, err)
	_, err = s.db.Exec("UPDATE resources SET data=? WHERE id=?", data, swapped.ID)
	must(t, err)
	if s.FinishOutcome(model.Outcome{Resource: swapped.ID, Kind: swapped.Kind, Agent: swapped.Agent, Action: "removed", Recorded: swapped.Finished, Allocated: 1, Recovered: 1}) == nil {
		t.Fatal("counted a removal of a different registration")
	}
	if got := snapshot(t, s, 1)[0]; got != permanent {
		t.Fatalf("removed a different registration: %+v", got)
	}
	if got := summaryRows(t, s); got.Totals != want || len(got.Pending) != 2 {
		t.Fatal(got)
	}
}

func TestBBTrimConcurrentConfirmation(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "db")
	first, second := openTest(t, path), openTest(t, path)
	trim := bbTrim(root, "trim")
	must(t, first.BeginBBTrim(trim, trim.Finished, Scope{}))
	o := model.Outcome{Resource: trim.ID, Kind: trim.Kind, Agent: trim.Agent, Action: "removed", Recorded: trim.Finished, Allocated: 1, Recovered: 1}
	done := make(chan error, 2)
	for _, s := range []*Store{first, second} {
		go func() { done <- s.FinishOutcome(o) }()
	}
	if (<-done == nil) == (<-done == nil) {
		t.Fatal("expected one successful confirmation")
	}
	if got := summaryRows(t, first); got.Totals != (model.Totals{Removed: 1, Allocated: 1, Recovered: 1}) || len(got.Pending) != 0 {
		t.Fatal(got)
	}
	snapshot(t, first, 0)
}
