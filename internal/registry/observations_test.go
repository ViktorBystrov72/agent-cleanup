package registry

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/ViktorBystrov72/agent-cleanup/internal/model"
	"github.com/mattn/go-sqlite3"
)

func inventoryRows(t *testing.T, s *Store, n int) []model.Observation {
	t.Helper()
	rows, err := s.Observations()
	must(t, err)
	if len(rows) != n {
		t.Fatalf("got %d observations, want %d", len(rows), n)
	}
	return rows
}

func TestInventoryReplacement(t *testing.T) {
	root := t.TempDir()
	s := openTest(t, filepath.Join(root, "db"))
	r := fixture(root, "a")
	must(t, s.Put(r))
	a := model.Observation{Root: root, Path: r.Path, Identity: r.Identity, Kind: "test", Allocated: -1}
	b := a
	b.Path, b.Identity = filepath.Join(root, "b"), "second"
	must(t, s.ReplaceObservations(t.Context(), root, a.Kind, []model.Observation{b, a}, true))
	must(t, s.Observe(a))
	if got := inventoryRows(t, s, 2); got[0] != a || got[1] != b {
		t.Fatal(got)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := s.ReplaceObservations(ctx, root, a.Kind, nil, true); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	updated := a
	updated.Allocated = 20
	if s.ReplaceObservations(t.Context(), root, a.Kind, []model.Observation{updated, {}}, true) == nil {
		t.Fatal("accepted invalid batch")
	}
	if got := inventoryRows(t, s, 2); got[0] != a || got[1] != b {
		t.Fatal(got)
	}
	must(t, s.ReplaceObservations(t.Context(), root, a.Kind, []model.Observation{updated}, false))
	if got := inventoryRows(t, s, 2); got[0] != updated || !got[1].Stale {
		t.Fatal(got)
	}
	must(t, s.ReplaceObservations(t.Context(), root, a.Kind, []model.Observation{b}, true))
	if got := inventoryRows(t, s, 1)[0]; got != b {
		t.Fatal(got)
	}
	must(t, s.DropRoots(map[string]string{root: b.Kind}))
	inventoryRows(t, s, 1)
	must(t, s.DropRoots(map[string]string{root: "cache"}))
	inventoryRows(t, s, 0)
	snapshot(t, s, 1)
}

func TestInventoryActivity(t *testing.T) {
	root := t.TempDir()
	s := openTest(t, filepath.Join(root, "db"))
	a := model.Observation{Root: root, Path: filepath.Join(root, "a"), Identity: "first", Kind: "test", Agent: "overlay", Evidence: "live"}
	now := time.Now().UTC()
	must(t, s.Hint(a.Path, a.Identity, "one", "hook", now))
	must(t, s.Hint(a.Path, a.Identity, "one", "cli", now.Add(-time.Minute)))
	must(t, s.Hint(a.Path, a.Identity, "expired", "cli", now.Add(-31*24*time.Hour)))
	must(t, s.Observe(a))
	if got := inventoryRows(t, s, 1)[0]; got.Agent != "one" || got.Evidence != "hook" {
		t.Fatal(got)
	}
	must(t, s.Hint(a.Path, a.Identity, "two", "cli", now))
	if got := inventoryRows(t, s, 1)[0]; got.Agent != "multiple" {
		t.Fatal(got)
	}
	b := a
	b.Identity = "new"
	must(t, s.Observe(b))
	must(t, s.Observe(a))
	if got := inventoryRows(t, s, 1)[0]; got.Agent != "" || got.Evidence != "" {
		t.Fatal(got)
	}
	if s.Hint(a.Path, a.Identity, "one", "live", now) == nil {
		t.Fatal("accepted ephemeral source")
	}
	_, err := s.db.Exec(`WITH RECURSIVE ids(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM ids WHERE i<?)
 INSERT INTO hints SELECT ?,?,i,'cli',? FROM ids`, hintLimit, a.Path, a.Identity, now.UnixNano())
	must(t, err)
	must(t, s.Hint(a.Path, a.Identity, "new", "hook", now))
	var count int
	must(t, s.db.QueryRow("SELECT count(*) FROM hints").Scan(&count))
	if count != hintLimit {
		t.Fatal(count)
	}
	must(t, s.ReplaceObservations(t.Context(), root, a.Kind, nil, true))
	must(t, s.Observe(a))
	if got := inventoryRows(t, s, 1)[0]; got.Agent != "" {
		t.Fatal(got)
	}
}

func TestCancelDuringReplacement(t *testing.T) {
	root := t.TempDir()
	s := openTest(t, filepath.Join(root, "db"))
	old := model.Observation{Root: root, Kind: "cache", Path: filepath.Join(root, "old"), Identity: "old"}
	must(t, s.Observe(old))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	// Cancel synchronously from SQLite after a new row reaches the transaction.
	conn, err := s.db.Conn(t.Context())
	must(t, err)
	must(t, conn.Raw(func(driver any) error {
		return driver.(*sqlite3.SQLiteConn).RegisterFunc("cancel_scan", func() int { cancel(); return 0 }, false)
	}))
	must(t, conn.Close())
	_, err = s.db.Exec("CREATE TEMP TRIGGER interrupt AFTER INSERT ON observations BEGIN SELECT cancel_scan(); END")
	must(t, err)
	next := old
	next.Path = filepath.Join(root, "new")
	if err := s.ReplaceObservations(ctx, old.Root, old.Kind, []model.Observation{next}, true); err == nil || ctx.Err() == nil {
		t.Fatal("scan was not interrupted")
	}
	if got := inventoryRows(t, s, 1)[0]; got != old {
		t.Fatal(got)
	}
}
