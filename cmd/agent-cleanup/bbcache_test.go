package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/ViktorBystrov72/agent-cleanup/internal/evidence"
	"github.com/ViktorBystrov72/agent-cleanup/internal/model"
	"github.com/ViktorBystrov72/agent-cleanup/internal/registry"
)

func cachePassFixture(t *testing.T) (bbCachePass, evidence.IdleThread, string) {
	t.Helper()
	c := fixture(t)
	t.Setenv("BB_DATA_DIR", "")
	t.Setenv("BB_HOME", "")
	past := time.Now().Add(-96 * time.Hour)
	c.ApplyAfter = past
	c.BBHost = "host_local"
	c.BBGoCacheTrim = true
	b, err := json.Marshal(c)
	must(t, err)
	must(t, os.WriteFile(c.file, b, 0600))
	must(t, c.load())
	must(t, c.beginTrial(past))
	thread := evidence.IdleThread{ID: "thr_example", UpdatedAt: past.UnixMilli(), StatusChangedAt: past.UnixMilli()}
	path := filepath.Join(c.BBHome, "thread-storage", thread.ID, "go-cache")
	must(t, os.MkdirAll(path, 0700))
	must(t, os.WriteFile(filepath.Join(c.BBHome, "host-id"), []byte(c.BBHost), 0600))
	s, err := registry.Open(filepath.Join(c.state, "registry.sqlite"))
	must(t, err)
	t.Cleanup(func() { s.Close() })
	p := application{}.bbPass(c, s, nil)
	p.out = io.Discard
	p.free = func(string) (uint64, error) { return 70*gib - 1, nil }
	p.idle = func(context.Context, string, string, time.Time) (map[string]evidence.IdleThread, error) {
		return map[string]evidence.IdleThread{thread.ID: thread}, nil
	}
	return p, thread, path
}

func TestBBTrimAccess(t *testing.T) {
	p, thread, path := cachePassFixture(t)
	if p.c.managed(path) {
		t.Fatal("BB became a managed root")
	}
	if !p.allowed(70*gib-1) || p.allowed(70*gib) {
		t.Fatal("pressure threshold")
	}
	p.c.BBGoCacheTrim = false
	if p.allowed(0) {
		t.Fatal("implicit opt-in")
	}
	p.c.BBGoCacheTrim = true
	p.c.ApplyAfter = time.Now().Add(time.Hour)
	if p.allowed(0) {
		t.Fatal("early activation")
	}
	p.c.ApplyAfter = time.Now().Add(-time.Hour)
	must(t, os.Remove(filepath.Join(p.c.state, "trial-start")))
	if p.allowed(0) {
		t.Fatal("missing trial")
	}
	must(t, p.c.beginTrial(time.Now().Add(-71*time.Hour)))
	if p.allowed(0) {
		t.Fatal("unfinished trial")
	}
	must(t, p.c.localBB())
	p.c.BBHost = "other"
	if p.c.localBB() == nil {
		t.Fatal("wrong host")
	}
	paths, err := p.c.bbPaths(thread.ID)
	must(t, err)
	if len(paths) != 1 || paths[0] != path {
		t.Fatal(paths)
	}
}

func TestBBTrimRevalidation(t *testing.T) {
	for _, mode := range []string{"plan", "ok", "reactivated", "replaced", "recovered", "disabled", "trial", "policy", "partial", "mismatch", "scope"} {
		t.Run(mode, func(t *testing.T) {
			p, thread, path := cachePassFixture(t)
			called := 0
			p.trim = func(ctx context.Context, home, id, dir string, protected, reserved []string, now time.Time, begin func(string, int64) error, ready func() error) (int64, error) {
				called++
				if dir != path || id != thread.ID {
					t.Fatal("wrong target")
				}
				if mode == "plan" {
					if begin != nil || ready != nil {
						t.Fatal("mutating preview")
					}
					return 4096, nil
				}
				must(t, begin("1:2", 4096))
				switch mode {
				case "mismatch":
					must(t, ready())
					return 1, nil
				case "partial":
					must(t, ready())
					return 0, model.ErrUnconfirmed
				case "trial":
					must(t, os.Remove(filepath.Join(p.c.state, "trial-start")))
				case "disabled":
					c := p.c
					c.BBGoCacheTrim = false
					b, err := json.Marshal(c)
					must(t, err)
					must(t, os.WriteFile(c.file, b, 0600))
				case "policy":
					must(t, os.WriteFile(p.c.marker(), []byte(requiredMarker), 0600))
				case "scope":
					must(t, p.store.Put(model.Resource{ID: "other", Identity: "other", Agent: "a", Task: "t", Session: "s", Kind: "cache", Path: filepath.Join(p.c.Roots[0], "other")}))
				}
				if err := ready(); err != nil {
					return 0, err
				}
				return 4096, nil
			}
			if mode == "reactivated" || mode == "replaced" {
				p.idle = func(context.Context, string, string, time.Time) (map[string]evidence.IdleThread, error) {
					if mode == "reactivated" {
						return nil, nil
					}
					other := thread
					other.UpdatedAt++
					return map[string]evidence.IdleThread{thread.ID: other}, nil
				}
			}
			if mode == "recovered" {
				p.free = func(string) (uint64, error) { return 70 * gib, nil }
			}
			err := p.visit(t.Context(), thread, path, mode != "plan")
			if (err == nil) != (mode == "plan" || mode == "ok") {
				t.Fatalf("unexpected result %v", err)
			}
			summary, e := p.store.Summary()
			must(t, e)
			rows, e := p.store.List()
			must(t, e)
			if mode == "partial" || mode == "mismatch" {
				if len(summary.Pending) != 1 || len(rows) != 1 {
					t.Fatal("lost pending trim")
				}
				must(t, p.visit(t.Context(), thread, path, true))
				if called != 1 {
					t.Fatal("retried uncertain trim")
				}
			} else if len(summary.Pending) != 0 || (mode != "scope" && len(rows) != 0) {
				t.Fatal("orphan registration")
			}
			if mode == "plan" && len(summary.Latest) != 0 {
				t.Fatal("preview changed registry")
			}
			if (summary.Totals.Removed == 1) != (mode == "ok") {
				t.Fatal(summary.Totals)
			}
			if mode == "ok" && summary.Totals.Allocated != 4096 {
				t.Fatal(summary.Totals)
			}
		})
	}
}

func TestBBPassGate(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("macOS watchdog")
	}
	p, _, _ := cachePassFixture(t)
	p.free = func(string) (uint64, error) { return 70 * gib, nil }
	p.idle = func(context.Context, string, string, time.Time) (map[string]evidence.IdleThread, error) {
		return nil, errors.New("should not enumerate")
	}
	must(t, p.scan(t.Context(), true))
	must(t, os.WriteFile(p.c.marker(), []byte(requiredMarker), 0600))
	if err := execute(t.Context(), p.c, []string{"tick", "watchdog"}); err == nil {
		t.Fatal("policy bypass")
	}
}

func TestBBTrimConcurrentRegistration(t *testing.T) {
	p, thread, path := cachePassFixture(t)
	calls := 0
	p.trim = func(ctx context.Context, home, id, dir string, protected, reserved []string, now time.Time, begin func(string, int64) error, ready func() error) (int64, error) {
		calls++
		if calls == 1 {
			must(t, p.store.Put(model.Resource{ID: "other", Identity: "other", Agent: "a", Task: "t", Session: "s", Kind: "cache", Path: filepath.Join(p.c.Roots[0], "other")}))
		} else if len(reserved) != 1 || reserved[0] != "other" {
			t.Fatal("stale reservation scope")
		}
		if err := begin("1:2", 4096); err != nil {
			return 0, err
		}
		if err := ready(); err != nil {
			return 0, err
		}
		return 4096, nil
	}
	must(t, p.checkLocation(t.Context(), thread, path, true))
	s, err := p.store.Summary()
	must(t, err)
	if calls != 2 || len(s.Pending) != 0 || s.Totals.Removed != 1 {
		t.Fatalf("unexpected retry %d %+v", calls, s)
	}
}
