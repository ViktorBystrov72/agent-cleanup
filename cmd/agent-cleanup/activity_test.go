package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ViktorBystrov72/agent-cleanup/internal/guard"
	"github.com/ViktorBystrov72/agent-cleanup/internal/inventory"
	"github.com/ViktorBystrov72/agent-cleanup/internal/model"
	"github.com/ViktorBystrov72/agent-cleanup/internal/registry"
)

func TestPrivateActivityAndIdentity(t *testing.T) {
	c := fixture(t)
	c.Inventory = []inventory.Root{{Path: c.Roots[0], Kind: "test"}}
	root := c.Inventory[0].Path
	path := filepath.Join(root, "job")
	child := filepath.Join(path, "subdir")
	for _, dir := range []string{child, path + "-other", root + "-sibling/job"} {
		must(t, os.MkdirAll(dir, 0700))
	}
	must(t, os.Symlink(child, filepath.Join(c.home, "alias")))
	saveProfile(t, c)
	ctx := t.Context()
	push := func(agent, cwd string) {
		t.Helper()
		b, err := json.Marshal(map[string]string{"session_id": "example", "cwd": cwd, "prompt": "not-a-real-prompt", "tool_input": "ignore-this-value"})
		must(t, err)
		must(t, withStore(c, func(s *registry.Store) error {
			return hook(ctx, c, s, []string{agent, "UserPromptSubmit"}, bytes.NewReader(b), time.Now().UTC())
		}))
	}
	push("codex", child)
	push("other", root+"-sibling/job")
	push("other", filepath.Join(c.home, "alias"))
	must(t, execute(ctx, c, []string{"sync"}))
	a := snapshotForTest(t, c)
	if len(a.Resources) != 0 || len(a.Observations) != 2 || a.Observations[0].Agent != "codex" || a.Observations[0].Evidence != "hook" || a.Observations[1].Agent != "" {
		t.Fatal("incorrect path boundary or hook attribution")
	}
	push("claude", path)
	if snapshotForTest(t, c).Observations[0].Agent != "multiple" {
		t.Fatal("conflicting activity hidden")
	}
	must(t, os.Rename(path, filepath.Join(c.home, "moved")))
	must(t, os.Mkdir(path, 0700))
	must(t, execute(ctx, c, []string{"sync"}))
	o := snapshotForTest(t, c).Observations[0]
	if o.Agent != "" || o.Evidence != "" || o.Identity == a.Observations[0].Identity {
		t.Fatal("replacement inherited activity")
	}
	must(t, withStore(c, func(s *registry.Store) error {
		for _, data := range []string{`{"session_id":"valid"}{}`, `{"session_id":"valid","x":"` + strings.Repeat("x", 4<<20) + `"}`} {
			if hook(ctx, c, s, []string{"codex", "Stop"}, strings.NewReader(data), time.Now()) == nil {
				t.Fatal("accepted ambiguous or oversized event")
			}
		}
		return nil
	}))
	raw, err := os.ReadFile(filepath.Join(c.state, "registry.sqlite"))
	must(t, err)
	if bytes.Contains(raw, []byte("not-a-real-prompt")) || bytes.Contains(raw, []byte("ignore-this-value")) || bytes.Contains(raw, []byte("-sibling/job")) {
		t.Fatal("sensitive or out-of-scope payload persisted")
	}
}

func TestJobKindsAndCacheReuse(t *testing.T) {
	c := fixture(t)
	ctx := t.Context()
	for _, kind := range []string{"test", "review", "build", "cache", "go-module"} {
		must(t, execute(ctx, c, []string{"run", "--kind", kind, "--agent", "worker", "--purpose", "unit", "job", "--", "sh", "-c", `printf result > "$TMPDIR/output"`}))
	}
	if execute(ctx, c, []string{"run", "--kind", "worktree", "job", "--", "false"}) == nil {
		t.Fatal("accepted worktree wrapper")
	}
	a := snapshotForTest(t, c)
	if len(a.Resources) != 5 {
		t.Fatal("missing job or extra resource")
	}
	for _, r := range a.Resources {
		if r.Finished.IsZero() || r.Agent != "worker" || r.Purpose != "unit" || r.Failed {
			t.Fatal("incorrect job lifecycle")
		}
		if _, err := os.Stat(filepath.Join(r.Path, "output")); err != nil {
			t.Fatal("job output outside temporary directory")
		}
		err := execute(ctx, c, []string{"touch", r.ID})
		if r.Kind != "go-module" && r.Kind != "cache" {
			if err == nil {
				t.Fatal("accepted non-cache use event")
			}
			continue
		}
		must(t, err)
		for _, current := range snapshotForTest(t, c).Resources {
			if r.ID == current.ID && (!current.LastUsed.After(r.LastUsed) || current.Finished != r.Finished || current.LeaseUntil != r.LeaseUntil) {
				t.Fatal("touch did not only postpone expiry")
			}
		}
		must(t, os.Rename(r.Path, r.Path+"-old"))
		must(t, os.Mkdir(r.Path, 0700))
		if execute(ctx, c, []string{"touch", r.ID}) == nil {
			t.Fatal("use attributed to replacement")
		}
	}
}

func TestPendingSurvivesRestartAndReplacement(t *testing.T) {
	c := fixture(t)
	ctx := t.Context()
	must(t, execute(ctx, c, []string{"run", "job", "--", "true"}))
	r := snapshotForTest(t, c).Resources[0]
	must(t, withStore(c, func(s *registry.Store) error {
		return s.BeginRemoval(r, time.Now().UTC())
	}))
	must(t, os.Remove(r.Path))
	for _, replacement := range []bool{false, true} {
		if replacement {
			must(t, os.Mkdir(r.Path, 0700))
			must(t, os.WriteFile(filepath.Join(r.Path, "user-file"), []byte("data"), 0600))
		}
		for _, op := range [][]string{{"collect"}, {"collect", "--apply"}, {"tick", "collect"}} {
			must(t, execute(ctx, c, op))
		}
		a := snapshotForTest(t, c)
		if len(a.Resources) != 1 || len(a.Summary.Pending) != 1 || a.Summary.Totals != (model.Totals{}) || len(a.Summary.Latest) != 0 {
			t.Fatal("interrupted cleanup was replayed or counted")
		}
		var b strings.Builder
		must(t, report(ctx, c, &b))
		if !strings.Contains(b.String(), "Pending removals") || !strings.Contains(b.String(), r.ID) {
			t.Fatal("missing pending status")
		}
	}
	if _, err := os.Stat(filepath.Join(r.Path, "user-file")); err != nil {
		t.Fatal("new contents affected")
	}
}

func TestMeasuredRemoval(t *testing.T) {
	for _, test := range []struct {
		before, after uint64
		want          int64
	}{{100, 130, 30}, {100, 80, 0}, {55, 55, 0}, {1, math.MaxUint64, -1}} {
		if observedGain(test.before, test.after) != test.want {
			t.Fatal("incorrect space delta")
		}
	}
	c := fixture(t)
	ctx := t.Context()
	must(t, idleApp().execute(ctx, c, []string{"run", "--kind", "test", "job", "--", "sh", "-c", `printf data > "$TMPDIR/file"`}))
	r := snapshotForTest(t, c).Resources[0]
	size, err := inventory.Allocated(ctx, r.Path)
	must(t, err)
	must(t, idleApp().execute(ctx, c, []string{"collect"}))
	if a := snapshotForTest(t, c); a.Summary.Totals != (model.Totals{}) || len(a.Summary.Pending) != 0 {
		t.Fatal("preview counted")
	}
	for range 2 {
		must(t, idleApp().execute(ctx, c, []string{"collect", "--apply"}))
	}
	a := snapshotForTest(t, c)
	if a.Summary.Totals.Removed != 1 || a.Summary.Totals.Allocated != size || a.Summary.Totals.UnknownRecovered != 0 || a.Summary.Latest[0].Recovered < 0 || len(a.Resources) != 0 {
		t.Fatalf("invalid accounting: %+v", a.Summary)
	}
}

func TestJobScanAndDailyPackageScan(t *testing.T) {
	c := fixture(t)
	ctx := t.Context()
	c.Inventory = []inventory.Root{
		{Path: filepath.Join(c.home, "tests"), Kind: "test"},
		{Path: filepath.Join(c.home, "modules"), Kind: "go-module"},
		{Path: filepath.Join(c.home, "shared"), Kind: "shared-cache"},
	}
	for i, name := range []string{"run", "example.org/group/repo@v1.0.0", "packages"} {
		must(t, os.MkdirAll(filepath.Join(c.Inventory[i].Path, name), 0700))
	}
	saveProfile(t, c)
	must(t, execute(ctx, c, []string{"tick", "collect"}))
	if a := snapshotForTest(t, c); len(a.Observations) != 1 || a.Observations[0].Kind != "test" {
		t.Fatal("hourly scope")
	}
	must(t, refresh(ctx, c, "audit", defaultLimit, true))
	must(t, execute(ctx, c, []string{"sync", "--local-only"}))
	must(t, execute(ctx, c, []string{"inventory", "--json", "--kind", "test"}))
	must(t, execute(ctx, c, []string{"inventory", "--kind", "go-module"}))
	must(t, execute(ctx, c, []string{"collect", "--apply"}))
	a := snapshotForTest(t, c)
	if len(a.Observations) != 3 || len(a.Resources) != 0 || a.Summary.Totals.Removed != 0 {
		t.Fatal("inventory caused removal or adopted shared contents")
	}
	for _, o := range a.Observations {
		if !samePath(o) {
			t.Fatal("observation missing after apply")
		}
	}
}

func TestRunUnderObservedRootAndMalformedOptionalCWD(t *testing.T) {
	c := fixture(t)
	ctx := t.Context()
	c.Inventory = []inventory.Root{{Path: c.Roots[0], Kind: "test"}}
	saveProfile(t, c)
	must(t, execute(ctx, c, []string{"run", "--agent", "worker", "--kind", "test", "example", "--", "true"}))
	must(t, execute(ctx, c, []string{"sync", "--local-only"}))
	a := snapshotForTest(t, c)
	if len(a.Observations) != 1 || a.Observations[0].Agent != "worker" || a.Observations[0].Evidence != "cli" {
		t.Fatal("missing CLI attribution")
	}
	path := filepath.Join(c.Roots[0], "other")
	must(t, os.Mkdir(path, 0700))
	must(t, execute(ctx, c, []string{"register", "--kind", "test", "--task", "job", "--session", "codex:new", "--agent", "codex", "--path", path}))
	must(t, withStore(c, func(s *registry.Store) error {
		return hook(ctx, c, s, []string{"codex", "SessionEnd"}, strings.NewReader(`{"session_id":"new","cwd":{"bad":true}}`), time.Now().UTC())
	}))
	for _, r := range snapshotForTest(t, c).Resources {
		if r.Finished.IsZero() {
			t.Fatal("optional cwd broke session end")
		}
	}
}

func TestCacheReusedWhileInspecting(t *testing.T) {
	c := fixture(t)
	ctx := t.Context()
	path := filepath.Join(c.Roots[0], "module")
	must(t, os.Mkdir(path, 0700))
	file := filepath.Join(path, "data")
	must(t, os.WriteFile(file, []byte("keep"), 0600))
	old := time.Now().UTC().Add(-80 * time.Hour)
	for _, p := range []string{file, path} {
		must(t, os.Chtimes(p, old, old))
	}
	must(t, withStore(c, func(s *registry.Store) error {
		if err := register(ctx, c, s, []string{"--kind", "go-module", "--id", "module", "--task", "job", "--session", "owner", "--path", path}, old, nil); err != nil {
			return err
		}
		return finish(ctx, c, s, "owner", false, old.Add(time.Minute))
	}))
	app := idleApp()
	calls := 0
	app.files.Probe = func(context.Context, guard.Targets) error {
		calls++
		// Preserve size and mtime. A read alone postpones removal.
		if calls == 2 {
			return os.Chtimes(file, time.Now(), old)
		}
		return nil
	}
	must(t, app.execute(ctx, c, []string{"collect", "--apply"}))
	a := snapshotForTest(t, c)
	if calls != 2 || len(a.Resources) != 1 || a.Summary.Totals.Removed != 0 || len(a.Summary.Pending) != 0 ||
		len(a.Summary.Latest) != 1 || !strings.Contains(a.Summary.Latest[0].Reason, "retention period") {
		t.Fatalf("missed late cache reuse: %+v, probes %d", a.Summary, calls)
	}
	if data, err := os.ReadFile(file); err != nil || string(data) != "keep" {
		t.Fatal("cache affected")
	}
}

func TestChangedPolicyDuringPass(t *testing.T) {
	c := fixture(t)
	must(t, execute(t.Context(), c, []string{"run", "example", "--", "true"}))
	r := snapshotForTest(t, c).Resources[0]
	must(t, withStore(c, func(s *registry.Store) error {
		image := []byte("verified fixture")
		must(t, s.Activate(image, sha256.Sum256(image)))
		attempt := removal{config: c, store: s, original: r, verified: image}
		if attempt.begin() == nil {
			t.Fatal("ignored missing required marker")
		}
		must(t, os.WriteFile(c.marker(), []byte(requiredMarker), 0600))
		next := []byte("different fixture")
		must(t, s.Activate(next, sha256.Sum256(next)))
		if attempt.begin() == nil {
			t.Fatal("accepted unverified policy generation")
		}
		return nil
	}))
	if len(snapshotForTest(t, c).Summary.Pending) != 0 {
		t.Fatal("recorded attempt under changed policy")
	}
}

func TestNewRegistrationMovedIntoLaterCandidate(t *testing.T) {
	for _, probe := range []int{1, 2} {
		t.Run(strconv.Itoa(probe), func(t *testing.T) {
			c := fixture(t)
			ctx := t.Context()
			path := func(id string) string { return filepath.Join(c.Roots[0], id) }
			create := func(id string, shared bool) {
				t.Helper()
				must(t, os.Mkdir(path(id), 0700))
				args := []string{"register", "--kind", "scratch", "--id", id, "--path", path(id), "--task", "job", "--session", id}
				if shared {
					args = append(args, "--shared")
				}
				must(t, execute(ctx, c, args))
				must(t, execute(ctx, c, []string{"finish", id}))
			}
			create("a", false)
			create("z", false)
			app := idleApp()
			calls := 0
			app.files.Probe = func(context.Context, guard.Targets) error {
				calls++
				if calls == probe {
					create("b", true)
					must(t, os.WriteFile(filepath.Join(path("b"), "keep"), []byte("shared"), 0600))
					must(t, os.Rename(path("b"), filepath.Join(path("z"), "moved")))
				}
				return nil
			}
			must(t, app.execute(ctx, c, []string{"collect", "--apply"}))
			got, err := os.ReadFile(filepath.Join(path("z"), "moved", "keep"))
			must(t, err)
			a := snapshotForTest(t, c)
			if string(got) != "shared" || len(a.Summary.Pending) != 0 || calls < probe {
				t.Fatal("lost newly registered object")
			}
			for _, decision := range a.Summary.Latest {
				if decision.Resource == "z" && decision.Action != "keep" {
					t.Fatal("candidate with a shared child approved")
				}
			}
		})
	}
}

func TestLateScheduledVetoBeforeFirstUnlink(t *testing.T) {
	for _, mode := range []string{"trial", "config", "policy"} {
		t.Run(mode, func(t *testing.T) {
			c := fixture(t)
			ctx := t.Context()
			must(t, execute(ctx, c, []string{"run", "job", "--", "sh", "-c", `printf keep > "$TMPDIR/data"`}))
			r := snapshotForTest(t, c).Resources[0]
			c.ApplyAfter = time.Now().Add(-time.Hour).UTC()
			saveProfile(t, c)
			trial := filepath.Join(c.state, "trial-start")
			must(t, os.WriteFile(trial, []byte(time.Now().Add(-74*time.Hour).UTC().Format(time.RFC3339)), 0600))
			app := idleApp()
			calls := 0
			app.files.Probe = func(context.Context, guard.Targets) error {
				calls++
				if calls == 2 {
					if len(snapshotForTest(t, c).Summary.Pending) != 1 {
						t.Fatal("missing durable attempt")
					}
					switch mode {
					case "trial":
						must(t, os.Remove(trial))
					case "config":
						now := c
						now.ApplyAfter = time.Time{}
						saveProfile(t, now)
					case "policy":
						must(t, os.WriteFile(c.marker(), []byte(requiredMarker), 0600))
					}
				}
				return nil
			}
			if err := app.execute(ctx, c, []string{"tick", "collect"}); err == nil || calls != 2 {
				t.Fatalf("missed final veto: %v", err)
			}
			a := snapshotForTest(t, c)
			if len(a.Resources) != 1 || a.Summary.Totals.Removed != 0 || len(a.Summary.Pending) != 0 || len(a.Summary.Latest) != 1 || a.Summary.Latest[0].Action != "keep" {
				t.Fatalf("incorrect refusal %+v", a.Summary)
			}
			got, err := os.ReadFile(filepath.Join(r.Path, "data"))
			must(t, err)
			if string(got) != "keep" {
				t.Fatal("removed before final authorization")
			}
		})
	}
}
