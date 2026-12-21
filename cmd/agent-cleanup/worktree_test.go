package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ViktorBystrov72/agent-cleanup/internal/guard"
	"github.com/ViktorBystrov72/agent-cleanup/internal/inventory"
	"github.com/ViktorBystrov72/agent-cleanup/internal/merge"
	"github.com/ViktorBystrov72/agent-cleanup/internal/model"
	"github.com/ViktorBystrov72/agent-cleanup/internal/registry"
)

func idleApp() application {
	return application{files: guard.Checker{Probe: func(ctx context.Context, _ guard.Targets) error {
		return ctx.Err()
	}}}
}

func saveProfile(t *testing.T, c config) {
	t.Helper()
	b, err := json.Marshal(c)
	must(t, err)
	must(t, os.WriteFile(c.file, b, 0600))
	must(t, c.load())
}

func gitCmd(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "git", append([]string{"-C", dir, "-c", "core.hooksPath=/dev/null", "-c", "user.name=Test", "-c", "user.email=test@example.invalid"}, args...)...)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_ALLOW_PROTOCOL="}
	b, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, b)
	}
	return strings.TrimSpace(string(b))
}

func treeFixture(t *testing.T) (config, string, string) {
	t.Helper()
	c := fixture(t)
	c.DiscoverRequests = true
	c.Inventory = []inventory.Root{{Path: c.Roots[0], Kind: "worktree"}}
	c.Hosts = map[string]credential{"github.com": {}}
	saveProfile(t, c)
	main := filepath.Join(c.home, "primary")
	gitCmd(t, c.home, "init", "-b", "main", main)
	gitCmd(t, main, "remote", "add", "origin", "git@github.com:org/example.git")
	gitCmd(t, main, "commit", "--allow-empty", "-m", "base")
	return c, main, filepath.Join(c.Roots[0], "linked")
}

func snapshotForTest(t *testing.T, c config) model.Activity {
	t.Helper()
	a, err := activity(t.Context(), c, "")
	must(t, err)
	return a
}

type pullTransport func(*http.Request) (*http.Response, error)

func (f pullTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func mockPull(t *testing.T, sha string) *atomic.Int32 {
	t.Helper()
	previous := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = previous })
	var calls atomic.Int32
	http.DefaultTransport = pullTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "api.github.com" || r.Method != http.MethodGet || r.Header.Get("Authorization") != "" {
			return nil, errors.New("unexpected provider or method")
		}
		body := fmt.Sprintf(`{"number":17,"state":"closed","merged":true,"head":{"ref":"feature","sha":%q,"repo":{"full_name":"org/example"}},"base":{"ref":"main","repo":{"full_name":"org/example"}}}`, sha)
		switch r.URL.Path {
		case "/repos/org/example/pulls":
			if r.URL.Query().Get("head") != "org:feature" {
				return nil, errors.New("unexpected branch")
			}
			body = "[" + body + "]"
		case "/repos/org/example/pulls/17":
			calls.Add(1)
		default:
			return nil, errors.New("unexpected path")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	return &calls
}

func TestAutomaticCheckoutLifecycle(t *testing.T) {
	c, main, path := treeFixture(t)
	ctx := t.Context()
	create := []string{"worktree", "--agent", "codex", "--task", "task", "--session", "codex:one", "--target", "main", main, path, "feature", "main"}
	must(t, idleApp().execute(ctx, c, create))
	a := snapshotForTest(t, c)
	if len(a.Resources) != 1 || len(a.Observations) != 1 || a.Resources[0].SHA != "" || !a.Resources[0].AutoMerge || a.Observations[0].Agent != "codex" {
		t.Fatal("creation was not recorded")
	}
	gitCmd(t, path, "commit", "--allow-empty", "-m", "final")
	sha := gitCmd(t, path, "rev-parse", "HEAD")
	details := mockPull(t, sha)
	must(t, idleApp().execute(ctx, c, []string{"after-merge", "--apply"}))
	a = snapshotForTest(t, c)
	if a.Observations[0].State != "merged" || a.Summary.Latest[0].Reason != "session not finished" || details.Load() != 0 {
		t.Fatal("early provider result used")
	}
	must(t, withStore(c, func(s *registry.Store) error {
		return hook(ctx, c, s, []string{"codex", "SessionEnd"}, strings.NewReader(`{"session_id":"one"}`), time.Now().UTC())
	}))
	must(t, idleApp().execute(ctx, c, []string{"collect", "--apply"}))
	a = snapshotForTest(t, c)
	if a.Resources[0].SHA != sha || a.Summary.Latest[0].Action != "keep" || details.Load() != 0 {
		t.Fatal("pre-finish result authorized cleanup")
	}
	must(t, os.WriteFile(filepath.Join(path, "untracked"), []byte("keep"), 0600))
	must(t, idleApp().execute(ctx, c, []string{"after-merge", "--apply"}))
	if a = snapshotForTest(t, c); len(a.Summary.Pending) != 0 || a.Summary.Latest[0].Action != "keep" || details.Load() != 0 {
		t.Fatal("dirty checkout was not retained")
	}
	must(t, os.Remove(filepath.Join(path, "untracked")))
	must(t, idleApp().execute(ctx, c, []string{"after-merge"}))
	if a = snapshotForTest(t, c); a.Summary.Latest[0].Action != "plan" || a.Summary.Totals.Removed != 0 {
		t.Fatalf("unexpected preview: %+v", a.Summary)
	}
	must(t, idleApp().execute(ctx, c, []string{"after-merge", "--apply"}))
	a = snapshotForTest(t, c)
	if len(a.Resources) != 0 || len(a.Observations) != 0 || len(a.Summary.Pending) != 0 ||
		a.Summary.Totals.Removed != 1 || a.Summary.Totals.UnknownAllocated != 0 || details.Load() != 2 {
		t.Fatalf("worktree not verified and collected: %+v", a.Summary)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) || gitCmd(t, main, "rev-parse", "feature") != sha {
		t.Fatal("expected checkout removed and branch preserved")
	}
}

func TestFrozenRevisionAndProtectedAdministration(t *testing.T) {
	c, main, path := treeFixture(t)
	ctx := t.Context()
	gitCmd(t, main, "worktree", "add", "-b", "feature", path)
	reg := []string{"register", "--id", "one", "--task", "a", "--session", "owner", "--target", "main", "--kind", "worktree", "--path", path}
	for _, protected := range []string{gitCmd(t, path, "rev-parse", "--git-dir"), filepath.Join(main, ".git")} {
		c.BBHome = protected
		saveProfile(t, c)
		for _, options := range [][]string{{"--auto-merge"}, {"--merge", "https://github.com/org/example/pull/17"}} {
			if execute(ctx, c, append(reg, options...)) == nil {
				t.Fatal("registered protected Git metadata")
			}
		}
	}
	c.BBHome = defaults(c.home).BBHome
	saveProfile(t, c)
	must(t, execute(ctx, c, append(reg, "--auto-merge")))
	gitCmd(t, path, "branch", "-m", "different")
	if execute(ctx, c, []string{"finish", "owner"}) == nil || !snapshotForTest(t, c).Resources[0].Finished.IsZero() {
		t.Fatal("wrong branch at finish")
	}
	gitCmd(t, path, "branch", "-m", "feature")
	must(t, execute(ctx, c, []string{"finish", "owner"}))
	sha := gitCmd(t, path, "rev-parse", "HEAD")
	gitCmd(t, path, "commit", "--allow-empty", "-m", "other")
	must(t, execute(ctx, c, []string{"finish", "owner"}))
	mockPull(t, gitCmd(t, path, "rev-parse", "HEAD"))
	must(t, execute(ctx, c, []string{"after-merge", "--apply"}))
	a := snapshotForTest(t, c)
	if len(a.Resources) != 1 || a.Resources[0].SHA != sha || a.Summary.Latest[0].Action != "keep" || a.Observations[0].State != "merged" {
		t.Fatal("repeated finish changed authorization")
	}
}

func TestImportAndLateRequest(t *testing.T) {
	c, main, path := treeFixture(t)
	ctx := t.Context()
	gitCmd(t, main, "worktree", "add", "-b", "task/DEMO-42", path)
	must(t, execute(ctx, c, []string{"sync", "--worktrees-only", "--local-only"}))
	a := snapshotForTest(t, c)
	if len(a.Resources) != 0 || len(a.Observations) != 1 || a.Observations[0].Task != "DEMO-42" || a.Observations[0].State != "queued" {
		t.Fatal("existing checkout silently authorized or missing")
	}
	for _, state := range []string{"none", "open", "merged"} {
		must(t, resolve(ctx, c, 1, func(context.Context, model.Observation, map[string]string) (merge.Match, error) {
			if state == "none" {
				return merge.Match{State: state}, nil
			}
			return merge.Match{URL: "https://github.com/org/example/pull/17", Target: "main", State: state}, nil
		}))
		must(t, execute(ctx, c, []string{"sync", "--local-only"}))
		a = snapshotForTest(t, c)
		if len(a.Observations) != 1 || a.Observations[0].State != state || len(a.Resources) != 0 {
			t.Fatal("same-HEAD retry or idempotence failed")
		}
	}
	must(t, execute(ctx, c, []string{"collect", "--apply"}))
	must(t, execute(ctx, c, []string{"link", "--task", "corrected", "--target", "next", path}))
	must(t, execute(ctx, c, []string{"sync", "--local-only"}))
	o := snapshotForTest(t, c).Observations[0]
	if o.Task != "corrected" || o.State != "queued" || o.ExpectedTarget != "next" || o.MergeURL != "" {
		t.Fatal("manual association lost or old match trusted")
	}
	must(t, execute(ctx, c, []string{"link", "--clear", path}))
	if o = snapshotForTest(t, c).Observations[0]; o.Task != "DEMO-42" || o.ExpectedTarget != "" {
		t.Fatal("manual association did not clear")
	}
	gitCmd(t, main, "worktree", "remove", path)
	must(t, execute(ctx, c, []string{"sync", "--local-only"}))
	if len(snapshotForTest(t, c).Observations) != 0 {
		t.Fatal("vanished worktree still listed")
	}
}

func TestScheduledRevalidationAndIndependentHooks(t *testing.T) {
	for _, stage := range []string{"discovery", "detail", "host", "trial"} {
		t.Run(stage, func(t *testing.T) {
			c, main, path := treeFixture(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			c.ApplyAfter = time.Now().Add(-time.Hour).UTC()
			saveProfile(t, c)
			trial := filepath.Join(c.state, "trial-start")
			must(t, os.WriteFile(trial, []byte(time.Now().Add(-74*time.Hour).UTC().Format(time.RFC3339)), 0600))
			must(t, execute(ctx, c, []string{"worktree", "--task", "example", "--session", "owner", "--target", "main", main, path, "feature", "main"}))
			must(t, execute(ctx, c, []string{"finish", "owner"}))
			sha := gitCmd(t, path, "rev-parse", "HEAD")
			mockPull(t, sha)
			previous := http.DefaultTransport
			entered, resume := make(chan struct{}), make(chan struct{})
			var once sync.Once
			var sent atomic.Int32
			http.DefaultTransport = pullTransport(func(req *http.Request) (*http.Response, error) {
				sent.Add(1)
				isDetail := strings.HasSuffix(req.URL.Path, "/17")
				if isDetail == (stage != "discovery") {
					once.Do(func() {
						close(entered)
						select {
						case <-resume:
						case <-ctx.Done():
						}
					})
				}
				return previous.RoundTrip(req)
			})
			done := make(chan struct{})
			var err error
			go func() {
				defer close(done)
				err = idleApp().execute(ctx, c, []string{"tick", "merges"})
			}()
			defer func() { cancel(); <-done }()
			select {
			case <-entered:
			case <-done:
				t.Fatalf("did not enter provider check: %v", err)
			case <-time.After(10 * time.Second):
				t.Fatal("timed out waiting for provider")
			}
			// A different session must be able to register and renew while
			// the provider is stalled, including the last detail check.
			job := filepath.Join(c.Roots[0], "cache")
			must(t, os.Mkdir(job, 0700))
			must(t, execute(ctx, c, []string{"register", "--kind", "cache", "--id", "other", "--path", job, "--task", "other", "--session", "active"}))
			for _, cmd := range [][]string{{"renew", "active"}, {"touch", "other"}, {"finish", "active"}} {
				must(t, execute(ctx, c, cmd))
			}
			changed := c
			switch stage {
			case "discovery":
				changed.ApplyAfter = time.Time{}
				saveProfile(t, changed)
			case "detail":
				changed.Protected = []string{main}
				saveProfile(t, changed)
			case "host":
				changed.Hosts = nil
				saveProfile(t, changed)
			case "trial":
				must(t, os.Remove(trial))
			}
			close(resume)
			<-done
			want := int32(2)
			if stage == "discovery" {
				want = 1
			}
			if sent.Load() != want {
				t.Fatalf("extra requests after revocation: got %d, expected %d", sent.Load(), want)
			}
			if err == nil || (!strings.Contains(err.Error(), "configuration changed") && !strings.Contains(err.Error(), "no longer enabled")) {
				t.Fatalf("did not cancel changed opt-in: %v", err)
			}
			a := snapshotForTest(t, c)
			if len(a.Summary.Pending) != 0 || a.Summary.Totals.Removed != 0 || len(a.Resources) != 2 || gitCmd(t, path, "rev-parse", "HEAD") != sha {
				t.Fatal("changed configuration did not preserve checkout")
			}
		})
	}
}

func TestManualCheckoutWithQuotedOriginAndProtectedAlias(t *testing.T) {
	c, main, path := treeFixture(t)
	ctx := t.Context()
	gitCmd(t, main, "worktree", "add", "-b", "feature", path)
	c.Inventory = nil
	configFile := filepath.Join(main, ".git", "config")
	data, err := os.ReadFile(configFile)
	must(t, err)
	cfg := strings.Replace(string(data), `[remote "origin"]`, `[Remote "origin"]`, 1)
	cfg = strings.Replace(cfg, "git@github.com:org/example.git", `"git@github.com:org/example.git"`, 1)
	must(t, os.WriteFile(configFile, []byte(cfg), 0600))
	alias := filepath.Join(c.home, "external")
	must(t, os.Symlink(filepath.Join(main, ".git"), alias))
	c.BBHome = alias
	saveProfile(t, c)
	args := []string{"register", "--task", "task", "--session", "owner", "--kind", "worktree", "--path", path, "--merge", "https://github.com/org/example/pull/17", "--target", "main"}
	if err := execute(ctx, c, args); err == nil {
		t.Fatal("protected repository registered via physical path")
	}
	c.BBHome = defaults(c.home).BBHome
	saveProfile(t, c)
	must(t, execute(ctx, c, args))
	a := snapshotForTest(t, c)
	if len(a.Observations) != 0 || len(a.Resources) != 1 || a.Resources[0].Origin != "git@github.com:org/example.git" {
		t.Fatal("manual registration regressed")
	}
}
