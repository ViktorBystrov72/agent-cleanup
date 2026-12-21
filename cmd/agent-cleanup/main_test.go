package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ViktorBystrov72/agent-cleanup/internal/model"
	"github.com/ViktorBystrov72/agent-cleanup/internal/registry"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func fixture(t *testing.T) config {
	t.Helper()
	home, err := filepath.EvalSymlinks(t.TempDir())
	must(t, err)
	t.Setenv("HOME", home)
	c := defaults(home)
	must(t, execute(t.Context(), c, []string{"init"}))
	must(t, c.load())
	return c
}

func TestRunLifecycle(t *testing.T) {
	c := fixture(t)
	ctx := t.Context()
	must(t, execute(ctx, c, []string{"run", "example", "--", "sh", "-c", `echo proof > "$TMPDIR/file"`}))
	var r model.Resource
	must(t, withStore(c, func(s *registry.Store) error {
		rows, err := s.List()
		must(t, err)
		if len(rows) != 1 || rows[0].Finished.IsZero() || rows[0].Failed {
			t.Fatal("missing finish")
		}
		r = rows[0]
		return nil
	}))
	for _, args := range [][]string{{"collect"}, {"tick", "collect"}, {"after-merge", "--apply"}, {"doctor"}, {"status"}} {
		must(t, execute(ctx, c, args))
		_, err := os.Stat(filepath.Join(r.Path, "file"))
		must(t, err)
	}
	if runtime.GOOS == "darwin" {
		must(t, execute(ctx, c, []string{"collect", "--apply"}))
		if _, err := os.Stat(r.Path); !os.IsNotExist(err) {
			t.Fatal("isolated resource not collected")
		}
		must(t, execute(ctx, c, []string{"collect", "--apply"}))
	}
}

func TestSessionEvents(t *testing.T) {
	c := fixture(t)
	p := filepath.Join(c.Roots[0], "output")
	must(t, os.Mkdir(p, 0700))
	args := []string{"register", "--task", "task", "--session", "codex:abc", "--agent", "codex", "--path", p, "--kind", "test", "--id", "example"}
	must(t, execute(t.Context(), c, args))
	must(t, withStore(c, func(s *registry.Store) error {
		for _, event := range []string{"SessionStart", "UserPromptSubmit", "Stop", "SessionEnd"} {
			now := time.Now().UTC()
			must(t, hook(t.Context(), c, s, []string{"codex", event}, strings.NewReader(`{"session_id":"abc","input":"ignored"}`), now))
			rows, err := s.List()
			must(t, err)
			if len(rows) != 1 || rows[0].Finished.IsZero() == (event == "SessionEnd") {
				t.Fatalf("unexpected state on %s", event)
			}
		}
		if err := hook(t.Context(), c, s, []string{"codex", "SessionEnd"}, strings.NewReader("{}"), time.Now()); err == nil {
			t.Fatal("missing session")
		}
		return nil
	}))
}

func TestRetentionAndProbation(t *testing.T) {
	c := fixture(t)
	now := time.Now().UTC().Truncate(time.Second)
	r := model.Resource{Identity: "1:2", Path: filepath.Join(c.Roots[0], "file"), Kind: "log", Failed: true, Created: now, Finished: now}
	if eligible(c, r, now.Add(24*time.Hour-time.Second), 0) == nil {
		t.Fatal("early log removal")
	}
	must(t, eligible(c, r, now.Add(24*time.Hour), 0))
	r.Kind = "task-worktree"
	if eligible(c, r, now, 0) == nil {
		t.Fatal("task unfinished")
	}
	r.Completed = now
	must(t, eligible(c, r, now, 0))
	r.Path = filepath.Join(c.BBHome, "thread-storage", "example")
	if eligible(c, r, now, 0) == nil {
		t.Fatal("protected path")
	}
	c.ApplyAfter = now
	if c.automatic(now.Add(100 * time.Hour)) {
		t.Fatal("missing trial start")
	}
	must(t, c.beginTrial(now))
	if c.automatic(now.Add(72*time.Hour-time.Second)) || !c.automatic(now.Add(72*time.Hour)) {
		t.Fatal("wrong probation")
	}
	c.ApplyAfter = time.Time{}
	if c.automatic(now.Add(100 * time.Hour)) {
		t.Fatal("missing activation")
	}
}

func TestInvalidConfigurationAndArguments(t *testing.T) {
	c := fixture(t)
	for _, args := range [][]string{{"collect", "--force"}, {"finish", ""}, {"run", "x"}, {"tick", "unknown"}, {"install", "--force"}, {"register", "--kind", "scratch", "--path", c.home, "--task", "t", "--session", "s"}} {
		if execute(context.Background(), c, args) == nil {
			t.Fatalf("accepted %v", args)
		}
	}
	c.Roots = append(c.Roots, c.BBHome)
	data, err := json.Marshal(c)
	must(t, err)
	must(t, os.WriteFile(c.file, data, 0600))
	if c.load() == nil {
		t.Fatal("managed BB root")
	}
}

func TestCredentialsAreReadAsData(t *testing.T) {
	c := fixture(t)
	file := filepath.Join(c.state, "attributes")
	must(t, os.WriteFile(file, []byte("OTHER=ignore\nNAME='$(false)'\n"), 0600))
	t.Setenv("NAME", "")
	c.Hosts = map[string]credential{"example.org": {Env: "NAME", File: file}}
	if c.tokens()["example.org"] != "$(false)" {
		t.Fatal("expected literal value")
	}
}

func TestOverlappingJobs(t *testing.T) {
	dir := t.TempDir()
	first, err := lock(dir, "collector")
	must(t, err)
	began := time.Now()
	released := make(chan error, 1)
	go func() { time.Sleep(150 * time.Millisecond); released <- first.Close() }()
	second, err := lock(dir, "collector")
	must(t, err)
	defer second.Close()
	if time.Since(began) < 140*time.Millisecond {
		t.Fatal("second job did not wait")
	}
	must(t, <-released)
}
