//go:build integration

package main

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/ViktorBystrov72/agent-cleanup/internal/guard"
)

func TestRealGOCACHEInPrivateFixture(t *testing.T) {
	p, thread, path := cachePassFixture(t)
	var log bytes.Buffer
	p.out = &log
	p.trim = guard.Checker{Probe: func(context.Context, guard.Targets) error { return nil }}.TrimBBGo
	file := filepath.Join(p.c.home, "answer.go")
	must(t, os.WriteFile(file, []byte("package answer\nconst Value = 42\n"), 0600))
	goTool := filepath.Join(runtime.GOROOT(), "bin", "go")
	cmd := exec.CommandContext(t.Context(), goTool, "build", "-o", filepath.Join(p.c.home, "answer.a"), file)
	cmd.Dir = p.c.home
	cmd.Env = []string{"HOME=" + p.c.home, "PATH=/usr/bin:/bin", "GOCACHE=" + path, "GOTOOLCHAIN=local", "GOPROXY=off", "GOENV=off", "GOWORK=off"}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("building fixture: %v %s", err, out)
	}
	files, err := filepath.Glob(filepath.Join(path, "??", "*-?"))
	must(t, err)
	if len(files) == 0 {
		t.Fatal("no real build entries")
	}
	old := time.Now().Add(-48 * time.Hour)
	must(t, filepath.WalkDir(path, func(name string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		return os.Chtimes(name, old, old)
	}))
	original := filepath.Join(filepath.Dir(path), "notes.md")
	must(t, os.WriteFile(original, []byte("retain"), 0600))
	t.Setenv("GOCACHE", path)
	must(t, p.scan(t.Context(), true))
	if !bytes.Contains(log.Bytes(), []byte("skip "+thread.ID)) {
		t.Fatal(log.String())
	}
	t.Setenv("GOCACHE", "")
	log.Reset()
	must(t, p.scan(t.Context(), false))
	if !bytes.Contains(log.Bytes(), []byte("verified "+thread.ID)) {
		t.Fatal(log.String())
	}
	for _, f := range files {
		_, err := os.Stat(f)
		must(t, err)
	}
	must(t, p.scan(t.Context(), true))
	for _, f := range files {
		if _, err := os.Stat(f); !os.IsNotExist(err) {
			t.Fatalf("entry retained: %s", log.String())
		}
	}
	for _, f := range []string{original, file, path, filepath.Join(path, "README"), filepath.Join(path, "trim.txt"), filepath.Join(path, "ff")} {
		_, err := os.Stat(f)
		must(t, err)
	}
	s, err := p.store.Summary()
	must(t, err)
	if s.Totals.Removed != 1 || len(s.Pending) != 0 {
		t.Fatal(s)
	}
}
