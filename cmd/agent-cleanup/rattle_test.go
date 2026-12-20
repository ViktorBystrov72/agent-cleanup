package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ViktorBystrov72/agent-cleanup/internal/model"
	"github.com/ViktorBystrov72/agent-cleanup/internal/policy"
	"github.com/ViktorBystrov72/agent-cleanup/internal/registry"
)

func TestPolicyActivation(t *testing.T) {
	c := fixture(t)
	ctx := t.Context()
	path := filepath.Join(c.home, "candidate")
	must(t, os.WriteFile(path, []byte("original"), 0600))
	accept := func(context.Context, []byte) error { return nil }
	reject := func(context.Context, []byte) error { return errors.New("mismatch") }
	must(t, withStore(c, func(s *registry.Store) error {
		if active, err := verifyGate(ctx, c, s, reject); active || err != nil {
			t.Fatal("unexpected activation")
		}
		if activate(ctx, c, s, path, reject) == nil {
			t.Fatal("unverified activation")
		}
		if active, err := c.required(); err != nil || active {
			t.Fatal("stale marker")
		}
		must(t, activate(ctx, c, s, path, func(_ context.Context, data []byte) error {
			if string(data) != "original" {
				t.Fatal("unexpected image")
			}
			return os.WriteFile(path, []byte("replacement"), 0600)
		}))
		if activate(ctx, c, s, path, reject) == nil {
			t.Fatal("accepted mismatched replacement")
		}
		if active, err := verifyGate(ctx, c, s, func(_ context.Context, data []byte) error {
			if string(data) != "original" {
				t.Fatal("installed unverified data")
			}
			return nil
		}); !active || err != nil {
			t.Fatal("lost original policy")
		}
		if _, err := verifyGate(ctx, c, s, reject); err == nil {
			t.Fatal("ignored mismatch")
		}
		must(t, os.Remove(c.marker()))
		if _, err := verifyGate(ctx, c, s, accept); err == nil {
			t.Fatal("lost marker allowed collection")
		}
		must(t, os.WriteFile(c.marker(), []byte("broken"), 0600))
		if _, err := verifyGate(ctx, c, s, accept); err == nil {
			t.Fatal("bad marker allowed collection")
		}
		return nil
	}))
}

func TestGateBlocksEveryApply(t *testing.T) {
	c := fixture(t)
	ctx := t.Context()
	past := time.Now().Add(-96 * time.Hour)
	c.ApplyAfter = past
	b, err := json.Marshal(c)
	must(t, err)
	must(t, os.WriteFile(c.file, b, 0600))
	must(t, c.beginTrial(past))
	must(t, os.WriteFile(c.marker(), []byte(requiredMarker), 0600))
	for _, args := range [][]string{
		{"run", "unit", "--", "sh", "-c", `touch "$TMPDIR/evidence"`},
		{"collect", "--apply"}, {"after-merge", "--apply"},
		{"tick", "merges"}, {"tick", "watchdog"}, {"tick", "collect"}, {"check-rattle"}, {"doctor"},
	} {
		if err := execute(ctx, c, args); err == nil || !strings.Contains(err.Error(), "incomplete Rattle activation") {
			t.Fatalf("%v skipped gate: %v", args, err)
		}
	}
	must(t, execute(ctx, c, []string{"collect"}))
	must(t, withStore(c, func(s *registry.Store) error {
		rows, err := s.List()
		must(t, err)
		if len(rows) != 1 || rows[0].Finished.IsZero() {
			t.Fatal("lost job")
		}
		_, err = os.Stat(filepath.Join(rows[0].Path, "evidence"))
		return err
	}))
	t.Setenv("PATH", c.home)
	must(t, os.MkdirAll(c.BBHome, 0700))
	must(t, execute(ctx, c, []string{"audit"}))
	must(t, os.Remove(c.file))
	if execute(ctx, c, []string{"collect", "--apply"}) == nil {
		t.Fatal("missing configuration")
	}
	must(t, execute(ctx, c, []string{"tick", "audit"}))
	report, err := os.ReadFile(c.report())
	must(t, err)
	if !strings.Contains(string(report), "Configuration unavailable") {
		t.Fatal("unmarked fallback audit")
	}
}

func TestPressureInputs(t *testing.T) {
	c := fixture(t)
	now := time.Now()
	for free, want := range map[uint64]string{40*gib - 1: "emergency", 40 * gib: "low", 100 * gib: "normal", ^uint64(0): "normal"} {
		input := tierInput(free)
		if tier, ok := policy.Decide(input, true, true, false, true, false); tier != want || ok || input > 100 {
			t.Fatalf("unexpected policy for %d bytes", free)
		}
		r := model.Resource{Identity: "1:1", Path: filepath.Join(c.Roots[0], "module"), Kind: "go-module", Created: now, Finished: now, LastUsed: now.Add(-72*time.Hour + time.Nanosecond)}
		must(t, os.MkdirAll(r.Path, 0700))
		if err := eligible(c, r, now, free); err == nil || !strings.Contains(err.Error(), "retention") {
			t.Fatal("lost retention rule")
		}
		r.Kind = "scratch"
		r.Shared = true
		if eligible(c, r, now, free) == nil {
			t.Fatal("shared resource accepted")
		}
		r.Shared = false
		r.Path = filepath.Join(c.BBHome, "thread-storage", "example")
		if eligible(c, r, now, free) == nil {
			t.Fatal("BB resource accepted")
		}
	}
}
