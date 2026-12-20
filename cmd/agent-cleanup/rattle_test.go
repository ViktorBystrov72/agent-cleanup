package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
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

func TestCancelFirstActivationAfterMarker(t *testing.T) {
	c := fixture(t)
	path := filepath.Join(c.home, "candidate")
	must(t, os.WriteFile(path, []byte("candidate"), 0600))
	must(t, withStore(c, func(s *registry.Store) error {
		// Hold the writer lock until the marker exists and cancellation
		// has been requested. No write can commit ahead of the signal.
		db, err := sql.Open("sqlite3", filepath.Join(c.state, "registry.sqlite"))
		must(t, err)
		defer db.Close()
		lock, err := db.Conn(t.Context())
		must(t, err)
		defer lock.Close()
		_, err = lock.ExecContext(t.Context(), "BEGIN IMMEDIATE")
		must(t, err)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		accept := func(context.Context, []byte) error { return nil }
		go func() { done <- activate(ctx, c, s, path, accept) }()
		limit := time.After(3 * time.Second)
		for {
			if required, err := c.required(); required && err == nil {
				break
			}
			select {
			case err := <-done:
				t.Fatalf("activation exited before marker: %v", err)
			case <-limit:
				t.Fatal("marker not created")
			case <-time.After(5 * time.Millisecond):
			}
		}
		cancel()
		_, err = lock.ExecContext(t.Context(), "ROLLBACK")
		must(t, err)
		if err := <-done; err == nil {
			t.Fatal("committed a canceled activation")
		}
		if image, err := s.Native(); err != nil || image != nil {
			t.Fatalf("unexpected active image: %v", err)
		}
		if required, err := c.required(); !required || err != nil {
			t.Fatalf("interrupted setup lost its marker: %v", err)
		}
		if _, err := verifyGate(t.Context(), c, s, accept); err == nil {
			t.Fatal("incomplete activation allowed collection")
		}
		return nil
	}))
}

func TestRattleDigestArguments(t *testing.T) {
	c := fixture(t)
	path := filepath.Join(c.home, "candidate")
	must(t, os.WriteFile(path, []byte("A"), 0600))
	sum := fmt.Sprintf("%x", sha256.Sum256([]byte("A")))
	for name, args := range map[string][]string{
		"missing":   {"--sha256"},
		"empty":     {"--sha256", ""},
		"short":     {"--sha256", sum[:63]},
		"long":      {"--sha256", sum + "00"},
		"nonhex":    {"--sha256", sum[:63] + "g"},
		"space":     {"--sha256", " " + sum},
		"duplicate": {"--sha256", sum, "--sha256", sum},
		"unknown":   {"--digest", sum},
		"extra":     {"--sha256", sum, path},
	} {
		t.Run(name, func(t *testing.T) {
			for _, prefix := range [][]string{{"enable-rattle", path}, {"check-rattle"}} {
				err := execute(t.Context(), c, append(prefix, args...))
				if err == nil || !strings.Contains(strings.ToLower(err.Error()), "sha") || strings.Contains(err.Error(), sum) {
					t.Fatalf("%s: unexpected argument error: %v", prefix[0], err)
				}
			}
		})
	}
	if active, err := c.required(); active || err != nil {
		t.Fatal("invalid arguments changed activation")
	}
}

func TestRattlePinnedSnapshots(t *testing.T) {
	c := fixture(t)
	path := filepath.Join(c.home, "candidate")
	a := fmt.Sprintf("%x", sha256.Sum256([]byte("A")))
	b := fmt.Sprintf("%X", sha256.Sum256([]byte("B")))
	const enabled = "Rattle enabled: 3232 decisions matched\n"
	const enable, check = "enable-rattle", "check-rattle"
	ctx := t.Context()

	// Each invocation opens the registry independently. Both images pass
	// the same policy, but only the requested bytes may reach the verifier.
	var duringVerify func()
	run := func(image, output string, op string, args ...string) error {
		t.Helper()
		var out strings.Builder
		calls := 0
		verify := func(_ context.Context, data []byte) error {
			calls++
			if string(data) != image || image == "" {
				t.Fatalf("%s unexpectedly executed %q", op, data)
			}
			if duringVerify != nil {
				duringVerify()
			}
			return nil
		}
		err := withStore(c, func(s *registry.Store) error {
			return rattleCommand(ctx, c, s, op, args, verify, &out)
		})
		wantCalls := 0
		if image != "" {
			wantCalls = 1
		}
		if (err == nil) != (output != "") || out.String() != output || calls != wantCalls {
			t.Fatalf("%s: output %q, calls %d, error %v", op, out.String(), calls, err)
		}
		if err != nil && (strings.Contains(err.Error(), a) || strings.Contains(err.Error(), b) || strings.Contains(err.Error(), c.home)) {
			t.Fatalf("private data in error: %v", err)
		}
		return err
	}
	run("", "Rattle not configured\n", check)
	run("", "", check, "--sha256", a)
	must(t, os.WriteFile(path, []byte("A"), 0600))
	run("", "", enable, path, "--sha256", b)
	if active, err := c.required(); active || err != nil {
		t.Fatal("unexpected marker")
	}
	run("A", enabled, enable, path)
	run("A", enabled, check)
	marker, err := os.Stat(c.marker())
	must(t, err)
	assertMarker := func() {
		t.Helper()
		current, err := os.Stat(c.marker())
		must(t, err)
		active, err := c.required()
		must(t, err)
		if !active || !os.SameFile(marker, current) || !marker.ModTime().Equal(current.ModTime()) {
			t.Fatal("activation marker changed")
		}
	}
	must(t, os.WriteFile(path, []byte("B"), 0600))
	run("", "", enable, path, "--sha256", a)
	run("", "", check, "--sha256", b)
	run("A", enabled, check, "--sha256", a)

	cancelCtx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ctx, duringVerify = cancelCtx, cancel
	run("B", "", enable, path, "--sha256", b)
	ctx, duringVerify = t.Context(), nil
	run("A", enabled, check, "--sha256", a)
	assertMarker()

	db, err := sql.Open("sqlite3", filepath.Join(c.state, "registry.sqlite"))
	must(t, err)
	defer db.Close()
	execSQL := func(query string) {
		t.Helper()
		_, err := db.Exec(query)
		must(t, err)
	}
	execSQL("CREATE TRIGGER refuse BEFORE INSERT ON native_policy BEGIN SELECT RAISE(ABORT, 'write failure'); END")
	run("B", "", enable, path, "--sha256", b)
	execSQL("DROP TRIGGER refuse")
	run("A", enabled, check, "--sha256", a)
	assertMarker()

	duringVerify = func() { must(t, os.WriteFile(path, []byte("A"), 0600)) }
	run("B", enabled, enable, path, "--sha256", b)
	duringVerify = nil
	assertMarker()
	run("", "", check, "--sha256", a)
	ctx = cancelCtx
	run("", "", check, "--sha256", b)
	ctx = t.Context()
	run("B", enabled, check, "--sha256", b)

	// Corrupt only the digest at commit. Restoring it must reveal
	// the new image even though confirmation failed.
	execSQL("CREATE TRIGGER corrupt AFTER INSERT ON native_policy BEGIN UPDATE native_policy SET digest=x'00'; END")
	err = run("A", "", enable, path, "--sha256", a)
	if !strings.Contains(err.Error(), "check-rattle") {
		t.Fatalf("missing recovery instruction: %v", err)
	}
	run("", "", check, "--sha256", a)
	assertMarker()
	execSQL("DROP TRIGGER corrupt")
	execSQL("UPDATE native_policy SET digest=x'" + a + "'")
	run("A", enabled, check, "--sha256", a)
	execSQL("UPDATE native_policy SET image=x'42'")
	run("", "", check, "--sha256", b)
	assertMarker()
}
