package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ViktorBystrov72/agent-cleanup/internal/registry"
)

func TestPressureAlertTransitions(t *testing.T) {
	c := fixture(t)
	now := time.Now().UTC()
	path := filepath.Join(c.state, "pressure.json")
	count := 0
	for _, tc := range []struct {
		name  string
		free  uint64
		hours int
		want  int
	}{
		{"off", 5 * gib, 0, 0},
		{"threshold", 70 * gib, 0, 0},
		{"low", 70*gib - 1, 0, 1},
		{"not emergency", 40 * gib, 1, 1},
		{"escalation", 40*gib - 1, 1, 2},
		{"unknown", 0, 2, 2},
		{"still low", 20 * gib, 6, 2},
		{"repeat", 20 * gib, 7, 3},
		{"recovered", 100 * gib, 8, 3},
		{"delivery error", 45 * gib, 8, 4},
		{"retry", 45 * gib, 8, 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c.PressureAlerts = tc.name != "off"
			failure := errors.New("unavailable")
			measure := func(string) (uint64, error) {
				if tc.name == "unknown" {
					return 0, failure
				}
				return tc.free, nil
			}
			notify := func(_ context.Context, message string) error {
				count++
				if strings.Contains(message, c.home) || !strings.Contains(message, "No registered") {
					t.Fatal(message)
				}
				if tc.name == "delivery error" {
					return failure
				}
				return nil
			}
			err := recordPressure(t.Context(), c, false, now.Add(time.Duration(tc.hours)*time.Hour), measure, notify)
			if tc.name == "unknown" {
				if !errors.Is(err, failure) {
					t.Fatal(err)
				}
			} else {
				must(t, err)
			}
			if count != tc.want {
				t.Fatalf("sent %d want %d", count, tc.want)
			}
			var p pressureSnapshot
			data, err := os.ReadFile(path)
			must(t, err)
			must(t, json.Unmarshal(data, &p))
			info, err := os.Stat(path)
			must(t, err)
			if info.Mode().Perm() != 0600 || p.Registered == nil || *p.Registered != 0 || p.Observed == nil || *p.Observed != 0 || (p.Free == nil) != (tc.name == "unknown") || p.DeliveryFailed != (tc.name == "delivery error") {
				t.Fatalf("bad snapshot %s", data)
			}
		})
	}
}

func TestWatchdogFailureIsVisible(t *testing.T) {
	c := fixture(t)
	past := time.Now().Add(-96 * time.Hour)
	c.ApplyAfter = past
	b, err := json.Marshal(c)
	must(t, err)
	must(t, os.WriteFile(c.file, b, 0600))
	must(t, c.beginTrial(past))
	must(t, os.WriteFile(c.marker(), []byte(requiredMarker), 0600))
	if err = execute(t.Context(), c, []string{"tick", "watchdog"}); err == nil {
		t.Fatal("gate failure lost")
	}
	b, err = os.ReadFile(filepath.Join(c.state, "pressure.json"))
	must(t, err)
	var p pressureSnapshot
	must(t, json.Unmarshal(b, &p))
	if !p.Failed || !p.Automatic || p.Free == nil {
		t.Fatalf("invalid failure record: %s", b)
	}
}

func TestPromptAdvice(t *testing.T) {
	c := fixture(t)
	var b bytes.Buffer
	must(t, promptAdvice(c, 0, &b))
	c.PressureAlerts = true
	must(t, promptAdvice(c, 70*gib, &b))
	if b.Len() != 0 {
		t.Fatal("unexpected advice")
	}
	must(t, promptAdvice(c, 70*gib-1, &b))
	if !json.Valid(b.Bytes()) || !strings.Contains(b.String(), "GOCACHE") || strings.Contains(b.String(), c.home) {
		t.Fatal(b.String())
	}
	b.Reset()
	root := c.Roots[0]
	must(t, os.Rename(root, root+".old"))
	must(t, os.MkdirAll(c.BBHome, 0700))
	must(t, os.Symlink(c.BBHome, root))
	must(t, promptAdvice(c, 0, &b))
	if b.Len() != 0 {
		t.Fatal("unsafe managed root")
	}
}

func TestHookAdviceIsConstant(t *testing.T) {
	c := fixture(t)
	c.PressureAlerts = true
	s, err := registry.Open(filepath.Join(c.state, "registry.sqlite"))
	must(t, err)
	defer s.Close()
	var expected bytes.Buffer
	must(t, promptAdvice(c, 0, &expected))
	if expected.Len() == 0 {
		t.Fatal("missing guidance")
	}
	measure := func(string) (uint64, error) { return 0, nil }
	for _, agent := range []string{"codex", "claude", "other"} {
		for _, event := range []string{"SessionStart", "UserPromptSubmit", "Stop"} {
			var got bytes.Buffer
			body := strings.NewReader(`{"session_id":"private99","prompt":"secret","cwd":"/hidden/$(false);!"}`)
			must(t, hookWithPressure(t.Context(), c, s, []string{agent, event}, body, time.Now(), measure, &got))
			if agent != "other" && event == "UserPromptSubmit" {
				if !bytes.Equal(got.Bytes(), expected.Bytes()) {
					t.Fatal("hook included untrusted input or omitted advice")
				}
			} else if got.Len() != 0 {
				t.Fatal("unexpected hook output")
			}
		}
	}
}
