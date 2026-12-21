package audit

import (
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ViktorBystrov72/agent-cleanup/internal/model"
)

func activityText(t *testing.T, a model.Activity) string {
	t.Helper()
	var b strings.Builder
	check(t, WriteActivity(&b, a))
	return b.String()
}

func TestActivityInventory(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "tree")
	other := path + "-other"
	const request = "https://git.example/team/repo/-/merge_requests/12"
	a := model.Activity{
		Resources: []model.Resource{
			{Path: path, Identity: "current", Kind: "task-worktree", Agent: "owner", Task: "task", MergeURL: request, Shared: true},
			{Path: other, Identity: "old", Task: "wrong-task"},
			{Path: other + "-prefix", Identity: "next", Task: "wrong-task"},
		},
		Observations: []model.Observation{
			{Path: other, Identity: "next", Kind: "worktree", Allocated: -1, Agent: "one", Evidence: "hook", State: "unavailable", Issue: "unverified"},
			{Path: path, Identity: "current", Kind: "worktree", Allocated: -1, State: "open", MergeURL: request},
			{Kind: "cache", Path: filepath.Join(root, "missing"), Agent: "cleared-agent", Allocated: 20},
			{Kind: "cache", Path: filepath.Join(root, "stale"), Stale: true, Agent: "former-agent", Evidence: "bb", Allocated: 23456},
			{Kind: "build", Path: filepath.Join(root, "build"), Agent: "multiple", Evidence: "multiple", Allocated: 14},
		},
	}
	for i := range 1000 {
		a.Observations = append(a.Observations, model.Observation{Kind: "go-module", Root: root, Path: filepath.Join(root, fmt.Sprintf("hidden-module-%d", i)), Allocated: 2})
	}
	got := activityText(t, a)
	for _, want := range []string{
		"| `worktree` | 2 | 1 | 1 | 1 | 0 | 0 | 2 |",
		"| shared (kept) `owner` | `task` | `" + request + "` | `open`",
		"| unregistered | unknown | unknown | `unavailable` | `one` | `hook` | `unverified`",
		"| `one` | `hook` | 1 |", "| `multiple` | `multiple` | 1 |",
		"| `unknown` | `unknown` | 1 | 20 | 0 |", "| `stale` | `stale` | 1 | 0 | 1 |",
		"| `go-module` | 1000 | 0 | 1000 | 1000 | 0 | 2000 | 0 |",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in %s", want, got)
		}
	}
	for _, bad := range []string{"wrong-task", "hidden-module", "former-agent", "cleared-agent", "23456"} {
		if strings.Contains(got, bad) {
			t.Fatal(bad)
		}
	}
	slices.Reverse(a.Observations)
	if activityText(t, a) != got {
		t.Fatal("inventory order changed the report")
	}
}

func TestActivityOutcomes(t *testing.T) {
	a := model.Activity{Summary: model.Summary{
		Totals:  model.Totals{Removed: 3, Allocated: 100, Recovered: 42, UnknownAllocated: 1, UnknownRecovered: 2},
		Pending: []model.Outcome{{Resource: "pending-id", Action: "attempt", Allocated: -1, Recovered: -1}},
		Latest:  []model.Outcome{{Resource: "kept-id", Kind: "cache", Action: "keep", Reason: "active lease", Recorded: time.Unix(1000, 0), Allocated: 26, Recovered: -1}},
	}}
	got := activityText(t, a)
	for _, want := range []string{"Confirmed removals: 3", "Reasons for keeping resources", "`active lease` (1)", "100 bytes (1 unknown)", "42 bytes (2 unknown)", "uncertain and never counted", "pending-id", "1970-01-01T00:16:40Z", "kept-id", "`keep` | `active lease` | 26 | unknown"} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in %s", want, got)
		}
	}
}

func TestActivityEmbeddedAndHostileMarkdown(t *testing.T) {
	opts, _, _ := fixture(t)
	hostile := "`|\n## BB threads\n\n![x](https://example.invalid) <img>\r\x1b\u202e"
	tree := auditTree(t, filepath.Join(filepath.Dir(opts.BBHome), "external"), hostile)
	file(t, filepath.Join(opts.BBHome, "child|\n## BB threads\n\n`<img>"), "fixture")
	a := model.Activity{Warnings: []string{hostile}, Observations: []model.Observation{{Kind: "worktree", Path: tree.Path, Root: tree.Root, Identity: tree.Identity, Allocated: -1, Task: hostile, Agent: hostile, Evidence: "cli", MergeURL: "https://" + url.UserPassword("user", "hidden-marker").String() + "@git.example/team/repo/pull/1", Origin: "hidden-marker"}}, Summary: model.Summary{Latest: []model.Outcome{{Resource: hostile, Reason: hostile}}}}
	for _, raw := range []string{"javascript:alert(1)", "https://git.example/a/b/pull/1?hidden-marker", "https://git.example/a/b/pull/1#hidden-marker", hostile} {
		if requestText(raw) != "unknown" {
			t.Fatal("unsafe request displayed")
		}
	}
	if requestText("https://github.com/team/repo/pull/3") == "unknown" {
		t.Fatal("valid request hidden")
	}
	if strings.Contains(report(t, opts), "## Cleanup activity") {
		t.Fatal("unexpected activity")
	}
	opts.Activity = &a
	standalone := activityText(t, a)
	got := report(t, opts)
	if !strings.Contains(got, standalone+"\n"+heading+"\n") || strings.Count(got, heading+"\n") != 1 {
		t.Fatal(got)
	}
	for _, bad := range []string{"<img>", "![", "hidden-marker", "\r", "\x1b", "\u202e", "`|"} {
		if strings.Contains(got, bad) {
			t.Fatal(got)
		}
	}
	file(t, filepath.Join(os.Getenv("PAGES"), "0"), "null")
	if got := report(t, opts); !strings.Contains(got, "| thr_a |") || !strings.Contains(got, "STALE") {
		t.Fatal(got)
	}
}

type failedActivityWriter struct{ err error }

func (w failedActivityWriter) Write([]byte) (int, error) { return 0, w.err }

func TestActivityWriteError(t *testing.T) {
	failure := errors.New("fixture failure")
	if err := WriteActivity(failedActivityWriter{failure}, model.Activity{}); !errors.Is(err, failure) {
		t.Fatal(err)
	}
	if err := WriteActivity(failedActivityWriter{}, model.Activity{}); !errors.Is(err, io.ErrShortWrite) {
		t.Fatal(err)
	}
}

func TestQuickWorktreeSizes(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	check(t, err)
	tree := auditTree(t, root, "tree")
	stale := auditTree(t, root, "stale")
	stale.Stale, stale.Allocated = true, 123456
	got := activityText(t, model.Activity{Observations: []model.Observation{tree, stale}})
	for _, want := range []string{"| Last check (UTC) | Allocated bytes |", "| `demo` | `hook` | 1 | 0 | 1 |", "| `demo` | `hook` | - | unknown | unknown | unknown |", "| `stale` | `stale` | - | unknown | unknown | unknown |"} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in %s", want, got)
		}
	}
}
