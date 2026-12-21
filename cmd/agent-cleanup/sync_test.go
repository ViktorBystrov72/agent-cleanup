package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ViktorBystrov72/agent-cleanup/internal/inventory"
	"github.com/ViktorBystrov72/agent-cleanup/internal/merge"
	"github.com/ViktorBystrov72/agent-cleanup/internal/model"
	"github.com/ViktorBystrov72/agent-cleanup/internal/registry"
)

func TestDiscardDelayedResponses(t *testing.T) {
	for _, change := range []string{"branch", "origin", "target", "checkout", "head", "owner"} {
		t.Run(change, func(t *testing.T) {
			c, primary, path := treeFixture(t)
			ctx := t.Context()
			must(t, execute(ctx, c, []string{"worktree", primary, path, "topic", "main"}))
			o := snapshotForTest(t, c).Observations[0]
			if o.Agent != "cli" || o.Evidence != "cli" || o.State != "queued" {
				t.Fatal("immediate observation missing")
			}
			// Hold the provider response while the checkout or the association
			// changes. A foreground write must not wait for provider discovery.
			started, release := make(chan struct{}), make(chan struct{})
			done := make(chan error, 1)
			go func() {
				done <- resolve(ctx, c, 1, func(ctx context.Context, tree model.Observation, _ map[string]string) (merge.Match, error) {
					close(started)
					select {
					case <-release:
					case <-ctx.Done():
						return merge.Match{}, ctx.Err()
					}
					return merge.Match{URL: "https://github.com/org/example/pull/7", State: "merged", Target: "main"}, nil
				})
			}()
			select {
			case <-started:
			case err := <-done:
				t.Fatalf("missing provider call: %v", err)
			case <-time.After(5 * time.Second):
				t.Fatal("timed out")
			}
			switch change {
			case "branch":
				gitCmd(t, path, "branch", "-m", "renamed")
			case "origin":
				gitCmd(t, path, "remote", "set-url", "origin", "git@github.com:org/second.git")
			case "target":
				must(t, execute(ctx, c, []string{"link", "--task", "task", "--target", "release", path}))
			case "checkout":
				gitCmd(t, primary, "worktree", "move", path, filepath.Join(c.home, "first"))
				gitCmd(t, primary, "worktree", "add", "-b", "replacement", path)
				must(t, withStore(c, func(s *registry.Store) error {
					return hint(c, s, path, "replacement-worker", time.Now().UTC())
				}))
			case "head":
				gitCmd(t, path, "commit", "--allow-empty", "-m", "new")
			case "owner":
				must(t, execute(ctx, c, []string{"register", "--task", "task", "--session", "owner", "--kind", "worktree", "--path", path, "--target", "main", "--auto-merge"}))
			}
			close(release)
			must(t, <-done)
			result := snapshotForTest(t, c).Observations[0]
			if result.MergeURL != "" || result.State == "merged" || !result.Checked.IsZero() || change == "target" && result.ExpectedTarget != "release" {
				t.Fatal("late provider response accepted")
			}
			if change == "checkout" {
				must(t, execute(ctx, c, []string{"sync", "--local-only"}))
				o := snapshotForTest(t, c).Observations[0]
				if o.Agent != "replacement-worker" || o.Evidence != "hook" || o.Branch != "replacement" {
					t.Fatal("late provider response erased new activity")
				}
			}
		})
	}
}

func TestBoundedFairDiscoveryAndCancellation(t *testing.T) {
	c, primary, path := treeFixture(t)
	ctx := t.Context()
	for _, name := range []string{"alpha", "bravo", "charlie"} {
		gitCmd(t, primary, "worktree", "add", "-b", name, path+name)
	}
	must(t, execute(ctx, c, []string{"sync", "--local-only"}))
	var calls []string
	for range 4 {
		must(t, resolve(ctx, c, 1, func(ctx context.Context, tree model.Observation, _ map[string]string) (merge.Match, error) {
			calls = append(calls, tree.Branch)
			if tree.Branch == "alpha" {
				return merge.Match{}, errors.New("private provider response")
			}
			return merge.Match{State: "none"}, nil
		}))
	}
	if !slices.Equal(calls, []string{"alpha", "bravo", "charlie", "alpha"}) {
		t.Fatalf("unexpected order %v", calls)
	}
	old := snapshotForTest(t, c).Observations
	cancelled, cancel := context.WithCancel(ctx)
	defer cancel()
	err := resolve(cancelled, c, 1, func(context.Context, model.Observation, map[string]string) (merge.Match, error) {
		cancel()
		return merge.Match{State: "open"}, nil
	})
	if !errors.Is(err, context.Canceled) || !slices.Equal(old, snapshotForTest(t, c).Observations) {
		t.Fatal("cancelled lookup modified records")
	}
	var b strings.Builder
	must(t, report(ctx, c, &b))
	if strings.Contains(b.String(), "private provider response") || !strings.Contains(b.String(), "unavailable") {
		t.Fatal("raw provider error in report or error missing")
	}
	c.DiscoverRequests = false
	saveProfile(t, c)
	must(t, execute(ctx, c, []string{"tick", "merges"}))
	for _, o := range snapshotForTest(t, c).Observations {
		if o.State != "disabled" || !o.Checked.IsZero() {
			t.Fatal("kept disabled association")
		}
	}
	c.Inventory = nil
	saveProfile(t, c)
	must(t, execute(ctx, c, []string{"sync"}))
	if len(snapshotForTest(t, c).Observations) != 0 {
		t.Fatal("removed roots still present")
	}
}

func TestInventorySettingsAndUntrustedOrigin(t *testing.T) {
	c, main, path := treeFixture(t)
	ctx := t.Context()
	for _, r := range []inventory.Root{
		{Kind: "test", Path: c.home},
		{Kind: "worktree", Path: filepath.Join(c.BBHome, "data")},
		{Kind: "worktree", Path: filepath.Dir(c.home)},
		{Kind: "test", Path: path},
		{Kind: "test", Path: filepath.Join(c.home, ".config", "private")},
		{Kind: "worktree", Path: main, TaskPattern: "no-capture"},
		{Kind: "shared-cache", Path: filepath.Join(c.Roots[0], "data")},
		{Kind: "go-module", Path: filepath.Join(c.Roots[0], "modules")},
	} {
		bad := c
		bad.Inventory = append(slices.Clone(c.Inventory), r)
		if bad.validateInventory() == nil {
			t.Fatalf("accepted invalid %s root", r.Kind)
		}
	}
	c.BBHost = "../other"
	if c.validateInventory() == nil {
		t.Fatal("accepted invalid BB host")
	}
	c.BBHost = ""
	for _, args := range [][]string{
		{"sync", "--limit", "0"}, {"sync", "--limit", "1001"}, {"inventory", "--kind", "bad"},
		{"worktree", "--task", "example", main, path, "new", "main"},
		{"link", "--clear", "--task", "a", path},
		{"register", "--auto-merge", "--task", "a", "--session", "one", "--kind", "test", "--path", main},
	} {
		if execute(ctx, c, args) == nil {
			t.Fatalf("accepted %v", args)
		}
	}
	gitCmd(t, main, "remote", "set-url", "origin", "https://untrusted.example.org/org/example.git")
	if execute(ctx, c, []string{"worktree", "--task", "one", "--session", "one", "--target", "main", main, path, "topic", "main"}) == nil {
		t.Fatal("allowed untrusted origin")
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal("creation failure discarded checkout")
	}
	must(t, execute(ctx, c, []string{"sync"}))
	a := snapshotForTest(t, c)
	if len(a.Resources) != 0 || len(a.Observations) != 1 || a.Observations[0].State != "untrusted" {
		t.Fatal("untrusted origin not reported")
	}
	must(t, withStore(c, func(s *registry.Store) error {
		n, err := s.ObservationCount()
		if err != nil || n != 1 {
			t.Fatal("unexpected observation count")
		}
		return nil
	}))
}

func TestStaleIncompleteRoot(t *testing.T) {
	c := fixture(t)
	ctx := t.Context()
	r := inventory.Root{Path: filepath.Join(c.home, "jobs"), Kind: "test"}
	c.Inventory = []inventory.Root{r}
	saveProfile(t, c)
	must(t, execute(ctx, c, []string{"sync"}))
	if len(snapshotForTest(t, c).Warnings) == 0 {
		t.Fatal("missing root failure invisible")
	}
	must(t, os.MkdirAll(filepath.Join(r.Path, "first"), 0700))
	must(t, execute(ctx, c, []string{"tick", "collect"}))
	must(t, os.Rename(r.Path, r.Path+"-moved"))
	must(t, execute(ctx, c, []string{"sync"}))
	a := snapshotForTest(t, c)
	if len(a.Observations) != 1 || !a.Observations[0].Stale || len(a.Warnings) == 0 {
		t.Fatal("lost prior snapshot on incomplete scan")
	}
	must(t, os.Mkdir(r.Path, 0700))
	must(t, execute(ctx, c, []string{"sync"}))
	if a = snapshotForTest(t, c); len(a.Observations) != 0 || len(a.Warnings) != 0 {
		t.Fatal("old snapshot not dropped")
	}
}

func TestOldestLookupsCannotStarve(t *testing.T) {
	now := time.Now().UTC()
	var queue []lookup
	for i := range 64 {
		path := strconv.Itoa(i)
		o := model.Observation{Kind: "worktree", Path: path, Identity: path, Checked: now.Add(-20 * time.Minute), SHA: "same"}
		r := model.Resource{Kind: o.Kind, Path: path, Identity: path, SHA: o.SHA, AutoMerge: true, Finished: now.Add(-time.Hour)}
		job := lookup{tree: o, owner: r}
		if !job.priority(now) {
			t.Fatal("broken priority fixture")
		}
		queue = append(queue, job)
	}
	for i := range 32 {
		queue = append(queue, lookup{tree: model.Observation{Path: "ordinary-" + strconv.Itoa(i), QueuedAt: now.Add(-time.Hour)}})
	}
	for _, limit := range []int{32, 1, 3} {
		got := selectLookups(slices.Clone(queue), limit, now)
		regular := 0
		for _, j := range got {
			if !j.priority(now) {
				regular++
			}
		}
		if len(got) != limit || regular != (limit+1)/2 {
			t.Fatalf("served %d ordinary jobs with budget %d", regular, limit)
		}
	}
}

func TestScanCannotOverwriteReplacementHint(t *testing.T) {
	for _, managed := range []bool{true, false} {
		c := fixture(t)
		ctx := t.Context()
		root := inventory.Root{Kind: "test", Path: c.Roots[0]}
		if !managed {
			root.Path = filepath.Join(c.home, "observed")
			must(t, os.Mkdir(root.Path, 0700))
		}
		c.Inventory = []inventory.Root{root}
		saveProfile(t, c)
		path := filepath.Join(root.Path, "item")
		must(t, os.Mkdir(path, 0700))
		start := time.Now().UTC()
		before, err := inventory.ScanRoot(ctx, root, c.protected())
		must(t, err)
		if !before.Complete || len(before.Rows) != 1 {
			t.Fatal("bad fixture")
		}
		must(t, os.Rename(path, filepath.Join(c.home, "previous")))
		must(t, os.Mkdir(path, 0700))
		must(t, withStore(c, func(s *registry.Store) error {
			return hint(c, s, path, "worker", time.Now().UTC())
		}))
		count, committed, err := saveScan(ctx, c, root, before, start, nil)
		must(t, err)
		if count != 0 || committed {
			t.Fatal("published stale scan")
		}
		must(t, refresh(ctx, c, "collect", 1, true))
		after := snapshotForTest(t, c)
		if len(after.Observations) != 1 || after.Observations[0].Agent != "worker" || after.Observations[0].Identity == before.Rows[0].Identity {
			t.Fatal("lost replacement hint")
		}
	}
}

func TestCompleteListingWithBrokenMetadata(t *testing.T) {
	c, main, path := treeFixture(t)
	ctx := t.Context()
	broken := path + "-damaged"
	gitCmd(t, main, "worktree", "add", "-b", "ordinary", path)
	gitCmd(t, main, "worktree", "add", "-b", "damaged", broken)
	sync := func() { t.Helper(); must(t, execute(ctx, c, []string{"sync", "--local-only"})) }
	sync()
	if len(snapshotForTest(t, c).Observations) != 2 {
		t.Fatal("invalid initial inventory")
	}
	must(t, os.WriteFile(filepath.Join(broken, ".git"), []byte("gitdir: missing"), 0600))
	gitCmd(t, main, "worktree", "remove", path)
	sync()
	a := snapshotForTest(t, c)
	if len(a.Warnings) != 1 || len(a.Observations) != 1 || a.Observations[0].Path != broken || !a.Observations[0].Stale {
		t.Fatal("did not distinguish a vanished checkout from a damaged one")
	}
	start := time.Now().UTC()
	root := c.Inventory[0]
	scan, err := inventory.ScanRoot(ctx, root, c.protected())
	must(t, err)
	must(t, os.Rename(root.Path, root.Path+"-old"))
	must(t, os.Mkdir(root.Path, 0700))
	if scan.Current() || scan.Missing(path) {
		t.Fatal("accepted replacement root")
	}
	n, complete, err := saveScan(ctx, c, root, scan, start, nil)
	must(t, err)
	if n != 0 || complete || len(snapshotForTest(t, c).Observations) != 1 {
		t.Fatal("pruned rows on root replacement")
	}
}

func TestMissingMarkerRetainsStaleCheckoutAndHint(t *testing.T) {
	c, main, path := treeFixture(t)
	ctx := t.Context()
	must(t, execute(ctx, c, []string{"worktree", "--agent", "worker", main, path, "topic", "main"}))
	marker := filepath.Join(path, ".git")
	other := filepath.Join(c.home, "saved-marker")
	must(t, os.Rename(marker, other))
	sync := func() { t.Helper(); must(t, execute(ctx, c, []string{"sync", "--local-only"})) }
	sync()
	a := snapshotForTest(t, c)
	if len(a.Observations) != 1 || !a.Observations[0].Stale || a.Observations[0].Agent != "" || len(a.Warnings) == 0 {
		t.Fatal("lost damaged checkout or retained current attribution")
	}
	must(t, os.Rename(other, marker))
	sync()
	a = snapshotForTest(t, c)
	if len(a.Observations) != 1 || a.Observations[0].Stale || a.Observations[0].Agent != "worker" || len(a.Warnings) != 0 {
		t.Fatal("failed to recover original activity after marker restoration")
	}
}
