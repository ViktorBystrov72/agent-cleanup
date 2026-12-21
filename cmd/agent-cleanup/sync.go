package main

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/ViktorBystrov72/agent-cleanup/internal/guard"
	"github.com/ViktorBystrov72/agent-cleanup/internal/inventory"
	"github.com/ViktorBystrov72/agent-cleanup/internal/merge"
	"github.com/ViktorBystrov72/agent-cleanup/internal/model"
	"github.com/ViktorBystrov72/agent-cleanup/internal/registry"
)

const (
	defaultLimit = 32
	maxCheckAge  = 30 * time.Minute
)

func syncCommand(ctx context.Context, c config, args []string) error {
	f := flag.NewFlagSet("sync", flag.ContinueOnError)
	local := f.Bool("local-only", false, "skip provider lookups")
	trees := f.Bool("worktrees-only", false, "skip other inventory roots")
	limit := f.Int("limit", defaultLimit, "maximum provider lookups (1 to 1000)")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || *limit < 1 || *limit > 1000 {
		return errors.New("expected sync [--local-only] [--worktrees-only] [--limit 1..1000]")
	}
	groups := []string{"merges", "collect", "audit"}
	if *trees {
		groups = groups[:1]
	}
	for _, group := range groups {
		if err := refresh(ctx, c, group, *limit, *local); err != nil {
			return err
		}
	}
	return nil
}

func scanGroup(kind string) string {
	switch kind {
	case "worktree":
		return "merges"
	case "cache", "go-module", "shared-cache":
		return "audit"
	default:
		return "collect"
	}
}

// Serialize only like scans. Neither a directory walk nor provider discovery
// holds the collector lock used by session hooks and deletion.
func refresh(ctx context.Context, c config, group string, limit int, local bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	roots := make(map[string]string)
	var selected []inventory.Root
	for _, r := range c.Inventory {
		roots[r.Path] = r.Kind
		if scanGroup(r.Kind) == group {
			selected = append(selected, r)
		}
	}
	if group == "merges" {
		if err := withStore(c, func(s *registry.Store) error { return s.DropRoots(roots) }); err != nil {
			return err
		}
	}
	if len(selected) == 0 {
		return nil
	}
	l, err := lock(c.state, "scan-"+group)
	if err != nil {
		return err
	}
	defer l.Close()
	hosts := make(map[string]string)
	if group == "merges" && c.DiscoverRequests {
		for host := range c.Hosts {
			hosts[host] = ""
		}
	}
	for _, root := range selected {
		start := time.Now().UTC()
		scan, scanErr := inventory.ScanRoot(ctx, root, c.protected())
		if err := ctx.Err(); err != nil {
			return err
		}
		if scanErr != nil {
			scan = inventory.Result{}
		}
		count, committed, err := saveScan(ctx, c, root, scan, start, hosts)
		if err != nil {
			return err
		}
		fmt.Printf("inventory=%s observed=%d complete=%t\n", root.Kind, count, committed)
	}
	if group == "merges" && c.DiscoverRequests && !local {
		provider := merge.Provider{Authorize: func() error { return c.revalidate(false) }}
		return resolve(ctx, c, limit, provider.Discover)
	}
	return nil
}

func saveScan(ctx context.Context, c config, root inventory.Root, scan inventory.Result, start time.Time, hosts map[string]string) (int, bool, error) {
	count := 0
	complete := scan.Complete
	err := withStore(c, func(s *registry.Store) error {
		if !scan.Current() {
			complete = false
			return s.ReplaceObservations(ctx, root.Path, root.Kind, nil, false)
		}
		rows := scan.Rows
		var absent []model.Observation
		if root.Kind == "worktree" {
			var err error
			rows, absent, err = reconcileTrees(s, root, &scan, start, hosts, c.DiscoverRequests)
			complete = scan.Complete
			if err != nil {
				return err
			}
		}
		// A removal can commit while the scanner walks a sibling. Recheck
		// top-level objects that can receive ownership or activity hints.
		// Shared package stores can have thousands of rows and allow neither.
		verified := rows[:0]
		for _, o := range rows {
			if err := ctx.Err(); err != nil {
				return err
			}
			if root.Kind != "go-module" && root.Kind != "shared-cache" && !samePath(o) {
				complete = false
				continue
			}
			if o.Seen.IsZero() {
				o.Seen = start
			}
			verified = append(verified, o)
		}
		count = len(verified)
		return s.ReconcileObservations(ctx, root.Path, root.Kind, verified, complete, absent)
	})
	return count, complete, err
}

func sameTree(a, b model.Observation) bool {
	return a.Kind == "worktree" && a.Kind == b.Kind && a.Path == b.Path && a.Root == b.Root &&
		a.Identity == b.Identity && a.Branch == b.Branch && a.Origin == b.Origin
}

func sameOwner(o model.Observation, r model.Resource) bool {
	return gitKind(r.Kind) && r.Path == o.Path && r.Identity == o.Identity && r.Branch == o.Branch && r.Origin == o.Origin
}

func treeState(s *registry.Store) (map[string]model.Observation, map[string]model.Resource, error) {
	list, err := s.ObservationsOf("worktree")
	if err != nil {
		return nil, nil, err
	}
	trees := make(map[string]model.Observation, len(list))
	for _, o := range list {
		trees[o.Path] = o
	}
	all, err := s.List()
	if err != nil {
		return nil, nil, err
	}
	owners := make(map[string]model.Resource)
	for _, r := range all {
		if gitKind(r.Kind) {
			owners[r.Path] = r
		}
	}
	return trees, owners, nil
}

func reconcileTrees(s *registry.Store, root inventory.Root, scan *inventory.Result, start time.Time, hosts map[string]string, discover bool) ([]model.Observation, []model.Observation, error) {
	rows := scan.Rows
	previous, owners, err := treeState(s)
	if err != nil {
		return nil, nil, err
	}
	for i := range rows {
		o := &rows[i]
		old := previous[o.Path]
		delete(previous, o.Path)
		if old.Seen.After(start) {
			// A foreground creation or correction won the race with this scan.
			*o = old
			continue
		}
		if sameTree(*o, old) && old.TaskOverride != "" {
			o.TaskOverride, o.ExpectedTarget = old.TaskOverride, old.ExpectedTarget
			o.Task = old.TaskOverride
			if o.Issue == "conflicting task identifiers" {
				o.Issue = ""
			}
		}
		r := owners[o.Path]
		if sameOwner(*o, r) {
			o.Task, o.ExpectedTarget = r.Task, r.Target
			o.TaskOverride = ""
		}
		switch {
		case !discover:
			o.State = "disabled"
		case o.Branch == "" || o.Origin == "":
			o.State = "unavailable"
		case !merge.TrustedOrigin(o.Origin, hosts):
			o.State = "untrusted"
		case sameTree(*o, old) && !old.Stale && o.SHA == old.SHA && old.ExpectedTarget == o.ExpectedTarget && !old.Checked.IsZero():
			o.MergeURL, o.State, o.Target, o.Checked = old.MergeURL, old.State, old.Target, old.Checked
		default:
			o.State = "queued"
			o.QueuedAt = start
			if sameTree(*o, old) && old.State == "queued" && !old.QueuedAt.IsZero() {
				o.QueuedAt = old.QueuedAt
			}
		}
	}
	var absent []model.Observation
	for _, old := range previous {
		if old.Root != root.Path {
			continue
		}
		if old.Seen.After(start) {
			rows = append(rows, old)
		} else if scan.Missing(old.Path) {
			absent = append(absent, old)
		} else {
			// A missing marker is not a missing directory. Keep the prior
			// association stale until the checkout is verified or removed.
			scan.Complete = false
		}
	}
	return rows, absent, nil
}

type discovery func(context.Context, model.Observation, map[string]string) (merge.Match, error)

type lookup struct {
	tree    model.Observation
	owner   model.Resource
	checked time.Time
	result  merge.Match
}

func (l lookup) priority(now time.Time) bool {
	r := l.owner
	return r.AutoMerge && !r.Finished.IsZero() && sameOwner(l.tree, r) && r.SHA == l.tree.SHA &&
		(l.tree.Checked.Before(r.Finished) || now.Sub(l.tree.Checked) >= maxCheckAge/2)
}

func (l lookup) waitingSince() time.Time {
	if !l.tree.Checked.IsZero() {
		return l.tree.Checked
	}
	if !l.tree.QueuedAt.IsZero() {
		return l.tree.QueuedAt
	}
	return l.tree.Seen
}

// Reserve at least half the budget for the oldest entries, even when new
// checkouts and finished owners continuously compete for provider lookups.
func selectLookups(queue []lookup, limit int, now time.Time) []lookup {
	slices.SortFunc(queue, func(a, b lookup) int {
		if n := a.waitingSince().Compare(b.waitingSince()); n != 0 {
			return n
		}
		return cmp.Compare(a.tree.Path, b.tree.Path)
	})
	if len(queue) <= limit {
		return queue
	}
	reserved := (limit + 1) / 2
	slices.SortStableFunc(queue[reserved:], func(a, b lookup) int {
		if a.priority(now) == b.priority(now) {
			return 0
		}
		if a.priority(now) {
			return -1
		}
		return 1
	})
	return queue[:limit]
}

func resolve(ctx context.Context, c config, limit int, discover discovery) error {
	hosts := c.tokens()
	var queue []lookup
	err := withStore(c, func(s *registry.Store) error {
		trees, owners, err := treeState(s)
		if err != nil {
			return err
		}
		for _, o := range trees {
			if _, ok := c.worktreeRoot(o.Path); ok && !o.Stale && o.Branch != "" && merge.TrustedOrigin(o.Origin, hosts) {
				queue = append(queue, lookup{tree: o, owner: owners[o.Path]})
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	total := len(queue)
	queue = selectLookups(queue, limit, time.Now().UTC())
	for len(queue) > 0 {
		batch := queue[:min(32, len(queue))]
		queue = queue[len(batch):]
		var wg sync.WaitGroup
		for worker := 0; worker < min(len(batch), 4); worker++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := worker; i < len(batch) && ctx.Err() == nil; i += 4 {
					job := &batch[i]
					query := job.tree
					query.Target = query.ExpectedTarget
					job.checked = time.Now().UTC()
					match, err := discover(ctx, query, hosts)
					if err != nil {
						match = merge.Match{State: "unavailable"}
					}
					job.result = match
				}
			}()
		}
		wg.Wait()
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := c.revalidate(false); err != nil {
			return err
		}
		if err := storeResponses(ctx, c, batch); err != nil {
			return err
		}
	}
	fmt.Printf("provider_checks=%d deferred=%d\n", min(total, limit), max(total-limit, 0))
	return nil
}

// A network response refers to one specific checkout and association. A
// delayed response must not undo a later link, finish, deletion or replacement.
func storeResponses(ctx context.Context, c config, batch []lookup) error {
	return withStore(c, func(s *registry.Store) error {
		trees, owners, err := treeState(s)
		if err != nil {
			return err
		}
		var updates []model.Observation
		for _, job := range batch {
			o := trees[job.tree.Path]
			if o.Stale || !sameTree(o, job.tree) || o.SHA != job.tree.SHA || o.ExpectedTarget != job.tree.ExpectedTarget ||
				!o.Seen.Equal(job.tree.Seen) || !o.Checked.Equal(job.tree.Checked) || owners[o.Path] != job.owner {
				continue
			}
			root, ok := c.worktreeRoot(o.Path)
			if !ok {
				continue
			}
			current, err := inventory.Inspect(ctx, root, o.Path, c.protected())
			if err != nil || !sameTree(o, current) || o.SHA != current.SHA {
				o.Stale, o.State, o.MergeURL, o.Target, o.Checked = true, "unavailable", "", "", time.Time{}
			} else {
				m := job.result
				o.Checked, o.State, o.MergeURL, o.Target = job.checked, m.State, m.URL, m.Target
				o.QueuedAt = time.Time{}
			}
			updates = append(updates, o)
		}
		return s.ObserveBatch(ctx, updates)
	})
}

// A match is advisory until it is bound to an explicit, finished owner. The
// normal merge verifier still requests live provider details before removal.
func (c config) bind(ctx context.Context, r model.Resource, o model.Observation, now time.Time) (model.Resource, error) {
	root, observing := c.worktreeRoot(r.Path)
	if !c.DiscoverRequests || !observing || !sameOwner(o, r) || o.Kind != "worktree" || r.SHA == "" || o.SHA != r.SHA ||
		o.Stale || o.Checked.Before(r.Finished) || o.Checked.After(now) || now.Sub(o.Checked) > maxCheckAge ||
		o.ExpectedTarget != r.Target || o.Target != r.Target || o.State != "merged" || o.MergeURL == "" {
		return r, errors.New("no fresh merged request for the final revision and target")
	}
	current, err := inventory.Inspect(ctx, root, r.Path, c.protected())
	if err != nil || !sameTree(current, o) || current.SHA != r.SHA {
		return r, errors.New("registered worktree changed after discovery")
	}
	r.MergeURL = o.MergeURL
	return r, nil
}

func samePath(o model.Observation) bool {
	id, err := guard.Identity(o.Path)
	return err == nil && id == o.Identity
}
