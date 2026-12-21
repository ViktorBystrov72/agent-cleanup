package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/ViktorBystrov72/agent-cleanup/internal/guard"
	"github.com/ViktorBystrov72/agent-cleanup/internal/inventory"
	"github.com/ViktorBystrov72/agent-cleanup/internal/merge"
	"github.com/ViktorBystrov72/agent-cleanup/internal/model"
	"github.com/ViktorBystrov72/agent-cleanup/internal/registry"
	"github.com/ViktorBystrov72/agent-cleanup/internal/reuse"
)

func createWorktree(ctx context.Context, c config, args []string) error {
	f := flag.NewFlagSet("worktree", flag.ContinueOnError)
	task := f.String("task", "", "task for a disposable worktree")
	session := f.String("session", "", "unique owner session")
	agent := f.String("agent", "cli", "creating agent")
	target := f.String("target", "", "expected target branch")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 4 || !validID(*agent) {
		return errors.New("expected worktree [options] REPO DEST BRANCH BASE")
	}
	repo, dest, branch, base := f.Arg(0), f.Arg(1), f.Arg(2), f.Arg(3)
	root, observing := c.worktreeRoot(dest)
	own := *task != "" || *session != "" || *target != ""
	if own && (!observing || !c.DiscoverRequests || !c.managed(dest) || !validID(*task) || !validID(*session) || !merge.ValidTarget(*target)) {
		return errors.New("automatic registration requires an observed managed root, discovery, task, session and target")
	}
	for _, p := range c.protected() {
		if overlap(strings.ToLower(dest), strings.ToLower(p)) || overlap(strings.ToLower(repo), strings.ToLower(p)) {
			return errors.New("cannot use a protected repository or destination")
		}
	}
	created, err := reuse.WorktreeChecked(ctx, repo, dest, branch, base, c.protected())
	if err != nil || !observing {
		return err
	}
	err = withRegistration(c, func(s *registry.Store) error {
		now := time.Now().UTC()
		o, err := inventory.Inspect(ctx, root, dest, c.protected())
		if err != nil || o.Branch != branch || !matchesCreation(o, created) || created.Check(ctx, dest, c.protected()) != nil {
			return errors.New("could not verify new worktree")
		}
		o.Seen, o.State = now, "queued"
		if !c.DiscoverRequests {
			o.State = "disabled"
		}
		if err := s.Observe(o); err != nil {
			return err
		}
		if err := s.Hint(dest, o.Identity, *agent, "cli", now); err != nil {
			return err
		}
		if own {
			return register(ctx, c, s, []string{"--kind", "worktree", "--path", dest, "--auto-merge", "--agent", *agent, "--task", *task, "--session", *session, "--target", *target}, now, &created)
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("worktree created and left in place. Inspect it, then retry sync or register: %w", err)
	}
	return nil
}

func matchesCreation(o model.Observation, created reuse.Creation) bool {
	return o.Identity == created.Identity && o.Origin == created.Origin && o.Branch == created.Branch && o.SHA == created.SHA
}

// Registration is a separate authorization even when the inventory has a
// provider match. Only an explicit finish may pin the final automatic SHA.
func setRevision(ctx context.Context, c config, r *model.Resource) (model.Observation, bool, error) {
	root, observing := c.worktreeRoot(r.Path)
	o, err := inventory.Inspect(ctx, root, r.Path, c.protected())
	if err != nil || o.Identity != r.Identity || o.Branch == "" || o.Origin == "" || o.SHA == "" {
		return o, false, errors.New("cannot verify linked worktree and credential-free origin")
	}
	if !merge.ValidTarget(r.Target) {
		return o, false, errors.New("worktree requires a valid --target branch")
	}
	r.Origin, r.Branch = o.Origin, o.Branch
	if r.AutoMerge {
		if r.MergeURL != "" || !observing || !c.DiscoverRequests || !merge.TrustedOrigin(r.Origin, c.tokens()) {
			return o, false, errors.New("--auto-merge requires an observed worktree, enabled discovery, a trusted origin and no --merge")
		}
	} else {
		if !strings.HasPrefix(r.MergeURL, "https://") || strings.ContainsAny(r.MergeURL, "@?# \r\n\t") {
			return o, false, errors.New("worktrees require --merge HTTPS URL or --auto-merge")
		}
		r.SHA = o.SHA
	}
	o.Task, o.ExpectedTarget = r.Task, r.Target
	o.State = "queued"
	if !c.DiscoverRequests {
		o.State = "disabled"
	}
	return o, observing, nil
}

func finish(ctx context.Context, c config, s *registry.Store, session string, failed bool, now time.Time) error {
	rows, err := s.List()
	if err != nil {
		return err
	}
	heads := make(map[string]model.Observation)
	for _, r := range rows {
		if r.Session != session || !r.AutoMerge || !r.Finished.IsZero() {
			continue
		}
		root, ok := c.worktreeRoot(r.Path)
		if !ok || !c.managed(r.Path) {
			return errors.New("automatic worktree no longer configured")
		}
		o, err := inventory.Inspect(ctx, root, r.Path, c.protected())
		if err != nil {
			return errors.New("cannot inspect final revision, session left open")
		}
		heads[r.ID] = o
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.FinishWithHeads(session, failed, now, heads)
}

func touch(c config, s *registry.Store, id string, now time.Time) error {
	rows, err := s.List()
	if err != nil {
		return err
	}
	for _, r := range rows {
		if r.ID != id || !c.managed(r.Path) || (r.Kind != "cache" && r.Kind != "go-module") {
			continue
		}
		identity, err := guard.Identity(r.Path)
		if err != nil {
			return err
		}
		return s.MarkUsed(id, identity, now)
	}
	return errors.New("expected an existing, registered cache or module ID")
}

// link is deliberately observation-only. It cannot redirect the target of a
// registration or authorize cleanup of an imported checkout.
func link(ctx context.Context, c config, s *registry.Store, args []string, now time.Time) error {
	f := flag.NewFlagSet("link", flag.ContinueOnError)
	task := f.String("task", "", "task identifier for this observed worktree")
	target := f.String("target", "", "restrict lookup to this target branch")
	clear := f.Bool("clear", false, "clear the manual association")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 1 || (*clear && (*task != "" || *target != "")) || (!*clear && !validID(*task)) || (*target != "" && !merge.ValidTarget(*target)) {
		return errors.New("expected link --task ID [--target BRANCH] PATH or link --clear PATH")
	}
	path := f.Arg(0)
	root, ok := c.worktreeRoot(path)
	if !ok {
		return errors.New("no worktree inventory for this path")
	}
	rows, err := s.List()
	if err != nil {
		return err
	}
	for _, r := range rows {
		if r.Path == path {
			return errors.New("cannot override a registered association")
		}
	}
	o, err := inventory.Inspect(ctx, root, path, c.protected())
	if err != nil {
		return err
	}
	if !*clear {
		o.Task, o.TaskOverride, o.ExpectedTarget = *task, *task, *target
		if o.Issue == "conflicting task identifiers" {
			o.Issue = ""
		}
	}
	o.Seen, o.State = now, "queued"
	if !c.DiscoverRequests {
		o.State = "disabled"
	}
	return s.Observe(o)
}

func hint(c config, s *registry.Store, cwd, agent string, now time.Time) error {
	if !filepath.IsAbs(cwd) || filepath.Clean(cwd) != cwd {
		return nil
	}
	for _, root := range c.Inventory {
		if root.Kind == "shared-cache" || root.Kind == "go-module" || !below(root.Path, cwd) {
			continue
		}
		child, _, _ := strings.Cut(strings.TrimPrefix(cwd, root.Path+"/"), "/")
		path := filepath.Join(root.Path, child)
		if _, err := guard.Identity(cwd); err != nil {
			return nil
		}
		id, err := guard.Identity(path)
		if err != nil {
			return nil
		}
		return s.Hint(path, id, agent, "hook", now)
	}
	return nil
}
