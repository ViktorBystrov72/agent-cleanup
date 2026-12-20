package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/ViktorBystrov72/agent-cleanup/internal/audit"
	"github.com/ViktorBystrov72/agent-cleanup/internal/guard"
	"github.com/ViktorBystrov72/agent-cleanup/internal/merge"
	"github.com/ViktorBystrov72/agent-cleanup/internal/model"
	"github.com/ViktorBystrov72/agent-cleanup/internal/policy"
	"github.com/ViktorBystrov72/agent-cleanup/internal/registry"
	"github.com/ViktorBystrov72/agent-cleanup/internal/resources"
)

const gib = 1 << 30

func gitKind(k string) bool    { return k == "worktree" || k == "task-worktree" }
func dockerKind(k string) bool { return strings.HasPrefix(k, "docker-") }

func (c config) managed(p string) bool {
	for _, x := range c.protected() {
		if overlap(strings.ToLower(p), strings.ToLower(x)) {
			return false
		}
	}
	for _, x := range c.Roots {
		if below(x, p) {
			return true
		}
	}
	return false
}

func eligible(c config, r model.Resource, now time.Time, free uint64) error {
	tier, ok := policy.Decide(tierInput(free), r.Identity != "" && !r.Created.IsZero(), !r.Finished.IsZero() && !r.Finished.After(now), r.LeaseUntil.After(now), r.Shared, !dockerKind(r.Kind) && !c.managed(r.Path))
	if !ok {
		return errors.New("missing ownership, unfinished, leased, shared or protected")
	}
	if r.Kind == "task-worktree" && (r.Completed.IsZero() || r.Completed.After(now)) {
		return errors.New("task still open")
	}
	if r.Failed && r.Kind == "log" && now.Sub(r.Finished) < 24*time.Hour {
		return errors.New("keep failed log for 24h")
	}
	if r.Kind == "cache" || r.Kind == "go-module" {
		return resources.CacheEligible(r, now, tier != "normal")
	}
	return nil
}

func operate(ctx context.Context, c config, r model.Resource, apply bool, rows []model.Resource) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	if dockerKind(r.Kind) {
		return resources.Docker(ctx, r, apply)
	}
	var reserved []string
	protected := c.protected()
	for _, other := range rows {
		if other.ID != r.ID && !dockerKind(other.Kind) {
			reserved = append(reserved, other.Identity)
			protected = append(protected, other.Path)
		}
	}
	if gitKind(r.Kind) {
		if err := guard.Check(ctx, r, c.Roots, protected, reserved...); err != nil {
			return err
		}
		allow := c.AllowNotes && r.Kind == "task-worktree"
		if apply {
			return merge.RemoveChecked(ctx, r, c.tokens(), allow, func() error { return guard.Check(ctx, r, c.Roots, protected, reserved...) }, protected...)
		}
		return merge.Check(ctx, r, c.tokens(), allow, protected...)
	}
	if apply {
		return guard.Remove(ctx, r, c.Roots, protected, reserved...)
	}
	return guard.Check(ctx, r, c.Roots, protected, reserved...)
}

// A scheduled run may apply only after a successful probation. Manual --apply
// is deliberately independent so an operator can test isolated fixtures.
func (c config) automatic(now time.Time) bool {
	if c.ApplyAfter.IsZero() || now.Before(c.ApplyAfter) {
		return false
	}
	b, err := os.ReadFile(filepath.Join(c.state, "trial-start"))
	if err != nil {
		return false
	}
	first, err := time.Parse(time.RFC3339, string(b))
	return err == nil && now.Sub(first) >= 72*time.Hour
}

func (c config) beginTrial(now time.Time) error {
	f, err := os.OpenFile(filepath.Join(c.state, "trial-start"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if errors.Is(err, os.ErrExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.WriteString(now.UTC().Format(time.RFC3339))
	return err
}

func collect(ctx context.Context, c config, s *registry.Store, mode string, apply bool, session string) error {
	if apply {
		if _, err := verifyGate(ctx, c, s, policy.Verify); err != nil {
			return err
		}
	}
	free, err := space(c.state)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	tier, _ := policy.Decide(tierInput(free), false, false, false, false, false)
	fmt.Printf("pressure=%s free=%.1f GiB apply=%t\n", tier, float64(free)/gib, apply)
	if mode == "watchdog" && tier == "normal" {
		return nil
	}
	rows, err := s.List()
	if err != nil {
		return err
	}
	// Delete consumers before volumes and images, and task trees last.
	rank := func(k string) int {
		switch k {
		case "docker-container":
			return 0
		case "task-worktree":
			return 2
		}
		return 1
	}
	slices.SortStableFunc(rows, func(a, b model.Resource) int { return rank(a.Kind) - rank(b.Kind) })
	remaining := make(map[string]int)
	for _, r := range rows {
		if r.Kind != "task-worktree" {
			remaining[r.Task]++
		}
	}
	for _, r := range rows {
		if session != "" && r.Session != session {
			continue
		}
		if mode == "merges" && !gitKind(r.Kind) {
			continue
		}
		if mode == "watchdog" && tier == "watch" && r.Kind != "cache" && r.Kind != "go-module" {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		reason := eligible(c, r, now, free)
		if r.Kind == "task-worktree" && remaining[r.Task] > 0 {
			reason = errors.New("other task resources remain")
		}
		action := "plan"
		if reason == nil {
			if apply {
				if err := s.Record(r.ID, "attempt", "revalidating ownership", now); err != nil {
					return err
				}
			}
			reason = operate(ctx, c, r, apply, rows)
		}
		note := "eligible"
		if reason != nil {
			action = "keep"
			note = reason.Error()
		} else if apply {
			action = "removed"
			if err := s.Forget(r.ID); err != nil {
				return err
			}
			if r.Kind != "task-worktree" {
				remaining[r.Task]--
			}
		}
		fmt.Printf("%s %s %s: %s\n", action, r.ID, r.Kind, note)
		if err := s.Record(r.ID, action, note, now); err != nil {
			return err
		}
	}
	if !apply && mode == "collect" && session == "" {
		return c.beginTrial(now)
	}
	return nil
}

func snapshot(ctx context.Context, c config, notices ...string) error {
	f, err := lock(c.state, "audit")
	if err != nil {
		return err
	}
	defer f.Close()
	free, err := space(c.state)
	if err != nil {
		return err
	}
	tier, _ := policy.Decide(tierInput(free), false, false, false, false, false)
	warnings := []string{fmt.Sprintf("Pressure %s. Scheduled actions enabled: %t.", tier, c.automatic(time.Now()))}
	warnings = append(warnings, notices...)
	warnings = append(warnings, resources.Warnings(ctx, c.home)...)
	err = audit.Write(ctx, audit.Options{NodeDir: c.NodeDir, Roots: c.AuditRoots, BBHome: c.BBHome, Output: c.report(), FreeBytes: free, Warnings: warnings})
	if err == nil {
		fmt.Println(c.report())
	}
	return err
}
