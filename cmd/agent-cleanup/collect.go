package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/ViktorBystrov72/agent-cleanup/internal/audit"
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
		switch {
		case r.Identity == "" || r.Created.IsZero():
			return errors.New("missing ownership evidence")
		case r.Shared:
			return errors.New("shared resource")
		case !dockerKind(r.Kind) && !c.managed(r.Path):
			return errors.New("protected or outside managed roots")
		case r.Finished.IsZero() || r.Finished.After(now):
			return errors.New("session not finished")
		case r.LeaseUntil.After(now):
			return errors.New("active lease")
		default:
			return errors.New("denied by policy")
		}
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

func (app application) operate(ctx context.Context, c config, r model.Resource, apply bool, rows []model.Resource, attempt *removal) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	defer attempt.release()
	ready := func() error { return attempt.ready(ctx) }
	if dockerKind(r.Kind) {
		return resources.DockerAfter(ctx, r, apply, attempt.begin, ready)
	}
	attempt.scope = registry.ProtectedScope(rows)
	var reserved []string
	protected := c.protected()
	for _, other := range rows {
		if other.ID != r.ID && !dockerKind(other.Kind) {
			reserved = append(reserved, other.Identity)
			protected = append(protected, other.Path)
		}
	}
	if gitKind(r.Kind) {
		if _, err := app.files.CheckSize(ctx, r, c.Roots, protected, reserved...); err != nil {
			return err
		}
		allow := c.AllowNotes && r.Kind == "task-worktree"
		provider := merge.Provider{Authorize: func() error {
			attempt.err = c.revalidate(apply && attempt.scheduled)
			return attempt.err
		}}
		if apply {
			return provider.RemoveAfter(ctx, r, c.tokens(), allow, func() error {
				size, err := app.files.CheckSize(ctx, r, c.Roots, protected, reserved...)
				attempt.outcome.Allocated = size
				return err
			}, attempt.begin, ready, protected...)
		}
		return provider.Check(ctx, r, c.tokens(), allow, protected...)
	}
	if apply {
		return app.files.RemoveAfter(ctx, r, c.Roots, protected, func(size int64) error {
			attempt.outcome.Allocated = size
			return attempt.begin()
		}, resources.CacheValidator(r, time.Now()), ready, reserved...)
	}
	_, err := app.files.CheckSize(ctx, r, c.Roots, protected, reserved...)
	return err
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

// Collectors serialize with each other, while hooks can continue to update
// unrelated sessions throughout filesystem scans and provider requests.
func (app application) collect(ctx context.Context, c config, mode string, apply bool, session string, scheduled bool) error {
	l, err := lock(c.state, "cleanup")
	if err != nil {
		return err
	}
	defer l.Close()
	s, err := registry.Open(filepath.Join(c.state, "registry.sqlite"))
	if err != nil {
		return err
	}
	defer s.Close()
	var verified []byte
	if apply {
		if err := c.revalidate(scheduled); err != nil {
			return err
		}
		if _, err := verifyGate(ctx, c, s, func(ctx context.Context, data []byte) error {
			verified = data
			return policy.Verify(ctx, data)
		}); err != nil {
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
	summary, err := s.Summary()
	if err != nil {
		return err
	}
	pending := make(map[string]bool)
	for _, o := range summary.Pending {
		pending[o.Resource] = true
	}
	var trees map[string]model.Observation
	if slices.ContainsFunc(rows, func(r model.Resource) bool { return r.AutoMerge }) {
		trees, _, err = treeState(s)
		if err != nil {
			return err
		}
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
		if pending[r.ID] {
			fmt.Printf("pending %s %s: prior removal unconfirmed, skipped\n", r.ID, r.Kind)
			continue
		}
		reason := eligible(c, r, now, free)
		if r.Kind == "task-worktree" && remaining[r.Task] > 0 {
			reason = errors.New("other task resources remain")
		}
		candidate := r
		if reason == nil && r.AutoMerge {
			candidate, reason = c.bind(ctx, r, trees[r.Path], time.Now().UTC())
		}
		out := model.Outcome{Resource: r.ID, Kind: r.Kind, Agent: r.Agent, Action: "plan", Reason: "eligible", Allocated: -1, Recovered: -1}
		var stop error
		if reason == nil {
			attempt := removal{original: r, store: s, outcome: &out, config: c, scheduled: scheduled, verified: verified}
			reason = app.operate(ctx, c, candidate, apply, rows, &attempt)
			if errors.Is(reason, registry.ErrScopeChanged) && !attempt.started {
				// A new registration appeared before journaling. Repeat the
				// full inspection once with the current paths and identities.
				current, err := s.List()
				if err != nil {
					return err
				}
				rows = current
				attempt.err = nil
				reason = app.operate(ctx, c, candidate, apply, current, &attempt)
			}
			stop = attempt.err
			if stop != nil && !attempt.started {
				return stop
			}
			if attempt.started && errors.Is(reason, model.ErrUnconfirmed) {
				// A command may fail after partial deletion. Never retry it or
				// count an absent object as a successful removal.
				return errors.New("removal outcome unconfirmed. Review pending removals in report")
			}
			if apply && reason == nil {
				if !attempt.started {
					return errors.New("missing removal attempt")
				}
				attempt.measure()
				out.Action, out.Reason = "removed", "confirmed"
			}
		}
		if reason != nil {
			out.Action, out.Reason, out.Allocated = "keep", reason.Error(), -1
		}
		out.Recorded = time.Now().UTC()
		// Serialize the short outcome transaction with scan publication.
		if err := finishDecision(c, s, out); err != nil {
			return err
		}
		if stop != nil {
			return stop
		}
		if out.Action == "removed" && r.Kind != "task-worktree" {
			remaining[r.Task]--
		}
		fmt.Printf("%s %s %s: %s\n", out.Action, r.ID, r.Kind, out.Reason)
	}
	if !apply && mode == "collect" && session == "" {
		return c.beginTrial(now)
	}
	if mode == "watchdog" && scheduled && apply && c.BBGoCacheTrim && free < 70*gib {
		return app.bbPass(c, s, verified).scan(ctx, true)
	}
	return nil
}

func finishDecision(c config, s *registry.Store, out model.Outcome) error {
	if out.Action == "removed" {
		l, err := lock(c.state, "collector")
		if err != nil {
			return err
		}
		defer l.Close()
	}
	return s.FinishOutcome(out)
}

type removal struct {
	config     config
	verified   []byte
	scope      registry.Scope
	barrier    *os.File
	scheduled  bool
	original   model.Resource
	store      *registry.Store
	outcome    *model.Outcome
	started    bool
	err        error
	before     uint64
	measurable bool
}

func (r *removal) verify() error {
	if r.err = r.config.revalidate(r.scheduled); r.err != nil {
		return r.err
	}
	// The pass verified this exact policy before doing any work. Do not
	// carry that result across a changed or lost activation during a scan.
	required, err := r.config.required()
	if err != nil || required != (r.verified != nil) {
		r.err = errors.New("Rattle activation changed during collection")
		return r.err
	}
	current, err := r.store.Native()
	if err != nil || !bytes.Equal(current, r.verified) {
		r.err = errors.New("Rattle image changed during collection")
		return r.err
	}
	return nil
}

func (r *removal) begin() error {
	if err := r.verify(); err != nil {
		return err
	}
	// SQLite compares every field, including last use and lease, then
	// reserves this resource against changes until the attempt resolves.
	r.err = r.store.BeginCheckedRemoval(r.original, time.Now().UTC(), r.scope)
	if r.err != nil {
		return r.err
	}
	r.started = true
	return nil
}

// ready runs after the last slow filesystem, process or provider check.
// Keep the registration barrier until the external operation has returned.
func (r *removal) ready(ctx context.Context) error {
	if !r.started || r.barrier != nil {
		return errors.New("invalid removal phase")
	}
	if r.scope != nil {
		l, err := lock(r.config.state, "registration")
		if err != nil {
			return errors.New("registration in progress")
		}
		r.barrier = l
		current, err := r.store.List()
		if err != nil {
			return errors.New("could not recheck protected registrations")
		}
		if err := r.scope.Check(current); err != nil {
			return err
		}
	}
	if err := r.verify(); err != nil {
		return err
	}
	if !r.measurable && !dockerKind(r.original.Kind) {
		r.sample()
	}
	return ctx.Err()
}

func (r *removal) release() {
	if r.barrier != nil {
		r.barrier.Close()
		r.barrier = nil
	}
}

func (r *removal) sample() {
	n, err := space(filepath.Dir(r.original.Path))
	r.before, r.measurable = n, err == nil
}

func (r *removal) measure() {
	if !r.measurable {
		return
	}
	after, err := space(filepath.Dir(r.original.Path))
	if err == nil {
		r.outcome.Recovered = observedGain(r.before, after)
	}
}

func observedGain(before, after uint64) int64 {
	if after <= before {
		return 0
	}
	if after-before > math.MaxInt64 {
		return -1
	}
	return int64(after - before)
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
	options := audit.Options{NodeDir: c.NodeDir, Roots: c.AuditRoots, BBHome: c.BBHome, Output: c.report(), FreeBytes: free, Warnings: warnings}
	if a, e := activity(ctx, c, ""); e == nil {
		options.Activity = &a
	} else {
		options.Warnings = append(options.Warnings, "Registry unavailable. Cleanup activity omitted.")
	}
	err = audit.Write(ctx, options)
	if err == nil {
		fmt.Println(c.report())
	}
	return err
}
