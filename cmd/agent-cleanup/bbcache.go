package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/ViktorBystrov72/agent-cleanup/internal/evidence"
	"github.com/ViktorBystrov72/agent-cleanup/internal/guard"
	"github.com/ViktorBystrov72/agent-cleanup/internal/model"
	"github.com/ViktorBystrov72/agent-cleanup/internal/policy"
	"github.com/ViktorBystrov72/agent-cleanup/internal/registry"
)

// BB never becomes a managed root. Only this watchdog-specific operation
// can reserve a verified cache, and only for the duration of one trim.
type bbCachePass struct {
	c        config
	store    *registry.Store
	verified []byte
	free     func(string) (uint64, error)
	idle     func(context.Context, string, string, time.Time) (map[string]evidence.IdleThread, error)
	trim     func(context.Context, string, string, string, []string, []string, time.Time, func(string, int64) error, func() error) (int64, error)
	out      io.Writer
}

func (app application) bbPass(c config, s *registry.Store, verified []byte) bbCachePass {
	return bbCachePass{c: c, store: s, verified: verified, free: space, idle: evidence.IdleThreads, trim: app.files.TrimBBGo, out: os.Stdout}
}

func (app application) bbCachePlan(ctx context.Context, c config) error {
	s, err := registry.Open(filepath.Join(c.state, "registry.sqlite"))
	if err != nil {
		return err
	}
	defer s.Close()
	return app.bbPass(c, s, nil).scan(ctx, false)
}

var (
	bbCacheName   = regexp.MustCompile(`^(go-build|go-cache|gocache|go[0-9]+-cache)$`)
	errBBHost     = errors.New("cannot confirm local BB home and host")
	errBBActivity = errors.New("BB thread activity unavailable")
	errBBActive   = errors.New("BB thread activity changed")
	errBBPressure = errors.New("BB cache trimming disabled or free space recovered")
)

func (c config) localBB() error {
	if c.BBHost == "" || c.BBHome != defaults(c.home).BBHome {
		return errBBHost
	}
	for _, key := range []string{"BB_HOME", "BB_DATA_DIR"} {
		if p := os.Getenv(key); p != "" && p != c.BBHome {
			return errBBHost
		}
	}
	real, err := filepath.EvalSymlinks(filepath.Join(c.BBHome, "thread-storage"))
	if err != nil || real != filepath.Join(c.BBHome, "thread-storage") {
		return errBBHost
	}
	f, err := os.OpenFile(filepath.Join(c.BBHome, "host-id"), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return errBBHost
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid()) || info.Sys().(*syscall.Stat_t).Nlink != 1 {
		return errBBHost
	}
	data, err := io.ReadAll(io.LimitReader(f, 256))
	if err != nil || len(data) == 256 || strings.TrimSpace(string(data)) != c.BBHost {
		return errBBHost
	}
	return nil
}

// Discover only direct children and the dedicated go-local/build-cache.
// The guard authenticates every component again before reading cache data.
func (c config) bbPaths(id string) ([]string, error) {
	root := filepath.Join(c.BBHome, "thread-storage", id)
	dir, err := os.OpenFile(root, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, errors.New("cannot read BB thread directory")
	}
	defer dir.Close()
	entries, err := dir.ReadDir(10001)
	if err != nil && !errors.Is(err, io.EOF) || len(entries) > 10000 {
		return nil, errors.New("incomplete BB thread directory")
	}
	var paths []string
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		switch {
		case bbCacheName.MatchString(e.Name()):
			paths = append(paths, filepath.Join(root, e.Name()))
		case e.Name() == "go-local":
			paths = append(paths, filepath.Join(root, "go-local", "build-cache"))
		}
	}
	slices.Sort(paths)
	return paths, nil
}

func (p bbCachePass) scan(ctx context.Context, apply bool) error {
	if runtime.GOOS != "darwin" {
		return errors.New("BB Go cache trimming requires macOS")
	}
	// Limit the whole preview. Each scheduled trim gets its own budget
	// so a slow cache cannot time out the following candidates.
	if !apply {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 2*time.Minute)
		defer cancel()
	}
	if err := p.c.localBB(); err != nil {
		return err
	}
	free, err := p.free(p.c.BBHome)
	if err != nil {
		return err
	}
	if apply && !p.allowed(free) {
		return nil
	}
	threads, err := p.idle(ctx, p.c.BBHost, p.c.NodeDir, time.Now())
	if err != nil {
		return errBBActivity
	}
	fmt.Fprintf(p.out, "BB Go cache: idle_24h=%d free=%.1f GiB enabled=%t automatic=%t apply=%t\n", len(threads), float64(free)/gib, p.c.BBGoCacheTrim, p.c.automatic(time.Now()), apply)
	ids := make([]string, 0, len(threads))
	for id := range threads {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	var candidates int
	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			return err
		}
		paths, err := p.c.bbPaths(id)
		if err != nil {
			fmt.Fprintf(p.out, "skip %s: %v\n", id, err)
			continue
		}
		for _, path := range paths {
			if err := ctx.Err(); err != nil {
				return err
			}
			candidates++
			err = p.checkLocation(ctx, threads[id], path, apply)
			if errors.Is(err, errBBPressure) {
				return ctx.Err()
			}
			if err != nil {
				return err
			}
		}
	}
	fmt.Fprintf(p.out, "BB Go cache locations checked: %d\n", candidates)
	return ctx.Err()
}

func (p bbCachePass) checkLocation(ctx context.Context, t evidence.IdleThread, path string, apply bool) error {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Minute)
	defer cancel()
	err := p.visit(ctx, t, path, apply)
	if errors.Is(err, registry.ErrScopeChanged) && ctx.Err() == nil {
		// A new registration requires a new full inspection. A partial
		// removal is reported separately and is never retried.
		err = p.visit(ctx, t, path, apply)
	}
	if errors.Is(err, registry.ErrScopeChanged) || errors.Is(err, errBBActive) || guard.BBRefused(err) {
		fmt.Fprintf(p.out, "skip %s: %v\n", t.ID, err)
		return ctx.Err()
	}
	return err
}

func (p bbCachePass) allowed(free uint64) bool {
	return p.c.BBGoCacheTrim && p.c.automatic(time.Now()) && free < 70*gib
}

func (p bbCachePass) visit(ctx context.Context, t evidence.IdleThread, path string, apply bool) error {
	rows, err := p.store.List()
	if err != nil {
		return err
	}
	scope := registry.ProtectedScope(rows)
	// An explicit protection of BB itself overrides the narrower opt-in.
	protected := slices.Clone(p.c.Protected)
	for _, key := range []string{"GOCACHE", "GOMODCACHE"} {
		if shared := os.Getenv(key); shared != "" && shared != "off" {
			protected = append(protected, shared)
		}
	}
	for _, root := range p.c.Inventory {
		protected = append(protected, root.Path)
	}
	protected = append(protected, p.c.Roots...)
	for _, q := range p.c.protected() {
		if q != p.c.BBHome {
			protected = append(protected, q)
		}
	}
	reserved := make([]string, 0, len(scope))
	for q, id := range scope {
		if overlap(q, path) {
			fmt.Fprintf(p.out, "skip %s: registered or pending\n", t.ID)
			return nil
		}
		protected = append(protected, q)
		reserved = append(reserved, id)
	}
	if !apply {
		n, err := p.trim(ctx, p.c.home, t.ID, path, protected, reserved, time.Now(), nil, nil)
		if err != nil {
			fmt.Fprintf(p.out, "skip %s: %v\n", t.ID, err)
		} else if n <= 0 {
			fmt.Fprintf(p.out, "skip %s: empty cache\n", t.ID)
		} else {
			fmt.Fprintf(p.out, "verified %s allocated=%d\n", t.ID, n)
		}
		return ctx.Err()
	}
	id, err := randomID()
	if err != nil {
		return err
	}
	out := model.Outcome{Resource: id, Agent: "bb", Kind: "cache", Recorded: time.Now().UTC(), Allocated: -1, Recovered: -1}
	a := removal{config: p.c, scheduled: true, verified: p.verified, store: p.store, scope: scope, outcome: &out}
	defer a.release()
	begin := func(identity string, n int64) error {
		if identity == "" || n <= 0 || a.started {
			return errors.New("invalid cache reservation")
		}
		if err := a.verify(); err != nil {
			return err
		}
		now := time.Now().UTC()
		a.original = model.Resource{ID: id, Path: path, Identity: identity, Session: id, Task: id, Agent: "bb", Kind: "cache", Purpose: "bb-go-trim", Created: now, Finished: now, LastUsed: now}
		if a.err = p.store.BeginBBTrim(a.original, now, scope); a.err != nil {
			return a.err
		}
		a.started = true
		scope[path] = identity
		out.Allocated = n
		return nil
	}
	ready := func() error {
		// Never hold the registration lock during the BB CLI round trip.
		a.release()
		current, err := p.idle(ctx, p.c.BBHost, p.c.NodeDir, time.Now())
		if err != nil {
			return errBBActivity
		}
		if current[t.ID] != t {
			return errBBActive
		}
		if err = p.c.localBB(); err != nil {
			return err
		}
		if err = a.ready(ctx); err != nil {
			return err
		}
		free, err := p.free(path)
		if err != nil {
			return err
		}
		if !p.allowed(free) {
			return errBBPressure
		}
		_, ok := policy.Decide(tierInput(free), a.original.Identity != "", true, false, false, false)
		if !ok {
			return errors.New("cache denied by policy")
		}
		return ctx.Err()
	}
	removed, trimErr := p.trim(ctx, p.c.home, t.ID, path, protected, reserved, time.Now(), begin, ready)
	a.release()
	if errors.Is(trimErr, model.ErrUnconfirmed) || a.started && (trimErr == nil && removed != out.Allocated || trimErr != nil && removed > 0) {
		return errors.New("BB trim unconfirmed, inspect pending removals")
	}
	if !a.started {
		if trimErr == nil && removed == 0 {
			fmt.Fprintf(p.out, "skip %s: empty cache\n", t.ID)
			return ctx.Err()
		}
		if trimErr == nil {
			return errors.New("missing BB cache reservation")
		}
		fmt.Fprintf(p.out, "skip %s: %v\n", t.ID, trimErr)
		return errors.Join(ctx.Err(), a.err)
	}
	out.Recorded = time.Now().UTC()
	if trimErr == nil {
		a.measure()
		out.Action, out.Reason = "removed", "verified BB Go build entries"
	} else {
		out.Action, out.Reason, out.Allocated = "keep", "BB Go cache revalidation refused", -1
	}
	if err = finishDecision(p.c, p.store, out); err != nil {
		return err
	}
	fmt.Fprintf(p.out, "%s %s BB Go cache allocated=%d\n", out.Action, t.ID, out.Allocated)
	return errors.Join(ctx.Err(), a.err, trimErr)
}
