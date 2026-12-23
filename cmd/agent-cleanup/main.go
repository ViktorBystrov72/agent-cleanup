// Command agent-cleanup tracks and releases explicitly owned resources.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"syscall"
	"time"

	"github.com/ViktorBystrov72/agent-cleanup/internal/guard"
	"github.com/ViktorBystrov72/agent-cleanup/internal/model"
	"github.com/ViktorBystrov72/agent-cleanup/internal/policy"
	"github.com/ViktorBystrov72/agent-cleanup/internal/registry"
	"github.com/ViktorBystrov72/agent-cleanup/internal/reuse"
	"github.com/ViktorBystrov72/agent-cleanup/internal/scheduling"
)

const help = `agent-cleanup — track disposable resources and verify ownership before deletion

  init | doctor | status | audit | report
  bb-cache-plan                    inspect idle BB Go caches without trimming
  sync [--local-only] [--worktrees-only] [--limit N]
                                   refresh configured inventory without cleaning
  inventory [--kind KIND] [--json] inspect observed objects
  link --task ID [--target BRANCH] PATH | link --clear PATH
                                   correct a worktree observation
  touch ID                         record cache reuse
  check-rattle [--sha256 HEX]      check the optional policy or require a matching active image
  rattle-source                    print the Rattle verification program
  enable-rattle ABSOLUTE_PATH [--sha256 HEX]
                                   verify and activate a trusted local build
  start SESSION | renew SESSION | finish [--failed] SESSION | complete TASK
  register --task TASK --session SESSION --kind KIND --path PATH [options]
  run [--kind KIND] [--agent NAME] [--purpose TEXT] TASK -- COMMAND [ARGS...]
  collect [--apply]                plan all eligible removals
  after-merge [--apply]            restrict the plan to merged worktrees
  install [--hooks] | uninstall    manage per-user macOS launchd jobs
  worktree [--agent NAME] [--task ID --session ID --target BRANCH] REPO DEST BRANCH BASE
  venv PYTHON LOCK                 reuse a verified environment
  clone SRC DEST                   copy a file or tree, preferring APFS
  hook AGENT EVENT                 consume session JSON from stdin
  tick watchdog|merges|collect|audit

Manual removal requires --apply. Scheduled deletion requires a local opt-in
and a three-day trial. Use register --help for ownership and merge fields.`

var idPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:@/-]{0,199}$`)

func validID(s string) bool { return idPattern.MatchString(s) }
func randomID() (string, error) {
	var b [16]byte
	_, err := rand.Read(b[:])
	return hex.EncodeToString(b[:]), err
}

func register(ctx context.Context, c config, s *registry.Store, args []string, now time.Time, created *reuse.Creation) error {
	var r model.Resource
	f := flag.NewFlagSet("register", flag.ContinueOnError)
	f.StringVar(&r.Task, "task", "", "task identifier")
	f.StringVar(&r.Session, "session", "", "unique owner session")
	f.StringVar(&r.Agent, "agent", "cli", "agent name")
	f.StringVar(&r.Kind, "kind", "", "scratch, test, review, log, build, cache, go-module, worktree, task-worktree, docker-container, docker-image or docker-volume")
	f.StringVar(&r.Path, "path", "", "absolute path below a managed root or exact Docker identifier")
	f.StringVar(&r.Purpose, "purpose", "", "short non-sensitive purpose")
	f.StringVar(&r.ID, "id", "", "stable resource ID (mandatory for Docker)")
	f.StringVar(&r.Identity, "identity", "", "Docker ownership nonce")
	f.BoolVar(&r.Shared, "shared", false, "track but never remove")
	f.StringVar(&r.MergeURL, "merge", "", "trusted pull or merge request URL")
	f.BoolVar(&r.AutoMerge, "auto-merge", false, "discover the request after the final push")
	f.StringVar(&r.Target, "target", "", "expected target branch")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || !validID(r.Task) || !validID(r.Agent) || !validID(r.Session) || r.Path == "" || r.Kind == "" {
		return errors.New("register requires task, agent, session, path and kind")
	}
	r.Created = now
	r.LastUsed = now
	r.LeaseUntil = now.Add(time.Hour)
	if dockerKind(r.Kind) {
		if !validID(r.Identity) || len(r.Identity) < 16 || !validID(r.ID) {
			return errors.New("Docker requires a unique id and ownership nonce")
		}
	} else {
		if !c.managed(r.Path) {
			return errors.New("path outside dedicated managed roots or protected")
		}
		var err error
		r.Identity, err = guard.Identity(r.Path)
		if err != nil {
			return err
		}
		if r.ID == "" {
			r.ID, err = randomID()
			if err != nil {
				return err
			}
		}
	}
	if !validID(r.ID) {
		return errors.New("invalid resource ID")
	}
	var observation model.Observation
	var observing bool
	if gitKind(r.Kind) {
		var err error
		observation, observing, err = setRevision(ctx, c, &r)
		if err != nil {
			return err
		}
	} else if r.MergeURL != "" || r.Target != "" || r.AutoMerge {
		return errors.New("only worktrees may specify a merge")
	}
	if created != nil {
		if !observing || !matchesCreation(observation, *created) || created.Check(ctx, r.Path, c.protected()) != nil {
			return errors.New("new worktree changed before registration")
		}
	}
	if err := s.Put(r); err != nil {
		return err
	}
	if observing {
		observation.Seen = now
		if err := s.Observe(observation); err != nil {
			return fmt.Errorf("registered %s, run sync to refresh inventory: %w", r.ID, err)
		}
	}
	fmt.Println(r.ID)
	return nil
}

// Only creation of a new registration competes with the mutation itself.
// Session hooks need neither this barrier nor the long-running cleanup lock.
func withRegistration(c config, fn func(*registry.Store) error) error {
	l, err := lock(c.state, "registration")
	if err != nil {
		return err
	}
	defer l.Close()
	return withStore(c, fn)
}

func withStore(c config, fn func(*registry.Store) error) error {
	l, err := lock(c.state, "collector")
	if err != nil {
		return err
	}
	defer l.Close()
	s, err := registry.Open(filepath.Join(c.state, "registry.sqlite"))
	if err != nil {
		return err
	}
	defer s.Close()
	return fn(s)
}

func hook(ctx context.Context, c config, s *registry.Store, args []string, in io.Reader, now time.Time) error {
	return hookWithPressure(ctx, c, s, args, in, now, space, os.Stdout)
}

func hookWithPressure(ctx context.Context, c config, s *registry.Store, args []string, in io.Reader, now time.Time, measure func(string) (uint64, error), out io.Writer) error {
	if len(args) != 2 || !validID(args[0]) {
		return errors.New("expected agent and event")
	}
	var body struct {
		Session string          `json:"session_id"`
		CWD     json.RawMessage `json:"cwd"`
	}
	const limit = 4 << 20
	b, err := io.ReadAll(io.LimitReader(in, limit+1))
	if err != nil || len(b) > limit || json.Unmarshal(b, &body) != nil || !validID(body.Session) {
		return errors.New("missing session_id")
	}
	session := args[0] + ":" + body.Session
	switch args[1] {
	case "SessionStart", "UserPromptSubmit", "Stop":
		err = s.Renew(session, now, now.Add(time.Hour))
	case "SessionEnd":
		err = finish(ctx, c, s, session, true, now)
	default:
		return errors.New("unknown hook event")
	}
	if err != nil {
		return err
	}
	var cwd string
	if json.Unmarshal(body.CWD, &cwd) == nil {
		if err := hint(c, s, cwd, args[0], now); err != nil {
			return err
		}
	}
	if c.PressureAlerts && args[1] == "UserPromptSubmit" && (args[0] == "codex" || args[0] == "claude") {
		if free, err := measure(c.state); err == nil {
			return promptAdvice(c, free, out)
		}
	}
	return nil
}

type application struct{ files guard.Checker }

func (app application) run(ctx context.Context, c config, args []string) error {
	f := flag.NewFlagSet("run", flag.ContinueOnError)
	kind := f.String("kind", "scratch", "temporary directory kind")
	agent := f.String("agent", "cli", "agent name")
	purpose := f.String("purpose", "", "short non-sensitive purpose")
	if err := f.Parse(args); err != nil {
		return err
	}
	args = f.Args()
	if len(args) < 3 || !validID(args[0]) || args[1] != "--" || !validID(*agent) ||
		!slices.Contains([]string{"scratch", "test", "review", "build", "cache", "go-module"}, *kind) {
		return errors.New("expected run [--kind scratch|test|review|build|cache|go-module] [--agent NAME] TASK -- COMMAND ...")
	}
	session, err := randomID()
	if err != nil {
		return err
	}
	base := defaults(c.home).Roots[0]
	if !c.managed(filepath.Join(base, session)) {
		return errors.New("default managed root disabled")
	}
	if err = privateDir(base); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(base, "job-")
	if err != nil {
		return err
	}
	err = withRegistration(c, func(s *registry.Store) error {
		id, e := guard.Identity(tmp)
		if e != nil {
			return e
		}
		now := time.Now().UTC()
		if err := s.Hint(tmp, id, *agent, "cli", now); err != nil {
			return err
		}
		return s.Put(model.Resource{ID: session, Task: args[0], Session: session, Agent: *agent, Path: tmp, Kind: *kind, Purpose: *purpose, Identity: id, Created: now, LastUsed: now, LeaseUntil: now.Add(time.Hour)})
	})
	if err != nil {
		os.Remove(tmp)
		return err
	}
	cmd := exec.CommandContext(ctx, args[2], args[3:]...)
	cmd.Env = append(os.Environ(), "TMPDIR="+tmp, "TMP="+tmp, "TEMP="+tmp, "AGENT_CLEANUP_SESSION="+session)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Stdin = os.Stdin
	result := cmd.Run()
	err = withStore(c, func(s *registry.Store) error {
		return finish(context.WithoutCancel(ctx), c, s, session, result != nil, time.Now().UTC())
	})
	if err == nil && c.automatic(time.Now()) {
		err = app.collect(ctx, c, "collect", true, session, true)
	}
	return errors.Join(result, err)
}

func execute(ctx context.Context, c config, args []string) error {
	return application{}.execute(ctx, c, args)
}

func (app application) execute(ctx context.Context, c config, args []string) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" {
		fmt.Println(help)
		return nil
	}
	op, a := args[0], args[1:]
	if op == "rattle-source" && len(a) == 0 {
		_, err := fmt.Print(policy.Source())
		return err
	}
	if op == "init" && len(a) == 0 {
		if err := c.init(); err != nil {
			return err
		}
		fmt.Println(c.file)
		return nil
	}
	if err := c.load(); err != nil {
		if op == "audit" && len(a) == 0 || op == "tick" && len(a) == 1 && a[0] == "audit" {
			fallback := defaults(c.home)
			if e := privateDir(fallback.state); e != nil {
				return e
			}
			return snapshot(ctx, fallback, "Configuration unavailable. Only default paths were checked.")
		}
		return err
	}
	switch op {
	case "bb-cache-plan":
		if len(a) == 0 {
			return app.bbCachePlan(ctx, c)
		}
	case "run":
		return app.run(ctx, c, a)
	case "register":
		return withRegistration(c, func(s *registry.Store) error {
			return register(ctx, c, s, a, time.Now().UTC(), nil)
		})
	case "sync":
		return syncCommand(ctx, c, a)
	case "inventory":
		return inventoryCommand(ctx, c, a)
	case "report":
		if len(a) == 0 {
			return report(ctx, c, os.Stdout)
		}
	case "audit":
		if len(a) == 0 {
			return auditCommand(ctx, c)
		}
	case "tick":
		if len(a) == 1 && a[0] == "audit" {
			return auditCommand(ctx, c)
		}
		if len(a) == 1 && (a[0] == "merges" || a[0] == "collect") {
			if err := refresh(ctx, c, a[0], defaultLimit, false); err != nil {
				return err
			}
		}
		if len(a) == 1 && a[0] == "watchdog" {
			return app.watchdog(ctx, c)
		}
		if len(a) == 1 && (a[0] == "merges" || a[0] == "collect") {
			return app.collect(ctx, c, a[0], c.automatic(time.Now()), "", true)
		}
	case "after-merge", "collect":
		if len(a) == 0 || len(a) == 1 && a[0] == "--apply" {
			if op == "after-merge" {
				if err := refresh(ctx, c, "merges", defaultLimit, false); err != nil {
					return err
				}
				op = "merges"
			}
			return app.collect(ctx, c, op, len(a) == 1, "", false)
		}
	case "enable-rattle":
		// Policy activation cannot race an in-flight cleanup pass.
		l, err := lock(c.state, "cleanup")
		if err != nil {
			return err
		}
		defer l.Close()
	case "clone":
		if len(a) == 2 {
			return reuse.Clone(a[0], a[1])
		}
	case "worktree":
		return createWorktree(ctx, c, a)
	case "venv":
		if len(a) == 2 {
			path, err := reuse.Venv(ctx, filepath.Join(c.state, "venvs"), a[0], a[1])
			if err == nil {
				fmt.Println(path)
			}
			return err
		}
	case "install":
		if len(a) == 0 || len(a) == 1 && a[0] == "--hooks" {
			bin, err := os.Executable()
			if err != nil {
				return err
			}
			return scheduling.Install(bin, c.home, len(a) == 1)
		}
	case "uninstall":
		if len(a) == 0 {
			return scheduling.Uninstall(c.home)
		}
	}
	return withStore(c, func(s *registry.Store) error {
		now := time.Now().UTC()
		switch op {
		case "enable-rattle", "check-rattle":
			return rattleCommand(ctx, c, s, op, a, policy.VerifyForInstall, os.Stdout)
		case "link":
			return link(ctx, c, s, a, now)
		case "touch":
			if len(a) == 1 && validID(a[0]) {
				return touch(c, s, a[0], now)
			}
		case "hook":
			return hook(ctx, c, s, a, os.Stdin, now)
		case "start", "renew", "finish", "complete":
			failed := op == "finish" && len(a) == 2 && a[0] == "--failed"
			if failed {
				a = a[1:]
			}
			if len(a) != 1 || !validID(a[0]) {
				return errors.New("expected one session or task identifier")
			}
			switch op {
			case "complete":
				return s.Complete(a[0], now)
			case "finish":
				return finish(ctx, c, s, a[0], failed, now)
			default:
				return s.Renew(a[0], now, now.Add(time.Hour))
			}
		case "doctor", "status":
			if len(a) > 0 {
				break
			}
			rows, err := s.List()
			if err != nil {
				return err
			}
			free, err := space(c.state)
			if err != nil {
				return err
			}
			summary, err := s.Summary()
			if err != nil {
				return err
			}
			n, err := s.ObservationCount()
			if err != nil {
				return err
			}
			fmt.Printf("free=%.1f GiB resources=%d observed=%d pending=%d automatic=%t report=%s\n", float64(free)/gib, len(rows), n, len(summary.Pending), c.automatic(now), c.report())
			if op == "doctor" {
				fmt.Printf("pressure=%s alerts=%t bb_go_cache_trim=%t\n", pressureTier(free), c.PressureAlerts, c.BBGoCacheTrim)
				if len(rows) == 0 && c.BBGoCacheTrim {
					fmt.Println("No persistent registrations. Inspect idle Go caches with agent-cleanup bb-cache-plan.")
				} else if len(rows) == 0 {
					fmt.Println("No registered resources. The collector cannot reclaim observed data.")
				}
				for _, b := range []string{"git", "docker", "bb", "python3", "launchctl"} {
					_, err := exec.LookPath(b)
					fmt.Printf("%s available=%t\n", b, err == nil)
				}
				return rattleStatus(ctx, c, s)
			} else {
				for _, r := range rows {
					fmt.Printf("%s %s task=%s session=%s finished=%t shared=%t path=%q\n", r.ID, r.Kind, r.Task, r.Session, !r.Finished.IsZero(), r.Shared, r.Path)
				}
			}
			return nil
		}
		return errors.New("invalid command or arguments; see agent-cleanup help")
	})
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	home, err := os.UserHomeDir()
	if err == nil {
		home, err = filepath.EvalSymlinks(home)
	}
	if err == nil {
		err = execute(ctx, defaults(home), os.Args[1:])
	}
	if err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "agent-cleanup:", err)
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() > 0 {
			os.Exit(exit.ExitCode())
		}
		os.Exit(1)
	}
}
