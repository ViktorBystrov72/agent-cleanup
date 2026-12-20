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
	"strings"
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

  init | doctor | status | audit
  check-rattle [--sha256 HEX]      check the optional policy or require a matching active image
  rattle-source                    print the Rattle verification program
  enable-rattle ABSOLUTE_PATH [--sha256 HEX]
                                   verify and activate a trusted local build
  start SESSION | renew SESSION | finish [--failed] SESSION | complete TASK
  register --task TASK --session SESSION --kind KIND --path PATH [options]
  run TASK -- COMMAND [ARGS...]     create a registered per-command temp directory
  collect [--apply]                plan all eligible removals
  after-merge [--apply]            restrict the plan to merged worktrees
  install [--hooks] | uninstall    manage per-user macOS launchd jobs
  worktree REPO DEST BRANCH BASE   use a local clone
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

func register(c config, s *registry.Store, args []string, now time.Time) error {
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
	if gitKind(r.Kind) {
		if !strings.HasPrefix(r.MergeURL, "https://") || strings.ContainsAny(r.MergeURL, "@?# \n\t") || r.Target == "" {
			return errors.New("worktrees require --merge HTTPS URL and --target")
		}
		for field, argv := range map[*string][]string{&r.Origin: {"config", "--get", "remote.origin.url"}, &r.Branch: {"symbolic-ref", "--short", "HEAD"}, &r.SHA: {"rev-parse", "--verify", "HEAD"}} {
			cmd := exec.Command("git", append([]string{"-C", r.Path, "-c", "core.hooksPath=/dev/null"}, argv...)...)
			cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0"}
			data, err := cmd.Output()
			if err != nil {
				return errors.New("cannot establish worktree revision")
			}
			*field = strings.TrimSpace(string(data))
		}
		if strings.ContainsAny(strings.TrimPrefix(strings.TrimPrefix(r.Origin, "git@"), "ssh://git@"), "@?# \n\t") {
			return errors.New("credential-bearing origin rejected")
		}
	} else if r.MergeURL != "" || r.Target != "" {
		return errors.New("only worktrees may specify a merge")
	}
	if err := s.Put(r); err != nil {
		return err
	}
	fmt.Println(r.ID)
	return nil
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

func hook(s *registry.Store, args []string, in io.Reader, now time.Time) error {
	if len(args) != 2 || !validID(args[0]) {
		return errors.New("expected agent and event")
	}
	var body struct {
		Session string `json:"session_id"`
	}
	if err := json.NewDecoder(io.LimitReader(in, 4<<20)).Decode(&body); err != nil || !validID(body.Session) {
		return errors.New("missing session_id")
	}
	session := args[0] + ":" + body.Session
	switch args[1] {
	case "SessionStart", "UserPromptSubmit", "Stop":
		return s.Renew(session, now, now.Add(time.Hour))
	case "SessionEnd":
		return s.Finish(session, true, now)
	default:
		return errors.New("unknown hook event")
	}
}

func run(ctx context.Context, c config, args []string) error {
	if len(args) < 3 || !validID(args[0]) || args[1] != "--" {
		return errors.New("expected run TASK -- COMMAND ...")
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
	err = withStore(c, func(s *registry.Store) error {
		id, e := guard.Identity(tmp)
		if e != nil {
			return e
		}
		now := time.Now().UTC()
		return s.Put(model.Resource{ID: session, Task: args[0], Session: session, Agent: "cli", Path: tmp, Kind: "scratch", Identity: id, Created: now, LastUsed: now, LeaseUntil: now.Add(time.Hour)})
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
		now := time.Now().UTC()
		if e := s.Finish(session, result != nil, now); e != nil {
			return e
		}
		if c.automatic(now) {
			return collect(ctx, c, s, "collect", true, session)
		}
		return nil
	})
	return errors.Join(result, err)
}

func execute(ctx context.Context, c config, args []string) error {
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
	case "run":
		return run(ctx, c, a)
	case "audit":
		if len(a) == 0 {
			return snapshot(ctx, c)
		}
	case "tick":
		if len(a) == 1 && a[0] == "audit" {
			return snapshot(ctx, c)
		}
	case "clone":
		if len(a) == 2 {
			return reuse.Clone(a[0], a[1])
		}
	case "worktree":
		if len(a) == 4 {
			return reuse.Worktree(ctx, a[0], a[1], a[2], a[3])
		}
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
		case "register":
			return register(c, s, a, now)
		case "hook":
			return hook(s, a, os.Stdin, now)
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
				return s.Finish(a[0], failed, now)
			default:
				return s.Renew(a[0], now, now.Add(time.Hour))
			}
		case "tick":
			if len(a) == 1 && (a[0] == "watchdog" || a[0] == "merges" || a[0] == "collect") {
				return collect(ctx, c, s, a[0], c.automatic(now), "")
			}
		case "after-merge", "collect":
			if len(a) == 0 || len(a) == 1 && a[0] == "--apply" {
				if op == "after-merge" {
					op = "merges"
				}
				return collect(ctx, c, s, op, len(a) == 1, "")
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
			fmt.Printf("free=%.1f GiB resources=%d automatic=%t report=%s\n", float64(free)/gib, len(rows), c.automatic(now), c.report())
			if op == "doctor" {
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
