// Package scheduling manages per-user macOS LaunchAgents and optional CLI hooks.
// The caller owns safety policy, probation and the global execution lock.
package scheduling

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"unicode/utf8"
)

// launchd does not source the user's shell profile.
const jobPath = "/usr/bin:/bin:/usr/sbin:/sbin:" +
	"/Applications/bb.app/Contents/Resources/app.asar.unpacked/node_modules/bb-app/host-daemon/dist:" +
	"/Applications/Docker.app/Contents/Resources/bin:/opt/homebrew/bin:/usr/local/bin"

const environment = `  <key>EnvironmentVariables</key>
  <dict><key>PATH</key><string>` + jobPath + `</string></dict>
`

type job struct {
	name    string
	seconds int
}

var jobs = []job{{"watchdog", 300}, {"merges", 600}, {"collect", 3600}, {"audit", 86400}}

func (j job) label() string { return "io.github.agent-cleanup." + j.name }
func (j job) plist(bin string) []byte {
	return j.render(bin, environment)
}

func (j job) render(bin, env string) []byte {
	if bin == "" {
		return nil
	}
	var escaped bytes.Buffer
	xml.EscapeText(&escaped, []byte(bin))
	return fmt.Appendf(nil, `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>%s</string>
  <key>ProgramArguments</key>
  <array><string>%s</string><string>tick</string><string>%s</string></array>
  <key>StartInterval</key><integer>%d</integer>
%s</dict>
</plist>
`, j.label(), escaped.String(), j.name, j.seconds, env)
}

type controller interface {
	loaded(label, path string) (bool, error)
	change(action, label, path string) error
}

type launchctl string

func (l launchctl) loaded(label, path string) (bool, error) {
	out, err := exec.Command("/bin/launchctl", "print", string(l)+"/"+label).Output()
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() == 113 {
			return false, nil
		}
		return false, fmt.Errorf("inspect %s: %w", label, err)
	}
	for line := range strings.Lines(string(out)) {
		if strings.TrimSpace(line) == "path = "+path {
			return true, nil
		}
	}
	return false, fmt.Errorf("unverified service path for %s", label)
}
func (l launchctl) change(action, label, path string) error {
	args := []string{action, string(l), path}
	if action == "bootout" {
		args = []string{action, string(l) + "/" + label}
	}
	if err := exec.Command("/bin/launchctl", args...).Run(); err != nil {
		return fmt.Errorf("%s %s: %w", action, label, err)
	}
	return nil
}

type state struct {
	ID, Bin, HookBin string
	Clients          map[string]hookState
}

func validPath(s string) bool {
	return filepath.IsAbs(s) && filepath.Clean(s) == s && s != "/" && utf8.ValidString(s) && strings.IndexFunc(s, func(r rune) bool { return r < 32 || r == 0xfffe || r == 0xffff }) < 0
}

// Install registers four jobs for an absolute executable path. With hooks
// enabled it also reconciles Codex and Claude settings. Otherwise it leaves
// any existing integrations untouched.
func Install(bin, home string, hooks bool) error {
	if !validPath(bin) {
		return errors.New("expected absolute executable path")
	}
	info, err := os.Stat(bin)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
		return errors.New("invalid executable")
	}
	return run(bin, home, hooks)
}

// Uninstall removes verified jobs and managed hooks, preserving other entries.
func Uninstall(home string) error { return run("", home, false) }

func run(bin, home string, hooks bool) error {
	if runtime.GOOS != "darwin" {
		return errors.New("launchd requires macOS")
	}
	return reconcile(bin, home, hooks, launchctl(fmt.Sprintf("gui/%d", os.Getuid())))
}

func reconcile(bin, home string, hooks bool, ctl controller) (err error) {
	if !validPath(home) {
		return errors.New("expected absolute home directory")
	}
	dir, err := os.Open(home)
	if err != nil {
		return err
	}
	defer dir.Close()
	if err = syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return err
	}
	manifest, err := read(filepath.Join(home, ".agent-cleanup-scheduling.json"), false)
	if err != nil {
		return err
	}
	var old state
	if manifest.info != nil {
		if err = decode(manifest.data, &old); err != nil {
			return err
		}
		token, e := hex.DecodeString(old.ID)
		if e != nil || len(token) != 16 || !validPath(old.Bin) || !old.validHooks() {
			return errors.New("invalid scheduling ownership record")
		}
	} else if bin == "" {
		return nil
	}
	next := old
	next.Bin = bin
	if next.ID == "" {
		var token [16]byte
		rand.Read(token[:])
		next.ID = hex.EncodeToString(token[:])
	}
	// Verify all jobs before stopping any active service.
	var plans []jobPlan
	for _, j := range jobs {
		plan, e := inspect(ctl, j, home, old.Bin)
		if e != nil {
			return e
		}
		plans = append(plans, plan)
	}
	var tx transaction
	defer func() {
		if err != nil {
			err = errors.Join(err, tx.rollback())
		}
	}()
	if hooks || bin == "" && old.HookBin != "" {
		next.HookBin = bin
		next.Clients = map[string]hookState{}
		if err = tx.hooks(home, bin, &old, &next); err != nil {
			return err
		}
	}
	for _, plan := range plans {
		if err = tx.job(ctl, plan, bin); err != nil {
			return err
		}
	}
	var data []byte
	if bin != "" {
		data, err = json.Marshal(next)
		if err != nil {
			return err
		}
	}
	return tx.write(manifest, data)
}

func (s state) validHooks() bool {
	if s.HookBin == "" {
		return len(s.Clients) == 0
	}
	if !validPath(s.HookBin) || len(s.Clients) != len(clients) {
		return false
	}
	for _, c := range clients {
		if _, ok := s.Clients[c.agent]; !ok {
			return false
		}
	}
	return true
}

type jobPlan struct {
	job
	f      file
	loaded bool
}

func inspect(ctl controller, j job, home, old string) (jobPlan, error) {
	label := j.label()
	path := filepath.Join(home, "Library", "LaunchAgents", label+".plist")
	f, err := read(path, false)
	if err != nil {
		return jobPlan{}, err
	}
	// Accept the exact previous template for upgrades and removal.
	verified := bytes.Equal(f.data, j.plist(old)) || bytes.Equal(f.data, j.render(old, ""))
	if (f.info != nil) != (old != "") || !verified {
		return jobPlan{}, fmt.Errorf("unverified plist for %s", label)
	}
	loaded, err := ctl.loaded(label, path)
	if err != nil {
		return jobPlan{}, err
	}
	if loaded && old == "" {
		return jobPlan{}, fmt.Errorf("service already registered: %s", label)
	}
	return jobPlan{j, f, loaded}, nil
}
func (t *transaction) job(ctl controller, plan jobPlan, bin string) error {
	f := plan.f
	label, path := plan.label(), f.path
	if err := f.check(); err != nil {
		return err
	}
	loaded, err := ctl.loaded(label, path)
	if err != nil {
		return err
	}
	if loaded != plan.loaded {
		return fmt.Errorf("registration changed for %s", label)
	}
	if loaded && bytes.Equal(f.data, plan.plist(bin)) {
		return nil
	}
	if loaded {
		if err = ctl.change("bootout", label, path); err != nil {
			return err
		}
		*t = append(*t, func() error {
			restored, e := read(path, false)
			if e != nil {
				return e
			}
			if !bytes.Equal(restored.data, f.data) {
				return errors.New("cannot reload modified plist")
			}
			return ctl.change("bootstrap", label, path)
		})
	}
	if err = t.write(f, plan.plist(bin)); err != nil {
		return err
	}
	if bin == "" {
		return nil
	}
	if err = ctl.change("bootstrap", label, path); err != nil {
		return err
	}
	*t = append(*t, func() error { return ctl.change("bootout", label, path) })
	return nil
}
