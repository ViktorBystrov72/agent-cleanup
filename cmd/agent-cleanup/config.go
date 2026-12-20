package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

type credential struct {
	Env  string `json:"env"`
	File string `json:"file,omitempty"`
}

type config struct {
	Roots             []string              `json:"roots"`
	Protected         []string              `json:"protected"`
	AuditRoots        []string              `json:"audit_roots"`
	Hosts             map[string]credential `json:"hosts"`
	AllowNotes        bool                  `json:"allow_disposable_notes"`
	ApplyAfter        time.Time             `json:"apply_after,omitempty"`
	NodeDir           string                `json:"bb_node_dir,omitempty"`
	BBHome            string                `json:"bb_home"`
	home, state, file string
}

func defaults(home string) config {
	state := filepath.Join(home, ".local", "share", "agent-cleanup")
	managed := filepath.Join(home, ".cache", "agent-cleanup", "managed")
	return config{home: home, state: state, file: filepath.Join(home, ".config", "agent-cleanup", "config.json"),
		Roots: []string{managed}, AuditRoots: []string{managed}, BBHome: filepath.Join(home, ".bb"),
		Hosts: map[string]credential{"github.com": {Env: "GH_TOKEN"}}}
}

func (c config) protected() []string {
	return append([]string{c.state, filepath.Dir(c.file), c.BBHome, filepath.Join(c.home, ".bb"), filepath.Join(c.home, ".ssh"), filepath.Join(c.home, ".gnupg"), filepath.Join(c.home, ".config"), filepath.Join(c.home, ".agents"), filepath.Join(c.home, ".codex"), filepath.Join(c.home, ".claude")}, c.Protected...)
}

func (c config) report() string { return filepath.Join(c.state, "disk.md") }

func privateDir(p string) error {
	if err := os.MkdirAll(p, 0700); err != nil {
		return err
	}
	st, err := os.Lstat(p)
	if err != nil {
		return err
	}
	if !st.IsDir() || st.Mode().Perm()&0077 != 0 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid()) {
		return fmt.Errorf("expected private directory owned by current user: %s", p)
	}
	real, err := filepath.EvalSymlinks(p)
	if err != nil || real != p {
		return fmt.Errorf("unexpected path alias: %s", p)
	}
	return nil
}

func (c config) init() error {
	for _, dir := range []string{c.state, filepath.Dir(c.file), c.Roots[0]} {
		if err := privateDir(dir); err != nil {
			return err
		}
	}
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.OpenFile(c.file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if errors.Is(err, os.ErrExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if _, err = f.Write(append(b, '\n')); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func (c *config) load() error {
	for _, dir := range []string{c.state, filepath.Dir(c.file)} {
		if err := privateDir(dir); err != nil {
			return err
		}
	}
	st, err := os.Lstat(c.file)
	if err != nil {
		return fmt.Errorf("run agent-cleanup init first: %w", err)
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid()) {
		return errors.New("config must be a private file owned by current user")
	}
	b, err := os.ReadFile(c.file)
	if err != nil {
		return err
	}
	c.Hosts = nil
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if !json.Valid(b) || dec.Decode(c) != nil {
		return errors.New("invalid config file")
	}
	for _, p := range append(append(append([]string{c.BBHome}, c.Roots...), c.Protected...), c.AuditRoots...) {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p || p == "/" || p == c.home {
			return errors.New("use absolute, clean paths below dedicated directories")
		}
	}
	for _, root := range c.Roots {
		if !below(c.home, root) {
			return errors.New("managed roots must be below home")
		}
		for _, p := range c.protected() {
			if overlap(root, p) {
				return errors.New("managed root overlaps protected path")
			}
		}
	}
	return nil
}
func below(base, path string) bool { return strings.HasPrefix(path, base+string(os.PathSeparator)) }
func overlap(a, b string) bool     { return a == b || below(a, b) || below(b, a) }

func (c config) tokens() map[string]string {
	out := make(map[string]string)
	for host, src := range c.Hosts {
		if host == "" || strings.ContainsAny(host, "/@: ") {
			continue
		}
		token := os.Getenv(src.Env)
		if token == "" && src.Env != "" && src.File != "" {
			f, err := os.Open(src.File)
			if err != nil {
				continue
			}
			s := bufio.NewScanner(f)
			for s.Scan() {
				k, v, ok := strings.Cut(strings.TrimPrefix(strings.TrimSpace(s.Text()), "export "), "=")
				if ok && strings.TrimSpace(k) == src.Env {
					token = strings.Trim(strings.TrimSpace(v), "'\"")
					break
				}
			}
			f.Close()
		}
		out[host] = token
	}
	return out
}

func lock(dir, name string) (*os.File, error) {
	f, err := os.OpenFile(filepath.Join(dir, name+".lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	// Several launchd intervals can fall on the same second. Queue briefly
	// for a short transaction without holding up an interactive agent indefinitely.
	deadline := time.Now().Add(5 * time.Second)
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return f, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) || time.Now().After(deadline) {
			f.Close()
			return nil, fmt.Errorf("%s lock unavailable: %w", name, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}
func space(path string) (uint64, error) {
	var s syscall.Statfs_t
	if err := syscall.Statfs(path, &s); err != nil {
		return 0, err
	}
	return uint64(s.Bavail) * uint64(s.Bsize), nil
}
