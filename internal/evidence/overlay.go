// Package evidence adds transient activity hints to report snapshots.
package evidence

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ViktorBystrov72/agent-cleanup/internal/guard"
	"github.com/ViktorBystrov72/agent-cleanup/internal/model"
)

var (
	unavailable = errors.New("cannot verify BB activity")
	identifier  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
)

type thread struct {
	ID          string           `json:"id"`
	Provider    string           `json:"providerId"`
	Environment json.RawMessage  `json:"environmentId"`
	Deleted     *json.RawMessage `json:"deletedAt"`
}

type environment struct {
	ID     string `json:"id"`
	Host   string `json:"hostId"`
	Status string `json:"status"`
	Path   string `json:"path"`
}

// Overlay annotates a report in memory. Activity is not proof of ownership.
// A failed listing leaves the entire snapshot unchanged.
func Overlay(ctx context.Context, observations []model.Observation, hostID, nodeDir string) error {
	if hostID == "" {
		return nil
	}
	if !identifier.MatchString(hostID) || (nodeDir != "" && (!filepath.IsAbs(nodeDir) || filepath.Clean(nodeDir) != nodeDir || strings.ContainsAny(nodeDir, ":\x00"))) {
		return unavailable
	}
	candidates := make(map[string][]int)
	for i, o := range observations {
		switch o.Kind {
		case "worktree", "test", "review", "build", "cache":
			if !o.Stale && o.Identity != "" && cleanPath(o.Path) {
				candidates[o.Path] = append(candidates[o.Path], i)
			}
		}
	}
	if len(candidates) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	paths := make(map[string]string)
	err := list(ctx, nodeDir, []string{"environment", "list", "--json", "--host", hostID}, func(e environment) (string, error) {
		if e.Host == "" || e.Status == "" {
			return "", unavailable
		}
		if e.Host == hostID && e.Status == "ready" {
			if e.Path == "" {
				return "", unavailable
			}
			if cleanPath(e.Path) {
				paths[e.ID] = e.Path
			}
		}
		return e.ID, nil
	})
	if err != nil {
		return err
	}
	providers := make(map[string]string)
	err = list(ctx, nodeDir, []string{"thread", "list", "--include-archived", "--include-hidden", "--json"}, func(t thread) (string, error) {
		if t.Deleted != nil {
			return t.ID, nil
		}
		// Hostless threads have a null environment.
		var id *string
		if json.Unmarshal(t.Environment, &id) != nil {
			return "", unavailable
		}
		if id == nil {
			return t.ID, nil
		}
		if !identifier.MatchString(*id) || !identifier.MatchString(t.Provider) || t.Provider == "multiple" || t.Provider == "unknown" {
			return "", unavailable
		}
		if path, ok := paths[*id]; ok {
			providers[path] = combine(providers[path], t.Provider)
		}
		return t.ID, nil
	})
	if err != nil {
		return err
	}

	hints := make(map[string]string)
	for path, provider := range providers {
		if ctx.Err() != nil {
			return unavailable
		}
		// Walk lexical ancestors first. Never inspect unrelated environment paths.
		checked := false
		for p := path; p != "/"; p = filepath.Dir(p) {
			if len(candidates[p]) == 0 {
				continue
			}
			if !checked {
				if _, err := guard.Identity(path); err != nil {
					break
				}
				info, err := os.Lstat(path)
				if err != nil || !info.IsDir() {
					break
				}
				checked = true
			}
			hints[p] = combine(hints[p], provider)
		}
	}
	identities := make(map[string]string)
	for path := range hints {
		if ctx.Err() != nil {
			return unavailable
		}
		identities[path], _ = guard.Identity(path)
	}
	if ctx.Err() != nil {
		return unavailable
	}
	for path, provider := range hints {
		for _, i := range candidates[path] {
			o := &observations[i]
			if identities[path] != o.Identity {
				o.Agent, o.Evidence = "", ""
				o.Stale = true
				continue
			}
			annotate(o, provider)
		}
	}
	return nil
}

func annotate(o *model.Observation, provider string) {
	if o.Agent == provider && (o.Evidence == "hook" || o.Evidence == "cli") {
		return
	}
	if o.Evidence != "" {
		provider = combine(o.Agent, provider)
	}
	o.Agent, o.Evidence = provider, "bb"
	if provider == "multiple" {
		o.Evidence = "multiple"
	}
}

func combine(previous, current string) string {
	if previous != "" && previous != current {
		return "multiple"
	}
	return current
}

func cleanPath(path string) bool {
	return len(path) <= 4096 && filepath.IsAbs(path) && path != "/" && filepath.Clean(path) == path && !strings.ContainsAny(path, "\x00\r\n")
}

const (
	pageSize  = 200
	maxPages  = 100
	maxOutput = 4 << 20
)

type output struct{ buf bytes.Buffer }

func (o *output) Write(p []byte) (int, error) {
	if len(p) > maxOutput-o.buf.Len() {
		return 0, unavailable
	}
	return o.buf.Write(p)
}

func list[T any](ctx context.Context, nodeDir string, args []string, visit func(T) (string, error)) error {
	seen := make(map[string]bool)
	for page := 0; page < maxPages; page++ {
		params := append(args, "--limit", strconv.Itoa(pageSize), "--offset", strconv.Itoa(page*pageSize))
		cmd := exec.CommandContext(ctx, "bb", params...)
		cmd.WaitDelay = time.Second
		if nodeDir != "" {
			cmd.Env = append(os.Environ(), "PATH="+os.Getenv("PATH")+":"+nodeDir)
		}
		var out output
		cmd.Stdout = &out
		// Discard stderr and never propagate command output or decoder diagnostics.
		if cmd.Run() != nil || !utf8.Valid(out.buf.Bytes()) {
			return unavailable
		}
		dec := json.NewDecoder(&out.buf)
		if token, err := dec.Token(); err != nil || token != json.Delim('[') {
			return unavailable
		}
		count := 0
		for dec.More() {
			var row T
			if count == pageSize || dec.Decode(&row) != nil {
				return unavailable
			}
			count++
			id, err := visit(row)
			if err != nil || !identifier.MatchString(id) || seen[id] {
				return unavailable
			}
			seen[id] = true
		}
		if token, err := dec.Token(); err != nil || token != json.Delim(']') {
			return unavailable
		}
		if _, err := dec.Token(); err != io.EOF {
			return unavailable
		}
		if count < pageSize {
			return nil
		}
	}
	return unavailable
}
