package inventory

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"unicode"
	"unicode/utf8"

	"github.com/ViktorBystrov72/agent-cleanup/internal/guard"
	"github.com/ViktorBystrov72/agent-cleanup/internal/model"
)

var (
	notLinked  = errors.New("not a linked worktree")
	invalidGit = errors.New("invalid or inaccessible worktree metadata")
	ticket     = regexp.MustCompile(`\b([A-Z][A-Z0-9]*-[0-9]+)\b`)
	revision   = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)
	cloneURL   = regexp.MustCompile(`^((https://|ssh://git@)[a-z0-9][a-z0-9.-]*/|git@[a-z0-9][a-z0-9.-]*:)[a-zA-Z0-9_.-]+(/[a-zA-Z0-9_.-]+)+/?$`)
)

// Inspect checks a single direct child without walking the checkout.
func Inspect(ctx context.Context, r Root, path string, protected []string) (model.Observation, error) {
	if r.Kind != "worktree" || filepath.Dir(path) != r.Path || !safePath(path, false) {
		return model.Observation{}, unsafePath
	}
	s, dir, err := start(ctx, r, protected)
	if err != nil {
		return model.Observation{}, err
	}
	defer dir.Close()
	if s.protected.blocked(path, true) {
		return model.Observation{}, unsafePath
	}
	info, err := dir.Lstat(filepath.Base(path))
	if err != nil || !info.IsDir() || s.protected.ancestors[identity(info)] || device(info) != device(s.baseInfo) {
		return model.Observation{}, unsafePath
	}
	return s.inspect(ctx, path, info)
}

// Read only bounded, ordinary metadata files. Never invoke Git or process
// repository-controlled includes, filters, hooks or remote helpers.
func (s *scanner) read(ctx context.Context, p string, limit int64) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if !safePath(p, true) || s.protected.blocked(p, true) {
		return "", invalidGit
	}
	dir, err := s.protected.directory(filepath.Dir(p), true)
	if err != nil {
		return "", err
	}
	defer dir.Close()
	name := filepath.Base(p)
	st, err := dir.Lstat(name)
	if err != nil {
		return "", err
	}
	if name == ".git" && st.IsDir() {
		return "", notLinked
	}
	if !st.Mode().IsRegular() || st.Sys().(*syscall.Stat_t).Nlink != 1 || st.Size() > limit {
		return "", invalidGit
	}
	f, err := dir.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return "", invalidGit
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(st, opened) {
		return "", invalidGit
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(b)) != st.Size() || !utf8.Valid(b) || strings.IndexByte(string(b), 0) >= 0 {
		return "", invalidGit
	}
	return string(b), nil
}

func (s *scanner) line(ctx context.Context, p string) (string, error) {
	data, err := s.read(ctx, p, 8192)
	line := strings.TrimSuffix(strings.TrimSuffix(data, "\n"), "\r")
	if err == nil && (line == "" || strings.IndexFunc(line, unicode.IsControl) >= 0) {
		return "", invalidGit
	}
	return line, err
}

// Reject paths that would silently discard an unchecked component (for
// example a symlink followed by ".."). Leading relative parents are valid.
func pointer(base, value string) string {
	if value == "" || filepath.Clean(value) != value {
		return ""
	}
	if filepath.IsAbs(value) {
		return canonical(value)
	}
	return filepath.Join(canonical(base), value)
}

func (s *scanner) inspect(ctx context.Context, path string, info os.FileInfo) (model.Observation, error) {
	var empty model.Observation
	o, err := s.observation(path, info)
	if err != nil {
		return empty, err
	}
	marker := filepath.Join(path, ".git")
	text, err := s.line(ctx, marker)
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, notLinked) {
		return empty, notLinked
	}
	value, ok := strings.CutPrefix(text, "gitdir: ")
	admin := pointer(path, value)
	if err != nil || !ok || !safePath(admin, true) || s.protected.blocked(admin, true) {
		return empty, invalidGit
	}
	commonText, err := s.line(ctx, filepath.Join(admin, "commondir"))
	common := pointer(admin, commonText)
	if err != nil || !safePath(common, true) || s.protected.blocked(common, true) || filepath.Dir(admin) != filepath.Join(common, "worktrees") {
		return empty, invalidGit
	}
	back, err := s.line(ctx, filepath.Join(admin, "gitdir"))
	if err != nil || pointer(admin, back) != canonical(marker) {
		return empty, invalidGit
	}
	head, err := s.line(ctx, filepath.Join(admin, "HEAD"))
	if err != nil {
		return empty, invalidGit
	}
	if branch, ok := strings.CutPrefix(head, "ref: refs/heads/"); ok && validBranch(branch) {
		o.Branch = branch
		o.SHA, err = s.resolve(ctx, common, "refs/heads/"+branch)
		if err != nil {
			return empty, invalidGit
		}
	} else if validSHA(head) {
		o.SHA = head
		o.Issue = "detached HEAD"
	} else {
		return empty, invalidGit
	}
	config, err := s.read(ctx, filepath.Join(common, "config"), 1<<20)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return empty, invalidGit
	}
	// Worktree-specific Git settings can override the shared configuration.
	// Accept ordinary per-checkout settings only when they cannot redirect
	// the origin. Never resolve config includes or follow a config alias.
	override, overrideErr := s.read(ctx, filepath.Join(admin, "config.worktree"), 1<<20)
	if errors.Is(overrideErr, os.ErrNotExist) || (overrideErr == nil && safeOverride(override)) {
		o.Origin = origin(config)
	}
	if o.Origin == "" {
		o.Issue = "origin unavailable"
	}
	s.setTask(&o)
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	if id, err := guard.Identity(path); err != nil || id != o.Identity {
		return empty, unsafePath
	}
	return o, nil
}

func validBranch(branch string) bool {
	if branch == "" || branch == "@" || strings.HasPrefix(branch, "-") || strings.HasSuffix(branch, ".") || strings.ContainsAny(branch, " ~^:?*[\\") || strings.Contains(branch, "..") || strings.Contains(branch, "@{") {
		return false
	}
	for part := range strings.SplitSeq(branch, "/") {
		if part == "" || strings.HasPrefix(part, ".") || strings.HasSuffix(part, ".lock") {
			return false
		}
	}
	return true
}

func validSHA(s string) bool { return revision.MatchString(s) && strings.Trim(s, "0") != "" }

func (s *scanner) resolve(ctx context.Context, common, ref string) (string, error) {
	sha, err := s.line(ctx, filepath.Join(common, ref))
	if err == nil && validSHA(sha) {
		return sha, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", invalidGit
	}
	packed, err := s.read(ctx, filepath.Join(common, "packed-refs"), 16<<20)
	if err != nil {
		return "", invalidGit
	}
	for line := range strings.Lines(packed) {
		hash, name, ok := strings.Cut(strings.TrimSuffix(line, "\n"), " ")
		if ok && name == ref {
			if sha != "" || !validSHA(hash) {
				return "", invalidGit
			}
			sha = hash
		}
	}
	if sha == "" {
		return "", invalidGit
	}
	return sha, nil
}

func safeOverride(config string) bool {
	for line := range strings.Lines(strings.TrimPrefix(config, "\uFEFF")) {
		line = strings.ToLower(strings.TrimSpace(line))
		if strings.HasSuffix(line, "\\") {
			return false
		}
		if strings.HasPrefix(line, "[") && line != "[core]" && line != "[sparse]" {
			return false
		}
	}
	return true
}

// Only modern subsection syntax preserves case unambiguously. Reject
// legacy dotted sections and escaped names instead of overlooking a URL.
var configSection = regexp.MustCompile(`^\[([A-Za-z0-9-]+)(?:[ \t]+"([^"\\]*)")?\][ \t]*(?:[#;].*)?$`)

func origin(config string) string {
	var result string
	inOrigin := false
	for line := range strings.Lines(strings.TrimPrefix(config, "\uFEFF")) {
		line = strings.Trim(line, " \t\r\n")
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasSuffix(line, "\\") {
			return ""
		}
		if strings.HasPrefix(line, "[") {
			section := configSection.FindStringSubmatch(line)
			if section == nil {
				return ""
			}
			switch strings.ToLower(section[1]) {
			case "include", "includeif", "url":
				return ""
			}
			inOrigin = strings.EqualFold(section[1], "remote") && section[2] == "origin"
			continue
		}
		// Neither comment delimiter is part of an accepted clone URL.
		if i := strings.IndexAny(line, "#;"); i >= 0 {
			line = line[:i]
		}
		key, value, ok := strings.Cut(line, "=")
		if inOrigin && strings.EqualFold(strings.Trim(key, " \t"), "url") {
			value = strings.Trim(value, " \t")
			// A conventional URL has no escapes. Only strip a complete
			// pair of quotes, then apply the same credential-free grammar.
			if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
				value = value[1 : len(value)-1]
			}
			if !ok || result != "" || !cloneURL.MatchString(value) || strings.Contains(value, "/../") || strings.Contains(value, "/./") {
				return ""
			}
			result = value
		}
	}
	return result
}

func (s *scanner) setTask(o *model.Observation) {
	folder := filepath.Base(o.Path)
	full, conflict := matchTask(ticket, o.Branch, folder, "")
	task := full
	if !conflict && s.pattern != ticket {
		var custom string
		custom, conflict = matchTask(s.pattern, o.Branch, folder, full)
		if custom != "" || conflict {
			task = custom
		}
	}
	if conflict {
		o.Issue = "conflicting task identifiers"
	}
	o.Task = task
}

func matchTask(pattern *regexp.Regexp, branch, folder, full string) (string, bool) {
	var task string
	for _, text := range []string{branch, folder} {
		for _, match := range pattern.FindAllStringSubmatch(text, -1) {
			if match[1] == "" {
				continue
			}
			key := match[1]
			// Only a configured capture may identify a bare number. Check
			// full keys for ambiguity before folding a matching suffix.
			if full != "" && strings.Trim(key, "0123456789") == "" {
				if !strings.HasSuffix(full, "-"+key) {
					return "", true
				}
				key = full
			}
			if task != "" && task != key {
				return "", true
			}
			task = key
		}
	}
	return task, false
}
