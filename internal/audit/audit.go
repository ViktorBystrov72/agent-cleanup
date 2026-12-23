// Package audit produces private, read-only disk and BB usage snapshots.
package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ViktorBystrov72/agent-cleanup/internal/guard"
	"github.com/ViktorBystrov72/agent-cleanup/internal/model"
)

// Options supplies absolute scan roots, the BB data directory and a private
// Markdown file outside BB and Git. FreeBytes and Warnings come from the caller.
type Options struct {
	Roots                   []string
	BBHome, Output, NodeDir string
	FreeBytes               uint64
	Warnings                []string
	Activity                *model.Activity
}

type thread struct {
	DeletedAt *json.RawMessage `json:"deletedAt"`
	ID        string           `json:"id"`
	Title     string           `json:"title"`
	Status    string           `json:"status"`
}

func list(ctx context.Context, nodeDir string) (map[string]thread, bool) {
	threads := make(map[string]thread)
	const limit = 200
	for offset := 0; ; offset += limit {
		cmd := exec.CommandContext(ctx, "bb", "thread", "list", "--include-archived", "--include-hidden", "--json", "--limit", strconv.Itoa(limit), "--offset", strconv.Itoa(offset))
		if nodeDir != "" {
			if !filepath.IsAbs(nodeDir) || filepath.Clean(nodeDir) != nodeDir || strings.Contains(nodeDir, ":") {
				return threads, false
			}
			cmd.Env = append(os.Environ(), "PATH="+os.Getenv("PATH")+":"+nodeDir)
		}
		raw, err := cmd.Output()
		var page []thread
		if err != nil || json.Unmarshal(raw, &page) != nil || page == nil || len(page) > limit {
			return threads, false
		}
		before := len(threads)
		for _, t := range page {
			if t.ID == "" || cell(t.ID) != t.ID {
				return threads, false
			}
			if threads[t.ID].DeletedAt == nil {
				threads[t.ID] = t
			}
		}
		if len(page) < limit {
			return threads, true
		}
		if before == len(threads) {
			return threads, false
		}
	}
}

var escapeCell = strings.NewReplacer("|", "&#124;", "\\", "&#92;", "[", "&#91;", "]", "&#93;", "`", "&#96;")

func cell(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	return escapeCell.Replace(html.EscapeString(s))
}

const heading = "## BB threads"
const legacyColumns = "| ID | Title | Status | Allocated bytes | Caches | Builds | Repos | Diagnostics | Other |"

const columns = legacyColumns + " Size |"

type row struct {
	text  string
	bytes int64
}

func (r row) String() string {
	unit, scale := "MiB", float64(1<<20)
	if r.bytes >= 1<<30 {
		unit, scale = "GiB", 1<<30
	}
	return fmt.Sprintf("%s %.2f %s |", r.text, float64(r.bytes)/scale, unit)
}

// Keep the last known data for IDs whose absence cannot be confirmed.
func priorRows(path string) (map[string]row, error) {
	rows := make(map[string]row)
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return rows, nil
	}
	if err != nil {
		return nil, err
	}
	_, section, ok := strings.Cut(string(data), "\n"+heading+"\n\n")
	header, table, _ := strings.Cut(section, "\n")
	if !ok || (header != columns && header != legacyColumns) {
		return nil, errors.New("unrecognized previous audit table")
	}
	for line := range strings.SplitSeq(table, "\n") {
		if line == "" {
			break
		}
		if strings.HasPrefix(line, "| ") {
			fields := strings.Split(line, "|")
			if len(fields) != strings.Count(header, "|")+1 {
				return nil, errors.New("invalid previous audit row")
			}
			size, err := strconv.ParseInt(strings.TrimSpace(fields[4]), 10, 64)
			if err != nil || size < 0 {
				return nil, errors.New("invalid previous allocation")
			}
			rows[strings.TrimSpace(fields[1])] = row{strings.Join(fields[:10], "|") + "|", size}
		}
	}
	return rows, nil
}

// Write atomically replaces the snapshot. Incomplete BB evidence is marked
// stale in the report. Cancellation or an unsafe destination prevents publication.
func Write(ctx context.Context, opts Options) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	home, err := resolve(opts.BBHome)
	if err != nil {
		return err
	}
	path, err := destination(home, opts.Output)
	if err != nil {
		return err
	}
	threads, complete := list(ctx, opts.NodeDir)
	disk, err := scan(ctx, home, opts.Roots, threads)
	if err != nil {
		return err
	}
	// Refresh membership after walking large stores; a thread can disappear
	// during a scan even when its old directory is still on disk.
	if complete {
		previous := threads
		threads, complete = list(ctx, opts.NodeDir)
		// An incomplete refresh must not restore a known deletion from prior rows.
		for id, t := range previous {
			if t.DeletedAt != nil {
				threads[id] = t
			}
		}
	}
	rows := make(map[string]row)
	var b bytes.Buffer
	fmt.Fprintf(&b, "# Disk audit — %s\n\nFree space: %d bytes (%s)\n\n", time.Now().UTC().Format(time.RFC3339), opts.FreeBytes, displaySize(int64(opts.FreeBytes)))
	for _, w := range opts.Warnings {
		fmt.Fprintf(&b, "- Warning: %s\n", cell(w))
	}
	if !complete || disk.partialBB {
		rows, err = priorRows(path)
		if err != nil {
			return err
		}
		fmt.Fprintln(&b, "\n**STALE snapshot** — prior rows retained where evidence is incomplete.")
		if !complete {
			fmt.Fprintln(&b, "- BB thread enumeration failed or returned invalid data.")
		}
		if disk.partialBB {
			fmt.Fprintln(&b, "- BB storage could not be fully scanned. Sizes may be incomplete.")
		}
	}
	if disk.partialRoots {
		fmt.Fprintln(&b, "- Some disk entries were inaccessible. Root sizes are incomplete.")
	}
	disk.writeRoots(&b)
	if opts.Activity != nil {
		b.WriteByte('\n')
		writeActivity(&b, disk.activity(*opts.Activity, home, opts.BBHome))
	}
	for id, t := range threads {
		if t.DeletedAt != nil {
			delete(rows, id)
			continue
		}
		if _, exists := rows[id]; disk.partialBB && exists {
			continue
		}
		u := disk.usage[id]
		rows[id] = row{fmt.Sprintf("| %s | %s | %s | %d | %d | %d | %d | %d | %d |", id, cell(t.Title), cell(t.Status), u.total(), u[0], u[1], u[2], u[3], u[4]), u.total()}
	}
	fmt.Fprintf(&b, "\n%s\n\n%s\n|---|---|---|---:|---:|---:|---:|---:|---:|---:|\n", heading, columns)
	sizes := make(map[string]int64, len(rows))
	for id, r := range rows {
		sizes[id] = r.bytes
	}
	for _, id := range ranked(sizes) {
		fmt.Fprintln(&b, rows[id])
	}
	fmt.Fprint(&b, "\n## Unmatched BB storage\n\n")
	if !complete {
		fmt.Fprintln(&b, "Thread membership is uncertain.")
	}
	var unmatched int64
	for id, u := range disk.usage {
		if _, ok := rows[id]; !ok {
			unmatched += u.total()
		}
	}
	fmt.Fprintf(&b, "Allocated bytes: %d\n", unmatched)
	disk.writeAge(&b, threads, complete)
	return publish(ctx, path, b.Bytes())
}

// Enrich a private copy only. Store paths may expose even deleted thread IDs.
func (d diskScan) activity(a model.Activity, home, configuredHome string) model.Activity {
	stores := append(bbStores(home), bbStores(configuredHome)...)
	rows := make([]model.Observation, 0, len(a.Observations))
	for _, o := range a.Observations {
		path, root := filepath.Clean(o.Path), filepath.Clean(o.Root)
		if slices.ContainsFunc(stores, func(store string) bool {
			return within(path, store) || within(root, store)
		}) {
			continue
		}
		if o.Kind == "worktree" && !o.Stale {
			o.Allocated = -1
			current, err := guard.Identity(o.Path)
			if err != nil || current != o.Identity {
				o.Stale, o.Agent, o.Evidence = true, "", ""
			} else if d.roots[o.Root] != nil && d.childIDs[o.Path] == o.Identity && filepath.Dir(o.Path) == o.Root {
				o.Allocated = d.roots[o.Root][filepath.Base(o.Path)]
			}
		}
		rows = append(rows, o)
	}
	a.Observations = rows
	return a
}

func keys[V any](m map[string]V) []string {
	names := make([]string, 0, len(m))
	for k := range m {
		names = append(names, k)
	}
	slices.Sort(names)
	return names
}

// Resolve existing ancestors even when the report directory is new.
func resolve(path string) (string, error) {
	if !filepath.IsAbs(path) {
		return "", errors.New("audit paths must be absolute")
	}
	path = filepath.Clean(path)
	var tail string
	for {
		_, err := os.Lstat(path)
		if err == nil {
			real, err := filepath.EvalSymlinks(path)
			if err != nil {
				return "", err
			}
			return filepath.Join(real, tail), nil
		}
		if !errors.Is(err, os.ErrNotExist) || path == "/" {
			return "", err
		}
		tail = filepath.Join(filepath.Base(path), tail)
		path = filepath.Dir(path)
	}
}

func destination(home, out string) (string, error) {
	if !filepath.IsAbs(out) || filepath.Clean(out) != out || strings.EqualFold(filepath.Base(out), ".git") {
		return "", errors.New("invalid audit destination")
	}
	dir, err := resolve(filepath.Dir(out))
	if err != nil {
		return "", err
	}
	path := filepath.Join(dir, filepath.Base(out))
	if strings.EqualFold(path, home) {
		return "", errors.New("audit destination is BB home")
	}
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() {
			return "", errors.New("expected a regular audit file")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	for p := dir; ; p = filepath.Dir(p) {
		if strings.EqualFold(p, home) || strings.EqualFold(filepath.Base(p), ".git") {
			return "", errors.New("audit destination inside BB or Git")
		}
		if _, err := os.Lstat(filepath.Join(p, ".git")); !errors.Is(err, os.ErrNotExist) {
			return "", errors.New("cannot exclude Git checkout")
		}
		if _, err := os.Lstat(filepath.Join(p, "HEAD")); err == nil {
			if _, err := os.Lstat(filepath.Join(p, "objects")); err == nil {
				return "", errors.New("audit destination inside Git repository")
			}
		}
		if p == "/" {
			break
		}
	}
	return path, nil
}

func publish(ctx context.Context, path string, data []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".audit-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	if err = errors.Join(err, f.Close(), ctx.Err()); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
