package audit

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
)

type usage [5]int64

func (u usage) total() int64 { return u[0] + u[1] + u[2] + u[3] + u[4] }

type diskScan struct {
	age                     ageScan
	roots                   map[string]map[string]int64
	usage                   map[string]usage
	childIDs                map[string]string
	partialBB, partialRoots bool
}

// A failed entry invalidates only measurements containing it, including
// those from overlapping roots. Keep partial totals for the disk overview.
func (d diskScan) invalidate(path string) {
	for ; path != "/"; path = filepath.Dir(path) {
		delete(d.childIDs, path)
	}
}

func bbStores(home string) []string {
	return []string{filepath.Join(home, "thread-storage"), filepath.Join(home, "plugins/environment-git-worktree/host-data/worktrees")}
}

var numbered = regexp.MustCompile(`-[0-9]+$`)

func category(path string) int {
	for part := range strings.SplitSeq(path, "/") {
		switch strings.ToLower(part) {
		case ".cache", "cache", "caches", "node_modules", ".gradle", ".npm", "__pycache__", "go-build":
			return 0
		case "build", "builds", "target", "dist", "out", "bin", ".next":
			return 1
		case ".git", "repo", "repos", "repositories", "worktrees":
			return 2
		case "logs", "log", "diagnostics", "crash", "traces":
			return 3
		}
	}
	if strings.HasSuffix(path, ".log") {
		return 3
	}
	return 4
}

func within(path, root string) bool {
	return path == root || strings.HasPrefix(path, root+"/") || root == "/"
}

// Walk each subtree once even when a requested root contains both BB stores.
// Root and BB totals are separate views of the same allocated blocks.
func scan(ctx context.Context, home string, roots []string, threads map[string]thread) (diskScan, error) {
	return scanWithAge(ctx, home, roots, threads, newAgeScan(home))
}

func scanWithAge(ctx context.Context, home string, roots []string, threads map[string]thread, age ageScan) (diskScan, error) {
	d := diskScan{
		age:      age,
		roots:    make(map[string]map[string]int64),
		usage:    make(map[string]usage),
		childIDs: make(map[string]string),
	}
	stores := bbStores(home)
	paths := []string{}
	for index, root := range append(slices.Clone(roots), stores...) {
		if !filepath.IsAbs(root) {
			d.partialRoots = true
			continue
		}
		root = filepath.Clean(root)
		parent, err := filepath.EvalSymlinks(filepath.Dir(root))
		if err != nil {
			d.partialRoots = true
			continue
		}
		canonical := filepath.Join(parent, filepath.Base(root))
		if index >= len(roots) {
			if canonical != root {
				continue
			}
		} else {
			// Thread paths may contain deleted IDs. Only expose store totals.
			if slices.ContainsFunc(stores, func(store string) bool { return canonical != store && within(canonical, store) }) {
				continue
			}
			d.roots[canonical] = make(map[string]int64)
		}
		paths = append(paths, canonical)
	}
	seenStores := map[string]bool{}
	type inode struct{ dev, ino uint64 }
	seen := map[inode]bool{}
	seenBB := map[inode]bool{}
	aliases := map[string]string{}
	walked := map[string]bool{}
	slices.Sort(paths)
	for _, base := range paths {
		covered := false
		for parent := range walked {
			if within(base, parent) {
				covered = true
				break
			}
		}
		if covered {
			continue
		}
		walked[base] = true
		err := filepath.WalkDir(base, func(path string, entry fs.DirEntry, err error) error {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			var info fs.FileInfo
			if err == nil {
				if entry.Type()&os.ModeSymlink != 0 {
					return nil
				}
				info, err = entry.Info()
			}
			if err != nil {
				d.invalidate(path)
				if within(path, stores[0]) || within(stores[0], path) {
					d.age.incomplete = true
				}
				if os.IsNotExist(err) && path != base {
					// Concurrent jobs can release files during a long scan.
					return nil
				}
				d.partialRoots = true
				for _, store := range stores {
					if within(path, store) {
						d.partialBB = true
					}
				}
				return nil
			}
			stat := info.Sys().(*syscall.Stat_t)
			size := stat.Blocks * 512
			linked := !info.IsDir() && stat.Nlink > 1
			key := inode{uint64(stat.Dev), uint64(stat.Ino)}
			if linked {
				if seen[key] {
					size = 0
				}
				seen[key] = true
			}
			for root, sizes := range d.roots {
				if within(path, root) {
					sizes[""] += size
					if path != root && !slices.Contains(stores, root) {
						child, _, nested := strings.Cut(strings.TrimPrefix(path[len(root):], "/"), "/")
						sizes[child] += size
						if !nested && info.IsDir() {
							// Match guard.Identity using the entry observed during this walk.
							d.childIDs[path] = fmt.Sprintf("%d:%d", key.dev, key.ino)
						}
					}
				}
			}
			for i, store := range stores {
				if path == store {
					seenStores[store] = info.IsDir()
					if i == 0 {
						d.age.device = key.dev
						if d.age.mounts[path] {
							d.age.incomplete = true
						}
					}
					continue
				}
				rel, ok := strings.CutPrefix(path, store+"/")
				if !ok {
					continue
				}
				id, rest, nested := strings.Cut(rel, "/")
				if !nested && !info.IsDir() {
					continue
				}
				if i == 0 {
					if t, ok := threads[id]; ok && t.DeletedAt == nil {
						d.age.observe(path, rel, id, info, stat)
					}
				}
				cat := category(rest)
				if !nested {
					aliases[id] = id
					if _, exact := threads[id]; !exact {
						aliases[id] = numbered.ReplaceAllString(id, "")
					}
				}
				id = aliases[id]
				if i == 1 && cat == 4 {
					cat = 2
				}
				size = stat.Blocks * 512
				if linked {
					if seenBB[key] {
						size = 0
					}
					seenBB[key] = true
				}
				u := d.usage[id]
				u[cat] += size
				d.usage[id] = u
			}
			return nil
		})
		if err != nil {
			return d, err
		}
	}
	for _, store := range stores {
		if !seenStores[store] {
			d.partialBB = true
		}
	}
	return d, nil
}

func ranked(sizes map[string]int64) []string {
	names := keys(sizes)
	slices.SortStableFunc(names, func(a, b string) int { return cmp.Compare(sizes[b], sizes[a]) })
	return names
}

func displaySize(n int64) string {
	if n >= 1<<30 {
		return fmt.Sprintf("%.2f GiB", float64(n)/(1<<30))
	}
	if n >= 1<<20 {
		return fmt.Sprintf("%.2f MiB", float64(n)/(1<<20))
	}
	if n >= 1<<10 {
		return fmt.Sprintf("%.1f KiB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d B", n)
}

func (d diskScan) writeRoots(w io.Writer) {
	fmt.Fprint(w, "\n## Disk usage by root and immediate child (allocated)\n\n")
	totals := map[string]int64{}
	for root, sizes := range d.roots {
		totals[root] = sizes[""]
	}
	for _, root := range ranked(totals) {
		fmt.Fprintf(w, "- %s — %s\n", literal(root), displaySize(totals[root]))
		for _, child := range ranked(d.roots[root]) {
			if child != "" {
				fmt.Fprintf(w, "  - %s — %s\n", literal(child), displaySize(d.roots[root][child]))
			}
		}
	}
}
