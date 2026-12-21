package audit

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/ViktorBystrov72/agent-cleanup/internal/guard"
	"github.com/ViktorBystrov72/agent-cleanup/internal/model"
)

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func file(t *testing.T, path, content string) {
	t.Helper()
	check(t, os.MkdirAll(filepath.Dir(path), 0700))
	check(t, os.WriteFile(path, []byte(content), 0600))
}

func fixture(t *testing.T) (Options, string, string) {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	check(t, err)
	bin := filepath.Join(dir, "bb")
	file(t, bin, `#!/bin/sh
[ "$1 $2 $3 $4 $5 $6 $7 $8" = "thread list --include-archived --include-hidden --json --limit 200 --offset" ] || exit 1
cat "$PAGES/$9"
`)
	check(t, os.Chmod(bin, 0700))
	t.Setenv("PATH", dir+":/bin:/usr/bin")
	t.Setenv("PAGES", dir)
	home := filepath.Join(dir, "store")
	storage := filepath.Join(home, "thread-storage")
	trees := filepath.Join(home, "plugins/environment-git-worktree/host-data/worktrees")
	check(t, os.MkdirAll(storage, 0700))
	check(t, os.MkdirAll(trees, 0700))
	file(t, filepath.Join(dir, "0"), `[{"id":"thr_a","title":"A|B\nC","status":"active","messages":["forbidden_content"]},{"id":"thr_b","title":null,"titleFallback":"forbidden_content","status":"archived"}]`)
	return Options{BBHome: home, Roots: []string{home, storage, home}, Output: filepath.Join(dir, "reports", "audit.md"), FreeBytes: 123, Warnings: []string{"low space"}}, storage, trees
}

func report(t *testing.T, o Options) string {
	t.Helper()
	check(t, Write(t.Context(), o))
	info, err := os.Stat(o.Output)
	check(t, err)
	if info.Mode().Perm() != 0600 {
		t.Fatal(info.Mode())
	}
	data, err := os.ReadFile(o.Output)
	check(t, err)
	return string(data)
}

func TestSnapshot(t *testing.T) {
	o, storage, trees := fixture(t)
	data := strings.Repeat("x", 8192)
	a := filepath.Join(storage, "thr_a")
	for _, path := range []string{"cache/x", "build/x", "logs/x", "x"} {
		file(t, filepath.Join(a, path), data)
	}
	file(t, filepath.Join(trees, "thr_a-1", "x"), data)
	file(t, filepath.Join(storage, "thr_old", "x"), data)
	check(t, os.Link(filepath.Join(a, "x"), filepath.Join(a, "y")))
	check(t, os.Symlink(storage, filepath.Join(a, "link")))
	first := report(t, o)
	for _, want := range []string{"Free space: 123", "low space", "| thr_a | A&#124;B C | active", "| thr_b |  | archived | 0 |", "## Unmatched BB storage"} {
		if !strings.Contains(first, want) {
			t.Fatalf("missing %s in %s", want, first)
		}
	}
	if strings.Contains(first, "thr_old") || strings.Contains(first, "forbidden_content") || strings.Contains(first, "STALE") || strings.Contains(first, "thr_a-1") {
		t.Fatal(first)
	}
	home, err := resolve(o.BBHome)
	check(t, err)
	disk, err := scan(t.Context(), home, o.Roots, nil)
	check(t, err)
	u := disk.usage["thr_a"]
	for _, n := range u {
		if n <= 0 {
			t.Fatal(u)
		}
	}
	var expected int64
	for _, path := range []string{a, filepath.Join(a, "x")} {
		info, err := os.Stat(path)
		check(t, err)
		expected += info.Sys().(*syscall.Stat_t).Blocks * 512
	}
	if u[4] != expected || len(disk.roots) != 2 {
		t.Fatal(u, disk.roots)
	}
	file(t, filepath.Join(os.Getenv("PAGES"), "0"), "[]")
	second := report(t, o)
	if strings.Contains(second, "thr_") || !strings.Contains(second, fmt.Sprintf("Allocated bytes: %d", u.total()+disk.usage["thr_old"].total())) {
		t.Fatal(second)
	}
}

func TestIncompleteRefresh(t *testing.T) {
	o, storage, _ := fixture(t)
	report(t, o)
	dir := os.Getenv("PAGES")
	var page []string
	for i := range 200 {
		page = append(page, fmt.Sprintf(`{"id":"thr_%d"}`, i))
	}
	file(t, filepath.Join(dir, "0"), "["+strings.Join(page, ",")+"]")
	stale := report(t, o)
	if !strings.Contains(stale, "STALE") || !strings.Contains(stale, "| thr_b |") {
		t.Fatal("lost prior rows")
	}
	file(t, filepath.Join(dir, "200"), `[{"id":"thr_199"},{"id":"thr_last"}]`)
	fresh := report(t, o)
	if strings.Contains(fresh, "STALE") || strings.Contains(fresh, "| thr_b |") || strings.Count(fresh, "| thr_") != 201 || !strings.Contains(fresh, "| thr_last |") {
		t.Fatal("incorrect refreshed rows")
	}
	check(t, os.Remove(storage))
	file(t, filepath.Join(dir, "0"), "[]")
	stale = report(t, o)
	if !strings.Contains(stale, "STALE") || strings.Count(stale, "| thr_") != 201 {
		t.Fatal("missing storage lost rows")
	}
}

func TestUnsafeOutput(t *testing.T) {
	o, _, _ := fixture(t)
	dir := os.Getenv("PAGES")
	file(t, filepath.Join(dir, "repo", ".git"), "gitdir: example")
	check(t, os.Symlink(o.BBHome, filepath.Join(dir, "alias")))
	check(t, os.Symlink(filepath.Join(o.BBHome, "file"), filepath.Join(dir, "link")))
	for _, name := range []string{"repo/out", "alias/nested/out", "store/out", "link"} {
		o.Output = filepath.Join(dir, name)
		if Write(t.Context(), o) == nil {
			t.Fatal(name)
		}
	}
	if _, err := os.Stat(filepath.Join(o.BBHome, "nested")); !os.IsNotExist(err) {
		t.Fatal("created directory inside BB")
	}
}

func TestCancellation(t *testing.T) {
	o, _, _ := fixture(t)
	before := report(t, o)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if Write(ctx, o) != context.Canceled {
		t.Fatal("expected cancellation")
	}
	data, err := os.ReadFile(o.Output)
	check(t, err)
	if string(data) != before {
		t.Fatal("replaced report on cancellation")
	}
}

func TestExactIDsAndNumberedStorage(t *testing.T) {
	o, storage, trees := fixture(t)
	file(t, filepath.Join(os.Getenv("PAGES"), "0"), `[{"id":"thr_a"},{"id":"thr_a-2"}]`)
	file(t, filepath.Join(storage, "thr_a-1", "data"), strings.Repeat("x", 8192))
	file(t, filepath.Join(trees, "thr_a-2", "data"), strings.Repeat("x", 8192))
	snapshot := report(t, o)
	for _, id := range []string{"thr_a", "thr_a-2"} {
		if !strings.Contains(snapshot, "| "+id+" |") || strings.Contains(snapshot, "| "+id+" |  |  | 0 |") {
			t.Fatalf("missing allocation for %s", id)
		}
	}
}

func TestDeletedAndRanked(t *testing.T) {
	o, storage, trees := fixture(t)
	dir := os.Getenv("PAGES")
	o.Roots = append(o.Roots, trees, filepath.Join(storage, "thr_a"))
	file(t, filepath.Join(storage, "thr_a", "data"), strings.Repeat("x", 8192))
	file(t, filepath.Join(trees, "thr_a-1", "data"), strings.Repeat("x", 8192))
	file(t, filepath.Join(storage, "thr_z", "data"), strings.Repeat("x", 1<<20))
	report(t, o)
	file(t, filepath.Join(dir, "0"), `[{"id":"thr_a","deletedAt":"2026-01-01T00:00:00Z"},{"id":"thr_a"},{"id":"thr_b","deletedAt":null},{"id":"thr_z"}]`)
	snapshot := report(t, o)
	if strings.Contains(snapshot, "thr_a") || !strings.Contains(snapshot, "1.00 MiB") || strings.Index(snapshot, "| thr_z |") < 0 || strings.Index(snapshot, "| thr_z |") >= strings.Index(snapshot, "| thr_b |") {
		t.Fatal("deleted ID exposed or rows not ranked by allocation")
	}
}

func TestLegacyRowsOnPageFailure(t *testing.T) {
	o, _, _ := fixture(t)
	file(t, o.Output, "# Disk audit\n\n"+heading+"\n\n"+legacyColumns+"\n|---|---|---|---:|---:|---:|---:|---:|---:|\n| thr_z | old | active | 1610612736 | 0 | 0 | 0 | 0 | 1610612736 |\n| thr_a | gone | active | 0 | 0 | 0 | 0 | 0 | 0 |\n\n")
	page := []string{`{"id":"thr_a","deletedAt":123}`}
	for i := range 199 {
		page = append(page, fmt.Sprintf(`{"id":"thr_%d"}`, i))
	}
	file(t, filepath.Join(os.Getenv("PAGES"), "0"), "["+strings.Join(page, ",")+"]")
	for range 2 {
		snapshot := report(t, o)
		if !strings.Contains(snapshot, "STALE") || strings.Contains(snapshot, "thr_a") || !strings.Contains(snapshot, "1.50 GiB") || strings.Index(snapshot, "| thr_z | old |") < 0 || strings.Index(snapshot, "| thr_z | old |") >= strings.Index(snapshot, "| thr_0 |") {
			t.Fatal("failed to preserve and rank prior rows or remove explicit deletion")
		}
	}
}

func TestBBOnlyPath(t *testing.T) {
	o, _, _ := fixture(t)
	dir := t.TempDir()
	file(t, filepath.Join(dir, "runtime-demo"), "#!/bin/sh\necho '[]'\n")
	check(t, os.Chmod(filepath.Join(dir, "runtime-demo"), 0700))
	file(t, filepath.Join(os.Getenv("PAGES"), "bb"), "#!/bin/sh\nexec runtime-demo\n")
	prior := os.Getenv("PATH")
	o.NodeDir = dir
	if strings.Contains(report(t, o), "STALE") || os.Getenv("PATH") != prior {
		t.Fatal("incorrect subprocess PATH")
	}
	o.NodeDir = "relative"
	if !strings.Contains(report(t, o), "STALE") {
		t.Fatal("relative path accepted")
	}
}

func auditTree(t *testing.T, root, name string) model.Observation {
	t.Helper()
	path := filepath.Join(root, name)
	file(t, filepath.Join(path, "data"), strings.Repeat("x", 8192))
	id, err := guard.Identity(path)
	check(t, err)
	return model.Observation{Root: root, Path: path, Kind: "worktree", Identity: id, Agent: "demo", Evidence: "hook", Allocated: -1}
}

func TestWorktreeAllocation(t *testing.T) {
	opts, storage, trees := fixture(t)
	root := filepath.Join(filepath.Dir(opts.Output), "copies")
	tree := auditTree(t, root, "checkout")
	opts.Roots = append(opts.Roots, root, root, root+"-missing", trees)
	var size int64
	for _, path := range []string{tree.Path, filepath.Join(tree.Path, "data")} {
		info, err := os.Lstat(path)
		check(t, err)
		size += info.Sys().(*syscall.Stat_t).Blocks * 512
	}
	file(t, filepath.Join(os.Getenv("PAGES"), "0"), `[{"id":"thr_gone","deletedAt":1}]`)
	opts.Activity = &model.Activity{Observations: []model.Observation{tree, auditTree(t, trees, "thr_gone-1"), auditTree(t, storage, "thr_gone")}}
	before := activityText(t, *opts.Activity)
	got := report(t, opts)
	for _, want := range []string{
		"Some disk entries were inaccessible",
		fmt.Sprintf("| `worktree` | 1 | 0 | 1 | 0 | 0 | %d | 0 |", size),
		fmt.Sprintf("| `demo` | `hook` | 1 | %d | 0 |", size),
		fmt.Sprintf("| `demo` | `hook` | - | unknown | unknown | %d |", size),
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in %s", want, got)
		}
	}
	if strings.Contains(got, "thr_gone") || activityText(t, *opts.Activity) != before {
		t.Fatal("exposed deleted storage or modified the input snapshot")
	}
}

func TestWorktreeMeasurementValidity(t *testing.T) {
	opts, _, _ := fixture(t)
	root := filepath.Join(filepath.Dir(opts.Output), "copies")
	good := auditTree(t, root, "tree-other")
	partial := auditTree(t, root, "tree")
	replaced := auditTree(t, root, "replaced")
	outside := auditTree(t, root+"-other", "tree-other")
	disk, err := scan(t.Context(), opts.BBHome, []string{root}, nil)
	check(t, err)
	disk.invalidate(filepath.Join(partial.Path, "nested", "unreadable"))
	check(t, os.Rename(replaced.Path, replaced.Path+"-old"))
	replacement := auditTree(t, root, "replaced")
	check(t, os.Remove(filepath.Join(good.Path, "data")))
	wrongRoot := good
	wrongRoot.Root = filepath.Dir(root)
	a := model.Activity{Observations: []model.Observation{good, partial, replaced, replacement, outside, wrongRoot}}
	got := disk.activity(a, opts.BBHome, opts.BBHome)
	if len(got.Observations) != len(a.Observations) {
		t.Fatal("missing observations")
	}
	if old := got.Observations[2]; !old.Stale || old.Agent != "" || old.Evidence != "" || a.Observations[2].Stale {
		t.Fatal("a replacement inherited activity during the audit")
	}
	if got.Observations[3].Stale {
		t.Fatal("marked replacement itself stale")
	}
	for i, o := range got.Observations {
		want := int64(-1)
		if i == 0 {
			want = disk.roots[root]["tree-other"]
		}
		if o.Allocated != want || a.Observations[i].Allocated != -1 {
			t.Fatalf("row %d: got %d, want %d", i, o.Allocated, want)
		}
	}
}

func TestDeletedBeforeFailedRefresh(t *testing.T) {
	opts, _, _ := fixture(t)
	report(t, opts)
	file(t, filepath.Join(os.Getenv("PAGES"), "bb"), `#!/bin/sh
[ ! -e "$PAGES/second" ] || exit 1
: > "$PAGES/second"
echo '[{"id":"thr_a","deletedAt":1}]'
`)
	got := report(t, opts)
	if !strings.Contains(got, "STALE") || strings.Contains(got, "thr_a") || !strings.Contains(got, "| thr_b |") {
		t.Fatal("failed refresh restored a deletion or lost an unrelated row")
	}
}
