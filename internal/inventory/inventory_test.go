package inventory_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ViktorBystrov72/agent-cleanup/internal/guard"
	"github.com/ViktorBystrov72/agent-cleanup/internal/inventory"
	"github.com/ViktorBystrov72/agent-cleanup/internal/model"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func mkdir(t *testing.T, p string) string {
	t.Helper()
	must(t, os.MkdirAll(p, 0700))
	return p
}

func write(t *testing.T, path, text string) {
	t.Helper()
	mkdir(t, filepath.Dir(path))
	must(t, os.WriteFile(path, []byte(text), 0600))
}

func TestValidate(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	for name, r := range map[string]inventory.Root{
		"relative":        {Kind: "test", Path: "relative"},
		"unclean":         {Kind: "test", Path: base + "/../other"},
		"protected":       {Kind: "build", Path: filepath.Join(base, ".BB", "test")},
		"kind":            {Kind: "unknown", Path: base},
		"syntax":          {Kind: "worktree", Path: base, TaskPattern: "("},
		"missing capture": {Kind: "worktree", Path: base, TaskPattern: "[0-9]+"},
		"extra capture":   {Kind: "worktree", Path: base, TaskPattern: "(x)(y)"},
	} {
		t.Run(name, func(t *testing.T) {
			if r.Validate() == nil {
				t.Fatal("invalid root accepted")
			}
		})
	}
}

func TestScanUnits(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"test", "review", "build", "cache", "shared-cache"} {
		t.Run(kind, func(t *testing.T) {
			root := inventory.Root{Path: t.TempDir(), Kind: kind}
			a, b := filepath.Join(root.Path, "a"), filepath.Join(root.Path, "b")
			write(t, filepath.Join(a, "child", "file"), "content")
			mkdir(t, b)
			file := filepath.Join(root.Path, "file")
			write(t, file, "content")
			paths := []string{a, b, file}
			if kind == "shared-cache" {
				paths = []string{root.Path}
			}
			rows, complete, err := inventory.Scan(t.Context(), root, nil)
			must(t, err)
			if !complete || len(rows) != len(paths) {
				t.Fatalf("complete=%v rows=%+v", complete, rows)
			}
			for i, path := range paths {
				id, err := guard.Identity(path)
				must(t, err)
				size, err := inventory.Allocated(t.Context(), path)
				must(t, err)
				want := model.Observation{Root: root.Path, Kind: kind, Path: path, Identity: id, Allocated: size}
				if rows[i] != want {
					t.Fatalf("got %+v want %+v", rows[i], want)
				}
			}
		})
	}
}

func TestScanFileBoundaries(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"test", "review", "build", "cache"} {
		t.Run(kind, func(t *testing.T) {
			root := inventory.Root{Path: t.TempDir(), Kind: kind}
			file := filepath.Join(root.Path, "empty")
			write(t, file, "")
			protected := filepath.Join(root.Path, "private")
			write(t, protected, "private")
			target := filepath.Join(t.TempDir(), "external")
			write(t, target, "external")
			must(t, os.Symlink(target, filepath.Join(root.Path, "alias")))
			must(t, os.Symlink(file, filepath.Join(root.Path, "local")))
			must(t, os.Symlink(target+".missing", filepath.Join(root.Path, "broken")))
			rows, complete, err := inventory.Scan(t.Context(), root, []string{protected})
			must(t, err)
			if complete || len(rows) != 1 || rows[0].Path != file || rows[0].Allocated < 0 {
				t.Fatalf("complete=%v rows=%+v", complete, rows)
			}
		})
	}
}

func TestScanDirectoryOnlyKinds(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"worktree", "go-module"} {
		t.Run(kind, func(t *testing.T) {
			root := inventory.Root{Path: t.TempDir(), Kind: kind}
			write(t, filepath.Join(root.Path, "example.org@v1.2.3"), "file")
			rows, complete, err := inventory.Scan(t.Context(), root, nil)
			must(t, err)
			if !complete || len(rows) != 0 {
				t.Fatalf("complete=%v rows=%+v", complete, rows)
			}
		})
	}
}

func TestScanModules(t *testing.T) {
	t.Parallel()
	root := inventory.Root{Path: t.TempDir(), Kind: "go-module"}
	versions := []string{
		"example.org/!alpha/!beta/v2@v2.0.0",
		"example.org/cache/download@v1.2.3",
		"example.org/goroot/toolchains@v1.2.3",
		"example.org/lib@v0.0.0-20250101000000-abcdefabcdef",
		"example.org/lib@v3.0.0+incompatible",
		"example.org/sdk@v1.2.3",
		"example.org/toolchain@v1.2.3",
		"golang.org/toolchain-utils@v1.2.3",
	}
	for _, part := range versions {
		mkdir(t, filepath.Join(root.Path, part))
	}
	for _, part := range []string{
		"cache/download/example.org/lib@v1.0.0",
		"sumdb/example.org/lib@v1.0.0",
		"sdk/lib@v1.0.0",
		"golang.org/toolchain@v0.0.1-go1.25.0.linux-amd64",
		"example.org/bad@v1.0",
		"example.org/x@junk",
		"example.org/!1@v1.0.0",
		"example.org/lib@v1.0.0.zip",
		".hidden/lib@v1.0.0",
		versions[0] + "/other@v1.0.0",
	} {
		mkdir(t, filepath.Join(root.Path, part))
	}
	rows, complete, err := inventory.Scan(t.Context(), root, nil)
	must(t, err)
	if !complete || len(rows) != len(versions) {
		t.Fatalf("complete=%v rows=%+v", complete, rows)
	}
	for i, o := range rows {
		if o.Path != filepath.Join(root.Path, versions[i]) || o.Kind != root.Kind || o.Identity == "" || o.Allocated < 0 {
			t.Errorf("unexpected module %+v", o)
		}
	}
}

func TestScanModuleSymlinks(t *testing.T) {
	t.Parallel()
	root := inventory.Root{Path: t.TempDir(), Kind: "go-module"}
	host := mkdir(t, filepath.Join(root.Path, "example.org"))
	external := t.TempDir()
	mkdir(t, filepath.Join(external, "lib@v1.0.0"))
	must(t, os.Symlink(external, filepath.Join(host, "sdk@v1.2.3")))
	must(t, os.Symlink(external, filepath.Join(host, "sdk")))
	rows, complete, err := inventory.Scan(t.Context(), root, nil)
	must(t, err)
	if complete || len(rows) != 0 {
		t.Fatalf("complete=%v rows=%+v", complete, rows)
	}
}

func TestPartialAndCanceled(t *testing.T) {
	t.Parallel()
	root := inventory.Root{Path: t.TempDir(), Kind: "test"}
	secret := mkdir(t, filepath.Join(root.Path, "private"))
	bad := mkdir(t, filepath.Join(root.Path, "bad", ".bb"))
	good := mkdir(t, filepath.Join(root.Path, "good"))
	must(t, os.Symlink(good, filepath.Join(root.Path, "alias")))
	rows, complete, err := inventory.Scan(t.Context(), root, []string{secret})
	must(t, err)
	if complete || len(rows) != 2 || rows[0].Path != filepath.Dir(bad) || rows[0].Allocated != -1 || rows[0].Issue == "" || strings.Contains(rows[0].Issue, root.Path) || rows[1].Path != good || rows[1].Allocated < 0 {
		t.Fatalf("complete=%v rows=%+v", complete, rows)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if rows, complete, err = inventory.Scan(ctx, root, nil); !errors.Is(err, context.Canceled) || complete || len(rows) > 0 {
		t.Fatal("cancellation discarded")
	}
	if _, complete, err = inventory.Scan(t.Context(), root, []string{root.Path}); complete || err == nil || strings.Contains(err.Error(), root.Path) {
		t.Fatal("protected root accepted or disclosed")
	}
}
