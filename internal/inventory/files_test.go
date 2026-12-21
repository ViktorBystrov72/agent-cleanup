package inventory_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/ViktorBystrov72/agent-cleanup/internal/inventory"
)

func TestAllocated(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	tree := mkdir(t, filepath.Join(root, "tree"))
	file := filepath.Join(tree, "file")
	write(t, file, strings.Repeat("x", 4096))
	must(t, os.Link(file, filepath.Join(tree, "hardlink")))
	link := filepath.Join(tree, "link")
	must(t, os.Symlink(root, link))
	blocks := func(p string) int64 {
		st, err := os.Lstat(p)
		must(t, err)
		return st.Sys().(*syscall.Stat_t).Blocks * 512
	}
	for name, tc := range map[string]struct {
		path string
		want int64
	}{
		"file":      {file, blocks(file)},
		"directory": {tree, blocks(tree) + blocks(file) + blocks(link)},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := inventory.Allocated(t.Context(), tc.path)
			must(t, err)
			if got != tc.want {
				t.Fatalf("got %d want %d", got, tc.want)
			}
		})
	}
	for _, p := range []string{link, filepath.Join(link, "tree"), filepath.Join(root, "missing")} {
		if got, err := inventory.Allocated(t.Context(), p); err == nil || got != -1 {
			t.Errorf("unexpected measurement %d for %s", got, p)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if n, err := inventory.Allocated(ctx, tree); n != -1 || !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation discarded")
	}
}
