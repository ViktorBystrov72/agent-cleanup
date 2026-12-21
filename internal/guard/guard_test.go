package guard

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/ViktorBystrov72/agent-cleanup/internal/model"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func fixture(t *testing.T) (model.Resource, []string, string) {
	t.Helper()
	root := t.TempDir()
	p := filepath.Join(root, "parent", "item")
	must(t, os.MkdirAll(filepath.Join(p, "nested"), 0700))
	file := filepath.Join(p, "nested", "data")
	must(t, os.WriteFile(file, []byte("keep"), 0600))
	identity, err := Identity(p)
	must(t, err)
	return model.Resource{Path: p, Identity: identity, Kind: "scratch"}, []string{root}, file
}

func TestRemove(t *testing.T) {
	r, roots, file := fixture(t)
	ctx := t.Context()
	must(t, Check(ctx, r, roots, nil))
	_, err := os.Stat(file)
	must(t, err)
	must(t, Remove(ctx, r, roots, nil))
	if _, err := os.Lstat(r.Path); !os.IsNotExist(err) {
		t.Fatal("not removed")
	}
	if Remove(ctx, r, roots, nil) == nil {
		t.Fatal("missing resource accepted")
	}
	_, err = os.Stat(roots[0])
	must(t, err)
}

func TestBusy(t *testing.T) {
	r, roots, file := fixture(t)
	f, err := os.Open(file)
	must(t, err)
	defer f.Close()
	if err := Remove(t.Context(), r, roots, nil); !errors.Is(err, busy) {
		t.Fatalf("open file: %v", err)
	}
	must(t, f.Close())
	t.Chdir(filepath.Dir(file))
	if err := Check(t.Context(), r, roots, nil); !errors.Is(err, busy) {
		t.Fatalf("cwd: %v", err)
	}
}

func TestGit(t *testing.T) {
	r, roots, _ := fixture(t)
	must(t, os.WriteFile(filepath.Join(r.Path, ".git"), []byte("gitdir: elsewhere"), 0600))
	if Remove(t.Context(), r, roots, nil) == nil {
		t.Fatal("Git workspace removed")
	}
	for _, kind := range []string{"worktree", "task-worktree"} {
		r.Kind = kind
		must(t, Check(t.Context(), r, roots, nil))
		if Remove(t.Context(), r, roots, nil) == nil {
			t.Fatal("worktree removed")
		}
	}
	must(t, os.Mkdir(filepath.Join(r.Path, "nested", ".git"), 0700))
	if Check(t.Context(), r, roots, nil) == nil {
		t.Fatal("nested repo accepted")
	}
}

func TestRefuse(t *testing.T) {
	for _, scenario := range []string{"alias", "escape", "hardlink", "root", "outside", "missing", "wrong", "shared", "lease", "protected", "ancestor", "bb", "bb alias", "git parent", "special", "unknown", "cancel"} {
		t.Run(scenario, func(t *testing.T) {
			r, roots, file := fixture(t)
			ctx := t.Context()
			var protected []string
			switch scenario {
			case "alias":
				alias := filepath.Join(roots[0], "alias")
				must(t, os.Symlink(r.Path, alias))
				r.Path = alias
			case "escape":
				must(t, os.Symlink(t.TempDir(), filepath.Join(r.Path, "outside")))
			case "hardlink":
				must(t, os.Link(file, filepath.Join(roots[0], "link")))
			case "root":
				roots = append(roots, r.Path)
			case "outside":
				roots = []string{t.TempDir()}
			case "missing":
				r.Identity = ""
			case "wrong":
				r.Identity = "1:2"
			case "shared":
				r.Shared = true
			case "lease":
				r.LeaseUntil = time.Now().Add(time.Hour)
			case "protected":
				protected = []string{file}
			case "ancestor":
				protected = roots
			case "bb":
				must(t, os.MkdirAll(filepath.Join(r.Path, "nested", ".bb", "deleted"), 0700))
			case "bb alias":
				home := t.TempDir()
				t.Setenv("HOME", home)
				must(t, os.Symlink(filepath.Dir(file), filepath.Join(home, ".bb")))
			case "git parent":
				must(t, os.Mkdir(filepath.Join(roots[0], ".git"), 0700))
			case "special":
				must(t, syscall.Mkfifo(filepath.Join(r.Path, "pipe"), 0600))
			case "unknown":
				r.Kind = "docker-image"
			case "cancel":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			if err := Remove(ctx, r, roots, protected); err == nil {
				t.Fatal("unsafe removal")
			}
			_, err := os.Stat(file)
			must(t, err)
		})
	}
}

func TestSwap(t *testing.T) {
	for _, scenario := range []string{"ancestor", "entry", "target", "new child", "scan failure"} {
		t.Run(scenario, func(t *testing.T) {
			r, roots, file := fixture(t)
			called := false
			inspect := func(context.Context, map[key]bool) error {
				called = true
				switch scenario {
				case "ancestor":
					parent := filepath.Dir(r.Path)
					must(t, os.Rename(parent, parent+".old"))
					must(t, os.Mkdir(parent, 0700))
					must(t, os.Rename(filepath.Join(parent+".old", "item"), r.Path))
				case "entry":
					must(t, os.Rename(file, filepath.Join(roots[0], "old")))
					must(t, os.WriteFile(file, nil, 0600))
				case "target":
					must(t, os.Rename(r.Path, r.Path+".old"))
					must(t, os.MkdirAll(filepath.Dir(file), 0700))
					must(t, os.WriteFile(file, nil, 0600))
				case "new child":
					must(t, os.Mkdir(filepath.Join(r.Path, ".bb"), 0700))
				case "scan failure":
					return unknown
				}
				return nil
			}
			if err := collect(t.Context(), r, roots, nil, true, inspect); err == nil || !called {
				t.Fatal("swap not tested or accepted")
			}
			_, err := os.Stat(file)
			must(t, err)
		})
	}
}

func TestMountBoundary(t *testing.T) {
	s := snapshot{root: "/allowed", path: "/allowed/parent/item"}
	for _, mount := range []string{"/allowed/parent", s.path, s.path + "/nested"} {
		if s.checkMounts(map[string]bool{mount: true}) == nil {
			t.Fatalf("accepted mount %s", mount)
		}
	}
	must(t, s.checkMounts(map[string]bool{"/": true, "/allowed/parent/item2": true}))
}

func TestProtectedAliasAndFileRemoval(t *testing.T) {
	_, roots, file := fixture(t)
	alias := filepath.Join(roots[0], "alias")
	must(t, os.Symlink(filepath.Dir(file), alias))
	if _, err := Identity(filepath.Join(alias, "data")); err == nil {
		t.Fatal("link followed")
	}
	identity, err := Identity(file)
	must(t, err)
	r := model.Resource{Kind: "log", Identity: identity, Path: file}
	if Remove(t.Context(), r, roots, []string{alias}) == nil {
		t.Fatal("protected file removed")
	}
	must(t, Remove(t.Context(), r, roots, nil))
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatal("file remains")
	}
}

func TestDedicatedKinds(t *testing.T) {
	r, roots, _ := fixture(t)
	for _, kind := range []string{"scratch", "test", "review", "build", "log", "cache", "go-module"} {
		r.Kind = kind
		must(t, collect(t.Context(), r, roots, nil, false, func(context.Context, map[key]bool) error { return nil }))
	}
}

func TestMovedResource(t *testing.T) {
	r, roots, file := fixture(t)
	other := filepath.Join(roots[0], "shared")
	must(t, os.Mkdir(other, 0700))
	identity, err := Identity(other)
	must(t, err)
	must(t, os.Rename(other, filepath.Join(r.Path, "moved")))
	if err = Remove(t.Context(), r, roots, nil, identity); err == nil {
		t.Fatal("removed nested resource")
	}
	_, err = os.Stat(file)
	must(t, err)
}

func TestMovedOwner(t *testing.T) {
	r, roots, _ := fixture(t)
	original := filepath.Dir(r.Path)
	identity, err := Identity(original)
	must(t, err)
	renamed := original + "-new"
	must(t, os.Rename(original, renamed))
	r.Path = filepath.Join(renamed, filepath.Base(r.Path))
	if err = Remove(t.Context(), r, roots, nil, identity); err == nil {
		t.Fatal("removed data inside moved shared resource")
	}
	_, err = os.Stat(r.Path)
	must(t, err)
}

func TestLateActivityAfterRecording(t *testing.T) {
	for _, event := range []string{"busy", "recent use", "replacement", "cancelled"} {
		t.Run(event, func(t *testing.T) {
			r, roots, file := fixture(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			recent := errors.New("recent use")
			began := false
			probe := func(context.Context, map[key]bool) error {
				if began && event == "busy" {
					return busy
				}
				return nil
			}
			validate := func(info os.FileInfo) error {
				if began && event == "recent use" && info.Mode().IsRegular() {
					return recent
				}
				return nil
			}
			begin := func(size int64) error {
				if size < 0 || began {
					t.Fatal("invalid attempt")
				}
				began = true
				switch event {
				case "replacement":
					must(t, os.Rename(file, file+"-old"))
					must(t, os.WriteFile(file, []byte("keep"), 0600))
				case "cancelled":
					cancel()
				}
				return nil
			}
			err := guarded(ctx, r, roots, nil, true, probe, begin, validate, nil)
			if !began || err == nil || errors.Is(err, model.ErrUnconfirmed) {
				t.Fatalf("unexpected attempt outcome %v", err)
			}
			if event == "busy" && !errors.Is(err, busy) || event == "recent use" && !errors.Is(err, recent) {
				t.Fatal(err)
			}
			data, err := os.ReadFile(file)
			must(t, err)
			if string(data) != "keep" {
				t.Fatal("late activity ignored")
			}
		})
	}
}
