package resources

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/ViktorBystrov72/agent-cleanup/internal/inventory"
	"github.com/ViktorBystrov72/agent-cleanup/internal/model"
)

func cacheFixture(t *testing.T) (model.Resource, time.Time, string) {
	t.Helper()
	start := time.Now().UTC().Truncate(time.Second)
	root := t.TempDir()
	file := filepath.Join(root, "entry")
	if err := os.WriteFile(file, []byte("data"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{root, file} {
		if err := os.Chtimes(path, start, start); err != nil {
			t.Fatal(err)
		}
	}
	return model.Resource{Kind: "go-module", Path: root, LastUsed: start, Finished: start}, start, file
}

func TestRetention(t *testing.T) {
	for _, pressure := range []bool{false, true} {
		r, start, file := cacheFixture(t)
		check := func(delay time.Duration, want bool) {
			t.Helper()
			err := CacheEligible(r, start.Add(delay), pressure)
			if (err == nil) != want {
				t.Fatalf("delay %s, expected eligible=%t, got %v", delay, want, err)
			}
		}
		check(72*time.Hour-time.Second, false)
		check(72*time.Hour, true)
		r.LastUsed = start.Add(time.Hour)
		check(72*time.Hour, false)
		check(73*time.Hour, true)
		if err := os.Chtimes(file, start.Add(2*time.Hour), start); err != nil {
			t.Fatal(err)
		}
		check(74*time.Hour-time.Second, false)
		check(74*time.Hour, true)
		if err := os.Chtimes(file, start, start.Add(3*time.Hour)); err != nil {
			t.Fatal(err)
		}
		check(74*time.Hour, false)
		r.Kind = "cache"
		r.Purpose = "build-cache"
		check(27*time.Hour-time.Second, false)
		check(27*time.Hour, true)
	}
}

func TestCacheRefusals(t *testing.T) {
	for _, test := range []string{"active", "shared", "lease", "unknown", "toolchain", "nested", "link", "missing", "changed", "log"} {
		t.Run(test, func(t *testing.T) {
			r, start, file := cacheFixture(t)
			now := start.Add(100 * time.Hour)
			var err error
			switch test {
			case "active":
				r.Finished = time.Time{}
			case "shared":
				r.Shared = true
			case "lease":
				r.LeaseUntil = now.Add(time.Hour)
			case "unknown":
				r.LastUsed = time.Time{}
			case "toolchain":
				r.Purpose = "toolchain"
			case "nested":
				err = os.Rename(file, filepath.Join(r.Path, "toolchain@v1"))
			case "link":
				err = os.Symlink(file, filepath.Join(r.Path, "linked"))
			case "missing":
				r.Path = file + ".missing"
			case "changed":
				r.Identity = "0:0"
			case "log":
				r.Kind = "log"
				r.Failed = true
			}
			if err != nil {
				t.Fatal(err)
			}
			if CacheEligible(r, now, true) == nil {
				t.Fatal("unsafe cache accepted")
			}
		})
	}
}

func TestWarnings(t *testing.T) {
	home := t.TempDir()
	path := filepath.Join(home, ".cache", "pip")
	if err := os.MkdirAll(path, 0700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(path, "sparse")
	if err := os.WriteFile(file, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path, filepath.Join(home, ".cache", "go-build")); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for _, size := range []int64{2 * gib, 6 * gib} {
		if err := os.Truncate(file, size); err != nil {
			t.Fatal(err)
		}
		got := Warnings(ctx, home)
		if size == 2*gib && len(got) != 0 || size > 2*gib && (len(got) != 1 || got[0] != "pip cache (.cache/pip) exceeds 2 GiB") {
			t.Fatal(got)
		}
		if info, err := os.Stat(file); err != nil || info.Size() != size {
			t.Fatal("warning modified file")
		}
	}
	cancel()
	if len(Warnings(ctx, home)) != 0 {
		t.Fatal("scan after cancellation")
	}
}

func TestConfirmedUseBoundary(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, kind, purpose string
		hours               int
	}{
		{"module", "go-module", "", 72},
		{"module with build label", "go-module", "build-cache", 72},
		{"ordinary cache", "cache", "", 72},
		{"build cache", "cache", "build-cache", 24},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for mode, pressure := range map[string]bool{"normal": false, "emergency": true} {
				t.Run(mode, func(t *testing.T) {
					r, start, _ := cacheFixture(t)
					r.Kind, r.Purpose = tc.kind, tc.purpose
					// The confirmed event is later than all filesystem timestamps.
					r.LastUsed = start.Add(time.Hour)
					r.Finished = r.LastUsed
					age := time.Duration(tc.hours) * time.Hour
					for _, delay := range []time.Duration{age - time.Second, age} {
						t.Run(delay.String(), func(t *testing.T) {
							err := CacheEligible(r, r.LastUsed.Add(delay), pressure)
							if (err == nil) != (delay == age) {
								t.Fatalf("delay %v, expected eligible=%t, got %v", delay, delay == age, err)
							}
						})
					}
				})
			}
		})
	}
}

func TestConfirmedReuseRestartsRetention(t *testing.T) {
	t.Parallel()
	r, start, _ := cacheFixture(t)
	original := start.Add(72 * time.Hour)
	r.LastUsed = original.Add(-time.Second)
	r.Finished = r.LastUsed
	for _, at := range []time.Time{original, r.LastUsed.Add(72*time.Hour - time.Second)} {
		if CacheEligible(r, at, true) == nil {
			t.Fatalf("reuse ignored at %v", at)
		}
	}
	if err := CacheEligible(r, r.LastUsed.Add(72*time.Hour), true); err != nil {
		t.Fatal(err)
	}
}

func TestUnknownCacheTimes(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"missing", "epoch", "future", "missing finish", "epoch finish", "future finish", "file access", "file modification", "directory modification"} {
		t.Run(name, func(t *testing.T) {
			r, start, file := cacheFixture(t)
			now := start.Add(100 * time.Hour)
			epoch := time.Unix(0, 0)
			var err error
			switch name {
			case "missing":
				r.LastUsed = time.Time{}
			case "epoch":
				r.LastUsed = epoch
			case "future":
				r.LastUsed = now.Add(time.Hour)
			case "missing finish":
				r.Finished = time.Time{}
			case "epoch finish":
				r.Finished = epoch
			case "future finish":
				r.Finished = now.Add(time.Second)
			case "file access":
				err = os.Chtimes(file, epoch, start)
			case "file modification":
				err = os.Chtimes(file, start, epoch)
			case "directory modification":
				err = os.Chtimes(r.Path, start, epoch)
			}
			if err != nil {
				t.Fatal(err)
			}
			if CacheEligible(r, now, true) == nil {
				t.Fatal("unknown time accepted under pressure")
			}
		})
	}
}

func TestInventoryDoesNotRenewCache(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		kind, path, purpose string
		age                 time.Duration
	}{
		{"go-module", "example.org/!sample@v1.2.3", "", 72 * time.Hour},
		{"cache", "job", "build-cache", 24 * time.Hour},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			root := inventory.Root{Kind: tc.kind, Path: t.TempDir()}
			start := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
			r := model.Resource{Path: filepath.Join(root.Path, tc.path), Kind: tc.kind, Purpose: tc.purpose, LastUsed: start, Finished: start}
			file := filepath.Join(r.Path, "data")
			if err := os.MkdirAll(r.Path, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(file, []byte("data"), 0600); err != nil {
				t.Fatal(err)
			}
			for _, p := range []string{file, r.Path} {
				if err := os.Chtimes(p, start, start); err != nil {
					t.Fatal(err)
				}
			}
			check := func() {
				t.Helper()
				if CacheEligible(r, start.Add(tc.age-time.Second), true) == nil {
					t.Fatal("retention shortened")
				}
				if err := CacheEligible(r, start.Add(tc.age), true); err != nil {
					t.Fatalf("retention extended: %v", err)
				}
			}
			check()
			for range 2 {
				rows, complete, err := inventory.Scan(t.Context(), root, nil)
				if err != nil || !complete || len(rows) != 1 || rows[0].Path != r.Path || rows[0].Allocated < 0 || rows[0].Identity == "" {
					t.Fatalf("unexpected scan: %+v %v", rows, err)
				}
				r.Identity = rows[0].Identity
				check()
			}
			r.LastUsed = time.Time{}
			if CacheEligible(r, start.Add(2*tc.age), true) == nil {
				t.Fatal("observation substituted for confirmed use")
			}
		})
	}
}

func TestCacheDeviceBoundary(t *testing.T) {
	t.Parallel()
	r, start, file := cacheFixture(t)
	dir, err := os.OpenRoot(r.Path)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	info, err := dir.Stat(".")
	if err != nil {
		t.Fatal(err)
	}
	// Supply a different parent device without mounting anything.
	other := uint64(info.Sys().(*syscall.Stat_t).Dev) ^ 1
	if err := os.Mkdir(filepath.Join(r.Path, "nested"), 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{filepath.Base(file), "nested"} {
		if err := checkCache(dir, name, "", other, start.Add(time.Hour)); err != errCacheDevice {
			t.Fatalf("boundary at %s: %v", name, err)
		}
	}
}

func TestCacheAliasAncestor(t *testing.T) {
	t.Parallel()
	r, start, file := cacheFixture(t)
	link := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(r.Path, link); err != nil {
		t.Fatal(err)
	}
	r.Path = filepath.Join(link, filepath.Base(file))
	if CacheEligible(r, start.Add(72*time.Hour), false) == nil {
		t.Fatal("followed ancestor symlink")
	}
}
