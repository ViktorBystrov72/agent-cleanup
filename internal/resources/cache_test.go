package resources

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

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
