package audit

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestAgeBoundary(t *testing.T) {
	now := time.Unix(1800000000, 0)
	cutoff := now.Add(-24 * time.Hour)
	recent := cutoff.Add(time.Second)
	old := cutoff.Add(-time.Hour)
	for _, tc := range []struct {
		name        string
		read, write time.Time
		want        bool
	}{
		{"exactly 24 hours", cutoff, cutoff, true},
		{"read 23h59m59s ago", recent, old, false},
		{"written 23h59m59s ago", old, recent, false},
		{"both old", old, old, true},
		{"unknown read", time.Time{}, old, false},
		{"unknown write", old, time.Unix(0, 0), false},
		{"future", now.Add(time.Hour), old, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if oldEnough(tc.read, tc.write, cutoff) != tc.want {
				t.Fatal("incorrect timestamp estimate")
			}
		})
	}
}

func cacheLayout(t *testing.T, path string) string {
	t.Helper()
	file(t, filepath.Join(path, "README"), "marker")
	file(t, filepath.Join(path, "trim.txt"), "marker")
	for i := range 256 {
		check(t, os.Mkdir(filepath.Join(path, fmt.Sprintf("%02x", i)), 0700))
	}
	return path
}

func cacheEntry(t *testing.T, root, key string, n int, read, write time.Time) int64 {
	t.Helper()
	path := filepath.Join(root, key)
	file(t, path, strings.Repeat("x", n))
	check(t, os.Chtimes(path, read, write))
	info, err := os.Lstat(path)
	check(t, err)
	return info.Sys().(*syscall.Stat_t).Blocks * 512
}

func TestAgeAllocation(t *testing.T) {
	opts, storage, trees := fixture(t)
	a := filepath.Join(storage, "thr_a")
	cache := cacheLayout(t, filepath.Join(a, ".cache", "go-build"))
	key := "ab/ab" + strings.Repeat("1", 62)
	now := time.Now()
	old := now.Add(-48 * time.Hour)
	want := cacheEntry(t, cache, key+"-a", 8192, old, old)
	want += cacheEntry(t, cache, key+"-d", 16384, old, old)
	if want <= 0 {
		t.Fatal("fixture has no allocated blocks")
	}
	for _, bad := range []string{
		"ac/" + key[3:] + "-d", key + "-x", key + "1-d", key[:len(key)-1] + "-d",
		key[:len(key)-1] + "A-a", key[:len(key)-1] + "z-d", "nested/" + key + "-a", key[3:] + "-d",
	} {
		cacheEntry(t, cache, bad, 4096, old, old)
	}
	recent := "cd/cd" + strings.Repeat("2", 62)
	cacheEntry(t, cache, recent+"-d", 4096, now, old)
	cacheEntry(t, cache, recent+"-a", 4096, old, now)
	linked := "ff/" + strings.Repeat("f", 64)
	cacheEntry(t, cache, linked+"-a", 4096, old, old)
	check(t, os.Link(filepath.Join(cache, linked+"-a"), filepath.Join(a, "alias")))
	check(t, os.Symlink(filepath.Join(cache, key+"-d"), filepath.Join(cache, linked+"-d")))
	check(t, syscall.Mkfifo(filepath.Join(cache, "00", strings.Repeat("0", 64)+"-a"), 0600))

	bind := filepath.Join(a, "mounted")
	for _, root := range []string{
		filepath.Join(a, "project"), filepath.Join(a, ".git"), filepath.Join(a, "Attachments"), filepath.Join(a, "go/pkg/mod/example"),
		filepath.Join(a, "gomodcache"), filepath.Join(trees, "thr_a"), filepath.Join(storage, "thr_a-1"), bind,
	} {
		cacheEntry(t, cacheLayout(t, filepath.Join(root, "gocache")), key+"-a", 4096, old, old)
	}
	cacheEntry(t, cacheLayout(t, filepath.Join(a, "project")), key+"-a", 4096, old, old)
	for _, missing := range []string{"README", "trim.txt", "fe"} {
		root := cacheLayout(t, filepath.Join(a, "missing-"+missing, "go-cache"))
		check(t, os.Remove(filepath.Join(root, missing)))
		check(t, os.Symlink(filepath.Join(cache, missing), filepath.Join(root, missing)))
		cacheEntry(t, root, key+"-d", 4096, old, old)
	}
	threads := map[string]thread{"thr_a": {ID: "thr_a"}}
	age := ageScan{mounts: map[string]bool{bind: true}, cutoff: now.Add(-24 * time.Hour), caches: make(map[string]*buildCache)}
	d, err := scanWithAge(t.Context(), opts.BBHome, opts.Roots, threads, age)
	check(t, err)
	var b strings.Builder
	d.writeAge(&b, threads, true)
	if !strings.Contains(b.String(), fmt.Sprintf("| thr_a | %d |", want)) || strings.Count(b.String(), "thr_a") != 1 {
		t.Fatal(b.String())
	}
	if d.usage["thr_a"].total() <= want {
		t.Fatal("disk overview was pruned")
	}
	d.age.mounts = nil
	b.Reset()
	d.writeAge(&b, threads, true)
	if !strings.Contains(b.String(), "unknown") || strings.Contains(b.String(), "thr_a") {
		t.Fatal(b.String())
	}
}

func ageSection(t *testing.T, opts Options) string {
	t.Helper()
	_, section, ok := strings.Cut(report(t, opts), ageHeading)
	if !ok {
		t.Fatal("missing age section")
	}
	return section
}

func TestAgeReplacement(t *testing.T) {
	opts, storage, trees := fixture(t)
	old := time.Now().Add(-48 * time.Hour)
	key := "aa/" + strings.Repeat("a", 64) + "-d"
	add := func(id, name string, n int) int64 {
		return cacheEntry(t, cacheLayout(t, filepath.Join(storage, id, name)), key, n, old, old)
	}
	a := add("thr_a", "go-cache", 4096) + add("thr_a", "gocache", 8192)
	a += add("thr_a", "go123-cache", 4096) + add("thr_a", "go-local/build-cache", 4096)
	b := add("thr_b", "go-build", 1<<20)
	section := ageSection(t, opts)
	if ageMounts(opts.BBHome) == nil {
		if !strings.Contains(section, "unknown") || strings.Contains(section, "thr_") {
			t.Fatal(section)
		}
		return
	}
	first := strings.Index(section, fmt.Sprintf("| thr_b | %d |", b))
	second := strings.Index(section, fmt.Sprintf("| thr_a | %d |", a))
	if first < 0 || second <= first || strings.Count(section, "thr_") != 2 || !strings.Contains(section, "never proof of disuse") {
		t.Fatal(section)
	}
	page := filepath.Join(os.Getenv("PAGES"), "0")
	file(t, page, "invalid")
	if got := ageSection(t, opts); !strings.Contains(got, "unknown") || strings.Contains(got, "thr_") {
		t.Fatal(got)
	}
	file(t, page, `[{"id":"thr_a"},{"id":"thr_b"}]`)
	file(t, filepath.Join(os.Getenv("PAGES"), "bb"), `#!/bin/sh
cat "$PAGES/0"
echo '[{"id":"thr_a","deletedAt":1},{"id":"thr_b"}]' > "$PAGES/0"
`)
	if got := ageSection(t, opts); strings.Contains(got, "thr_a") || !strings.Contains(got, "thr_b") {
		t.Fatal(got)
	}
	check(t, os.Remove(trees))
	if got := ageSection(t, opts); !strings.Contains(got, "unknown") || strings.Contains(got, "thr_") {
		t.Fatal(got)
	}
}
