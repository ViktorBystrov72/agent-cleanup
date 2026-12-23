package guard

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"maps"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/ViktorBystrov72/agent-cleanup/internal/model"
)

// This file implements the narrow BB Go build cache trim. It deliberately does
// not reuse the generic resource guard: the cache lives below the default .bb
// home, which the generic guard refuses by design. Nothing here widens the
// generic guard; the checks below are additional and only apply to this entry
// point.
//
// Reported reasons never contain local paths: every failure is mapped to one of
// the sentinels below (or to the path-free sentinels of the generic guard).

const (
	// bbIdle is the minimum age of every data timestamp before a cache may be trimmed.
	bbIdle = 24 * time.Hour
	// bbShards is the number of shard directories a Go build cache always has.
	bbShards = 256
	// bbTrimMax bounds the accepted size of the trim.txt marker.
	bbTrimMax = 64
)

// bbGoCacheREADME is the exact README written by the Go build cache.
// A different text means the directory is not a verified Go build cache.
const bbGoCacheREADME = "This directory holds cached build artifacts from the Go build system.\n" +
	"Run \"go clean -cache\" if the directory is getting too large.\n" +
	"Run \"go clean -fuzzcache\" to delete the fuzz cache.\n" +
	"See go.dev to learn more about Go.\n"

var (
	errBBUnsupported = errors.New("bb go cache trim is not supported on this platform")
	errBBPath        = errors.New("bb go cache path is not eligible")
	errBBStructure   = errors.New("bb go cache structure is not verified")
	errBBRecent      = errors.New("bb go cache was used recently")
	errBBNoatime     = errors.New("bb go cache access times cannot be verified")
	errBBTimestamps  = errors.New("bb go cache timestamps cannot be verified")
	errBBProtected   = errors.New("bb go cache overlaps a protected path")
	errBBReserved    = errors.New("bb go cache overlaps a registered resource")
	errBBGit         = errors.New("bb go cache overlaps Git metadata")
	errBBCallbacks   = errors.New("bb go cache trim needs both callbacks or neither")
	errBBClock       = errors.New("bb go cache trim needs a verified clock")
	errBBUnlink      = errors.New("cannot remove verified cache entry")
)

// BBRefused identifies a safety veto before mutation. Unconfirmed
// removals and operational errors must still stop the watchdog.
func BBRefused(err error) bool {
	if err == nil || errors.Is(err, model.ErrUnconfirmed) {
		return false
	}
	for _, veto := range []error{changed, busy, unsafePath, errBBPath, errBBStructure, errBBRecent, errBBProtected, errBBReserved, errBBGit} {
		if errors.Is(err, veto) {
			return true
		}
	}
	return false
}

var (
	bbThreadID   = regexp.MustCompile(`^thr_[a-z0-9]{4,64}$`)
	bbCacheName  = regexp.MustCompile(`^go[0-9]+-cache$`)
	bbShardName  = regexp.MustCompile(`^[0-9a-f]{2}$`)
	bbEntryName  = regexp.MustCompile(`^[0-9a-f]{64}-[ad]$`)
	bbBatchFiles = 512
)

// bbBatchInterval bounds how long deletion runs without reauthorization.
var bbBatchInterval = time.Second

type bbEntry struct {
	name  string
	info  os.FileInfo
	bytes int64
}

type bbShard struct {
	name    string
	path    string
	info    os.FileInfo
	entries []bbEntry
}

type bbStructure struct {
	root    os.FileInfo
	readme  os.FileInfo
	trim    os.FileInfo
	shards  []bbShard
	planned int64
	ids     map[key]bool
}

func (s *bbStructure) add(f os.FileInfo, blocked map[key]bool, reserved map[string]bool) error {
	k := id(f)
	if s.ids[k] {
		return errBBStructure
	}
	if blocked[k] {
		return errBBProtected
	}
	if reserved[k.String()] {
		return errBBReserved
	}
	s.ids[k] = true
	return nil
}

type bbCache struct {
	root     string
	now      time.Time
	blocked  map[key]bool
	reserved map[string]bool
	snap     snapshot
	stored   *bbStructure
	ids      map[key]bool
	planned  int64
	freed    int64
	identity string
	mutated  bool
}

// TrimBBGo verifies one idle BB Go build cache and removes only its verified
// -a and -d entries. home is the physical HOME of the user (not the .bb
// directory) and path must be the absolute path of the cache root directly
// below home/.bb/thread-storage/<thread>. protected lists explicitly protected
// paths and reserved lists already registered identities.
//
// With begin and ready both nil nothing is changed and the planned byte count
// is returned. For removal, begin is called after every check and before the
// repeated checks; ready is called before the first unlink and then every 512
// files or every second. After every ready call the cache root, the markers
// and the shard directories are verified again before deletion continues. A
// cache with nothing to free is never started. The returned count is the
// number of allocated bytes actually freed; after a partial removal the error
// joins model.ErrUnconfirmed.
//
// Reading the README to verify its exact content updates that file access
// time. trim.txt and all data entries are only inspected with lstat, so their
// access times stay untouched.
func (c Checker) TrimBBGo(ctx context.Context, home, thread, path string, protected, reserved []string, now time.Time, begin func(identity string, bytes int64) error, ready func() error) (int64, error) {
	if runtime.GOOS != "darwin" {
		return 0, errBBUnsupported
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if (begin == nil) != (ready == nil) {
		return 0, errBBCallbacks
	}
	if now.IsZero() {
		return 0, errBBClock
	}
	root, err := bbCacheRoot(home, thread, path)
	if err != nil {
		return 0, err
	}
	blocked, err := bbProtected(root, filepath.Join(canonical(home), ".bb"), protected)
	if err != nil {
		return 0, err
	}
	s := &bbCache{
		root:     root,
		now:      now,
		blocked:  blocked,
		reserved: make(map[string]bool, len(reserved)),
		snap:     snapshot{root: canonical(home), path: root, entries: make(map[string]os.FileInfo)},
	}
	for _, k := range reserved {
		s.reserved[k] = true
	}
	if err := s.scan(ctx, true); err != nil {
		return 0, err
	}
	if err := c.inspect(ctx, s.ids); err != nil {
		return 0, err
	}
	if err := s.scan(ctx, false); err != nil {
		return 0, err
	}
	if begin == nil {
		return s.planned, nil
	}
	if s.planned <= 0 {
		// Nothing to free: never register an attempt and never start removal.
		return 0, nil
	}
	if err := begin(s.identity, s.planned); err != nil {
		return 0, err
	}
	if err := c.inspect(ctx, s.ids); err != nil {
		return 0, err
	}
	if err := s.scan(ctx, false); err != nil {
		return 0, err
	}
	recheck := func() error {
		if err := ready(); err != nil {
			return err
		}
		// Explicit protections can resolve to a different object even when
		// the profile is unchanged (e.g. a redirected cache symlink).
		current, err := bbProtected(root, filepath.Join(canonical(home), ".bb"), protected)
		if err != nil || !maps.Equal(current, blocked) {
			return errBBProtected
		}
		return s.checkVolume()
	}
	if err := s.unlink(ctx, recheck); err != nil {
		if s.mutated {
			return s.freed, errors.Join(model.ErrUnconfirmed, err)
		}
		return 0, err
	}
	return s.freed, nil
}

// bbCacheRoot accepts only an allowlisted cache directory directly inside the
// exact thread directory of the default BB home.
func bbCacheRoot(home, thread, path string) (string, error) {
	if !bbThreadID.MatchString(thread) {
		return "", errBBPath
	}
	if !filepath.IsAbs(home) || filepath.Clean(home) != home || home == "/" {
		return "", errBBPath
	}
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return "", errBBPath
	}
	base := filepath.Join(canonical(home), ".bb", "thread-storage", thread)
	p := canonical(path)
	if !below(p, base) {
		return "", errBBPath
	}
	if !bbCacheRel(strings.TrimPrefix(p, base+"/")) {
		return "", errBBPath
	}
	return p, nil
}

func bbCacheRel(rel string) bool {
	switch rel {
	case "go-build", "go-cache", "gocache", "go-local/build-cache":
		return true
	}
	return bbCacheName.MatchString(rel)
}

// bbProtected rejects any overlap with an explicitly protected path and
// collects the identities of existing protected objects. A managed BB home
// exposed through an environment alias is refused as well.
func bbProtected(p, defaultBB string, protected []string) (map[key]bool, error) {
	blocked := make(map[key]bool)
	for _, q := range protected {
		if !filepath.IsAbs(q) || filepath.Clean(q) != q {
			return nil, errBBProtected
		}
		if overlap(p, canonical(q)) {
			return nil, errBBProtected
		}
		base := q
		for {
			_, err := os.Lstat(base)
			if err == nil {
				break
			}
			if !errors.Is(err, os.ErrNotExist) || base == "/" {
				return nil, errBBProtected
			}
			base = filepath.Dir(base)
		}
		f, err := os.Stat(base)
		if err != nil {
			return nil, errBBProtected
		}
		if base == q {
			blocked[id(f)] = true
		}
		resolved, err := filepath.EvalSymlinks(base)
		if err != nil {
			return nil, errBBProtected
		}
		if overlap(p, filepath.Join(resolved, strings.TrimPrefix(q, base))) {
			return nil, errBBProtected
		}
	}
	for _, env := range []string{"BB_HOME", "BB_DATA_DIR"} {
		dir := os.Getenv(env)
		if dir == "" {
			continue
		}
		if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
			return nil, errBBProtected
		}
		if canonical(dir) != defaultBB {
			return nil, errBBProtected
		}
	}
	return blocked, nil
}

func bbFresh(t, now time.Time) bool {
	return !t.After(now.Add(-bbIdle))
}

// bbKnown rejects timestamps that cannot come from a real cache: an unset
// value or the Unix epoch means the timestamp is unknown, not old.
func bbKnown(t time.Time) bool {
	return !t.IsZero() && t.Unix() > 0
}

func (c *bbCache) times(f os.FileInfo) (atime, mtime time.Time, err error) {
	atime, mtime, ok := bbTimes(f)
	if !ok || !bbKnown(atime) || !bbKnown(mtime) {
		return time.Time{}, time.Time{}, errBBTimestamps
	}
	return atime, mtime, nil
}

func bbOwned(f os.FileInfo) bool {
	s, ok := f.Sys().(*syscall.Stat_t)
	return ok && s.Uid == uint32(os.Geteuid())
}

func bbSingleLink(f os.FileInfo) bool {
	s, ok := f.Sys().(*syscall.Stat_t)
	return ok && s.Nlink == 1
}

func bbAllocated(f os.FileInfo) (int64, bool) {
	s, ok := f.Sys().(*syscall.Stat_t)
	if !ok || s.Blocks < 0 || s.Blocks > math.MaxInt64/512 {
		return 0, false
	}
	return s.Blocks * 512, true
}

// openDir walks from the filesystem root and keeps every component open, so
// every later operation is descriptor relative. Links, Git metadata, blocked
// and reserved objects are refused on the way.
func (c *bbCache) openDir(dir string, record bool) (*os.Root, error) {
	root, err := os.OpenRoot("/")
	if err != nil {
		return nil, errBBPath
	}
	base := "/"
	for _, name := range strings.Split(strings.TrimPrefix(dir, "/"), "/") {
		if name == "" {
			continue
		}
		base = filepath.Join(base, name)
		f, err := root.Lstat(name)
		if err != nil || !f.IsDir() || f.Mode()&os.ModeSymlink != 0 {
			root.Close()
			return nil, errBBPath
		}
		if below(base, c.snap.root) && (!bbOwned(f) || f.Mode().Perm()&0022 != 0) {
			root.Close()
			return nil, errBBPath
		}
		k := id(f)
		if c.blocked[k] {
			root.Close()
			return nil, errBBProtected
		}
		if c.reserved[k.String()] {
			root.Close()
			return nil, errBBReserved
		}
		if old, ok := c.snap.entries[base]; ok {
			if !os.SameFile(f, old) {
				root.Close()
				return nil, changed
			}
		} else if record {
			c.snap.entries[base] = f
		} else {
			root.Close()
			return nil, changed
		}
		next, err := open(root, name, f)
		root.Close()
		if err != nil {
			return nil, err
		}
		root = next
		if git(root, false) {
			root.Close()
			return nil, errBBGit
		}
	}
	return root, nil
}

// Exclude mount points all the way from HOME down to the entries.
func (c *bbCache) checkVolume() error {
	mounts, err := mountPoints()
	if err != nil || c.snap.checkMounts(mounts) != nil {
		return errBBPath
	}
	noatime, err := bbNoatime(c.root)
	if err != nil || noatime {
		return errBBNoatime
	}
	return nil
}

// scan records or re-verifies the whole cache. Every pass revalidates the
// mount table, the access time support, the structure and the timestamps.
func (c *bbCache) scan(ctx context.Context, record bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := c.checkVolume(); err != nil {
		return err
	}
	parent, err := c.openDir(filepath.Dir(c.root), record)
	if err != nil {
		return err
	}
	defer parent.Close()
	name := filepath.Base(c.root)
	f, err := parent.Lstat(name)
	if err != nil || !f.IsDir() || f.Mode()&os.ModeSymlink != 0 {
		return errBBPath
	}
	if !bbOwned(f) || f.Mode().Perm()&0022 != 0 {
		return errBBStructure
	}
	k := id(f)
	if c.blocked[k] {
		return errBBProtected
	}
	if c.reserved[k.String()] {
		return errBBReserved
	}
	if !record && !os.SameFile(f, c.stored.root) {
		return changed
	}
	_, mtime, err := c.times(f)
	if err != nil {
		return err
	}
	if !bbFresh(mtime, c.now) {
		return errBBRecent
	}
	dir, err := open(parent, name, f)
	if err != nil {
		return err
	}
	defer dir.Close()
	if git(dir, false) {
		return errBBGit
	}
	st, err := c.collect(ctx, dir, f, record)
	if err != nil {
		return err
	}
	if record {
		c.stored = st
		c.ids = st.ids
		c.planned = st.planned
		c.identity = k.String()
		c.snap.entries[c.root] = f
		return nil
	}
	return c.same(st)
}

// collect validates the cache layout: exactly the two markers and 256
// lowercase hex shards, and inside each shard only single-link owned entries
// whose name belongs to that shard.
func (c *bbCache) collect(ctx context.Context, dir *os.Root, root os.FileInfo, record bool) (*bbStructure, error) {
	st := &bbStructure{root: root, ids: make(map[key]bool)}
	if err := st.add(root, c.blocked, c.reserved); err != nil {
		return nil, err
	}
	children, err := fs.ReadDir(dir.FS(), ".")
	if err != nil {
		return nil, errBBStructure
	}
	seen := make(map[string]bool)
	for _, child := range children {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		name := child.Name()
		info, err := dir.Lstat(name)
		if err != nil {
			return nil, errBBStructure
		}
		switch {
		case name == "README":
			if st.readme != nil {
				return nil, errBBStructure
			}
			st.readme = info
		case name == "trim.txt":
			if st.trim != nil {
				return nil, errBBStructure
			}
			st.trim = info
		case bbShardName.MatchString(name):
			if seen[name] {
				return nil, errBBStructure
			}
			seen[name] = true
			if err := c.shard(ctx, dir, name, info, root, st, record); err != nil {
				return nil, err
			}
		default:
			return nil, errBBStructure
		}
	}
	if len(seen) != bbShards || st.readme == nil || st.trim == nil {
		return nil, errBBStructure
	}
	if err := c.marker(st.readme, int64(len(bbGoCacheREADME)), int64(len(bbGoCacheREADME))); err != nil {
		return nil, err
	}
	if err := st.add(st.readme, c.blocked, c.reserved); err != nil {
		return nil, err
	}
	if err := c.marker(st.trim, 1, bbTrimMax); err != nil {
		return nil, err
	}
	// Go reads trim.txt when closing a cache even if it skips writing.
	if atime, _, err := c.times(st.trim); err != nil || !bbFresh(atime, c.now) {
		return nil, errBBRecent
	}
	if err := st.add(st.trim, c.blocked, c.reserved); err != nil {
		return nil, err
	}
	if record {
		if err := c.readme(dir, st.readme); err != nil {
			return nil, err
		}
	}
	return st, nil
}

// readme verifies the exact README content through an already verified
// descriptor. O_NOFOLLOW keeps a replaced link out, O_NONBLOCK keeps a
// non-regular object from blocking the check.
func (c *bbCache) readme(dir *os.Root, want os.FileInfo) error {
	f, err := dir.OpenFile("README", os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return errBBStructure
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || !bbOwned(info) || !bbSingleLink(info) || !os.SameFile(info, want) ||
		info.Mode() != want.Mode() || info.Size() != want.Size() || !info.ModTime().Equal(want.ModTime()) {
		return errBBStructure
	}
	data, err := io.ReadAll(io.LimitReader(f, int64(len(bbGoCacheREADME))+1))
	if err != nil || string(data) != bbGoCacheREADME {
		return errBBStructure
	}
	return nil
}

// marker checks a kept marker file without reading it.
func (c *bbCache) marker(f os.FileInfo, min, max int64) error {
	if f == nil || !f.Mode().IsRegular() || !bbOwned(f) || f.Mode().Perm()&0022 != 0 || !bbSingleLink(f) {
		return errBBStructure
	}
	if f.Size() < min || f.Size() > max {
		return errBBStructure
	}
	_, mtime, err := c.times(f)
	if err != nil {
		return err
	}
	if !bbFresh(mtime, c.now) {
		return errBBRecent
	}
	return nil
}

func (c *bbCache) shard(ctx context.Context, parent *os.Root, name string, info, root os.FileInfo, st *bbStructure, record bool) error {
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || !bbOwned(info) || info.Mode().Perm()&0022 != 0 {
		return errBBStructure
	}
	if id(info).dev != id(root).dev {
		return errBBStructure
	}
	path := filepath.Join(c.root, name)
	// The shard directory itself must be recorded, otherwise the ancestor
	// attachment check of the deletion phase has nothing to compare against.
	if old, ok := c.snap.entries[path]; ok {
		if !os.SameFile(info, old) {
			return changed
		}
	} else if record {
		c.snap.entries[path] = info
	} else {
		return changed
	}
	_, mtime, err := c.times(info)
	if err != nil {
		return err
	}
	if !bbFresh(mtime, c.now) {
		return errBBRecent
	}
	if err := st.add(info, c.blocked, c.reserved); err != nil {
		return err
	}
	dir, err := open(parent, name, info)
	if err != nil {
		return err
	}
	defer dir.Close()
	if git(dir, false) {
		return errBBGit
	}
	children, err := fs.ReadDir(dir.FS(), ".")
	if err != nil {
		return errBBStructure
	}
	sh := bbShard{name: name, path: path, info: info}
	for _, child := range children {
		if err := ctx.Err(); err != nil {
			return err
		}
		entry := child.Name()
		if !bbEntryName.MatchString(entry) || entry[:2] != name {
			return errBBStructure
		}
		f, err := dir.Lstat(entry)
		if err != nil || !f.Mode().IsRegular() || !bbOwned(f) || f.Mode().Perm()&0022 != 0 || !bbSingleLink(f) {
			return errBBStructure
		}
		if id(f).dev != id(root).dev {
			return errBBStructure
		}
		if strings.HasSuffix(entry, "-a") && f.Size() < 1 {
			return errBBStructure
		}
		atime, emtime, err := c.times(f)
		if err != nil {
			return err
		}
		if !bbFresh(atime, c.now) || !bbFresh(emtime, c.now) {
			return errBBRecent
		}
		if err := st.add(f, c.blocked, c.reserved); err != nil {
			return err
		}
		size, ok := bbAllocated(f)
		if !ok || st.planned > math.MaxInt64-size {
			return errBBStructure
		}
		st.planned += size
		sh.entries = append(sh.entries, bbEntry{name: entry, info: f, bytes: size})
	}
	st.shards = append(st.shards, sh)
	return nil
}

// same compares a fresh scan with the recorded one.
func (c *bbCache) same(cur *bbStructure) error {
	old := c.stored
	if !os.SameFile(cur.root, old.root) || !os.SameFile(cur.readme, old.readme) || !os.SameFile(cur.trim, old.trim) {
		return changed
	}
	if len(cur.shards) != len(old.shards) {
		return changed
	}
	for i := range cur.shards {
		a, b := cur.shards[i], old.shards[i]
		if a.name != b.name || !os.SameFile(a.info, b.info) {
			return changed
		}
		if len(a.entries) != len(b.entries) {
			return changed
		}
		for j := range a.entries {
			x, y := a.entries[j], b.entries[j]
			if x.name != y.name || !os.SameFile(x.info, y.info) || x.info.Mode() != y.info.Mode() ||
				x.info.Size() != y.info.Size() || !x.info.ModTime().Equal(y.info.ModTime()) {
				return changed
			}
		}
	}
	return nil
}

// shardNames verifies that an open shard handle still is the recorded
// directory and holds exactly the recorded entries that are not removed yet.
func (c *bbCache) shardNames(dir *os.Root, shard bbShard, removed map[string]bool) error {
	f, err := dir.Stat(".")
	if err != nil || !f.IsDir() || !bbOwned(f) || !os.SameFile(f, shard.info) {
		return changed
	}
	k := id(f)
	if k.dev != id(c.stored.root).dev {
		return errBBStructure
	}
	if c.blocked[k] {
		return errBBProtected
	}
	if c.reserved[k.String()] {
		return errBBReserved
	}
	children, err := fs.ReadDir(dir.FS(), ".")
	if err != nil {
		return errBBStructure
	}
	want := make(map[string]bool, len(shard.entries))
	for _, entry := range shard.entries {
		if !removed[entry.name] {
			want[entry.name] = true
		}
	}
	if len(children) != len(want) {
		return changed
	}
	for _, child := range children {
		if !want[child.Name()] {
			return changed
		}
	}
	return nil
}

// rootState verifies the cache root, both markers and every shard directory
// against the recorded scan.
func (c *bbCache) rootState(root *os.Root) error {
	f, err := root.Stat(".")
	if err != nil || !f.IsDir() || !bbOwned(f) || !os.SameFile(f, c.stored.root) {
		return changed
	}
	k := id(f)
	if c.blocked[k] {
		return errBBProtected
	}
	if c.reserved[k.String()] {
		return errBBReserved
	}
	for _, marker := range []struct {
		name string
		want os.FileInfo
	}{{"README", c.stored.readme}, {"trim.txt", c.stored.trim}} {
		m, err := root.Lstat(marker.name)
		if err == nil && marker.name == "trim.txt" {
			if atime, _, e := c.times(m); e != nil || !bbFresh(atime, c.now) {
				return errBBRecent
			}
		}
		if err != nil || !m.Mode().IsRegular() || !bbOwned(m) || !bbSingleLink(m) || !os.SameFile(m, marker.want) ||
			m.Mode() != marker.want.Mode() || m.Size() != marker.want.Size() || !m.ModTime().Equal(marker.want.ModTime()) {
			return changed
		}
	}
	children, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return errBBStructure
	}
	if len(children) != len(c.stored.shards)+2 {
		return changed
	}
	shards := make(map[string]os.FileInfo, len(c.stored.shards))
	for _, shard := range c.stored.shards {
		shards[shard.name] = shard.info
	}
	for _, child := range children {
		name := child.Name()
		if name == "README" || name == "trim.txt" {
			continue
		}
		want, ok := shards[name]
		if !ok {
			return changed
		}
		s, err := root.Lstat(name)
		if err != nil || !s.IsDir() || s.Mode()&os.ModeSymlink != 0 || !bbOwned(s) || !os.SameFile(s, want) {
			return changed
		}
		if id(s).dev != k.dev {
			return errBBStructure
		}
	}
	return nil
}

// revalidate runs after every reauthorization: the ancestor chain, the cache
// root, the markers, all shard directories and the open shard contents must
// still match the recorded scan.
func (c *bbCache) revalidate(ctx context.Context, dir *os.Root, shard bbShard, removed map[string]bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !c.snap.attached(c.root) || !c.snap.attached(shard.path) {
		return changed
	}
	root, err := c.openDir(c.root, false)
	if err != nil {
		return err
	}
	defer root.Close()
	if err := c.rootState(root); err != nil {
		return err
	}
	return c.shardNames(dir, shard, removed)
}

// unlink removes only recorded -a and -d entries, descriptor relative, and
// revalidates the ancestor chain, the entry itself and, after every ready
// call, the cache root and the shard directories.
func (c *bbCache) unlink(ctx context.Context, ready func() error) error {
	since := 0
	last := time.Now()
	first := true
	for _, shard := range c.stored.shards {
		if len(shard.entries) == 0 {
			continue
		}
		removed := make(map[string]bool, len(shard.entries))
		dir, err := c.openDir(shard.path, false)
		if err != nil {
			return err
		}
		if err := c.shardNames(dir, shard, removed); err != nil {
			dir.Close()
			return err
		}
		for _, entry := range shard.entries {
			if err := ctx.Err(); err != nil {
				dir.Close()
				return err
			}
			if first || since >= bbBatchFiles || time.Since(last) >= bbBatchInterval {
				if err := ready(); err != nil {
					dir.Close()
					return err
				}
				first, since, last = false, 0, time.Now()
				if err := c.revalidate(ctx, dir, shard, removed); err != nil {
					dir.Close()
					return err
				}
			}
			if !c.snap.attached(shard.path) {
				dir.Close()
				return changed
			}
			f, err := dir.Lstat(entry.name)
			if err != nil || !f.Mode().IsRegular() || !bbOwned(f) || f.Mode().Perm()&0022 != 0 || !bbSingleLink(f) || !os.SameFile(f, entry.info) {
				dir.Close()
				return changed
			}
			if f.Mode() != entry.info.Mode() || f.Size() != entry.info.Size() || !f.ModTime().Equal(entry.info.ModTime()) {
				dir.Close()
				return changed
			}
			atime, mtime, err := c.times(f)
			if err != nil {
				dir.Close()
				return err
			}
			if !bbFresh(atime, c.now) || !bbFresh(mtime, c.now) {
				dir.Close()
				return errBBRecent
			}
			k := id(f)
			if c.blocked[k] {
				dir.Close()
				return errBBProtected
			}
			if c.reserved[k.String()] {
				dir.Close()
				return errBBReserved
			}
			if err := dir.Remove(entry.name); err != nil {
				dir.Close()
				return errBBUnlink
			}
			c.mutated = true
			c.freed += entry.bytes
			removed[entry.name] = true
			since++
		}
		dir.Close()
	}
	return nil
}
