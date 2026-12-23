package guard

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ViktorBystrov72/agent-cleanup/internal/model"
)

const bbTestThread = "thr_bbgo1"

type bbFixture struct {
	home, thread, cache string
}

func bbNew(t *testing.T) bbFixture {
	t.Helper()
	if runtime.GOOS != "darwin" {
		t.Skip("bb go cache trim is macOS only")
	}
	t.Setenv("BB_HOME", "")
	t.Setenv("BB_DATA_DIR", "")
	root, err := filepath.EvalSymlinks(t.TempDir())
	must(t, err)
	f := bbFixture{
		home:   root,
		thread: bbTestThread,
		cache:  filepath.Join(root, ".bb", "thread-storage", bbTestThread, "go-build"),
	}
	must(t, os.MkdirAll(f.cache, 0700))
	for i := 0; i < bbShards; i++ {
		must(t, os.Mkdir(filepath.Join(f.cache, fmt.Sprintf("%02x", i)), 0700))
	}
	must(t, os.WriteFile(filepath.Join(f.cache, "README"), []byte(bbGoCacheREADME), 0600))
	must(t, os.WriteFile(filepath.Join(f.cache, "trim.txt"), []byte("1798047481"), 0600))
	f.age(t, time.Now().Add(-48*time.Hour))
	return f
}

func bbName(shard string, n int, suffix string) string {
	return shard + fmt.Sprintf("%062x", n) + suffix
}

func (f bbFixture) add(t *testing.T, shard string, n int, suffix string, data []byte) string {
	t.Helper()
	p := filepath.Join(f.cache, shard, bbName(shard, n, suffix))
	must(t, os.WriteFile(p, data, 0600))
	return p
}

func (f bbFixture) age(t *testing.T, ts time.Time) {
	t.Helper()
	var paths []string
	must(t, filepath.WalkDir(f.home, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		paths = append(paths, p)
		return nil
	}))
	for _, p := range paths {
		must(t, os.Chtimes(p, ts, ts))
	}
}

func (f bbFixture) identity(t *testing.T, p string) string {
	t.Helper()
	info, err := os.Lstat(p)
	must(t, err)
	return id(info).String()
}

func (f bbFixture) entries(t *testing.T) []string {
	t.Helper()
	var out []string
	for i := 0; i < bbShards; i++ {
		shard := fmt.Sprintf("%02x", i)
		children, err := os.ReadDir(filepath.Join(f.cache, shard))
		must(t, err)
		for _, child := range children {
			out = append(out, filepath.Join(f.cache, shard, child.Name()))
		}
	}
	return out
}

func bbOKProbe(context.Context, Targets) error { return nil }

func bbTimesOf(t *testing.T, p string) (time.Time, time.Time) {
	t.Helper()
	info, err := os.Lstat(p)
	must(t, err)
	atime, mtime, ok := bbTimes(info)
	if !ok {
		t.Fatal("no timestamps")
	}
	return atime, mtime
}

func bbNoPath(t *testing.T, err error, f bbFixture) {
	t.Helper()
	if err == nil {
		t.Fatal("expected refusal")
	}
	for _, secret := range []string{f.home, f.cache, f.thread} {
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("reason leaks a local path: %v", err)
		}
	}
}

func TestBBGoCheckOnly(t *testing.T) {
	f := bbNew(t)
	one := f.add(t, "00", 1, "-a", []byte("action entry"))
	two := f.add(t, "01", 2, "-d", nil)
	f.age(t, time.Now().Add(-48*time.Hour))
	trim := filepath.Join(f.cache, "trim.txt")
	trimAtime, _ := bbTimesOf(t, trim)
	oneAtime, _ := bbTimesOf(t, one)
	twoAtime, _ := bbTimesOf(t, two)

	planned, err := Checker{Probe: bbOKProbe}.TrimBBGo(t.Context(), f.home, f.thread, f.cache, nil, nil, time.Now(), nil, nil)
	must(t, err)
	if planned <= 0 {
		t.Fatalf("planned bytes %d", planned)
	}
	for _, p := range []string{one, two, trim, filepath.Join(f.cache, "README")} {
		if _, err := os.Lstat(p); err != nil {
			t.Fatalf("check mode changed %v", err)
		}
	}
	if atime, _ := bbTimesOf(t, trim); !atime.Equal(trimAtime) {
		t.Fatal("trim.txt access time was reset")
	}
	if atime, _ := bbTimesOf(t, one); !atime.Equal(oneAtime) {
		t.Fatal("data access time was reset")
	}
	if atime, _ := bbTimesOf(t, two); !atime.Equal(twoAtime) {
		t.Fatal("empty data access time was reset")
	}
}

func TestBBGoTrim(t *testing.T) {
	f := bbNew(t)
	one := f.add(t, "00", 1, "-a", []byte("action entry"))
	two := f.add(t, "01", 2, "-d", nil)
	three := f.add(t, "7f", 3, "-d", []byte("payload"))
	f.age(t, time.Now().Add(-48*time.Hour))
	now := time.Now()

	planned, err := Checker{Probe: bbOKProbe}.TrimBBGo(t.Context(), f.home, f.thread, f.cache, nil, nil, now, nil, nil)
	must(t, err)

	began, readyCalls := 0, 0
	begin := func(identity string, bytes int64) error {
		began++
		if identity != f.identity(t, f.cache) {
			t.Fatal("wrong identity")
		}
		if bytes != planned {
			t.Fatalf("begin bytes %d, planned %d", bytes, planned)
		}
		return nil
	}
	ready := func() error {
		readyCalls++
		if readyCalls == 1 {
			for _, p := range []string{one, two, three} {
				if _, err := os.Lstat(p); err != nil {
					t.Fatal("ready ran after the first unlink")
				}
			}
		}
		return nil
	}
	freed, err := Checker{Probe: bbOKProbe}.TrimBBGo(t.Context(), f.home, f.thread, f.cache, nil, nil, now, begin, ready)
	must(t, err)
	if began != 1 || readyCalls != 1 {
		t.Fatalf("begin %d ready %d", began, readyCalls)
	}
	if freed != planned {
		t.Fatalf("freed %d planned %d", freed, planned)
	}
	for _, p := range []string{one, two, three} {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Fatalf("entry remains: %v", err)
		}
	}
	for _, p := range []string{
		filepath.Join(f.cache, "README"),
		filepath.Join(f.cache, "trim.txt"),
		filepath.Join(f.cache, "00"),
		filepath.Join(f.cache, "7f"),
		f.cache,
		filepath.Dir(f.cache),
	} {
		if _, err := os.Lstat(p); err != nil {
			t.Fatalf("kept object removed: %v", err)
		}
	}
	for i := 0; i < bbShards; i++ {
		if _, err := os.Lstat(filepath.Join(f.cache, fmt.Sprintf("%02x", i))); err != nil {
			t.Fatalf("shard removed: %v", err)
		}
	}
}

func TestBBGoRefuse(t *testing.T) {
	for _, scenario := range []string{
		"recent data", "recent trim read", "shared shard", "unknown file", "wrong shard", "hardlink", "symlink entry", "extra top level",
		"missing shard", "readme text", "readme size", "trim size", "not allowlisted", "wrong thread",
		"bad thread id", "outside", "unclean path", "protected root", "protected ancestor",
		"protected inside", "protected relative", "reserved root", "reserved entry", "busy",
		"unknown probe", "git metadata", "zero clock", "one callback", "cancelled", "alias home",
	} {
		t.Run(scenario, func(t *testing.T) {
			f := bbNew(t)
			entry := f.add(t, "00", 1, "-a", []byte("action entry"))
			f.age(t, time.Now().Add(-48*time.Hour))
			home, thread, cache := f.home, f.thread, f.cache
			var protected, reserved []string
			probe := bbOKProbe
			now := time.Now()
			ctx := t.Context()
			var begin func(string, int64) error
			var readyFn func() error
			began := false
			switch scenario {
			case "recent trim read":
				must(t, os.Chtimes(filepath.Join(cache, "trim.txt"), now, now.Add(-48*time.Hour)))
			case "shared shard":
				must(t, os.Chmod(filepath.Join(cache, "00"), 0770))
			case "recent data":
				f.age(t, now.Add(-bbIdle))
				must(t, os.Chtimes(entry, now.Add(-bbIdle).Add(time.Second), now.Add(-bbIdle)))
			case "unknown file":
				must(t, os.WriteFile(filepath.Join(cache, "00", "notes.txt"), []byte("x"), 0600))
				f.age(t, now.Add(-48*time.Hour))
			case "wrong shard":
				must(t, os.WriteFile(filepath.Join(cache, "00", bbName("ff", 2, "-a")), []byte("x"), 0600))
				f.age(t, now.Add(-48*time.Hour))
			case "hardlink":
				must(t, os.Link(entry, filepath.Join(cache, "00", bbName("00", 9, "-d"))))
				f.age(t, now.Add(-48*time.Hour))
			case "symlink entry":
				must(t, os.Symlink(entry, filepath.Join(cache, "00", bbName("00", 8, "-d"))))
				f.age(t, now.Add(-48*time.Hour))
			case "extra top level":
				must(t, os.Mkdir(filepath.Join(cache, "fuzz"), 0700))
				f.age(t, now.Add(-48*time.Hour))
			case "missing shard":
				must(t, os.Remove(filepath.Join(cache, "7f")))
			case "readme text":
				must(t, os.WriteFile(filepath.Join(cache, "README"), []byte(strings.Repeat("x", len(bbGoCacheREADME))), 0600))
				f.age(t, now.Add(-48*time.Hour))
			case "readme size":
				must(t, os.WriteFile(filepath.Join(cache, "README"), []byte("short"), 0600))
				f.age(t, now.Add(-48*time.Hour))
			case "trim size":
				must(t, os.WriteFile(filepath.Join(cache, "trim.txt"), nil, 0600))
				f.age(t, now.Add(-48*time.Hour))
			case "not allowlisted":
				cache = filepath.Join(home, ".bb", "thread-storage", thread, "project", "build")
				must(t, os.MkdirAll(cache, 0700))
			case "wrong thread":
				thread = "thr_other1"
			case "bad thread id":
				thread = "TASK-1"
			case "outside":
				cache = filepath.Join(home, "other", "go-build")
				must(t, os.MkdirAll(cache, 0700))
			case "unclean path":
				cache = cache + "/"
			case "protected root":
				protected = []string{cache}
			case "protected ancestor":
				protected = []string{filepath.Dir(cache)}
			case "protected inside":
				protected = []string{filepath.Join(cache, "00")}
			case "protected relative":
				protected = []string{"relative/path"}
			case "reserved root":
				reserved = []string{f.identity(t, cache)}
			case "reserved entry":
				reserved = []string{f.identity(t, entry)}
			case "busy":
				probe = func(context.Context, Targets) error { return busy }
			case "unknown probe":
				probe = func(context.Context, Targets) error { return unknown }
			case "git metadata":
				must(t, os.Mkdir(filepath.Join(cache, ".git"), 0700))
				f.age(t, now.Add(-48*time.Hour))
			case "zero clock":
				now = time.Time{}
			case "one callback":
				begin = nil
				readyFn = func() error { return nil }
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "alias home":
				t.Setenv("BB_HOME", filepath.Join(home, "shared-bb"))
			}
			if scenario != "one callback" {
				begin = func(string, int64) error { began = true; return nil }
				readyFn = func() error { return nil }
			}
			_, err := Checker{Probe: probe}.TrimBBGo(ctx, home, thread, cache, protected, reserved, now, begin, readyFn)
			bbNoPath(t, err, f)
			if began {
				t.Fatal("attempt registered before the checks finished")
			}
			if _, err := os.Lstat(entry); err != nil {
				t.Fatalf("data changed: %v", err)
			}
		})
	}
}

func TestBBGoBoundary(t *testing.T) {
	f := bbNew(t)
	entry := f.add(t, "00", 1, "-a", []byte("action entry"))
	now := time.Now()
	f.age(t, now.Add(-bbIdle))
	must(t, os.Chtimes(entry, now.Add(-bbIdle), now.Add(-bbIdle)))
	planned, err := Checker{Probe: bbOKProbe}.TrimBBGo(t.Context(), f.home, f.thread, f.cache, nil, nil, now, nil, nil)
	must(t, err)
	if planned <= 0 {
		t.Fatalf("exact boundary refused: %d", planned)
	}

	f2 := bbNew(t)
	entry2 := f2.add(t, "00", 1, "-a", []byte("action entry"))
	f2.age(t, now.Add(-bbIdle))
	must(t, os.Chtimes(entry2, now.Add(-bbIdle).Add(time.Nanosecond), now.Add(-bbIdle).Add(time.Nanosecond)))
	if _, err := (Checker{Probe: bbOKProbe}).TrimBBGo(t.Context(), f2.home, f2.thread, f2.cache, nil, nil, now, nil, nil); !errors.Is(err, errBBRecent) {
		t.Fatalf("one nanosecond short accepted: %v", err)
	}
}

func TestBBGoZeroBytes(t *testing.T) {
	f := bbNew(t)
	now := time.Now()
	began, readyCalls := false, 0
	begin := func(string, int64) error { began = true; return nil }
	ready := func() error { readyCalls++; return nil }
	freed, err := Checker{Probe: bbOKProbe}.TrimBBGo(t.Context(), f.home, f.thread, f.cache, nil, nil, now, begin, ready)
	must(t, err)
	if freed != 0 || began || readyCalls != 0 {
		t.Fatalf("removal started without bytes: freed %d began %v ready %d", freed, began, readyCalls)
	}
}

func TestBBGoPartial(t *testing.T) {
	f := bbNew(t)
	entries := []string{
		f.add(t, "00", 1, "-a", []byte("one")),
		f.add(t, "00", 2, "-a", []byte("two")),
		f.add(t, "00", 3, "-a", []byte("three")),
	}
	f.age(t, time.Now().Add(-48*time.Hour))
	old := bbBatchFiles
	bbBatchFiles = 1
	t.Cleanup(func() { bbBatchFiles = old })

	readyCalls := 0
	ready := func() error {
		readyCalls++
		if readyCalls == 2 {
			return errors.New("revoked")
		}
		return nil
	}
	freed, err := Checker{Probe: bbOKProbe}.TrimBBGo(t.Context(), f.home, f.thread, f.cache, nil, nil, time.Now(),
		func(string, int64) error { return nil }, ready)
	if !errors.Is(err, model.ErrUnconfirmed) {
		t.Fatalf("partial removal without pending marker: %v", err)
	}
	if freed <= 0 {
		t.Fatalf("freed bytes not reported: %d", freed)
	}
	if _, err := os.Lstat(entries[0]); !os.IsNotExist(err) {
		t.Fatalf("first entry not removed: %v", err)
	}
	for _, p := range entries[1:] {
		if _, err := os.Lstat(p); err != nil {
			t.Fatalf("removal continued after revocation: %v", err)
		}
	}
}

func TestBBGoRevalidateAfterReady(t *testing.T) {
	for _, scenario := range []string{"new shard entry", "marker rewritten", "shard replaced"} {
		t.Run(scenario, func(t *testing.T) {
			f := bbNew(t)
			entries := []string{
				f.add(t, "00", 1, "-a", []byte("one")),
				f.add(t, "00", 2, "-a", []byte("two")),
			}
			f.age(t, time.Now().Add(-48*time.Hour))
			old := bbBatchFiles
			bbBatchFiles = 1
			t.Cleanup(func() { bbBatchFiles = old })

			readyCalls := 0
			ready := func() error {
				readyCalls++
				if readyCalls != 2 {
					return nil
				}
				switch scenario {
				case "new shard entry":
					must(t, os.WriteFile(filepath.Join(f.cache, "00", bbName("00", 7, "-d")), []byte("late"), 0600))
				case "marker rewritten":
					must(t, os.WriteFile(filepath.Join(f.cache, "trim.txt"), []byte("1798047482"), 0600))
				case "shard replaced":
					shard := filepath.Join(f.cache, "00")
					must(t, os.Rename(shard, shard+".old"))
					must(t, os.Mkdir(shard, 0700))
				}
				return nil
			}
			_, err := Checker{Probe: bbOKProbe}.TrimBBGo(t.Context(), f.home, f.thread, f.cache, nil, nil, time.Now(),
				func(string, int64) error { return nil }, ready)
			if !errors.Is(err, model.ErrUnconfirmed) {
				t.Fatalf("change after ready not reported as pending: %v", err)
			}
			bbNoPath(t, err, f)
			switch scenario {
			case "shard replaced":
				if _, err := os.Lstat(filepath.Join(f.cache, "00.old", filepath.Base(entries[1]))); err != nil {
					t.Fatalf("data lost with the replaced shard: %v", err)
				}
			default:
				if _, err := os.Lstat(entries[1]); err != nil {
					t.Fatalf("removal continued after the change: %v", err)
				}
			}
		})
	}
}

func TestBBGoCadence(t *testing.T) {
	f := bbNew(t)
	for i := 0; i < 600; i++ {
		f.add(t, "00", i, "-a", []byte("entry"))
	}
	f.age(t, time.Now().Add(-48*time.Hour))
	old := bbBatchInterval
	bbBatchInterval = time.Hour
	t.Cleanup(func() { bbBatchInterval = old })

	readyCalls := 0
	ready := func() error { readyCalls++; return nil }
	_, err := Checker{Probe: bbOKProbe}.TrimBBGo(t.Context(), f.home, f.thread, f.cache, nil, nil, time.Now(),
		func(string, int64) error { return nil }, ready)
	must(t, err)
	if readyCalls != 2 {
		t.Fatalf("reauthorization calls %d", readyCalls)
	}
}

func TestBBGoUnsupported(t *testing.T) {
	if runtime.GOOS == "darwin" {
		t.Skip("macOS is supported")
	}
	_, err := Checker{}.TrimBBGo(context.Background(), "/fixture", bbTestThread, "/fixture/.bb/thread-storage/"+bbTestThread+"/go-build", nil, nil, time.Now(), nil, nil)
	if !errors.Is(err, errBBUnsupported) {
		t.Fatalf("unsupported platform accepted: %v", err)
	}
}

func TestBBGoReadmeConstant(t *testing.T) {
	if len(bbGoCacheREADME) != 218 {
		t.Fatalf("README constant is %d bytes", len(bbGoCacheREADME))
	}
}

func TestBBGoNoUnknownTimestamps(t *testing.T) {
	f := bbNew(t)
	entry := f.add(t, "00", 1, "-a", []byte("action entry"))
	f.age(t, time.Now().Add(-48*time.Hour))
	must(t, os.Chtimes(entry, time.Unix(0, 0), time.Unix(0, 0)))
	_, err := Checker{Probe: bbOKProbe}.TrimBBGo(t.Context(), f.home, f.thread, f.cache, nil, nil, time.Now(), nil, nil)
	if !errors.Is(err, errBBTimestamps) {
		t.Fatalf("epoch timestamp accepted: %v", err)
	}
}

func TestBBGoReadmeIsNotFollowed(t *testing.T) {
	f := bbNew(t)
	f.add(t, "00", 1, "-a", []byte("action entry"))
	f.age(t, time.Now().Add(-48*time.Hour))
	readme := filepath.Join(f.cache, "README")
	other := filepath.Join(f.home, "elsewhere")
	must(t, os.WriteFile(other, []byte(bbGoCacheREADME), 0600))
	must(t, os.Remove(readme))
	must(t, os.Symlink(other, readme))
	_, err := Checker{Probe: bbOKProbe}.TrimBBGo(t.Context(), f.home, f.thread, f.cache, nil, nil, time.Now(), nil, nil)
	if err == nil {
		t.Fatal("symlinked README accepted")
	}
	if _, err := os.Lstat(other); err != nil {
		t.Fatalf("target changed: %v", err)
	}
}
