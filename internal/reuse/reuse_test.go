package reuse

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
}
func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestWorktree(t *testing.T) {
	dir := t.TempDir()
	repo := filepath.Join(dir, "repo")
	git := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null"}
		b, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %s", err, b)
		}
		return strings.TrimSpace(string(b))
	}
	git("init", "-b", "main", repo)
	write(t, filepath.Join(repo, "file"), "base")
	git("-C", repo, "add", "file")
	git("-C", repo, "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-m", "initial")
	dest := filepath.Join(dir, "linked")
	if err := Worktree(t.Context(), repo, dest, "task", "main"); err != nil {
		t.Fatal(err)
	}
	if git("-C", dest, "branch", "--show-current") != "task" || read(t, filepath.Join(dest, "file")) != "base" {
		t.Fatal("wrong checkout")
	}
	if info, err := os.Stat(filepath.Join(dest, ".git")); err != nil || info.IsDir() {
		t.Fatal("expected linked worktree")
	}
	for _, tc := range [][3]string{{"linked", "other", "main"}, {"other", "task", "main"}, {"other", "bad", "missing"}, {"other", "-B", "main"}, {"other", "bad", "--help"}} {
		if Worktree(t.Context(), repo, filepath.Join(dir, tc[0]), tc[1], tc[2]) == nil {
			t.Fatalf("accepted %v", tc)
		}
	}
}

func TestClone(t *testing.T) {
	for _, name := range []string{"native", "portable"} {
		t.Run(name, func(t *testing.T) {
			fast := cloneFile
			if name == "portable" {
				fast = func(*os.File, string) error { return errors.ErrUnsupported }
			}
			dir := t.TempDir()
			src, dst := filepath.Join(dir, "src"), filepath.Join(dir, "dst")
			if err := os.Mkdir(src, 0700); err != nil {
				t.Fatal(err)
			}
			file := filepath.Join(src, "file")
			write(t, file, "original")
			for _, pair := range [][2]string{{src, dst}, {file, dst + "-file"}} {
				done := make(chan error, 2)
				for range 2 {
					go func() { done <- clone(pair[0], pair[1], fast) }()
				}
				a, b := <-done, <-done
				if (a == nil) == (b == nil) {
					t.Fatalf("expected exactly one winner: %v %v", a, b)
				}
			}
			write(t, filepath.Join(dst, "file"), "edited")
			if read(t, file) != "original" || read(t, dst+"-file") != "original" {
				t.Fatal("copies share writes")
			}
		})
	}
}

func TestCloneRejectsEscape(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	if err := os.Mkdir(src, 0700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(src, "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "file")
	write(t, file, "original")
	for _, pair := range [][2]string{{src, src + "/nested"}, {src, dir + "/copy"}, {file, link + "/escaped"}, {link + "/file", dir + "/escaped"}, {file, file}} {
		if Clone(pair[0], pair[1]) == nil {
			t.Fatalf("accepted %v", pair)
		}
	}
	if _, err := os.Lstat(dir + "/escaped"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("escaped")
	}
}

func TestVenv(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("requires Python 3 with venv")
	}
	dir := t.TempDir()
	root := filepath.Join(dir, "cache")
	lock := filepath.Join(dir, "lock")
	write(t, lock, "")
	type result struct {
		path string
		err  error
	}
	done := make(chan result, 2)
	for range 2 {
		go func() { p, e := Venv(t.Context(), root, py, lock); done <- result{p, e} }()
	}
	a, b := <-done, <-done
	if a.err != nil || b.err != nil || a.path != b.path {
		t.Fatalf("concurrent reuse: %v %v", a.err, b.err)
	}
	out, err := exec.Command(filepath.Join(a.path, "bin", "python"), "-IBc", "import sysconfig;print(sysconfig.get_path('purelib'))").Output()
	if err != nil {
		t.Fatal(err)
	}
	site := strings.TrimSpace(string(out))
	real, err := filepath.EvalSymlinks(a.path)
	if err != nil || !strings.HasPrefix(site, real+"/") {
		t.Fatalf("not isolated %q %q", site, a.path)
	}
	write(t, filepath.Join(site, "unexpected.py"), "pass")
	if _, err := Venv(t.Context(), root, py, lock); err == nil {
		t.Fatal("accepted modified site-packages")
	}
	write(t, lock, "# changed input\n")
	p, err := Venv(t.Context(), root, py, lock)
	if err != nil || p == a.path {
		t.Fatalf("changed lock: %q %v", p, err)
	}
	if again, err := Venv(t.Context(), root, py, lock); err != nil || again != p {
		t.Fatalf("repeat: %q %v", again, err)
	}
}

func TestInvalidLock(t *testing.T) {
	dir := t.TempDir()
	lock := filepath.Join(dir, "lock")
	for _, s := range []string{"-r file", "pkg>=1", "pkg==1.*", "pkg @ file:///", "pkg==1 --extra-index-url bad"} {
		write(t, lock, s)
		if _, _, err := requirements(lock); err == nil {
			t.Fatalf("accepted %q", s)
		}
	}
	write(t, lock, "package-name==1.2.3\n")
	if _, _, err := requirements(lock); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := Venv(ctx, dir, "python3", lock); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

// The bundled pip already satisfies this pin, so no download is needed.
func TestBundledPin(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("requires Python 3")
	}
	version, err := exec.Command(py, "-IBc", "import ensurepip;print(ensurepip.version())").Output()
	if err != nil {
		t.Skip("requires ensurepip")
	}
	dir := t.TempDir()
	lock := filepath.Join(dir, "requirements.lock")
	write(t, lock, "pip=="+strings.TrimSpace(string(version))+"\n")
	root := filepath.Join(dir, "envs")
	path, err := Venv(t.Context(), root, py, lock)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := Venv(t.Context(), root, py, lock); err != nil || again != path {
		t.Fatalf("pin reuse failed: %v", err)
	}
}
