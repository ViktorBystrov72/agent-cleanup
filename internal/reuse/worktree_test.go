package reuse

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func fixtureGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "git", args...)
	cmd.Dir = dir
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1", "GIT_ALLOW_PROTOCOL="}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("fixture git %s: %s", args[0], out)
	}
	return strings.TrimSpace(string(out))
}

func checkoutFixture(t *testing.T) (string, string) {
	t.Helper()
	root := t.TempDir()
	repo := filepath.Join(root, "repo")
	fixtureGit(t, root, "init", "-b", "main", repo)
	fixtureGit(t, repo, "-c", "user.name=Example", "-c", "user.email=test@example.invalid", "commit", "--allow-empty", "-m", "base")
	return repo, filepath.Join(root, "dest")
}

func requireOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestProtectedCreation(t *testing.T) {
	for _, mode := range []string{"common", "external common", "gitdir", "alias", "missing child", "destination", "worktrees link", "ref link", "log link", "marker link", "common pointer", "backlink"} {
		t.Run(mode, func(t *testing.T) {
			repo, dest := checkoutFixture(t)
			root := filepath.Dir(repo)
			source := repo
			common := filepath.Join(repo, ".git")
			bb := filepath.Join(root, ".BB")
			requireOK(t, os.Mkdir(bb, 0700))
			var protected []string
			switch mode {
			case "common", "external common", "common pointer", "backlink":
				source = filepath.Join(root, "linked")
				fixtureGit(t, repo, "worktree", "add", "-b", "linked", source)
				admin := filepath.Join(common, "worktrees", "linked")
				switch mode {
				case "common":
					requireOK(t, os.Rename(repo, filepath.Join(bb, "repo")))
					common = filepath.Join(bb, "repo", ".git")
					write(t, filepath.Join(source, ".git"), "gitdir: "+filepath.Join(common, "worktrees", "linked")+"\n")
				case "external common":
					outside := filepath.Join(root, "admin")
					requireOK(t, os.Rename(admin, outside))
					requireOK(t, os.Rename(repo, filepath.Join(bb, "repo")))
					common = filepath.Join(bb, "repo", ".git")
					write(t, filepath.Join(source, ".git"), "gitdir: ../admin\n")
					write(t, filepath.Join(outside, "commondir"), "../.BB/repo/.git\n")
				case "common pointer":
					requireOK(t, os.Rename(filepath.Join(admin, "commondir"), filepath.Join(bb, "pointer")))
					requireOK(t, os.Symlink(filepath.Join(bb, "pointer"), filepath.Join(admin, "commondir")))
				case "backlink":
					write(t, filepath.Join(admin, "gitdir"), filepath.Join(bb, ".git")+"\n")
				}
			case "gitdir", "marker link":
				requireOK(t, os.Rename(common, filepath.Join(bb, "admin")))
				common = filepath.Join(bb, "admin")
				if mode == "gitdir" {
					write(t, filepath.Join(repo, ".git"), "gitdir: ../.BB/admin\n")
				} else {
					requireOK(t, os.Symlink(common, filepath.Join(repo, ".git")))
				}
			case "alias", "missing child", "destination":
				alias := filepath.Join(root, "alias")
				requireOK(t, os.Symlink(root, alias))
				protected = []string{filepath.Join(alias, "repo", ".git")}
				if mode == "missing child" {
					protected = []string{filepath.Join(alias, "repo", ".git", "worktrees", "dest")}
				}
				if mode == "destination" {
					protected = []string{filepath.Join(alias, "dest")}
				}
			case "worktrees link":
				requireOK(t, os.Symlink(bb, filepath.Join(common, "worktrees")))
			case "ref link", "log link":
				parent := filepath.Join(common, "refs", "heads")
				if mode == "log link" {
					parent = filepath.Join(common, "logs", "refs", "heads")
				}
				requireOK(t, os.Symlink(bb, filepath.Join(parent, "feature")))
			}
			_, err := WorktreeChecked(t.Context(), source, dest, "feature/new", "main", protected)
			if err == nil {
				t.Fatal("accepted protected checkout")
			}
			for _, p := range []string{dest, filepath.Join(common, "refs", "heads", "feature", "new"), filepath.Join(bb, "new"), filepath.Join(bb, "dest")} {
				if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("unexpected mutation at %s", p)
				}
			}
		})
	}
}

func TestCreationCheck(t *testing.T) {
	repo, dest := checkoutFixture(t)
	const origin = "https://example.invalid/group/project.git"
	fixtureGit(t, repo, "remote", "add", "origin", origin)
	linked := filepath.Join(filepath.Dir(repo), "linked")
	fixtureGit(t, repo, "worktree", "add", "-b", "linked", linked)
	write(t, filepath.Join(linked, ".git"), "gitdir: ../repo/.git/worktrees/linked\n")
	c, err := WorktreeChecked(t.Context(), linked, dest, "feature/new", "main", nil)
	requireOK(t, err)
	if c.Identity == "" || c.Branch != "feature/new" || c.Origin != origin || c.SHA != fixtureGit(t, repo, "rev-parse", "main") {
		t.Fatal("unexpected creation metadata")
	}
	check := func() { t.Helper(); requireOK(t, c.Check(t.Context(), dest, nil)) }
	reject := func() {
		t.Helper()
		if c.Check(t.Context(), dest, nil) == nil {
			t.Fatal("accepted replaced checkout")
		}
	}
	check()
	if c.Check(t.Context(), dest, []string{c.admin.common}) == nil {
		t.Fatal("ignored changed protection")
	}
	fixtureGit(t, repo, "remote", "set-url", "origin", "https://example.invalid/group/other.git")
	reject()
	fixtureGit(t, repo, "remote", "set-url", "origin", origin)
	check()
	fixtureGit(t, dest, "branch", "-m", "other")
	reject()
	fixtureGit(t, dest, "branch", "-m", c.Branch)
	check()
	ref := filepath.Join(c.admin.common, "refs", "heads", c.Branch)
	write(t, ref, strings.Repeat("a", len(c.SHA))+"\n")
	reject()
	write(t, ref, c.SHA+"\n")
	check()
	for _, dir := range []string{dest, c.admin.gitdir, c.admin.common} {
		// Keep the entire original contents, including pointers and refs.
		old := dir + ".old"
		requireOK(t, os.Rename(dir, old))
		requireOK(t, os.Mkdir(dir, 0700))
		entries, err := os.ReadDir(old)
		requireOK(t, err)
		for _, entry := range entries {
			requireOK(t, os.Rename(filepath.Join(old, entry.Name()), filepath.Join(dir, entry.Name())))
		}
		reject()
		for _, entry := range entries {
			requireOK(t, os.Rename(filepath.Join(dir, entry.Name()), filepath.Join(old, entry.Name())))
		}
		requireOK(t, os.Remove(dir))
		requireOK(t, os.Rename(old, dir))
		check()
	}
}

func TestNewCheckoutBelowMissingParent(t *testing.T) {
	repo, dest := checkoutFixture(t)
	path := filepath.Join(dest, "checked")
	created, err := WorktreeChecked(t.Context(), repo, path, "feature", "main", nil)
	requireOK(t, err)
	requireOK(t, created.Check(t.Context(), path, nil))
}

func TestReftableCheckoutOnly(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "repo")
	cmd := exec.CommandContext(t.Context(), "git", "init", "--ref-format=reftable", "-b", "main", repo)
	cmd.Dir = root
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + root, "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1", "GIT_ALLOW_PROTOCOL=", "LC_ALL=C"}
	if out, err := cmd.CombinedOutput(); err != nil {
		if strings.Contains(string(out), "unknown option") || strings.Contains(string(out), "unknown ref storage format") {
			t.Skip("Git lacks reftable support")
		}
		t.Fatalf("init: %s", out)
	}
	fixtureGit(t, repo, "-c", "user.name=Example", "-c", "user.email=test@example.invalid", "commit", "--allow-empty", "-m", "base")
	fixtureGit(t, repo, "remote", "add", "origin", "https://example.invalid/group/project.git")
	dest := filepath.Join(root, "dest")
	protected := []string{filepath.Join(root, "protected")}
	c, err := WorktreeChecked(t.Context(), repo, dest, "feature/new", "main", protected)
	requireOK(t, err)
	if c.Identity != "" || c.Check(t.Context(), dest, protected) == nil {
		t.Fatal("reftable checkout granted registration authority")
	}
	if fixtureGit(t, dest, "symbolic-ref", "HEAD") != "refs/heads/feature/new" ||
		fixtureGit(t, dest, "rev-parse", "HEAD") != fixtureGit(t, repo, "rev-parse", "main") {
		t.Fatal("unexpected reftable checkout")
	}
	requireOK(t, Worktree(t.Context(), dest, filepath.Join(root, "another"), "another", "HEAD"))
}

func TestUnsafePointerFiles(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "target")
	write(t, target, "relative\n")
	for _, kind := range []string{"symlink", "hardlink", "fifo", "oversized"} {
		t.Run(kind, func(t *testing.T) {
			path := filepath.Join(root, kind)
			switch kind {
			case "symlink":
				requireOK(t, os.Symlink(target, path))
			case "hardlink":
				requireOK(t, os.Link(target, path))
			case "fifo":
				requireOK(t, syscall.Mkfifo(path, 0600))
			case "oversized":
				write(t, path, strings.Repeat("x", 8193))
			}
			if _, err := pointer(path, "", nil); err == nil {
				t.Fatal("accepted unsafe administrative pointer")
			}
		})
	}
}

func TestFilesBackendRejectsHeadsPlaceholder(t *testing.T) {
	repo, dest := checkoutFixture(t)
	fixtureGit(t, repo, "pack-refs", "--all")
	heads := filepath.Join(repo, ".git", "refs", "heads")
	requireOK(t, os.Remove(heads))
	write(t, heads, "this repository uses the reftable format\n")
	if err := Worktree(t.Context(), repo, dest, "feature", "main"); err == nil {
		t.Fatal("accepted a fake reftable marker")
	}
	if _, err := os.Lstat(dest); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("reserved destination before checking ref format")
	}
}
