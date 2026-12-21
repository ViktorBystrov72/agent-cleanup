package merge

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/ViktorBystrov72/agent-cleanup/internal/model"
)

type transport func(*http.Request) (*http.Response, error)

func (f transport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func mock(t *testing.T, respond func(*http.Request) string) {
	t.Helper()
	old := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = old })
	http.DefaultTransport = transport(func(req *http.Request) (*http.Response, error) {
		if req.Method != "GET" {
			t.Fatal("unexpected write")
		}
		body := respond(req)
		if body == "" {
			return nil, errors.New("offline")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
}

func run(t *testing.T, path string, args ...string) string {
	t.Helper()
	out, err := command(t.Context(), path, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %s", args, out)
	}
	return strings.TrimSpace(string(out))
}

func write(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0755); err != nil {
		t.Fatal(err)
	}
}

func identity(t *testing.T, path string) string {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	st := info.Sys().(*syscall.Stat_t)
	return fmt.Sprintf("%d:%d", st.Dev, st.Ino)
}

func fixture(t *testing.T) (model.Resource, string) {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	main := filepath.Join(root, "main")
	path := filepath.Join(root, "linked")
	origin := "git@github.com:fork/example.git"
	run(t, root, "init", "-b", "main", main)
	run(t, main, "remote", "add", "origin", origin)
	write(t, main+"/file", "base")
	write(t, main+"/.gitignore", "*.tmp\nnotes.md\nnotes.md.lock\n")
	run(t, main, "add", ".")
	run(t, main, "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-m", "base")
	run(t, main, "worktree", "add", "-b", "feature", path)
	return model.Resource{Kind: "task-worktree", Path: path, Identity: identity(t, path), Branch: "feature", Target: "main", Origin: origin, SHA: run(t, path, "rev-parse", "HEAD"), MergeURL: "https://github.com/team/example/pull/7"}, main
}

func pull(sha string) string {
	return fmt.Sprintf(`{"number":7,"merged":true,"merge_commit_sha":"different","head":{"ref":"feature","sha":%q,"repo":{"full_name":"fork/example"}},"base":{"ref":"main","repo":{"full_name":"team/example"}}}`, sha)
}

const notes = "/openspec/changes/example/notes.md"

func idleProcesses() error { return nil }

func TestRemoveChecked(t *testing.T) {
	r, main := fixture(t)
	hosts := map[string]string{"github.com": ""}
	calls := 0
	mock(t, func(req *http.Request) string {
		calls++
		if req.URL.String() != "https://api.github.com/repos/team/example/pulls/7" || req.Header.Get("Authorization") != "" {
			t.Fatal("wrong endpoint or token")
		}
		if calls == 2 {
			return ""
		}
		return pull(r.SHA)
	})
	write(t, r.Path+notes, "ignored")
	write(t, r.Path+notes+".lock", "")
	if Check(t.Context(), r, hosts, false) == nil {
		t.Fatal("notes require opt-in")
	}
	if err := Check(t.Context(), r, hosts, true); err != nil {
		t.Fatal(err)
	}
	if RemoveChecked(t.Context(), r, hosts, true, idleProcesses) == nil || calls != 2 {
		t.Fatal("must recheck API")
	}
	if err := RemoveChecked(t.Context(), r, hosts, true, idleProcesses); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(r.Path); !os.IsNotExist(err) {
		t.Fatal("tree still present")
	}
	if run(t, main, "rev-parse", "feature") != r.SHA {
		t.Fatal("branch changed")
	}
	if RemoveChecked(t.Context(), r, hosts, true, idleProcesses) == nil {
		t.Fatal("missing tree accepted")
	}
}

func TestLocalRefusals(t *testing.T) {
	r, main := fixture(t)
	mock(t, func(*http.Request) string { t.Fatal("unexpected network"); return "" })
	reject := func(x model.Resource) {
		t.Helper()
		if RemoveChecked(t.Context(), x, map[string]string{"github.com": ""}, true, idleProcesses) == nil {
			t.Fatal("unsafe removal")
		}
		if identity(t, r.Path) != r.Identity {
			t.Fatal("tree changed")
		}
	}
	for _, change := range []func(*model.Resource){
		func(x *model.Resource) { x.Identity = "1:2" },
		func(x *model.Resource) { x.Branch = "other" },
		func(x *model.Resource) { x.SHA = "wrong" },
		func(x *model.Resource) { x.Origin = "https://github.com/team/example.git" },
		func(x *model.Resource) { x.Path = main; x.Identity = identity(t, main); x.Branch = "main" },
	} {
		x := r
		change(&x)
		reject(x)
	}
	run(t, main, "worktree", "lock", r.Path)
	reject(r)
	run(t, main, "worktree", "unlock", r.Path)
	admin := run(t, r.Path, "rev-parse", "--git-dir")
	for _, p := range []string{admin + "/MERGE_HEAD", admin + "/index.lock", r.Path + "/other.tmp", r.Path + "/new", r.Path + "/notes.md", r.Path + "/nested/.git"} {
		write(t, p, "test")
		reject(r)
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
	}
	write(t, r.Path+"/file", "changed")
	reject(r)
	run(t, r.Path, "add", "file")
	reject(r)
	run(t, r.Path, "restore", "--staged", "--worktree", "file")
	write(t, r.Path+notes, "tracked")
	run(t, r.Path, "add", "-f", "openspec")
	run(t, r.Path, "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-m", "notes")
	reject(r)
	r.SHA = run(t, r.Path, "rev-parse", "HEAD")
	reject(r)
}

func TestProvider(t *testing.T) {
	r := model.Resource{Origin: "git@github.com:fork/example.git", MergeURL: "https://github.com/team/example/pull/7", SHA: "abc", Branch: "feature", Target: "main"}
	hosts := map[string]string{"github.com": "example", "git.example.invalid": "example"}
	body := pull(r.SHA)
	mock(t, func(req *http.Request) string {
		if req.URL.Host == "api.github.com" {
			if req.Header.Get("Authorization") != "Bearer example" {
				t.Fatal("missing bearer")
			}
		} else if req.Header.Get("PRIVATE-TOKEN") != "example" || req.URL.EscapedPath() != "/api/v4/projects/group%2Fteam%2Fexample/merge_requests/7" {
			t.Fatal("wrong GitLab request")
		}
		return body
	})
	for _, pair := range [][2]string{{"true", "false"}, {"abc", "wrong"}, {"main", "other"}, {"feature", "other"}, {"fork/", "other/"}, {"team/", "other/"}} {
		body = strings.Replace(pull(r.SHA), pair[0], pair[1], 1)
		if (Provider{}).merged(t.Context(), r, hosts) == nil {
			t.Fatalf("accepted mismatch %v", pair)
		}
	}
	r.Origin = "https://git.example.invalid/group/team/example.git"
	r.MergeURL = "https://git.example.invalid/group/team/example/-/merge_requests/7"
	body = `{"iid":7,"state":"merged","source_project_id":1,"target_project_id":1,"source_branch":"feature","target_branch":"main","sha":"abc","squash_commit_sha":"different"}`
	if err := (Provider{}).merged(t.Context(), r, hosts); err != nil {
		t.Fatal(err)
	}
	body = strings.Replace(body, "merged", "closed", 1)
	if (Provider{}).merged(t.Context(), r, hosts) == nil {
		t.Fatal("accepted closed request")
	}
	if (Provider{}).merged(context.Background(), r, nil) == nil {
		t.Fatal("accepted unknown host")
	}
}

func TestLocalChangeDuringRequest(t *testing.T) {
	r, main := fixture(t)
	marker := main + "/unexpected"
	write(t, main+"/.git/hooks/post-index-change", "#!/bin/sh\ntouch '"+marker+"'\n")
	mock(t, func(*http.Request) string { write(t, r.Path+"/new.tmp", "keep"); return pull(r.SHA) })
	if RemoveChecked(t.Context(), r, map[string]string{"github.com": ""}, false, idleProcesses) == nil {
		t.Fatal("removed modified tree")
	}
	if _, err := os.Stat(r.Path + "/new.tmp"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatal("hook executed")
	}
}

func TestNoLocalCommands(t *testing.T) {
	r, main := fixture(t)
	marker := main + "/unexpected"
	hook := main + "/monitor"
	write(t, hook, "#!/bin/sh\ntouch '"+marker+"'\n")
	run(t, main, "config", "core.fsmonitor", hook)
	mock(t, func(*http.Request) string { return pull(r.SHA) })
	hosts := map[string]string{"github.com": ""}
	if err := Check(t.Context(), r, hosts, false); err != nil {
		t.Fatal(err)
	}
	run(t, main, "config", "filter.test.clean", hook)
	write(t, main+"/.git/info/attributes", "file filter=test\n")
	write(t, r.Path+"/file", "more")
	if Check(t.Context(), r, hosts, false) == nil {
		t.Fatal("local filter accepted")
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatal("local command executed")
	}
}

func TestRevalidateBeforeFinalInspection(t *testing.T) {
	r, _ := fixture(t)
	hosts := map[string]string{"github.com": ""}
	requests := 0
	mock(t, func(*http.Request) string { requests++; return pull(r.SHA) })
	if RemoveChecked(t.Context(), r, hosts, false, nil) == nil || requests != 0 {
		t.Fatal("missing guard accepted")
	}
	busy := errors.New("active process")
	err := RemoveChecked(t.Context(), r, hosts, false, func() error {
		if requests != 1 {
			t.Fatal("guard must follow the merge request")
		}
		return busy
	})
	if !errors.Is(err, busy) || identity(t, r.Path) != r.Identity {
		t.Fatal("guard failure did not preserve worktree")
	}
	err = RemoveChecked(t.Context(), r, hosts, false, func() error {
		if requests != 2 {
			t.Fatal("expected fresh merge evidence")
		}
		write(t, r.Path+"/late.tmp", "keep")
		return nil
	})
	if !errors.Is(err, errDirty) || identity(t, r.Path) != r.Identity {
		t.Fatal("missing final inspection after guard")
	}
}

func TestProtectedMetadata(t *testing.T) {
	for _, kind := range []string{"common", "common symlink", "admin symlink"} {
		t.Run(kind, func(t *testing.T) {
			r, main := fixture(t)
			common := main + "/.git"
			admin := run(t, r.Path, "rev-parse", "--git-dir")
			original := common
			if kind == "admin symlink" {
				original = admin
				write(t, admin+"/commondir", common+"\n")
			}
			protected := filepath.Join(filepath.Dir(main), ".bb", "metadata")
			if err := os.MkdirAll(filepath.Dir(protected), 0755); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(original, protected); err != nil {
				t.Fatal(err)
			}
			if kind == "common" {
				write(t, r.Path+"/.git", "gitdir: "+filepath.Join(protected, "worktrees", filepath.Base(admin))+"\n")
			} else if err := os.Symlink(protected, original); err != nil {
				t.Fatal(err)
			}
			if run(t, r.Path, "rev-parse", "HEAD") != r.SHA {
				t.Fatal("invalid fixture")
			}
			mock(t, func(*http.Request) string { t.Fatal("protected metadata reached provider"); return "" })
			err := RemoveChecked(t.Context(), r, map[string]string{"github.com": ""}, false, idleProcesses)
			if !errors.Is(err, errTree) || identity(t, r.Path) != r.Identity {
				t.Fatal("protected metadata accepted")
			}
			if _, err := os.Stat(protected); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestCustomProtectedMetadata(t *testing.T) {
	r, main := fixture(t)
	if local(t.Context(), r, false, main) == nil {
		t.Fatal("protected repository accepted")
	}
	for _, name := range []string{"BB_HOME", "BB_DATA_DIR"} {
		t.Setenv(name, main)
		if local(t.Context(), r, false) == nil {
			t.Fatal("custom BB home accepted")
		}
		t.Setenv(name, "")
	}
}

func TestRecheckAfterRecording(t *testing.T) {
	r, _ := fixture(t)
	hosts := map[string]string{"github.com": ""}
	mock(t, func(*http.Request) string { return pull(r.SHA) })
	began := false
	err := (Provider{}).RemoveAfter(t.Context(), r, hosts, false, func() error {
		if !began {
			t.Fatal("process check must follow recording")
		}
		return nil
	}, func() error {
		began = true
		moved := r.Path + "-old"
		if err := os.Rename(r.Path, moved); err != nil {
			t.Fatal(err)
		}
		write(t, r.Path+"/user-file", "keep")
		return nil
	}, idleProcesses)
	if !began || !errors.Is(err, errTree) || errors.Is(err, model.ErrUnconfirmed) {
		t.Fatalf("expected pre-removal refusal, got %v", err)
	}
	if identity(t, r.Path+"-old") != r.Identity {
		t.Fatal("original removed")
	}
	if data, err := os.ReadFile(r.Path + "/user-file"); err != nil || string(data) != "keep" {
		t.Fatal("replacement affected")
	}
}

func TestAutomaticRequestBecameAmbiguous(t *testing.T) {
	r, _ := fixture(t)
	r.AutoMerge = true
	r.MergeURL = "https://github.com/fork/example/pull/7"
	body := strings.ReplaceAll(pull(r.SHA), "team/example", "fork/example")
	body = strings.Replace(body, `"merged":true`, `"merged":true,"state":"closed"`, 1)
	details, list := false, false
	mock(t, func(req *http.Request) string {
		switch req.URL.Path {
		case "/repos/fork/example/pulls/7":
			details = true
			return body
		case "/repos/fork/example/pulls":
			list = details
			other := strings.Replace(body, `"number":7`, `"number":8`, 1)
			return "[" + body + "," + other + "]"
		default:
			t.Fatal("unexpected request")
			return ""
		}
	})
	err := (Provider{}).RemoveAfter(t.Context(), r, map[string]string{"github.com": ""}, false, idleProcesses, func() error {
		t.Fatal("started removing an ambiguous checkout")
		return nil
	}, idleProcesses)
	if err == nil || !list || !strings.Contains(err.Error(), "uniquely merged") || identity(t, r.Path) != r.Identity {
		t.Fatalf("expected a fresh ambiguity check, got %v", err)
	}
}

func TestRelativeCheckoutBacklink(t *testing.T) {
	r, _ := fixture(t)
	admin := run(t, r.Path, "rev-parse", "--git-dir")
	back, err := filepath.Rel(admin, filepath.Join(r.Path, ".git"))
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(admin, "gitdir"), back+"\n")
	if err := local(t.Context(), r, false); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(admin, "gitdir"), back+"-other\n")
	if err := local(t.Context(), r, false); !errors.Is(err, errTree) {
		t.Fatal("accepted wrong relative backlink")
	}
}

func TestUnsafeBacklinkNeverReachesGit(t *testing.T) {
	for _, kind := range []string{"symlink", "fifo", "oversize", "hardlink"} {
		t.Run(kind, func(t *testing.T) {
			r, _ := fixture(t)
			admin := run(t, r.Path, "rev-parse", "--git-dir")
			back := filepath.Join(admin, "gitdir")
			bb := filepath.Join(filepath.Dir(r.Path), ".bb", "saved")
			write(t, bb, r.Path+"/.git\n")
			if err := os.Remove(back); err != nil {
				t.Fatal(err)
			}
			var err error
			switch kind {
			case "symlink":
				err = os.Symlink(bb, back)
			case "fifo":
				err = syscall.Mkfifo(back, 0600)
			case "oversize":
				write(t, back, strings.Repeat("A", 8193))
			case "hardlink":
				err = os.Link(bb, back)
			}
			if err != nil {
				t.Fatal(err)
			}
			bin := t.TempDir()
			marker := filepath.Join(bin, "called")
			write(t, filepath.Join(bin, "git"), "#!/bin/sh\n: > \"${0%/*}/called\"\nexit 1\n")
			t.Setenv("PATH", bin)
			if err := command(t.Context(), r.Path, "--version").Run(); err == nil {
				t.Fatal("unexpected mock success")
			}
			if err := os.Remove(marker); err != nil {
				t.Fatal("mock did not detect the control Git invocation")
			}
			if err := local(t.Context(), r, false); !errors.Is(err, errTree) {
				t.Fatal("unsafe pointer accepted")
			}
			if _, err := os.Stat(marker); !os.IsNotExist(err) {
				t.Fatal("ran Git before inspecting pointers")
			}
			if _, err := os.Stat(bb); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestFinalVetoPreservesCheckout(t *testing.T) {
	r, _ := fixture(t)
	mock(t, func(*http.Request) string { return pull(r.SHA) })
	veto := errors.New("revoked permission")
	err := (Provider{}).RemoveAfter(t.Context(), r, map[string]string{"github.com": ""}, false, idleProcesses, idleProcesses, func() error { return veto })
	if !errors.Is(err, veto) || identity(t, r.Path) != r.Identity {
		t.Fatal("checkout removed after veto")
	}
}

func TestCheckoutReplacedWhileWaitingForBarrier(t *testing.T) {
	r, main := fixture(t)
	mock(t, func(*http.Request) string { return pull(r.SHA) })
	oldPath := r.Path + "-original"
	err := (Provider{}).RemoveAfter(t.Context(), r, map[string]string{"github.com": ""}, false, idleProcesses, idleProcesses, func() error {
		run(t, main, "worktree", "move", r.Path, oldPath)
		run(t, main, "worktree", "add", "-b", "replacement", r.Path, "main")
		return nil
	})
	if !errors.Is(err, errTree) || errors.Is(err, model.ErrUnconfirmed) {
		t.Fatalf("expected a pre-mutation refusal, got %v", err)
	}
	if identity(t, oldPath) != r.Identity || run(t, r.Path, "symbolic-ref", "HEAD") != "refs/heads/replacement" {
		t.Fatal("lost original or replacement checkout")
	}
}
