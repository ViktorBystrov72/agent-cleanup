package evidence

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ViktorBystrov72/agent-cleanup/internal/guard"
	"github.com/ViktorBystrov72/agent-cleanup/internal/model"
)

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func write(t *testing.T, dir, name, data string) {
	t.Helper()
	check(t, os.WriteFile(filepath.Join(dir, name), []byte(data), 0700))
}

func fixture(t *testing.T) (string, model.Observation) {
	t.Helper()
	root := t.TempDir()
	write(t, root, "bb", `#!/bin/sh
echo called >> "$FIXTURE/calls"
case "$1 $2 $3 $4 $5 $6 $7 $8" in
  "thread list --include-archived --include-hidden --json --limit 200 --offset") ;;
  "environment list --json --host local --limit 200 --offset") ;;
  *) exit 2 ;;
esac
[ "$#" = 9 ] || exit 3
[ "$PATH" = "$FIXTURE:$FIXTURE/node" ] || exit 4
exec /bin/cat "$FIXTURE/$1-$9"
`)
	t.Setenv("PATH", root)
	t.Setenv("FIXTURE", root)
	o := directory(t, root, "tree")
	write(t, root, "environment-0", "["+env("one", o.Path)+"]")
	write(t, root, "thread-0", "["+activity("first", "one", "alpha")+"]")
	return root, o
}

func directory(t *testing.T, root, name string) model.Observation {
	t.Helper()
	path := filepath.Join(root, name)
	check(t, os.MkdirAll(path, 0700))
	id, err := guard.Identity(path)
	check(t, err)
	return model.Observation{Kind: "worktree", Path: path, Identity: id}
}

func env(id, path string) string {
	return fmt.Sprintf(`{"id":%q,"hostId":"local","status":"ready","path":%q}`, id, path)
}
func activity(id, e, provider string) string {
	return fmt.Sprintf(`{"id":%q,"environmentId":%q,"providerId":%q,"deletedAt":null}`, id, e, provider)
}

func TestOverlay(t *testing.T) {
	root, o := fixture(t)
	rows := []model.Observation{o, o, o, o, o, o, o, o, o, o}
	rows[1].Kind, rows[1].Agent, rows[1].Evidence = "test", "alpha", "hook"
	rows[2].Kind, rows[2].Agent, rows[2].Evidence = "review", "alpha", "cli"
	rows[3].Kind, rows[3].Agent, rows[3].Evidence = "build", "beta", "cli"
	rows[4].Kind = "cache"
	rows[5].Kind = "go-module"
	rows[6].Kind = "shared-cache"
	rows[7].Stale = true
	rows[8].Identity, rows[8].Agent, rows[8].Evidence = "old", "alpha", "hook"
	rows[9] = directory(t, root, "other")
	sub := directory(t, rows[9].Path, "nested")
	write(t, root, "environment-0", "["+env("one", o.Path)+","+env("two", sub.Path)+"]")
	write(t, root, "thread-0", "["+strings.Join([]string{
		activity("a", "one", "alpha"), activity("b", "one", "alpha"),
		activity("c", "two", "alpha"), activity("d", "two", "beta"),
		`{"id":"hostless","environmentId":null}`,
	}, ",")+"]")
	want := slices.Clone(rows)
	for _, i := range []int{0, 4} {
		want[i].Agent, want[i].Evidence = "alpha", "bb"
	}
	for _, i := range []int{3, 9} {
		want[i].Agent, want[i].Evidence = "multiple", "multiple"
	}
	want[8].Stale, want[8].Agent, want[8].Evidence = true, "", ""
	check(t, Overlay(t.Context(), rows, "local", root+"/node"))
	if !slices.Equal(rows, want) || os.Getenv("PATH") != root {
		t.Fatalf("unexpected overlay: %+v", rows)
	}
}

func TestIsolation(t *testing.T) {
	root, o := fixture(t)
	sibling := directory(t, root, "tree-two")
	child := directory(t, o.Path, "child")
	link := filepath.Join(o.Path, "link")
	check(t, os.Symlink(child.Path, link))
	write(t, o.Path, "file", "")
	for _, tc := range []struct{ name, environment, thread string }{
		{"other host", strings.Replace(env("one", o.Path), "local", "remote", 1), ""},
		{"inactive", strings.Replace(env("one", o.Path), "ready", "destroyed", 1), ""},
		{"prefix", env("one", sibling.Path), ""},
		{"missing", env("one", o.Path+"/missing"), ""},
		{"file", env("one", o.Path+"/file"), ""},
		{"traversal", env("one", child.Path+"/.."), ""},
		{"link", env("one", link), ""},
		{"link component", env("one", link+"/below"), ""},
		{"unrelated", env("two", o.Path), ""},
		{"deleted", env("one", o.Path), strings.Replace(activity("a", "one", "alpha"), "null", "123", 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			directory(t, child.Path, "below")
			write(t, root, "environment-0", "["+tc.environment+"]")
			if tc.thread == "" {
				tc.thread = activity("a", "one", "alpha")
			}
			write(t, root, "thread-0", "["+tc.thread+"]")
			rows := []model.Observation{o}
			check(t, Overlay(t.Context(), rows, "local", root+"/node"))
			if rows[0] != o {
				t.Fatal("unrelated activity matched")
			}
		})
	}
}

func TestPagination(t *testing.T) {
	root, o := fixture(t)
	var threads, envs []string
	for i := 0; i < pageSize; i++ {
		id := fmt.Sprintf("row%d", i)
		threads = append(threads, activity(id, id, "alpha"))
		envs = append(envs, env(id, o.Path+"/missing"))
	}
	write(t, root, "environment-0", "["+strings.Join(envs, ",")+"]")
	write(t, root, "environment-200", "["+env("one", o.Path)+"]")
	write(t, root, "thread-0", "["+strings.Join(threads, ",")+"]")
	write(t, root, "thread-200", "["+activity("last", "one", "alpha")+"]")
	rows := []model.Observation{o}
	check(t, Overlay(t.Context(), rows, "local", root+"/node"))
	if rows[0].Agent != "alpha" || rows[0].Evidence != "bb" {
		t.Fatal("missing final page")
	}
	threads[0] = activity("first", "one", "beta")
	write(t, root, "thread-0", "["+strings.Join(threads, ",")+"]")
	for _, bad := range []string{"[", "[" + threads[0] + "]", "[" + strings.Join(append(threads, activity("extra", "one", "beta")), ",") + "]"} {
		write(t, root, "thread-200", bad)
		rows[0] = o
		if Overlay(t.Context(), rows, "local", root+"/node") == nil || rows[0] != o {
			t.Fatal("partial overlay")
		}
	}
}

func TestListingFailure(t *testing.T) {
	root, o := fixture(t)
	o.Agent, o.Evidence = "beta", "cli"
	first := activity("first", "one", "alpha")
	for _, bad := range []string{"null", "[" + first + "] []", `{"error":"private"}`, "[" + first + ",{}]", "[" + first + "," + activity("other", "one", "unsafe|name") + "]", "[" + first + "]" + strings.Repeat(" ", maxOutput)} {
		write(t, root, "thread-0", bad)
		rows := []model.Observation{o}
		if err := Overlay(t.Context(), rows, "local", root+"/node"); err != unavailable || rows[0] != o {
			t.Fatal("unsafe listing result")
		}
	}
	write(t, root, "bb", "#!/bin/sh\necho private >&2\nexit 1\n")
	rows := []model.Observation{o}
	if err := Overlay(t.Context(), rows, "local", ""); err != unavailable || rows[0] != o {
		t.Fatal("command failure")
	}
	write(t, root, "bb", "#!/bin/sh\nexec /bin/sleep 5\n")
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if err := Overlay(ctx, rows, "local", ""); err != unavailable || ctx.Err() == nil || rows[0] != o {
		t.Fatal("timeout")
	}
}

func TestNoCalls(t *testing.T) {
	root, o := fixture(t)
	rows := []model.Observation{o}
	check(t, Overlay(t.Context(), rows, "", ""))
	if Overlay(t.Context(), rows, "--help", "") == nil || Overlay(t.Context(), rows, "local", "relative") == nil {
		t.Fatal("invalid configuration accepted")
	}
	if _, err := os.Stat(root + "/calls"); !os.IsNotExist(err) || rows[0] != o {
		t.Fatal("unexpected call")
	}
}
