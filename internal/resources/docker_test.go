package resources

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ViktorBystrov72/agent-cleanup/internal/model"
)

const socket = "unix:///mock.sock"

func fakeDocker(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	t.Setenv("DOCKER_HOST", socket)
	t.Setenv("DOCKER_CONTEXT", "")
	t.Setenv("MOCK", dir)
	t.Setenv("USERS", "")
	t.Setenv("CHANGE", "")
	t.Setenv("FAIL_LIST", "")
	const script = `#!/bin/sh
echo "$*" >> "$MOCK/calls"
if [ "$1" = context ]; then echo "$ENDPOINT"; exit; fi
[ "$1" = --host ] && [ "$2" = unix:///mock.sock ] || exit 2
case "$4" in
 inspect)
  [ ! -f "$MOCK/deleted" ] || exit 1
  if [ -f "$MOCK/seen" ] && [ -n "$CHANGE" ]; then echo "$CHANGE"; else echo "$OBJECT"; fi
  : > "$MOCK/seen" ;;
 ls)
  [ -z "$FAIL_LIST" ] || exit 1
  printf '%s' "$USERS" ;;
 rm) : > "$MOCK/deleted" ;;
 *) exit 2 ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "docker"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	return dir
}

const labels = `{"agent-cleanup.id":"job","agent-cleanup.identity":"unique"}`

func dockerFixture(t *testing.T, kind string) model.Resource {
	t.Helper()
	id := strings.Repeat("a", 64)
	if kind == "volume" {
		id = "owned"
		t.Setenv("OBJECT", `[{"Name":"owned","Driver":"local","Scope":"local","Labels":`+labels+`}]`)
	} else {
		if kind == "image" {
			id = "sha256:" + id
		}
		t.Setenv("OBJECT", fmt.Sprintf(`[{"Id":"%s","Config":{"Labels":%s},"State":{"Status":"exited"}}]`, id, labels))
	}
	return model.Resource{Kind: "docker-" + kind, Path: id, ID: "job", Identity: "unique", Finished: time.Now()}
}

func TestDockerLifecycle(t *testing.T) {
	for _, kind := range []string{"container", "image", "volume"} {
		t.Run(kind, func(t *testing.T) {
			dir := fakeDocker(t)
			r := dockerFixture(t, kind)
			ctx := context.Background()
			if err := Docker(ctx, r, false); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(filepath.Join(dir, "deleted")); !os.IsNotExist(err) {
				t.Fatal("dry run mutated resource")
			}
			if err := Docker(ctx, r, true); err != nil {
				t.Fatal(err)
			}
			if Docker(ctx, r, true) == nil {
				t.Fatal("missing object accepted")
			}
			raw, err := os.ReadFile(filepath.Join(dir, "calls"))
			if err != nil {
				t.Fatal(err)
			}
			calls := string(raw)
			remove := kind + " rm"
			if kind == "image" {
				remove += " --no-prune"
			}
			if strings.Count(calls, " rm ") != 1 || !strings.Contains(calls, "--host "+socket+" "+remove+" -- "+r.Path+"\n") || strings.Contains(calls, " prune") {
				t.Fatal(calls)
			}
		})
	}
}

func TestDockerRefusals(t *testing.T) {
	for _, test := range []string{"shared", "unfinished", "remote", "context", "short", "tag", "id", "identity", "changed", "running", "mounted", "image-user", "failed-list", "malformed", "driver", "wrong-object", "canceled"} {
		t.Run(test, func(t *testing.T) {
			dir := fakeDocker(t)
			kind := "volume"
			switch test {
			case "running", "short":
				kind = "container"
			case "image-user", "tag":
				kind = "image"
			}
			r := dockerFixture(t, kind)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch test {
			case "shared":
				r.Shared = true
			case "unfinished":
				r.Finished = time.Time{}
			case "remote":
				t.Setenv("DOCKER_HOST", "tcp://example.invalid")
			case "context":
				t.Setenv("DOCKER_CONTEXT", "remote")
				t.Setenv("ENDPOINT", "ssh://example.invalid")
			case "short":
				r.Path = r.Path[:12]
			case "tag":
				r.Path = "example:latest"
			case "id":
				r.ID = "jo"
			case "identity":
				r.Identity = "other"
			case "changed":
				t.Setenv("CHANGE", strings.ReplaceAll(os.Getenv("OBJECT"), "unique", "other"))
			case "running":
				t.Setenv("OBJECT", strings.ReplaceAll(os.Getenv("OBJECT"), "exited", "running"))
			case "mounted", "image-user":
				t.Setenv("USERS", "ref")
			case "failed-list":
				t.Setenv("FAIL_LIST", "1")
			case "malformed":
				t.Setenv("OBJECT", "[")
			case "driver":
				t.Setenv("OBJECT", strings.ReplaceAll(os.Getenv("OBJECT"), "local", "external"))
			case "wrong-object":
				r.Path = "other"
			case "canceled":
				cancel()
			}
			if Docker(ctx, r, true) == nil {
				t.Fatal("accepted unsafe operation")
			}
			if _, err := os.Stat(filepath.Join(dir, "deleted")); !os.IsNotExist(err) {
				t.Fatal("removed resource")
			}
		})
	}
}

func TestVolumeReplacedDuringRecording(t *testing.T) {
	dir := fakeDocker(t)
	r := dockerFixture(t, "volume")
	began := false
	err := DockerAfter(t.Context(), r, true, func() error {
		began = true
		t.Setenv("OBJECT", strings.ReplaceAll(os.Getenv("OBJECT"), "unique", "replacement"))
		return nil
	}, func() error { t.Fatal("replacement reached rm"); return nil })
	if !began || err == nil || errors.Is(err, model.ErrUnconfirmed) {
		t.Fatalf("expected refusal before rm, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "deleted")); !os.IsNotExist(err) {
		t.Fatal("removed replacement")
	}
}

func TestFinalVetoPreservesDockerObject(t *testing.T) {
	dir := fakeDocker(t)
	r := dockerFixture(t, "volume")
	veto := errors.New("revoked")
	err := DockerAfter(t.Context(), r, true, func() error { return nil }, func() error { return veto })
	if !errors.Is(err, veto) {
		t.Fatalf("expected final veto, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "deleted")); !os.IsNotExist(err) {
		t.Fatal("removed after veto")
	}
}

func TestVolumeReplacedWhileWaitingForBarrier(t *testing.T) {
	dir := fakeDocker(t)
	r := dockerFixture(t, "volume")
	err := DockerAfter(t.Context(), r, true, func() error { return nil }, func() error {
		t.Setenv("OBJECT", strings.ReplaceAll(os.Getenv("OBJECT"), "unique", "replacement"))
		return nil
	})
	if err == nil || errors.Is(err, model.ErrUnconfirmed) {
		t.Fatalf("expected a refusal before rm, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "deleted")); !os.IsNotExist(err) {
		t.Fatal("removed new volume")
	}
}
