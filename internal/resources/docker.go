// Package resources checks ownership and retention for Docker objects and caches.
package resources

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/ViktorBystrov72/agent-cleanup/internal/model"
)

var (
	fullID     = regexp.MustCompile("^[0-9a-f]{64}$")
	volumeName = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9_.-]*$")
	errDocker  = errors.New("Docker operation failed or evidence unavailable")
)

type object struct {
	ID, Name      string
	Config        *struct{ Labels map[string]string }
	Labels        map[string]string
	State         *struct{ Status string }
	RepoTags      []string
	Driver, Scope string
	Options       map[string]string
}

func command(ctx context.Context, args ...string) ([]byte, error) {
	out, err := exec.CommandContext(ctx, "docker", args...).Output()
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errDocker
	}
	return out, nil
}

// Resolve once and pin all subsequent operations to the same local endpoint.
func endpoint(ctx context.Context) (string, error) {
	host := os.Getenv("DOCKER_HOST")
	if host == "" || os.Getenv("DOCKER_CONTEXT") != "" {
		out, err := command(ctx, "context", "inspect", "--format", "{{.Endpoints.docker.Host}}")
		if err != nil {
			return "", err
		}
		host = strings.TrimSpace(string(out))
	}
	path, ok := strings.CutPrefix(host, "unix://")
	if !ok || !filepath.IsAbs(path) {
		return "", errors.New("Docker requires a local Unix socket")
	}
	return host, nil
}

func verify(ctx context.Context, host, kind string, r model.Resource) error {
	out, err := command(ctx, "--host", host, kind, "inspect", "--", r.Path)
	if err != nil {
		return err
	}
	var objects []object
	if json.Unmarshal(out, &objects) != nil || len(objects) != 1 {
		return errDocker
	}
	obj := objects[0]
	labels := obj.Labels
	if kind == "volume" {
		if obj.Name != r.Path || obj.Driver != "local" || obj.Scope != "local" || len(obj.Options) > 0 {
			return errors.New("volume name or local storage unverified")
		}
	} else {
		if obj.ID != r.Path || obj.Config == nil {
			return errors.New("Docker ID or configuration unverified")
		}
		labels = obj.Config.Labels
	}
	if labels["agent-cleanup.id"] != r.ID || labels["agent-cleanup.identity"] != r.Identity {
		return errors.New("Docker ownership mismatch")
	}
	if kind == "container" {
		if obj.State == nil || (obj.State.Status != "exited" && obj.State.Status != "created") {
			return errors.New("container is active or state unknown")
		}
		return nil
	}
	filter := "volume=" + r.Path
	if kind == "image" {
		if len(obj.RepoTags) > 1 {
			return errors.New("image has multiple tags")
		}
		filter = "ancestor=" + r.Path
	}
	out, err = command(ctx, "--host", host, "container", "ls", "--all", "--quiet", "--filter", filter)
	if err != nil {
		return err
	}
	if len(out) != 0 {
		return errors.New("Docker resource still referenced")
	}
	return nil
}

// Docker verifies a finished, exclusive resource and, on apply, rechecks it
// immediately before a non-forced removal. The caller serializes cleanup passes.
func Docker(ctx context.Context, r model.Resource, apply bool) error {
	noop := func() error { return nil }
	return DockerAfter(ctx, r, apply, noop, noop)
}

// DockerAfter records the attempt between ownership checks so a replacement
// during the durable write cannot inherit the prior object's authorization.
func DockerAfter(ctx context.Context, r model.Resource, apply bool, begin, ready func() error) error {
	if apply && (begin == nil || ready == nil) {
		return errors.New("missing removal recorder")
	}
	now := time.Now()
	if r.Finished.IsZero() || r.Finished.After(now) || r.LeaseUntil.After(now) || r.Shared || strings.TrimSpace(r.ID) == "" || strings.TrimSpace(r.Identity) == "" {
		return errors.New("finished session and exclusive Docker ownership required")
	}
	var kind string
	switch {
	case r.Kind == "docker-container" && fullID.MatchString(r.Path):
		kind = "container"
	case r.Kind == "docker-image" && fullID.MatchString(strings.TrimPrefix(r.Path, "sha256:")):
		kind = "image"
		r.Path = "sha256:" + strings.TrimPrefix(r.Path, "sha256:")
	case r.Kind == "docker-volume" && volumeName.MatchString(r.Path):
		kind = "volume"
	default:
		return errors.New("invalid Docker kind or exact identifier")
	}
	host, err := endpoint(ctx)
	if err != nil {
		return err
	}
	if err = verify(ctx, host, kind, r); err != nil || !apply {
		return err
	}
	if err := begin(); err != nil {
		return err
	}
	if err = verify(ctx, host, kind, r); err != nil {
		return err
	}
	if err := ready(); err != nil {
		return err
	}
	// In particular, volume names can be reused while ready is waiting.
	if err = verify(ctx, host, kind, r); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	args := []string{"--host", host, kind, "rm"}
	if kind == "image" {
		// Docker otherwise also removes untagged parent images.
		args = append(args, "--no-prune")
	}
	_, err = command(ctx, append(args, "--", r.Path)...)
	if err != nil {
		return errors.Join(model.ErrUnconfirmed, err)
	}
	return nil
}
