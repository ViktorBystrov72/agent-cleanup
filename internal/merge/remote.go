package merge

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/ViktorBystrov72/agent-cleanup/internal/model"
)

var (
	projectPattern = regexp.MustCompile(`^[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)+$`)
	hostPattern    = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$`)
	errRemote      = errors.New("cannot verify merge with provider")
	errMismatch    = errors.New("merged source, target or revision does not match registration")
)

func projectOK(s string) bool {
	if !projectPattern.MatchString(s) {
		return false
	}
	for p := range strings.SplitSeq(s, "/") {
		if p == "." || p == ".." {
			return false
		}
	}
	return true
}

// Accept only conventional clone URLs. Credentials, aliases and local paths
// cannot establish a relationship with a provider.
func source(origin, host string) string {
	for _, prefix := range []string{"https://" + host + "/", "git@" + host + ":", "ssh://git@" + host + "/"} {
		if s, ok := strings.CutPrefix(origin, prefix); ok {
			s = strings.TrimSuffix(strings.TrimSuffix(s, "/"), ".git")
			if projectOK(s) {
				return s
			}
		}
	}
	return ""
}

// TrustedOrigin accepts only conventional clone URLs on explicitly listed hosts.
func TrustedOrigin(origin string, hosts map[string]string) bool {
	for host := range hosts {
		if hostPattern.MatchString(host) && !strings.Contains(host, "..") && source(origin, host) != "" {
			return true
		}
	}
	return false
}

// Provider rechecks the caller's authorization before each HTTP request,
// including pagination and follow-up project checks. A nil callback uses
// the supplied static allowlist.
type Provider struct{ Authorize func() error }

func (p Provider) allowed() error {
	if p.Authorize != nil {
		return p.Authorize()
	}
	return nil
}

func (p Provider) get(ctx context.Context, endpoint, header, token string, dst any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return errRemote
	}
	if token != "" {
		req.Header.Set(header, token)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Cache-Control", "no-cache")
	client := http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if err := p.allowed(); err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return errRemote
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return errRemote
	}
	const limit = 4 << 20
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || len(data) > limit || json.Unmarshal(data, dst) != nil {
		return errRemote
	}
	return nil
}

func (p Provider) merged(ctx context.Context, r model.Resource, hosts map[string]string) error {
	u, err := url.Parse(r.MergeURL)
	if err != nil || !hostPattern.MatchString(u.Host) || r.MergeURL != "https://"+u.Host+u.Path {
		return errors.New("invalid merge URL")
	}
	token, ok := hosts[u.Host]
	if !ok {
		return errors.New("untrusted merge host")
	}
	src := source(r.Origin, u.Host)
	path, id, ok := strings.Cut(strings.TrimPrefix(u.Path, "/"), "/-/merge_requests/")
	github := u.Host == "github.com"
	if github {
		path, id, ok = strings.Cut(strings.TrimPrefix(u.Path, "/"), "/pull/")
	}
	n, err := strconv.Atoi(id)
	if !ok || err != nil || n <= 0 || strconv.Itoa(n) != id || !projectOK(path) || src == "" {
		return errMismatch
	}
	// Compare the source tip, never the new commit created by squash or rebase.
	if github {
		if strings.Count(path, "/") != 1 {
			return errMismatch
		}
		type ref struct {
			Ref, SHA string
			Repo     struct {
				FullName string `json:"full_name"`
			}
		}
		var pr struct {
			Number     int
			Merged     bool
			Head, Base ref
		}
		if token != "" {
			token = "Bearer " + token
		}
		if err := p.get(ctx, "https://api.github.com/repos/"+path+"/pulls/"+id, "Authorization", token, &pr); err != nil {
			return err
		}
		if !pr.Merged || pr.Number != n || pr.Head.Repo.FullName != src || pr.Base.Repo.FullName != path || pr.Head.Ref != r.Branch || pr.Base.Ref != r.Target || pr.Head.SHA != r.SHA {
			return errMismatch
		}
		return nil
	}
	api := "https://" + u.Host + "/api/v4/projects/"
	var mr struct {
		IID        int
		State, SHA string
		Source     string `json:"source_branch"`
		Target     string `json:"target_branch"`
		SourceID   int    `json:"source_project_id"`
		TargetID   int    `json:"target_project_id"`
		DiffRefs   struct {
			Head string `json:"head_sha"`
		} `json:"diff_refs"`
	}
	if err := p.get(ctx, api+url.PathEscape(path)+"/merge_requests/"+id, "PRIVATE-TOKEN", token, &mr); err != nil {
		return err
	}
	if mr.State != "merged" || mr.IID != n || mr.Source != r.Branch || mr.Target != r.Target || mr.SHA != r.SHA || (mr.DiffRefs.Head != "" && mr.DiffRefs.Head != r.SHA) || mr.SourceID <= 0 || mr.TargetID <= 0 {
		return errMismatch
	}
	if mr.SourceID == mr.TargetID {
		if src != path {
			return errMismatch
		}
		return nil
	}
	var project struct {
		ID   int
		Path string `json:"path_with_namespace"`
	}
	if err := p.get(ctx, api+strconv.Itoa(mr.SourceID), "PRIVATE-TOKEN", token, &project); err != nil {
		return err
	}
	if project.ID != mr.SourceID || project.Path != src {
		return errMismatch
	}
	return nil
}
