package merge

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ViktorBystrov72/agent-cleanup/internal/model"
)

// Match is provider evidence only. It does not authorize removal.
type Match struct{ URL, Target, State string }

var fullRevision = regexp.MustCompile(`^[0-9a-f]{40}([0-9a-f]{24})?$`)

func validBranch(s string) bool {
	if s == "" || s == "HEAD" || s == "@" || !utf8.ValidString(s) || strings.HasPrefix(s, "-") || strings.HasSuffix(s, ".") ||
		strings.Contains(s, "..") || strings.Contains(s, "@{") || strings.ContainsAny(s, " ~^:?*[\\") {
		return false
	}
	for _, r := range s {
		if r < 32 || r == 127 {
			return false
		}
	}
	for p := range strings.SplitSeq(s, "/") {
		if p == "" || p[0] == '.' || strings.HasSuffix(p, ".lock") {
			return false
		}
	}
	return true
}

const discoveryPageSize = 100

// Discover searches the configured origin project with a static allowlist.
func Discover(ctx context.Context, o model.Observation, hosts map[string]string) (Match, error) {
	return (Provider{}).Discover(ctx, o, hosts)
}

// Discover searches only the configured origin project, including closed requests.
func (p Provider) Discover(ctx context.Context, o model.Observation, hosts map[string]string) (Match, error) {
	if o.Stale || !validBranch(o.Branch) || (o.Target != "" && !validBranch(o.Target)) || !fullRevision.MatchString(o.SHA) || strings.Trim(o.SHA, "0") == "" {
		return Match{}, errMismatch
	}
	var host, project string
	for h := range hosts {
		if hostPattern.MatchString(h) && !strings.Contains(h, "..") {
			if p := source(o.Origin, h); p != "" {
				host, project = h, p
				break
			}
		}
	}
	if project == "" {
		return Match{}, errRemote
	}
	github := host == "github.com"
	endpoint := "https://" + host + "/api/v4/projects/" + url.PathEscape(project) + "/merge_requests"
	web := "https://" + host + "/" + project + "/-/merge_requests/"
	header, token := "PRIVATE-TOKEN", hosts[host]
	query := url.Values{"state": {"all"}, "per_page": {strconv.Itoa(discoveryPageSize)}}
	if github {
		owner, _, _ := strings.Cut(project, "/")
		if strings.Count(project, "/") != 1 {
			return Match{}, errMismatch
		}
		endpoint = "https://api.github.com/repos/" + project + "/pulls"
		web = "https://github.com/" + project + "/pull/"
		query.Set("head", owner+":"+o.Branch)
		header = "Authorization"
		if token != "" {
			token = "Bearer " + token
		}
	} else {
		query.Set("scope", "all")
		query.Set("source_branch", o.Branch)
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	result := Match{State: "none"}
	seen := make(map[int]bool)
	pages := discoveryPages{total: -1}
	for page := 1; page <= 5; page++ {
		query.Set("page", strconv.Itoa(page))
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint+"?"+query.Encode(), nil)
		if err != nil || ctx.Err() != nil {
			return Match{}, errRemote
		}
		if token != "" {
			req.Header.Set(header, token)
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Cache-Control", "no-cache")
		if err := p.allowed(); err != nil {
			return Match{}, err
		}
		rows, more, err := pages.read(client, req, page)
		if err != nil {
			return Match{}, err
		}
		for _, row := range rows {
			var id int
			var m Match
			if github {
				id, m, err = matchPull(row, o, project)
			} else {
				id, m, err = matchMerge(row, o)
			}
			if err != nil || id <= 0 || seen[id] {
				return Match{}, errRemote
			}
			seen[id] = true
			if m.State == "" {
				continue
			}
			if result.State != "none" {
				result = Match{State: "ambiguous"}
				continue
			}
			m.URL = web + strconv.Itoa(id)
			result = m
		}
		if pages.total >= 0 && (len(seen) > pages.total || more != (len(seen) < pages.total)) {
			return Match{}, errRemote
		}
		if !more && ctx.Err() == nil {
			return result, nil
		}
	}
	return Match{}, errRemote
}

type discoveryPages struct {
	total    int
	lastPage int
}

func (p *discoveryPages) read(client *http.Client, req *http.Request, page int) ([]json.RawMessage, bool, error) {
	resp, err := client.Do(req)
	if err != nil {
		return nil, false, errRemote
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, false, errRemote
	}
	const limit = 4 << 20
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	var rows []json.RawMessage
	if err != nil || len(data) > limit || json.Unmarshal(data, &rows) != nil || rows == nil || len(rows) > discoveryPageSize {
		return nil, false, errRemote
	}
	if s := resp.Header.Get("X-Total"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 || (p.total >= 0 && p.total != n) {
			return nil, false, errRemote
		}
		p.total = n
	}
	more, err := p.nextPage(resp.Header, req.URL.Host, page, len(rows))
	return rows, more, err
}

// Only use pagination metadata as a signal. Rebuild every request locally.
func (p *discoveryPages) nextPage(h http.Header, host string, page, count int) (bool, error) {
	next := strconv.Itoa(page + 1)
	if p := h.Get("X-Page"); p != "" && p != strconv.Itoa(page) {
		return false, errRemote
	}
	var more, last bool
	if values := h.Values("X-Next-Page"); len(values) > 0 {
		if len(values) != 1 || (values[0] != "" && values[0] != next) {
			return false, errRemote
		}
		more, last = values[0] == next, values[0] == ""
	}
	if s := h.Get("X-Total-Pages"); s != "" {
		total, err := strconv.Atoi(s)
		if err != nil || (total < page && !(total == 0 && page == 1 && count == 0)) {
			return false, errRemote
		}
		if p.lastPage != 0 && total != p.lastPage {
			return false, errRemote
		}
		p.lastPage = total
		more = more || total > page
		last = last || total <= page
	}
	for _, line := range h.Values("Link") {
		for part := range strings.SplitSeq(line, ",") {
			raw, rel, ok := strings.Cut(strings.TrimSpace(part), ">;")
			if !ok || !strings.HasPrefix(raw, "<") {
				return false, errRemote
			}
			u, err := url.Parse(raw[1:])
			if err != nil || u.Scheme != "https" || u.Host != host || u.User != nil {
				return false, errRemote
			}
			switch strings.TrimSpace(rel) {
			case `rel="next"`:
				if u.Query().Get("page") != next {
					return false, errRemote
				}
				more = true
			case `rel="last"`:
				n, err := strconv.Atoi(u.Query().Get("page"))
				if err != nil || n < page {
					return false, errRemote
				}
				if p.lastPage != 0 && n != p.lastPage {
					return false, errRemote
				}
				p.lastPage = n
				more = more || n > page
				last = last || n == page
			case `rel="first"`, `rel="prev"`:
			default:
				return false, errRemote
			}
		}
	}
	if p.lastPage > 0 && (page > p.lastPage || more != (page < p.lastPage)) {
		return false, errRemote
	}
	if (page > 1 && count == 0) || (more && (last || count == 0)) || (!more && !last && count == discoveryPageSize) {
		return false, errRemote
	}
	return more, nil
}

func matchMerge(row json.RawMessage, o model.Observation) (int, Match, error) {
	var mr struct {
		IID        int
		State, SHA string
		Source     string `json:"source_branch"`
		Target     string `json:"target_branch"`
		SourceID   int    `json:"source_project_id"`
		TargetID   int    `json:"target_project_id"`
		ProjectID  int    `json:"project_id"`
		DiffRefs   struct {
			Head string `json:"head_sha"`
		} `json:"diff_refs"`
	}
	if json.Unmarshal(row, &mr) != nil || mr.SourceID <= 0 || mr.TargetID <= 0 || (mr.ProjectID != 0 && mr.ProjectID != mr.TargetID) ||
		!validBranch(mr.Source) || !validBranch(mr.Target) || !fullRevision.MatchString(mr.SHA) || (mr.DiffRefs.Head != "" && mr.DiffRefs.Head != mr.SHA) {
		return 0, Match{}, errRemote
	}
	if mr.SourceID != mr.TargetID || mr.Source != o.Branch || mr.SHA != o.SHA || (o.Target != "" && mr.Target != o.Target) {
		return mr.IID, Match{}, nil
	}
	switch mr.State {
	case "opened":
		mr.State = "open"
	case "merged", "closed":
	default:
		return 0, Match{}, errRemote
	}
	return mr.IID, Match{State: mr.State, Target: mr.Target}, nil
}

func matchPull(row json.RawMessage, o model.Observation, project string) (int, Match, error) {
	type ref struct {
		Ref, SHA string
		Repo     struct {
			FullName string `json:"full_name"`
		}
	}
	var pr struct {
		Number     int
		State      string
		Head, Base ref
		Merged     *bool
		MergedAt   json.RawMessage `json:"merged_at"`
	}
	if json.Unmarshal(row, &pr) != nil || !validBranch(pr.Head.Ref) || !validBranch(pr.Base.Ref) || !fullRevision.MatchString(pr.Head.SHA) || pr.Head.Repo.FullName == "" || pr.Base.Repo.FullName == "" {
		return 0, Match{}, errRemote
	}
	if pr.Head.Repo.FullName != project || pr.Base.Repo.FullName != project || pr.Head.Ref != o.Branch || pr.Head.SHA != o.SHA || (o.Target != "" && pr.Base.Ref != o.Target) {
		return pr.Number, Match{}, nil
	}
	// List responses use merged_at. A closed pull alone is not proof of a merge.
	var when time.Time
	if pr.MergedAt != nil && json.Unmarshal(pr.MergedAt, &when) != nil {
		return 0, Match{}, errRemote
	}
	merged := !when.IsZero()
	if pr.Merged != nil {
		if pr.MergedAt != nil && *pr.Merged != merged {
			return 0, Match{}, errRemote
		}
		merged = *pr.Merged
	}
	switch pr.State {
	case "open":
		if merged {
			return 0, Match{}, errRemote
		}
	case "closed":
		if pr.MergedAt == nil && pr.Merged == nil {
			return 0, Match{}, errRemote
		}
		if merged {
			pr.State = "merged"
		}
	default:
		return 0, Match{}, errRemote
	}
	return pr.Number, Match{State: pr.State, Target: pr.Base.Ref}, nil
}

// ValidTarget checks a configured branch before accepting an association.
func ValidTarget(branch string) bool { return validBranch(branch) }
