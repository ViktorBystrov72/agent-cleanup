package merge

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/ViktorBystrov72/agent-cleanup/internal/model"
)

const (
	discoverySHA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	otherSHA     = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	labRow       = `{"iid":7,"state":"merged","source_project_id":8,"target_project_id":8,"source_branch":"topic/a+b","target_branch":"main","sha":"` + discoverySHA + `","squash_commit_sha":"` + otherSHA + `"}`
	hubRow       = `{"number":9,"state":"closed","merged_at":"2025-01-01T00:00:00Z","head":{"ref":"topic/a+b","sha":"` + discoverySHA + `","repo":{"full_name":"group/repo"}},"base":{"ref":"main","repo":{"full_name":"group/repo"}},"merge_commit_sha":"` + otherSHA + `"}`
)

func discoveryFixture(t *testing.T, github bool) (model.Observation, map[string]string) {
	t.Helper()
	host, origin := "git.example", "git@git.example:group/nested/repo.git"
	if github {
		host, origin = "github.com", "https://github.com/group/repo.git"
	}
	return model.Observation{Path: t.TempDir(), Kind: "worktree", Origin: origin, Branch: "topic/a+b", SHA: discoverySHA}, map[string]string{host: "fixture"}
}

func TestDiscover(t *testing.T) {
	for _, tc := range []struct {
		name                        string
		github                      bool
		row, from, to, target, want string
	}{
		{"nested", false, labRow, "", "", "", "merged"},
		{"opened", false, labRow, "merged", "opened", "main", "open"},
		{"closed", false, labRow, "merged", "closed", "", "closed"},
		{"fork", false, labRow, "source_project_id\":8", "source_project_id\":2", "", "none"},
		{"wrong revision", false, labRow, discoverySHA, otherSHA, "", "none"},
		{"wrong branch", false, labRow, "topic/a+b", "topic/a", "", "none"},
		{"wrong target", false, labRow, "", "", "dev", "none"},
		{"missing project", false, labRow, "source_project_id", "ignored", "", ""},
		{"bad diff", false, labRow, `"iid":7`, `"iid":7,"diff_refs":{"head_sha":"` + otherSHA + `"}`, "", ""},
		{"squash", true, hubRow, "", "", "main", "merged"},
		{"unmerged", true, hubRow, `"2025-01-01T00:00:00Z"`, "null", "", "closed"},
		{"unknown", true, hubRow, "merged_at", "ignored", "", ""},
		{"pull fork", true, hubRow, "group/repo", "fork/repo", "", "none"},
		{"pull base", true, hubRow, `"base":{"ref":"main","repo":{"full_name":"group/repo"`, `"base":{"ref":"main","repo":{"full_name":"other/repo"`, "", "none"},
		{"pull revision", true, hubRow, discoverySHA, otherSHA, "", "none"},
		{"pull target", true, hubRow, "", "", "other", "none"},
		{"empty", true, "", "", "", "", "none"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o, hosts := discoveryFixture(t, tc.github)
			o.Target = tc.target
			mock(t, func(r *http.Request) string {
				q := r.URL.Query()
				if r.URL.Scheme != "https" || q.Get("state") != "all" || q.Get("page") != "1" || strings.Contains(r.URL.String(), "fixture") {
					t.Fatal("unexpected request")
				}
				if _, ok := r.Context().Deadline(); !ok {
					t.Fatal("missing timeout")
				}
				if tc.github {
					if r.URL.Host != "api.github.com" || r.URL.Path != "/repos/group/repo/pulls" || q.Get("head") != "group:"+o.Branch || r.Header.Get("Authorization") != "Bearer fixture" || r.Header.Get("PRIVATE-TOKEN") != "" {
						t.Fatal("unexpected pull query")
					}
				} else if r.URL.Host != "git.example" || r.URL.EscapedPath() != "/api/v4/projects/group%2Fnested%2Frepo/merge_requests" || q.Get("source_branch") != o.Branch || q.Get("scope") != "all" || r.Header.Get("PRIVATE-TOKEN") != "fixture" || r.Header.Get("Authorization") != "" {
					t.Fatal("unexpected merge query")
				}
				return "[" + strings.Replace(tc.row, tc.from, tc.to, 1) + "]"
			})
			got, err := Discover(t.Context(), o, hosts)
			want := Match{State: tc.want}
			if tc.want != "" && tc.want != "none" {
				want.Target = "main"
				want.URL = "https://git.example/group/nested/repo/-/merge_requests/7"
				if tc.github {
					want.URL = "https://github.com/group/repo/pull/9"
				}
			}
			if (err != nil) != (tc.want == "") || got != want {
				t.Fatalf("got %+v, %v; want %+v", got, err, want)
			}
		})
	}
}

func TestDiscoverLocalRefusals(t *testing.T) {
	mock(t, func(*http.Request) string { t.Fatal("unexpected network request"); return "" })
	o, hosts := discoveryFixture(t, true)
	for _, origin := range []string{"https://github.com.evil.example/a/b", "https://user@github.com/a/b", "https://github.com/a/../b", "git@github.com:a/b/c", "https://github.com/a/b?token=fixture", "http://github.com/a/b", "ssh://git@github.com:22/a/b", "https://github.com/a/%2Fb"} {
		bad := o
		bad.Origin = origin
		if _, err := Discover(t.Context(), bad, hosts); err == nil {
			t.Fatal("accepted invalid origin")
		}
	}
	for _, change := range []func(*model.Observation){
		func(o *model.Observation) { o.SHA = "abc" },
		func(o *model.Observation) { o.Branch = "" },
		func(o *model.Observation) { o.Branch = "feature\n" },
		func(o *model.Observation) { o.Target = "../main" },
		func(o *model.Observation) { o.Stale = true },
	} {
		bad := o
		change(&bad)
		if _, err := Discover(t.Context(), bad, hosts); err == nil {
			t.Fatal("accepted invalid evidence")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := Discover(ctx, o, hosts); err == nil {
		t.Fatal("accepted canceled request")
	}
}

func TestDiscoverPages(t *testing.T) {
	for _, scenario := range []string{"github", "gitlab", "repeat", "cross-host", "redirect", "timeout", "limited", "malformed", "null", "oversized", "skip", "limit", "incomplete", "truncated", "empty next", "missing last"} {
		t.Run(scenario, func(t *testing.T) {
			o, hosts := discoveryFixture(t, scenario == "github")
			old := http.DefaultTransport
			t.Cleanup(func() { http.DefaultTransport = old })
			calls := 0
			http.DefaultTransport = transport(func(r *http.Request) (*http.Response, error) {
				calls++
				if calls > 5 || r.URL.Query().Get("page") != strconv.Itoa(calls) || (r.URL.Host != "git.example" && r.URL.Host != "api.github.com") {
					t.Fatal("unexpected destination or page")
				}
				h := make(http.Header)
				code := 200
				row := strings.Replace(labRow, `"iid":7`, fmt.Sprintf(`"iid":%d`, calls), 1)
				body := "[" + row + "]"
				switch scenario {
				case "github":
					body = "[" + strings.Replace(hubRow, `"number":9`, fmt.Sprintf(`"number":%d`, calls), 1) + "]"
					if calls == 1 {
						h.Set("Link", `<https://api.github.com/untrusted?page=2>; rel="next"`)
					}
					if r.URL.Path != "/repos/group/repo/pulls" {
						t.Fatal("followed supplied URL")
					}
				case "gitlab", "repeat":
					if calls == 1 {
						h.Set("X-Next-Page", "2")
					}
					if scenario == "repeat" {
						body = "[" + labRow + "]"
					}
				case "cross-host":
					h.Set("Link", `<https://elsewhere.example/?page=2>; rel="next"`)
				case "redirect":
					code = 302
					h.Set("Location", "https://elsewhere.example/")
				case "timeout":
					return nil, errors.New("fixture")
				case "limited":
					code = 429
				case "malformed":
					body = "["
				case "null":
					body = "null"
				case "oversized":
					body += strings.Repeat(" ", 4<<20)
				case "skip":
					h.Set("X-Next-Page", "3")
				case "limit":
					h.Set("X-Next-Page", strconv.Itoa(calls+1))
				case "missing last":
					if calls == 1 {
						h.Set("X-Total-Pages", "3")
					}
				case "truncated":
					h.Set("X-Total", "2")
				case "empty next":
					if calls == 1 {
						h.Set("X-Next-Page", "2")
					} else {
						body = "[]"
					}
				case "incomplete":
					h.Set("X-Next-Page", "2")
					h.Set("X-Total-Pages", "1")
				}
				return &http.Response{StatusCode: code, Header: h, Body: io.NopCloser(strings.NewReader(body))}, nil
			})
			got, err := Discover(t.Context(), o, hosts)
			if scenario == "github" || scenario == "gitlab" {
				if err != nil || got != (Match{State: "ambiguous"}) || calls != 2 {
					t.Fatalf("got %+v, %v after %d calls", got, err, calls)
				}
			} else if err == nil || strings.Contains(err.Error(), "fixture") || got != (Match{}) {
				t.Fatalf("unsafe result %+v, %v", got, err)
			}
		})
	}
}

func TestAuthorizationRevokedBetweenPages(t *testing.T) {
	o, hosts := discoveryFixture(t, false)
	previous := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = previous })
	sent, checks := 0, 0
	http.DefaultTransport = transport(func(req *http.Request) (*http.Response, error) {
		sent++
		h := make(http.Header)
		h.Set("X-Next-Page", "2")
		return &http.Response{StatusCode: 200, Header: h, Body: io.NopCloser(strings.NewReader("[" + labRow + "]"))}, nil
	})
	revoked := errors.New("revoked")
	provider := Provider{Authorize: func() error {
		checks++
		if checks > 1 {
			return revoked
		}
		return nil
	}}
	if _, err := provider.Discover(t.Context(), o, hosts); !errors.Is(err, revoked) || sent != 1 || checks != 2 {
		t.Fatalf("request after revocation: %v, calls %d, checks %d", err, sent, checks)
	}
}
