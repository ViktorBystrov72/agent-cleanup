package audit

import (
	"bytes"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/ViktorBystrov72/agent-cleanup/internal/model"
)

// WriteActivity writes the same private snapshot used in the disk audit.
func WriteActivity(w io.Writer, activity model.Activity) error {
	var b bytes.Buffer
	writeActivity(&b, activity)
	_, err := b.WriteTo(w)
	return err
}

// Keep arbitrary filenames on one line inside a literal Markdown span.
// Quote also makes control characters and invisible formatting marks visible.
var literalEscapes = strings.NewReplacer("`", `\x60`, "|", `\x7c`, "<", `\x3c`, ">", `\x3e`, "[", `\x5b`, "]", `\x5d`)

func literal(s string) string {
	if s == "" {
		return "unknown"
	}
	q := strconv.Quote(s)
	return "`" + literalEscapes.Replace(q[1:len(q)-1]) + "`"
}

// Only display canonical request paths. Never echo credentials, queries,
// fragments or provider responses, even in an inactive link.
var requestPath = regexp.MustCompile(`^https://[A-Za-z0-9.-]+(/[A-Za-z0-9_.-]+){2,}(/pull/|/-/merge_requests/)[1-9][0-9]*$`)

func requestText(raw string) string {
	if !requestPath.MatchString(raw) {
		return "unknown"
	}
	return literal(raw)
}

type object struct{ path, identity string }
type counts struct {
	total, registered, shared, stale, unknown int
	allocated                                 int64
}

func (c *counts) add(o model.Observation, registered, shared bool) {
	c.total++
	if registered {
		c.registered++
	}
	if shared {
		c.shared++
	}
	if o.Stale {
		c.stale++
		return
	}
	if o.Allocated < 0 {
		c.unknown++
		return
	}
	c.allocated += o.Allocated
}

func evidence(o model.Observation) (string, string) {
	if o.Stale {
		return "stale", "stale"
	}
	if o.Agent == "" || o.Agent == "unknown" || o.Evidence == "" || o.Evidence == "unknown" {
		return "unknown", "unknown"
	}
	return o.Agent, o.Evidence
}

func writeActivity(b *bytes.Buffer, a model.Activity) {
	t := a.Summary.Totals
	fmt.Fprint(b, "## Cleanup activity\n\n")
	fmt.Fprintf(b, "Confirmed removals: %d. Allocated before removal: %d bytes (%d unknown). Observed free-space gain: %d bytes (%d unknown).\n\n", t.Removed, t.Allocated, t.UnknownAllocated, t.Recovered, t.UnknownRecovered)
	if t.Allocated >= 1024 || t.Recovered >= 1024 {
		fmt.Fprintf(b, "Removed objects occupied %s. Available space increased by %s across measured removals.\n\n", displaySize(t.Allocated), displaySize(t.Recovered))
	}
	fmt.Fprint(b, "Concurrent writes and APFS snapshots can affect free space. Activity does not prove creation or ownership. Shared objects are always kept.\n\n")
	for _, warning := range a.Warnings {
		fmt.Fprintf(b, "- Warning: %s\n", literal(warning))
	}

	fmt.Fprintf(b, "Current registrations: %d. Pending attempts: %d.\n", len(a.Resources), len(a.Summary.Pending))
	reasons := map[string]int64{}
	for _, o := range a.Summary.Latest {
		if o.Action == "keep" {
			reasons[o.Reason]++
		}
	}
	if len(reasons) > 0 {
		fmt.Fprint(b, "\n### Reasons for keeping resources\n\n")
		for _, reason := range ranked(reasons) {
			fmt.Fprintf(b, "- %s (%d)\n", literal(reason), reasons[reason])
		}
	}
	if len(a.Summary.Pending) > 0 {
		fmt.Fprint(b, "\n### Pending removals\n\nOutcomes are uncertain and never counted.\n")
		writeDecisions(b, a.Summary.Pending)
	}
	writeInventory(b, a)
	if len(a.Summary.Latest) > 0 {
		fmt.Fprint(b, "\n### Latest decisions\n")
		writeDecisions(b, a.Summary.Latest)
	}
}

func writeInventory(b *bytes.Buffer, a model.Activity) {
	owners := make(map[object]model.Resource)
	for _, r := range a.Resources {
		if r.Path != "" && r.Identity != "" {
			owners[object{r.Path, r.Identity}] = r
		}
	}
	kinds := map[string]counts{}
	gaps := map[string]counts{}
	trees := map[string]model.Observation{}
	stores := map[string]counts{}
	states := map[string]int64{}
	for _, o := range a.Observations {
		r, registered := owners[object{o.Path, o.Identity}]
		shared := r.Shared || o.Kind == "shared-cache" || o.Kind == "go-module"
		c := kinds[o.Kind]
		c.add(o, registered, shared)
		kinds[o.Kind] = c
		if o.Kind == "shared-cache" || o.Kind == "go-module" {
			store := stores[o.Root]
			store.add(o, false, true)
			stores[o.Root] = store
		}
		if !registered && !shared {
			agent, source := evidence(o)
			key := literal(agent) + " | " + literal(source)
			gap := gaps[key]
			gap.add(o, false, shared)
			gaps[key] = gap
		}
		if o.Kind == "worktree" {
			trees[o.Path] = o
			state := o.State
			if o.Stale {
				state = "stale"
			}
			states[state]++
		}
	}
	if len(stores) > 0 {
		fmt.Fprint(b, "\n### Shared package stores\n\n| Root | Objects | Measured size | Unknown sizes |\n|---|---:|---:|---:|\n")
		for _, root := range keys(stores) {
			s := stores[root]
			fmt.Fprintf(b, "| %s | %d | %s | %d |\n", literal(root), s.total, displaySize(s.allocated), s.unknown+s.stale)
		}
	}
	if len(kinds) == 0 {
		fmt.Fprint(b, "\nNo inventory observations.\n")
	} else {
		fmt.Fprint(b, "\n### Inventory by kind\n\nStale entries are excluded from size measurements.\n\n| Kind | Total | Registered | Unregistered | Shared | Stale | Known bytes | Unknown sizes |\n|---|---:|---:|---:|---:|---:|---:|---:|\n")
		for _, k := range keys(kinds) {
			c := kinds[k]
			fmt.Fprintf(b, "| %s | %d | %d | %d | %d | %d | %d | %d |\n", literal(k), c.total, c.registered, c.total-c.registered, c.shared, c.stale, c.allocated, c.unknown+c.stale)
		}
	}
	if len(gaps) > 0 {
		fmt.Fprint(b, "\n### Unregistered activity\n\n| Observed agent | Source | Objects | Known bytes | Unknown sizes |\n|---|---|---:|---:|---:|\n")
		for _, k := range keys(gaps) {
			c := gaps[k]
			fmt.Fprintf(b, "| %s | %d | %d | %d |\n", k, c.total, c.allocated, c.unknown+c.stale)
		}
	}
	if len(trees) > 0 {
		fmt.Fprint(b, "\n### Worktrees\n\n")
		for _, k := range ranked(states) {
			fmt.Fprintf(b, "- %s (%d)\n", literal(k), states[k])
		}
		fmt.Fprint(b, "\n| Path | Registration | Task | Request | Status | Observed agent | Source | Issue | Target | Last check (UTC) | Allocated bytes |\n|---|---|---|---|---|---|---|---|---|---|---:|\n")
		for _, path := range keys(trees) {
			o := trees[path]
			registration := "unregistered"
			if r, ok := owners[object{o.Path, o.Identity}]; ok {
				registration = "registered"
				if r.Shared {
					registration = "shared (kept)"
				}
				if r.Agent != "" {
					registration += " " + literal(r.Agent)
				}
				if r.Task != "" {
					o.Task = r.Task
				}
				if r.MergeURL != "" && o.MergeURL == "" {
					o.MergeURL = r.MergeURL
				}
			}
			if o.Stale {
				o.State = "stale"
				o.Allocated = -1
			}
			issue := "-"
			if o.Issue != "" {
				issue = literal(o.Issue)
			}
			agent, source := evidence(o)
			checked := "unknown"
			if !o.Checked.IsZero() {
				checked = o.Checked.UTC().Format(time.RFC3339)
			}
			fmt.Fprintf(b, "| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |\n", literal(path), registration, literal(o.Task), requestText(o.MergeURL), literal(o.State), literal(agent), literal(source), issue, literal(o.Target), checked, measurement(o.Allocated))
		}
	}
}

func writeDecisions(b *bytes.Buffer, rows []model.Outcome) {
	fmt.Fprint(b, "\n| UTC | Resource | Kind | Agent | Action | Reason | Allocated bytes | Free-space gain (bytes) |\n|---|---|---|---|---|---|---:|---:|\n")
	for _, o := range rows {
		recorded := "unknown"
		if !o.Recorded.IsZero() {
			recorded = o.Recorded.UTC().Format(time.RFC3339)
		}
		fmt.Fprintf(b, "| %s | %s | %s | %s | %s | %s | %s | %s |\n", recorded, literal(o.Resource), literal(o.Kind), literal(o.Agent), literal(o.Action), literal(o.Reason), measurement(o.Allocated), measurement(o.Recovered))
	}
}

func measurement(n int64) string {
	if n < 0 {
		return "unknown"
	}
	return strconv.FormatInt(n, 10)
}
