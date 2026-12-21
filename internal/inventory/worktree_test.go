package inventory_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ViktorBystrov72/agent-cleanup/internal/guard"
	"github.com/ViktorBystrov72/agent-cleanup/internal/inventory"
	"github.com/ViktorBystrov72/agent-cleanup/internal/model"
)

const remote = "https://example.org/team/project.git"

type checkout struct {
	root                     inventory.Root
	path, admin, common, ref string
}

// Synthetic Git files keep the tests independent of local Git configuration.
func fixture(t *testing.T, folder, branch string) checkout {
	t.Helper()
	base := t.TempDir()
	root := inventory.Root{Path: filepath.Join(base, "checkouts"), Kind: "worktree"}
	path := filepath.Join(root.Path, folder)
	common := filepath.Join(base, "main", ".git")
	admin := filepath.Join(common, "worktrees", folder)
	ref := filepath.Join(common, "refs", "heads", branch)
	write(t, filepath.Join(path, ".git"), "gitdir: "+admin+"\n")
	write(t, filepath.Join(admin, "commondir"), "../..\n")
	write(t, filepath.Join(admin, "gitdir"), filepath.Join(path, ".git")+"\n")
	write(t, filepath.Join(admin, "HEAD"), "ref: refs/heads/"+branch+"\n")
	write(t, ref, strings.Repeat("a", 40)+"\n")
	write(t, filepath.Join(common, "config"), "[remote \"origin\"]\n\turl = "+remote+"\n")
	return checkout{root, path, admin, common, ref}
}

func TestLinkedCheckout(t *testing.T) {
	t.Parallel()
	c := fixture(t, "checkout", "topic/EX-123")
	mkdir(t, filepath.Join(c.root.Path, "clone", ".git"))
	mkdir(t, filepath.Join(c.path, ".bb"))
	id, err := guard.Identity(c.path)
	must(t, err)
	want := model.Observation{Path: c.path, Root: c.root.Path, Kind: "worktree", Identity: id, Task: "EX-123", Branch: "topic/EX-123", SHA: strings.Repeat("a", 40), Origin: remote, Allocated: -1}
	rows, complete, err := inventory.Scan(t.Context(), c.root, nil)
	must(t, err)
	if !complete || len(rows) != 1 || rows[0] != want {
		t.Fatalf("unexpected snapshot %+v complete=%v", rows, complete)
	}
	for _, p := range []string{c.root.Path, c.common, filepath.Join(c.path, "sub"), filepath.Join(c.root.Path, "clone")} {
		if _, err := inventory.Inspect(t.Context(), c.root, p, nil); err == nil {
			t.Errorf("accepted %s", p)
		}
	}
	// Relative pointers and packed SHA-256 refs are also supported.
	rel, err := filepath.Rel(c.path, c.admin)
	must(t, err)
	write(t, filepath.Join(c.path, ".git"), "gitdir: "+rel+"\n")
	back, err := filepath.Rel(c.admin, filepath.Join(c.path, ".git"))
	must(t, err)
	write(t, filepath.Join(c.admin, "gitdir"), back+"\n")
	must(t, os.Remove(c.ref))
	want.SHA = strings.Repeat("b", 64)
	write(t, filepath.Join(c.common, "packed-refs"), "# pack-refs\n"+want.SHA+" refs/heads/"+want.Branch+"\n")
	got, err := inventory.Inspect(t.Context(), c.root, c.path, nil)
	must(t, err)
	if got != want {
		t.Fatalf("got %+v want %+v", got, want)
	}
}

func TestTaskEvidence(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct{ folder, branch, pattern, want string }{
		"folder":             {"EX-42-topic", "topic", "", "EX-42"},
		"custom":             {"job-31", "feature/job-31", `job-([0-9]+)`, "31"},
		"conflict":           {"EX-42", "EX-43", "", ""},
		"two keys":           {"topic", "EX-1/EX-2", "", ""},
		"fallback":           {"folder", "EX-9", `job-([0-9]+)`, "EX-9"},
		"numeric capture":    {"12345", "topic/EXAMPLE-12345", `([0-9]+)`, "EXAMPLE-12345"},
		"mixed capture":      {"12345", "topic/EXAMPLE-12345", `((?:[A-Z]+-)?[0-9]+)`, "EXAMPLE-12345"},
		"partial suffix":     {"345", "topic/EXAMPLE-12345", `^([0-9]+)$`, ""},
		"different prefixes": {"OTHER-12345", "topic/EXAMPLE-12345", `([0-9]+)`, ""},
		"leading zeros":      {"012345", "topic/EXAMPLE-12345", `([0-9]+)`, ""},
		"custom conflict":    {"job-23", "job-24", `job-([0-9]+)`, ""},
	} {
		t.Run(name, func(t *testing.T) {
			c := fixture(t, tc.folder, tc.branch)
			c.root.TaskPattern = tc.pattern
			got, err := inventory.Inspect(t.Context(), c.root, c.path, nil)
			must(t, err)
			if got.Task != tc.want || (got.Issue != "") != (tc.want == "") {
				t.Fatalf("unexpected task evidence %+v", got)
			}
		})
	}
}

func TestMetadataIsolation(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"marker", "admin", "common", "parent", "commondir", "gitdir", "HEAD", "config", "ref", "refs", "backlink", "bad common", "bb", "protected", "invalid branch", "missing ref"} {
		t.Run(name, func(t *testing.T) {
			c := fixture(t, "checkout", "feature")
			var protected []string
			alias := func(p string) {
				target := p + "-real"
				must(t, os.Rename(p, target))
				must(t, os.Symlink(target, p))
			}
			switch name {
			case "marker":
				alias(filepath.Join(c.path, ".git"))
			case "admin":
				alias(c.admin)
			case "common":
				alias(c.common)
			case "parent":
				alias(filepath.Dir(c.common))
			case "config", "refs":
				alias(filepath.Join(c.common, name))
			case "ref":
				alias(c.ref)
			case "backlink":
				write(t, filepath.Join(c.admin, "gitdir"), filepath.Join(c.root.Path, "other", ".git"))
			case "bad common":
				write(t, filepath.Join(c.admin, "commondir"), c.path)
			case "bb":
				hidden := filepath.Join(filepath.Dir(c.common), ".BB")
				must(t, os.Rename(c.common, hidden))
				write(t, filepath.Join(c.path, ".git"), "gitdir: "+filepath.Join(hidden, "worktrees", "checkout"))
			case "protected":
				protected = []string{c.common}
			case "invalid branch":
				write(t, filepath.Join(c.admin, "HEAD"), "ref: refs/heads/../../config")
			case "missing ref":
				must(t, os.Remove(c.ref))
			default:
				alias(filepath.Join(c.admin, name))
			}
			o, err := inventory.Inspect(t.Context(), c.root, c.path, protected)
			if err == nil || strings.Contains(err.Error(), c.path) || o != (model.Observation{}) {
				t.Fatalf("invalid metadata accepted or leaked: %+v %v", o, err)
			}
		})
	}
}

func TestBrokenSiblingAndUnsafeOrigin(t *testing.T) {
	t.Parallel()
	c := fixture(t, "checkout", "topic")
	write(t, filepath.Join(c.root.Path, "broken", ".git"), "gitdir: missing")
	for _, config := range []string{"url = https://user@example.org/team/project", "url = " + remote + "\nurl = " + remote, "url = " + remote + "\n[include]\npath = other"} {
		write(t, filepath.Join(c.common, "config"), "[remote \"origin\"]\n"+config+"\n")
		rows, complete, err := inventory.Scan(t.Context(), c.root, nil)
		must(t, err)
		if complete || len(rows) != 1 || rows[0].Path != c.path || rows[0].Origin != "" || rows[0].Issue == "" || strings.Contains(rows[0].Issue, "example.org") {
			t.Fatalf("unexpected observations %+v complete=%v", rows, complete)
		}
	}
}

func TestDetachedCheckout(t *testing.T) {
	t.Parallel()
	c := fixture(t, "folder", "topic")
	hash := strings.Repeat("f", 40)
	write(t, filepath.Join(c.admin, "HEAD"), hash+"\n")
	got, err := inventory.Inspect(t.Context(), c.root, c.path, nil)
	must(t, err)
	if got.Branch != "" || got.SHA != hash || got.Issue == "" || got.State != "" {
		t.Fatalf("unexpected detached checkout %+v", got)
	}
}

func TestPartialScanHasNoOwnership(t *testing.T) {
	t.Parallel()
	c := fixture(t, "safe", "topic")
	home := mkdir(t, filepath.Join(c.root.Path, "custom-home"))
	data := mkdir(t, filepath.Join(c.root.Path, "custom-data"))
	protected := []string{home, data}
	for _, base := range protected {
		write(t, filepath.Join(base, ".git"), "gitdir: "+c.admin)
		if _, err := inventory.Inspect(t.Context(), c.root, base, protected); err == nil {
			t.Fatal("protected path accepted")
		}
	}
	must(t, os.Symlink(c.path, filepath.Join(c.root.Path, "alias")))
	write(t, filepath.Join(c.root.Path, "broken", ".git"), "gitdir: missing")
	rows, complete, err := inventory.Scan(t.Context(), c.root, protected)
	must(t, err)
	if complete || len(rows) != 1 || rows[0].Path != c.path || rows[0].Agent != "" || rows[0].Evidence != "" || rows[0].State != "" {
		t.Fatalf("unexpected partial observations %+v complete=%v", rows, complete)
	}
	for _, p := range []string{c.common, c.admin, filepath.Join(c.admin, "HEAD")} {
		rows, complete, err := inventory.Scan(t.Context(), c.root, append(protected, p))
		must(t, err)
		if complete || len(rows) != 0 {
			t.Fatalf("protected metadata accepted %+v", rows)
		}
	}
}

func TestWorktreeSettings(t *testing.T) {
	t.Parallel()
	c := fixture(t, "linked", "topic")
	write(t, filepath.Join(c.common, "config"), "[extensions]\n\tworktreeConfig = true\n[remote \"origin\"]\n\turl = "+remote+"\n")
	p := filepath.Join(c.admin, "config.worktree")
	inspect := func(want string) {
		t.Helper()
		got, err := inventory.Inspect(t.Context(), c.root, c.path, nil)
		must(t, err)
		if got.Origin != want {
			t.Fatal("incorrect origin with per-checkout configuration")
		}
	}
	inspect(remote)
	write(t, p, "[core]\n\tsparseCheckout = true\n")
	inspect(remote)
	for _, body := range []string{"[Remote \"origin\"]\nurl = " + remote, "[includeIf \"gitdir:other\"]\npath = private", "[url \"alias\"]\ninsteadOf = host", "[remote.origin]\nurl = other", "[core]\nname = continued\\\nvalue"} {
		write(t, p, body)
		inspect("")
	}
	must(t, os.Remove(p))
	must(t, os.Symlink(filepath.Join(c.common, "config"), p))
	inspect("")
}

func TestQuotedOrigin(t *testing.T) {
	t.Parallel()
	c := fixture(t, "checkout", "feature")
	for _, tc := range []struct{ raw, want string }{
		{`"` + remote + `"`, remote},
		{`"https://user@example.org/team/project.git"`, ""},
		{`"` + remote, ""},
		{remote + `"`, ""},
	} {
		write(t, filepath.Join(c.common, "config"), "[remote \"origin\"]\nurl = "+tc.raw+"\n")
		got, err := inventory.Inspect(t.Context(), c.root, c.path, nil)
		must(t, err)
		if got.Origin != tc.want {
			t.Fatal("incorrect handling of quoted origin")
		}
	}
}

func TestPhysicalProtection(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"common", "protected ancestor", "admin ancestor", "checkout", "metadata", "missing descendant", "dangling", "cycle", "sibling"} {
		t.Run(name, func(t *testing.T) {
			c := fixture(t, "checkout", "topic")
			alias := filepath.Join(t.TempDir(), "bb-home")
			target, protected := c.common, alias
			switch name {
			case "protected ancestor":
				target = filepath.Dir(c.admin)
			case "admin ancestor":
				target = filepath.Dir(c.common)
				protected = filepath.Join(alias, ".git", "worktrees", filepath.Base(c.admin))
			case "checkout":
				target = c.path
			case "metadata":
				target = filepath.Join(c.admin, "HEAD")
			case "missing descendant":
				target = c.path
				protected = filepath.Join(alias, "missing", "leaf")
			case "dangling":
				target = alias + "-missing"
			case "cycle":
				target = alias
			case "sibling":
				target = mkdir(t, c.path+"-other")
			}
			must(t, os.Symlink(target, alias))
			paths := []string{protected}
			got, inspectErr := inventory.Inspect(t.Context(), c.root, c.path, paths)
			rows, complete, err := inventory.Scan(t.Context(), c.root, paths)
			if name == "sibling" {
				must(t, inspectErr)
				must(t, err)
				if len(rows) != 1 || rows[0] != got || got.Path != c.path {
					t.Fatal("protected sibling hid the checkout")
				}
				return
			}
			if inspectErr == nil || got != (model.Observation{}) || len(rows) != 0 || complete {
				t.Fatalf("protection bypassed: inspect=%v scan=%v complete=%v", inspectErr, err, complete)
			}
		})
	}
}

func TestOriginSectionCaseAndAmbiguity(t *testing.T) {
	t.Parallel()
	c := fixture(t, "checkout", "topic")
	valid := "[ReMoTe\t \"origin\"] # primary\nUrL = \"" + remote + "\" ; repository\n"
	other := "[remote \"Origin\"]\nurl = https://example.org/other/project.git\n"
	for _, tc := range []struct{ config, want string }{
		{valid, remote},
		{other, ""},
		{other + valid, remote},
		{valid + other, remote},
		{valid + "[REMOTE \"origin\"]\nURL = " + remote, ""},
		{valid + "[remote.origin]\nurl = " + remote, ""},
		{valid + "[remote \"origin\"] url = " + remote, ""},
		{valid + "[InClUdEiF \"gitdir:other\"]\npath = other", ""},
		{valid + "url # missing value", ""},
	} {
		write(t, filepath.Join(c.common, "config"), tc.config)
		got, err := inventory.Inspect(t.Context(), c.root, c.path, nil)
		must(t, err)
		if got.Origin != tc.want {
			t.Errorf("origin = %q, want %q for %q", got.Origin, tc.want, tc.config)
		}
	}
}

func TestScanSharedMetadata(t *testing.T) {
	c := fixture(t, "first", "topic")
	const count = 200
	for i := 1; i < count; i++ {
		name := fmt.Sprintf("tree-%d", i)
		marker := filepath.Join(c.root.Path, name, ".git")
		admin := filepath.Join(c.common, "worktrees", name)
		write(t, marker, "gitdir: "+admin+"\n")
		write(t, filepath.Join(admin, "commondir"), "../..\n")
		write(t, filepath.Join(admin, "gitdir"), marker+"\n")
		write(t, filepath.Join(admin, "HEAD"), strings.Repeat("a", 40)+"\n")
	}
	base := t.TempDir()
	alias := filepath.Join(base, "home")
	must(t, os.Symlink(mkdir(t, filepath.Join(base, "storage")), alias))
	protected := []string{alias}
	for i := range 10 {
		protected = append(protected, filepath.Join(alias, fmt.Sprintf("private-%d", i)))
	}
	for _, paths := range [][]string{nil, protected} {
		start := time.Now()
		rows, complete, err := inventory.Scan(t.Context(), c.root, paths)
		must(t, err)
		t.Logf("%d checkouts, %d protected paths: %s", count, len(paths), time.Since(start))
		if !complete || len(rows) != count {
			t.Fatalf("got %d checkouts, complete=%v", len(rows), complete)
		}
	}
}
