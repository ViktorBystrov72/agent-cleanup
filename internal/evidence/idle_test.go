package evidence

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const idleRow = `{"id":"thr_a1","deletedAt":null,"status":"idle","environmentHostId":"local","statusChangedAt":1800000000000,"updatedAt":1799999999999,"queuedWork":"none","hasPendingInteraction":false}`

func idleFixture(t *testing.T) (string, time.Time) {
	t.Helper()
	root := t.TempDir()
	t.Setenv("HOME", root)
	t.Setenv("PATH", root)
	write(t, root, "bb", `#!/bin/sh
[ "$#" = 9 ] || exit 2
[ "$1 $2 $3 $4 $5 $6 $7 $8" = "thread list --include-hidden --include-archived --json --limit 200 --offset" ] || exit 3
[ "$PATH" = "$HOME:$HOME/node" ] || exit 4
exec /bin/cat "$HOME/page-$9"
`)
	return root, time.UnixMilli(1800000000000).Add(24 * time.Hour)
}

func TestIdleThreads(t *testing.T) {
	root, now := idleFixture(t)
	rows := []string{idleRow, "null", "[]", "{}", `{"id":42}`}
	for _, id := range []string{"thr_", "thr_a-b", "thr_a/b", "thr_é", "a1"} {
		rows = append(rows, strings.Replace(idleRow, "thr_a1", id, 1))
	}
	for field, values := range map[string][]string{
		`"deletedAt":null`:                {"0", "false"},
		`"status":"idle"`:                 {`"running"`, "null"},
		`"environmentHostId":"local"`:     {`"remote"`, "null"},
		`"queuedWork":"none"`:             {"false", "null", "[]", `"queued"`},
		`"hasPendingInteraction":false`:   {"true", "null", `"false"`},
		`"statusChangedAt":1800000000000`: {"1800000000001", "1800000000", "null", "0"},
		`"updatedAt":1799999999999`:       {"1800000000001", "1800000000", "null", "-1", `"1799999999999"`, "1.5"},
	} {
		key, _, _ := strings.Cut(field, ":")
		for _, value := range append(values, "") {
			row := strings.Replace(idleRow, "thr_a1", fmt.Sprintf("thr_bad%d", len(rows)), 1)
			if value == "" {
				row = strings.Replace(row, ","+field, "", 1)
			} else {
				row = strings.Replace(row, field, key+":"+value, 1)
			}
			rows = append(rows, row)
		}
	}
	rows = append(rows, strings.Replace(strings.Replace(idleRow, "thr_a1", "thr_dup", 1), `"status":"idle"`, `"status":"busy"`, 1))
	write(t, root, "page-0", "["+strings.Join(rows, ",")+"]")
	got, err := IdleThreads(t.Context(), "local", filepath.Join(root, "node"), now)
	check(t, err)
	want := IdleThread{ID: "thr_a1", StatusChangedAt: 1800000000000, UpdatedAt: 1799999999999}
	if len(got) != 1 || got[want.ID] != want {
		t.Fatalf("unexpected idle threads: %v", got)
	}
	write(t, root, "page-0", "["+strings.Replace(idleRow, "1799999999999", "1800000000000", 1)+"]")
	again, err := IdleThreads(t.Context(), "local", filepath.Join(root, "node"), now)
	check(t, err)
	if next, ok := again[want.ID]; !ok || next == got[want.ID] {
		t.Fatalf("changed timestamp not retained: %v", again)
	}
}

func TestIdleThreadsListingFailure(t *testing.T) {
	rows := make([]string, pageSize)
	for i := range rows {
		rows[i] = strings.Replace(idleRow, "thr_a1", fmt.Sprintf("thr_%d", i), 1)
	}
	for _, tc := range []struct{ name, page string }{
		{"command error", ""},
		{"truncated", "[" + idleRow},
		{"duplicate ID", "[" + rows[0] + "]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, now := idleFixture(t)
			write(t, root, "page-0", "["+strings.Join(rows, ",")+"]")
			if tc.page != "" {
				write(t, root, "page-200", tc.page)
			}
			got, err := IdleThreads(t.Context(), "local", filepath.Join(root, "node"), now)
			if err == nil || got != nil {
				t.Fatalf("partial result: %d threads, err=%v", len(got), err)
			}
		})
	}
}

func TestIdleThreadsVeto(t *testing.T) {
	active := strings.Replace(idleRow, `"status":"idle"`, `"status":"running"`, 1)
	for _, tc := range []struct{ name, rows string }{
		{"active duplicate after idle", "[" + idleRow + "," + active + "]"},
		{"active duplicate before idle", "[" + active + "," + idleRow + "]"},
		{"duplicate key for idle thread", "[" + idleRow + `,{"id":"thr_a1","id":"thr_a1","status":"running"}` + "]"},
		{"duplicate key for other thread", "[" + idleRow + `,{"id":"thr_other","id":"thr_other","status":"idle"}` + "]"},
		{"duplicate key alone", `[{"id":"thr_x","id":"thr_x","status":"idle"}]`},
		{"differently cased field", "[" + idleRow + `,{"id":"thr_a1","Status":"running"}` + "]"},
		{"differently cased id", "[" + idleRow + `,{"id":"thr_A1","status":"running"}` + "]"},
		{"differently cased id alone", "[" + strings.Replace(idleRow, "thr_a1", "thr_A1", 1) + "]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, now := idleFixture(t)
			write(t, root, "page-0", tc.rows)
			got, err := IdleThreads(t.Context(), "local", filepath.Join(root, "node"), now)
			if err == nil || got != nil {
				t.Fatalf("vetoed thread retained: %v, err=%v", got, err)
			}
		})
	}
}
