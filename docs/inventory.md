# Inventory and cleanup reports

## 1. Start with a local snapshot

After `agent-cleanup init`, add these fields to the existing private JSON
configuration. Replace the example paths with distinct, non-overlapping
absolute directories below your home and outside protected paths.

```json
{
  "inventory": [
    {"path": "/home/<user>/trees", "kind": "worktree", "task_pattern": "(DEMO-[0-9]+)"},
    {"path": "/home/<user>/jobs/tests", "kind": "test"},
    {"path": "/home/<user>/modules", "kind": "go-module"},
    {"path": "/home/<user>/packages", "kind": "shared-cache"}
  ],
  "discover_requests": false,
  "bb_host_id": ""
}
```

`worktree` tracks linked Git checkouts directly under its root.
`test`, `review`, `build` and `cache` count immediate files and directories.
`go-module` tracks unpacked module versions, excluding downloads and
toolchains. `shared-cache` measures the whole directory once. Keep both
package store kinds outside managed `roots`.

```text
agent-cleanup sync [--local-only] [--worktrees-only] [--limit N]
agent-cleanup inventory [--kind KIND] [--json]
```

Run `agent-cleanup sync --local-only` first, then inspect
`agent-cleanup inventory --kind worktree`. A normal sync refreshes all
configured kinds. Partial scans mark unverified entries stale. A complete
directory listing can still establish that a worktree is gone even when a
sibling has invalid Git metadata. That removes only its inventory row.
A cancelled scan preserves the previous snapshot for that root. **An observation
never grants permission to delete.**

## 2. Link tasks and requests

Task detection checks the branch and directory name. An optional
`task_pattern` must have one capture group. Conflicting matches leave the
task unknown. To correct a worktree observation or clear its manual link:

```text
agent-cleanup link --task ID [--target BRANCH] PATH
agent-cleanup link --clear PATH
```

Neither command changes ownership. Set `discover_requests` to `true` to
look up GitHub pull requests and GitLab merge requests on configured hosts.
`--local-only` skips provider checks. `--worktrees-only` skips other kinds.
The provider check budget defaults to 32 per sync, with a maximum of 1000.
At least half the budget goes to the oldest entries. Finished disposable
checkouts have priority for the remaining slots. Later passes retry unresolved
requests even when the source commit stays the same. Discovery checks the
origin project only. Use an explicit request URL for a cross-repository pull
request on GitHub. Redirects are refused. If a project has moved, verify the
new clone URL independently and update the origin before the next sync.
A change to the profile stops further lookups under the old settings.

## 3. Create or register a worktree

```text
agent-cleanup worktree [--agent NAME] [--task ID --session ID --target BRANCH] REPO DEST BRANCH BASE
```

Choose a destination directly under a configured worktree root. Omit the
three ownership flags for observation only. For a disposable checkout under
a managed root, supply all three with a fresh session ID. If registration
fails after creation, inspect the checkout left on disk before retrying.
Automatic tracking requires file-based Git refs. A trusted repository using
reftable can still create a checkout outside inventory with the plain
`worktree REPO DEST BRANCH BASE` command.

For an existing disposable worktree, choose automatic discovery with
`--auto-merge` or specify `--merge URL`. Both require an explicit target.

```sh
agent-cleanup register --kind worktree --path "$dest" --task "$task" \
  --session "$session" --target "$target" --auto-merge
agent-cleanup finish "$session"
```

Finish only after the last push. Automatic registration freezes the source
SHA at finish. Cleanup requires a clean, unchanged checkout and fresh
confirmation of a merged request for the exact project, branch, source SHA
and target. Automatic cleanup requires a match checked after finish and no
more than 30 minutes ago. The collector checks request details and repeats
the search for a unique match before removal.
An open, closed-only, ambiguous or unavailable result cannot
authorize removal. All other lifecycle checks still apply.

## 4. Track disposable jobs and cache use

```text
agent-cleanup run [--kind scratch|test|build|review|cache|go-module] [--agent NAME] [--purpose TEXT] TASK -- COMMAND ...
agent-cleanup touch ID
```

The wrapper registers only the job's private `TMPDIR`. Selecting a kind
does not adopt other command outputs or a shared package store. Use
`touch` with the existing managed cache's resource ID on reuse. It restarts
the [retention interval](resources.md#cache-retention). Scans never count
as use. See [scheduled refreshes](scheduling.md#scheduled-jobs).

## 5. Read the report

`agent-cleanup report` prints a Markdown summary. The daily `disk.md`
includes it before the BB thread table. Keep both outputs private.

- Compare inventory counts and known allocated bytes by kind. Unknown
  sizes include stale entries. To see worktree sizes in the daily report,
  include the worktree inventory root in `audit_roots`. The daily scan
  matches each directory by path and identity. The fast `report` command
  skips the size walk and shows an unknown size for worktrees.
  Registration requires an exact path and identity match. Shared objects
  are always kept.
- Review unregistered activity by agent and source. Hook and CLI hints
  expire after 30 days. Set `bb_host_id` only to the verified local host ID
  to include matching BB thread and environment metadata at report time.
  Activity cannot prove who created an object. Missing, conflicting and
  outdated evidence appear as unknown, multiple and stale.
- Check the latest decisions and reasons. Only confirmed removals contribute
  to cumulative totals. Allocated bytes and observed free-space gain can
  differ because of concurrent writes or filesystem snapshots.
- **After an interruption**, inspect pending attempts before taking action.
  Their outcomes are uncertain. A missing path does not establish success.
  Never retry blindly or remove a replacement at the same path.
