# agent-cleanup

Track temporary resources created by coding agents, preview cleanup, and remove
only registered objects after their owners finish. A private SQLite registry
connects a resource to its job, session, purpose and filesystem or Docker
identity. A daily Markdown snapshot ranks disk usage and BB threads.

**Default mode is preview.** No global Docker prune, automatic discovery of
disposable files, branch deletion or BB thread deletion. Treat a registration
as permission to destroy the entire named object, including future contents.
Keep user files, credentials and final deliverables outside managed roots.

## Install

The CLI uses Go and SQLite, with optional Rattle checks on Apple silicon.

Build on macOS or Linux with Go 1.25+, cgo, a C compiler and Git.
On macOS, install Apple Command Line Tools. Use a standard user account.
The optional scheduler requires a macOS GUI login.

```sh
mkdir -p "$HOME/.local/bin"
export PATH="$HOME/.local/bin:$PATH"
CGO_ENABLED=1 GOBIN="$HOME/.local/bin" go install github.com/ViktorBystrov72/agent-cleanup/cmd/agent-cleanup@latest
agent-cleanup init
agent-cleanup doctor
```

To build from a reviewed checkout instead, run
`go build -trimpath -buildvcs=false -o "$HOME/.local/bin/agent-cleanup" ./cmd/agent-cleanup`.
Rebuild to update. A client that supports agent skills can install
[SKILL.md](skills/agent-cleanup/SKILL.md) in its `agent-cleanup` skill directory.
Keep machine-specific rules outside this checkout.

## Try one temporary job

```sh
agent-cleanup run demo -- sh -c 'echo "temporary" > "$TMPDIR/result"'
agent-cleanup status
agent-cleanup collect
```

The wrapper creates and registers a private job directory. It sets TMPDIR,
TMP, TEMP and AGENT_CLEANUP_SESSION for the child. It records the outcome
when the child exits. Other files the command creates are outside this scope.
After inspecting the plan, `agent-cleanup collect --apply` checks **all**
registrations again and applies eligible removals. It can remove data
immediately, even during the scheduled trial. There is no undo.

## Resource lifecycle

Use a new session ID for each independent job. Only register disposable
resources you own. This example runs with a fresh configuration.

```sh
session=$(uuidgen)
agent-cleanup start "$session"
dir=$(mktemp -d "$HOME/.cache/agent-cleanup/managed/test.XXXXXXXX")
agent-cleanup register --session "$session" --task sample --agent cli \
  --kind test --path "$dir" --purpose integration
agent-cleanup renew "$session"
agent-cleanup finish "$session"
agent-cleanup collect
```

`start` and `renew` extend unfinished registrations for one hour. A new
registration starts its own lease. An expired lease alone never permits
removal. If an agent crashed, inspect its resources and consumers before
explicitly finishing the session. Use `finish --failed SESSION` to retain
separately registered failure logs for at least 24 hours. A shared registration
always blocks cleanup. Use `register --help` for all fields.

| Kind | Requirements after session finish |
| --- | --- |
| scratch, test, review, build, log | Dedicated file or directory under a managed root, no active handles or protected entries |
| cache, go-module | Positive use evidence, at least 72 hours idle, or 24 hours for build-cache |
| docker-container, docker-volume, docker-image | Local daemon, exact creation labels, stopped container or unreferenced volume/image |
| worktree | Clean linked checkout and confirmed provider merge of the recorded source into the expected target |
| task-worktree | Same, plus explicit task completion and release of dependent resources |

See [Docker labels and cache policy](docs/resources.md). Shared package stores
are measured for warnings. To track a cache, register an exclusive subtree
and renew on use. Never register the entire system module store. No automatic
removal of unregistered caches or running containers occurs.

## Reuse and merge checks

```sh
agent-cleanup worktree "$repo" "$dest" "$branch" "$base"
agent-cleanup clone "$source" "$copy"
envdir=$(agent-cleanup venv python3 "$lock")
"$envdir/bin/python" -B -V
```

Use absolute paths. Worktrees share an existing trusted repository. Cloning
prefers APFS copy-on-write. Virtual environments are keyed by Python,
platform and pinned dependencies and verified on reuse. Pass an empty string
as the lock for a bare environment. [Input constraints](docs/reuse.md).

Register a linked worktree after the final push. Use a conventional HTTPS or
SSH origin without embedded credentials. A later change to HEAD blocks
removal. The new source revision must be reviewed independently.

```sh
agent-cleanup register --session "$session" --task "$task" --kind worktree \
  --path "$dest" --merge "$request_url" --target "$target_branch"
agent-cleanup finish "$session"
agent-cleanup after-merge
```

The GitHub pull request or GitLab merge request must report a merge and
match the source project, branch, **source SHA** and target. A squash or
rebase can change the resulting merge commit. A mismatched source SHA,
closed-only request, offline provider, dirty or locked tree, nested Git
metadata or unsupported file blocks deletion. Git removes only the linked
checkout. Keep the primary clone. Use `after-merge --apply` for a manual pass.

For a final task checkout register `task-worktree`, finish every owner and
run `agent-cleanup complete "$task"`. Only the local opt-in
`allow_disposable_notes` permits ignored, untracked
`openspec/changes/<change>/notes.md` and its lock in that final checkout.
Tracked or other unknown files always block removal. Save useful work first.

## Configuration and scheduling

`init` creates a private JSON file at `~/.config/agent-cleanup/config.json`
and state in `~/.local/share/agent-cleanup`. Preserve mode 0600 on the file
and 0700 on both directories. Edit the generated file locally.

| Setting | Meaning |
| --- | --- |
| roots | Absolute dedicated directories below your home directory. The roots themselves are never disposable. |
| protected | Additional directories to exclude, including descendants and ancestors |
| audit_roots | Folders to rank with their direct children. Overlapping rows are not additive. |
| bb_home | Read-only BB data directory. The default BB directory stays protected too. |
| bb_node_dir | Optional absolute directory containing Node.js for the BB CLI when launchd lacks your shell PATH. Only the BB child receives this addition. |
| hosts | Exact trusted hostnames. Each maps to an env key and optional file path for that key. |
| allow_disposable_notes | Disabled by default |
| apply_after | UTC RFC 3339 timestamp for scheduled activation. Omit or use the zero time to stay in preview. |

The default provider is github.com with optional GH_TOKEN. Other approved
hosts use GitLab REST. For example, add `"gitlab.example.org": {"env":"GITLAB_TOKEN"}`
inside `hosts`. Provide a read-only credential locally. The optional `file`
field names an absolute key-value file. Only the selected key is read.
No shell evaluation occurs. A GUI service may lack your shell environment.

```sh
agent-cleanup collect
agent-cleanup audit
agent-cleanup install --hooks
```

Use `install` alone to omit Codex and Claude hooks. A stopped turn renews
the lease. Only a real session end finishes client registrations. Match the
session identifier in the [agent skill](skills/agent-cleanup/SKILL.md).
For BB or another client use the wrapper or [hook protocol](docs/scheduling.md).
Uninstall jobs and owned hooks with `agent-cleanup uninstall` before removing
the binary. The private profile, registry and reports remain for inspection.

| Interval | Command | Action |
| --- | --- | --- |
| 5 minutes | tick watchdog | Check free space and run pressure policy |
| 10 minutes | tick merges | Recheck registered worktrees |
| Hourly | tick collect | Check all resources |
| Daily | tick audit | Replace the current snapshot |

The first full preview starts a 72-hour trial. Automatic removal requires
both elapsed trial time and an explicit `apply_after`. Watch starts below
100 GiB and checks caches. Below 70 GiB all finished resources are checked.
Below 40 GiB the tier is emergency. No threshold overrides any safety check.

## Disk report and safety limits

Open `~/.local/share/agent-cleanup/disk.md`. Each refresh atomically replaces
the snapshot. Thread IDs, titles and status come from BB metadata only.
Sizes include thread storage and managed worktrees, categorized by path.
Deleted threads disappear on a successful refresh. Unmatched storage is
aggregated. Partial scans are flagged. Blocks shared by APFS clones can
inflate estimates of reclaimable space. Reports and the 1,000-entry
decision journal stay local. Reports can contain private names.

Run only in a trusted account with trusted executable search paths. File
checks reject links, mount crossings, replacements, busy files and ambiguous
ownership. Linux with restricted process visibility may defer all local
deletions. Coordinate external writers. Neither Git nor Docker provides a
transaction spanning the last check and removal. Do not rely on the tool as
a security boundary against a malicious process running as your user.

## Development

```sh
go test -race ./...
go vet ./...
python3 scripts/test_public.py
python3 scripts/test_bootstrap.py
python3 scripts/check-public.py
```

The Python scanner checks staged blobs. Pass a file or directory to scan
release artifacts separately. This heuristic complements manual inspection.
A separate [352-case comparison](docs/rattle.md#run-the-shared-vectors)
checks boundary values and the full range of input flags. Running the
Rattle side of this test requires an explicit opt-in.

[MIT license](LICENSE)
