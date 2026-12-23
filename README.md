# agent-cleanup

Track coding agents' worktrees, test data and caches. Find the pull or merge
request for a checkout and see which agent worked there. A private SQLite
registry records ownership and cleanup decisions. The daily disk report
shows space usage, including BB threads.

**Default mode is preview.** Inventory scans never authorize deletion.
Cleanup checks registered objects after their owners finish. An optional
macOS rule can also trim verified Go build caches in idle BB threads.
The CLI never deletes branches or BB threads or runs a global Docker prune.
Registration
allows removal of the entire named object, including future contents. Keep
user files, credentials and final deliverables outside managed roots.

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
agent-cleanup run --kind test --agent cli demo -- sh -c 'echo "temporary" > "$TMPDIR/result"'
agent-cleanup status
agent-cleanup collect
agent-cleanup report
```

The wrapper creates and registers a private job directory. It sets TMPDIR,
TMP, TEMP and AGENT_CLEANUP_SESSION for the child. It records the outcome
when the child exits. Other files the command creates are outside this scope.
After inspecting the plan, `agent-cleanup collect --apply` checks **all**
registrations again and applies eligible removals. It can remove data
immediately, even during the scheduled trial. There is no undo.

## Find existing worktrees and caches

Add [inventory roots](docs/inventory.md) to your private configuration.
Start with a local scan. These commands leave the observed objects in place.

```sh
agent-cleanup sync --local-only
agent-cleanup inventory --kind worktree
agent-cleanup report
```

Set `discover_requests` to `true` to look for requests on trusted hosts.
`agent-cleanup sync --worktrees-only` refreshes the links immediately.
Scheduled scans revisit branches even when HEAD stays the same. Use
`agent-cleanup link --task "$task" "$dest"` to correct an observed task.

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

See [Docker labels and cache policy](docs/resources.md). Use
`agent-cleanup touch "$id"` when reusing a registered cache. Keep shared
package stores outside managed roots. Scanning a cache never renews its lease.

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

For a disposable checkout, configure its parent as both a worktree inventory
root and a managed root. Enable request discovery and supply the expected
target. This registers the new checkout even before a request exists.

```sh
agent-cleanup worktree --agent "$agent" --task "$task" --session "$session" \
  --target "$target_branch" "$repo" "$dest" "$branch" "$base"
# Finish only after the last push.
agent-cleanup finish "$session"
agent-cleanup after-merge
```

For an existing checkout you own, you can register a specific request after
the final push. Use a conventional HTTPS or SSH origin without embedded
credentials. A later change to the recorded HEAD blocks removal.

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
| inventory | Optional list of read-only scan roots with a path, kind and optional task pattern. |
| discover_requests | Enable request lookup for observed worktrees on trusted hosts. Off by default. |
| bb_host_id | Optional verified local host ID for matching BB environment metadata to observed paths. |
| bb_home | BB data directory for reporting. BB storage cannot be a managed root. |
| bb_go_cache_trim | Opt in to [verified Go cache trimming](docs/scheduling.md#idle-bb-go-build-caches) on macOS. Off by default. |
| pressure_alerts | Enable local macOS notifications and prompt guidance for installed hooks below 70 GiB. Off by default. |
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
| 10 minutes | tick merges | Discover worktrees and requests, then check registered worktrees |
| Hourly | tick collect | Refresh test, review and build directories and check all registrations |
| Daily | tick audit | Measure caches and Go modules and replace the current snapshot |

The first full preview starts a 72-hour trial. Automatic removal requires
both elapsed trial time and an explicit `apply_after`. Watch starts below
100 GiB and checks caches. Below 70 GiB all finished resources are checked.
Below 40 GiB the tier is emergency. No threshold overrides any safety check.

Check `agent-cleanup doctor` for current pressure and coverage. The watchdog
replaces `~/.local/share/agent-cleanup/pressure.json` after each pass.
Observed files alone give the collector no authority to reclaim space.
Use `agent-cleanup bb-cache-plan` on macOS to inspect the separate Go cache
rule without deleting files. A free-space threshold cannot guarantee a reserve.

## Disk report and safety limits

Run `agent-cleanup report` for current registrations, unregistered activity,
confirmed removals and reasons for keeping data. An interrupted removal
stays pending. The collector skips it on subsequent runs. Free-space changes
can include other processes' writes, so the report also lists allocated bytes.

Open `~/.local/share/agent-cleanup/disk.md` for the full audit. Each refresh atomically replaces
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
