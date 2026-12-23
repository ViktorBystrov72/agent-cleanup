# Scheduling and session hooks

## Install on macOS

Run `agent-cleanup install [--hooks]` in your signed-in GUI session.
Choose one of these commands. Neither requires elevated privileges.

| Command | Effect |
| --- | --- |
| `agent-cleanup install` | Register or update the four per-user launchd jobs. |
| `agent-cleanup install --hooks` | Also configure Codex and Claude Code session hooks. |

Linux clients can use the hook interface independently of launchd.

## Scheduled jobs

Each file under `~/Library/LaunchAgents/io.github.agent-cleanup.<name>.plist`
runs the executable directly with two arguments. The name is the last argument.

| Arguments | StartInterval | Work |
| --- | --- | --- |
| `tick watchdog` | 300 seconds | Check disk pressure. |
| `tick merges` | 600 seconds | Refresh Git worktrees and check merges. |
| `tick collect` | 3,600 seconds | Refresh test, review and build inventory and check registered resources. |
| `tick audit` | 86,400 seconds | Refresh caches and Go modules and write the private disk report. |

These four jobs also handle [inventory](inventory.md). Run
`agent-cleanup sync` to refresh all configured kinds between ticks or
`agent-cleanup sync --local-only` to skip request discovery. Refreshing
inventory never registers or removes observed objects.

The jobs use a fixed `PATH` that searches macOS system directories, the
bundled bb and Docker Desktop CLIs, then Homebrew on Apple Silicon and Intel.
Changes to your shell's `PATH` do not affect scheduled jobs.

The intervals apply while the user is logged in. The daily audit has no fixed
wall-clock time. Cleanup passes run one at a time. Inventory walks and
provider calls leave the session lock available for hooks. Before recording a
removal attempt the collector checks that the profile, scheduled opt-in,
policy and registration still match. It repeats the authorization check
after any slow verification, immediately before the first removal. New
registrations wait only for the mutation itself. A changed opt-in stops
the pass.

macOS can ask for permission when the scheduled executable first opens
a protected folder such as Documents. Check the folder permission for
the executable under System Settings, Privacy & Security, Files & Folders.
A successful terminal run alone does not verify access from launchd.

The CLI owns the profile, three-day dry-run probation and explicit activation.
Installing jobs never activates deletion. The normal 70/100 GiB thresholds and
the emergency threshold below 40 GiB do not override probation, ownership,
leases or other safety checks. Use the CLI's dry-run policy to suspend deletion
while keeping reports active.

## Optional client integration

With `--hooks`, installation appends command groups to the existing hooks in
`~/.codex/hooks.json` and `~/.claude/settings.json`. A settings symlink stays
in place and its target is updated. Existing JSON values and hook order are
preserved, though formatting may change. Without `--hooks`, both settings
files are left untouched, including any previously installed hooks.

Each command runs `agent-cleanup hook <agent> <event>` with the client's JSON
on standard input. The installed commands use the absolute executable path
and the agent name `codex` or `claude`.

| Event | Meaning for the CLI |
| --- | --- |
| `SessionStart` | Open the session |
| `UserPromptSubmit` | Renew the session lease |
| `Stop` | A turn stopped. Keep the session open |
| `SessionEnd` | Signal the end of the session |

A matching working directory can supply an activity hint for an observed
object. It grants no ownership. For automatic worktree registration, `finish`
freezes the final source revision. Session end alone does not establish task
completion. Never infer it from a stopped turn, a timeout or a missing callback.

### BB and compatible CLI clients

Use a generic wrapper when the host can deliver lifecycle callbacks. For
example, bind each BB event to the following script with its event name as
the first argument. Provide the original session JSON on standard input and
make the executable available on the wrapper's PATH.

```sh
#!/bin/sh
case "${1-}" in
  SessionStart|UserPromptSubmit|Stop|SessionEnd)
    exec agent-cleanup hook bb "$1" ;;
  *) exit 2 ;;
esac
```

Other compatible clients can substitute their CLI-supported agent name and
map equivalent callbacks to the same four events. Preserve the session ID
across callbacks. Do not log payloads or synthesize missing events. BB
integration is manual. The installer never edits BB threads or workspace
data and does not configure Cursor.

## Reinstall and remove

Repeat the same installation to reconcile unloaded jobs without duplicating
hooks. Pass `--hooks` when moving the executable to update hook commands
as well. Keep `~/.agent-cleanup-scheduling.json` in place. It records the
installation identifier, paths and ownership of newly created JSON fields.

Run `agent-cleanup uninstall` to stop the jobs and remove managed plists
and hook groups. Repeat calls are safe. The profile and resource registry
remain intact. If a managed entry has changed, inspect the reported conflict
before retrying. On failure the installer attempts to reverse its own changes
and reports rollback errors. Concurrent edits are preserved when detected.

## Idle BB Go build caches

On macOS, configure `bb_host_id` with the local BB host ID and use the
default `~/.bb` data directory. Inspect the current candidates first.

```sh
agent-cleanup bb-cache-plan
```

The plan checks cache eligibility without registering or removing anything.
It can show verified caches when automatic cleanup is disabled. The daily
report estimates old files separately, including some locations outside
the automatic rule. A size estimate grants no permission.

Set `"bb_go_cache_trim": true` in the private profile to opt in. Only
`tick watchdog` can trim these files. It requires scheduled activation,
a completed trial, a successful policy check and less than 70 GiB free.
The thread must be idle on this host with no updates or state changes
for at least 24 hours, no pending interaction and no queued work.
Missing evidence blocks the operation. A manual `collect --apply` does
not activate this rule.

Only use these names for private, reproducible Go build caches. Under
`~/.bb/thread-storage/<thread-id>/`, the permitted locations are
`go-build`, `go-cache`, `gocache`, `go<digits>-cache` and
`go-local/build-cache`. Do not share them across threads. Exclude any
shared location with `protected` before opting in. A closed consumer
that might use a private path later cannot be detected reliably.

The guard checks the cache structure, markers, ownership, links, mounts,
recent file use and active processes. It skips group or world writable
paths (including typical builds under umask 002), caches with extra items
such as a fuzz directory, and recently read or modified trim markers.
Use `bb-cache-plan` to check for skipped caches. One recent build entry protects the
whole cache for 24 hours. Only matching Go build entries ending in
`-a` or `-d` can be removed. The thread, directories, markers, history,
attachments, source trees and module downloads remain outside the rule.
The next build may take longer.

The watchdog rechecks the thread and policy between batches. A consumer
can start between checks. File removal and changes in BB are separate
operations. An interruption can leave a partially trimmed cache. Its
reservation stays pending in `agent-cleanup report` until inspected.
Confirmed trims update the same totals as other removals. Temporary
registrations disappear after success or a refusal before deletion.

## Disk pressure feedback

The watchdog writes one private `pressure.json` snapshot alongside
`disk.md`. It measures free bytes after collection and records the time,
pressure level, registration and observation counts, automatic settings
and collection failure status. Missing measurements appear as null.
Use `doctor` for a live reading between checks.

Set `"pressure_alerts": true` for a local macOS notification below 70 GiB
and immediate escalation below 40 GiB. Repeats are limited to once every
six hours until recovery. Delivery depends on macOS notification settings.
The existing Codex and Claude Code prompt hooks also return a short hint
about disposable build caches while space is low. The hook runs no build.
No client prompt, working directory or session ID enters the hint.
