---
name: agent-cleanup
description: Use when an agent creates temporary files, a linked checkout, a Python environment, test containers, test output or build caches, and before handing off, completing or reviewing a task. Track exclusive resources, preview retention decisions and preserve user data.
---

# Manage disposable work

Use the installed `agent-cleanup` CLI. Check `agent-cleanup doctor` first.
If unavailable, follow the repository README. Do not enable automatic
deletion, widen roots or authorize a new host on someone else's behalf.

## Before running a job

- Use the host's unique session ID prefixed with its client name, such as
  `codex:<session_id>` or `claude:<session_id>`, when the client provides
  lifecycle events. Otherwise generate a unique session for this job.
  Use an opaque task ID without credentials. Never recycle session IDs.
- Run `agent-cleanup start "$session"` and use
  `agent-cleanup renew "$session"` while active. A stopped turn leaves the session open.
- Prefer reading individual remote files or `git show` for comparisons.
  Use a linked checkout from a trusted clone for changes. When the machine
  has request discovery enabled and the destination is disposable under
  an approved managed worktree root, register it at creation.

```sh
agent-cleanup worktree --agent "$agent" --task "$task" --session "$session" \
  --target "$target" "$repo" "$dest" "$branch" "$base"
```

- Otherwise use `agent-cleanup worktree --agent "$agent" "$repo" "$dest" "$branch" "$base"`.
  Never overwrite a checkout. If registration fails after creation, inspect
  the directory and `agent-cleanup status` before retrying.
- Use `agent-cleanup venv python3 "$lock"` to obtain a verified environment.
  Run its Python with `-B`. Keep shared environments immutable.
- For temporary test output, wrap the command with
  `agent-cleanup run --agent "$agent" --kind test "$task" -- command arg`.
  The wrapper tracks only its private TMPDIR. Use `build`, `review`, `cache`
  or `go-module` for other disposable jobs. Store final results elsewhere.
- For a dedicated disposable directory run the following with an absolute
  path below an approved root. Use only resources created for this job.

```sh
agent-cleanup register --task "$task" --session "$session" --agent "$agent" \
  --kind test --path "$dir" --purpose integration
```

Never register a user directory, source clone, shared cache or thread.
Use separate registrations for independent logs, builds and caches.
On reuse, run `agent-cleanup touch "$id"` for an existing registered cache
or module. Scans never count as use.
Do not create private copies of large dependency caches. Limit output and
retain only enough information to reproduce failures.

## Before handoff

Tear down temporary services in a finally block or use ephemeral containers.
For Docker ownership labels and restrictions see docs/resources.md.
Leave services used by others running. After opening a request, run
`agent-cleanup sync --worktrees-only` and check `agent-cleanup inventory --kind worktree`.
Inventory and observed activity never grant ownership. For a disposable
checkout you created but have not yet registered, use the approved
request URL and target after the final push.

```sh
agent-cleanup register --task "$task" --session "$session" --agent "$agent" \
  --kind worktree --path "$dest" --merge "$url" --target "$target"
```

Use `task-worktree` for the last dependency and release it only after the
whole task is complete. Verify results are stored elsewhere. Automatic
worktree registration pins HEAD when the session finishes. Use
`agent-cleanup finish "$session"` or `agent-cleanup finish --failed "$session"`
when the entire session has ended. Use `agent-cleanup complete "$task"`
only when all consumers are done. Run `agent-cleanup after-merge` to refresh
the merge checks and `agent-cleanup collect` to preview all registrations.
Check `agent-cleanup report` for pending attempts and reasons for keeping data.

Respect policy refusals. Never force a removal, prune shared stores, edit the
registry by hand or delete BB threads. Do not send reports, credentials or
local paths to external services.
