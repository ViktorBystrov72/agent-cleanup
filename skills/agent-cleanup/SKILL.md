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
  For changes use `agent-cleanup worktree "$repo" "$dest" "$branch" "$base"`
  with an existing trusted clone. Never overwrite a checkout.
- Use `agent-cleanup venv python3 "$lock"` to obtain a verified environment.
  Run its Python with `-B`. Keep shared environments immutable.
- For temporary test output, wrap the command with
  `agent-cleanup run "$task" -- command arg`. This registers and releases
  its own TMPDIR. Put final results outside the temporary directory.
- For a dedicated disposable directory run the following with an absolute
  path below an approved root. Use only resources created for this job.

```sh
agent-cleanup register --task "$task" --session "$session" --agent "$agent" \
  --kind test --path "$dir" --purpose integration
```

Never register a user directory, source clone, shared cache or thread.
Use separate registrations for independent logs, builds and caches.
Do not create private copies of large dependency caches. Limit output and
retain only enough information to reproduce failures.

## Before handoff

Tear down temporary services in a finally block or use ephemeral containers.
For Docker ownership labels and restrictions see docs/resources.md.
Leave services used by others running. Register a linked checkout after its
final push with the approved URL and target branch.

```sh
agent-cleanup register --task "$task" --session "$session" --agent "$agent" \
  --kind worktree --path "$dest" --merge "$url" --target "$target"
```

Use `task-worktree` for the last dependency and release it only after the
whole task is complete. Verify results are stored elsewhere. Use
`agent-cleanup finish "$session"` or `agent-cleanup finish --failed "$session"`
when the entire session has ended. Use `agent-cleanup complete "$task"`
only when all consumers are done. Run `agent-cleanup collect` to preview.

Respect policy refusals. Never force a removal, prune shared stores, edit the
registry by hand or delete BB threads. Do not send reports, credentials or
local paths to external services.
