# Local reuse

The Go package `internal/reuse` targets macOS and Linux. Use clean absolute paths on a local filesystem. The caller must verify ownership and control the inputs, cache and parent directories for the duration of each call. Keep source trees stable. Concurrent replacement of ancestors, hostile mounts and untrusted executables or repositories are outside the trust model. Path components must be free of symbolic links, except for the system aliases `/var` and `/tmp` on macOS.

## Worktree(ctx, repo, dest, branch, base) error

Supply a trusted local checkout root with a `.git` entry, an absent destination, a new branch name and a locally resolvable commit expression such as `main`. Git creates a linked checkout and a branch without upstream tracking. Existing branches and destinations cause errors. Git transport, lazy fetching, hooks and submodule recursion are disabled for these commands. Local Git configuration and checkout filters must be trusted. Use a complete checkout with the required objects and filters available locally.

The caller coordinates repository changes. A Git failure or cancellation can leave a branch or checkout for inspection. The package never resets a branch or prunes worktrees.

## Venv(ctx, root, python, lock) (string, error)

Use a private cache directory and a trusted Python 3 executable (absolute path or command on PATH) with the standard venv module. The result is the environment directory. An empty lock argument, empty file or comment-only file creates a bare environment without pip.

A nonempty list of pins authorizes pip to install those packages and may require network access. Supply a trusted regular file with one exact `name==version` per line, including all transitive dependencies. Blank lines and full-line comments are allowed. Options, URLs, ranges, hashes, extras and markers are unsupported. Installation requires ensurepip and compatible wheels. Automatic dependency resolution and upgrades are disabled. The package runs pip check before publishing. Version pins do not authenticate downloaded artifacts.

The key includes the interpreter path and executable digest, Python version, ABI, platform, machine and exact lock bytes. A directory flock serializes provisioning and verification per cache root. A completed environment becomes available through an atomic hard link to its readiness record. Its directory keeps the original name so scripts retain valid paths. Interrupted builds can leave unpublished directories. Do not discover environments by listing the cache.

Treat returned paths as shared and read-only. Run Python with `-B` to avoid bytecode writes. Each reuse verifies the complete tree, including modes, file contents and symlink targets. Changes, including new bytecode files, can cause refusal. Verification protects against accidental changes while the cache records and system interpreter remain trusted. It does not lock out writers after return. Inspect mismatches separately or choose a fresh cache root.

## Clone(src, dst) error

Copy one regular file or a directory tree into an absent destination with an existing parent. Symbolic links, special files and destinations inside the source are rejected. Concurrent requests for the same destination have at most one winner. Each file uses copy-on-write cloning on supported macOS filesystems with cgo. Unsupported operations, cross-device copies, Linux and builds without cgo use exclusive file creation and a byte copy.

Copies are independent. Metadata, hard-link relationships and extended attributes are not guaranteed. Portable copies retain only owner permission bits subject to umask, and new directories are private. Wait for success before reading the destination. A failed copy can leave partial output for inspection. Existing data is never replaced or automatically removed.
