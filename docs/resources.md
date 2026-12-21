# Managed Docker resources and caches

The collector serializes cleanup passes and reserves each candidate in
the registry before removal. It checks ownership and overlapping
registrations and defers cleanup on any error. A finished session is required
even after a lease expires. Shared resources and active leases stay protected.

## Docker

`Docker(ctx, r, apply)` uses the Docker CLI. It accepts a local Unix socket
from the effective Docker host or context and pins commands to that endpoint.
Use a trusted local socket. A socket forwarded to another machine cannot be
distinguished from a local daemon by its path.

| Kind | Path | Additional checks |
| --- | --- | --- |
| `docker-container` | Full 64-character lowercase hex ID | Created or exited |
| `docker-image` | Full lowercase SHA-256 ID with optional `sha256:` prefix | At most one tag and no container references |
| `docker-volume` | Exact volume name | Local scope and driver, no driver options or container references |

At creation, set both labels to the exact registered values. Use a fresh
identity for every creation, including reuse of a volume name.

- `agent-cleanup.id` equals `r.ID`.
- `agent-cleanup.identity` equals `r.Identity`.

Dry runs inspect the object and check references, including stopped containers.
Apply repeats verification before removing only the selected object. Removal
never forces deletion, removes attached volumes, prunes parent images, or runs
global cleanup. Missing objects and failed checks return errors. Docker has no
atomic compare-and-remove operation for volume labels. Keep external writers
from replacing a volume between inspection and removal.

## Cache retention

For an existing managed cache, run `agent-cleanup touch ID` on reuse,
including cache hits. Use the registered resource ID. This restarts the
retention interval. [Inventory scans](inventory.md) do not renew it.
Keep shared package stores outside managed roots. A `go-module` job may
own its private temporary directory only.

`CacheEligible(r, now, pressure)` only evaluates eligibility. The caller
must verify filesystem identity before deletion. A supplied decimal
`dev:ino` is also checked during the scan. Filesystem access times can be
disabled or coarse. File access and modification times and directory
modification times can extend retention. Scanning a directory can advance
its own access time, so directory access times are ignored.

| Resource | Minimum time since latest use |
| --- | --- |
| `go-module` | 72 hours |
| `cache` with purpose `build-cache` or basename `go-build` or `build-cache` | 24 hours |
| Other `cache` | 72 hours |

The exact threshold qualifies. Disk pressure never shortens the interval.
Unknown use, toolchain paths, symbolic links, multiply linked files, special
files and incomplete scans block eligibility. The caller handles failed logs
under a separate 24-hour policy. This function rejects all log resources.

## Soft limits

`Warnings(ctx, home)` scans conventional paths below an absolute home
directory. It counts logical file sizes per directory and stops once the
limit is exceeded. Warnings grant no permission to delete anything.

| Paths relative to home | Limit per path |
| --- | --- |
| `go/pkg/mod`, `.cargo/registry`, `Library/pnpm/store`, `.local/share/pnpm/store` | 5 GiB |
| `.cache/go-build`, `Library/Caches/go-build`, `.gradle/caches`, `.m2/repository` | 3 GiB |
| `.cache/pip`, `Library/Caches/pip`, `.cache/uv` | 2 GiB |
| `.npm/_cacache`, `Library/Caches/Homebrew` | 1 GiB |

Run `go test ./internal/resources` for simulations with temporary cache trees
and a fake Docker CLI. No daemon is needed.
