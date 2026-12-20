# Cleanup policy parity

Go computes cleanup decisions with `policy.Decide`. The Rattle function in
[`policy.rt`](../rattle/policy.rt) independently computes the same decisions.
Neither function inspects resources or performs deletion.

| Free GiB | Tier |
| --- | --- |
| 0–39 | emergency |
| 40–69 | low |
| 70–99 | watch |
| 100 or more | normal |

Eligibility requires verified ownership and identity, a finished resource,
and no active, shared or protected flag. Even emergency pressure cannot
override a veto. Eligibility alone does not authorize deletion. The caller
must recheck evidence under lock and apply resource-specific requirements.

## Run the shared vectors

From the repository root with Go 1.25 or newer, run

```sh
go test -count=1 -v ./internal/policy
```

[The test](../internal/policy/policy_test.go) crosses 11 free-space samples
(including zero, each boundary and its neighbors, and the maximum uint64)
with all 32 flag combinations. It checks Go against explicit expectations
and generates a temporary Rattle program from the same 352 inputs.
The program prints both results for each input in order. A missing, extra
or different result fails the comparison.

By default on macOS, ARM, Linux without detectable AVX2, or without a configured
toolchain, expect **SKIP** for `TestDecide/Rattle`. Generating source and
testing the comparator do not establish that Rattle compiled or ran.

## Execute Rattle on Linux

Use a trusted, isolated x86-64 Linux environment with AVX2. Follow the
[upstream build instructions](https://github.com/anthropics/rattle/blob/main/rattle/README.md#building-from-source).
Upstream lists GCC, network access, Bazelisk as `bazel`, 16 GiB RAM and
about 10 GB disk. Bootstrapping also requires 32 GiB RAM, rustup, Bash
4.4+, GNU tools and the sibling x86 model. Tests never install these.

With the compiler already built, set `RATTLE_ROOT` to the absolute path
of the upstream `rattle/` directory containing `build/rattle`. Prepare
the library interfaces once, then run from this project's root.

```sh
(cd "$RATTLE_ROOT" && bazel build --output_groups=code //library/{core,os,access,heap,global,alloc,std})
RATTLE_ROOT="$RATTLE_ROOT" go test -count=1 -v ./internal/policy
```

Check for **PASS** on `TestDecide/Rattle` itself. A configured compiler
or library failure fails the test. The harness follows upstream's
[`build --unproved` example](https://github.com/anthropics/rattle/blob/main/rattle/README.md#building-without-proofs).
This executes a finite comparison and skips formal proofs. Upstream makes
no safety guarantees for unproved builds.

## Enable native verification on Apple silicon

Use a regular user account and a native arm64 shell on macOS 26 or later.
Install Apple Command Line Tools or Xcode, Go 1.25+ with cgo, Make and
Python 3.9+. The build uses `/usr/bin/python3` and `/usr/bin/sandbox-exec`.
Bootstrap rejects Rosetta, root and CI environments.

Update the installed CLI, including any copy used by scheduled jobs.
An older CLI may not enforce the policy. Run `agent-cleanup init` once
for a new profile. Run the commands below from a reviewed checkout of
agent-cleanup.

### Build from pinned sources

Install [rustup](https://rustup.rs/) and allow at least 2 GiB of free
space for the temporary build.

```sh
rustup toolchain install nightly-2026-08-15 --profile minimal
make bootstrap-rattle
agent-cleanup check-rattle
```

Only the explicit bootstrap target downloads Rattle tools. The
[source loader](../scripts/silicon_source.py) fetches
[Rattle Silicon at the pinned revision](https://github.com/ViktorBystrov72/rattle-silicon/tree/ff490236de7b377fc781a161ad1b3e541b5b4897)
and checks the archive against SHA-256
`3fa628271d08964a2332e555b9667638a86f2a7db51263fd484649f682d51213`.
It validates the file list and extracts only the required build inputs
and license notices. Rattle Silicon builds AnTT from the pinned Anthropic
source archive, compiles the Rust driver with locked Cargo dependencies
and uses Apple Clang for native code generation.

The source build trusts your local toolchains and needs network access
for missing dependencies. The installer removes its private build
directory after success, handled failure or interruption. Shared Cargo,
rustup and Go caches stay in place. Ordinary CLI commands and scheduled
jobs never fetch a compiler.

### Reuse an existing build

If you already built the pinned revision, point `RATTLE_SILICON` at its
absolute checkout path. Keep the compiler, AnTT installation and sources
together. With Go modules cached, this mode needs neither network access
nor a Rust installation.

```sh
export RATTLE_SILICON="/absolute/path/to/rattle-silicon"
make bootstrap-rattle
agent-cleanup check-rattle
```

Use a trusted checkout that you own. The installer checks source hashes,
paths and permissions. Rattle Silicon checks its own AnTT binary and
grammar against its local manifest. You are responsible for verifying
that the compiler binary came from those sources. A local check failure
stops the installation. Unset `RATTLE_SILICON` to request a fresh build.

To run the separate 352-case comparison with that checkout, use

```sh
RATTLE_MAC_WRAPPER="$RATTLE_SILICON/scripts/mac-wrapper.sh" \
  go test -count=1 -v -run '^TestDecide$/^Rattle$' ./internal/policy
```

Look for both `matched 352 Go decisions` and `PASS: TestDecide/Rattle`.
A skipped subtest can still give the Go test command a zero exit status.

### Activation and recovery

[The installer](../scripts/silicon_bootstrap.py) builds a temporary Go CLI
from this checkout. Its `rattle-source` command emits the unchanged policy
and a test program. The compiler runs without network access and can write
only in a private work directory. A separate sandbox runs the resulting
arm64 program without network or file writes.

The first output line contains the protocol version and SHA-256 of
`policy.rt`. The next 3,232 lines cover every whole GiB value from 0
through 100 and all 32 flag combinations. The CLI rounds free space down
to whole GiB and caps it at 100. A stale header or any disagreement
stops activation.

The installer pins the candidate bytes with `enable-rattle ABSOLUTE_PATH
--sha256 HEX`. Go verifies the same bytes in isolation and stores the
image and its digest together in SQLite. The installer then calls
`check-rattle --sha256 HEX` to confirm the active image. Success prints
`Rattle enabled: 3232 decisions matched`. Without a digest, `check-rattle`
also reports an unconfigured profile with a zero exit status.

A failure before the database commit leaves an existing activation in place.
If the first installation stops after creating the marker but before the
commit, cleanup stays blocked. Run bootstrap again from trusted sources
to complete activation. Keep the marker in place.
If confirmation fails after the commit, the new image may already be active.
Check the state with `agent-cleanup check-rattle` and rerun bootstrap from
trusted sources if needed. To check a specific image, provide its 64-digit
SHA-256 with `agent-cleanup check-rattle --sha256 HEX`.

Keep the private `rattle.required` marker next to `config.json` and the
registry together when backing up or restoring a profile. A missing marker
or image, corrupt data, execution failure or disagreement blocks removal,
including during emergency pressure. Losing both marker and registry
removes all evidence of activation. A new profile defaults to Go only.
Audit remains available. An unavailable configuration limits the snapshot
to default paths.

Matching decisions never override resource-specific checks. These tests
provide evidence for the covered inputs. The experimental compiler does
not verify formal proofs.

### Offline installer tests

```sh
python3 -B scripts/test_bootstrap.py
python3 -B scripts/test_silicon_source.py
```

The tests use synthetic profiles and archives. They cover bad inputs,
failed builds, timeouts, interrupted processes and activation errors
without downloading a compiler or touching an active profile.
