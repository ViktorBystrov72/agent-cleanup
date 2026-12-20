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

Use a native arm64 shell on macOS 26 or later, as an unprivileged user.
Install Apple Command Line Tools (including the macOS SDK and linker),
Go 1.25 or newer with cgo, Make, Python 3.9 or newer and GitHub CLI.
Ensure `gh api` can read public releases on github.com. The build also
requires Bash and `/usr/bin/sandbox-exec`. Rosetta and CI are unsupported.

Install the current CLI before activation, including any copy used by
scheduled jobs. Older versions cannot enforce the check. From the repository
root, initialize a new installation once, then build and enable the helper.
Existing users can skip the first command.

```sh
go run ./cmd/agent-cleanup init
make bootstrap-rattle
agent-cleanup check-rattle
```

Only the bootstrap target downloads the Rattle toolchain. Plain `make` shows
help. Ordinary CLI commands and tests do not fetch or install Rattle.
The [bootstrap script](../scripts/bootstrap-rattle.py) checks each asset ID
and SHA-256 against GitHub release metadata, then hashes the downloaded bytes.

| Third-party release | Asset ID | SHA-256 |
| --- | --- | --- |
| [Library and shims](https://github.com/saadfikri/rattle-mac/releases/tag/v0.1.0) | 908369458 | `577611fb4c12de2865c22f91e60828d121c9ac44f89f52c89c6c1d263b6fe026` |
| [Native compiler](https://github.com/punnerud/rattle/releases/tag/rattle-native-aarch64-macos-2026-12-19) | 907826270 | `5da56f7c9996c94252cd9f5ccade00d9616ee70af63f1884f33bdabcf7bb8e5b` |

These checks establish artifact identity only. Review the
[wrapper](../internal/policy/testdata/mac-wrapper.sh) before opting in.
The script copies only the expected regular library and shim files into a
private temporary directory. It runs no upstream installer. The wrapper
uses an empty environment and a separate sandbox for each compiler stage,
the Apple linker and the resulting program. The profile denies network
access, limits writes to the build directory and allows reads of build
inputs, system libraries and developer tools. There is no unsandboxed fallback.
The port uses baseline code generation and unproved linking.

### What activation checks

The script writes the output of `go run ./cmd/agent-cleanup rattle-source`
to a temporary `main.rt`. The first line identifies the protocol version
and the SHA-256 of the original policy source. A stale version or digest
fails verification even if all 3,232 decisions that follow match.
It covers every whole GiB value from 0 through 100 and all 32 combinations
of verified, finished, active, shared and protected. Free space is rounded
down to whole GiB and capped at 100. This covers the full normalized domain.
The separate 352-case parity test above also samples larger raw values.

After checking the wrapper output, the script passes only the absolute path
of the temporary `vectors` executable to `go run ./cmd/agent-cleanup enable-rattle`.
Go checks the native format and runs a private copy under sandbox restrictions.
It compares every answer with Go before activating the verified bytes and
their SHA-256 in SQLite. A failed check leaves the previous activation in
place. The script removes the temporary compiler, archive and build files
on success or failure.

Once enabled, verification must succeed before cleanup can remove resources.
Missing or damaged state, execution failure or a disagreement blocks removal.
Audit remains available. Matching decisions do not override other safety
checks or constitute a formal proof.

Keep the private `rattle.required` marker next to `config.json` and the
registry together when backing up or restoring your profile. If just one
is lost, the CLI refuses to delete resources. Losing both removes all
evidence of activation. A fresh installation defaults to Go only.
Rebuild with the same command after a policy change and verify the result
with `agent-cleanup check-rattle`. If the configuration is unavailable,
the audit command reports only default paths and marks the snapshot.

### Offline bootstrap tests

```sh
python3 -B scripts/test_bootstrap.py
```

These tests use fixture releases, a stand-in wrapper and simulated CLI calls.
They exercise the bootstrap protocol without downloading or activating a helper.
The separate Go parity test accepts an absolute `RATTLE_MAC_WRAPPER` path
to a trusted wrapper with a prepared toolchain. Leave it unset to skip that
optional test. Bootstrap always uses the checked-in wrapper.
