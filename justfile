# Carrick task runner.
#
# The build/run recipes are CROSS-PLATFORM (macOS/HVF, Linux/KVM, FreeBSD/bhyve,
# NetBSD/NVMM): `_platform_features` selects the right backend feature set per host,
# and on macOS the build is codesigned (a bare `cargo build` strips the
# `com.apple.security.hypervisor` entitlement → every run fails HV_DENIED
# 0xfae94007; scripts/build-signed.sh re-signs it). Run `just --list` for all recipes.

# One compiler cache per host, inherited by cargo and all child gate commands.
# The same environment fragment is sourced by direct signed-script invocations.
# Evaluate the fragment once: six newline-delimited values share one tool
# resolution and one missing-tool notice, including recipes with dependencies.
_build_env := `sh -c '. scripts/lib/build-env.sh; printf "%s\n%s\n%s\n%s\n%s\n%s" "$CARRICK_CARGO_CACHE_CONFIG" "$CARRICK_SCCACHE_RESOLVED" "$SCCACHE_DIR" "$SCCACHE_CACHE_SIZE" "$CARRICK_SCCACHE_REQUEST" "$CARRICK_SCCACHE_SEARCH_PATH"'`
_build_env_fields := '(?s)^([^\n]*)\n([^\n]*)\n([^\n]*)\n([^\n]*)\n([^\n]*)\n([^\n]*)$'
export CARRICK_CARGO_CACHE_CONFIG := replace_regex(_build_env, _build_env_fields, '$1')
export CARRICK_SCCACHE_RESOLVED := replace_regex(_build_env, _build_env_fields, '$2')
export SCCACHE_DIR := replace_regex(_build_env, _build_env_fields, '$3')
export SCCACHE_CACHE_SIZE := replace_regex(_build_env, _build_env_fields, '$4')
export CARRICK_SCCACHE_REQUEST := replace_regex(_build_env, _build_env_fields, '$5')
export CARRICK_SCCACHE_SEARCH_PATH := replace_regex(_build_env, _build_env_fields, '$6')

# Shared checkout admission spans foreground commands or complete recipes.
_cargo := "cargo --locked --config " + quote(CARRICK_CARGO_CACHE_CONFIG)
_xtask := if env("CARRICK_XTASK_BIN", "") != "" { quote(env("CARRICK_XTASK_BIN")) } else { _cargo + " run --locked -p carrick-xtask --" }
_admit := _xtask + " worktree-run --"
# Gate hosts install the small lease supervisor before any checkout builds.
_lease_runner := if os() == "macos" { if path_exists("/usr/local/bin/carrick-xtask") == "true" { "/usr/local/bin/carrick-xtask" } else { _xtask } } else { _xtask }
# Only xtask test recipes opt into the exact, extracted CI test build.
_xtask_test_artifacts := if env("CARRICK_XTASK_TEST_MANIFEST", "") != "" { "--artifacts " + quote(env("CARRICK_XTASK_TEST_MANIFEST")) } else { "" }

# Only the command-capture coverage gate may select another host's test recipes.
# Test execution always uses the actual host; captured Cargo test calls never run.
_test_host := if env("CARRICK_TEST_CAPTURE", "") != "" { env("CARRICK_TEST_CAPTURE_HOST", os()) } else { os() }

# Per-host backend feature flags for `cargo build`/`cargo test` of carrick-cli.
# macOS uses the default features (+ codesign via build-signed.sh), so it is empty.
_platform_features := if os() == "macos" { "" \
} else if os() == "linux" { "--no-default-features --features syscall-shim,platform-linux" \
} else if os() == "freebsd" { "--no-default-features --features platform-freebsd" \
} else if os() == "netbsd" { "--no-default-features --features platform-netbsd" \
} else { "UNSUPPORTED-HOST" }

# Only the unit-lane audit resolves Cargo trees for a different CI target.
_capture_linux_target := if env("CARRICK_TEST_CAPTURE", "") != "" { env("CARRICK_TEST_CAPTURE_LINUX_TARGET", "") } else { "" }
_platform_tree_flags := if _capture_linux_target == "" { _platform_features } else { "--target " + quote(_capture_linux_target) + " --no-default-features --features syscall-shim,platform-linux" }

# Show the recipe list (default).
default:
    @just --list

# (off-macOS only) Emit the `-p <crate> …` set of THIS host's own workspace crates —
# carrick-cli plus its whole platform dep-closure (carrick-runtime, the shared
# carrick-x86/carrick-aarch64 engines, and the host's VMM backend: bhyve/kvm/nvmm),
# but NOT carrick-vmm-hvf (macOS-only; its build script needs cc/applevisor). The
# gate recipes below feed this list to `cargo {test,doc}` off-macOS so the
# platform's OWN crates are exercised without `--workspace` dragging in HVF or the
# macos-default features (a virtual workspace also rejects a root `--features`).
# Derived from `cargo tree` so it self-updates as crates are added/removed.
[private]
_platform_crates:
    #!/usr/bin/env bash
    set -euo pipefail
    pkgs="$({{_admit}} {{_cargo}} tree -p carrick-cli {{_platform_tree_flags}} --prefix none | grep -oE '^carrick-[a-z0-9-]+' | sort -u | sed 's/^/-p /' | tr '\n' ' ')"
    case " $pkgs " in
        *" -p carrick-cli "*) ;;
        *) echo "platform package discovery omitted carrick-cli" >&2; exit 1 ;;
    esac
    printf '%s\n' "$pkgs"

# Build the runnable release binary for the host (args go to cargo). macOS codesigns
# the HVF entitlement; Linux/FreeBSD/NetBSD do a plain build with the backend features.
build *ARGS:
    #!/usr/bin/env bash
    set -euo pipefail
    just --justfile {{justfile()}} check-disk
    exec {{_lease_runner}} host-lease --mode carrick -- just --justfile {{justfile()}} _build {{ARGS}}

[private]
_build *ARGS:
    #!/usr/bin/env bash
    set -euo pipefail
    if [ "{{os()}}" = "macos" ]; then
        exec ./scripts/build-signed.sh {{ARGS}}
    fi
    exec {{_admit}} {{_cargo}} build --release -p carrick-cli {{_platform_features}} {{ARGS}}

# Build the runnable RELEASE binary with debug entitlements (get-task-allow) for
# lldb attaching. NOTE: this is an optimized release build that is merely
# DEBUGGABLE — it is not the debug profile, so `debug_assert!` is compiled out.
# For a guest run that actually evaluates `debug_assert!`, use
# `just build-debug-profile`.
build-debug *ARGS:
    just --justfile {{justfile()}} check-disk
    {{_lease_runner}} host-lease --mode carrick -- just --justfile {{justfile()}} _build-debug {{ARGS}}

[private]
_build-debug *ARGS:
    #!/usr/bin/env bash
    set -euo pipefail
    if [ "{{os()}}" = "macos" ]; then
        exec ./scripts/build-signed.sh --debug {{ARGS}}
    fi
    exec {{_admit}} {{_cargo}} build -p carrick-cli {{_platform_features}} {{ARGS}}

# Build + sign the DEBUG PROFILE so `debug_assert!` is live in a guest run.
#
# Every other signed lane is a release build, so every `debug_assert!` on the
# HVPatch boot path — the stage-1 TTBR0 consistency check in
# `hvpatch/mod.rs`, among others — is compiled out and can never fire in any
# runnable configuration. Without this recipe those assertions are decoration:
# an invariant that looks guarded and is not. Slow, and never a perf or
# conformance artifact; use it to make a boot-path invariant actually assert.
build-debug-profile *ARGS:
    just --justfile {{justfile()}} check-disk
    {{_lease_runner}} host-lease --mode carrick -- {{_admit}} just --justfile {{justfile()}} _build-debug-profile {{ARGS}}

[private]
_build-debug-profile *ARGS:
    #!/usr/bin/env bash
    set -euo pipefail
    {{_admit}} {{_cargo}} build -p carrick-cli {{_platform_features}} {{ARGS}}
    if [ "{{os()}}" = "macos" ]; then
        codesign -f -s - --entitlements scripts/entitlements-debug.plist target/debug/carrick
        codesign -d --entitlements - target/debug/carrick 2>&1 | grep -q hypervisor \
            || { echo "build-debug-profile: hypervisor entitlement missing after signing" >&2; exit 1; }
        echo "built + signed (debug profile, debug_assert live): target/debug/carrick"
    fi

# Build + sign, then run the signed binary (e.g. `just run run ubuntu:24.04 /bin/echo hi`).
run *ARGS: build
    {{_admit}} ./target/release/carrick {{ARGS}}

# Build/sign the exact HVF artifact, prove its entitlement/DOF identity, then
# enforce one run-ID-scoped Carrick carrier in every supported topology. This is
# intentionally red while `carrick exec` still starts a peer VM/carrier.
carrier-topology-gate *ARGS: build
    python3 scripts/conformance/carrier-topology-gate.py {{ARGS}}

# Reclaim clean landed idle managed worktrees; keep unmanaged/busy checkouts.
# Guards cover repo entry points; arbitrary launches are outside admission.
worktree-gc *ARGS:
    {{_admit}} {{_xtask}} worktree-gc {{ARGS}}

# Hold checkout admission for a foreground worker or command.
worktree-run +CMD:
    {{_admit}} {{CMD}}

# Show compiler cache statistics (CARRICK_SCCACHE=0 disables build caching).
build-cache:
    @if [ -n "$CARRICK_SCCACHE_RESOLVED" ]; then "$CARRICK_SCCACHE_RESOLVED" --show-stats; fi

# CI job end (`if: always()`): cache statistics, then on a self-hosted
# runner stop this job's sccache server and remove its per-job socket
# (#1264). The server daemonizes from the rustc wrapper, so it outlives the
# step (and any `just lease`) that started it; only the job can end it.
ci-cache-finish:
    #!/usr/bin/env bash
    set -uo pipefail
    if [ -n "${CARRICK_SCCACHE_RESOLVED:-}" ]; then "$CARRICK_SCCACHE_RESOLVED" --show-stats; fi
    socket="${SCCACHE_SERVER_UDS:-}"
    if [ -n "$socket" ]; then
        if [ -n "${CARRICK_SCCACHE_RESOLVED:-}" ]; then
            "$CARRICK_SCCACHE_RESOLVED" --stop-server > /dev/null 2>&1 || true
        fi
        rm -f -- "$socket"
    fi
    # This job's server log (compiler-cache-env.sh): into the job log, collapsed, then gone, since a
    # persistent runner keeps $RUNNER_TEMP between jobs.
    log="${SCCACHE_ERROR_LOG:-}"
    if [ -n "$log" ] && [ -s "$log" ]; then
        echo "::group::sccache server log ($(wc -l < "$log" | tr -d ' ') lines, last 500)"
        tail -n 500 -- "$log"
        echo "::endgroup::"
    fi
    if [ -n "$log" ]; then rm -f -- "$log"; fi

# Run the Carrick xtask maintenance tool.
[positional-arguments]
xtask *ARGS:
    #!/usr/bin/env bash
    set -euo pipefail
    if [[ "${1:-}" == impact ]]; then
        exec {{_admit}} {{_cargo}} run --locked -p carrick-xtask --features impact -- "$@"
    fi
    exec {{_admit}} {{_xtask}} "$@"

# Local machine/VM host lease (flock).
# Cancels on runner death or TERM/INT/HUP; cleanup failure releases with error.
# One five-second cleanup deadline; owner SIGKILL releases immediately.
# Darwin cannot contain detached descendants closing every scope fd; see docs/host-lease-containment-follow-up.md.
[positional-arguments]
lease MODE +CMD:
    #!/usr/bin/env bash
    set -euo pipefail
    lease_mode="$1"
    shift
    exec {{_lease_runner}} host-lease --mode "$lease_mode" -- {{_admit}} "$@"

# Run the host and/or signed landing gate (no Docker). Host work, the release
# build and signing hold the shared carrick lease; signed guest execution alone
# holds exclusive gate (#2013). xtask is built under the shared lease first.
accept *ARGS: ci-prebuild-xtask
    {{_admit}} {{_xtask}} accept --profile no-docker {{ARGS}}

# Run `just accept` (no Docker) on the remote gate Mac and fetch the receipt.
remote-accept *ARGS:
    {{_admit}} {{_xtask}} remote-accept {{ARGS}}

# Linux publisher: exact-SHA build plus immutable, mode-preserving .tar.gz artifact.
fixtures-publish SHA:
    {{_admit}} {{_xtask}} fixtures publish --sha {{quote(SHA)}}

# Restore the transferred artifact after checkout cleanup; signed jobs hold gate admission.
fixtures-restore BUNDLE:
    {{_admit}} {{_xtask}} fixtures restore --bundle {{quote(BUNDLE)}}

# Verify a fixture archive by input identity before restoration on the gate host.
fixtures-verify BUNDLE:
    {{_admit}} {{_xtask}} fixtures verify --bundle {{quote(BUNDLE)}}

# Provision fresh-worktree guest artifacts before signed execution.
land-provision *ARGS:
    just --justfile {{justfile()}} xtask provision {{ARGS}}

# Fast unsigned debug build (cannot run a guest — for compile-checking only).
check *ARGS:
    {{_admit}} {{_cargo}} build -p carrick-cli {{_platform_features}} {{ARGS}}

# Compile-check the fuzz harness (a separate `[workspace]` excluded from the main
# build, so a bit-rotted target / a changed carrick-runtime ABI-decode entry
# point is otherwise invisible to CI). `cargo check` only — `cargo fuzz run`
# needs the nightly sanitizer toolchain; this just keeps the harness compiling.
check-fuzz:
    {{_admit}} {{_cargo}} check --manifest-path fuzz/Cargo.toml

# Compile-check debug and diagnostic features that are off by default.
# macOS enables `debug-all` (which includes HVF tracing); off-macOS compiles the
# platform-agnostic debug features so macOS-only HVF is not pulled in.
_debug_features := if os() == "macos" { "debug-all,alloc-census,fs-memory" \
} else { "debug-portable,alloc-census,fs-memory" }

check-debug-features:
    {{_admit}} {{_cargo}} check -p carrick-cli {{_platform_features}} --features {{_debug_features}}
    {{_admit}} {{_cargo}} check -p carrick-kernel-example --features allocation-metrics


# Install git hooks (.githooks/): fmt-check and trailer check at commit, clippy gate at push.
install-hooks:
    git config core.hooksPath .githooks
    @echo "Installed hooks: pre-commit (fmt-check), commit-msg (co-author trailer), pre-push (clippy). --no-verify needs owner approval recorded on the PR."

# No-panic lint gate (unwrap/expect/panic/todo denied) — matches CI.
# `--keep-going` reports clippy errors across ALL crates in one pass instead of
# stopping at the first failing crate (so a push surfaces the whole list at once).
clippy *ARGS:
    #!/usr/bin/env bash
    set -euo pipefail
    if [ "{{os()}}" = "macos" ]; then
        # macOS lints the whole workspace (HVF backend included) with default features.
        {{_admit}} {{_cargo}} clippy --workspace --all-targets --keep-going {{ARGS}} -- -D warnings
        exec just --justfile {{justfile()}} lint-host-globals
    fi
    if [ "{{os()}}" = "linux" ]; then
        # Keep production dependency features separate from dependency test targets.
        {{_admit}} {{_cargo}} clippy -p carrick-cli {{_platform_features}} --all-targets --keep-going {{ARGS}} -- -D warnings
        {{_admit}} {{_cargo}} clippy -p carrick-xtask --lib --bins --keep-going {{ARGS}} -- -D warnings
        just --justfile {{justfile()}} clippy-linux {{ARGS}}
        exec just --justfile {{justfile()}} lint-host-globals
    fi
    # Off-macOS: lint carrick-cli + its platform dep-closure (carrick-runtime, the
    # shared x86/aarch64 engines, this host's VMM backend) under the backend feature
    # set, so the kvm/bhyve/nvmm code the macOS gate never sees is linted too. Scoping
    # to -p carrick-cli {{_platform_features}} keeps HVF/macos-defaults out (a root
    # --workspace --features is rejected on a virtual workspace). Also lint
    # carrick-xtask so CI/xtask changes are clippy-gated on Linux.
    {{_admit}} {{_cargo}} clippy -p carrick-cli {{_platform_features}} --all-targets --keep-going {{ARGS}} -- -D warnings
    exec {{_admit}} {{_cargo}} clippy -p carrick-xtask --all-features --all-targets --keep-going {{ARGS}} -- -D warnings

# carrick-runtime's lib unit tests share one process: its EL1 region word,
# test zone binding, first-entry observer and host signal pending sets are
# reached only under `carrick_test_support::HostGlobalsLease` (#3674). This
# pass denies the raw paths listed in `crates/carrick-runtime/lint/host-globals/
# clippy.toml`; clippy resolves each path, so an import or alias is caught.
# The workspace allows `disallowed_methods` (its clippy.toml is a census), so
# this is a separate configuration and a separate pass.
lint-host-globals:
    #!/usr/bin/env bash
    set -euo pipefail
    if [ "{{os()}}" = "macos" ]; then features=""; else features="--no-default-features --features platform-linux"; fi
    CLIPPY_CONF_DIR="{{justfile_directory()}}/crates/carrick-runtime/lint/host-globals" \
        {{_admit}} {{_cargo}} clippy -p carrick-runtime $features --lib --profile test --no-deps -- -D warnings -D clippy::disallowed_methods

# Lint the Linux platform closure, xtask (all features) and x86 CPL0 across all
# targets (`tests/`, `benches/`, `examples/`, unit tests). `_platform_crates`
# derives the `platform-linux` closure from `carrick-cli` and `{{_platform_features}}`;
# `carrick-embed` is linted over `--lib --bins --examples` because its `tests/`
# are macOS `signed-hvf` targets (`tests/el1_sched.rs` calls HVF-only
# `carrick_runtime::trap::alias_retirement_census`).
clippy-linux *ARGS:
    #!/usr/bin/env bash
    set -euo pipefail
    pkgs="$(just --justfile {{justfile()}} _platform_crates | sed -E 's/-p carrick-embed //g')"
    {{_admit}} {{_cargo}} clippy $pkgs -p carrick-x86-cpl0 -p carrick-x86-carrier -p carrick-conformance-next -p carrick-xtask {{_platform_features}} --features carrick-xtask/impact --all-targets --keep-going {{ARGS}} -- -D warnings
    # The CPL0 ring image's own target, with and without its test-support
    # injections. The image build inside carrick-vmm-kvm's build script runs
    # without clippy-driver (#3005), so this pass is that code's lint.
    {{_admit}} {{_cargo}} clippy -p carrick-x86-cpl0 --target x86_64-unknown-none --bins --keep-going {{ARGS}} -- -D warnings
    {{_admit}} {{_cargo}} clippy -p carrick-x86-cpl0 --target x86_64-unknown-none --bins --features test-support --keep-going {{ARGS}} -- -D warnings
    # The EL1 ring image's own target, with and without its allocator test
    # control. The image build inside carrick-el1-image's build script runs
    # without clippy-driver (#3013), so this pass is that code's lint.
    {{_admit}} {{_cargo}} clippy -p carrick-el1-linux --target aarch64-unknown-none-softfloat --bins --keep-going {{ARGS}} -- -D warnings
    {{_admit}} {{_cargo}} clippy -p carrick-el1-linux --target aarch64-unknown-none-softfloat --bins --features allocator-test-control --keep-going {{ARGS}} -- -D warnings
    exec {{_admit}} {{_cargo}} clippy -p carrick-embed {{_platform_features}} --lib --bins --examples --keep-going {{ARGS}} -- -D warnings

# Lint all GitHub Actions workflow files with actionlint.
actionlint *ARGS:
    actionlint {{ARGS}} .github/workflows/*.yml

# Typed-domain semgrep gate: blocks the bug SHAPES the newtypes exist to kill
# (raw wait-set complements, bit=signum masks, host pids in NsPid, hand-numbered
# private syscall numbers, function-local LINUX_* consts, inline errno
# negation). Narrow Semgrep rules plus a checked proc_macro2 token helper deny
# syscall, dynamic lookup, assembly, import aliases, and local host-API
# redeclarations outside exact reviewed boundary modules, including macro token
# groups without hand-lexing comments or literals. The launcher fails closed
# while giving Semgrep a deterministic offline environment and an explicit
# writable log path. The compiler census remains the semantic authority: it
# checks this host's product profiles and reports all other required profiles
# pending; a partial local pass is not matrix completeness.
lint-domains: lint-domains-source
    {{_admit}} {{_xtask}} authority-debt

# Emit exact compiler diagnostics for the selected native host profiles.
# Output is transient; accepted authority identity uses symbolic cohorts only.
authority-discover OUTPUT:
    python3 scripts/migrate/check-host-authority-transitions.py > {{quote(OUTPUT)}}

# Run the same ceiling gate with an explicit BSD compiler target and C sysroot.
authority-check-cross TARGET CC CFLAGS AR:
    {{_admit}} {{_xtask}} authority-debt --cross-target {{quote(TARGET)}} --cross-cc {{quote(CC)}} --cross-cflags={{quote(CFLAGS)}} --cross-ar {{quote(AR)}}

# Host-independent domain checks; live compiler capture runs separately.
lint-domains-source:
    {{_admit}} just --justfile {{justfile()}} _lint-domains-source

[private]
_lint-domains-source:
    ./scripts/lib/test-signed-selection-test.sh
    ./scripts/lib/test-signed-run-test.sh
    # Libtest filters are a union; integration targets run without filters.
    {{_xtask}} test-batch {{_xtask_test_artifacts}} _test-xtask-domain-unit
    {{_xtask}} test-batch {{_xtask_test_artifacts}} _test-xtask-domain-integration
    python3 scripts/conformance/check-next-strategy.py
    ./scripts/closure-assert-vmfree-schedule.sh
    ./scripts/lint-domains.sh
    # The self-tests run FIRST and in the same gate as --check: every one of
    # these scanners keys at least one rule on an exact source PATH, so a crate
    # move can leave a rule matching nothing while --check still exits 0. The
    # self-test fixtures are the only thing that notices (Task 2.9 moved
    # `kernel/crash_capture.rs` into carrick-kernel and the CrashQuorum rule
    # went vacuous under a green `just ci`).
    python3 scripts/migrate/check-task-participant-witnesses.py --self-test
    python3 scripts/migrate/check-mm-authority.py --self-test
    python3 scripts/migrate/test-rust-lexer.py
    python3 scripts/migrate/check-dispatch-lock-authority.py --self-test
    python3 scripts/migrate/check-serial-host-tests.py --self-test
    python3 scripts/migrate/check-pipe-core-boundary.py --self-test
    python3 scripts/migrate/check-address-domains.py --self-test
    # Discovery and structural rules run their negative fixture suites
    # before their production checks. Keep the list named
    # so adding unrelated script tests does not silently change this gate.
    python3 -m unittest scripts/tests/test_host_authority_transitions.py scripts/tests/test_runtime_aborts.py scripts/tests/test_runtime_global_state.py scripts/tests/test_authority_debt_retirement.py scripts/tests/test_authority_dialect.py
    python3 -m unittest scripts/tests/test_conformance_contract_policy.py
    {{_cargo}} run -p carrick-conformance-contract --bin check-contracts -- --root .
    # Resolve every optional/host dependency from the cache prepared before
    # the gate, without turning a registry outage into a source failure.
    {{_cargo}} metadata --locked --all-features --format-version 1 > target/cargo-metadata.json
    # Nested fixture workspaces (fixtures/*/Cargo.lock) sit outside the root
    # workspace, so the --locked gates above never resolve them; without this
    # step lock drift surfaced only at `just fixtures-publish`. No compile, so it
    # costs a lock resolution per fixture.
    ./scripts/check-fixture-lockfiles.sh
    # Every checkout crate a signed fixture reaches is a bundle input; only
    # dependency-free leaf crates may be reached, so kernel-only commits keep
    # the published fixture bundle valid (#891). The closure resolves offline,
    # so check every fixture lock against the already prepared cache. Unset any
    # CI-exported RUSTC_WRAPPER so metadata resolution stays isolated without
    # weakening fixture build policy (#3716).
    {{_xtask}} fixtures fetch
    env -u RUSTC_WRAPPER {{_xtask}} fixtures leaf-closure
    {{_cargo}} run -p carrick-conformance-contract --bin check-personality-boundary -- --root . --metadata-file target/cargo-metadata.json
    python3 -m unittest scripts/tests/test_check_contract_change.py
    # Generic scalar rules here; symbol-bound task rules and mandatory owner
    # discovery run in lint-source's authority-debt --source-only below.
    python3 scripts/migrate/check-task-participant-witnesses.py --check
    python3 scripts/migrate/check-mm-authority.py --check
    python3 scripts/migrate/check-address-domains.py --check
    python3 scripts/migrate/check-host-authority-transitions.py --static
    # Keep scanner self-tests before production checks. All Rust source ratchets
    # (including `retired-tests`, #3681) share the standalone dispatch and run
    # even if an earlier ratchet fails.
    {{_xtask}} lint-source
    python3 scripts/migrate/check-serial-host-tests.py
    python3 scripts/migrate/check-pipe-core-boundary.py



# Dependency license / bans / sources gate (matches CI). Enforces the deny.toml
# allowlist. Install once with `cargo install cargo-deny`.
deny:
    {{_cargo}} deny check licenses bans sources

# Free space must be checked BEFORE a build, not discovered during one.
#
# On 2026-09-04 this container reached 13 GiB free (99.3% used) with no warning:
# 104 agent worktrees had regenerated ~500 GiB of `target/`, and the first symptom
# was builds and guest runs failing for unrelated-looking reasons. A disk that is
# nearly full does not announce itself — it corrupts a link step, truncates a
# conformance log, or makes an HVF guest die somewhere unhelpful, and the hours go
# into debugging the symptom. So this fails CLOSED with a named error, in the same
# spirit as `check-frame-pointers`.
#
# Both thresholds are one APFS container here: `/`, `/System/Volumes/Data`,
# `/Volumes/CaseSensitive` and `/Volumes/carrick` all share the same free pool, so
# checking the repo's own filesystem covers every lane.
#
#   CARRICK_DISK_FLOOR_GIB   hard-fail below this (default 20)
#   CARRICK_DISK_WARN_GIB    warn below this (default 75)
#   CARRICK_DISK_GUARD=0     escape hatch for a deliberate run near the edge

# Fail if free disk is below the floor; warn in the band above it.
# Self-hosted CI runners: before a build, remove this runner's own Cargo target
# dir when its volume is below the floor (cloudmac's per-runner target filled the
# 56 GB volume twice on 2026-11-14/15; cloudmac-ci and cloudmac-ci-2 share it). The
# default floor is 30 GiB: #2387's own run hit ENOSPC in arm-test-list starting from
# 21 GiB free. Never touches another runner's tree.
# It never compiles through the compiler cache (a full disk is what breaks sccache: #2387's
# arm-test-list failed `rustc -vV` through it), and a failed reclaim warns and exits 0, so it
# never fails the job it protects. The prebuilt root-owned xtask is used when it has the command.
ci-reclaim-target:
    #!/usr/bin/env bash
    set -uo pipefail
    floor="${CARRICK_CI_RECLAIM_FLOOR_GIB:-30}"
    x=/usr/local/bin/carrick-xtask
    if [ -x "$x" ] && "$x" ci-reclaim-target --help >/dev/null 2>&1; then
        cmd=("$x")
    else
        cmd=(env -u RUSTC_WRAPPER -u CARGO_BUILD_RUSTC_WRAPPER cargo --locked --config 'build.rustc-wrapper=""' run --locked -p carrick-xtask --)
    fi
    if ! "${cmd[@]}" ci-reclaim-target --floor-gib "$floor"; then
        echo "::warning title=ci-reclaim-target failed::the target reclaim did not run; continuing (see the lines above)"
    fi

check-disk:
    #!/usr/bin/env bash
    set -euo pipefail
    if [ "${CARRICK_DISK_GUARD:-1}" = "0" ]; then
        echo "disk: guard disabled (CARRICK_DISK_GUARD=0)"
        exit 0
    fi
    exec {{_lease_runner}} host-lease --mode gate -- {{_admit}} {{_xtask}} check-disk --floor-gib "${CARRICK_DISK_FLOOR_GIB:-20}" --warn-gib "${CARRICK_DISK_WARN_GIB:-75}"

# Frame pointers must actually reach rustc, or `dtrace`'s `ustack()` silently
# fabricates call stacks (see the rationale in `.cargo/config.toml`). A
# `RUSTFLAGS` environment variable REPLACES `[build] rustflags` wholesale rather
# than appending, so exporting it is the one way to lose them without noticing.
check-frame-pointers:
    #!/usr/bin/env bash
    set -euo pipefail
    if ! grep -q 'force-frame-pointers' .cargo/config.toml; then
        echo "error: .cargo/config.toml no longer sets -C force-frame-pointers" >&2
        echo "       dtrace ustack() cannot walk carrick without it, and it fails" >&2
        echo "       by inventing plausible-looking stacks rather than erroring." >&2
        exit 1
    fi
    if [ -n "${RUSTFLAGS:-}" ] && ! printf '%s' "${RUSTFLAGS}" | grep -q 'force-frame-pointers'; then
        echo "error: RUSTFLAGS is set and omits -C force-frame-pointers" >&2
        echo "       RUSTFLAGS REPLACES [build] rustflags in .cargo/config.toml," >&2
        echo "       so this build would silently drop frame pointers:" >&2
        echo "         RUSTFLAGS=${RUSTFLAGS}" >&2
        echo "       Add -C force-frame-pointers=yes, or unset RUSTFLAGS." >&2
        exit 1
    fi
    echo "frame pointers: enforced"

# Formatting check (matches CI).
fmt-check:
    {{_admit}} {{_cargo}} fmt --all -- --check

# Apply formatting.
fmt:
    {{_admit}} {{_cargo}} fmt --all

# The kernel semantics inner loop: no VM, codesign, or Docker. Full `just test`
# also runs the serial host tests; run it and the signed gates before pushing.
test-kernel *ARGS:
    {{_admit}} {{_cargo}} test -p carrick-fd-core -p carrick-el1-abi --lib {{ARGS}}
    {{_admit}} {{_cargo}} test -p carrick-kernel --lib --features test-support {{ARGS}} -- --skip serial_host
    just --justfile {{justfile()}} test-kernel-semantics {{ARGS}}

# Bounded first-entry, fd, kernel connect/wake, terminal clear and invalidation
# protocols (2 preemptions; focused first-entry races and invalidation use 3). Hosted
# CI runs it in the Linux `loom` job (PRs and merge groups); `just ci` runs
# it locally. Runtime takes the host's platform features (Linux has no HVF).
# Pipe venue lock/wake model waits for N1; see the M2 handoff.
test-loom *ARGS: (test-loom-a ARGS) (test-loom-b ARGS)

test-loom-a *ARGS:
    {{_admit}} {{_xtask}} loom-run _test-loom-a -- {{ARGS}}

# Source selections stay separate so loom-run preserves each feature closure.
# CARRICK_LOOM_TIMEOUT_SECS overrides the default 20-minute per-binary deadline.
[private]
_test-loom-a *ARGS:
    {{_admit}} {{_cargo}} test --locked -p carrick-fd-core --features loom --lib loom_models {{ARGS}}
    {{_admit}} {{_cargo}} test --locked -p carrick-el1-abi --features loom --lib loom_models {{ARGS}}

test-loom-b *ARGS:
    {{_admit}} {{_xtask}} loom-run _test-loom-b -- {{ARGS}}

[private]
_test-loom-b *ARGS:
    {{_admit}} {{_cargo}} test --locked -p carrick-sched-core --features loom --lib loom_models {{ARGS}}
    {{_admit}} {{_cargo}} test --locked -p carrick-kernel --features loom --lib loom_models {{ARGS}}
    {{_admit}} {{_cargo}} test --locked -p carrick-runtime {{_platform_features}} --features loom --lib terminal_clear_loom {{ARGS}}
    {{_admit}} {{_cargo}} test --locked -p carrick-runtime {{_platform_features}} --features loom --lib owner_wait_loom {{ARGS}}
    {{_admit}} {{_cargo}} test --locked -p carrick-core --features loom --lib loom_models {{ARGS}}

# The scripted kernel-semantics suites alone (crates/carrick-kernel-example):
# two-process Linux semantics against the public kernel API with no VMM, no
# codesign, no Docker and no host-specific state, so they run natively on ANY
# host the kernel compiles for. Hosted CI runs this on a Linux aarch64 runner
# (`kernel-linux-native` in .github/workflows/ci.yml) as the fast, independent
# semantics signal beside the macOS job. Measured 2026-09-17 in the lima
# aarch64 VM: 94 tests, 0 failures, ~5 s.
test-kernel-semantics *ARGS:
    {{_admit}} {{_cargo}} test -p carrick-kernel-example --lib --tests {{ARGS}}

# carrick-el1-linux's native-process tests (template, IPC wake, poll) are
# gated off macOS, which refuses their EL1 metadata window, and the macOS
# unit shards were the only ones running this crate, so they never ran.
# `ci.yml` (for PRs in `carrick-el1-linux`'s closure and merge groups) and
# `kernel-runtime.yml` (on `main` pushes and owner dispatch) run them natively
# on Linux aarch64 through `xtask accept --profile el1-native` and receipt the
# result; `el1-native-gate` fails on NEW failures against the receipted
# main ancestor (#1297, #1303).
# Each test runs in its own process (`xtask test-isolated`): the native
# fixtures leak `'static` structures for the life of their process, and one
# process running the whole suite exhausted a 16 GiB runner (#1297).
test-el1-native *ARGS:
    # One invocation runs both sets and fails at the end: as two recipe
    # lines, a failing parallel line stopped just before `serial_host` (#1313).
    {{_admit}} {{_xtask}} test-isolated --package carrick-el1-linux --serial serial_host --cargo-config {{quote(CARRICK_CARGO_CACHE_CONFIG)}} {{ARGS}}

# Host unit/integration tests that do NOT need the HVF runtime or Docker.
test-mm-owner *ARGS:
    {{_admit}} {{_cargo}} test --locked -p carrick-core -p carrick-core-abi --lib
    {{_admit}} {{_cargo}} test --locked -p carrick-core --doc
    {{_admit}} {{_cargo}} test --locked -p carrick-core --test x86_acceleration {{ARGS}}

# Changed crates and reverse dependencies; preserve just test compilation units.
# JOBS limits Cargo compilation parallelism (default 3); test processes run serially.
test-touched BASE:
    {{_admit}} {{_xtask}} test-touched {{quote(BASE)}}

# Host unit/harness tests without HVF guests or Docker. This ordered list is
# the unsharded authority; check-test-shards compares the exact Cargo command
# multiset and per-binary feature sets (including filters, serial threads and
# stack budgets).
test *ARGS: _test-stdio
    #!/usr/bin/env bash
    set -euo pipefail
    just --justfile {{justfile()}} _test-unit-mm-owner {{ARGS}}
    {{_admit}} {{_xtask}} test-batch _test-unit-workspace -- {{ARGS}}
    just --justfile {{justfile()}} _test-unit-model {{ARGS}}
    just --justfile {{justfile()}} _test-unit-x86-carrier {{ARGS}}
    if [ "{{_test_host}}" = "macos" ]; then
        # Integration targets (`tests/*.rs`) are invisible to `--lib --bins`;
        # a test moved out of `src/` used to leave every gate silently. The
        # host-lane selection is DERIVED from Cargo metadata (`test-lanes args --lane host`
        # via `_test-unit-lanes`), and `lint-domains-source` runs `test-lanes check`.
        {{_admit}} {{_xtask}} test-batch _test-unit-lanes -- --exclude-package=carrick-el1-linux {{ARGS}}
        {{_admit}} {{_xtask}} test-batch _test-unit-lanes -- --package=carrick-el1-linux {{ARGS}}
        just --justfile {{justfile()}} _test-unit-cli {{ARGS}}
        just --justfile {{justfile()}} _test-unit-host {{ARGS}}
        just --justfile {{justfile()}} _test-unit-vfs {{ARGS}}
        just --justfile {{justfile()}} _test-unit-kernel {{ARGS}}
        just --justfile {{justfile()}} _test-unit-runtime {{ARGS}}
        just --justfile {{justfile()}} _test-unit-hvf {{ARGS}}
    else
        just --justfile {{justfile()}} _test-unit-cli {{ARGS}}
        just --justfile {{justfile()}} _test-unit-host {{ARGS}}
        just --justfile {{justfile()}} _test-unit-kernel {{ARGS}}
        just --justfile {{justfile()}} _test-unit-runtime {{ARGS}}
        {{_admit}} {{_xtask}} test-batch _test-unit-lanes -- --exclude-package=carrick-el1-linux {{ARGS}}
        {{_admit}} {{_xtask}} test-batch _test-unit-lanes -- --package=carrick-el1-linux {{ARGS}}
    fi

# Unit groups are whole Cargo selections: newly added tests stay selected.
test-shard-a *ARGS: _test-stdio
    {{_admit}} {{_xtask}} test-batch _test-unit-lanes -- --exclude-package=carrick-el1-linux {{ARGS}}

# The workspace batch is the largest selection. Give it its own runner
# with the small model group, and keep each Cargo invocation intact.
test-shard-b *ARGS: _test-stdio
    {{_admit}} {{_xtask}} test-batch _test-unit-workspace -- {{ARGS}}
    just --justfile {{justfile()}} _test-unit-model {{ARGS}}
    just --justfile {{justfile()}} _test-unit-x86-carrier {{ARGS}}

test-shard-c *ARGS: _test-stdio
    just --justfile {{justfile()}} _test-unit-mm-owner {{ARGS}}
    # EL1 production-routing witnesses must not inherit kernel-example's or
    # runtime's carrick-el1-linux/host-test feature. Keep their original package selection.
    {{_admit}} {{_xtask}} test-batch _test-unit-lanes -- --package=carrick-el1-linux {{ARGS}}
    just --justfile {{justfile()}} _test-unit-kernel {{ARGS}}

test-shard-d *ARGS: _test-stdio
    just --justfile {{justfile()}} _test-unit-cli {{ARGS}}
    just --justfile {{justfile()}} _test-unit-host {{ARGS}}
    just --justfile {{justfile()}} _test-unit-vfs {{ARGS}}
    just --justfile {{justfile()}} _test-unit-runtime {{ARGS}}
    just --justfile {{justfile()}} _test-unit-hvf {{ARGS}}

# The protocol model harness (#3061, `crates/carrick-model`): its explorer,
# ledger and known answers. It is only a dev-dependency of the crates whose
# models use it, so `_platform_crates` (derived from carrick-cli's tree) never
# selects it. Both feature sets: the `no_std` core and the `std` adapters.
[private]
_test-unit-model *ARGS:
    {{_admit}} {{_cargo}} test --locked -p carrick-model --lib {{ARGS}}
    {{_admit}} {{_cargo}} test --locked -p carrick-model --features std --lib {{ARGS}}

# The x86 CPL0 carrier (#3644, `crates/carrick-x86-carrier`): it is built into
# the bare-metal CPL0 image rather than linked into `carrick-cli`, so
# `_platform_crates` never selects it off-macOS. Its host-testable arithmetic
# (`table_admission`) runs here in the host unit lane.
[private]
_test-unit-x86-carrier *ARGS:
    {{_admit}} {{_cargo}} test --locked -p carrick-x86-carrier --lib {{ARGS}}

# Run carrick-xtask unit and CI gate tests on Linux so ci-xtask changes are verified even when macos=false.
test-xtask *ARGS:
    {{_admit}} {{_xtask}} test-batch {{_xtask_test_artifacts}} _test-xtask -- {{ARGS}}

[private]
_test-xtask *ARGS:
    {{_cargo}} test --locked -p carrick-xtask --all-features --lib --bins --test build_cache --test host_lease --test fixtures --test test_batch --test loom_run --test ci_cache --test ci_changes --test ci_receipt --test signed_receipt --test signed_gate_fixtures --test smoke_signed --test ci_scaler --test ci_scaler_hook --test ci_scaler_mac --test commit_trailers --test cli --test claims --test workorder --test neutral_debt {{ARGS}} -- --skip serial_host
    env RUST_TEST_THREADS=1 {{_cargo}} test --locked -p carrick-xtask --all-features --lib --bins --test build_cache --test host_lease --test fixtures --test test_batch --test loom_run --test ci_cache --test ci_changes --test ci_receipt --test signed_receipt --test signed_gate_fixtures --test smoke_signed --test ci_scaler --test ci_scaler_hook --test ci_scaler_mac --test commit_trailers --test cli --test claims --test workorder --test neutral_debt {{ARGS}} serial_host

# Fail on missing, duplicate or changed selections or per-binary features, plus missing workflow jobs.
check-test-shards:
    {{_xtask}} test-batch {{_xtask_test_artifacts}} _test-xtask-shards
    {{_xtask}} check-test-shards

# Compile the exact union used by all hosted Linux xtask test consumers.
ci-build-xtask-tests:
    {{_admit}} {{_xtask}} test-batch --export target/xtask-tests.tar.gz _test-xtask-ci

[private]
_test-xtask-ci: _test-xtask _test-xtask-shards _test-xtask-domain-unit _test-xtask-domain-integration

[private]
_test-xtask-shards:
    {{_cargo}} test --locked -p carrick-xtask --all-features --test test_shards

[private]
_test-xtask-domain-unit:
    {{_cargo}} test --locked -p carrick-xtask --all-features --lib -- terminal_custody copyout_debt guest_copy_debt fixture_leaf_closure trusted_steps retired_gate neutral_debt

[private]
_test-xtask-domain-integration:
    {{_cargo}} test --locked -p carrick-xtask --all-features --test probe_coverage --test authority_debt --test trusted_steps --test retired_gate

# The fallback fixture makes sccache unavailable itself, independently of CI setup.
check-build-cache:
    {{_xtask}} test-batch {{_xtask_test_artifacts}} _test-xtask-build-cache

[private]
_test-xtask-build-cache:
    {{_cargo}} test --locked -p carrick-xtask --all-features --test build_cache

[private]
_test-stdio:
    python3 -c 'import fcntl, os; [fcntl.fcntl(fd, fcntl.F_SETFL, fcntl.fcntl(fd, fcntl.F_GETFL) & ~os.O_NONBLOCK) for fd in (0, 1, 2)]' 2>/dev/null || true
    ulimit -n 65536 2>/dev/null || ulimit -n "$(ulimit -Hn)" 2>/dev/null || true

[private]
_test-unit-mm-owner *ARGS:
    # The workspace lib/bin selection does not execute these doctests.
    {{_admit}} {{_cargo}} test --locked -p carrick-personality-linux --doc NativePendingCustody
    {{_admit}} {{_cargo}} test -p carrick-el1-linux --doc mm_portal
    {{_admit}} {{_cargo}} test -p carrick-aarch64 --doc
    # Shared owner witnesses and X1 use host-owned descriptors; no VM/Docker.
    just --justfile {{justfile()}} test-mm-owner {{ARGS}}

[private]
_test-unit-workspace *ARGS:
    #!/usr/bin/env bash
    set -euo pipefail
    if [ "{{_test_host}}" = "macos" ]; then
        # Runtime tests exercise process-wide signal dispositions, custom-x18
        # transitions, and fork from the test harness. Running those cases on
        # parallel harness threads lets one oracle's temporary process state
        # corrupt another; keep the other workspace crates parallel and give
        # carrick-runtime a serial test process with identical coverage.
        # `--bins` is load-bearing, not tidiness: it exercises bin targets in
        # the included workspace crates that would be skipped by `--lib` alone.
        # Note: `carrick-cli` is excluded from this command and run separately
        # below with serialized execution and an explicit 8 MiB stack budget.
        # NOT added: carrick-cli's `tests/` integration targets. `cli.rs` and
        # `fs_backend_flag.rs` drive the cargo-built binary via assert_cmd and
        # run no guest (adding `--test cli --test fs_backend_flag` here is a
        # follow-up; the recipe body is unchanged in this commit). The others
        # (`conformance.rs`, `perf_runner.rs`, `trace_profile.rs`) shell out to the
        # SIGNED `target/release/carrick` and run real guests or dtrace. This recipe
        # is defined as the tests that do NOT need the HVF runtime or Docker;
        # those belong to a guest-capable lane (`just conformance*`,
        # `cargo test -p carrick-cli --test <name>`).
        # `serial_host` tests in this batch (carrick-el1's process-global
        # signal-checkpoint fast path, for one) read state other tests mutate:
        # run them in a serial pass after the parallel one, as off-macOS does.
        {{_admit}} {{_cargo}} test --workspace --exclude carrick-runtime --exclude carrick-kernel --exclude carrick-cli --exclude carrick-host --exclude carrick-vfs --exclude carrick-vmm-hvf --lib --bins {{ARGS}} -- --skip serial_host
        env RUST_TEST_THREADS=1 {{_admit}} {{_cargo}} test --workspace --exclude carrick-runtime --exclude carrick-kernel --exclude carrick-cli --exclude carrick-host --exclude carrick-vfs --exclude carrick-vmm-hvf --lib --bins {{ARGS}} serial_host
    else
        # Off-macOS: run the lib tests of THIS host's own crates only (-p list from
        # _platform_crates) under the backend feature set — `--workspace --lib` would
        # pull in carrick-vmm-hvf + the macos-default features and fail to compile.
        # CLI/runtime/host have the same process-global state on every host; keep
        # their complete test processes serial, as above. The remaining package
        # selection still comes from the platform closure, including all its bins.
        pkgs="$(just --justfile {{justfile()}} _platform_crates | sed -E 's/-p carrick-(cli|runtime|host) //g')"
        # Runtime's self dev-dependency previously enabled these test doubles for
        # the whole selection. Keep them explicit when its test target is separate.
        {{_admit}} {{_cargo}} test $pkgs {{_platform_features}} --features carrick-kernel/test-support,carrick-vfs/test-support --lib --bins {{ARGS}} -- --skip serial_host
        env RUST_TEST_THREADS=1 {{_admit}} {{_cargo}} test $pkgs {{_platform_features}} --features carrick-kernel/test-support,carrick-vfs/test-support --lib --bins {{ARGS}} serial_host
    fi

[private]
_test-unit-lanes FILTER="" *ARGS:
    #!/usr/bin/env bash
    set -euo pipefail
    if [ "{{_test_host}}" = "macos" ]; then
        # Integration targets (`tests/*.rs`) are invisible to `--lib --bins`;
        # a test moved out of `src/` used to leave every gate silently. The
        # host-lane selection is DERIVED from Cargo metadata: every test target
        # not declared in another lane under `[package.metadata.carrick.test-lanes]`
        # (carrick-xtask `test_lanes.rs`) runs here, and `lint-domains-source`
        # runs `test-lanes check`, which fails on any target no gate runs.
        selections="$({{_admit}} {{_xtask}} test-lanes args --lane host {{FILTER}})"
        # Every selection runs; the recipe fails after the last one, naming each red.
        red=()
        while IFS= read -r selection; do
            [ -n "$selection" ] || continue
            {{_admit}} {{_cargo}} test --no-fail-fast $selection {{ARGS}} -- --skip serial_host </dev/null || red+=("$selection")
            env RUST_TEST_THREADS=1 {{_admit}} {{_cargo}} test --no-fail-fast $selection {{ARGS}} serial_host </dev/null || red+=("$selection (serial_host)")
        done <<< "$selections"
        if [ "${#red[@]}" -ne 0 ]; then
            printf 'test: red host-lane selection: %s\n' "${red[@]}" >&2
            exit 1
        fi
    else
        # Derived host-lane integration targets, as on macOS; packages whose
        # default features select platform-macos get this host's backend features.
        selections="$({{_admit}} {{_xtask}} test-lanes args --lane host {{FILTER}} --platform-features "{{_platform_features}}")"
        # Every selection runs; the recipe fails after the last one, naming each red.
        red=()
        while IFS= read -r selection; do
            [ -n "$selection" ] || continue
            {{_admit}} {{_cargo}} test --no-fail-fast $selection {{ARGS}} -- --skip serial_host </dev/null || red+=("$selection")
            env RUST_TEST_THREADS=1 {{_admit}} {{_cargo}} test --no-fail-fast $selection {{ARGS}} serial_host </dev/null || red+=("$selection (serial_host)")
        done <<< "$selections"
        if [ "${#red[@]}" -ne 0 ]; then
            printf 'test: red host-lane selection: %s\n' "${red[@]}" >&2
            exit 1
        fi
    fi

[private]
_test-unit-cli *ARGS:
    #!/usr/bin/env bash
    set -euo pipefail
    if [ "{{_test_host}}" = "macos" ]; then
        # The authenticated jit-shape builders/parsers have measured >1 MiB
        # debug frames. Several tests need two in one body; libtest's ~2 MiB
        # default has repeatedly been tipped over by unrelated additions. Keep
        # the explicit 8 MiB budget already used by their bounded-stack tests,
        # scoped to the bin-only CLI test process rather than every workspace
        # crate (see `test(debug): bound the jit-shape publication test's stack`).
        # carrick-cli includes tests that fork and mutate process-wide env vars
        # (e.g. supervisor_perf), so serialize test execution to avoid host fork races.
        env RUST_MIN_STACK=8388608 RUST_TEST_THREADS=1 {{_admit}} {{_cargo}} test -p carrick-cli --bin carrick {{ARGS}}
    else
        env RUST_MIN_STACK=8388608 RUST_TEST_THREADS=1 {{_admit}} {{_cargo}} test -p carrick-cli {{_platform_features}} --bin carrick {{ARGS}}
    fi

[private]
_test-unit-host *ARGS:
    #!/usr/bin/env bash
    set -euo pipefail
    if [ "{{_test_host}}" = "macos" ]; then
        # carrick-host needs the same serial treatment, for the same reason and
        # one more. Its `guest_cpu` tests `libc::fork()` from the harness and
        # drive a real SIGSTOP/waitpid handshake with the child; its
        # `ulock::imp::reexec_tests` fork too. `guest_cpu`'s own `TEST_LOCK`
        # cannot cover that: wait/reap is PROCESS-wide, so a fork test in
        # another module is free to observe or reap a child `guest_cpu` is
        # mid-handshake with, and the rightful parent then blocks forever on a
        # stop that was already consumed. Observed on 2026-08-16: four
        # `guest_cpu` cases sat >11 minutes at 0% CPU with the forked child
        # parked in `raise(SIGSTOP)` (`guest_cpu.rs:1672`) and the run only
        # completed after a debugger attach resumed it — an indefinite gate
        # hang, not a slow test.
        env RUST_TEST_THREADS=1 {{_admit}} {{_cargo}} test -p carrick-host --lib {{ARGS}}
    else
        env RUST_TEST_THREADS=1 {{_admit}} {{_cargo}} test -p carrick-host --lib {{ARGS}}
    fi

[private]
_test-unit-vfs *ARGS:
    #!/usr/bin/env bash
    set -euo pipefail
    if [ "{{_test_host}}" = "macos" ]; then
        # Parallel cache churn previously measured 47 host opens against an
        # expected 15; exact budgets and process-wide state stay serial.
        # carrick-vfs runs parallel tests with --skip serial_host, followed by
        # its process-global and budget tests serially under RUST_TEST_THREADS=1.
        {{_admit}} {{_cargo}} test -p carrick-vfs --lib {{ARGS}} -- --skip serial_host
        env RUST_TEST_THREADS=1 {{_admit}} {{_cargo}} test -p carrick-vfs --lib {{ARGS}} serial_host
    else
        : # This selection is already in the portable workspace group.
    fi

[private]
_test-unit-kernel *ARGS:
    #!/usr/bin/env bash
    set -euo pipefail
    if [ "{{_test_host}}" = "macos" ]; then
        # carrick-kernel runs parallel tests with --skip serial_host, followed by
        # its harness-fork and shared-state tests serially under RUST_TEST_THREADS=1.
        {{_admit}} {{_cargo}} test -p carrick-kernel --lib --features test-support {{ARGS}} -- --skip serial_host
        env RUST_TEST_THREADS=1 {{_admit}} {{_cargo}} test -p carrick-kernel --lib --features test-support {{ARGS}} serial_host
    else
        : # This selection is already in the portable workspace group.
    fi
    # The signed-witness control (#695) has VM-free tests of its own; they
    # need the feature the product never selects, and share the handback
    # publisher, so they run serially on every host.
    env RUST_TEST_THREADS=1 {{_admit}} {{_cargo}} test -p carrick-kernel --lib --features deferred-capture-test-control {{ARGS}} deferred_capture_control
    # The workspace lib/bin selection does not execute doctests; run them here
    # so compile-fail seals (e.g. CorePublication / CoreReceipt) stay enforced in CI.
    {{_admit}} {{_cargo}} test -p carrick-kernel --doc

[private]
_test-unit-runtime *ARGS:
    #!/usr/bin/env bash
    set -euo pipefail
    if [ "{{_test_host}}" = "macos" ]; then
        # Runtime's test injections are fixture-owned, but carrier/prepare tests
        # still share process-wide VM lifecycle windows. Artifact/preemption
        # tests mutate env, signal tests fork/reap host children, and owner-boundary
        # tests probe closed fd numbers. Stage-1 rollback tests assert reuse from
        # the process-wide root-slot pool. Keep the crate serial for these reasons.
        env RUST_TEST_THREADS=1 {{_admit}} {{_cargo}} test -p carrick-runtime --lib {{ARGS}}
        # The VM-free HVF trap surface (capabilities, mapping plan, ESR
        # decoders, EL1 vector layout). Its VM-booting half is the signed
        # `just test-hvf-trap-engine`; this target must never reach hv_vm_create.
        {{_admit}} {{_cargo}} test -p carrick-runtime --test trap_hvf {{ARGS}}
    else
        # Runtime still has process-wide carrier lifecycle, root-slot pool, env and
        # host-fork tests; fixture-owned injections alone do not make it parallel-safe.
        env RUST_TEST_THREADS=1 {{_admit}} {{_cargo}} test -p carrick-runtime {{_platform_features}} --lib {{ARGS}}
    fi

[private]
_test-unit-hvf *ARGS:
    #!/usr/bin/env bash
    set -euo pipefail
    if [ "{{_test_host}}" = "macos" ]; then
        # carrick-vmm-hvf is serial for a THIRD reason, and it is structural
        # rather than a test-hygiene lapse: the carrier is process-global by
        # design, so its alias registry, replay mappings, global-frame owner
        # table and IPA allocator are one carrier's worth of state shared by
        # every test in the process. Two tests on different harness threads
        # therefore see each other's rows -- one clearing the alias registry
        # makes another's `alias_backing_is_live` false -- and the loser fails.
        # Measured: ~1 in 6 parallel runs failed, in a DIFFERENT test each
        # time; serializing the 35 tests that name the alias registry on a
        # shared lock made it WORSE (9 of 15), because it only re-ordered the
        # interleavings and exposed the frame-owner and custody registries
        # too. Serial: 0 of 8. A per-registry lock would have to cover every
        # carrier global to work, which is what one test process already is.
        env RUST_TEST_THREADS=1 {{_admit}} {{_cargo}} test -p carrick-vmm-hvf --lib {{ARGS}}
    else
        : # Not part of the portable unsharded selection.
    fi


# The KVM tests that count instructions (#3642), by exact name. They need a
# hardware instruction counter, which GitHub's hosted KVM runner does not have:
# perf_event_open answers ENOENT there (#4336). This is the only list of them,
# so the tests `CARRICK_KVM_COUNTER_TESTS=0 just test-kvm` leaves out are always
# the ones `just test-kvm-counter` runs.
_kvm_counter_tests := "mounted_static_x86_child_socket_wake_stays_within_its_overhead_budget overhead_budget::tests::a_live_run_is_timed_and_counted_by_line"

# Refuse any host but Linux x86_64 with a usable /dev/kvm.
[private]
_kvm-host recipe:
    #!/usr/bin/env bash
    set -euo pipefail
    if [ "{{os()}}" != "linux" ] || [ "{{arch()}}" != "x86_64" ]; then
        echo "{{recipe}}: needs Linux x86_64 with /dev/kvm (this host: {{os()}}/{{arch()}})" >&2
        exit 1
    fi
    if ! { [ -c /dev/kvm ] && [ -r /dev/kvm ] && [ -w /dev/kvm ]; }; then
        echo "{{recipe}}: /dev/kvm is missing or not read/write for $(id -un)" >&2
        exit 1
    fi

# Every KVM-lane test target (`kvm` in `[package.metadata.carrick.test-lanes]`,
# derived by `carrick-xtask test-lanes`), plus carrick-vmm-kvm's own lib/bin
# tests and carrick-x86-cpl0-host's lib tests. Linux x86_64 with a usable /dev/kvm only: the recipe refuses anywhere
# else, and exports CARRICK_REQUIRE_KVM=1 so a test that would skip on a
# missing device or fixture fails instead. Run by `just accept --profile
# kvm` and the KVM job in kernel-runtime.yml (merge queue).
# CARRICK_KVM_COUNTER_TESTS=0 leaves out `_kvm_counter_tests`, and says so: only
# for a host with no instruction counter. The Willow KVM lane
# (kernel-runtime.yml) runs the whole set on every landing.
[positional-arguments]
test-kvm *ARGS: (_kvm-host "test-kvm")
    #!/usr/bin/env bash
    set -euo pipefail
    left_out=()
    if [ "${CARRICK_KVM_COUNTER_TESTS:-}" = 0 ]; then
        for name in {{_kvm_counter_tests}}; do
            echo "test-kvm: CARRICK_KVM_COUNTER_TESTS=0 leaves out $name (the Willow KVM lane runs it on every landing)" >&2
            left_out+=(--skip "$name")
        done
    fi
    export CARRICK_REQUIRE_KVM=1
    export CARRICK_VCPU=hardware
    # x86_kvm_run's musl hello case runs this static musl fixture (needs the
    # x86_64-unknown-linux-musl target; see docs/perf-results/2026-10-04-x86-kvm-lane-health.md).
    RUSTFLAGS='-C linker=rust-lld -C linker-flavor=ld.lld -C relocation-model=static -C link-arg=--no-pie' \
        {{_cargo}} build --release \
        --manifest-path crates/carrick-vmm-bhyve/fixtures/hello-x86_64/Cargo.toml \
        --target x86_64-unknown-linux-musl
    red=()
    {{_admit}} {{_cargo}} test --locked --no-fail-fast -p carrick-vmm-soft --lib "$@" || red+=("-p carrick-vmm-soft --lib")
    {{_admit}} {{_cargo}} test --locked --no-fail-fast -p carrick-vmm-soft --test soft_hello "$@" -- \
        production_ring_runs_musl_hello_to_exit_on_soft_cpu --exact --ignored || red+=("-p carrick-vmm-soft --test soft_hello")
    {{_admit}} {{_cargo}} test --locked --no-fail-fast -p carrick-vmm-kvm --lib --bins "$@" || red+=("-p carrick-vmm-kvm --lib --bins")
    # The x86 CPL0 host coordinator is Linux-only and its CPU/coordinator
    # modules are x86_64-only, so its VM-free lib tests run here, not in macOS
    # `just test` where the crate compiles empty (`test-lanes check` enforces it).
    {{_admit}} {{_cargo}} test --locked --no-fail-fast -p carrick-x86-cpl0-host --lib "$@" || red+=("-p carrick-x86-cpl0-host --lib")
    selections="$({{_admit}} {{_xtask}} test-lanes args --lane kvm --platform-features "{{_platform_features}}")"
    # A test-name filter, when supplied, precedes any Cargo flags.
    serial_filter=""
    serial_args=("$@")
    if [[ -n "${1:-}" && "$1" != -* ]]; then
        serial_filter=$1
        serial_args=("${@:2}")
    fi
    while IFS= read -r selection; do
        [ -n "$selection" ] || continue
        {{_admit}} {{_cargo}} test --locked --no-fail-fast $selection "$@" -- --skip serial_host "${left_out[@]}" </dev/null || red+=("$selection")
        bash scripts/ci/run-kvm-serial.sh "$serial_filter" \
            env RUST_TEST_THREADS=1 {{_admit}} {{_cargo}} test --locked --no-fail-fast $selection "${serial_args[@]}" \
            </dev/null || red+=("$selection (serial_host)")
    done <<< "$selections"
    if [ "${#red[@]}" -ne 0 ]; then
        printf 'test-kvm: red kvm-lane selection: %s\n' "${red[@]}" >&2
        exit 1
    fi

# The KVM tests that need a hardware instruction counter, and only those (#4336),
# to run by hand. The Willow KVM lane runs them as part of `just test-kvm`.
# A host that cannot count fails them. A name that matches no test fails here,
# before anything runs, so a rename cannot empty the gate.
test-kvm-counter: (_kvm-host "test-kvm-counter")
    #!/usr/bin/env bash
    set -euo pipefail
    export CARRICK_REQUIRE_KVM=1
    export CARRICK_VCPU=hardware
    tests=({{_kvm_counter_tests}})
    counter_tests=({{_admit}} {{_cargo}} test --locked -p carrick-cli {{_platform_features}} --test x86_kvm_run -- --exact "${tests[@]}")
    listing=$("${counter_tests[@]}" --list)
    for name in "${tests[@]}"; do
        if ! grep -Fxq "$name: test" <<< "$listing"; then
            echo "test-kvm-counter: no test named $name in x86_kvm_run" >&2
            exit 1
        fi
    done
    "${counter_tests[@]}"

# Soft x86_64 CPU lane (Linux x86_64, no /dev/kvm required): runs the soft-x86
# lane tests and the production CLI x86_kvm_run suite under CARRICK_VCPU=soft.
test-soft-x86 *ARGS:
    #!/usr/bin/env bash
    set -euo pipefail
    if [ "{{os()}}" != "linux" ] || [ "{{arch()}}" != "x86_64" ]; then
        echo "test-soft-x86: needs Linux x86_64 (this host: {{os()}}/{{arch()}})" >&2
        exit 1
    fi
    export CARRICK_VCPU=soft
    selections="$({{_admit}} {{_xtask}} test-lanes args --lane soft-x86 --platform-features "{{_platform_features}}")"
    red=()
    while IFS= read -r selection; do
        [ -n "$selection" ] || continue
        {{_admit}} {{_cargo}} test --release --locked --no-fail-fast $selection "$@" </dev/null || red+=("$selection")
    done <<< "$selections"
    # Skip the KVM-only rows under CARRICK_VCPU=soft so they never report a
    # trivial `ok` alongside their ignored soft twins (`..._on_soft_x86`:
    # #3778 exit_group beside readers, #3828 itimer on-time), or a budget that
    # is KVM's alone (#3642).
    {{_admit}} {{_cargo}} test --release --locked --no-fail-fast -p carrick-cli {{_platform_features}} --test x86_kvm_run "$@" -- --skip serial_host --skip mounted_static_x86_exit_group_beside_host_file_readers_reports_its_status_on_kvm --skip mounted_static_x86_itimer_real_due_on_time_in_every_state_on_kvm --skip mounted_static_x86_child_socket_wake_stays_within_its_overhead_budget </dev/null || red+=("x86_kvm_run")
    env RUST_TEST_THREADS=1 {{_admit}} {{_cargo}} test --release --locked --no-fail-fast -p carrick-cli {{_platform_features}} --test x86_kvm_run "$@" serial_host </dev/null || red+=("x86_kvm_run (serial_host)")
    if [ "${#red[@]}" -ne 0 ]; then
        printf 'test-soft-x86: red soft-x86 selection: %s\n' "${red[@]}" >&2
        exit 1
    fi

# Print the production guest image for the runtime and removal witnesses.
# Its inner el1-image profile is independent of the host test profile.
[private]
_soft-a64-el1 logs:
    #!/usr/bin/env bash
    set -euo pipefail
    logs={{quote(logs)}}
    mkdir -p "$logs"
    # Other feature sets can leave an older image in a sibling build
    # directory. Use this invocation's OUT_DIR, as in a64-census-gate.
    {{_admit}} {{_cargo}} build --locked -p carrick-el1-image --message-format=json-render-diagnostics \
        > "$logs/el1-build.json" 2> "$logs/el1-build.log" || {
        cat "$logs/el1-build.log" >&2; echo "soft-a64-el1: EL1 image build failed" >&2; exit 1; }
    out=$(jq -er 'select(.reason == "build-script-executed" and (.package_id | contains("carrick-el1-image"))) | .out_dir' "$logs/el1-build.json")
    elf="$out/el1-target/aarch64-unknown-none-softfloat/el1-image/carrick-el1"
    [ -s "$elf" ] || { echo "soft-a64-el1: production EL1 ELF not found" >&2; exit 1; }
    sha256sum "$elf" > "$logs/el1.sha256"
    printf '%s\n' "$elf"

# Soft AArch64 runtime/CLI lane (Linux arm64 only, #3711): builds the
# production EL1 image, then runs carrick-runtime's lib tests (dev profile so
# unit-test debug_assert! stays active on the shared executor and wait routing)
# and every `soft-a64` lane target (`[package.metadata.carrick.test-lanes]`,
# e.g. carrick-cli's a64_soft_run) built with `--release` under CARRICK_VCPU=soft.
# The lane builds carrick optimized (matching test-soft-x86, nightly suites and
# production; full debuginfo and overflow-checks stay on, no strip, no lld) per
# the #4189 owner decision (2026-12-21); unoptimized dev builds still hang on
# Go math/big TestAddVV (#4171). GitHub's hosted arm64 runner runs it through
# `soft-a64-dispatch.yml` (`suite: runtime`), so lanes and CI use one command.
#   just test-soft-a64-runtime [FILTER]   FILTER: one libtest name filter
#   CARRICK_SOFT_A64_FEATURES  extra carrick-runtime features (comma list)
#   CARRICK_SOFT_A64_TESTS     `lib` and/or soft-a64 lane target names (comma
#                              list; default: all). Names outside the lane are
#                              refused; both must match ^[a-z0-9_,-]+$.
#   CARRICK_SOFT_A64_LOG_DIR   per-step logs (default target/soft-a64-runtime)
# With a FILTER, a run whose filter matched no test at all is red.
[positional-arguments]
test-soft-a64-runtime *ARGS:
    #!/usr/bin/env bash
    set -euo pipefail
    if [ "{{os()}}" != "linux" ] || [ "{{arch()}}" != "aarch64" ]; then
        echo "test-soft-a64-runtime: needs Linux arm64 (this host: {{os()}}/{{arch()}}); dispatch soft-a64-dispatch.yml with suite=runtime" >&2
        exit 1
    fi
    if [ "$#" -gt 1 ]; then
        echo "test-soft-a64-runtime: at most one FILTER argument (got $#)" >&2
        exit 2
    fi
    filter="${1:-}"
    case "$filter" in
        -*) echo "test-soft-a64-runtime: FILTER may not start with '-': $filter" >&2; exit 2 ;;
    esac
    name_re='^[a-z0-9_,-]+$'
    features="${CARRICK_SOFT_A64_FEATURES:-}"
    tests="${CARRICK_SOFT_A64_TESTS:-}"
    for pair in "CARRICK_SOFT_A64_FEATURES=$features" "CARRICK_SOFT_A64_TESTS=$tests"; do
        value="${pair#*=}"
        if [ -n "$value" ] && ! [[ "$value" =~ $name_re ]]; then
            echo "test-soft-a64-runtime: ${pair%%=*} must match $name_re: $value" >&2
            exit 2
        fi
    done
    runtime_features="platform-linux,syscall-shim,test-support,carrier-pool-test-control${features:+,$features}"
    logs="${CARRICK_SOFT_A64_LOG_DIR:-${CARGO_TARGET_DIR:-target}/soft-a64-runtime}"
    mkdir -p "$logs"
    # Every soft-a64 lane target, one `-p <pkg> --test <t>... [features]` line
    # per package; a named target must be one of them.
    selections="$({{_admit}} {{_xtask}} test-lanes args --lane soft-a64 --platform-features "{{_platform_features}}")"
    run_lib=1
    if [ -n "$tests" ]; then
        run_lib=0
        wanted=()
        IFS=',' read -r -a names <<< "$tests"
        for name in "${names[@]}"; do
            [ -n "$name" ] || continue
            if [ "$name" = lib ]; then run_lib=1; continue; fi
            if ! grep -q -- "--test $name\( \|$\)" <<< "$selections"; then
                echo "test-soft-a64-runtime: '$name' is not a soft-a64 lane test target" >&2
                exit 2
            fi
            wanted+=("$name")
        done
        filtered=""
        while IFS= read -r selection; do
            [ -n "$selection" ] || continue
            read -r -a words <<< "$selection"
            line="${words[0]} ${words[1]}"
            keep=0
            for ((i = 2; i < ${#words[@]}; i++)); do
                if [ "${words[i]}" = --test ]; then
                    i=$((i + 1))
                    for name in "${wanted[@]+"${wanted[@]}"}"; do
                        [ "${words[i]}" = "$name" ] && { line+=" --test $name"; keep=1; }
                    done
                else
                    line+=" ${words[i]}"
                fi
            done
            [ "$keep" -eq 0 ] || filtered+="$line"$'\n'
        done <<< "$selections"
        selections="$filtered"
    fi
    filter_args=()
    [ -z "$filter" ] || filter_args=("$filter")
    CARRICK_A64_ELF=$(just --justfile {{justfile()}} _soft-a64-el1 "$logs")
    export CARRICK_A64_ELF
    export CARRICK_VCPU=soft
    echo "test-soft-a64-runtime: CARRICK_A64_ELF=$CARRICK_A64_ELF"
    red=()
    logs_run=()
    if [ "$run_lib" -eq 1 ]; then
        log="$logs/runtime-lib.log"
        logs_run+=("$log")
        {{_admit}} {{_cargo}} test --locked --no-fail-fast -p carrick-runtime --lib \
            --no-default-features --features "$runtime_features" \
            -- "${filter_args[@]+"${filter_args[@]}"}" </dev/null > "$log" 2>&1 || red+=("carrick-runtime --lib")
        cat "$log"
    fi
    n=0
    while IFS= read -r selection; do
        [ -n "$selection" ] || continue
        n=$((n + 1))
        log="$logs/lane-$n.log"
        logs_run+=("$log")
        echo "test-soft-a64-runtime: --release $selection"
        {{_admit}} {{_cargo}} test --release --locked --no-fail-fast $selection \
            -- "${filter_args[@]+"${filter_args[@]}"}" </dev/null > "$log" 2>&1 || red+=("$selection")
        cat "$log"
    done <<< "$selections"
    if [ "${#red[@]}" -ne 0 ]; then
        printf 'test-soft-a64-runtime: red: %s\n' "${red[@]}" >&2
        exit 1
    fi
    if [ "${#logs_run[@]}" -eq 0 ]; then
        echo "test-soft-a64-runtime: nothing selected" >&2
        exit 1
    fi
    if [ -n "$filter" ]; then
        passed=$(cat "${logs_run[@]}" | sed -n 's/^test result: ok\. \([0-9]*\) passed.*/\1/p' | awk '{s += $1} END {print s + 0}')
        if [ "$passed" -eq 0 ]; then
            echo "test-soft-a64-runtime: filter '$filter' matched no test" >&2
            exit 1
        fi
        echo "test-soft-a64-runtime: $passed test(s) passed for filter '$filter'"
    fi

# Rustdoc gate: broken intra-doc links / unclosed-tag lints fail the build (matches CI).
doc *ARGS:
    #!/usr/bin/env bash
    set -euo pipefail
    if [ "{{os()}}" = "macos" ]; then
        # macOS documents every workspace crate (HVF backend included).
        exec env RUSTDOCFLAGS="-D warnings" {{_admit}} {{_cargo}} doc --workspace --no-deps --document-private-items {{ARGS}}
    fi
    # Off-macOS: document THIS host's own crates explicitly (-p list from
    # _platform_crates) under the backend feature set. The explicit -p list is
    # load-bearing: with only `-p carrick-cli … --no-deps`, rustdoc checks but does
    # NOT run on the backend crates, so broken intra-doc links in carrick-vmm-kvm/
    # bhyve/nvmm (cfg'd-empty on macOS, so the macOS gate never sees them) slip
    # through. --no-deps still keeps -D warnings off EXTERNAL crates.
    pkgs="$(just --justfile {{justfile()}} _platform_crates)"
    exec env RUSTDOCFLAGS="-D warnings" {{_admit}} {{_cargo}} doc $pkgs {{_platform_features}} --no-deps --document-private-items {{ARGS}}

# Host integration suites (no HVF/Docker); syscall_process is its own binary (matches CI).
# carrick-runtime and carrick-engine default to platform-macos (→ HVF), so off-macOS
# they need {{_platform_features}}; carrick-image has no platform features (left bare).
test-integration:
    #!/usr/bin/env bash
    set -euo pipefail
    if [ -z "${CARRICK_TEST_CAPTURE-}" ]; then
        exec {{_admit}} {{_xtask}} test-batch test-integration
    fi
    if [ "{{os()}}" = "macos" ]; then
        {{_admit}} {{_cargo}} test -p carrick-runtime --test integration
        # The kernel/dispatch half of that suite: every case that names no
        # carrier and no image store moved here with the code it exercises.
        {{_admit}} {{_cargo}} test -p carrick-kernel --test integration
        # The P5 blocking-host-I/O ratchet scans `dispatch/{net,fs,mod}.rs`
        # by path, so it lives in the crate that owns them. It has no crate
        # dependency at all -- it reads source and asserts.
        {{_admit}} {{_cargo}} test -p carrick-kernel --test io_blocking_guard
        {{_admit}} {{_cargo}} test -p carrick-runtime --test syscall_process
        # `PreparedRun::execute(self)` single-use contract is a compile_fail
        # doctest; `just test`'s `--lib --bins` never runs doctests.
        {{_admit}} {{_cargo}} test -p carrick-runtime --doc prepare
        # `carrick-cli`'s trace_profile suite: the D-program contracts and the
        # DSRPROF1/DSRPROF2 stream parsers. It ran in NO gate until 2026-08-06
        # -- `just test`'s `--lib --bins` reaches carrick-cli's in-file tests
        # but never its `tests/` directory, and this recipe listed only the
        # runtime/engine/image suites. Same house trap the `--bins` comment in
        # `test` describes. It needs no HVF, guest, or Docker: every case
        # parses fixtures or asserts on argument validation.
        {{_admit}} {{_cargo}} test -p carrick-cli --test trace_profile
        {{_admit}} {{_cargo}} test -p carrick-cli --test fs_backend_flag
        {{_admit}} {{_cargo}} test -p carrick-cli --test cli
        {{_admit}} {{_cargo}} test -p carrick-engine
        {{_admit}} {{_cargo}} test -p carrick-image
        # carrick-conformance-next's shard consistency tests (materialized
        # shard lists vs probe-inventory.json, cached-oracle completeness,
        # baseline-gap derivation) need no HVF or Docker, but ran in NO gate
        # until 2026-09-01: `conformance-probes` filters the signed binaries to
        # `generic_probe_shard_`/`case_`, so a stale expectation sat unnoticed
        # at HEAD. Skip only the guest-running tests here.
        {{_admit}} {{_cargo}} test -p carrick-conformance-next \
            --test probes_shard_0 --test probes_shard_1 --test probes_shard_2 \
            -- --skip generic_probe_shard_ --skip case_
        exit 0
    fi
    # Off-macOS: same suites, but with the backend feature set on the crates that
    # default to platform-macos. (The `integration` suite has some macOS-only test
    # bodies that aren't cfg-gated and a couple of cases that need a prebuilt
    # fixtures/linux-aarch64-hello image — those fail/skip ENVIRONMENTALLY off-macOS,
    # not because of feature wiring.)
    {{_admit}} {{_cargo}} test -p carrick-runtime {{_platform_features}} --test integration
    # carrick-kernel takes no `platform-*` feature: its host-OS edges are
    # `cfg(target_os)` dependency tables, so the same invocation is correct on
    # every host.
    {{_admit}} {{_cargo}} test -p carrick-kernel --test integration
    {{_admit}} {{_cargo}} test -p carrick-kernel --test io_blocking_guard
    {{_admit}} {{_cargo}} test -p carrick-runtime {{_platform_features}} --test syscall_process
    {{_admit}} {{_cargo}} test -p carrick-cli {{_platform_features}} --test trace_profile
    {{_admit}} {{_cargo}} test -p carrick-cli {{_platform_features}} --test fs_backend_flag
    {{_admit}} {{_cargo}} test -p carrick-cli {{_platform_features}} --test cli
    # syscall-shim belongs to the runtime dependency, not the engine API.
    {{_admit}} {{_cargo}} test -p carrick-engine {{replace(_platform_features, "syscall-shim", "carrick-runtime/syscall-shim")}}
    {{_admit}} {{_cargo}} test -p carrick-image

# Run the full host CI gate locally (fmt · clippy · build · docs · tests) — the source of truth CI calls.
# Composes the now-OS-aware leaf recipes. The only OS difference is the `check` arg:
# on macOS `check --workspace` compiles every crate (HVF included); off-macOS a bare
# `check` (= `cargo build -p carrick-cli {{_platform_features}}`) is the right scope —
# `--workspace` there would drag in carrick-vmm-hvf (cc/applevisor) and fail.
ci:
    #!/usr/bin/env bash
    set -euo pipefail
    j() { just --justfile {{justfile()}} "$@"; }
    j check-disk
    j check-frame-pointers
    j fmt-check
    j clippy
    j lint-domains
    j check-debug-features
    j deny
    j check-matrix
    j check-layering
    j check-kernel-portable
    if [ "{{os()}}" = "macos" ]; then
        j check --workspace
    else
        j check
    fi
    j doc
    j test
    j test-loom
    j test-integration

# Unified language/LTP conformance harness vs Docker (needs Docker + signed binary).
# `just conformance` = full tier; `just conformance smoke` = fast gate; extra args pass
# through (e.g. `just conformance full --bless`, `just conformance full --ecosystem go`).
conformance TIER="full" *ARGS: build
    {{_admit}} {{_cargo}} run -p carrick-conformance -- --tier {{TIER}} {{ARGS}}

# Fast pre-merge regression gate: the smoke tier, non-zero exit on any regression.
# Same `hvf` lane as `just conformance` — the local signed binary running whatever
# backend carrick defaults to. No lane selects a backend; there is only one.
# Verdicts here are load-coupled — run it on a quiet machine or you will bisect
# onto the wrong commit.
conformance-quick *ARGS: build
    {{_admit}} {{_cargo}} run -p carrick-conformance -- --tier smoke {{ARGS}}

# KVM/lima Docker-parity gate (Phase 5). Builds carrick IN-GUEST for platform-linux,
# then runs the smoke tier on the KVM lane vs the (backend-independent) docker oracles,
# consulting the layered KVM baseline overlay. Needs: `just lima-up` + Docker Desktop.
conformance-kvm *ARGS:
    #!/usr/bin/env bash
    set -euo pipefail
    bin="$(bash scripts/conformance/build-carrick-in-lima.sh | tail -1)"
    # --workers 3: each carrick run extracts a full rootfs into the guest's
    # ~/.carrick/scratch; 8 concurrent extractions overflow the 30 GiB lima
    # disk (node, the largest image, ENOSPCs). 3 fits comfortably and matches
    # the 6-vCPU guest better anyway (each run is a nested VM).
    # No explicit --baseline-overlay: the arm64 lima `kvm` lane auto-derives its
    # OWN overlay (baseline.kvm-arm64.jsonl), kept distinct from the amd64
    # `kvm-local` lane's baseline.kvm.jsonl so the two arches never cross-excuse.
    {{_admit}} {{_cargo}} run -p carrick-conformance -- --lane kvm --tier smoke --workers 3 \
        --carrick-bin "$bin" {{ARGS}}

# Re-render docs/support-matrix.md from the latest results (no run).
matrix:
    {{_admit}} {{_cargo}} run -p carrick-conformance -- --render-matrix

# Drift gate: docs/support-matrix.md must equal a fresh render of the checked-in
# baseline (scripts/conformance/baseline.jsonl). Deterministic, no conformance
# run — catches a hand-edited matrix or a baseline/render-logic change that
# forgot to re-render. Runs inside `just ci`.
check-matrix:
    {{_admit}} {{_cargo}} run -p carrick-conformance -- --check-matrix

# Generate fresh syscall inventory from carrick-abi.
inventory *ARGS:
    {{_admit}} {{_cargo}} run -p carrick-conformance-contract --bin generate-inventory -- {{ARGS}}

# Contract-driven conformance investigation CLI.
investigate *ARGS:
    {{_admit}} {{_cargo}} run -p carrick-investigation --bin investigate -- {{ARGS}}

# Layering gate: carrick-vfs / carrick-kernel never depend upward; no VMM
# depends on the kernel
# (docs/superpowers/plans/2026-09-13-extract-carrick-vfs-and-carrick-kernel.md);
# and the product selection (root `default-members`, what `just build`
# resolves) enables no `test-support` on carrick-kernel / carrick-hal.
check-layering:
    ./scripts/closure-assert-layering.sh

# VM-free scenario scheduling is test-only; verify the release product closure
# excludes its entire harness, then run the deterministic replay controls.
test-vmfree-schedule:
    ./scripts/closure-assert-vmfree-schedule.sh
    {{_admit}} {{_cargo}} test -p carrick-kernel-example --test schedule_replay

# VMM-less compile of the Carrick kernel: the public crate must build for a
# target that has no Hypervisor.framework at all
# (docs/superpowers/plans/2026-09-13-extract-carrick-vfs-and-carrick-kernel.md, Task 2.10).
#
# In `ci`, right after `check-layering`: the layering gate proves the DEPENDENCY
# graph carries no HVF, and this proves the SOURCE compiles without it. Both are
# cheap and neither runs a guest, so they sit together ahead of the build gates.
#
# The kernel's own unit tests and the semantics suites are part of the portable
# surface too: they compile for the same VMM-less target, so a Darwin-only
# `sockaddr_in.sin_len` or a macOS-gated helper in a test is caught here, not on
# the Linux runner. (Measured 2026-09-17 in the lima aarch64 VM: the semantics
# suites pass natively on Linux; the kernel lib lane passes 1957/1964 there —
# the seven host-specific failures, named in .github/workflows/ci.yml, are the
# follow-up that lets the Linux job run the lib lane too.)
check-kernel-portable:
    {{_admit}} {{_cargo}} check -p carrick-kernel --lib --tests --features test-support --target aarch64-unknown-linux-gnu
    {{_admit}} {{_cargo}} check -p carrick-kernel-example --tests --target aarch64-unknown-linux-gnu

# Deterministic, line-exact ABI probe gate vs Docker (the precise gate; self-skips).
# On the x86_64 fleet the AMD64 probe sets are built NATIVELY here (cheap: host
# rustc, no Docker/QEMU) so the gate has binaries to run; on macOS the aarch64 +
# Rosetta-amd64 sets are built out-of-band via scripts/build-probes.sh (Docker
# cross-build) — the harness only runs probes whose binaries exist, so an absent
# set just SKIPs that lane.
# The EL1 landing gate (docs/superpowers/specs/2026-09-24-zone-the-workloads.md):
# one signed artifact, its identity recorded, then the signed EL1 guest tests,
# the probe gate, the LTP file/inotify set and the inotify09 screen, with no
# rebuild or re-sign in between (re-signing changes the artifact).
el1-gate: build
    {{_admit}} {{_xtask}} accept --phase signed --profile full

conformance-probes: build
    #!/usr/bin/env bash
    set -euo pipefail
    case "$(uname -m)" in
        x86_64|amd64) ./scripts/build-probes.sh ;;
    esac
    if [[ "$(uname -s):$(uname -m)" == "Darwin:arm64" ]]; then
        # The deterministic arm64 rows run in-process against committed Docker
        # oracles. Only live-oracle and process-poisoning exceptions retain the
        # old signed-binary harness while their embed blockers remain open.
        env -u CARRICK_TEST_TARGET {{_lease_runner}} host-lease --mode carrick -- ./scripts/test-signed.sh carrick-conformance-next generic_probe_shard_ --nocapture
        cp target/test-results/carrick-conformance-next-signed-artifacts.jsonl \
          target/test-results/conformance-probes-generic-signed-artifacts.jsonl
        env -u CARRICK_TEST_TARGET {{_lease_runner}} host-lease --mode carrick -- ./scripts/test-signed.sh carrick-conformance-next case_ --include-ignored --nocapture
        cp target/test-results/carrick-conformance-next-signed-artifacts.jsonl \
          target/test-results/conformance-probes-dedicated-signed-artifacts.jsonl
        {{_admit}} {{_cargo}} test -p carrick-cli --test conformance_cli_contract \
          conformance_default_run_contract -- --exact --nocapture
        retained_filter="$(paste -sd, scripts/conformance/retained-generic-probes.txt)"
        CARRICK_PROBE_LANE=arm64 CARRICK_PROBE_FILTER="$retained_filter" \
          {{_admit}} {{_cargo}} test -p carrick-cli --test conformance {{_platform_features}} -- --nocapture
    else
        {{_admit}} {{_cargo}} test -p carrick-cli --test conformance {{_platform_features}} -- --nocapture
    fi

# Verify the frozen 2,127-suite discovery surface against the current clean
# source tree, signed Carrick binary, manifest, and live image identities.
conformance-closure-scope:
    python3 scripts/conformance/closure-scope.py check scripts/conformance/closure-scope.json

# Strict macOS/aarch64 proof gate: build every selected musl+GNU source and run
# both libc sets as gating HVPatch differentials. Closure mode rejects skips,
# missing artifacts, filters, alternate backends, and an unavailable oracle.
conformance-probes-closure: build
    #!/usr/bin/env bash
    set -uo pipefail
    ./scripts/build-probes.sh --closure-arm64 || exit $?
    generic_status=0
    CARRICK_PROBE_MODE=closure CARRICK_PROBE_LANE=arm64 CARRICK_EXEC_BACKEND=hvpatch \
      {{_admit}} {{_cargo}} test -p carrick-cli --test conformance conformance_probes -- --exact --nocapture \
      || generic_status=$?
    dedicated_status=0
    python3 scripts/conformance/closure-probe-scenarios.py || dedicated_status=$?
    if (( generic_status != 0 || dedicated_status != 0 )); then
      printf 'closure probe phases failed: generic=%d dedicated=%d\n' \
        "$generic_status" "$dedicated_status" >&2
      exit 1
    fi

# Gate B: run the two-container conformance suite (sequential and concurrent)
# in THIS carrier on the signed artifact.
gate-containers: build
    #!/usr/bin/env bash
    set -euo pipefail
    ./scripts/build-probes.sh --closure-arm64
    CARRICK_PROBE_MODE=closure CARRICK_PROBE_LANE=arm64 CARRICK_EXEC_BACKEND=hvpatch \
    CARRICK_PROBE_SCENARIO_LIBC=musl {{_admit}} {{_cargo}} test -p carrick-cli --test conformance \
      conformance_container_gate -- --exact --nocapture

# Guest-running tests of the embedding crate, from SIGNED cargo test
# executables. A cargo test binary is the process that calls hv_vm_create, so
# it needs the hypervisor entitlement ITSELF — `just build` signs only
# target/release/carrick, and a bare `cargo test -p carrick-embed` dies
# HV_DENIED (0xfae94007). scripts/test-signed.sh builds the crate's test
# executables with --no-run, signs each through the shipped binary's post-link
# path (scripts/lib/post-link-sign.sh), proves the entitlement, runs them under
# RUST_TEST_THREADS=1 (one VM per process), then runs an UNENTITLED negative
# control that must classify HV_DENIED as EmbedError::Entitlement. HV_DENIED
# is a failure here, never a skip. ARGS go straight to the libtest executables
# (`just test-embed captured_ --nocapture`; no `--` separator). Depends on
# `build`: the CLI-parity test compares the library against
# target/release/carrick. Needs HVF + the docker.io/library/ubuntu:24.04
# image, so it is an opt-in guest lane like conformance-quick — deliberately
# NOT part of `just ci`.
test-embed *ARGS: build
    env -u CARRICK_TEST_TARGET {{_lease_runner}} host-lease --mode carrick -- ./scripts/test-signed.sh carrick-embed {{ARGS}}

# Signed first-boot smoke (#893), about 30 s on a warm build: builds only the
# carrick-embed `smoke_signed` target, signs it and runs bootstrap -> clean root
# exit -> two successor bootstraps in one carrier, blocking pipe round trips
# and a root exec through scripts/test-signed.sh (negative control and run-id
# cleanup included); known-red cases (fork + wait, #740 follow-ups) run as
# informational. Writes target/smoke-signed/<run-id>/receipt.json (and
# target/smoke-signed/receipt.json) binding HEAD, clean tree, artifact
# SHA-256/CDHash/LC_UUID, per-case results, durations and cleanup counts; the
# exit status is the verdict. Refuses a dirty tracked tree (`--allow-dirty`
# runs but never qualifies). Attach a green receipt for your exact HEAD before
# reporting signed-lane work. Needs the fixture bundle for HEAD's inputs.
smoke-signed *ARGS:
    {{_admit}} {{_cargo}} run --locked -p carrick-xtask --features smoke-signed -- smoke-signed {{ARGS}}

# Guest-running tests of carrick-vmm-hvf from SIGNED cargo test executables.
test-hvf *ARGS:
    env -u CARRICK_TEST_TARGET {{_lease_runner}} host-lease --mode carrick -- ./scripts/test-signed.sh carrick-vmm-hvf {{ARGS}}

# HVF trap-engine tests (`crates/carrick-vmm-hvf/tests/trap_engine_hvf.rs`):
# bring up a real VM via `new_hvf_trap_engine`, load the staged root onto a
# live persistent-executor vCPU (production's first executor load) and run
# tiny guests through the mailbox vectors (EL1 getpid fast path, its
# closed-gate and no-shim controls, unseeded gettid forwarding). They moved out of carrick-runtime's `trap_hvf`, which self-skipped
# on HV_DENIED and so "passed" unsigned without running. Every test is
# `#[ignore]`d (a bare `cargo test` never selects it) and panics on HV_DENIED;
# scripts/test-signed.sh signs the package's test executables, runs the
# `trap_engine_hvf_` set with `--ignored` (each test re-execs itself in a
# fresh process: one VM per process), then runs the package's UNENTITLED
# negative control (`unsigned_executable_maps_hv_denied_to_entitlement`).
test-hvf-trap-engine:
    env -u CARRICK_TEST_TARGET {{_lease_runner}} host-lease --mode carrick -- ./scripts/test-signed.sh carrick-vmm-hvf trap_engine_hvf_ --ignored --nocapture

# Raw one-shot cancellation qualification for #978, including pre-entry WFI.
# A missing cancellation is killed/reaped by the test's process watchdog.
test-hvf-shutdown-kick:
    CARRICK_TEST_TARGET=trap_engine_hvf {{_lease_runner}} host-lease --mode carrick -- ./scripts/test-signed.sh carrick-vmm-hvf trap_engine_hvf_shutdown_kick_ --ignored --nocapture

# Raw Hypervisor.framework facts the HVF cutover rests on (#3956, #3948 L7a):
# owed kick, vCPU thread affinity, vCPU capacity release, guest WFI. Each fact
# runs in its own child under a watchdog; see
# crates/carrick-vmm-hvf/tests/hvf_adapter_facts.rs and
# docs/design/hvf-adapter-facts-l7a.md.
test-hvf-adapter-facts:
    CARRICK_TEST_TARGET=hvf_adapter_facts {{_lease_runner}} host-lease --mode carrick -- ./scripts/test-signed.sh carrick-vmm-hvf hvf_fact_ --ignored --nocapture

# Guest-running tests of carrick-conformance-next from SIGNED cargo test executables.
test-conformance-next *ARGS: build
    env -u CARRICK_TEST_TARGET {{_lease_runner}} host-lease --mode carrick -- ./scripts/test-signed.sh carrick-conformance-next {{ARGS}}

# Re-sign an already-built release binary (rarely needed on its own).
sign:
    codesign --force --sign - --entitlements scripts/entitlements.plist target/release/carrick

# Differential perf benchmark vs Docker (serial; needs Docker + signed binary).
# `just bench` = quick profile; `just bench full` = full profile.
bench PROFILE="quick":
    ./scripts/measure-perf.sh {{PROFILE}}

# Report-only legacy/mailbox HVF syscall-transport comparison over identical
# signed VMM commands and native-PIE guest artifacts.
bench-hvf-mailbox PROFILE="quick":
    ./scripts/measure-perf.sh hvf-mailbox {{PROFILE}}

# --- Linux / KVM aarch64 MVP (spec: hal-seam-kvm-mvp) ----------------------

# Build the freestanding hello-aarch64 KVM-MVP fixture (Mac-native: clang + rust-lld).
build-fixture:
    ./crates/carrick-vmm-kvm/fixtures/hello-aarch64/build.sh

# Build the static x86_64 musl M2 fixture (Mac-native: rustup + rust-lld, no C/Docker).
build-x86-fixture:
    ./crates/carrick-vmm-bhyve/fixtures/hello-x86_64/build.sh

# Build the freestanding CPL0 kernel image for x86_64 KVM tests.
build-cpl0:
    #!/usr/bin/env bash
    set -euo pipefail
    case "$(uname -s):$(uname -m)" in
        Linux:x86_64|Linux:amd64)
            cargo --locked build -p carrick-x86-cpl0 --profile el1-image --target x86_64-unknown-none
            ;;
    esac

# Run KVM VMM unit and integration tests, building the CPL0 image on x86_64 first.
kvm-tests *ARGS: build-cpl0
    cargo --locked test -p carrick-vmm-kvm {{ARGS}}

# L1 cross-check: our owned crates compile for aarch64-linux AND the
# platform-linux closure links no HVF/applevisor (the C4-decouple proof).
# Runs on the Mac (no nested VM needed) — matches the CI cross-check job.
# `carrick-host-linux` (native-epoll host glue) is in the closure so an
# aarch64-linux compile break is caught here; its native unit tests run on the
# ubuntu CI runner (see .github/workflows/ci.yml `cross-check-linux`).
check-linux:
    {{_admit}} {{_cargo}} check --target aarch64-unknown-linux-gnu -p carrick-hal -p carrick-vmm-kvm -p carrick-host-linux
    ./scripts/closure-assert-no-hvf.sh

# Cross-check the FULL carrick-cli + carrick-runtime closure for
# x86_64-unknown-freebsd — including the C deps (ring via oci-client), so the
# whole platform-freebsd binary is covered, not just the no-HVF backend crates.
# `--all-targets` so the crates' #[test] modules compile too (a test-only break
# is still a break). The CALLER must export the FreeBSD cross C toolchain so
# ring's build.rs targets freebsd: CC_x86_64_unknown_freebsd /
# AR_x86_64_unknown_freebsd /
# CFLAGS_x86_64_unknown_freebsd="--target=x86_64-unknown-freebsdN --sysroot=<base.txz extract>".
# CI (.github/workflows/ci.yml) fetches the sysroot + sets these. `cargo check`
# does NOT link, so no FreeBSD linker is needed — only the cross C compiler.
check-freebsd:
    {{_admit}} {{_cargo}} check --target x86_64-unknown-freebsd --no-default-features --features platform-freebsd --all-targets -p carrick-cli -p carrick-runtime

# Cross-check the NetBSD/NVMM backend closure for x86_64-unknown-netbsd. NVMM's
# crate (carrick-vmm-nvmm) depends only on the shared backend/host crates — NOT
# carrick-runtime — so it cross-compiles WITHOUT ring's C deps or a NetBSD
# sysroot: `cargo check` needs only the std target (declared in
# rust-toolchain.toml). This catches an nvmm trait-signature break that CI
# previously could not see at all.
check-netbsd:
    {{_admit}} {{_cargo}} check --target x86_64-unknown-netbsd --all-targets -p carrick-vmm-nvmm

# Cross-check and clippy-gate the FULL platform-macos closure for
# aarch64-apple-darwin (`carrick-cli --no-default-features --features platform-macos`,
# plus `carrick-vmm-hvf`, `carrick-runtime`, `carrick-embed`, and every workspace
# crate in their dependency closure, including `--all-targets` test targets) so
# Linux PR CI catches macOS-only compile and clippy breakage before the merge
# queue. Off-macOS, Clang compiles C sources (`carrick-vmm-hvf` and `ring`) in
# sysroot-less mode (`-nostdlibinc -DRING_CORE_NOSTDLIBINC=1`) against the
# documented `TargetConditionals.h` shim in `scripts/ci/darwin-check-include`.
#
# It then runs the two compile-only gates a Mac runs, with the Mac's own
# selection (#2805): `just clippy` (whole workspace, default features, all
# targets) and `just doc` (whole workspace, private items), both for
# aarch64-apple-darwin. The closure above leaves out the workspace crates
# `carrick-cli` does not depend on, `carrick-conformance-next` among them, and
# no other Linux job runs rustdoc for Darwin. The compiler, target, features and
# lints are the Mac's; only build scripts run on this host, and none of the
# workspace's build scripts branches on a host cfg.
cross-check-macos *ARGS:
    #!/usr/bin/env bash
    set -euo pipefail
    if [ "{{os()}}" != "macos" ]; then
        llvm_ar="$(command -v llvm-ar || printf '%s/lib/rustlib/%s/bin/llvm-ar' "$(rustc --print sysroot)" "$(rustc -vV | sed -n 's/host: //p')")"
        export CC_aarch64_apple_darwin="${CC_aarch64_apple_darwin:-clang}"
        export AR_aarch64_apple_darwin="${AR_aarch64_apple_darwin:-$llvm_ar}"
        export CFLAGS_aarch64_apple_darwin="${CFLAGS_aarch64_apple_darwin:--nostdlibinc -DRING_CORE_NOSTDLIBINC=1 -isystem {{justfile_directory()}}/scripts/ci/darwin-check-include}"
    fi
    macos_features="carrick-cli/platform-macos,carrick-runtime/platform-macos,carrick-embed/platform-macos"
    macos_crates="$({{_admit}} {{_cargo}} tree --target aarch64-apple-darwin -p carrick-cli -p carrick-vmm-hvf -p carrick-runtime -p carrick-embed --no-default-features --features "$macos_features" --prefix none | grep -oE '^carrick-[a-z0-9-]+' | sort -u | sed 's/^/-p /' | tr '\n' ' ')"
    if [ -z "$macos_crates" ]; then
        echo "cross-check-macos: failed to resolve platform-macos crate closure" >&2
        exit 1
    fi
    {{_admit}} {{_cargo}} check --target aarch64-apple-darwin --no-default-features --features "$macos_features" --all-targets $macos_crates {{ARGS}}
    {{_admit}} {{_cargo}} clippy --target aarch64-apple-darwin --no-default-features --features "$macos_features" --all-targets --keep-going $macos_crates {{ARGS}} -- -D warnings
    {{_admit}} {{_cargo}} clippy --target aarch64-apple-darwin --workspace --all-targets --keep-going {{ARGS}} -- -D warnings
    exec env RUSTDOCFLAGS="-D warnings" {{_admit}} {{_cargo}} doc --target aarch64-apple-darwin --workspace --no-deps --document-private-items {{ARGS}}

# Verify that no macOS/HVF dependencies exist in the platform-linux closure (L1 closure assertion).
closure-linux:
    ./scripts/closure-assert-no-hvf.sh

# LOCAL: native release build of carrick-vmm-kvm INSIDE the nested-KVM Linux VM.
# The full CLI can't cross-compile from macOS (ring/oci-client need a C cross
# toolchain), so the real Linux binary is built natively here.
build-linux:
    {{_admit}} {{_cargo}} build --release -p carrick-vmm-kvm

# ONE-TIME (Apple M3+/macOS 15+): create the lima `vz` nested-KVM Ubuntu VM that
# serves as the local L2 lane. qemu's HVF backend can't provide nested virt;
# Virtualization.framework (via lima vz) can. Mounts this repo into the guest.
lima-up:
    ./scripts/lima-up.sh

# aarch64 BSD test VMs on this Mac (spec: docs/superpowers/specs/2026-07-22-aarch64-bsd-vm-lanes-design.md)
bsdvm-fetch VM:
    python3 scripts/bsdvm.py fetch {{VM}}

bsdvm-provision VM *ARGS:
    python3 scripts/bsdvm.py provision {{VM}} {{ARGS}}

bsdvm-up VM:
    python3 scripts/bsdvm.py up {{VM}}

bsdvm-down VM:
    python3 scripts/bsdvm.py down {{VM}}

bsdvm-ps:
    python3 scripts/bsdvm.py ps

# Run a command on a guest (or open a login shell with no ARGS). Prefer this
# over hand-rolled `ssh -p 220x root@127.0.0.1`: it pins bsdvm's own
# known_hosts (so re-provisioning a guest can't wedge you with "Host key
# verification failed") and applies the guest's toolchain env prefix.
bsdvm-ssh VM *ARGS:
    python3 scripts/bsdvm.py ssh {{VM}} {{ARGS}}

bsdvm-gate VM STAGE="stage0":
    python3 scripts/bsdvm.py gate {{VM}} {{STAGE}}

bsdvm-acceptance:
    python3 scripts/bsdvm.py ladder freebsd-arm64:stage0 netbsd-arm64:stage0 freebsd-arm64:stage1 netbsd-arm64:stage1

# Check that changed guest surfaces have matching conformance contract evidence
check-contract-change base head="HEAD":
    python3 scripts/conformance/check-contract-change.py --root . --base {{base}} --head {{head}}

# Hosted CI setup stays here with the checks it supports. Rustup reads the
# repository pin, components and targets; no second toolchain version in YAML.
# Fetch the event base before the probe ratchet, including the full push range.
ci-probe-coverage-base:
    #!/usr/bin/env bash
    set -euo pipefail
    if [ "${CI_EVENT:?}" = "push" ]; then
      BEFORE="${CARRICK_PROBE_COVERAGE_BASE:-}"
      if [ -z "$BEFORE" ] || [ "$BEFORE" = "0000000000000000000000000000000000000000" ]; then
        echo "::error::Push event base commit (github.event.before) is unavailable or all-zero (new branch without base)"
        exit 1
      fi
      echo "Fetching push base commit $BEFORE"
      git fetch --no-tags origin "$BEFORE"
    elif [ "${CI_EVENT:?}" = "pull_request" ]; then
      BASE="${CARRICK_PROBE_COVERAGE_BASE:-}"
      if [ -z "$BASE" ]; then
        echo "::error::Pull request base SHA is missing"
        exit 1
      fi
      echo "Fetching PR base commit $BASE"
      git fetch --no-tags origin "$BASE"
    elif [ "${CI_EVENT:?}" = "merge_group" ]; then
      BASE="${CARRICK_PROBE_COVERAGE_BASE:-}"
      if [ -z "$BASE" ]; then
        echo "::error::Merge group base SHA is missing"
        exit 1
      fi
      echo "Fetching merge group base commit $BASE"
      git fetch --no-tags origin "$BASE"
    fi

# Bootstrap before foreground recipes need the admission helper. Cargo checks
# source freshness even when the workspace artifacts came from a CI cache.
ci-prebuild-xtask:
    #!/usr/bin/env bash
    set -euo pipefail
    if [[ -n "${CARRICK_XTASK_BIN:-}" ]]; then
        test -x "$CARRICK_XTASK_BIN"
    else
        {{_lease_runner}} host-lease --mode carrick -- {{_cargo}} build --locked -p carrick-xtask
    fi

ci-toolchain:
    rustup show active-toolchain

ci-install-semgrep:
    #!/usr/bin/env bash
    set -euo pipefail
    python3 -m venv "${RUNNER_TEMP:?}/semgrep"
    # Wheels only: semgrep pins `ruamel.yaml.clib==0.2.12` as a source package
    # that imports `ast.Str`, which Python 3.14 removed, so building it fails.
    # With `--only-binary` pip resolves a release that ships a 3.14 wheel (#1000).
    "$RUNNER_TEMP/semgrep/bin/pip" install --only-binary=:all: semgrep==1.183.0
    echo "$RUNNER_TEMP/semgrep/bin" >> "${GITHUB_PATH:?}"

# The cross toolchains install from an actions/cache directory, so a slow
# Ubuntu mirror cannot fail a job with a warm cache (#615).
ci-install-linux-cross:
    scripts/ci/apt-cached-install.sh "${RUNNER_TEMP:?}/apt-cross" gcc-aarch64-linux-gnu

ci-install-freebsd-cross:
    scripts/ci/apt-cached-install.sh "${RUNNER_TEMP:?}/apt-cross" clang llvm

# Keep the permanent archive: release mirrors eventually remove old sysroots.
ci-freebsd-sysroot:
    #!/usr/bin/env bash
    set -euo pipefail
    archive="$(mktemp)"
    trap 'rm -f "$archive"' EXIT
    mkdir -p "${FBSD_SYSROOT:?}"
    # archive.freebsd.org was unreachable from every network on 2026-10-18 and
    # failed every merge group; the pinned digest (from the release MANIFEST)
    # makes any mirror acceptable. Our own copy is the GitHub release
    # `ci-sysroot-freebsd-<version>` (upload base.txz + MANIFEST there for a
    # new version); a new FBSD_VERSION needs a new digest and release.
    case "${FBSD_VERSION:?}" in
        14.3-RELEASE) want=e38b5cf756d60086a6c2f736eff19cc7685f7e2313e31d14342fc8df57200a92 ;;
        *) echo "::error::no pinned base.txz sha256 for FreeBSD ${FBSD_VERSION}" >&2; exit 1 ;;
    esac
    ok=
    for url in \
        "https://github.com/carrick-sh/carrick/releases/download/ci-sysroot-freebsd-${FBSD_VERSION}/base.txz" \
        "https://archive.freebsd.org/old-releases/amd64/${FBSD_VERSION}/base.txz" \
        "https://download.freebsd.org/releases/amd64/${FBSD_VERSION}/base.txz" \
        "https://mirror.math.princeton.edu/pub/FreeBSD/releases/amd64/${FBSD_VERSION}/base.txz" \
        "https://ftp.jaist.ac.jp/pub/FreeBSD/releases/amd64/${FBSD_VERSION}/base.txz"; do
        if curl -fSL --connect-timeout 20 --max-time 600 --retry 2 --retry-all-errors "$url" -o "$archive" \
            && echo "$want  $archive" | sha256sum -c --quiet -; then
            ok=1
            break
        fi
        echo "FreeBSD base.txz unavailable or mismatched at $url" >&2
    done
    if [ -z "$ok" ]; then
        echo "::error::infrastructure: no FreeBSD ${FBSD_VERSION} base.txz source matched the pinned digest" >&2
        exit 1
    fi
    tar -xf "$archive" -C "$FBSD_SYSROOT" ./usr/include ./usr/lib ./lib

# NetBSD's comp set has architecture headers; base supplies the machine link.
ci-netbsd-sysroot:
    #!/usr/bin/env bash
    set -euo pipefail
    archive="$(mktemp -d)"
    trap 'rm -rf "$archive"' EXIT
    mkdir -p "${NBSD_SYSROOT:?}"
    release="https://archive.netbsd.org/pub/NetBSD-archive/NetBSD-${NBSD_VERSION:?}/amd64/binary/sets"
    curl -fSL "$release/comp.tar.xz" -o "$archive/comp.tar.xz"
    curl -fSL "$release/base.tar.xz" -o "$archive/base.tar.xz"
    tar -xJf "$archive/comp.tar.xz" -C "$NBSD_SYSROOT" ./usr/include
    tar -xJf "$archive/base.tar.xz" -C "$NBSD_SYSROOT" ./usr/include/machine

# These tests use the real host epoll backend but no KVM device or guest.
test-host-linux:
    {{_admit}} {{_cargo}} test -p carrick-host-linux

# Limits belong to the shell that starts the tests; a separate setup step
# cannot raise their soft limit. Preserve the hosted macOS fd headroom.
ci-macos-test +RECIPES:
    #!/usr/bin/env bash
    set -euo pipefail
    sudo sysctl -w kern.maxfiles=524288 kern.maxfilesperproc=524288 || true
    ulimit -n 65536 || ulimit -n "$(ulimit -Hn)" || true
    echo "RLIMIT_NOFILE: soft=$(ulimit -Sn) hard=$(ulimit -Hn)"
    for recipe in {{RECIPES}}; do
        just --justfile {{justfile()}} "$recipe"
    done

# PRs and merge groups classify changed paths via `carrick-xtask ci-changes`,
# which derives referenced `docs/` / `.agents/` / `*.md` paths from source,
# scripts, workflows and justfile, and leaves `heavy=false` only for
# unreferenced prose (`justfile`, `scripts/**`, `crates/**`, and `.github/**`
# run the full set).
ci-changes:
    #!/usr/bin/env bash
    set -euo pipefail
    : "${GITHUB_OUTPUT:?}"
    if [[ -n "${CARRICK_XTASK_BIN:-}" ]]; then
        exec "$CARRICK_XTASK_BIN" --root . ci-changes
    else
        exec {{_cargo}} run --locked -p carrick-xtask -- --root . ci-changes
    fi

# Fail closed: GitHub considers skipped required jobs successful on their own.
# ci-ok depends on every job; only the filter, draft-PR, or lower-layer gating can license skips.
# Whether this Hosted CI run was superseded (#1283): a pull_request run
# whose jobs all succeeded, were skipped or were cancelled (at least one
# cancelled, none failed), while another pull_request run of this workflow
# for the same head SHA, not itself cancelled or held for approval, began
# its latest attempt after this attempt began. Newer means started later,
# not a higher run id: re-running an older run rejoins the concurrency
# group and cancels a run with a higher id (#1260's case).
# Workflow concurrency cancels an older run when a newer one starts (a
# draft PR marked ready while its CI runs), and that cancelled run's
# `ci-ok` must not read as a failure of the head. Any other cancel, such
# as a manual one or one on the newest run, is not superseded. Writes
# `superseded=true|false` to $GITHUB_OUTPUT.
ci-superseded:
    #!/usr/bin/env bash
    set -euo pipefail
    : "${CI_NEEDS:?}" "${CI_RUN_ID:?}" "${CI_HEAD_SHA:?}" "${CI_REPOSITORY:?}" "${CI_EVENT:?}"
    [[ "$CI_RUN_ID" =~ ^[0-9]+$ && "$CI_HEAD_SHA" =~ ^[0-9a-f]{40}$ ]]
    superseded=false
    # A failed job is never excused by supersession: only a run that was
    # cancelled without failing anything can defer to a newer one.
    if [[ "$CI_EVENT" == pull_request ]] && jq -e '
        any(.[]; .result == "cancelled") and
        all(.[]; .result == "success" or .result == "skipped" or .result == "cancelled")
      ' <<< "$CI_NEEDS" > /dev/null; then
        started=$(gh api "repos/$CI_REPOSITORY/actions/runs/$CI_RUN_ID" --jq .run_started_at)
        [[ "$started" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$ ]]
        newer=$(gh api "repos/$CI_REPOSITORY/actions/workflows/ci.yml/runs?head_sha=$CI_HEAD_SHA&event=pull_request&per_page=100" \
            --jq "[.workflow_runs[] | select(.id != $CI_RUN_ID and .event == \"pull_request\" and (.run_started_at // \"\") > \"$started\" and ((.conclusion // \"\") | IN(\"cancelled\", \"action_required\") | not))] | length")
        if [[ "${newer:-0}" -gt 0 ]]; then
            superseded=true
            echo "::notice::This run was cancelled and superseded by a newer run on $CI_HEAD_SHA; that run's ci-ok decides the head."
        fi
    fi
    echo "superseded=$superseded" >> "${GITHUB_OUTPUT:-/dev/null}"
    echo "superseded=$superseded"

ci-results:
    #!/usr/bin/env bash
    set -euo pipefail
    if [[ "${CI_SUPERSEDED:-false}" == true ]]; then
        echo "superseded by a newer run on the same head (#1283)"
        exit 0
    fi
    jq -e --arg event "${CI_EVENT:?}" --arg draft "${CI_DRAFT:-false}" --arg lower "${CI_LOWER_LAYER:-false}" '
      has("lint-clippy") and has("lint-gates") and has("xtask-tests-build") and has("loom") and
      has("el1-native-tests") and has("el1-native-gate") and has("x86-kvm-tests") and
      .changes.result == "success" and
      .["xtask-build"].result == "success" and
      (.["macos-authority"].result ==
        (if $event == "merge_group" and (.changes.outputs.macos // "true") == "true" then "success" else "skipped" end)) and
      (length > 1) and
      (. as $root |
       (($root.changes.outputs.lower_layer // $lower) == "true") as $is_lower |
       (["el1-native-tests", "el1-native-gate"]) as $el1_pair |
       (with_entries(select(.key as $k | $el1_pair | index($k)))
         | select(length == 2)
         | if $event == "merge_group" then all(.[]; .result == "success")
           elif $event == "pull_request" and ($root.changes.outputs.heavy // "true") == "true" and ($root.changes.outputs.el1_native // "true") == "true" and ($is_lower | not) then all(.[]; .result == "success")
           else all(.[]; .result == "skipped") end) and
       (.["x86-kvm-tests"].result ==
         (if ($root.changes.outputs.heavy // "true") == "true" and ($root.changes.outputs.x86_kvm // "true") == "true" and ($is_lower | not) then "success"
          else "skipped" end)) and
       if $event == "pull_request" then
         (del(.changes, .["xtask-build"], .["macos-authority"], .["el1-native-tests"], .["el1-native-gate"], .["x86-kvm-tests"]) | with_entries(select(.key | startswith("macos-")))
           | if ($root.changes.outputs.heavy // "true") == "true" and ($root.changes.outputs.macos // "true") == "true" and $draft != "true" and ($is_lower | not) then all(.[]; .result == "success")
             else all(.[]; .result == "skipped") end) and
         (del(.changes, .["xtask-build"], .["macos-authority"], .["el1-native-tests"], .["el1-native-gate"], .["x86-kvm-tests"]) | with_entries(select(.key == "lint-clippy" or .key == "lint-gates" or .key == "xtask-tests-build"))
           | select(length == 3)
           | if ($root.changes.outputs.heavy // "true") == "true" then all(.[]; .result == "success")
             else all(.[]; .result == "skipped") end) and
         (del(.changes, .["xtask-build"], .["macos-authority"], .["el1-native-tests"], .["el1-native-gate"], .["x86-kvm-tests"])["lint-domains"]
           | if ($root.changes.outputs.heavy // "true") == "true" then .result == "success"
             else .result == "skipped" end) and
         # Hosted Linux checks, lints and cross-compiles run on drafts too, so a
         # draft shows the failures ci-ok would raise at ready time. Only a job
         # outside this list waits for ready-for-review: the Linux unit lane
         # (linux-unit-arm, linux-unit-x86) is outside it (#2846).
         (del(.changes, .["xtask-build"], .["macos-authority"], .["el1-native-tests"], .["el1-native-gate"], .["x86-kvm-tests"]) | with_entries(select((.key | startswith("macos-") | not) and .key != "actionlint" and .key != "linked-issue" and .key != "commit-trailers" and .key != "trusted-steps" and .key != "lint-clippy" and .key != "lint-gates" and .key != "xtask-tests-build" and .key != "lint-domains" and (.key | IN("portable", "loom", "x86-host-tests", "x86-soft-tests", "linux-doc", "cross-check-linux", "kernel-linux-native", "cross-check-freebsd", "cross-check-netbsd", "cross-check-macos"))))
           | if ($root.changes.outputs.heavy // "true") == "true" and ($is_lower | not) then all(.[]; .result == "success")
             else all(.[]; .result == "skipped") end) and
         (del(.changes, .["xtask-build"], .["macos-authority"], .["el1-native-tests"], .["el1-native-gate"], .["x86-kvm-tests"]) | with_entries(select((.key | startswith("macos-") | not) and .key != "actionlint" and .key != "linked-issue" and .key != "commit-trailers" and .key != "trusted-steps" and .key != "lint-clippy" and .key != "lint-gates" and .key != "xtask-tests-build" and .key != "lint-domains" and (.key | IN("portable", "loom", "x86-host-tests", "x86-soft-tests", "linux-doc", "cross-check-linux", "kernel-linux-native", "cross-check-freebsd", "cross-check-netbsd", "cross-check-macos") | not)))
           | if ($root.changes.outputs.heavy // "true") == "true" and $draft != "true" and ($is_lower | not) then all(.[]; .result == "success")
             else all(.[]; .result == "skipped") end) and
         (.["linked-issue"].result == "success") and
         (.["commit-trailers"].result == "success") and
         (.["trusted-steps"].result == "success") and
         (del(.changes, .["xtask-build"], .["macos-authority"], .["el1-native-tests"], .["el1-native-gate"], .["x86-kvm-tests"]).actionlint
           | if ($root.changes.outputs.workflows // "false") == "true" then .result == "success"
             else .result == "skipped" end)
       elif $root.changes.outputs.heavy == "true" and $root.changes.outputs.macos == "true" and ($root.changes.outputs.el1_native // "true") == "true" and ($root.changes.outputs.x86_kvm // "true") == "true" and ($is_lower | not) then
         # Merge groups run macOS build, clippy and the authority census;
         # the unit and integration suites ran on the PR and run nightly.
         ["macos-unit-a", "macos-unit-b", "macos-integration"] as $pr_only |
         (del(.changes, .["xtask-build"], .["macos-authority"], .["el1-native-tests"], .["el1-native-gate"], .["x86-kvm-tests"]) | with_entries(select(.key as $k | $pr_only | index($k) | not)) | all(.[]; .result == "success")) and
         (del(.changes, .["xtask-build"], .["macos-authority"], .["el1-native-tests"], .["el1-native-gate"], .["x86-kvm-tests"]) | with_entries(select(.key as $k | $pr_only | index($k)))
           | if $event == "merge_group" then all(.[]; .result == "skipped") else all(.[]; .result == "success") end)
       elif $root.changes.outputs.heavy == "true" and $root.changes.outputs.macos == "false" and ($root.changes.outputs.el1_native // "true") == "true" and ($root.changes.outputs.x86_kvm // "true") == "true" and ($is_lower | not) then
         # Linux-only (vars.CARRICK_CI_MACOS == "off", owner 2026-11-22 #231):
         # every non-macOS job must succeed and every macOS job must be skipped.
         (del(.changes, .["xtask-build"], .["macos-authority"], .["el1-native-tests"], .["el1-native-gate"], .["x86-kvm-tests"]) | with_entries(select(.key | startswith("macos-") | not)) | all(.[]; .result == "success")) and
         (del(.changes, .["xtask-build"], .["macos-authority"], .["el1-native-tests"], .["el1-native-gate"], .["x86-kvm-tests"]) | with_entries(select(.key | startswith("macos-"))) | all(.[]; .result == "skipped"))
       else false end)
    ' <<< "${CI_NEEDS:?}"
    child_pr=$(jq -r '.changes.outputs.child_pr // empty' <<< "${CI_NEEDS}" 2>/dev/null || true)
    if [[ -z "${child_pr}" ]]; then
        child_pr="${CI_CHILD_PR:-}"
    fi
    is_lower=$(jq -r '.changes.outputs.lower_layer // empty' <<< "${CI_NEEDS}" 2>/dev/null || true)
    if [[ "${is_lower}" == "true" || "${CI_LOWER_LAYER:-false}" == "true" ]]; then
        msg="lower stack layer: child PR #${child_pr:-unknown}"
        echo "${msg}"
        if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
            echo "${msg}" >> "${GITHUB_STEP_SUMMARY}"
        fi
    fi
    # A draft run skips the macOS unit shards and the heavy jobs, so its
    # green would let auto-merge land a PR they never ran on (#1321: #1315
    # landed a failing carrick-embed test this way). Everything it did run
    # passed; say so, and stay red until a ready-for-review run covers it.
    if [[ "${CI_EVENT}" == pull_request && "${CI_DRAFT:-false}" == true && "${is_lower}" != true && "${CI_LOWER_LAYER:-false}" != true ]]; then
        msg="draft run: the jobs that ran passed (hosted checks, lints and cross-compiles run on drafts), but the self-hosted macOS jobs and the signed gates were skipped, so this ci-ok can't land the PR. Mark it ready for review to run the full suite."
        echo "${msg}"
        if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
            echo "${msg}" >> "${GITHUB_STEP_SUMMARY}"
        fi
        exit 1
    fi

# Hosted Linux static decode gate; optional ELF override is for known-answer runs.
# Build-script JSON selects this build's production image without stale-file globs.
a64-census-gate elf="":
    #!/usr/bin/env bash
    set -euo pipefail
    export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}"
    logs="$CARGO_TARGET_DIR/a64-census-gate"
    mkdir -p "$logs"
    {{_cargo}} build -p carrick-cli --no-default-features --features syscall-shim,platform-linux --message-format=json > "$logs/build.json"
    out=$(jq -r 'select(.reason == "build-script-executed" and (.package_id | contains("carrick-el1-image"))) | .out_dir' "$logs/build.json")
    test -n "$out"
    export CARRICK_A64_ELF="$out/el1-target/aarch64-unknown-none-softfloat/el1-image/carrick-el1"
    override={{quote(elf)}}
    if [[ -n "$override" ]]; then export CARRICK_A64_ELF="$override"; fi
    export CARRICK_LLVM_OBJDUMP="${CARRICK_LLVM_OBJDUMP:-$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin/llvm-objdump}"
    spans=$(mktemp "$logs/loader-spans.XXXXXX")
    trap 'rm -f "$spans"' EXIT
    status=0
    "$CARGO_TARGET_DIR/debug/carrick" debug a64-census "$CARRICK_A64_ELF" --strict --export-loader-spans "$spans" > "$logs/report.json" || status=$?
    jq -er '"a64 census: spans=\(.spans | length) words=\([.counts[]] | add) unknown=\(.unknown_count) typed-undecoded=\(.typed_undecoded_count)"' "$logs/report.json"
    export CARRICK_A64_LOADER_SPANS="$spans"
    # Run every ignore-gated image and LLVM differential witness, even if strict failed.
    {{_cargo}} test -p carrick-softcpu-aarch64 --tests -- --ignored --nocapture || status=1
    exit "$status"
