#!/usr/bin/env bash
# #4176 known-answer mutants for GHCR CI image mirrors, manifest check, and
# idempotent exact-digest mirror script.
#   M1  fetch-arm64-python.sh: revert GHCR pull URL back to Docker Hub.
#   M2  fetch-arm64-python.sh: drop sha256sum --check --strict verification.
#   M3  Dockerfile: revert go-conformance FROM back to unpinned golang:1.24-bookworm.
#   M4  mirror-images.toml: change debian_trixie digest so Dockerfile diverges from manifest.
#   M5  mirror-ghcr-images.py: disable idempotent HEAD/GET early return.
#   M6a mirror-ghcr-images.py: ignore mirror HEAD Docker-Content-Digest mismatch alone.
#   M6b mirror-ghcr-images.py: ignore mirror GET Docker-Content-Digest header mismatch alone.
#   M7  mirror-ghcr-images.py: ignore mirror GET body sha256 mismatch alone.
#   M8  mirror-ghcr-images.py: weaken destination repo check to accept any host/path.
#   M9  mirror-ghcr-images.py: weaken upstream registry check to accept any host.
#   M10 mirror-ghcr-images.py: weaken RegistryClient origin check to accept any base URL.
set -euo pipefail

if ! (git diff --quiet HEAD && git diff --cached --quiet); then
    echo "refusing to run mutants on a dirty tree" >&2
    exit 1
fi

LOG_DIR="${LOG_DIR:-${TMPDIR:-/tmp}/4176-ghcr-mirrors-mutants}"
mkdir -p "$LOG_DIR"
RESTORE_FILES=(
    scripts/ci/fetch-arm64-python.sh
    scripts/ci/mirror-ghcr-images.py
    docker/go-conformance/Dockerfile
    docs/ci/mirror-images.toml
)
trap 'git checkout HEAD -- "${RESTORE_FILES[@]}"' EXIT

run_witness() {
    local test="$1" log="$2"
    CARGO_NET_OFFLINE=true cargo --locked --offline --config 'build.rustc-wrapper=""' \
        test --locked -p carrick-xtask --features carrick-xtask/default,carrick-xtask/impact,carrick-xtask/smoke-signed \
        --test ci_cache -- --exact "$test" --nocapture > "$log" 2>&1
}

mutate() {
    local file="$1" from="$2" to="$3"
    grep -F -q -- "$from" "$file" || { echo "MUTANT-SITE-MISSING $file: $from" >&2; exit 1; }
    FROM="$from" TO="$to" perl -0pi -e 's/\Q$ENV{FROM}\E/$ENV{TO}/' "$file"
    ! git diff --quiet -- "$file" || { echo "MUTANT-NO-CHANGE $file" >&2; exit 1; }
}

for test in \
    hosted_ci_images_are_pinned_to_ghcr_ci_mirror_manifest \
    fetch_arm64_python_pulls_only_from_ghcr_mirror_with_docker_hub_unreachable \
    mirror_ghcr_images_script_is_idempotent_and_verifies_exact_digests \
    mirror_ghcr_images_script_refuses_disallowed_registries_and_repos_without_network
do
    run_witness "$test" "$LOG_DIR/baseline-$test.log" || { echo "BASELINE-FAILED $test" >&2; exit 1; }
    echo "PASS baseline ci_cache::$test"
done

run_mutant() {
    local name="$1" test="$2" expected="$3" log="$LOG_DIR/$1.log" rc=0
    run_witness "$test" "$log" || rc=$?
    git checkout HEAD -- "${RESTORE_FILES[@]}"
    if [ "$rc" -eq 0 ]; then
        echo "SURVIVED $name (log: $log)" >&2
        exit 1
    fi
    if ! grep -F -q -- "$expected" "$log"; then
        echo "WRONG-REASON $name (rc=$rc without '$expected'; log: $log)" >&2
        exit 1
    fi
    echo "KILLED $name rc=$rc ($expected)"
}

# M1: revert fetch-arm64-python.sh back to Docker Hub token endpoint.
mutate scripts/ci/fetch-arm64-python.sh \
    'https://ghcr.io/token?service=ghcr.io&scope=repository:${mirror_repo}:pull' \
    'https://auth.docker.io/token?service=registry.docker.io&scope=repository:library/python:pull'
run_mutant M1 fetch_arm64_python_pulls_only_from_ghcr_mirror_with_docker_hub_unreachable "FORBIDDEN DOCKER HUB CONTACT"

# M2: remove sha256sum --check --strict from fetch-arm64-python.sh.
mutate scripts/ci/fetch-arm64-python.sh \
    'printf '\''%s  %s\n'\'' "$manifest_sha256" "$manifest" | sha256sum --check --strict' \
    ': # mutated: skipped sha256sum check'
run_mutant M2 fetch_arm64_python_pulls_only_from_ghcr_mirror_with_docker_hub_unreachable "tampered manifest must fail sha256sum check"

# M3: revert docker/go-conformance/Dockerfile to unpinned Docker Hub tag.
mutate docker/go-conformance/Dockerfile \
    'FROM ghcr.io/carrick-sh/ci-mirror/golang@sha256:1a6d4452c65dea36aac2e2d606b01b4a029ec90cc1ae53890540ce6173ea77ac' \
    'FROM golang:1.24-bookworm'
run_mutant M3 hosted_ci_images_are_pinned_to_ghcr_ci_mirror_manifest "must not reference \`FROM golang:\`"

# M4: alter debian_trixie digest in docs/ci/mirror-images.toml so Dockerfile diverges.
mutate docs/ci/mirror-images.toml \
    'digest = "sha256:3cda3ca472ce45507a5109c6a3907093e24d9ae67d55954c9a07a45665dafba2"' \
    'digest = "sha256:3cda3ca472ce45507a5109c6a3907093e24d9ae67d55954c9a07a45665dafba3"'
run_mutant M4 hosted_ci_images_are_pinned_to_ghcr_ci_mirror_manifest "not declared in docs/ci/mirror-images.toml"

# M5: break idempotency in scripts/ci/mirror-ghcr-images.py.
mutate scripts/ci/mirror-ghcr-images.py \
    'if not dry_run and verify_mirror_manifest(mirror, mirror_repo_path, expected_digest):' \
    'if False:'
run_mutant M5 mirror_ghcr_images_script_is_idempotent_and_verifies_exact_digests "re-run was not idempotent"

# M6a: disable mirror HEAD Docker-Content-Digest verification alone.
mutate scripts/ci/mirror-ghcr-images.py \
    'if head_dig and head_dig != expected_digest:' \
    'if False:'
run_mutant M6a mirror_ghcr_images_script_is_idempotent_and_verifies_exact_digests "mirror returning mismatched HEAD Docker-Content-Digest must fail closed"

# M6b: disable mirror GET Docker-Content-Digest header verification alone.
mutate scripts/ci/mirror-ghcr-images.py \
    'if get_dig and get_dig != expected_digest:' \
    'if False:'
run_mutant M6b mirror_ghcr_images_script_is_idempotent_and_verifies_exact_digests "mirror returning mismatched GET Docker-Content-Digest must fail closed"

# M7: disable mirror GET body sha256 verification alone.
mutate scripts/ci/mirror-ghcr-images.py \
    'if actual_dig != expected_digest:' \
    'if False:'
run_mutant M7 mirror_ghcr_images_script_is_idempotent_and_verifies_exact_digests "mirror returning mismatched GET body bytes must fail post-push verification"

# M8: weaken destination boundary in validate_mirror_repo to accept any host/path.
mutate scripts/ci/mirror-ghcr-images.py \
    'if not isinstance(mirror_repo, str) or not mirror_repo.startswith(ALLOWED_MIRROR_REPO_PREFIX):' \
    'host, _, path = mirror_repo.partition("/"); return f"https://{host}", path
    if False:'
run_mutant M8 mirror_ghcr_images_script_refuses_disallowed_registries_and_repos_without_network "disallowed destination different_host"

# M9: weaken upstream registry boundary in validate_upstream_registry to accept any host.
mutate scripts/ci/mirror-ghcr-images.py \
    'if not isinstance(upstream_registry, str) or upstream_registry not in ALLOWED_UPSTREAM_REGISTRIES:' \
    'return f"https://{upstream_registry}"
    if False:'
run_mutant M9 mirror_ghcr_images_script_refuses_disallowed_registries_and_repos_without_network "disallowed upstream other_host"

# M10: weaken RegistryClient origin validation in validate_registry_base_url.
mutate scripts/ci/mirror-ghcr-images.py \
    'self.base_url = validate_registry_base_url(base_url, allow_credentials=bool(password))' \
    'self.base_url = base_url.rstrip("/")'
run_mutant M10 mirror_ghcr_images_script_refuses_disallowed_registries_and_repos_without_network "RegistryClient must refuse"

echo "ALL 11 MUTANTS KILLED"
