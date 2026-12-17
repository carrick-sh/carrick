#!/usr/bin/env bash
set -euo pipefail

root=${1:?usage: fetch-arm64-python.sh FIXTURE_ROOT}
mkdir -p -- "$root"

# linux/arm64 manifest of the python:3.12-slim image mirrored under
# ghcr.io/carrick-sh/ci-mirror/python (docs/ci/mirror-images.toml, #4176) and
# used by soft_cpu_runs_dynamic_cpython_through_el1_vectors_with_fixture_replies.
manifest_sha256=c61cffc3bacb94ed026ff8b45d5114b7693dd0420baca0a1ace0e3d0ce9035fd
mirror_repo="carrick-sh/ci-mirror/python"
image="ghcr.io/${mirror_repo}@sha256:$manifest_sha256"

# Keep the exact registry manifest so the Rust witness can verify its identity.
token=$(curl --fail --silent --show-error \
    "https://ghcr.io/token?service=ghcr.io&scope=repository:${mirror_repo}:pull" |
    jq --exit-status --raw-output .token)
manifest=$(mktemp)
trap 'rm -f -- "$manifest"' EXIT
curl --fail --silent --show-error \
    --header "Authorization: Bearer $token" \
    --header 'Accept: application/vnd.oci.image.manifest.v1+json' \
    "https://ghcr.io/v2/${mirror_repo}/manifests/sha256:$manifest_sha256" \
    --output "$manifest"
printf '%s  %s\n' "$manifest_sha256" "$manifest" | sha256sum --check --strict

docker pull --platform linux/arm64 "$image"
container=$(docker create --pull never --platform linux/arm64 "$image")
trap 'rm -f -- "$manifest"; docker rm "$container" >/dev/null' EXIT
docker export "$container" | tar --extract --no-same-owner --directory "$root"
install -m 644 "$manifest" "$root/.carrick-image-manifest.json"
