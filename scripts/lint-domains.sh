#!/usr/bin/env bash
set -euo pipefail

semgrep_bin="${SEMGREP_BIN:-semgrep}"
if ! command -v "$semgrep_bin" >/dev/null 2>&1; then
    echo "error: semgrep is not installed, so the typed-domain gate cannot run." >&2
    exit 1
fi

if [[ -z "${SSL_CERT_FILE:-}" || ! -r "${SSL_CERT_FILE}" ]]; then
    for candidate in \
        /etc/ssl/cert.pem \
        /etc/ssl/certs/ca-certificates.crt \
        /opt/homebrew/etc/ca-certificates/cert.pem
    do
        if [[ -r "$candidate" ]]; then
            export SSL_CERT_FILE="$candidate"
            break
        fi
    done
fi
if [[ -z "${SSL_CERT_FILE:-}" || ! -r "${SSL_CERT_FILE}" ]]; then
    echo "error: no readable CA bundle for semgrep; set SSL_CERT_FILE." >&2
    exit 1
fi

lint_tmp="$(mktemp -d "${TMPDIR:-/tmp}/carrick-semgrep.XXXXXX")"
trap 'rm -rf "$lint_tmp"' EXIT
export SEMGREP_LOG_FILE="${SEMGREP_LOG_FILE:-$lint_tmp/semgrep.log}"
if ! : >> "$SEMGREP_LOG_FILE"; then
    echo "error: cannot write semgrep log file: $SEMGREP_LOG_FILE" >&2
    exit 1
fi
export SEMGREP_SEND_METRICS=off
export SEMGREP_ENABLE_VERSION_CHECK=0
export OTEL_SDK_DISABLED=true

checked_configs=(
    .semgrep/typed-domains.yml
    .semgrep/exec-owner.yml
    .semgrep/host-authority-escape-hatches.yml
)
for checked_config in "${checked_configs[@]}"; do
    if [[ ! -r "$checked_config" ]]; then
        echo "error: required Semgrep config is missing: $checked_config" >&2
        exit 1
    fi
done

"$semgrep_bin" --test --config .semgrep/typed-domains.yml .semgrep/tests/contention.rs
"$semgrep_bin" --test --config .semgrep/typed-domains.yml .semgrep/tests/epoll-user-data.rs
"$semgrep_bin" --test --config .semgrep/exec-owner.yml .semgrep/tests/exec-owner.rs
"$semgrep_bin" --config .semgrep/ crates/ --severity ERROR --error --quiet
# Semgrep skips `tests/` directories by default, and this rule is about tests.
"$semgrep_bin" --test --config .semgrep/test-executables.yml .semgrep/tests/test-executables.rs
"$semgrep_bin" --config .semgrep/test-executables.yml --x-ignore-semgrepignore-files \
    crates/ --severity ERROR --error --quiet

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
python3 "$script_dir/migrate/check-host-authority-escape-hatches.py" --root .
python3 "$script_dir/migrate/check-carrier-only-process-invariant.py" --root .
python3 "$script_dir/migrate/check-address-domains.py" --check
