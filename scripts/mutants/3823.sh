#!/usr/bin/env bash
# Run in a disposable checkout. Save the command and its output as evidence.
set -euo pipefail

case "${1:?expected CPL0-DUAL or CPL0-EMPTY}" in
    CPL0-DUAL)
        # Run on the pre-fix tree with both backend build scripts including
        # the same input module. Expect the live census to reject the span.
        exec just xtask authority-debt
        ;;
    CPL0-EMPTY)
        # Keep the watch list valid JSON so the test fails at its comparison,
        # after Cargo has run the production input publisher.
        publisher=crates/carrick-cpl0-build-inputs/build.rs
        git diff --quiet HEAD -- "$publisher"
        trap 'git restore --source=HEAD --worktree -- "$publisher"' EXIT
        python3 - "$publisher" <<'PY'
from pathlib import Path
import sys

path = Path(sys.argv[1])
source = path.read_text()
original = 'serde_json::to_string(&paths)?'
assert source.count(original) == 1
path.write_text(source.replace(original, 'serde_json::to_string(&paths[..0])?'))
PY
        cargo test --locked -p carrick-cpl0-build-inputs --test cpl0_watch_list \
            shared_build_dependency_publishes_the_derived_watch_list -- --exact
        ;;
    *)
        echo "unknown mutant: $1" >&2
        exit 2
        ;;
esac
