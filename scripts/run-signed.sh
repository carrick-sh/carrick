#!/bin/sh
# Signs a program so that it may use the hypervisor, then runs it. Cargo calls it on a Mac.
# With `--sign-only`, signs it and exits so a runner can start it many times.
sign_only=0
if [ "${1-}" = "--sign-only" ]; then
    sign_only=1
    shift
fi
hvf="$(dirname "$0")/../crates/carrick-hvf"
said=$(codesign --sign - --force --entitlements "$hvf/hv.entitlements" "$1" 2>&1) || {
    echo "$said" >&2
    exit 1
}
[ "$sign_only" -eq 1 ] && exit 0
exec "$(dirname "$0")/run-test.sh" "$@"
