#!/bin/sh
# Signs a program so that it may use the hypervisor, then runs it. Cargo calls it on a Mac.
hvf="$(dirname "$0")/../crates/carrick-hvf"
said=$(codesign --sign - --force --entitlements "$hvf/hv.entitlements" "$1" 2>&1) || {
    echo "$said" >&2
    exit 1
}
exec "$@"
