#!/usr/bin/env bash
# Exercise the installer with scripted apt responses. All writes stay in scratch.
set -euo pipefail
script=$(cd "$(dirname "$0")" && pwd)/apt-cached-install.sh
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
mkdir "$scratch/bin"
cat > "$scratch/ubuntu-release" <<'RELEASE'
ID=ubuntu
VERSION_CODENAME=noble
RELEASE
cat > "$scratch/bash-env" <<'BASH_ENV'
source() {
    [[ $1 == /etc/os-release ]] || return 1
    builtin source "$scratch/ubuntu-release"
    case $mode in
        non-ubuntu) ID=debian ;;
        invalid-codename) VERSION_CODENAME='bad suite' ;;
    esac
}
BASH_ENV
cat > "$scratch/bin/mock" <<'MOCK'
#!/usr/bin/env bash
set -euo pipefail
case ${0##*/} in
    sudo)
        case $1 in
            chown) exit 0 ;;
            tee)
                if [[ $2 == /etc/apt/sources.list.d/* ]]; then
                    echo source >> "$state/calls"
                    exec /usr/bin/tee "$state/ubuntu.sources"
                fi ;;
            apt-get|dpkg|rm) ;;
            *) exit 99 ;;
        esac
        exec "$@"
        ;;
    apt-get)
        while [[ $1 == -o ]]; do shift 2; done
        echo "$1" >> "$state/calls"
        case $1 in
            update) ;;
            install)
                if [[ $mode == missing || $mode == unavailable ||
                      $mode == non-ubuntu || $mode == invalid-codename ||
                      ( $mode == recover* && ! -f $state/ubuntu.sources ) ]]; then
                    echo 'E: Unable to locate package llvm' >&2
                    exit 100
                fi
                touch "$state/cache/llvm.deb"
                ;;
            *) exit 99 ;;
        esac
        ;;
    apt-cache)
        [[ $1 == policy ]] || exit 99
        if [[ $# == 1 ]]; then
            echo archive >> "$state/calls"
            if [[ $mode == missing ]]; then
                echo '     release v=24.04,o=Ubuntu,a=noble,n=noble,l=Ubuntu,c=main,b=amd64'
            fi
        else
            [[ $2 == -- ]] || exit 99
            package=${3%%:*}
            echo "candidate $package" >> "$state/calls"
            if [[ $package == llvm &&
                  ( $mode == missing || $mode == unavailable ||
                    $mode == non-ubuntu || $mode == invalid-codename ) ]]; then
                printf 'llvm:\n  Installed: (none)\n  Candidate: (none)\n'
            elif [[ $package == llvm && $mode == recover* && ! -f $state/ubuntu.sources ]]; then
                # apt-cache policy emits nothing for an unknown package.
                exit 0
            else
                printf '%s:\n  Installed: (none)\n  Candidate: 1:19.0-1\n' "$package"
            fi
        fi
        ;;
    dpkg)
        if [[ $1 == --print-architecture ]]; then
            if [[ $mode == recover-arm64 ]]; then
                echo arm64
            else
                echo amd64
            fi
            exit 0
        fi
        [[ $1 == -i && $# == 2 && $2 == "$state/cache/llvm.deb" ]] || exit 99
        echo dpkg >> "$state/calls"
        ;;
    *) exit 99 ;;
esac
MOCK
chmod +x "$scratch/bin/mock"
for command in sudo apt-get apt-cache dpkg; do
    ln -s mock "$scratch/bin/$command"
done
export scratch
export PATH="$scratch/bin:$PATH"

check() {
    local -x mode=$1 state=$scratch/$1
    local want_status=$2 expected=$3 status=0
    [[ -z ${only:-} || $mode == "$only" ]] || return 0
    mkdir -p "$state/cache"
    if [[ $mode == offline ]]; then
        printf 'clang\nllvm\n' > "$state/cache/complete"
        touch "$state/cache/llvm.deb"
    fi
    BASH_ENV="$scratch/bash-env" \
        "$script" "$state/cache" clang llvm > "$state/output" 2>&1 || status=$?
    if [[ $status != "$want_status" ]]; then
        echo "FAIL $mode: status $status, want $want_status"
        cat "$state/output"
        return 1
    fi
    diff -u --label "$mode expected calls" --label "$mode actual calls" \
        <(printf '%s\n' "$expected") "$state/calls"
    case $mode in
        recover*)
            local archive=https://archive.ubuntu.com/ubuntu
            if [[ $mode == recover-arm64 ]]; then
                archive=https://ports.ubuntu.com/ubuntu-ports
            fi
            grep -Fxq "URIs: $archive" "$state/ubuntu.sources"
            grep -Fxq 'Suites: noble noble-updates' "$state/ubuntu.sources"
            grep -Fxq 'Components: main restricted universe multiverse' "$state/ubuntu.sources"
            grep -Fxq 'Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg' "$state/ubuntu.sources"
            ;;
        missing|unavailable|non-ubuntu|invalid-codename)
            grep -Fq 'no install candidate for llvm' "$state/output"
            [[ ! -e $state/cache/complete ]]
            ;;
    esac
    echo "ok $mode"
}

only=${1:-}
recovery=$'update\ncandidate clang\ncandidate llvm\narchive\nsource\nupdate\ncandidate clang\ncandidate llvm'
check recover 0 "$recovery"$'\ninstall\ndpkg'
check recover-arm64 0 "$recovery"$'\ninstall\ndpkg'
check unavailable 1 "$recovery"
check missing 1 $'update\ncandidate clang\ncandidate llvm\narchive'
check non-ubuntu 1 $'update\ncandidate clang\ncandidate llvm'
check invalid-codename 1 $'update\ncandidate clang\ncandidate llvm'
check online 0 $'update\ncandidate clang\ncandidate llvm\ninstall\ndpkg'
check offline 0 dpkg
