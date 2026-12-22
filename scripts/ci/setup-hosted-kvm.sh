#!/usr/bin/env bash
# Prepare a GitHub-hosted Ubuntu x86_64 runner for `just test-kvm` (#3916).
#
# Grants runner access to `/dev/kvm` and matches the reference KVM lane host
# (`hz` / `willow`): THP `always` (a typed prerequisite of the THP witness),
# plain `core` core_pattern without apport's pipe (so native oracle signal
# statuses do not gain the core-dump bit under `ulimit -c 0`), and a tmpfs
# `TMPDIR` (6 GiB, exported via `$GITHUB_ENV`), and
# `kernel.perf_event_paranoid` 2 so the #3642 overhead gate can count the
# process's own user-mode instructions (owner decision, #4336). The gate
# fails closed when the counter is missing; it never skips.
set -euo pipefail

: "${RUNNER_TEMP:?}" "${GITHUB_ENV:?}"

infra_fail() {
    echo "::error title=Infrastructure::$1" >&2
    exit 75
}

printf 'CPU count: '
nproc || infra_fail 'nproc failed'
printf 'Kernel: '
uname -r || infra_fail 'uname failed'
awk '/^flags[[:space:]]*:/ {
    for (i = 1; i <= NF; i++) if ($i == "vmx" || $i == "svm") count[$i]++
} END {
    printf "CPU flags: vmx=%d svm=%d (logical CPUs)\n", count["vmx"], count["svm"]
}' /proc/cpuinfo || infra_fail 'reading /proc/cpuinfo flags failed'
awk -F': *' '/^vendor_id/ && !v { v = $2 } /^model name/ && !m { m = $2 }
    END { printf "CPU vendor: %s\nCPU model: %s\n", v, m }' /proc/cpuinfo ||
    infra_fail 'reading /proc/cpuinfo model failed'

[[ -c /dev/kvm ]] || infra_fail '/dev/kvm is missing or is not a character device'
printf '%s\n' 'KERNEL=="kvm", GROUP="kvm", MODE="0666", OPTIONS+="static_node=kvm"' |
    sudo tee /etc/udev/rules.d/99-kvm4all.rules > /dev/null ||
    infra_fail 'writing /etc/udev/rules.d/99-kvm4all.rules failed'
sudo udevadm control --reload-rules &&
    sudo udevadm trigger --name-match=kvm &&
    sudo udevadm settle --timeout=15 ||
    infra_fail 'reloading udev rules for /dev/kvm failed'
python3 -c "import os; os.close(os.open('/dev/kvm', os.O_RDWR))" ||
    infra_fail 'Runner user cannot open /dev/kvm read/write'

thp=/sys/kernel/mm/transparent_hugepage
echo always | sudo tee "$thp/enabled" > /dev/null ||
    infra_fail 'setting THP enabled=always failed'
grep -q '\[always\]' "$thp/enabled" ||
    infra_fail "THP stayed $(cat "$thp/enabled")"

if systemctl is-active --quiet apport.service; then
    sudo systemctl stop apport.service ||
        infra_fail 'stopping apport.service failed'
fi
echo core | sudo tee /proc/sys/kernel/core_pattern > /dev/null ||
    infra_fail 'setting core_pattern=core failed'
[[ $(cat /proc/sys/kernel/core_pattern) == core ]] ||
    infra_fail "core_pattern stayed $(cat /proc/sys/kernel/core_pattern)"

# The #3642 gate counts its own process's retired instructions (#4336).
echo 2 | sudo tee /proc/sys/kernel/perf_event_paranoid > /dev/null ||
    infra_fail 'setting kernel.perf_event_paranoid=2 failed'
(( $(cat /proc/sys/kernel/perf_event_paranoid) <= 2 )) ||
    infra_fail "perf_event_paranoid stayed $(cat /proc/sys/kernel/perf_event_paranoid)"

kvm_tmp="$RUNNER_TEMP/tmpfs"
mkdir -p "$kvm_tmp"
sudo mount -t tmpfs -o size=6g,mode=1777 carrick-tmp "$kvm_tmp" ||
    infra_fail 'mounting tmpfs TMPDIR failed'
echo "TMPDIR=$kvm_tmp" >> "$GITHUB_ENV"

printf 'THP enabled: %s\n' "$(cat "$thp/enabled")"
printf 'THP defrag: %s\n' "$(cat "$thp/defrag")"
printf 'perf_event_paranoid: %s\n' "$(cat /proc/sys/kernel/perf_event_paranoid)"
printf 'core_pattern: %s\n' "$(cat /proc/sys/kernel/core_pattern)"
printf 'TMPDIR: %s (%s)\n' "$kvm_tmp" "$(stat -f -c %T "$kvm_tmp")"
df -h "$kvm_tmp" || infra_fail 'df on tmpfs failed'
free -m
