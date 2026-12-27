#!/bin/sh
# Why does a CPU of ours leave the guest, how often, and for how long? For `pingpong` and `calls`, on an Intel machine (#5236).
#   exits.sh             # on another CPU it says so, and ends with 2
#   exits.sh --any-cpu   # there too, to try the script
# It needs KVM that this user may open, `bpftrace`, and `sudo` for that alone. Nothing else may run a virtual machine meanwhile. Each
# trace ends by itself after 10 seconds, and all of it takes some three minutes behind the build. It ends with 1 if a trace has failed.
set -eu
cd "$(dirname "$0")/.."
vendor=$(sed -n 's/^vendor_id.*: //p' /proc/cpuinfo | head -1)
echo "$(sed -n 's/^model name.*: //p' /proc/cpuinfo | head -1), Linux $(uname -r), carrick $(git rev-parse HEAD)"
if [ "$vendor" != GenuineIntel ] && [ "${1-}" != --any-cpu ]; then
    echo "this is no Intel machine but $vendor, so there is nothing to see here: start it again, and maybe GitHub has one" >&2
    exit 2
fi
command -v bpftrace >/dev/null || { echo "it needs bpftrace: sudo apt-get install bpftrace" >&2; exit 1; }
folder=$(mktemp -d)
runs=
trap '[ -z "$runs" ] || kill "$runs" 2>/dev/null; rm -rf "$folder"' EXIT
failed=0

echo "
== This machine"
if grep -qw hypervisor /proc/cpuinfo; then
    echo "it is a guest itself, of: $(systemd-detect-virt 2>/dev/null || echo unknown)"
else
    echo "no hypervisor is below it"
fi
lscpu -e
# Each line has a file's name and what it says. A file that isn't there says nothing.
says() {
    for file; do
        [ ! -r "$file" ] || echo "$file: $(tr '\n' ' ' <"$file")"
    done
}
echo "
== What KVM has here, and what is on"
says /sys/module/kvm_intel/parameters/* /sys/module/kvm_amd/parameters/* /sys/module/kvm/parameters/*
echo "vmx flags: $(sed -n 's/^vmx flags.*: //p' /proc/cpuinfo | head -1)"
echo "
== How this Linux itself waits when it has nothing to do. Docker's programs wait so"
says /sys/devices/system/cpu/cpuidle/current_driver /sys/devices/system/cpu/cpuidle/current_governor \
    /sys/devices/system/cpu/cpu0/cpuidle/state*/name /sys/module/haltpoll/parameters/* /sys/module/cpuidle_haltpoll/parameters/*

cargo build --locked --release -p carrick-ladder --example alone
alone=target/release/examples/alone
# Two cores, as `against-docker` has them, and never two threads of one.
cpus=$(lscpu -p=CPU,CORE | grep -v '^#' | sort -t, -k2,2n -u | head -2 | cut -d, -f1 | paste -sd,)

# Ends by itself: a trace of the machine's start.
cat >"$folder/start.bt" <<'BT'
tracepoint:kvm:kvm_cpuid /pid == $1/ {
    @[args->function, args->index, args->rax, args->rbx, args->rcx, args->rdx] = count();
}
interval:s:5 { exit(); }
BT
# From one event to the next, a CPU is in the guest or in the host. If KVM goes back without a word, two exits follow each other, and the time
# between them counts as the guest's.
cat >"$folder/exits.bt" <<'BT'
tracepoint:kvm:kvm_entry /pid == $1 && @out[tid]/ { @host_ns[@why[tid]] = sum(nsecs - @last[tid]); }
tracepoint:kvm:kvm_entry /pid == $1/ { @last[tid] = nsecs; @out[tid] = 0; }
tracepoint:kvm:kvm_exit /pid == $1 && @last[tid]/ { @guest_ns = sum(nsecs - @last[tid]); }
tracepoint:kvm:kvm_exit /pid == $1/ {
    @last[tid] = nsecs;
    @out[tid] = 1;
    @why[tid] = args->exit_reason;
    @exits[args->exit_reason] = count();
}
interval:s:10 { exit(); }
END { clear(@last); clear(@out); clear(@why); }
BT
# `@msr` has 1 for a write or 0 for a read, and the number of the register: 2096 is 0x830, which sends an interrupt, and 2059 is 0x80b, the end
# of one. `@slept` and `@polled` say how a CPU waited in the host that had nothing to do.
cat >"$folder/more.bt" <<'BT'
tracepoint:kvm:kvm_msr /pid == $1/ { @msr[args->write, args->ecx] = count(); }
tracepoint:kvm:kvm_vcpu_wakeup /pid == $1 && args->waited/ { @slept = count(); @slept_ns = sum(args->ns); }
tracepoint:kvm:kvm_vcpu_wakeup /pid == $1 && !args->waited/ { @polled = count(); @polled_ns = sum(args->ns); }
tracepoint:kvm:kvm_apicv_inhibit_changed { @apicv_changed = count(); }
tracepoint:sched:sched_stat_runtime /pid == $1/ { @cpu_ns = sum(args->runtime); }
interval:s:10 { exit(); }
BT
# Where the time goes that `exits` counts as the guest's. KVM can't see the way into the guest and out of it, so that is in there too.
# `@shortest` has it nearly bare: the reason why the CPU came to the host before, the reason now, and the shortest time between the two.
# A CPU that the host's timer stops says where it was: `@at`. `@arrives_ns` is from a wake to the moment when the CPU that slept is let
# into the guest. There are two CPUs, so it's always the other one. AMD's numbers are other ones.
if [ "$vendor" = GenuineIntel ]; then hlt=12 timer=1; else hlt=120 timer=96; fi
cat >"$folder/where.bt" <<BT
BEGIN { @why[(uint32)0] = (uint32)0; }
tracepoint:kvm:kvm_msr /pid == \$1 && args->write && args->ecx == 0x830/ { @sent = nsecs; @sender = tid; }
tracepoint:kvm:kvm_entry /pid == \$1 && @sent && @sender != tid && @why[(uint32)tid] == $hlt/ {
    @arrives_ns = hist(nsecs - @sent);
    @sent = 0;
}
tracepoint:kvm:kvm_entry /pid == \$1/ { @in[tid] = nsecs; }
tracepoint:kvm:kvm_exit /pid == \$1 && @in[tid]/ {
    @shortest[@why[(uint32)tid], args->exit_reason] = min(nsecs - @in[tid]);
    @runs[@why[(uint32)tid], args->exit_reason] = count();
}
tracepoint:kvm:kvm_exit /pid == \$1/ { @why[(uint32)tid] = args->exit_reason; }
tracepoint:kvm:kvm_exit /pid == \$1 && args->exit_reason == $timer/ { @at[args->guest_rip] = count(); }
interval:s:10 { exit(); }
END { clear(@why); clear(@in); clear(@sent); clear(@sender); }
BT
# The twenty places in `@at` where the CPUs were most often, each with its share and the function that it's in.
places() {
    nm -C --defined-only target/release/x86_64-unknown-none/release/carrick-kernel-linux | grep -i ' [tw] ' | sort >"$folder/names"
    sed -n 's/^@at\[\(.*\)\]: \(.*\)/\1 \2/p' "$folder/where" | while read -r at times; do printf '%016x %s\n' "$at" "$times"; done |
        sort | awk 'FNR == NR { at[++n] = $1; name[n] = substr($0, 20); next }
            { while (n > now && at[now + 1] <= $1) now++; all += $2; times[$1] = $2; in_it[$1] = $1 < "8" ? "the program" : name[now] }
            END { for (one in times) printf "%5.1f%% %s %s\n", 100 * times[one] / all, one, in_it[one] }' "$folder/names" - |
        sort -rn | head -20 | cut -c1-150
}
# $1 is the trace, and $2 the process that it is about.
# bpftrace says "File exists" when both CPUs make the first entry of one kind, and one count is lost then. That is no failure, so what it
# says besides its numbers is only here if there are none.
traces() {
    if ! sudo bpftrace "$folder/$1.bt" "$2" >"$folder/$1" 2>&1 || ! grep -q '^@' "$folder/$1"; then
        echo "the trace \`$1\` has failed:"
        failed=1
        cat "$folder/$1"
        return
    fi
    grep '^[@[(]' "$folder/$1" | grep -v '^@at'
}
# Runs $1 so often that it outlasts every trace here, and waits until its kernel is built.
starts() {
    taskset -c "$cpus" "$alone" "$1" 1000 >"$folder/runs" &
    runs=$!
    until grep -q ready "$folder/runs"; do
        kill -0 "$runs" 2>/dev/null || { echo "$1 has ended early" >&2; exit 1; }
        sleep 0.1
    done
}
ends() {
    kill "$runs" 2>/dev/null || { echo "$1 has ended before the trace" >&2; failed=1; }
    wait "$runs" 2>/dev/null || true
    runs=
}
# The numbers of Intel's manual, volume 3, appendix C, and of AMD's, volume 2, appendix C.
names() {
    if [ "$vendor" = GenuineIntel ]; then
        echo "exits: 0 exception, 1 interrupt of the host, 7 interrupt window, 10 CPUID, 12 HLT, 28 control register, 30 port, 31 RDMSR, 32 WRMSR,"
        echo "40 PAUSE, 45 end of an interrupt, 48 and 49 page fault of the machine, 52 KVM's timer, 55 XSETBV, 56 write to the APIC"
    else
        echo "exits: 96 interrupt of the host, 100 interrupt window, 114 CPUID, 119 PAUSE, 120 HLT, 123 port, 124 MSR, 1024 page fault of the machine"
    fi
}

echo "
== What CPUID has told our kernel: leaf, index, EAX, EBX, ECX, EDX"
# Many short runs, so that machines start while it looks.
starts pingpong=1000
traces start "$runs"
ends pingpong
for program in pingpong calls; do
    echo "
== $program on CPUs $cpus, three times without a trace"
    taskset -c "$cpus" "$alone" "$program" 3 | grep took
    echo "== $program, traced"
    names
    grep -E 'PIN:|NPI:|PIW:|RES:|LOC:' /proc/interrupts
    starts "$program"
    traces exits "$runs"
    traces more "$runs"
    traces where "$runs"
    places
    ends "$program"
    grep took "$folder/runs" || true
    grep -E 'PIN:|NPI:|PIW:|RES:|LOC:' /proc/interrupts
done
exit "$failed"
