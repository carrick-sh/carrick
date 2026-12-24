#!/bin/sh
# Runs inside a container of Debian or Alpine that has strace too. For each line that a shell gets, it prints every call
# that its processes make, and then what comes out if one of the calls answers ENOSYS, each in turn.
#
# Many of those runs go side by side. `xargs` starts them, and not the shell with `&`: that ignores SIGINT in what it
# starts, and then no trap for it works. One that hangs is killed after five seconds.
#
# The shell that is traced gets what Docker gives a container's first program, and nothing else. This one here exports
# `PWD`, and a shell that finds that never calls `getcwd`.
set -u
export CLEAN="env -i PATH=$PATH HOSTNAME=$(hostname) HOME=/root"
cat >/tmp/without.sh <<'END'
call=$1
out=$(mktemp) err=$(mktemp)
$CLEAN timeout -s KILL 5 strace --kill-on-exit -f -o /dev/null -e "inject=$call:error=ENOSYS" sh -c "$LINE" </dev/null >"$out" 2>"$err"
status=$?
same=other
if [ $status = "$(cat /tmp/status)" ] && cmp -s "$out" /tmp/out && cmp -s "$err" /tmp/err; then same=same; fi
echo "without $call: $same, status $status stdout [$(head -c 60 "$out" | tr '\n' '|')] stderr [$(head -c 300 "$err" | tr '\n' '|')]"
END
one() {
    name=$1
    export LINE="$2"
    echo "=== $name: $LINE"
    $CLEAN strace -f -s 80 -o /tmp/trace sh -c "$LINE" </dev/null >/tmp/out 2>/tmp/err
    echo $? >/tmp/status
    echo "--- status $(cat /tmp/status) stdout [$(tr '\n' '|' </tmp/out)] stderr [$(tr '\n' '|' </tmp/err)]"
    cat /tmp/trace
    calls=$(sed -n 's/^[0-9]* *\([a-z_0-9]*\)(.*/\1/p' /tmp/trace | sort -u)
    echo "--- calls of $name:" $calls
    # Nobody can refuse these: the program would ask for ever, or crash behind a handler.
    echo "$calls" | grep -vxE 'exit|exit_group|rt_sigreturn' | xargs -P 8 -n 1 sh /tmp/without.sh | sort >/tmp/said
    cat /tmp/said
    fine=$(sed -n 's/^without \([a-z_0-9]*\): same.*/\1/p' /tmp/said | paste -s -d , -)
    echo "--- and without all of these at once"
    sh /tmp/without.sh "$fine"
}
echo "--- $(uname -srm), $(cat /etc/debian_version /etc/alpine-release 2>/dev/null)"
one demonstration 'seq 1000 | sort -rn | head -3'
one true true
one waits_behind 'seq 3 & wait'
one traps 'trap "echo hi" INT; kill -INT $$'
