#!/bin/bash
# gdbloop.sh BIN CWD OUT COPIES ROUNDS : serial full suite under gdb, keep the backtrace of any SIGSEGV
B=$1; cd $2; O=$3; mkdir -p $O
for c in $(seq $4); do ( for r in $(seq $5); do
 RUST_TEST_THREADS=1 gdb -q -batch -ex 'set pagination off' -ex 'set debuginfod enabled off' -ex 'handle SIGSEGV stop print nopass' -ex 'handle SIGUSR1 SIGUSR2 SIGALRM SIGCHLD SIGURG SIGPIPE SIGTERM nostop noprint pass' -ex 'handle SIG34 SIG35 SIG36 SIG37 SIG38 SIG39 SIG40 nostop noprint pass' -ex run -ex 'printf "=====BT\n"' -ex bt -ex 'info registers rip rsp' -ex 'thread apply all bt 12' $B > $O/$c-$r.log 2>&1
 if grep -q 'received signal SIGSEGV' $O/$c-$r.log; then echo "$c-$r SEGV" >> $O/summary; elif grep -q 'test result: ok' $O/$c-$r.log; then echo "$c-$r ok" >> $O/summary; rm $O/$c-$r.log; else echo "$c-$r other" >> $O/summary; fi
done ) & done; wait; echo done >> $O/summary
