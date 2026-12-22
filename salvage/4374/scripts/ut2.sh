#!/bin/bash
# unit tests of the shared guest kernel: parallel set and serial_host set side by side
cd /var/lib/carrick-conductor/lane/pr2-wt; L=../logs/pr2-ut; mkdir -p $L
cargo test --locked -p carrick-el1-linux --lib --no-run > $L/build-t.log 2>&1 || { grep -E "^error" -A12 $L/build-t.log | head -80; exit 1; }
bin=$PWD/$(grep -oE "target/[^)]*carrick_el1_linux-[0-9a-f]+" $L/build-t.log | tail -1)
cd crates/carrick-el1-linux; L=../../$L
($bin --skip serial_host > $L/t-par.log 2>&1; echo par $?) &
(CARRICK_X=1 $bin --test-threads=1 ipc::tests::serial_host > $L/t-ser-ipc.log 2>&1; echo ser-ipc $?) &
# each native serial test in its own process, a few at a time
($bin --list serial_host 2>/dev/null | sed -n 's/: test$//p' | grep -v "ipc::tests" | xargs -P 4 -I{} sh -c "$bin --exact {} > $L/ser-\$(echo {} | md5sum | cut -c1-8).log 2>&1 || echo FAIL {}" > $L/t-ser.log; echo "ser fails: $(wc -l < $L/t-ser.log)") &
wait
rm -f $L/ser-*.log.tmp
grep -hE "^test result|FAILED|panicked" $L/t-par.log $L/t-ser-ipc.log | sort | uniq -c | head -${1:-20}; head -20 $L/t-ser.log
