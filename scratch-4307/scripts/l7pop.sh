#!/bin/bash
# l7: whole KVM suite once, then 20 runs each of the child-exit and control rows, then the soft x86 suite
D=/var/lib/carrick-conductor/l7; cd $D/crates/carrick-cli; O=/tmp/w/l7pop; rm -rf $O /tmp/w/l7pop.rc; mkdir -p $O
export CARRICK_REQUIRE_KVM=1 CARRICK_VCPU=hardware
B=../../target/release/deps/x86_kvm_run-a292bd1795ff7c0f
export B O
for t in a_childs_exit_interrupts mounted_static_x86_root_and_its_thread_sleep_in_ring; do
 seq 1 20 | xargs -P 4 -I{} sh -c "$B $t --nocapture > $O/$t.{}.log 2>&1; echo rc=\$? >> $O/$t.{}.log"
 echo "$t: $(cat $O/$t.*.log | grep '^rc=' | sort | uniq -c | tr '\n' ' ') passed-rows: $(cat $O/$t.*.log | grep -c '^test .* ok$')"
done > $O/sum
unset CARRICK_REQUIRE_KVM CARRICK_VCPU
RUST_TEST_THREADS=1 ../../target/release/deps/x86_soft_run-caa4013b88568d80 --nocapture > $O/soft.log 2>&1; echo "soft rc=$?" >> $O/sum
echo done > /tmp/w/l7pop.rc
