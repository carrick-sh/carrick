#!/bin/bash
# 20 runs of the KVM row, 4 at a time (loaded box)
cd /var/lib/carrick-conductor/repo/crates/carrick-cli
export CARRICK_REQUIRE_KVM=1 CARRICK_VCPU=hardware
rm -rf /tmp/w/pop; mkdir -p /tmp/w/pop
seq 1 20 | xargs -P 4 -I{} sh -c '../../target/release/deps/x86_kvm_run-f8064dab9e714864 a_childs_exit_interrupts --nocapture > /tmp/w/pop/{}.log 2>&1; echo rc=$? >> /tmp/w/pop/{}.log'
cat /tmp/w/pop/*.log | grep "^rc=" | sort | uniq -c
