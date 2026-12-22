#!/bin/bash
# build CPL0 + the release CLI and its x86 test binaries; cost rows; KVM population
cd /var/lib/carrick-conductor/repo; rm -f /tmp/w/build.rc /tmp/w/cost.out /tmp/w/pop.out /tmp/w/rel.log
just build-cpl0 > /tmp/w/cpl0.log 2>&1 || { echo "cpl0 failed" > /tmp/w/build.rc; exit; }
cargo test --release --locked --offline --no-run -p carrick-cli --no-default-features --features platform-linux --test x86_soft_run --test x86_kvm_run > /tmp/w/rel.log 2>&1 || { echo "release failed" > /tmp/w/build.rc; exit; }
cp target/release/carrick /tmp/w/bin-head; rm -rf /tmp/w/cost-head; /tmp/w/cost.sh /tmp/w/bin-head /tmp/w/cost-head 1 > /tmp/w/cost.out 2>&1
B=$(sed -n 's/.*Executable tests.x86_kvm_run.rs (\(.*\))/\1/p' /tmp/w/rel.log); sed -i "s#target/release/deps/x86_kvm_run-[0-9a-f]*#$B#" /tmp/w/pop.sh
/tmp/w/pop.sh > /tmp/w/pop.out 2>&1
echo "ok" > /tmp/w/build.rc
