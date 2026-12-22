#!/bin/bash
cd /var/lib/carrick-conductor/l7; rm -f /tmp/w/l7b.rc /tmp/w/l7rel.log
export CARGO_BUILD_JOBS=4
nice -n 10 just build-cpl0 > /tmp/w/l7cpl0.log 2>&1 || { echo "cpl0 failed" > /tmp/w/l7b.rc; exit; }
nice -n 10 cargo test --release --locked --offline --no-run -p carrick-cli --no-default-features --features platform-linux --test x86_soft_run --test x86_kvm_run > /tmp/w/l7rel.log 2>&1; echo "l7 release build rc=$?" > /tmp/w/l7b.rc
