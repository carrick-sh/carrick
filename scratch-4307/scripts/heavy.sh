#!/bin/bash
# linking jobs, one at a time
R=/var/lib/carrick-conductor/repo; L=/var/lib/carrick-conductor/l7
until [ -f /tmp/w/build.rc ]; do sleep 3; done
cd $R; s=$(date +%s); just test-integration > /tmp/w/st-4370/test-integration.log 2>&1; echo "test-integration rc=$? $(( $(date +%s)-s ))s (rerun)" >> /tmp/w/st-4370/sum
cd $L; for r in test test-integration; do s=$(date +%s); just $r > /tmp/w/st-4332/$r.log 2>&1; echo "$r rc=$? $(( $(date +%s)-s ))s" >> /tmp/w/st-4332/sum; done
echo done > /tmp/w/heavy.rc
