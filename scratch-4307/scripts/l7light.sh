#!/bin/bash
cd /var/lib/carrick-conductor/l7; O=/tmp/w/st-4332; echo "light again, head $(git rev-parse --short HEAD)" >> $O/sum
for r in check-disk lint-domains check-debug-features deny check-matrix check-layering check-kernel-portable check; do s=$(date +%s); nice -n 5 just $r > $O/$r.log 2>&1; echo "$r rc=$? $(( $(date +%s)-s ))s" >> $O/sum; done
echo done > /tmp/w/l7light.rc
