#!/bin/bash
cd /var/lib/carrick-conductor/l7; O=/tmp/w/l7pre; rm -rf $O $O.rc; mkdir -p $O; echo "head $(git rev-parse --short HEAD)" > $O/sum
for r in doc clippy; do s=$(date +%s); just $r > $O/$r.log 2>&1; echo "$r rc=$? $(( $(date +%s)-s ))s" >> $O/sum; done
echo done > $O.rc
