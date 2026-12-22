#!/bin/bash
cd /var/lib/carrick-conductor/l7; O=/tmp/w/st-4332; rm -rf $O $O.rc; mkdir -p $O; H=$(git rev-parse --short HEAD); echo "head $H" > $O/sum
run() { s=$(date +%s); just $1 > $O/$1.log 2>&1; echo "$1 rc=$? $(( $(date +%s)-s ))s" >> $O/sum; }
for r in check-disk fmt-check doc clippy lint-domains check-frame-pointers check-debug-features deny check-matrix check-layering check-kernel-portable check; do run $r; done
until grep -q "^test-integration rc" /tmp/w/st-4370/sum; do sleep 5; done
for r in test test-integration test-loom; do run $r; done
[ "$(git rev-parse --short HEAD)" = $H ] && [ -z "$(git status --short)" ] && echo "tree unchanged" >> $O/sum || echo "TREE CHANGED" >> $O/sum
echo done > $O.rc
