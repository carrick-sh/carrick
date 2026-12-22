#!/bin/bash
# stages.sh <worktree> <tag>: every recipe of `just ci`, each with its own log and exit status, late ones first
cd $1; O=/tmp/w/st-$2; rm -rf $O $O.rc; mkdir -p $O; H=$(git rev-parse --short HEAD); echo "head $H" > $O/sum
for r in check-disk fmt-check doc clippy test test-integration lint-domains test-loom check-frame-pointers check-debug-features deny check-matrix check-layering check-kernel-portable check; do
  s=$(date +%s); just $r > $O/$r.log 2>&1; echo "$r rc=$? $(( $(date +%s)-s ))s" >> $O/sum
done
[ "$(git rev-parse --short HEAD)" = $H ] && [ -z "$(git status --short)" ] && echo "tree unchanged" >> $O/sum || echo "TREE CHANGED" >> $O/sum
grep -c "rc=0" $O/sum > $O.rc
