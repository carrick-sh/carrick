#!/bin/bash
# PR 1's last gates at the committed head, after the running push job ends
cd /var/lib/carrick-conductor/repo; O=../lane/logs/gates-pr1c; mkdir -p $O; : > $O/status
while kill -0 $1 2>/dev/null; do sleep 5; done
B=$(git merge-base origin/main HEAD); echo "head $(git rev-parse HEAD) base $B" >> $O/status
g(){ n=$1; shift; s=$SECONDS; "$@" > $O/$n.log 2>&1 </dev/null; echo "$n exit=$? $((SECONDS-s))s $(git rev-parse --short HEAD)" >> $O/status; }
g push git push origin HEAD:fix/4374-copyout-under-one-hold
g check-contract-change just check-contract-change $B HEAD
g lint-domains just lint-domains
g vmm-kvm cargo --locked check -p carrick-vmm-kvm
g check-linux just check-linux
g el1-image cargo --locked test -p carrick-el1-image
g test-touched just test-touched $B
echo finished >> $O/status
