#!/bin/bash
# gates.sh <base> <outdir>: each gate on its own, status and log kept separately
cd ${WT:-/var/lib/carrick-conductor/repo}; base=$1; o=$2; mkdir -p $o; : > $o/status
g(){ n=$1; shift; s=$SECONDS; "$@" > $o/$n.log 2>&1 </dev/null; echo "$n exit=$? $((SECONDS-s))s" >> $o/status; }
g fmt-check just fmt-check
g check-contract-change just check-contract-change $base HEAD
g lint-domains just lint-domains
g authority-debt just xtask authority-debt --source-only
g build-cpl0 just build-cpl0
g vmm-kvm cargo --locked check -p carrick-vmm-kvm
g check-linux just check-linux
g clippy just clippy
g test-touched just test-touched $base
echo finished >> $o/status
