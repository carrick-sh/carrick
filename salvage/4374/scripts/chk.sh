#!/bin/bash
# compile the three images and the host test targets at once
cd /var/lib/carrick-conductor/repo; L=../lane/logs
(cargo check --locked -p carrick-el1-linux > $L/check-el1linux.log 2>&1; echo host $?) &
(cargo --locked check -p carrick-x86-cpl0 --profile el1-image --target x86_64-unknown-none > $L/check-cpl0.log 2>&1; echo cpl0 $?) &
(cargo --locked check -p carrick-el1-linux --profile el1-image --target aarch64-unknown-none-softfloat > $L/check-a64.log 2>&1; echo a64 $?) &
wait
grep -hE "^(error|warning)" -A14 $L/check-el1linux.log $L/check-cpl0.log $L/check-a64.log | head -${1:-120}
