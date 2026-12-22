#!/bin/bash
# two.sh <worktree> <tag>: who takes each signal, per kind of root wait
cd /tmp/w/a64r
for m in 1 2 3; do aarch64-linux-gnu-gcc -w -DMODE=$m -nostdlib -static -no-pie -ffreestanding -O2 -fno-stack-protector -mno-outline-atomics -o two$m two.c; /tmp/w/a64run.sh $1 $2 two$m 25 pipe > /dev/null 2>&1 & done; wait
for m in 1 2 3; do echo "$2 mode $m: $(cat $2-two$m.out) $(cat $2-two$m.rc) $(grep -v ERROR $2-two$m.err | head -c 150)"; done
