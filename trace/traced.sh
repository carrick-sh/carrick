#!/bin/bash
# trace/traced.sh NAME SCRIPT ROW: one run under a trace, from the repository's root. Everything ends by itself.
#   cargo build --release -p carrick-ladder --bin sort-trace
#   trace/traced.sh file line.bt '4:LC_ALL=C sort -S 600M --parallel=4 /lines >/dev/null' && python3 trace/table.py target/file.trace
LATER=2500 timeout 60 target/release/sort-trace 1 "$3" > "target/$1.out" 2>&1 & P=$!
for _ in $(seq 400); do grep -q ready "target/$1.out" 2>/dev/null && break; kill -0 $P 2>/dev/null || break; sleep .05; done
timeout 20 sudo bpftrace "trace/$2" 6 > "target/$1.trace" 2>&1; wait $P; tail -1 "target/$1.out"
