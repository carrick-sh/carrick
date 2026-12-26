Scratch for #5146. This branch never lands.

It has the first thread (#5153 at 36ea8557f0), #5165, A1 and A2, and the yardstick of #5155 with two rows more, `pairs-1` and `pairs-4`.

    cargo build --locked --release -p carrick-ladder --bin against-docker --bin zz-row
    target/release/against-docker --cpus=4 touches-4-apart=15 pairs-4=100000     # beside Docker, no trace
    target/release/zz-row touches-4-apart 4 1 &                                  # one row on carrick alone, for a trace
    sleep 2; timeout 60 sudo bpftrace scratch/where.bt 5 | grep '^@' > trace; wait
    python3 -I scratch/names.py target/x86_64-unknown-none/release/carrick-kernel-linux trace
