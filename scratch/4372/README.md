# Scratch from the #4372, #4373 and #4358 lane

Not for merging. It holds what the evidence on #4390 and #4391 was made with. The paths inside the scripts are the worker VM's and need changing.

- `exrace.c` (from #4372's description): a forked child execs while its other thread exits. Run `exrace f 200`.
- `exchain.c`: the same race in the run root, 200 execs in a row. Run `exchain 200`.
- Build both with `gcc -O1 -nostdlib -static -no-pie -fno-stack-protector -w`. Success is exit status 42 and 200 dots.
- `drive.py`: runs one of them on several carrick builds, interleaved.
- `drive2.py`: the same for the rows of `exec_witness.c`, which is on `origin/work/4352-l7b5-scout`.
- `mutants-4390.py`, `mutants-4391.py`: one mutant per claim of each PR.
- `gdbloop.sh`, `coreloop.sh`: rerun a test binary to catch a rare crash. `coreloop.sh` keeps cores of about 3 GB each and can fill the disk.
- `results/`: the raw output of the final runs.
