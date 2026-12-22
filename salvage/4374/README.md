# Scratch from the #4374 and #4378 lane

Not for merging. It keeps what the lane used to measure the two fixes. The hand-offs are on PR #4383 and issue #4378.

## `fixtures/`

Build each with `cc -O2 -static -nostdlib -ffreestanding -fno-stack-protector -fno-builtin -fno-pic -no-pie`. Exit code 42 means it passed. Some also build for AArch64, but they were only run on x86-64.

| File | What it does |
|---|---|
| `forkread.c` | `forkread <reads> r [e]`: one thread writes a byte and forks in a loop, the main thread reads it. With `e` it waits in `epoll_wait` first. The #4374 reproduction. |
| `forkmany.c` | The same beside several threads that fork. Prints the longest wait. |
| `readmany.c` | `readmany <forks> <r\|e\|b> <readers>`: a fixed number of forks beside readers that never stop. `b` reads 64 KiB at a time (#4393). |
| `vforks.c`, `vforkread.c` | A thread that vforks in a loop. The #4378 reproduction. |
| `uncont.c` | Cost of a read and an `epoll_wait` with no contention. |
| `4374-0-2.c`, `4378-0-2.c` | The programs from the two issues. |

## `mutants/`

Each patch adds a switch read from `MUTANT=<n>`, so one build runs them all. Apply it, build, run the script, and throw the tree away.

- `mut1.patch`, `mut1.sh`: #4374, the copy inside one hold (1 to 5)
- `mut3.patch`, `mut3.sh`: #4374, copies and forks taking turns (1 to 10); results in `results/mutants-turns.txt`
- `mut2.patch`, `mut2.sh`: #4378 (1 to 8)
- `exh.patch`: longer runs of the exhaustive schedule test

## `results/`

`ab-*.txt` has one line per live run: side (`base` is main), number, exit code, seconds. Exit 125 is a lost run.

| File | Fixture | Head |
|---|---|---|
| `ab-r.txt`, `ab-re.txt` | `forkread 20000 r`, and with `e` | `873df0074a` |
| `ab-r6.txt`, `ab-re6.txt` | the same | `fe10402914` |
| `ab-v.txt`, `ab-ve.txt` | 20,000 vforks, and with `epoll_wait` | `1fe3f2ec06` |

Main is `1e764c15c6` throughout. `pr4378.final.md` is a ready body for the #4378 pull request.

`gates-pr1b.txt` and `gates-pr2.txt` are the local gate runs. The neutral-debt and authority-debt passes in them had no base, so they didn't compare with main. Hosted CI did, and lint-domains fails on #4383.
