# #4261 stop/continue conformance matrix

Standalone static C guest fixtures that settle how each blocking Linux wait
behaves across `SIGSTOP`/`SIGTSTP` and `SIGCONT` (and across a caught signal
arriving while stopped), per the owner's 2026-12-20 decision on #4261
("tests first").

## Layout

- `src/scm_common.h`, `src/scm_{sleep,futex,pipe,poll,suspend,sysv}_case.h`:
  shared helpers. Processes/threads synchronize with pipes and
  `/proc/<pid>/task/<tid>/{stat,syscall}` (no ordering sleeps). A bounded
  monotonic wait (`scm_hold_stop_ms`) is used solely to create a nonzero
  physical stop duration for sleep `*rem` and deadline checks.
- `src/<row>.c`: one small static C program per `wait kind × scenario` row
  (51 rows total).
- `build.sh [x86_64|aarch64] [output-dir]`: compiles all rows as static Linux
  ELFs (default output under `/var/tmp/rjc/scm-build/<arch>`).
- `run-oracle.sh`: runs every fixture in Docker (refuses to run while `carrick`
  is alive) and writes source-hash-validated oracle outputs plus
  `PROVENANCE.json`.
- `verify-oracle.py`: verifies every row's committed SHA-256 source hash
  (`sha256-sorted-headers-and-source-v1`, hashing all `src/*.h` sorted plus
  `src/<row>.c`).
- `oracle/amd64-docker-provisional/`: **provisional** x86_64 Docker oracle
  outputs captured on `debian:bookworm-slim` (`linux/amd64`, Linux 6.12).
- `oracle/arm64-native/`: the **authoritative** linux/arm64 oracle. The director
  ran every row natively, as root with a 20 s bound, on real Linux 6.12 arm64
  (a Debian 13 Lima VM on carrick-m4, which has no Docker), built with the
  guest gcc. All 51 rows are byte-identical to the amd64 Docker outputs.
  `verify-oracle.py --lane arm64-native` validates their source hashes.

## Output convention

Each fixture prints deterministic facts only (never raw nanosecond timestamps):

- `stop_ok`, `stop_sig`, `cont_ok`, `child_exited`, `child_exit_code`,
  `child_term_sig`: exact `waitpid(WUNTRACED|WCONTINUED|0)` observations.
- `ret` and `errno`: raw syscall return values, normalizing kernel `-errno`
  in `[-4095, -1]` to `ret=-1 errno=<n>` (so `clock_nanosleep` reports
  `errno=4` uniformly with `nanosleep`/`futex`/etc.).
- `early_return`: `1` if the child exited its wait within 300 ms of
  `SIGCONT` without waiting for the parent's post-continue wake; `0` if it
  restarted and stayed blocked until the wake.
- Sleep/timed-futex booleans (`rem_untouched`, `rem_gt_zero`, `rem_lt_req`,
  `rem_reflects_stop_time`, `rem_updated_second_stop`, `elapsed_ge_req`,
  `after_cont_ge_250`, `deadline_not_reset`, `after_cont_prompt`,
  `returned_promptly_after_cont`): coarse bounds with >= 200 ms slack.

## Clean room

Written from POSIX.1-2017, Linux man pages (`signal(7)`, `nanosleep(2)`,
`clock_nanosleep(2)`, `restart_syscall(2)`, `futex(2)`, `sigsuspend(2)`,
`pause(2)`, `poll(2)`, `select(2)`, `epoll_wait(2)`, `msgrcv(2)`, `msgsnd(2)`,
`semop(2)`, `waitpid(2)`, `sigaction(2)`), and live Docker oracle output. No
GPL or LGPL source was read.
