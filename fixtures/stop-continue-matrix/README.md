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
  (66 rows total).
- `build.sh [x86_64|aarch64] [output-dir]`: compiles all rows as static Linux
  ELFs (default output is a fresh `mktemp -d "${TMPDIR:-/var/tmp}/scm-build-${ARCH}.XXXXXX"`).
- `run-oracle.sh`: runs every fixture in Docker (refuses to run while `carrick`
  is alive), accepts `--build-dir DIR` and `--keep-build` so Carrick runs can
  reuse the exact same ELF artifacts, and writes source-hash-validated oracle
  outputs plus `PROVENANCE.json` (including per-binary `binary_sha256` under
  `sha256-elf-v1`).
- `verify-oracle.py`: verifies every row's committed SHA-256 source hash
  (`sha256-sorted-headers-and-source-v1`, hashing all `src/*.h` sorted plus
  `src/<row>.c`), `PROVENANCE.json` `binary_sha256` entries (`sha256-elf-v1`),
  and the presence of `blocked_ok=1` in every oracle row. Optional
  `--check-binaries DIR` verifies ELF files on disk match `PROVENANCE.json`.
- `oracle/amd64-docker-provisional/`: current `linux/amd64` Docker oracle
  outputs captured on `debian:bookworm-slim` (`linux/amd64`, Linux 6.12).
- `oracle/arm64-native/`: the **authoritative** linux/arm64 oracle. The director
  ran all 66 rows natively, as root with a 20 s bound, on Linux 6.12 arm64 (a
  Debian 13 Lima VM on carrick-m4, guest gcc), three runs per row, with every
  run byte-identical. PROVENANCE.json pins each binary's SHA-256. It matches
  amd64 on 65 rows. `poll_timeout_retention` differs because arm64 has no
  `SYS_poll`: libc `poll()` issues `ppoll`, which freezes the remaining time
  across a stop.

## Preconditions and exit 97

Every fixture enforces its ordering and timing preconditions and exits **97**
(never printing a wrong semantic verdict) when a precondition is unmet:

- `scm_wait_blocked()` requires `/proc/<pid>/task/<tid>/stat` to show `'S'`
  AND `/proc/<pid>/task/<tid>/syscall` to match the row's per-ISA syscall
  allowlist. It fails closed (exit 97) if `/proc/.../syscall` is missing or
  unreadable. On success it prints `blocked_ok=1`.
- Before waking a restarted wait (including `FUTEX_WAIT` before setting the
  word or calling `FUTEX_WAKE`), rows re-verify blocking in the expected
  syscall (or `SYS_restart_syscall` where Linux uses it) and print
  `wake_blocked_ok=1` or exit 97. Double-stop rows verify `stop2_blocked_ok=1`
  (`nanosleep_restart_second_stop_usr1` strictly requires
  `SYS_restart_syscall`).
- Timed rows check the pre-stop delay (`<= 400 ms`, `<= 300 ms` on past-expiry
  rows) and stop-hold overshoot (`<= stop_ms + 350 ms`) and exit 97 on host
  starvation.
- Per-ISA syscall notes:
  - `select_stop_cont` and `select_timeout_retention` call raw `SYS_select`
    under `#ifdef __x86_64__`; arm64 has no `SYS_select`, so on arm64 they call
    libc `select()` and check `SYS_pselect6`.
  - `poll_stop_cont` and `poll_timeout_retention` call raw `SYS_poll` under
    `#ifdef SYS_poll`; arm64 has no `SYS_poll` and checks `SYS_ppoll`.
  - `pause_stop_cont_then_sig` calls raw `SYS_pause` under `#ifdef SYS_pause`;
    arm64 has no `SYS_pause` and checks `SYS_ppoll`.
  - `semop_stop_cont` accepts both `SYS_semop` and `SYS_semtimedop` because
    glibc's `semop()` issues `semtimedop`.

## Output convention

Each fixture prints deterministic facts only (never raw nanosecond timestamps):

- `blocked_ok=1` (plus `wake_blocked_ok=1` / `stop2_blocked_ok=1` where
  applicable): `/proc` syscall-blocking precondition proofs.
- `stop_ok`, `stop_sig`, `cont_ok`, `child_exited`, `child_exit_code`,
  `child_term_sig`: exact `waitpid(WUNTRACED|WCONTINUED|0)` observations.
- `ret` and `errno`: raw syscall return values, normalizing kernel `-errno`
  in `[-4095, -1]` to `ret=-1 errno=<n>` (so `clock_nanosleep` reports
  `errno=4` uniformly with `nanosleep`/`futex`/etc.).
- `early_return`: `1` if the child exited its wait within 900 ms of
  `SIGCONT` without waiting for the parent's post-continue wake (midpoint
  between 0 ms and the 1800 ms remaining timed wait); `0` if it restarted and
  stayed blocked until the wake.
- Sleep/timed-futex booleans (`rem_untouched`, `rem_gt_zero`,
  `rem_le_req_plus_1ms`, `rem_reflects_stop_time`, `rem_updated_second_stop`,
  `elapsed_ge_req`, `after_cont_ge_mid`, `deadline_not_reset`,
  `after_cont_prompt`, `returned_promptly_after_cont`): symmetric midpoint
  thresholds between the competing hypotheses (`futex_timed_past_expiry` and
  `futex_wait_bitset_abs_past_expiry` use 1000 ms timeout / 2200 ms hold with
  500 ms midpoint).
- `poll` vs `ppoll`/`select`/`pselect6` timeout retention (Linux 6.12):
  `poll_timeout_retention` keeps an absolute monotonic end time and times out
  before data arrives at +1500 ms after a 1000 ms stop on a 2000 ms timeout
  (`ret=0`, `timed_out_before_data=1`); `ppoll`, `select`, and `pselect6`
  freeze remaining time at stop time and wake when data arrives (`ret=1`,
  `timed_out_before_data=0`).

## Clean room

Written from POSIX.1-2017, Linux man pages (`signal(7)`, `nanosleep(2)`,
`clock_nanosleep(2)`, `restart_syscall(2)`, `futex(2)`, `sigsuspend(2)`,
`pause(2)`, `poll(2)`, `select(2)`, `epoll_wait(2)`, `flock(2)`, `fcntl(2)`,
`pipe(2)`, `recvfrom(2)`, `sendto(2)`, `msgrcv(2)`, `msgsnd(2)`, `semop(2)`,
`waitpid(2)`, `sigaction(2)`), and live Docker oracle output. No GPL or LGPL
source was read.
