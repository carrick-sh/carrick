# Scratch review programs for PR #4967 (#4964)

Build all C programs:
`for f in churn_all compute_hog compute_one_cpu fork_exec_tight heap_piece_race many_waiters_oom oom_loop oom_loop_real oom_race oom_race_ts oom_variants oom_variants_delay pipe_exec_oom sigkill_memwait sigkill_timed small_exec steady_cpu steady_work true_oom true_oom_real true_oom_timed true_oom_vs_churn; do gcc -O2 -nostdlib -static -fno-pie -no-pie -fno-stack-protector -ffreestanding -o "$f" "$f.c"; done`

Build the KVM runner: `cargo build --manifest-path scratch_review/runner/Cargo.toml --release` (let `R=scratch_review/runner/target/release/oom-runner`, `K=<kernel-bin>`).

- `oom_race.c` (from salvage): `$R --kernel $K --cpus 2 --mem-mb 256 --runs 100 --prog ./oom_race -- 236 48 1 0` (munmap vs child touch; optional 4th arg `delay_iters`).
- `oom_variants.c` (from salvage): `$R --kernel $K --cpus 2 --mem-mb 256 --runs 100 --prog ./oom_variants -- <0=brk|1=MAP_FIXED|2=fork> 236 48 1`.
- `pipe_exec_oom.c` (from salvage): `$R --kernel $K --cpus 2 --mem-mb 256 --runs 100 --bring /small=./small_exec --prog ./pipe_exec_oom -- 236 48 1`.
- `oom_race_ts.c`: `$R --kernel $K --cpus 2 --mem-mb 256 --runs 10 --prog ./oom_race_ts -- <0=munmap|1=brk|2=MAP_FIXED> 236 48 10 <delay>` (classifies kills as `before_free`/`during_free`/`after_free` via `rdtsc`).
- `oom_variants_delay.c`: `$R --kernel $K --cpus 2 --mem-mb 256 --runs 20 --prog ./oom_variants_delay -- <0=brk|1=MAP_FIXED> 236 48 1 <delay>`.
- `churn_all.c`: `$R --kernel $K --cpus 4 --mem-mb 256 --runs 5 --prog ./churn_all -- <workers> <chunk_mb> <rounds> <0=munmap|1=brk|2=MAP_FIXED|3=mixed>`.
- `sigkill_memwait.c`: `$R --kernel $K --cpus 4 --mem-mb 256 --runs 5 --bring /small=./small_exec --prog ./sigkill_memwait -- 236 48 10 500`.
- `sigkill_timed.c`: `$R --kernel $K --cpus 4 --mem-mb 256 --runs 5 --bring /small=./small_exec --prog ./sigkill_timed -- 236 48 10 500` (measures `SIGKILL`-to-`wait4` cycles via `rdtsc`).
- `fork_exec_tight.c`: `$R --kernel $K --cpus 4 --mem-mb 256 --runs 5 --bring /small=./small_exec --prog ./fork_exec_tight -- 210 16 20`.
- `compute_one_cpu.c`: `$R --kernel $K --cpus 4 --mem-mb 256 --runs 5 --prog ./compute_one_cpu -- 220 60 5`.
- `compute_hog.c`: `$R --kernel $K --cpus 4 --mem-mb 256 --runs 5 --prog ./compute_hog -- 4 10`.
- `true_oom.c` / `true_oom_timed.c` (single >RAM mmap, returns ENOMEM): `$R --kernel $K --cpus 4 --mem-mb 256 --runs 5 --prog ./true_oom_timed -- <0=alone|1=spinner|2=2MB_churn|3=3x4KB_pipe_churn> 512`.
- `true_oom_real.c` (multiple <RAM mmaps, hits real OOM kill `child_st=9`): `$R --kernel $K --cpus 4 --mem-mb 256 --runs 5 --prog ./true_oom_real -- <0=alone|1=spinner|2=2MB_churn|3=3x4KB_pipe_churn> 160`.
- `true_oom_vs_churn.c`: `$R --kernel $K --cpus 4 --mem-mb 256 --runs 5 --prog ./true_oom_vs_churn -- 248 16`.
- `many_waiters_oom.c`: `$R --kernel $K --cpus 8 --mem-mb 256 --runs 5 --prog ./many_waiters_oom -- 64 200 2 3`.
- `heap_piece_race.c`: `$R --kernel $K --cpus 4 --mem-mb 64 --runs 5 --prog ./heap_piece_race -- 4 200 10 36`.
- `two_containers` (`oom_loop.c` / `oom_loop_real.c` + `steady_cpu.c` / `steady_work.c`): `$R --kernel $K --cpus 4 --mem-mb 256 --two-cont --steady-iters 10 --prog ./oom_loop_real --arg 10 --arg 160 --prog2 ./steady_work --arg 100` (use `--two-cont-no-oom` for baseline).
- `small_exec.c`: helper target for `execve("/small")`, passed via `--bring /small=./small_exec`.
