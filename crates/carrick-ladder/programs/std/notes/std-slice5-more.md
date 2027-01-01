Slice 5's `forksigwalk` and `futexforkrequeue` programs (from `old`) live in `../std-slice5-more.x86_64.tar.xz` and `../std-slice5-more.aarch64.tar.xz`. What we changed:

- **`forksigwalk` captures `getpid()` before `fork()`**, exits 1 on `fork()`/`sigaction()` failure, and checks that `wait4` restarts without returning `EINTR` under `SA_RESTART`.
- **`futexforkrequeue` uses 6 children (wake 1, requeue 2, leave 3)**, waits on `/proc/<pid>/stat` for `'S'` and on a shared futex counter instead of fixed sleeps/timeouts, and leaves out fixed-word lines.
