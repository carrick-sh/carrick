Slice 5's `alarmretval` and `sigtimedwaitintr` programs (from `old`) live in `../std-slice5-timers.x86_64.tar.xz` and `../std-slice5-timers.aarch64.tar.xz`. What we changed:

- **`sigtimedwaitintr` waits on `/proc/<pid>/syscall` instead of fixed `usleep` delays**, waits without a timeout when expecting a signal, and checks that the bounded timeouts actually waited their full duration.
