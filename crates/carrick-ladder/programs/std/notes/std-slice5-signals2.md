Slice 5's `rt_sigtimedwait` and interval-timer signal programs (`itimerprofidle`, `nanosleeprem`, `preemptsigstorm`, `rtsigtimedwaitsiginfo`, `signalcalls`, `sigwaitalarm`, `sigwaitmatrix`, `sigwaitthread`, from `early-tests/slice5a`) live in `../std-slice5-signals2.x86_64.tar.xz` and `../std-slice5-signals2.aarch64.tar.xz`. What we changed:

- **`itimerprofidle` holds each tick against the CPU time that it reads itself.** A guest counts the time that a busy host takes from it, and those 100 ms can be over before its sleep has begun. Real Linux says the same if the program uses them up there.
