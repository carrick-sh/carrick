Slice 4 has 29, in `../std-slice4.x86_64.tar.xz` and `../std-slice4.aarch64.tar.xz`, from the same place. Most of them have threads, or wait for something. Seven others stay behind: `clock_nanosleep`, `clone`, `clone3` and `futex` in `..` are written anew from the manual pages. What we changed:

- **No sleep has to be long enough any more.** The old programs slept, hoped that the other side was waiting by then, and gave up after a few seconds. Now each step waits for the one before. This is in `execpipe`, `exitgroupmainthreads`, `exitgroupthreads`, `forkfpreclaim`, `forkstackstorm`, `pidnsinitreap`, `procladder_mixed`, `reparenttoinit`, the two `schedaffinity...`, `sharedanonfutexfork`, `threadspawn`, `vforkexecthread` and `waitidcputime`.
- **What went wrong is seen.** `clonefsumask`, `exitgroupthreads`, `vforkvmshare` and `waitidcputime` took a failed `fork`, or a child that ended badly, for a success. So did a part of `forkcowwaitoutput`. `altstacktid` never looked whether the main thread's stack had been set at all.
- **`futexdeadline` and `futexrealtime` want the whole wait.** Half of it was enough.
- **`forkfpreclaim` looks at arm64's registers too.** There it only said that all was well. It also looks at what `futex` answers, or it might never have waited. On both CPUs the registers are now written, kept over the blocking call and read in one piece of assembly.
- **`tlsswitch` runs on x86-64 too,** where the thread pointer is the base of FS. It makes a fixed number of rounds and no longer takes 4 seconds. It also wants a number from `gettid`: an error is the same in every thread, and it took that.
- **The two `schedaffinity...` need two CPUs,** and say so if there is only one.
- **`clockgetres` has -1 in the time before each call,** and `threadspawn` ends if a thread can't be made.
- **`mtidlesleep` sleeps for 1 second, not 20.** The 20 were there to count something from outside.
- **`vforkvmshare` also sees a parent that doesn't wait** for its child.
- **`exitgroupmainthreads` ends with 37,** because 0 is also what a process has that just returns.
- **`schedaffinitythreads` lost two lines** with numbers that depend on the machine.
- **A call that fails ends the program, also in a second thread or a child.** `must` in `src/lib.rs` looks at the answer of each call that nothing else looks at. Without it, `altstacktid`, `execpipe`, `forkcowwaitoutput` and `threadbarrier` waited for ever if a call wasn't there.
