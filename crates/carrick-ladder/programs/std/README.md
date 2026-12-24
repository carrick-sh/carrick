# Slice 2's programs from the old carrick

The old carrick has 564 small Linux programs, `conformance-probes` on `old`. `docs/design/linux-tests.md` gives 31 of them to slice 2, and these are those, from `old` at 0dca8939e7. Some of a later slice are here too, and they are [only recorded](#only-recorded-slices-3-to-5). Their comments still speak of the old carrick, because each was written for a mistake that it had.

`src/bin/` has one program in each file, and `src/lib.rs` has what several need. What real Linux says to each is in `../../native`.

## What we changed

- **A child that ends badly is seen.** `forkcow` and `waitexitstorm` never looked. `forkaltstack`, `forkhighva` and `forkfpregs` asked `wait4` again for as long as it failed, so with a wrong `wait4` they would hang and never say why. Now `forkcow` and those three ask again only if a signal came between, and say how the child ended. `waitexitstorm` stops at the first child that didn't end with 0.
- **A `fork` that fails is no child that ended well.** `wait4` takes the -1 that it gives, and `bigread`, `forkcow` and `forkhighva` then printed all that they should, although nothing had run. `Child` in `src/lib.rs` can't be made from -1, and the program ends. It also ends if nobody can wait for the child: `bigread`, `forksnapshot` and `pidnsroot` didn't look.
- **`bigread` takes only the two answers that Linux can give:** 4 bytes, or EFAULT. It took every number of bytes, so also 0.
- **`forkfpregs` asks on x86-64 too,** about XMM0 and XMM15.
- **`ctrel0`, `mailboxregs`, `nativex18` and `syscallregpreserve` are for arm64 only.** They ask about registers that no other CPU has. The last three used to print "not applicable" on x86-64, and passed there.
- **A `close` or `munmap` that fails is seen.** It was a tidying up that nobody listened to in `bigread`, `forkaltstack`, `forkfpregs`, `forksnapshot`, `mmaprecl`, `mmapzerofill`, `pidnsroot` and `pipeszcrossend`. Now `must` in `src/lib.rs` ends the program.
- What no program here uses is gone: most of `src/lib.rs`, and `flate2`.

`execpermitchurn` calls `execve` only if it finds `EXECPERMITCHURN_MODE=execve` in its environment. So it has two cases, with that and without.

## Only recorded: slices 3 to 5

**Nobody has run these on carrick, and most of them can't run there yet.** We only have what real Linux says to each, in `../../native/recorded-only`, so that each slice finds its yardstick ready. `../../src/early.rs` has the list. When a slice begins, its programs move from there to the list of what must pass, and their records move too.

They find a few files more than slice 2's: a small `/etc`, `/bin/true`, a name for the machine. All of it is read-only. `src/early.rs` has these too.

Slice 3 has all of its 19, in `../std-slice3.x86_64.tar.xz` and `../std-slice3.aarch64.tar.xz`, also from `old` at 0dca8939e7. What we changed:

- **`mapfixed`, `mapfixedfork`, `recursionguard` and `rosharedbus` say how their child ended.** The first two asked `wait4` again for as long as it failed, and never looked at the answer. The other two took a failed `fork` or `wait4` for a success. The child of `recursionguard` now ends with 42, and only behind the recursion.
- **`mapfixedfork` doesn't hang if its child is gone.** Parent and child close the ends of the pipes that they don't use, and both look whether they could write.
- **`forkserial` just waits for its children.** It gave each 4 seconds, and asked over and over. It can no longer measure its own time either, which nothing here asked for.
- **`recursionguard` no longer asks how large the C library thinks the stack is.** glibc says 8 MiB. musl measures how far the stack has grown, so the line was always `false`.
- **`mmapv8align` runs on x86-64 too, and uses its memory.** It made its calls with arm64 instructions, and now it uses the C library's `mmap`, `munmap` and `madvise`. It never touched what it had got.
- **`mmaptrimprotect` looks at what `madvise` answers.**
- **`devnullseek` wants the 0 that `lseek` gives for `/dev/null`, `closedstdio` wants EBADF from `isatty`, and `selfhostnameresolve` wants 127.0.1.1.** They took every number that is no error, every error, and every address.
- **`mremapgrow` looks at what `mprotect` answers.** Without that, its pages were never split, and it said the same. The `close` or `munmap` of `devnullseek`, `hugepage`, `mapfixed`, `mapfixedfork`, `openempty`, `rlimitasdata`, `rlimitnofile` and `rosharedbus` is seen too.
- **`accessx` has Linux's answers in its comments.** Its code is as it was.
- **`forkserial` has two cases,** and in one the parent writes to its memory between two forks.

Slice 4 has 29 of its 36, in `../std-slice4.x86_64.tar.xz` and `../std-slice4.aarch64.tar.xz`, from the same place. Most of them have threads, or wait for something. The other seven are left out, to be written anew from the manual pages: `clone3args`, `clonebasic`, `clocknanosleepcpu`, `futexextra`, `futexprivatewakeexact`, `futexrequeue` and `futexwakeexact`. What we changed:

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

Slice 5 has 118. 40 are left out, to be written anew from the manual pages. The first 33 are here, in `../std-slice5a.x86_64.tar.xz` and `../std-slice5a.aarch64.tar.xz`: signals, for one process, for its threads and between processes. `../../src/early.rs` names the others, each with the reason. What we changed:

- **No wait has a limit, and no sleep has to be long enough.** `killrt`, `procsignalmask`, `sigchld`, `sigqueueusr1` and `sigstopjobcontrol` slept or asked again and again, and gave up after some seconds. Now a child blocks the signal until it waits for it, or a pipe says that it is ready. Where a sleep is left, the answer is right without it too.
- **`xprocsigign` knows that it is process 1.** For that one, a signal without a handler does nothing. So a child asks, and it shows that the same signal ends a process that doesn't ignore it. `pidnsinitsig` is about process 1, and says whether it is.
- **`sigchld` wants ECHILD if SIGCHLD is ignored.** It took a child that somebody could still wait for as well.
- **`sigreenter` has a larger stack for its handler.** Two frames didn't fit on a CPU with AVX-512.
- **`nanosleeprem` measures the sleep.** What is left and what has passed have to be the whole. It took the time that had passed for the time that is left.
- **`sigunblockpending`, `saresethand` and `sigreenter` look at more:** that the signals wait while they are blocked, that the action is the default one already when the handler begins, and that the handler runs on the other stack.
- **`eventfdsignalmatrix` prints each answer,** and `sigpairrace` whether both signals wait and how often each handler ran. `sigwaitmatrix` asks Linux itself about an unknown way to change the mask, for the C library never passes that on.
- **`itimerprofidle` says whether it has slept.** Without the sleep it had nothing to show. Afterwards it uses CPU time until the timer rings, so a timer that never does isn't right either.
- **`sigwaitmatrix` prints each answer by itself.** It compared each with what it expected and printed one verdict, so two mistakes could look like one, and it expected more than the manual pages say.
- **`procsignalmask` says which thread the handler ran in,** and `rtsigtimedwaitsiginfo` whether the value that was sent arrives.
- **How a child ends is seen in all of them,** and so is each call that fails. `first` in `src/slice5/first.rs` makes a call once in `main`, in a way that changes nothing, before another process waits for what it does.
- **A signal that gets lost** now makes the program wait for ever, and whoever runs it sees that. The old ones gave up after 1 to 12 seconds, so a slow machine gave another answer. The signal comes again and again in `nanosleeprem`, which sleeps for an hour: it never ends by itself.
- **`preemptsigstorm` counts.** It ran for 2.5 seconds. Now it ends once each thread has made 1000 rounds and 200 signals of each kind have come.
- **`mtsigrelease` sleeps for 1 second, not 3.**
- **`signalcalls` was called `signals`.** Slice 2 has a new program with that name.

## What a record is worth

**Every run of the tests asks real Linux about each case once,** and compares: `the_records_are_what_linux_says`. For a record that is missing, or whose program or container has changed, it does more. It asks 20 times, half of them at once, and wants the same answer each time. Then it prints the new record, and fails until that is committed. After five minutes it begins no other one, because GitHub ends a job that takes too long. Each record is in the log at once. So many new records take several runs. `CARRICK_RECORD=all` makes it do so for all of them.

**A record has to be wrong for a kernel that can't do the thing.** So with each new record, also of the programs that must pass, the program runs once without each call that it makes: `../refuses.rs` puts it on a Linux that answers ENOSYS there. It has to end, and to say something else than its record. The record keeps which calls it noticed. A program must notice every call that it makes itself. What only the C library or Rust's standard library asks for, it may miss, if `EXCEPTIONS` in `../../src/refused.rs` has that call. The few programs that may miss more are named there, with the reason. Until slice 2 closes, `NOT_ASKED_YET` there has the programs that nobody has refused a call yet. Nobody knows whether they would notice (#4823).

**This doesn't find a kernel that answers 0 and does nothing.** Nor does it say much about a call that the C library needs too: the program may fail there, before it comes to its own. `exit` and `exit_group` are never refused, because no program can say that they failed. The same goes for `rt_sigreturn`: behind it nothing goes on as before. On arm64 a program without it may run for ever.

**When carrick knows every call that a slice's programs make, they can't stay here:** then `a_slice_whose_calls_are_here_isnt_early` fails until they have moved to the list of what must pass.

## How they are built

**Build these on x86-64, also those for arm64.** Cargo's hashes depend on the kind of machine that builds, and with other hashes some programs come out with other bytes: on arm64, two of slice 3's and nearly all that have threads. The test that compares them with their source runs only on x86-64.

## How the archives are made

`../std.x86_64.tar.xz` and `../std.aarch64.tar.xz` have the built programs. The test `the_programs_are_built_from_their_source` builds them again on Linux and compares every byte. After a change, here, for each CPU (without the four for arm64 on x86-64):

```sh
cargo build --locked --release --target x86_64-unknown-linux-musl --target-dir /tmp/std --bin bigread --bin ...
tar --create --xz --file ../std.x86_64.tar.xz --format=ustar --mtime=@0 --owner=0 --group=0 --numeric-owner --mode=755 \
    --directory /tmp/std/x86_64-unknown-linux-musl/release bigread ...
```

A new program has no record yet, so its pull request is red at first: GitHub's machines ask Linux and print the record into the log. `scripts/take-records.sh RUN` takes it from there. Then look at it, and commit it.

## What is inside them, and its licence

Nothing is under the GPL or the LGPL. Each program is linked with these, all from the pinned Rust:

| What | Licence |
|---|---|
| The programs, from the old carrick | MIT or Apache-2.0, as all of carrick |
| Rust's standard library, and in it `addr2line`, `cfg-if`, `gimli`, `hashbrown`, `libc`, `miniz_oxide`, `object`, `rustc-demangle` | MIT or Apache-2.0 |
| `compiler_builtins`, in the same library | MIT, and Apache-2.0 with the LLVM exception |
| `memchr`, in the same library | MIT or the Unlicense |
| `adler2`, in the same library | MIT, Apache-2.0 or 0BSD |
| musl 1.2.5, the C library | MIT. Its notice is in `MUSL-COPYRIGHT` |
| `crtbegin.o` and `crtend.o` from compiler-rt, and libunwind, both from LLVM | Apache-2.0 with the LLVM exception |
