# Slice 2's programs from the old carrick

The old carrick has 564 small Linux programs, `conformance-probes` on `old`. `docs/design/linux-tests.md` gives 31 of them to slice 2, and these are those, from `old` at 0dca8939e7. Some of a later slice are here too, and they are [only recorded](#only-recorded-slices-3-and-4). Their comments still speak of the old carrick, because each was written for a mistake that it had.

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

## Only recorded: slices 3 and 4

**Nobody has run these on carrick, and most of them can't run there yet.** We only have what real Linux says to each, in `../../native/recorded-only`, so that each slice finds its yardstick ready. Each program's file in `../facts` says for which slice it is. When a slice begins, its programs lose that word there, and then they must pass. Their records move too.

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

Slice 5's programs live in `../std-slice5.x86_64.tar.xz` and `../std-slice5.aarch64.tar.xz`, using `src/slice5/` so changes don't disturb earlier archives. What we changed:

- **No sleep has to be long enough.** `xthreadsig`, `procsignalmask`, `sigsuspendxthread`, `procsignalmulti` and `mtsigrelease` wait until `/proc/<pid>/task/<tid>/stat` says the other thread is sleeping (`until_it_sleeps`), instead of hoping a pause was long enough. `sigsuspendxthread` checks `tgkill(0)` first and `xthreadsig` checks `futex` first so neither hangs if that call is absent. `mtsigrelease` exits its child if `pause` fails with anything other than `EINTR` and checks `waitpid(WNOHANG)` while waiting for children to park, so a missing `pause` or `clone` ends it instead of hanging.
- **`mtforkcorrupt` waits for its sibling to make another pipe before each fork,** so the sibling is always churning descriptors beside the forks.
- **`sigstopjobcontrol` checks `waitpid(WNOHANG)` while waiting for its child's counter to advance,** so a child killed before running or resuming ends the program instead of hanging.
- **`stopmatrix` is ours, written from signal(7) and restart_syscall(2),** asking 21 waits what a stop, a continue and a handler do to each wait (`waits`), its remaining time (`clocks`), and edge cases (`edges`). About the time it says only what the clock proves: a wait that comes back late may just have had no CPU. Then it asks again with twice the time (#5768).

Slice 5's fault programs (`faultaddr`, `mprotectexec`, `roprotect`, `mremapshrink`, and arm64-only `nativebrk`, for piece 5.2) live in `../std-slice5-faults.x86_64.tar.xz` and `../std-slice5-faults.aarch64.tar.xz`. What we changed:

- **`mprotectexec` and `mremapshrink` use `Child::of(must(libc::fork())).ended()`** so a missing `fork` or `wait4` ends them instead of looping or reading status 0.
- **`mprotectexec` executes the page once before `mprotect` drops `PROT_EXEC`**, synchronizes the arm64 instruction cache, and drops the unused `jit`/`jit-concurrent`/`status` subcommands.
- **`mremapshrink` checks the first page past the new end**, and **`faultaddr` faults at `0x4008`** so page-rounding bugs are caught.

Slice 5.9's descriptor programs (`clone3pidfdsig`, `clone3signalflight`, `eventfdsignalmatrix`, `signalfdread`) live in `../std-slice5-fds.x86_64.tar.xz` and `../std-slice5-fds.aarch64.tar.xz`. What we changed:

- **`clone3pidfdsig` and `clone3signalflight` assert `sigsuspend` returns `-1` with `EINTR`**, so a refused `rt_sigsuspend` ends the program instead of spinning.
- **`clone3signalflight` uses a minimal inline-asm `clone3` helper for its `CLONE_VM | CLONE_VFORK` setup** (so the child calls `_exit(0)` without touching the shared stack) and passes `__WALL` to `waitpid` for non-`SIGCHLD` exit signals.
- **No sleeps:** all parent/child handshakes use pipes and `sigsuspend` with blocked signals.

Slice 5's signal programs (`bsd_signal_xlate`, `execsig`, `killreap`, `killrt`, `pendingunblock`, `pidnsinitsig`, `saresethand`, `selfraise`, `sigchld`, `siginfo`, `signalexit`, `sigpairrace`, `sigqueueusr1`, `sigreenter`, `sigunblockpending`, `xprocsigign`, from `early-tests/slice5a`) live in `../std-slice5-signals.x86_64.tar.xz` and `../std-slice5-signals.aarch64.tar.xz`, all already passing on carrick (`Due::AlreadyIn(Slice(5))`).

Slice 5's process and memory programs (`brkbeyondbreak`, `childrusage`, `childsubreaper`, `cloneexitsig`, `execvereset`, `forkchildkernelcow`, `forkexecstorm`, `forkprotectexec`, `forksleepfork`, `maskfork`, `nxwritableimage`, `pidnswait`, `procladder`, `procladder_mt`, `procstatstate`, `setpgidparentgroup`, `timeschildren`, `tlbibroadcast`, `vforkpid`, `windowcoherence`, from `early-tests/slice5c`) live in `../std-slice5-procs.x86_64.tar.xz` and `../std-slice5-procs.aarch64.tar.xz`. What we changed:

- **`childrusage` spins until `getrusage(RUSAGE_SELF)` reports positive user time** (capped at 500 ms of process CPU time) instead of 50 ms of `CLOCK_PROCESS_CPUTIME_ID`, which could be consumed by system time under `ptrace`.
- **`windowcoherence` makes 100 threads beside its first touches,** not 1,500. Each of them waits for its turn behind four that never sleep, and the case took 37 to 50 of its 60 seconds with that (#5668).

Slice 5's wait, `epoll`, and clock programs (`blockingpipewrite`, `epollclosenodel`, `epolletblockedhup`, `epolletchildhup`, `epolletmanyhup`, `epolletpipeeof`, `epollforkeventfd`, `epollinmemwake`, `epollstaledel`, `epollstopcont`, `epollzoneclose`, `epollzoneeintr`, `epollzonepingpong`, `epollzonesigmask`, `epollzonetimeout`, `epollzonetrigger`, `pipelargewrite`, `pollevent`, `ppollunblock`, `ringclockchild`, `timeclock`, from `early-tests/slice5-waits`) live in `../std-slice5-waits.x86_64.tar.xz` and `../std-slice5-waits.aarch64.tar.xz`. What we changed:

- **`timeclock` checks whether each clock is above zero (seconds or nanoseconds)** instead of `tv_sec > 0`, because a freshly booted machine's monotonic and boottime clocks are still in their first second.

Slice 5's `rt_sigtimedwait` and interval-timer signal programs (`itimerprofidle`, `nanosleeprem`, `preemptsigstorm`, `rtsigtimedwaitsiginfo`, `signalcalls`, `sigwaitalarm`, `sigwaitmatrix`, `sigwaitthread`, from `early-tests/slice5a`) live in `../std-slice5-signals2.x86_64.tar.xz` and `../std-slice5-signals2.aarch64.tar.xz`. What we changed:

- **`itimerprofidle` holds each tick against the CPU time that it reads itself.** A guest counts the time that a busy host takes from it, and those 100 ms can be over before its sleep has begun. Real Linux says the same if the program uses them up there.

Slice 5's remaining non-timer old programs (`clone3exithandled`, `cloneexithandled`, `futexforkwakegroups`, `futexwaiterstates`, `shmnestedfork`, `waitidspec`, from `old`) live in `../std-slice5-rest.x86_64.tar.xz` and `../std-slice5-rest.aarch64.tar.xz`. What we changed:

- **No sleeps or `ENOSYS` excuses:** `clone3exithandled` and `cloneexithandled` block `SIGCHLD` and wait in `sigsuspend` instead of polling with `usleep`, and fail if `clone3` or `clone` returns an error. `shmnestedfork` and `waitidspec` use pipes and `until_it_sleeps` instead of `usleep`. `futexwaiterstates` and `futexforkwakegroups` record thread IDs via `gettid`, exit on `futex` `ENOSYS`, and yield instead of sleeping.

Slice 5's `alarmretval` and `sigtimedwaitintr` programs (from `old`) live in `../std-slice5-timers.x86_64.tar.xz` and `../std-slice5-timers.aarch64.tar.xz`. What we changed:

- **`sigtimedwaitintr` waits on `/proc/<pid>/syscall` instead of fixed `usleep` delays**, waits without a timeout when expecting a signal, and checks that the bounded timeouts actually waited their full duration.

Slice 5's `forksigwalk` and `futexforkrequeue` programs (from `old`) live in `../std-slice5-more.x86_64.tar.xz` and `../std-slice5-more.aarch64.tar.xz`. What we changed:

- **`forksigwalk` captures `getpid()` before `fork()`**, exits 1 on `fork()`/`sigaction()` failure, and checks that `wait4` restarts without returning `EINTR` under `SA_RESTART`.
- **`futexforkrequeue` uses 6 children (wake 1, requeue 2, leave 3)**, waits on `/proc/<pid>/stat` for `'S'` and on a shared futex counter instead of fixed sleeps/timeouts, and leaves out fixed-word lines.

Slice 5's `itimer` program (from `old`) lives in `../std-slice5-itimer.x86_64.tar.xz` and `../std-slice5-itimer.aarch64.tar.xz`. What we changed:

- **No wall-clock timeout in the spin loop:** `itimer` spins until the expected signals arrive instead of giving up after 10 s, so a lost signal hangs rather than failing on a slow machine, and checks every syscall return value with `must`.

Slice 6's first programs (`aliassize`, `cluster10errno`, `fallocatebig`, `fchmoddir`, `fdio`, `fdstat`, `fgetflcreate`, `fileaccessmode`, `forkfault`, `forkfiletable`, `forkreadexitcow`, `forkshared`, `fsetfl`, `fstatatflags`, `iovecedge`, `memmap`, `mmapfile`, `mmapprivfile`, `oappendroundtrip`, `preadvwronly`, from `old`) live in `../std-slice6-files.x86_64.tar.xz` and `../std-slice6-files.aarch64.tar.xz`, using `src/slice6/`. What we changed:

- **They work in a folder that their first argument names, or in `/dev/shm`.** That is a tmpfs, new and empty for each run. The old ones used `/tmp`. Each file must be new, and has to go at the end.
- **A call that fails is seen.** A `close`, `write`, `ftruncate`, `munmap` or `unlink` that nobody looked at now ends the program.
- **No limit of time.** `forkshared` and `forkfiletable` waited for some seconds and then went on. Now each step waits for the one before, and somebody who has gone is an end of a pipe.
- **They print what they found and not only whether it was right,** where that is always the same: a length, the rights, the place in a file.
- **More is asked where it cost nothing:** `cluster10errno` also asks for an advice that is good, and what a refused cut leaves. `fallocatebig` looks at the length. `iovecedge` writes a good piece before a bad one, and looks into the file. `fdstat` asks for the time of the last read, parts of a second, and an empty name without `AT_EMPTY_PATH`. `mmapfile` looks into the file. `mmapprivfile` compares whole pages.
- **`fdstat` gave `statx` a record of 240 bytes, and Linux writes 256.** So the last 16 went over whatever came behind it.

The next ones (`futexghost`, `futexpingpong`, `futexsharedto`, `memfdcreate`, `mincoreedge`, `mkdirsetgid`, `mmapdevzero`, `mmapexecshared`, `mmapfileforkwriteback`, `mmapmunmap`, `mremapfixedshared`, `mremapmove`, `mremapsharedshrink`, `msyncalign`, `odirectory`, `openexcldir`, `patherrno`, `preadspecial`, `readpasteof`, `readwronly`, `seekholedata`, `zerolenio`) live in `../std-slice6-files-2.x86_64.tar.xz` and `../std-slice6-files-2.aarch64.tar.xz`. The same has changed in them, and this:

- **`futexpingpong` waits without a limit.** It took half a second without a wake for a lost one. Now a lost wake leaves both waiting for ever.
- **Nothing is printed between a page's end and the look at where it was.** To print may take memory, and it can come to just that place.
- **More is asked:** `mmapexecshared` also takes a file that never had a name, because Docker's `/dev/shm` lets nobody run what is in it. `mmapmunmap` and the three `mremap…` look at whether the old place is really nobody's. `patherrno` asks for the longest name and the longest path that are fine, and for a stroke behind a file's name. `odirectory` asks about links. `seekholedata` says where the hole is. `mkdirsetgid` also makes a file. `msyncalign` and `mincoreedge` ask about more wrong arguments.

And these (`clonefileshare`, `futexshare`, `futexsharedalias`, `futexwakecount`, `memfdsharedcoherence`, `mmapfileshare_mt`, `mmapprivatefiletrack`, `otmpfileforkexec`, `pathnonutf8`, `pipeextra`, `protnonesyscall`, `roreadwrite`, `seekholemap`, `telemetrymap`, `tmpfileatime`, `tmpfilewrite`, `unicodenorm`, `unlinkatbindmount`, `writeseek`) live in `../std-slice6-files-3.x86_64.tar.xz` and `../std-slice6-files-3.aarch64.tar.xz`. Besides the same changes:

- **Nobody is woken by luck.** `futexshare`, `futexsharedalias` and `futexwakecount` slept for a while and then hoped that everybody was asleep. Now they look (`src/slice5/sleeps.rs`), so the count of the woken is exact. The child in `futexshare` maps the file at an address of its own.
- **Threads and children wait for each other, not for a time.** `mmapfileshare_mt` and `telemetrymap` have barriers, and `clonefileshare` reads from pipes.
- **The numbers themselves are printed** by `seekholemap`, `memfdsharedcoherence` and `mmapprivatefiletrack`, in pages and bytes.
- **More is asked:** `protnonesyscall` and `roreadwrite` also read from a file, and look whether the page and the file are untouched. `tmpfileatime` also reads the file, and that does change the time. `unicodenorm` makes both files. `unlinkatbindmount` removes a folder as a file, and a file as a folder. `pipeextra` also looks at a packet that doesn't fit. `writeseek` also opens the file a second time.

The last ones of slice 6.4 (`clonefilesexec`, `hostreadunmap`, `ltpcheckpoint`, `ltpcheckpointexec`, `memflagmatrix`, `siglongjmpaltstack`) live in `../std-slice6-files-4.x86_64.tar.xz` and `../std-slice6-files-4.aarch64.tar.xz`. Besides the same changes:

- **`clonefilesexec` says what it has seen with its exit code,** and not through a pipe that nobody could see the end of.
- **`hostreadunmap` runs 50 rounds, not four seconds.** In each, the buffer has been taken away at least once since the round began. It no longer prints whether a write got through: that is luck.
- **`ltpcheckpoint` and `ltpcheckpointexec` look whether the other one sleeps** before they wake it, so one wake is enough.
- **`memflagmatrix` is a table now.** It prints the error of each call. It asks `mprotect` directly, because the C library makes an odd address even. A child of a child also looks at a page that was mapped where the first child had none.
- **`siglongjmpaltstack` jumps in a function that does nothing else,** because a variable of Rust may have any value after such a jump.

The ones of slice 6.5, about names and links (`chmodfollowsymlink`, `dirops`, `dirrenamecache`, `fsescapeguard`, `fsmeta`, `lchownsymlink`, `linkatflag`, `lutimesym`, `namei_escape`, `openbrokensymlinkcreate`, `openeloop`, `overlaysymlink`, `shmlinkat`, `statfdino`, `vfs_mount_rw`), live in `../std-slice6-files-5.x86_64.tar.xz` and `../std-slice6-files-5.aarch64.tar.xz`. Besides the same changes:

- **`fsescapeguard` also goes above the root,** by its own path and by links, and has to find the image's file there. What it asked for before is there only on a Mac.
- **`fsmeta` asks for the rights of a file of its own.** The image's may lie on a root where nobody can write. It no longer prints how large the image's file is.
- **`linkatflag` says whose new name it was,** the link's or the target's, and also links an open file without a name.
- **`namei_escape` also asks for a file with `/`, `/.` or `/..` behind it,** and for 40 and 41 links in a row.
- **`overlaysymlink` starts `/bin/true`, not a shell,** because a shell makes many calls that the program doesn't notice.
- **`vfs_mount_rw` needs a root on which it may write.** It also asks for a name that is taken in the other file system.
- **More is asked:** `dirops` counts a folder's links, `lchownsymlink` also changes only one of the two owners, `lutimesym` also sets the target's times through the link, `openbrokensymlinkcreate` also opens without `O_CREAT` and with `O_EXCL`, and `openeloop` also takes a link to itself.

The ones of slices 6.7 and 6.8, about pipes with a name, locks, attributes and data from file to file (`fifoepolleof`, `fifoforkeof`, `fifonode`, `fifoopenmatrix`, `flocklock`, `legacyfs`, `lxattr`, `mknoddevnode`, `symlinkfollow`, `symlinkmknod`, `archiveflagmatrix`, `copyrangeflags`, `mem`, `opathfd`, `sendfilebadf`, `splicepipe`, `syncfilerange`), and `coredumpbit` live in `../std-slice6-files-6.x86_64.tar.xz` and `../std-slice6-files-6.aarch64.tar.xz`. Besides the same changes:

- **`coredumpbit` no longer asks for the bit that says "there is a core dump",** where a signal may leave one. That depends on where the machine sends its dumps. It leaves none itself, and the part about the file of a dump is gone.
- **`fifoopenmatrix` counts no time.** Its parent looks whether the child sleeps in `open` and then opens the other end, or sends it one signal. So the part where the other one comes after two seconds is gone: nothing here ends with a clock.
- **`flocklock` unlocks only when all 32 threads sleep for the lock,** so each of them has waited. It also asks for shared locks, for more and for less of one's own lock, and who has it after `dup`.
- **The two with epoll print what they hear,** and wait as long as it takes. They also ask after another writer has come, and after one that ended without closing.
- **`archiveflagmatrix` is a table now.** It asks `fchmodat2` directly, because the C library has a way of its own without that call. It also goes on from each entry of a list, and prints the times it has set.
- **`opathfd` prints whether each error is EBADF,** and asks for more calls. It also begins at a folder and at a link that are open this way.
- **More is asked:** `copyrangeflags` copies past the end, within one file and to a file that appends. `sendfilebadf` sends from a given place. `splicepipe` goes from a file to a pipe, and by given places. `mknoddevnode` also makes a file, and a device with large numbers, and opens none of them. `lxattr` also asks a link. `mem` also looks at the bytes.

Slice 6's first old programs (`pathflagmatrix`, `nativeprefixwrite`, from `old`) live in `../std-slice6-prep.x86_64.tar.xz` and `../std-slice6-prep.aarch64.tar.xz`. What we changed:

- **`pathflagmatrix` sizes `Statx` to 256 bytes (`_rest: [u8; 256 - 128]`)** instead of 240 bytes, with a compile-time size assertion, so `statx` no longer overwrites the stack; uses `/dev/shm/pathflagmatrix_<pid>` so it runs on a read-only rootfs; and cuts the deferred `openat2` section (#5824) and `renameat2_cross_dir_exchange_ok` (`RENAME_EXCHANGE`, #5826) while keeping all 51 checks across `fstatat`, `statx`, `renameat2`, `unlinkat`, `faccessat2`, `fchownat`, and `utimensat`.
- **`nativeprefixwrite` creates and cleans up its own directory in `/dev/shm/nativeprefixwrite_<pid>`** instead of expecting a harness-provided `/out` directory.

Slice 6's `dentrycache` program (from `old`) lives in `../std-slice6-dentrycache.x86_64.tar.xz` and `../std-slice6-dentrycache.aarch64.tar.xz`. What we changed:

- **`dentrycache` targets `/etc` (with `passwd` as the lower image file) and `/var` (for a surviving lower `DT_DIR`)** instead of `/usr/lib` and `os-release`, matching `Image::Small`'s layout, runs with `Container::WithARootToWrite`, calls `SYS_utimensat` directly (so musl's `futimens` does not mask an `ENOSYS` by falling back to `utimes` on x86-64), and checks its cleanup calls.

## Three of our own

`first_mutex`, `mutex_rounds` and `trees` aren't from the old carrick. They are here because they need a C library: the first two ask for musl's threads and its mutex, and the last one for its allocator, which has one lock for all threads. `mutex_rounds` is `first_mutex` with few steps, for whoever wants a million rounds of it. Their files are in slice 4's archives.

## What a record is worth

**Every run of the tests asks real Linux about each case once,** and compares: `the_records_are_what_linux_says`. For a record that is missing, or whose program or container has changed, it does more. It asks 20 times, half of them at once, and wants the same answer each time. Then it prints the new record, and fails until that is committed, unless somebody came for it. After five minutes it begins no other one, because GitHub ends a job that takes too long. Each record is in the log at once. So GitHub's job `records` has several parts, on a machine each, and `CARRICK_PART` says which one it is. If there are still too many, they take several runs. `CARRICK_RECORD=all` makes it do so for all of them.

**A record has to be wrong for a kernel that can't do the thing.** So with each new record, also of the programs that must pass, the program runs once without each call that it makes: `../refuses.rs` puts it on a Linux that answers ENOSYS there. It has to end, and to say something else than its record. The record keeps which calls it noticed. Before that, somebody listens to five runs. A call that isn't in all of them is `sometimes` in the record: a thread gets that far before the program ends, or it doesn't. When a new record is taken, such a call may be there or not, and a call that nobody has heard before is a change. A program must notice every call that it makes itself. What only the C library or Rust's standard library asks for, it may miss, if `EXCEPTIONS` in `../../src/refused.rs` has that call. The same goes for each call that comes only `sometimes`. The program has to end without that one too, so it runs up to five times until the call has really come and been refused. If it never comes, the log says `NOT CHECKED` with its name. The few programs that may miss more say so in `../facts`, with the reason. **To seven cases of slice 5 nobody can listen yet,** because the signals that they get on purpose end a call that waits for the listener (#4895). Their files in `../facts` say `unheard`. Their answers are recorded as ever, without a list of calls, and nobody knows whether they would notice a missing one.

**This doesn't find a kernel that answers 0 and does nothing.** Nor does it say much about a call that the C library needs too: the program may fail there, before it comes to its own. `exit` and `exit_group` are never refused, because no program can say that they failed. The same goes for `rt_sigreturn`: behind it nothing goes on as before. On arm64 a program without it may run for ever.

**When carrick knows every call that a slice's programs make, they can't stay here:** then `a_slice_whose_calls_are_here_isnt_early` fails until they have moved to the list of what must pass.

## How they are built

**Build these on x86-64, also those for arm64.** Cargo's hashes depend on the kind of machine that builds, and with other hashes some programs come out with other bytes: on arm64, two of slice 3's and nearly all that have threads. So the tests compare those with their source only on x86-64, for both CPUs. Slice 2's come out alike everywhere, and are compared on arm64 too.

## How the archives are made

`../std.x86_64.tar.xz` and `../std.aarch64.tar.xz` have the built programs. The test `the_programs_are_built_from_their_source` builds them again on Linux and compares every byte. After a change, here, for each CPU (without the four for arm64 on x86-64):

```sh
cargo build --locked --release --target x86_64-unknown-linux-musl --target-dir /tmp/std --bin bigread --bin ...
tar --create --xz --file ../std.x86_64.tar.xz --format=ustar --mtime=@0 --owner=0 --group=0 --numeric-owner --mode=755 \
    --directory /tmp/std/x86_64-unknown-linux-musl/release bigread ...
```

A new program has no record yet, and a changed one needs a new one. `scripts/ask-linux.sh NAME...` gets it for both CPUs: commit and push the program, then call this. GitHub's machines ask Linux about these programs and do nothing else. No pull request is needed. Then look at what the records say, and commit them. `../../src/ask.rs` has the rest.

Without a record the checks are red, and the job `records` says which programs lack one. It has asked Linux too, so `scripts/take-records.sh RUN` can take the new records from there. If it says that Linux says something else than a record, that is a mistake, and asking again doesn't help.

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
