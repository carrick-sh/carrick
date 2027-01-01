# Building slice 5: threads, processes and signals together under load

**The plan for slice 5** (#5400). The rules for every piece are in `SLICES.md`. "D4.5" is section 4.5 of `DESIGN.md`. Where section 4 says "my choice", that is what we build, until a piece shows that it is wrong.

**What it stands on.** `main` at `63ce51eab3` (28 December 2026), where slices 3 and 4 have landed. The first draft was four days older and compared with a `main` from before both. Handlers in programs with threads came early, with #5190. Section 3.2 says what is there now, and what changed under each piece.

**How far to trust a statement:**

| Mark | What it means |
|---|---|
| *(code)* | Read in the code at that commit |
| *(record)* | A program of the ladder asks it, and its record from real Linux is in the tree, for x86-64 and arm64 unless it says otherwise |
| *(asked once)* | Asked by hand on Linux 7.0 on x86-64, with a small program that isn't in the tree. **There is no record, and nobody has asked arm64.** It gets one before a piece relies on it. Section 7 has them all |
| *(traced)* | Seen in a trace of a program |
| *(inferred)* | Concluded, and nobody has tried it |

Linux behaviour without a mark comes from the manual page named beside it. No signature of a piece that isn't built has been compiled. 5.F does that.

## 1. What will work

**Linux programs catch signals, stop and continue each other, set timers, and wait for many things at once, with several threads on several CPUs.** Shells run background jobs and traps, as they do already. The program that proves it is the threaded process stress, the first half of the project's first proof.

### 1.1 The demonstration: the threaded process stress

**There is no such program yet** *(code)*. Three places say what it must be:

- `CHARTER.md`, "First proof": "fork, exec, exit, threads, futexes, signals and pipes on several CPUs, matching native Linux under load. It includes every race the old design failed."
- `lessons.md`, row 24: "The ten scenarios of section 7 and the new races below, together, with twice as many threads as CPUs". It has seeds and runs in a loop.
- `DESIGN.md`, section 7: 30 minutes, without sockets, and no failure may be unexplained. For the claim it has to pass on KVM, HVF and both soft CPUs. This slice closes with KVM and a Mac (section 8).

So the program is this: **`stress SEED ROUNDS THREADS`**, one static Rust file like the other programs of the ladder. It starts one group of processes for each scenario below, and lets them all run at the same time, so that the threads of all groups together are twice as many as the CPUs. Each scenario has a list of results that Linux may give (`lessons.md`, section 7, *Allowed*). The program itself knows that list, and ends with the seed, the scenario, the round and what it saw, if it ever sees anything else.

| In the stress | What happens in one round |
|---|---|
| **S1** | A process exits while a relative forks. Also: a parent that ignores SIGCHLD forks while its children exit |
| **S2** | `execve` meets another thread that is in its `exit`, has just ended, calls `exit_group(7)`, or calls `execve` too; or a SIGKILL from outside |
| **S3**, with **N1** | A signal lands between a thread's last look and its sleep. Every source (another thread, another process, a child's end, a timer) against every wait (pipe, futex, sleep, `wait4`, `poll`, `epoll_wait`, `rt_sigsuspend`, `rt_sigtimedwait`) |
| **S4**, with **N4** | The last CPU goes idle as work comes |
| **S5**, with **N3** | A futex waiter is moved to another word by another process, as its time runs out |
| **S6**, with **N5** | A 64 KiB `read` or a 256 KiB `write` of a pipe is half done as another thread forks |
| **S7**, with **N7** | One thread counts in a page for ever while others fork, `mprotect` and unmap it, and its frame goes to another process. The counting thread's handler repairs the page |
| **S8** | `close` under a blocked `read` of a pipe, and the number is used again |
| **S9** | Two threads `vfork` at once while others map and unmap. The child runs a program, fails to, or is killed. Also: another thread calls `exit_group(5)` meanwhile |
| **S10**, with **N2** | A group with three threads is stopped, continued or killed, while two threads of its parent wait for its news |
| **N8** | `clone` in one thread as another calls `execve` or `exit_group` |
| **N9** | A process number is used again between a look and a `kill`. No program can make that happen soon enough: there are 4,194,303 numbers. So the kernel's own test does it, `a_kill_never_reaches_whoever_has_the_number_next`. A pidfd is row 31 |
| **N12** | `close` beside `poll` and `epoll_wait` on the same descriptor, here with pipes |
| **N13** | Four equal threads share one CPU and only give up their turns, and a fifth sleeps there for 5 to 50 us again and again. Wrong if one of them gets nowhere while the others go on. It isn't in `lessons.md`: the slice itself has found it |

Not in it: N6 (memory after N and 2N rounds), because the runner checks that around the whole program; N10, which needs a terminal (slice 7); N11, and sockets in S6, S8 and N12 (slice 8).

**Every round of the program ends with a quiet point:** every group has ended or waits at one place. That's how a hang is found. A group that hangs while others go on would keep the machine busy, and the idle check looks only when all CPUs sleep. At the quiet point everybody else sleeps too, so the check runs, and names who waits for what.

**"Matching native Linux" means two things.** No result outside the list, ever. And each meeting that the program arranges has really happened, which it counts, as `storm` does for slice 2. How often each allowed result comes is printed, and decides nothing.

### 1.2 What the first draft found, and what became of it

1. **A shell's `wait` sleeps in `rt_sigsuspend`,** not in `wait4` *(traced)*. That call is there, and `cmd & wait` works in dash and in busybox *(record: `waits_behind`, `traps`)*.
2. **On Linux, `wait4` never loses its child to that child's own SIGCHLD** *(record: `wait4 signals`)*. Done: the child enters its parent's list before the signal is sent.
3. **The first signal that is taken decides whether a call is made again,** not all that come *(record: `several_signals`)*. Done.
4. **Three calls answer EINTR after a mere stop and continue, without any handler:** `epoll_wait` with its relatives, `rt_sigtimedwait` and `semop`, as signal(7) says. The first two were asked once, and `semop` never.
5. **An epoll set needs no second kind of "closed".** With a call blocked in it, the closed file stays in the set until the call is over *(record: `epoll_closed`, with a `write`, which can show that it has the file)*. So the end of the open file, which we have, is the right moment.
6. **A signal's way back on arm64** is a page of the kernel's. Done, in `way_back.rs`.
7. **Sleeping on nothing** is `wait_any` with an empty set. Sleeps and `rt_sigsuspend` do it today, and a model has it (`model/sleeps.rs`) *(code)*.

## 2. What is new since the first draft

**What has changed under the plan,** in the order in which it matters:

- **Threads and signals are together already** (#5190). Each thread has its own mask, waiting signals and taken signal. A signal to the process goes to the first thread in the order of the process that lets it through. If that one blocks it, sleeps under another mask or ends, a *walk* tells the others, 64 looks for each hold. The first draft's counters `open`, its `answers_for` and its `settle` have no place in this, and are gone. Its law stays, and 5.3 has to show it.
- **The lock is split** (#5401). An object's lock (`ObjectL`, and a node's) is now one of its own, and all other spinlocks are the kernel's one lock. The types already refuse the wrong order: *whoever holds an object's lock can't take the kernel's any more, nor a second object's.* That decided two ranks of 5.F, below.
- **A gate can have a rule for who goes out of turn, and a wake can say "over"** (`State::is_over`). So a wake of one looks at few.
- **A clock's queue is a list in order, and a tree says where a new one stands.** Slice 4 left the tree out until something asks for it. The wall clock's gate does (5.W): thousands may sleep there until the same day, and each hold has its limit. Every `timerfd` has a place in such a queue too (section 4, item 3).
- **A wall clock that is set wakes its sleepers.** A time on it isn't turned into ticks once and for all, as the first draft had it. A sleeper stands at `wall_waiters`, hears of a new setting, and reckons again. A timer has to do the same (5.8).
- **Time slices are there,** so a program that computes loses its CPU, and `alone_means_no_alarm` holds. A timer must not make an alarm for every CPU.
- **Every wait on a sleeping lock is by turns** (`Mutex` and its `Wants`), and long holds are cut by a budget of steps. A look through a list whose length a program chooses is cut the same way: `poll` over 10,000 descriptors, and an epoll set's end.
- **A long process end is cut into portions** (#5306). The end of an epoll set and of a stopped process must fit into that.
- **5.1, 5.2 and most of 5.3 are built.**

**Kept as it was:** the stress and its scenarios; one alert that says "look"; the table of how each wait is cut (3.4); an epoll item is an object and never a thread; a timer fires once and is set again when somebody has taken it; stop and continue under the signals' lock, with the news under the family's.

## 3. The pieces

### 3.1 The table

| Piece | What | On `main` | Needs landed first |
|---|---|---|---|
| **5.0** | The yardstick: the slice's programs with their records, and the stress on real Linux | six of the programs. 78 more, and the matrix of stops, are written and reviewed, and wait in closed pull requests | – |
| **5.1** | A handler that runs | **yes, but for step d:** who sent the signal, and `ask` | – |
| **5.2** | A handler for a fault | no | – |
| **5.F** | The signatures that several pieces share | yes, but for `Shown` | – |
| **5.3** | Signals and threads | **all but the programs** of the list that wait for 5.10 and 5.4. The law has a test of 2,000 orders, and no loom model | 5.F, 5.2 |
| **5.4** | Values, queues, and waiting for a signal | no | 5.3 |
| **5.5** | Stop and continue | no. A signal that stops counts as unwritten | 5.3, 5.10's `stat` |
| **5.6** | Waiting for many: `poll`, `select`, `eventfd` | `poll` and `ppoll` | 5.F, the lock's split |
| **5.7** | `epoll` | no | 5.6 |
| **5.W** | The wall clock's gate, with one alarm, and the body of `wait_or_any` | `wall_waiters`, whose sleepers all wake when the clock is set | 5.F, 5.2, and a review of its page |
| **5.8** | Timers | the clocks, and how much CPU time is used | 5.F. Only its later layers need 5.W, 5.6 and 5.4 |
| **5.9** | Signals and processes as descriptors | Processes: `pidfd.rs` | 5.4, 5.6 |
| **5.10** | The files under `/proc` that the list opens | `stat`, `syscall`, `task/`, `status`, `comm` | –. `stat` comes before 5.5, and 5.5 adds its letter `T` |
| **5.11** | Who ends when memory runs out | built, in review (#4980) | – |
| **5.12** | The stress, the exact counts, and Docker | no | 5.3, 5.5, 5.6, 5.7, 5.8, 5.11 |

**Beside these, with their own issues:** the lock's split, a pipe's kept page and the CPUs' small stocks (#5401), and the page with the clock (#5402).

**The longest chain** is 5.F, 5.2, 5.3, 5.5, 5.12, with what is left of 5.1 in front of 5.2. S7 repairs a page in a handler, so the stress can't run without 5.2. `epoll` isn't on the chain: S1 to S10 run without it, and N1 and N12 get it when it's there.

**Files.** No two pieces that are in progress together edit the same file. Names in *italics* are new:

| Piece | `carrick-guest-linux` | Other crates |
|---|---|---|
| **5.2** | `signal.rs`, `signal/deliver.rs`, `linux.rs` | `carrick-mem/src/space.rs`, `carrick-kernel/src/role.rs`, both `carrick-cpu-*` |
| **5.3, 5.4** | `signal.rs`, `signal/state.rs`, *`signal/queue.rs`* | `carrick-kernel/src/model/family.rs` |
| **5.5** | *`stop.rs`*, `family.rs`, `process.rs` | – |
| **5.6** | *`polls.rs`, `eventfd.rs`*, `files.rs`, `pipe.rs`, `args.rs` | `carrick-sync/src/gate.rs`, `carrick-mem/src/collections.rs` |
| **5.7** | *`epoll.rs`*, `descriptors.rs` | *`carrick-kernel/src/lookout.rs`*, `carrick-kernel/src/pipe.rs`; *`carrick-linux-abi/src/epoll.rs`* |
| **5.W** | `sleep.rs`, `futex.rs` | `carrick-kernel/src/time.rs`, `carrick-sync/src/gate.rs` |
| **5.8** | *`timers.rs`*, `sleep.rs` | `carrick-kernel/src/{time,sched}.rs`; *`carrick-linux-abi/src/itimer.rs`* |
| **5.9** | *`signalfd.rs`, `news.rs`, `pidfd.rs`* | – |
| **5.10** | *`proc.rs`* | – |

`door.rs`, `linux.rs` and `call.rs` get every call of this slice from 5.F, and nobody edits them afterwards but for 5.2's one arm. As before, the exceptions are a line each in `Cargo.toml`, `layers.rs`, a crate's `mistakes.rs` and the ladder's lists.

**Everything is written once for both CPUs,** but for the frame, "make the call again" and what a CPU says about a fault. Whoever builds one of these lands both CPUs in one pull request.

### 3.2 What each piece finds on `main`

| Piece | There, and used as it is *(code)* | Missing |
|---|---|---|
| **5.1** | `signal/deliver.rs` with the frames of both CPUs, `rt_sigreturn`, `sigaltstack` and its flags, `rt_sigsuspend`, `pause`, the page for the way back; `Cut` and `waits` | `siginfo` always says process 1 and user 0 (#4825, step d). `LinuxProcess::ask` is a `todo!`. A folder read that a handler cuts after its first part |
| **5.2** | `TakenInfo::Fault`; `force_sigsegv` for a frame that has no room | `Trouble` says where and how, and not whether something is mapped there, nor the CPU's own words. `by_mistake` ends the program always |
| **5.3** | `Signals::each` by `Nth`, `Walk`, `Budget`, `CanTake`; a thread's own signals; `passes_on` at a block, a sleep and an end; `sent_to_many`, which a fork compares; `SA_NOCLDWAIT`; `sched_setaffinity` of another thread | A model of the walk with a thread that ends in the middle and isn't the first (`model/names.rs` has the first) |
| **5.4** | A set for each thread and one for the process | Values, senders, order; `RLIMIT_SIGPENDING`; the three calls |
| **5.5** | `stops` and `conts`, which take each other back; the waiting parent's gate; `Life` with an end | Everything else. `Now::Stops` is unwritten |
| **5.6** | `wait_any`, `Watch`; a pipe's `Seen` at each end; `ppoll`'s mask | More than one descriptor, a time, `select`, `eventfd` |
| **5.7** | `Observer`, `Node`, `granted` at a drain point, and `carrick-sync`'s models of them | The set |
| **5.8** | `Timers`, `wall_waiters`, `Process::used`, `Thread::used` | Something that rings when so much CPU time is used; the calls |
| **5.9** | Open files, `Member` of the family | Both kinds of file |
| **5.10** | – | All of it |

### 3.3 The rule for what isn't written yet

As in slice 2: an unwritten *case* of a call answers ENOSYS and counts as `UnknownCall`, and so does an unwritten effect of a signal. No program on a list may cause one, and the runner checks that.

**This slice's list is what `linux-tests.md` gives to it,** and ours. Its programs use calls that `DESIGN.md`'s table doesn't have, and each is small beside what is here anyway: `rt_sigsuspend`, `pause`, `rt_sigtimedwait`, `rt_sigqueueinfo`, `rt_tgsigqueueinfo`, `getitimer`, `timerfd_gettime`, `select`, `times`. `rt_sigsuspend`, `pause` and `rt_sigpending` are there.

**What slice 4 left to this one:** `CLONE_PIDFD`, and the flags `CLONE_PARENT`, `CLONE_FS`, `CLONE_FILES` and `CLONE_SIGHAND` for a new *process* (#5247). `CLONE_FS` is there: `clone3signalflight` uses it, and `clone folder` asks for it. The other three come after this slice (#5694). Sleeping until a process has used so much CPU time also leaves this slice (#5692).

### 3.4 How each wait is cut short

**This table is the contract between the pieces.** Whoever writes a wait gives it one of four kinds (`Cut`, `signal.rs`), and does nothing else about signals. The first two columns have records for every call that is named *(record: `cut_short`, `several_signals`, and the programs of each call)*. The third has its record in `stopmatrix`. What is made again says so beside its `Cut` (`BehindAStop`). `EvenByAStop` comes with `rt_sigtimedwait`.

| Kind | Calls | After a handler with `SA_RESTART` | After one without | After a stop and a continue without a handler |
|---|---|---|---|---|
| **`Restarts`** | `read` and `write` of a pipe, `wait4`, `waitid`, `futex` without a time, `read` and `write` of an eventfd, `read` of a timerfd and of a signalfd | It's made again | EINTR | It goes on |
| **`Interrupted`** | `nanosleep`, `clock_nanosleep`, `futex` with a time, `poll`, `pause` | EINTR | EINTR | It goes on, with its old deadline |
| **`Interrupted`, with `BehindAStop::IsMadeAgain`** | `ppoll`, `select`, `pselect6`, `rt_sigsuspend` | EINTR | EINTR | It's made again, with the time that was left |
| **`EvenByAStop`** | `epoll_wait`, `epoll_pwait`, `epoll_pwait2`, `rt_sigtimedwait` | EINTR | EINTR | EINTR |
| no kind: it hears a kill and nothing else | a parent in `vfork`; a page fault; the wait for a sleeping lock of the kernel | the handler runs when it's over | the same | it stops when it's over, and not at all if a SIGCONT comes before that *(record for `vfork`: `stop_threads-vfork`)* |

- **A part that is done is the answer.** A `write` that has put some bytes into a pipe answers how many, whatever the handler's flags are. It does so after a mere stop and continue too *(record: `cut_short`)*.
- **What is ready wins over a signal** for every call with a result: a child for `wait4`, a descriptor for `ppoll`. The handler then runs after the call has its answer. A `read` of a pipe, with the byte and the signal at the same moment, gave either: 278 times the byte, 22 times EINTR *(asked once)*.
- **`ppoll`, `select` and `pselect6` don't count the time that the process was stopped.** `poll`, the sleeps and `futex` do *(record: `stopmatrix clocks`)*. On arm64 the C library's `poll` is the call `ppoll`. restart_syscall(2) has more about which times go on. We don't need that call: a thread that was stopped in a sleep stays in its call.
- **`nanosleep` writes what is left** when it answers EINTR, and also at a mere stop, though it then goes on *(record: `stopmatrix edges`)*. If that address isn't there, the sleep ends with EFAULT. So 5.5 writes it at the stop. `select` and `ppoll` always write it back, and `pselect6` of the C library hides it.
- **A signal that does nothing disturbs no wait,** and neither does one that another thread was faster to take.
- **Fork is a case of its own.** A signal to several processes that comes while it runs makes it begin anew, whatever the flags say: 20 of 20 times the handler ran first, and then came the child *(asked once)*. It never answers EINTR.
- **`ppoll`, `pselect6` and `rt_sigsuspend` with a mask of their own, during a stop:** the handler of a signal that this mask blocks runs, and the call still waits on, though signal(7) says otherwise *(record: `stopmatrix edges`)*.
- **A time of 0 isn't the same everywhere.** `ppoll` and `pselect6` answer EINTR if a signal waits that their mask lets through. `epoll_pwait` runs no handler and answers 0, and the signal goes on waiting *(record)*.

---

### 5.0 The yardstick

*Files:* `carrick-ladder/programs/`, `native/`, `programs/facts/`.

**Most of it is written.** 78 of the list's programs and the matrix of stops (`stopmatrix`) were built and reviewed twice before slice 4, and set aside until now: #4788 (signals), #4870 (waits, `epoll` and clocks), #4790 (processes and memory) and #4878 (the matrix). None has a record. They come back from `main` in new pull requests, with those reviews as their first reading, in this order:

1. what 5.2, 5.3 and 5.5 need: faults, signals with threads, and `stopmatrix`,
2. what 5.6 and 5.7 need,
3. the rest.

The other programs of the list were left out on purpose, and #4692 says why. They are written anew from the manual pages.

**Our own programs** of the first draft, and where they are:

| Program | For | Today |
|---|---|---|
| `first_handler`, `first_wait`, `cuts`, `frames`, `bad_frames` | 5.1 | Their questions are in the ladder, under other names (`cut_short`, `sigframe`, `kinds_in_frames`, `several_signals`) |
| `whose`, `stops`, `ticks`, `polls`, `epolls` | 5.3, 5.5 to 5.8 | Mostly in the ladder as records without a slice that needs them yet: `several_signals threads`, `stop_threads`, `stops_and_conts`, `orphaned_group`, `epoll_numbers`, the timers. **Whoever builds a piece looks there first,** and adds only what is missing |
| `faults` | 5.2 | In the ladder: `faults`, `faults-instructions`, `faults-order`, `faults-at-once` |
| `queues` | 5.4 | In the ladder, with `RLIMIT_SIGPENDING` 0 |
| `stress` | 5.12 | There, with S1, S2, S3 (also with an alarm, a timer's descriptor, `epoll` and `rt_sigtimedwait`), S5, S6, S7, S8, S9, N8, N12 with `poll`, and N13. The others wait for their pieces |
| `to_and_fro` | 5.12 | Not there: two processes send each other a signal, each with a handler. The timed row |

- **`queues` sets the limit inside a user namespace of its own.** Without one, the limit counts what the same user has waiting elsewhere.
- **A program first runs on ours, where it may stumble. Then Linux is asked.** So a mistake of the program shows before it becomes a record.

**Asked first, because the answer decides a design.** All four have a record from both CPUs, and both say the same:

1. A closed file stays in an epoll set while a call blocks in it (5.7): `epoll_closed`.
2. Of a thread in `rt_sigtimedwait` and one that has the signal open, the process's first thread gets it, whichever of the two that is (5.4): `rt_sigtimedwait-open`.
3. A 1 ms interval timer whose signal is held back for 50 ms runs its handler once. If the signal is ignored, the timer stands still, also after there is a handler, until it is set again (5.8): `getitimer-late`.
4. A parent in `vfork` stops only once its child has let go. A SIGCONT before that takes the stop back, and nobody hears of either (5.5): `stop_threads-vfork`.

*Done when* each has its record from both CPUs, and nothing in section 7 is still open that a piece relies on.

### 5.1 A handler, in a process with one thread

**On `main`, with threads too.** How it works stands in the code: `signal.rs` (`Cut`, `waits`), `signal/state.rs` (what is taken, and by whom) and `signal/deliver.rs` (the frame). `docs/linux.md` has the differences. Three things are left (#4825). They come before 5.2, because a fault's frame needs an honest `siginfo` too:

- **Who sent it.** The frame's `siginfo` says process 1 and user 0 for every sender. A sender's number has to be noted with the signal, in the set of whoever gets it, as the receiver's own container sees it. With `kill` it is `SI_USER`, with `tkill` and `tgkill` `SI_TKILL`, and for a child's end the child's number, its status and its times.
- **`ask`:** the embedder's "please end" is SIGTERM, and Ctrl-C is SIGINT, to process 1 of the container. If it has no handler for it, nothing happens, as for a signal from inside *(pid_namespaces(7))*. `carrick stop` then needs a kill, which whoever stops a container sends after a time of its own.
- **A call that has done a part before the signal** (#4825, last comment): `getdents64` pauses after 256 names, and a handler there must not lose them. Each `?` behind a pause gets a test with a handler.

### 5.2 A handler for a fault

*Files:* `carrick-mem/src/space.rs`, `carrick-kernel/src/role.rs`, `carrick-cpu-*`, `carrick-guest-linux/src/{linux,signal}.rs`, `signal/deliver.rs`.

```rust
// carrick-mem: a fault says why
pub enum AccessError { Killed(Killed), NoMemory, Fault { done: usize, why: NoAccess }, /* and what is there */ }
pub enum NoAccess { NothingThere, NotAllowed, PageNotAllowed, OnlyData }  // the last two: somebody has touched the page; a program runs what it may only read
// carrick-kernel
pub enum Trouble { Memory { va: UserVa, access: Access, why: NoAccess, cause: Cause }, PastTheEnd { va: UserVa, access: Access, cause: Cause }, Cpu(UserFault, Cause) }
/// What the CPU itself says, for a personality that shows it to its programs. Bare: x86-64's trap number and error code, arm64's ESR.
pub struct Cause { .. }
```

*(record: `faults` for memory, `faults-instructions` for the rest. x86-64 on Linux 6.12 and 7.0, arm64 on 7.0)*

| Fault | x86-64: signal and code | Its address | arm64: signal and code | Its address |
|---|---|---|---|---|
| Nothing there, or the kernel's half | SIGSEGV, 1 | the address | the same | the same |
| There, but not allowed, `PROT_NONE` too | SIGSEGV, 2 | the address | the same | the same |
| Behind a file's end | SIGBUS, 2 | the address | the same | the same |
| An address in neither half | SIGSEGV, 128. **Through the frame pointer SIGBUS, 128** | 0 | SIGSEGV, 1 | the address |
| A forbidden instruction | SIGSEGV, 128 (`hlt`, `cli`, a wrong gate, a wrong segment) | 0 | SIGILL, 1 (`mrs` of a kernel's register, `hlt`) | the instruction |
| Alignment | `movaps`: SIGSEGV, 128. With the flag AC: SIGBUS, 1 | 0 | An atomic over a border of 16 bytes, the stack pointer, the program counter: SIGBUS, 1 | the address |
| Division | SIGFPE, 1 | the instruction | none: the result is 0 | – |
| A vector or x87 mistake that isn't masked | SIGFPE: 3 for division, 7 for one that isn't valid; vectors also 4 too large, 5 too small, 6 not exact | the instruction | not asked | – |
| No such instruction | SIGILL, 2 | the instruction | SIGILL, **1** (`udf`) | the instruction |
| Breakpoint | SIGTRAP, 128. The program counter is behind it | 0 | SIGTRAP, **1** (`brk`). The program counter is at it | the instruction |

- **What is in neither half depends on the CPU's tables.** With five levels x86-64 has 57 bits, and then `1 << 52` is an address where nothing is: SIGSEGV 1, with the address *(asked once; `faults` now uses bit 62)*. So the answer comes from what the CPU says, never from the number.
- **If an access goes over a page's end,** the address is the first one of the page that isn't there. On arm64 it comes without its top byte.
- **The handler runs even if the signal is ignored or held back? No:** then the process ends, also if only the thread with the fault holds it back *(record: `faults-order`)*. A signal that somebody *sends* with the same number is an ordinary one.
- **The program goes on at the same instruction** after the handler. So a handler can repair a page (`roprotect`, S7) or move the counter in the frame *(record: `faults-order`)*. If it changes nothing, the fault comes again.
- **On x86-64 the frame shows the trap number, the error code and CR2** *(record: `faults`, `faults-instructions`)*. The error code of a `PROT_NONE` page never says that a page is there, and that of the kernel's half always does. Nor does it depend on what our tables have: a child gets its entries late, and Linux's has them at once. So the list of pages says whether one is there. CR2 is that of the thread's last page fault that became a signal, also if this fault is another one. Before the first one it is 0: a page that the kernel brings in without a word doesn't show.
- **A signal that somebody has sent shows the thread's last mistake too,** however long ago that was. A new thread, a child and the next program begin with it *(record: `after_a_fault`)*.
- **On arm64 it shows the address, and an `ESR` record for memory and alignment only.** `udf`, `brk`, `hlt` and `mrs` have none, and the address is 0. For the stack pointer and the program counter there is a record, but the address in the context is 0 too, while `si_addr` has it. In the record, a page that is there but was never touched looks like none, as on x86-64 *(record: the same two)*.
- **While a program writes to a page that another thread has just made read-only,** the answer must come from the list of mappings, not from what the CPU still remembers: `SEGV_ACCERR`, never `SEGV_MAPERR` (S7).
- **`by_mistake` goes.** A fault becomes a signal that this thread takes at once, in the hold that asks for the action, as `queue_sigsegv` does for a frame without room. Nobody else can take it, and it isn't one of the waiting signals.
- **A fault is taken before a signal that somebody has sent, so its frame is the lower one.** If its handler holds the other signal back, it runs first. If it doesn't, the other handler interrupts it before its first instruction, and so runs first *(record: `faults-at-once`, with a queued SIGSEGV beside a SIGUSR1, because no program can make a signal come in the same moment as its fault)*. So the program counter that the fault's handler sees is always that of the fault.
- **The calls don't change.** One that gets a bad address answers EFAULT, whatever the reason.

**Without a record still:** the race of a write against another thread's `mprotect` (S7), and an unmasked mistake of arm64's floating point.

*Tests:* `faults`, and `faultaddr`, `mprotectexec`, `roprotect`, `mremapshrink`, and on arm64 `nativebrk`. *Planted:* `EveryFaultIsNothingThere`, `AFaultRunsAHeldBackHandler`, `TheAddressIsThePages`, `TheHandlerSkipsTheInstruction`.

### 5.F The shared signatures

*Files:* `carrick-sync/src/{level,gate}.rs`, `door.rs`, `linux.rs`, `call.rs`, stubs for each new file, `carrick-ladder/tests/interface/`.

Signatures and `todo!` bodies only, compiled for the host and for both bare targets, as F0 did for slice 2. It gives every call of this slice its number and its arm.

**A trial came first** (28 December 2026, branch `trial/5400-wait-any`, which never lands): can every wait on more than one thing go one way?

- **Not by `wait_any` alone.** If the wall clock is set, a sleeper that waits for a futex and for that clock would leave the futex's queue, and miss a wake or forget a move. That is why `wait_with_rearm` is there.
- **But if setting the clock wakes nobody, yes.** All who wait for a wall time stand in one gate, in the order of their times, and one object with a place at a CPU's clock rings for the first. Then a futex wait with a wall time joins two gates and leaves them at its end. `wait_with_rearm`, the clock's alert and each thread's node for it go, and the race of a wake against a sleeper that sets its time anew can't be written any more.
- **What it costs,** read from the code and not measured: 14 holds of a lock instead of 8 for such a futex wait that is alone, 10 if somebody waits for an earlier time, and none more for any other wait. If the clock is set, nobody wakes, where today everybody does.

So 5.F gets the signature of `wait_or_any`: a gate with its look under the lock, and a set beside it, which gives its n-th watch. **Only the signature,** because in the trial the plain wait is the same function with an empty set, so its body touches every wait. The body comes with 5.W.

**5.W, the wall clock's gate, is a layer of its own,** after 5.2 and before 5.8.

**From 5.7, for 5.W's one body of every wait:** a thread finishes what its own calls have let go in `Word::sleep`, just before it leaves its CPU. So no wait can go past it, and 5.W has nothing to add. A wait only says whether it may be long: `Sleeps::for_long`, or `Sleeps::promptly` for what the types call `Prompt`.

- **First its page, and a review of that page. Only then the code.** The page is about both: the gate with its alarm, and what every wait goes through from then on.
- **Its model comes before the code too.** It has to find what the trial's model didn't: a sleeper with an earlier time comes and doesn't move the alarm. That is planted, and red in the model and in a test on the fake CPU with exact ticks.
- **The gate is asked once, not twice, from the start,** because `pthread_cond_timedwait` goes this way.
- **`WatchSet::nth` has to give the same watch at the join and at the end.** Today only its text says so, and anybody may implement the trait. The page decides which type holds it: an `unsafe trait` with this duty, or a body that is right whatever `nth` says. Otherwise a watch could stay in its queue after the wait.
- **Its body may run with a file's position or size held.** `Watched::join` wants the token for "no lock held" today. The trial changed that sealed trait, and the page says how.
- **A program that uses it is measured before and after:** two threads and `pthread_cond_timedwait` with a wall time.

| Signature of the first draft | Now |
|---|---|
| `Marks`, `News`, `Sees`, `Found` | **Wrong, and gone** (29 December 2026, #5400). A second state beside a thing's own would have to be kept in step with it. Each thing keeps its one gate, and its `State` says what a look finds |
| `Shown` | **Not in 5.F.** What a descriptor stands for belongs to the one file layer (#5439), so it comes with that |
| `WatchL = Rank<55>` | **Right.** It stays the kernel's lock |
| `MarksL = Rank<65>` | **Wrong, and gone.** After the split only an `ObjectL` has a lock of its own. Marks at another rank would put every pipe back under the kernel's lock. `Marks` are `ObjectL`, as `Seen` is. Nobody needs marks under another object's lock |
| `Set` of a timer at `TimerL` | **Wrong.** It is held as the timer enrols at a clock, which is a `TimerL` too. Now `WatchL` |
| `Signals` and `OfOne` by `Tid`, with `open`, `answers_for`, `before`, `taken` | **Wrong.** #5190 has another form (`Nth`, `Walk`). Only the fields below are new |
| `Cut::EvenByAStop` | **Right,** comes with 5.5 |
| `Try` | **Gone.** `once` gets only the `Cx`, and what a call still needs from its deadline it reckons itself |
| `Key { file, fd }` in the set | **Linux's half only** (5.7) |
| `wait_any` with an iterator | **Right in what it wants:** the set gives its n-th watch, so `poll` needs no second array. `wait_or_any` takes the same set |

```rust
// carrick-sync/src/level.rs
pub type WatchL = Rank<55>;     // the list of a set that is waited for, who watches an open file, and what a timer is set to

// carrick-guest-linux/src/marks.rs
/// What a descriptor shows to `poll`, `select` and `epoll`. Whoever changes the thing changes this in the same turn.
pub(crate) struct Marks { now: PollEvents, news: News }
/// How often bytes, or room, have come. It only grows.
#[derive(Clone, Copy)] pub(crate) struct News { to_read: u64, to_write: u64 }
#[derive(Clone, Copy, Debug)] pub(crate) enum Sees {
    /// Until one of these is true. ERR and HUP always count.
    Any(PollEvents),
    /// Until something has come for one of these since then.
    Newer(PollEvents, News),
    /// Until none of these is true any more.
    Gone(PollEvents),
}
pub(crate) struct Found { pub events: PollEvents, pub news: News }
impl State for Marks { type Want = Sees; type Got = Found; /* .. */ }
/// Anything that a descriptor can stand for and that a program can wait for. Not in 5.F: it comes with the file layer (#5439).
pub(crate) enum Shown<S: Sys> { Pipe(Ref<Pipe<S>>, End), Counter(Ref<Counter<S>>), Epoll(Ref<Epoll<S>>), /* timer, process, signals, stream */ }

// carrick-guest-linux/src/signal/state.rs: what comes to #5190's form
struct Signals<P> { /* as it is, and: */ halt: Halt, by: Option<Signal> }           // 5.5
struct OfOne<P>   { /* as it is, and: */ waits_for: SignalSet, for_thread: Waiting }   // `rt_sigtimedwait`, and queues: 5.4
```

**One mechanism of the design needs a word.** `Observer::granted` runs at a drain point with no lock held, so what it was granted may be old news. DESIGN 4.4 says so for `withdraw`, but not for what the object does then. 5.7's rule went into the trait's text: *what a grant says may be over; whoever goes by it looks again under its own lock.* That is for a gate whose `take` only looks. What it hands over, such as a slot, needs no second look.

### 5.3 Signals and threads

*Files:* `signal.rs`, `signal/state.rs`, `carrick-kernel/src/model/family.rs`.

**Who gets a signal to the process:** the first thread, if it lets it through. Otherwise any other that does. If all hold it back, it waits for the process, and whoever lets it through first gets it *(record: `several_signals threads`)*. A thread that leaves passes on what it was told *(record: `thread_own leaves`)*. **That is built.**

**The law:** *each signal that waits for the process, and that some thread would take now, has a thread that is told and hasn't looked yet, or a walk that will find one.* The first draft asked for exactly one thread that answers. #5190 gives up "exactly one": several may be told, one takes the signal, and the others wait on. What must never happen is that nobody is told.

**What is left to build,** in layers of about half a day:

| | Layer | Red first |
|---|---|---|
| **a** | **Built.** The law is looked at after each hold of `walks_that_take_turns_miss_nobody`, in 2,000 random orders that come out the same each time: a thread that blocks the signal or has begun to leave as the walk stands before it, a second signal during the walk, and `execve` in the middle. `each_order_of_leaving_misses_nobody` tries on purpose who goes first of three that leave | Planted, because the code was right already: `NobodyAnswersAfterABlock`, `TheDeadStillAnswer`, `TheLastToLeaveGoes`. The third of the plan, a thread that lets the signal through behind the walk and isn't told, was there as `UnblockDoesntLook` |
| **b** | **As far as it can be.** `schedaffinitysibling`, `schedaffinitythreads`, `no_zombies`, `mtforkcorrupt`, `xthreadsig`, `procsignalmask`, `procsignalmulti`, `sigsuspendxthread` and every other case that needs nothing of a later piece are right and stay so. `mtforkcorrupt` has so many places that hardly any was tried without memory (#5515). `mtsigrelease` lacks `rt_sigtimedwait` (5.4). Whoever builds these takes the programs along | each |

- **`tkill` to the first thread after it has ended** answers 0 and does nothing *(asked once)*.
- **A signal that ends or stops the process** counts for all threads, whoever takes it. But if every thread holds it back, it waits, as any other.
- **After `vfork`** we differ from Linux on purpose, and `docs/linux.md` says how. *(record)*
- **What it costs.** A walk with 1,000 threads, of which only the last takes the signal, is 16 holds of 64 looks. The usual server is like that. `the_last_of_a_thousand_threads_is_found` counts them. How long one `kill` takes is in section 4, item 2.

*Tests:* the layers above, and `mtsigrelease`, `xthreadsig`, `procsignalmask`, `procsignalmulti`, `sigsuspendxthread`, `mtforkcorrupt`.

### 5.4 Values, queues, and waiting for a signal

*Files:* in Linux's crate `signal/told.rs` (new, the table), `signal/waiting.rs` (new), `signal/queue.rs` for the three calls, `signal/state.rs`, `signal.rs`, `family.rs`. In the core only `carrick-mem/src/collections/rows.rs` (new, neutral). Calls: `rt_sigqueueinfo`, `rt_tgsigqueueinfo`, `rt_sigtimedwait`.

**This is the piece's page.** What Linux does is on record unless it says otherwise: `rt_sigqueueinfo`, `rt_sigqueueinfo queue`, `rt_sigtimedwait`, `rt_sigtimedwait sleeps`, `rt_sigtimedwait open`, `fork_signals queued`. So are `waits_for_signals` and `told_with_signals`, which came with this page (layer a). *(asked, no record)* means that a small program has asked Linux on x86-64, 6.12 or 7.0. Those need a limit that isn't 0, and then all that the same user does elsewhere counts too, or a meeting that no program can force.

**Built smaller than this page says** (b2, 2026-12-29). Where the two differ, this counts:

- There is no `Waiting`, `Room`, `Counted` or `Gone`. The two places have a `Rows` beside their `Senders`, and `Budget` has the rooms that a hold may need, so `Message`, `Phase` and `Walk` can still be copied. What goes joins one `Loose` in the process's own signals: that is the only way out of a row, and whatever is in there doesn't count any more, whoever has made it go. So nobody has to remember to give a place back.
- The next signal that needs a piece of memory takes one of those that have gone. So a process never keeps more of them than the most that have waited at once. Whoever takes a signal also empties the `Loose` once no lock is held.
- **Each process counts for itself,** and not for its container. So there is no new lock.
- Before a hold that may tell 64 processes, the call takes 64 rooms. It doesn't count first and begin again. If memory runs out, it's as if too many waited.
- A child's end takes no room along: a real-time signal from there waits as a standard one does, so two of one number are one.
- `rt_sigtimedwait` and its table are as written here. The five places ask `told.rs`, which the model runs too, and the rest of the model is still a sketch. A thread that goes to sleep where no handler can run passes on only what goes by it.
- To make it faster, begin with the rooms that a hold hasn't used: today they go back, and the next hold takes new ones.

**There is no new wait and no new waker.** A thread in `rt_sigtimedwait` sleeps on nothing, as one in `rt_sigsuspend` does, and is woken by the same alert. What is new is one set in its own state: which signals it waits for.

```rust
// carrick-mem/src/collections/rows.rs
/// Pieces of memory, in a row for each key, and the rows in the order of their keys. A place without any is one empty pointer.
/// To find a key goes along the keys that there are. All else is one step: one more at the end of its row, the first of a row, a whole
/// row out, and a row on top of a `Loose`.
pub struct Rows<K, T, S: Sys> { .. }
/// One piece with its value, which is in no row.
pub struct Lone<K, T, S: Sys> { .. }
/// Pieces in no order, which are only there to be given back.
pub struct Loose<K, T, S: Sys> { .. }

// carrick-guest-linux/src/signal/waiting.rs
/// What waits in one place: for the process, or for one thread. It takes the place of a `SignalSet` with its `Senders`.
struct Waiting<S: Sys> {
    /// What waits. This alone decides whether a signal does.
    these: SignalSet,
    /// Who has sent each standard one that waits and has no room.
    senders: Senders<S>,
    /// What the others bring along. No row for a real-time signal that waits: one has come without anything.
    more: Rows<Signal, News<S>, S>,
}
/// Memory for one that waits, taken before any lock. It counts only once somebody has it in a `Waiting`.
struct Room<S: Sys>(Lone<Signal, News<S>, S>);
struct News<S: Sys> { what: What, counted: Option<Counted> }
enum What { By(Sender), Said(SaidInfo) }
/// The 48 bytes of a `siginfo_t` that arrive.
struct SaidInfo { .. }
/// One more in the family's number. Whoever gives it back knows the family. One that is dropped otherwise stops a checked build.
#[must_use] struct Counted(..);

impl<S: Sys> Waiting<S> {
    /// What it doesn't need goes to `gone`.
    fn comes(&mut self, signal: Signal, with: With<S>, gone: &mut Gone<S>);
    /// The first of its number. The bit goes with the last one.
    fn takes(&mut self, signal: Signal) -> Option<Told<S>>;
    /// All of these, however many wait. It goes along the numbers once, and not once for each.
    fn loses(&mut self, these: SignalSet, gone: &mut Gone<S>);
}
/// What waits no more. There is one for each hold, whatever goes in it.
#[must_use] struct Gone<S: Sys>(Loose<Signal, News<S>, S>);
impl<S: Sys> Gone<S> {
    /// With no lock held. It pauses after every 64, and gives their number back in one hold.
    fn is_given_back(self, at: &mut At<'_, Drain>, pauses: fn(&mut At<'_, Drain>));
}
```

`OfOne` gets `waits_for: SignalSet`. It's empty but for the time from a look that has found nothing until the look that ends the call. The lints refuse a `Gone` that nobody takes. **What stops a checked build is a `Counted` that is dropped,** as for a `Sole` or a `Loan`. So nothing can lose the number, whatever it was in: a `Gone`, a `Room`, a message or a `Told`.

**A thread and a process get no larger.** `Senders` is half a KiB today, with a place for each of the 64 signals. The 33 real-time ones need none there any more, and `more` is one pointer. Nobody needs memory on first use.

**Who owns what**

| State | Owner | Lock |
|---|---|---|
| Which signals wait, in which order, and what each brings along | the `Waiting` of the process or of the thread | the signals' lock |
| What a thread waits for | the thread's own `OfOne` | the same |
| How many wait with a room | the container's family, until there are users | a lock of its own below the signals', as an object's. No atomic number: whoever gives back does it for 64 at once |
| The limit | the receiver's `about` | its own, below the signals' |
| A `Room` that nobody uses yet, and a `Gone` | the call that has it | – |

The memory of each `Room` also counts for the container, from its first day (#4980).

**Who is told of a signal: one table.** Two readings of this page found a hole here each time, because three places had the same question and prose hid that. So it's a table now, for one signal that waits and one thread, and one function has exactly its answers: `asks` in `signal/told.rs`. Real Linux has said rows 1 to 3 *(record: `waits_for_signals-rows`)*. Row 4 is 5.3's rule for a handler, and for a stop *(record: `stop_threads-vfork`, for a process with one thread; with a second one asked, no record)*.

| The thread | The signal does something: a handler, a stop or an end | It does nothing |
|---|---|---|
| 1. waits for it, whether it blocks it or not | hears of it | **hears of it** |
| 2. blocks it, and doesn't wait for it | it goes by | it goes by |
| 3. lets it through, and doesn't wait for it | hears of it | **it's gone** |
| 4. lets it through, and sleeps where no handler can run | hears of a stop and of an end. **A handler goes by** | it's gone |

To hear of it means an alert. If it goes by, the next thread is asked. **"It's gone" ends the walk too:** nobody behind this thread is asked, and all of its number go in one step. "Does nothing" is a signal that is ignored, or does nothing by default, as SIGCHLD does. In process 1 of a container it's every signal without a handler. The function takes sets, so one look at a thread is a few steps for however many signals. For one signal that is sent, only what that one does is worked out.

**Who ends the process is a question of its own,** and `Ear::ends` beside the table answers it. If a signal ends the process without a core, and the thread that hears of it lets it through, the sender does it in that hold. What leaves a core or stops is that thread's own work. So its call can still get it. Whoever passes one on ends nothing.

**Five places ask, and only follow the answer:**

1. *Whoever sends to a process* asks the threads, the oldest first.
2. *Whoever passes on* asks them the same way, all but itself.
3. *Whoever sends to one thread* asks that one alone. What goes by waits there.
4. ***Whoever gets its answer from the call asks about itself.*** In that hold it stops waiting, so another row counts for it from now on. A thread waits for 10 and SIGCHLD, blocks 10 and lets SIGCHLD through, and both come. While it waits, row 1 says that it hears of SIGCHLD. It takes 10, and now it's row 3: SIGCHLD is gone. If that had a handler, it would hear of it, and so it posts its own alert again. Only what goes by there is passed on. *(The model found this one.)*
5. ***Whoever goes to sleep where no handler can run asks about itself too*** (`takes_fatal_or_only_fatal`). From that hold on it's row 4. Today it passes on all that it lets through. With 5.5 that would be wrong for a stop: the parent in `vfork` hears of it by row 4, and if it passed it on, a second thread would stop the process at once. Linux waits until the child has let go. So it passes on only what goes by, and that is what has a handler. It posts no alert for the stop, because it can't do anything about it now. It looks again as that sleep ends (`leave_only_fatal`). *This piece writes it, and 5.5 has the test: SIGTSTP to a parent in `vfork`, beside a second thread that lets it through.*

**One question comes before the table, at the door** (`Ear::has_no_use`, in the same file): does the signal do nothing, and does the first thread let it through? Then it's gone at once, and the answer is 0, at the limit too *(record: `waits_for_signals`, for a process with one thread; at the limit asked, no record)*. That is so whoever else waits for it *(asked, no record: 20 of 20)*. For a signal to one thread, that thread's mask counts *(asked, no record yet: 20 of 20)*. The records of both come with b2: `waits_at_the_door`. So this is one look, and `kill` needn't know all threads.

**An old walk may wipe out a new signal, and that is new here.** It needs more than 64 threads. A walk that passes on SIGCHLD stands before thread 65. An older thread takes that SIGCHLD, waits again, and is told of the next one. The old walk goes on, and thread 65 lets SIGCHLD through: it's gone, also the new one. The older thread wakes, finds nothing and sleeps on. We leave it so. It needs a program in which one thread lets through what another one waits for, and sigtimedwait(2) warns of that: there the signal may be gone in the first hold as well.

**Linux answers one meeting in two ways, and we may do either.** A signal that ends the process is passed on to a thread that waits for it and lets it through. Mostly the process ends, and once in 300 runs the call got the signal. By the order of the look below, here the call gets it. No program of the ladder asks for that row.

**Who wakes whom**

| Who sleeps | Who wakes it | How |
|---|---|---|
| A thread in `rt_sigtimedwait` | whoever sends a signal of which it hears, by the table | the alert, as in every wait |
| The same | its time, a kill, a stop | as in every wait |
| A second thread in `rt_sigtimedwait` | **whoever takes a signal with this call, or is killed in it** | in the hold in which it stops waiting, it asks the table about itself. A walk begins with what goes by |

**The last line is the piece's one rule.** Thread 1 waits for signals 10 and 12, and thread 2 for 12. Both signals come, and both times the walk finds thread 1, because it hasn't run yet. It takes 10 and goes. If it says nothing, thread 2 sleeps on beside a 12 that waits. The same happens if one real-time signal comes twice. Linux passes it on, also a SIGCHLD that does nothing *(record: `waits_for_signals-two`)*. The walk goes up to the last thread that there was, and each is paid for by one signal or one thread that is gone, so it has an end.

A call that ends without a signal has nothing to pass on: by its time, by EINTR or by a stop. It ends with a look, and nothing of its set waits after that. *(The first draft had it the other way round.)*

**One look, in one hold.** The thread takes its alert, and then with the signals' lock held does this, in that order:

1. It looks for the lowest signal of its set that waits, first among its own, then among the process's. One that a fault can make comes before the others, as for a handler. If there is one, it takes it, and the call has its answer.
2. Otherwise, if the call came with a time of 0, the answer is EAGAIN. **It never says EINTR:** nothing has cut it short. What the thread lets through waits for its way out, as after any call, and the handler runs there *(asked, no record: EAGAIN in 41,200 of 41,200 calls, beside a million handlers. With 50 microseconds it was EINTR in 6,058 of 6,300)*.
3. Otherwise it looks as every wait does, at what it lets through. If a handler has to run, the answer is EINTR, whatever `SA_RESTART` says. If the process ends, it's dying.
4. Otherwise, if its time is over, the answer is EAGAIN. A stop that has begun is EINTR.
5. Otherwise `waits_for` is its set now, and it sleeps after the hold.

1 to 4 empty `waits_for` in the same hold. **Then the thread asks the table about itself,** for its own signals and the process's, and if it hears of one, it posts its alert again, as `takes_for_wait` does. Without that, a signal with a handler that came beside the answer would wait until the thread's next look, and that may be never. A signal that comes after the hold posts its own alert, so the sleep of step 5 doesn't begin. A thread that is told and finds nothing, because another one was faster, sleeps on until the same time. SIGKILL and SIGSTOP are never in the set, whatever the program says *(record)*.

**A kill has no last look.** The thread goes, and `takes_no_more` empties `waits_for` and passes on what it had been told of. That is the hold that does it for a thread's mask already.

**Which thread gets a signal to the process:** the walk goes in the order in which the threads were made, as before. So the first thread gets it, whether it waits or lets it through *(record: `rt_sigtimedwait-open`)*. If two wait for the same signal, it's the one that was made earlier, also if it was the last to fall asleep. **Linux does so only at first** *(record: `waits_for_signals-two`)*. Later it begins with the thread that got the process's last signal *(record: `waits_for_signals-last`)*. We differ on purpose. The kernel would have to keep that thread, and know what becomes of it if it ends. No program can rely on it: signal(7) says that the kernel chooses any thread, and sigtimedwait(2) that nobody knows which. A signal to a group that such a thread will take counts for a `fork` beside it, as one with a handler does (`sent_to_many`).

**What a signal does goes by what the thread *really* holds back,** and not by what it waits for *(record: `waits_for_signals`)*:

| The signal, if no handler is there | The thread waits for it and holds it back | It waits for it and lets it through |
|---|---|---|
| ends the process, such as SIGTERM or 40 | The call gets it | **The process ends** |
| ends it with a core, such as SIGQUIT | The call gets it | The call gets it |
| stops it, such as SIGTSTP | The call gets it, and nothing stops | The same |
| is ignored, or does nothing, or would do something to process 1 only with a handler | The call gets it | The call gets it. But if this is the first thread, the signal is gone at the door |

sigtimedwait(2) tells a program to block what it waits for, so the right column is about programs with a mistake. For the third row whoever sends asks the set too, so this piece needs nothing of 5.5.

**A stop ends the call, and doesn't pause it.** It answers EINTR as it's told to stand, and stands on its way out. So a signal that comes while the process stands is *not* its answer, though it's what it wanted. It waits, and the next call gets it. The same goes for a SIGCONT that it waits for *(record: `waits_for_signals-stops`)*. So a look of a call that would sleep takes nothing of its set once a halt has begun, and that look is the call's last. A call with a time of 0 isn't cut short, and looks as ever.

**What it brings along**

- **Standard signals don't queue, real-time ones do** (signal(7)): the lowest first, and those of one number in their order. Three times `kill` with a real-time signal runs its handler three times.
- **48 bytes arrive, and the rest is 0** *(record: `told_with_signals`)*. The kernel writes the signal's number itself. If a program sets one of the other 80 bytes, the answer is E2BIG for a code that Linux doesn't know. It knows −60, −7 to 0 and 128 for every signal. What it knows above 0 goes by the signal: 1 to 6, but to 11 for SIGILL, to 5 for SIGBUS, to 15 for SIGFPE, to 10 for SIGSEGV and to 2 for SIGSYS *(record: `told_with_signals-codes`)*. For those nobody hears of the other bytes.
- **Who may say what:** to its own number, a thread may say anything. To any other, a code of 0 and above or −6 is EPERM. That goes by the *thread's* number: a second thread can't say it to its own process or to the first thread *(record: `rt_sigqueueinfo`, `told_with_signals`)*.
- `rt_sigqueueinfo` to the number of a second thread goes to its process, as `kill` does *(record: `told_with_signals`)*.
- **A fork's child has none of them.** `execve` keeps them all, in their order and with their values *(record: `told_with_signals`)*.

**Memory is taken before any lock.** One signal to one process or thread brings one `Room`, if it needs one. For a group nobody knows how many members there are. So `kill` with a real-time signal begins with one, and a hold goes like this: it counts whom its 64 looks mean. If there are more than it has rooms, **it sends nothing, and says how many it needs.** The call takes those with no lock held, and the same hold begins again. If somebody has joined meanwhile, it comes with 64, and that is always enough. If memory runs out, the call says so in the next try, and then those that are left without a room get the signal without one. It never tries a third way. So a group of up to 64 looks still hears of it in one hold, as today.

**Nothing is given back in a hold.** Each hold has one `Gone`, and whatever goes joins it in one step: from 64 threads that lose a SIGTSTP with a value, from a message that an opposite signal has taken back on its way, from many processes that one `kill` goes through. Whoever took the outermost lock gives it back once that is open. It pauses after every 64, and in a thread's end it does so where `LastOut` pauses. `Message`, `Phase` and `Walk` have a `Room` in them, so they can't be copied any more.

**Everywhere that a signal ends, somebody gives its room back:** `rt_sigtimedwait` and `deliver_one` also if the write fails or the thread is killed there. Whoever overwrites `OfOne::taken`, in `begin_again` and `queue_sigsegv`. A thread's `takes_no_more`, for its `taken` and what waits for it alone. And the process's last thread, for what waits for the process.

**A signal that is gone goes at once, with all of its number.** Today `takes` goes round once for each. A program that ignores 40, holds it back, gets 60,000 of them and then lets them through would make it go round 60,000 times with the lock held. Now it is `loses`. The same for `SIG_IGN`. What waits for single threads still goes in portions of 64 threads, and a new handler in between ends that walk, as today. So a process with more than 64 threads may keep a few that Linux forgets.

**Who sees to it that a place is free again before the next call:** whoever took the signal, in the same call. `rt_sigtimedwait` gives the room back once it has written its answer, and `deliver_one` once the frame is written. That's before the thread goes back to its program, on whichever CPU it is by then. So nobody relies on a drain point.

**What comes from nobody's call.** `clone` may ask for a real-time signal at the child's end, and an exit must never need memory. So the child's room is taken in `clone`, and lies with the child in its parent's list. If the child goes to another parent, its signal becomes SIGCHLD, and the room goes to that hold's `Gone`. The same if the child becomes another program (`is_another`). If the *parent* becomes one, its children's signals are SIGCHLD again too, but nobody goes through them all for that. There the room stays with the child, and is given back with the child's end. `PR_SET_PDEATHSIG` gets no room: the wish stays for more than one parent's end, so one room wouldn't be enough, and an exit can't take a second. A real-time signal from there comes without anything, and is swallowed if one waits already. A child's end as a real-time signal is lost if it has no room, as on Linux at the limit.

**The limit** is `RLIMIT_SIGPENDING` of the *receiver*, and it counts what waits for all processes of its user *(asked, no record)*. We have one user for each container, so the container's family counts. First comes the question whether anybody would hear the signal: one that is ignored and not held back, or a standard one that waits already, answers 0 at the limit too *(asked, no record)*. If the limit is reached *(record: `told_with_signals-full`)*:

| | Standard signal | Real-time signal |
|---|---|---|
| `kill` | It comes with all it has | It comes with code 0 and process 0. If one waits already, it's swallowed |
| `tkill`, `tgkill` | It comes. *Linux: with code 0 and process 0. Here: with all it has* | EAGAIN |
| `rt_sigqueueinfo` with code 0, to itself | It comes with code 0 and process 0. *Linux: with all it has* | It comes with code 0 and process 0 |
| with another code | It comes with code 0 and process 0. *Linux: with all it has, if the code is above 0* | EAGAIN |
| A child's end | It comes with all it has | It's lost |

**If there is no memory, all of this is the same.** So the number is never one too many, a signal without a handler still ends its process, and `kill` never fails for want of memory.

One real-time signal without a room waits as a bit without a row. If others with a room come before it's taken, it's swallowed, and only those arrive. So does Linux *(asked, no record)*.

**What differs on purpose, for `docs/linux.md`:**

- If several threads could take a signal, it's always the one that was made first. Linux begins with the one that got the last signal.
- Only a signal with a room counts: each real-time one, and a standard one with a value. On Linux a waiting SIGUSR1 from `kill` counts too. The limit is there to guard the kernel's memory, and such a signal takes none. A program sees it if it sets a very low limit and sends both kinds.
- What is in *italics* in the table.
- A real-time signal at a parent's end (`PR_SET_PDEATHSIG`) doesn't say who that was. If one of that number waits already, it's swallowed. Two threads that both want 40 get one, and on Linux two *(asked, no record)*.
- Linux wakes a second waiting thread with EINTR when the first one has got the signal, though no handler has run. *(Asked, no record yet: every time on 7.0, and in 97 of 100 on 6.12. `waits_at_the_door-woken` comes with b2.)* Here that one sleeps on.
- If the first thread has ended, Linux still goes by its mask for a signal that is ignored *(asked, no record)*. Here the next one counts.

**What can go wrong**

| | The meeting | What must hold, and why | Planted | Who notices |
|---|---|---|---|---|
| 1 | The signal comes between the look and the sleep | The alert is there, and the sleep doesn't begin. `waits_for` was set in the hold of the look | `ItSleepsBeforeItSaysSo` | the model |
| 2 | The signal comes as the time runs out (race 13) | The call takes it with its last look, or the signal comes after that hold, and finds a thread that doesn't wait any more | `ATimeEndsWithoutALook`, `ItStopsWaitingInALaterHold` | the model |
| 3 | A handler or a stop ends the wait, and a signal of the set comes too | The same: the look for the set comes first, in that hold | `AHandlerIsLookedForFirst` | `waits_for_signals-two`, whose handler has a signal of a lower number |
| 4 | Two signals, or one twice, and the thread that was told of both takes one | What is left is passed on in that hold | `WhoeverGetsOneTellsNobody` | the model |
| 5 | The same, and the signal does nothing by default | Row 1 of the table: it's passed on too | `WhatDoesNothingIsPassedToNobody` | the model |
| 5a | It's passed on, and comes to a thread that lets it through, or somebody waits for it there | Rows 3 and 1. It's gone, or the call gets it | `WhatNobodyWantsStays`, `WaitingIsForThoseWhoBlock`, `WhatGoesByIsGoneToo`, `WhateverIsWaitedForEnds` | the model |
| 5b | The call has its answer, and the thread waited for another signal too that it lets through | It asks the table about itself. The other one is gone, or its handler runs | `ItForgetsWhatItLetsThrough` | the model |
| 6 | A signal of the set and one with a handler come together | The call gets its answer, and the handler runs before the program goes on | `TheAnswerUsesUpTheAlert` | the model. With the code also a test on the fake CPU, with SIGQUIT |
| 7 | A kill or an `execve` takes the thread that was told | `takes_no_more` passes on what it waited for too | `AKilledWaiterTellsNobody` | the model |
| 7a | The same, and the signal comes after that | `takes_no_more` empties `waits_for`, and not only the mask. Nobody tells a dead thread | `ADeadOneStillWaits` | the model |
| 7b | A call gets a signal, and another thread waits for it too | It has gone from what waits in the same hold, so nobody gets it twice | `ItIsTakenAndStillWaits` | the model |
| 7c | A thread sleeps where no handler can run | Row 4: it hears of a stop, and not of a handler | `RowFourIsForgotten`, `AStopGoesByWhoeverRunsNoHandler` | a test of the table alone |
| 7d | A parent in `vfork` is told of SIGTSTP, and a second thread lets it through | The fifth place: it passes on only what goes by, so nobody stops before the child has let go | `AStopIsPassedOnByWhoeverHearsIt` | a test on the fake CPU, with 5.5: nothing stops before that |
| 8 | Another thread is faster | The one that was told finds nothing, and sleeps on until the same time | `ALateWaiterBeginsAnew` | a test on the fake CPU, with exact ticks |
| 8a | A program asks with a time of 0, and a signal with a handler is there | EAGAIN, and the handler runs on the way out | `APollIsCutShort` | a test on the fake CPU, and a case of the ladder |
| 9 | The thread waits for a signal that it lets through, with a handler | The call gets it, and no handler runs | `AWaitRunsTheHandlerToo` | `rt_sigtimedwait-sleeps` |
| 10 | A signal in the set that would do nothing or end the process | The table above | `WaitingIsHoldingBack`, `TheSenderLeavesTheCore` | `waits_for_signals`, and the model |
| 10a | A signal does nothing, the first thread lets it through, and another one waits for it | It's gone at the door | `NobodyIsAtTheDoor` | the model, and a case of the ladder |
| 11 | `waits_for` stays behind after the call | The next signal would wake a thread that doesn't want it, and nobody else would hear. A check stops the kernel if a thread goes back to its program with one | `AWaitStaysBehind` | that check |
| 12 | The walk has passed a thread that begins to wait now | The signal's bit is there before the walk begins, so the thread's first look finds it | – | the model |
| 13 | Many wait that are ignored, and somebody lets them through or asks for `SIG_IGN` | A row goes in one step, and the way to it is a step for each lower number. The test counts the steps of the longest hold with 1,000 and with 2,000 of one number, and they are the same. Then with 1,000 threads, of which the first 64 have one of each of the 61 numbers, and the process has them too | `ManyAreIgnoredOneByOne`, `EachSignalGoesAlongTheRow`, `ALookGoesDownTwice` | that test. `Rows` counts its steps |
| 14 | Two send as one place is left | The number goes up and is compared in one hold of its lock. It goes up only for a signal that takes its place | `TwoTakeTheLastPlace`, `ARoomCountsBeforeItIsUsed` | the model, with two that send |
| 15 | A thread takes a signal, and its program sends one at once, at the limit | There is a place again | `APlaceComesBackLate` | a test on the fake CPU |
| 16 | A real-time signal for a group as somebody forks or joins | A hold that lacks rooms has sent nothing, so there is no half of a portion | `AHoldSendsWhatItCan` | a test on the fake CPU. The numbers have gone round, so the new child has a lower one than the hold has reached. In `groups` a hold has two looks, and that is too few to see it |
| 17 | No memory for some of a group | They get it without, and the call ends | `ItTriesForEver` | the stumble tests |
| 18 | A SIGTSTP with a value is on its way through 65 threads as SIGCONT comes | Its room goes to the `Gone` of the hold that ends the walk | `ARoomEndsInAHold` | a dropped `Counted` stops the kernel |
| 19 | An embedder ends the container while thousands wait | They go with their process, and the number is 0 at the end. The audit asks | `NobodyCountsItOff` | the audit, and a dropped `Counted` |

And without any meeting: `TheLastValueWins`, `RealTimeSignalsMerge`, `TheLastOneComesFirst`, `AFullQueueLosesAKill`, `AnybodyMaySayItWasTheKernel`, `AThreadIsItsProcess` (the code goes by the process), `TheSendersLimitCounts`. The programs of the ladder notice them.

**The model comes first,** and it's there: `signals` and its table `told.rs`, in `tests/model`. The process in it is a sketch, and the table, the locks, the words and the sleep are real. It has a sender and two threads:

- An older thread waits for two signals and gets the first one. The other thread is each of rows 1 to 3 of the table, for a signal that does nothing, has a handler, ends the process, or leaves a core.
- The older thread's time ends as the signal comes. The same with a kill, before the signal and after it.
- A thread gets its answer, and lets another signal through, with a handler and one that does nothing.
- The first thread lets a signal through that does nothing, and another one waits for it.

**Its check never asks the table.** It has each row in its own words, as real Linux said it. Whoever sleeps at the end sleeps beside nothing that it waits for or lets through. No signal is given to two threads. A test without threads goes through all rows, row 4 too, and through the two questions beside the table. All mistakes of `mistakes/told.rs` are noticed. That the oldest thread is asked first is a rule of the sketch, and nothing checks it there: `rt_sigtimedwait-open` does, with the code.

With the code `told.rs` moves beside `state.rs`, and the scenarios run the kernel's own `state.rs` and `waiting.rs` in place of the sketch. These come then: a mask that changes as the signal comes, `SIG_IGN` beside a thread that waits, a thread that goes to sleep where no handler can run, and two that send as one place is left (layer b2).

**The longest hold is the one that ignores a signal, and it has to fit for any number of threads.** It clears 64 of them. For each it goes down the tree of threads and then along that thread's row, past at most 60 lower numbers. The tree is level: with 4,194,303 threads, the most that there are numbers for, no way down is longer than 31, whatever shape it has.

| Threads | Steps, if each look goes down the tree twice, as today | Once |
|---|---|---|
| 1,000, no rows | 1,217 (run) | 640 (run) |
| 1,000, the first 64 with full rows | 5,057 (run) | 4,480 (run) |
| 16,000, the same | 5,569 (worked out) | 4,736 (run) |
| 4,194,303, the longest ways, and the process's own row is full too | more than 6,000 | **5,884** (worked out: 64 × (31 + 60) + 60) |

So b2 lets a look go down once, with a `Map::starting_at_mut` in the core, and 64 looks stay. With two ways down not even 56 would do for the longest ways. A `const` in `state.rs` works out the last line from the number of looks and the highest number of a thread, and doesn't build if it's more than `STEPS_IN_ONE_HOLD`. The test of row 13 fills the process's row as well. SIGCONT takes back four signals: they go in one walk along the row, or that hold would be longer still. `Rows` gets a function for that with b2.

**What it costs with 1,000 threads:** one walk is at most 16 holds of 64 looks, and a look is a few steps. If 1,000 threads wait for one signal and it comes 1,000 times, each that takes one wakes the next, and each walk begins at the front: half a million looks in all, and no hold gets longer. That is a program that nobody has shown us.

**`docs/linux.md` gets these lines in the change that builds each of them,** the first one with layer c.

**In layers, in this order.** Each is a pull request that is right by itself, and at most three are open at once:

| | Layer | Green with it |
|---|---|---|
| a | The questions, as programs with records from both CPUs, and the model `signals` with its table | the records and the model |
| b1 | `Rows`, `Lone` and `Loose`, in the core | their own tests, also in Miri |
| b2 | `Waiting`, `Room` and the limit. `kill` and `tkill` with real-time signals, a child's end with one, and the two calls that send values | `rt_sigqueueinfo` and `fork_signals queued`, but for what asks with `rt_sigtimedwait`; `killrt`, `rtsigqueueinfo`, `rtsigqueueinfoxthread`, `sigqueueusr1`, `tgsigqueue`. `clone_signals` stays green: a child's end as signal 64 works today |
| c | `told.rs` in the kernel, `waits_for` and `rt_sigtimedwait` | `rt_sigtimedwait` in its three parts, `waits_for_signals` but for its stops, `told_with_signals`, `rtsigtimedwaitsiginfo`, `sigtimedwaitintr`, `sigwaitmatrix`, `sigwaitthread`, `sigwaitblock`, `cloneexitsig` |

**Considered, and left out.** *A gate for the waiting threads:* then a signal would have two ways to a thread, an alert and a grant, and whoever gives it would have to know which. *Handing the signal to the thread as it's sent:* a thread that is killed on its way would have to give it back, and it would come behind later ones of its number. *A map by number and order, with what we have:* `SIG_IGN` would then go through all that wait, over many holds, and a new handler in between would hear of old ones. *A row for each of the 33 real-time signals, taken on first use:* then a `kill` could lack two kinds of memory.

*Leaves out:* signalfd, which takes a signal by the same function (5.9), and timers that queue one (`timer_create`), which no program of the list needs.

### 5.5 Stop and continue

*Files:* `carrick-kernel/src/halt.rs` (new, neutral), and in Linux's crate `stop.rs` (new), `signal/state.rs`, `signal.rs`, `family.rs`, `sleep.rs`.

**This is the piece's page.** It replaces the first draft's text. What Linux does is on record unless it says otherwise: `stop_threads`, `stops_and_conts`, `orphaned_group`, `wait4 signals`, `kill stopped`, `stopmatrix`, `stop_news`, `stop_short`, `stop_heir`.

**The core has one new thing, and it's no wait.** A `Halt` says whether some threads have to stand still, and counts those that don't yet. Linux has one for each process. Windows would have one for each thread, because `SuspendThread` means one thread. Whoever has a `Halt` keeps it under a lock of its own, so the core needn't know which one.

```rust
// carrick-kernel/src/halt.rs
pub struct Halt { nr: HaltNr, is_on: bool, all: Threads, stand: Threads, all_stood: bool }
/// In each thread's own state: the last one for which it has counted itself. A new one has counted itself for none.
pub struct Stood(HaltNr);
/// None of them runs any more. It comes out once for each halt.
#[must_use] pub struct AllStand { .. }
/// What it was when somebody ended it.
pub enum Was { Off, AllRan, SomeStood, AllStood }
impl Halt {
    /// `false` if it's on already. Then nothing changes.
    pub fn begins(&mut self) -> bool;
    pub fn ends(&mut self) -> Was;
    pub fn stands(&mut self, its: &mut Stood) -> Option<AllStand>;
    pub fn one_more(&mut self);
    pub fn one_less(&mut self, its: &Stood) -> Option<AllStand>;
}
impl AllStand {
    /// Whoever waits for that has been told, or nobody does.
    pub fn told(self);
}
impl<S: Sys> Cx<'_, S> {
    /// This thread stands for as long as `look` says `None`, or until a kill.
    pub fn stands_still<R>(&mut self, hears: Alert, look: impl FnMut(&mut Self) -> Option<R>) -> Result<R, Killed>;
}
```

- **`stands_still` has the order in it:** it takes its alert back, then looks, and sleeps only then. The sleep is `wait_any` with nothing to wait for. If it looked first, it would take away the alert of an end that came in between, and sleep for good. So the look is an argument, and no caller can do it in the wrong place. *Planted:* `LooksBeforeItTakes`.
- **Whoever stands has no lock and no turn of the kernel's.** What its program owns, such as a lock in its own memory, is the program's affair.
- **An `AllStand` can't get lost:** the lints refuse one that nobody takes, `let _ =` too, and a dropped one stops a checked build, as a dropped `Sole` or `Loan` does. **It's true only in the hold in which it comes out.** Whoever is woken by it looks again.
- **Once for each halt** goes for a process because whoever makes a thread runs itself. If somebody else adds a thread when all stand, it doesn't come out again.
- **`HaltNr` has 64 bits.** A program decides how often it stops, and a number that came again would make a thread run through a halt.

**Who owns what**

| State | Owner | Lock |
|---|---|---|
| Whether the process has to stand, and who doesn't yet | the `Halt` in `Signals` | the signals' lock, with the family's around it for every change. In Linux's crate `begins`, `ends` and `stands` ask for an `At<FamilyL>`, and so does `one_less` while the halt is on, so the compiler finds whoever has only the signals' lock. The signal for a parent's end is one today: its walk goes on outside of the family's lock with 64 threads or more (`AHold::finish`), and a SIGCONT could come that way |
| By which signal it was stopped | `Signals`, beside it | the same |
| Which stop a thread has counted itself for | its own `Stood`, in `OfOne` | the signals' lock |
| What the parent hasn't heard yet: a stop, a continue or nothing | the child's entry among the parent's `Children` | the parent's gate |
| How many processes of a group have to stand | the family's entry for the group | the family's lock |

**One way into a stop: a thread takes the signal.** Whoever sends one only tells a thread, as for a signal with a handler. That thread takes the family's lock and then the signals', and looks again: does the signal still wait, and may it stop this process? Then the halt begins in that hold, for all threads that the process has. So a parent in `vfork` stops only when its child has let go, and a SIGCONT before that finds the signal still waiting and takes it back. Nobody has to write a rule for that.

**One look, for a stop and for signals.** A thread stands in two places: inside a call's wait (`waits`), and on the way out to its program. The look for signals that is there now says "stand" first. So a thread that goes on has by then looked at its signals too, and none that came meanwhile is forgotten, though its alert was used up. In both places the thread has no turn: each try of a call gives its turn back before the look *(code: all callers of `waits`)*.

**In three more places a thread looks, and never stands:** `breathe` and `wait_until_fatal`, which may have a turn, and `comes_first`, which goes back to the start of the call. They take a signal that ends the process, and so does whoever *sends* one (`Now::Ends`). **As long as a halt is on, no signal but SIGKILL ends the process,** whether all stand or only some *(asked: `stop_short`)*. That is asked in one place, where `state.rs` decides what a signal does, so all four have it. The signal waits. The end of the halt tells every thread to look, also those that never stood, and so somebody finds it.

**Whoever takes the alert where it can't stand gives it back.** `wait_until_fatal` and `comes_first` take it before they look. But a thread looks on its way out only if there is one (`may_go_on`), and `leave_only_fatal` posts one only for a signal. So it would go back to its program in a stopped process, all would never stand, and a shell would wait for ever. If a halt is on for which the thread hasn't counted itself, it gets its alert again, in the same hold of the signals' lock as the look. `comes_first` does so at each look. `wait_until_fatal` does it once, at its end, or it would never sleep. `breathe` takes no alert, so it has none to give back.

**One way out: SIGCONT ends the halt in the hold in which it's sent,** whatever the process wants done with that signal. A kill ends the wait of each thread as it ends any other.

**SIGCONT has one walk, with two purposes, and they end for different reasons.** It takes the stop signals back that wait, as today, and that ends if a newer stop signal has come. And if it has ended a halt, it tells everybody to look, **and only a newer halt ends that.** A newer signal doesn't: SIGTSTP may have a handler, be ignored, or find the group orphaned. Then no halt begins, nobody would walk again, and those that the walk hadn't reached would stand for ever in a process that isn't stopped. If a newer halt has begun, its own walk goes to everybody.

**Who wakes whom**

| Who sleeps | Who wakes it | How |
|---|---|---|
| A thread in a wait, or in its program, that has to stand | whoever took the signal | an alert to each, in a `Walk` of 64 for each hold. It finishes this before it stands itself, also if it is killed meanwhile |
| A new thread of a process that has to stand | its maker | it's counted in the hold that enters it, and gets its alert there. So it stands before its first instruction |
| A standing thread | whoever sends SIGCONT | the walk that also takes the stop signals back. Only a newer halt ends this part of it. A thread that it reaches late only sleeps longer |
| An heir that sleeps in `wait4` or `waitid` | the hold in which the last orphan comes | it looks at each orphan that has news |
| A standing thread | a kill, an `exit_group` or an `execve` of another thread | as every wait. A thread that has counted itself and leaves changes no count |
| A parent in `wait4` or `waitid` | the last thread that stands or leaves, or whoever sends SIGCONT | a turn at the parent's gate, and SIGCHLD unless `SA_NOCLDSTOP` |

**The parent hears of it in the same hold.** A thread counts itself with the family's lock held. If it's the last, that hold also tells the parent. Every SIGCONT and every end of a thread has that lock too. So nobody can come between "all stand" and the news (race 16). The price is one hold of the family's lock for each thread and stop. The parent keeps the last news only: a continue takes the place of a stop that nobody has asked for, and an end that of both. If SIGCONT comes before all stand, it depends (`Was`) *(asked: `stop_short`)*:

- **None stood yet** (`AllRan`): the parent hears of nothing.
- **Some stood** (`SomeStood`): it gets SIGCHLD with the code for a stop, once, and a wait then says that the child goes on.
- **All stood** (`AllStood`): it has heard of the stop already, and now it hears that the child goes on.

**Two rests, not one.** With more than 64 threads in the parent, one hold may not find the thread that takes SIGCHLD. So the last thread that stands has two walks to finish before it sleeps: its own process's, if it began the halt, and its parent's. Otherwise the parent's 65th thread would hear of the stop only when the process goes on. SIGCONT to a group has two rests for each member. `Unfinished` has places for them, and `send_to` gets a second one.

**Whoever sleeps in a wait is woken after that hold,** 8 in each of the next ones, because each look is a whole wait (`a_portion_of_sleepers_is_asked_in_a_short_hold`) *(changed on 2026-12-30, with 5.7's portions)*. It looks for itself then, as a new wait does, so it's right however late it comes. The news stands in the child's entry by then, and whoever sent it goes on with the rest, as with SIGCHLD (`TheOtherSleepersArentWoken`). Each portion looks at everything that is there, and not only at this child. So if another child stops meanwhile, the newer round has the older one's news too. An end in between asks everybody about itself, and that doesn't count as the round's look (`AnyLookIsTheRounds`). *Models:* `carrick-sync`'s `rounds.rs`, with something to take between two portions, and with two rounds at once.

**If the parent is just leaving,** its children go to their heir in several holds, and the heir sees them only after the last. Whoever has news doesn't help first. It does what an end does: the news stays with the child, wherever that stands by then, and goes along with it. *(Changed on 2026-12-29. The first plan let whoever has news help the parent to leave. The model holds without that, and so there is one path less, also for the last thread that leaves.)* Two things follow:

- **If the child is the heir's already,** the heir gets SIGCHLD before it can see the child. If it asks then, its wait helps the other one to leave, as after an orphan's end (`knows_of_half_an_end`).
- **If a thread of the heir sleeps in a wait already,** it looks once all orphans have come: for one that has ended, that stands, or that has gone on. So it can't sleep on beside its own SIGCHLD. This also wakes it for news that is older than its parent's end. Linux doesn't do that *(asked: `stop_heir`)*, and `docs/linux.md` says why it stays so.

**A thread that leaves counts until it takes no more signals** (`takes_no_more`), and not until its place goes. What it still does after that may take long, beside a child in `vfork`, and a shell would wait for it. `takes_no_more` has only the signals' lock, and nearly always no halt is on. Then the thread comes off the count in that same hold, by a function that says "it's on" otherwise, and never has an `AllStand`. If it's on, the thread lets go, and comes back with the family's lock around it, because it may be the last. A halt that begins in between counts it still, and one that begins after it doesn't.

**What becomes of the call that a thread was in.** Each kind of 3.4 gets one more answer, for a stop that has brought no handler:

| Kind | After a mere stop |
|---|---|
| `Restarts` and `Interrupted` | The thread tries again inside the call, with the old deadline. A `futex` that was moved meanwhile is back at its first number *(record: `futex_requeue stopped`)* |
| `BehindAStop::IsMadeAgain`: `rt_sigsuspend`, `ppoll`, and `pselect6` and `select` once they are there | It's made again from the start, behind whatever its old mask lets through |
| `EvenByAStop` | EINTR, and that is decided before it stands. A signal that comes while it stands isn't this call's any more: it waits for the next one *(asked, for 5.4)* |

- **That explains three things that looked odd.** The handler of a signal that only the call's own mask blocks runs after the stop, and the call still waits. The time that it stood doesn't count, because the call writes back what is left and begins with that. And a signal that the call's mask lets through still ends it with EINTR, because the first look after the stop goes by that mask.
- **If `ppoll` or a `select` can't write what is left, it answers EINTR** instead *(records: `stop_short-ppoll`, `stop_short-select`)*. Otherwise it would begin with its whole time again, and a program that is stopped often enough would never come to its end.
- **A sleep writes what was left before it stood,** so the time that it stands isn't in there. If it can't write, it ends with EFAULT. Linux writes before the process stands, and we do once it goes on (`docs/linux.md`). If a handler ends it after the stop, it doesn't write again.
- **A `write` that has put some bytes into a pipe** answers how many, as for any signal.

**Signals while a process has to stand.** All but SIGKILL wait, also one that would end it. A second stop signal waits too, and SIGCONT takes it back.

**Orphaned groups.** SIGTSTP, SIGTTIN and SIGTTOU do nothing in one, and SIGSTOP does. A group is orphaned if no member has a parent in another group of the same session. A member that has ended counts no more, also before somebody has waited for it, and a new parent counts at once *(record: `orphaned_ties`)*. Nobody keeps that. Whoever needs to know looks at the members, 64 for each hold, and has the answer with the first one that has such a parent. Two need to know (`family/ties.rs`):

- **The thread that takes one of the three signals.** A tie that it finds counts only in that hold. So the halt begins in the very hold in which the tie is found. In between, the last tie could go, its owner would find nobody standing, and then the process would stop. If somebody is just leaving, it helps that one to its end first: whoever leaves is no tie any more, and may have given some of its children to an heir who is one.
- **A process that ends.** It looks at the group of each child whose tie it was, once the last one there has its new parent. Then it looks at its own group, **also if it has no child:** it may have been that group's last tie *(asked: `stop_short tie`)*.
- **Whoever goes to another group or session helps too, if somebody is just leaving** (`AMoveOvertakesAnEnd`). The leaver gives its children away hold by hold, and only the last one of a group makes it look there. If that one went away before its turn, nobody would look, and a member would stand for ever *(found in the review of #5647)*.

**"Nobody ties it" is known only after the last member,** and that may take several holds. If somebody gets a tie meanwhile, by a move or a new parent, the look begins again. That can only happen if somebody else has got on. *Where to begin if it has to be faster:* count such moves for each group, and not for the whole family.

A count for each group says how many of its processes may have to stand. Nearly always it's 0, and an end looks no further. It goes up in the hold in which a halt begins, goes along when the process changes its group, and goes down when it ends. Nobody hears here that a process goes on, so whoever looks at the group later finds that out, and then it goes down too. Whoever was killed while it stood doesn't count: it goes out *(record: `orphaned_ties`)*. If a group is orphaned now and somebody in it has to stand, all of it gets SIGHUP and then SIGCONT, with code 128 and process 0. All that comes before whoever ends has left its family. A tie that goes in another way, by `setpgid` or `setsid`, tells nobody.

**What can go wrong**

| | The meeting | What must hold, and why | Planted |
|---|---|---|---|
| 1 | SIGCONT and a second stop before a standing thread has run | It counts itself again, because the number is new | `ASecondHaltHasTheOldNumber`, in the core |
| 2 | Two or three walks at once: "stand", "go on", and the next "stand" | An alert only says "look", so one that comes late does no harm. Whoever changes the state last always goes to everybody, from the beginning. An older one ends at a newer halt, but only to save time | `ANewWalkBeginsWhereTheOldOneWas` |
| 2a | A stop signal that stops nobody, such as one with a handler, between two holds of SIGCONT's walk | All are told to go on. Only a newer halt ends that walk | `AnySignalEndsTheWalk` |
| 3 | The last thread that ran leaves as the others stand | "All stand" comes out once, by whichever is later | `AnExitForgetsTheHalt`, in the core |
| 4 | A thread is made during a stop | It's counted, told, and stands | `ANewThreadMissesTheStop` |
| 5 | A signal with a handler during the stop | It runs as soon as the process goes on | `ASignalDuringTheStopIsForgotten` |
| 6 | A stop for one thread waits there, SIGCONT is sent, and its walk hasn't come to that thread yet | The thread doesn't stop. A stop remembers how many SIGCONT there had been, and is void if there are more by now. Several can wait in one thread, and they share one number. So whoever notes a new one first throws away those that are void. That may also end a difference that `docs/linux.md` lists, for more than 64 threads | `AStopOutlivesTheContinue` |
| 7 | A thread waits for a turn that a standing thread has | Can't be: nobody stands with a turn. The type of `Cx` keeps spinlocks out, and the model `stops` has a thread that waits for a turn | – : one function stands for a call's wait, and one on the way out. No other place can |
| 8 | Two wait for one piece of news | Both are woken, and one of them gets it, in one hold of the family's lock. If only one were woken, it might find another child first, and the other one would sleep on | `BothWaitersHearIt`, `OneSleeperLooksForAll` |
| 8a | A child has news as its parent leaves | The news goes along with the child. SIGCHLD goes to whoever has the child in that hold. An heir that asks helps the parent to leave first, and one that sleeps looks once all orphans have come | `TheHeirCantSeeItYet`, `ASleepingHeirHearsOnlyOfEnds`, `AnOrphansStopIsForgotten` |
| 8b | The parent has more than 64 threads, and only the last one takes SIGCHLD | Whoever has the news finishes that walk before it stands | `TheParentsRestIsForgotten` |
| 8c | SIGTERM as some threads stand, and one is in a long copy | It waits, whoever finds it. After the end of the halt it ends the process | `ABreathEndsAStoppedProcess` |
| 8d | A halt begins as a thread waits for a turn (`wait_until_fatal`), or comes back to its `fork` (`comes_first`) | The thread has its alert again on its way out, and stands | `AnAlertForTheHaltIsLost` |
| 8e | A thread leaves as a halt begins | It's off the count, or it counts until it comes back with the family's lock. Never counted, and gone | `WhoeverHasGoneStillCounts` |
| 8f | A parent is in `vfork`, or another call that only a fatal signal ends, and its process gets a stop | The stop waits for that thread, and no other one takes it, or the process would stop before the child has let go *(asked: `stop_short`; for the other calls: inferred)*. In `vfork` the thread hears of nothing but a kill. In the other calls it hears of the stop, and doesn't pass it on | `AStopTakesTheLastThread`, `AStopIsPassedOn` |
| 9 | A group becomes orphaned as a member stops | Either the signal does nothing, or the group gets SIGHUP and SIGCONT. Both look under the family's lock, a process counts from the hold in which its halt begins, and that is the hold in which its tie was found | `AnOldTieCounts`, `AStopOvertakesAnEnd` |
| 9a | A process without a child ends, and was its group's last tie | It looks at its own group too | `AnEndUntiesOnlyChildren` |
| 9b | A process that stands goes to another group, or ends | The count of both groups is right. One that is too low would never be looked at | `AMoveForgetsWhoStands`, `TheKilledStandOn` |
| 10 | Somebody joins the group while its members are looked at in several holds | Whoever gets a tie meanwhile, by a move or a new parent, makes the look begin again, so none is missed. A child that is made meanwhile has its parent in the group, and is no tie. *Once `CLONE_PARENT` is there, it can be one, and then a fork has to count as a move too* | `ALookMissesAMove`, `OnlyWhoComesAfterTheMakerIsAsked` |
| 11 | The process ends while it has to stand, or a stop signal is taken as it ends, or it's killed while its parent hasn't asked for its last news yet | The parent hears of the end alone, as on Linux *(record: `stop_unread`)*. The child's entry may still say that it stands or has gone on. So **whoever tells a parent of that asks first** whether the kernel's process still goes on, in the hold of the family's lock in which it tells: a wait as it takes the news, and SIGCHLD as it's sent. Neither can do it without the answer, which has a type and lives no longer than the hold. If the process is ending, a wait throws the news away and looks again. A sleeper is only woken, and then looks as a new wait does. An entry that has an end takes nothing else. If each thread leaves by its own `exit`, the process says that it ends only later than its last thread comes off the count, but then nobody is left who could stand | `OldNewsOutlivesAKill`, `ADeadProcessHasStopped`, `LateNewsHidesAnEnd`, `AnEmptyHouseStands` |
| 11a | `execve` takes the other threads away | They leave as at an end, and the process goes on. The one that stays has the same entry in `OfOne`, whatever number it has afterwards, so its `Stood` stays too. If it has to stand, it does so before the new program's first instruction | `AnExecForgetsTheStop` |
| 12 | No memory | Nothing here takes any. A sleep's write may need a page, and that comes before the thread counts itself | the stumble tests |

**The models come first.** `halts`, in the core and without Linux: three threads, two halts with an end between them, one that leaves, one that comes, an alert meanwhile, a kill, and two walks at once. `stops` compiles `signal/state.rs` and `family.rs` by their paths, as `families` does: a stop beside a SIGCONT, an exit, a `clone` and an `execve`, with two that wait. The review of this page added these orders: a second stop signal with a handler between two holds of SIGCONT's walk; a child that stops as its parent leaves; SIGCONT when one of two threads stands; a parent whose last thread takes SIGCHLD; SIGTERM during a halt; a halt that begins as a thread waits for a turn, or makes its `fork` once more; and one that begins as a thread leaves.

**What we asked real Linux first,** because no record said it. `stop_news` has the answers from both CPUs:

1. A stop and a continue send SIGCHLD, also if the child's `clone` named another signal for its end, or none.
2. The news goes along with an orphan: a new parent hears of a stop or a continue that the old one hadn't asked for.
3. If one child has stopped and another one has ended, a wait for any child gives the older one. So `wait4` looks at the first of each half of the row, and takes the lowest turn.
4. The new parent finds an orphan's news with its next wait, once, and gets no SIGCHLD for it. One that sleeps in `wait4` with `WUNTRACED` or `WCONTINUED` already sleeps on (`stop_heir`).

On Linux the child sends its SIGCHLD for a continue itself, once it runs, and a wait can hear of it a moment before. Here both come in the hold of whoever sends SIGCONT.

**A time that runs out while the process stands** is on record (`stopmatrix clocks`): `ppoll` for two seconds and a stop of more than that. Some time is left when it goes on, because what was left was written down before it stood. It can't be 0 there: a call whose time is over has its answer, and isn't cut.

**What is measured, in layer b:** how long it takes from SIGSTOP until 1,000 threads stand and the parent hears of it, and from SIGCONT until all run again, beside Linux in Docker.

**In layers,** each a pull request that is right by itself:

| | Layer | Green with it |
|---|---|---|
| a | `Halt`, `stands_still` and the model `halts` | the model |
| b | A process stops and goes on, and its parent hears of it: `wait4`, `waitid`, SIGCHLD | `kill stopped`, `wait4 signals`, `stops_and_conts`, `stop_news`, `stop_heir`, `nanosleep stopped`. With the letter T of layer e also `stop_threads`, `stop_threads waits`, `stop_threads vfork` and `stop_short` |
| c | What becomes of each call | `stop_short ppoll`. The three parts of `stopmatrix` also ask `pselect6`, `select`, `epoll` and the letter T. Each call has a test on the fake CPU too |
| d | Orphaned groups | `stop_short tie`, `sigstopjobcontrol`, `orphaned_ties`. `orphaned_group` also calls `rt_sigtimedwait`, so it comes with that (5.4) |
| e | The letter T in `/proc`, on top of 5.10's `stat` | `proclife`, `killpgz` |

`epollstopcont` and the rows of `stopmatrix` for `poll`, `select`, `epoll` and `rt_sigtimedwait` came with those calls, and all three parts run.

**Considered, and left out.** *One gate for each process, where all its threads stand:* opening it would wake 1,000 threads in one hold. *The sender starts the stop:* then there would be a second way for a signal that was held back, and the parent in `vfork` would need a rule of its own. *A count of ties for each group:* whoever changes his own group would have to go through all of his children.

*Leaves out:* the terminal, which sends these signals from slice 7 on, and `ptrace`.

### 5.6 Waiting for many: `poll`, `select`, `eventfd`

*Files:* `polls.rs`, `eventfd.rs` (new), `files.rs`, `descriptors.rs`, `pipe.rs`, `carrick-sync/src/gate.rs`, `carrick-mem/src/collections.rs`.

- **Everything that can be waited for keeps its own gate,** the one that its readers and writers sleep at, and there is no second state beside it. A pipe has one for each end, an input its stream's *(page: #5400)*.
- **A wake says only "look again".** A round looks at every descriptor by its number. If something is ready, or there's no time, that is the answer. Otherwise the thread joins all gates, sleeps, leaves all of them, and looks again with the same end of its time. Somebody else may have read the byte meanwhile, and then it sleeps once more.
- **Nothing else is waited for between the first join and the last leave.** A thread has one word, and it says what it waits for. Only joins, leaves and giving way come in between. The files' counts and the program's memory come before or after. `Word::arm` stops the kernel if somebody waits there all the same.
- **No gate with an order can be polled.** There the first who can't go holds up all behind it, so a poller there would never hear. `Watch::new` doesn't build for such a state.
- **Whoever lines up may have to be heard:** a poll of an input makes the kernel ask the host for bytes. `State::comes` says so to the state, in the hold of the join. It changes only the state itself.
- **`poll` is `wait_any` over one `Watch` for each descriptor.** The watches lie in the heap, pinned, in one array with the list. `wait_any` takes a slice of references today; for 10,000 descriptors that would be one more array, so the set gives its n-th watch instead *(built: `Pinned`)*. The lists count for the container, each page from when it's there.
- **Joining 10,000 queues is no single hold.** Each join is a hold of that object's own lock, and after every 64 the thread gives way, as it joins and as it leaves. The lists go in portions too.
- **The first look asks nobody to wait.** If something is ready, no watch joins, and there's no wake and no request. A `ppoll` with a set and no time asks no gate at all: it only hears a signal.
- **Each descriptor counts once for each line of the list,** also if it's there twice. −1 is skipped, a closed one is `POLLNVAL`, and `POLLHUP` and `POLLERR` come unasked (poll(2)).
- **The files stay open while it waits.** `poll` holds a reference to each. If another thread closes one, `poll` goes on with it. select(2) calls the result unspecified. On Linux the close itself wakes nobody, and then the number is looked up again: with a byte for the old file, or when the time is over, the answer was `POLLNVAL` *(record: `epoll_numbers threads`)*. We do the same.
- **`select` and `pselect6`** are the same with other lists: "readable" is IN, HUP or ERR, "writable" OUT or ERR, "exceptional" PRI (select(2)). Bits above the first argument aren't read. A closed descriptor is EBADF, but only when the call begins. If somebody closes one later, the next look puts it into each set that has asked for it. One opened with `O_PATH` is in all of them from the start *(asked: Linux 6.12)*.
- **A temporary mask** is 5.1's. If something is ready, the answer is that, and a waiting signal's handler doesn't run in the call *(record)*.
- **`eventfd`** is a counter with one gate for its readers and writers, and nobody has a turn. Whoever goes on changes the number in the same hold, so two readers never get the same. Whoever only watches sleeps elsewhere, at one of two gates of their own: one for something, and one for room (`Shown`, 5.7). So they are in nobody's way. Writers wait when it would pass 2⁶⁴−2. A `read` gives all and leaves 0, or 1 with `EFD_SEMAPHORE`. All ones is EINVAL, and so is a buffer below 8 bytes *(record)*.

**What a wait costs:** joining and leaving each queue, so it grows with the list, as on Linux. There, 10,000 took 814 µs for one round, and an epoll set with as many 5.2 µs *(asked once)*.

*Tests:* `polls`, `ppollunblock`, `selectnfds`, `selecttimeout`, `eventfdsignalmatrix` once 5.9 is there, `pipelargewrite`, `forkexecstorm`. **It has a page** (#5400). A gate that wakes in portions is 5.7's fifth change *(built)*. *Models:* the pipe's own and `wait_any`'s in `carrick-sync` must hold as they are, and one is new: a thread waits for bytes of one pipe and room in another *(built: `one_thread_at_two_pipes`)*. An eventfd's are in `counters.rs` of `carrick-guest-linux`: a poller beside a reader, two readers with one each, a full number with a writer and a poller, a kill beside a write, and what is news though a look finds the same as before. *Miri:* the pinned watches, with a kill in the middle of joining. *Planted:* `AnyStays`, `HupHasToBeAsked`, `AWakeIsAnAnswer`, `OnlyTheFirstIsJoined`, `ALongWaitKeepsItsCpu`, `ALongListGoesAtOnce`, `WhatIsPinnedIsFree`, `WhoeverHearsTakesTheNews`, `NobodyHearsOfRoom`. *If it has to be faster:* begin with the first look over many descriptors of which none is ever ready, and not with the gates.

### 5.7 `epoll`

**The waiting set is neutral, and the key belongs to the personality** (director, 2026-12-28). The plan and its reading are on #5400 (29 December), and what was decided there stands here.

*Files:* `carrick-kernel/src/lookout.rs` and `shown.rs`, with `model/lookouts.rs` and `model/shown.rs`, `carrick-kernel/src/pipe.rs`, `carrick-guest-linux/src/epoll.rs` (new), `descriptors.rs`.

**In the core: a `Lookout`, a list of entries that somebody can take now, and each is taken by exactly one.** An entry comes there in one of two ways. It *watches* something: then it's an object that waits at that thing's gate (D4.4), never a thread, and puts itself in line. Or somebody *puts it there*, once, because something is done.

| | Linux: `epoll` | A second personality: a port |
|---|---|---|
| An entry that watches | each `EPOLL_CTL_ADD` | "tell this port when that object is signalled" |
| An entry that is put there | none | a packet that a program posts, and later the end of an operation that went on after its call. It has no key, and today's line is a list of keys, so the line gets a second kind of place then. Whoever posts it brings its memory along |
| After it was taken (`After`) | stays (level), waits for something newer (edge), or for a new request (`EPOLLONESHOT`) | waits for a new request. A packet is gone |
| If its thing has nothing any more | it leaves the line | it stays in line until somebody takes it |
| What a grant does to the thing | it only looks | it takes, if the object resets itself |
| Its key, and what a program gets back | `{ file, fd }`, and 64 bits | its own |
| Which thread is woken | all who sleep for the set, and the first to come takes the turn | its own rule |

So the core has the entries, their line, what happens after a take, and a gate that says "something is in line". **The personality has the keys, the numbers, the errors and the order of its threads.** No `Fd` in the neutral half, in no field, no signature and no generic default. Only Linux's side of the rows about leaving the line and about grants is in the code. The first program that needs the other side brings a type for it. The port's column comes from public documentation, and its real system is asked before anybody builds it. **Not now:** a time limit of the lookout's own, and the operation that goes on after its call. That one is an owner of a packet, and needs only "put it there".

```rust
// carrick-kernel/src/lookout.rs. `P` is what a personality brings: its key, its things, and which of their signs count.
pub struct Lookout<P, S> { list: Locked<List<P, S>, WatchL, S>, watching: Ref<Watching<There, S>>, by: Ref<Tally<S>> }
struct List<P, S> {
    all: Map<P::Key, Ref<Entry<P, S>>, S>,
    line: Map<Ticket, InLine<P, S>, S>, next: Ticket,
    /// It's news only when an entry comes into the line.
    shown: Shown<There>,
    held: Held<S>,
}
/// At a thing's gate. The number of the first one is how much news there had been when somebody last heard of it.
pub enum Awaits { SomethingNewerThan(Times), Something, NothingAnyMore }
pub enum After { Stays, WaitsForNewer, WaitsToBeAsked, IsGone }
/// What a gate says of what counts for somebody. One function says it, for whoever waits there and for whoever only looks.
pub struct Sight { there: There, news: Times }
impl<P, S> Entry<P, S> {
    /// The only function that moves an entry. Right in every situation, whoever calls it and however often.
    fn looks(this: &Ref<Self>, at: &mut At<'_, Drain>);
}
```

**Who owns what, and who wakes whom**

- **The thing's gate is the one truth.** An entry has one node for each gate of its thing, and keeps nothing of what it saw but the number of its last report.
- **Out of the line, an entry waits at all its gates for something. In line, it waits at one, one that still says something, for "nothing any more".** Then it looks at the others, and goes on to the next that has something, or leaves the line. So a set is readable exactly as long as something in it is. A set in a set needs that *(record)*: read the inner one's data, and the outer one isn't ready any more. To wait at two would never end: a stream's end with bytes to read and no room says "nothing" at the second gate already.
- **`looks` has the list's lock from its first step to its last.** The entry with this key leaves its gates, looks at its thing, moves, and enrols again. It leaves them first, so it doesn't matter whether another CPU has enrolled it meanwhile. After DEL and an ADD with the same key, a late grant looks at the new entry, which is right at any time (row 22). Only an end and a settling have to know that it's still the same one. Two may run at once, and the second finds that nothing is left to do.
- **News is a number in the gate that is there already.** Whoever changes a thing counts in the same hold: a pipe's readers' side for each write that put bytes in, its writers' side each time a full pipe has a free page again or somebody sets its size, and both when the other side has gone. It only grows. **"Newer" always means "newer than this number, and something is there".** Otherwise an edge that somebody has emptied before `looks` runs would be granted again at once, for ever. A stream and a timer get their number with the first set that watches them.
- **What the lookout shows changes after the list's lock has opened,** so nobody is woken inside the kernel's lock. How that goes is the same for everything that can be watched: `Shown`, below.
- **Whoever finds the line empty shows that itself, with what it has just read, before it sleeps.** Otherwise it would go round until the CPU that emptied the line has come to it. With no time to wait, a call looks at the list and never at `shown`.
- **A thread in `epoll_wait`** sleeps at `shown`, and stands in no line. So something new wakes all who sleep there. With one thread to a set, as most programs have it, that costs nothing. With many, each of them looks once, and all but one sleep again. Waking one alone comes only with a measurement that asks for it. With no time to wait, a call never sleeps there. With the set's turn (`SizeL`) it looks at up to 64 entries, copies them out, and then settles each: to the end of the line, or out of it. For an edge it keeps the number of the look that was *reported*. **It takes only entries that were in line when the call began:** one ticket, read once, also if it comes back for the next 64.
- **ADD, MOD and DEL need the turn too,** so nothing changes between a look and its copy, but for the end of a file.
- **A gate has one function that says what is there** (`Sight`), and one says if that ends a wait (`Awaits::is_met`). Whoever waits at a gate and whoever only looks go by the same two. If they could differ, an entry would be granted, find nothing, and be granted again, without an end.
- **A container may watch only so many things** (`Lookouts`), all its sets together, as `max_user_watches` in epoll(7). Whoever adds one more hears that before any memory is taken. The personality says how many: Linux reckons it from the machine's memory. *(Built.)* *Planted:* `AContainerWatchesWithoutEnd`, `WhoeverIsRefusedTakesMemory`, `OneOfThemStaysCounted`, `TwoGetTheLastOne`.
- **Memory counts for the container of whoever made the set:** the set, its entries, its line, and an entry's place in a file's list. DEL, a file's end and a set's end each give theirs back. Only ADD can hear that there is none, before anything is joined. `Map::take` gives a place's memory to the next that goes in, so an entry moves without any.

**Ends**

- **An entry holds the thing and not the open file.** Otherwise a file in a set would never close. **Who watches an open file is a counted object of its own,** held by the file and by each of its entries. The file's end marks it as over and takes the entries out: out of that list, then out of the set's, one after the other, because both are `WatchL`. A set's end finds the list through its entries. Whoever removes an entry drops it only after the list's lock has opened. *(Built: `Onlookers`.)* *Tests:* `an_entry_goes_in_each_order`, `an_open_file_forgets_who_has_watched_it`. *Planted:* `AnOldEntryStaysWithItsFile`, `AnOldEndTakesTheNewOne`.
- **If another number still stands for the file, it stays,** and is reported under the old number *(record)*. DEL by that old number is then EBADF.
- **A set ends with its *open file*,** as a pipe's end does, and not at its last reference: its entries hold the set. A call that sleeps in it holds the file, so another thread's `close` ends no wait *(record: `epoll_numbers threads`)*.
- **A set in a set:** a ring is ELOOP, and more than five in a row too *(record)*. Whoever adds one holds a sleeping lock of the machine's Linux part, `ShapeL` (11, new), **taken before the set's turn.** The walk goes without recursion and visits each set once for each depth: a set notes under its list's lock which walk has been there, and how deep.

**What a hold costs at most** *(reckoned from the code, not measured)*. A `Map` is balanced, so with 2²⁰ entries it has at most 29 levels. To settle one entry is: find it (29), take it out of the line (58, down and up), and put it in at the end (58). That is about 150 steps, and a few at the thing's gate. 64 of them would be more than the 6,000 that a hold may have, so **each entry is settled in a hold of its own.** 64 is only how many are copied out together. One thing goes over all who wait at one gate, and has no limit yet: a change of that gate (#5179). The last change below is for that.

**Linux's rules**

- **Level and edge.** Level: with room for two events, five ready ones come as 3 1, 5 2, 4 3, 1 5 *(record: `epoll_line`)*. Edge: each write is news, also if there were bytes before; taking a part out is none; `EPOLL_CTL_MOD` makes all that is true news again; "writable" is news when a full pipe has a free page again, and with each size that somebody sets, if there is room then *(record: `epoll_edges`)*.
- **`EPOLLONESHOT`** asks for nothing after its report, until MOD.
- **`EPOLLEXCLUSIVE`** is accepted, with its rules: only with ADD, not with ONESHOT, not for a set (EINVAL each, *(record)*). *My choice:* it wakes all the same. epoll_ctl(2) promises "one or more", so that is right. `docs/linux.md` lists the difference.
- **Several threads at one set:** level, one write: all four return. Edge: one *(record: `epoll_line-threads`)*. Taking turns gives exactly that: all wake, the first takes its events, and each of the others looks. For an edge they find nothing, and sleep again.
- **A bad address is EFAULT,** and the event is still there *(record)*. Nothing has moved before the copy. **If the list ends in a hole, the call says how many had room,** and only those count as told. The first one without room is the first of the next call *(record: `epoll_line-hole`)*. So EFAULT is only for the first event of all.
- **An eventfd has two numbers, as a pipe has.** Each `write` that works is news to whoever reads, also one of 0 if something is there. Each `read` that works is news to whoever writes, also if something is left. One that fails is news to nobody *(record: `epoll_edges`)*. If one entry asks for both, either news brings it, and it says all that is there *(record: `epoll_counters`)*. *(Built.)* *Tests:* `each_call_of_an_eventfd_is_news`, and two scenarios in `counters.rs`. *Planted:* `AWriteBehindAnotherIsNoNews`, `ARoomThatWasThereIsNoNews`, `NobodyShowsANumber`, `APollLeavesTheOldNumber`, `WhatNobodyAskedForIsLookedAt`.
- **What can't be watched** is EPERM: files of an image, folders, the null device *(record)*.

**In five changes, each right by itself**

1. The records that are missing (section 7). A pipe's number of news, and its new wants.
2. `lookout.rs`, with its model first. Only tests use it.
3. `epoll_create1`, `epoll_ctl` and `epoll_wait`, with their old names and times. *(Built for pipes and eventfds. Sets in sets, `epoll_pwait2` and signal descriptors in a set leave this slice: #5693.)* *Tests:* `epolls.rs`, and the `epoll…` programs. *Planted:* `EachRoundHasItsOwnEnd`, `AHoleHidesWhatWasTold`, `AnEventIsLostByABadAddress`, `AClosedFileIsStillWatched`, `WhatIsExclusiveChanges`, `ALookAtASetHearsASignal`, `NobodyShowsASetsEntries`.
4. *(Built.)* A place knows which queue it's in, so whoever leaves needs no walk to check that (#5557). *Test:* `whoever_leaves_looks_at_one`.
5. *(Built, for the two sides of a pipe.)* **A gate that wakes in portions** (#5179, `gate/rounds.rs`): if all who wait only look, a hold looks at 64, and whoever changed the thing goes on with the next after it has opened the lock. If somebody else changes the thing meanwhile, that one takes over, and the first may go. *The page is in #5179.* A parent's sleepers hear of a stop in the same way (5.5), though they may also take something at that gate: an end. An end asks all of them in its own hold.
   - **No mark says where it goes on.** The gate counts its changes, and each place knows which one somebody has looked at it for. Those with an old number stand in front. Whoever was looked at and stays goes to the back.
   - **The rest belongs to the thread that made the change.** A call goes on in `Pipe::turn`, before anything else that may wait: the one that it would sleep for may be in that rest. The end of a pipe's side goes on as every end in parts does (below), and keeps the pipe until then.
   - *Models:* `rounds.rs` in `carrick-sync`. *Tests:* `a_byte_with_a_long_list_takes_short_holds` has the exact holds and steps, and the tests of `poll_lists` a real program. *Planted:* `TheRestIsForgotten`, `ANewChangeIsTheOldRound`, `WhoeverComesIsOld`, `WhoeverIsLookedAtStaysInFront`, `TheSameIsNews`, `AnOldRoundGoesOn`, `APortionIsAll`, `TheRestComesAfterTheCall`, `APipesEndForgetsTheRest`.
   - **Looking at one who waits counts as 6 steps** towards the 6,000 of a hold, at every gate. *Planted:* `ALookIsNoStep`.
   - **One stays out for now,** and still looks at all who wait in one hold:

   | What | Why | What it needs |
   |---|---|---|
   | An input's gate | Its readers take the turn there, and an answer of the host changes it. No thread is there who would own the rest | A gate of its own for those who only watch, and an owner for the rest of an answer |

**`Shown`: one gate for everything that can be watched** (`shown.rs`, built with its model and used by the lookout; the page is in #5179). A thing keeps its state, with its own lock. What everybody may see of it is a copy, in a gate of its own.

- **`Shown` says what is there, and `Wants` says what counts** for whoever waits, and until when. One function says if a want is met, for the gate and for whoever asks the thing.
- **`Shown::becomes` makes the next one, in the hold that changes the thing.** If nothing is different, there is nothing to show. **Each flag that wasn't there before is news,** so no thing can forget to say so: also the end behind bytes that nobody has read. Only the thing knows if more has come of what was there already.
- **It's shown after that hold.** Two CPUs may come in the wrong order then. Each change has a version, and an older one changes nothing.
- **Whoever looks asks the thing, and shows what it has read before it sleeps.** Otherwise something older could end its wait at once, again and again.
- **An object that asks shows it too** (`Watching::looks`): the entry of a set looks in a hold, so whoever is left then is for the kernel's thread. *Planted:* `AnObjectLeavesTheOldOne`.
- **Each hold looks at 64 who wait, and whoever has changed the thing goes on.** At a drain point nobody can pause. So the rest goes on a list, `Rests`, for a thread of the kernel's own: one hold of one thing, and then the next thing. **The list counts nothing:** whoever waits for a thing has a count on it, so a thing that ends has nobody left to tell, and takes itself off. The thread counts one only for its turn. If the list had the last count, memory that nobody uses would wait for that thread. In one drain only the first change looks at anybody there, so what happens between two pauses doesn't grow with the number of things.
- **The control thread begins that one** (`Kernel::has_the_rests`), before the first command. Only the list's gate wakes it. It has no process, and `sysinfo` doesn't count it. When the machine stops, the control thread waits until every process has left, and only then says that the list is over. A launch that comes too late says of its container that nobody ever comes. After that a thing may still change, but nobody waits for it, and the hold of the change sees that: nothing comes on the list any more, or the kernel stops. *Planted:* `NobodyHasTheRests`, `AFailedLaunchSaysNothing`, `AnEmptyQueueHasARest`, `ItsOwnThreadIsAPrograms`.
- *Planted:* `AnOlderOneIsShown`, `AnOlderOneLosesItsNews`, `WhoeverLooksLeavesTheOldOne`, `WhatDoesntCountEndsAWait`, `SomethingNewIsNoNews`, `TheEndBehindBytesIsNoNews`, `TheListIsForgotten`, `ItIsInTheListTwice`, `OneThingAtATime`, `TheListHasACount`, `TheListKeepsWhatHasGone`, `EachChangeInADrainLooks`.

**What a thread has let go ends in parts** (`finishes`, built with its models). One owner: the thread whose call let it go, wherever it runs.

- The scheduler takes a thread's rest along (`takes_its_rest`, `has_its_rest_again`). *Test:* `each_finishes_what_it_has_let_go`, on the real scheduler: two threads on one CPU, and each does only its own parts. *Planted:* `ARestStaysOnItsCpu`.
- It is finished in three places: before a call goes back, before a thread leaves for good, and in `Word::sleep` before a sleep that may be long. Each kind of long sleep has its own scenario and its own planted mistake: at one gate, with another deadline, at several gates, and beside a line. *Planted:* `ACallGoesBackWithARest`, `AnEndLeavesItsRest`, `ALongSleepIsMarkedShort`, `ARearmingSleepIsMarkedShort`, `ASleepAtManyIsMarkedShort`, `ASleepBesideIsMarkedShort`. A short sleep takes the rest along, and the next long one finishes it (`ARestComesBackUnseen`).
- **At the third one the thread stands in its queues already.** So it may be woken, killed or granted its turn between two parts, and its time may be over. If its wait is over after a part, it goes on with its call, and finishes the others at the call's end or before its next long sleep. It does at least one part each time, so it comes to an end. One that is killed does them all there, because it has nothing else to do (`AllPartsComeFirst`, `AKilledOneStops`). It's asked once whether the wait is over, because a kill right behind that turns the answer round (`TheDoorIsAskedTwice`). *Models:* `carrick-sync`'s `rest.rs`, and `the_first_in_line_has_a_rest` in `line.rs`. *Planted:* `ADoorForgetsTheWake`.
- **One part takes at most as long as a hold,** and the test counts it: 32 entries of a set, with all that they let go, take about 4,000 of the 6,000 steps. **How many parts there are has no limit.**
- **With nothing to finish, a sleep pays one look at one word.** *Tests:* `a_futex_wait_looks_once` and `a_reader_with_nothing_to_finish_looks_once` have the exact count.
- A thread drains on its own stack before it sleeps, so the deepest wait and the deepest errand count together: at most 10 KiB. If it's more, the errand gets a smaller frame.

**A program's end closes its files, and that may leave a rest.** Linux's part finishes it before the program's status is there (`LastOut::finishes`). *Test:* `whoever_hears_of_an_end_finds_no_entry_of_its_files`. *Planted:* `TheStatusBeforeTheRest`.

**A difference on purpose, until a program needs it** (director, 2026-12-29): with `EPOLLET` for a set in a set, a write to something that is in the inner one's line already is no news to the outer one. On Linux it is *(record: `epoll_line-untaken`)*. How it would be built:

- A fourth thing to wait for: "nothing any more, or something newer". `List::moves` asks for it instead of "nothing any more", but only while somebody watches this set for news, so the set has to know that.
- *Scenario:* the first one who watches for news comes as a write does, to something that is in line already. *Planted:* that one hears of nothing.
- What it costs: a grant for each such write, and only in a set that is watched like that.

*If it has to be faster:* begin with "nothing any more", which costs two steps at the gate for each round of a level set.

*Tests:* `epolls`, `pollevent`, and the `epoll…` programs of the list; a set of 10,000 entries that are all ready, with the steps of each hold; what counts for a container before and after DEL, a file's end and a set's end; 65 ready entries with room for more.

*Model `lookouts` (built), over the shipped file:* things that are only a gate with a number, one with two gates of which one has something. A write, a read, the file's end, the set's end, a DEL, a DEL with an ADD after it, and a take, two at a time, also with a grant on another CPU's list. An edge that is emptied before `looks` runs. One edge and two takers. An entry in two sets, and a set in a set. What real Linux says in the records `epoll_line` and `epoll_line-news`, line by line: who comes first with little room, what a MOD does, and what a set in a set hears. **One CPU puts an entry in line as another one takes the last one out, with a thread asleep in the call:** it is woken if anything is in line at the end, and `shown` agrees with the list once nobody is on the way. Who frees an entry isn't the model's: loom doesn't see the counts of a `Ref`. *Miri:* the life of an entry in each order of file's end, set's end and DEL.

*Planted:* `AnEdgeIsTakenTwice`, `AnEventIsLostByABadAddress`, `ReadyItemsAreNeverLookedAt`, `AClosedFileStays`, `MovedToTheFront`, `OneShotFiresAgain`, `ALevelItemLeaves`, `TheInnerSetIsForgotten`, `AnOldEndTakesTheNewOne`, `AWayHasNoEnd`, `AnEdgeWithNothingThere`, `InLineAtTwoGates`, `TheNewsIsTakenAtTheEnd` (the number of a later look), `EachRoundHasItsOwnEnd`, `AnEntryKeepsItsFileOpen`, `AnEntryCountsForNobody`, `AnEmptyLookoutCountsForNobody`, `ComingIntoLineIsNoNews`, `WhoeverAsksAnewHasHeard`, `WhoeverIsTakenStaysInFront`, `OnlyTheFirstGateIsTold`, `ANewSizeIsNoNews`, `AWalkGoesEachWay`.

### 5.W The wall clock's gate, and one body for every wait

*Files:* `carrick-sync/src/gate.rs`, `list.rs`, `level.rs`, `carrick-kernel/src/time.rs`, `futex.rs`, `sleep.rs`. **Two reviews have read this page, and their changes are in it.** Both halves change how a thread waits, so a model comes before the code of each. Layer 1 is built. Its text is here, and layer 2 brings its own.

**What is wrong today.** Whoever sleeps until a time on the wall clock (`clock_nanosleep`, a futex wait with `FUTEX_CLOCK_REALTIME`) sleeps until a tick that it has reckoned itself. If the host sets the clock ahead, all of them wake and reckon again. For that there is a gate of setting numbers, a walk in portions, an alert, a node in each thread, and `wait_with_rearm`, which lets a futex sleeper go on without leaving its queue. A timer on the wall clock (`timerfd`, 5.8 c) would need all of that once more, and it has no thread to wake.

**In two layers,** each right by itself, and layer 1 lands first. The second one replaces both users of the old way at once, so there are never two ways.

| | Layer | What goes away | After |
|---|---|---|---|
| 1 | One body for every wait: `wait`, `wait_with` and `wait_any` are `wait_or_any` with an empty set, or with no gate of its own | the second copy of join, sleep and leave in `wait_any` | #5546 and `poll` (5.6), which change the same functions |
| 2 | The wall clock is a gate with one alarm | `WallVersion`, `WallWaiters`, `WALL_CLOCK_ALERT`, `Thread::wall_node`, `wait_with_rearm`, the core's question whether a gate is a CPU's clock, and the race of a wake against a sleeper that sets its time anew | layer 1, and 5.8 a for its `Timer` |

**All of several objects isn't part of this.** Nothing may be taken there before all are ready at the same moment, and here the first one that is ready decides. It gets a page of its own once a program needs it.

#### Layer 1: one body for every wait

`wait_with_rearm` still has a body of its own, for the futex sleepers by the wall clock. It goes with layer 2.

**Who owns what.** Nothing new. A thread's word owns whether its wait is decided, and each gate owns its queue. A wait leaves every queue that it has joined before it returns.

1. Its own gate comes first: the look (`want`) and the queue are one hold. If it refuses or has something already, nobody has joined anything.
2. Then each watch of the set joins, in order, until one has decided the wait.
3. The thread sleeps, with its deadline at this CPU's clock.
4. It leaves each queue. At most one has a result, because the word is claimed once.

**It leaves along the word's own list.** The trait `WatchSet` can't be `unsafe`, because a personality forbids unsafe code and implements it for `poll`. So the body can't rely on `nth` giving the same watch twice. It asks for each one once: it joins until one has decided the wait, and each one behind that only forgets what it still has. The word has a list of the places where its thread waits already, for the idle check *(code: `Word::places`, `also`)*. The set is borrowed for the whole wait and a watch is pinned, so no place goes away meanwhile. Four rules make that list enough:

- **A join always puts its place into the list, and each leave takes the last one off,** the clock's too. So the list is empty when a wait ends, and no pointer to a place outlives it. A join does so also if the watch is ready as it joins and never queues. Otherwise the body leaves without finding that result.
- **One watch is listed once, and its place says so.** Mark and list are one field in the place: "no wait has me", or "a wait has me, and joined that one before me". Only its thread touches it, under no lock, because the place may still stand in a queue when it's asked. The join sets it, and the leave clears it. A join looks at that mark before it does anything else, and if it's there, the kernel stops with a clear message, whether the watch still queues or was granted between the two joins. Without the mark nobody could tell: in the second case the place isn't queued any more, and the first one of a list points at nobody. Then it would point at itself, and leaving would never end. The two models for that stay: `one_watch_twice` and `one_watch_granted_and_listed_again`.
- **Which one has won is a number that the caller knows.** The list has the last one first. So the body counts back from how many have joined.
- **A result that nobody has fetched** is forgotten at the join, behind that look at the mark. Whoever isn't joined, because the wait is decided already, forgets it too: otherwise a program's poll could later take an answer from a wait before. The model `old_result_of_a_watch_that_never_joined` found that. Today it is a walk of its own through the set. If it came before the look at the mark, a watch that is listed twice and was granted in between would lose the very result that has won the wait.

**A signal that waits already as the wait begins.** Every gate and every watch is asked first, and only then does an alert count. `wait_any` does so today, because Linux says "ready" before "interrupted". For a futex wait whose time is over already, real Linux was asked (6.12, x86-64, 200 calls of each; a tracer posted the signal as the call began, so it was surely there):

| The call, with a signal that waits | Linux says |
|---|---|
| A futex wait until a moment that is over, on the wall clock or the monotonic one | ETIMEDOUT, each time |
| A futex wait where another number stands | EAGAIN, each time |
| A sleep until a moment that is over | 0, each time |
| A futex wait or a sleep *for* no time | EINTR, nearly always |
| `ppoll` for no time, with nothing ready | EINTR, each time |

The handler runs on the way out each time, also where the call says that the time is over. A second person has asked the same in the same way, with the program stopped at the call's start, and got the same answers. A program by itself can't make sure that a signal comes just there. So this is no record, and stands only here.

One case it can make sure of: `ppoll` for no time, whose mask lets a signal through that waits already. With nothing ready it says EINTR, and the handler runs. With something ready it says 1, and **no** handler runs, and the signal waits on. Real Linux has said both on both CPUs *(record: `poll-signals`)*. There the second one is asked with no end to its time, and not with no time.

So a moment that is over is looked at before a signal, as every gate is here, and after the number. The wall clock's alarm in the set does that by itself. **On the monotonic clock carrick says EINTR today** *(code: `futex.rs`, `FutexTime::Moment`)*: layer 2 looks at that time too, in the hold in which it looks at the number. For how long somebody waits is another matter: that time is never over as the call begins, and `EINTR` is right.

**It may run with a file's position or size held.** `join` and `leave` want `At<ChangeL>`, and not the token for "no lock held". Whoever holds a position or a size can lend that. It can't be `At<Drain>`: the walk over a set gives its CPU away after 64 watches *(code: 5.6)*, and nobody may do that with a spinlock held. Giving the CPU away with a position held is right. Others who want that position sleep until it's free, as they do while its holder waits for a full pipe, and a kill ends their wait. It costs those in that line one turn of the CPU for each 64 watches. `MayWaitForever` still says who may wait for ever at all.

**What it may cost:** nothing for a wait without a set. `each_wait_holds_a_lock_so_often` counts how often a lock is held in each kind of wait: a read, a futex wait with a time, a sleep, and a `poll` of two. The numbers are the same as before.

**Model, before the code:** its own gate and a set of two. One of them is ready as it joins; one is listed twice, still in the queue or granted already; and a set gives something else each time. Beside each: a wake, a kill, and a wake at the own gate behind its hold and before the set joins. *Planted:* `AReadyWatchIsntRemembered`, `NobodyNoticesASecondListing`, `ASecondListingForgetsTheFirst`, `TheSetIsAskedAgain`, `TheWinnerIsCountedFromTheFront`, and `AnyStays`, which is there.

#### Layer 2: the wall clock is a gate with one alarm

Its page comes with it. One of its changes is in the core:

**A watch at a sorted gate.** Today `Watch::new` refuses every gate where a wait may have to stand in line. For `FIFO` that is right: whoever is in a set doesn't hold up a line. In a queue sorted by time nobody is overlooked, because whoever stands behind one that isn't due isn't due either. So in layer 2 the refusal stays for `FIFO` alone. A `SORTED` state promises that `ready` never says no to one and yes to another behind it. The check at the end of each hold looks at everybody in a test build, and holds it to that.

### 5.8 Timers

*Files:* `timers.rs`, `signal/state.rs`, `carrick-kernel/src/time.rs`, `carrick-linux-abi/src/itimer.rs` (new), and one arm in `sleep.rs`.

**In layers, and what the programs ask for first comes first.** Of this slice's list, 21 programs use `setitimer`, nearly all of them only as an alarm. One asks `getitimer`, one opens a `timerfd`, and none calls `timer_create`.

| | Layer | Needs | Green with it |
|---|---|---|---|
| a | `alarm`, and `setitimer` and `getitimer` for `ITIMER_REAL` | 5.5's layer b, for a process that stands | `getitimer late`, `getitimer_again`, `alarmretval`, `waitrestart`, `preemptsigstorm`, and the programs that set an alarm so as not to hang. `getitimer alarm` also calls `rt_sigtimedwait`, so it waits for 5.4 |
| b | `ITIMER_PROF`, `ITIMER_VIRTUAL` (`clock_nanosleep` by CPU time and `RLIMIT_CPU` leave this slice: #5692) | a page and a model of their own, `bells` | `getitimer`, `getitimer ends`, `getitimer exec`, `itimer`, `itimerprofidle`, `forks_under_a_timer` (`cpu_limit` and `clock_nanosleep threads` wait for #5692) |
| c | `timerfd` on the monotonic clock (wall-clock timers leave this slice: #5692) | 5.6 for its marks, the file layer (#5439) | `timerfd_create`, `timerfd_create expires`, `pollevent`, `cut_short` (`timerfd_create wall` waits for #5692) |
| d | `timer_create` and its family | 5.4, and 5.W for a time on the wall clock | nobody on this slice's list. `posixtimers`, `timersettimeabs` and `sigprofvdso` come later |

**5.W isn't needed before layer c.** `ITIMER_REAL` goes by the counter, and no interval timer knows the wall clock. So 5.W keeps its own page, and what asks for it first is a futex wait with a wall time, not a timer.

**What of `timer_create` could come before 5.4: only `SIGEV_NONE`,** a timer that tells nobody. Any other one's handler hears `SI_TIMER`, the timer's number, how many times were missed, and a value: timer_create(2), sigevent(3type). That is so without a `sigevent` too, where the value is the timer's number. So each needs a signal that carries a value, and that is 5.4's queue. `SIGEV_NONE` alone helps no program we know, so all of it waits.

**One mechanism:** a time is a place at a CPU's clock, which is a gate (D4.4). A thread's deadline is there already. So can be something without a thread: an `Observer<Clock>` enrols with a node, and hears at the CPU's next drain point *(code: `gate.rs`. The model `timer_set_again` in `carrick-sync` has a timer as a personality writes it)*.

#### Layer a: `ITIMER_REAL`

**Who owns what**

| State | Owner | Lock |
|---|---|---|
| What the timer is set to | the process, in its `Signals` beside the signals that wait | the signals' lock |
| Its place at a clock | a node in the process's `Member`. So a timer needs no memory of its own, and `setitimer` never fails for want of it | that clock's |
| At which CPU's clock it stands | the node itself | that clock's |

```rust
/// ITIMER_REAL: setitimer(2). `alarm` sets the same one.
enum RealTimer {
    Off,
    /// It stands at a clock. `at` is what that clock compares, and `then` is the exact time, so that no interval grows.
    Rings { at: Ticks, then: Moment, every: Option<Duration> },
    /// It has rung, and stands still. Whoever takes the process's SIGALRM sets it again, whoever sent that one.
    HasRung { then: Moment, every: Duration },
}
```

*The first draft had an object with a lock of its own (`WatchL`). That isn't needed here:* whoever takes the signal has the signals' lock already, and one lock can't fall out of step with itself. The order is the signals' lock, then a clock's (40, then 85), as when somebody is sent a signal.

**One function sets the timer,** to any of the three, and nobody else writes the state. The core's `Timer` (`carrick-sync`) holds the half of it that has no Linux in it: whoever sets one takes it off its clock first. It begins with taking the node off its clock, *every* time. `granted`, whoever takes the signal, `setitimer` and the last exit all go through it. The reason is a call that comes late: the clock has granted the old time, and `granted` hasn't got the lock yet, as `setitimer` on another CPU sets a new time that is due at once. Then the late call finds a time that has come, and rings. That's right, but the node stands at the other clock by then. If it stayed there, whoever takes the signal would enrol it a second time, and that stops the kernel. (349 found this on the page.)

**Taking it off needs no loop.** Only `enrol` changes the clock at which it stands, and only whoever has the signals' lock enrols it. If it was never at a clock, there is nothing to do. If a ring was granted and hasn't been handed over, it comes back and is dropped. For `setitimer` that is a right order: the old timer was stopped just before it rang.

**Who wakes whom**

| What happens | Who does it | How |
|---|---|---|
| The time comes | the CPU at whose clock the timer stands | its alarm rings, the clock grants the node, and `granted` runs at the drain point. The node's count keeps the `Member`, and `granted` takes the family's lock and then the signals', and looks at the state again: does it still ring, and has its time come? Then it sends SIGALRM to the process, with code 128 and no sender *(record: `getitimer-alarm`)*. With more than 64 threads it finishes the walk before it returns. *Why the family's lock:* the family keeps the kernel's `Process`, which SIGALRM ends if there is no handler, and every signal is sent under that lock. It finds the entry by the number, and only if that still holds this very `Member` |
| The signal is taken | the thread that takes it: for a handler, for `rt_sigtimedwait`, or because it's ignored and let through | whoever takes a signal out says what goes with it *(code: `Gone`)*, and the same hold sets the timer again, at that thread's own CPU. The next time is the first multiple of the interval that hasn't passed. So however many were missed, one signal comes. Two other ways don't set it: SIGALRM that ends the process, and `rt_sigaction` that throws it away |
| `setitimer`, `alarm` | the caller | one hold: the timer leaves its clock, wherever that is, and enrols at the caller's CPU. The answer about the old one comes from that hold too |

- **The other two timers are never on in this layer.** Programs stop all three as they begin. So `getitimer` says for `ITIMER_VIRTUAL` and `ITIMER_PROF` that there is none, and to stop one works. Only to set one is unwritten, and counted.
- **What `getitimer` tells.** In `Rings`, what is left until `then`, and at least a microsecond: with nothing left and no interval, a program would take it for switched off, although its signal hasn't come. In `HasRung`, the interval, and nothing left *(record: `getitimer-late`, 1000 and 0)*. A timer without an interval that has rung is `Off`.
- **It rings once, and again only when somebody has taken its signal.** While SIGALRM is held back, nothing rings: 50 ms with a timer of 1 ms gave one handler *(record: `getitimer-late`)*. So an interval of 1 µs costs one interrupt for each handler that runs, and none for a program that doesn't look.
- **If SIGALRM is ignored as it comes, the timer stands still,** also if there is a handler meanwhile *(record: `getitimer-late`)*. `getitimer` still tells its interval, and that nothing is left. The same goes if the signal waits and `rt_sigaction` throws it away. **The next SIGALRM of the process's that somebody takes sets the timer going again, also one from `kill`** *(record: `getitimer_again`)*. Whatever becomes of it: a handler hears it, `rt_sigtimedwait` answers with it, or it was held back, and is ignored as a thread lets it through. One for a single thread changes nothing, and nor does any other signal. So there is one state for all of this, and nobody has to remember whose signal it was.
- **If SIGALRM waits already,** from `kill`, the two are one, and the first sender stays. Whoever takes it sets the timer again.
- **It counts as somebody who waits.** A machine in which everybody sleeps, and one has an alarm, isn't stuck. The look at each clock's queue covers a node already *(code: `has_a_waiter`)*.

**`fork`, `execve`, exit**

| | What becomes of the timer |
|---|---|
| `fork`, `vfork`, `clone` for a process | The child has none *(record: `getitimer-exec`)*. Its `Signals` are new, so there is nothing to forget. A new *thread* shares its process's |
| `execve` | It goes on *(record: the same)*. The process stays the same `Member`, so nothing is done. The new program has no handler, and SIGALRM ends it |
| The process ends | The hold in which the last thread leaves takes the timer off its clock. Otherwise the node would keep the `Member` for up to 1,000 seconds. It writes `Off` in that hold. If the timer is ringing just then, `granted` finds `Off`, and does nothing. Its errand keeps the `Member` until that CPU's next drain point |
| One thread ends | Nothing. If it was told of the SIGALRM and didn't take it, it passes that on, as for any signal |
| The process stands still | The timer runs on. Its signal waits, as all do, and so it rings once at most |

**What can go wrong**

| | The meeting | What must hold, and why | Planted |
|---|---|---|---|
| 1 | It rings on CPU 1 as CPU 2 sets it anew | The late call finds a time that hasn't come, and does nothing. `withdraw` allows for one such call *(code: `gate.rs`)* | `AnOldTimeRings` |
| 2 | It rings as the process ends, and the number belongs to somebody else by then | It holds its `Member`, never a number | none: it asks the family whether it still has this very `Member`, and has no number to ask by |
| 3 | One way to take the signal forgets the timer, which is silent then for ever | `is_gone` gives back a value that has to be used, and only setting the timer again uses it. So the compiler finds the next way, such as `rt_sigtimedwait` | `ATakenAlarmIsTheLast` |
| 4 | A second CPU takes it off another CPU's clock | The core gets one function for that. It follows the node to its clock, as a thread that leaves its wait does. Clocks are never freed | `ATimerLeavesThisCpusClock` |
| 5 | `setitimer` as its last SIGALRM still waits | That one still comes. Taking it changes nothing, because the state says `Rings` | none: only `HasRung` can be set going, and the compiler sees to that |
| 6 | An ignored SIGALRM with 1 µs | It rings once | `AnIgnoredTimerRingsOn` |
| 7 | A long `fork` beside a timer of 1 ms | The signal is for one process, so the fork commits, and the handler runs behind it *(code: `SentToMany`)* | `ATimerStopsAFork`, which is there |
| 8 | A child has its parent's timer | It has none | none: a child's `Signals` are new |
| 9 | It rings for the old time as another CPU sets a new one that is due at once, and then somebody takes the signal | Whoever rings takes the node off too, so nobody enrols it twice | `ATimerIsSetWhereItStands` |

**Asked first,** because no record said it: `getitimer_again`. Linux 7.0 on both CPUs and Linux 6.12 on x86-64 say the same:

1. SIGALRM waits, and `rt_sigaction` throws it away. The timer stands still from then on.
2. SIGALRM was ignored, and the timer stands still. A SIGALRM for one thread alone (`tkill`) has a handler run, and changes nothing. After one from `kill` that a handler takes, it comes again and again.
3. While the process stands, no handler runs, and the timer goes on after that.
4. SIGALRM is held back, and `rt_sigtimedwait` takes it, ignored or not. Each time the timer goes on.
5. SIGALRM is ignored and held back. As it's let through, no handler runs, and the timer goes on.
6. An interval that is longer than 63 bits of nanoseconds comes back as 9,223,372,036.854775 seconds.

**What proves it.** *Model:* `timers`, with `signal/state.rs` by its path, as `families` has it: it rings beside `setitimer` on another CPU, also with a time that is due at once and a signal that is taken after that, beside a thread that takes the signal, and beside the last exit. No thread sleeps for ever, no signal comes for an old time, and nothing is left. **A timer waits without a thread, so its process shows it** to the check of an idle machine, which counts everything that waits (`a_machine_with_only_an_alarm_isnt_stuck`). *On the fake CPU, with exact ticks:* `an_ignored_alarm_doesnt_ring`, which counts the interrupts, a timer that keeps its beat although each handler is late, one that is set on one CPU and taken away on another, and a SIGALRM for one thread alone (`tkill`), which sets nothing again. *Nothing is left:* 2,000 processes that each end with an alarm of 1,000 seconds, counted once every CPU has had a drain point. *Measured, beside Docker:* what is left of a CPU for others beside a timer of 1 µs whose handler always runs (section 4, item 4), and a storm at 1 ms, the interrupts counted. The numbers go into the pull request, and only more than four times Docker's time holds it up (owner, 2026-12-29).

**Where to begin once it has to be faster:** a clock's queue is a list in order. A tree in its place changes no caller, and nothing on this page. `tick` also grants all that is due in one hold, so 1,000 processes with the same second are 1,000 grants there. That is so for sleepers today, and the same change can give it portions.

#### Layer b: CPU time

`ITIMER_PROF`, `ITIMER_VIRTUAL`, `RLIMIT_CPU`, and `clock_nanosleep` by the clock of a process or a thread. All four ask for one thing that isn't there yet: somebody rings when so much CPU time *is used*. The model is `bells`.

**The idea: time used is a clock, though not a CPU's.** A process gets two gates, one for all its time and one for its program's share. Timers, the limit and sleepers enrol there with a node and a time, and are granted in order. So Linux's half is nearly the one of layer a. What is new is who looks at such a clock, and when. A thread gets one such gate too, for `clock_nanosleep` by its clock. That's a step of its own, after the rest.

**Who owns what**

| State | Owner | Lock |
|---|---|---|
| Who waits for which time | the process's two gates, in the core's `Process` beside its `Account` | that gate's |
| **The goal:** the earliest of those times, one for each gate | the process's `Account`, beside what it has used | the run queue's |
| When this CPU looks next | the CPU, beside its timer's time, its slice and its brake | none, it's the CPU's own |
| What a timer is set to, and its interval | the process, in an object of its own: `AtWork`. It gets one with the first such timer that it sets, and keeps it until it ends. So `Member` stays within 1 KiB, and a process that never asks has nothing for it | that object's, at the signals' level. Nobody has both |
| The limit in seconds | the process, where its other limits are | as today |

The order is the family's lock, `AtWork`'s, a gate's (as a clock's), and the run queue's innermost. No level is new.

**A type of its own: `Meter`, and not `Clock`.** Time used and time passed can't be mixed up then, and nothing builds that enrols for one at the other.

- *Its news go another way.* A clock tells its CPU of an earlier time (`time_was_set`), and the kernel stops if that isn't the caller's own. That check stays as it is, and a `Meter` never comes there. There is one function to enrol at a process's gate, and that one sets the goal itself.
- *Whoever is granted hears which it was.* What it gets is `Rang`: whose time, all or the program's, and how much is used. A bare `Ticks` couldn't say that. A limit and an `ITIMER_PROF` stand at the same gate, so a ring for all time looks at both.

**How long a gate lives: as long as its process, and nobody follows a node there.** A CPU's clock never goes away, so a `Timer` may remember where it stands. A process does go, and its `Member` may stay until the parent has asked. So these nodes have no `Timer` around them. Whoever sets one or takes it off names the process, and has a reference to it. The last thread takes them all off while it still is in the process, in the hold that marks the end, and nobody sets one after that. The idle check asks only processes that are there. If one is forgotten, the kernel stops as the gate goes, and not later at a wrong address. A sleeper by another process's clock (step 3) keeps a reference to that process for as long as it stands there.

**Who wakes whom**

| What happens | Who does it | How |
|---|---|---|
| Somebody asks for a time | the caller | It enrols, and then **sets the goal**: in one hold of the run queue's lock the goal becomes the *lesser* of itself and the new time, and if that changes it, the CPUs that run this process are read. Each of those gets a nudge, the caller's own too |
| A CPU gets a thread, or keeps it after a look at the queue | that CPU, before the thread goes on, and after the hold in which it got it | If there is a goal, it reckons when to look: below. Without a goal that's one more word to read, and no process has one unless it asked |
| The CPU's time to look has come | that CPU, in `catch_up` | In one hold it asks what is used. Not enough yet: it reckons again. Enough: it **takes the goal away**, and so only one CPU rings |
| It rings | the same CPU, without that lock | It moves the gate on to what is used, which grants all whose time has come. Then it sets the goal to the gate's next time, exactly as above: **with a nudge for each CPU that runs the process** |
| A timer is granted | the drain point, as in layer a | It takes the family's lock and `AtWork`'s, and looks at the state again. It enrols again **in the same hold**, and then sends the signal, code 128, still under the family's lock |

**Why no ring is lost.** The goal is taken *before* the gate is looked at, and set *after* the enrolling. Whoever enrols before the look is seen by it. Whoever enrols after it sets the goal behind the taking, so it stays. The goal can be too early, and that costs one look. It's never too late, because outside of the taking it only goes down. It's the rule of a CPU's alarm, once more.

**Why no CPU is overlooked.** The goal and the set of CPUs are in the same lock. A CPU that gets a thread later finds the goal there: it looks after that hold. One that has a thread already is in the set and gets the nudge. If its thread leaves before that comes, the nudge finds nothing to do.

**While a CPU rings there is no goal.** Another CPU may look just then, or get a thread. It finds none, and sets itself no time. That's right only because whoever sets the next goal nudges it. Without that nudge, the thread of the CPU that rang goes to sleep, the other one computes for ever, and nobody looks. So setting a goal is one function with the nudge in it, for whoever asks and for whoever rings.

**When to look: what is left, divided by the CPUs of the machine, and at least 1 ms, or all that is left if that is less.** The first draft divided by how many of its threads run *now*. That is wrong: A works alone, with 100 ms to go, and looks in 100 ms. B joins, reckons 50, and leaves after 49. Then 98 are used, but A still looks at 100, when 149 are. However many threads come and go, a process can't use more than all CPUs give. So no look is too late by more than the 1 ms, and nobody has to be told when a thread comes or goes. With less than 1 ms left, a CPU looks once all of that may be used up. The first code looked after 1 ms then too. A program that works 40 µs at a time and then sleeps heard of its time at the end of a sleep, and hardly ever in the middle of its work (`forks_under_a_timer`).

- *It costs* a few looks more: with 8 CPUs and one thread about 45 on the way to a second, and never more than 1,000 a second on a CPU. *Where to begin once it has to be faster:* divide by the threads that the process has, if they are fewer.
- *It's late* by at most 1 ms on each CPU that runs the process, and never early. An interval of 1 ms gives fewer signals than that says. So does Linux: 196 for 200 ms *(asked once)*.
- *A timer rings at least 1 ms after it rang before,* however short its interval is. That is a rule of its own, because a CPU also looks when it is called, and whoever rings calls it. A ring uses CPU time too. With an interval of 3 µs and 200 threads that hold the signal back, the next one was due before the program had done anything, and it never ended.
- A CPU that computes for nobody with a goal has no alarm, and neither has an idle process.
- *If the last thread goes to sleep in that last millisecond,* the ring comes when one runs again. A program can't tell that from having used a little less.

**The signals**

- **PROF and VIRTUAL go on by themselves,** unlike `ITIMER_REAL`: ignored or held back, they are there again as soon as there is a handler, or it's let through *(record: `itimer_prof_threads`)*. So there is no `HasRung`, and whoever takes the signal does nothing. The next time is the first multiple of the interval that isn't used up. So one look sends one signal, however many were missed.
- **One that is off keeps its interval,** if a program sets no time until the first signal and names one between two *(record: `getitimer`)*. `ITIMER_REAL` forgets it.
- **They go to the process,** and a thread that doesn't hold them back gets them, whether it's the one that works or one that sleeps *(record: the same)*. That is how every signal to a process goes already.
- **`RLIMIT_CPU`** stands at the clock for all time, with the lesser of both limits. At the soft one it sends SIGXCPU, and the soft one goes up by a second *(record: `cpu_limit`)*. At the hard one it sends SIGKILL, and no SIGXCPU if both are the same. SIGXCPU held back or ignored changes nothing about that *(records: `cpu_limit`, `cpu_limit_signals`)*. A soft limit of 0 rings at the first look.

**`fork`, `execve`, exit**

| | Timers | Limit |
|---|---|---|
| A child process | has none *(record: `getitimer-exec`)* | has its parent's, and its own time begins at 0 *(record: `cpu_limit-keeps`)*. So it enrols before it first runs. A fork that fails after that takes it off |
| `execve` | go on *(record: the same)* | goes on, and so does the time used |
| The end | the hold that takes the alarm of layer a off its clock takes these off too. A node keeps its `Member`, so one that is forgotten keeps both for ever | the same |

**What can go wrong**

| | The meeting | What must hold | Planted |
|---|---|---|---|
| 1 | A thread works on another CPU as somebody asks, and never enters the kernel | It gets the nudge | `AGoalIsOnlyNoted` |
| 2 | A thread gets a CPU just as the goal is set | It finds the goal, or is in the set | `ACpuTakesAThreadWithoutItsGoal` |
| 3 | Somebody asks for an earlier time as a CPU rings | The goal is taken before the look | `TheGoalIsTakenAfterTheLook` |
| 4 | Two ask at once, the later time last | The lesser stays | `TheLastGoalCounts` |
| 5 | Two CPUs find that it's enough | One takes the goal and rings | `EachCpuRings` |
| 6 | A thread joins and leaves again | The look isn't late | `ALookGoesByWhoRunsNow` |
| 7 | It rings as `setitimer` sets a later time, or as the process ends | The state is looked at again, as in layer a | `AnOldWorkTimeRings`, and `AWorkTimerOutlivesItsProcess` |
| 8 | Everybody sleeps, and one of them by CPU time, or an `ITIMER_PROF` is set | Nobody works, so it never rings. The idle check hears of it as somebody who waits, and never as a hope: a machine with nothing else to wait for is stuck, and says so | `NobodyShowsWhoWaitsForWork`, with a test where everybody sleeps and only such a timer is set |
| 9 | **A CPU looks, or gets a thread, while another one rings** | It gets the nudge for the next goal | `ARingSetsItsGoalUnsaid` |
| 10 | A fork fails after the child's limit has enrolled | It takes the limit off again. The child's process never had a thread, so nobody else would | `AFailedForkKeepsItsLimit`, with step 2 |

**Steps, each right by itself:** (1) the two gates, the goal, the look and `bells`, with `ITIMER_PROF` and `ITIMER_VIRTUAL`. (2) `RLIMIT_CPU`. (3) `clock_nanosleep` by a process's clock, then by a thread's, with the same goal in the thread's `Worked`.

**What proves it.** *Model:* `bells`, with the real `Account`, run queue and gate: one asks while another works, joins, leaves and ends, and two times stand at one gate while two threads work. Each time rings once, never early, and never later than said. *On the fake CPU, with exact ticks:* the number of looks on the way to a second, none at all for a process without a goal, and a thread that joins and leaves. *Programs:* `getitimer`, `getitimer ends`, `getitimer exec`, the three of `cpu_limit`, `cpu_limit_signals`, `itimer_prof_threads`, `itimer`, `itimerprofidle`, `clock_nanosleep threads` and `forks_under_a_timer`. *Nothing is left:* 2,000 processes that each end with a timer and a limit.

**Still to be asked of Linux:** what a sleeper hears if it goes by the clock of a child, and the child ends. Step 3 waits for that, and nothing else does.

#### Later layers

- **c: `timerfd`** is an object of its own, because a descriptor may outlive the process that made it. It is set again at the `read`, which computes how many times have passed and never fires that often. So a program that never reads costs one interrupt, and not a thousand a second. *(asked once)*: with an edge-triggered epoll set and no `read` there was one event in 52 ms, for a timer of 2 ms. With a `read` each time there were 24 in 50 ms.
  - **Built, without the wall clock:** `bell.rs`. The timer is a gate as an eventfd's number is, and a clock opens it. What it waits for at a clock has its own small lock, on `WatchL`, because a gate of an object can't reach a clock. Whoever sets, reads or closes it goes through that lock and then the gate, and so does the clock when it rings. So the clock always waits for what the gate says, and a ring that is late for an old time opens nothing. *Model:* `bells` in `carrick-guest-linux`. The wall clock comes with 5.W (#5692), and a timer in an epoll set with whichever of the two is there last.
  - **An absolute time in the past** fires at once, and with an interval the first `read` has all that have passed: 1,011 for one second ago and 1 ms *(asked once, after 3 ms. A `read` at once gave EAGAIN)*.
  - **Setting one again throws away** what has passed and not been read *(record)*.
  - **A clock that is set.** A program can't set ours, but the host's wall clock can change, by a little each second or by hours after a sleep. All who wait for a time on it, timers and threads, stand in one gate in the order of their times, and one alarm rings for the first (5.W). When it rings, it looks at the wall clock again, because the clock may have been set back meanwhile, and nobody tells us that.
  - **Such a timer is counted for as long as it is set.** The host says that the wall clock has moved ahead only if somebody is counted as waiting (`has_waiters`), and today only a sleeping thread is.
  - **`TFD_TIMER_CANCEL_ON_SET`** could then be true to Linux: a `read` answers ECANCELED after a jump (timerfd_create(2)). What Linux counts as a jump, nobody has asked. Until then the flag is accepted, never fires, and `docs/linux.md` says so.
- **d: `timer_create`** is the same object as `timerfd`'s, with a signal in place of a descriptor. A child has none, and `execve` and the end of the process take them all: timer_create(2). It has a limit, because each keeps memory, and the page that builds it says which.

*Tests, over all layers:* `ticks`, `itimer`, `itimerprofidle`, `alarmretval`, `waitrestart`, `sigwaitalarm` with 5.4, `ringclockchild`, `timeclock`, `timeschildren`, `preemptsigstorm`, and `forks_under_a_timer`: slice 2's fork storm with a 1 ms `ITIMER_PROF`.

### 5.9 Signals and processes as descriptors

*Files:* `signalfd.rs`, `news.rs`, `pidfd.rs` (new). Calls: `signalfd4`, `signalfd`, `pidfd_open`, `pidfd_send_signal`, and `CLONE_PIDFD` and `P_PIDFD` in the calls that are there. **Processes as descriptors come in one piece:** all four ways to get or use one.

- **A signalfd is a mask, not a mailbox** (signalfd(2)). Who reads gets *its own* signals: a child that has inherited one reads the child's. An epoll set reports those of the thread that added it *(record: `signalfd`; signal descriptors in a set leave this slice: #5693)*. Each process has one gate for this, and it only counts. Whatever comes to the process or to one of its threads counts one up there, in the hold in which it begins to wait, and so does a new set, at the gate of whoever sets it. Whoever watches reads the count, then looks at the set and the signals in one hold, and sleeps until the count is higher. So a read takes only what the set says when it takes it. A wake says only "look again". So nobody has to know which signal goes to whom. The gate is made at the first look, so a process without a signalfd has none.
- **It takes a signal as `rt_sigtimedwait` does,** so both are one function. Ignored signals come too, if they are held back *(record)*.
- **A pidfd is an open file with a reference to what outlives the process (`About`), its family and its number,** and never the number alone. A `Member` would keep the signals and the children too. A stage is there, in a gate: it lives, it has ended, or it has gone (`Stage`). A wait by a pidfd goes by the child's birth, because its number may come back. It's readable once the process has ended. Then a signal still answers 0. After somebody has waited for it, it's ESRCH *(record: `pidfd`)*, though the number may belong to somebody new. **This is what N9 wants for programs.**
- **It closes at an `execve`.** Its `read` is EINVAL *(record)*.
- **An end has two changes: it has ended, and it has gone.** If the parent ignores SIGCHLD, both come in one drain. The first one looks at 64 who wait, and the second one is for the kernel's thread (5.7). They stay two, because whoever waits has to see the end before SIGCHLD is told *(record: `pidfd_wakes`)*.
- **A thread has a stage of its own only if somebody asks for one,** with `PIDFD_THREAD`. The first thread's is its process's, whoever goes on without it *(record: `pidfd_execs`)*.
- *Built with its models* (`model/exits.rs`). *Tests:* `a_pidfd_is_no_number`, `a_watched_end_is_a_short_hold`, `pidfds_go_with_their_feature`, and the programs `pidfd_open`, `pidfd_wakes`, `pidfd_execs`, `clone pidfd`, `clone3 pidfd`, `clone3pidfdsig` and `first_thread pidfd`.

**It has a page** (#5400). That had two gates, one for the process and one for each thread. One is enough: a watcher looks anew after each wake in any case. It wakes once more for a signal to another thread, and in return a signal counts at one place. All that sleep there wake in one hold, as at an eventfd. *Model:* `signalfds`. *Tests:* `signalfd4`, `signalfdread`, `clone3pidfdsig`, `clone3signalflight`, `eventfdsignalmatrix`. *Planted:* `ASignalComesUnshown`, `ANewSetTellsNobody`, `TheSetIsReadBeforeTheHold`, `ASignalIsReadAndStays`, `APidfdIsANumber`.

### 5.10 The files under `/proc` that the list opens

*Files:* `proc.rs` (new). `/proc` is a mounted made-up tree where each file is a row in a table and its text is generated at the first `read` and on seeking back to 0.

`/proc/<pid>/stat`, `/proc/<pid>/status`, `/proc/<pid>/comm`, `/proc/<pid>/syscall`, `/proc/<pid>/task/<tid>/stat`, `/proc/<pid>/task/<tid>/status`, `/proc/<pid>/task/<tid>/comm`, `/proc/<pid>/task/<tid>/syscall` (which `shared_proc.rs`, `several_signals`, `handler_helps`, and others read), and `/proc/<pid>/task` *(from the traces)*. `stat` has 52 fields (proc_pid_stat(5)). What we don't know is 0, and `docs/linux.md` lists it. The letter for the state comes from the thread's word: R, S and Z. **This lands before 5.5,** whose matrix reads it, and 5.5 adds T. **A look must not wake or stop anybody:** it reads under the family's and the signals' lock, and copies out before it writes. `syscall` reads a lock-free atomic snapshot written only when a thread sleeps (zero writes on non-blocking calls). `status` emits only the lines the probes read (`Name`, `State`, `Tgid`, `Pid`, `PPid`, `Threads`, and the five signal masks); `comm` reads and writes the thread's 15-byte name for threads of the caller's own process.

Other `/proc` files opened by probes outside 5.10's current scope (no code here):

| File | Needed by |
|---|---|
| `/proc/<pid>/fd` and `/proc/<pid>/fd/<n>` | Slice 6+ (descriptor-path opens, `openat2`, `statfs` lifetime, `procexeidentity`) |
| `/proc/<pid>/cmdline` | Slice 6+ (`execfailsurvive`, argv inspection) |
| `/proc/<pid>/statm` (and `VmSize`/`VmRSS` in `status`) | Slice 6+ (`accounting`, memory accounting) |
| `/proc/cpuinfo` and `/proc/stat` | Slice 6+ (`cpucount`, system CPU topology) |

*Planted:* `AStoppedOneSleeps`, `TheNameEndsTheField` (a program's name may have a bracket and a space).

### 5.11 Who ends when memory runs out

**Built as its plan says** (#4980). How the line and the picker work is in `SLICE2.md`, 2.8, and what a program and an embedder see is in `docs/linux.md`, "No memory left". What the other pieces need to know:

- The one who ends comes from the container that uses the most memory (owner, 2026-12-27). One place picks, a thread of the kernel's own. Whoever needs a page only waits, and stands in a line that a kill can leave from the middle.
- `mmap` and `fork` still answer ENOMEM, and never end anybody.
- **An exit must never need memory,** or this can't end. A handler's frame is built only for a thread that goes on. 5.5 has the same duty: a thread that stands and is killed asks for no page before its last word.
- A stop must end the wait in the line for memory, and the thread then stands without a place in it (`SLICE2.md`, 2.8). That is 5.5's test, on 5.11's line.

### 5.12 The stress, the counts, and Docker

*Files:* `programs/stress.rs`, `tests/stress.rs`.

1. **On real Linux first,** both CPUs, idle and beside a load, until its lists are right. A result that Linux gives and the list hasn't is the list's mistake, and `lessons.md` is corrected.
2. **Each scenario by itself on carrick,** as soon as its calls are there. S1, S2, S5, S6 and S9 need only what is there. S7 needs 5.2. **So the first cut of the stress runs on ours before 5.5 is built.**
3. **All together,** in pull requests for a short while with a printed seed, at night for 30 minutes with a new one, on each kind of CPU.
4. **Before and after:** N and 2N rounds leave the same memory behind (N6), the idle check finds nothing, and the `UnknownCall` count is 0.

**Exact counts,** beside slice 2's: a signal with a handler to a waiting thread: 1 wake, and the calls, faults and copies of `to_and_fro`; `poll` on something ready: no request, no wake; an event in a set with 10 and with 1,000 watched ones: the same numbers (`an_event_costs_exactly_this`); a timerfd that nobody reads: one interrupt. Whoever measures first writes the number into `DESIGN.md`.

**Timed:** how many rounds of the stress in a minute, and `to_and_fro`, each at most twice Docker's time. Whatever takes over four times gets an issue with its number, and doesn't keep the slice open. **`bytes-8-alone`, `shells-8` and `reads-8`** with 8 CPUs are each under four times: that is #5401's, and is measured again when the slice ends. Go's allocation benchmark is here too, because Go's runtime ends itself without `epoll_create1`. It is static, and interrupts its own threads with signals, so it's a good first program from outside for 5.3 and 5.7. On arm64 it needs the page for the way back, which is there.

## 4. What must be decided or measured first

**1. One way to wait for more than one thing?** Answered by the trial (5.F). *Still open:* what the extra holds cost `pthread_cond_timedwait`, measured when the wall clock's gate is built.

**2. How long is the walk that finds a thread for a signal?** Count the looks and the holds with 1,000 threads of which only the last takes it, and time one `kill`. *If it's too long,* each signal remembers who took it last, and that one is asked right after the first thread. **Measured** on KVM with two CPUs, 2,000 times each, on 2026-12-29: 16 holds, and one `kill` takes 64 to 68 µs. With 2 or 100 threads it takes 17 to 23 µs. In Docker it is 3 to 5 µs, however many threads there are. So a walk past 1,000 threads costs about 48 µs. Nobody has timed a hold: 48 µs for 16 of them would be 3 µs each. **It stays so until a program needs it.** To remember who took a signal last would change who gets one that several could take, and that must not change for speed.

**3. Many times at once: decided.** A clock's queue stays a list, and all that walks along it stays as it was. Beside it there is a tree through the same places *(code: `carrick-sync/src/tree.rs`)*. It answers one question: behind whom does this time stand? Among equal times that is the last one, so whoever came first goes first.

- **Both of its sides are nearly as high as each other** (an AVL tree). Among 7,000 a new time looks at 18, whatever the times are, and at one more to see whether it's the first. Without it 7,000 looks were in one hold, and 6,000 steps are allowed.
- **It lies in the places themselves,** so nobody needs memory to join. Only a state whose queue has an order has it: `Shared` says so (`InOrder`). A place at any other gate stays as small as it was. That matters, because thousands of streams each have one.
- **Only `insert` and `unlink` change it,** under the gate's lock. So it has no order of its own to go wrong. In a test build the check at the end of a hold walks through both and compares them (I17).
- **Whether an object stands in this queue** isn't asked of the tree: the queue's number says so ([#5557](https://github.com/carrick-sh/carrick/issues/5557)).

**4. Very short timers.** Processes set the shortest timers and always take them: what is left of a CPU for others? If it's less than their share, an interval gets a floor, and `docs/linux.md` says which.

**5. The whole frame, or only what was used?** *My choice:* write what `XSAVE` gives, always the full length, as today. If `to_and_fro` is over twice Docker's time, look here first.

**6. The kernel's lock after the split.** What stays under it is the signals, the family, the queues of the CPUs, the clocks, and `WatchL`. The stress is the first program that uses all of them at once. Measure the share of the time that CPUs wait for it, at the end of 5.3 and at the end of the slice, on KVM and a Mac. `DESIGN.md`'s 10% decides again.

**7. The vDSO.** *My choice:* none, as in slice 4. Count `clock_gettime` in Go's benchmark and in the stress, and use slice 4's rule. If Linux gets one, its page is one of the core's (`Kinds::clock_pages`, #5402), and it brings its own copy of `clock::a_moment_in_one_container_is_none_in_another`: that test looks only at the toy's page.

**What changes in other documents.** Each goes in with the piece that makes it true, not with this plan:

| Document | What | With |
|---|---|---|
| `DESIGN.md` 4.4 | What a grant says may be over: `granted` runs with no lock held, so whoever goes by it takes its own lock and looks again | 5.F |
| `DESIGN.md` 8, slice 5 | What is built and what is parallel, as in 3.1. This plan's name | 5.F |
| `DESIGN.md`, the locks | Waiting for *all* of several objects | #5401 |
| `core.md` 5.2 | 65, `ObserverL`, is gone, and 55 is `WatchL` | 5.F |
| `core.md` 8, S8 | "Last descriptor closed" is no event of its own (1.2, item 5), and that has its record | 5.7 |
| `docs/linux.md` | "A signal with a handler", the part about faults: 5.2. Stops: 5.5. No memory left: 5.11. New: `EPOLLEXCLUSIVE` may wake more than one; `TFD_TIMER_CANCEL_ON_SET`; what `/proc/<pid>/stat` doesn't know | each |

## 5. Where two CPUs meet

*Model* means loom with the shipped file. *Fake* is the fake CPU. *Miri* runs the real code on the host. *Real* is KVM and the Mac, and the stress. As before, a test arranges its meeting and counts it.

**The table says what must hold.** Where a test exists today, it goes on under its own name. The names here are of the first draft, and a piece may call them otherwise.

**With one thread for each process (5.1, 5.2).** Built, but for faults

| | The meeting | What must hold, and why | Test |
|---|---|---|---|
| **1** | A signal comes between a thread's last look and its sleep (S3) | The post and the sleep both change the thread's one word. Whoever is second sees the first | `carrick-sync`'s models. Real: `cuts` |
| **2** | A child ends as its parent sleeps in `wait4` with a handler for SIGCHLD | The parent gets the child, never EINTR. The child enters first, in the same hold (`FamilyL`, `SignalsL`, `ObjectL`) | Fake: `a_child_isnt_lost_to_its_signal`, each order |
| **3** | A second signal comes between the end of a wait and the way out | The one that the call has taken decides, and its handler runs first | Fake: `cuts`, with a sender that waits for that place |
| **4** | A signal comes while the frame is being written | It waits. The mask changes after the frame, in one hold with a new look | Fake |
| **5** | A kill while the frame waits for a page | The thread ends, and no handler runs | Fake: `a_kill_while_a_frame_is_written` |
| **6** | Another process changes the frame in shared memory while `rt_sigreturn` reads it | Everything that is checked is the same copy that is used | Fake: `a_shared_frame_changes_while_it_is_read`. Planted: `TheFrameIsReadTwice` |
| **7** | A signal to a group beside a fork | Parent and child both get it, or the fork begins anew. The sender raises the count, and the commit compares it, both under `FamilyL` | Model: `families`, with 2.7's. Real: `forksigwalk` |
| **8** | A timer's signals beside a long fork | The fork commits. Its handler runs afterwards | Real: `forks_under_a_timer` |
| **9** | `rt_sigaction` to "ignore" as the signal comes | Either the old action runs or it's gone, never a handler that was taken out. The action is copied in the hold that takes the signal | Fake: `strikes`, with handlers |

**With threads (5.3 to 5.5)**

| | The meeting | What must hold, and why | Test |
|---|---|---|---|
| **10** | A signal to the process as the thread that would get it blocks it | Somebody is told who hasn't looked yet, or the walk goes on, at the end of each hold | Model: `signals` |
| **11** | The thread that answers for it ends | It goes to another one, or waits for the process | Model: `signals` |
| **12** | Two threads are told of one signal, one after the other | One takes it. The other's call goes on, with the same deadline | Model: `signals`. Real: `xthreadsig` |
| **13** | `rt_sigtimedwait` as its time runs out and the signal comes | The call's last look finds it, or it comes after that and looks for a thread itself. Whoever gets one passes on the rest (5.4) | Model: `signals`, with two that wait |
| **14** | `execve` or `exit_group` beside a signal to the process | What a dying thread was told goes to the one that stays | Real: S2, N8 |
| **15** | The last thread that ran ends as the others have stopped | "All stand" comes true once, by whichever is later. Both count under `SignalsL` | Model: `stops` |
| **16** | SIGCONT as the last thread stops | The parent hears of the stop and then of the continue. If only some stood, it gets one SIGCHLD for the stop, and a wait says that the child goes on. If none did, nothing. A wait never tells of a stop that is over. The count, the news and SIGCONT are each one hold of `FamilyL` | Model: `stops` |
| **17** | SIGKILL to a process that stands | It ends without going on | Real: S10 |
| **18** | Two waiters, one piece of news | One gets it, in one hold of the parent's gate | Model: `stops`. Real: N2 |
| **19** | A group becomes orphaned as one of its members stops | Either it doesn't stop, or it gets SIGHUP and SIGCONT. Both are decided under `FamilyL` | Fake, each order |

**With many things (5.6 to 5.9)**

| | The meeting | What must hold, and why | Test |
|---|---|---|---|
| **20** | A pipe gets bytes as `poll` joins one queue after the other | A gate that is already ready claims the thread's word as it joins. `wait_any` has this today | `carrick-sync`'s models |
| **21** | An item is granted as another CPU reads the pipe empty | It looks again under the list's lock, and doesn't go on the ready list, or leaves it | Model: `lookouts` |
| **22** | A grant is on another CPU's drain list as DEL takes the item out, and then ADD puts a new one in with the same key | The old item is still in memory, because the grant counts. It looks at whatever has its key by now, which is right at any time | Model: `lookouts`. Miri |
| **23** | The file's end beside DEL, and beside the set's own end | Each takes the item out of a list where it may not be any more. The last one frees it | Model: `lookouts`. Miri |
| **24** | ADD beside the last `close` of the same file | ADD holds a reference, so the end comes after it and finds the item | Fake |
| **25** | Two threads in `epoll_wait`, one edge | One gets it | Model: `lookouts`. Real: N12 |
| **26** | A copy of the events fails as the item changes | The event is still there. Nothing changes before the copy is done, and the turn keeps other readers out | Fake |
| **27** | Two threads add two sets to each other | One gets ELOOP. One lock for the shape of all sets | Fake |
| **28** | A timer fires on CPU 1 as CPU 2 sets it anew | The old time does nothing. Each setting has a number, and `granted` compares it | Model: `timers` |
| **29** | `read` of a timerfd as it fires | Each time that passed is counted in one `read` | Model: `bells` |
| **30** | A signal is taken by a handler, a signalfd and a `rt_sigtimedwait` at the same moment | One of them | Model: `signals` |
| **31** | A number is used again between `pidfd_open` and its signal (N9) | The descriptor has the old process, for good | Fake: `a_pidfd_is_no_number` |
| **32** | Two need memory, and the victim is one of them | One victim, and both waits end | Fake: `two_need_memory_at_once` |

**The models** compile the shipped file by its path, as `families` does: `signals` (`signal/state.rs`, which `model/family.rs` has already), and new ones for `stops`, `epoll` and `timers`. None has more than three threads. Where the orders are too many, a limit on forced switches stands beside it, and each planted mistake is found within it.

### Which locks are held together

| Held | Taken under it | By whom |
|---|---|---|
| `FamilyL` 30 | `SignalsL` 40, `ObjectL` 60 | a child's end, a stop's news: the state, then the parent's gate |
| `SignalsL` 40 | `ObjectL` 60 | a signal that a signalfd shows, and whoever looks for one and reads the set of it |
| `SignalsL` 40 | `WatchL` 55, then `TimerL` 85 | whoever clears SIGALRM's bit, and sets the timer again in the same hold |
| `SizeL` 12 | `LayoutL` and what a copy needs | the events go out to the program |
| `SizeL` 12 | `WatchL` 55, `ObjectL` 60 | whoever takes events, ADD, MOD, DEL |
| `StreamL` 13 | `WatchL` 55, `ObjectL` 60 | a pipe's turn that changes its marks |
| `WatchL` 55 | `ObjectL` 60 | `looks`; a timer that shows its marks |
| `WatchL` 55 | `TimerL` 85 | a timer that is set |
| `TimerL` 85 | `NodeL` 100 | a time grants an object, as today |

**After the split** (#5401) only `ObjectL` and `NodeL` are locks of their own, and all others are the kernel's. So the kernel's comes first and an object's last, and nobody ever holds two objects. The table keeps to that.

**Six orders that would be wrong, and what is done instead:**

- *`ObjectL`, then `WatchL`:* a thing that becomes ready can't put items on lists. It grants them, and they do that later, with no lock held.
- *`WatchL` twice:* a file's list and a set's list are never held together.
- *`TimerL`, then `SignalsL`:* a timer that fires can't send a signal on the spot. Its `granted` does, at the drain point.
- *`ObjectL`, then `TimerL`:* a thing that shows its marks can't set a timer in the same hold. The timer's own state is at `WatchL` for that reason.
- *`ObjectL` twice:* a pipe's end never touches the other end's marks in one hold. It changes one after the other, with its turn held.
- *Any of them, then a frame:* a frame is written with none.

## 6. Where I'm least sure

1. **What arm64 says about a fault.** Nobody has asked. The frame itself is known by now.
2. **The walk with many threads** (section 4, item 2), and a stop that uses it: every thread must have been told before one of them may go on.
3. **`Marks` instead of `Seen` in the pipe.** It's the most tested part of slice 2, with a model of its own, and #5401 is making it fast. If it turns out badly, the pipe keeps `Seen`, and shows its marks beside it in the same turn.
4. **That one alert is enough.** A stop, a signal, and a signal for `rt_sigtimedwait` are all "look". If a thread is often woken for nothing, there are bits left.
5. **`ITIMER_PROF` over several CPUs.** Sharing the rest among those that run is a guess that corrects itself.
6. **How long one scenario's round takes beside all the others.** If the quiet points cost most of the time, there must be fewer of them, and then a hang is found later.
7. **`epoll`'s neutral half.** It has only one user, so nobody knows whether the cut between the halves is in the right place.

**What nobody has looked at:** what a Mac does with a timer of 1 ms on each of its CPUs; `io_uring`, POSIX timers (`timer_create`) and `ptrace`, which no program of the list needs; the vector state on a CPU with AVX-512, which the CPU model hides.

## 7. What Linux hasn't been asked

**Asked once by hand, on 7.0 and x86-64 only, and without a record.** A piece may not rely on one before it has its record from both CPUs:

| Statement | For | Who asks |
|---|---|---|
| `tkill` to the first thread after its end answers 0 | 5.3 | `first_thread signals`, with `tgkill` |
| `SA_NOCLDWAIT` with a handler | 5.3 | `no_zombies` |
| A fork under a 1 ms timer goes on, and its handler runs first | 5.3, 5.8 | `forks_under_a_timer`, to be written |
| Neither the thread in `rt_sigtimedwait` nor the one that has the signal open is the first of its process: the earlier one gets it. The same if two wait (Linux 6.12) | 5.4 | its layer a |
| All that 5.4 marks with *(asked)*: the limit, who may say what, 48 bytes, SIGTERM that a thread waits for and lets through, a stop (Linux 6.12) | 5.4 | its layer a |
| The order of five ready ones with room for two; one write and four threads at one set | 5.7 | nobody yet |
| What is news in a set that is in another one with `EPOLLET` | 5.7, change 3 | nobody yet |
| One event of an edge-triggered timerfd that nobody reads; all times that passed for one in the past; 196 signals in 200 ms | 5.8 | nobody yet |
| What 10,000 descriptors cost in `poll` and in an epoll set | 5.6, 5.7 | only a comparison, no record |

**Never asked, on any Linux:**

- `semop` after a mere stop. No program of the list uses it.
- What arm64 says of a floating-point mistake that isn't masked, on a CPU that can tell of one.
- Whether two threads that let a signal through ever share the signals to a process.
- Whether a page fault finishes before the thread stops.
- What makes `TFD_TIMER_CANCEL_ON_SET` fire.
- A `read` of a timerfd right after it was set to a time in the past: it said EAGAIN once, and had everything 3 ms later.

**"Nobody yet"** means that no program was found in the tree or in the closed pull requests, by their names and by what the records say. A program of the list that hasn't been written anew may ask one of them.

## 8. The end of the slice

The list of #5400, which is fixed. The slice closes when

- the stress runs 30 minutes on KVM and on a Mac, with twice as many threads as CPUs, and no failure is unexplained,
- the slice's programs agree with their records, with an `UnknownCall` count of 0,
- the matrix of stops, `killpgz`, and the fork storm under a 1 ms timer pass,
- `bytes-8-alone`, `shells-8` and `reads-8` each take less than four times Docker's time with 8 CPUs, and whatever else takes more has an issue with its number (owner, 2026-12-31),
- the exact counts hold, and an event costs the same with 10 and with 1,000 watched descriptors,
- the models hold in every order that they try, and each planted mistake is found by the test that it names,
- no `todo!` names a piece of this slice,
- and `docs/linux.md` says what differs.

**Stop and decide first** if a wait appears that isn't at a gate; if a signal needs memory under a lock; if an epoll set needs a thread of its own; or if a failure of the stress has no explanation.

**What it leaves for the next ones:** slice 6 gets `poll` for files that are always ready. Slice 7 gets stops that a terminal sends, and sessions that end. Slice 8 gets `Marks` for sockets, and the rest of S8, N11 and N12.
