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
| **N9** | A process number is used again between a look and a `kill` |
| **N12** | `close` beside `poll` and `epoll_wait` on the same descriptor, here with pipes |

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
- **A clock's queue is still one list in order.** A new time walks past the others. Slice 4 left the tree out until a program asks for it, and here every `timerfd` has a place too (section 4, item 3).
- **A wall clock that is set wakes its sleepers.** A time on it isn't turned into ticks once and for all, as the first draft had it. A sleeper stands at `wall_waiters`, hears of a new setting, and reckons again. A timer has to do the same (5.8).
- **Time slices are there,** so a program that computes loses its CPU, and `alone_means_no_alarm` holds. A timer must not make an alarm for every CPU.
- **Every wait on a sleeping lock is by turns** (`Mutex` and its `Wants`), and long holds are cut by a budget of steps. A look through a list whose length a program chooses is cut the same way: `poll` over 10,000 descriptors, and an epoll set's end.
- **A long process end is cut into portions** (#5306). The end of an epoll set and of a stopped process must fit into that.
- **5.1 and most of 5.3 are built. 5.2 isn't:** a program with a handler for SIGSEGV is ended at its fault, and `HandlerMissed` counts it (`signal.rs`, `by_mistake`).

**Kept as it was:** the stress and its scenarios; one alert that says "look"; the table of how each wait is cut (3.4); an epoll item is an object and never a thread; a timer fires once and is set again when somebody has taken it; stop and continue under the signals' lock, with the news under the family's.

## 3. The pieces

### 3.1 The table

| Piece | What | On `main` | Needs landed first |
|---|---|---|---|
| **5.0** | The yardstick: the slice's programs with their records, and the stress on real Linux | six of the programs. 78 more, and the matrix of stops, are written and reviewed, and wait in closed pull requests | – |
| **5.1** | A handler that runs | **yes, but for step d:** who sent the signal, and `ask` | – |
| **5.2** | A handler for a fault | no | – |
| **5.F** | The signatures that several pieces share | yes, but for `Shown` | – |
| **5.3** | Signals and threads | **all but five programs** of the list, which wait for 5.10 and 5.4. The law has a test of 2,000 orders, and no loom model | 5.F, 5.2 |
| **5.4** | Values, queues, and waiting for a signal | no | 5.3 |
| **5.5** | Stop and continue | no. A signal that stops counts as unwritten | 5.3, 5.10's `stat` |
| **5.6** | Waiting for many: `poll`, `select`, `eventfd` | `poll` for one descriptor without a time | 5.F, the lock's split |
| **5.7** | `epoll` | no | 5.6 |
| **5.W** | The wall clock's gate, with one alarm, and the body of `wait_or_any` | `wall_waiters`, whose sleepers all wake when the clock is set | 5.F, 5.2, and a review of its page |
| **5.8** | Timers | the clocks, and how much CPU time is used | 5.F. Only its later layers need 5.W, 5.6 and 5.4 |
| **5.9** | Signals and processes as descriptors | no | 5.4, 5.6 |
| **5.10** | The files under `/proc` that the list opens | no | –. `stat` comes before 5.5, and 5.5 adds its letter |
| **5.11** | Who ends when memory runs out | its plan (#4980) and two models (#5351), in work | – |
| **5.12** | The stress, the exact counts, and Docker | no | 5.3, 5.5, 5.6, 5.7, 5.8, 5.11 |

**Beside these, with their own issues:** the lock's split, a pipe's kept page and the CPUs' small stocks (#5401), and the page with the clock (#5402).

**The longest chain** is 5.F, 5.2, 5.3, 5.5, 5.12, with what is left of 5.1 in front of 5.2. S7 repairs a page in a handler, so the stress can't run without 5.2. `epoll` isn't on the chain: S1 to S10 run without it, and N1 and N12 get it when it's there.

**Files.** No two pieces that are in progress together edit the same file. Names in *italics* are new:

| Piece | `carrick-guest-linux` | Other crates |
|---|---|---|
| **5.2** | `signal.rs`, `signal/deliver.rs`, `linux.rs` | `carrick-mem/src/space.rs`, `carrick-kernel/src/role.rs`, both `carrick-cpu-*` |
| **5.3, 5.4** | `signal.rs`, `signal/state.rs`, *`signal/queue.rs`* | `carrick-kernel/src/model/family.rs` |
| **5.5** | *`stop.rs`*, `family.rs`, `process.rs` | – |
| **5.6** | *`marks.rs`, `eventfd.rs`*, `files.rs`, `pipe.rs`, `write.rs`, `args.rs` | `carrick-sync/src/gate.rs` |
| **5.7** | *`epoll.rs`*, `descriptors.rs` | a neutral crate for the waiting set; *`carrick-linux-abi/src/epoll.rs`* |
| **5.W** | `sleep.rs`, `futex.rs` | `carrick-kernel/src/time.rs`, `carrick-sync/src/gate.rs` |
| **5.8** | *`timers.rs`*, `sleep.rs` | `carrick-kernel/src/{time,sched}.rs`; *`carrick-linux-abi/src/itimer.rs`* |
| **5.9** | *`signalfd.rs`, `pidfd.rs`* | – |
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

**What slice 4 left to this one:** `CLONE_PIDFD`, and the flags `CLONE_PARENT`, `CLONE_FS`, `CLONE_FILES` and `CLONE_SIGHAND` for a new *process* (#5247). The last four stay unwritten until a program on the list uses one. Sleeping until a process has used so much CPU time goes with 5.8.

### 3.4 How each wait is cut short

**This table is the contract between the pieces.** Whoever writes a wait gives it one of four kinds (`Cut`, `signal.rs`), and does nothing else about signals. The first two columns have records for every call that is named *(record: `cut_short`, `several_signals`, and the programs of each call)*. The third has its record in `stopmatrix`. `Anew` and `EvenByAStop` come with 5.5. The other two are there.

| Kind | Calls | After a handler with `SA_RESTART` | After one without | After a stop and a continue without a handler |
|---|---|---|---|---|
| **`Restarts`** | `read` and `write` of a pipe, `wait4`, `waitid`, `futex` without a time, `read` and `write` of an eventfd, `read` of a timerfd and of a signalfd | It's made again | EINTR | It goes on |
| **`Interrupted`** | `nanosleep`, `clock_nanosleep`, `futex` with a time, `poll`, `pause` | EINTR | EINTR | It goes on, with its old deadline |
| **`Anew`** | `ppoll`, `select`, `pselect6`, `rt_sigsuspend` | EINTR | EINTR | It's made again, with the time that was left |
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
| `stress` | 5.12 | Not there |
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
pub enum NoAccess { NothingThere, NotAllowed }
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
- **On x86-64 the frame shows the trap number, the error code and CR2** *(record: `faults`, `faults-instructions`)*. The error code of a `PROT_NONE` page never says that a page is there, and that of the kernel's half always does. CR2 is that of the thread's last page fault that became a signal, also if this fault is another one. Before the first one it is 0: a page that the kernel brings in without a word doesn't show.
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

**5.W, the wall clock's gate, is a layer of its own,** and has its page below.

| Signature of the first draft | Now |
|---|---|
| `Marks`, `News`, `Sees`, `Found` | **Right,** and still needed. `Marks` takes `Seen`'s place at each end of a pipe |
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
struct OfOne<P>   { /* as it is, and: */ waits_for: SignalSet, values: Values }   // `rt_sigtimedwait`, and queues: 5.4. Who sent what comes with 5.1's rest
```

**One mechanism of the design needs a word.** `Observer::granted` runs at a drain point with no lock held, so what it was granted may be old news. DESIGN 4.4 says so for `withdraw`, but not for what the object does then. 5.7's rule goes into the trait's text: *what a grant says may be over; whoever goes by it looks again under its own lock.* That is for a gate whose `take` only looks. What it hands over, such as a slot, needs no second look.

### 5.3 Signals and threads

*Files:* `signal.rs`, `signal/state.rs`, `carrick-kernel/src/model/family.rs`.

**Who gets a signal to the process:** the first thread, if it lets it through. Otherwise any other that does. If all hold it back, it waits for the process, and whoever lets it through first gets it *(record: `several_signals threads`)*. A thread that leaves passes on what it was told *(record: `thread_own leaves`)*. **That is built.**

**The law:** *each signal that waits for the process, and that some thread would take now, has a thread that is told and hasn't looked yet, or a walk that will find one.* The first draft asked for exactly one thread that answers. #5190 gives up "exactly one": several may be told, one takes the signal, and the others wait on. What must never happen is that nobody is told.

**What is left to build,** in layers of about half a day:

| | Layer | Red first |
|---|---|---|
| **a** | **Built.** The law is looked at after each hold of `walks_that_take_turns_miss_nobody`, in 2,000 random orders that come out the same each time: a thread that blocks the signal or has begun to leave as the walk stands before it, a second signal during the walk, and `execve` in the middle. `each_order_of_leaving_misses_nobody` tries on purpose who goes first of three that leave | Planted, because the code was right already: `NobodyAnswersAfterABlock`, `TheDeadStillAnswer`, `TheLastToLeaveGoes`. The third of the plan, a thread that lets the signal through behind the walk and isn't told, was there as `UnblockDoesntLook` |
| **b** | **As far as it can be.** `schedaffinitysibling`, `schedaffinitythreads`, `no_zombies`, `mtforkcorrupt` and eleven other cases of slice 5 are right and stay so. `xthreadsig`, `procsignalmask`, `procsignalmulti` and `sigsuspendxthread` lack only `/proc/<pid>/task/<tid>/stat` (5.10), and `mtsigrelease` lacks `rt_sigtimedwait` too (5.4). Whoever builds these takes the programs along | each |

- **`tkill` to the first thread after it has ended** answers 0 and does nothing *(asked once)*.
- **A signal that ends or stops the process** counts for all threads, whoever takes it. But if every thread holds it back, it waits, as any other.
- **After `vfork`** we differ from Linux on purpose, and `docs/linux.md` says how. *(record)*
- **What it costs.** A walk with 1,000 threads, of which only the last takes the signal, is 16 holds of 64 looks. The usual server is like that. `the_last_of_a_thousand_threads_is_found` counts them. How long one `kill` takes is in section 4, item 2.

*Tests:* the layers above, and `mtsigrelease`, `xthreadsig`, `procsignalmask`, `procsignalmulti`, `sigsuspendxthread`, `mtforkcorrupt`.

### 5.4 Values, queues, and waiting for a signal

*Files:* `signal/queue.rs` (new), `signal.rs`, `signal/state.rs`. Calls: `rt_sigqueueinfo`, `rt_tgsigqueueinfo`, `rt_sigtimedwait`. All of this has records, except where it says otherwise.

- **Standard signals don't queue, real-time ones do** (signal(7)): the lowest first, and those of one number in their order, each with its value. Three times `kill` with a real-time signal runs its handler three times.
- **Memory:** a place in the queue is taken before any lock. A signal to a group takes as many as it has members. If there's none, or `RLIMIT_SIGPENDING` is reached, `rt_sigqueueinfo` answers EAGAIN **for a real-time signal only.** For a standard one it answers 0, and the signal comes without its value and with code 0. So does one from `kill`. *(The first draft had EAGAIN for both.)* So a signal is never lost, and never needs memory under a lock.
- **Whom the limit counts for** is decided with 5.11. Linux counts for a user. The default is what the record says.
- **Who may say what about itself:** to another process, codes of 0 and above and −6 are EPERM; below that it's the program's own business. To itself anything goes.
- **`rt_sigtimedwait` sleeps on nothing,** as `rt_sigsuspend` does. What it waits for counts as "not held back" for the choice of a thread. If another thread has the same signal open, **neither wins as such: the process's first thread gets it,** whether it waits or has it open, and whoever sends it *(record: `rt_sigtimedwait-open`)*. If the first thread is neither of them, the one that was made earlier got it, 300 of 300 times *(asked once, x86-64, Linux 6.12)*. So a waiting thread stands in the same order as all others. It takes a signal of its set even if the thread lets it through, and then no handler runs. A handler of another signal ends it with EINTR, also with `SA_RESTART`. A time of 0 answers EAGAIN, and a bad place for the answer EFAULT, and then the signal is gone all the same. Which of two threads in `rt_sigtimedwait` gets the first signal, nobody has asked.
- **Whoever leaves `rt_sigtimedwait` passes on,** by its time, by EINTR or by a kill, as a thread does that blocks a signal. Two threads wait for one signal that all hold back. The first is told, and its time runs out at that moment. It takes the signal, or it leaves its wait and tells the second in the same hold. Otherwise the second would sleep on beside a signal that it wants.

*Tests:* `queues`, and of the list `killrt`, `rtsigqueueinfo`, `rtsigqueueinfoxthread`, `rtsigtimedwaitsiginfo`, `sigqueueusr1`, `sigtimedwaitintr`, `sigwaitmatrix`, `sigwaitthread`, `sigwaitblock`, `tgsigqueue`, `cloneexitsig`. *Planted:* `TheLastValueWins`, `AFullQueueLosesAKill`, `RealTimeSignalsMerge`, `AWaitRunsTheHandlerToo`, `AnybodyMaySayItWasTheKernel`, `ATimeThatEndsTellsNobody`. The model `signals` gets two threads in this wait, and one whose time runs out.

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

**If the parent is just leaving,** its children go to their heir in several holds, and the heir sees them only after the last. Whoever has news doesn't help first. It does what an end does: the news stays with the child, wherever that stands by then, and goes along with it. *(Changed on 2026-12-29. The first plan let whoever has news help the parent to leave. The model holds without that, and so there is one path less, also for the last thread that leaves.)* Two things follow:

- **If the child is the heir's already,** the heir gets SIGCHLD before it can see the child. If it asks then, its wait helps the other one to leave, as after an orphan's end (`knows_of_half_an_end`).
- **If a thread of the heir sleeps in a wait already,** it looks once all orphans have come: for one that has ended, that stands, or that has gone on. So it can't sleep on beside its own SIGCHLD. This also wakes it for news that is older than its parent's end. Linux doesn't do that *(asked: `stop_heir`)*, and `docs/linux.md` says why it stays so.

**A thread that leaves counts until it takes no more signals** (`takes_no_more`), and not until its place goes. What it still does after that may take long, beside a child in `vfork`, and a shell would wait for it. `takes_no_more` has only the signals' lock, and nearly always no halt is on. Then the thread comes off the count in that same hold, by a function that says "it's on" otherwise, and never has an `AllStand`. If it's on, the thread lets go, and comes back with the family's lock around it, because it may be the last. A halt that begins in between counts it still, and one that begins after it doesn't.

**What becomes of the call that a thread was in.** Each kind of 3.4 gets one more answer, for a stop that has brought no handler:

| Kind | After a mere stop |
|---|---|
| `Restarts` and `Interrupted` | The thread tries again inside the call, with the old deadline. A `futex` that was moved meanwhile is back at its first number *(record: `futex_requeue stopped`)* |
| `Anew`, which is new: `rt_sigsuspend`, `ppoll`, `pselect6`, `select` | It's made again from the start, behind whatever its old mask lets through |
| `EvenByAStop` | EINTR, and that is decided before it stands. A signal that comes while it stands isn't this call's any more: it waits for the next one *(asked, for 5.4)* |

- **`Anew` explains three things that looked odd.** The handler of a signal that only the call's own mask blocks runs after the stop, and the call still waits. The time that it stood doesn't count, because the call writes back what is left and begins with that. And a signal that the call's mask lets through still ends it with EINTR, because the first look after the stop goes by that mask.
- **If `ppoll` or a `select` can't write what is left, it answers EINTR** instead *(asked: `stop_short ppoll`)*. Otherwise it would begin with its whole time again, and a program that is stopped often enough would never come to its end.
- **A sleep writes what is left before it stands,** so the time that it stands isn't in there. If it can't write, it ends with EFAULT, and the thread stands on its way out. If a handler ends it after the stop, it doesn't write again.
- **A `write` that has put some bytes into a pipe** answers how many, as for any signal.

**Signals while a process has to stand.** All but SIGKILL wait, also one that would end it. A second stop signal waits too, and SIGCONT takes it back.

**Orphaned groups.** SIGTSTP, SIGTTIN and SIGTTOU do nothing in one, and SIGSTOP does. A group is orphaned if no member has a parent in another group of the same session. Nobody keeps that. Whoever needs to know looks at the members, 64 for each hold, and has the answer with the first one that has such a parent. Two need to know:

- **The thread that takes one of the three signals.** A tie that it finds counts only in that hold. So the halt begins in the very hold in which the tie is found. In between, the last tie could go, its owner would find nobody standing, and then the process would stop.
- **A process that ends.** It looks at its own group, **also if it has no child:** it may have been that group's last tie *(asked: `stop_short tie`)*. And it looks at the groups of its children, whose tie it was.

A count for each group says how many of its processes have to stand. Nearly always it's 0, and an end looks no further. It has to go along when a process that stands changes its group (`setpgid` by its parent, or `setsid`), and when it ends. If a group is orphaned now and somebody in it has to stand, all of it gets SIGHUP and then SIGCONT, with code 128 and process 0.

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
| 8 | Two wait for one piece of news | One gets it, in one hold of the gate | `BothWaitersHearIt` |
| 8a | A child has news as its parent leaves | The news goes along with the child. SIGCHLD goes to whoever has the child in that hold. An heir that asks helps the parent to leave first, and one that sleeps looks once all orphans have come | `TheHeirCantSeeItYet`, `ASleepingHeirHearsOnlyOfEnds`, `AnOrphansStopIsForgotten` |
| 8b | The parent has more than 64 threads, and only the last one takes SIGCHLD | Whoever has the news finishes that walk before it stands | `TheParentsRestIsForgotten` |
| 8c | SIGTERM as some threads stand, and one is in a long copy | It waits, whoever finds it. After the end of the halt it ends the process | `ABreathEndsAStoppedProcess` |
| 8d | A halt begins as a thread waits for a turn (`wait_until_fatal`), or comes back to its `fork` (`comes_first`) | The thread has its alert again on its way out, and stands | `AnAlertForTheHaltIsLost` |
| 8e | A thread leaves as a halt begins | It's off the count, or it counts until it comes back with the family's lock. Never counted, and gone | `WhoeverHasGoneStillCounts` |
| 8f | A parent is in `vfork`, or another call that only a fatal signal ends, and its process gets a stop | The stop waits for that thread, and no other one takes it, or the process would stop before the child has let go *(asked: `stop_short`; for the other calls: inferred)*. In `vfork` the thread hears of nothing but a kill. In the other calls it hears of the stop, and doesn't pass it on | `AStopTakesTheLastThread`, `AStopIsPassedOn` |
| 9 | A group becomes orphaned as a member stops | Either the signal does nothing, or the group gets SIGHUP and SIGCONT. Both look under the family's lock, a process counts from the hold in which its halt begins, and that is the hold in which its tie was found | `AnOrphanedGroupStops` |
| 9a | A process without a child ends, and was its group's last tie | It looks at its own group too | `OnlyParentsAreTies` |
| 9b | A process that stands goes to another group, or ends | The count of both groups is right. One that is too low would never be looked at | `TheCountStaysWithTheGroup`, `TheDeadStillStand` |
| 10 | Somebody joins the group while its members are looked at in several holds | One that is there from the beginning is never missed. One that comes behind the look may be, and then SIGTSTP does nothing, as if it had come first. `docs/linux.md` says so in layer d | – |
| 11 | The process ends while it has to stand, or a stop signal is taken as it ends | The parent hears of the end alone. Each thread leaves, and none stands any more. If the last one that ran leaves before those that stood, all stand for a moment. Then the kernel's process says that it is ending, and nobody tells the parent | `ADeadProcessHasStopped` |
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
| c | What becomes of each call | `stop_short ppoll`, and `stopmatrix` for the calls that are there |
| d | Orphaned groups | `orphaned_group`, `stop_short tie`, `sigstopjobcontrol` |
| e | The letter T in `/proc`, on top of 5.10's `stat` | `proclife`, `killpgz` |

`epollstopcont` and the rows of `stopmatrix` for `poll`, `select`, `epoll` and `rt_sigtimedwait` come with those calls.

**Considered, and left out.** *One gate for each process, where all its threads stand:* opening it would wake 1,000 threads in one hold. *The sender starts the stop:* then there would be a second way for a signal that was held back, and the parent in `vfork` would need a rule of its own. *A count of ties for each group:* whoever changes his own group would have to go through all of his children.

*Leaves out:* the terminal, which sends these signals from slice 7 on, and `ptrace`.

### 5.6 Waiting for many: `poll`, `select`, `eventfd`

*Files:* `marks.rs`, `eventfd.rs` (new), `files.rs`, `descriptors.rs`, `pipe.rs`, `write.rs`, `carrick-sync/src/gate.rs`.

- **Everything that can be waited for has a `Gate<Marks, ObjectL>`,** and shows there what is true now. A pipe has one for each end. It updates them at the end of each turn, as it does `seen` today *(code: `pipe.rs`)*, so nobody sees a pipe half changed. `seen` goes: the readers' line sleeps at the marks too.
- **`poll` is `wait_any` over one `Watch` for each descriptor.** The watches lie in the heap, pinned, in one array with the list. `wait_any` takes a slice of references today; for 10,000 descriptors that would be one more array, so the set gives its n-th watch instead.
- **Joining 10,000 queues is no single hold.** With the split each join is a hold of that object's own lock. Until then each opens the kernel's lock in between, and a `breathe` comes after every 64.
- **The first look asks nobody to wait.** If something is ready, no watch joins, and there's no wake and no request.
- **Each descriptor counts once for each line of the list,** also if it's there twice. −1 is skipped, a closed one is `POLLNVAL`, and `POLLHUP` and `POLLERR` come unasked (poll(2)).
- **The files stay open while it waits.** `poll` holds a reference to each. If another thread closes one, `poll` goes on with it. select(2) calls the result unspecified. On Linux the close itself wakes nobody, and then the number is looked up again: with a byte for the old file, or when the time is over, the answer was `POLLNVAL` *(record: `epoll_numbers threads`)*. We do the same.
- **`select` and `pselect6`** are the same with other lists: "readable" is IN, HUP or ERR, "writable" OUT or ERR, "exceptional" PRI (select(2)). Bits above the first argument aren't read. A closed descriptor is EBADF.
- **A temporary mask** is 5.1's. If something is ready, the answer is that, and a waiting signal's handler doesn't run in the call *(record)*.
- **`eventfd`** is a counter with marks and the pipe's two lines: writers wait when it would pass 2⁶⁴−2. A `read` gives all and leaves 0, or 1 with `EFD_SEMAPHORE`. All ones is EINVAL, and so is a buffer below 8 bytes *(record)*.

**What a wait costs:** joining and leaving each queue, so it grows with the list, as on Linux. There, 10,000 took 814 µs for one round, and an epoll set with as many 5.2 µs *(asked once)*.

*Tests:* `polls`, `ppollunblock`, `selectnfds`, `selecttimeout`, `eventfdsignalmatrix` once 5.9 is there, `pipelargewrite`, `forkexecstorm`. **It needs a page** for `Marks` in the pipe, because that changes who wakes a poller, and for a gate that wakes in portions: 64 in one hold, and the rest in the next. 5.7 and 5.9 use that too, and it changes how a gate wakes. So it gets a model in `carrick-sync`: somebody joins or leaves between two portions, and nobody is missed. *Models:* the pipe's own and `wait_any`'s in `carrick-sync` must hold as they are, and `marks` is new: a pipe's end that changes beside a `poll` over both ends. *Miri:* the pinned watches, with a kill in the middle of joining. *Planted:* `PollJoinsWhatIsReady`, `AWatchStaysBehind`, `HupHasToBeAsked`, `MarksComeAfterTheTurn`, `TheSecondLineIsForgotten`.

### 5.7 `epoll`

**The waiting set is neutral, and the key belongs to the personality** (director, 2026-12-28).

- **The neutral half** knows a set of things that are watched, and that an item is reported by exactly one of those who compete for it. It doesn't know what the items are called, and it lies in a neutral crate, where the lint refuses Linux's names already (charter, rule 7).
- **Linux's half** has the key `{ file, fd }`, the numbers of `epoll_ctl`, and all rules about descriptors, such as the old number that is still reported. The key is a type parameter or an associated type. No `Fd` in the neutral half, in no field, no signature and no generic default.
- **Not now:** a time limit of the set's own, an answer that comes later to somebody who isn't asleep in a call, and a test with another key. They wait until a running program needs them. Linux's `epoll_wait` keeps its own deadline.

*Files:* `epoll.rs` (new, in both crates), `descriptors.rs`.

```rust
pub(crate) struct Epoll<S: Sys> {
    /// First in line, as at a pipe: only one sleeps for this set, and passes the turn on.
    line: Mutex<(), PositionL, S>,
    /// Whoever takes events out, or changes what is watched.
    turn: Mutex<(), SizeL, S>,
    list: Locked<List<S>, WatchL, S>,
    /// IN while `list.ready` isn't empty. An epoll set can be watched itself.
    marks: Gate<Marks, ObjectL, S>,
}
struct List<S: Sys> { all: Map<Key, Entry<S>, S>, ready: Map<Place, Key, S>, next: Place }
/// What was asked for lies here, under the list's lock, and not in the item: two locks of one rank can't be held together.
struct Entry<S: Sys> { item: Ref<Item<S>>, asked: Asked, at: Option<Place> }
/// An open file and the number under which it was added. The same file can be there under two numbers.
/// **Linux's half only.** The neutral half gets it as a parameter, see above.
struct Key { file: FileId, fd: Fd }
struct Item<S: Sys> { epoll: Ref<Epoll<S>>, thing: Shown<S>, node: Node<Marks>, key: Key }
impl<S: Sys> Item<S> {
    /// The only function that moves an item. Right in every situation, whoever calls it and however often.
    fn looks(this: &Ref<Self>, at: &mut At<'_, Drain>);
}
impl<S: Sys> Observer<Marks> for Item<S> { type Ref = Ref<Item<S>>; fn granted(this: &Ref<Self>, at: &mut At<'_, Drain>, _: Found) { Self::looks(this, at) } }
```

- **An item is an object that waits** (D4.4), and never a thread. It's either off the ready list and waits for "ready", or on it and waits for "not any more". So the set itself is readable exactly as long as something in it is. That matters for a set inside a set: read the inner one's data, and the outer one isn't ready any more *(record)*.
- **A wake costs the same for 10 and for 10,000 watched ones:** one grant, one place in the ready list. Nobody goes through the others.
- **`looks` takes the list, then the marks,** compares, moves the item, and enrols it again. Two may run at once for one item. Each does the whole look under the list's lock, so the second finds that nothing is left to do.
- **`looks` compares the entry's item with itself.** An item finds its entry by the key. After DEL and an ADD with the same key, a late grant of the old item finds the new one's entry, and must leave that alone (row 22).
- **Level and edge.** Level: the item goes to the end of the ready list when it's reported, and stays as long as it's true. So with room for two events, five ready ones come as 3 1, 5 2, 4 3, 1 5 *(asked once)*. Edge: it leaves the list when it's reported, and waits for `Newer`. Each write is news, also if there were bytes before; taking a part out is none; `EPOLL_CTL_MOD` makes all that is true news again; "writable" is news only when a full pipe has a free page again *(record)*.
- **`EPOLLONESHOT`** asks for nothing after its report, until MOD.
- **`EPOLLEXCLUSIVE`** is accepted, with its rules: only with ADD, not with ONESHOT, not for a set (EINVAL each, *(record)*). *My choice:* it wakes all the same. epoll_ctl(2) promises "one or more", so that is right. `docs/linux.md` lists the difference.
- **Several threads at one set:** level, one write: all four return. Edge: one *(both asked once)*. The line gives exactly that: the first takes its events, and the next one looks.
- **Events are copied out with the turn held,** and the items change only after the copy. A bad address is EFAULT, and the event is still there *(record)*.
- **A closed file leaves by itself.** Each open file has a list of who watches it, made when the first one does. Its end (`Pooled::last`) takes the items out: first out of the file's list, then out of the set's, one after the other, because both locks have the same rank. If another number still stands for the file, it stays, and is reported under the old number *(record)*. DEL by that old number is then EBADF.
- **A set's own end** hangs at the end of its *open file*, as a pipe's end does, and not at the set's last reference: its items hold the set, so that one would never go. It takes all items away, and that breaks the ring.
- **In portions,** as a long process end (#5306): a set's end with many items, and a file's change or end with many watchers. A gate grants 64 of them in one hold, and goes on in the next, as a wake of many futex sleepers does.
- **A set in a set:** a ring is ELOOP, and more than five in a row too *(record)*. Whoever adds a set to a set holds one sleeping lock of the machine's Linux part, and walks with a stack of its own, not with recursion.
- **What can't be watched** is EPERM: files of an image, folders, the null device *(record)*.

*Tests:* `epolls`, `pollevent`, and the `epoll…` programs of the list. **Its page** is this section with rows 21 to 27 of section 5. *Model `epoll`, before the code:* one item, one file; a write, a read, a close, a DEL, a DEL with an ADD after it and a wait, two at a time. *Miri:* the life of an item in each order of file's end, set's end and DEL. *Planted:* `AnEdgeIsTakenTwice`, `AnEventIsLostByABadAddress`, `ReadyItemsAreNeverLookedAt`, `AClosedFileStays`, `MovedToTheFront`, `OneShotFiresAgain`, `ALevelItemLeaves`, `TheInnerSetIsForgotten`, `AnOldItemMovesTheNewOne`.

### 5.W The wall clock's gate, and one body for every wait

*Files:* `carrick-sync/src/gate.rs`, `list.rs`, `level.rs`, `carrick-kernel/src/time.rs`, `futex.rs`, `sleep.rs`. **Two reviews have read this page, and their changes are in it.** Both halves change how a thread waits, so a model comes before the code of each.

**What is wrong today.** Whoever sleeps until a time on the wall clock (`clock_nanosleep`, a futex wait with `FUTEX_CLOCK_REALTIME`) sleeps until a tick that it has reckoned itself. If the host sets the clock ahead, all of them wake and reckon again. For that there is a gate of setting numbers, a walk in portions, an alert, a node in each thread, and `wait_with_rearm`, which lets a futex sleeper go on without leaving its queue. A timer on the wall clock (`timerfd`, 5.8 c) would need all of that once more, and it has no thread to wake.

**In two layers,** each right by itself, and layer 1 lands first. The second one replaces both users of the old way at once, so there are never two ways.

| | Layer | What goes away | After |
|---|---|---|---|
| 1 | One body for every wait: `wait`, `wait_with` and `wait_any` are `wait_or_any` with an empty set, or with no gate of its own | the second copy of join, sleep and leave in `wait_any` | #5546 and `poll` (5.6), which change the same functions |
| 2 | The wall clock is a gate with one alarm | `WallVersion`, `WallWaiters`, `WALL_CLOCK_ALERT`, `Thread::wall_node`, `wait_with_rearm`, the core's question whether a gate is a CPU's clock, and the race of a wake against a sleeper that sets its time anew | layer 1, and 5.8 a for its `Timer` |

**All of several objects isn't part of this.** Nothing may be taken there before all are ready at the same moment, and here the first one that is ready decides. It gets a page of its own once a program needs it.

#### Layer 1: one body for every wait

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

**A watch at a sorted gate.** `Watch::new` refuses every gate where a wait may have to stand in line. For `FIFO` that is right: whoever is in a set doesn't hold up a line. In a queue sorted by time nobody is overlooked, because whoever stands behind one that isn't due isn't due either. So the refusal stays for `FIFO` alone. A `SORTED` state promises that `ready` never says no to one and yes to another behind it. The check at the end of each hold looks at everybody in a test build, and holds it to that.

**What it may cost:** nothing for a wait without a set. The holds of a lock are counted before and after, in a test that names each: a futex wait alone, a pipe's read, `nanosleep`, and `poll` of two. The numbers must be the same.

**Model, before the code:** its own gate and a set of two. One of them is ready as it joins; one is listed twice, still in the queue or granted already; and a set gives something else each time. Beside each: a wake, a kill, and a wake at the own gate behind its hold and before the set joins. *Planted:* `AReadyWatchIsntRemembered`, `NobodyNoticesASecondListing`, `ASecondListingForgetsTheFirst`, `TheSetIsAskedAgain`, `TheWinnerIsCountedFromTheFront`, and `AnyStays`, which is there.

#### Layer 2: the wall clock is a gate with one alarm

| State | Owner | Lock |
|---|---|---|
| Who waits for which time on the wall clock, in the order of the times | the gate `Wall`, one for the machine | `WallL`, 57: a new rank of the kernel's lock |
| For which tick the alarm is set, if it is | the same gate's state | the same |
| The alarm itself, and at which CPU's clock it stands | an object beside the gate, `WallAlarm`, with the core's `Timer` from 5.8 a. Both are made as the kernel starts and stay for ever. So the alarm knows its gate, the state knows its alarm, and a reference to it needs no count | each call of the timer is made under `WallL`. Then comes that clock's own, `TimerL`, which is the kernel's lock too |
| Whether the host has to say that the clock went ahead (`has_waiters`) | the same gate: yes as long as somebody is in the queue | the same |
| What the wall clock shows | the host, in the page that it shares | none |

*Why a rank of the kernel's lock, and not `ObjectL` like other gates:* its alarm stands at a CPU's clock, and that is under the kernel's lock. An object's lock comes last, so nobody may take the kernel's under it. *Why not `WatchL`:* what a timer of a process is set to lies there. Whoever sets a `timerfd` on the wall clock holds that and then joins `Wall`, and nobody takes one rank twice. *The price:* a long hold of `Wall` now stops every CPU that wants the kernel's lock. That's why its holds have a limit below.

**One rule, and the gate restores it at the end of each hold: the alarm is set, and no later than the time of the first in the queue. If nobody is there, none is set.** Not whoever joins, leaves or sets the clock sees to that, but the gate. It does so at the end of *every* hold, and not only if somebody else is first now. The first may be the same while the clock was set, or while the alarm has just rung.

**The hook is in the core, behind a constant** (`State::HAS_AN_ALARM`, as `KNOWS_ITS_LINE` is). Without it no gate gets a step more. With it, each hold has four steps:

1. **It begins:** the state reads the counter and the wall clock once, and keeps both. `ready` compares with it and with nothing else. So nobody goes by a time that an earlier ring has left behind, and nobody becomes due in the middle of a hold.
2. The hold does what it's there for.
3. **The law runs,** also if somebody has only left. Whoever is due by the time kept in step 1 goes, up to the limit below.
4. **It ends:** the state hears who is first, or that nobody is. If the queue isn't empty, the host is told so (`has_waiters`), then comes the fence, and then the setting is read *again*. The first one's tick is reckoned by that second reading. If no alarm is set, or a later one, it's set to that tick at this CPU's clock. If its time has come by the second reading, that means at once, but for the pause after 32 looks (below). If nobody is left, the alarm is taken off, and the host needn't say anything any more.

*Why twice:* the count for the host must come before the reading by which the alarm is set. But whoever comes first is counted only once it queues, and the time in step 1 is read before that.

**Once the alarm has rung, the state notes that none is set,** in the hold that the ring begins. Otherwise it still has the old tick, finds that early enough, and all sleep for ever. If another CPU has set the alarm anew before a ring was heard, that hold notes "none" as well, and sets it once more. That is one move for nothing.

**The CPUs' clocks use the same hook.** Today `link` asks whether the gate is a clock, and tells the platform of an earlier time. Then the clock's state does that at the end of a hold, and the core has one way to say who is first.

**Whatever doesn't go through a whole hold refuses such a state when it's built,** as for `KNOWS_ITS_LINE`: `pulse_and_requeue`, and `hold_two` of #5546.

**Who wakes whom**

| What happens | Who does it | How |
|---|---|---|
| Somebody comes, and is first | the caller | the hold that queues it moves the alarm. If its time has come by the clock just read, it doesn't queue |
| Somebody leaves, or is granted | whoever has the hold | if nobody is left, the alarm is taken off. Otherwise it may stay too early: it rings once for nothing and is set again. That costs an interrupt, and saves one move of the alarm for each wait that ends before its time, as most do |
| The alarm rings | the CPU where it stands, at its drain point | one hold: "none is set", and then the four steps |
| The host's clock went ahead, or goes faster for a second | the control thread, as today | one hold with nothing of its own. The second reading moves the alarm |
| The host's clock was set back | nobody | the alarm rings too early, nobody is due by the first reading, and the end of the hold sets it anew. So nobody wakes too early, and nobody has to tell us |

- **A futex wait with a wall time** waits at its bucket with a set of one: a watch at `Wall`. It never leaves the bucket's queue before it's over, so it misses no wake and no move. EAGAIN still comes before ETIMEDOUT, because its own gate looks first. The two holds come one after the other, so nobody has a bucket's lock and `WallL` together.
- **`clock_nanosleep` by the wall clock** waits at `Wall` alone.
- **A sleeper without a thread,** such as a `timerfd`, joins `Wall` with a node, as at any gate, and is counted for the host by being in the queue.
- **The idle check** is shown the alarm by the kernel, as a process shows its own (5.8 a).
- **No memory is needed.** Places lie in a wait or in an object, and the alarm in the machine. So a join can't fail.

#### Layer 2: the limit of a hold

A hold may take 6,000 steps. Today a sorted queue is searched from its end. With 7,000 sleepers until tomorrow, whoever wants to sleep for a minute looks at 7,000. This is about that limit, not about speed.

**A tree says where a new one stands.**

- *It is an index, and the row stays what it is.* A place keeps its two neighbours, and all that walks along a queue stays as it is: the law, the check, the idle check. A queue with an order also has a tree through the same places. It answers one question: behind whom does this time stand? Among equal times that is the last one, so whoever came first goes first.
- *Which tree:* one that keeps both sides nearly as high as each other (an AVL tree). With 7,000 sleepers no way down is longer than 18 looks, whatever their times are. One that goes by chance would be shorter to write, but its limit would depend on luck.
- *Where it lies:* three pointers and two bits, in the place itself. So no join needs memory. Only a state with an order has them: the state's type says so, and a place at any other gate stays as big as it is.
- *Who changes it:* `insert` and `unlink`, both under the gate's lock. Nobody else sees it. So it has no order of its own to go wrong, and a loom model has nothing to try there. Leaving takes a place out without a search.
- *The check of a leave goes up, and not along.* Whenever an object leaves a gate, the kernel checks that it is in that gate's queue, also in the kernel that ships. Today that walks from the front ([#5557](https://github.com/carrick-sh/carrick/issues/5557)), and a `timerfd`, `setitimer` and the alarm itself leave that way. In a tree it goes up to the root, and compares that with the gate's own: 18 looks again, and each counts as a step. A test counts them for a node that leaves among 7,000. The plain queues are the other part of that issue.
- *Who gets it:* `Wall` and the CPUs' clocks. That's why it comes as a change of its own before `Wall`, with only the clocks as its user.
- *What proves it:* 20,000 random steps beside a plain sorted list, with many equal times, also under Miri. In a test build the check at each hold's end walks through both and compares them. *Planted:* `ATurnLosesASide`, `EqualTimesGoTheOtherWay`, `WhoLeavesStaysInTheTree`, and `ALeaveAtAnotherGatePasses` for the check.

**A hold looks at 32, and a ring pauses after that.**

- **Each look counts, also one at somebody whose wait has ended already.** If a futex wake has just ended the waits of 7,000 who sleep until the same moment, they still queue here. The gate asks `ready` about each of them before it finds that out, so `ready` is what counts. The check at the end of a hold asks in another way (`ready_for_audit`), and doesn't count.
- **The walk asks `is_over` after each look.** Today it does so only once somebody has gone on. One whose wait has ended already changes nothing, so all 7,000 would be passed in one hold. This is a change to the law's walk in the core. For a state that has no limit `is_over` says the same as before, and the holds and looks of the other gates are counted before and after.
- Then this hold is done, and its end sets the alarm for the rest, after a pause. Not for now: the CPU's drain reads the counter anew and goes round as long as something is due, and no thread would run in between.
- **The pause is as long as this hold has taken, and never shorter than a smallest length.** Both are ticks of the counter, never times of the wall clock. The host may set that one between the two readings, and then their difference could be an hour. So each hold keeps the tick at which it began beside the time that the wall clock showed.
- *Why a smallest length:* the interrupt, the way through the drain, setting the alarm and choosing a thread aren't between the two readings, and may take longer than 32 looks. Then the pause would be over before any thread has run. A measurement chooses the number: how long it is on KVM and on a Mac from the end of a ring until a thread runs again, and then a few times that. It stands in the code beside the number. *The other way* is to wait until a thread has had this CPU. That needs a second one who wakes.
- **A pause never makes an alarm later.** Whoever comes meanwhile, or sets the clock, keeps the alarm that is there if it's the earlier one.
- The alarm stays the only one who wakes. No thread has to go through the rest.
- A hold of somebody else in between, such as a join, takes up to 32 more along.

**The looks of these queues count as steps,** also those down the tree, so a checked kernel stops if one hold takes too many. *Two tests count them* on the fake CPU, with 7,000 sleepers: one joins in the middle, and one rings while all are due.

#### Layer 2: what can go wrong, and what proves it

| | The meeting | What must hold, and why | Planted |
|---|---|---|---|
| 1 | A sleeper comes with an earlier time than all others | The alarm moves in the hold that queues it | `AnEarlierSleeperMovesNothing` |
| 2 | The host sets the clock ahead, and nobody comes or leaves | The hold changes nothing, and moves the alarm all the same | `TheRuleRunsOnlyForANewFirst` |
| 3 | The host sets the clock ahead as the first sleeper of all comes | Either the sleeper is counted before the host looks, or it reads the new setting | `TheSettingIsReadBeforeTheCount` |
| 4 | The clock is set back, and the alarm rings | Nobody goes before the clock shows its time, and an alarm is set again | `TheAlarmIsBelieved`, `ARungAlarmCountsAsSet` |
| 5 | The clock is set back, and somebody comes with a time between the two | It sleeps | `TheTimeOfTheLastRingIsBelieved` |
| 6 | One CPU brings an earlier time while the alarm rings at another one | `Timer::set` takes it off its old clock first. A late ring is one hold for nothing | `ATimerIsSetWhereItStands`, which is there |
| 7 | The first leaves or is killed as the alarm rings, and a second one waits for later | The alarm is set for the second | `ARungAlarmCountsAsSet` |
| 8 | More are due than one ring lets go, and a futex has woken one of them already | All go in the end. No hold looks at more than 32, and a thread gets further between each two rings | `ThoseWhoHaveGoneCostNothing`, `TheRestIsDueAtOnce`, `ThePauseIsAsLongAsTheHoldAlone` |
| 9 | The last one leaves | No alarm stays. Otherwise a machine in which nobody does anything any more isn't stuck, until that time | `TheAlarmStaysForNobody` |
| 10 | A wake, a move, the wall time and a kill, two at a time, in a futex wait | The word is claimed once. Whoever comes second finds that, and the wait has one answer. It leaves both queues | the check "two gates won one wait" is there |
| 11 | Somebody leaves as another one has just become due, and the alarm hasn't rung yet | The hold has read the clock anew, so the law runs although nothing has changed. Whoever is due goes at once | `ALeaveAsksNobodyByTheClock` |
| 12 | One CPU sets the alarm anew while a ring for the old time is on its way at another one, and that ring lets the last one go | The ring takes the alarm off before it notes that none is set. Otherwise it would ring for nobody | `ARingForgetsTheNewAlarm` |

**What the models have changed on this page:**

- *When does the alarm wait for the pause?* Only if the first in the queue was due by the hold's first reading, and only the limit keeps it there. Whoever becomes due between the two readings has the alarm at once.
- *A pause by the wall clock is no mistake that anybody could see.* The host says when it sets its clock ahead, and the hold for that sets the alarm earlier. So `ThePauseGoesByTheWallClock` has gone from row 8. The pause goes by the counter all the same, because that is easier to follow.

**What a program sees** stays as `docs/linux.md` has it: nobody wakes early, and after a jump of the host's clock a sleeper wakes within about a second.

**Models, before the code:** each row is a scenario over the real gate, the real rule and the real `WallClock` with its fence, and not over a copy of them. Each checks that nobody sleeps for ever, and that nobody wakes before the clock shows its time.

**On the fake CPU, with exact ticks:** an earlier sleeper comes; the clock is set ahead, back, and corrected for a second; a wake just before the time; and row 8 beside a thread that only counts, which has to get further between each two rings. A hold there may take no tick at all, so only the smallest length makes that pause. **On KVM:** `nanosleep`, `futex` and `clock_nanosleep` as today. **Holds of a lock** for a futex wait with a wall time are counted before and after, with everything that the hook does. The trial had 14 instead of 8, read from its code. Without its second lock it should be about 8 again. Nobody has measured that, and the test will say. **Beside Docker:** two threads and `pthread_cond_timedwait` with a wall time. Only more than four times Docker's time holds it up.

**Where to begin once it has to be faster:** two holds of `Wall` for each `pthread_cond_timedwait` on all CPUs. It could be a gate for each CPU, each with its own alarm, and nothing on this page would change but "one for the machine".

### 5.8 Timers

*Files:* `timers.rs`, `signal/state.rs`, `carrick-kernel/src/time.rs`, `carrick-linux-abi/src/itimer.rs` (new), and one arm in `sleep.rs`.

**In layers, and what the programs ask for first comes first.** Of this slice's list, 21 programs use `setitimer`, nearly all of them only as an alarm. One asks `getitimer`, one opens a `timerfd`, and none calls `timer_create`.

| | Layer | Needs | Green with it |
|---|---|---|---|
| a | `alarm`, and `setitimer` and `getitimer` for `ITIMER_REAL` | 5.5's layer b, for a process that stands | `getitimer late`, `getitimer_again`, `alarmretval`, `waitrestart`, `preemptsigstorm`, and the programs that set an alarm so as not to hang. `getitimer alarm` also calls `rt_sigtimedwait`, so it waits for 5.4 |
| b | `ITIMER_PROF`, `ITIMER_VIRTUAL`, `clock_nanosleep` by CPU time, `RLIMIT_CPU` | a page and a model of their own, `bells` | `getitimer`, `getitimer ends`, `getitimer exec`, `itimer`, `itimerprofidle`, `cpu_limit`, `clock_nanosleep threads`, `forks_under_a_timer` |
| c | `timerfd` | 5.6 for its marks, the file layer (#5439), and 5.W for a time on the wall clock | `timerfd_create`, `pollevent` |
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
    /// It has rung, and stands still. Whoever takes a SIGALRM for a handler sets it again, whoever sent that one.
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
| The signal is taken | the thread that takes it for a handler | one function takes a process's signal out for a thread *(code: `is_gone`)*, and the same hold sets the timer again, at that thread's own CPU. The next time is the first multiple of the interval that hasn't passed. So however many were missed, one signal comes. Two other ways don't set it: SIGALRM that ends the process, and `rt_sigaction` that throws it away |
| `setitimer`, `alarm` | the caller | one hold: the timer leaves its clock, wherever that is, and enrols at the caller's CPU. The answer about the old one comes from that hold too |

- **The other two timers are never on in this layer.** Programs stop all three as they begin. So `getitimer` says for `ITIMER_VIRTUAL` and `ITIMER_PROF` that there is none, and to stop one works. Only to set one is unwritten, and counted.
- **What `getitimer` tells.** In `Rings`, what is left until `then`, and at least a microsecond: with nothing left and no interval, a program would take it for switched off, although its signal hasn't come. In `HasRung`, the interval, and nothing left *(record: `getitimer-late`, 1000 and 0)*. A timer without an interval that has rung is `Off`.
- **It rings once, and again only when somebody has taken its signal.** While SIGALRM is held back, nothing rings: 50 ms with a timer of 1 ms gave one handler *(record: `getitimer-late`)*. So an interval of 1 µs costs one interrupt for each handler that runs, and none for a program that doesn't look.
- **If SIGALRM is ignored as it comes, the timer stands still,** also if there is a handler meanwhile *(record: `getitimer-late`)*. `getitimer` still tells its interval, and that nothing is left. The same goes if the signal waits and `rt_sigaction` throws it away. **The next SIGALRM that a handler takes sets the timer going again, also one from `kill`** *(record: `getitimer_again`)*. So there is one state for all of this, and nobody has to remember whose signal it was.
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

**What proves it.** *Model:* `timers`, with `signal/state.rs` by its path, as `families` has it: it rings beside `setitimer` on another CPU, also with a time that is due at once and a signal that is taken after that, beside a thread that takes the signal, and beside the last exit. No thread sleeps for ever, no signal comes for an old time, and nothing is left. **A timer waits without a thread, so its process shows it** to the check of an idle machine, which counts everything that waits (`a_machine_with_only_an_alarm_isnt_stuck`). *On the fake CPU, with exact ticks:* `an_ignored_alarm_doesnt_ring`, which counts the interrupts, a timer that keeps its beat although each handler is late, one that is set on one CPU and taken away on another, and a SIGALRM for one thread alone (`tkill`), which sets nothing again. *Nothing is left:* 2,000 processes that each end with an alarm of 1,000 seconds, counted once every CPU has had a drain point. *Measured, beside Docker:* what is left of a CPU for others beside a timer of 1 µs whose handler always runs (section 4, item 4), and a storm at 1 ms, the interrupts counted. The numbers go into the pull request, and only more than four times Docker's time holds it up (owner, 2026-12-29).

**Where to begin once it has to be faster:** a clock's queue is a list in order. A tree in its place changes no caller, and nothing on this page. `tick` also grants all that is due in one hold, so 1,000 processes with the same second are 1,000 grants there. That is so for sleepers today, and the same change can give it portions.

#### Later layers

- **b: CPU time** needs something that rings when a process has used so much. `Process::used` says how much it has used. *What I'd build:* when a thread of such a process gets a CPU, that CPU gets a time for what is left, divided by how many of its threads run now. When it comes, `used` is asked, and it's set again if it was too early. **A thread that is alone on its CPU gets no new turn,** so `setitimer` must also reach each CPU where the process runs already: it sends them the same nudge as a new affinity does, and each reckons its own time *(record: `getitimer-ends` has a thread that works while the one that asked sleeps)*. This is a new way to wake, so its page and its model, `bells`, come before the code. An idle process has no timer at all. 200 ms of work with 1 ms gave 196 signals *(asked once)*.
- **c: `timerfd`** is an object of its own, because a descriptor may outlive the process that made it. It is set again at the `read`, which computes how many times have passed and never fires that often. So a program that never reads costs one interrupt, and not a thousand a second. *(asked once)*: with an edge-triggered epoll set and no `read` there was one event in 52 ms, for a timer of 2 ms. With a `read` each time there were 24 in 50 ms.
  - **An absolute time in the past** fires at once, and with an interval the first `read` has all that have passed: 1,011 for one second ago and 1 ms *(asked once, after 3 ms. A `read` at once gave EAGAIN)*.
  - **Setting one again throws away** what has passed and not been read *(record)*.
  - **A clock that is set.** A program can't set ours, but the host's wall clock can change, by a little each second or by hours after a sleep. All who wait for a time on it, timers and threads, stand in one gate in the order of their times, and one alarm rings for the first (5.W). When it rings, it looks at the wall clock again, because the clock may have been set back meanwhile, and nobody tells us that.
  - **Such a timer is counted for as long as it is set.** The host says that the wall clock has moved ahead only if somebody is counted as waiting (`has_waiters`), and today only a sleeping thread is.
  - **`TFD_TIMER_CANCEL_ON_SET`** could then be true to Linux: a `read` answers ECANCELED after a jump (timerfd_create(2)). What Linux counts as a jump, nobody has asked. Until then the flag is accepted, never fires, and `docs/linux.md` says so.
- **d: `timer_create`** is the same object as `timerfd`'s, with a signal in place of a descriptor. A child has none, and `execve` and the end of the process take them all: timer_create(2). It has a limit, because each keeps memory, and the page that builds it says which.

*Tests, over all layers:* `ticks`, `itimer`, `itimerprofidle`, `alarmretval`, `waitrestart`, `sigwaitalarm` with 5.4, `ringclockchild`, `timeclock`, `timeschildren`, `preemptsigstorm`, and `forks_under_a_timer`: slice 2's fork storm with a 1 ms `ITIMER_PROF`.

### 5.9 Signals and processes as descriptors

*Files:* `signalfd.rs`, `pidfd.rs` (new). Calls: `signalfd4`, `signalfd`, `pidfd_open`, `pidfd_send_signal`, and `CLONE_PIDFD` and `P_PIDFD` in the calls that are there. **Processes as descriptors come in one piece:** all four ways to get or use one.

- **A signalfd is a mask, not a mailbox** (signalfd(2)). Who reads gets *its own* signals: a child that has inherited one reads the child's. An epoll set reports those of the thread that added it *(record: `signalfd`)*. So there are marks in two places: one gate for the thread's own signals, and one for those of the process. Each is made when somebody watches it first, and changes in the same hold as its set. Whoever polls a signalfd waits at both, and an epoll item has a node in each. So here an item has two nodes, and not the one of the sketch in 5.7. So a signal for the process changes one gate, once, and nobody goes through the threads. The gate lets go of those whose mask has the signal, 64 in one hold.
- **It takes a signal as `rt_sigtimedwait` does,** so both are one function. Ignored signals come too, if they are held back *(record)*.
- **A pidfd is an open file with a reference to the family's `Member`,** never a number. It's readable once the process has ended. Then a signal still answers 0. After somebody has waited for it, it's ESRCH *(record: `pidfd`)*, though the number may belong to somebody new. **This is what N9 wants for programs.**
- **It closes at an `execve`.** Its `read` is EINVAL *(record)*.

**It needs a page** for these two gates, who changes them and in which hold. *Model:* `signals`, with a watcher of each. *Tests:* `signalfd4`, `signalfdread`, `clone3pidfdsig`, `clone3signalflight`, `eventfdsignalmatrix`. *Planted:* `ASignalfdReadsItsMakers`, `APidfdIsANumber`, `TheHandlerRunsAndItIsRead`.

### 5.10 The files under `/proc` that the list opens

*Files:* `proc.rs` (new). `/proc` is a mounted made-up tree where each file is a row in a table and its text is generated at the first `read` and on seeking back to 0.

`/proc/<pid>/stat`, `/proc/<pid>/task/<tid>/stat` (the matrix of stops needs it) and `/proc/<pid>/task` *(from the traces)*. `stat` has 52 fields (proc_pid_stat(5)). What we don't know is 0, and `docs/linux.md` lists it. The letter for the state comes from the thread's word: R, S and Z. **This lands before 5.5,** whose matrix reads it, and 5.5 adds T. **A look must not wake or stop anybody:** it reads under the family's and the signals' lock, and copies out before it writes. `DESIGN.md`'s table of files has `/proc/<pid>/task/<tid>/syscall` in this slice too. No old program opens it, but our own do: `shared_proc.rs` reads there whether another thread sleeps in its call. `several_signals`, `handler_helps` and others wait for this file.

*Planted:* `AStoppedOneSleeps`, `TheNameEndsTheField` (a program's name may have a bracket and a space).

### 5.11 Who ends when memory runs out

**In work, with a plan and a review of its own** (#4980). The first draft's text is out of date, and isn't repeated here. What the other pieces need to know:

- The one who ends comes from the container that uses the most memory (owner, 2026-12-27). One place picks. Whoever needs a page only waits, and stands in a line that a kill can leave from the middle.
- `mmap` and `fork` still answer ENOMEM, and never end anybody.
- **An exit must never need memory,** or this can't end. A handler's frame is built only for a thread that goes on. 5.5 has the same duty: a thread that stands and is killed asks for no page before its last word.
- A stop must end the wait in the line for memory, and the thread then stands without a place in it (`SLICE2.md`, 2.8). That is 5.5's test, on 5.11's line.

### 5.12 The stress, the counts, and Docker

*Files:* `programs/stress.rs`, `tests/stress.rs`.

1. **On real Linux first,** both CPUs, idle and beside a load, until its lists are right. A result that Linux gives and the list hasn't is the list's mistake, and `lessons.md` is corrected.
2. **Each scenario by itself on carrick,** as soon as its calls are there. S1, S2, S5, S6 and S9 need only what is there. S7 needs 5.2. **So the first cut of the stress runs on ours before 5.5 is built.**
3. **All together,** in pull requests for a short while with a printed seed, at night for 30 minutes with a new one, on each kind of CPU.
4. **Before and after:** N and 2N rounds leave the same memory behind (N6), the idle check finds nothing, and the `UnknownCall` count is 0.

**Exact counts,** beside slice 2's: a signal with a handler to a waiting thread: 1 wake, and the calls, faults and copies of `to_and_fro`; `poll` on something ready: no request, no wake; an event in a set with 10 and with 1,000 watched ones: the same numbers; a timerfd that nobody reads: one interrupt. Whoever measures first writes the number into `DESIGN.md`.

**Timed:** how many rounds of the stress in a minute, and `to_and_fro`, each at most twice Docker's time, and nothing over four times. **`bytes-8-alone`, `shells-8` and `reads-8`** with 8 CPUs are each under four times: that is #5401's, and is measured again when the slice ends. Go's allocation benchmark is here too, because Go's runtime ends itself without `epoll_create1`. It is static, and interrupts its own threads with signals, so it's a good first program from outside for 5.3 and 5.7. On arm64 it needs the page for the way back, which is there.

## 4. What must be decided or measured first

**1. One way to wait for more than one thing?** Answered by the trial (5.F). *Still open:* what the extra holds cost `pthread_cond_timedwait`, measured when the wall clock's gate is built.

**2. How long is the walk that finds a thread for a signal?** Count the looks and the holds with 1,000 threads of which only the last takes it, and time one `kill`. *If it's too long,* each signal remembers who took it last, and that one is asked right after the first thread. **Measured** on KVM with two CPUs, 2,000 times each, on 2026-12-29: 16 holds, and one `kill` takes 64 to 68 µs. With 2 or 100 threads it takes 17 to 23 µs. In Docker it is 3 to 5 µs, however many threads there are. So a walk past 1,000 threads costs about 48 µs, in holds of about 3 µs each, and no program that we time has so many threads that hold a signal back. *Still open:* whether that is worth the memory of who took it last. It would also change who gets a signal that several could take, and real Linux has to be asked about that first.

**3. Many times at once.** A clock's queue is a list, and a new time looks for its place from the back. 10,000 timers that are set again and again walk in one hold of the lock. *My choice:* build 5.8 on the list, with a test that counts the looks for 1,000 and for 10,000 `timerfd`. If a hold is over its 6,000 steps, the tree of #5168 comes back, with this test as its reason. Its places may not all lie on stacks: a `Node` has one too.

**4. Very short timers.** Processes set the shortest timers and always take them: what is left of a CPU for others? If it's less than their share, an interval gets a floor, and `docs/linux.md` says which.

**5. The whole frame, or only what was used?** *My choice:* write what `XSAVE` gives, always the full length, as today. If `to_and_fro` is over twice Docker's time, look here first.

**6. The kernel's lock after the split.** What stays under it is the signals, the family, the queues of the CPUs, the clocks, and `WatchL`. The stress is the first program that uses all of them at once. Measure the share of the time that CPUs wait for it, at the end of 5.3 and at the end of the slice, on KVM and a Mac. `DESIGN.md`'s 10% decides again.

**7. The vDSO.** *My choice:* none, as in slice 4. Count `clock_gettime` in Go's benchmark and in the stress, and use slice 4's rule.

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
| **13** | `rt_sigtimedwait` as its time runs out and the signal comes | Either the signal, or EAGAIN, and then the signal still waits and another thread that wants it is told | Model: `signals`, with two that wait |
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
| **21** | An item is granted as another CPU reads the pipe empty | It looks again under the list's lock, and doesn't go on the ready list, or leaves it | Model: `epoll` |
| **22** | A grant is on another CPU's drain list as DEL takes the item out, and then ADD puts a new one in with the same key | The old item is still in memory, because the grant counts. It finds that it belongs to nobody, or that the entry is another item's, and changes nothing | Model: `epoll`. Miri |
| **23** | The file's end beside DEL, and beside the set's own end | Each takes the item out of a list where it may not be any more. The last one frees it | Model: `epoll`. Miri |
| **24** | ADD beside the last `close` of the same file | ADD holds a reference, so the end comes after it and finds the item | Fake |
| **25** | Two threads in `epoll_wait`, one edge | One gets it | Model: `epoll`. Real: N12 |
| **26** | A copy of the events fails as the item changes | The event is still there. Nothing changes before the copy is done, and the turn keeps other readers out | Fake |
| **27** | Two threads add two sets to each other | One gets ELOOP. One lock for the shape of all sets | Fake |
| **28** | A timer fires on CPU 1 as CPU 2 sets it anew | The old time does nothing. Each setting has a number, and `granted` compares it | Model: `timers` |
| **29** | `read` of a timerfd as it fires | Each time that passed is counted in one `read` | Model: `timers` |
| **30** | A signal is taken by a handler, a signalfd and a `rt_sigtimedwait` at the same moment | One of them | Model: `signals` |
| **31** | A number is used again between `pidfd_open` and its signal (N9) | The descriptor has the old process, for good | Real |
| **32** | Two need memory, and the victim is one of them | One victim, and both waits end | Fake: `two_need_memory_at_once` |

**The models** compile the shipped file by its path, as `families` does: `signals` (`signal/state.rs`, which `model/family.rs` has already), and new ones for `stops`, `epoll` and `timers`. None has more than three threads. Where the orders are too many, a limit on forced switches stands beside it, and each planted mistake is found within it.

### Which locks are held together

| Held | Taken under it | By whom |
|---|---|---|
| `FamilyL` 30 | `SignalsL` 40, `ObjectL` 60 | a child's end, a stop's news: the state, then the parent's gate |
| `SignalsL` 40 | `ObjectL` 60 | a signal that a signalfd shows |
| `SignalsL` 40 | `TimerL` 85 | whoever clears SIGALRM's bit, and sets the timer again in the same hold |
| `PositionL` 8 | `SizeL` 12 | first in line at a set, then its turn |
| `SizeL` 12 | `LayoutL` and what a copy needs | the events go out to the program |
| `SizeL` 12 | `WatchL` 55, `ObjectL` 60 | whoever takes events, ADD, MOD, DEL; a pipe's turn that changes its marks |
| `WatchL` 55 | `ObjectL` 60 | `looks`; a timer that shows its marks |
| `WatchL` 55 | `WallL` 57 | a `timerfd` that is set to a time on the wall clock |
| `WatchL` 55 | `TimerL` 85 | a timer that is set |
| `WallL` 57 | `TimerL` 85 | the wall clock's gate, whose alarm moves |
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
| Neither the thread in `rt_sigtimedwait` nor the one that has the signal open is the first of its process: the earlier one gets it (Linux 6.12) | 5.4 | nobody yet |
| The order of five ready ones with room for two; one write and four threads at one set | 5.7 | nobody yet |
| One event of an edge-triggered timerfd that nobody reads; all times that passed for one in the past; 196 signals in 200 ms | 5.8 | nobody yet |
| What 10,000 descriptors cost in `poll` and in an epoll set | 5.6, 5.7 | only a comparison, no record |

**Never asked, on any Linux:**

- `semop` after a mere stop. No program of the list uses it.
- What arm64 says of a floating-point mistake that isn't masked, on a CPU that can tell of one.
- Which of two threads in `rt_sigtimedwait` gets the first signal, and whether two threads that let a signal through ever share the signals to a process.
- Whether a page fault finishes before the thread stops.
- What makes `TFD_TIMER_CANCEL_ON_SET` fire.
- A `read` of a timerfd right after it was set to a time in the past: it said EAGAIN once, and had everything 3 ms later.

**"Nobody yet"** means that no program was found in the tree or in the closed pull requests, by their names and by what the records say. A program of the list that hasn't been written anew may ask one of them.

## 8. The end of the slice

The list of #5400, which is fixed. The slice closes when

- the stress runs 30 minutes on KVM and on a Mac, with twice as many threads as CPUs, and no failure is unexplained,
- the slice's programs agree with their records, with an `UnknownCall` count of 0,
- the matrix of stops, `killpgz`, and the fork storm under a 1 ms timer pass,
- `bytes-8-alone`, `shells-8` and `reads-8` each take less than four times Docker's time with 8 CPUs, and nothing else takes more,
- the exact counts hold, and an event costs the same with 10 and with 1,000 watched descriptors,
- the models hold in every order that they try, and each planted mistake is found by the test that it names,
- no `todo!` names a piece of this slice,
- and `docs/linux.md` says what differs.

**Stop and decide first** if a wait appears that isn't at a gate; if a signal needs memory under a lock; if an epoll set needs a thread of its own; or if a failure of the stress has no explanation.

**What it leaves for the next ones:** slice 6 gets `poll` for files that are always ready. Slice 7 gets stops that a terminal sends, and sessions that end. Slice 8 gets `Marks` for sockets, and the rest of S8, N11 and N12.
