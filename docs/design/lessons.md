# What the old carrick taught us, as rules and tests

Written 2026-12-22 for the design phase of carrick next (#4395). Everything here was read from GitHub, from `origin/main` at `0dca8939e7`, and from the audit in `state/audit-wakes-2026-12-22/`. Where I infer, I say so.

## 1. The answer in one page

- **Splitting ownership between host and guest kernel cost about half of the kernel bugs, not all of them.** Of 367 kernel defects with a known cause, 99 (27%) are directly two owners or two code paths. In another 82, by my reading, the cause crossed the same boundary. That is 181 of 367 (49%).
- **The other half will follow us into the new design unless we stop it.** The biggest part is "not ready yet" being turned into an error, a signal or a dead run: 70 defects (19%). Next are the lifetimes of processes, threads and saved state (48, 13%) and lost wakes (38, 10%).
- **Ten rules cover it (section 3).** Most can be made types or ownership. For about one defect in eleven, only comparison with real Linux or a real CPU helps.
- **One program that runs on real Linux first finds more than hundreds of narrow tests.** On 2026-12-22, one new C program found nine defects on `main` in about six hours (#4352), and a 4 KB audit program led to four more. `main` by then had about 1.8 million lines of Rust, plus nearly 300,000 in test directories.
- **Most of the cost was in proving, not in fixing.** CI used about 31 job-hours for each merged pull request, and only about a fifth of that ran a guest.

## 2. The defects, counted

### 2.1 How I counted

**Population.** GitHub issues start on 2026-10-04, so "the last three months" is every issue there is: 2,662. I took all 861 labelled `main-defect`, `flaky`, `bug` or `P0`, removed 51 duplicates, and added three defects from the audit that have no label yet (#4386, #4387, #4388). That leaves **813 reports**.

**Method.** I gave each report one class, from its title, its stated cause and its closing comments. The class is the first design property that would have prevented it. When no cause was ever established, I left it unattributed.

**How far to trust it.**
- I re-read a random 60 of the classified reports. Three were wrong (I fixed them) and four more could sit in a neighbouring class. So treat each class as good to about one part in ten.
- I was the only coder. The boundary count of 82 is my judgement from titles and causes, and is softer than the class counts.
- These are reports, not unique bugs. A defect reported by several tests can still count more than once.
- A cause written in an issue is a claim by its author. I did not reproduce any of them.
- The 1,331 `follow-up` issues without a defect label are not counted. In a random sample of 110, about 45% were about tests, CI or tooling rather than the kernel. In the 130 `seam` issues not counted, 94 are still open: work that landed on one backend and was owed on another.

| What the report was about | Reports |
|---|---:|
| The kernel or a backend, cause known | **367** |
| A test that was wrong by itself | 154 |
| A gate that couldn't fail, or judged wrongly | 33 |
| CI machines, scripts, worker tooling | 90 |
| Work items filed as defects | 8 |
| Cause never established (117 still open) | **161** |

**The last row is a finding in itself.** One report in five was never explained. 95 of those 161 are labelled `flaky`.

### 2.2 The classes

| Class | Count | What it looks like | Examples |
|---|---:|---|---|
| **A. Two owners or a second path** | **99 (27%)** | The call works for the first process and is ENOSYS in a forked child; two tables disagree about one fact | #1335, #1392, #387, #2847 (second path 72, two owners 27) |
| **B. "Not yet" turned into a failure** | **70 (19%)** | A busy lock becomes EFAULT, ENOMEM, SIGSEGV or a dead run | #1677, #711, #2071, #3250, #4386 |
| **C. Lifetime of processes, threads and saved state** | **48 (13%)** | Exec beside an exiting thread; a saved register set that names a dead address space | #4372, #4373, #1666, #2466, #3249 |
| **D. Lost wake** | **38 (10%)** | The event happened, the sleeper never heard | #4350, #4362, #2800, #4151, #3245 |
| **E. Pages and translations** | **27 (7%)** | A child writes into its parent's page; a stale translation survives | #3121, #1877, #3209, #692, #4243 |
| **F. Plain Linux mistakes** | **26 (7%)** | Wrong errno, wrong order of checks | #146, #4357, #4387, #3330 |
| **G. Fixed tables, small stacks, leaks** | **22 (6%)** | Fork fails after four live children; the kernel heap runs out | #3012, #2835, #1401, #4394 |
| **H. Cost and fairness** | **19 (5%)** | Correct but 30 to 600 times slower; one thread starves another | #2849, #3275, #4356 |
| **I. Locks and data races** | **12 (3%)** | Two locks in two orders; a spinner that can't answer a TLB request | #3224, #3225, #3226, #2955 |
| **J. CPU mechanics** | **6 (2%)** | A missing instruction; a bad segment field | #3818, #253, #4164 |

Class B has three parts: a lock or resource (39), a copy to or from guest memory (21), and an operation interrupted half way (10). Class C is lifecycle order (31) plus stale identity (17).

### 2.3 Four things the counts say

1. **The mix changed when the kernel became split.** I sampled 90 fix commits from May to early October; 70 were about the product. Before August, 13 of 30 were plain Linux mistakes. From August, when tasks moved into carrick's own kernel, it was 6 of 40. The rest had become ownership, lifetime and wake bugs. *(Small sample; it shows direction only.)*
2. **"Flaky" hid real bugs.** 326 reports were labelled `flaky`. The cause is known for 231. In 129 (56%) the test itself was at fault, in 23 (10%) the gate or machine, and in **79 (34%) the kernel really was broken.**
3. **The same few shapes came back.** "A copy that had to wait answered EFAULT, or ended the run" was reported separately for eight sets of calls (#505, #510, #775, #1212, #1677, #2840, #3334, #4374). "Exit, fork and wait meet a reservation" was fixed for `wait4` and `fork` in #2095 and missed for `exit`; the audit then lost 20 of 20 runs to it (#4386). Fixing by site does not converge.
4. **Contention was made fatal on purpose, as a safety measure.** The old rule was that a broken invariant ends the run. Because "busy" and "broken" shared one error type, `map_err(|_| Quarantined)` was easy to write and easy to miss in review (#4386, #2659, #1068).

### 2.4 The audit of 2026-12-22

Six small programs on x86 KVM, main `0c62025caa` (`results.txt`):

| Program | Real Linux | Carrick | Class |
|---|---|---|---|
| `futexsig`: signals against a thread that maps memory and waits on a futex | ok | 10 of 10 ok, but about 13 times fewer rounds | D holds; H |
| `exitfork`: children exit while the parent forks | ok | **0 of 10** | B |
| `subshell`: a child exits while its own child forks | ok | **0 of 10** (8 died, 2 hung) | B |
| `killpgz`: signal a group of zombies | 0 | **ESRCH, 3 of 3** | F |
| `sockclose`: close a socket under a blocked `recv` | EAGAIN after 1.03 s | **hangs, 3 of 3** | C |
| `alarmread`: `alarm` during a blocked read of stdin | not recorded in the audit; EINTR by `signal(7)` | **hangs, 3 of 3** | D |

By my reading, `futexsig` is the one that leans hardest on the shared park primitive. It is also the one that passes.

## 3. The rules

Each rule says what makes the bug impossible, and what still needs a test. Types are sketches in the spirit of `no_std` Rust; the kernel-core design owns the final shapes.

### Rule 1. One table, one entry, one answer (class A)

**Every call from every thread goes through one function, and nothing in a thread says how it was made.**

```rust
/// No `Forward`, no caller class, no backend parameter.
pub fn serve(k: &Kernel, t: &mut Thread, call: Call) -> Step<Reply>;
```

- There is no way to say "someone else should handle this". A call that isn't written yet answers ENOSYS and is counted, the same way for everyone.
- The backend trait has no method that answers a question about a process, thread, wait, signal or mapping. If a backend needs a fact, the kernel passes it in.
- Every fact has one home. A copy is allowed only if it is derived at the point of use and thrown away.

**Test: the four forms.** Every program runs its body as the first process, in a forked child, in a child forked by a second thread, and in an exec'd child, on every backend. `exec_witness.c` on PR #4353 is close to this: root, fork, vfork, and fork from a thread. 72 of the 99 defects were one form or one backend that lagged behind.

### Rule 2. "Not yet" is not an error, and can't become one (class B, 70)

**Three outcomes, three unrelated types, no conversion between them.**

```rust
#[must_use]
pub enum Step<T> {
    Done(T),       // what the guest sees, errno included
    Wait(Watch),   // names everything that can end the wait
}
// `Watch` has no `From`/`Into` for `Errno`, and can't be built without a source.
// A broken invariant is not a value at all: it is `bug!()`, which names the object.
```

- **All waiting comes before any effect.** An operation that touches more than one object reserves everything first, then commits. Commit takes the reservation by value and can neither wait nor fail:

```rust
pub struct Reserved<O: Op>(O::Held);
impl<O: Op> Reserved<O> { pub fn commit(self) -> O::Output { /* infallible */ } }
```

- **A copy to guest memory pins first.** Bytes leave a pipe or socket only into pages that are already present, writable and held. Then a copy can't fail half way, and `fork` can't take the page back in the middle. A fork copies a pinned page at once instead of sharing it.
- **An operation that really is partial keeps its progress in the parked operation,** never in registers. A long `write` is the main case.
- Matches on these types list every variant. A wildcard arm is a build error in the kernel crates.

**Test: say "not yet" everywhere, on purpose.** A test build can make the *n*th place that may wait do so once. Run every small program with n = 1, 2, 3 and so on until it finishes with no injection left. The output must not change. This is one loop in the harness. I expect it would have caught most of these 70, because nearly all needed only a single "busy" at the wrong moment.

### Rule 3. One way to sleep (class D, 38)

**A thread sleeps in one function, which takes every reason to wake.**

```rust
impl<'k> Attempt<'k> {
    pub fn watch(&mut self, s: &'k Source);              // reads its epoch: call BEFORE checking the condition
    pub fn wait(self, until: Option<Deadline>) -> Watch; // the thread's own source is always included
}
```

- The thread's own source covers signals, kill, stop, continue, exec and group exit. The caller cannot leave it out. Leaving it out is #4350, #4360, #4362 and #1137.
- The deadline is an argument of the wait, so a timed wait with no timer armed can't be written (#4151, #426). A requeue moves the whole registration, timer included (#3245).
- A host completion is just another event on a source. There is no second kind of sleep for "waiting on the host".
- Waking returns a `#[must_use]`, non-`Clone` token if a CPU still has to be told. The old one was `Copy`, so it could be lost silently (#3203). Dropping the new one is a `bug!()`.
- Going idle is "check the queue and halt" in one step the machine layer guarantees. Checking and then halting is #2800, reported by at least four different test runs.

**Test 1: nobody sleeps through their event.** Whenever every CPU is idle, the kernel re-checks the condition of each sleeping thread. If one is already true, that is a lost wake, reported by name on the spot. It replaces timeouts as the way we notice hangs.

**Test 2:** model-check this one function, with idle and the inter-CPU kick, exhaustively. It is small enough.

### Rule 4. One lock and one state machine decide life and death (class C, 48)

**Fork, clone, exec, exit, kill, stop and reap of one process are transitions of one state machine under one lock.**

- Some transitions touch several processes: an exit changes its parent, its children and whoever adopts them. That lock is therefore held for the whole family, and only for the short step. It is never held while page tables are copied. The old fork kept its reservation through that copy, and every exit that met it killed the run (#4386).
- Looking up a process or thread by number gives a live reference or "gone". A number is never stored as an identity.
- Exec builds the whole new image first. The step that kills the other threads comes after the last thing that can fail (#3217).
- Saved thread state holds only what user code can see. The address space, the CPU and the kernel stack are looked up when the thread is loaded, never saved. That removes the saved zero address-space number (#1174, #1666) and the return address found in an argument register (#2900).
- An object is freed when its last reference goes. A CPU that is running on it, and a call that is blocked on it, each hold one (#2466, #3249, #3759).

**Test: the pair table.** Two threads, or a parent and child, each do one of {fork, vfork, clone, exec, exit, exit_group, kill, stop, continue, wait}. Every pair, many times, at a sweep of offsets, compared with the results Linux allows. No old test did this in general; `exec_witness.c` does it for exec and found two bugs in that row alone.

### Rule 5. One page table per process, one writer of page entries (class E, 27)

- One function computes a user page entry from the mapping and the page. Fork, protect, fault and exec all call it. Then a child's `mprotect` can't write-enable a page it still shares (#3121).
- Unmapping returns a token that owns the frames. Only finishing the TLB flush on every CPU turns it back into free memory. Rust can't forbid dropping a value, so dropping this one is a `bug!()`.
- A CPU that spins on a lock still answers flush requests. Otherwise it deadlocks with a lock holder who is waiting for that flush (#3226).
- No side tables of "which pages are resident". The old residency table, frame inventory and grant ledger had to agree with the page tables, and didn't.

**Not fully preventable.** The ordering rules of real TLBs and instruction caches need stress on real CPUs. **Tests:** random map, protect, fork and write sequences against a simple model; freed frames filled with a pattern that any late read or write reveals.

### Rule 6. No fixed tables, and nothing left behind (class G, 22)

- Kernel objects come from memory the embedder supplies. A constant that limits processes, threads, pages or waits is allowed only where Linux documents one.
- Running out answers the documented errno, at a point where nothing has been changed.

**Test:** kernel heap after 2N fork-exec-exit rounds equals the heap after N. #4394 leaks for ever and had no test. Kernel stacks have a guard page and a measured depth.

### Rule 7. Locks have an order the compiler knows (class I, 12)

Each lock has a rank in its type, and you can only take a higher one. No lock is held across a sleep, a wait for another CPU, or a copy to guest memory. The stress build also checks this at run time.

### Rule 8. Work is counted, not timed (class H, 19)

Budgets are instructions, exits and wakes per operation. Load doesn't move them. The old note in `overhead_budget.rs` gives the reason: one boot took 112 to 357 ms of CPU time over 14 runs that executed the same instructions within 1%. Fairness needs one stated rule and one test: a woken thread runs within one time slice, whatever its neighbours do (#4356).

This prevents some of the class. It would not have stopped someone from writing a slow path in the first place.

### Rule 9. For the rest, only Linux knows (classes F and J, 32)

**No design rule would have prevented these.** Nobody deduces that `kill(-pgid)` succeeds on a group of zombies, or that `execve("")` is ENOENT. The defence is to run the same program on Linux first, and to run the soft CPU against a real one.

### Rule 10. A machine is a value (test failures, 154, and class A)

**The library has no global state.** Two machines in one process share nothing. 75 of the 154 bad tests failed because tests shared a process-wide pointer, table, lock, directory or descriptor (#3496, #1926, #2884, #4286). The charter's "library first" already requires this; the test suite is its first customer.

### What each rule buys

| | Defects | How it is stopped |
|---|---:|---|
| By type or ownership, if the rule holds | about 255 of 367 | Rules 1, 2, 3, 4 |
| Partly by type, partly by stress and budgets | about 80 | Rules 5, 6, 7, 8 |
| Only by comparison with real Linux or a real CPU | 32 | Rule 9 |

The first row is an upper bound: it assumes nobody finds a way round the types.

## 4. What worked, and is worth keeping as an idea

| Idea | Why keep it | What to change |
|---|---|---|
| **Read the epoch, check, enrol, re-check under the queue lock** (`carrick-sched-core/src/object_wait.rs`, header comment and the epoch checks near lines 1653 and 1697) | The audit's `futexsig` passed 10 of 10 with over 200,000 signals per run. The lost wakes I read were around it: a missing reason to wake, an unarmed timer, a separate host wait | Make it the only way to sleep. The old file is 8,250 lines; most of that is other owners and handoffs |
| **Serving calls inside the guest** | A call needs no exit from the VM at all; `cpl0_syscall_exits.rs` proves it by counting | Nothing. Keep the counting test |
| **`CopyOutcome { Done, Fault, NotYet }`** (`carrick-core/src/user_copy.rs`) | Rule 2 in miniature. It fixed the bug that stopped Go, Python and Node together (#1677) | It came late and covered some copies. Here it is the only copy |
| **Typed numbers** (`NsPid`, `GuestVa`, `LinuxErrno`) | Cheap, and turned a whole kind of mix-up into a build error | Keep them few. `LinuxErrno` existed in two crates |
| **Native Linux as the judge** | Nothing else can find class F bugs reliably | Run natively at test time when the CPU matches; record only for the other one |
| **Programs that judge themselves and refuse to guess** (`fixtures/stop-continue-matrix`) | They exit 97 when the timing they needed didn't happen, instead of giving a wrong verdict | Make 97 a harness convention |
| **Red first, then break it on purpose** | In early December the director counted about half of the serious review findings as tests that couldn't fail | One deliberate break per new test, in the pull request. No scripts kept afterwards (`scripts/mutants` has 92 entries) |
| **Recorded schedules** (`kernel-example`, `futex-wake-exit-seed637.json`) | A race became a file that replays | Do it for the whole machine on the soft CPU, not for scripts beside it |
| **A dump of all kernel state when stuck** (`--stall-report`) | It led straight to the causes of #4151 and #4164 | Have it from the first week |
| **Loom on small pieces** | Good for one lock or one queue | Only there. Separate models of whole protocols (`carrick-model`, 21,600 lines) can drift from the code; I searched the issues and found none that credits one with a bug on main |

## 5. What the process taught us

### 5.1 Where the time went

| | Measured |
|---|---|
| Merged pull requests since 2026-10-04 | 1,327. By title, 790 product, 387 process and tooling (29%), 95 tests, 55 docs. More than half (725) are fixes |
| Pull requests closed without merging | 359, with 1.97 million changed lines, against 2.18 million merged. In a sample of 50, about 3 in 10 had landed another way; about half were parked or superseded |
| CI, 2026-11-22 to 12-22 | About **15,400 job-hours for 501 merged pull requests: roughly 31 each** (from 120 sampled runs; the pull-request part is ±12%) |
| Share of a pull-request run that boots a guest | About **18%**. The largest single job lists tests (22 of 213 minutes) |
| Time for a green pull-request run | Median 17 minutes in October, **52 in December** |
| Pull-request runs in December | 14% green, 27% red, 58% cancelled |
| Hardware runs on `main` in December | **82 of 285 green**, partly because the gate itself was stuck for a week |
| Merge-queue signed gate in December | 155 passed, 167 failed |
| Review | In 70 large product changes, 1 in 4 mention a third round or later. The worst reached rounds 24 (#4168) and 31 (#1863) |

**What the numbers mean:**

- **Gates that compare with a red baseline stop working.** "Only new failures block" let `main` stay red. `mkdir` and `stat` failed in real programs for at least five days, with 21 of 23 smoke suites red, until a person noticed. The only CI job that ran real programs had failed to build since the day it was added, so it never counted as new (#1335, #1336). The KVM lane ran zero tests for four days and the job stayed green (#1794). For a week in December the KVM gate could not judge any commit (#4257).
- **Ledgers grew faster than they protected.** One authority file is 36,601 lines. There are 229 files declaring retired tests and 12,000 lines of contract files, full of notes that a change left them unchanged. The tool that checks all this (`carrick-xtask`) is 147,000 lines.
- **Migration kept both owners alive.** In the executor programme, backend code grew from 233,000 to 246,000 lines while shared code went from 19,000 to 19,700 (#231, 12-17). Seam issues opened at 10 a week and closed at 1 (#3948).
- **Big changes don't converge.** #4145 put fork, copy-on-write and exec in one change, 20,000 changed lines at the end. Review found 9 serious problems, then 11 in the next round, and it was split up (director's notes, 12-21).
- **Tests asserted what was missing.** Several tests demanded ENOSYS, so they went red when someone implemented the call (#2165, #2676, #2677).
- **Scouting paid best.** #4352 opened at 05:34; by 11:47 it had nine new defects, before anyone built on that code.

### 5.2 Rules for this branch, from the first commit

1. **`next` is always green.** There is no list of known failures, no baseline and no "new failures only". Red means everyone stops.
2. **A test that changes its verdict is a stop.** If the kernel is at fault, it is the next thing fixed. If the test is at fault, it is fixed or deleted the same day.
3. **The native run comes first.** A test that has never run on real Linux can't be merged.
4. **One mechanism per pull request,** with the program it makes pass. If a second review round finds new serious problems, stop and redesign.
5. **No test asserts a gap.** Unwritten calls are counted; the count is a number on a page.
6. **No check reads source text, line numbers or file lists.** If a rule can't be a type, a lint that already exists, or a running test, it is not a rule.
7. **No wall-clock verdicts.** Time comes from the embedder. A hang is found by rule 3's check, with one generous outer limit that only protects the machine.
8. **Evidence is the CI run.** No reports, receipts or logs in the repository. The old `docs/` is 1.3 million lines.

### 5.3 The test loop

| Loop | What runs | Budget | When |
|---|---|---|---|
| **1. Core** | Kernel crates as ordinary Rust tests on the host, plus the model check of the sleep function | 60 s | Every save |
| **2. Ladder, soft** | All of section 6 on the soft CPU for both instruction sets, many machines in one process, with "not yet" injection | 3 min on a laptop | Before every push |
| **3. Ladder, hardware** | The same binary and the same programs on KVM x86-64 and on arm64 hardware | 5 min | Every pull request |
| **4. Soak** | The ten scenarios with random schedules and twice as many runnable threads as CPUs, for a fixed time | 30 min | Nightly, and on any change to sleep, lifecycle or memory code. Zero failures allowed |

These budgets are targets I'm proposing, not measurements. They look reachable: the audit's `hello` took 0.1 s including container start.

**CI is four jobs:** format and lint, core, ladder on x86-64 (soft and KVM), ladder on arm64 (soft and hardware). A pull request that takes more than ten minutes is itself a defect. Every run includes one program that must fail and a list of programs that must have run, so a gate that measures nothing goes red.

**Drop, and don't bring back:** receipts and baselines; authority, neutral-debt and copy-out ledgers; contract files; retired-test declarations; the signed-gate queue; stacked pull requests; builds for FreeBSD, NetBSD and macOS on every pull request; coverage of 2,136 external suites as a goal before the first proof. macOS still needs a signed binary to run; that is one step in one script.

### 5.4 The harness we need on day one

- `Machine::new(..).run(elf, args)` returns output, status, instruction count, host crossings and, if stuck, what each thread is waiting for.
- Standard input is always chosen by the test: empty, a pipe or a terminal. Inherited stdin and leaked descriptors spoiled comparisons many times (#2965, #3134, #2550, #3373).
- The same program runs natively just before, on the same machine, when the CPU matches.
- Four forms (rule 1), "not yet" injection (rule 2), the idle check (rule 3).
- **On the soft CPU, a seed decides which virtual CPU runs next, and for how many instructions.** Any failure prints its seed, and the seed replays it exactly. This is the most valuable thing the soft CPU can give us. Its limit is that it can't show memory-ordering or real TLB bugs, so loop 4 on hardware stays.

## 6. The day-one test list, as a ladder

**How to read it.** *Live* means the old test already runs the program natively on that CPU just before. *Recorded* means a stored result exists. *Docker* means a stored result captured through Docker for x86-64; the old rules warn about emulated captures, so record it again. *None* means it must be recorded. Everything is a static ELF unless the row says otherwise. Paths are under `crates/carrick-cli/tests/fixtures/` or `conformance-probes/src/bin/` (*probe*).

Programs named `x86_*.c` have x86-64 calls written inline. In the ones I opened, only the call and clone stubs are specific, so an arm64 version should be a small header. `exec_witness.c` shows the pattern.

| # | Program | What it proves | x86-64 | arm64 | Extra needs |
|---:|---|---|---|---|---|
| | **Rung 0: it starts** | | | | |
| **1** | `x86_hello.S`, `a64_hello.S` | One write, one exit. **The first program that should ever run** | fixed text | live | none |
| 2 | `x86_glibc_hello.c`, and a musl build | C library start-up, TLS, `brk` | live | none | none |
| | **Rung 1: one process, its memory** | | | | |
| 3 | probes `syscallregpreserve`, `brkheapgrow`, `mmapcluster` | Registers survive a call; heap and mappings | none | recorded | none |
| | **Rung 2: fork and wait** | | | | |
| 4 | probes `forkcow`, `forksnapshot`, `waitidspec`, `waitpgid` | Copy on write, exit status | recorded or Docker; `forksnapshot` none | recorded | none |
| 5 | `fork_untouched_anon.c` | Pages nobody touched before the fork | live | none stored; judges itself | none |
| 6 | probe `waitexitstorm` | Fork, exit, wait, in a loop | none | none | none |
| | **Rung 3: pipes and exec** | | | | |
| 7 | probes `blockingpipewrite`, `pipelargewrite`, `execpipe`, `closedstdio`, `dupclosestdin` | The parts of a pipeline | mixed; `pipelargewrite` none | recorded | stdin control |
| 8 | `exec_witness.c` (PR #4353): `plain`, `fail`, `cloexec`, `args_40k`, `big_args`, `chain`, `regs` | Exec without races, in all forms | recorded, all 148 rows ok | first 40 rows ok; record the rest | two small files |
| 9 | `host_write_faults.c` | Short counts when part of a buffer is unmapped | live | judges itself | one file |
| | **Rung 4: threads, futexes, several CPUs** | | | | |
| 10 | `x86_topology_threads.c` | Every CPU runs user code at the same time | live | none | CPU count |
| 11 | probes `threadspawn`, `threadbarrier`, `threadrecycle`, `manythreads` | More threads than CPUs, all blocked | Docker; `manythreads` none | recorded; `manythreads` none | none |
| 12 | probes `futexpingpong`, `futexwakeexact`, `futexforkrequeue`; `shared_futex_two_proc.c`; `x86_futex_bucket_hammer.c` | Wake counts, shared and private keys, one crowded bucket | live for the two C files; probes none | probes recorded | one file |
| 13 | `x86_threads_first_touch.c`, `x86_private_map_sibling_fault.c`, probe `tlbibroadcast` | Faults and unmaps beside running threads | first live; second judges itself; probe none | probe recorded | none |
| | **Rung 5: signals and time** | | | | |
| 14 | probes `sigreenter`, `xthreadsig`, `sigsuspendxthread`, `waitrestart`, `rtsigqueueinfo` | Handlers, masks, restart | two recorded, three Docker | recorded | none |
| 15 | `x86_signal_untouched_altstack_threads.c`, probe `preemptsigstorm` | What Go does to itself all day | live; probe none | probe recorded | none |
| 16 | audit `w.c futexsig` | Signals against futex and `mmap` | ran natively in the audit | none | none |
| 17 | audit `w.c alarmread`, `x86_itimer_alarm_pause.c` | A timer ends a wait on the host | `alarmread` none | none | a pipe that stays silent |
| | **Rung 6: death and replacement** | | | | |
| 18 | probes `exitgroupthreads`, `exitgroupmainthreads`; `x86_exit_group_beside_sleepers.c`; `x86_fault_death_beside_faulting_siblings.c` | A whole process ends, whatever its threads are doing | live or Docker | probes recorded | none |
| 19 | audit `w.c exitfork`, `subshell`, `killpgz` | Exit beside fork; zombies in a group | ran natively in the audit | none | none |
| 20 | `exec_witness.c`, all rows | Exec against everything | recorded | partly recorded | one parked stdin |
| 21 | probes `vforkvmshare`, `vforkexecthread`, `forkexecstorm`; `x86_vfork_lender_exits.c`; `x86_threads_vfork_exec.c` with `READERS` and `CLOSERS` | vfork from threaded programs | live for the C files | probes recorded | a file to read |
| 22 | `group_stop_threads.c` and `fixtures/stop-continue-matrix` (66 rows) | Stop, continue and kill of a threaded group | live; matrix via Docker, marked provisional | matrix recorded natively, 3 identical runs | `/proc/<pid>/task` for the matrix |
| | **Rung 7: the host's files and sockets** | | | | |
| 23 | audit `w.c sockclose`, `x86_child_socket_wake.c`, `x86_mixed_select.c`, probe `sotimeo` | Waiting on a socket and a pipe together; close under a wait | live, or run in the audit | probe recorded | loopback network |
| | **Rung 8: first proof, part one** | | | | |
| 24 | The ten scenarios of section 7 and the new races below, together, with twice as many threads as CPUs | Threaded process stress | **new** | **new** | seeds, soak loop |
| | **Rung 9: first proof, part two** | | | | |
| 25 | A static BusyBox `sh`: a pipeline, `$(…)`, a here-document loop, redirect then run, `cd` then run, `&` and `wait` | Each line was once broken (#1346, #1507, #1399, #1410, #1392, #1398) | none | none | small file tree |
| 26 | probes `ptypair`, `ptyjobcontrol`, `sigstopjobcontrol` | Terminal, Ctrl-C, Ctrl-Z, background jobs | `ptypair` Docker, others none | recorded | a terminal |
| 27 | Distribution image: `dash`, coreutils, `find`, `sort`, `tar`; rename and chmod a file from the image | Dynamic linking and the layered file system (#3590, #3963) | none | none | **image** |
| 28 | Install a package from a local file | The package tool, without a network | none | none | **image** |
| 29 | `apt-get update`, install `git` and `gcc`, compile and run (old row `shell`) | The full first proof | run beside | run beside | **image, network** |

BusyBox, coreutils and LTP are copyleft. We only run their binaries and never read their source.

**Before rung 2 is built, record every missing native result.** Use one x86-64 and one arm64 Linux machine, three runs per program, and keep the hash of the binary with the result. Where runs differ, the program must judge itself.

### Races with no test today

| | Race | Why it matters |
|---|---|---|
| N1 | Every kind of signal source (sibling, child's exit, alarm, terminal, host) against every kind of wait (pipe, futex, sleep, `wait4`, poll, socket, stdin) | One table covers #4350, #4360, #4362, #4366 and the audit's `alarmread` |
| N2 | Two threads in `wait4` while two children exit at once | #2071 |
| N3 | A futex requeue as the waiter's timer fires | #3245, read from the code, never reproduced |
| N4 | A wake arriving as the last CPU goes idle | #2800; the kernel must own a test that aims at that gap |
| N5 | A socket `recv` or a full-pipe `write` while another thread forks | #4382, #4393 |
| N6 | Fork, exec and exit N and 2N times: same kernel memory | #4394 |
| N7 | A frame freed by one process and reused by another, with old translations still live | #692 and #2464 were found by reading only |
| N8 | `clone` in one thread as another calls exec or `exit_group` | Rows exist for exec only |
| N9 | A process number reused between looking it up and signalling it | #2068 is the near miss |
| N10 | `setpgid` and `tcsetpgrp` while the pipeline's processes start and the user presses Ctrl-C | A real shell does it on every command |
| N11 | A host completion that arrives after its thread was killed, or after the process exec'd | #4264; new risk in an asynchronous host interface |
| N12 | `close` against `epoll_wait` and `poll` on the same descriptor | Same family as the audit's `sockclose` |

## 7. The ten hardest scenarios

The kernel core has to survive each of these. *Allowed* lists every result Linux may give; anything else is a bug. "Never" includes "hang". The results come from the manual pages (`signal(7)`, `futex(2)`, `execve(2)`, `vfork(2)`, `close(2)`, `wait(2)`, `pipe(7)`) and from native runs where I say so.

### S1. A process exits while a relative forks
1. A starts B. B starts C. C is inside `fork`, making D, with its page tables half copied.
2. B calls `exit_group(0)`. Its exit has to move C to a new parent.
3. A is blocked in `waitpid(B)`.

**Variant:** the parent ignores `SIGCHLD` and forks in a loop while earlier children exit.

**Allowed:** A gets B's status 0. C's fork succeeds, and C's parent is now the namespace's process 1 or the nearest subreaper. D's parent is C. In the variant, every fork succeeds, or answers EAGAIN at a documented limit, and a final `wait` gives ECHILD.
**Old result:** 20 of 20 runs died or hung (#4386; run natively, ok). **Test:** `w.c subshell`, `exitfork`.

### S2. Exec meets a sibling that is dying, killing or also exec'ing
1. L is the first thread, T another thread of the same process. T, or L, calls `execve`.
2. At the moment exec closes the process to other threads, one of these happens:
   (a) the other thread is inside its own `exit`; (b) it has just finished it; (c) it calls `exit_group(7)`; (d) it calls `execve` as well; (e) another process sends SIGKILL.

**Allowed:** (a), (b) the new program runs as the only thread, with the process's old number. The parent sees no event. (c) The new program, or status 7. (d) Exactly one new program, once. (e) The parent sees death by signal 9, at any point. A thread blocked anywhere ends; none survives into the new program.
**Old result:** (a) hung in 8 of 45 runs (#4372); (b) SIGSEGV in 13 of 275 (#4373); (e) hung or killed the run (#4358). Natively, 30 runs of 2,000 rounds of (a) and (b) had none. **Test:** `exec_witness.c`.

### S3. A signal lands between the last check and the sleep
1. T has checked its condition and found nothing. It is about to sleep.
2. On another CPU, a signal with a handler is sent to T.
3. T sleeps. Nothing else will ever happen to it.

Repeat for every pair in table N1.

**Allowed:** the handler runs promptly, every time. Then `read` on a pipe, `wait4` and futex waits without a time restart under `SA_RESTART`, or else return EINTR. A futex wait with a time returns EINTR always, although signal(7) says otherwise: `stopmatrix` asked. `poll`, `epoll_wait`, `sigsuspend`, sleeps, and `recv` with a receive timeout return EINTR always. An ignored signal wakes nobody.
**Old result:** never woke a thread waiting on the host (#4350, #4359), nor a parent whose child had exited (#4362). **Test:** N1.

### S4. The last CPU goes idle as work arrives
1. CPU 0 finds its queue empty and decides to halt.
2. CPU 1 puts thread T on that queue and sends the kick.
3. The kick arrives before the halt.
4. No timer is armed.

**Variant:** the queued thread may run only on CPU 0. **Variant:** the machine is being stopped at the same moment.

**Allowed:** T runs at once, not at some later interrupt. A machine told to stop, stops.
**Old result:** 4 hangs in 40 (#2800); idle CPUs held up shutdown for ever (#978). **Test:** N4, and the model check.

### S5. Futex: requeue, timeout and wake, across two processes
1. Process P and its child Q map one shared page at different addresses.
2. W in P waits on word A with a deadline.
3. Q moves one waiter from A to B at the moment the deadline fires.
4. A third thread wakes one waiter on B.

**Allowed:** W returns once: 0, or ETIMEDOUT not before its deadline. The deadline still applies after the move. If W timed out, the wake on B reports 0. In this closed test, the sum of all wake counts equals the number of waiters that returned 0. A wake on A after the move doesn't reach W. The same words waited on as private don't match.
**Old result:** the move could drop the only timeout (#3245, from reading). **Test:** N3, `shared_futex_two_proc.c`.

### S6. The kernel is copying as another thread forks
1. T1 is blocked in `read(pipe, buf, 64 KiB)`, or in `write` of 256 KiB, with part already moved.
2. T2 forks. Every private page, `buf` included, becomes shared and read-only.
3. Data arrives; T1's copy continues.
4. The child reads `buf`, then writes to it.

**Variants:** the source is a socket, whose bytes can't be put back. A third thread unmaps the end of `buf`.

**Allowed:** T1 gets the right byte count and the right bytes, each exactly once. A blocking `write` with no signal returns the full count. The child never sees bytes that arrived after the fork. T1 never sees the child's writes. With the unmap: a short count or EFAULT, and no bytes counted that weren't delivered.
**Old result:** the run died in 3 of 10 (#4374); a short write (#4393); lost bytes (#4382, from reading). **Test:** N5.

### S7. Memory changes under running threads
1. T1, on CPU 1, adds one to a counter in page P for ever. It makes no system calls.
2. T2, on CPU 0, forks. The child stays alive.
3. T3 sets P read-only, then writable, then unmaps it and maps other memory there.
4. The freed frame goes to an unrelated process straight away.
5. Meanwhile one CPU is spinning with interrupts off on a lock whose holder is waiting for that CPU's flush.

**Allowed:** T1 loses no increment. The child sees one frozen value. While P is read-only, T1 gets SIGSEGV with `SEGV_ACCERR` and P's address, never `SEGV_MAPERR`; its handler can repair the page and go on. When `munmap` returns, no CPU can read or write the old frame. The CPUs in step 5 do not deadlock.
**Old result:** a child wrote into its parent's page (#3121); lost write permission in Go (#3393); a sibling ran stale code (#4243); a lost flush (#692) and the deadlock (#3226), both from reading. **Test:** rung 4, N7.

### S8. Close under a blocked call, then reuse the number
1. T1 is blocked in `recv(5)` with a one-second receive timeout.
2. T2 calls `close(5)`, then `open`, and gets 5 again.
3. (a) Data arrives on the old socket; or (b) nothing does; or (c) the process is killed while the host is still finishing the receive.

**Allowed:** (a) T1 gets that data. (b) T1 gets EAGAIN after one second (native: 1.03 s). It never touches the new file 5. The peer sees the socket close only after T1's call returns (this follows from `close(2)`; record it natively). (c) The process is reaped at once, and the late result from the host changes nothing, least of all a new program's memory.
**Old result:** T1 slept for ever, past its own timeout (#4388). **Test:** `w.c sockclose`, N11, N12.

### S9. vfork from a busy threaded program
1. T1 calls vfork. The child runs on the same memory. T1 sleeps.
2. T2 and T3 keep mapping, unmapping and reading files into fresh pages. T4 does the same vfork at the same time.
3. The child (a) execs, (b) fails to exec and calls `_exit(127)`, or (c) is killed.
4. **Variant:** T2 calls `exit_group(5)` while T1 is asleep.

**Allowed:** only T1 stops; the others run. T1 wakes as soon as the child execs or dies, with the child's number. What the child stored before that is visible to T1. (b) Status 127. (c) Death by signal. In the variant the process ends with 5, T1 included. The child lives on under a new parent, and the shared memory lives as long as the child uses it.
**Old result:** an exit killed the run (#4378); shells couldn't start pipelines (#3589); one shape ran about 600 times slower than Linux (#3275). **Test:** rows 21.

### S10. Stop, continue and kill a group while its parent waits
1. Process P has three threads: one in a futex wait with a deadline, one computing, one in a pipe read.
2. The shell sends SIGSTOP. Two of the shell's threads are in `waitpid` for any child, asking for stops and continues too.
3. After the stop is reported, the shell waits past the futex deadline.
4. It sends (a) SIGCONT, or (b) SIGKILL with no SIGCONT. In (b) a sibling of P exits at the same moment.

**Allowed:** the stop is reported once, to one waiter. After that report no thread of P runs user code. (a) The continue is reported once; the pipe read resumes without EINTR; the futex wait returns ETIMEDOUT. (b) P dies without being continued. The two waiters get one child each, never the same one, and a third wait gives ECHILD. One or two SIGCHLD handlers run, because ordinary signals merge.
**Old result:** a second waiter got EAGAIN (#2071); kernel-side stops weren't finished for native processes (#4261). **Test:** `group_stop_threads.c`, the stop-continue matrix, N2.

## 8. What I need from the other designs

| From | Contract |
|---|---|
| **Kernel core** | `Step`, `Watch` and `Reserved`, or something as strict. One sleep function. A read-only walk over sleeping threads that can re-check each condition while every CPU is idle. A hook at each place that may answer "not yet" |
| **Machine layer** | "Halt unless kicked" as one step. A kick that is never lost. An instruction count on every backend, or an honest "not available". On the soft CPU: a seeded choice of which CPU runs and for how long, on one host thread |
| **Host interface** | Destination memory is pinned before bytes are taken from the host. Every request finishes exactly once, including when cancelled. A completion names its request, never a thread, descriptor or address. Clock and randomness are supplied, so tests can fix them |
| **Reuse** | Import the programs in section 6 with their native results and nothing around them. The old tests also check carrier internals; leave that behind |

## 9. Choices, and what would change my mind

| Choice | Rejected | What would change it |
|---|---|---|
| Whole programs compared with Linux as the main proof | Many unit tests of kernel internals. The old tree had 250 x86 program rows as well, but most checked one repaired defect | If finding the cause of a failed program regularly takes longer than an hour |
| Seeded schedules on the soft CPU to find races | Separate models of each protocol, and loom for everything | If known old races don't appear within minutes of seeds |
| No baseline of known failures | Compare with `main`, block only new failures | Nothing I can foresee. This one did the most damage |
| Record x86-64 results again | Trust the Docker captures | If their provenance shows a native x86-64 host |

### The three riskiest guesses

1. **Seeded schedules will find real races quickly.** *Prototype:* the soft CPU with two virtual CPUs and a toy kernel of a queue, sleep, wake and idle, with #2800 and #4372 put back in. Measure seeds per minute until each shows. About 600 lines on top of an imported CPU. If it needs more than about 100,000 seeds, we need directed schedules instead.
2. **"Not yet" injection stays cheap enough to run before every push.** The number of runs grows with the length of each program. *Prototype:* the pipe and fork slice with injection on; count the waits in rows 1 to 9. About 200 lines in the harness. If it is too slow, inject at a sampled set of places per push and at all of them nightly.
3. **arm64 hardware can be tested on every pull request in five minutes.** Hosted arm64 machines ran the old soft and process tests, but I found no hosted arm64 job that used hardware virtualization; that evidence came from Macs with a signed binary. *Prototype:* one Mac that signs the test binary itself and runs rows 1 to 10. About 100 lines of script and one machine. If it isn't reliable, arm64 hardware moves to the nightly loop and the soft CPU carries pull requests.

## 10. Where I question the charter

I designed within it. These are for the owner.

1. **"Most of the hard bugs lived on that boundary" is about half true.** I measure 49%, counting generously. One owner is the right first decision, but it is not enough by itself. The charter's guard list should also carry rule 2 ("not yet" can't become an error) and rule 4 (one state machine for life and death), because those two classes are 118 defects, about a third. By my reading 65 of them never touched the boundary, so one owner would not have removed them.
2. **"A package install" should mean a local package first.** The network version adds DNS, TCP, TLS and a correct clock. I put it last on the ladder, as the final step of the first proof.
3. **"A hardware backend on arm64" means a Mac, or an arm64 Linux machine we own.** The owner should decide which one before the machine layer is built, because loop 3 depends on it.

## Appendix: the classified reports

One line per class, so that anyone can check or recount. Section 2.1 says how far to trust it.

<details><summary>A, second path or missing route (72)</summary>

#143, #149, #285, #291, #392, #491, #508, #594, #703, #735, #759, #1075, #1100, #1221, #1289, #1335, #1338, #1346, #1353, #1410, #1504, #1505, #1506, #1507, #1530, #1663, #1791, #1807, #1808, #1846, #2018, #2028, #2033, #2067, #2142, #2206, #2361, #2566, #2588, #2628, #2700, #2735, #2807, #2808, #2848, #2986, #3152, #3173, #3174, #3176, #3177, #3178, #3294, #3305, #3352, #3363, #3389, #3408, #3545, #3549, #3551, #3552, #3559, #3561, #3566, #3590, #3963, #4238, #4264, #4275, #4324, #4389

</details>

<details><summary>A, two owners of one fact (27)</summary>

#142, #147, #148, #325, #387, #395, #399, #406, #427, #441, #501, #641, #714, #1392, #1503, #1901, #2678, #2697, #2847, #2925, #2976, #3289, #3291, #3550, #3555, #3684, #3800

</details>

<details><summary>B, a lock or resource "not yet" (39)</summary>

#233, #411, #890, #1008, #1009, #1022, #1062, #1068, #1069, #1103, #1104, #1184, #1369, #1478, #1575, #1662, #1692, #2066, #2070, #2071, #2295, #2659, #2941, #2962, #3046, #3157, #3191, #3205, #3250, #3259, #3260, #3286, #3290, #3438, #3543, #3589, #4174, #4378, #4386

</details>

<details><summary>B, a guest-memory copy "not yet" (21)</summary>

#505, #510, #708, #711, #775, #1212, #1670, #1677, #2300, #2359, #2701, #2840, #2997, #3004, #3085, #3193, #3304, #3334, #4280, #4281, #4374

</details>

<details><summary>B, partial progress lost or repeated (10)</summary>

#1124, #1881, #2851, #3332, #3345, #3519, #3556, #3615, #4382, #4393

</details>

<details><summary>C, lifecycle order (31)</summary>

#294, #295, #349, #432, #465, #476, #518, #755, #1123, #1129, #1446, #1838, #2068, #2086, #2466, #2467, #2532, #2739, #2932, #3217, #3247, #3249, #3355, #3433, #3435, #3616, #3759, #4198, #4358, #4373, #4388

</details>

<details><summary>C, stale identity or saved state (17)</summary>

#1174, #1405, #1502, #1666, #1669, #1742, #2109, #2445, #2458, #2820, #2832, #2890, #2900, #2924, #2996, #3372, #3654

</details>

<details><summary>D, lost wake (38)</summary>

#425, #426, #469, #803, #847, #978, #1071, #1137, #2282, #2332, #2800, #3081, #3175, #3203, #3208, #3245, #3258, #3350, #3380, #3390, #3563, #3778, #3872, #3984, #4151, #4167, #4208, #4221, #4223, #4226, #4350, #4359, #4360, #4361, #4362, #4366, #4372, #4380

</details>

<details><summary>E, pages and translations (27)</summary>

#445, #692, #884, #1107, #1206, #1522, #1801, #1877, #2150, #2464, #2923, #3121, #3153, #3209, #3299, #3312, #3393, #3415, #3515, #3725, #4240, #4242, #4243, #4317, #4339, #4348, #4355

</details>

<details><summary>F, plain Linux or logic mistake (26)</summary>

#146, #286, #428, #430, #731, #1152, #1398, #1752, #1827, #1852, #2463, #2490, #2491, #2794, #2979, #3141, #3257, #3321, #3330, #3339, #3410, #3553, #4153, #4303, #4357, #4387

</details>

<details><summary>G, fixed capacity, stacks, leaks (22)</summary>

#279, #622, #705, #710, #1337, #1401, #1568, #2135, #2465, #2716, #2722, #2813, #2835, #3005, #3012, #3017, #3216, #3336, #3356, #3623, #4114, #4394

</details>

<details><summary>H, cost and fairness (19)</summary>

#1102, #1106, #1845, #2802, #2849, #3084, #3275, #3546, #3548, #3560, #3609, #3633, #3799, #3828, #3911, #4113, #4171, #4189, #4356

</details>

<details><summary>I, locks and data races (12)</summary>

#429, #431, #569, #653, #1153, #2955, #3224, #3225, #3226, #4007, #4027, #4233

</details>

<details><summary>J, CPU mechanics (6)</summary>

#253, #258, #3453, #3506, #3818, #4164

</details>

<details><summary>Tests: shared state or environment (75)</summary>

#141, #268, #274, #280, #336, #340, #344, #345, #504, #511, #619, #658, #659, #661, #734, #750, #812, #814, #863, #929, #963, #981, #1045, #1055, #1085, #1115, #1180, #1188, #1200, #1208, #1299, #1331, #1417, #1682, #1814, #1926, #2012, #2023, #2105, #2162, #2382, #2384, #2427, #2550, #2822, #2852, #2884, #2886, #2931, #2965, #3134, #3253, #3254, #3278, #3282, #3300, #3373, #3374, #3482, #3496, #3605, #3674, #3752, #3769, #3847, #3857, #4012, #4063, #4093, #4094, #4177, #4286, #4294, #4305, #4349

</details>

<details><summary>Tests: wall clock or assumed scheduling (53)</summary>

#262, #263, #334, #456, #483, #543, #632, #695, #706, #719, #721, #736, #795, #805, #834, #845, #864, #1048, #1681, #1995, #2227, #2283, #2370, #2399, #2400, #2423, #2434, #2436, #2437, #2443, #2484, #2559, #2640, #2658, #2970, #3024, #3032, #3136, #3237, #3248, #3399, #3456, #3463, #3508, #3520, #3638, #3728, #3746, #3970, #3982, #4061, #4097, #4377

</details>

<details><summary>Tests: wrong or stale expectation (26)</summary>

#236, #314, #405, #409, #1105, #1282, #1311, #1319, #2165, #2597, #2670, #2676, #2677, #3377, #3430, #3532, #3618, #3810, #3915, #3919, #3974, #4117, #4245, #4338, #4344, #4363

</details>

<details><summary>Gates that could not fail or misjudged (33)</summary>

#339, #352, #353, #354, #355, #385, #388, #396, #424, #573, #575, #720, #1269, #1313, #1336, #1371, #1400, #1794, #1860, #1884, #1941, #2059, #2196, #2231, #2475, #2574, #2745, #2817, #2818, #3599, #3802, #4257, #4260

</details>

<details><summary>CI, machines, tooling (90)</summary>

#249, #256, #297, #313, #333, #342, #348, #404, #408, #437, #440, #446, #457, #458, #479, #485, #531, #595, #620, #627, #628, #742, #747, #762, #769, #819, #821, #838, #897, #899, #984, #1000, #1002, #1126, #1127, #1143, #1264, #1265, #1271, #1283, #1286, #1292, #1306, #1370, #1376, #1381, #1406, #1414, #1424, #1443, #1461, #1464, #1552, #1558, #1562, #1608, #1618, #1636, #1746, #1766, #1810, #1813, #1820, #1821, #1932, #1942, #1948, #1982, #1983, #1991, #2025, #2055, #2151, #2161, #2212, #2274, #2302, #2368, #2403, #2405, #3168, #3172, #3419, #3705, #3733, #3777, #3823, #3824, #3891, #3910

</details>

<details><summary>Work items (8)</summary>

#1480, #1482, #1483, #1484, #1509, #1678, #1933, #3585

</details>

<details><summary>Cause never established (161)</summary>

#207, #232, #299, #302, #315, #423, #434, #439, #459, #463, #464, #466, #494, #567, #589, #713, #740, #840, #841, #844, #887, #898, #955, #957, #1053, #1101, #1108, #1109, #1141, #1213, #1224, #1254, #1279, #1280, #1290, #1293, #1307, #1308, #1309, #1310, #1324, #1325, #1326, #1327, #1328, #1399, #1447, #1467, #1553, #1554, #1556, #1559, #1572, #1576, #1578, #1580, #1668, #1671, #1733, #1741, #1848, #1854, #1857, #1862, #1898, #1958, #1971, #1974, #2000, #2011, #2019, #2034, #2082, #2124, #2141, #2170, #2202, #2276, #2288, #2306, #2307, #2314, #2337, #2345, #2388, #2398, #2420, #2421, #2543, #2648, #2668, #2702, #2704, #2705, #2719, #2733, #2764, #2771, #2792, #2842, #2858, #2862, #2877, #2927, #2928, #2938, #2961, #2966, #2990, #2994, #3002, #3009, #3034, #3043, #3130, #3179, #3241, #3279, #3326, #3346, #3370, #3426, #3478, #3497, #3541, #3542, #3544, #3554, #3557, #3564, #3567, #3610, #3619, #3622, #3653, #3715, #3724, #3773, #3806, #3862, #3867, #3869, #3893, #3909, #3929, #3977, #4009, #4022, #4025, #4072, #4127, #4161, #4183, #4195, #4197, #4207, #4212, #4244, #4249, #4331, #4343

</details>

<details><summary>Counted as crossing the host and guest-kernel boundary, besides class A (82)</summary>

#425, #445, #465, #505, #510, #708, #711, #755, #803, #884, #890, #978, #1009, #1068, #1103, #1104, #1129, #1174, #1184, #1212, #1369, #1502, #1522, #1575, #1666, #1677, #1692, #1801, #1838, #2066, #2109, #2150, #2300, #2359, #2445, #2458, #2532, #2659, #2739, #2820, #2832, #2840, #2890, #2923, #2932, #2941, #2962, #2996, #2997, #3085, #3157, #3208, #3247, #3249, #3258, #3259, #3299, #3312, #3372, #3380, #3390, #3415, #3616, #3654, #3725, #3759, #3872, #4174, #4208, #4223, #4240, #4280, #4281, #4317, #4348, #4350, #4359, #4360, #4361, #4366, #4378, #4380

</details>
