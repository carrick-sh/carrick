# Building slice 2: children

**The plan for slice 2. The owner decided its four open questions on 2026-12-23** (end of section 4). The rules for every piece are in `SLICES.md`. "D4.5" is section 4.5 of `DESIGN.md`. Where section 4 says "my recommendation", that is what we build, until a piece shows that it is wrong.

**What I looked at.** `next` at `66fec88514`; the first line of output (T6) at `b8f749c88f`; kills (1.2b) at `da7f9ccbfa`; the payload (1.5c) at `1572cb99b7`; the fake CPU's page tables (1.1c) at `e1b898c9b8`; the sorted Linux test programs (#4466) at `2845667135`.

**How far to trust a statement.** *(code)* means that I read it in the code at those commits. *(inferred)* means that I concluded it and nobody has tried it. *(record)* means that I have no source for what Linux does, so real Linux has to be asked before the code is written. Linux behaviour comes from the man page named beside it. **I built nothing, so no signature here has been compiled.** That is what piece F0 is for.

## 1. What will work

**Ordinary static Linux programs start, fork, talk through pipes, kill each other and wait for each other, on KVM and on a Mac.** The program that proves it is `storm`: a parent forks 2,000 children while earlier ones are still exiting. Some of those children fork again and exit first, so process 1 inherits what they leave. Each child sends a line through a pipe, some are killed, and the parent collects every status. The output is the same as on real Linux. Afterwards the kernel has exactly as much in use as after 1,000 children.

A child can also run another program. The design first had that in slice 3, and the owner moved it here.

## 2. A thin version first

**The program.** `first_child` is one Rust file without a library, like slice 1's `hello`. It writes 1 into a page and forks. The child writes 2 into the same page, prints it, and ends with 7. The parent waits, prints its own 1 and the child's 7, and ends with 0. That one program needs a second process, a page that two processes share until one writes, and a wait.

**The path.** The program calls `clone(SIGCHLD)`. The kernel copies the list of its mappings and shares the pages, with write access taken away. It makes a second process and thread that nobody can see yet. Then, in one step, it links the child to its parent and lets a CPU run it. The child's page tables are empty, so its first instruction faults and the kernel fills in the page. Its first write gets a page of its own. It exits, its parent's `wait4` is granted the status, and the parent prints.

**Every step is the real crate, and nothing is thrown away.** As in slice 1, what a first cut leaves out either doesn't build, or stops the ladder's test kernel with a `todo!` that names its piece.

**Then the second step:** `first_program`. Its child calls `execve` and becomes a second program, which prints its argument and ends with 7. This is piece F5, and it lands right behind the first child. Nothing else waits for it.

**What widens it afterwards:** pages that come only when they are touched; Linux's memory calls; descriptors; ordinary programs that bring a C library; pipes; whole families; signals that kill; and then the hard part, "not yet" and "no memory" at every place where either can happen.

## 3. The pieces

### 3.1 The table

**First, up to another program:**

| Piece | What | Needs landed first |
|---|---|---|
| **2.0** | The yardstick: the slice's programs, and what real Linux says | #4466, 1.6a (landed) |
| **F0** | The signatures that several pieces share | 1.2b, 1.3c, 1.1e |
| **F1** | Linux's numbers for this slice, and a door that knows every call | 1.5b |
| **F2** | A page that two processes share | F0, 1.1c, 1.1e |
| **F3** | A second process, and the container that both are in | F0, 1.2b, 1.3c |
| **F4** | **The first child** | F1, F2, F3 |
| **F5** | **Another program:** `execve` | F4 |
| **L1** | Tests that live with their lane. Nothing needs it, but it's cheapest before F2 and F3 add rows | 1.6b, F0 |

**Then wider:**

| Piece | What | Needs landed first |
|---|---|---|
| **2.1** | Pages that come when they are touched, and copies that hold the page | F2 |
| **2.2** | Linux's memory calls | F1, 2.1 |
| **2.3** | Descriptors, the null device, and a `poll` that only looks | F1, 1.3b |
| **2.4** | An ordinary program starts | 2.0, 2.2, 2.3, F4 |
| **2.5** | Pipes | 2.3, F4 |
| **2.6** | Whole families: orphans, groups, and every kind of wait | F4 |
| **2.7** | Signals that kill | 2.4, 2.5, 2.6 |
| **2.8** | "Not yet" and "no memory", at every place in turn | 2.5, 2.7 |
| **2.9** | The CPU layers: what C programs ask of them | 1.0d, F2 |
| **2.10** | The storm, the exact counts, and the comparison with Docker | all of them, 1.2a, 1.6b |

**Who could do what.** The letters are slice 1's builders. A step is only an order.

| Step | **A** | **B**, memory | **C**, kernel, keeper of the interface | **D**, Linux |
|---|---|---|---|---|
| **1** | 2.0 | reviews F0 | F0 | F1 |
| **2** | L1, then 2.3 | F2 | F3 | 2.4, as a draft |
| **3** | 2.3 goes on | 2.1 | **F4: the first child** | 2.4, as a draft |
| **4** | 2.5 | 2.2 | 2.6 | **F5** |
| **5** | 2.10's programs | 2.9 | 2.6 goes on | 2.4 |
| **6** | 2.10 goes on | 2.8, as a draft | reviews | 2.7 |
| **7** | 2.10 | 2.8 | reviews | reviews |

**The longest chain to the first child** is 1.1e, F0, F2, F4. **What can start before slice 1 closes:** 2.0 at once, F1 as soon as `hello` has landed, and F0 as soon as 1.1e, 1.2b and 1.3c have. None of them needs 1.2a, 1.4, 1.6b or 1.7.

**Files.** No two pieces that can be in progress together edit the same file. In `carrick-guest-linux`, where several builders work at once, F1 makes a file for each family of calls, and nobody edits `door.rs` afterwards. The exceptions are a line each in `Cargo.toml`, `layers.rs`, `programs.rs` and a crate's `mistakes.rs`, as in slice 1. Until L1 has landed, whoever adds a row also shares `row_tests.rs`, `kernels.rs` and `tests/kernel.rs`. **Everything is written once for both CPUs,** but for the call numbers, the order of `clone`'s arguments, `struct stat`, and the CPU layers.

**The soft CPUs** go on beside this, with their own builders, and hold nothing up (D7): arm64 is imported as 1.7a was, once that has landed, and x86-64 runs the ladder with its CPUs in parallel. I haven't planned them here.

### 3.2 What this rests on, and isn't written yet

I rely on the contracts of these pieces of slice 1. If one lands differently, F0 takes that up.

| Slice 1's piece | What I rely on | Who needs it |
|---|---|---|
| **1.1c** | A fake CPU keeps an old translation until a flush that was waited for. It also remembers that nothing was at a page, until somebody publishes what they put there *(code, on its branch)* | F2, 2.1 |
| **1.1e** | `unmap`; `protect` in the middle; a mapping over an old one. The halves of a split mapping share one set of pages, each with an offset | F2, 2.1, 2.2 |
| **1.2b** | `Process::end` for anybody with a `Ref`; `Cx::thread` and `Thread::post`; one look at the thread's word right before user mode *(code, on its branch)* | F3, F4, 2.7 |
| **1.2a** | The idle check, and each process's `audit` | 2.6, 2.10 |
| **1.3b, 1.3c** | Full and closed streams; `Kill` and `Stop` | F3, 2.3 |
| **1.5b, 1.5d** | `door`, `regs`, `load` and `place` | F1, F5, 2.4 |
| **1.6b** | A Linux program runs on carrick and is compared with its record | every yardstick below |

### 3.3 The rule for what isn't written yet

DOOR says that an unwritten *call* answers ENOSYS and is counted. In this slice many calls arrive in stages. **So the same holds for an unwritten case of a call:** `clone` with a thread's flags, `mmap` with `MAP_SHARED`, `wait4` with a place for the CPU time. It answers ENOSYS and counts as `UnknownCall`. No program on the slice's list may cause one, and the runner checks that the count is 0.

---

### 2.0 The yardstick (A)

*Files:* `carrick-ladder/programs/`, `native/`, `src/{programs,native}.rs`, `tests/native.rs`.

**The list is #4466's query for slice 2: 36 programs.** Each is named below at the piece that makes it pass.

- **Records are taken the way carrick will run a program** (D7): as process 1 of a PID namespace of its own, with `/dev/null` as standard input, on a read-only root, with fixed limits. On x86-64 and on arm64, three times each.
- **Our own programs.** The 36 miss what this slice is about (section 4, item 7). So this piece writes these, each as one Rust file without a library:

| Program | What it does | From |
|---|---|---|
| `first_child`, `first_program` | section 2 | new |
| `exitfork`, `subshell` | a parent that ignores SIGCHLD forks while its children exit; a child exits while its own child forks | #4386, rewritten from C. The original retries with `usleep`, which is slice 4's call. Ours retries with `sched_yield` |
| `rewrite` | #4394: 64 MiB, forked and wholly rewritten, six times | #4394, rewritten from C |
| `untouched` | the private cases of `fork_untouched_anon.c`: pages that nobody had touched before the fork | row 5. Its other cases need `MAP_SHARED` or a file |
| `pipes` | a full pipe with a blocked writer; whole small writes from four writers; the end of the data; a reader that has gone | new, because no program on the list ever fills a pipe |
| `kills` | a deadly signal to a child that computes, reads, waits, has ended, or has blocked it. The same to process 1 | new |
| `init` | process 1 ends while its children run | new |
| `thousand` | 1,000 children alive at once, each blocked in a `read` | D7 |
| `storm`, `forks`, `pingpong` | the demonstration, and two timed programs | D7 |

- **Where the programs are kept.** The 36 use Rust's standard library and are about 440 KB each. *I'd commit one compressed archive for each CPU.* They all contain the same library, so it should shrink well *(inferred)*. Every machine then runs the same bytes, and a test on Linux builds them again and compares, as for `hello`.

*Tests:* `the_programs_are_built_from_their_source`, `native_linux_agrees_with_the_record`, and new: `the_list_is_the_query`: what the ladder runs for slice 2 is exactly what #4466's data says, plus our own. *Planted:* `ListForgetsOne`.

*Done when* every program has a record from both CPUs, and those marked in 3.4 have been decided.

### F0 The shared signatures (C)

Signatures and `todo!` bodies only, compiled for hosted tests and both bare targets before anybody builds on them. Slice 1's 1.0b did the same, and seven signatures there read well and couldn't be built.

*Files:* `carrick-sync/src/level.rs`, `carrick-mem/src/{space,collections}.rs`, `carrick-kernel/src/{fork,container,random}.rs` (new), `thread.rs`, `process.rs`, `carrick-ladder/tests/interface.rs`.

```rust
// carrick-sync
pub type ContainerL = Rank<45>;            // new. Before `MembersL`, because ending a container ends processes

// carrick-mem
pub enum AccessError { Killed(Killed), NoMemory, Fault { done: usize } }   // `NoMemory` is new
impl<K: Ord, V, S: Sys> Map<K, V, S> {
    /// The value, and the memory of its entry. So it can move to another map where nothing may allocate.
    pub fn take_out(&mut self, key: &K) -> Option<(Vacant<K, V, S>, V)>;
}

// carrick-kernel/src/fork.rs. It isn't Linux's `fork`: it knows no parent, no number and no signal
/// A whole second process that nobody can see. All that can fail is behind it.
#[must_use = "commit it, or call `abandon`"]
pub struct ForkReady<S: Sys> { /* process, thread, kernel stack */ }
impl<S: Sys> Cx<'_, S> {
    /// A copy of this program: its memory, its vector state, and its registers as `change` leaves them.
    pub fn fork(&mut self, child: Roles<S>, change: impl FnOnce(&mut <S::A as Arch>::Regs)) -> Result<ForkReady<S>, NoFork>;
    /// Behind everybody who is ready. Returns at once if nobody is.
    pub fn give_way(&mut self);
    /// The vector state and the thread pointer, which are in the CPU just now.
    pub fn extra(&mut self, change: impl FnOnce(&mut <S::A as Arch>::Extra));
}
impl<S: Sys> ForkReady<S> {
    pub fn process(&self) -> &Ref<Process<S>>;
    /// Called in the lock hold that also makes the child known to its family.
    pub fn commit<H: Spin>(self, at: &mut At<'_, H>, parent: &Current<'_, S>) -> Result<Runnable<S>, (ForkReady<S>, NotNow)>;
    pub fn abandon(self, at: &mut At<'_, Top>);
}
pub enum NotNow { ParentHasNews, ContainerIsEnding }        // a kill or an alert waits for the parent
/// Known to everybody, and on no CPU yet.
#[must_use = "a child that nobody starts: call `place`"]
pub struct Runnable<S: Sys> { /* the thread and its stack */ }
impl<S: Sys> Runnable<S> { pub fn place(self, at: &mut At<'_, Drain>); }

// carrick-kernel/src/container.rs
/// Every process is in one for life: a launch makes one, and a fork stays in its parent's.
pub struct Container<S: Sys> { census: Gate<Census<S>, ContainerL, S> }     // open, ending, or empty; and who is in it
impl<S: Sys> Container<S> {
    /// Nobody can join any more, and everybody in it is killed. The first call wins.
    pub fn end<H: Level>(&self, at: &mut At<'_, H>, how: How);
    /// Waits until the last process has left. How the first one ended.
    pub fn empty(&self, at: &mut At<'_, Top>, me: &Current<'_, S>, until: Until) -> Result<End, Ended>;
}
impl<S: Sys> Process<S> { pub fn container(&self) -> &Ref<Container<S>>; }

// random.rs. ChaCha20 (RFC 8439) from the boot record's seed. For `getrandom` and `AT_RANDOM`
impl<S: Sys> Kernel<S> { pub fn random<H: Level>(&self, at: &mut At<'_, H>, out: &mut [u8]); }
```

*Done when* `interface.rs` has the fork and the exit of D5's third trace written out against these signatures, and they build for all three targets. Two new `compile_fail` tests: `a_child_committed_twice`, and `a_container_ended_under_its_members`.

### F1 Linux's numbers, and a door that knows every call (D)

*Files:* `carrick-linux-abi/src/{call,errno,status}.rs` and new `{pid,signal,records}.rs`; `carrick-guest-linux/src/door.rs`; and one new file there for each family: `family`, `files`, `pipe`, `memory`, `signal`, `start`, `exec`.

- **`Call` gets this slice's calls** (D7), each CPU with its own numbers and argument order. `clone`'s last two arguments change places between x86-64 and arm64 (clone(2)). x86-64 also has `fork`, `pipe` and `tkill`, and both need `get_robust_list`, for `robustlist`.
- **The door sends each call to a function in its family's file.** All of them start as "unwritten".
- **New types,** each defined once: `Pid`, `Group`, `Signal`, `SignalSet`, `WaitStatus`, `Limit`, and `record!`s for `stat` (one for each CPU), `utsname`, `rlimit64`, `iovec`, `pollfd`, `sigaction`, `stack_t` and `siginfo`.
- **`Answer`** can hold only a byte count today *(code)*. It gets `From<Pid>`, `From<Fd>` and `From<UserVa>`, and still no way in from a bare number.
- **`LinuxProcess` and `LinuxThread`** hold one struct for each family, declared here and empty.

*Tests:* `every_number_is_linuxs` goes on over all of them. `every_call_of_the_slice_has_a_place`. *Planted:* `ArmsArgumentsAsOnX86`.

*Done when* `an_unknown_call_is_counted` passes for each new call too, on both machines.

### F2 A page that two processes share (B)

*Files:* `carrick-mem/src/{space,tables,frames}.rs`; `carrick-ladder/kernel/space_tests.rs`, `tests/fake_memory.rs`.

```rust
/// What a program may do with a page now. The only function that decides it: `map`, `protect`, `resolve` and `duplicate` all ask here.
fn rights_now<S: Sys>(mapping: Rights, page: &PageSlot<S>) -> Rights;      // no write while anybody else counts the page
impl<S: Sys> PageSlot<S> { fn is_shared(&self) -> bool; fn share(&self) -> PageSlot<S>; }
```

- **`duplicate`** takes the layout lock alone. It takes write access away from every private page, flushes once, waits, and only then shares the pages. The child gets the same mappings, a set of pages of its own for each of the parent's sets, and empty page tables. If memory runs out, the half-made child is dropped, and the parent's next writes simply fault.
- **`protect` and `show` have to change.** Today they give an entry exactly the rights that were asked for *(code)*. Once pages are shared, a child's `mprotect` would let it write into its parent's page. The old carrick had that bug (#3121).
- **A write to a shared page,** with the layout lock held alone: take the old entry out, flush, wait, copy, put the new page into the set, fill the entry. An entry never goes straight from one page to another. Section 4, item 1 has the reason for "alone".
- **If nobody else has the page any more,** the entry only gets its right back, with a flush.
- **If the entry already allows the access, `resolve` changes nothing and says `Ok`.** An Arm CPU may refuse what another CPU has just mapped (T6's note in D7).
- **A copied page that may be executed** is published as code before it is filled in.

*In this first cut* a page that was never touched is still made by `map`, as today. That is 2.1's.

*Tests, on both real machines and on the fake CPU:* `a_child_sees_what_was_there`, `both_write_and_neither_sees_it`, `the_last_one_keeps_the_page` (no copy, counted), `a_right_never_opens_a_shared_page`, `a_fork_without_memory_leaves_the_parent` (at each allocation), `a_fork_beside_a_writer`, `two_cpus_break_one_page`, `a_reader_never_sees_the_old_page`, `a_copied_page_runs_its_own_code` (arm64), `a_fork_gives_back_every_frame`.

| Planted | Caught by |
|---|---|
| `SharesBeforeTheFlush` | `a_fork_beside_a_writer` |
| `ProtectOpensSharedPages` | `a_right_never_opens_a_shared_page` |
| `BreaksBesideAnother`: the layout lock is only shared | `two_cpus_break_one_page` |
| `BreakDoesntFlush` | `a_reader_never_sees_the_old_page` |
| `RaisedRightDoesntFlush` | `the_last_one_keeps_the_page`, by its count. The fake CPU shows it too |
| `LastHolderCopies` | the same test, by its count of frames |
| `CopiedCodeNotPublished` | `a_copied_page_runs_its_own_code`, only on arm64 |

*It checks itself:* no entry allows a write to a page that anybody else counts. A test build looks whenever the lock on the page tables opens.

*Exact counts:* a fork makes 1 flush. A write afterwards makes 1 fault and 1 new frame, and 1 more flush if its old entry was still there (section 4, item 2).

*Done when* these pass, and `rewrite`'s pattern has been measured on both machines for section 4, item 3.

### F3 A second process, and the container that both are in (C)

*Files:* `carrick-kernel/src/{fork,container,process,thread,sched,job}.rs`; `carrick-ladder/kernel/row_tests.rs`. The bodies of F0's signatures, but for `random` (2.4).

- **A new thread can begin as a copy.** `Begin` has two ways today, the kernel's own and loading *(code)*. It gets a third, with registers and vector state. Both are in the thread's object and not on a stack.
- **`commit` asks two questions and then can't fail:** does a kill or an alert wait for the parent, and is the container ending? It runs in the caller's lock hold, so whoever kills the family sees the child, or the parent sees the kill.
- **The container is new.** D4.6 relies on it ("its container is ending"), but neither D4 nor the code has one. It ends when its first process ends, and then everybody else in it is killed. **A job then waits for `Empty` and not for the first process's `Closed`.** Otherwise the embedder hears "ended" while children still run, and one that loops for ever would keep the machine from stopping.
- **`give_way`** needs a third way to leave a CPU. Today a thread sleeps, or goes for good *(code)*. `Cx::breathe` becomes a drain point, `give_way` and a look for a kill.

*Tests, on both real machines, with two CPUs, by a test personality:*

| Row | Planted |
|---|---|
| `a_copy_goes_on_where_it_was`: registers, vector state, thread pointer | `ChildSeesOldVectors` |
| `a_parent_killed_before_the_commit_has_no_child`, at every step of a fork | `CommitsBesideAKill` |
| `a_child_killed_before_its_first_step` | `ChildSkipsTheLook` |
| `a_container_ends_as_a_process_forks` | `JoinsWhileEnding` |
| `the_job_ends_with_its_last_process` | `JobWaitsForTheFirst` |
| `who_gives_way_goes_last` | `GivesWayToNobody` |
| `an_abandoned_child_leaves_nothing` | `AbandonLosesItsStack` |

*It checks itself:* a dropped `ForkReady` or `Runnable` stops a checked build. A container that is empty has no process.

*Yardstick:* none yet. *Done when* the rows pass, and 1.3c's tests of jobs still do. `a_child_that_keeps_stdout_doesnt_hold_the_report` changes, because a child no longer outlives the job.

### F4 The first child (C)

*Files:* `carrick-guest-linux/src/family.rs`, `carrick-ladder/tests/ladder.rs`.

*It has* `clone(SIGCHLD)`, with a stack of its own or without, and `fork`, `wait4` for one child or any, `exit`, `getpid`, `getppid`, `gettid`, `set_tid_address`. *Later, in 2.6:* orphans, groups, `waitid`, every option.

```rust
/// One PID namespace: who is known by which number. Everything that ties processes together changes under this lock.
pub(crate) struct Family<S: Sys> { known: Locked<Known<S>, FamilyL, S> }
struct Known<S: Sys> { people: Map<Pid, Ref<LinuxProcess<S>>, S>, last: Pid }
/// A process's own children, in a gate of its own.
struct Children<S: Sys> { all: Map<Pid, Child, S> }        // `Gate<Children<S>, ObjectL, S>`
struct Child { group: Group, now: Life }                   // its own copy of the group: `ready` may look at nothing else
enum Life { Lives, Over(WaitStatus) }
struct Want { who: Who, take: Take }                       // `Who::{Any, One(Pid), In(Group)}`, `Take::{Reap, OnlyLook}`
enum Got { Child(Pid, WaitStatus), Nobody }                // `Nobody` is ECHILD, and is granted as soon as no child could ever match
```

- **All memory is taken before the commit:** the child's place in its parent's map, its place among the numbers, and its descriptors. So the exit never allocates.
- **The order of a fork:** make everything; `FamilyL`; `commit`; link; open the lock; `place`.
- **The order of an exit:** let go of the files and run what that leaves behind; then `FamilyL`; then the status goes into the parent's gate, which grants its wait. `LastOut` and `drain_here` allow that already *(code)*.
- **A number is free again only after the wait that took it has returned under `FamilyL`.** The grant itself holds the later `ObjectL`, so it can't do that.

*Tests, on both machines:* `the_first_child`, a hundred machines one after another. `a_child_that_ends_first`, `a_wait_that_comes_first`, `a_wait_without_children`. *Planted:* `PlacedBeforeLinked`, `StatusBeforeTheFiles`, `NobodyIsForgotten` (a wait with no child left sleeps for ever), `NumberStaysTaken`.

*Yardstick:* `first_child`, in all the forms that DOOR asks for and that this slice has: as the first process, and in a forked child.

*Done when* `first_child` prints the same on carrick as on real Linux, on KVM and on the m4, with exact counts of flushes, faults and frames.

### F5 Another program: `execve` (D)

*Files:* `carrick-guest-linux/src/exec.rs`; `carrick-kernel/src/process.rs` for `narrow`, `commit_space`, `reopen` and `OldSpace`; `carrick-linux-abi/src/payload.rs`; `carrick-linux/src/lib.rs`.

- **What is real:** all of exec but for finding the file. Build the new space from the arguments in the old one. All that can fail comes first. Then `narrow`, `commit_space`, reset what exec resets (execve(2)), `reopen`, and `OldSpace::release`.
- **What is faked:** the launch brings several programs, each with a path. `execve` finds a path that is exactly one of them, and says ENOENT for any other. Slice 3 puts `Dir::lookup` in place of that one function.
- **One signature on `next` can't be built.** `commit_space` gets the thread's `ActiveSpace`, but no way to `Thread::space`, which the scheduler reads at each switch *(code)*. I'd make it a method of `Cx`.
- **It needs copies into a space that isn't active,** for the new program's first stack. That is 2.1's held copy. If F5 comes first, it brings the first cut of it.

*Tests:* `first_program`; `an_exec_that_fails_changes_nothing`, at every allocation; `a_kill_beside_an_exec`, on each side of the commit; `an_exec_frees_the_old_space`, also when another CPU still has it. *Planted:* `ReopenForgetsAKill`, `OldSpaceStaysActive`, `HandlersSurviveAnExec`.

*Yardstick:* `first_program`; and `execpermitchurn` with `EXECPERMITCHURN_MODE=execve`, which needs a second record.

*Done when* both pass, with as many frames in use after 2,000 execs as after 1,000.

### L1 Tests that live with their lane (A)

**Why.** 48% of the 455 commits to our crates so far touched `carrick-ladder`, and 75% touched at most one other crate. The most changed files there:

| File | Commits | Why |
|---|---:|---|
| `kernel/row_tests.rs` | 41 | All rows of the kernel, their dispatch and their personality are in one file |
| `tests/kernel.rs` | 31 | Each of those rows needs a `#[test]` here |
| `src/kernels.rs` | 26 | A list of all rows by name. 24 of the 26 commits added one |
| `src/bin/mistakes.rs` | 19 | The runner, with `VM_WAITS`, a list of single mistakes from every crate |

A list like that is in the crates too: `carrick-kernel/src/mistakes.rs` had 38. **Nearly all of this is the core lane's own work.** So the split helps its builders in this slice first, and other lanes only through the shared lists.

**What goes where.** Everything stays in the package `carrick-ladder`, and each test keeps its name and module. A planted mistake names its tests by package and path, without the file, so no list has to follow a test that moves.

| Step | From | Into |
|---|---|---|
| **1. Rows** | `kernel/row_tests.rs` | `kernel/row_tests/mod.rs` (start, `Row`, the personality), `threads.rs`, `programs.rs`, `idle_check.rs`, each with its own `row(..) -> bool`, as `space_tests.rs` has |
| | `src/kernels.rs` | `src/kernels/mod.rs`, and a list for each file of rows: these three, and `memory`, `space`, `code`, `load`. `mod.rs` joins them, because the guest is told its row by one number |
| | `tests/kernel.rs`, `tests/memory.rs` | `kernel.rs` (starting and stopping), `kernel_threads.rs`, `kernel_programs.rs`, `kernel_idle_check.rs`; `memory.rs`, `space.rs`, `code.rs`, `load.rs` |
| **2. Mistakes** | `mistakes.rs` of `carrick-kernel` and `carrick-guest-linux` | `mistakes/`, a list for each source file or family. `wrong!` finds a name in any of them, and the name stays `crate::Name` |
| | `VM_WAITS` | a word beside the mistake itself, like `only_on` |
| | `scripts/mistakes.sh` | also takes a lane. A list that belongs to no lane is an error |
| **3. Linux** | `tests/linux.rs` | `linux.rs` (start, faults, end) and `linux_files.rs` (`write` and what follows). CI's arm64 job names this file, so it gets both |
| | `LINUX` in `src/programs.rs` | a list for each lane |
| | `poll`, `ppoll` in `carrick-guest-linux/src/files.rs` | `poll.rs`, because they will wait, and that is the core lane's |
| **4. CI** | the job `miri` | several side by side, as `miri-jobs` is |

`fake_*.rs`, `jobs.rs` and `streams.rs` stay: they are the core lane's, and CI names their tests for Miri.

**In which order.** After 1.6b and F0 have landed, because both change these files. Each step is a pull request of its own that only moves things. Step 1 comes before F2 and F3 add their rows, step 2 right after it, and step 3 before 2.3 begins, which A builds too. **A file that an open pull request changes isn't moved:** that one lands first, or its author agrees and adds the change again.

**Nothing got lost.** Before and after each step, on x86-64 Linux, arm64 Linux and a Mac, with and without `--cfg carrick_planted`:

1. `cargo test --workspace --all-targets -- --list`, as sorted lines of package and test path. Names that appear twice stay twice.
2. The rows in `kernels`, each with its rule.
3. `mistakes.sh list`: each mistake with its tests, the words they say, and its CPU. This way to run it is new, and lands before step 1, with nothing moved.

Counts and names must be the same, but for step 3's new file for `poll`, which has no tests. The comparison first has to notice a test that we took out, a mistake that we took out, and one that we renamed. Then every mistake is planted, the Miri ones too, and each is caught. The pull request shows the counts. No list is committed.

**What a new syscall family needs.** The door can't do without its lists: `Call` is matched in full, so a call without a place doesn't build. So **one small pull request by the keeper gives the family its place,** as F1 did for this slice: its calls in `Call` with both CPUs' numbers, their lines in `door.rs`, its part in `LinuxProcess` and `LinuxThread`, and its own empty files for code, mistakes, tests and programs. All its calls answer "unwritten". From then on the family edits only its own files.

### 2.1 Pages that come when they are touched (B)

*Files:* `carrick-mem/src/{space,transfer}.rs`, and the tests of F2.

- **`map` takes addresses, and no memory for pages.** A page's place is empty until the first touch. The table of 512 places, too, comes with the first touch in its 2 MiB. `mmapcage` reserves 8 GiB, and its tables alone would take 16 MiB otherwise.
- **`PROT_NONE` is a private mapping without rights,** not `Mapped::Reserved`, because a program may open it later with `mprotect`. Today `Reserved` refuses that *(code)*.
- **Nothing is allocated under a lock.** `resolve` looks, lets go, takes what was missing, and looks again. Each round follows an allocation that worked.
- **A copy that the CPU refuses is made while the page is held.** `Transfer` makes the page present and moves the bytes through the kernel's own window, with the layout lock held and no spinlock:

```rust
/// Calls `f` with the program's page at `va`. No fork, no unmap and no repair can get in between. `f` only moves bytes.
fn with_page<H: MayWaitForever, R>(&self, at: &mut At<'_, H>, me: &Current<'_, S>, va: UserVa, k: Access,
    f: impl FnOnce(&Racy<'_>) -> R) -> Result<R, AccessError>;
```

- **The same path reaches a space that isn't active.** `control_copy_into_another_space`, which expects the kernel to stop there, becomes an ordinary test.
- **No memory for a page ends the program** that needed it, with `How::OutOfMemory` (section 4, item 6).

*Tests:* `a_page_comes_at_the_first_touch` (counted), `a_large_mapping_costs_nothing`, `a_copy_into_an_untouched_page`, `a_copy_beside_a_fork`, `a_copy_beside_an_unmap`, `a_copy_into_another_space`, `memory_runs_out_at_a_touch`. *Planted:* `FreshPageNotZeroed`, `HeldCopyLetsGo` (the lock opens between the repair and the bytes), `RepairForgetsTheRest`, `TouchTakesTwoFrames`.

*Yardstick, together with 2.2 and 2.4:* `mmapzerofill`, `mmapreuse`, `mmapanonreuse`, `mmaprecl`, `mmapcage`, `pagetablegrow`, `bigallocfree`, and our `untouched`.

*Done when* these pass, and the copies have been measured (section 4, item 3).

### 2.2 Linux's memory calls (B)

*Files:* `carrick-guest-linux/src/memory.rs`, and in `carrick-mem/src/space.rs` one function, `resize`.

- **`mmap`, `munmap`, `mprotect`, `brk`.** Private and anonymous only. `MAP_FIXED`, `MAP_NORESERVE` and hints work. `MAP_SHARED` and files are unwritten cases.
- **`brk` grows one mapping** with `Space::resize`. With a new mapping for each call, a program that asks for a page at a time would get thousands of them.
- **A file descriptor, a length of 0, an address that isn't a page's:** each has its error in mmap(2). Which of two wins is asked of Linux *(record)*.

*Tests:* `what_mmap_refuses`, `the_heap_grows_and_shrinks`, `a_heap_that_meets_a_mapping`. *Planted:* `HeapKeepsOldBytes` (a heap that shrank and grew again shows what was there), `FixedKeepsTheOldPages`.

*Yardstick:* `brkheapgrow`, and 2.1's. *Done when* a program of our own without a library, `maps`, gives Linux's answers. The listed programs need 2.4 as well.

### 2.3 Descriptors, the null device, and a `poll` that only looks (A)

*Files:* `carrick-guest-linux/src/{files,write}.rs`.

```rust
/// What a descriptor stands for. `dup` and `fork` share it, with its flags. When the last `Ref` goes, it is closed.
pub(crate) struct OpenFile<S: Sys> { what: What<S>, flags: Locked<FileFlags, ObjectL, S> }
pub(crate) enum What<S: Sys> { Null, Stream(Ref<Stream<S>>), ReadEnd(Ref<ReadEnd<S>>), WriteEnd(Ref<WriteEnd<S>>) }
/// Close-on-exec belongs to the descriptor, and not to the file.
pub(crate) struct Files<S: Sys> { open: Locked<Map<Fd, (Ref<OpenFile<S>>, CloseOnExec), S>, ObjectL, S> }
impl<S: Sys> Files<S> {
    pub fn get(&self, at: &mut At<'_, Top>, fd: Fd) -> Result<Ref<OpenFile<S>>, Errno>;     // one look, and the number isn't used again
    pub fn lowest_free(..);  pub fn put(..);  pub fn close(..);  pub fn copy_for_a_child(..) -> Result<Files<S>, NoMemory>;
}
```

*It has* `read`, `write`, `writev`, `close`, `dup`, `dup2`, `dup3`, `fcntl` (duplicate, descriptor flags, file flags), `fstat`, and `poll` and `ppoll`, which look once. A `poll` with a time to wait that finds nothing is an unwritten case until slice 5. Descriptor 0 is the null device (D7). What `fstat` says about it is asked of Linux *(record)*.

*Tests:* `a_descriptor_outlives_its_number`, `the_lowest_free_number`, `a_copy_shares_the_flags`, `close_on_exec_belongs_to_the_number`, `no_memory_for_a_descriptor`. *Planted:* `DupCopiesTheFlags`, `NumberFromTheTop`, `CloseLeavesTheFile`.

*Yardstick:* `fcntlstdio`. *Done when* it passes with 2.4, and our own `descriptors` before that.

### 2.4 An ordinary program starts (D)

*Files:* `carrick-linux-abi/src/program.rs`, `carrick-guest-linux/src/{load,start,signal}.rs`, `carrick-kernel/src/{random,control}.rs`.

- **A program that can go anywhere** (`static-pie`): the loader picks its place. 1.5c refuses one today, and says that it comes with exec in slice 3 *(code)*. D7 wants it here.
- **The first stack** gets what getauxval(3) lists and a static program needs: `AT_PHDR`, `AT_PHENT`, `AT_PHNUM`, `AT_ENTRY`, `AT_BASE`, `AT_PAGESZ`, `AT_RANDOM`, `AT_EXECFN`, `AT_SECURE`, `AT_HWCAP` and the user and group ids. It is one mapping of 8 MiB whose pages come when touched, so it never has to grow.
- **Calls that a program makes before `main`:** `arch_prctl`, through `Cx::extra`; `set_robust_list`, `get_robust_list`, `rseq`, `sigaltstack`, `rt_sigaction` and `rt_sigprocmask`, which remember; `prlimit64`, `uname`, `getrandom`, `umask`. A fork copies what is remembered, but for pending signals (fork(2)).
- **The command buffer grows to 1 MiB,** and not to the 2 MiB of D7 (section 4, item 9).

*Tests:* `a_program_goes_anywhere`, `the_first_stack_is_linuxs` (a program prints it, less what is random), `two_programs_get_other_random_bytes`, `a_thread_pointer_survives_a_fork`. *Planted:* `NoProgramHeaders`, `SameBytesForAll`, `RelocatedTwice`.

*Yardstick:* `getrandomflags`, `rlimitresource`, `rlimitroundtrip`, `nofiledefault`, `robustlist`, `dsrconstantpool`, `syscallregpreserve`, `mailboxregs`, `nativex18`, `ctrel0`. Then those that waited for a C library: 2.1's, 2.2's and 2.3's, and with F4 `forkcow`, `forkheapalloc`, `forkhighva`, `clonestack`, `exitstatus127`, `budget_two_proc`, `waitexitstorm` and `execpermitchurn`.

*Done when* all of these pass on both machines.

### 2.5 Pipes (A)

*Files:* `carrick-guest-linux/src/pipe.rs`.

```rust
/// 64 KiB in single frames, which come when they are needed.
struct Flow<S: Sys> { frames: [Option<Counted<S>>; 16], read: u64, written: u64, readers_gone: bool, writers_gone: bool,
                      copying_in: bool, copying_out: bool, room: Pages }
enum Want { Bytes, Room { at_once: usize } }               // all of a write up to 4,096 bytes at once (pipe(7), PIPE_BUF)
pub(crate) struct ReadEnd<S: Sys>(Ref<Pipe<S>>);           // `Pooled::last` tells the other side, as `Stream` does
pub(crate) struct WriteEnd<S: Sys>(Ref<Pipe<S>>);
```

- **Bytes leave the pipe only after they have been copied out.** So a page that has to be repaired, or a kill in the middle, loses none. It is the pattern of T6's `Outgoing` *(code)*, in both directions.
- **Nobody holds a spinlock while bytes move.** `copying_in` and `copying_out` keep others out, and every way out clears them.
- **A pipe that nobody reads** answers EPIPE. The signal that goes with it comes with 2.7.
- `O_NONBLOCK`, `F_GETPIPE_SZ` and `F_SETPIPE_SZ` as in pipe(7).

*Tests:* `small_writes_stay_whole`, `a_large_write_waits_for_its_reader`, `the_end_comes_after_the_bytes`, `the_last_writer_goes_as_the_reader_falls_asleep`, `a_reader_killed_in_the_middle`, `a_copy_that_faults_loses_nothing`, `an_empty_pipe_keeps_no_frames`. *Planted:* `BytesGoBeforeTheCopy`, `SmallWritesSplit`, `HangUpTellsNobody`, `KilledReaderKeepsItsPlace`, `EndBeforeTheBytes`.

*Yardstick:* `bigread`, `dupclosestdin`, `pipeszcrossend`, `ppid`, `pidnsroot`, `forksnapshot`, `forkaltstack`, `forkfpregs` (arm64), and our `pipes`. *Exact:* a byte there and back is 2 wakes and no request.

*Done when* they pass, and the count holds a million times.

### 2.6 Whole families (C)

*Files:* `carrick-guest-linux/src/family.rs`.

- **Orphans go to process 1** (pid_namespaces(7)). Under `FamilyL`, the dying parent moves each child's entry into process 1's gate, with `Map::take_out`, so nothing is allocated. If the child has ended already, that grants process 1's wait.
- **A parent that ignores SIGCHLD** has children that leave nothing behind, and its wait ends with ECHILD when the last one has gone (wait(2)).
- **Groups:** everybody is in process 1's, because `setpgid` is slice 5's. But `wait4(0)`, `wait4(-group)` and `kill(-group)` already look at it.
- **`waitid`,** `WNOHANG`, `WNOWAIT`, `WEXITED`, and refusals as in wait(2). `WUNTRACED` and `WCONTINUED` are accepted, and nothing ever stops in this slice.
- **When process 1 ends,** the container ends (F3). A fork in a namespace whose process 1 has gone is ENOMEM (pid_namespaces(7)).

*Tests:* `an_orphan_goes_to_process_1`, `a_parent_ends_as_its_child_does`, `a_parent_ends_as_its_child_forks`, `ignored_children_leave_nothing`, `a_wait_without_waiting`, `looking_takes_nothing`, `a_number_comes_back_after_the_wait`. *Planted:* `ParentReadTooEarly` (looked up before `FamilyL`), `OrphanWakesNobody`, `IgnoredChildStays`, `ZombieKeepsItsMemory`. *It checks itself,* when `FamilyL` opens and in `audit`: every child is in exactly one map, and that is its parent's.

*Yardstick:* `waitpgid`, and our `exitfork`, `subshell` and `init`. *Done when* `exitfork` and `subshell` pass a thousand times on each machine, with 2 and with 4 CPUs.

### 2.7 Signals that kill (D)

*Files:* `carrick-guest-linux/src/signal.rs`, and one call each in `family.rs` and `pipe.rs`.

- **The target carries it out itself.** `Process::end` can't say which signal it was: its code is always 0, and that means SIGKILL *(code)*. So the sender notes the signal under `SignalsL` and posts an alert, and the target's own thread ends its process with that signal's number. Only SIGKILL uses `Process::end`.
- **What a signal does here:** nothing, if it's ignored, or ignored by default (signal(7)). It waits, if it's blocked, and unblocking looks again. Otherwise it ends the process.
- **A handler is remembered, and doesn't run until slice 5.** What then happens is section 4, item 8.
- **Every wait of a Linux call accepts the alert.** One constant says so, and one function turns `Ended` into what the call does.
- **Process 1** hears nothing from inside its container unless it has a handler, SIGKILL included (pid_namespaces(7)). Whether that also goes for its own SIGPIPE, and for `abort`, is asked of Linux *(record)*. A fault of its own ends it *(record)*.
- **`kill` with every kind of target,** `tkill`, SIGPIPE for a pipe and for a stream, and a fault's own signal: SIGSEGV, SIGBUS, SIGILL, SIGFPE or SIGTRAP.

*Tests:* `a_status_says_which_signal`, `a_signal_at_each_moment_of_a_read`, `a_blocked_signal_waits`, `a_signal_to_a_zombie_is_fine`, `a_signal_to_a_group_misses_no_child`, `process_1_hears_nothing`. *Planted:* `AWaitThatHearsNothing`, `UnblockDoesntLook`, `GroupMissesTheNewChild`, `ChildInheritsWhatWaits`.

*Yardstick:* our `kills`. No program on the list sends a signal (section 4, item 7). *Done when* it passes on both machines, and `nothing_a_program_passes_stops_the_kernel` has these calls too.

### 2.8 "Not yet" and "no memory", at every place in turn (B)

*Files:* `carrick-wire/src/{mistake,boot}.rs`, one hook each in `carrick-sync/src/gate.rs` and `carrick-mem/src/heap.rs` and `frames.rs`, `carrick-ladder/tests/stumble.rs`.

```rust
// Only in the build with planted mistakes, which nobody ships. In every other build it is `false`.
pub enum Stumble { WaitOnce, NoMemory }
pub fn stumbles(what: Stumble) -> bool;                     // counts the places since the program started, and says yes at one of them
```

- **One machine runs a program again and again.** Each launch stumbles one place further, until a run never gets to its place.
- **`WaitOnce`:** the thread joins the queue though it could go on, others run, and then the gate's own rule grants it. The output must be the same as ever.
- **`NoMemory`:** the program may hear ENOMEM or end as `OutOfMemory`. The kernel must go on, the next program must print the right thing, and nothing may be left.
- **`try_now` is left out,** though D3 names it. Its "no" is an answer that a program sees, such as `wait4` with `WNOHANG`. So only programs that go on asking can take it, and `exitfork` is one.

*Tests:* `every_wait_may_take_a_while`, `memory_may_run_out_anywhere`, over all of the slice's programs. *Planted:* `StumblesNowhere`: the test fails if a program that waits has no place.

*Done when* both tests pass, on KVM in each pull request and on the m4. If that takes too long, every place runs at night and a sample from a printed seed in the pull request.

### 2.9 The CPU layers (B)

*Files:* `carrick-cpu-model/src/lib.rs`, `carrick-cpu-x86/src/note.rs`, `carrick-cpu-arm64/`, `carrick-bare`.

- **UMIP** is shown to programs and switched on where the host has it. Today it is in neither the table nor `CR4` *(code)*.
- **A page that another CPU has just mapped:** a row in which one CPU maps and another touches at once, a million times on the m4. The answer is F2's.
- **Address-space ids: not yet.** Every switch drops the whole space today, on both CPUs *(code)*. That is right for any number of processes. D7 lists the ids as part of this slice, but they only make it faster. Section 4, item 4.

*Tests:* `a_program_cant_read_the_tables_places` (x86-64), `a_page_mapped_just_now` (arm64). *Planted:* `UmipStaysOff`, `StaleRefusalIsAFault`.

*Done when* both rows pass on real machines, and the measurement of item 4 is posted.

### 2.10 The storm, the counts, and Docker (A, and the director)

*Files:* `carrick-ladder/tests/ladder.rs`, `src/bin/against-docker.rs`.

| Test | What it shows |
|---|---|
| `storm`, `thousand` | the demonstration, and 1,000 live processes on both machines |
| `nothing_is_left_after_two_thousand_children` | CLEAN, for each kind of end: exit, kill, orphan, exec |
| `a_fork_costs_exactly_this`, `a_pipe_costs_exactly_this` | D7's counts, corrected by section 4, item 2 |
| `every_form_of_every_program` | as first process, forked child, and exec'd child |
| `no_unwritten_case` | `UnknownCall` is 0 for each listed program |

**Timed against Docker:** `forks`, `pingpong`, `rewrite`. At most twice as long, each by itself, on bare-metal KVM and on the m4.

### 3.4 Programs on the list that I doubt

| Program | Doubt |
|---|---|
| `execpermitchurn` | It passes without ever calling `execve`, because that needs an environment variable. Its record proves only fork and wait |
| `nofiledefault`, `rlimitresource` | They print limits, so they pass only if carrick's fixed limits are those of the record |
| `ctrel0`, `forkfpregs` | They build only for arm64. Their slice comes from reading the source, and not from a trace |
| `syscallregpreserve`, `mailboxregs`, `nativex18` | On x86-64 they print "not applicable" and prove nothing there |
| `forkaltstack` | It repeats `wait4` for as long as that fails. With a wrong `wait4` it hangs, and doesn't fail |
| `forkcow` | It never checks that the child has ended well |

## 4. What must be decided or measured first

**1. How two threads repair the same shared page. This is the most serious gap I found in the design.** To break a shared page, the old entry must go, every CPU must flush, and only then may the new page come. Nobody may wait for a flush under a spinlock (D4.5). So for a moment no spinlock protects the page. `core.md` 6.3 had a state for that, `Busy`. D4.5's slot has no room for it *(code)*, and the only repair that D5 traces holds the layout lock *shared*. Two threads that write to one page can then both copy it. One thread's writes are lost, or the kernel stops on its own check that an entry never goes from one page to another. In this slice each program has one thread, **so everything would pass, and slice 4 would find it.** *My recommendation:* a repair of a shared page holds the layout lock alone, and looks again once it has it. That needs no new state and no new kind of waiter. If slice 4's counts show threads queueing there, a `Busy` place in the slot can replace it inside `carrick-mem`.

**2. The predicted count of a fork is wrong.** D7 says "1 flush, and 1 new frame for each page written afterwards". But the parent's old entries are still there without write access, and changing an entry that was there needs a flush (T3b, with both CPU makers' manuals). So each page that the parent writes costs a flush of its own. `rewrite` makes 16,384 of them in each round. *The alternative:* the fork removes the entries. Then a write needs no flush, but every page that the parent only reads faults once. *I'd lower the rights, as `core.md` 6.5 does, and count both.* If `rewrite` is over twice Docker's time, try the other.

**3. Copies: the CPU's own first, or only while the page is held.** The design wants this measured before the first page is repaired, with `carrick-bare`'s row `copies`. **Nobody has written that row** *(code: `copies.rs` tests where a copy stops)*, and the bare guest has no mappings to hold. The design also compares with the wrong thing: it expects held copies to queue behind the one kernel lock, because `core.md` copies under the lock on the page tables. The layout lock is enough: a fork, an unmap and a repair all need it alone. So bytes can move with no spinlock held. *My recommendation:* build the held path in 2.1, which needs it anyway for refused copies and for other spaces. Measure it there against the CPU's own, with 1 byte and 64 KiB, on 1, 4 and 8 CPUs. Keep D6.1's rule: if held copies are within 20% everywhere, the first try goes. I expect it to stay, because a held copy takes the kernel lock twice for each page *(inferred)*.

**4. Three things that are only faster. Measure before building.**

| | The plain way | Build the other if |
|---|---|---|
| A child's page tables | empty, filled by faults (D9, guess 5) | `rewrite`, or a child that touches 64 MiB, takes over twice Docker's time |
| Address-space ids | none. Every switch drops the space | `pingpong` takes over twice Docker's time, and a run on the bare guest shows that the switch is why. arm64's leaf already reads how many ids there are. x86-64's `CR4` has them off *(code)* |
| The end of a large process | all at one drain point | another thread's wait grows with it. D4.4's remedy, "does 512 pages and queues itself again", doesn't help: `drain_here` goes on until the list is empty *(code)* |

**5. Is there a container, and when does it end?** D4.6 and D7 speak of one, and there is none in D4's interfaces or in the code. A job reports "ended" as soon as its first process has closed *(code, T6)*. *My recommendation:* F3's `Container`. It ends with its first process, everybody else in it is killed, and the job waits until it is empty. **An embedder sees this:** `wait` returns after the last child has gone, and children can't outlive a run. pid_namespaces(7) says that they are killed. That Docker also waits for them is to be recorded.

**6. A page fault without memory has no answer.** `AccessError` knows a kill and the program's own mistake *(code)*. The victim that D7 plans comes in slice 5. *My recommendation:* add `NoMemory`, and end the program that needed the page, as `OutOfMemory`. `fork` and `mmap` answer ENOMEM. The price: a small program can die because a large one took everything.

**7. The list doesn't test what the slice is about, and D7 contradicts #4466.** D7 asks for "rows 2 to 6, the pipe programs of row 7". By their traces `waitidspec` (row 4), `blockingpipewrite`, `pipelargewrite` and `execpipe` belong to slice 5, `mmapcluster` (row 3) to slice 6, and `closedstdio` to slice 7. Of row 7 only `dupclosestdin` is left. No program among the 36 fills a pipe, sends a signal, or exits while a relative forks. *My recommendation:* the query is the rule, D7's sentence goes, and 2.0's own programs fill the holes. **Row 2's glibc program** should wait for slice 3's Debian image, because a static one committed here would put LGPL code into the repository. #4466's programs use musl, which is MIT.

**8. A signal that has a handler.** Handlers run from slice 5 on, but every Rust program installs two at its start, for SIGSEGV and SIGBUS. No listed program lets one run. *My recommendation:* the signal does what it would do without a handler, and that counts as an unwritten case. The status is then right for Rust's own two, which give up and die of the same signal *(inferred)*.

**9. The command buffer.** D7 wants 2 MiB. T6 has just made a request for more than 1 MiB malformed, and that stops the machine *(code: `MOST_BYTES`)*. *1 MiB is enough:* the programs have about 440 KB, so even F5's two fit.

**10. Small things for whoever writes the code first:** the CPU time that `wait4` can report (an unwritten case until `getrusage` in slice 4); where numbers start again, which is `pid_max` in proc(5) *(record: its value on both of our Linux machines)*; and the order of errors in `clone` and `waitid` *(record)*.

### What the owner decided, 2026-12-23

| | Question | Decision |
|---|---|---|
| **1** | Does `execve` move from slice 3 into this one? | **Yes, as F5.** Nearly every real fork is followed by an exec. The hard part, one process changing its memory, is easiest while it has one thread. The price is one more piece, and one function that slice 3 replaces |
| **2** | May children outlive the program that was launched? | **No** (item 5) |
| **3** | Who dies when memory runs out, until slice 5? | **Whoever needed the page** (item 6) |
| **4** | Does glibc wait for slice 3? | **Yes,** for its Debian image (item 7) |

## 5. Where two CPUs meet

With one kernel lock, each lock hold is one step. What can go wrong lies between two holds, in what a CPU remembers, and in the few steps without a lock. *Model* means loom, through the harness that 1.3a moves out. *Fake* is the fake CPU, which keeps old translations until it is told. *Real* is KVM and the m4. **Each test arranges its meeting and counts it,** as slice 0 taught us.

| | The meeting | What must hold | Test |
|---|---|---|---|
| **1** | Fork beside a write by another CPU in the same space | The child sees one frozen value, and no write is lost | Fake, Real: F2. Needs two CPUs in one space, so no Linux program shows it before slice 4 |
| **2** | Two CPUs break the same page | One copy, and both writes are in it | Fake, Real: F2 |
| **3** | A repaired page beside another CPU's old entry | Once the writer goes on, nobody reads the old page | Fake: F2 |
| **4** | A right that comes back beside a CPU that still has the weaker one | Its fault ends with `Ok`, and not in a loop: it waits for the layout lock, and so for the flush | Fake: F2 |
| **5** | Parent and child break one page at once; the count falls to 1 during the copy | Nobody writes into a page that another still reads. The one who sees 1 also sees all that the others did | **Model:** the count alone, `fetch_sub(Release)` beside the load in `is_shared`. Planted: that load is relaxed |
| **6** | Fork beside a kernel copy into the page | The bytes are in the parent's page, whole, and in the child's only if they came before | Fake: 2.1 |
| **7** | A page mapped just now, touched by another Arm CPU | At most one more fault, never SIGSEGV | Fake, and a million times on the m4: 2.9 |
| **8** | A freed frame in another process, beside an old translation | Nobody reads or writes it through the old one | Fake: F2, with the poison |
| **9** | Fork beside a kill of the parent | No child without its parent's death being seen, and no child that the kill missed | **Model:** `commit`, `end` and the link, at each order. Real: F3 |
| **10** | Fork beside the container's end | The child is in it and dies, or never was | **Model,** the same one. Real: `init` |
| **11** | A child killed before its first instruction | It ends as any other, and gives everything back | Real: F3 |
| **12** | Exit beside `wait4` | The status arrives once, whichever comes first | The gate's own models cover the wait. Real: F4 |
| **13** | A child that ends before its parent's `fork` has returned | The parent can wait for it | Real: F4 |
| **14** | Exit beside a fork, an exit or a wait of a relative | Each child has one parent at every moment, and its status reaches that one | **Model:** three processes under `FamilyL`. Real: `exitfork`, `subshell` |
| **15** | A kill beside a wait that takes the child's number | The signal goes to the old process or to nobody, never to a new one with its number | Real: 2.7. `kill` turns the number into a `Ref` once, under `FamilyL` |
| **16** | Exec beside a kill | Before the commit the old program dies, after it the new one. The kill is never forgotten | **Model:** the phases of `core.md` 7.1. Real: F5 |
| **17** | Exec beside a CPU that still has the old space | The old pages stay until that CPU has let go | Fake, Real: F5 |
| **18** | The last writer closes as the reader falls asleep | The reader wakes and finds the end | Fake, Real: 2.5. The close is an errand on the *writer's* CPU |
| **19** | A signal at each moment of a blocked call | It is heard at once | `carrick-sync`'s models have the wait. Real: 2.7 |
| **20** | A signal to a group beside a fork | Parent and child both get it, or it came before the fork | **Model,** with 9. Real: 2.7 |

**One new model, `families`,** covers 9, 10, 14, 16 and 20. It runs the shipped `commit`, `end` and family code over loom's platform, with small numbers: three processes, one fork, one exit, one kill. If the shipped code can't run there because it needs memory, the steps go behind a small trait, as the ring's did.

## 6. Where I'm least sure

1. **The layout lock held alone for each broken page.** It is right, I think, but it stops every other fault and refused copy of that process meanwhile. For a large threaded program that forks, that may be too slow. Slice 4 will tell, and the fix stays inside one crate.
2. **2.4 may be too large.** It has a loader, a first stack and a dozen calls. If it doesn't stay whole and small in review, the calls split from the loading.
3. **Whether a fork can meet the target of twice Docker's time.** Nothing has been measured. `rewrite` pays a fault, a flush, a copy and four short holds of the kernel lock for each page *(inferred)*.
4. **No time slices.** A program that computes keeps its CPU until slice 4. With two CPUs, two such children starve everybody else. None of the listed programs does that, but `storm` mustn't either.
5. **`families` as a model.** I haven't checked how many orders three processes have, or whether that ends within a pull request's time limit.
6. **Memory in `exitfork`.** The parent never waits, so many children can be alive at once. I estimate some 200 KiB for each at 64 MiB *(inferred)*. With 1 GiB that should do. If not, `fork` answers ENOMEM and the program tries again.
7. **#4466 is still being corrected.** Its pull request's text still says 25 programs for slice 2, and its page says 36. I used the page.
8. **What Linux does with process 1** has the most open points: its own SIGPIPE, `abort`, a fault, and whether Docker waits for its children. They come first in 2.0.
9. **I read slice 1's open branches, not what will land.** 1.1e has no branch yet, and F0, F2 and 2.1 all rest on it.

## 7. The end of slice 2

Every test above passes on KVM x86-64 and on the m4, with at least two CPUs. All of the listed programs and ours agree with their records. Every planted mistake is caught. No `todo!` names a piece of this slice. The idle check finds nothing, the counts are exact, and the three timed programs take at most twice Docker's time. **Stop and call the architect** if fork and then touching 64 MiB takes over twice as long, even with the child's tables filled at the fork (D7); if a wait appears that isn't at a gate; or if an exit needs memory.
