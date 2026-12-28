# Building slice 2: children

**The plan for slice 2. The owner decided its four open questions on 2026-12-23** (end of section 4). The rules for every piece are in `SLICES.md`. "D4.5" is section 4.5 of `DESIGN.md`. Where section 4 says "my recommendation", that is what we build, until a piece shows that it is wrong.

**What I looked at.** `next` at `66fec88514`; the first line of output (T6) at `b8f749c88f`; kills (1.2b) at `da7f9ccbfa`; the payload (1.5c) at `1572cb99b7`; the fake CPU's page tables (1.1c) at `e1b898c9b8`; the sorted Linux test programs (#4466) at `2845667135`.

**How far to trust a statement.** *(code)* means that I read it in the code at those commits. *(inferred)* means that I concluded it and nobody has tried it. *(record)* means that I had no source for what Linux does, so real Linux was asked. 2.0 has the answers. Linux behaviour comes from the man page named beside it. **I built nothing, so no signature here has been compiled.** That is what piece F0 is for.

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
| **F3** | A second process, and the container that both are in. Two pull requests: all that needs no fork, then the fork | F0, 1.2b, 1.3c. The fork: F2 |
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
| **1.1e** | `unmap`; `protect` in the middle; a mapping over an old one. The space has one set of pages, by address, so a cut moves none (2.2) | F2, 2.1, 2.2 |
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
| `inherits` | process 1 sleeps until any child has ended, and then one ends that has up to 20 children itself, 1,000 times | #4694, for F4 |
| `orphans` | two parents with 80 children each end at the same moment, 60 times; process 1 ends while its children fork without a pause | #4694, for 2.6 |
| `another` | a child becomes another program, and its parent moves it to another group, waits for it, or sleeps in a wait already | #4694, for 2.6 |
| `rewrite` | #4394: 64 MiB, forked and wholly rewritten, six times. How often is its argument | #4394, rewritten from C |
| `untouched` | the private cases of `fork_untouched_anon.c`: pages that nobody had touched before the fork | row 5. Its other cases need `MAP_SHARED` or a file |
| `pipes` | a full pipe with a blocked writer; whole small writes from four writers; the end of the data; a reader that has gone | new, because no program on the list ever fills a pipe |
| `kills` | a deadly signal to a child that computes, reads, waits, has ended, or has blocked it. The same to process 1 | new |
| `init` | process 1 ends while its children run | new |
| `thousand` | 1,000 children alive at once, each blocked in a `read` | D7 |
| `pages`, `sleepers` | how a pipe keeps its bytes, and what others see of a writer that sleeps | 2.5, for #4662 |
| `again` | a program that goes on after ENOMEM, and after a child of its has been killed for want of memory. It makes sure that a refused call has done nothing | 2.8 |
| `storm`, `forks`, `pingpong` | the demonstration, and two timed programs. How often those two do it is their argument: little in a test, much for `against-docker` | D7 |
| `in_a_child` | no program by itself, but a few instructions that go in front of one. They fork, the child goes on as the program, and its parent waits for it and says how it ended | 2.10 |

- **Where the programs are kept.** The 36 use Rust's standard library and are about 440 KB each. *I'd commit one compressed archive for each CPU.* They all contain the same library, so it should shrink well *(inferred)*. Every machine then runs the same bytes, and a test on Linux builds them again and compares, as for `hello`.

*Tests:* `the_programs_are_built_from_their_source`, `native_linux_agrees_with_the_record`, and new: `the_list_is_the_query`: what the ladder runs for slice 2 is exactly what #4466's data says, plus our own. *Planted:* `ListForgetsOne`.

*Done when* every program has a record from both CPUs, and those marked in 3.4 have been decided.

**What Linux said** to the questions marked *(record)* below. x86-64 ran Linux 6.12.115 and arm64 ran 7.0.0. For `descriptors`, both ran 7.0.0. Where the table names no CPU, both say the same. The names are those of the records in `native/`, which have every single answer.

| Question | Answer | Record |
|---|---|---|
| `mmap` with two mistakes | It looks at the offset first, then at the descriptor, the length, the place, and at "private or shared" last. So EBADF wins even over a length of 0 | `maps` |
| `mprotect` over a hole | ENOMEM, but the pages before the hole have changed | `maps` |
| `brk` that meets a mapping | A page stays free between them. Otherwise nothing changes, and the old end is the answer | `maps` |
| An address with a mark in its top byte | arm64: `munmap` and `mprotect` look away from it and do their work. `mmap` at that place is ENOMEM, and a call that writes there is EFAULT. x86-64: no call looks away | `maps` |
| `waitid` with two mistakes | EFAULT, if it can't write down what it has to tell. That goes for every other error too, because it writes zeros then. Next comes EINVAL, then EBADF or ECHILD | `waits` |
| A child's end that can't be written down | EFAULT from `waitid` and `wait4`, and the child is gone all the same | `waits` |
| `clone` with two mistakes | EINVAL before EPERM | `clones` |
| `clone` that can't write down the child's number | The child lives, and nobody hears of it | `clones` |
| A child whose end sends another signal than SIGCHLD | A plain `wait4` doesn't see it (ECHILD). With `__WALL` it does. The signal comes to the parent as if `kill` had sent it, and most of them end it | `clones`, `wait4-last-signals` |
| `fstat` of descriptor 0 | A device for characters, 1:3, mode 666, one link, size 0, blocks of 4096, and root owns it. Its flags are O_LARGEFILE, which has another number on each CPU | `null` |
| `fstat` of an output | A pipe with mode 600 and one link, root's, size 0, blocks of 4096. Its two outputs are two files | `descriptors` |
| Descriptors with two mistakes | EBADF comes before EMFILE, before a wrong command of `fcntl`, and before a bad address. Only `dup3` looks at its flags first, and then whether both numbers are the same | `descriptors` |
| `ppoll` with two mistakes | The time, then the mask and its length, then the count, and the list last | `descriptors` |
| A program raises its limit for open files | The highest number is one less than the soft limit, for `dup3` (EBADF) and for `fcntl` (EINVAL). `poll` takes as many entries as the soft limit says, and one more is EINVAL | `manyfiles` |
| A long list for `poll` that isn't all there | EFAULT, and the program hears of none of its descriptors | `manyfiles` |
| Process 1 and signals from inside | SIGKILL, SIGTERM, its own SIGPIPE and SIGABRT do nothing. A fault of its own ends it with SIGSEGV | `kills` and its cases |
| Process 1 ends | The run ends with its code, and its children go too | `init` |
| Where numbers end | Every number is below 4,194,304 on both machines. That is a setting of the machine, `pid_max` in proc(5). After the last one, x86-64 goes on at 300. Nobody asked arm64 | `surroundings`. The 300 is in no record: I asked by hand, in a namespace of its own |
| Which number does the next child get after a `fork` without memory? | The next one, as if nobody had asked. So a refused fork uses up no number | `refusedforks` |
| Several children have ended. Which one does `wait4(-1)` take? | The one that came to this parent first, even if it ended last. An orphan comes to process 1 when its parent ends, whatever its number is, and orphans keep the order that they had | None. A program without pipes can't know that two have ended before it waits. #4694 has the programs that asked, and I asked again on 6.12, x86-64 |
| A parent ends, and process 1 sleeps in `wait4(-1)` | Process 1 hears of that one first. By then it can wait for each of its children | `inherits` |
| A child becomes another program. What can its parent still do? | It can't move it to another group: EACCES, which comes after EPERM for another session and before EPERM for a bad group. A plain wait sees it, also if `clone` had asked for no signal. That doesn't wake a parent that sleeps in a wait | `another` |
| A writer blocked in a full pipe, as the last reader goes | It hears how much it has written, not EPIPE. SIGPIPE comes all the same | `pipes` |

### F0 The shared signatures (C)

Signatures and `todo!` bodies only, compiled for hosted tests and both bare targets before anybody builds on them. Slice 1's 1.0b did the same, and seven signatures there read well and couldn't be built.

*Files:* `carrick-sync/src/level.rs`, `carrick-mem/src/space.rs`, `carrick-kernel/src/{fork,container}.rs` (new), `thread.rs`, `process.rs`, `carrick-ladder/tests/interface.rs` and `interface/family.rs` (new).

**This is what compiles.** The comments on the signatures say what a type can't, and who has to look instead.

```rust
// carrick-sync
pub type ContainerL = Rank<45>;            // before `MembersL`, because ending a container ends processes

// carrick-mem
pub enum AccessError { Killed(Killed), NoMemory, Fault { done: usize } }   // `NoMemory` is new

// carrick-kernel/src/fork.rs. It isn't Linux's `fork`: it knows no parent, no number and no signal
/// A whole second process that nobody can see, and all the memory that its commit needs. To give it up, drop it.
pub struct ForkReady<'a, S: Sys> { /* the parent's thread, the child's, and its place in the container */ }
/// Both halves of a child that is in its container and will run, for its family.
pub struct Forked<S: Sys> { pub process: Ref<Process<S>>, pub thread: Ref<Thread<S>> }
impl<'a, S: Sys> Cx<'a, S> {
    /// `promises`: may there be memory for all of this mapping once more?
    pub fn fork(&mut self, child: Roles<S>, promises: impl FnMut(&Part) -> bool, change: impl FnOnce(&mut <S::A as Arch>::Regs)) -> Result<ForkReady<'a, S>, NoFork>;
}
impl<S: Sys> ForkReady<'_, S> {
    /// In the lock hold that also makes the child known to its family. The child runs once the last lock is open.
    /// `look` runs first, and may refuse: is there news for the whole family that this child would miss?
    pub fn commit<H: Spin, E: From<Killed>>(self, at: &mut At<'_, H>, look: impl FnOnce(&mut At<'_, H>) -> Result<(), E>) -> Result<Forked<S>, E>;
}

// carrick-kernel/src/thread.rs
impl<S: Sys> Cx<'_, S> {
    pub fn give_way(&mut self);            // behind everybody who is ready. Returns at once if nobody is
    pub fn extra(&mut self, change: impl FnOnce(&mut <S::A as Arch>::Extra));   // vector state and thread pointer
}

// carrick-kernel/src/container.rs
/// Every process is in one for life: a launch makes one, and a fork stays in its parent's.
pub struct Container<S: Sys> { census: Gate<Census<S>, ContainerL, S> }     // who is in it, and how the first one ended
impl<S: Sys> Container<S> {
    /// Marks it, and then kills everybody in it, in portions. Nobody can fork out of it. Not under any lock.
    pub fn end(&self, at: &mut At<'_, Top>, why: Kill);
    /// Waits until the last process has left. How the first one ended.
    pub fn empty(&self, at: &mut At<'_, Top>, me: &Current<'_, S>, until: Until) -> Result<End, Ended>;
}
impl<S: Sys> Process<S> { pub fn container(&self) -> &Ref<Container<S>>; }

// carrick-kernel/src/process.rs, for F5. All three were `Process`'s
impl<S: Sys> Cx<'_, S> {
    pub fn narrow(&mut self) -> Result<Sole, Killed>;
    pub fn commit_space(&mut self, sole: &Sole, new: Ref<Space<S>>) -> OldSpace<S>;
    pub fn reopen(&mut self, sole: Sole);
}
```

**What was different here before anybody compiled it, and why:**

| The plan had | Now | Why |
|---|---|---|
| `Runnable`, and `place` once the lock is open | gone. `commit` places the child too | `carrick-sync` already queues whoever a CPU has woken when it opens its last spinlock. A child can go the same way. So no code can commit one and forget to place it |
| `ForkReady::abandon` | gone. Drop it, under any lock | What it holds are counts, and those go back at a drain point already. Only the stack needs a token, so it stays in the thread until that is queued, and the thread's `Pooled::last` gives it back |
| `ForkReady::process` | gone. `commit` returns the process | Nobody can make a child known that may never run |
| only the child's process | its thread too | A signal is posted to a thread. Without it, a signal between the commit and the child's first step would wait for ever |
| `commit(.., parent)` | `ForkReady` knows the parent | So nobody can pass another thread |
| any alert refuses the commit | only a kill does, or the personality's own `look`, which `commit` asks for and runs first | The core doesn't know what an alert means. A caller that leaves the look out doesn't build, nor does one that only looks after the commit. An empty look, with the real one behind it, still builds. D4.6 wants a refusal only for the whole group's signals, and with any alert a busy program might never fork |
| `NotNow::ContainerIsEnding` | gone | `Container::end` marks the container first. So a fork finds its parent killed; or it finds the mark, and the parent is killed there and then; or its child is in there already and dies too |
| `Container::end(.., how: How)` | `why: Kill` | As for `Process::end`: only a program itself can say that it has exited |
| `Map::take_out` | gone | `Map::take` landed with 1.1e and is the same |
| `Kernel::random` | gone | It landed with 1.5b |
| `commit_space` of a `Process` | of `Cx`, and `narrow` and `reopen` too | It has to change `Thread::space`, which only the thread itself reaches. It can't be done to another process |

**What the types can't say, and who looks:**

| | Who |
|---|---|
| A child that is committed, and that its family doesn't know | whoever commits. `Forked` is `#[must_use]`, and `carrick-guest-linux` has one place that does both |
| A signal to the whole group, just before the commit | `commit` demands the look. What the types can't see: an empty look in a personality that has signals, an answer that was read before the hold or is thrown away, a look at another family, and a commit without the family's lock. A review looks for each |
| Whose `Sole` it is | F5. `commit_space` and `reopen` compare its number with their own thread's, with `check` |
| A process that was ended before it had a thread | nobody can do that yet. The kernel's list has a child before its commit, but only the idle check walks it. A check in `Process::gets` stops whoever ends one from there first, such as slice 5 when memory runs out |
| `give_way` or `breathe` with a turn that others wait for, such as a pipe's (2.5) | whoever takes the turn. The others would wait for a program that computes. For a long change of memory a type says it: `Space::change` wants the token of somebody who holds nothing |
| `AccessError::NoMemory`: which space had none | whoever began the copy. A page of the running program ends it. A page of a space that `execve` is still making only fails the call |
| A shared page that a CPU may still write through an old entry | F2, in `Space::duplicate`: the flush comes before the child gets the page |
| A page that is given back before every CPU has flushed | F2: `Slots::replace` changes a slot and hands the old page to the `Shootdown`, and there's no other way to change one |
| A shared page that two threads repair | F2, in `Space::resolve`: it holds the layout lock alone (section 4, item 1). The signature stays |

*Checked by* a draft of F3's and F5's bodies, which isn't in the tree. A signature over a `todo!` compiles even if nobody could ever write its body: one of F0's own had to return a `Killed`, which only `carrick-sync` can make. With the draft, everything below still builds. Every launch in it goes through a container, and is queued as the last spinlock opens, and the 30 tests of `fake_kernel` and `jobs` pass. No fork has run, because `Space::duplicate` is F2's.

*And by* `interface/family.rs`: a personality with families, signals and an `execve`, written from the outside, and the core's own container with nothing hidden. It has D5's third trace, a kill at each step of a fork, the end of a container beside a fork, an `execve` without memory, and a wait that a child's end grants. Three new `compile_fail` tests: `a_child_committed_twice`, `a_child_committed_without_a_look`, and `a_container_ended_under_its_members`. Section 5.1 has the locks.

### F1 Linux's numbers, and a door that knows every call (D)

*Files:* `carrick-linux-abi/src/{call,errno,status}.rs` and new `{pid,signal,records}.rs`; `carrick-guest-linux/src/door.rs`; and one new file there for each family: `family`, `files`, `pipe`, `memory`, `signal`, `start`, `exec`.

- **`Call` gets this slice's calls** (D7), each CPU with its own numbers and argument order. `clone`'s last two arguments change places between x86-64 and arm64 (clone(2)). x86-64 also has `fork`, `pipe` and `tkill`, and both need `get_robust_list`, for `robust_list`.
- **The door sends each call to a function in its family's file.** All of them start as "unwritten".
- **New types,** each defined once: `Pid`, `Group`, `Signal`, `SignalSet`, `WaitStatus`, `Limit`, and `record!`s for `stat` (one for each CPU), `utsname`, `rlimit64`, `iovec`, `pollfd`, `sigaction`, `stack_t` and `siginfo`.
- **`Answer`** can hold only a byte count today *(code)*. It gets `From<Pid>`, `From<Fd>` and `From<UserVa>`, and still no way in from a bare number.
- **`LinuxProcess` and `LinuxThread`** hold one struct for each family, declared here and empty.

*Tests:* `every_number_is_linuxs` goes on over all of them. `every_call_of_the_slice_has_a_place`. *Planted:* `ArmsArgumentsAsOnX86`.

*Done when* `an_unknown_call_is_counted` passes for each new call too, on both machines.

### F2 A page that two processes share (B)

*Files:* `carrick-mem/src/{space,tables,list,frames,transfer}.rs`; `carrick-ladder/kernel/shared_tests.rs`, `tests/fake_memory.rs`. **Built,** and since #4800 a parent and its child share whole lists of pages. #4596 has the reasons, every state of a page, and each meeting of two CPUs.

```rust
/// The 512 places of 2 MiB, in one frame. Spaces share it after a fork.
struct List<S: Sys>;
impl<S: Sys> List<S> {
    fn share(list: &Settled<'_, S>) -> List<S>;                             // no page there still has to be looked at (SLICE3.md, "New memory comes in groups")
    fn slots_mut(&mut self) -> Option<&mut [PageSlot<S>; SLOTS]>;           // None while another space has it too
    fn others(&self) -> Others<'_, S>;                                      // asks for the list
}
impl<S: Sys> Others<'_, S> { fn have(&self, page: &PageSlot<S>) -> bool; }  // and then for a page. Nobody can ask for the page alone
/// The places that somebody writes entries for, with the note whether the next fork has to look there.
impl<S: Sys> Turn<'_, S> { fn rights_now(&self, mapping: Rights, page: &PageSlot<S>) -> Rights; }  // no write while anybody else has the page
```

- **`duplicate`** takes the layout lock alone, in one piece or in several (below), and all its memory before it changes any entry. It takes write access away from every private page, flushes once and waits, all before the child can run. The child gets the same mappings, the same lists of pages, and empty page tables. If memory runs out, no program sees a difference. Only pages that came along with another one, and that nobody has used, may have gone back (SLICE3.md, "New memory comes in groups"). It goes only over those 2 MiB in which an entry may allow a write since the last fork, and looks at 64 places in each turn.
- **An entry's rights** come from `rights_now`, page by page, in `map`, in `protect` and in a repair. So a child's `mprotect` can't let it write into its parent's page. The old carrick had that bug (#3121). Where a child has no page tables yet, `protect` makes no entry, and the first touch does.
- **A child's first read brings all that is there** (#4821). It writes an entry for each page of the same 2 MiB and the same mapping that has a page and no entry, in turns of 64, and a kill stops it between two turns. So a child that reads 64 MiB takes 32 faults and not 16,384. It needs no more memory and no flush. A write brings its own page only: each other one that the child writes to later would cost a flush that it doesn't cost now. **The price** is at the pages that a read has brought and that others have too: each costs a flush at its first write, also if the child never read it. So a child that reads one page and then writes to the 511 others there pays up to 511 flushes more than before. A read at a place that nobody has touched brings nothing beside its page. The fork itself fills nothing, because most children never look at most pages.
- **A write to a shared page,** with the layout lock held alone, and a frame, the missing page tables and, if the list is shared, a frame for one of its own taken before that (2.1): count all pages for the new list, let go of the old one, copy the page, take the old entry out, flush, wait, fill in the new one. The slot changes in the same step in which the old page goes to the `Shootdown`, and there is no other way to change it. An entry never goes straight from one page to another. Section 4, item 1 has the reason for "alone".
- **If nobody else has the page any more,** it's the same without the copy.
- **If the entry already allows the access, `resolve` changes nothing and says `Ok`.** An Arm CPU may refuse what another CPU has just mapped (T6's note in D7). Only in the middle of a long change of rights it waits first until the change is over, because no CPU has flushed before that. So after an `Ok` a CPU refuses by what it remembers once more at most, and only a page that got its right to write back (`DESIGN.md` 4.5).
- **A copied page that may be executed** is published as code before it is filled in.
- **The kernel's own copies repair pages too.** After a fork the child's page tables are empty and the parent's pages can't be written, so without that a child couldn't `write` a text that it hasn't touched, and `wait4` couldn't put a status into a page that is still shared. A copy that the CPU refuses repairs the page where it stopped, and copies up to its end in the same hold. No fork gets in between. Only what can't be repaired is an error, and `Fault` still says how much was copied before.

*Tests, on both real machines and on the fake CPU:* `a_child_sees_what_was_there`, `both_write_and_neither_sees_it`, `each_step_costs_what_it_must`, `the_last_one_keeps_the_page`, `a_writer_beside_forks_flushes_for_copies_only`, `a_right_never_opens_a_shared_page`, `a_child_opens_what_it_never_touched`, `a_cut_mapping_forks_its_pages_once`, `a_fork_gives_back_every_frame`, `a_child_writes_from_a_page_it_never_touched`, `a_status_goes_into_a_shared_page`, `a_fork_finds_each_open_page`, `what_goes_in_one_stays_in_the_other`, `three_generations_in_any_order`, `a_read_brings_what_is_there`, `nobody_writes_through_what_a_read_brought`, `a_fork_finds_what_a_read_brought`, `a_read_stays_in_its_mapping`, `a_read_leaves_what_has_an_entry`, `a_family_does_anything` (up to four spaces, beside plain lists). *With two CPUs or three,* which really meet in every round: `a_fork_beside_a_writer`, `a_child_sees_one_moment`, `two_forks_of_one_space`, `two_cpus_break_one_page`, `a_reader_never_sees_the_old_page`, `an_old_page_goes_after_the_flush`, `parent_and_child_write_at_once`, `whoever_writes_first_copies`, `a_fork_beside_a_copy`, `a_copy_finds_what_another_cpu_has_mapped`, `two_that_leave_one_list_at_once`, `two_neighbours_change_one_list_at_once`, `a_child_reads_before_it_has_flushed`, `an_old_entry_does_no_harm`. *Only on the fake CPU:* `a_fork_without_memory_leaves_the_parent`, `a_kill_ends_a_fork_within_a_turn`, `a_long_fork_goes_in_pieces` (counted), `a_page_comes_as_a_fork_is_killed` and `a_page_comes_as_a_fork_has_no_memory` (another thread is next as soon as the fork lets go), `whoever_waits_for_a_fork_is_next`, `a_kill_ends_the_wait_for_a_fork`, `a_long_fork_gives_way`, `a_kill_ends_a_long_fork` and `a_kill_stops_a_fork_of_very_many_mappings` (with programs, on one CPU), `a_fork_looks_only_where_somebody_wrote` (counted), `a_parent_comes_in_at_any_look_of_its_child`, `a_parent_comes_in_while_its_child_finds_no_memory`, `giving_back_shared_pages_needs_no_memory`, `a_shared_heap_shrinks_without_memory`, `a_mapping_over_shared_pages_without_memory`, `the_end_of_a_space_needs_no_memory`, `a_family_does_anything_without_memory`, `a_repair_without_memory_changes_nothing`, `a_copied_page_runs_its_own_code`, `a_child_runs_code_that_it_never_touched`, `no_memory_for_a_page_ends_the_program`. *Under Miri:* `the_last_owner_sees_what_the_others_did`. *Two models* check the rule, and not the code: `carrick-mem/tests/shared_page.rs` and `shared_count.rs`.

*Planted:* `carrick-mem/src/mistakes.rs` has them, from `ACopyTriesOnce` to `ACopyKeepsTheOldPage`. Two of the plan's names are gone. `RefusedReadIsAFault` and `RefusedWriteIsAFault` are one line of code, `ACopyTriesOnce`, with a test for each direction. `SharesBeforeTheFlush` harms nobody as long as the flush comes before `duplicate` returns, because nobody has the child until then. `ForkDoesntFlush` does.

*It checks itself:* no entry allows a write to a page that anybody else has, and none allows a write at all where the space hasn't noted that. A test build looks at every entry after each fork, and at those of a list after it was copied. Later ones can't be wrong, because `Tables` works out the rights itself, and notes them. It also looks that a new mapping begins without pages.

*Exact counts, as faults, flushes and copies:* a fork makes 1 flush, and none if no entry could be written since the last one. A parent's write to a shared page costs 1, 1, 1. A child's first touch costs 1, 0, 1 if it's a write and 1, 0, 0 if it's a read, and then all other reads of that mapping in the same 2 MiB cost nothing. The last one that has a page pays 1, 1, 0, or 1, 0, 0 without an entry. The first write in each 2 MiB also copies a list, as long as another space has it too. A fork takes a frame for the child's first page table, and none for its pages, however many there are.

*Time:* `a_big_space_is_written_again` prints it, for a program that writes to each of 6,000 pages after a fork.

*A long fork goes in pieces.* Each has 64 steps of about a microsecond: a mapping, the list of 2 MiB, or a turn of 64 entries. In between, the fork lets go of the layout lock and gives way, so another program gets the CPU. It keeps the space's `change` all the while, so nobody changes what is mapped and no second fork begins. There is one flush for all pieces, at the end. A kill is heard before each step: `NoFork::Killed`. What has changed by then is flushed, the new space goes, and a page that has lost the right to write gets it back at the next write. *A fork that fails isn't over before the child's lists have gone,* 64 in each hold. Otherwise another thread would find lists that are shared, with entries that allow a write, and the kernel would stop. The child's mappings go after that, when nobody waits for the layout lock any more. A small fork is one piece. SIGTERM and SIGKILL are heard like that too, because whoever sends one ends the process. A signal that may leave a core, such as SIGQUIT, waits until the memory is copied. The process takes it itself, and the core of the kernel knows no signals.

*The child still sees one moment.* On Linux, a thread that writes to one place and then to another beside a fork is never seen by the child to have done only the second *(asked on Linux 6.12, x86-64: none of 1,800 children, in 4 to 256 MiB and in both directions; the thread went on writing during most of these forks)*. So `Layout` says that a fork is under way. A page that has its entry is used as before, and the child gets that write, because it comes before the flush. Whoever needs another entry waits until the fork is over: they queue for `change`, and touch the page once they have it. So a second fork can't come first (`whoever_waits_for_a_fork_is_next`), and a kill ends the wait (`a_kill_ends_the_wait_for_a_fork`).

*How long that takes:* KVM, x86-64, the kernel that ships, one CPU, and a second process that asks for the CPU all the time. It says how long it had to wait at once. This host takes some CPU time from both now and then, so the longest waits are its own.

| The program has | One wait before | Now | The whole fork, before and now |
|---|---:|---|---:|
| 524,000 mappings | 475 to 664 ms | 97 of 100 waits are under 75 µs | 0.47 to 0.66 s, 0.41 to 0.46 s |
| 1 GiB of pages, all written | 4.2 to 5.3 ms | 78 and 93 of 100 are under 75 µs, in two runs | 4.2 to 5.2 ms, 4.4 to 5.0 ms |
| 524,200 open files (2.3) | 383 to 513 ms | 98 of 100 are under 75 µs | 0.38 to 0.51 s, 0.38 s |

*A kill from outside stops it.* `a_kill_stops_a_fork_of_very_many_mappings` counts what is still copied after one: nothing. On KVM with one CPU, and on another machine than in the table, the host killed a program 100 ms after it had begun to fork with 524,288 mappings. Until its end was known it took 573 to 654 ms before, and 103 to 130 ms now. What is left is the end of the process: its memory still goes in one stretch, until slice 4 (SLICES.md, "The builders' gap list").

*What it costs where nobody has to wait:* nothing that shows with 1 MiB, which is one piece: 12.0 µs for a fork before, 12.1 now. With 64 MiB there are two pieces, also if nobody has written since the last fork. The pause between them takes about 1 µs: 17.6 µs before, 18.6 now *(medians of twelve runs of each, by turns)*.

Where nobody could write since the last fork, there is nothing to go over but the lists. A turn of 64 pages goes down to its page table once: `a_fork_goes_down_once_for_a_turn` counts that exactly, on the fake CPU. The first version went down for each page and copied every place, and took 82 ns for each (#4596). Now it's 12 ns.

### F3 A second process, and the container that both are in (C)

*Files:* `carrick-kernel/src/{fork,container,process,thread,sched,job}.rs`; `carrick-ladder/kernel/row_tests/`; `carrick-sync/src/word.rs`, for a thread that is queued though it never slept. The bodies of F0's signatures.

- **A new thread can begin as a copy.** `Begin` has two ways today, the kernel's own and loading *(code)*. It gets a third, with registers and vector state. The vector state has 896 bytes on x86-64 and 544 on arm64 *(measured, `size_of`)*. As a field of `Thread` it would cost every thread that much for life. In an object of its own, which goes once the child has begun, only a fork pays.
- **`commit` asks two questions and then can't fail:** does the caller's `look` refuse, and has the parent been killed? It runs in the caller's lock hold, so whoever kills the family sees the child, or the parent sees the kill. Then, all under `ContainerL`: the child goes into the census, its thread into its process, and the thread onto the list of those that this CPU queues when it opens its last spinlock.
- **A `ForkReady` can be dropped anywhere.** So the child's thread isn't in its process before the commit, or the two would keep each other. And its stack is in the thread until that is queued. `Kernel::start` can do the same, and then it needs no way back for a stack. The idle check counts that stack too.
- **The stack is taken last of all.** A bare `KernelStack` doesn't go back by itself, so a `?` between taking it and giving it to the thread loses it. The draft did that once, and `no_memory_for_a_launch_is_reported` found it.
- **`sched::start` comes apart** into what prepares the stack, which `commit` can do under a lock, and what queues the thread. `Word`'s own errand does the second.
- **A copy counts as loaded** from the start. Otherwise whoever asks `Process::loaded` about one waits for ever.
- **The container is new.** D4.6 relies on it ("its container is ending"), but neither D4 nor the code has one. It ends when its first process ends, and then everybody else in it is killed. **A job then waits for `Empty` and not for the first process's `Closed`.** Otherwise the embedder hears "ended" while children still run, and one that loops for ever would keep the machine from stopping.
- **The embedder's `Kill` ends the container,** not only its first process. That one may be waiting for the host (charter, decision 10), and its children would run on meanwhile.
- **The order of a last thread's exit:** if this is the first process, end the container, so that nobody can start anything new; then as today, up to `Closed`; then leave the census. `Members::end` can't end the container itself, because it holds `MembersL`.
- **`Stop` closes one door, and each container has its own.** `end_all` walks the containers and not the processes, because a child without its commit is in the pool and in no container. So a fork may still get a thread's number after the stop, and only a launch is refused there. Whoever forks then is in a container that is about to end, and hears of it as of any other end.
- **The end of a container marks it first, and then kills its members in portions of 16,** each in a hold of its own. The director's condition was to measure one hold for 2,000 members, as the longest time that another CPU waits for the lock *(two CPUs, medians of 41 runs, `spike/F3-hold` at `aac271cb`; KVM on a Ryzen 9 7950X3D, and an Apple M4 in three such series)*:

  | 2,000 members | One hold, KVM | Portions of 16, KVM | One hold, M4 | Portions of 16, M4 |
  |---|---|---|---|---|
  | All wait for a CPU. `hurry` walks the run queue for each, as in slice 1 | 9.6 ms | 0.77 ms | not measured | not measured |
  | The same, and the queue is linked both ways | 0.18 ms | 8 µs | 63 µs | 1.0 to 1.8 µs |
  | All sleep, the queue linked both ways | 0.63 ms | 16 µs | 64 µs | 1.0 to 1.2 µs |

  So both are needed, and `hurry` takes a thread out of the queue without a walk. Smaller portions gain little: with one member in each, another CPU still waits 9 µs beside sleepers on KVM, and 1.0 µs on the M4.
  **The exception is a signal to many** (2.7): `kill(-1)`, `kill(0)` and a signal to a group reach everybody in one hold of `FamilyL`. That hold is what makes them complete beside a fork: a new child is there before it and gets the signal, or its fork sees that its parent has got it. In portions, a child could come behind the one that has just been told. So another CPU waits longer, sending included *(as above, 2,000 processes and the caller; the kernel that ships; the program measures itself, 41 runs)*:

  | `kill(-1)`, one hold | KVM, median | KVM, 90 % | M4, median | M4, 90 % |
  |---|---|---|---|---|
  | signal 0, so only the walk, all asleep | 0.34 ms | 0.45 ms | 0.08 ms | 0.12 ms |
  | SIGKILL or SIGTERM, all asleep | 1.15 ms | 1.27 ms | 0.14 ms | 0.19 ms |
  | the same, all waiting for a CPU | 1.12 ms | 1.23 ms | 0.13 ms | 0.19 ms |
  | SIGQUIT, which each takes itself, all asleep | 0.90 ms | 0.98 ms | 0.11 ms | 0.14 ms |
  | the same, all waiting for a CPU | 1.10 ms | 1.47 ms | 0.11 ms | 0.15 ms |

  The `kill` call itself takes longer than the hold if the signal ends everybody as it's sent: 12.5 ms on the M4, and on KVM 33 ms in the runs of this table and 51 to 61 ms in a later series *(medians; nobody has looked why the two series differ)*. That isn't work for the signal: whoever is killed runs next, so the sender gives its CPU to all 2,000 and comes back when they have ended. Without that the call takes 2 ms on KVM. With SIGQUIT each takes the signal itself, the call returns after 0.2 ms (M4) or 1.2 to 1.9 ms (KVM), and they end afterwards.

  The cost grows with the number of processes. That has to change when a container has a limit on them, or when the lock is split.
- **A fork can find its parent alive in a marked container.** So `commit` looks at the mark too: it ends the parent there and then, and its look for a kill finds that. `commit`'s signature stays. A child that joined all the same wouldn't live on: its number is higher than its parent's, so the walk would still come to it *(the model `families`, #4636)*. But then the list could grow while somebody walks it. So nobody joins what is marked, and `add` checks that.
- **Nobody ends a container under a lock.** The one kernel lock opens only with the outermost hold, so for such a caller the portions would be one long hold again. `end` takes an `At<Top>`, and no caller needs more: the embedder's `Kill`, the machine's stop, and a first process on its way out. Whoever kills process 1 under `FamilyL` ends that process, and the container goes with it.
- **A launch makes a container, but that is no law.** A personality that makes an empty process and adds a thread to it (`DESIGN.md` 4.7) will want one in its maker's container. No launch needs that, and nothing in this slice does, so there is no function for it yet.
- **`give_way`** is there: 1.3c gave threads a third way to leave a CPU *(code)*. `Cx::give_way` only has to show it to a personality. `Cx::breathe` becomes a drain point, `give_way` and a look for a kill.

*Tests, on both real machines, with two CPUs, by a test personality:*

| Row | Planted |
|---|---|
| `a_copy_goes_on_where_it_was`: registers, vector state, thread pointer and stack | `ChildSeesOldVectors` |
| `a_parent_killed_before_the_commit_has_no_child`, at every step of a fork | `CommitsBesideAKill` |
| `a_child_killed_before_its_first_step` | `ChildSkipsTheLook` |
| `a_container_ends_as_a_process_forks`, with more members than one portion. Somebody ends it, or its first process leaves. It goes on until a kill has come in the middle of a commit 8 times in each way | `JoinsWhileEnding`, `EndsOnePortion`, `TellsNoReason` |
| `a_container_ends_with_its_first_process`, and is empty once the others have left. A copy counts as loaded | `ContainerOutlivesItsFirst`, `EmptyWithTheFirst`, `CopyNeverLoads`, `ChildNeverStarts` |
| `a_container_ends_for_one_reason`, on the fake CPU: two end it at once, and one overtakes the other between two portions | `EachEndHasItsReason` |
| `the_job_ends_with_its_last_process` | `JobWaitsForTheFirst` |
| `who_gives_way_goes_last` | `ProgramKeepsItsCpu` |
| `a_long_loop_breathes`: it's killed by a thread that needs its CPU, and it hears when a time has come. The end of its process hears that too | `LongLoopKeepsItsCpu`, `LongLoopKeepsErrands`, `LongLoopMissesTheAlarm`, `LongLoopIsDeaf` |
| `a_personality_changes_a_thread_pointer` | `ExtraIsOnlyLookedAt` |
| `an_abandoned_child_leaves_nothing`, also after a sleep with it in hand, and if its family refuses it | `UnusedStackIsLost`, `UncommittedIsLost`, `RefusalIsIgnored` |
| `a_fork_without_memory_leaves_nothing`, at each place where it can fail | `LaunchLosesItsStack` |

*It checks itself:* a container that is empty has no process, and one that goes was empty. A process whose container has ended has been told. Nobody joins a container that has ended.

*Yardstick:* none yet. *Done when* the rows pass, and 1.3c's tests of jobs still do. `a_child_that_keeps_stdout_doesnt_hold_the_report` stays: the toy starts its child with a launch, so that one has a container of its own and still outlives the job.

### F4 The first child (C)

*Files:* `carrick-guest-linux/src/family.rs`, which knows nothing of registers, files or a program's memory, so that the model `families` can run that very file. `process.rs` beside it has the calls. `carrick-ladder/tests/{children,fake_linux,linux}.rs`.

*It has* `clone(SIGCHLD)`, with a stack of its own or without, and `fork`, `wait4` for one child or any, `exit`, `getpid`, `getppid`, `gettid`, `set_tid_address`. *Later, in 2.6:* groups, sessions, `waitid`, every option.

```rust
/// One PID namespace: who is known by which number. Everything that ties processes together changes under this lock.
pub(crate) struct Family<S: Sys> { known: Locked<Known<S>, FamilyL, S> }
struct Known<S: Sys> { people: Map<Pid, Number<S>, S>, last: Pid, leaving: Option<Leaving<S>> }      // whatever is in the map can't be given out
struct Number<S: Sys> { person: Person<S>, in_group: u32, in_session: u32 }   // 2.6: a group and a session have a number too, and can outlive their maker
enum Person<S: Sys> { Comes, Lives { member: Ref<Member<S>>, parent: Option<Pid>, belongs: Belongs, .. }, Left(Belongs), OnlyAName(Session) }   // `Comes`: the number is taken, and the fork can still fail
/// A process, as its family knows it. `LinuxProcess` has one, and the family has it from its first moment to its last.
pub(crate) struct Member<S: Sys> { family: Ref<Family<S>>, pid: Pid, children: Gate<Children<S>, ObjectL, S>, .. }
/// A process's own children, in a gate of its own.
struct Children<S: Sys> { all: Map<Pid, Child, S>, row: Map<Stand, Pid, S>, next: Turn, coming: Option<Coming>, .. }
struct Child { turn: Turn, life: Life, group: Group, .. }  // its own copy of the group, because `ready` may look at nothing else
enum Life { Lives, Over(WaitStatus) }
struct Turn { batch: Batch, before: u64 }                  // how many had come to this parent before it. All orphans of one parent are one batch
struct Stand { group: Option<Group>, half: Half, sort: Sort, turn: Turn }   // in this order, so a wait takes the first of its part of the row
struct Place<S: Sys> { .. }                                // room in both maps. It goes with a child to another parent
struct Leaving<S: Sys> { who: Ref<Member<S>>, .. }         // the one process that is just leaving process 1 its children, in as many holds as they need
struct Coming { from: Pid, batch: Batch }                  // those that process 1 has by now. They are here for nobody until their parent has left
enum Means { One(Pid), Group(Group), All }                 // whom a wait or a `kill` means
enum Got { Child(Pid, WaitStatus), NotYet, Nobody }        // `Nobody` is ECHILD
```

- **All memory is taken before the commit:** the child's three places with its parent, by number, in the row of all and in that of its group, its place among the numbers, and its descriptors: `Copying` (2.3). So the exit never allocates.
- **The order of a fork:** make everything; `FamilyL`; `commit`, which runs the look for a signal to the whole group before anything else; link; open the lock. The child runs from then on. There are no signals yet, so F4's look is `|_| Ok::<_, Killed>(())`, with a `// 2.7` beside it. Without the type, it doesn't build where the result goes through `?`.
- **The first process is known from `admit` on,** as soon as its object is there. So a launch can still fail after that, and then the family forgets the process as its object goes.
- **2.7 needs more of a `Person`:** the process for a kill, and the thread for a signal. Neither is in there yet. `LinuxProcess` can't keep them itself: its process keeps it, so neither would ever go.
- **A number is taken before the fork,** so that nothing can fail after it. If the fork fails, the number is free again, and the next child gets it, unless somebody has got a later one meanwhile. Linux takes it last of all, so there no number is left out either *(asked on Linux 6.12: a fork that is ENOMEM, and the next child)*.
- **A wait takes the child that came to this parent first,** and not the one that ended first (#4694). `row` has them in that order, with those that have ended before the others. So nobody looks at every child under the kernel's lock.
- **Orphans go to process 1 already,** to the end of its row and in the order that they had, at most 16 in one hold, and without memory. `subshell` shows it, 1,000 times. After each hold the thread that ends pauses, as it does between its files (`LastOut::pauses`). So its CPU hears of an alarm in the middle of very many children. *Test:* `an_end_with_many_children_looks_at_the_clock`. *Planted:* `AParentsEndNeverPauses`.
- **On Linux a process and its orphans leave in one step.** Here that can take several holds, and nobody may see the difference. So process 1 has them in its row and hides them until their parent has left (`coming`). Until then no wait of process 1 finds one, `setpgid` says that it's no child of its, and `getppid` still says the first parent. If one of them ends meanwhile, it goes back to that parent's row. All other waits go on as if nobody were leaving, so parents that end without a pause hold nobody up (#4722).
- **Only one process at a time leaves process 1 its children.** Another one that has some takes the next hold for the first one, until its own turn comes. So no two batches ever mix, nobody waits for somebody who isn't running, and the holds are no more than before. Whoever has no children needs no turn: it leaves in one hold.
- **Four steps need the lock more than once,** and this is why nothing goes wrong in between:

  | The step | What others may do meanwhile | Why it's right |
  |---|---|---|
  | A wait takes a child. Its number is free in the next hold | Look for that number, or kill the parent | The number is `Left`, so nobody finds a process by it, and nobody new gets it. A kill can't take back what a gate has granted, so the parent frees the number before it ends |
  | A fork fails, or a kill refuses its commit. The number is free in the next hold | The same | The number is `Comes`: nobody has ever found a process by it, and no parent has it as a child |
  | An exit looks whether it has a parent, closes its files, and leaves in a later hold | The parent may end | Then nobody hears of this end, and only the bell for the host was too much. Nobody who has no parent gets one later |
  | A process with more than 16 children leaves | Fork, end, wait, and leave process 1 orphans of their own. Process 1 may end | It is there until its last hold, and until then its children are its own for everybody. If process 1 goes, the other children belong to nobody. `leaving_is_one_step` compares all of that with a plain list in which an end is one step |

- **`clone` looks only at the lower half of its flags,** as Linux does (asked on 6.12 and 7.0).
- **Only memory limits how many children a container has.** One container can take all of it from the others. `RLIMIT_NPROC` comes with slice 4, and a container's own limit with slice 9 or later (`DESIGN.md`, section 11).
- **A child has its parent's features** (#4606). `LinuxProcess::features` is set where a process is made. `admit` takes it from the payload, and a fork copies the parent's, never the default. `execve` keeps the `LinuxProcess`, so it keeps them too. *Test:* a child of a program without `rseq` hasn't got it either, before and after `execve`. *Planted:* `AChildGetsEverything`.
- **A child has its own copy of its parent's descriptors,** as they were at one moment, with the same open files behind them and with the same close-on-exec marks: fork(2). `files::OfProcess::copy` makes it, with all else that the child's `LinuxProcess` has and before the commit. `Cx::fork` knows nothing of descriptors, and takes the child's roles as they are.
- **The order of an exit:** the last thread lets go of the files (`Files::close_all`, 2.3) and runs what that leaves behind; then `FamilyL`; then the status goes into the parent's gate, which grants its wait. If a parent hears of it, the host hears first that an output is closed, with a bell of its own. Otherwise the parent, on another CPU, could tell the host something before that. On Linux nobody can see such a thing: whoever reads both pipes finds the end of the child's no later than what its parent writes next.
- **Very many files close in stretches,** of 128 at most. One short hold takes the whole table out, and they close without the lock. After each stretch the thread pauses (`LastOut::pauses`): what a closed file leaves behind is done, so whoever waited for a pipe goes on at another CPU at once, and an alarm of this CPU is heard. No kill cuts that short. **It doesn't let others have its CPU:** a thread on its way out is first in the queue, or a kill would wait behind a program that computes, and that may be for ever. Giving way comes with time slices, in slice 4. *Tests:* `an_end_with_many_files_looks_at_the_clock` and `the_last_of_many_closes_beside_the_parent`. *Planted:* `AnEndNeverPauses`, `AnEndStopsAtItsFirstPause`.
- **The highest number goes first when a process ends,** as on Linux: whoever has heard the end of one pipe finds that of another one too, if a higher number led there. A file with several numbers goes with its lowest one here, and with its highest one on Linux (`docs/linux.md`). `close_range` begins with the lowest number, though on Linux the highest goes first there too (`docs/linux.md`). *Tests:* `whoever_hears_of_a_low_end_finds_the_high_one`, and on real Linux `linux_ends_the_highest_number_first`. *Planted:* `ApartFromTheLowest`.
- **A number is free again only after the wait that took it has returned under `FamilyL`.** The grant itself holds the later `ObjectL`, so it can't do that.
- **A group and a session keep their maker's number taken,** also after somebody has waited for that one (#4694, fact 9). `Number` counts who is in them, and goes with the last.

*Tests, with real programs:* `the_first_child`, a hundred machines one after another, with exact counts of calls, copied pages and frames, and on one CPU of faults, flushes and trips to the host. `a_child_that_ends_first`, `a_wait_that_comes_first`, `a_wait_without_children`, also on real Linux. `a_process_knows_who_it_is`, `a_parent_hears_the_low_byte`. `programs_that_only_need_children`: `forks`, `kills-fault`, `subshell` and `inherits`. *On the fake CPU, where the test says who ends when:* `a_wait_takes_whoever_came_first`, `orphans_come_after_the_others`, `a_sleeper_gets_the_parent_before_its_orphans`. `a_child_has_its_own_descriptors`: it closes one and its parent still has it, and `F_GETFD` says the same in both. `a_childs_output_closes_beside_its_parent`: the host hears of it before the parent wakes, though the container goes on. That somebody rings for it needs no Linux: `container.rs` shows it in `a_childs_close_is_heard_while_its_parent_sleeps`. *On `family.rs` alone:* `a_row_keeps_its_order`, `leaving_is_one_step`, `no_memory_for_a_child`, `after_the_highest_number`. *On the fake CPU too:* `a_child_has_its_parents_features`, `a_fork_without_memory_is_refused` at each of the 27 places where one program's fork needs memory, `a_kill_beside_a_fork` just before the commit, `a_status_without_a_place`, `a_crowd_that_forks_is_killed` 300 times at varying moments, and `no_memory_for_a_childs_write`. A child's page tables are still empty, so its `write` can run out of memory even at a page that has its bytes, and then the child is killed. *Planted:* `StatusBeforeTheFiles`, `ClosesAfterTheStatus`, `AChildStartsWithThree`, whose table is a new program's, `NobodyIsForgotten` (a wait with no child left sleeps for ever), `NumberStaysTaken`, `LivingIsNobody`, `AnyChildWillDo`, `NobodyHasAParent`, `OrphansAreNobodys`, `AChildGetsEverything`, `NoMemoryIsABadPlace`, `NoMemoryKeepsTheNumber`, `FailedForkKeepsTheNumber`, `KilledForkKeepsTheNumber`, `ABadPlaceIsForgotten`, `UpperHalfOfTheFlags`, `TwoHaveOneNumber`, `WhoeverEndsFirstIsFirst`, `ARowGoesByTheNumbers`, `OrphansComeBeforeTheirParentGoes`, `TwoLeaveAtOnce`, `AForkMeanwhileComesLast`.

*Yardstick:* `first_child`, in all the forms that DOOR asks for and that this slice has: as the first process, and in a forked child.

*Done when* `first_child` prints the same on carrick as on real Linux, on KVM and on the m4, with exact counts of flushes, faults and frames.

### F5 Another program: `execve` (D)

*Files:* `carrick-guest-linux/src/exec.rs`; `carrick-kernel/src/process.rs` for `narrow`, `commit_space`, `reopen` and `OldSpace`; `carrick-linux-abi/src/payload.rs`; `carrick-linux/src/lib.rs`.

- **What is real:** all of exec but for finding the file. Build the new space from the arguments in the old one. All that can fail comes first. Then `narrow`, `commit_space`, reset what exec resets, `reopen`, and `OldSpace::release`. Last of all it closes what has close-on-exec. An `execve` that fails closes nothing, so that comes after `commit_space`: `Files::close_for_exec` (2.3) can't fail and needs no memory. It comes after `release` too, because it may take long and a kill is heard in between. By then nothing is half done, so whoever is killed there ends as in any other call. The process still has one thread, and that function relies on it.
- **What is faked:** the launch brings several programs, each with a path. `execve` finds a path that is exactly one of them, and says ENOENT for any other. Slice 3 puts `Dir::lookup` in place of that one function, `look_up` in `exec.rs`.
- **What the files cost.** The kernel keeps a launch's payload once for all processes that come from it, and gives it back when the last of them has ended. That is never more than a launch may have, which is the control thread's buffer (`ROOM` in `control.rs`). If no file has a path, nobody could find one, and the payload goes as soon as the program has loaded.
- **`narrow`, `commit_space` and `reopen` are `Cx`'s** since F0. `commit_space` had no way to `Thread::space`, which the scheduler reads at each switch *(code)*. It and `reopen` first `check` that the `Sole` has their own thread's number, because another's would build. A `Sole` that is dropped instead of spent stops a test build, as an `OldSpace` does: the process could never have a second thread again, and until slice 4 no program would notice.
- **Which mistake wins,** as on Linux (#4690): the path (EFAULT, ENAMETOOLONG, and an empty one is ENOENT); the file (ENOENT, EACCES); both lists up to their null pointers (EFAULT); how much the path and the pointers alone take (E2BIG); the strings, from the environment's last back to the first argument (EFAULT, E2BIG); what is in the file (ENOEXEC); and memory for the new program (ENOMEM).
- **How much fits.** All strings with their zeros, the path with its zero, and 8 bytes for each string may be a quarter of the soft stack limit, but never less than 128 KiB or more than 6 MiB. That is 2 MiB for the usual 8 MiB. With a limit below 128 KiB, the strings, the path and 8 zeros also have to fit into its whole pages, of which there is always one *(real Linux; no man page says so)*. A program without arguments gets an empty one, and that counts too. The null pointers at the ends don't count. A single string may have 128 KiB with its zero, and Linux doesn't look at the byte behind that. Nothing here depends on the control thread's buffer, because the strings are copied 512 bytes at a time.
- **The strings are read twice,** to count them and to copy them. If they change in between, the new program finds others, but no more bytes than were counted, and each string ends. So a program can't harm the kernel that way, and no memory is needed for them.
- **A long one gives way.** The usual 2 MiB can be 232,996 empty strings, and they take three walks: to count them, to measure them and to copy them. The kernel isn't preempted, so `Steps` in `load.rs` counts pieces of at most 512 bytes and breathes after every 128 of them. A kill is heard there. The launch of a large program does the same. For empty strings, 128 steps take 45 µs *(measured: x86-64 on KVM)*, and `core.md` wants less than 50. It doesn't breathe after each piece, because whoever breathes gives its CPU away, perhaps to a program that computes.
- **What a new program finds:** its registers are 0 but for `sp`, and so are its thread pointers and vectors. The floating-point control words are as at a start. A caught signal has its default action again, an ignored one stays ignored, and all lose their flags, restorers and masks. There is no alternate stack, but `sigaltstack` still says whether the old one had `SS_AUTODISARM` *(real Linux; no man page says so)*. The robust list is empty. The signals that are held back stay so, and so do the limits, the umask, the numbers in the family and every descriptor without close-on-exec, even above the limit. `LinuxThread::begin_again` names every part of a thread and a process, and says what becomes of it. So whoever gives a part something new decides there: what waits for a signal, the end of the heap, the place that `set_tid_address` names, and `rseq` in slice 4. What an `execve` changes for the parent and for the children is in the family, 2.6.
- **The new stack's length doesn't go by the limit.** It's 8 MiB, as for a launch (2.2). Linux ends a program with SIGSEGV if it needs more than a tiny limit allows, and here it runs.
- **A difference on purpose: ENOEXEC where Linux ends the program.** Linux lets go of the old program before it has looked at all of a file. Some files stop it after that, and then nobody is left who could hear of an error, so it ends the process with SIGSEGV. Our loader looks at the whole file first. So `execve` says ENOEXEC, and the old program goes on. A shell may then try the file as a script. Those files have a part with more bytes in the file than in memory; a part in the kernel's half, at address 0, or at another place in its page than in the file's; no part at all; or an entry where nothing is or nothing may run.
- **What is ENOEXEC here and runs on Linux.** These are all of them, and `program.rs` has the reasons:

  | Ordinary files | |
  |---|---|
  | a script with `#!` | slice 3, with the paths |
  | a program that wants an interpreter, so every dynamic one | slice 3 |
  | a program for the 32-bit CPU of the same family | no slice has it |

  | Files that no ordinary linker makes | |
  |---|---|
  | its first bytes say 32-bit or big-endian, and all the rest is as it should be | Linux doesn't look at them |
  | more than 73 program headers | 6.12 refuses them too, and 7.0 runs up to 1,170 |
  | two parts that share a page or have the same address | Linux gives the page the rights of the last one |
  | a part that goes on behind the end of the file | a program that looks there gets SIGBUS: mmap(2) |
  | an entry in the page of a part, but not in the part itself | |
  | a part below 64 KiB | on Linux it's a setting of the machine (`vm.mmap_min_addr`) |
  | a part above 47 bits | on Linux it depends on the CPU |
  | it can go anywhere, and has addresses above 46 bits all the same | Linux moves its lowest part, and we add the same to all |

  And the other way round, a program that can go anywhere and whose first part has nothing in the file runs here, and 6.12 kills it. For ELF files, two tests keep this list whole: `a_program_runs_here_if_it_runs_on_linux` asks Linux about one of each kind, and `a_random_program_runs_here_if_it_runs_on_linux` about 3,000 others, and fails for any difference that isn't here.
- **ENOMEM, and not SIGSEGV or a later end,** is for a file whose parts leave no room for a stack, or that has more writable memory than the machine.
- **Without memory, it matters whose page it was.** If the new space has none, `execve` says ENOMEM and the old program goes on. If an argument's page in the old one has none, the program ends (section 4, item 6). Both are `AccessError::NoMemory`, so no `From` may decide it: `Failed` in `exec.rs` has a case for each.
- **It needs copies into a space that isn't active,** for the new program's first stack. That is 2.1's held copy.

*Tests:* `first_program` in `a_child_becomes_another_program`; `becomes`, the same without a child; `execs`, all that is refused and which mistake wins; `fresh`, `a_new_program_keeps_what_linux_lets_it_keep` and `a_new_program_has_one_flag_of_the_old_stack`, what the next program finds. *On the fake CPU:* `a_child_becomes_another_beside_its_parent`, which sleeps in `wait4` meanwhile; `a_pipe_says_that_a_child_is_another_program`, as the libraries that start programs do it (and `a_new_program_has_the_pipe_of_the_old_one` on real Linux too); `no_memory_for_a_childs_exec`; `an_argument_goes_while_it_is_copied`, because another CPU changes its page between two walks; `an_exec_that_fails_changes_nothing`, at every allocation; `a_kill_ends_a_long_exec`, in each of its three walks, and `a_kill_ends_a_long_load`; `a_kill_ends_an_exec_at_each_wait` (in 2.8's `stumble`), up to its `narrow`; `a_kill_beside_a_commit`, and the same in the model in every order, `model::execs`; `whoever_closes_many_gives_way`; `a_program_changes_2000_times`; `an_old_space_goes_from_every_cpu`, and `an_old_space_goes_beside_a_busy_cpu` on the fake CPU. *Planted:* `NarrowForgetsAKill`, `ReopenForgetsAKill`, `AnExecCantBeKilled`, `OldSpaceStaysActive`, `AnOldSpaceIsKept`, `NobodyMissesARelease`, `NobodyMissesAReopen`, `AnExecNeverReopens`, `AKilledExecKeepsItsNewSpace`, `TheKernelsOwnThreadGivesItBack`, `AnyonesSoleWillDo`, `CountingIsOneStretch`, `MeasuringIsOneStretch`, `StringsAreOneStretch`, `AProgramIsOneStretch`, `AStretchIsTooLong`, `ClosingIsOneStretch`, `ClosingIsDeaf`, `ClosingStopsAtABreath`, `UpperHalvesStay` and `ASelectorStays` (in x86-64's CPU layer), `AChildFindsNoFiles`, `TheOldOnesNeedIsRefused`, `ClosesTooEarly`, `ExecClosesNothing`, `OnlyThreeSurviveAnExec`, `AnExecForgetsTheStackLimit`, `ASmallStackHoldsAll`, `HandlersSurviveAnExec`, `NobodyIgnoresAnyMore`, `FlagsSurviveAnExec`, `TheOtherStackStays`, `AnExecForgetsAFlag`, `AnExecHoldsNothingBack`, `ARobustListStays`.

*Yardstick:* `first_program`; and `execpermitchurn` with `EXECPERMITCHURN_MODE=execve`, which needs a second record. It has Rust's standard library and asks for memory first of all, so it needed 2.2 as well.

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

**What a new syscall family needs.** The door can't do without its lists: `Call` is matched in full, so a call without a place doesn't build. So **one small pull request by the keeper gives the family its place,** as F1 did for this slice: its calls in `Call` with both CPUs' numbers, their lines in `door.rs`, its part in `LinuxProcess` and `LinuxThread`, and its own files for code, mistakes, tests and programs, which are empty but for the declaration of each call's arguments (`SLICES.md`, 1.5b). All its calls answer "unwritten". From then on the family edits only its own files.

**If it can be switched off,** it is in the list of features already, or that pull request puts it there (`DESIGN.md`, section 7). The door asks about its calls by itself. Whoever writes a call with a flag from that table, or a file, asks `me.process.features.has(..)` there, and finds out what real Linux says where the table has "open".

### 2.1 Pages that come when they are touched (B)

*Files:* `carrick-mem/src/{space,transfer}.rs`, and the tests of F2. **Built** (#4679, and the rest in #4710).

- **`map` takes addresses, and no memory for pages.** A page's place is empty until the first touch. The table of 512 places, too, comes with the first touch in its 2 MiB. `mmapcage` reserves 8 GiB, and its tables alone would take 16 MiB otherwise. The space has these tables, its blocks, in a map, so not even a list of them grows with the mapping, and whatever goes over a mapping leaves out what nobody has touched.
- **`PROT_NONE` is a private mapping without rights,** not `Mapped::Reserved`, because a program may open it later with `mprotect`. `Reserved` refuses that, and only the loader makes one (2.2). Built with 2.2.
- **Nothing is allocated under a lock.** `resolve` looks, lets go, takes what was missing, and looks again. Each round follows an allocation that worked.
- **A copy into another space is made while the page is held,** as F2 does it for the CPU's own copies. `Transfer` makes the page present and moves the bytes through the kernel's own window, with the layout lock held and no spinlock:

```rust
/// Calls `f` with the program's page at `va`. No fork, no unmap and no repair can get in between. `f` only moves bytes.
fn with_page<H: MayWaitForever, R>(&self, at: &mut At<'_, H>, me: &Current<'_, S>, va: UserVa, k: Access,
    f: impl Fn(&Racy<'_>) -> R) -> Result<R, AccessError>;
```

- **The same path reaches a space that isn't active.** `control_copy_into_another_space`, which expected the kernel to stop there, is now the ordinary test `a_copy_into_another_space`.
- **No memory for a page ends the program** that needed it, with `How::OutOfMemory` (section 4, item 6).
- **Memory that is on its way back is waited for** (#4964). What a CPU drops goes on its own drain list first, and with it a space and all its pages. So for a moment a frame is neither free nor anybody's, and a program that needed one just then was killed, beside a `munmap`, an `execve` or the end of another program. Now whoever finds no frame stands in line. `Line` in `frames.rs` is the one place that decides, and this is its rule:
  1. **What is on its way:** a frame has an owner, is free, or is on its way on a CPU whose bit is set. The bit is there before the frame leaves its owner, and goes once that CPU's list is empty. For an unmap that's before the flush. A CPU never sleeps, changes to another thread or goes back to a program before that, and a test build stops if one does. So a long change that gives way (#4965) has nothing on its way in the pause, and says so again with the first page that goes after it.
  2. **Who gets what comes back:** whoever finds no frame gets in line in the same hold of the lock, and what comes back goes to the line in the hold that brings it, in order. So a giver that wants a frame again gets in line at the back.
  3. **What decides "no memory":** only the first in line can hear it. As it becomes the first, it notes whose bits are set, and it's refused once each of those CPUs has emptied its list. So at that moment each frame that fits had an owner.
     Whoever gets in line has looked through all spaces for pages that came along and that nobody has used (SLICE3.md, "New memory comes in groups"). If new ones have come by the time that it would be refused, it looks again, and gets in line at the back. Nobody is refused while somebody else still looks. A look has the space that it is in, and if that space's program ends meanwhile, all its memory comes back with the look.
  4. **Nobody waits for ever:** everybody waits at most for one emptying of each CPU, times its place in line, for one look of each thread, and for the ends of those that are refused before it.
  5. **Who is refused, and ends of it:** a page fault without memory always ends its program. So nobody else is refused until all has gone that goes with that program. That's always the program's thread with its stack, and all that the program has let go of before, once the list of the CPU that did it is empty. If the program is the only one in its space, it's the space too, once that is taken apart, perhaps on another CPU. The stack usually comes back after the space, but it may come first if another CPU still has the space. So neither is enough alone (#5023). If another program has the space too, as after `vfork`, that one goes on, and nobody waits for the space (#4985). Who is the last program in a space is counted in the hold in which it lets go. What comes back goes to the line meanwhile. If it isn't enough for the next one, that one is refused then, and not before. If the page fault needed a frame only to cut a piece of the heap from it, and a piece has come back by then, the program goes on, and it no longer counts as refused. The function that refuses looks for that piece itself, so no caller can forget it.

  Whoever waits for a frame does it in one function, `Frames::take_or`: a touch, a fork, an `execve`, a launch. A change that has its space's list only asks whether there is a frame at once, lets go of the list if not, and then takes it there too. Whoever finds a frame and nobody in line is done after one hold, as before. It can't deadlock: a CPU needs nothing to empty its list that a sleeper can hold. If the list is the taker's own, its CPU empties it as the taker goes to sleep. A kill takes nobody out of the line, because the wait is short. What the killed one gets comes back as it ends. The end of a refused program (5) can't wait for the line: from the refusal on, its thread takes no memory and waits for nobody, and what its roles do at the end gets a token that can neither sleep nor take a frame. A test build stops if it asks all the same. It goes to the front of the run queue, and whoever stands in line has left a CPU for it. Whoever wants neighbouring frames may be refused while single ones are free. Those behind it wait for that, and then have them. Whoever has waited goes to the front of the run queue for that one time: it may have a turn at a pipe, and didn't choose to give up its CPU. Nobody waits for a frame under a spinlock, or with a space's list, because `MayAllocate` doesn't let them.

  **The rule says how many die, not who.** Whoever needs a page while everything has an owner is refused, as decided in section 4, item 6. So a parent can die for a child that could never have fitted. The program `leak_fill 18` shows that on a machine with 20 MiB: the child gets the last free page, then the parent needs one, and the container ends with it. Slice 5 chooses the victim (#4980).

  A space that only a CPU still has is on no list. So a CPU that goes from a program to a thread of the kernel's own lets go of the program's space at once, as an idle one does. **What still counts as somebody's:** the pages that an unmap hasn't come to yet, and all that a killed program has until it runs again and ends. So whoever kills a program and needs memory at once may be refused before the killed one has left. A kill can't be noted as in 5, because the killed one may itself stand in line, or wait for somebody who does. It's the same for a call that finds no memory for its program's page: it ends the program too, but it has to find its way out first, and nobody notes that. And while a CPU changes from one thread to the next it still has the last one's space: if that program ends elsewhere just then, nobody knows yet that its memory comes back.

  *Tests:* `a_touch_waits_for_an_unmap`, `a_touch_waits_for_the_flush_of_an_unmap`, `a_touch_waits_for_a_space_that_ends`, `a_touch_waits_for_the_pages_of_a_space`, `a_touch_waits_for_its_own_cpu`, `whoever_unmaps_waits_for_nobody_else`, `a_piece_waits_for_its_own_cpu`, `a_touch_waits_for_each_cpu`, `a_touch_waits_for_nobody_who_comes_later`, `a_touch_waits_for_who_came_after_the_last_one`, `whoever_is_in_line_has_a_page_at_the_next_pause`, `whoever_gets_in_line_looks_again`, `the_next_in_line_is_not_refused_too`, `a_long_run_holds_nobody_up`, `a_kill_holds_the_line_up_for_nobody`, `enough_for_4_cpus`, `enough_for_8_cpus`, `enough_for_16_cpus`, `too_little_for_16_cpus`, `whoever_waited_for_memory_goes_on_first`, `a_pipeline_waits_for_the_memory_of_an_old_program`, `an_old_space_goes_beside_a_busy_cpu`, `one_program_ends_where_one_is_enough`, `one_ends_after_the_other`, `a_refused_program_is_killed_too`, `a_container_ends_beside_a_refused_program`, `one_cpu_is_enough_for_an_end`, `a_refused_program_finds_a_piece`, `a_refused_child_finds_a_piece`. With two programs in one space, in `fake_linux/vfork.rs`: `a_refused_borrowers_pipe_is_for_the_next`, `a_refused_borrowers_stack_is_for_the_next`, `nobody_waits_for_a_memory_that_lives_on`, `a_refused_borrower_ends_alone`. *The model* `memory` in `carrick-kernel` runs the same code, and its bits are loom's. *Planted:* `NobodyWaitsForMemory`, `OnlyFramesAreOnTheirWay`, `TheFirstToGiveWillDo`, `NotesBeforeItsInLine`, `TheNextOneIsRefusedToo`, `PassesTheLine`, `AnUnmapTellsNobody`, `OnlyTheFirstPieceTells`, `ACpuGivesForEver`, `WaitsUntilNobodyGives`, `NobodySaysThatAllIsBack`, `NobodyLooksForAPieceAgain`, `NobodyWaitsForItsEnd`, `NobodySaysThatItsGone`, `TheNoteWaitsForASharedSpace`, `TheLastKeepsTheNote`, `OneNoteHidesTheOther`, `TwoHoldsForOneCount`, `ABorrowerIsntCounted`, `AnOldSpaceStaysCounted`, `TheNoteGoesWithTheSpace`, `TheNoteGoesBeforeTheStack`, `AnEndTakesMemory`, `WhoGoesOnStaysNoted`, `TheEndComesFirst`, `TheKernelsOwnThreadKeepsASpace`, `MemoryComesBehindPrograms`, `MemoryStaysInFront`.
- **Two threads after the last free page** are for slice 4. Both touch the same new page, and each takes a frame before it has seen the other. If only one is left, the second thread finds none, and the program ends although its page is there by then. Whoever finds no memory has to look at the page once more before it gives up. No test asks for that yet, because no program has two threads before slice 4 (#4687, item 2).
- **What could never be there all at once isn't begun.** One writable private mapping that is larger than all of the machine's memory is refused, as `NoMemory`. Real Linux 7.0 does so: it refuses to start a program with 4,000 GB of zeros on a machine with less, and starts one with 1 GB *(record)*. What nobody can write to has no limit, there or here (#4701, fact 2). The loader has this rule, and not the space, because it's Linux's. A smaller program may start, and may end later as `OutOfMemory`. (Decided on 2026-12-23, in the review of #4679.)

*Where it meets a fork:* rows 21 to 23 of section 5, rows 26 and 27 if there is no memory, and row 24 for two touches. A fork and a touch both hold the list alone, so a fork can only come between two rounds of a touch. Between two pieces of a fork, a touch goes on if the page has its entry, and otherwise waits for the end of the fork (F2).

*Tests:* `a_page_comes_at_the_first_touch` (counted), `a_large_mapping_costs_nothing`, `a_copy_beside_an_unmap`, `a_copy_into_another_space`, `a_copy_in_pieces_into_another_space`, `a_copy_in_pieces_goes_on_after_no_memory`, `memory_runs_out_at_a_touch`, `a_program_too_big_for_memory_is_not_started`, and the five of section 5. Two more of the plan's have other names. `a_copy_into_an_untouched_page` is in `a_page_comes_at_the_first_touch` and `a_copy_into_another_space`, where the kernel's own copies are the first to touch a page (`ACopyTriesOnce`). `a_copy_beside_a_fork` is F2's `a_fork_beside_a_copy` (`RepairLetsGoBeforeTheBytes`). *Planted:* `TouchTakesTwoFrames`, `ZerosNotPublished`, `StartsWhatNeverFits`, `RefusesWhatIsOnlyRead`, `AStackAlwaysFits`, `ATouchLooksOnce`, `AChildMissesABlock`, `AForkFlushesAlone`, `RepairForgetsTheRest`, `OnlyTheLastPieceCounts`, `NoMemoryForgetsTheBytes`, `TheBytesComeTooLate`, `AMappingPaysForItsLength`. Two of the plan's names were there already: `FreshPageNotZeroed` is `FrameNotZeroed`, because only `Frames` zeroes, and `HeldCopyLetsGo` (the lock opens between the repair and the bytes) is F2's `RepairLetsGoBeforeTheBytes`.

*Yardstick, together with 2.2 and 2.4:* `mmapzerofill`, `mmapreuse`, `mmapanonreuse`, `mmaprecl`, `mmapcage`, `pagetablegrow`, `bigallocfree`, and our `untouched`.

*Done when* these pass. The copies have been measured (section 4, item 3).

### 2.2 Linux's memory calls (B)

*Files:* `carrick-guest-linux/src/{memory,load}.rs`, `carrick-linux-abi/src/mapping.rs` for the types of the flags, and `carrick-mem/src/space.rs`. The programs `maps` (what is refused, and which mistake wins) and `mappings` (what happens otherwise) ask real Linux on both CPUs *(record)*, and #4701 has more facts.

- **`mmap`, `munmap`, `mprotect`, `brk`.** Private and anonymous only. `MAP_FIXED`, `MAP_FIXED_NOREPLACE`, `MAP_NORESERVE` and hints work.
- **Unwritten cases (3.3):** a file, `MAP_SHARED`, `MAP_DROPPABLE`, `MAP_GROWSDOWN` and x86-64's `MAP_32BIT`. `mremap` and `madvise` come in slice 3.
- **How much a process may have:** `RLIMIT_AS` for all its addresses, and `RLIMIT_DATA` for private pages that it may write to, less its stack. `mmap`, `mprotect` and `brk` ask inside `Space::change`, before they change anything, so no sum is old. The limits themselves they read just before that. With threads, another one could change a limit while a call waits for its turn, so slice 4 has to read them inside. `Has` goes over all mappings and adds them up, and only for a process that has set a limit. Nothing is counted for the others, which is nearly every one. What gives way to a new mapping doesn't count any more. Of the stack only what Linux would have by now counts: a page for each that the program's strings are in and 32 below them, or down to the lowest one that somebody has touched. The pointers to its arguments are touched from the start, so with many of them that is lower *(asked on Linux 6.12)*. Where that is at first, the space keeps beside the heap's two ends. A soft limit of 0 for the data means the hard one. *(record: `prlimit64-memory`)* `execve` counts what the new program will have from its file and its strings (`will_have`), before it brings a page of it: a program that is too large takes no memory from anyone, not even for a moment. *Planted:* `ItIsBroughtAllTheSame`. Whoever starts threads over many mappings and sets a limit pays for the walk in each call: measure it then, and only then keep a sum (#4778).
- **What may be promised.** One mapping that a program may write to is at most as long as all of the machine's memory, and a page more is ENOMEM. Each is looked at by itself, so three of three quarters each are fine, and then a touch can find no memory (section 4, item 6). It counts when it's made and when `mprotect` opens it. A fixed map over others needs only what those haven't been promised yet. `brk` has the same limit for what it adds. The first stack has no limit: on Linux it begins short, and each step that it grows is promised by itself. Here it's a mapping of 8 MiB from the start, and a machine may have less. What nobody may write to has none, and neither has `MAP_NORESERVE`, which a mapping remembers *(record; the exact page in #4687)*. A fork promises everything once more, so it is ENOMEM for a program with a mapping that has become too long since. It asks that for each mapping as it copies it. If a program closes what it has never touched, the promise is forgotten *(asked on Linux 6.12; it depends on how much memory the machine has, so it is no record)*. All of this is one plain list of eight places in `promises_are_kept_as_a_list_says`, and random programs have to get its answers. The same list has gone beside Linux 6.12 with 40,000 such programs, and no answer differed. This is Linux's default, `overcommit_memory` 0.
- **A space has one set of pages, by address,** and not one for each mapping, as the first plan had it. So mappings are cut and joined without moving a page, and a fork finds each page once, however they were cut. A block of 512 places covers just what one page table does. Its places are in a list, which parent and child share after a fork (F2). `mremap` in slice 3 moves pages to other places in the set. The set is part of the list of mappings, under its lock, and has none of its own. Whoever changes a page has the list alone anyway (section 4, item 1), so a lock for each set never let two touches go side by side, and cost each touch four holds. *Measured on KVM, x86-64, eight interleaved pairs, the median for one touch of a new page, each CPU in its own mapping: with 1 CPU 4,718 ticks before and 4,638 after, with 4 CPUs 16,255 and 16,087.* A fork still takes 64 pages in each turn, and looks for a kill before each. It goes over places and not over addresses, because the highest block has a place that is no user address. Without that, a program whose stack is there stopped the kernel when it forked (`a_child_has_the_highest_pages`).
- **An unmap gives back all that was only for what is gone.** A block goes when no mapping reaches into its 2 MiB any more, and its page table with it. So do the tables above, once no block is left in their 1 GiB or 512 GiB. Without that a program that uses one place after the other would never get those frames back, and each fork would look through all its empty blocks: 402 frames instead of 2 after 400 places. A table goes as a page does: first its name, then a flush, and only then the frame, because a CPU may still be on its way through. The flush of any page that was found through a table is enough for the table *(Intel SDM Vol. 3, 5.10.4.1; Arm DDI 0487, `TLBI VAE1IS`)*. A shootdown has room for 64 pages and six tables, so an unmap of up to 64 pages still needs one flush. Such a block goes whole: its entries, one flush, and then the list, with all that is in it. If another space has the list too, that needs no memory, and no page is counted. Only where something beside the range stays mapped, at its two ends, does it take a list of its own. If there is no memory for that, `munmap` and a heap that shrinks leave the pages in the shared list. Nobody sees them there, and a new mapping takes them out first, which is ENOMEM without memory.
- **What a new mapping covers costs nothing any more.** Each 2 MiB in its range that has no page left loses its list and its page table, also where the mapping covers only a part of it. The next touch brings both again. Some allocators give memory back that way and keep the addresses, and a fork would go over all that they leave (`what_is_gone_costs_nothing`, exact frames; planted: `BlocksStayUnderANewMapping`).
- **A long change goes in pieces,** whether it unmaps, maps over others or changes rights. A piece has up to 64 pages, and for rights up to 512, in 64 mappings at most. What nobody has touched doesn't count. A block that goes whole is one piece, with up to 512 pages and as many mappings. If another space has its list too, it has to be: in pieces, a new mapping would have the old pages for a moment. In between the list is let go, so a thread that touches a page elsewhere waits for one piece at most, and a kill ends the call within one. All the memory for the list comes with the first piece, before anything changes, so ENOMEM still means that nothing has happened. *After each 2 MiB it gives way* (`Sys::pauses`, #4965), as a long fork does: the CPU does what others want of it, and then it's their turn. It keeps the space's `change`, so a second change stands in line for all of the first. What has gone is free before that, because whoever finds no memory waits only for what the CPUs give back just then. Whoever looks for a mapping (`Mappings::find`) gives way after 256 of them, and hears a kill there. *A program can tell the pieces in one way,* which is in docs/linux.md. Otherwise nobody can: a fixed map replaces each piece in one hold, so another thread finds the old page or the new one and never a hole; the rules are asked once for each mapping, however many pieces it takes; and what is new becomes one mapping, which has nothing of the old one. Pages that go are flushed with each piece, because their addresses or their page table may be used again at once. Rights are flushed once, before the list is let go for the last time. Whoever uses a new right in the middle of the change, on a CPU that remembers the old one, sleeps until the change is over. It has let go of the list by then, and holds only locks that come before the change in the order, so the change never needs one of them. It's next after the change, so no second one comes before it, and a kill ends its sleep. Nothing else can meet this: an unmap and a map over others flush with each piece, a fork only takes rights away and flushes before it lets go of the list, and an old space goes only when no CPU has it any more. *Measured on KVM, x86-64, one CPU: beside an unmap of 1 GiB, a program that asked for the CPU all the time waited 46 to 85 ms at once. Now half of its waits are 0.08 to 0.10 ms or shorter, by the run. With nobody beside it, the unmap takes as long as before.* *Measured on KVM, x86-64, two CPUs, five interleaved pairs, the median: a thread that touches one page all the time, while another one changes 4,096 pages, waits at most 593,000 ticks for an unmap (12,379,000 before), 421,000 for `mprotect` (922,000) and 567,000 for a map over others (4,265,000). To map a page and unmap it takes 1,890 ticks (1,764).* *That was before private blocks went whole too (#4821). Since then the longest piece of an unmap has 512 pages instead of 64, and takes about 117,000 ticks (KVM, x86-64: 228 a page, over 512 MiB). The wait of another thread wasn't measured again.* If somebody else touches all the time, the long call itself takes longer, because it lets them in each time: `mprotect` 2,540,000 ticks (767,000).
- **The space knows nothing of Linux.** `Space::change` lends what is mapped to a personality, which looks and changes as it likes, and nobody else changes anything until it's done. So Linux's rules are all in `carrick-guest-linux/src/memory.rs`: which mistake wins, what a hint is worth, how much may be promised, how a heap moves. The space offers only what every personality needs: the first mapping in a range, the highest gap, and to map, unmap and protect a range. It keeps two things for the personality without looking at them: a byte with each mapping (`Mark`), and three addresses (`Notes`). Mappings with different marks never become one. *One lock more:* `change` waits for whoever is at it, and a kill ends that wait. The list has its own lock inside of that, so that a thread that only touches a page doesn't wait for all that a call does.
- **The heap is two numbers in the `Space`,** where it begins and where it ends: the space's `Notes`. It isn't a mapping, because a program may take a page out of its heap, protect one, or map something there, and `brk` goes on by its two ends *(record)*. In the `Space`, because a fork then copies the numbers and the mappings in one moment, and two processes that share their memory (`CLONE_VM`, slice 4) share the heap too, as on Linux.
- **Neighbours that are alike are one mapping,** as on Linux: the same rights, and the same mark, which is Linux's promise. Whatever puts a mapping into the list joins it with its neighbours, `mmap`, `mprotect` and `brk` alike. Otherwise a program that changes a page and changes it back, or whose heap grows a page at a time, would get thousands of them. And a program can tell: the promise is about each mapping by itself.
- **One page stays free behind the heap.** Bytes in the heap's last page stay, and whole pages come back as zeros.
- **New mappings come from the top down:** the highest place that is long enough. A hint is taken if all of its place is free.
- **256 pages below the stack are kept free,** as many as on Linux. Otherwise the first mapping would lie right below it, and a stack that grew too long would go on in there. The loader puts a `Mapped::Reserved` there, so the space needs no rule of its own. The program hasn't mapped that, so `mprotect` finds nothing there, whatever rights it brings. With `PROT_GROWSDOWN` a range may begin there: it's as if it began with the stack, which doesn't grow by that *(record: `below_the_stack`)*. *Planted:* `WhatIsKeptFreeHasRights`, `AHoleBelongsToTheNextOne`.
- **`mprotect` goes from the lowest page on,** and stops at the first hole, or at the first mapping that can't have these rights. What came before has them *(record)*.

**Where it differs from Linux on purpose:**

| | Linux | Here | Why |
|---|---|---|---|
| Two alike neighbours that a program has touched, each by itself. Or `mprotect` makes one that was touched like a neighbour that wasn't | Stay two | Are one | Linux keeps something of its own for each that is touched. Only `/proc/self/maps` shows it, and a promise for more than all memory |
| A fixed map that is refused for its promise, over a part of a mapping | The mapping is in two pieces afterwards | Nothing has changed | The same two places show it |
| `PROT_EXEC` alone | Can't be read on a CPU with protection keys, and can on others | Can be read | As on a CPU without them |
| `MAP_FIXED_NOREPLACE` right below the stack | Works | EEXIST | The free pages are a mapping |
| `MAP_LOCKED`, `MAP_POPULATE` | The pages are there at once | They come when they are touched | Nothing is ever swapped out, so a program sees only the time |
| A stack that grows past `RLIMIT_AS` | SIGSEGV | It grows, up to 8 MiB | It's one mapping from the start, and no touch counts all that the process has |
| A heap that is too long only together with the data in the program's file | `brk` does nothing | It can still shrink | Giving memory back does no harm |
| More than `RLIMIT_MEMLOCK` in all | EAGAIN | EAGAIN only for a call that wants more by itself | Nobody has less memory for it, and a child doesn't inherit what is locked |

`MAP_HUGETLB` is ENOMEM, as on a Linux where nobody has set large pages aside. With `MAP_NORESERVE` such a Linux gives a mapping, and each touch of it is a SIGBUS. That is an unwritten case. A size that the CPU doesn't have is EINVAL. So is an offset inside a large page, and a length that wraps around once it's in large pages. Linux looks for the pages and at the offset only when it has made room, so what was at a fixed place is gone, although the call fails. The limits for addresses and data come before that: if one of them refuses the mapping, nothing is lost *(record: `orders`)*.

*Tests:* the ladder compares carrick's answers with the records in `maps`, `mappings`, `mappings-child` and `orders`, which has two mistakes in one call, and what only a locked page or the first stack can ask. In the space: `the_heap_grows_and_shrinks` (against a list that does what the record says), `a_heap_that_meets_a_mapping`, `a_mapping_is_cut_anywhere` (changes of one piece, and of many), `alike_neighbours_are_one`, `a_long_change_is_one`, `a_touch_comes_between_two_pieces`, `a_write_comes_before_the_flush`, `what_is_gone_costs_nothing` (exact frames, for places 2 MiB, 1 GiB and 512 GiB apart, one by one and all at once, and for a heap and a child), `a_stack_ends_at_a_hole`. In `carrick-linux-abi`: what each argument means, such as `what_the_flags_of_mmap_say`. On the fake CPU: `a_right_reaches_to_the_last_page`, `a_promise_is_for_one_mapping`, `promises_are_kept_as_a_list_says`, `a_kill_ends_a_change_within_a_turn`, forty kills in each of the three, `a_long_change_gives_way_after_each_two_mib`, `a_long_change_gives_way` with the real scheduler and one CPU, `a_kill_ends_a_long_change` there, `a_kill_in_a_pause_ends_a_long_change`, `a_second_change_waits_for_one_that_gives_way`, `a_search_sees_each_mapping_once`, `a_blocks_pages_go_before_a_pause`, `whoever_waits_for_a_right_is_next`, `a_kill_ends_the_wait_for_a_new_right`, and `a_killed_change_flushes_first`. In the loader: `a_program_at_the_top_has_no_heap`, and `nothing_is_left_after_two_thousand_programs`, whose machine has less memory than a stack can have. The plan's `what_mmap_refuses` is the program `maps`. *Planted:* `HeapKeepsOldBytes` (a heap that shrank and grew again shows what was there) and its counterpart `TheHeapsLastPageGoesToo`, `TheHeapTouchesOthers`, `NeighboursStayApart`, `BlocksStay`, `UpperTablesStay`, `ABlockGoesWithItsFirstMapping`, `ATableGoesBeforeTheFlush`, `ATablesEndIsntFlushed`, `MapTakesOutFirst`, `AChangeIsDeaf`, `AChangeKeepsItsCpu`, `TheKilledGiveWay`, `ThePagesWaitForTheOthers`, `ASearchIsDeaf`, `ASearchIsOnePiece`, `NobodyComesInBetween`, `AChangeFlushesLater`, `AFailedChangeFlushesLater`, `NobodyMindsAnOldEntry` (what a test build's check is for), `NobodyWaitsForANewRight`, `AWaitForAChangeIsTwo`, `AWaitForAChangeIsNoTurn`, `OnlyTheFirstPieceHasRoom`, `EachPieceIsAsked`, `EachPieceJoins`, `EachPieceFlushes`, `EachPageGoesDownItself`, `ACopyHasNoNotes`, `ATouchLeavesNoTrace`, `AForkWalksAddresses`, `PromisesWhatNeverFits`, `APromiseStays`, `WhatGoesIsPromisedToo`, `AForkPromisesNothing`, `LocksWithoutALimit`, `OnlyTheseGrowDown`, `IfFreeGoesOver`, `ALargePageBeginsAnywhere`, `LargePagesTakeNothingAway`, `ALargeLengthNeverWraps`, `AHintIsNoMatter`, `AnyGapWillDo`, `NoGuardBelow`, `StackHas128KiB`, `AStackIsPromisedWhole`, `NoRoomForAHeapIsNoMatter`, `ANullPointerIsAPlace`, `TheEndIsNoHole`, and one for each type. *The limits:* `prlimit64-memory`, and on the fake CPU `a_new_program_fits_into_its_limits` and `a_limit_stops_no_stack_and_no_smaller_heap`. *Planted:* `MemoryHasNoLimit`, `NoDataIsNone`, `AStackIsData`, `AStackCountsWhole`, `SharedMemoryIsData`, `LongStringsAreOnePage`, `PointersTakeNoPages`, `WhatGivesWayStillCounts`, `AHeapOnlyGrowsIntoItsLimit`, `OnlyNewDataCounts`, `WhatIsKeptFreeCounts`, `ANewProgramMayHaveAnything`, `ASmallerHeapIsNewData`. The plan's `FixedKeepsTheOldPages` is 1.1e's, in `a_mapping_takes_anothers_place`.

*Yardstick:* `brkheapgrow`, and 2.1's. *Done when* `maps`, `mappings` and `orders` give Linux's answers. The listed programs need 2.4 as well.

### 2.3 Descriptors, the null device, and a `poll` that only looks (A)

*Files:* `carrick-guest-linux/src/{descriptors,files,write}.rs`. The plan with Linux's order of errors is in #4643.

```rust
/// What a descriptor stands for. `dup` and `fork` share it, with its flags. When the last `Ref` goes, it is closed.
pub(crate) struct OpenFile<S: Sys> { what: What<S>, access: Access, flags: Locked<FileFlags, ObjectL, S> }
pub(crate) enum What<S: Sys> { Null, Stream(Ref<Stream<S>>) }      // 2.5 adds `ReadEnd` and `WriteEnd`
/// Close-on-exec belongs to the descriptor, and not to the file.
pub(crate) struct Files<S: Sys> { table: Locked<Table<S>, ObjectL, S> }
impl<S: Sys> Files<S> {
    pub fn get(&self, at, fd: Fd) -> Result<Ref<OpenFile<S>>, Errno>;                     // one look, and the number isn't used again
    pub fn open(&self, at, file: Ref<OpenFile<S>>, numbers: Numbers, closes: CloseOnExec) -> Result<Fd, Errno>;  // the lowest free one of these
    pub fn open_new<const N: usize>(&self, cx, at, numbers: Numbers, make: impl FnOnce(cx, [Fd; N]) -> Result<[Descriptor<S>; N], E>) -> Result<(), E>;
    pub fn dup(&self, at, old: Fd, numbers: Numbers, closes: CloseOnExec) -> Result<Fd, Errno>;
    pub fn dup_over(&self, at, old: Fd, new: Fd, below: Limit, closes: CloseOnExec) -> Result<Fd, Errno>;        // dup2 and dup3
    pub fn close(&self, at, fd: Fd) -> Result<(), Errno>;
    // F4, before the commit: `Copying::new(files, at)?`, and `goes_on(at)?` until it has a `Files<S>`. In between the fork gives way
    pub fn close_for_exec<H: Level>(&self, at: &mut At<'_, H>, first: Fd) -> Option<Fd>;  // F5, after the commit. It can't fail. Says where the next stretch begins
    pub fn close_all<H: Level>(&self, at: &mut At<'_, H>) -> Closing<S>;                  // F4, for a last thread. It can't fail. `Closing::goes_on` closes one stretch
}
```

**Each change is one hold of the lock, and its memory is there before.** The first plan had `lowest_free` and `put`, and between those two another CPU could take the same number. And `dup2` in two steps could make two crosswise calls swap their files, which Linux never did.

**A fork copies the table in pieces of 64,** each in a hold of its own (`Copying`). There is one lock under all of the kernel's, so in a long hold every other CPU would wait. Between two pieces it gives way (`signal::breathe`), and a kill or a signal there takes its copy out again (`breaks_off`): `a_kill_ends_a_long_fork` and `a_signal_ends_a_long_fork`. The child still gets the table as it was at one moment, and that is the last hold. Until then the unfinished copy belongs to the table (`Half`), and whoever opens, closes or marks a number that it already has does the same to the copy, in the same hold. For a new descriptor that takes memory for two entries, which is there before, as always. A number that is only reserved keeps its place in the unfinished copy, so its file needs no memory there either. It goes from the child's table after the last hold, when the copy is nobody else's yet. Two forks at once have a copy each, and each fork takes the lowest number (`Nth`) that no other has. Measured in a release build on the fake CPU, a Ryzen 9 7950X3D, medians. A step is an entry of a map that somebody looks at:

| Open files | Before: one hold for all of them | One hold for 64 | All of a fork's copy, before | All of it in pieces |
|---|---:|---:|---:|---:|
| 1,024 | 291 µs, 59,468 steps | 12 µs, at most 4,044 steps | 0.36 ms | 0.30 ms |
| 524,288 | 404 ms, 63,438,978 steps | 11 µs, at most 8,130 steps | 519 ms | 361 ms |

`no_hold_is_long` keeps that, in steps and not in time, for all that a table does with 30,000 files.

**A call that makes new files reserves their numbers first** (`open_new`, #4653), as `pipe2` does, and `open` in slice 3. A number in the table is either open or reserved. `make` gets the numbers once all of them are reserved, so EMFILE comes before anything is made. It may copy to the program, wait and fail. Then all of them get their files in one hold, which needs no memory, or all are free again. No call can forget one, because it never has more than the numbers inside `make`.

What others see of a reserved number is what Linux 7.0 on x86-64 says of an `open` of a FIFO that still waits: EBADF for `close`, `fcntl` and `dup`, EBUSY for `dup2` onto it, the next free number is above it, and it is free in a child. `close_range` doesn't close it, but `CLOSE_RANGE_CLOEXEC` marks it, and its file has the mark later. *One thing is stricter than on Linux:* no child ever gets one end of a pipe without the other. On Linux 1 of 204,796 did *(by the review of #4734, by hand)*. `docs/linux.md` has it too.

**The search for the lowest free number goes one way down,** from any number on (`Map::lowest_free`). Each entry of the table knows the highest numbers of its part that have no gap between them (`Row`). So the search sees at each entry whether anything is free below it. Before, it went past every number that was taken: with 524,288 open files 9.4 million steps and 69 ms, now 76 steps and 0.9 µs. With 1,024 it was 41 µs, and is 0.5 µs. In return a change at the end of the table has to be told to every entry above it. So a map goes back up the way it came down, and no longer starts at its top for each level (`Down`). The numbers of processes are found the same way, from the last one on (#4962). With 32,768 of them in a row, a fork that began again at 300 took 458,818 steps in one hold, and now it takes 64: four for each level of the map. No entry takes more memory for that. *Tests:* `many_numbers_hold_nobody_up` has the exact counts, and `each_number_is_the_next_that_is_free` goes by a plain list. *Planted:* `EachNumberIsLookedAt`, `ARowHidesAGap`, `TwoRowsHideAGap`.

**A checked kernel stops after a hold with more than 6,000 steps** (`STEPS_IN_ONE_HOLD`), whoever has the lock. `a_full_table_holds_nobody_up` asks for that with a whole program.

*It has* `read`, `readv`, `write`, `writev`, `close`, `close_range`, `dup`, `dup2`, `dup3`, `fcntl` (duplicate, descriptor flags, file flags), `fstat`, and `poll` and `ppoll`, which look once. A `poll` that finds nothing and has to wait was an unwritten case in this slice. Since slice 3 it waits for one descriptor without a time limit (2.5), and the rest comes in slices 4 and 5. Descriptor 0 is the null device (D7). What `fstat` says about it is in 2.0's table *(record)*. An output is a pipe to `fstat`, as it is under Docker *(record: `descriptors`)*, and its inode is the stream's own number.

**A `writev` is one write,** as on Linux: up to 4,096 bytes lie side by side in the pipe, whoever else writes. So a `Transfer` can have several pieces. A write that mustn't wait (`O_NONBLOCK`) asks `Stream::write_at_once`, and answers EAGAIN if there is no room, or how much went in before. For another writer that copies just then it waits, as Linux does.

**`poll` asks the stream** (`Stream::look`), which waits for nothing. An output is writable if 4,096 bytes would go in at once, as with a pipe of Linux *(record: `pipes`)*.

**Its list can be long:** 4 MiB for 524,288 descriptors. So the kernel's copy is in pages that may lie anywhere (`LongList`), and there is room for all of them before the first byte is copied. `poll` goes over it three times: it copies it, looks at each descriptor, and tells what it has found. After each page it breathes, so others get the CPU, and a kill ends it.

*Tests of the calls:* `descriptors` and `manyfiles`, compared with real Linux. The second one raises its limit to 524,288, and gives `poll` a list of so many. And whole programs on the fake CPU, in `carrick-guest-linux/src/calls.rs`, where the host does as the test wants: `a_nonblocking_write_doesnt_wait`, `a_full_output_that_nobody_reads` (with the kernel's `BrokenLooksFull`), `an_output_closes_with_its_last_descriptor`, `a_closed_output_is_heard_beside_a_busy_program` and `a_closed_output_is_heard_before_the_cpu_sleeps` (with the kernel's `NobodyRingsForWhoLeaves`), `an_unwritten_case_is_counted`, `the_first_mistake_counts`. *Planted:* `EachPieceIsAWrite`, `NonblockingWaits`, `AnEndLeavesFilesOpen`, `PollNeverWaits`, `AnyFileIsWritten`, `DescriptorsBeforeTheFlags`, `NoSuchNumberIsNoneFree`, `NobodyOpensMoreThanAtFirst`.

*Tests of a long list:* `manyfiles`, `no_memory_for_a_long_list`, and `a_kill_ends_a_long_poll_while_it_copies`, `a_kill_ends_a_long_poll_while_it_looks` and `a_kill_ends_a_long_poll_while_it_tells` in `carrick-ladder/tests/long_calls.rs`. *Planted:* `AListEndsAt2MiB`, `ALongListIsCutShort`, `ALongListNeverBreathes`.

*Tests of the table:* `what_a_file_is`, `what_a_look_finds`, `a_descriptor_outlives_its_number`, `the_lowest_free_number`, `each_number_is_the_lowest` (against a plain search, after thousands of steps), `a_file_over_another_number`, `a_copy_shares_the_flags`, `a_copy_of_very_many`, `close_on_exec_belongs_to_the_number`, `an_exec_closes_only_what_asked`, `no_memory_for_a_descriptor`. Where two CPUs meet: `two_never_get_one_number`, `a_close_beside_a_dup`, `two_that_dup_crosswise`, `a_copy_is_of_one_moment`, `two_copies_beside_any_change` (two forks at once, after thousands of steps), `a_file_on_the_move_is_in_every_copy`, `a_file_comes_beside_a_fork` (for a number that was reserved), `each_fork_has_its_own_number`, `two_cpus_with_one_table`. And `no_hold_is_long`, with `CopyInLongPieces`, `AFailedCopyGoesUnderTheLock` and `ReservedNumbersGoUnderTheLock`. For `close_range`: `a_range_is_closed_or_marked`, with `RangeHasNoEnd` and `CloseRangeAlwaysCloses`. It and `execve` give way after every 128 descriptors, because 524,288 of them took more than 130 ms in one stretch *(measured: x86-64 on KVM)*. For `execve`, those that stay open count too. Slice 4 brings time slices. Until then such a call with more than 128 may never end on one CPU if another program is ready there and never sleeps: it gives its CPU away and doesn't get it back. The same goes for `sched_yield`. `whoever_closes_many_gives_way` shows for both calls that others have a turn, and that a kill is heard then, with `ClosingIsOneStretch`, `ClosingIsDeaf` and `ClosingStopsAtABreath`. `no_hold_is_long` shows that all stretches together close the whole range and nothing else, with `ALaterStretchSkipsOne` and `ALaterStretchHasNoEnd`. For reserved numbers: `a_reserved_number_is_nobodys`, `two_numbers_or_none`, `a_reserved_number_needs_no_more_memory`, `the_second_number_is_the_lowest_too`, and where two CPUs meet, `an_undone_call_closes_no_strangers_file` and `a_child_gets_both_files_or_none`, with `AReservationIsALook`, `CloseTakesAReservedNumber`, `DupCoversAReservedNumber`, `ACopyHidesWhatWasReserved`, `NobodyMarksAReservedNumber`, `AReservedNumberIsLost`, `NoNumberIsHeardOfLate`, `FillNeedsMemory` and `FillsOneByOne`. *Planted:* `NumberFromTheTop`, and in `carrick-mem` `ARowHidesAGap`, `EachNumberIsLookedAt` and `TheWayUpEndsEarly`, `NumberBeforeItsRoom`, `CloseLeavesTheFile`, `DupOverInTwoSteps`, `NoRoomClosesTheOld`, `DupKeepsCloseOnExec`, `CopyForgetsTheNewest`, `CopyInSteps`, `CopyInOneHold`, `ACopyKeepsWhatWasClosed`, `ACopyMissesTheMark`, `NoCopyHearsOfAnExec`, `ACopyPassesOverWhatIsReserved`, `AFailedForkLeavesItsCopy`, `NoCopysNumberIsFreeAgain`, `ExecClosesNothing`, `EveryOutputIsOneFile`. In the kernel: `a_look_at_a_stream` and `a_look_at_a_broken_stream`, with `AByteLooksLikeRoom` and `LooksUnbroken`. The first plan's `DupCopiesTheFlags` doesn't build, because nobody can clone an `OpenFile`.

*Yardstick:* `fcntlstdio`. *Done when* it passes with 2.4, and our own `descriptors` and `null` before that. That one needs no pipe and no child.

### 2.4 An ordinary program starts (D)

*Files:* `carrick-linux-abi/src/program.rs`, `carrick-guest-linux/src/{load,start,signal}.rs`, `carrick-kernel/src/{random,control}.rs`.

- **A program that can go anywhere** (`static-pie`): the loader picks its place. All 32 listed programs for x86-64 that have a C library are of this kind, and none of those for arm64 is *(their headers)*. The place is 2^46 higher than the file says, in every run. The program sees to the addresses in its own memory itself.
- **The first stack** gets what getauxval(3) lists and a static program needs: `AT_PHDR`, `AT_PHENT`, `AT_PHNUM`, `AT_ENTRY`, `AT_BASE`, `AT_PAGESZ`, `AT_RANDOM`, `AT_EXECFN`, `AT_SECURE`, `AT_HWCAP` and the user and group ids. `AT_EXECFN` is the path of the program's file, just as whoever started it wrote it. `AT_HWCAP` is what the CPU says too: `CPUID` on x86-64, and the ID registers on arm64, since #4711 (`DESIGN.md` 4.3). The stack is one mapping of 8 MiB whose pages come when touched, so it never has to grow.
- **Calls that a program makes before `main`:** `arch_prctl`, through `Cx::extra`; `set_tid_address`, whose answer is a number of F4's; `set_robust_list`, `get_robust_list`, `sigaltstack`, `rt_sigaction` and `rt_sigprocmask`, which remember; `prlimit64`, `uname`, `getrandom`, `umask`. A fork copies what is remembered, but for pending signals (fork(2)), the robust list, and the place that `set_tid_address` names. Real Linux says so, in `a_child_begins_with_what_its_parent_said` in `carrick-linux-abi` and in `a_child_begins_as_its_parent_is`.
- **`prlimit64` and `get_robust_list` find every process in the container,** by its number, as `kill` does. What they ask is in an object of its own (`about.rs`), which the family has. So whoever has ended can still be asked, until its parent has waited for it: that is how real Linux does it. Its limits can even be changed then. Its robust list has gone with its memory. Another process that leaves no core file is EPERM for `get_robust_list`, dead or alive *(record: `robust_list-others`)*.
- **For SIGCHLD every action is written:** see 2.7, and 2.6 for the children of whoever ignores it.
- **`rseq` stays unwritten,** so it answers ENOSYS, as if its feature were off, and is counted. After a thread has registered, Linux writes the CPU's number into its memory each time it moves, and ends short pieces of code early. A call that only remembered would promise that and not do it. It comes whole in slice 4, with the threads that need it.
- **A limit that a program sets has to hold.** So `prlimit64` can lower or raise one only if somebody goes by it, or if there is nothing yet that it counts. A change of the CPU time is unwritten, unless it's so long that nobody can reach it: that waits for slice 4. For data and address space see 2.2. The number of processes isn't limited for root: getrlimit(2). Once a program can become another user, `about.rs` doesn't build any more until somebody has thought of that. A new stack limit says how many strings the next `execve` takes: a program's own stack is 8 MiB long whatever the limit says. Every program is one without `CAP_SYS_RESOURCE`, so a hard limit never goes up.
- **`uname` says that this is carrick:** Linux, `6.12.0-carrick`, `#1 SMP`, on the host `carrick`, without a domain. It's different from every Linux on purpose, and `start.rs` is the only place that has the release.
- **The command buffer has 1 MiB,** and not the 2 MiB of D7 (section 4, item 9). So the kernel needs 3 MiB at its start, because the buffer begins at a multiple of its length.

*Tests:* `a_program_goes_anywhere`, `a_moved_program_hears_where_it_is`, `random_bytes_stop_at_a_hole`, `random_bytes_of_any_kind`, `a_buffer_full_of_random_bytes`, `a_kill_ends_a_long_getrandom`, `a_program_sets_its_thread_pointers`, `no_thread_pointer_is_behind_the_user_half`. The plan's `a_thread_pointer_survives_a_fork` is F1's `a_copy_goes_on_where_it_was`: a program looks for its thread pointer after a fork, in the parent and in the child (`ChildSeesOldVectors`). *Planted:* `NobodyMovesIt`, `NobodyAsksForTheAlignment`, `HeadersStayBehind`, `GetrandomTakesAnyFlag`, `EveryPieceIsTheSame`, `AHoleLosesTheCount`, `RandomNeverBreathes`, `FsIsGs`, `ABadPointerIsForgotten`. The first plan's `RelocatedTwice` can't be planted, because the loader relocates nothing.

*The first stack:* `the_first_stack_is_linuxs`, on real Linux and on carrick, and `a_program_finds_what_linux_gives_it` in `carrick-linux-abi` for many more. *Planted:* `NoProgramHeaders`, `TheCpuCanDoNothing`.

*Tests of what a child gets,* on real Linux and on carrick: `a_child_begins_as_its_parent_is`, `a_childs_fault_ends_only_the_child`. *On the fake CPU:* `a_child_has_a_copy_of_what_its_parent_said`, `a_child_has_every_limit_of_its_parent`, `a_childs_handler_that_doesnt_run_is_counted`, `a_call_about_a_relative_finds_it`. *Planted:* `AChildForgetsTheActions`, `AChildForgetsTheLateActions`, `AChildHoldsNothingBack`, `AChildHasNoOtherStack`, `AChildHasTheFirstLimits`, `AChildHasOneFirstLimit`, `AChildHasTheUsualMask`, `AChildHasItsParentsRobustList`, `EverybodyIsTheCaller`, `TheDeadHaveNoLimits`, `TheDeadKeepTheirList`.

*Tests of what is remembered,* each on real Linux and on carrick: `an_action_is_remembered`, `a_mask_is_remembered`, `another_stack_is_remembered`, `a_robust_list_is_remembered`, `a_limit_is_remembered`, `a_umask_is_remembered`, `a_program_hears_that_this_is_linux`. *Planted:* `AnySignalCanBeHeldBack`, `ABlockForgetsTheOthers`, `EveryActionFlagIsKept`, `AnyStackIsLongEnough`, `AFullStackIsInUse`, `TheStackInUseCanChange`, `HowIsAlwaysRead`, `SoftAboveHard`, `AnybodyRaisesALimit`, `ALimitOnTimeIsForgotten`.

*Yardstick:* our `getrandom`, `prlimit64` and `robust_list`, and `rlimitroundtrip`, `nofiledefault`, `dsrconstantpool`, `syscallregpreserve`, `mailboxregs`, `nativex18`, `ctrel0`. Then those that waited for a C library: 2.1's, 2.2's and 2.3's, and with F4 `forkcow`, `forkheapalloc`, `forkhighva`, `clonestack`, `exitstatus127`, `budget_two_proc`, `waitexitstorm` and `execpermitchurn`.

*Done when* all of these pass on both machines.

### 2.5 Pipes (A)

*Files:* `carrick-guest-linux/src/pipe.rs`.

**The first plan had one ring of 64 KiB, and a writer had its turn before it waited for room.** Linux does otherwise, and a program can see that. So #4662's question went to real Linux first.

**What pipe(7) promises** (man-pages 6.9.1): "POSIX.1 says that writes of less than `PIPE_BUF` bytes must be atomic: the output data is written to the pipe as a contiguous sequence. Writes of more than `PIPE_BUF` bytes may be nonatomic: the kernel may interleave the data with data written by other processes." And with `O_NONBLOCK` off, a short write "may block if there is not room for *n* bytes to be written immediately". It doesn't say what room is, nor who goes first.

**What Linux does.** Two programs of the ladder ask it: `pages` is one process that never waits, and `sleepers` has writers that do. Linux 7.0.0 says the same on x86-64 and arm64, and so does 7.0.14 on x86-64, 200 times of 200. What is "by hand only" depends on who is faster, so no record can have it. That was 7.0.14.

| Question | Answer | Program |
|---|---|---|
| How much fits? | 16 pages, and not 65,536 bytes. 16 writes of 3,000 fill it. After a read of 4,095 there is still no room for one byte | `pages` |
| When does `poll` call it writable? | When a whole page is free. A last page with room for some more isn't enough | `pages` |
| May a short write pass a long one that sleeps? | Yes, if it fits into the last page. If not, it sleeps too. So a program whose only reader writes first goes on in the first case, and sleeps for ever in the second | `sleepers` |
| What do others see of a writer that sleeps in the middle? | The pages that it has written. A new writer may come in between, a page at a time | `sleepers` |
| And if it's killed there? | What it has written stays, and the next writer goes on | `sleepers` |
| How do long writers mix? | In whole pages | `sleepers` |
| Where does a write of 5,000 split? | 904 bytes go into the last page if they fit there, and then come whole pages. If they don't fit, the pages count from the buffer's start | `pages` |
| What does a copy leave behind that runs into a hole? | Each piece of a page goes in whole or not at all, and comes out so. With 4,999 good bytes of 5,000 that is 4,096, or 904 behind 10 others, and with 903 it is EFAULT and nothing | `pages` |
| A sleeper has 10 bytes. The only reader takes a page, and writes a byte before it reads on | Its byte always goes in. If it was faster than the sleeper, that one sleeps on until somebody reads, although its bytes would fit behind the new one | `sleepers`, and the second half by hand |
| Who goes first among sleepers? | Whoever has slept longest | by hand only |
| A page comes free. Does the sleeper get it, or somebody who comes before that one is awake? | Whoever is first. The reader itself, writing at once, got it 300 times of 300. Later it was 23 of 25, and in the other 2 the reader slept for ever, behind the sleeper's 4,096 bytes | by hand only |
| Two sleep with 10 bytes each, and one page comes free | Only the first is woken. The other sleeps on, although it fits (25 of 25) | by hand only |
| The first in line doesn't fit, and a shorter one behind it does | The shorter one sleeps on too (23 of 23) | by hand only |
| Two writes of 32,768 at once into an empty pipe | They never mix (20,000 rounds, by the review of #4697) | by hand only |
| And a stopped writer? | It holds up nobody, neither before nor in the middle of its write | by hand only |

**So a pipe is 16 pages and one turn:**

- **One program at a time has the turn, reader or writer.** In it, it looks, copies, and looks again until it's done or finds nothing more. It never sleeps for the other side meanwhile. So everybody waits for the turn, with `O_NONBLOCK` too, and nobody ever sees half a copy.
- **A short write goes into the last page if it fits there,** whoever sleeps. All else needs a free page.
- **Whoever finds nothing gives the turn back, and sleeps in a line:** one for readers, one for writers. Only the first in line is woken, and it's given nothing. It takes a turn and looks, as everybody does, and somebody may have been faster. Then it sleeps again, and is still the first. (On Linux it usually isn't: see below.)
- **Whoever comes to the front looks before it sleeps.** So nobody passes a wake on, and none can get lost: not if the one that was woken is killed before it looks, nor if it leaves the line in any other way.
- **What a sleeper and `poll` see** is whether there are bytes and whether a page is free, as the last turn left it. That is one short lock hold for each side at the end of a turn, and each wakes one of its line at most.
- **A `poll` that waits stands in no line** (since slice 3, #5169). It takes nothing out and puts nothing in, so it needs no turn, and it holds nobody up. It sleeps at the gate of its side with what it wants: something to find, or only the other side's end. A hold that brings that wakes everybody who polls for it, and the first in line too.
- **A copy that breaks off** leaves in the pipe what counts, as on Linux. Then its turn ends like any other, so the other side hears of it. The same goes for a kill and for no memory. No memory for a page of the pipe is ENOMEM, or a count if something has gone in already. No memory for a page of the program's own buffer ends the program, as beside a stream, and no count hides that.
- **Bytes leave the pipe only after they have been copied out.** So no fault and no kill loses any.
- **A pipe that nobody reads** answers EPIPE before anybody looks at the bytes. SIGPIPE goes with it, and it also comes when the answer is a count: a writer in the middle hears how much it has written.

**What a page can be, and what each one does with it:**

| The page is | Short write | Long write | Read |
|---|---|---|---|
| free | takes it, if its bytes don't fit into the last one | takes it, and the next | |
| in the pipe, the last, with room | goes in if it fits | its odd bytes go in if they fit | takes the bytes, and the empty page is free |
| in the pipe, and full | passes it by | passes it by | the same |

There is no "given to a sleeper", no "being filled" and no "growing". Whoever has the turn is the only one who could see those. **We had them at first,** with a free page given to whoever had slept longest, and copies outside of any turn. The review of #4697 found that a short write then sleeps for ever, or hears EAGAIN, beside a page that is about to have room for it, and a reader hears EAGAIN at the end of the data. Two turns, one for each side, were wrong too: a page that is read empty while somebody copies behind its bytes isn't free, so the pipe holds less than Linux's.

**`pipe/model.rs` tries this in every order,** with a pipe of 2 pages, about a thousand starts, a hole in a buffer, and a kill at any step. Whatever programs can come to must be possible on Linux too, where a turn is one step. It finds all three mistakes in the two older shapes. Linux's sleepers go by the pipe itself in it, and not by our signal, or it couldn't see a signal that is missing.

**Where this differs from Linux:**

- **Whoever comes to the front looks,** so of two short sleepers both go, where Linux leaves the second one asleep. And a sleeper that was woken for a page goes behind the bytes of whoever was faster, if it fits there. On Linux it sleeps on. So some programs go on here that would sleep there.
- **A sleeper that was woken and finds its page gone stays the first in line.** On Linux it usually goes to the back. With a long writer asleep, then a short one, then a newcomer that was faster, and then one more free page, the short one got that page in 1,272 of 1,278 rounds *(by the review of #4697, by hand)*. Here the long one always gets it, and the short one sleeps on. No program can count on Linux's order, because of the other 6.
- **While the first in line doesn't fit, shorter ones behind it sleep too.** Linux does the same. But whoever comes new looks first, and goes past them all if it fits. So many short writes can starve a long one, here as there.
- **Each pipe holds up to 16 frames,** or 256 if its program asks for 1 MiB, and only the number of descriptors limits that. Linux also has a limit for each user: `pipe-user-pages-soft` in pipe(7). We need something like it before we run programs that nobody trusts.
- **When the last reader goes, its pages stay until the last writer goes too.** No program can see that.

**A copy that takes long keeps everybody at this pipe waiting,** with `O_NONBLOCK` too, as on Linux.

- **Today it can't take long.** The worst is a page fault for each page that it touches. That needs a frame and a page table. It may wait while another thread of the same program forks or changes its mappings. No host can hold that up. But a long fork gives way, so with threads (slice 4) another program could, for as long as it computes. Time slices come in the same slice, and then it's no longer than one of those for each piece. At most as many pages are written in one turn as the pipe has, 16 or up to 256, and a reader takes no more.
- **A kill ends the wait for the turn at once.** So whatever a copy does, everybody who waits for it can be ended.
- **Slice 9 has to change this,** when a page may come from a folder on the host, and the host may hang. Then a call must have its program's pages before it takes the turn. If one has gone again by the time of the copy, it gives the turn back, brings the page in, and looks again.

**For slice 5: a stop must end the wait in the line,** as a signal does, and the program lines up again when it goes on. Otherwise a stopped program would be the first in line, and hold up those behind it. On Linux it holds up nobody. That is the rest of #4662.

- **`pipe2` needs two numbers before it can fail or succeed:** the flags come first (EINVAL), then the numbers (EMFILE), then the place (EFAULT). With one free, that one stays free, and with a bad address both are free again *(record: `pages`)*. So `pipe2` reserves both numbers first (`Files::open_new`, #4653). They are free again whenever it fails, also if its thread is killed.
- **`F_GETPIPE_SZ` and `F_SETPIPE_SZ`** *(record: `pages`)*. A size is rounded up to a page, or two, or four, and so on. EBADF comes first, for what is no pipe, then EINVAL above 2^31, then EPERM above 1 MiB, and then EBUSY if the pages in the pipe don't fit. A page that has one byte left counts whole. A new size is one turn like any other: its memory is there before, the pages move, and both sides see what is there then. So a writer that sleeps goes on if the pipe grows, as on Linux (200 of 200, by hand). An output of the container is a pipe to a program, but its size is an unwritten case.
- **An empty pipe keeps one page** (director, 2026-12-28, #5146). The last page that was read empty stays for the next write (`pipe/kept.rs`), and goes with the pipe or when the pipe gets another size. A new pipe has none. Without it, eight programs that each pass bytes through a pipe of their own stood in line for the free frames. *What it costs the others:* a program can be refused memory while empty pipes keep a page each. That's as if each had one byte in it, so the number of pipes bounds it. Nobody takes the page back when memory is short, and whoever waits for memory doesn't wait for it. It counts as a frame in use, for a limit on memory to see. A write that gets no memory for a second page fills the kept one and says how much went in. *Planted:* `AKeptPageIsPromised`, `AWriteForgetsTheKeptPage`, `TheSecondPageIsLost`, `AKeptPageStaysBehind`, `AFailedWriteTakesThePage`, `OldBytesShow`.
- **`O_NONBLOCK` that comes while somebody sleeps** *(asked by hand on 7.0.14, x86-64, 60 times each)*. The flag wakes nobody. A writer asks for it again whenever some of its bytes have gone in and there's no more room, and then answers how much went in. So it takes a reader that frees a page. A reader never asks again, also if somebody else has taken the bytes. Here it's the same.
- **A long write breathes** (`Cx::breathe`) once 1 MiB has gone in, as much as the largest pipe holds. It has neither the turn nor its place in the line then, and afterwards it stands behind the others in line. If it looked first, like a new write, a short sleeper could miss its page and never wake. The model has found that.
- `O_DIRECT` is an unwritten case, and counted as such.
- **`readv` belongs to slice 2 as well.** It's `read` with a list, and #4438's `fdio` calls it. The census never saw it. It fills one buffer after the other in one turn, so nobody else gets bytes from in between. It refuses the same lists as `writev`: real Linux answered both alike for 6,216 lists, among them all of up to four pieces from six kinds, with and without a hole in the list itself (7.0.14, by hand). `linux_reads_the_pieces_as_we_do` asks for the most important ones on every machine.

*Tests:* `pipe/model.rs`, and on the fake CPU: `it_holds_pages_and_not_bytes`, `a_short_write_goes_in_whole_or_not_at_all`, `a_copy_that_faults_loses_nothing`, `the_end_comes_after_the_bytes`, `an_empty_pipe_keeps_one_page`, `no_memory_for_a_page`, `no_memory_for_a_page_of_the_program`. Where CPUs meet:

- *Beside a sleeper:* `a_short_write_goes_past_a_sleeper`, `a_newcomer_may_be_faster_than_a_sleeper`, `whoever_comes_to_the_front_looks`, `a_killed_sleeper_lets_the_next_one_go`, `a_sleeper_killed_as_it_wakes_lets_the_next_one_go`, and `the_only_reader_…` in four ways.
- *In the middle of a turn:* `two_short_writes_share_the_last_page`, `a_reader_beside_a_copy_into_the_last_page`, `two_readers_at_the_end`, `a_reader_killed_in_the_middle`, `a_kill_ends_the_wait_for_the_turn`, `a_fault_in_the_middle_wakes_the_reader`.
- *The last end closes:* `the_last_writer_goes_as_the_readers_fall_asleep`, `the_last_reader_goes_as_the_writers_fall_asleep`, `the_last_writer_ends_in_a_child`.
- *Nothing arranged:* `many_short_writes_all_fit`, `small_writes_stay_whole`, `long_writes_mix_in_whole_pages`, `long_writes_that_fit_dont_mix`.

*Planted:* `SmallWritesSplit`, `NobodyGoesPast`, `TheNextOneDoesntLook`, `AFaultTellsNobody`, `HalfAWriteShows`, `BytesGoBeforeTheCopy`, `ACountHidesTheEnd`, `EndBeforeTheBytes`, `HangUpTellsNoReader`, `HangUpTellsNoWriter`.

Three of them run under Miri too, in 4 orders: `small_writes_stay_whole`, `a_reader_beside_a_copy_into_the_last_page` and `the_last_writer_goes_as_the_readers_fall_asleep`. The others move too many bytes for it.

*Yardstick:* `bigread`, `dupclosestdin`, `pipeszcrossend`, `pidnsroot`, `forksnapshot`, `forkaltstack`, `forkfpregs` (arm64), and our `getppid`, `pipes`, `pages` and `sleepers`. *Exact:* what a byte there and back costs, in 2.10. On one CPU nobody has to be woken from idle. On several, a turn wakes the other side before it's given back, so the woken one may find the turn taken and sleep once more.

`the_last_writer_ends_in_a_child` copies a process's descriptors as a fork does, and ends the copy as an exit does.

*Tests of the calls,* with whole programs on the fake CPU (`fake_linux.rs` in the ladder):

- `a_child_reads_what_its_parent_writes`: a parent writes, its child reads and ends, and the parent finds the end.
- `the_last_of_two_children_ends_a_pipe`: one child has written and gone, and the other still has the end.
- `a_writer_hears_how_much_went_in`: its reader goes while it sleeps in a full pipe. It hears a count, and then EPIPE, and SIGPIPE comes with both: ignored, held back, and by default, when it never hears the count.
- `a_sleeping_writer_hears_of_its_flag`, `a_sleeping_reader_doesnt_hear_of_its_flag`, `a_long_write_breathes` and `who_breathes_goes_behind_the_others`, on one CPU, and `a_long_write_goes_on_where_it_was`, which compares each byte of over 2 MiB.
- `pipe_makes_plain_ends`, and `what_a_pipe_cant_do_is_counted`.
- `a_kill_finds_who_sleeps_at_a_pipe`: a parent and two children, all asleep.
- `a_pipe_has_the_size_that_it_is_given`, and `a_pipe_grows_and_its_writer_goes_on`. `how_much_a_pipe_can_hold`, in `carrick-linux-abi`, asks real Linux too.
- `one_read_fills_many_buffers`: `readv` and `writev`, and ends that never wait.
- `a_pipe_that_fails_leaves_no_number`.

*Planted:* `PipeForgetsItsFlags`, `AWriterForgetsItsFlags`, `PipeMarksItsEnds`, `PacketsAreBytes`, `AWriterAsksOnce`, `AReaderAsksAgain`, `AReadEndsWithAPage`, `ALongWriteNeverBreathes`, `ABreathStartsOver`, `ABreathGoesPast`, `ANewSizeTellsNobody`, `ASmallPipeLosesPages`, and `AReservedNumberIsLost` (2.3). On real machines `programs_that_talk_through_pipes` runs `pingpong` and `thousand`. `pipes` and `sleepers` need signals too, so `programs_that_end_each_other` runs them (2.7). `pages` needs 2.2. `pipeszcrossend` waits for the start of an ordinary program.

*Done when* they pass, and the count holds a million times.

### 2.6 Whole families (C)

*Files:* `carrick-guest-linux/src/family.rs`.

- **Orphans go to process 1** (pid_namespaces(7)). F4 has that. What is new: an orphan becomes an ordinary child, whatever signal its first parent asked for, so `Child` says whether a plain wait sees it. If process 1 ignores SIGCHLD in the hold in which the parent leaves, whoever has ended already goes right after that. One SIGCHLD in that same hold is for all of them: from then on a wait can say ECHILD, and on Linux no SIGCHLD comes after that *(record: `after_echild`)*. Linux may send several before. Whoever sleeps in a wait still looks again as each of them goes.
- **A parent that ignores SIGCHLD** has children that leave nothing behind, and so has one with `SA_NOCLDWAIT`. What counts is its setting when the child ends, in `Known::loses`, and not at the fork or at the wait. It counts only for a child that ends with SIGCHLD. A wait for one such child is ECHILD when that one ends, and a wait for anybody when the last one has gone.
- **"Nobody" and "not yet" are only said in a hold of the family's lock.** An end is told at two gates if the parent isn't process 1. Whoever has heard of it at the first of the two must find it at the other one too.
- **Groups and sessions:** `setpgid`, `getpgid`, `getpgrp`, `setsid` and `getsid`, with the errors of real Linux and in its order (asked on 6.12, x86-64). `groups_and_sessions` compares ours with a plain list, after each of many random steps. Four things in it aren't in the manuals:
  - `setpgid` looks whether that is the caller or its child (ESRCH) before it looks at the group (EPERM). Only a group below 0 comes first (EINVAL).
  - A leader of a session hears EPERM, also if nothing would change.
  - `setsid` is EPERM as long as anybody is in the group with the caller's number, also if that one has ended, and also if the caller itself has left it.
  - Whoever has ended can still be moved, and be found by its new group. It keeps its place in its parent's row.
- **A child's group is in its parent's gate too,** because `ready` may look at nothing else. `setpgid` changes both in one hold of `FamilyL`, and needs no memory. `wait4(0)` means the group that the caller is in when the call begins.
- **`kill(-group)` looks at every process of the container** in one hold, as `kill(-1)` does. So that hold grows with the container and not with the group. A list for each group would mend that, and needs one more place for each process. Nobody has measured yet whether it's worth that.
- **A sleeping wait looks again only when somebody ends that it means,** or when an orphan comes that it means and that has ended (Linux 6.12, x86-64). So if the last child of a group goes to another one, a wait for the group sleeps on: that child may come back, or another one may come. A wait that begins then is ECHILD at once. What sort of child has ended doesn't count: a child that sends no signal ends a plain wait too, with ECHILD if no other is left. `ready` can't see that from the children alone, so `Known::loses` says in the same hold who has ended. `regroup` asks real Linux, and `what_a_sleeper_hears` compares far more cases with a plain list. After a signal, a wait asks once more as a new one does, and "nobody" comes before EINTR. That is 2.7's.
- **A child that becomes another program** changes two things for its parent, and both in one hold of `FamilyL` (`Member::begins_again`). `setpgid` for it is EACCES from then on: Linux looks at that after the session (EPERM) and before the group (EPERM). And it sends SIGCHLD when it ends, whatever `clone` had asked for. So a plain wait sees it, and one for "clone" children doesn't. A parent that sleeps in a wait isn't woken by the `execve`: it looks again when somebody ends that it means. Both go with the child to process 1 when its parent ends. A failed `execve` changes neither, and a child that is forked afterwards begins anew.
- **A parent that becomes another program** gets SIGCHLD from the children that it has already, whatever the old program had asked `clone` for, and they leave nothing if it ignores SIGCHLD *(real Linux; no man page says so)*. Its waits see them as before, and a child that comes later is as the new program wants it. `Children::since` is the turn of the next child at that `execve`: whoever came before it is one of the old ones, so nobody has to look at each child. `another` asks real Linux for this and for what a child's `execve` changes.
- **`waitid`,** `WNOHANG`, `WNOWAIT`, `WEXITED`, and refusals as in wait(2). `WUNTRACED` and `WCONTINUED` are accepted, and nothing ever stops in this slice.
- **When process 1 ends,** the container ends (F3). On Linux a fork in a namespace whose process 1 has gone is ENOMEM (pid_namespaces(7)). Here nobody lives to see that: whoever tries to fork in a container that ends is killed by that, if the end hasn't reached them yet.

*Tests:* in `family/tests.rs`: `groups_and_sessions`, `what_each_wait_hears`, `what_a_sleeper_hears`, `leaving_is_one_step`, `ignored_children_leave_nothing` and `another_program_is_an_ordinary_child`. In the ladder: the programs `groups`, `regroup`, `another`, `waits` and parts of `clones`, each with a record from real Linux. *Planted:* `mistakes/family.rs` says what each is and who notices. Two parents that end at the same moment: `exits.rs` in the model, and `two_parents_end_at_the_same_moment` with real CPUs, where `TwoLeaveAtOnce` is noticed only if one comes in between the other's holds. The end of process 1, whatever its descendants do: `a_run_ends_with_its_first_process`. *Still to come:* `regroup-ignored` has a record and runs with 2.7, because process 1 ignores SIGCHLD in it. So does `exitfork`, which also needs `mmap` and `sched_yield`.

**Who has each fact of #4694.** Real Linux was asked all of them. Each becomes a test in the piece that this table names.

| Facts | What about | Who has it |
|---|---|---|
| 1, 2 | The order in which a wait takes children, and orphans | F4: `a_wait_takes_whoever_came_first`, `orphans_come_after_the_others`, `a_row_keeps_its_order` |
| 4 | When a parent's status can be taken, its children are process 1's | F4: `inherits`, `subshell`, `a_sleeper_gets_the_parent_before_its_orphans` |
| 10 | When a number is free again, and that 300 follows the highest | F4: `after_the_highest_number`, and `NumberStaysTaken` is planted |
| 19 | An exit code keeps its low 8 bits | F4: `a_parent_hears_the_low_byte`. For `waitid`: 2.6 |
| 20 | The files are closed, then the status comes | F4, with 2.3's descriptors: `StatusBeforeTheFiles` is planted |
| 21 | When process 1's end is told, all others have gone | F3: `a_container_ends_with_its_first_process` |
| 3, 5–8 | An orphan is an ordinary child. When and for whom an ignored SIGCHLD counts | 2.6 |
| 11, 24 | A wait for a group that nobody is in, and `__WCLONE` | 2.6 |
| 16–18 | What `waitid` says and writes | 2.6 |
| 12–15 | SIGCHLD itself: that it stays, that two are one, when it isn't kept, and that it disturbs no wait | 2.7 |
| 22, 23 | What a fork's child has of its parent's settings. For the blocked signals and what waits: `ChildInheritsWhatWaits` | 2.4, and 2.7 for signals |
| 9 | A group keeps its leader's number | 2.6: `groups_and_sessions` |

*Yardstick:* our `wait4`, `exitfork`, `subshell` and `init`. *Done when* `exitfork` and `subshell` pass a thousand times on each machine, with 2 and with 4 CPUs.

### 2.7 Signals that kill (D)

*Files:* `carrick-guest-linux/src/signal.rs` and `signal/state.rs`, and one call each in `family.rs` and `pipe.rs`.

*What real Linux says* is in #4698, as numbered facts. Five of them have changed the first plan, and this is the plan now.

- **The first deadly signal counts, and it does so when it's sent** (facts 1 and 2). A parent that ends its child with SIGTERM hears 15, also with SIGKILL right behind. So the sender ends the process itself, with that signal's status: `Process::end_as`, under `FamilyL` and `SignalsL`. Whatever comes later finds that the process has ended.
- **Signals that may leave a core file count when the target takes them** (signal(7), "Core"). There the sender notes the signal and posts an alert, and the target's own thread ends its process. It takes the signal and ends the process in one hold of `SignalsL`. For slice 4: another thread that forks or waits at that moment finds either the signal or the end. In the model: `a_signal_is_taken`.
- **What a signal does here:** it waits, if it's held back, and that comes before anything else: also an ignored one waits, because the program may want something else by the time it lets it through. Otherwise it does nothing, if it's ignored, or ignored by default (signal(7)), or it ends the process. Unblocking looks again. An action that ignores a signal throws away one that waits.
- **Two sets wait:** one for the thread (`tkill`, `tgkill`, SIGPIPE) and one for the process (`kill`, SIGCHLD). The thread takes its own first, in each set those of a mistake first, and then the lowest.
- **A signal that somebody sends isn't a fault.** A fault ends the program even if it ignores that signal or holds it back, and process 1 too. The same signal from `kill` does nothing or waits.
- **A fork looks for signals that were sent to many,** to a group or to everybody. One that has come since the fork began, and that the parent has to take, would never reach the child. So `kill` raises a number in each process that has to take such a signal (`SentToMany`), and the closure that `commit` runs first compares it with what it was when the fork began. If it isn't the same, the parent takes the signal, and there is no child. As the fork begins, any signal that waits is taken first, because that one may have been sent to many. A signal for this process alone doesn't stop a fork later on. Real Linux does the same: 1 GiB under a timer of 1 ms was copied in its usual time. If any signal stopped a fork, such a program would never have a child.
- **A handler is remembered, and doesn't run until slice 5.** Until then the signal does what it would do without one, and counts as an unwritten case at the moment when the handler would run. What then happens is section 4, item 8.
- **SIGCHLD** comes with each child's end, in the same hold of `FamilyL`, unless the parent ignores it. By default it does nothing, and so it disturbs no wait. A handler for it runs since slice 5.
- **All that a parent learns of an end is one hold of its `SignalsL`:** whether anything remains, the status in its gate, and the signal (`hears_of_a_child`). They come in this order, for slice 5: with a handler the signal ends a `wait4`, and real Linux still answers it with the child, 200 times of 200, with and without `SA_RESTART`. A parent's `rt_sigpending` and `wait4` don't take `FamilyL`. So with a lock of its own for each of these, a parent could otherwise find SIGCHLD and then hear "not yet" from `wait4`, which real Linux never says there. The same goes for an orphan that had ended before process 1 gets it.
- **Every wait of a Linux call accepts the alert.** `until_a_signal` says so, and `ended` turns `Ended` into what the call does. A long call that doesn't wait has `signal::breathe`.
- **Process 1** hears nothing from inside its container unless it has a handler, SIGKILL included (pid_namespaces(7)). That also goes for its own SIGPIPE, and for SIGABRT sent with `kill` or `tkill` *(record)*. A fault of its own ends it *(record)*. So a C library's `abort()` does end process 1: when the signal does nothing, it goes on to a fault. Every panic of the 36 programs ends that way.
- **`kill` with every kind of target:** one process, the caller's group, another group, and everybody but process 1 and the caller. `kill(-1)` that finds nobody else is ESRCH. With signal 0 it only says whether somebody is there. Somebody who has ended is there until the parent has waited for it. All of them are found in one hold of `FamilyL`, however many they are: the exception to the portions of 16, with what it costs, is in F3. Nobody there comes before a number that no signal has. `tkill` and `tgkill` find a process by its only thread.
- **A child's last signal,** which its parent has chosen with `clone`, goes the way of one from `kill`. Only SIGCHLD isn't sent at all to somebody who ignores it. The parent gets both if the child also leaves it orphans that have ended.
- **Nobody is refused with EPERM.** Every program is root, and there is no `setuid` before slice 5. So everybody may send a signal to everybody in the container.
- **SIGPIPE** for a pipe and for a stream, and a fault's own signal: SIGSEGV, SIGBUS, SIGILL, SIGFPE or SIGTRAP.
- **`prctl` with `PR_SET_DUMPABLE` and `PR_GET_DUMPABLE`,** because `signals`, `strikes`, `targets` and `packs` ask for the first, so that nobody writes a core file. It belongs to the memory, as on Linux: a child of `fork` has a copy *(record)*, a child of `vfork` has its parent's own *(record, slice 3)*, and a new program has 1 again: execve(2) *(record)*. Whoever may not leave a core file isn't counted for one. Every other operation is EINVAL, as Linux says it of one that it doesn't know, and counts as unwritten. `dumpable` asks all of it. The table of calls has `prctl` in slice 3, and that writes the others. *Planted:* `EveryChildMayLeaveACore`, `ANewProgramLeavesNoCore`, `ACoreThatNobodyWants`, `AnotherOperationIsNoGap`, `TwoIsAYes`.
- **What isn't written answers ENOSYS or goes on, and counts once:** a handler for a signal, at the moment when it would run, a signal that would stop a process, `rt_sigpending` with a shorter set, and a core file. With `RLIMIT_CORE` above 0 Linux writes one and tells the parent so in the status. We do neither.

*Tests against real Linux:* `a_signal_at_any_moment` (the program `strikes`: it computes for a while and then sends, so long that whoever is to be hit is as often faster as not; beside an exit, a mask, a wait, forks, a growing row of processes that is hit as a whole, and two that hit each other), `a_signal_reaches_whom_it_means` (`targets`), `random_signals_do_what_linux_says` (`signals`), `an_ignored_sigchld_isnt_kept`, `random_steps_do_what_linux_says` for the table alone. *On the fake CPU:* `the_first_deadly_signal_counts`, `a_signal_ends_a_wait_for_a_child`, `a_signal_comes_just_after_a_wait`, `a_signal_ends_a_long_getrandom`, `a_broken_pipe_ends_its_writer`, `a_signal_ends_a_pipes_wait` (SIGTERM, SIGKILL and SIGQUIT, each in a read, in the middle of a write, and in the line), `a_signal_after_a_breath`, `a_signal_to_everybody_beside_a_fork`, `a_signal_to_the_one_that_forks`, `sigquit_during_an_execve`, `sigterm_during_an_execve`, `a_group_without_its_leader`, `a_kill_beside_a_fork`, `a_crowd_that_forks_is_killed`, `a_handler_hears_of_a_childs_end`, `a_core_that_nobody_writes_is_counted`, `a_handler_for_a_sent_signal_is_counted`, `a_signal_that_stops_is_unwritten`, `half_a_set_is_unwritten`, `a_childs_last_signal_does_what_a_kill_does`, `a_last_signal_waits_beside_the_orphans`, `an_orphan_that_had_ended_is_heard`, `a_child_has_every_action_of_its_parent`. *For the table alone:* `a_fork_looks_for_signals_to_many`. *For the family alone:* `a_signal_to_a_group_while_a_parent_leaves`, `whoever_leaves_hears_nothing`. *In every order:* `a_signal_to_everybody` in the model `families`, `a_child_ends_beside_its_wait` in `sleeps`. *Planted:* the lists of `signal.rs` and `family.rs`, each with the tests that notice it.

*Yardstick:* our `kills`, with `sigpipe` and `abort` too, `pipes` and `sleepers`: `programs_that_end_each_other`. With one CPU `kills` needs the time slices of slice 4, because a child of it computes until a signal comes. `pipes` and `sleepers` run with one too: while they wait for somebody they call `sched_yield`. No other program on the list sends a signal (section 4, item 7). *Done when* it passes on both machines, and `nothing_a_program_passes_stops_the_kernel` has these calls too.

### 2.8 "Not yet" and "no memory", at every place in turn (B)

*Files:* `carrick-wire/src/stumble.rs`, one hook each in `carrick-sync/src/gate.rs` and in `carrick-mem`: whoever takes frames, a piece of the heap or a stack asks `may_run_out` first. `carrick-ladder/tests/stumble.rs`, `programs/again.rs`.

```rust
// Only in the build with planted mistakes, which nobody ships. In every other build nothing is left of it.
pub enum Stumble { NoMemory, WaitOnce }
pub struct Place { who: u32, errand: u32, step: u32 }       // which thread, the how-many-eth thing it is about, and how far that is
pub enum Spots { Nowhere { .. }, At(Place), Late(Place), From(Place), Often { .. } }
```

- **One machine runs a program again and again.** Each launch stumbles at another place.
- **A place has a name, and no number.** An answer of the host can come sooner or later, and then a count of all places says something else. What a thread asks for in its 5th call hardly ever depends on that.
- **A run may miss its place.** If a child goes first, its parent needs less after the fork, and so a place isn't there. That happens on two CPUs, and on one too if the host answers while a program runs. So the test doesn't expect a place to come up. It asks the kernel whether a thread of this very run got there. If one did and nothing has happened, the test fails. If none did, the program must do what it does on Linux. And if more than one run in 4 misses its place, the names are no good, and the test fails too. On KVM about 1 in 100 does with two CPUs, and with one CPU none has yet: what a program writes goes into memory there, and the host answers before the CPU goes on.
- **The kernel makes the list.** It notes each place, and each *kind* of place: who, which call or fault, which step. A new program needs no word from anybody.
- **Whatever is taken has a place.** Frames, pieces of the heap and stacks come through five doors, and each asks first. The kernel also counts what it hands out. So 100 more rounds of `costs` have exactly as many more places as things taken: 5,600 for 100 forks. A new door that doesn't ask makes the two differ.
- **`WaitOnce`:** the thread joins the queue though it could go on, others run, and then the gate's own rule grants it. The output must be the same as ever. Whoever takes the lock next lets it go on, so nobody else can see the wait. With `Late` it doesn't queue. It stays right before that until somebody has killed it, and then goes on as usual. So a test can kill a program before any wait, and no time decides about that.
- **`NoMemory`:** the kernel notes who stumbled, whose page was missing, who was ended, and which call said ENOMEM. What may come of a place follows from its name:

| Who asks | What may come of it |
|---|---|
| a launch | `StartError::NoMemory` |
| a fault, or a call that needs a page of its program | that process ends as `OutOfMemory`, and no other. If a signal has ended it just before, the kernel notes that, and the run is as on Linux |
| a handler, for its frame, or `rt_sigreturn` to read one back | SIGSEGV ends that process, and no other (#4825) |
| `clone`, `poll` | ENOMEM |
| `pipe`, `dup`, `fcntl` | ENOMEM. A call that fails anyway, or that copies a number over itself, says what it always says |
| a write into a pipe | ENOMEM, or the count of what has gone in already |
| `mmap`, `munmap`, `mprotect` | ENOMEM |
| `brk` | where the heap ended before |
| any other call | nothing that a program could notice. A new call that needs memory fails the test, until somebody has said here and there what it may do |

- **After that** the kernel must go on, the next program must print the right thing, and nothing may be left. Each program ends as its source says.
- **`again` goes on after ENOMEM,** so it must do at every place exactly what it does on Linux. It sees what the kernel's own notes can't show: a refused fork that has made a child, a turn that nobody gives back. It doesn't look whether a refused `pipe2` has kept a number.
- **`execve` has places of its own,** 34 for a small program. `becomes` stumbles at each of them in every pull request, once and for good.
- **A page can want several things:** its own frame, up to three tables, a block of its set, and two pieces of the heap. Each of them is missing in turn. What had come before it must go back, and the kernel counts the frames that did.
- **Memory can be missing for good,** from one place on, or at one place of 512. Then nobody can say what the program does. But whoever is ended needed a page, and nothing is left.
- **Which places.** `again` and `becomes` stumble at all of theirs. Every other one tries the first of each kind, again where something had to grow, and then any others, for as long as its share of the work lasts. That is counted in calls and faults, so a slow machine tries the same ones. The seed is printed. `CARRICK_STUMBLES=20` does 20 times as much, for the night, and only then `getrandom` is among them, because one run of it takes seconds.
- **`try_now` is left out,** though D3 names it. Its "no" is an answer that a program sees, such as `wait4` with `WNOHANG`. So only programs that go on asking can take it, and `exitfork` is one. `wait_any` has no hook either. So far only its own tests use it.
- **What runs out and isn't memory** has no hook: the numbers of threads, streams and requests, and the addresses for stacks.

*Tests:* `every_wait_may_take_a_while`, `memory_may_run_out_anywhere`, over all of the slice's programs that run. `a_signal_may_come_before_the_end`, over two children of `kills`. `a_kill_ends_an_exec_at_each_wait`, over the `execve` of `becomes`. `whatever_is_taken_has_a_place`, over what `costs` does. `whoever_runs_stumbles_too` fails when a program begins to run and isn't among them. *Planted:* `StumblesNowhere`, `OnlyLaunchesStumble`, `NamesOfTheFirstLaunch`, `APieceComesUnasked`, `NobodyQueuesLate`, `AKilledExecKeepsItsNewSpace`, `NoMemoryEndsWhoeverAsks`, `NoMemoryEndsTheContainer`, `NoMemoryEndsNobody`, `NobodySaysItCameSecond`, `NoMemoryKeepsTheTurn`, `RefusedForkEndsItsCaller`, `RefusedForkHasAChild`, `WaitTakesMemory`, `GrantOutsideLock`.

*Done when* both tests pass, on KVM in each pull request and on the m4. If that takes too long, every place runs at night and a sample from a printed seed in the pull request.

### 2.9 The CPU layers (B)

*Files:* `carrick-cpu-model/src/lib.rs`, `carrick-cpu-x86/src/note.rs`, `carrick-cpu-arm64/`, `carrick-bare`.

- **UMIP** is shown to programs and switched on where the host has it. Each CPU does that as it starts: a CPU without it refuses the bit, so it can't be among the kernel file's first registers. On a host without it a program can read where the tables are, as on any kernel. With it, the five instructions are a fault. Real Linux makes up answers for them instead, and that is the personality's job (#4645).
- **A page that another CPU has just mapped:** a row in which one CPU maps and another one's program touches the page, a million times on the m4. The answer is F2's. Each round has two cases. In the first the refusal is out of date for certain, because the page comes after it and before the kernel looks. In the second the program itself hears of the page from the other CPU's plain write, and reads it with its next instruction. The kernel has no part in that, because a return to a program would be the very barrier that is missing. How often a CPU refuses there is counted, and it may be never.
- **Address-space ids: not yet.** Every switch drops the whole space today, on both CPUs *(code)*. That is right for any number of processes. D7 lists the ids as part of this slice, but they only make it faster. Section 4, item 4. `carrick-bare`'s row `what_a_switch_costs` measures the most that they could save, on a machine that does nothing else. Build the guest first (`cargo build --locked --release -p carrick-bare` with `--target x86_64-unknown-none` or `aarch64-unknown-none-softfloat`), and then run `CARRICK_SWITCH_ROUNDS=1000 cargo test --locked -p carrick-bare what_a_switch_costs -- --nocapture`. #4644 has the rule for reading it.

*Tests:* `a_program_cant_read_the_tables_places` (x86-64), `a_page_mapped_just_now` (both). *Planted:* `UmipStaysOff`, `StaleRefusalIsAFault`.

*Done when* both rows pass on real machines, and the measurement of item 4 is posted.

### 2.10 The storm, the counts, and Docker (A, and the director)

*`sched_yield` came first.* It is `Cx::give_way`. `pipes`, `sleepers` and `exitfork` call it while they wait for something that another process has to do. If it did nothing, they would keep the CPU from that process until slice 4 brings time slices. Two loops like that at once had both CPUs of a small machine for ever (#4794). `a_yield_costs_exactly_this` counts the switches on one CPU. *Planted:* `AYieldKeepsTheCpu`.

*Files:* `carrick-ladder/tests/ladder.rs`, `tests/forms.rs`, `src/forms.rs`, `src/bin/against-docker.rs`.

| Test | What it shows |
|---|---|
| `storm`, `thousand` | the demonstration, and 1,000 live processes on both machines |
| `nothing_is_left_after_two_thousand_children` | CLEAN, for each kind of end: exit, kill, orphan, exec |
| `kernel_memory_comes_back` | A program takes all the memory, and the host kills it. As many frames are free as before, but for a fixed small number, and a program that needs nearly all of them runs |
| `a_fork_costs_exactly_this`, `a_pipe_costs_exactly_this`, `a_start_costs_exactly_this` | the counts below, on one CPU and on two |
| `every_form_of_every_program` | as first process, forked child, and exec'd child. `UnknownCall` is 0 for each program, or `UNFINISHED` names it |

**Every form of every program,** in `tests/forms.rs`. Each case of the slice's list runs on a machine of its own with two CPUs, as process 1, as a child of it, and as what a child becomes by an `execve`. For the second, `src/forms.rs` puts `in_a_child` in front of the program, in its file: the code and a longer table of segments come behind everything that was there, so the program finds itself where it always is, with the stack and the registers that a program starts with. Only process 1 forks there. So a program that becomes itself doesn't do that once more. Real Linux runs the same files, in `a_child_does_what_process_1_does`. There most cases say in a child what they say as process 1, and need no second record. The others, and `mailboxregs` on arm64, ask for what only process 1 has: signals from inside its container don't end it, it inherits orphans, it has no parent, and it can't have a sibling. Each of those has a record of its own, such as `kills-in-a-child`. `another`, `groups` and `regroup` are all about process 1, and the numbers that they print would change from run to run in a child. `packs`, `strikes` and `targets` find the others from process 1, and as its child they would wait for ever. `wait4 last-signals` gets signals from its children that only process 1 lives through, and `after_echild` is about orphans, which only process 1 gets. So there all of these only say that they have to be process 1.

For the third form, `runs_it` forks, its child becomes the program, and it passes on how that ended. Before that the child leaves behind what an `execve` has to clear: handlers for every signal and another stack for them, memory below the program and in free room, a longer heap, a robust list, a thread pointer, and 37 descriptors with close-on-exec. An `execve` changes nothing of what a child says, so there are no records of its own for that: `native_linux_agrees_with_the_record` asks real Linux. That holds because `runs_it` holds back and ignores no signal: those stay over an `execve`, and some programs would say so. Since both forms as a child say the same, `a_program_after_an_exec_is_another_ones_child` looks at what is started.

A case that asks for something unwritten can't do what it does on Linux. So the test looks at `UnknownCall`: if that stays 0, the case has to say exactly what its record says, and otherwise it only counts as unfinished. Nobody has to put a new program anywhere but on the slice's list, and once somebody writes the last call that a program lacks, it is compared. What such a program did wrong before it made that call shows only then.

`UNFINISHED` in `src/programs.rs` names those that still lack something. `every_form_of_every_program` wants exactly these, each of its tests for its form. A case that lacks something in one form only, or on one CPU, says so there. Each name has to be a case, or nothing could ever take it off. So whoever writes the last call that a program lacks has to take it off, and it can't fall back unnoticed after that. **When the slice closes, only cases of a later slice may be on it.** Section 7 has them. `another` and both `regroup` ask `/proc` whether somebody sleeps, and carrick has none yet. On one CPU they say the same without it, so they run there (`ON_ONE`).

Compared are both outputs, byte for byte, and how the program ended. In which order the two outputs came isn't, nor how long it all took. A program that does nothing for 30 seconds is named, with what the CPUs did, and the others go on. So is one that still makes calls after 120: on a very busy host `carries` takes long, and gets on all the same (#5087). All of it runs on two CPUs: `init` and `kills` have a child that computes for ever, so on one CPU they can't end before there are time slices. On our own arm64 CPU `getrandom` takes over 20 seconds, because it fills 32 MiB. `TOO_SLOW` in `src/soft_arm64.rs` names it, and only that CPU leaves it out. Every other case has three times as long there before it counts as hanging, as every test has (`HangLimit` in carrick-bare). A test that runs into its limit gives up on the machine that it started last, and shows what that says (`if_it_hangs`, there too). How long each form took, and its longest case, stands in the log.

*Planted:* `EverybodyIsProcess1`, `NobodyBecomesAProgram`, `ACallGetsLost`, `AFinishedOneStaysListed`, `ANameWithoutACase`, `OnePlaceIsEverywhere`, `OneNeverEnds`, `ASlowOneIsNoCase`.

**The storm has to be one.** A storm that is too small for two CPUs to do anything at the same moment shows nothing, and passes. So the test counts its meetings. Two calls meet if one of them has the kernel's lock at the moment when the other one wants it. The kernel has one lock under all its spinlocks, so then both have begun, neither is over, and two CPUs of the host really run. That two calls overlap in time isn't enough: on a host with one CPU they do that too, and there the test refuses to run.

Whoever takes the lock in a checked build says which CPU it is and how many notes that one has made. A CPU that finds the lock taken notes both in its trace ring. Which calls those were follows from the other notes of the two, without looking at a clock: each CPU notes when a program leaves for the kernel, from where, and when it goes on. `storm` makes each kind of call from one place, and `storm places` says which. What a CPU does between two threads belongs to no call. The kernel that ships has none of this. `a_storm_on_one_cpu_and_on_many` has the same storms and counts nothing, so it runs with that kernel too.

On eight CPUs, one storm begins after the other until all 12 pairs of `exit`, `fork`, `execve`, `wait4` and `kill` that can meet have done so a thousand times each. For a kill beside an exit or a fork it's 300, because only process 1 kills, and it does that 800 times in a storm. Two waits may never meet, because only process 1 waits. In the whole storm so many children become other programs that two exits seldom meet, so each second one has only the first two kinds (`storm-exit-orphan`). If a program doesn't end, the test says in which call each thread was last, and what the CPUs did.

`storm` has 2,000 children in five kinds: one ends, one leaves an orphan to process 1, one sleeps until it is killed, one becomes another program, and one does that ten times and then sleeps, until it is killed. So a kill meets many an `execve`, and whether it was the victim's own, nobody counts: `a_kill_beside_a_commit` arranges that. Two of a kind come one after the other, so that these can meet each other too. Process 1 kills a child when it needs that one's place for the next, so kills fall among ends. **That a kill also falls into a `fork` isn't left to luck.** Whoever leaves an orphan waits just before its `fork`. When process 1 is about to kill, it lets one of these go, sleeps until that one says that it forks now, and kills. It knows its children by the numbers that `fork` gave it, and each has to end with its own code, or by the kill. After every 32 it waits until nobody is left, so that an end that nobody heard can't be made good by the next one.

**On a busy machine two calls seldom meet,** because the host hardly ever runs two of our CPUs at the same moment. So the storm ran out of its 120 seconds there, though nothing hung (#4954). What changed that is this aim, and eight CPUs in place of four, even if the host has only four itself. On a host with 8 CPUs, ten runs each: beside 32 busy processes it now takes 8 to 16 of the 100 rounds, and 23 to 36 seconds. Before, all ten were red. With nothing beside it, it takes 3 rounds, where it was 10 to 12.

| Row of section 5 | In the storm |
|---|---|
| 12, 14, 16 | counted, and each status has to reach the right parent |
| 13 | it happens, but looks like any other fork and exit |
| 5, 17, 18, 21 | they happen, and nobody counts them |
| 19 | a child is killed as it sleeps in a `read`, or before it has come so far. Nobody counts which |
| 9, 11, 15, 20 | never: nobody is killed who forks or hasn't begun, and only process 1 kills and waits. `strikes` arranges 9 and 20 (2.7), 11 is in `ends kill`, and nobody tests 15 |
| 10, 25 | never: process 1 is the last to end |
| the others | they need two CPUs in one process, or have tests that arrange them |

*Planted:* `TwoSwapTheirEnds`, `EveryWaitSays1`, `AnEndIsntSeen`, `OrphansComeBeforeTheirParentGoes`, `TheLastOneStillHasTheLock`, and for the counting itself `ANewChildForks`, `SleepersAreStillAtIt`, `WhoeverHasTheLockIsInACall` and `AStormBeginsWithTheLastOne`.

**How "nothing is left" is counted.** When a container ends, everything goes with it. So a count at the end can't show what each child leaves with a parent that goes on, such as its number. Our program `ends` has so many children, says so, and then writes until nobody takes any more. So it lives, and has nothing left to do. Then the toy's call `COUNT` waits until every other CPU sleeps and no thread waits for one, and says how many frames, pieces of the heap and stacks are out. A number that is taken, a place in a row and an open file are each a piece of the heap. Three such parents live in one machine, after 0, 1,000 and 2,000 children, and each has to add exactly as much as the first. So what stays once for each parent shows too. Each of the four kinds of end does that by itself, on one CPU and on four. Of the children that are killed, every second one has said before that it runs, and the others are killed right after the `fork`. Every second child of each kind has a session and a group of its own. On arm64 only a Mac runs this test and the counting `storm`. *Planted:* `NumberStaysTaken`, `FirstChildLeavesAPiece`, `ACopyKeepsTheOldPage`, and for one kind each `WhoeverLeavesAnOrphanStays`, `AnOldSpaceIsKept` and `WhoeverIsKilledStays`.

`COUNT` doesn't see what the host still has to do. A stream whose `Close` it hasn't answered is still out. So no program with a pipe or a file may end just before a count. Here the parents live until the last one, and the toy's own output stays in the machine's own process, where the answer comes before the CPU sleeps. The kernel that ships has no `COUNT` and nothing that it needs, and a test looks at that file. Whether ends and forks really met is for `storm` to say, not for this test.

**What a fork and a pipe cost.** Our program `costs` forks a child, sends it a byte, and waits until it has ended. The child reads the byte and ends. Each number follows from what the kernel can't do without, and the tests say how. They are the same for both CPUs, but for one: a page that only gets back its right to write is flushed on arm64 alone (`DESIGN.md` 4.5). If the child copies the stack before its parent does, that goes for the stack too.

| | Calls | Faults | Flushes | Pages copied | Lists copied | Frames | Copies to or from a program |
|---|---|---|---|---|---|---|---|
| **A fork with its child's whole life** | 5 | 3 | 2 | 1 | 1 | 9 | 3 |
| and for each page that the parent writes to while the child lives | | 1 | 1 | 1 | | 1 | |
| that the child writes to, and 1 flush more if it has read that page, or another one of the same mapping in those 2 MiB | | 1 | 0 | 1 | | 1 | |
| that the child only reads | | 0 | 0 | 0 | | 0 | |
| that the parent writes to after the child has gone | | 1 | 0, and 1 on arm64 | 0 | | 0 | |
| and once for each 2 MiB in which one of them writes while both live | | | | | 1 | 1 | |
| and once for each 2 MiB in which the child reads a page without an entry, for each mapping there | | 1 | 0 | 0 | | 0 | |
| **A byte through a pipe and back** | 4 | 0 | 0 | 0 | 0 | 0 | 4 |
| **What a shell does for `$(program)`:** a pipe, a fork, an `execve`, a byte, and the end of both | 11 | 4 | 2 | 1 | 2 | 21 | not held |

- *The 9 frames:* the child's first page table, six more tables on the way to its code and to its stack, one copy of the stack page that both write to, and one list of the stack's pages, for whoever writes there first (F2). All of them come back.
- *A byte takes no frame:* a pipe keeps one page that was read empty, for its next write (2.5). So only the first byte of a pipe brings one, and it goes with the pipe. Before that each byte brought one, and whoever read it gave it back.
- *The 21 frames of `$(program)`:* the 9 of a fork, a page for the byte, because this pipe is new each time, and one more list, because the child reads a page beside its code that its parent never does: the word that the new program gets. That makes 11. The new program takes 10: its first page table, six more tables, two lists, and one page of its stack, with its strings.
- *An `execve` has nothing to flush.* The new program is in a space that no CPU has run in. Both flushes are the fork's.
- *How often an `execve` copies* depends on how many strings there are and how long they are. So the test doesn't hold that number.
- *None of them asks the host for anything.* A fork takes one kernel stack, and gives it back.
- *On one CPU* each takes 2 switches and wakes nobody, because the only CPU is awake. *On two,* who sleeps depends on who is faster. For one byte nobody can sleep more than three times: the writer while the reader looks into the pipe, the reader until the byte is there, and the reader once more, because it's woken before the writer is quite done. So a byte there and back takes at most 6 switches and as many wakes, and a fork at most 5. `$(program)` takes at most 6, because its parent also waits for the end of the pipe. The tests hold one machine to that for its whole life, with 4 more for the launch. Two machines with 100 and 200 forks can be further apart than 5 for each fork, though neither takes more (#4950). A fork may take only 1, and a byte there and back none. So on two CPUs only 5 turns more for each fork always show, and 7 for a byte there and back. On one CPU a single one does. *Planted:* `AForkTakesFiveMore`, `AByteTakesFourMore`. Usually it's about 2 for a byte there and back. All the rest is exact there too.
- *On any number of CPUs* no machine ever wakes a CPU more often than one takes a thread, and none calls the host more often than it has a request. The host counts those calls too, and both must have the same number. How many wakes there are still depends on who is faster, because a CPU that hasn't gone to sleep yet needs none. So the row `a_sleeping_cpu_is_woken_once` waits until a CPU surely sleeps, and wants exactly one wake for one thread, 10,000 times. Before that it lets the CPU's own alarm end its sleep first, and afterwards another program keeps that CPU: both times it wants none. An idle CPU leaves an old alarm set (#5236), so the 10,000 rounds begin once none is left there (#5335). A CPU that sleeps may still look again for nothing: it was woken for a thread, and another CPU has taken that one first (#4999). *Planted:* `EachWakeTwice`, `WakesABusyCpu`, `WakesACpuThatRuns`, `AnAwakeCpuCountsAsAsleep`, `ABellIsntCounted`, `RingsForNothing`.

**Timed against Docker:** `forks` with 45,000 children, `pingpong` with 300,000 bytes, and `rewrite` with 100 rounds. At most twice as long, each by itself, on bare-metal KVM and on the m4. A test of the same programs does far less.

`forks` runs six more times, with memory in use that it has written to before its first fork (#4800):

| `against-docker NAME` | In use | Forks | In each round |
|---|---|---|---|
| `forks-1-mib` | 1 MiB | 45,000 | |
| `forks-64-mib` | 64 MiB | 20,000 | |
| `forks-64-mib-written` | 64 MiB | 20,000 | once the child has gone, the parent writes to one page |
| `forks-64-mib-written-beside` | 64 MiB | 3,000 | it does so while the child lives |
| `forks-512-mib` | 512 MiB | 6,000 | |
| `forks-64-mib-read` | 64 MiB | 8,000 | the child reads one byte of each page before it ends |

- *`forks-64-mib-read` is the number that section 7 asks for:* a fork, and then a child that touches 64 MiB. Carrick's child begins without page tables, and its first read in each 2 MiB brings the rest (#4821). So it takes 33 faults for these 64 MiB, where it once took 16,384. A child of Linux takes none. If this is too slow, the architect decides what follows.
- *`forks-64-mib-written-beside` is the easy one.* Linux splits a huge page when one of two processes writes to it. After some 440 rounds all of them are split, and each fork takes Linux about 15 times as long. So it says little about carrick's forks. The hard one is `forks-64-mib-written`.
- *Without huge pages there is no measure from 64 MiB on.* One fork with 64 MiB took Linux 0.09 ms with them and 2 ms without, so even the fork that #4800 is about would have been good. `times` reads the setting inside the container, so this works on a Mac too. It has to be `[always]`, because `forks` doesn't ask for them. If it isn't, these programs don't run. `--without-huge-pages` runs them for whoever wants to look, and never calls them good. Even with that setting there may be no free 2 MiB. So each turn says how many huge pages Linux handed out, and if more than one was missing in every turn, that's no measure either. One may be, because the memory needn't begin where a huge page does. Half of them isn't enough: on bare metal a fork with 64 MiB took 0.10 ms with all of them, 0.96 ms with half and 1.70 ms with none (the review of #4925). The number is for all of Linux. If another program got some of them, the timed one had fewer, and nobody can tell.
- *`rewrite` has the same rule,* because it has 64 MiB in use too. It hardly gains by huge pages: on a busy machine, by turns, they saved it about 40 ms once, in the first touch and the first round, and each round takes about 60 ms. The parent's writes split them in the first round.
- *The first touch of that memory is in the time, and is also judged by itself.* The more forks, the less of it shows, and before 3.4 it took carrick 5 to 9 times as long as Docker (#4821). So each of these runs once more without a fork, by turns too. The tool says how many times Docker's time that is, and what is left for the forks alone. One start is over in 6 ms with 64 MiB, and Linux counts what others had of a CPU in steps of 10 ms. So a turn has as many starts as write to 20 GiB in all, one after the other, and that takes Docker more than a second (10 GiB were there in 0.7 on a quiet machine). On carrick each start has a new machine, because the host hands out memory only once. 1 MiB is there as fast as the program starts, so it gets no answer of its own.
- *The program counts what it does with the memory.* Without that, both sides could leave it out and agree. `a_timed_fork_is_told_all` has what each is told. `each_timed_fork_has_its_memory` runs all six on real Linux, and `each_timed_program_runs` on carrick, in a machine as large as the tool's, each with five forks.

*Planted:* `NobodyAsksForTheMemory`, `TheFirstTouchForksToo`, `TheFirstTouchStaysIn`, `OneStartIsATurn`, `SmallPagesAreFastEnough`, `NobodyCountsTheHugePages`, `NobodyKnowsWhatItTakes`, `TheFirstWordIsTheSetting`.

`against-docker` has three answers. If there are several programs, the worst one counts, and too slow is worse than no measure:

| Answer | Ends with | When |
|---|---|---|
| good | 0 | carrick's slowest turn took at most twice as long as Docker's fastest *alone* |
| too slow | 1 | carrick's fastest turn *alone* took more than twice as long as Docker's slowest |
| no measure | 2 | anything else, and the cases below |

*Alone* is a turn's time without all the CPU time that others took from it. Something that runs beside all turns can slow one side more than the other: Linux shares its CPUs out among groups, and Docker's containers have one of their own. Then the turns agree with each other on a wrong answer. So Linux's own counts are read right before and right after each program, inside the container for Docker's side. Whatever the two CPUs did, and wasn't for the program or for carrick, was taken from it, and so was what the host of a virtual machine kept for itself. A turn can't have waited longer than that for a CPU. So there is no limit for the load that somebody would have to guess: carrick is good only if it still is when Docker gets back all that it lost, and too slow only if it still is when carrick does. It doesn't see

- others that make a cache cold or a core slower, and where Linux puts the processes. On real Linux `pingpong` took up to 1.5 times as long as its fastest turn although hardly anything was taken. That favours no side for long, and the turns show it;
- a host that keeps time for itself and doesn't say so;
- what a Mac takes from the virtual machine that Docker is in, and from carrick. The first can make a slow carrick good, and the second a good one too slow. So there whoever takes the number notes the load by hand, and the tool says so.

The rule can be too strict, because it also counts what others had on a CPU that the program didn't want. That costs answers and makes none wrong.

*Why the turns and not only the medians:* good and too slow each say the same as the medians would, and every single turn agrees. In between, the next run could say the other thing. If Docker takes 1.0 s once and 1.5 s nine times, and carrick 3.0 s, then the ratio of the medians is 2.00, and that isn't good. A limit for how much the turns may differ isn't needed: far from 2 no noise matters, and near 2 a little is too much.

It's no measure either if

- the program takes less than a second in Docker, because then its start counts for too much. The tool says how many rounds would do. Start it again with that number: `forks=90000`;
- the program has 64 MiB or more in use, and Docker's Linux doesn't give it huge pages;
- a program of the slice isn't timed yet, and nobody has named the ones to time;
- another container runs at the start, or another copy of the tool, which `/tmp/carrick-against-docker.lock` shows;
- carrick can't start a machine here;
- on Linux, Docker's kernel isn't the host's, or carrick may not run on the two CPUs.

If carrick doesn't write what the program writes in Docker, byte for byte, or doesn't end with 0, the tool stops with a panic, which is none of the three. `pingpong` with fewer rounds is faster, ends with 0 too, and may write just as many bytes.

*The same two CPUs for both sides.* On Linux that's two cores which share a cache if there are such. Docker gets them with `--cpuset-cpus`, and the tool ties itself to them before it starts a machine, with all of carrick's own threads. So whatever else runs there slows both sides down. `--cpus 2` would only limit Docker's time: Linux then moves each new child to any CPU of the host, and that alone made `forks` up to 1.7 times as slow there. On a Mac nobody can be tied, and macOS moves the CPUs of Docker's machine and of carrick's alike. In each turn the tool looks whether all of carrick's threads are tied. If the host refuses to run one of carrick's CPUs, its thread may have only one of the two for a moment, and the turn says how often that was.

The output begins with the date, carrick's commit, what in the tree has changed since then, and how much memory each side has: carrick's machine 1 GiB, and a container all that Docker's Linux has.

*Planted:* `AnUnevenRunCounts`, `TheSidesAreSwapped`, `OneGoodOneIsEnough`, `TwoMayTimeAtOnce`, `NobodySaysWhatChanged`, `CarrickRunsAnywhere`, `NobodyMissesWhatWasTaken`, `NobodyElseWasBusy`, `StolenTimeIsNobodys`, `ANarrowOneIsntTied`.

### 3.4 Programs on the list that I doubted

2.0 has decided each of them.

| Program | Doubt | Now |
|---|---|---|
| `execpermitchurn` | It passed without ever calling `execve`, because that needs an environment variable | It has two cases, with the variable and without |
| `nofiledefault` | It prints limits, so it passes only if carrick's fixed limits are those of the record | It stays. The record has carrick's limits, and `surroundings` checks each of them |
| `ctrel0`, `forkfpregs` | They built only for arm64 | `forkfpregs` asks on both. `ctrel0` is about arm64's own registers and stays |
| `syscallregpreserve`, `mailboxregs`, `nativex18` | On x86-64 they printed "not applicable" and proved nothing | They are for arm64 only, and there is no x86-64 build |
| `forkaltstack` | It repeated `wait4` for as long as that failed. With a wrong `wait4` it would hang, and not fail | It asks once, and says how the child ended. So do `forkhighva` and `forkfpregs`, which did the same |
| `forkcow`, `waitexitstorm` | They never checked that a child had ended well | They do |
| `bigread` | It took any answer of `read` but an error, so also 0 bytes | It takes the two that Linux can give: the 4 bytes that are there, or EFAULT |

## 4. What must be decided or measured first

**1. How two threads repair the same shared page. This is the most serious gap I found in the design.** To break a shared page, the old entry must go, every CPU must flush, and only then may the new page come. Nobody may wait for a flush under a spinlock (D4.5). So for a moment no spinlock protects the page. `core.md` 6.3 had a state for that, `Busy`. D4.5's slot has no room for it *(code)*, and the only repair that D5 traces holds the layout lock *shared*. Two threads that write to one page can then both copy it. One thread's writes are lost, or the kernel stops on its own check that an entry never goes from one page to another. In this slice each program has one thread, **so everything would pass, and slice 4 would find it.** *My recommendation:* a repair of a shared page holds the layout lock alone, and looks again once it has it. That needs no new state and no new kind of waiter. If slice 4's counts show threads queueing there, a `Busy` place in the slot can replace it inside `carrick-mem`. *(F2 is built so.)*

**2. The predicted count of a fork is wrong.** D7 says "1 flush, and 1 new frame for each page written afterwards". But the parent's old entries are still there without write access, and changing an entry that was there needs a flush (T3b, with both CPU makers' manuals). So each page that the parent writes costs a flush of its own. `rewrite` makes 16,384 of them in each round. *The alternative:* the fork removes the entries. Then a write needs no flush, but every page that the parent only reads faults once. *I'd lower the rights, as `core.md` 6.5 does, and count both.* If `rewrite` is over twice Docker's time, try the other. *(F2 lowers the rights and counts both. 2.10 has the whole cost.)*

**3. Copies: the CPU's own first, or only while the page is held.** D6.1's rule: if held copies are within 20% everywhere, the first try goes. **Measured, and it stays.** Held copies take 3 to 80 times as long, because each page takes the kernel lock several times, and more CPUs make that worse *(the reason is inferred)*. On KVM, on an AMD Ryzen 9 7950X3D with 8 CPUs for the machine, as many programs as CPUs copy at the same time, each into a space of its own. The median of four runs:

| CPUs | Bytes | The CPU's own | Held | |
|---|---|---|---|---|
| 1 | 1 | 43 ns | 144 ns | 3 times |
| 1 | 64 KiB | 0.9 us | 11.6 us | 12 times |
| 4 | 1 | 43 ns | 0.7 us | 17 times |
| 4 | 64 KiB | 0.9 us | 12.0 us | 13 times |
| 8 | 1 | 43 ns | 3.6 us | 83 times |
| 8 | 64 KiB | 0.9 us | 47 us | 51 times |

`crates/carrick-ladder/tests/kernel_times.rs` has the command. It hasn't been run on arm64. A held copy is only for another program's space, and for a page that the CPU has refused. Whoever copies much into another program's memory (`process_vm_writev`, `ptrace`) will feel this, and nothing in the slices does yet.

**4. Three things that are only faster. Measure before building.**

| | The plain way | Build the other if |
|---|---|---|
| A child's page tables | empty, filled by faults (D9, guess 5). **Changed by #4821:** a child that reads 64 MiB took 64 times Docker's time, so its first read in 2 MiB fills them for all pages there | `rewrite`, or a child that touches 64 MiB, takes over twice Docker's time |
| Address-space ids | none. Every switch drops the space | `pingpong` takes over twice Docker's time, and a run on the bare guest shows that the switch is why. arm64's leaf already reads how many ids there are. x86-64's `CR4` has them off *(code)* |
| The end of a large process | all at one drain point | another thread's wait grows with it. D4.4's remedy, "does 512 pages and queues itself again", doesn't help: `drain_here` goes on until the list is empty *(code)* |

**5. Is there a container, and when does it end?** D4.6 and D7 speak of one, and there is none in D4's interfaces or in the code. A job reports "ended" as soon as its first process has closed *(code, T6)*. *My recommendation:* F3's `Container`. It ends with its first process, everybody else in it is killed, and the job waits until it is empty. *F0 found nothing against it.* **An embedder sees this:** `wait` returns after the last child has gone, and children can't outlive a run. pid_namespaces(7) says that they are killed. That Docker also waits for them is to be recorded.

**6. A page fault without memory has no answer.** `AccessError` knows a kill and the program's own mistake *(code)*. The victim that D7 plans comes in slice 5. *My recommendation:* add `NoMemory`, and end the program that needed the page, as `OutOfMemory`. `fork` and `mmap` answer ENOMEM. The price: a small program can die because a large one took everything.

**7. The list doesn't test what the slice is about, and D7 contradicts #4466.** D7 asks for "rows 2 to 6, the pipe programs of row 7". By their traces `waitidspec` (row 4), `blockingpipewrite`, `pipelargewrite` and `execpipe` belong to slice 5, `mmapcluster` (row 3) to slice 6, and `closedstdio` to slice 7. Of row 7 only `dupclosestdin` is left. No program among the 36 fills a pipe, sends a signal, or exits while a relative forks. *My recommendation:* the query is the rule, D7's sentence goes, and 2.0's own programs fill the holes. **Row 2's glibc program** should wait for slice 3's Debian image, because a static one committed here would put LGPL code into the repository. #4466's programs use musl, which is MIT.

**8. A signal that has a handler.** Handlers run from slice 5 on, but every Rust program installs two at its start, for SIGSEGV and SIGBUS. No listed program lets one run. *My recommendation:* the signal does what it would do without a handler, and that counts as an unwritten case. The status is then right for Rust's own two, which give up and die of the same signal *(inferred)*.

**9. The command buffer.** D7 wants 2 MiB. T6 has just made a request for more than 1 MiB malformed, and that stops the machine *(code: `MOST_BYTES`)*. *1 MiB is enough:* the programs have about 440 KB, so even F5's two fit.

**10. Small things for whoever writes the code first:** the CPU time that `wait4` can report (an unwritten case until `getrusage` in slice 4); where numbers start again, and the order of errors in `clone` and `waitid`, both in 2.0's table *(record)*.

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
| **4** | A right that comes back beside a CPU that still has the weaker one | Its fault ends with `Ok`, and not in a loop. On x86-64 nobody flushes for this, and the refusal itself has made that CPU forget the weaker one. On arm64 it waits for the layout lock, and so for the flush | Fake: `an_old_entry_does_no_harm` |
| **5** | Parent and child break one page at once; the count falls to 1 during the copy | Nobody writes into a page that another still reads. The one who sees 1 also sees all that the others did | **Model:** the count alone, `fetch_sub(Release)` beside the load in `is_shared`. The same in the code under Miri: F2. Planted: that load is relaxed |
| **6** | Fork beside a kernel copy into the page | The bytes are in the parent's page, whole, and in the child's only if they came before | Fake, Real: F2 |
| **7** | A page mapped just now, touched by another Arm CPU | At most one more fault, never SIGSEGV | Fake: F2, for the kernel's own copy too. A million times on the m4: 2.9 |
| **8** | A freed frame in another process, beside an old translation | Nobody reads or writes it through the old one | Fake: F2, with the poison |
| **9** | Fork beside a kill of the parent | No child without its parent's death being seen, and no child that the kill missed | **Model:** `commit`, `end` and the link, at each order. Real: F3 |
| **10** | Fork beside the container's end | The child is in it and dies, or never was | **Model,** the same one. Real: `init` |
| **11** | A child killed before its first instruction | It ends as any other, and gives everything back | Real: F3 |
| **12** | Exit beside `wait4` | The status arrives once, whichever comes first | The gate's own models cover the wait. Real: F4 |
| **13** | A child that ends before its parent's `fork` has returned | The parent can wait for it | Real: F4 |
| **14** | Exit beside a fork, an exec, an exit or a wait of a relative | Each child has one parent at every moment, and its status reaches that one | **Model:** `exits.rs`, up to five processes on three CPUs. Between any two holds: `leaving_is_one_step`. Fake: `a_crowd_that_forks_is_killed`. Real: `orphans`, `subshell`, `inherits`, `exitfork`, and `storm`, which counts how often two meet |
| **15** | A kill beside a wait that takes the child's number | The signal goes to the old process or to nobody, never to a new one with its number | Not tested, because a number comes back only after 4,194,303 others. `Member::means` finds the process and calls the closure that sends, both in one hold of `FamilyL`. So nobody has a number in hand between the two |
| **16** | Exec beside a kill | Before the commit the old program dies, after it the new one. The kill is never forgotten | **Model:** the phases of `core.md` 7.1, in every order: `model/execs.rs`. Real: F5, `a_kill_beside_a_commit` |
| **17** | Exec beside a CPU that still has the old space | The old pages stay until that CPU has let go | Fake, Real: F5 |
| **18** | The last writer closes as the reader falls asleep | The reader wakes and finds the end | Fake, Real: 2.5. The close is an errand on the *writer's* CPU |
| **19** | A signal at each moment of a blocked call | It is heard at once | `carrick-sync`'s models have the wait. Real: `a_signal_at_any_moment`, in which each kind of meeting has to happen in at least 30 of 300 rounds. Fake: `a_signal_ends_a_wait_for_a_child`, `a_signal_comes_just_after_a_wait`, `a_signal_ends_a_long_getrandom`, `a_signal_ends_a_pipes_wait`, `a_signal_after_a_breath` |
| **20** | A signal to a group beside a fork | Parent and child both get it, or it came before the child was there and the fork fails, so that its parent takes the signal first | **Model:** `a_signal_to_a_group` in `forks.rs`. Fake: `a_signal_to_everybody_beside_a_fork`, `a_signal_to_the_own_group_beside_a_fork`, `a_signal_to_another_group_beside_a_fork`. Real: `a_signal_at_any_moment`, for everybody. Planted: `FamilyHearsLater`, `GroupMissesTheNewChild`, `AGroupIsOneProcess` |
| **21** | Parent and child touch a page that nobody had before the fork, one after the other or both at once | Each gets a page of its own, and it's all zeros | Fake, Real: 2.1, `a_child_touches_what_its_parent_never_had` and `parent_and_child_touch_a_new_page_at_once` |
| **22** | A fork in the middle of a touch: another CPU has a frame for the page, and holds nothing | The touch looks again. If somebody else brought the page meanwhile and the child has it too, a write copies it into the frame that is there. If the page isn't needed any more, the frame goes back | Fake, Real: 2.1, `a_fork_in_the_middle_of_a_touch` |
| **23** | A touch while a fork is about to flush | It waits. The fork holds the list from its first look at the pages until the child has them all. A new page in between would be in no block of the child's | Fake, Real: 2.1, `a_touch_waits_for_a_fork` |
| **24** | Two CPUs touch one new page | One page, and both writes are in it | Fake, Real: 2.1, `two_cpus_touch_one_new_page` |
| **25** | Process 1 ends as another parent leaves it an orphan | The orphan goes to process 1 while that one can still give it on, or it belongs to nobody. Its number comes back either way | **Model:** `process_1_ends_beside_a_parent`. Planted: `TheDeadStayBehind`. As long as anybody else is there, process 1 has a child, and only one at a time leaves its children. So process 1 can't go in between. Fake: `a_crowd_that_forks_is_killed` meets it only now and then. Real: `init` and `orphans-crowd` |
| **26** | A new page after a fork that found no memory | It's as if nobody had forked: zeros for one fault, and no flush and no copy. The next fork has it | Fake, at each allocation of a fork: `a_new_page_after_a_fork_without_memory`. By another thread, at the first moment: `a_page_comes_as_a_fork_has_no_memory` |
| **27** | A touch has a frame, a fork comes in, and then there is no memory left | If the frame is enough, the touch goes on with what is right by now, as in row 22. If it needs a block or a table too, it finds none. Then its frame goes back, and neither the parent nor the child has changed | Fake: `a_touch_without_memory_beside_a_fork`, in nine ways |
| **28** | A touch in the middle of a long change by another thread | It is next as soon as the piece is done. If a new mapping takes the place of an old one, it finds one of the two. If its CPU remembers less than the change has just allowed, it waits until all of the change is over | Fake, Real: 2.2, `a_touch_comes_between_two_pieces`, `a_write_comes_before_the_flush` |

**One new model, `families`,** covers 9, 10, 14, 16, 20 and 25. It runs the shipped `commit` and `end` and Linux's own `family.rs` and `signal/state.rs` over loom's platform, with small numbers: up to five processes, one or two exits, one fork, one kill or signal, one `exec`. It is `carrick-kernel/src/model/`, and has all six. The shipped code needed no trait for that: the model gives it a small CPU and a scheduler, and `carrick-mem`'s own memory. *Linux's two files are in a crate that the model can't use,* because that one builds on the kernel. So the model compiles them by their paths, as it does `carrick-sync`'s loom machine. One number in `family.rs` is another one there: a parent leaves its children one at a time and not 16, so that others can come in between with few processes.

### 5.1 Which locks are held together

One list has every level, and each step below goes down it: `FamilyL` 30, `SignalsL` 40, `ContainerL` 45, `MembersL` 50, `ObjectL` 60, `CpuL` 90, and `NodeL` 100, which only `carrick-sync` takes. **A pair in the wrong order doesn't build.** `interface/family.rs` has the code for each, but for the stack's, which was in the draft. With `ContainerL` at 28, 35 or 55 it doesn't compile, and the compiler names the pair. At 20 `carrick-sync` itself refuses it, because a thread may sleep there.

| Held | Taken under it | By whom | For what |
|---|---|---|---|
| `FamilyL` | `SignalsL` | a fork, in the look that `commit` runs first | has the parent a signal for its whole group? It is open again before `ContainerL` |
| `FamilyL` | `ContainerL` | a fork, in `commit` | is the parent alive? Then the child goes into the census |
| `ContainerL` | `MembersL` | a fork, in `commit` | the child's thread goes into its process |
| `ContainerL` | `ObjectL` | a fork, in `commit` | the child's stack leaves the thread's `begin` for its seat |
| `FamilyL` | `ObjectL` | a fork | the child's place in its parent's gate |
| `FamilyL` | `MembersL` | a kill of one, by number | `Process::end` |
| `FamilyL` | `SignalsL` | a signal, to one or to a group | note it, then `post`, which takes no lock |
| `SignalsL` | `MembersL` | a signal that ends its target | `Process::end_as`, in the hold that has looked at the target's actions |
| `ContainerL` | `MembersL` | a container's end | `Process::end` for each. The caller holds nothing: see F3 |
| `ContainerL` | `MembersL` | a fork, in `commit`, if its container is ending | `Process::end` for the parent, which hears why |
| `MembersL` | `CpuL` | every kill | `hurry`: whoever was killed gets the next CPU |
| `FamilyL` | `ObjectL` | an exit | the orphans, out of one gate and into another, one after the other |
| `SignalsL` | `ObjectL` | an exit | the status goes into the parent's gate, and an orphan that has ended into process 1's, in the hold that has looked at what that one wants done with SIGCHLD |
| `MembersL`, `ContainerL` | `NodeL` | an exit | `Closed` and `Empty` grant whoever waits as an object, such as a job |

All three locks of a commit are held at once: `FamilyL`, `ContainerL`, `MembersL`. If the container is ending, `CpuL` is the fourth, because the parent is killed right there (`Census::tell`).

**Other pieces hold locks together too.** All of these go down the list as well: `PositionL` 8, `SizeL` 12, `LayoutL` 20, `TimerL` 85, `HeapL` 95. A thread may sleep with one of the first three, and with the others it can't.

| Held | Taken under it | By whom | For what |
|---|---|---|---|
| `PositionL` | `SizeL`, `ObjectL`, `CpuL` | whoever is first in line at a pipe | its turn, and between two turns a sleep until the other side has done something. Whoever it wakes is queued at once |
| `PositionL` | `LayoutL`, `HeapL`, `ObjectL`, `CpuL` | whoever lists a folder (slice 3) | it copies up to 256 names to its program, and nobody else moves the folder's place meanwhile |
| `SizeL` | `LayoutL`, `HeapL`, `ObjectL`, `CpuL` | whoever has a pipe's turn | it copies from or to its program, takes pages for the pipe, says to both sides what is there now, and wakes them |
| `LayoutL` | `HeapL` | a fault, a copy, a fork, a mapping that comes or goes | memory for the lists. The pages and their entries need no lock of their own: they belong to the list, the pages since #4710 and the page tables since #5146 |
| `ObjectL`, `TimerL` | `NodeL` | a gate, or the clock | it grants somebody who waits as an object. With the clock, only test kernels do that yet |

**Five orders that would be wrong, and what is done instead:**

- *`MembersL`, then `ContainerL`:* the first process's end can't end its container on the spot. Its last thread does that later, and holds nothing then.
- *`ObjectL`, then `FamilyL`:* a wait that takes a child's status can't free its number. The thread that waited does, once it is back.
- *`ContainerL`, then `FamilyL`:* the container calls nothing of a personality. `ProcessRole::ending` runs with no lock held.
- *`ObjectL` twice:* a dying parent's gate and its heir's are never held together. `FamilyL` keeps everybody else out between the two.
- *`CpuL`, then any of these:* a new thread is queued when all of them are open.

## 6. Where I'm least sure

1. **The layout lock held alone for each broken page.** It is right, I think, but it stops every other fault and refused copy of that process meanwhile. For a large threaded program that forks, that may be too slow. And a fork makes every touch in another thread wait until it's over: about 5 ms for 1 GiB of pages (F2), and longer if other programs get the CPU in between. Linux does the same. Slice 4 will tell, and the fix stays inside one crate.
2. **2.4 may be too large.** It has a loader, a first stack and a dozen calls. If it doesn't stay whole and small in review, the calls split from the loading.
3. **Whether a fork can meet the target of twice Docker's time.** Nothing has been measured. `rewrite` pays a fault, a flush, a copy and four short holds of the kernel lock for each page *(inferred)*.
4. **No time slices.** A program that computes keeps its CPU until slice 4. With two CPUs, two such children starve everybody else. `init` and `kills` have one such child, so they need two CPUs until then. `storm` mustn't have any.
5. **`families` as a model of an exit.** A fork beside a kill or a container's end has a few dozen orders, or some thousands with three CPUs, and all of 9 and 10 takes seconds. A whole exit takes the one kernel lock dozens of times, mostly to give memory back. So two exits side by side, as in 14, have far too many orders to try each. In `exits.rs` the processes do all but their family's part before they meet, and even that needs a limit: one or two forced switches. I tried three once, with a lock for each gate, for all but the one with two parents. All held.
6. **Memory in `exitfork`.** The parent never waits, so many children can be alive at once. Measured on x86-64 with KVM: each takes 37 frames, so all 2,000 and their parent take 354 MiB. On two CPUs it was four at once at most, in one run. On one CPU all do, because without time slices none has a turn before its parent waits. With 256 MiB `fork` answers ENOMEM there, and the program ends with 1: it only tries again after EAGAIN. So `forms` gives it 512 MiB, and `stumble` two CPUs.
7. **#4466 is still being corrected.** Its pull request's text still says 25 programs for slice 2, and its page says 36. I used the page.
8. **What Linux does with process 1** had the most open points: its own SIGPIPE, SIGABRT, a fault, and whether Docker waits for its children. 2.0's table has the answers.
9. **I read slice 1's open branches, not what will land.** 1.1e has no branch yet, and F0, F2 and 2.1 all rest on it.

## 7. The end of slice 2

**Closed on 2026-12-25.** 19 of 19 are shown, all on one commit: `71b45d06e3` on `main` (batch 59, #4984).

**The list is frozen** (owner, 2026-12-25). Only a wrong result, a crash or a hang, a security hole, or something that this plan already demands gets onto it. Everything else becomes an issue of its own.

*Where it was shown:* **G** is GitHub's checks on that commit, [run 51793516654](https://github.com/carrick-sh/carrick/actions/runs/51793516654), on x86-64 with KVM and on arm64. **M4** is the run of all tests and planted mistakes on an Apple M4. **Bare metal** is x86-64 with KVM and no virtual machine around it, [each test in 11 runs of 11](https://github.com/carrick-sh/carrick/pull/4984#issuecomment-8068390153). **Times** are the tables below.

| | What has to be true | Shown by | How |
|---|---|---|---|
| 1 | After an `execve`, `setpgid` says EACCES to the parent, and the child's end sends SIGCHLD | G, M4 | #4852: `what_an_exec_is_to_the_parent`, on KVM and on the M4. The program `another` prints there what real Linux printed. It runs on one CPU, because it needs `/proc` with more. So the two CPUs of an `execve` and of its parent's end meet only in the model |
| 2 | Every program has been refused each of its calls on real Linux, and `NOT_ASKED_YET` is gone (#4823) | G | #4848: the test itself listens now, from outside of the container, and refuses each call once. The cases that nobody can listen to yet are all of slice 5: `UNHEARD` in `src/refused.rs` has their names |
| 3 | A fork with 64 MiB takes at most twice as long as in Docker (#4800) | Times | `forks-64-mib`: 0.33 and 0.46 times as long on x86-64, and 0.42 times on the M4 |
| 4 | A child that reads its parent's 64 MiB takes at most twice as long as in Docker (#4821) | Times | #4946: a read brings all pages of its 2 MiB that are there already. `forks-64-mib-read`: 0.98 and 1.31 times as long on x86-64, and 1.39 times on the M4. It was 64 to 66 times on x86-64 before |
| 5 | The timed programs take at most twice as long as in Docker, on the code that closes the slice, on x86-64 and on the M4 | Times | all 11 programs, in two runs on x86-64 and in one on the M4. By the medians none takes more than 1.39 times as long, and no single turn took twice as long as one in Docker alone |
| 6 | Nothing is left after 2,000 children that were killed, left an orphan or became another program | G, M4 | #4918: `nothing_is_left_after_two_thousand_children`, on KVM and on the M4 |
| 7 | In the storm, a kill and an `execve` meet the other calls too, and often enough | G, M4 | #4918: `storm`, on KVM and on the M4. It also says which tests show what three names of this plan meant that nobody wrote |
| 8 | Each program does after an `execve` what it does on real Linux: the third form | G, M4 | #4919: `every_form_of_every_program::after_an_exec`, on x86-64 and on the M4. On real Linux no program says anything else there |
| 9 | No test hangs without a reason that we know: a parent once waited 30 seconds for its child (#4885) | G, M4 | #4951: a test that never ends says what its machine was doing, and a kernel that is built without planted mistakes refuses one. The 30 seconds are not explained, and 900 more runs all passed. That is enough for this slice. #4885 stays open, and if it comes back, there is something to go on |
| 10 | The whole kernel has been reviewed, on the code that closes the slice | the reviews | the whole kernel was reviewed at `ca6357a4e2` ([the result](https://github.com/carrick-sh/carrick/pull/4920#issuecomment-8058747475)). Each change since then had a review of its own. The last one is #4967, [reviewed at `e131bfca48`](https://github.com/carrick-sh/carrick/pull/4967#pullrequestreview-6508206514): a program that finds no free page now waits as long as some is on its way back (#4964, closed). No finding that blocks is open |
| 11 | Every test above passes on KVM x86-64 and on the M4, with at least two CPUs | G, M4, bare metal | every test passed on each. `stumble` isn't in the runs on bare metal, because it needs kernels with planted mistakes. G and the M4 have it |
| 12 | `prctl` answers for core files, and `signals`, `packs`, `strikes` and `targets` lack nothing any more | G, M4 | #4899. None of them is on `UNFINISHED` any more, and `every_form_of_every_program` agrees |
| 13 | The listed programs and ours agree with their records, but for the unfinished ones | G, M4 | `every_form_of_every_program`: each case in all three forms, on x86-64 and on the M4 |
| 14 | No program meets an unwritten case that nobody knows of | G, M4 | `every_form_of_every_program`: exactly those on `UNFINISHED` do, and the three that need `/proc` make exactly as many such calls as `DOES_WITHOUT` says |
| 15 | Every planted mistake is caught | G, M4 | GitHub's `mistakes` and the M4 noticed each one that they can try, and none was wrong. Those of our own arm64 CPU and of Miri have jobs of their own, which are green too |
| 16 | No `todo!` names a piece of this slice | the source | those that are left name slices 3, 4 and 5 |
| 17 | The idle check finds nothing | G, M4 | each machine of these tests runs it, and one that finds something ends as a failure |
| 18 | The counts are exact | G, M4 | #4955: `a_fork_costs_exactly_this` and `a_pipe_costs_exactly_this`, on KVM and on the M4. On one CPU the counts are exact, and on two each machine keeps to its limit. The red run on bare metal (#4950) came from the test: it compared two machines, and their difference can be over the limit though both keep to theirs |
| 19 | Memory may run out, and a wait may take a while, at every place | G, M4 | `memory_may_run_out_anywhere` and `every_wait_may_take_a_while` (2.8). They need a build with planted mistakes, so the job `mistakes` runs them, first with none planted |

**The final times,** as how many times as long carrick took as Docker. Each is the median of ten turns on each side. x86-64 was measured twice, in a virtual machine:

| Program | x86-64 | M4 |
|---|---|---|
| `calls` | 0.64 and 0.73 | 0.71 |
| `lines` | 0.93 and 0.93 | 0.56 |
| `forks` | 0.49 and 0.51 | 0.35 |
| `forks-1-mib` | 0.21 and 0.31 | 0.31 |
| `forks-64-mib` | 0.33 and 0.46 | 0.42 |
| `forks-64-mib-written` | 0.34 and 0.49 | 0.45 |
| `forks-64-mib-written-beside` | 0.12 and 0.12 | 0.08 |
| `forks-64-mib-read` | 0.98 and 1.31 | 1.39 |
| `forks-512-mib` | 0.35 and 0.44 | 0.59 |
| `pingpong` | 0.59 and 0.59 | 0.34 |
| `rewrite` | 0.68 and 0.73 | 0.82 |

**The first touch of new memory is over our limit of twice,** and stays so after the slice. Step 2 of #4821 is to mend it, beside slice 3. In the same runs it took so many times as long as in Docker:

| New memory | x86-64 | M4 |
|---|---|---|
| 1 MiB | 1.17 and 1.52 | 1.44 |
| 64 MiB, in four programs | 3.55 to 6.03 | 7.12 to 7.57 |
| 512 MiB | 5.68 and 7.32 | 8.44 |

What else stays open is in `SLICES.md`, "The end of slice 2".

**Two cases stay unfinished,** and each belongs to a later slice. Nothing else is on `UNFINISHED`:

| Case | Lacks | Slice |
|---|---|---|
| `waits` | `wait4` and `waitid` with a place for the CPU time used, which comes with `getrusage` | 4 |
| `clones` | `clone` with flags that a fork doesn't use | 4 |

`another`, `regroup` and `regroup-ignored` aren't among them, though they look in `/proc` whether somebody sleeps. On one CPU they say the same without it, and with two they wait for slice 3.

**Stop and call the architect** if fork and then touching 64 MiB takes over twice as long, even with the child's tables filled at its first read (D7, #4821); if a wait appears that isn't at a gate; or if an exit needs memory.
