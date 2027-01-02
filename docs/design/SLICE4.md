# Building slice 4: threads

**Slice 4 was closed on 28 December 2026.** Section 7 says what showed it, what it left for slice 5, and what nobody has run. The rest is the plan that it was built by. The rules for every piece are in `SLICES.md`. "D4.5" is section 4.5 of `DESIGN.md`. Where section 4 says "my recommendation", that is what we build, until a piece shows that it is wrong.

**What I looked at.** `main` at `66969899c3`, and these drafts: `execve` (F5, #4743) at `d8fa19b61a`; families (2.6, #4775) at `83d2cff475`; signals that end processes (2.7, #4756) at `b0b7ece80c`; the memory calls (2.2, #4710) at `e1b4bd264b`; places that stumble (2.8, #4759) at `9b1606ea2b`; this slice's Linux programs (#4735) at `96794e0984`; and the draft of slice 3's plan. A line number without a branch's name is `main`'s at that commit. The drafts will move some of them.

**How far to trust a statement.**

| Mark | What it means |
|---|---|
| *(code)* | I read it in the code at those commits |
| *(traced)* | I ran the program on real Linux with `strace` |
| *(asked)* | I asked the same Linux with a small program of my own |
| *(inferred)* | I concluded it, and nobody has tried it |
| *(record)* | Nobody has asked yet, or only 7.0 was asked where it may matter. 4.0 asks |

Everything traced or asked in the initial draft comes from **Linux 7.0.14 on x86-64**, with glibc 2.41, on a busy virtual machine with 8 CPUs. Since then (2026-12-26), 6.12.115 on x86-64 and 7.0 on arm64 have been asked (see 4.0 and section 4, item 7). What a C library does was seen from outside for glibc, and read in the source for musl 1.2.5 (MIT). **The initial draft built nothing;** 4.1 compiles the shared signatures, and several items below (`vfork`, `Loan`, `OldSpace`, `narrow`, `commit_space`, and 4.11's first remedy) have since landed on `main`.

## 1. What will work

**`sort --parallel=4` from an ordinary Debian image sorts four million lines with four threads,** on KVM on x86-64 and on a Mac, with two CPUs and with four. It takes at most twice as long as in Docker on the same host.

That means: programs with threads run, whether they use glibc or musl. Threads wait for each other with futexes. A program that computes no longer keeps its CPU for ever. `exit_group`, a kill, a fork and an `execve` are right while other threads of the process run. `vfork`, and so `posix_spawn` and `system`, work. Programs can sleep.

**What won't work yet,** and `docs/linux.md` says so:

- Go programs. Their runtime ends itself if it can't have `epoll` *(asked)*, and that is slice 5's. `pthread_cancel` needs the handler of a signal, and nobody has tried it here.
- Mutexes that lend their owner a priority (`PTHREAD_PRIO_INHERIT`). glibc's `pthread_mutex_init` says "not supported" then, and goes on *(asked)*.
- `sort` with too small a buffer for its input. It writes temporary files, and nothing can be written before slice 6 (1.1, item 7).

### 1.1 What I found, and what it changes

1. **Today a second thread doesn't only go wrong, it stops the kernel.** The first thread that leaves takes the process's memory, files and place in its container with it, whoever else still runs (`process.rs:151–185`). 3.4 lists the 43 places that a second thread reaches: 18 in the kernel, 6 in memory, 19 in Linux. Seven of them are right as they are, and stand there because they cost something or need a test.
2. **`carrick-mem` is nearly ready.** Fork, `munmap`, copies and flushes were built for several CPUs in one space, and I found nothing wrong there for several threads. What it needs is a number for each space and object, for the futexes, and measurements.
3. **No lock has to be split before we measure.** But four threads that touch new memory will meet, twice for each page at the lock of their memory's list, and about ten times at the one kernel lock *(counted by reading)*. 3.5 has all the locks and holds.
4. **Page faults decide the demonstration, and futexes hardly matter.** Sorting four million lines made 118,357 to 118,386 page faults in five runs, and 69,000 to 78,000 of them were the first thread's *(asked)*. It made 799 to 1,010 futex calls *(traced)*. So the first thing to measure is one touch of a new page, with one thread and with four (section 4, item 1).
5. **The design's recipe for a futex can't be built, and a simpler one is right.** `DESIGN.md:723` wants the memory's list held, shared, while the thread falls asleep. But nobody can fall asleep for ever while holding that lock: the types forbid it. One look at the word under the bucket's lock is enough (4.5).
6. **Go's allocator can't be this slice's timed program** (`DESIGN.md:838`), because of `epoll`. That's question 1.
7. **`sort` decides by its buffer whether it needs files.** With 99 MB of input it made temporary files with `-S 400M`, and none with `-S 600M` *(traced)*. Without `-S` it goes by how much memory the machine says it has. So the demonstration names the size.
8. **A joining thread waits without "private", in both C libraries.** The wake at a thread's end must therefore use the other kind of key (4.5). In musl that word is also the lock of its list of threads: if the wake is lost, each later `pthread_create` hangs *(read in its source)*.
9. **"An exiting thread always clears its thread-id word" isn't what Linux does,** and needs a mechanism that nobody wants: a reserve of frames. Linux clears it only if somebody else has the same memory *(asked)*. 4.6 does the same, without a reserve.
10. **`RLIMIT_NPROC` doesn't bind root** (getrlimit(2)), and until slice 7 everybody is root. So `DESIGN.md:1040`'s "with slice 4" becomes one line. What is missing is a limit for a whole container, which the design has in slice 9 or later. That's question 2.
11. **`restart_syscall` needs no mechanism.** Linux has it because it leaves a sleep and comes back. Ours stays in the call (4.12).

## 2. A thin version first

**The program** is `two_threads` in the ladder. This plan calls it `first_thread`, but the ladder has given that name to another one, which asks what is left of a process once its first thread has gone. That one also needs a mask for each thread (4.8) and an `execve` from the second thread (4.9). The small one is one Rust file without a library, for both CPUs. It maps a stack, and calls `clone` with `CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD | CLONE_SETTLS | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID`. The new thread reads a number through its thread pointer, writes it to where both can see it, and ends with a raw `exit(3)`. The first one waits at the word that `CLONE_CHILD_CLEARTID` names until it's 0, prints the number, and ends with 0. If only the thread's end ended the process, the status would be 3 and there would be no line.

**The path.** The kernel makes a second thread in the same process and the same memory. In one step it becomes known and may run. The first thread falls asleep at a futex, if the word isn't 0 yet. The second leaves: it clears the word, wakes whoever waits there, lets go of the memory, and takes itself out of the process. It isn't the last, so nothing else ends. The first one goes on, and as the last one out it ends the process.

**Every step is the real crate, and nothing is thrown away.** What a first cut leaves out either doesn't build, or answers as an unwritten case (3.3), or stops the ladder's kernel with a `todo!` that names its piece.

**Then the second step: `first_mutex`.** Four threads of musl's, each adding to one number under a mutex, 100,000 times. It needs all of futex wait and wake, masks for each thread, and `mmap` and `mprotect` of stacks. It needs nothing of slice 3 if it's linked statically.

**What widens it afterwards:** requeue and bitsets; robust lists; ends of every kind beside running threads; sleeping; time slices; `execve` beside threads; `vfork` and `clone3`; the dynamically linked `sort`; `rseq`; and then the measurements that say whether a lock must be split.

## 3. The pieces

### 3.1 The table

| Piece | What | Needs landed first |
|---|---|---|
| **4.0** | The yardstick: the slice's programs, and what real Linux says on both CPUs | – |
| **4.1** | The signatures that several pieces share | F5, 2.2, 2.6, 2.7 |
| **4.2** | Two changes to the gates: a wake that stops looking, and a time that finds its place without a walk | – |
| **4.3** | Several threads in one process | 4.1 |
| **4.4** | **The first thread:** `clone`, `exit`, numbers | 4.3, first cuts of 4.5 and 4.6 |
| **4.5** | Futexes | 4.1, 4.2 |
| **4.6** | What a thread leaves behind: robust lists and its own word | 4.3, 4.5 |
| **4.7** | Who gets a CPU, which one, and for how long | 4.3 |
| **4.8** | Threads have names, signals and limits | 4.4 |
| **4.9** | `execve` beside other threads, and memory that is lent | 4.3, 4.6 |
| **4.10** | `vfork`, `clone3`, and a process in its parent's memory | 4.8, 4.9 |
| **4.11** | Memory that several threads use | 4.4 |
| **4.12** | Clocks and sleeping | 4.1, 4.2 |
| **4.13** | `rseq` | 4.7 |
| **4.14** | The kernel lock: count, measure, decide | 4.7, 4.11 |
| **4.15** | "Not yet" and "no memory" at each new place | 2.8, 4.10 |
| **4.16** | The demonstration, the exact counts, the comparison with Docker | all of them, slice 3 |

**Who could do what.** A step is only an order.

| Step | **A**, yardstick and time | **B**, waiting and memory | **C**, kernel, keeper of the interface | **D**, Linux |
|---|---|---|---|---|
| **1** | 4.0 | 4.2 | 4.1 | reviews 4.1 |
| **2** | 4.12 | 4.5 and 4.6, first cuts | 4.3 | 4.4, as a draft on 4.1's stubs |
| **3** | measures one touch (section 4, item 1) | 4.5 goes on | 4.7 | **4.4: `first_thread` runs.** Then 4.8 |
| **4** | 4.16's programs | 4.6 goes on, then 4.11 | 4.9 | 4.8, 4.10. **`sort` runs** |
| **5** | 4.16 | 4.15 | 4.14 | 4.13 |
| **6** | 4.16 | reviews | reviews | reviews |

**The longest chain** is 4.1, 4.3, 4.4, 4.8, 4.10, 4.15, 4.16. **What can start before slice 3 closes:** 4.0 and 4.2 at once. 4.1 as soon as slice 2 has landed. Then everything up to 4.15, because all of those tests are statically linked. Only `sort`, shared memory of zeros and a program in an image need slice 3.

**Files.** No two pieces that can be in progress together edit the same file:

| Crate | A | B | C | D |
|---|---|---|---|---|
| `carrick-sync` | | all | | |
| `carrick-kernel` | *`wall.rs`* | | all the rest | |
| `carrick-mem` | | all | | |
| `carrick-wire` | `boot.rs` | | `record.rs`, *`cpus.rs`* | |
| `carrick-guest-linux` | `clock.rs`, *`sleep.rs`* | *`futex.rs`, `farewell.rs`*, `memory.rs` | `exec.rs`, *`turns.rs`*, and `linux.rs`, `door.rs`, `regs.rs` in 4.1 only | `process.rs`, `family.rs`, `signal.rs`, `start.rs`, *`rseq.rs`* |
| `carrick-linux-abi` | *`time.rs`* | *`futex.rs`* | `call.rs` in 4.1 only | `pid.rs`, *`clone.rs`* |

*Names in italics are new files.* Exceptions are a line each in `Cargo.toml`, `layers.rs`, `programs.rs`, `docs/linux.md` and a crate's `mistakes.rs`, as before. **Everything is written once for both CPUs,** but for call numbers, the order of `clone`'s arguments, and where the thread pointer is.

### 3.2 What this rests on, and isn't landed yet

| Piece | What I rely on | Who needs it |
|---|---|---|
| **F5** | `narrow`, `commit_space`, `reopen`, and `OldSpace` with its `loan`. A second end that comes while one thread narrows isn't lost *(code, on its branch)* | 4.3, 4.9 |
| **2.6** | One map of numbers, `Known`, whose entries say what a number is taken for | 4.4, 4.8 |
| **2.7** | Everything about a process's signals under one lock, `SIGNAL` as the only alert, `until_a_signal` | 4.5, 4.8, 4.12 |
| **2.2** | One set of pages for each space. `with_page` as on its branch | 4.5, 4.11 |
| **2.8** | `Stumble::{NoMemory, WaitOnce}` | 4.15 |
| **#4652** | The copy of a table of descriptors in portions | 4.14: otherwise it is the longest hold of all |
| **Slice 3** | `PT_INTERP`; mapped files, also where the mapping is longer than the file; `mprotect` of a part; `madvise`; `MAP_SHARED \| MAP_ANONYMOUS`; `clock_gettime` with the wall clock of the boot record; `sched_getaffinity` with every CPU's bit; a first stack of 8 MiB | 4.12, 4.16 |

**The dynamic linker needs nothing more from this slice than threads need anyway.** I went through what `ld.so` does *(traced)*, and compared it with slice 3's plan. These three belong in slice 3's `mapfile`, because no other program there does them:

- It maps a library's whole length first, with the rights of its first part, and then puts the other parts over it with `MAP_FIXED`. So for a moment there are pages far behind the end of the file. Nobody touches them.
- With libraries whose parts begin at multiples of 64 KiB, as Debian's are on arm64, it reserves more room than it needs with `PROT_NONE`, unmaps both ends, and takes all rights from the hole in the middle. *I saw that with such a library on x86-64, and not on a real arm64 machine* *(record)*.
- After relocation it makes a part of the writable mapping read-only again, after some of its pages have been written.

**The thread pointer** is the one new thing. On x86-64 a program sets its own with `arch_prctl`, which is there, and a new thread's comes with `CLONE_SETTLS`. On arm64 a program sets `TPIDR_EL0` by itself, and the kernel saves it at each switch already *(code: `Arch::Extra`)*. So `CLONE_SETTLS` needs one new function in `LinuxRegs`, because `base` is `None` on arm64 (`regs.rs:35`).

### 3.3 The rule for what isn't written yet

As in slices 2 and 3: an unwritten *case* of a call answers ENOSYS and counts as `UnknownCall`. No program on the slice's list may cause one. New in this slice: **`clone`'s flags in any combination that 4.4 and 4.10 don't name,** the futex operations with a priority, and `clock_nanosleep` on a clock of CPU time. What Linux itself refuses is an answer and isn't counted.

---

### 3.4 Every place that is only right with one thread

I read all of `carrick-kernel`, `carrick-mem`, `carrick-files`, `carrick-sync`, and `carrick-guest-linux` for this, with two threads of one process on two CPUs in mind. Whoever builds a piece crosses its rows off, and a row that turns out to be wrong is corrected here.

**A row that says "No longer stands" or "(done)" says what is true today,** and which type or test holds it. A test named `threads::`, `shared::` or `execs::` is one of `fake_linux`, one named `kernel_members::` is in that file, and a model is in `carrick-kernel/src/model`. Each planted mistake names its own test.

**`carrick-kernel`**

| | Status | Where now (file and function) | Mended in step 3? | Today with a second thread | What goes wrong | Mended in |
|---|---|---|---|---|---|---|
| **K1** | No longer stands | `carrick-kernel/src/process.rs`: `Members::all` | No | right as it is | `Members` has every thread that has come and not gone. Held by `kernel_members::each_thread_hears_of_an_end` | 4.3 (done) |
| **K2** | No longer stands | `carrick-kernel/src/process.rs`: `Process::joins` | No | right as it is | A thread that comes beside an end, or beside one that wants to be alone, is refused, and its maker goes too. Model `threads::a_thread_joins_beside_an_end`; planted: `AThreadJoinsAnEnd` | 4.3 (done) |
| **K3** | No longer stands | `carrick-kernel/src/process.rs`: `Members::end`, `Members::tells_more` | No | right as it is | An end tells a few threads, and whoever leaves tells the next few. Model `threads::an_end_in_portions`; planted: `WhoLeavesTellsNobody` | 4.3 (done) |
| **K4** | No longer stands | `carrick-kernel/src/process.rs`: `Members::goes_on`, `Members::end` | **Yes** (F5 landed) | right as it is | `Members::goes_on` accepts both `Phase::Open` and `Phase::Narrowing(_)`, so a kill during `execve` moves the phase to `Ending` (telling all siblings is K3) | 4.3 keeps its test |
| **K5** | No longer stands | `carrick-kernel/src/thread.rs`: `Cx::leave`; `carrick-kernel/src/process.rs`: `Process::retires`, `Goes` | No | right as it is | `retires` says to exactly one thread that it is the last (`Goes::Last`), and only that one calls `last_out`. Model `threads::two_last_ones`; planted: `EverybodyIsTheLast` | 4.3 (done) |
| **K6** | No longer stands | `carrick-kernel/src/process.rs`: `Process::goes`, `Members::own` | No | right as it is | The last one that says it goes also says how the process has ended, if nobody has ended it. `kernel_members::the_last_thread_says_how_its_process_has_ended`; planted: `ExitEndsAll` | 4.3 (done) |
| **K7** | No longer stands | `carrick-kernel/src/process.rs`: `Process::id`, `Process::last_out`; `carrick-kernel/src/container.rs`: `Container::ends_with`, `Container::leave` | No | right as it is | The container knows a process by its own `ProcessId`, whichever thread is the last. Planted: `TheFirstNumberGoesWithItsThread` | 4.3 (done) |
| **K8** | No longer stands | `carrick-kernel/src/container.rs`: `AT_ONCE`, `Container::end` | No | right as it is | Each hold counts the threads that it tells, and not the processes. `kernel_members::a_container_ends_in_small_holds`; planted: `AContainerCountsProcesses` | 4.3 (done) |
| **K9** | No longer stands | `carrick-kernel/src/audit.rs`: `audit`; `carrick-kernel/src/process.rs`: `Process::has` | No | right as it is | The idle check asks the process whether it has this thread, so it finds a sibling that nobody has queued too | 4.3 (done) |
| **K10** | No longer stands | `carrick-kernel/src/process.rs`: `Members::forgotten`, `Process::is_lost` | No | right as it is | Both checks go through all threads. Planted: `TheLoneOneHasToGoToo` | 4.3 (done) |
| **K11** | Still stands | `carrick-kernel/src/thread.rs`: `ActiveSpace::leave`; `carrick-kernel/src/sched.rs`: `ThisCpu::leave_space` | No | right as it is | A leaving thread drops the space from its CPU even if the next thread there is its sibling (TLB cost only) | – |
| **K12** | No longer stands | `carrick-guest-linux/src/farewell.rs`: `says_farewell`; `carrick-kernel/src/thread.rs`: `Exiting` | No | right as it is | There is no reserve, and no `todo!`. A farewell that gets no page ends the process: `threads::a_farewell_without_memory_ends_the_process` | 4.6 (done, in another form) |
| **K13** | No longer stands | `carrick-kernel/src/fork.rs`: `Cx::sibling`, `SiblingReady::commit` | No | right as it is | `Cx::sibling` makes another thread of the same process. `kernel_members::a_new_thread_has_what_its_maker_gives_it` | 4.3 (done) |
| **K14** | No longer stands | `carrick-kernel/src/process.rs`: `Cx::narrow`, `Members::narrow`, `Members::ready` (`Want::Sole`) | **Yes** (4.3 and 4.9 landed) | right as it is | `narrow` tells all siblings, and grants `Sole` only once they have gone | 4.9 |
| **K15** | No longer stands | `carrick-kernel/src/process.rs`: `Process::borrows`, `Loan`, `Loan::release`, `Lent`, `Cx::has_it_back`; `carrick-kernel/src/thread.rs`: `Thread::lent` | **Yes** (3.11 landed) | right as it is | `Loan` now names `lender: Ref<Thread<S>>` and each `Thread` has its own `lent` gate, so concurrent `vfork` calls from two siblings wake their own lenders | – |
| **K16** | No longer stands | `carrick-kernel/src/sched.rs`: `SLICE`, `give_way`, `RunQueue::goes` | No | right as it is | A thread gives way after its slice if somebody waits. `threads::each_turn_is_a_whole_slice`, and the program `too_few_cpus` | 4.7 (done) |
| **K17** | Nothing to mend | `carrick-kernel/src/sched.rs`: `Seat` (`unsafe impl Sync`/`Send`) | No | right as it is | The end of a slice is no third handoff: it goes through `give_way`, as `sched_yield` does, under the run queue's lock, which the proof names | 4.7 |
| **K18** | No longer stands | `carrick-kernel/src/sched.rs`: `Seat::allowed`, `RunQueue::may_run_on`, `RunQueue::pick_cpu_for` | No | right as it is | Each thread has its own set of CPUs, and the queue goes by it. Model `turns::a_thread_is_moved_wherever_it_is`; planted: `TakesWhomItMayNot` | 4.7 (done) |

**`carrick-mem`**

| | Status | Where now (file and function) | Mended in step 3? | Today with a second thread | With several threads | Mended in |
|---|---|---|---|---|---|---|
| **M1** | Partially stands | `carrick-mem/src/space.rs`: `Space::touch`, `Space::repair`, `Space::replace` | No | right as it is | A first touch that brings only its own page, in a block that is there already, goes under `layout.read` (`Space::repair_shared`; `a_shared_touch_publishes_its_entry_to_another_cpu`). Every other one still takes `layout.write`, and a copy holds it across the flush. That costs time only | 4.11, 4.14 |
| **M2** | Partially stands | `carrick-mem/src/space.rs`: `Space::duplicate`, `Space::share_all`, `Space::copies_on`, `Space::repair`, `Space::alone` | Partially (fork now yields in 64-step pieces; kills end waiting siblings at once) | right as it is | Fork releases `layout` and yields between pieces, and existing-PTE accesses proceed, but a sibling needing a new or COW page still waits on `Space::change` (`layout.is_forking`) until fork finishes. `forks_busy` is timed beside Docker in `against-docker`, and `a_touch_waits_for_a_fork` holds the rule | 4.11 (measured) |
| **M3** | Still stands | `carrick-mem/src/transfer.rs`: `Transfer::copy_in_one`, `Transfer::put_whole` | No (step 3 added `put_whole` with the same rule) | right as it is | Concurrent `munmap` stops hardware copy at the missing page and `with_page` reports `EFAULT` or partial progress | a test in 4.11 |
| **M4** | Still stands | `carrick-mem/src/space.rs`: `Space::last` (`Pooled for Space`); `carrick-kernel/src/thread.rs`: `ActiveSpace::enter` | No | right as it is | `Space` ends with its last `Ref` and each thread holds one, so `munmap` and `Space` teardown never meet (separate from step 3's OOM `Last`/`Note` deadlock in **N1**) | – |
| **M5** | Still stands | `carrick-mem/src/space.rs`: `Supplies::take`, `Supplies::give_back`, `Supplies::drop` | No (step 3 added batched `Singles` returns) | right as it is | Two threads faulting on the same page both take frames and one returns its spare, so `FrameOut` alone is not exact | 4.16 |
| **M6** | No longer stands | `carrick-mem/src/space.rs`: `SpaceNr`; `carrick-mem/src/object.rs`: `Whose`, `ObjectPlace`; `carrick-guest-linux/src/futex.rs`: `Key` | No | right as it is | A memory has a number of its own (`SpaceNr`), and `Whose` says where a page of an object is. `Key` is made of these. `threads::a_wake_finds_whom_it_means` | 4.5 (done) |

**`carrick-guest-linux`**

| | Status | Where now (file and function) | Mended in step 3? | Today with a second thread | What goes wrong | Mended in |
|---|---|---|---|---|---|---|
| **L1** | No longer stands | `carrick-guest-linux/src/process.rs`: `gettid` | No | right as it is | It says the thread's own number (`Called::tid`). Planted: `EveryThreadHasTheProcessesNumber` | 4.4 (done) |
| **L2** | No longer stands | `carrick-guest-linux/src/process.rs`: `exit` | No | right as it is | It calls `Cx::end_thread`, so only the caller ends. `kernel_members::the_last_thread_says_how_its_process_has_ended` | 4.4 (done) |
| **L3** | No longer stands | `carrick-guest-linux/src/process.rs`: `clone`, `clone3`, `new_thread` | No | right as it is | Both make threads, with the thread pointer. `threads::a_thread_has_what_its_maker_gives_it`; planted: `ASiblingHasItsMakersThreadPointer` | 4.4, 4.10 (done) |
| **L4** | No longer stands | `carrick-guest-linux/src/linux.rs`: `LinuxThread::beside` | No | right as it is | `beside` makes a thread of the same `LinuxProcess`, and names each part, so a new part can't be forgotten | 4.4 (done) |
| **L5** | No longer stands | `carrick-guest-linux/src/family.rs`: `Person::Thread`, `Member::expects_a_thread` | No | right as it is | Threads and processes take their numbers from the same row. `threads::a_threads_number_names_its_process` | 4.4 (done) |
| **L6** | No longer stands | `carrick-guest-linux/src/family.rs`: `Known::takes_a_number`, `Known::people` | **Yes** (`Map<Pid, Number<S>, S, Row<Pid>>` with `lowest_free`) | right as it is | Free-number lookup is now O(log N) down the tree (`lowest_free`) rather than a linear scan | – |
| **L7** | No longer stands | `carrick-guest-linux/src/linux.rs`: `LinuxThread::ending`; `carrick-guest-linux/src/farewell.rs`: `says_farewell` | No | right as it is | It clears the word and wakes one who waits there, and gives its number back after that, in the hold in which the thread itself goes. If a child wants a signal then, that is after the last one has it. `threads::a_threads_number_goes_last`, `threads::a_leaving_threads_number_goes_for_all_at_once`, the model `a_number_goes_with_its_thread`; planted: `TheNumberGoesFirst`, `ANumberOutlivesItsThread` | 4.6 (done) |
| **L8** | No longer stands | `carrick-guest-linux/src/linux.rs`: `LinuxProcess::ending` | No | right as it is | Only the last thread out calls it (K5), so nobody else still runs in the process | 4.3 (done) |
| **L9** | No longer stands | `carrick-guest-linux/src/start.rs`: `set_tid_address`; `carrick-guest-linux/src/process.rs`: `OfThread::will_clear` | No | right as it is | It keeps the address for the thread's end. The program `set_tid_address` | 4.6 (done) |
| **L10** | No longer stands | `carrick-guest-linux/src/family.rs`: `Person::{Lives, Thread}`, `Member::{sets_robust_list, robust_list, take_robust_list}`; `carrick-guest-linux/src/start.rs`: `set_robust_list`, `get_robust_list`; `carrick-guest-linux/src/farewell.rs`: `says_farewell`, `walk_robust_list`; `carrick-guest-linux/tests/model/futexes.rs`: `two_at_a_word_that_dies` | Per-thread head, exit/`execve` walk, `robust_ends`, `robust_ends-lists`, `robust_next`, `futex-robust` (`Due::AlreadyIn(Slice(4))`), `robust::the_mark_comes_before_the_wake`, and model `two_at_a_word_that_dies` (`Some(3)`, `MarkAfterWake`) are here; `robust_killed` kills 1,000 threads that each hold a mutex, and another process finds every one of them marked and takes it | right as it is | Each thread has its own robust list head in `Known::people`; exiting and `execve` walk it (up to 2,048 entries + `pending`), mark owned locks `FUTEX_OWNER_DIED` (even when `entry.next` is unreadable, then stop without `pending`), and wake non-private sleepers. At an `execve` by another thread than the first the list goes with the thread to its new number | 4.6 (done) |
| **L11** | No longer stands | `carrick-guest-linux/src/signal/state.rs`: `OfOne`, `Signals::each` | No | right as it is | Each thread has an `OfOne` with its mask and with what waits for it alone. `threads::a_glibc_thread_exit_does_not_block_siblings`; planted: `OneMaskForAll` | 4.8 (done) |
| **L12** | No longer stands | `carrick-guest-linux/src/signal/state.rs`: `Signals::looks_at_one`, `To`; `carrick-guest-linux/src/family.rs`: `Member::reaches` | No | right as it is | A signal for the process goes to a thread that lets it through, and `tkill` and `tgkill` find any thread. `threads::a_signal_goes_to_its_thread`, `threads::unblocking_finds_process_signals` | 4.8 (done) |
| **L13** | No longer stands | `carrick-guest-linux/src/signal.rs`: `OfThread::beside` | No | right as it is | A new thread begins without another stack. `threads::a_new_thread_has_no_other_stack`; planted: `ANewThreadHasItsMakersStack` | 4.8 (done) |
| **L14** | No longer stands | `carrick-guest-linux/src/family.rs`: `Known::find`, `Member::{finds, find, belongs, moves, means, reaches}`; `carrick-guest-linux/src/start.rs`: `about`, `get_robust_list`, `prlimit64`; `carrick-guest-linux/src/signal.rs`: `tkill`, `tgkill`; `carrick-guest-linux/src/machine.rs`: `sched_getaffinity` | Mended in 4.8 ("Names") | right as it is | `Known::find(number) -> Option<Who>` replaces `process_of`; `Member::finds` (`FoundAbout`) and `Member::reaches` do their lookups and checks in one `FamilyL` hold, and `sched_getaffinity` uses `Member::find` | 4.8 (done) |
| **L15** | No longer stands | `carrick-guest-linux/src/about.rs`: `nobody_holds_it`, `About::limits` | **Yes** | right as it is | Root can now set `RLIMIT_NPROC` (`EVERYBODY != Uid(0)` is false while root-only) | – |
| **L16** | No longer stands | `carrick-guest-linux/src/exec.rs`: `execve`; `carrick-guest-linux/src/files.rs`: `close_for_exec` | No | right as it is | `execve` is alone (`Cx::narrow` gives it a `Sole`) before anything of the process changes, and nobody can come before the new program runs. `execs::a_siblings_open_pipe_is_closed` | 4.9 (done) |
| **L17** | No longer stands | `carrick-guest-linux/src/descriptors.rs`: `MOST_COPIES`, `Files::copy_slots` | No | right as it is | So many forks copy one table at a time, and the others wait. See N4 | slice 4 (done) |
| **L18** | Still stands | `carrick-guest-linux/src/paths.rs`: `OfProcess`, `Stand`, `umask`; `carrick-guest-linux/src/open.rs`: `chdir`, `fchdir`, `getcwd` | No (step 3 added the working folder, and slice 5 an object of its own for it and the umask, `Stand`, which `CLONE_FS` shares) | right as it is | Shared per process, which is right as long as threads always pass `CLONE_FS` (without `CLONE_FS` is an unwritten case) | 4.4: without it, an unwritten case |
| **L19** | Still stands | `carrick-guest-linux/src/about.rs`: `EVERYBODY`, `EVERYBODYS_GROUP`, `EVERYBODYS_GROUPS`; `carrick-guest-linux/src/users.rs`: `getuid`, `getgid`, `setuid`, `setgid`, `getgroups` | No | right as it is | Root-only for now; on Linux credentials belong to each thread (`credentials(7)`), so slice 7 must put them on `LinuxThread` | a note for slice 7 |

#### Missing places (ordered worst first)

**What the first threads that ran have shown (2026-12-26).** `two_threads` needed 4.1, 4.3, 4.4 and the first cuts of 4.5 and 4.6. So K13, N13, N14 and N18 were done first. Three rows were wrong as they stood then:

- **N1 doesn't hang as described below.** Only the last thread out lets go of the space (`Process::last_out`), and the refused thread's own note goes with its stack. So the next in line is refused too, and the program ends. What no longer holds is that nobody else is refused while that program's memory is on its way. That is slice 5's now, with #4980.
- **N2 stopped the kernel, and no longer does.** Since 4.8 two threads can sleep in `rt_sigsuspend` at once.
- **N3 stopped nothing.** `begins` runs only for the first thread of a process. But a signal woke nobody once that one had gone. Since 4.8 it does.

N4, N5, N11 and N16 were a piece of their own: "two threads with one table of files and one memory".

Everything missing from the original table, mostly added by step 3. The worst came first when this was written:

| | Where (file and function) | Today with a second thread | What goes wrong with two threads on two CPUs | Planned in |
|---|---|---|---|---|
| **N1** | `carrick-mem/src/frames.rs`: `FreeFrames::{ready, take}`, `Frames::take_or`, `Note::goes`, `Last::{one_more, one_less, drop}`, `Gone::of`, `gave_all`; `carrick-mem/src/space.rs`: `Space::{is_for_one_more, lets_go}`; `carrick-kernel/src/process.rs`: `Process::{gets, last_out}`; `carrick-kernel/src/thread.rs`: `Thread::note`, `Cx::see_to` | a wrong answer | It hangs nobody (see above). But while two threads of one program wait in the line for memory, and another program between them, that other one can be refused too. **Moved to slice 5** (#5291), where one place picks who ends when memory runs out, and whoever asks only waits: #4980 | slice 5, #4980 |
| **N2** | `carrick-guest-linux/src/signal/state.rs`: `OfOne::taken`, `OfOne::before` | right as it is | Each thread has its own. `threads::two_threads_sleep_with_their_own_masks`; planted: `OneMaskForAll` | 4.8 (done) |
| **N3** | `carrick-guest-linux/src/signal/state.rs`: `OfOne::runs`, `OfProcess::loses`; `carrick-guest-linux/src/family.rs`: `Person::Lives` | right as it is | Each thread that lives is in `Signals::each`, and goes from there as it leaves. So a signal finds one that is still there, whoever has gone. Model `forks::the_first_one_leaves`, and on the fake CPU `threads::a_signal_beside_a_thread_that_goes` | 4.4, 4.8 (done) |
| **N4** | `carrick-guest-linux/src/descriptors.rs`: `MOST_COPIES`, `Files::copy_slots`, `Table::each_copy` | right as it is | Only `MOST_COPIES` forks copy one table at a time, and the others wait for a slot. `shared::many_concurrent_forks_stay_within_hold_limit` | slice 4 (done) |
| **N5** | `carrick-guest-linux/src/memory.rs`: `mremap`; `carrick-guest-linux/src/about.rs`: `About::{its_way_back_moves, way_back}`, `OfTheMemory`; `carrick-guest-linux/src/process.rs`: `new_process`; `carrick-guest-linux/src/signal/deliver.rs`: `way_back_of` | right as it is | Mended in #5183 (`mremap` updates `way_back` inside `Space::change`) and #5196 (`fork` copies `OfTheMemory` inside `Space::change`) | 4.11 (done, #5196) |
| **N6** | `carrick-guest-linux/src/signal/state.rs`: `OfProcess::copy` | right as it is | A fork looks only at what its caller has to take first. `threads::fork_beside_siblings_pending_signal` | 4.8 (done) |
| **N7** | `carrick-guest-linux/src/family.rs`: `Member::send_to`; `carrick-guest-linux/src/signal/state.rs`: `Budget`, `Walk` | right as it is | Each look at a thread or a process costs one of a `Budget` for the hold, and the walk goes on in the next one. `threads::portioned_delivery_over_many_threads`; planted: `ClearIsFreeInBudget` | 4.8 (done) |
| **N8** | `carrick-guest-linux/src/signal.rs`: `Writer::finds_nobody`, `wait_until_fatal`, `breathe`; `carrick-guest-linux/src/signal/state.rs`: `OfProcess::pass_on_signals` | right as it is | SIGPIPE goes to the thread that wrote (`To::Thread`). Whoever doesn't take a signal for the process passes it on to one that does. Planted: `NobodyPassesItOn` | 4.8 (done) |
| **N9** | `carrick-guest-linux/src/signal/state.rs`: `Phase::TakesBack`, `Phase::Ignores` | right as it is | A walk clears it from every thread. `threads::sigcont_comes_back_with_65_threads`; planted: `IgnoreClearRunsOnAfterHandler` | 4.8 (done) |
| **N10** | `carrick-guest-linux/src/about.rs`: `All`, `OfThread`; `carrick-guest-linux/src/prctl.rs`; `carrick-guest-linux/src/signal/state.rs`: `OfOne::at_its_parents_end`; `carrick-guest-linux/src/family.rs`: `Children::{thread_goes, sorts_one}`, `Member::sorts` | right as it is | `about::OfThread` has what `PR_SET_NAME`, `PR_SET_NO_NEW_PRIVS`, `PR_SET_KEEPCAPS`, `PR_SET_TIMERSLACK` and `PR_MCE_KILL` say of one thread. What a thread has asked for with `PR_SET_PDEATHSIG` is in its entry among the process's threads. The signal comes as a thread's children are sorted into the oldest one's, and goes to all that it had by then: `parent_leaves`, `thread_own family`, `execve_shared parents` | 4.8 (done) |
| **N11** | `carrick-guest-linux/src/memory.rs`: `mmap`, `mprotect`, `gets_no_new_code`, `Most::for_the_caller`; `carrick-guest-linux/src/prctl.rs`: `prctl`; `carrick-guest-linux/src/process.rs`: `new_process` | right as it is | Mended in #5183 (`mmap`/`mprotect` read `PR_SET_MDWE` and limits inside `Space::change`) and #5196 (`PR_SET_MDWE` takes `Space::change` and `fork` copies `OfTheMemory` inside `Space::change`) | 4.11 (done, #5196) |
| **N12** | `carrick-guest-linux/src/exec.rs`: `execve`; `carrick-guest-linux/src/linux.rs`: `LinuxThread::begin_again`; `carrick-guest-linux/src/family.rs`: `Member::begins_again` | right as it is | Mended in 4.9: once it is alone, the caller takes the process's number, and its own is free, in one hold of the family's lock | 4.9 |
| **N13** | `carrick-guest-linux/src/futex.rs`: `wait`, `Key` | right as it is | It sleeps, wakes and moves sleepers. What is missing is in `docs/linux.md`. The programs `futex_requeue` and `first_mutex` | 4.5 (done) |
| **N14** | `carrick-guest-linux/src/process.rs`: `OfThread`, `begins`, `tells`; `carrick-guest-linux/src/family.rs`: `Begins` | right as it is | Each new thread has its own number and its own `Begins`. `threads::a_thread_has_what_its_maker_gives_it` | 4.4 (done) |
| **N15** | `carrick-guest-linux/src/family.rs`: `Children::ready` | different on purpose (2026-12-27) | A sleeper in a wait for a group wakes when `setpgid` moves a child there that has ended already. Real Linux 6.12 and 7.0 sleep on until another one of the group ends (`moved_late`). No wait here sleeps beside what it waits for: docs/linux.md, "Different on purpose". `threads::a_child_that_has_ended_comes_into_a_group` holds it | 4.8 (done) |
| **N16** | `carrick-guest-linux/src/descriptors.rs`: `Files::set_closes_on_exec_of_file`, `Files::mark_closes_on_exec` | right as it is | The look and the mark are one hold. `files::tests::one_lookup::ioctl_cloexec_does_not_mark_replaced_opath`; planted: `IoctlLooksUpTwice`, `FcntlSetFdLooksUpTwice` | 4.11 (done) |
| **N17** | `carrick-guest-linux/src/clock.rs`: `clock_gettime`, `clock_getres`; `carrick-guest-linux/src/about.rs`: `NEVER_USED`, `nobody_holds_it`; `carrick-guest-linux/src/sleep.rs` | right as it is, but for two calls that aren't written | `clock_gettime` and `clock_getres` answer for `CLOCK_PROCESS_CPUTIME_ID`, `CLOCK_THREAD_CPUTIME_ID` and a clock that names one process or thread: `clocks-cpu-time`, `cpuclocks`. **Two things wait for slice 5,** because nothing rings yet when a process has worked for so long: a limit of `RLIMIT_CPU` below `NEVER_USED` (`2^32` s), and a sleep by the clock of a process's work. Both are ENOSYS, and counted | 4.7 (done), slice 5 |
| **N18** | `carrick-guest-linux/src/regs.rs`: `LinuxRegs::thread_pointer`; `carrick-guest-linux/src/process.rs`: `new_thread` | right as it is | `thread_pointer` sets it in the new thread's own state, on both CPUs. Planted: `ASiblingHasItsMakersThreadPointer` | 4.4 (done) |
| **N19** | `carrick-guest-linux/src/machine.rs`: `sysinfo`; `carrick-kernel/src/boot.rs`: `Kernel::threads_now` | right as it is | `sysinfo.procs` returns `self.threads.live().saturating_sub(1)` (live user threads, excluding the kernel's control thread), matching real Linux (`sysinfo_counts_threads_not_processes` on the fake CPU) | 4.8 (done) |
| **N20** | `carrick-guest-linux/src/turns.rs`: `sched_getaffinity`, `sched_setaffinity` | right as it is | `sched_getaffinity` says the set of the thread that is asked about. `threads::a_childs_affinity_is_read_by_its_parent`; planted: `GetAffinityIgnoresTarget`. `threads::a_siblings_affinity_is_read_by_the_first_thread` asks about a thread. A thread can choose its own CPUs, and those of another thread or process, and the call returns once that one has left a CPU that it may no longer have. This had moved to slice 5 (owner, 2026-12-27), and came early (#5363). Model `visits.rs`, and `threads::whoever_moves_another_one_waits_until_it_has_gone`; planted: `NobodyWaitsForTheMove`, `AnyCpuTakesAVisitor` | 4.7 (done) |
| **N21** | `carrick-kernel/src/sched.rs`: `SLICE`, `give_way`; `carrick-guest-linux/src/linux.rs`: `LinuxProcess::ending` | right as it is | An end pauses after each stretch, and gives way if its slice is over. `threads::an_ending_process_gives_way_to_a_waiter` | 4.7 (done) |

#### Five worst missing places, and proofs

This is how they were found, and not how they are now. N2 to N5 are done, and N1 is slice 5's: the table has today's state.

1. **N1 — OOM refusal `Note`, `FreeFrames::line.ends`, and `Space::last` deadlock the whole machine.**
   When one thread is refused a page on a fault, `FreeFrames::take` sets `free.line.ends = 1` so nobody behind it in `FreeFrames::line` is refused until both the thread and its `Space` have gone. Because a sibling thread in the same `Space` can sleep behind it in that `Prompt` wait (which ignores kills while holding `ActiveSpace`), `Space` can never drop while the sibling waits for `free.line.ends == 0`, hanging every memory allocation on the entire machine for ever.
   *Proof:* proved in `loom` (`carrick-kernel/src/model/memory.rs`, without needing `Cx::sibling` in `Process`) by having two CPUs share one `Space` counted as one process (`space.is_for_one_more` once), draining all free frames, refusing CPU 0 with a `Note` (`space.lets_go(Some(note))`, drop CPU 0's `Ref<Space>`, `note.goes()` + `drain_here`), while CPU 1 holds its `Ref<Space>` and calls `frames.take`. Loom fails immediately with `a thread sleeps for ever`.

2. **N2 — `Signals::taken` and `Signals::before` kept once per process.**
   Step 3 stores an already-taken handler signal (`Signals::taken`) and `rt_sigsuspend`'s saved pre-sleep mask (`Signals::before`) once per process in `Signals` instead of per thread. Two threads calling `rt_sigsuspend` at once immediately stop the kernel (`one call sleeps in another` in `OfProcess::suspends`), and concurrent interrupted waits, bad `rt_sigreturn` calls, or handler deliveries steal or overwrite each other's `taken` signal and clobber `before`.
   *Proof:* proved in `loom` against the real `carrick-guest-linux/src/signal/state.rs` (`carrick-kernel/src/model/sleeps.rs`) by calling `member.signals.suspends` twice on one process's `OfProcess` (failing immediately with `one call sleeps in another`) and by calling `takes_for_wait` followed by `takes` on the same `OfProcess` (showing the second caller steals `Taken { signal: Signal(10), ... }`). Reaching this through Linux syscalls on two CPUs requires `Cx::sibling`.

3. **N3 — `Member::runs_on` stops on a second thread and `Person::Lives::runs` keeps only one thread.**
   `LinuxThread::begins` calls `Member::runs_on`, which stops the kernel (`a process has two first threads`) as soon as a second thread begins in the same process. Even without that check, `Person::Lives::runs` holds only one `Forked` thread per process, so after the leader exits while siblings live, every `kill`, `SIGCHLD`, and `PDEATHSIG` wakes the dead thread and is silently lost while keeping its `Ref<Thread>` alive until process exit.
   *Proof:* proved in `loom` against the real `carrick-guest-linux/src/family.rs` (`carrick-kernel/src/model/sleeps.rs`) by calling `member.runs_on` a second time on one process's `Member`, which fails immediately with `a process has two first threads`. Reaching this through Linux syscalls requires `Cx::sibling`.

4. **N4 — Unbounded spinlock hold in `Table::each_copy` and `Table::starts_a_copy` with concurrent sibling forks.**
   Because a fork yields between 64-descriptor stretches while staying registered in `Table::copies`, every concurrent sibling fork adds another half-built map that `Table::each_copy` walks and mutates inside a single `ObjectL` hold on every `open`, `dup`, `close`, or `fcntl(F_SETFD)` (and `Table::starts_a_copy` probes linearly). With enough sibling forks in flight at once, a single descriptor operation exceeds `STEPS_IN_ONE_HOLD` (`6_000`) and stops a checked kernel while stalling every CPU in release builds.
   *Proof:* proved on the fake CPU (`carrick-guest-linux/src/descriptors/tests.rs`) without needing `Cx::sibling` by opening 70 descriptors in one `Files`, starting 150 concurrent `Copying::new` copies and advancing each one 64-fd stretch, closing `fd(1)`, and calling `files.dup` under `Fake::longest_hold`. The single `dup` hold took `7728` steps and panicked with `too many steps in one hold: dup beside 150 concurrent forks, 7728`.

5. **N5 — `mremap` updates arm64 `way_back` outside `Space::change`.**
   `mremap` moves the arm64 sigreturn trampoline page inside `Space::change` and releases `ChangeL` and `LayoutL` before calling `About::its_way_back_moves` to update `OfTheMemory::way_back`. A sibling on another CPU delivering a signal without `SA_RESTORER` in that gap jumps to the unmapped old address and dies with `SIGSEGV`, and two concurrent `mremap`s (`A -> B` then `B -> C`) whose `its_way_back_moves` calls finish in reverse order leave `way_back` permanently pointing at unmapped `B`.
   *Proof:* proved in `loom` against the real `carrick-mem::Space` and `carrick-guest-linux/src/about.rs` (`carrick-kernel/src/model/memory.rs`) without needing `Cx::sibling` by running `mremap`'s exact two steps (`space.change` with `all.relocate`, then `about.its_way_back_moves`) concurrently on CPU 0 (`A -> B`) and CPU 1 (`B -> C` once `B` is mapped). Loom finds the interleaving where `C` is mapped (`B` unmapped) while `about.way_back()` returns `Some(B)` (`left: Some(UserVa(2101248))  right: Some(UserVa(2105344))`). An end-to-end syscall test of the signal crash also requires an arm64 CPU (`RestorerPolicy::WayBack`) and either two threads or a live `vfork` chain.

**Looked at, and right as they are.**
- **Mapped files and packed images** (`carrick-files/src/{image,node}.rs`, `carrick-mem/src/{image,object}.rs`, `carrick-mem/src/space.rs` `show_neighbours`): step-3 images are immutable `&'static [u8]`; `MemObject::Zeros` installs pages under `PagesL`; `show_neighbours` runs under `layout.write`.
- **Groups of pages with notes and forks that settle** (`carrick-mem/src/space/{unused,nearby}.rs`, `carrick-mem/src/space.rs` `share_all`, `copies_on`, `Settled`, `gives_back_unused`): `layout.write` serializes `new_pages`, `show_new`, `settles`, `gives_back_unused`, and `Next::List`, and `layout.is_forking` holds new/COW pages until fork finishes (`a_touch_beside_a_fork` in `carrick-kernel` already checks a second CPU touching beside a fork).
- **Inputs, pipes, and outputs** (`carrick-kernel/src/stream.rs`, `carrick-kernel/src/stream/inbox.rs`, `carrick-guest-linux/src/pipe.rs`): `Stream::read`, `Stream::read_at_once`, and `Stream::write` serialize with a turn under `ObjectL`, and whoever has a turn copies without holding `LayoutL`.
- **Lists of folders and file reads/seeks** (`carrick-guest-linux/src/folders.rs`, `carrick-guest-linux/src/read.rs`): `getdents64` and folder `lseek` serialize on `Mutex<Next, PositionL>` (`in_turn`), stopping cleanly if another thread moves the offset between stretches; regular file `read`/`lseek` claim a disjoint stretch atomically under `ObjectL` (right while image files are immutable).
- **Signal frame buffers, alternate stacks, and single-copy `rt_sigreturn`** (`carrick-guest-linux/src/signal/deliver.rs`, `carrick-guest-linux/src/signal.rs` `OfThread`): `FrameRoom` and `SigStack` are already per-thread, and `rt_sigreturn` copies each region once into kernel memory before validating so a sibling mutating the stack cannot cause a TOCTOU.
- **Memory calls under `Space::change`** (`munmap`, `mprotect`, `madvise`, `mincore`, `brk`) and **`paths::OfProcess`** (`chdir`, `fchdir`, `getcwd` while `CLONE_FS` holds): serialized by `ChangeL`/`LayoutL` or `ObjectL` (subject to **N5** and **N11**).
- **Monotonic and wall clocks** (`carrick-kernel/src/time.rs` `Times::now`, `carrick-guest-linux/src/clock.rs` non-CPU clocks): read-only `BootRecord` plus `Arch::counter()`.
- **Descriptors, `wait4`, and faults:** a call keeps its own `Ref<OpenFile>` across `close` (except the double lookup in **N16**); two threads in `wait4` share `Children`'s gate so one gets each ended child; a synchronous fault ends the whole process as Linux does (`carrick-guest-linux/src/linux.rs` `LinuxThread::trouble`).

---

### 3.5 The kernel lock

**What is there.** Each object has a lock of its own, and so has each node that waits. All other spinlocks are one lock (`KernelLock` in `sched.rs`). Above it are locks that a thread sleeps for. The numbers are the order in which they are taken, and the compiler checks it.

| Level | Guards | Kind |
|---|---|---|
| `PositionL` 8, `NameL` 10, `SizeL` 12, `StreamL` 13 | a file's position; names (slice 6); a file's turn; a pipe's turn | sleeps, and its holder may wait for ever |
| `LayoutL` 20 | a space's list of mappings and its pages | sleeps. Its holder may wait only for a flush |
| `FamilyL` 30, `SignalsL` 40 | Linux's numbers and relatives; a process's signals | the one lock |
| `ContainerL` 45, `MembersL` 50 | who is in a container; the threads of a process, and its phase | the one lock |
| `ObjectL` 60 | gates of all kinds, descriptors, *and this slice's futex buckets* | a lock for each object |
| `PagesL` 75, `TablesL` 80 | an object's pages; page-table entries | the one lock |
| `TimerL` 85, `CpuL` 90 | a CPU's times; the run queue | the one lock |
| `HeapL` 95 | free memory | the one lock |
| `NodeL` 100 | the result of a waiting object | a lock for each node |

**This slice adds no level and changes no order.** 5.1 has the new pairs.

**The longest holds.** While one lasts, every other CPU that wants any lock spins.

| Hold | How long | What this slice does |
|---|---|---|
| Copying a table of descriptors, for a fork | 154 to 166 µs with 1,024 files, 319 to 445 ms with 524,288 (#4652) | nothing. #4652 has it built, in portions |
| Looking for a free descriptor above a gap | 57 to 104 ms at the most (#4652) | nothing: #4652. With threads the table can change between two portions, so it needs the proposal there, a map that knows where its gaps are |
| Looking for a free process number | 19 µs behind 1,000 that are taken, 9.3 ms behind 100,000 *(measured in a review of `759721042f`)* | 4.8: 64 numbers in one hold |
| Ending a container | 16 µs for 16 processes that sleep (`container.rs:15`) | 4.3: 16 *threads* in one hold |
| Setting a time | a walk past all later ones (`gate.rs:113–137`). Nobody can come there yet, and 4.5 and 4.12 open the way | **4.2, before either** |
| Waking one thread at a futex | two looks at each thread that sleeps in the same bucket (`gate.rs:167–223`) | **4.2** |
| Waking *all* threads at one futex | as many grants as threads | measured with 1,000 (section 4, item 5) |

`LayoutL` isn't a spinlock, but the longest hold of all is there: a whole fork (M2).

**Where four busy threads will meet,** in the order in which I expect them to hurt *(inferred)*:

1. **`LayoutL`, at each first touch of a page.** One touch holds it alone twice: once to find out what is missing, and once to repair (M1).
2. **The one lock, about ten times for each such touch** *(counted by reading 2.2's `with_page`: both turns at the list, the look at the tables, the frame, the entry)*.
3. **The run queue,** at each sleep and wake: one list for all CPUs.
4. **A futex's bucket.** glibc's and musl's locks touch the kernel only if two threads want one at the same moment.
5. **`HeapL`:** all CPUs take frames from one place.

**`ObjectL` and `NodeL` have been split off** (4.14), and more may follow (owner and director, 26 Dec). Two rules follow.

**1. Nothing new may rest on "there is only one lock".** Two places do today. A piece that needs another one asks first.

| Place | What it takes for granted | What it needs with several locks |
|---|---|---|
| Counting what is out while nobody else works: `out_if_alone` (`sched.rs`), which the ladder's toy programs ask | It holds the run queue's lock. A CPU counts as asleep only once its list of things to do is empty, and it says so in a hold of that lock. After that it touches only what is its own until it has had the same lock again (`wake_up`). So whatever it has counted, in objects too, was done before, and we see it | Nothing for an object's lock: the proof on the left doesn't ask which locks a CPU takes while it's awake. If the run queue is split, the locks of all queues, in order |
| The idle check: `sleep`, `Checker` (`sched.rs`), and `Timers::has_a_waiter` with `look_beside` (`carrick-sync`) | The last CPU that goes to sleep looks at every other CPU's clock, and begins its check, in one hold. Nobody can change any of it meanwhile | The locks of all run queues, in order. And each clock says for itself whether anybody waits there. The compiler refuses `look_beside` as soon as that lock is another one |

A third one asks the right lock already: tests bring two CPUs together with `Gate::others_want_it`, which looks for a line at that gate's own lock, whichever it is.

A comment, a count or a test that says "the kernel's one lock" doesn't rest on it, as long as it stays true with several. "How many spinlocks does this take" does. "How often does it take *the* lock" doesn't.

What already holds with many locks: the gates, a requeue between two of them, a kill beside a thread that becomes ready (both take `CpuL`), and the scenarios of `carrick-kernel`'s own model. Loom runs all of these both ways, with the locks as the kernel has them and with one for each gate *(code)*.

**2. When it is split, and what goes first.** The design's rule stands (`DESIGN.md`, 6.2): split when, on 8 CPUs, a stress spends over 10% of its CPU time waiting for the lock, or eight processes passing a byte through pipes get under 3 times the rate of one. So this is the order of steps:

1. A new page takes fewer holds: 4.11's first two steps, without a new lock.
2. The same rows are measured again with 4 and with 8 CPUs: `touches`, apart and together, with threads and with processes. One more row counts wakes between threads.
3. If more than 10% of the time on 8 CPUs is still waiting, the free frames get a lock of their own first (`HeapL`). Then it's measured again. The run queue, the gates and an object's pages come after that, and the counts by level say which.

**Steps 2 and 3 were done on 2026-12-27, and step 3 brings nothing any more.** It's still far over 10%, but with a lock of their own the free frames are no faster. 4.14 has the numbers. So the free frames stay under the one lock. Fewer holds are to help instead: each CPU would keep a few free pages (#5295, paused and not on `main`). `ObjectL` is what has to go first (4.14).

*Why the plan had the free frames first:* they gave the most for the least. Four processes touched new memory on 4 CPUs, before step 1. It took this long for a page *(KVM in a virtual machine, x86-64, the median of 6 runs, #5146)*:

| All spinlocks are one | The free frames have their own | Every object has its own | The same machine's Linux |
|---|---|---|---|
| 2.87 µs | 1.54 µs | 1.23 µs | 0.66 µs |

One lock more took away four fifths of what all of them together do. It is the last but one in the order, so of all spinlocks only `NodeL` may be taken under it. And neither of the two places above is about it: a CPU that has counted a frame stands still because of the run queue. The design had the run queues first and memory last. That was a guess, and this was measured. **After step 1 it no longer holds:** a new page takes fewer holds of other levels now, so for processes nearly all that is left are holds of `HeapL`, and they wait for each other.

---

### 4.0 The yardstick (A)

*Files:* `carrick-ladder/programs/`, `native/`, `src/{programs,native}.rs`.

**The list for slice 4 has 36 programs** (`linux-tests.md`), and all of them are here with their records. 29 came over as they were. The other seven are written anew from the manual pages, and have other names: `clone3args` is `clone3`, `clonebasic` is `clone`, `clocknanosleepcpu` is `clock_nanosleep`, and `futexextra`, `futexprivatewakeexact`, `futexrequeue` and `futexwakeexact` are `futex`.

**What the 36 miss.** Most of it was there under another name when I looked, so nobody writes it twice:

| In this plan | Is | For |
|---|---|---|
| `ends` | `exit_group`, `wait4_threads`, `first_thread`, and the old programs `exitgroup…` | 4.3 |
| `words` | `futex`, `futex_pages`, `futex_requeue`, `futex_times`, `futex_ends` | 4.5 |
| `robust` | `robust_ends`, `robust_list`, `set_tid_address` | 4.6 |
| `replaced` | `execve_threads` | 4.9 |
| `lent` | `lent`, `vforks`, `clone vfork`, `clone lends`, `clone clears`, `clone stack`, `threads_fork vfork`, `vforkexecthread`, `vforkvmshare` | 4.10 |
| `spins` | `too_few_cpus` | 4.7 |
| `sleeps` | `nanosleep`, `clock_nanosleep`, `clocks` | 4.12 |
| `touches` | `touches_beside`, because slice 1 has a `touches` of its own | 4.11 |

`first_thread` was taken too: it asks what becomes of a process whose first thread has ended. The program of section 2 has the name that its author gives it (#5146).

**Still to write,** each one Rust file, and without a library unless the table says so:

| Program | What it does | For |
|---|---|---|
| `first_mutex` | section 2, with musl | 4.5 |
| `contended`, `trees` | timed: a mutex that four threads want; four threads that allocate and free trees with musl's allocator, which has one lock | 4.14, 4.16 |
| `crowd` | 1,000 threads that wait at one word, are woken by one call, and end at once | 4.3, 4.5 |

**What Linux said.** All of it was *(asked)* on 7.0.14 first. By now the records of both CPUs say it, from 7.0. On 2026-12-26, Linux 6.12.115 on x86-64 said the same as each of them (`cargo test -p carrick-ladder --test native`). Nobody has asked a 6.12 on arm64 yet. A star means that the manual page says something else.

*Futexes:*

| Question | Answer |
|---|---|
| Who finds whom | In private memory, only a word at the same address of the same memory. In shared memory, every process that has the page. **"Private" is part of the name:** a private wake doesn't find somebody who waits without it, nor the other way round |
| A page that was copied after somebody fell asleep there | makes no difference |
| `FUTEX_WAIT` | the value differs: EAGAIN. A time of zero: ETIMEDOUT. A bad time is EINVAL even if the value differs; a bad place for the time is EFAULT |
| Not a multiple of 4 | EINVAL |
| A hole, or no page | waiting: EFAULT. A wake without "private": EFAULT, also for a page that may only be read. A private wake there: 0 |
| `FUTEX_WAKE` with 0 or a negative count | wakes one |
| Order | first come, first woken |
| Bitsets | 0 is EINVAL. A plain wake finds everybody. A thread that was moved keeps its bits |
| `FUTEX_REQUEUE`, `FUTEX_CMP_REQUEUE` | both say how many were woken *and* moved (* futex(2) says "woken" for the first). A negative count is EINVAL. The value differs: EAGAIN. From a word to itself is allowed. A moved thread's time still counts |
| `FUTEX_WAKE_OP` | as in futex(2). An unknown operation or comparison is ENOSYS, and an unknown comparison has already changed the word |
| `FUTEX_WAIT` with `FUTEX_CLOCK_REALTIME` | ENOSYS, but a bad time is EINVAL first, and a bad place for it EFAULT (* futex(2) says that it's allowed since 4.5) |
| Waiting in a page that may only be read | works in a file's page and in one that processes share. In private memory it works only with "private", and without it's EFAULT |

*Ends:*

| Question | Answer |
|---|---|
| The first thread ends by itself | the process stays, and no `wait4` sees an end until the last thread has gone |
| The process's status, if all ended by themselves | the *last* one's |
| `exit_group` beside them | its status, whatever the others say |
| The word of `CLONE_CHILD_CLEARTID` | becomes 0, with a wake that isn't private, at each kind of end, SIGKILL and `exit_group` too. Only if somebody else has the same memory still: so not for the last one who has it. At `execve` the words of the threads that it ends become 0, and that of the thread which runs the new program stays. In memory that may only be read the word stays. Whoever sleeps there is woken if the memory is shared, and only then *(record `set_tid_address-unwritable`)* |
| Robust list | walked before the word is cleared, at each kind of end and at `execve`. Each word that has this thread's number becomes `FUTEX_OWNER_DIED`, and keeps `FUTEX_WAITERS`. One is woken if that was set, and that wake isn't private. A list in a circle ends, because the walk stops after 2,048 |

*`clone`, `clone3`, `vfork`:*

| Question | Answer |
|---|---|
| `CLONE_THREAD` without `CLONE_SIGHAND`, that without `CLONE_VM`, `CLONE_FS` with `CLONE_NEWNS` | EINVAL |
| `CLONE_SETTLS` with an address that no program can have | x86-64: EPERM. arm64: takes the address *(recorded)* |
| Bad places for the numbers | no error |
| `clone3`: a size below 64; no stack but its size, or the other way round; a signal for a thread's end, or in the flags; unknown flags; `CLONE_DETACHED`; `CLONE_CLEAR_SIGHAND` with `CLONE_SIGHAND` | EINVAL |
| `clone3`: larger than 88 with zeros behind | works. With something else there, or above 4,096: E2BIG |
| The child of a `vfork` has a thread | its parent goes on when the child's *first* thread has left, even if the other one still has the memory. If only the other one leaves, the parent goes on waiting |
| The parent of a `vfork` is killed while it waits | it ends at once, and the child goes on in the same memory |
| Its siblings meanwhile | run. If one calls `exit_group`, the process ends, and the child goes on |
| The parent's first thread waits, and the process gets SIGSTOP | nobody stops and nobody hears of a stop until the child has let go. Its other threads run on. Then all of them stop, before the first one goes on *(record `lent-stops`)* |
| Only another thread of it gets that, with `tgkill` | that one stops at once. Its parent hears of the stop only when the child has let go *(the same)* |
| SIGCONT comes after that, before the child lets go | there never was a stop, and nobody hears of one *(the same)* |
| *Another* thread of the parent waits, and the process gets SIGSTOP | its first thread stops at once. Its parent hears of the stop only when the child has let go *(record `lent-stops-beside`)* |
| SIGCONT comes after that, before the child lets go | the first thread runs on, and its parent hears at once that the process goes on *(the same)* |
| The child of such a parent is stopped | the parent sleeps on. Its other threads hear of the stop *(the same)* |
| `CLONE_VM`, and the parent ends first | the child goes on in the memory, and has another parent *(record `lent`)* |
| `CLONE_VM` alone, and one wakes the other at a number | they meet, with `FUTEX_PRIVATE_FLAG` too, though futex(2) says that it's for threads of one process *(record `lent-wakes`)* |
| Robust list of a child | none, whatever it shares *(record `lent`)* |
| Its number, with `CLONE_VM` | whoever is asked finds it: also the child, at its first look *(record `lent-numbers`)* |
| `CLONE_CHILD_CLEARTID` with `CLONE_VM` | 0 at an end, at a kill and at an `execve`, before a parent in `vfork` goes on. Whoever sleeps there is woken. An `execve` that fails writes nothing. In a copy nobody sees it *(record `lent-zero`)* |
| `CLONE_SETTLS` for a process | its own pointer, and the parent keeps its. Refused: no number and no child *(record `lent-register`)* |
| `clone3` with two mistakes | first the size and what is behind the 88 bytes. Then the length of `set_tid`, the signal at the end and the range of `cgroup`, all before the list of `set_tid` is read. Then the flags and the stack. A closed `cgroup` comes last *(record `clone3-order`)* |
| `set_tid` | 32 numbers at most: more is EINVAL. A number below 1 too *(the same)* |
| `clone3` with 0x80, or with `CLONE_NEWNS` | EPERM without rights *(record `clone3-rights`)*. `CLONE_NEWNS` with `CLONE_FS` is EINVAL *(record `clone3-order`)* |
| A stack on arm64 whose end isn't a multiple of 16 | there is a child, and SIGBUS ends it, for `clone3` and for `clone`. clone(2) says EINVAL *(records `clone3-order`, `clone3-by-clone`)* |
| `CLONE_CLEAR_SIGHAND` | what is held back stays so, and nothing waits in the child. The flags of an action go too, so also `SA_NOCLDWAIT`, and those of a signal that is ignored *(record `clone3-signals`)* |

*Numbers:* a thread's number is as good as its process's for `kill`, `getpgid`, `getsid`, `tkill`, `prlimit64`, `get_robust_list` and `sched_getaffinity`. For `waitpid` it's ECHILD, for `setpgid` EINVAL. `tgkill` wants the right pair, or it's ESRCH. Both take the number of a first thread that has ended by itself, and say 0. After an `execve` from another thread that one has the process's number.

*Sleeping:* section 4.12 has it.

**Still to ask** *(record)*: `ld.so`'s calls on arm64, with a library whose parts begin at 64 KiB; the steps of the coarse clocks.

*Tests:* those of slice 2's 2.0, for more programs. `schedaffinitysibling` and `schedaffinitythreads` need two CPUs and say so.

*Done when* every program has a record from both CPUs, on 6.12 where we have it, and nothing is left to ask.

---

### 4.1 The signatures that several pieces share (C)

*Files:* `carrick-kernel/src/{thread,process,fork,sched}.rs`; `carrick-mem/src/space.rs`; `carrick-wire/src/{record,cpus}.rs`; in `carrick-guest-linux` `linux.rs`, `door.rs`, `regs.rs`, and stubs for the new files; `carrick-linux-abi/src/{call,clone}.rs`; the ladder's `tests/interface/`.

**Threads,** which 4.3 and 4.9 fill in *(note: `vfork`, `Loan`, `OldSpace`, `narrow` and `commit_space` have since landed on `main` with `Loan` naming the thread, so `Memory::Lent`, `Lent` and `waited_for` below are no longer needed)*:

```rust
// carrick-kernel
impl<'a, S: Sys> Cx<'a, S> {
    /// Another thread of this process, with a copy of this one's registers as `change` leaves them. It is in this memory
    /// already, so nobody thinks he is alone there. If this fails, `role` is dropped, and nothing has changed.
    pub fn sibling(&mut self, role: Ref<dyn ThreadRole<S>>,
        change: impl FnOnce(&mut <S::A as Arch>::Regs, &mut <S::A as Arch>::Extra)) -> Result<SiblingReady<'a, S>, NoThread>;
    /// As today, but `change` gets `Extra` too, and the child's memory may be this one.
    pub fn fork(&mut self, child: Roles<S>, memory: Memory,
        change: impl FnOnce(&mut <S::A as Arch>::Regs, &mut <S::A as Arch>::Extra)) -> Result<ForkReady<'a, S>, NoFork>;
    /// Only this thread ends, once it is back at its last look. `own` is the process's end if nobody else is left by then,
    /// and nobody has ended the process.
    pub fn end_thread(&mut self, own: End);
}
#[derive(Clone, Copy)] pub enum Memory {
    Copied,
    /// The caller's own, until the child begins another program or ends.
    Lent,
}
/// `NoFork` gets the second one too.
pub enum NoThread {
    NoMemory,
    /// The container has as many threads as it may have.
    TooMany,
}
pub struct SiblingReady<'a, S: Sys> { /* private */ }
impl<S: Sys> SiblingReady<'_, S> {
    /// As `ForkReady::commit`, with the same `look`. It's refused if the process is ending, if another thread is about to
    /// be alone in it, or if this one has been killed. Then there never was a thread.
    pub fn commit<H: Spin, E: From<Killed>>(self, at: &mut At<'_, H>,
        look: impl FnOnce(&mut At<'_, H>) -> Result<(), E>) -> Result<Ref<Thread<S>>, E>;
}
impl<S: Sys> ForkReady<'_, S> {
    /// For a caller that will wait until the child has begun another program or ended. Each `vfork` has one of its own.
    pub fn waited_for(&mut self, at: &mut At<'_, Top>) -> Result<Ref<Lent<S>>, NoMemory>;
}
/// Its caller waits here. Only a kill ends that early.
pub struct Lent<S: Sys> { /* private: a gate */ }
impl<S: Sys> Cx<'_, S> { pub fn waits_for(&mut self, lent: &Lent<S>) -> Result<(), Killed>; }
/// The child's side, in its process. It goes back with the last thread, or in `OldSpace::release`.
pub struct Loan<S: Sys> { lent: Ref<Lent<S>> }
impl<S: Sys> Exiting<'_, S> {
    /// One word of the program's memory, all in one step. If its page is missing, that comes first. Nothing cuts it short.
    /// It takes the place of `put`.
    pub fn user_u32(&mut self, at: UserVa, op: UserOp) -> Result<u32, AccessError>;
    /// Whether anybody else has this memory: a sibling, or whoever lent it or borrowed it.
    pub fn others_have_this_memory(&self) -> bool;
}
```

**Memory,** which 4.5 and 4.11 fill in:

```rust
// carrick-mem
/// Nobody gets either of these a second time, as long as the machine lives.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct SpaceNr(u64);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct ObjectNr(u64);
/// Whose a place in a program's memory is.
pub enum Whose { Own, Shared { object: ObjectNr, at: u64 } }
impl<S: Sys> Space<S> {
    pub fn number(&self) -> SpaceNr;
    /// Looks at the list of mappings, and at no page.
    pub fn whose<H: MayWaitForever>(&self, at: &mut At<'_, H>, me: &Current<'_, S>, va: UserVa, access: Access)
        -> Result<Whose, AccessError>;
}
```

**CPUs,** which 4.7 fills in:

```rust
// carrick-wire: the first of #4616's types for a set of CPUs
#[derive(Clone, Copy, PartialEq, Eq)] pub struct CpuSet(u64);
impl CpuSet { pub const fn has(self, cpu: CpuId) -> bool; pub const fn both(self, other: CpuSet) -> CpuSet; pub const fn is_empty(self) -> bool; }

// carrick-kernel
/// Processor time, in the counter's ticks.
#[derive(Clone, Copy, Default)] pub struct Used { pub program: Ticks, pub kernel: Ticks }
impl<S: Sys> Thread<S> {
    pub fn may_run_on<H: Level>(&self, at: &mut At<'_, H>) -> CpuSet;
    /// Only there from now on. If it's running elsewhere, it leaves that CPU at its next look.
    pub fn restrict<H: Level>(&self, at: &mut At<'_, H>, to: CpuSet) -> Result<(), NoSuchCpu>;
    pub fn used(&self) -> Used;
}
impl<S: Sys> Process<S> {
    /// All its threads, and those that have gone.
    pub fn used<H: Spin>(&self, at: &mut At<'_, H>) -> Used;
}
```

**Counts** (`record.rs`): `LockWaited` and `LayoutSlept`. 4.14 says what for. They are counted only where somebody has to wait, so nobody pays for them who doesn't.

**What `clone`'s flags mean** is one function in `carrick-linux-abi`, so that `clone`, `clone3` and `vfork` can't differ:

```rust
/// What a `clone` is to make, once its flags fit together.
pub struct Asked { pub makes: Makes, pub tells_parent: bool, pub tells_child: bool, pub clears_word: bool, pub sets_thread_pointer: bool }
pub enum Makes {
    /// `CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD`, and `CLONE_SYSVSEM` or not: we have no such semaphores.
    Thread,
    /// `shares_memory` is `CLONE_VM`, and `waits` is `CLONE_VFORK`. Each may come without the other.
    Process { shares_memory: bool, waits: bool, ends_with: Option<Signal>, forgets_handlers: bool },
}
pub enum NotAsked { Einval, Unwritten }
impl CloneFlags { pub fn asked(self) -> Result<Asked, NotAsked>; }
```

**In `LinuxRegs`:** `fn thread_pointer(extra: &mut Self::Extra, to: Word) -> Result<(), Errno>`. EPERM on x86-64 for an address that no program can have. On arm64 it never fails.

**Every call of this slice gets its number and an arm in `door.rs`,** which answers `Early::Unwritten`: the nine of `DESIGN.md:758`, and `sched_setaffinity` and `getcpu`, which the 36 programs call too. `sched_yield` and `waitid` have theirs from slice 2.

*Tests:* `tests/interface/` has a user for each signature: a toy with two threads, a Linux `clone`, a word that is woken under `FamilyL`, a lent space. They compile for both CPUs and the fake one.

*Done when* it compiles for every target, each stub names its piece, and nothing that worked has stopped.

---

### 4.2 Two changes to the gates (B)

*Files:* `carrick-sync/src/{gate,list}.rs`, `src/model/threads.rs`, `mistakes.rs`.

**1. A wake that stops looking.** Today `settle` looks at everybody in the queue, and after each grant once more from the front (`gate.rs:172–222`). So waking one of 1,000 sleepers takes about 2,000 looks under the one lock. A futex's state knows when it has found all that it was to find, so it can say so:

```rust
pub trait State {
    /* as it is, and: */
    /// Nobody who still waits can be `ready` any more, whatever it wants. Then nobody looks at the rest.
    fn is_over(&self) -> bool { false }
}
```

`settle` asks after each grant and before each round. With the default nothing changes for anybody. In a checked build `audit` still looks at everybody, so a state that says it too early is found.

**2. A time finds its place without a walk.** A CPU's times are a list in order, and a new one looks for its place from the back (`gate.rs:109–149`). With 10,000 sleepers and falling times that is 10,000 looks in each hold. *What I'd build:* a balanced tree, threaded through the `Place`s that lie on the sleepers' stacks, only for `Clock`. No memory is taken, and a new time, the next one, and one that ends early all take about as many looks as the tree is deep. **The gate's interface stays as it is,** and equal times still go in the order in which they came.

*Tests:* the random sequences of operations that exist, against a simple list, now with a clock too; `a_wake_of_one_looks_at_few` and `a_time_finds_its_place` count looks with 1,000 sleepers. Loom: `a_wake_that_is_over` (one wake, two sleepers, one of them killed at that moment: the other gets it) and the scenarios with times again. *Planted:* `OverTooSoon`, `OverIsNeverAsked`, `ATimeTakesTheWrongSide`, `EqualTimesChangePlaces`.

**The second change waits** *(proposed 26 Dec, on #5168)*. Two trees are built (#5154, #5168), and both do what this says. Now that programs can sleep (`nanosleep` / `clock_nanosleep`), going to sleep walks past the CPU's other sleepers in one hold of the kernel's lock (and waking all whose time has come does too); how long that hold gets in the kernel still needs to be measured. Nothing on this slice's list has many who sleep with a time, and a time later or earlier than all others finds its place in one or two looks. A walk past 1,000 sleepers takes about 5 µs if the CPU has their places in its cache, and up to 180 µs if it doesn't *(measured outside the kernel, x86-64)*. So this is a known limit: a program with thousands of such sleepers makes that hold long. What brings a tree back is a program on a slice's list where more than some hundred threads sleep with mixed times, or such a hold over 100 µs in a trace. `poll` and `epoll` in slice 5 are likely to. Then it's #5154's: the list stays the one truth, and the tree only says where a time belongs. *(Since 31 Dec it's there, because slice 5 brings timers of which a program can have thousands. The kernel's holds have a limit, and a clock's queue now keeps it: a tick lets 256 go at most, and then programs have the CPU for a while. `ThisCpu::looks_at_the_clock` and I18 of carrick-sync's README say how.)*

*Leaves out:* anything that a wake of *all* costs (section 4, item 5).

*Done when* both counts hold, and loom passes every scenario that it had.

---

### 4.3 Several threads in one process (C)

*Files:* `carrick-kernel/src/{process,thread,fork,container,audit,boot}.rs`, `src/model/`.

**Who is in a process** is a map by `ThreadId`, which nobody gets twice, and a mark:

```rust
pub(crate) struct Members<S: Sys> {
    phase: Phase,
    load: Option<Result<(), StartError>>,
    /// All that have come and not gone.
    all: Map<ThreadId, Ref<Thread<S>>, S>,
    /// Everybody up to here has been told to go, but for the one who wants to be alone.
    told: ThreadId,
}
pub(crate) enum Goes { Others, Last(End) }
impl<S: Sys> Process<S> {
    /// Refused unless it's `Open`. The place was taken before, so nothing can run out.
    pub(crate) fn joins<H: Spin>(&self, at: &mut At<'_, H>, place: Vacant<ThreadId, Ref<Thread<S>>, S>, thread: &Ref<Thread<S>>) -> Result<(), Killed>;
    /// The first thing that a thread does on its way out. If all others have done so and nobody has ended the process, `own` has.
    pub(crate) fn goes(&self, at: &mut At<'_, Top>, own: Option<End>);
    /// The very last thing that a thread does in its process. Exactly one of them hears `Last`.
    pub(crate) fn retires(&self, at: &mut At<'_, Top>, thread: ThreadId) -> Goes;
}
```

**How a thread goes.** One order, for each of them:

1. It has obeyed its kill, or has said that it wants to go. From here on nothing cuts it short. **`goes`:** the process hears of it now, before anybody else can.
2. `ThreadRole::ending`: robust list, its word, its number (4.6).
3. It drops what it had in its hands, drains, and lets go of the memory.
4. **`retires`, in one hold:** it's taken out of the map. If the process is ending, the next few that haven't been told are told. If one thread wants to be alone and is the only one left, it's granted that. If nobody is left, the answer is `Last`.
5. Only the last one goes on as `last_out` does today: the container's end if this was its first process, the memory, `ProcessRole::ending`, `Closed`, out of the container.
6. It leaves its stack.

**The process's end** is the first of: what `exit_group`, a kill or a fault said, or what the last thread itself brings. The last one is whoever is the last to call `goes`, and not the last to retire. A thread may hear another one's farewell, leave at once, and be out before it. On Linux the later `exit` still gives the code, 1,600 times out of 1,600 *(`two_threads`, 6.12, x86-64)*. No `clone` can come in between: there's nobody left to call it. A kill that comes after that changes nothing about the code, but still ends what the others wait for on their way out.

**An end tells at most 16 threads in one hold.** `end` is called under other locks, such as the family's, so it can't open its own in between. It marks the phase, tells the first 16, and leaves `told` behind them. The others are told by those who leave, each telling 16 more. *Why nobody is forgotten:* whoever is told leaves for certain, because every wait ends with a kill, and what doesn't end is short. As long as anybody hasn't been told, somebody who has been is still in the map: he can only go by telling the next ones, in the same hold. So 1,000 threads take three rounds. `Container::end` counts threads too, and stops after 16 in one hold.

**A kill while one thread narrows** (F5): `Ending` takes the place of `Narrowing`, and the one that waits to be alone is told in that hold, because it was left out before.

- **The process has a number of its own for the container,** the first thread's `ThreadId`, which it keeps when that thread goes.
- **A thread's count on the memory is taken by its maker,** together with a count of *users*, before `commit`. If the new thread did it itself, its maker could end first and think that nobody else is there.
- **A leaving thread still drops the space from its CPU,** before it retires. So the last one out takes the memory with it at once, and whoever waits to be alone finds no CPU that a sibling has left in the old memory.
- **A new thread is `Begin::Copy` with its maker's registers,** as a forked one is. It needs no other path.
- **The idle check** looks at each thread of each process: known there, told if the process ends, and `told` is right.

*Tests:* `ends` on the ladder with 2 and 4 CPUs. On the fake CPU: `each_one_is_told` (34 threads — 33 workers plus thread 1, crossing `TOLD_AT_ONCE = 16` twice while counting threads told in each hold; 999 workers hit the debug-only `audit -> Members::forgotten()` single-hold walk limit when `WhoLeavesTellsNobody` is planted), `the_last_one_brings_its_status`, `a_thread_comes_beside_an_end`, `the_first_one_goes_first`, `nothing_is_left_after_many_threads`. **Loom, in the kernel's own model, both with one lock and with many:** section 5 names the scenarios. *Planted:* `AnEndTellsTheFirstOnly`, `WhoLeavesTellsNobody`, `TwoAreTheLast`, `NobodyIsTheLast`, `AThreadJoinsAnEnd`, `TheFirstNumberGoesWithItsThread`, `AMakerCountsTooLate`, `APlainEndWins` (over an `exit_group`), `TheLoneOneIsForgotten`.

*Leaves out:* being alone (4.9): `Want::Sole` stays as F5 has it, and stops the test kernel if there is a second thread.

*Done when* the toy personality runs 1,000 threads that end in each way, with exact counts of what is left: nothing.

---

### 4.4 The first thread (D)

*Files:* `carrick-guest-linux/src/{process,family}.rs`, `carrick-linux-abi/src/clone.rs`.

- **`clone` reads its flags with `CloneFlags::asked`.** This piece writes `Makes::Thread`. A process with a copy of the memory stays as 2.4 left it. The rest is unwritten until 4.10.
- **`LinuxThread::beside`** makes a sibling: the same `Ref<LinuxProcess>`, and for each family of calls a new `OfThread`. As in `copy`, a part that a sibling must not simply copy doesn't build until somebody has said what becomes of it.
- **A thread has a number,** and `LinuxThread` keeps it. `gettid` says that. `getpid` stays the process's.

```rust
// family.rs
/// A number that nobody else has, and room for everything that a new thread needs in the family.
pub(crate) struct Newcomer<S: Sys> { /* private */ }
impl<S: Sys> Newcomer<S> { pub(crate) fn tid(&self) -> Tid; }
impl<S: Sys> Member<S> {
    pub(crate) fn expects_a_thread(&self, at: &mut At<'_, Top>) -> Result<Newcomer<S>, NoChild>;
    /// In one hold of the family's lock it is known by its number, and may run.
    pub(crate) fn has_a_thread(&self, at: &mut At<'_, Top>, ready: SiblingReady<'_, S>, new: Newcomer<S>) -> Result<Tid, Killed>;
    /// Its number is free again. The first thread's stays with the process.
    pub(crate) fn thread_goes(&self, at: &mut At<'_, Drain>, tid: Tid);
}
```

- **The map of numbers gets a fourth kind of entry,** `Person::Thread { of: Pid }`. So a process and a thread can't have one number, and whoever has a number finds the process. 4.8 needs the thread too, and brings `runs: Ref<Thread<S>>`.
- **When the numbers are written.** The parent's place gets it *directly before* `commit`, after everything that can fail. On Linux the new thread may already run then, so a program can't count on an order, but it must find the number there. The child's own place is written by the child, before its first instruction. A bad place is no error for either *(asked)*.
- **`exit` calls `Cx::end_thread`,** with its code as `own`. `exit_group` stays.
- **The stack, the thread pointer:** `moves_to` as for a fork, and `thread_pointer`.
- **ENOMEM** for no memory, and EAGAIN for no number, as clone(2) says, and later for the container's limit (4.8).

*Tests:* `first_thread`; `clonebasic`, `threadspawn`, `threadrecycle`, `manythreads`, `tlsswitch`, `clonefsumask`. On the fake CPU `a_clone_without_memory` at each place: no number, no piece and no stack is left. *Planted:* `EveryThreadHasTheProcessesNumber`, `ANumberIsWrittenTooLate`, `ASiblingHasItsMakersThreadPointer`, `ExitEndsAll`, `AThreadsNumberStaysTaken`.

*Leaves out:* `CLONE_PIDFD`, all `CLONE_NEW…`, `CLONE_PTRACE`, a thread without `CLONE_FS` or `CLONE_FILES`, a `CLONE_SIGHAND` without `CLONE_THREAD`.

*Done when* `first_thread` runs on KVM and on a Mac, 100,000 times: `two_threads_a_hundred_thousand_times` in `tests/often.rs`.

---

### 4.5 Futexes (B)

*Files:* `carrick-guest-linux/src/futex.rs`, `carrick-linux-abi/src/futex.rs`, both new; `carrick-mem/src/space.rs`.

**What the C libraries use.** So this decides what comes first:

| | Operations |
|---|---|
| **glibc 2.41** *(traced, asked)* | `WAIT` and `WAKE`, private. `WAIT_BITSET` with `CLOCK_REALTIME`, private, with and without a time. `pthread_join`: the same, **not private**. Waking a whole condition is `WAKE` with the largest count. I saw no requeue and no `WAKE_OP` |
| **musl 1.2.5** *(source)* | `WAIT`, `WAKE`, and `REQUEUE` with counts 0 and 1, private, and again without "private" if that says ENOSYS. Times are relative. Its thread's end wakes **not private** |
| **Go 1.24** *(traced)* | `WAIT` and `WAKE`, private |

**The table:** 64 gates that live as long as the machine, one for all containers. A word's key is spread over them with a number from the machine's own randomness, so a program can't aim at another's gate.

```rust
/// Two waiters with the same key wait for the same word.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Key {
    Private { space: SpaceNr, va: UserVa },
    /// Not private, but nobody else has that memory.
    Own { space: SpaceNr, va: UserVa },
    Shared { object: ObjectNr, at: u64 },
}
/// What one gate holds. Between two holds it's always `None`: a wake is a moment, and nobody can come too late for it.
struct Bucket(Option<Wake>);
struct Wake { key: Key, bits: NonZeroU32, left: u32, woken: u32 }
#[derive(Clone, Copy)] pub(crate) struct Sleeps { key: Key, bits: NonZeroU32 }
impl State for Bucket {
    type Want = Sleeps;
    type Got = ();
    // ready: there is a wake for this key and one of these bits, and `left` isn't 0
    // take: `left` goes down, `woken` goes up
    // is_over: there is no wake, or its `left` is 0
}
/// It lives in `Linux`, which is there as long as the machine.
pub(crate) struct Futexes<S: Sys> { all: &'static [Gate<Bucket, ObjectL, S>; 64], /* … */ }
impl<S: Sys> Futexes<S> {
    /// Good under the family's lock, and at a thread's end. Returns how many.
    pub(crate) fn wake<H: Level>(&self, at: &mut At<'_, H>, key: Key, bits: NonZeroU32, most: u32) -> u32;
}
```

**The numbers of spaces and objects are never given out twice.** An address would do as long as the space is there, and a waiter keeps its own. But a waiter that was *moved* doesn't keep the object that its new word lies in. If that ended and another object got its address, a stranger's wake would find it.

**Which key.** With "private" no look at memory is needed: the space's number and the address. Without it, `Space::whose` looks at the list once. It returns `Own` for private memory, and the object and the place in it for shared memory.

**How a thread falls asleep.** The word is read once under the bucket's lock, in the hold that would enrol the thread:

```rust
loop {
    let slept = bucket.wait_unless(&mut cx.at, &cx.me, Sleeps { key, bits }, until, |_, _| {
        match S::A::user_u32(va, UserOp::Load) {
            Ok(now) if now == expected => Ok(()),
            Ok(_) => Err(Not::ThatValue),
            Err(Refused) => Err(Not::Readable),
        }
    });
    match slept {
        // Nothing is held here. Then a new look.
        Err(Not::Readable) => cx.space.resolve(&mut cx.at, &cx.me, va, Access::Read)?,
        // …
    }
    cx.me.word().alive()?
}
```

- *Why no wake is lost.* Whoever wakes has stored the new value first, and then takes the bucket's lock. If the sleeper's look came before that store, it's in the queue by the time that the other has the lock.
- *A page that is copied at that moment.* The store may go to a new page while this CPU still knows the old one. But a page is replaced only after every CPU has forgotten the old entry (D4.5), and this CPU answers for that also while it holds a spinlock. So a look that still saw the old page came before the store, and the first point holds.
- *Why it ends.* Each further round follows a repair that worked. Only a sibling that takes the page away again and again could make it go on, and a kill ends that too.
- **This replaces the recipe in `DESIGN.md:723`,** whose second step can't be built (1.1, item 5). It has the same proof and one lock less.

**The other operations:**

| Operation | How |
|---|---|
| `WAKE`, `WAKE_BITSET` | `Sleepers::wake`, a walk along the bucket |
| `REQUEUE`, `CMP_REQUEUE` | `Sleepers::requeue`. The comparison is its `look`, which may refuse, so it's in the same hold as the first wake or move. If the word can't be read there, repair and begin again. One hold looks at 64 sleepers at most, and a longer walk keeps the gate's turn (#5337) |
| `WAKE_OP` | First the word is changed with a compare-and-swap, in a loop, and then both wakes come one after the other. *Is one step missed?* Somebody may begin to wait at the second word between the change and its wake, and be woken for nothing. futex(2) allows a wake for nothing |
| `WAIT` with a time, `WAIT_BITSET` | `Until`. A relative time counts from the call. An absolute one on the wall clock becomes a tick once (4.12) |
| `LOCK_PI` and its family, `FUTEX_FD`, `futex_waitv` | unwritten. glibc asks for the first when a program wants a mutex with priorities, and takes ENOSYS for "not supported" *(asked)* |

**What a wait hears:** `signal::until_a_signal()`. In this slice a signal that has no handler either ends the process or does nothing, and one that does nothing never ends a wait. So EINTR comes with slice 5, and then a wait without a time begins again by itself, and one with a time doesn't *(asked)*.

**Robust futexes in shared memory** are 4.6.

**Which loom scenarios this needs.** The gates' own have most of it already: `futex`, `futex_deadline`, `requeue_timed_out`, `requeue_deadline`, `requeues_cross` and their mirror images (`carrick-sync/src/model/threads.rs:17–75`). New ones, with this bucket's shipped `State`:

| Scenario | What must hold in every order |
|---|---|
| `a_wake_a_time_and_a_kill` | One waiter, all three at once. It ends for one reason. If the wake says 1, the waiter was woken and nobody else can have that wake. If it lost, the wake says 0 |
| `a_lost_wake_goes_on` | Two waiters, a wake of one, and the first one's time runs out. If the first is gone, the second is woken |
| `a_store_then_a_wake` | The look at the word beside "store, then wake". Never asleep with the new value there |
| `a_store_to_a_new_page` | The same with a word that has two homes, and a synchronous TLB update (`tlb[0].store(1, Release)`) before the wake (the real shootdown path is covered on the fake CPU by `a_futex_in_a_page_that_a_fork_copies` and `a_futex_copy_wakes_a_sleeper`). *This is the one that `DESIGN.md:723` is about* |
| `compare_wake_and_move` | Three threads: one waits, one changes the word, one requeues. Nobody moves by an old value, and `woken` and `moved` add up |
| `a_moved_one_is_woken_there` | A requeue beside a wake of the second word. It's found in one of the two places, and never in both |
| `a_time_ends_beside_a_move` | A sleeper is moved just as its time ends, and nobody wakes it. The time still ends its sleep, and it's left in neither of the two places |
| `two_at_a_word_that_dies` | 4.6: a word that is marked as its owner's end, beside a waiter that has just looked |

*Tests:* `words`, and from the list `futexextra`, `futexdeadline`, `futexrealtime`, `futexrequeue`, `futexwakeexact`, `futexprivatewakeexact`, `sharedanonfutexfork` (after slice 3), `threadbarrier`. A random test on the host: threads that wait, wake, move and time out at four words, against a simple model with one list. On the fake CPU, `a_futex_in_a_page_that_a_fork_copies`. Note: `crowd` hangs without saying why if one call wakes a thread twice (and can miss it on one CPU), so this piece needs a planted mistake or model for waking a thread twice rather than relying on `crowd` alone. *Planted:* `LooksBeforeTheLock`, `PrivateFindsAll`, `AMovedOneLosesItsBits`, `AMoveForgetsTheTime`, `ComparesOutsideTheLock`, `ARefusedLookIsAFault`, `AnObjectsAddressIsItsName`, `WakesOneTooMany`, `ZeroWakesNobody`.

*Done when* `first_mutex` runs a million times (one run takes 40 to 70 ms on real Linux too, so it is a million rounds of `mutex_rounds`: `a_million_rounds_with_a_mutex` in `tests/often.rs`. Decided by the director on 2026-12-27: a round asks the same of the kernel, for four threads start, wait for a mutex that is taken, wake each other and end. The 400,000 steps under the mutex are the program's own work. The test counts how often threads have slept, so a `futex` that never waits is noticed. The rounds leave out a new process for each time, and `two_threads` of 4.4 has that), `words` agrees with its record, and `crowd` ends.

---

### 4.6 What a thread leaves behind (B)

*Files:* `carrick-guest-linux/src/farewell.rs` (new), `start.rs`'s part for a thread; `carrick-kernel/src/thread.rs` for `Exiting` *(C lands those two functions with 4.3)*.

**One function for a thread's end and for `execve`,** because both leave the memory for good:

```rust
pub(crate) enum Leaves<'a, 'b, S: Sys> { ForGood(&'a mut Exiting<'b, S>), ForAnotherProgram(&'a mut Cx<'b, S>, &'a Sole) }
/// The robust list, and then the word that `CLONE_CHILD_CLEARTID` or `set_tid_address` named. In this order (asked).
pub(crate) fn says_farewell<S: Sys>(me: &LinuxThread<S>, how: Leaves<'_, '_, S>);
```

1. **The robust list** (set_robust_list(2). The list's form is in musl's source, and what Linux does with it was asked). For each entry, at most 2,048, and at last the one that was in the making: if the word has this thread's number, it becomes `FUTEX_OWNER_DIED`, with `FUTEX_WAITERS` as it was, by compare-and-swap. If somebody waits, one is woken, by the key that isn't private. The first bad address ends the walk. An entry marked as a mutex with priorities is changed, and nobody is woken.
2. **The word** becomes 0, and one is woken by the key that isn't private. **Only if somebody else has this memory.**
3. **The number is free** (`thread_goes`), and not before: whoever got it while a mutex still says it would seem to own that mutex. **There is one exception:** a thread that isn't the first and calls `execve` has the process's number before its farewell (4.9), as on Linux. A mutex with its old number stays as it is *(record `execve_shared`)*.

- **What if a page is missing, and there is no memory for it?** `DESIGN.md:494` wants a reserve that only leaving threads may use. *I'd leave it out:* the process ends as `OutOfMemory`, which is what slice 2 decided for a page fault without memory. If the word is in private memory, everybody who could wait there ends with it. If it's in shared memory, other processes may wait for a robust mutex. But that word's page and its entry are there, because this thread has written to it to take the mutex. So it takes no memory. The walk only has to go on behind a word that it couldn't write. Then nobody waits for ever, and a mechanism with its own tests goes away. **This changes the design's words** (section 4).
- **A list in a loop can't hold up a CPU:** 2,048 entries are one long stretch without a call. After each 64 it drains and looks at the clock (like `LastOut::pauses`).

*Tests:* `robust`, `robust_list` of #4778. On the fake CPU: `a_word_in_a_page_that_a_fork_shares`, `a_list_that_leads_nowhere`, `a_farewell_without_memory`. The model `two_at_a_word_that_dies`. *Planted:* `TheWordFirst`, `NoMemoryEndsTheWalk`, `AFarewellWakePrivate`, `AStrangersMutexDies`, `WaitersAreForgotten`, `ALoopForEver`, `TheNumberGoesFirst`, `TheLastOneClearsItsWord`.

*Done when* `robust` agrees with its record, and 1,000 threads that are killed with a mutex in their hands leave every one of them to a survivor.

---

### 4.7 Who gets a CPU, which one, and for how long (C)

*Files:* `carrick-kernel/src/{sched,thread,trace}.rs`; `carrick-guest-linux/src/turns.rs` (new).

**One queue stays.** `DESIGN.md:880` has "stealing" on this slice's list. With one queue for all CPUs there's nothing to steal, and as long as there is one lock, several queues win nothing. If 4.14 splits the run queue, stealing comes with that.

**Threads that may run only on some CPUs** have a queue for each CPU beside the common one. Whoever is queued gets a number in the order of arrival, and a CPU takes the lower of two fronts. So the first to come is still the first to run, and `take` looks at two threads and never at more. A thread that may run on some but not all CPUs waits at one of them, and which is chosen again each time that it's queued.

- **`put` wakes** the CPU that the thread was on last if that sleeps and is allowed, else any that sleeps and is allowed.
- **A sleeping CPU, the idle check, and "nobody comes"** all go by what *this* CPU may run. Today they ask whether the queue is empty (`sched.rs:515`, `:522`, `:549`).

**Time slices: 3 ms, and only if somebody waits** (`core.md` 9.2). A thread that has its CPU to itself never hears an alarm.

- When a thread is queued and no CPU sleeps that could take it, the CPU that queued it sets its own alarm, unless it has one for this already. If the thread may not run there, one that is allowed is interrupted instead.
- At the end of a slice the running thread goes behind the others by `give_way`, as it does today when something has come. If still more wait, this CPU gives the next one a new slice, and interrupts *one* other CPU that has no end yet. So after a few slices every busy CPU takes turns, and nobody is interrupted by each new thread.
- The alarm is the earlier of the slice's end and the CPU's next time. `catch_up` already sets one alarm for all (`sched.rs:115–131`).
- An alarm that nobody waits for any more stays, also when the CPU goes to sleep. It rings at most once for nothing. Taking it back and setting the next one would be two trips out of the guest for each sleep (#5236).

**A CPU may put off a wake, if its thread is about to sleep anyway** (#5236). Two threads that hand something to and fro never work at the same time. If each wake crosses to another CPU, it costs an interrupt, and a CPU that sleeps has to wake. So the CPU of the waker may *owe* the wake: whoever was woken waits in that CPU's own line, and the debt names him.

- **Who may:** only if both have shown that they sleep soon. *Soon* means in the same call as their wake or in the next one, and in less time than another CPU has lately needed to come. The queue measures that. Both must have done so after each of their last two wakes. If the waker alone had to, a thread that computes for long would move to the waker's CPU, and the CPU that it left would sleep for longer.
- **How it ends:** the waker sleeps, and its CPU takes the thread. Or another CPU runs out of work and takes it. Or the waker goes on: at the end of its next call, at a pause of a long one, or 300 µs after the wake, its CPU wakes another one. That limit is an alarm.
- **What a wrong guess costs:** the waker has to show it twice again. And the thread that waited pays, when a CPU takes it, however the debt ended. What it has waited longer than a crossing it has lost, and all of that counts: if no CPU sleeps any more when the alarm rings, that can be a whole slice.
- **What nobody loses:** beyond one crossing for each wake, a thread loses at most a twentieth of the time on the clock, and the last wait on top of that. For 20 times what it has lost, nobody keeps it. It saves up two limits at most, and a new thread has saved nothing. A stretch of a call without a pause has no limit yet, as nothing in the kernel has, but it is paid for like any other wait. Threads that wait for each other in a ring add up: two of them lose a tenth together.
- **The crossing stays fresh:** while all guesses are right, nobody crosses, and a number from a busy moment would stay for good. So one wake crosses if the last one was 100 ms ago. How long a thread was kept never counts as a crossing.
- **What must hold:** if a CPU sleeps and a thread waits that may run anywhere, a CPU comes for that thread or owes it. Whoever is owed has the time of its wake, and whoever has a CPU doesn't. `model/turns.rs` checks both after each hold, with two and three CPUs. The clock and who may owe are in `fake_linux/debts.rs`.
- `give_way` also leaves a CPU that the thread may no longer run on, even if nobody waits.

**Whoever has got a CPU gets on in each turn, however slow the CPU is and whatever arrives** (#5745, `turn.rs`). A turn could be over before the program had begun.

- **The rule:** an arrival, such as a time, an interrupt or an answer of the host, ends a turn only if the program has *got on* in it. It has if it has made a call or a fault, or if it has run for 50 µs. A thread that sleeps, also in a fault, gives its CPU up and has a new turn after that.
- **What ends a turn at once, as before:** the thread sleeps or calls `sched_yield`, its slice ends, it is killed or stopped, it may no longer be on this CPU, or the next one in line is prompt: it was killed, or it's a thread of the kernel's own. A long call in the kernel gives way between its pieces as before, because each of them gets on.
- **Who owns it:** the CPU, in `ThisCpu::turn`. No other CPU reads it, and it begins anew with each thread that the CPU takes.
- **Who wakes whom:** whoever has arrived is in the line, and this CPU's own alarm is for that thread: the *brake*. When it rings, or at the program's next call or fault, the CPU looks again. So nobody who waits depends on another CPU, and the end of the slice is the limit.
- **No number has to fit a CPU.** The way out may take longer than any brake that we choose, and then the alarm rings before the program has done anything. So each brake of a turn is twice as long as the last: 100 µs, 200 µs and so on. Whoever comes while one is still running moves it no further.
- **How the CPU knows whether the program ran,** if an interrupt stops it: a register has changed. If none has, the program hasn't run or it turns in a circle, such as one that waits for a word in its memory. Then a stretch that took four times as long as another one in the same turn wasn't only the way out.
- **What it costs whoever has just woken:** nothing beside a program that makes calls, or that has run for 50 µs by then. Otherwise a brake, which is 100 µs, or up to 8 times the way out where that is longer. Beside a program in a circle it's 700 µs. If several wait in line, each turn before the last one may be longer by as much. None is ever longer than a slice.
- **An arrival that has to wait costs one alarm,** which is a trip out of the guest. The look at the clock before that counts the brake in already, so the alarm isn't set to the end of the slice first. Nobody has the run queue's lock meanwhile.
- **What it has to do with a rest at the clock** (#5718): nothing. A rest says when the CPU goes on with times that are due, and the brake says when an arrival may end a turn. The alarm is set to the earliest of them, and of the slice's end.
- **What can go wrong,** and who notices: `mistakes/turn.rs`. The model `turns.rs` has an arrival and a kill beside a turn that has just begun.

**Why 3 ms,** and first come first served, and nothing better: it's the design's choice, and the programs of this slice have no more busy threads than CPUs. `nice` and a fairer share come when a program needs them. Until then `docs/linux.md` says that everybody is equal.

**Processor time.** At each switch the clock is read once and the thread's sum grows: that is exact. How much of it was the *program's* needs a look at the clock at each way in and out of the kernel. The trace makes these today (`trace.rs:13–25`), and #4742 wants to save them on arm64. **Whoever does #4742 has to know that this uses them.** Without them the split would come from where each slice's end found the thread, which is coarser, and getrusage(2) promises no more. `carrick-kernel/src/worked.rs` keeps the sums. The clock is read in the hold of the run queue's lock in which a thread gets a CPU or leaves it, a process has one sum of its own, and whoever asks looks only at the CPUs that run a thread of it.

| Call | What we say |
|---|---|
| `sched_yield` | `give_way`: behind everybody who is ready (sched_yield(2)) |
| `sched_setaffinity` | CPUs that don't exist are ignored. None left is EINVAL. A short mask is fine *(asked)*. When it returns, the thread is where it may be. It also works for another thread or process (#5363) |
| `sched_getaffinity` | the thread's own set, in place of slice 3's "all". A new thread and a child get their maker's |
| `getcpu` | the CPU, and node 0. Either place may be null |
| `getrusage` | for the process, the thread, and the children that somebody has waited for: both times, the most memory, faults, and how often it slept or gave way. All of these are counted in the holds that count the time (`worked.rs`), and a process has the most memory of all that it ever was. `sched_yield` gives way (`ru_nivcsw`), if there is somebody else, and a wait that doesn't come to a sleep is nothing *(both asked)*. A forked child has had as much memory as its parent has at that moment *(asked)*. A thread that has gone still counts for its process *(asked)*. The other fields are 0 |
| the times in `wait4` and `waitid` | the same |
| `clock_gettime` with 2 and 3 | the same sums. Slice 3 has left them to this one. By its number a program sees the clock of any process in its container, without its children's time, until somebody has waited for it, and of each thread of its own process *(asked)* |

*Tests:* `spins` with 5 threads on 2 CPUs; `mtidlesleep`; `usages`, `clocks-cpu-time`, `cpuclocks`. `schedaffinitysibling`, `schedaffinitythreads`, `waitidcputime` and `forkcowwaitoutput` had moved to slice 5 (owner, 2026-12-27), and came early (#5363, #5366). On the fake CPU: `alone_means_no_alarm`, `one_interrupt_for_each_slice`, `the_only_allowed_cpu_sleeps`, `whoever_moves_another_one_waits_until_it_has_gone`. The model `visits.rs`. *Planted:* `ASliceNeverEnds`, `AnAlarmForNobody`, `EachArrivalInterrupts`, `OnlyOneCpuTakesTurns`, `TakesWhomItMayNot`, `ALonelyCpuSleepsOn`, `ASliceForgetsTheTimers`, `TimeInTheQueueCounts`.

*Leaves out:* priorities, `sched_setscheduler`, several queues.

*Done when* `spins` ends on fewer CPUs than it has threads, and a thread that computes alone counts no `Switch` and no alarm.

---

### 4.8 Threads have names, signals and limits (D)

*Files:* `carrick-guest-linux/src/{family,signal,start}.rs`; `carrick-kernel/src/container.rs` for the limit *(C lands it)*.

**Names.** `Known::find(number) -> Option<Who>` says which process and which thread a number means, under the family's lock. `process_of` goes. What each call makes of a second thread's number is in 4.0's list.

**Signals.** `Signals` (`signal/state.rs`) keeps what belongs to a thread once. It becomes a map, under the same lock. *(Thought through on 26 December against the code of the first thread. Nobody has built or tried it.)*

```rust
struct Signals<S: Sys> {
    actions: Actions<S>, whose: Whose, for_process: SignalSet,
    sent_to_many: SentToMany, child: Option<ChildNews>, is_over: bool,   // as today
    each: Map<Tid, OfOne<S>, S>,
}
/// What one thread holds back, and what waits for it and nobody else. The last two are step 3's: `sigtimedwait` and `rt_sigsuspend`.
struct OfOne<S: Sys> { held_back: SignalSet, for_thread: SignalSet, taken: Option<Taken>, before: Option<SignalSet>, runs: Ref<Thread<S>> }
```

- **A new thread** has its maker's mask, nothing that waits, and no other stack (sigaltstack(2)). Its place in the map comes with its number, in `Newcomer`. It's filled in the hold of the family's lock in which `SiblingReady::commit` lets it run. Whoever sends a signal has that lock too, so nobody finds a thread without its place. The new thread can be on another CPU before that hold ends, so its own first look at its signals has to wait for the family's lock as well. Today the one kernel lock would hide it if it didn't: try this on `OneEach`, where each lock is its own.
- **Whoever takes, waits or changes a mask says which thread it is.** So each method of `OfProcess` that is about a caller gets its `Tid`.
- **A signal to a process** (kill(2)) waits in `for_process`, and one thread is told that doesn't hold it back. If it ends the process and there is such a thread, it does so at once. If there is none, it waits.
- **Whoever was told may no longer be the one.** This is where a signal can get lost. The thread that was told can hold the signal back before it takes it: by `rt_sigprocmask`, by the mask of another signal's handler, at the end of `rt_sigsuspend`. Or it can leave. Nobody else has been told then, and the signal waits although somebody lets it through. So there is one rule and one function for it, `passes_on`: *whenever a thread's mask grows, and when a thread leaves, the process's signals that it let through before and doesn't now are told to another thread that does.* Every change of `held_back` goes through one place, or somebody forgets it.
- **A thread that lets more through** looks at `for_process` itself (sigprocmask(2)).
- **The look for a thread goes on in portions,** because a container has no limit of threads (question 2). It looks at 64 in one hold, remembers the last `Nth`, lets go of `SignalsL`, and goes on behind that. That's right without a lock in between: whoever begins to let the signal through meanwhile looks for itself, and a new thread has its maker's mask. So it goes only as far as whoever was the last thread when it began, and new ones can't keep it going. `kill` has the family's lock around that (N7), which is a spinlock too. So all that happens in one hold spends from one `Budget`, for however many processes. What is left over is a `Rest`: it keeps its process, and is finished once the family's lock is open, before `kill` goes to the next one. `Phase` says what a walk still has to do, and each step gets on.
- **A signal to a thread** (`tkill`, `tgkill`, `pthread_kill`): it waits for that one only. If it's deadly, the whole process ends (signal(7)). A fault's signal and `SIGPIPE` are of this kind (N8).
- **A signal that nobody wants any more** (`SIG_IGN`, and SIGCONT against the stop signals) goes from each thread's own set as well (N9), in portions. The action is set first. So what comes meanwhile is thrown away as it comes. SIGCONT waits only after the last portion, and not at all if a stop signal has come since. A second SIGCONT changes nothing for the first.
- **`fork` looks only at what its caller would take:** its own signals, and the process's that it lets through (N6). Otherwise a thread could never fork while a sibling has a signal to take.
- **A thread that goes** takes with it what waited for it alone, and calls `passes_on` for the rest.

**Limits.**

- `RLIMIT_NPROC` can be set and read, and holds nobody, because all are root (getrlimit(2)). `nobody_holds_it` says that in one line. Slice 7 makes it count.
- **A container's own limit** counts threads, and so also processes. It's checked before a thread is made, and a full container is EAGAIN (clone(2), fork(2)). Whether somebody who has ended and hasn't been waited for counts in Docker is *(record)*. Question 2 has the number.
- **The search for a free number** is already O(log N) in one hold via `Map<Pid, Number<S>, S, Row<Pid>>` and `Map::lowest_free` (row **L6**, commit `721d2c3a`, #4962): 32 steps past 200 numbers and 64 steps past 32,768 numbers for both processes and threads, well below `STEPS_IN_ONE_HOLD` (`6_000`), with looking and taking in the same hold. No chunked linear search is needed.

**Other calls that name a thread:** `get_robust_list` and `prlimit64` for another process and for a thread, `getpgid` and `getsid`. Everybody is root, so nobody is refused before slice 7.

*Tests:* `altstacktid`, and slice 2's `rlimitresource` and `robustlist` again; `exitgroupthreads` and `exitgroupmainthreads` (they sleep, so they need 4.12 too); `ends` with signals; two threads in `wait4` for one child, and one of them hears ECHILD. On the fake CPU: `a_signal_beside_a_new_thread`, `a_signal_beside_a_thread_that_goes`, `whoever_was_told_holds_it_back` (one for each of the three ways), `many_numbers_hold_nobody_up` (processes and threads), `a_threads_about_is_found_in_one_hold`, `a_signal_to_a_thread_finds_it_in_one_hold`, `threads::a_threads_number_names_its_process`, `threads::a_signal_to_a_second_thread_ends_its_process`, `a_full_container`. *Planted:* `OneMaskForAll`, `NobodyPassesItOn`, `ANewThreadHasItsMakersStack`, `ASignalGoesWithTheWrongThread`, `AMaskForgetsWhatWaits`, `AFullContainerCountsProcesses`, `AThreadsNumberIsAProcess`, `AboutIsCheckedTwice`, `TkillLooksTwice` (and in `carrick-mem`, `EachNumberIsLookedAt`).

*Leaves out:* handlers, and everything that depends on which thread runs one (slice 5); `pidfd`.

*Done when* those programs agree with their records, and `kill` with a second thread's number ends the process.

---

### 4.9 `execve` beside other threads, and memory that is lent (C)

*Files:* `carrick-kernel/src/{process,fork}.rs`, `carrick-guest-linux/src/exec.rs`.

**The plan** and its review, with ten conditions, are on #5146 (27 December). This is what they say in short.

**`execve`.** `T` is the thread that calls it, and `F` the process's first one. They may be the same.

1. **All that can fail.** The others still run, and notice nothing. If it fails, nobody has been hurt *(record `execve_threads fails`)*.
2. **`narrow`:** no thread can join any more, and everybody but T is told to go, 16 in one hold (4.3). T waits until it is the only one, and holds nothing meanwhile. If the process ends, or if another thread was first, T goes like the rest: its `execve` never returns.
3. **The names.** If T isn't F, it takes F's number, and its own is free. That is one hold of the family's lock, and T's robust list moves with it. T's signals don't move: they are kept by `Nth`, which each process counts for itself and gives to one thread only, and the entry of a number says which `Nth` it means. If they moved, a signal's walk could miss T (`crates/carrick-guest-linux/tests/model/names.rs`).
4. **The farewell** (4.6), in the old memory, with proof that T is alone. **It comes after the names:** Linux marks a lock in T's list that has the *process's* number, and leaves one with T's old number as it is *(record `execve_shared`)*. T's word for `CLONE_CHILD_CLEARTID` is cleared only if another process still has this memory *(the same record)*.
5. `commit_space`. Then handlers, the other stack, and the registers.
6. `reopen`. **From here on the process may have threads again.**
7. What closes at an `execve`, in stretches. Then the old memory has gone, and a loan goes back. If F had a loan and T isn't F, that went back in step 2, as F left.

*What a thread's going costs `execve`:* it waits for all of them. A sibling that is in the middle of a long call goes as soon as that call looks for a kill, as at any end. If the host is making a change for a sibling, T waits for the host. A sibling that has lent its memory goes at once, and T never waits for that one's child.

**`Loan`.** Each `vfork` has a small gate of its own, because two threads of one process may wait at the same time (K15). The child's *first thread* has the other side, and nobody else takes it from there. It goes back when that thread leaves, or with the new program if that thread is the one that calls `execve`. The child's other threads may still be in the memory then *(record `clone-vfork`)*. If the first thread is also the last, the process lets go of the memory before that. If the parent is killed while it waits, it goes at once, and the child has the memory to itself *(record `vforks`)*.

**What is there:** all seven steps. Any thread may call `execve`, and `execve_threads` and `execve_shared` agree with their records, but for `execve_shared parents`: a parent's death signal comes with its *process* here ([linux.md](../linux.md)).

*Tests on `main`,* in the kernel's model: `threads.rs` has one sibling that leaves by itself, ends the process, makes a thread, or wants to be alone too, and a kill. `forks.rs` has one that forks. `alone.rs` has two that want to be alone beside a kill, a sibling that has lent its memory, and two that lend it at once. `lends.rs` has a child with two threads that has borrowed memory: either of them leaves or becomes another program, also beside a kill. On the fake CPU: `a_borrowers_first_thread_leaves` and `a_borrowers_second_one_leaves`. On real CPUs: `a_thread_is_alone_and_makes_others_again`, `sleepers_hear_that_one_wants_to_be_alone` and `one_who_goes_late_keeps_one_waiting_who_wants_to_be_alone`.

*With steps 3 and 4:* all cases of `execve_threads`. On the fake CPU, in `execs.rs`, and each for the first thread and for another one: `an_exec_waits_for_a_sibling_in_each_wait`, `a_kill_at_each_step_of_an_exec`, `a_siblings_open_pipe_is_closed`, `an_exec_says_farewell_to_whoever_has_the_memory`, a farewell at a bad place and one without memory. For another thread than the first: `the_holds_of_an_exec_are_short` and `execs_leave_nothing`. In the model, `names.rs`: signals and a fork elsewhere beside the new name.

*With the robust list:* `execve_shared`, alone and with its memory lent, on one CPU and on two. With one CPU it stumbles at each place where it can. On the fake CPU, in `robust.rs`: `another_ones_exec_reads_its_list_under_the_new_name`, and a kill between the new name and the new memory, `a_kill_between_the_new_name_and_the_new_memory`.

*Beside a crowd:* `execve_crowd` becomes itself again and again, on real CPUs, and each time a hundred other threads are there. Some compute, some make threads that leave at once, some are just leaving, and one has hardly begun. In a pull request `nothing_is_left_of_a_crowd_beside_an_exec` finds as much in use after 200 times as after 100, on one CPU and on four. `a_hundred_thousand_execs_beside_a_crowd` is the whole one, for the night.

*Planted, on `main`:* `NarrowTellsNobody`, `AloneTooSoon`, `BothBecomeAlone`, `ALoanWakesTheProcess`, `ADeadLenderKeepsTheChild`, `ALoanGoesBeforeTheMemory`, `ALoanGoesWithTheLastThread`, `AnyThreadGivesALoanBack`, `AThreadGoesWithItsLoan`, `TheLoneOneHasToGoToo`, `AllHearInOneHold`, `TheOldNumberStays`, `TheNewProgramHasItsThreadsNumber`, `TheNameComesInTwoHolds`, `AThreadKeepsItsOldNumber`, `SignalsMoveWithAName`, `AnExecSaysNoFarewell`, `ABadPlaceEndsTheProcess`. A kill beside somebody who waits to be alone has two: `TheLoneOneIsForgotten`, where nobody tells that one, and `AnExecCantBeKilled`, where nobody writes it down. With the robust list: `AFarewellUnderTheOldNumber` and `ExecveWalkEndsOnKill`. That nothing closes beside a sibling needs none: the type `Sole` holds it.

**The idle check** looks for a thread that has to go because another one wants to be alone, and hasn't heard of it. `NarrowTellsNobody` has to be found with its words, so nobody can take that look away unnoticed.

*Leaves out:* the Linux calls that lend memory (4.10).

*Done when* `execve_threads` and `execve_shared` agree with their records, and `execve` beside 100 threads that begin, end and compute has run 100,000 times on both hosts: `a_hundred_thousand_execs_beside_a_crowd` in `tests/children.rs`. It has on KVM and on an M4.

---

### 4.10 `vfork`, `clone3`, and a process in its parent's memory (D)

*Files:* `carrick-guest-linux/src/process.rs`, `carrick-linux-abi/src/clone.rs`.

| What asks | Flags | What it is |
|---|---|---|
| `vfork` | `CLONE_VM`, `CLONE_VFORK`, SIGCHLD | the parent's memory *and stack*, and the parent waits |
| glibc's `posix_spawn`, `system`, `popen` | `clone3` with those two, `CLONE_CLEAR_SIGHAND`, and a stack of its own *(traced)* | the same, and no handler of the parent's |
| musl's `posix_spawn` | `clone` with `CLONE_VM`, `CLONE_VFORK`, SIGCHLD, and a stack *(source)* | the same |
| `lent`, `clone lends` | `CLONE_VM` alone | both run in one memory, and are two processes |
| – | `CLONE_VFORK` alone | a copy, and the parent waits all the same |

- **`clone3`** reads its record like any other argument of a program's: its size says how much is there. What it can refuse, and in which order, is in 4.0's list. A thread made by `clone3` may not name a signal for its end. `clone` and `clone3` read their own arguments, because the lowest byte and `CLONE_DETACHED` mean something else in each. Both come to one form, and one function says what flags mean together.
- **`CLONE_CLEAR_SIGHAND` is done on the child's own copy, before anybody can find the child.** Otherwise a signal that comes early would run its parent's handler.
- **The child has its own signals, descriptors and numbers,** as any other process. Only the memory is shared. So its `execve` narrows its own process, and its `close` closes only its own.
- **Its other stack:** kept with `CLONE_VFORK`, none with `CLONE_VM` alone (sigaltstack(2)).
- **Whose memory it is, and whether its parent waits, are two values.** `Cx::fork_with` copies the memory and `Cx::lend` shares it, and each hears from `Maker` whether this thread waits. A `Loan` only says that somebody waits for this child, and nothing of the memory.
- **The numbers go where the flags say, also if there is only one memory.** The parent's comes first, as for a copy, and the child waits for it. The 0 of `CLONE_CHILD_CLEARTID` is the same farewell as a thread's (4.6), and as at an `execve` (4.9). Both come before the memory goes back.
- **A child can have a thread pointer of its own:** `CLONE_SETTLS`. If no program can have that one, there is no child, and nobody waits for one.
- **No child can close its parent's descriptors:** the table is a field of its own process, and nobody else can have it. So there was no mistake to plant for that until `CLONE_FILES` came for a process *(#5819: `AForkSharesTheTable`)*.
- **ENOSYS to `clone3` isn't a way out.** glibc then uses `clone`, and works *(asked)*, but the call would be counted each time. No other answer is better: glibc 2.41's `pthread_create` goes on with `clone` only after ENOSYS, and `posix_spawn` and `system` only after ENOSYS and EINVAL. Each of them fails if the answer is EPERM or EBADF *(traced)*.
- **A child that has its parent's memory costs three calls, a stack of the kernel's and two switches,** with its whole life: no fault, no flush, no page and no list. With `clone3` its record is one copy more. `a_vfork_costs_exactly_this` holds that.

*Tests:* `lent`, `clone3`, the cases `lends`, `clears`, `stack` and `vfork` of `clone`, `vforkexecthread`, `vforkvmshare`, `x86_vfork_lender_exits`'s cases (`forkexecstorm` waits for slice 5, because of `setpgid`), and `spawns`, which has 100 threads that all start a program at once, as each of the two libraries asks for it. The libraries themselves run in `debian-sed_starts` (glibc's `popen`) and `alpine-awk_starts` (musl's `system` and `popen`). *Planted:* `AVforkAloneShares`, `VmAloneWaits`, `ACopysMakerGoesOn`, `AStackWithTwoOwners`, `AChildHasItsParentsThreadPointer`, `ARefusedPointerIsForgotten`, `ARefusedPointerKeepsTheNumber`, `ASharedNumberIsNeverCleared`, `HandlersComeAlong`, `TheHandlersGoAfterwards`, `TheParentsHandlersGo`, `TheSizeComesAfterThePlace`, `ALongerRecordIsRefused`, `NonsenseBehindTheEndIsFine`, `TheRecordComesFirst`, `APieceLiesInTwoPages`, `EachChosenNumberCounts`, `CloneThreeTakesAnything`, `AnyNumberIsACgroup`, `TheStackBeginsAtItsLowestAddress`.

*Leaves out:* `set_tid` in `clone3`, cgroups, `CLONE_PIDFD`, and `CLONE_PARENT`, `CLONE_FS`, `CLONE_FILES` and `CLONE_SIGHAND` for a process. No C library starts a program with one of them, as the table above shows *(decided 27 December, #5247)*. So `clone shares`, `clone parent` and `clone3 pidfd` wait for slice 5: `DESIGN.md`, section 7, says what it has to bring together.

*Done when* those pass, and 100 threads that all start a program at once leave nothing behind: `nothing_is_left_of_a_hundred_who_start_programs`.

---

### 4.11 Memory that several threads use (B)

*Files:* `carrick-mem/src/{space,tables,frames}.rs`; the ladder.

**First, tests for what is there,** because until now only toys had two CPUs in one space. Each arranges its meeting and counts it:

- `touches` with 1 to 8 threads, each in its own mapping, and all in one;
- a fork, again and again, beside threads that write, with a check that the child sees one moment. `forkstackstorm` and `forkfpreclaim` on the list are of this kind;
- `munmap` and `mprotect` beside a sibling that reads, writes, or is inside a `read` into those pages. The answer is EFAULT, SIGSEGV or the right bytes, and never another page's;
- a frame that one thread gives back and another program gets, while old translations could still be there (N7);
- `madvise(MADV_DONTNEED)` on a stack that a new thread already uses again. glibc keeps stacks, and gives their pages back at each thread's end *(traced)*.

**Then, only as far as section 4's item 1 asks for it,** in this order:

1. **Bring neighbours with a new page.** *This is there since slice 3:* one fault brings as many new pages as already lie right before it, up to 64 (`Space::new_pages`). So a program that goes through new memory in order takes few faults, and one that jumps around pays nothing.
2. **Look with the list shared first.** A new page needs no flush, because the place was empty. Two threads could bring two different pages at once if each page's place says "somebody is at it". That's `Busy` in `core.md` 6.3, which slice 2 left out for lack of a need. It changes `carrick-mem` alone, and needs a model.
3. **A few frames kept ready for each CPU,** already zeroed. That takes one hold and the zeroing out of the way of a touch.

*Planted:* those of whichever is built, and `AForksChildSeesTwoMoments`.

*Done when* the tests above pass on both hosts, and the numbers of section 4's item 1 are written down here.

---

### 4.12 Clocks and sleeping (A)

*Files:* `carrick-guest-linux/src/{clock,sleep}.rs`, `carrick-linux-abi/src/time.rs`; `carrick-kernel/src/wall.rs`, `carrick-wire/src/boot.rs`, and one thread in `carrick`.

**A sleep is a wait for nothing, with an end:** `wait_any` with an empty set and `Until` (`carrick-sync/src/gate.rs:899`). No other mechanism.

| Call | What Linux says *(asked)*, and so do we |
|---|---|
| `nanosleep` | A bad time is EINVAL, a bad place EFAULT |
| `clock_nanosleep`, relative | the same. Clocks 0, 1, 7 and 11 work. An unknown bit in the flags is ignored |
| … absolute | A time that has passed returns at once. A negative one is EINVAL |
| … clocks 4, 5, 6 | EOPNOTSUPP. Clock 3 too, though clock_nanosleep(2) says EINVAL *(record)* |
| … clocks 8 and 9 | EPERM (or EOPNOTSUPP where the host has no alarm clock; *recorded*): only somebody with a right of his own may wake a machine that sleeps |
| … clock 2 | sleeps until the process has *used* so much time. **Unwritten until slice 5,** whose timers need the same: something that rings when a process has used its time |
| cut short by a handler (slice 5) | EINTR, with what is left for a relative sleep, also with `SA_RESTART`. For an absolute one nothing is written |
| `restart_syscall` | EINTR, if a program calls it by itself. **That is all of it here** |

- **Why `restart_syscall` isn't needed.** On Linux a stop and a continue send a sleeping thread out of its call and back in, and that call remembers what is left (restart_syscall(2)). Here a thread that is told something looks at it *inside* the wait and sleeps on until the same tick. A program can only see the difference with `strace`.
- **An absolute time on the wall clock** is computed from the current `Setting` with one counter reading, and the sleeper also waits on the kernel's `WallWaiters` gate. When the host moves the wall clock ahead (jump or faster correction), it sends `Verb::WallClock`, which wakes wall-clock sleepers in chunks of 32 with `S::pauses` between holds so they re-check and either return at once or re-arm their deadline; when the clock moves back, they re-check on timeout and sleep on.
- **Coarse clocks** answer like the fine ones, but rounded down to their step. Here the step was 1 ms and they were up to 2 ms behind. The step depends on how a Linux was built: Debian's 6.12 says 4 ms *(asked)*. So a record says only that it's between 2 ns and 10 ms. *Slice 3 lets them be exact.* I'd round, because `clock_getres` names a step, and a program can compare.
- **The wall clock is corrected.** Slice 3 reads it once, at the start. A thread on the host compares it once a second, and writes a new `Setting` (`carrick-wire/src/wall.rs`) if it's off by more than 1 ms (gradual ±10% over 1 s up to 100 ms, jump beyond that). The two numbers are my choice, and nothing depends on them. Guest memory holds two alternating `Setting` slots (`WallClock`), so the host writes the inactive slot and bumps the counter without a lock, and readers retry only if the host wrote both slots meanwhile (proved in loom). *What a Mac's counter does while the Mac sleeps I don't know* *(record)*.

**When is a vDSO worth it?** `DESIGN.md:809`: when clock calls *alone* put a timed program over twice Docker's time.

- `sort --parallel=4` makes no clock call at all, also with the vDSO taken away *(traced)*. With it taken away, Go's allocation benchmark made 5,240.
- That benchmark, eight times with and without it, taking turns: the median was 1.53 s with and 1.67 s without, and the runs of each differed by more than that *(asked)*.
- A clock call cost 463 to 735 ns there as a real call, and 20 ns through the vDSO. If a call costs about as much here, a program would have to ask for the time over a million times in each second to lose a factor of two by that alone.

**So: none in this slice.** The count of `clock_gettime` in each timed program goes into its report, and slice 5 looks again, because servers and Go ask more often.

*Tests:* `sleeps`, `clocknanosleepcpu`'s part that doesn't sleep, `clockgetres`, `mtidlesleep`, `futexdeadline`. **Five programs are in this slice only because they sleep,** and otherwise ask what slice 2 answers: `execpipe`, `pidnsinitreap`, `pidnsorphanreap`, `procladder_mixed` (it has threads too), `reparenttoinit`. `forkcowwaitoutput` sleeps too, and asks `wait4` for the usage (#5366). On the fake CPU, whose time the test sets: `ten_thousand_sleepers` in falling order counts looks; `an_earlier_time_beside_the_alarm`; `a_sleeper_moves_to_another_cpu_and_is_killed`. *Planted:* `ASleepEndsEarly`, `AnAbsoluteTimeCountsFromNow`, `ABadTimeSleeps`, `TheWallIsReadInHalves`, `ACoarseClockIsAhead`, `WhatIsLeftIsWhatWasAsked`.

*Done when* `sleeps` agrees with its record but for what it names, and no sleep ends before its time in a million: `a_million_sleeps_and_none_ends_early` in `tests/often.rs`.

---

### 4.13 `rseq` (D)

*Files:* `carrick-guest-linux/src/rseq.rs` (new), and one hook in `carrick-kernel/src/thread.rs` *(C lands it)*.

**What it is.** A program registers 32 bytes for each thread. The kernel keeps the CPU's number there. The program can also name a short piece of code there that must run to its end without losing its CPU, and if it does lose it, the kernel sends it to an address that the program has given.

**Is ENOSYS still a good answer? For the demonstration, yes.** glibc registers each thread, hears ENOSYS, and goes on. `sort` gave the same output *(asked)*. Slice 3 switches the feature off, so it isn't counted. What it costs a program: `sched_getcpu` takes a real call, because we have no vDSO either (2.4 ns with `rseq` *(asked)*). Allocators that keep memory for each CPU, such as tcmalloc's, fall back to one for each thread *(inferred)*.

**We build it all the same, last.** The design wants it whole in this slice, `DESIGN.md:758`, it's small once 4.7 is there, and slice 5's signals need to know of it. *If the slice runs long, this is the piece to leave behind,* and nothing else changes then.

**What it costs each switch:**

| Thread | Cost on its way back to its program |
|---|---|
| never registered | one look at a flag that this path reads anyway |
| registered, back on the same CPU after losing it | one load of 8 bytes from its memory: does it name a piece of code? |
| registered, now on another CPU | that, and two numbers of 4 bytes |
| registered, was never off its CPU | nothing |

A page may be missing there. Then it's brought, and because that can sleep, the thread looks at everything again.

```rust
// carrick-kernel, in ThreadRole. Only called for a thread that has asked for it.
/// The thread lost its CPU since it was last in its program. Runs before the last look at its word.
fn comes_back(&self, cx: &mut Cx<'_, S>, moved: bool);
```

**The rules** *(record: the cases of `rseq`, on Linux 7.0 and both CPUs)*:

- **What can be registered.** A size below 32 bytes is EINVAL, and so are a place that isn't at a multiple of 32, and an unknown flag. A size above 32 needs a place at a multiple of 64, and then any size will do. 6.12 takes every size at a multiple of 32. All of this comes before EFAULT.
- **Once more.** An unknown flag, another place or another size is EINVAL, then another signature is EPERM, and the same again is EBUSY.
- **What is written.** `rseq_cs` is 0 once a place is registered, whatever was there. When it's taken back, `cpu_id` is −1, and `cpu_id_start`, `node_id` and `mm_cid` are 0.
- **A named piece of code.** If the thread lost its CPU inside it, or gets a signal there, it goes on at the address given, but only if the four bytes before that are the signature. The name is cleared then, and also if the thread was somewhere else in its own code. Nobody looks at the version, the flags or whether the length makes sense. 6.12 ends a program for these. **A page fault counts as the thread's own code:** if somebody has to fetch the page and the thread sleeps for it, it is sent back, on the same CPU too. **Only a call is different.** A thread that lost its CPU in a call goes on behind the call, even if that is inside such a piece of code. The name stays, so the thread is still sent back if it loses its CPU a moment later. 6.12 clears the name and sends it back at once. A program must not make a call there anyway.
- **Who has it.** A `fork`'s child keeps the registration. So does one that `CLONE_VFORK` alone has made, with a copy of the memory. A new thread, a new program and a child in its parent's memory have none. An `execve` that fails keeps it.
- **Something is wrong with the record or the piece of code.** The program ends with SIGSEGV, also if that is blocked. With a handler it still ends, but the handler may run once before that. If it's a signal that finds a wrong piece of code, 7.0 runs both handlers and the program goes on, and 6.12 ends it. If the record or the description can't be read, it always ends. When a signal finds a description that can't be read, both run the handler for SIGSEGV once before the end. When the record itself has gone, 7.0 runs none, and 6.12 runs that one. *We end it at once in each of these cases.* Nobody is promised that handler: a thread that loses its CPU once more before it begins doesn't get there on Linux either.

- **We promise only the first form of the record.** 7.0 told glibc of a longer one with a "number within the process" *(asked: it registers 33 bytes)*. Without the entry in the auxiliary vector, a program uses the first form *(inferred, record)*.

*What holds carrick to 7.0:* where the two versions differ, the program `rseq` takes 6.12's answer only from a real Linux. carrick says that it's 6.12, and that answer is wrong there all the same.

*Tests:* our own `restarts`: each thread adds to its CPU's number with such a piece of code, no atomic operation and no lock, with more threads than CPUs. The sum is right. *Planted:* `AStaleCpu`, `NobodyIsSentBack`, `AnySignatureWillDo`, `TheNameStays`, `SentBackOutsideIt`.

*Done when* `restarts` is right a thousand times on KVM on x86-64, and on arm64 on KVM or a Mac and on the soft CPU, and the feature is on for everybody. x86-64's soft CPU doesn't run carrick yet, so nothing waits for it. Once it does, `restarts` has to pass there too.

---

### 4.14 The kernel lock: count, measure, decide (C)

*Files:* `carrick-kernel/src/{sched,trace}.rs`, `carrick-sync/src/lock.rs`'s slow path; the ladder.

**What is counted,** and only by somebody who finds the lock taken, so a lock nobody wants costs what it costs today:

- `LockWaited`, and in the trace the level that was wanted and how many ticks it took;
- `LayoutSlept`: a thread had to sleep for a list of mappings;
- in a checked build, for each level, how many holds and the longest.

**What is measured,** on bare KVM with 8 CPUs, and on a Mac with as many as it gives, three times each, taking turns:

| Run | What it shows |
|---|---|
| `touches-1`, `-2`, `-4`, `-8`, and each with `-apart`, on 4 and on 8 CPUs | rate of new pages, and the share of time at each level |
| `contended`: a mutex that four threads want, with short and long work inside | futex and run queue |
| `pairs`: threads that wake each other in turn, one pair and four | what a wake costs, and whether pairs that have nothing to do with each other wait for each other |
| eight processes that pass a byte through pipes, and one | the design's own second rule |
| `storm` with threads in each process | everything at once |
| `sort` with 1, 2, 4 and 8 | whether it matters to a program |

**What is decided:** the design's two rules (3.5), and one that I add: *if `sort` with four threads takes more than half as long as with one, and the lock is the reason, that's a reason too.* On real Linux, on a busy machine, it took 1.10 to 1.65 s against 1.66 to 2.70 s *(asked)*.

**If a rule says "split",** it's one pull request for each level, and the counts name which (3.5). It takes care of the places in 3.5 before it lands. *Stop if* it changes any caller outside `carrick-sync` (`DESIGN.md`, the "Stop if" of slice 4). The scheduler doesn't count as one, because the lock itself is in `sched.rs`. If no rule says it, the numbers are written down here, and slice 5 measures again. The design's alarm stays: "Slice 5 closes with it still over the 10% mark".

*Tests:* a lock that is held on purpose is counted with its level and time. *Planted:* `NobodyCountsAWait`, `AFreeLockIsCounted`.

*Done when* the table is filled in, and the decision stands in section 4.

**What was measured** on 2026-12-27, on `main` at 8927b406e7: KVM on x86-64, in a virtual machine with 8 CPUs. How long CPUs waited for the one lock, in % of the machine's CPU time. The levels are what somebody wanted, and all of them wait for the same lock. Each range is over four to seven turns with 8 CPUs, with memory that is new to the host and memory that isn't. `contended` and `sort` had two turns, with new memory. With 4 CPUs there were one or two. Each turn is ten runs beside Docker. #5146 has each turn, the commands and the commits. **The numbers in this table are too high, measured with counters.** That goes for the shares, and for the times against Docker.

| | 8 CPUs | who waits | 4 CPUs | times Docker's median, 8 CPUs |
|---|---|---|---|---|
| threads that touch new pages in order | 10 to 16 | `ObjectL` 2 to 11, `CpuL` 2 to 8, `HeapL` 1 to 5 | 11 to 13 | 2.2 to 4.1 |
| the same, each page a fault of its own | 17 to 47 | `HeapL` 5 to 36, `CpuL` 1 to 18, `ObjectL` 1 to 6 | 24 to 25 | 1.7 to 3.6 |
| processes, in order | 7 to 17 | `HeapL` 6 to 15 | 3 to 8 | 1.0 to 3.5 |
| processes, each page a fault of its own | 17 to 62 | `HeapL` | 33 | 1.0 to 3.3 |
| pairs of threads that wake each other: four, and one with 4 CPUs | 47 to 63 | `ObjectL` 19 to 34, `CpuL` 19 to 22, `TimerL` 6 to 9 | 16 to 21 | 0.2 to 0.4 |
| `contended`, four threads | 18 to 30 | `ObjectL` 10 to 17, `CpuL` 8 to 12 | 25 | 1.0 |
| `contended-long` | 8 to 9 | `CpuL` 5 to 6, `ObjectL` 2 | 6 | 1.2 |
| `sort` with four threads | 1 | `HeapL` | 2 | 1.2 to 1.3 |

**The second rule,** a byte through pipes, 8 CPUs. It can be read in two ways, so both were measured. The numbers outside the brackets are too high, measured with counters. In brackets it's the same without them, from one turn of ten runs. In bold it's two quiet turns:

| | rate against one | times Docker's median | waits, in % |
|---|---|---|---|
| four pairs of processes that pass a byte to and fro | 2.1 to 2.2 (4.9) | 1.3 to 2.8 (0.2) | 69 to 74 |
| **eight processes, each with a pipe of its own** | **0.2 to 0.3** | 23 to 37 (**24**) | 88 to 89, of that `ObjectL` 75 and `HeapL` 14 |

So the second reading fails by far. Nobody sleeps there, and no two of its processes have anything in common but the lock. One byte takes 12 holds of `ObjectL` and 2 of `HeapL`.

**The 24 was first written down as 9.6, and that was wrong.** It came from a turn in which other machines had much of our CPUs. Docker takes longer then, and carrick doesn't. Without the counters there are five turns. In the two quiet ones, on `main` at 08436ed176, carrick took 23.7 and 23.9 times as long. In the three disturbed ones it was 4.2, 9.6 and 10.5 times. The rate of eight against one was 0.2 in the quiet turns, and 0.5, 0.3 and 0.3 in the others.

**`HeapL` with a lock of its own** was tried for real, by turns with the one lock, on 8 CPUs. No row got faster by more than the turns differ among themselves. Processes that touch pages apart got slower in three turns of three: 729 to 970 ms before, and 1,068 to 1,213 ms with it. Nearly every hold there is one of `HeapL`, so that lock competes with itself.

**What is decided** (director, 2026-12-27):

1. **The free frames get no lock of their own.** Fewer holds take its place: each CPU would keep a few free pages (#5295, paused and not on `main`). When it lands, the rows of `touches` are measured again, and this slice doesn't wait for that. It stays paused for now: what shells and readers of small files wait for is mostly the kernel's heap for small pieces, which has the same level (`reads-8`: 53% of the CPU time against 14% for free frames, measured with counters). That gets a trace first.
2. **If a lock is split, `ObjectL` goes first.** Pairs that wake each other wait at the gates and the run queue, and are still faster than in Docker. Short calls on pipes are not: programs that have nothing to do with each other slow each other down. `sort`, which this slice is about, waits 1%.
3. **The design's second rule says split:** eight processes with a pipe each get under 3 times the rate of one. The first can't be asked yet, because it's about the stress, and that comes with slice 5. But most rows with 8 CPUs wait over 10%.

**This slice may close with the row in bold over the limit** (owner, 2026-12-27, #5146). The owner decided that with 9.6 in view, and confirmed it on the same day with 24. A slice can't close with a test that takes more than four times as long as in Docker, and this one takes 24 times as long. It's an exception for this one test, and the limit itself stays. On 28 December the owner allowed two more, `shells-8` and `reads-8`, which wait for the same lock (section 7).

**The condition:** making this test fast is the first speed work of slice 5, and `bytes-8-alone` is its yardstick. That's the row in bold: eight processes, each with a pipe of its own. The program for it is on the branch `measure/lock-share`, and that work brings it to `main`. A plan is reviewed before anybody builds. **It's fast enough** when it gets 3 times the rate of one, which is the design's own rule, and takes less than twice Docker's time. The alarm stays too: slice 5 can't close while the lock is over its mark.

**The order of that work** (director, 2026-12-28, #5146):

1. **First the split:** each lock of `ObjectL` and of `NodeL` becomes a lock of its own, and all others stay one. It lands only with its loom models, and with a list of every `Relaxed` outside `carrick-sync` that says what makes each one safe without the one lock. A pass on an M4 replaces neither.
2. **Then one kept page in each pipe,** for its next write. An empty pipe may keep it, also when memory is short. But it counts as in use for whoever the pipe belongs to, so that a limit on memory sees it, and a pipe that nobody has written to has none.
3. **Nothing else until a number asks for it.** That goes for a pipe's turn as one atomic step, for fewer words to a pipe's two sides, and for free pages at each CPU.

Trials on branches that never land say why. Each number is the median of one turn of ten runs, on KVM on x86-64, without counters:

| `bytes-8-alone` | seconds | times Docker's median | rate against one |
|---|---|---|---|
| `main` | 7.98, 8.93, 8.98 | 12.7, 20.0, 25.0 | 0.3 |
| the kept page without the split | 6.04, 6.21 | 16.6, 16.3 | 0.3 |
| the split | 2.41, 2.43, 2.36 | 6.3, 5.4, 6.6 | 0.8 to 1.0 |
| **the split and the kept page** | **0.20, 0.22** | **0.72, 0.65** | **7.3 to 7.5** |

Others had some of our CPUs in the first two turns of `main` and in the second one of the split. No loom ran on these branches, so they say what the steps bring, and not that they are right.

**The split as it was built** has its loom models, and brings what the trial promised. Measured on 2026-12-28 by turns with `main` at 1a45386e37, on KVM on x86-64 with 8 CPUs, without counters. Each number is the median of one turn of ten runs, in seconds:

| | `main` | the split |
|---|---|---|
| **`bytes-8-alone`** | 6.96, 8.60, 8.34 | **2.26, 2.29, 2.20** |
| the same, times Docker's median | 28, 27, 23 | 7.5, 6.9, 8.8 |
| the same, rate against one | 0.2 to 0.3 | 0.8 |
| `bytes-1-alone` | 0.97, 0.97, 1.02 | 0.86, 0.96, 0.90 |
| `shells-8` | 3.80, 3.80, 3.81 | 2.80, 2.89, 3.04 |
| `pipelines-8` | 1.29, 1.40, 1.31 | 0.99, 1.20, 1.12 |
| `reads-8` | 4.76, 5.53, 5.34 | 3.34, 3.50, 3.69 |
| `pairs-4` | 0.24, 0.39, 0.33 | 0.33, 0.30, 0.32 |
| `contended` | 0.98, 1.42, 1.69 | 1.53, 0.91, 0.96 |
| `forks-beside-maps` | 0.75, 0.88, 1.03 | 0.82, 0.72, 0.76 |

The first five rows got faster in each turn. The last three differ more among their own turns than between the two sides, and in some of those turns other machines had part of our CPUs. So the split alone isn't fast enough: the design asks for 3 times the rate of one. That's what the kept page is for. No Mac has measured any of this yet.

**What the numbers of 2026-12-27 don't say.** Other machines on the same host took part of the CPU time, in some turns up to half of it, and a CPU that is stopped with the lock in its hands makes all others wait. So they tell "far over 10%" from "near it", and no more. The counters cost time too: one process that passes bytes alone took 1.6 times as long with them, so the shares are too high by some amount. `contended` and `sort` were too disturbed to say whether they stay under twice Docker's time.

**What wasn't measured, and when it is:** `storm` belongs to the stress of slice 5. A Mac's row of `bytes-8-alone` comes with slice 5's work on it. Neither has to be there before this slice closes. Bare KVM isn't needed: carrick and Docker are compared in the same virtual machine (owner, 2026-12-26).

---

### 4.15 "Not yet" and "no memory" at each new place (B)

*Files:* the ladder's `tests/stumble.rs`, `carrick-wire/src/stumble.rs`.

2.8 finds places by itself. New ones: a thread's record, its stack, its place among the members, its number, its place among the signals, a `Lent`, and a page for a farewell. New waits: at a futex, for being alone, for lent memory, and in a sleep.

- **`clone` without memory** is ENOMEM or EAGAIN: 4.0 records which. Nothing is left, and the number is free.
- **A farewell without memory** ends the process, and all its other threads go (4.6).
- **An `execve` that waits to be alone** takes no memory from there on.
- **`WaitOnce` at a futex:** the sleeper queues although the value has changed. It must still be refused, not sleep.

*Planted:* `AThreadsPlaceStays`, `AloneNeedsMemory`.

*Done when* every place in `first_thread`, `first_mutex`, `lent` and `replaced` has been tried, both ways.

**How it was built (2026-12-27).** `replaced` is called `execve_threads`. Two tests in `stumble.rs` do nothing else: on one CPU they go to each place that these programs come to, once without memory and once with a wait that takes a while. No time slice ends there, so a program runs the same way each time, and a run that misses its place is an error. The facts of a program say that it is one of them (`Stumbles::EachPlaceToo`). Those cases that wait for slice 5 aren't among them. Some others can't be, and there is another case for each of these:

- `execve_threads together` has about 60,000 places. Each of its six pairs is also a case of its own with one round. In two of them the other thread kills the process or ends it. `another_thread_ends_an_exec_at_its_waits` makes that come in the middle of the `execve`, at each place where that waits.
- `execve_threads` and `execve_threads fails` have a thread that computes for as long as the others want something, so slices have to end. `execve_threads takes-turns` and `execve_threads fails-in-turns` ask the same, but that thread gives way again and again, and nobody looks at a clock.
- `first_mutex` waits at the same few places hundreds of times. `first_mutex briefly` has the same threads and the same lock, and adds 4,004 times.

**What isn't tried for certain:**

- *An `execve` that lacks memory at the moment when another thread ends the process.* Each is tried alone, and for a `fork` both at once.
- *A place that comes up only with two CPUs, or only if the threads come in a rare order.* The list is made by one run on one CPU, so nobody names these. With two CPUs, chance picks a few places among them: `memory_may_run_out_anywhere` and `every_wait_may_take_a_while`. The models and `tests/fake_linux` make some of these meetings happen.
- *Memory that is missing for good from one place on.* The same two tests try that as time allows.

---

### 4.16 The demonstration, the counts and Docker (A)

*Files:* the ladder.

- **The demonstration:** `sort --parallel=4 -S 600M` over a file of four million lines in the image, with its output compared by a digest. On KVM and on a Mac, with 2 and 4 CPUs, 1,000 times in all, and on a busy machine. *The file:* it's in our own image, made when that is packed, from a fixed seed. `carrick-ladder/src/lines.rs` makes it, 98 MB. Real Linux gives the same digest. The test is `four_million_lines_are_sorted_a_thousand_times` in `tests/images/closing.rs`, and each night runs a shorter one. It also counts the threads: a `sort` that gets none does all the work alone and says nothing.
- **The same as `sort --parallel=4 -S 600M < input`.** The embedder writes the lines there. The same tests do both.
- **All 36 programs and ours,** also as a second container beside one that ends.
- **CLEAN** after 10,000 threads that ended in each way: no frame, piece, stack or number is left.

**Counts that must be exact before a timing is worth taking.** The program is `thread_costs`, and the tests are those in `tests/children.rs` that end with `costs_exactly_this` and are about threads.

| What | Calls | Faults | Flushes | Copied pages | Switches | Wakes |
|---|---|---|---|---|---|---|
| A lock that nobody else wants, taken and given back | 0 | 0 | 0 | 0 | 0 | 0 |
| A wake that finds nobody | 1 | 0 | 0 | 0 | 0 | 0 |
| From one thread to another and back, on one CPU | 4 | 0 | 0 | 0 | 2 | 0 |
| … on two | 4, and 6 at most | 0 | 0 | 0 | 2 at most, for the thread that sleeps each time | 2 at most |
| A thread's whole life in memory that has been touched: made, ends, is waited for | 3, and on two CPUs 4 at most | 0 | 0 | 0 | 2 at most | 2 at most |
| A new page, whatever number of threads there is | 0 | 1 | 0 | 0 | 0 | 0 |
| 64 new pages in order, from the first one up, once 64 before them are touched | 0 | 1 | 0 | 0 | 0 | 0 |
| Mapping and unmapping a stack that nobody touched | 2 | 0 | 0 | 0 | 0 | 0 |
| A thread that computes alone for a second | 0 | 0 | 0 | 0 | 0 | 0, and no alarm |

Two of these were predicted lower for two CPUs. A number is new before anybody is woken for it. So a wake may come late, find somebody who sleeps for the next one already, and make it ask once more. **No alarm** is a count too since #5195: `Count::Alarm` is 0 over the machine's whole life.

**The clock may change three of them on one CPU:** calls, switches and `GaveWay`. If others wait, a thread loses its CPU after 3 ms, wherever it is, and on a busy host that comes at any moment. Without such a cut the numbers are exact. `carrick-ladder/src/rounds.rs` has the one rule for how far each cut may move one, with the reason, and every test in `children.rs` that asks for exact numbers goes through it. `fake_linux/clocks.rs` stops the clock and cuts each of these programs at every moment, at every two and at every three. So these bounds aren't guessed, and none is too large.

**Timed against Docker,** each at least a second there, ten runs that take turns, the median at most twice as long: `sort --parallel=4`; `contended`; `trees`. `touches` is reported and isn't judged, because no program only touches pages. `sort` is there as `debian-sort`: two sorts in each turn, each on a machine of its own. So each of carrick's sorts pays for the first read of the file, as somebody who starts a machine does. Docker's sorts don't, but for the first one: they share one host, and it keeps the file in its memory. That counts against us, and we leave it so. `contended` has a row for little work under the lock and one for much (`contended-long`). Each has four threads, on two CPUs too. A process with threads has children too: `forks-beside-maps`, `forks-beside-writes`, `vforks-beside-maps` and `vforks-beside-writes` count the time of the children, one after the other, while another thread maps memory or writes. They don't say how much that thread gets done meanwhile. `writes-beside-forks` does (#5243): its thread writes a fixed number of times, and a child comes each time that it has written so many times more. So both sides do the same work, and a kernel whose forks are slow doesn't look better.

**The first numbers for `debian-sort`, and why it is so near the limit** (2026-12-27, x86-64, KVM in KVM, a machine too noisy for a judgement: each run ended with NO MEASURE; at the end of the slice the program was well under twice Docker's time, section 7):

| CPUs | Times Docker's median | The same with the image in large pages, an experiment |
|---|---|---|
| 2 | 1.88 | 1.21 |
| 4 | 2.36 | 1.71 |

On an M4 with macOS 27 the same line took 1.04 times as long as in Docker with 2 CPUs, and 1.09 times with 4 *(the director's run of #5221)*.

On KVM the largest part of the difference is no thread and no lock. It's the first read of the file: KVM brings an image in one page of 4 KiB at a time, some 40 µs each there. The trace is in #5146.

**What decides `sort`,** worked out before anything has run on carrick:

- On real Linux it took 1.10 to 1.65 s for four million lines, and 0.29 to 0.35 s of processor time were the kernel's *(asked, on a busy machine)*. So there is about 1.1 s to spend. It had up to 461 MB in use, so the guest needs 1 GiB.
- **Page faults:** the first thread's 69,000 to 78,000 come mostly one after the other. If nothing else cost anything, each could take about 15 µs more than on Linux. `machine.md` has about 42 µs for a first touch on *nested* KVM, which would be far too much, and 7.6 µs if the host's memory is prepared. **So this has to be measured on bare KVM and on a Mac before anything else,** and Docker has to run on the same machine.
- **Futexes:** 799 to 1,010 calls, and the number hardly grows with the lines. At 50 µs each, all of them would be about 4% of the time.
- **Flushes:** none. Nothing that several threads have touched is unmapped before the end, but for a stack at each thread's end.

*Planted:* `ACountIsRounded`, `ACutExcusesEverything`, `ACutIsNoExcuse`, `AnAlarmForNobody`, `AWakeTakesTwoMore`, `AThreadTakesTwoMore`, `WhatNobodyTouchedIsFlushed`.

*Done when* all of it holds on both hosts.

## 4. What must be decided or measured first

| | Question | How it's decided | Until then |
|---|---|---|---|
| **1** | **What does one touch of a new page cost, with 1, 2, 4 and 8 threads?** This decides the demonstration | `touches`, as soon as `first_thread` runs: on bare KVM and on a Mac, taking turns with Docker on the same host. Then `sort`. 4.11's first remedy is already on `main` (#4821); these numbers decide *whether* another remedy is built, and a trace of the same row decides *what* (see below) | none of the remaining remedies is built. For orientation, real Linux took 1.98 µs a page with one thread, and 1.0 to 1.1 µs of time for each page with two to eight *(asked, on a busy virtual machine)* |
| **2** | Must a lock be split, and which? | 4.14. **Answered on 2026-12-27:** by the design's second rule, yes: `ObjectL` first, and not the free frames. This slice may close before that, and it's the first speed work of slice 5 (owner, 4.14) | one lock |
| **3** | Is 3 ms the right slice? | `spins` and `sort` with 4 threads on 2 CPUs, with 1, 3 and 10 ms | 3 ms |
| **4** | Does a wake go to the CPU that is best for it? A CPU that sleeps takes 6 to 10 µs to come on a Mac, and one that runs 2 µs (`machine.md`) | the way from one thread to another and back, on one CPU and on two, beside Docker's. On real Linux both took 8 to 9 µs *(asked)* | as today: a sleeping one, the last one first |
| **5** | How long is the hold that wakes 1,000 threads at one word? | `crowd` | one hold. *If it's too long,* portions need a mark for who had come before the wake. Otherwise a thread that is woken and comes back would be woken again, and the call might never end |
| **6** | What does a fork cost the other threads of a large program? | `touches` with a sibling that forks: the longest time that one touch took *(program not written yet; `touches_beside` does not do it)* | `SLICE2.md`'s way, with the list held for all of it |
| **7** | What does 6.12 say where only 7.0 was asked, and what does arm64 say? | 4.0. **Answered on 2026-12-26:** 6.12 on x86-64 says the same as every record, and arm64's 7.0 differs only where a program's facts say so | a 6.12 on arm64 hasn't been asked |
| **8** | How deep is the stack of a farewell, whose word is in a page that has to be copied? | the idle check's marks | the limit of 12 KiB holds |

**Item 1: which numbers are good enough.** Written down on 2026-12-26, before anybody had measured. These numbers decide *whether* 4.11 builds something; a trace of the same row decides *what* (`AGENTS.md`, 2026-12-26).

`against-docker` has a row for each: `touches-1`, `-2`, `-4` and `-8` go through their memory in order, as most programs do. With `-apart` behind the name every write is a fault of its own, on both sides. With `-processes`, processes do it instead of threads, and carrick runs those today. Each row has 256 MiB in a round, all of it new, however many share it. The tool says how long one page took (to take, touch and give back): the time that went by, divided by all pages.

```sh
cargo run --locked --release -p carrick-ladder --bin against-docker -- --cpus=4 touches-1 touches-4 touches-4-processes touches-1-apart touches-4-apart touches-4-processes-apart
```

| Rows | Good enough, and nothing is built | Not good enough | What to trace and compare |
|---|---|---|---|
| `touches-1` | a page takes at most 4 µs longer than in Docker | more than 10 µs longer | trace `touches-1`: the way of one fault is too long, whoever else is there (candidate: third remedy) |
| `touches-1-apart` | at most 3 times as long as in Docker | more than 5 times | the same |
| `touches-4`, with 4 CPUs | what `touches-1` says, *and* no longer than one thread's page | longer than one thread's page | compare with `touches-4-processes` and trace both: if `touches-4-processes` is fast, threads stand in line at the list (candidate: second remedy); if both are slow, the kernel's lock or the frames are contended (candidate: third remedy) |
| `touches-4-apart`, with 4 CPUs | what `touches-1-apart` says, *and* no longer than one thread's page | longer than one thread's page | compare with `touches-4-processes-apart` and trace both, for the same reason |
| `touches-2`, `touches-8` | | | nothing by themselves. They show how it goes on, and 4.14 wants them |

**How each row is traced** (always bounded with a timeout, never inside a run compared with Docker):
- **On Linux (KVM):** `sudo bpftrace` with `profile:hz:99` (CPU time), `tracepoint:sched:sched_switch` (time waiting), and `tracepoint:kvm:kvm_exit` (guest exits by `guest_rip`, resolved against the kernel symbols), plus the kernel's own lock-hold and wait counts for waits inside the guest (see #5146).
- **On a Mac (HVF):** `sudo dtrace` with `profile-97` (`ustack()`) and `syscall:::`, plus the kernel's own lock-hold and wait counts inside the guest.

*If it's between the two,* `sort` itself decides, and nothing is built before that.

**Where the limits come from:** `sort` has 461 MB in use at most, so about 112,000 pages, and 1.1 s to spend (4.16). With 4 µs more for each page, 0.45 s of that are gone, and more than half is left for everything else. With 10 µs, all of it is gone. Its kernel time on Linux is about a quarter of the whole. If that quarter took five times as long and nothing else cost anything, `sort` would take twice as long, which is the limit. With three times, half of the room is left.

**With one thread's time as the limit for four,** because Linux gets faster with more threads, and carrick can't as long as one of them has the list alone. That's allowed, since only `sort`'s sum counts. But it must not get slower than one thread that does it all.

**Item 1, measured on 26 December** on x86-64: KVM in a virtual machine, 4 CPUs on each side, Docker beside it by turns, medians of 10. In µs for a page, or for a wake. "A1 and A2" are the two changes to `carrick-mem` that take five of ten holds away from a new page (#5146).

| | Docker | carrick | with A1 and A2 |
|---|---|---|---|
| 1 thread, pages in order | 0.32 | 0.39 | 0.51 *(Docker 0.47 in that run)* |
| 4 threads, in order | 0.21 | 0.52 | 0.64 *(Docker 0.30)* |
| 1 thread, pages apart | 2.08 | 1.53 | 1.45 |
| **4 threads, apart** | 0.82 | **7.47** | **6.18** |
| 4 processes, apart | 0.78 | 2.52 | 0.97 |
| 1 pair of threads, a wake | 6.50 | 4.14 | 4.28 |
| 4 pairs, a wake | 2.50 | 7.04 | 9.22 |

- **One thread is fast enough. Several threads in one memory are not,** if each touch is a fault of its own. A trace says why: with 4 CPUs a CPU halts and is woken by an interrupt for every third page. The list of mappings is a sleeping lock. It's handed to somebody who sleeps, and until their CPU is awake nobody has any use of it. So **the second remedy of 4.11 comes first: a touch looks with the list shared.** The first and the third don't help here, because neither lets two touches go on at once.
- **The kernel's one lock is over the 10% of 3.5,** with A1 and A2: 37% of the time with four processes on 4 CPUs, 71% with eight on 8 CPUs, and 47% with four pairs on 8. So it has to be split.
- *Not measured:* a Mac, bare KVM, `sort`.

**Decided here, and why:**

| Decision | Why |
|---|---|
| One queue for the threads, and no stealing | 4.7. There is one lock, so more queues win nothing |
| Whoever leaves tells the next ones to go | An end is called under other locks, and can't open its own in between. One hold for 1,000 threads would stop every CPU |
| No reserve of memory for leaving threads | 4.6. One rule for "no memory" and not two |
| Futex keys are numbers that nobody gets twice | A thread that was moved keeps nothing alive |
| The word is read under the bucket's lock, and nowhere else | 4.5. It's the only recipe that builds, and it has the same proof |
| Private and not private never meet, not even in private memory | Linux does that *(asked)*. A program that mixes them hangs on Linux, and it should here |
| `restart_syscall` says EINTR | 4.12 |
| Sleeping on the clock of processor time waits for slice 5 | It needs something that rings when a process has used its time, and slice 5's timers need the same |
| No vDSO | 4.12 |
| `rseq` last, and whole | 4.13. The slice doesn't fail without it |
| Mutexes with priorities stay unwritten | glibc takes ENOSYS for "not supported", and nothing on the list has one |
| The demonstration names `sort`'s buffer | 1.1, item 7 |

**Small changes to `DESIGN.md` that this needs:**

- Line 494: a thread clears its word *if somebody else has the memory*, and there is no reserve.
- Line 723 (M2): one look at the word under the bucket's lock. If the page isn't readable there, bring it, and look again.
- Line 758: also `sched_setaffinity` and `getcpu`, `sched_yield` if slice 2 leaves it (it's unwritten on `main`, `process.rs:238`), the processor time in `clock_gettime` (and in `wait4` and `waitid`). `clocknanosleepcpu` has one part that waits for slice 5.
- Line 838: `sort --parallel=4 -S 600M`, and Go's allocator goes to slice 5 (question 1). In its place `trees`.
- Lines 879 to 885: no "stealing", and `kill` has long had more than SIGKILL.
- Line 1040: `RLIMIT_NPROC` holds nobody before slice 7, and a container's own limit comes now (question 2).
- `core.md` 7.4: a `Loan` names a gate of its own, and not the lender.

**For the owner:**

| | Question | My recommendation |
|---|---|---|
| **1** | **May Go's timed program move to slice 5?** The design wants it here, as the measurement of contended locks. But Go's runtime ends itself if `epoll_create1` isn't there: "netpollinit failed" *(asked)*. `epoll` is slice 5's, with the signals that Go interrupts its own threads with | **Yes.** `trees` and `contended` measure the same thing here: threads that allocate, and threads that want one lock. *The other way* is `epoll` in this slice, which needs a list of who is ready and waits in many places at once. That is slice 5's hardest part |
| **2, DECIDED 25 Dec** | **Owner: follow the most common pattern. Docker and Kubernetes set no limit by default, so none here; an embedder may set one, the machine's memory bounds all, EAGAIN over it.** *Before:* **Shall a container have a limit on its threads and processes, and which?** The design has it in slice 9 or later. Until then one container that makes threads without end takes the memory of all, and it makes long holds of the one lock possible: the search for a number, a wake of everybody, a signal to everybody | **Yes, now: a number that a launch may give, and 32,768 without one.** That is Linux's own usual highest number (proc_sys_kernel(5)). Docker has `--pids-limit` for it. It's one count under a lock that each new thread takes anyway. In a small machine memory ends first: each thread has 16 KiB of kernel stack, so 32,768 of them would need 512 MiB |

## 5. Where two CPUs meet

*Model* means loom, *Fake* the fake CPU, which keeps old translations until it's told, and *Real* KVM and a Mac. **Each test arranges its meeting and counts it** (`carrick_bare::Meeting`). The kernel's own model runs the shipped code, with one lock and with many.

| | They meet | What must hold | Test |
|---|---|---|---|
| **1** | `clone` beside another thread's `exit_group` | The new thread is among the members before the end, and is told. Or it never was | **Model:** `a_thread_joins_beside_an_end`, and `a_thread_joins_beside_a_siblings_end` with a maker that nobody has told yet. Real: `ends` |
| **2** | `clone` beside a kill of the whole container | The same, by the same hold: the container's end comes to each process, and there to each thread | **Model:** `a_thread_joins_beside_the_containers_end` |
| **3** | `clone` beside another thread's `execve` | The new one is told to go, or never was. The caller of `execve` isn't alone before it has gone | **Model:** `a_thread_joins_beside_one_who_wants_to_be_alone` |
| **4** | The last two threads leave at once, each by itself | One is the last, and the process's status is that one's | **Model:** `two_last_ones`. Real: `ends` |
| **5** | A thread leaves by itself beside an `exit_group` | The status is `exit_group`'s, unless the process was over before | **Model:** `the_last_one_and_an_end` |
| **6** | An end in portions beside threads that go meanwhile | Everybody is told, by the end or by somebody who goes | **Model:** `an_end_in_portions`, three threads and portions of one. Fake: `each_one_is_told` (34 threads, counting per hold) |
| **7** | A kill beside a thread that waits to be alone | It hears of it, and its `execve` never returns | **Model:** `alone_and_a_kill`, before it's granted and after |
| **8** | Two threads call `execve` at once | One goes on, and the other leaves | **Model:** `two_want_to_be_alone`. Real: `replaced` |
| **9** | `execve` beside a sibling at each step of leaving | Alone only once that one has let go of the memory, and its CPU too | **Model:** `alone_beside_one_who_goes`. Fake: with the old space's poison |
| **10** | `pthread_join` beside the thread's end | The word is 0 and the wake has come, or the joining thread never slept | **Model:** `a_store_then_a_wake`. Real: `threadrecycle`, a million times |
| **11** | A stack is unmapped by whoever joined, while its thread still leaves | The thread doesn't touch the program's stack after it has cleared the word. It's on the kernel's | Fake: `a_stack_goes_at_once` |
| **12** | A wake, a time and a kill for one waiter | It ends for one reason, and nobody loses a wake | **Model:** `a_wake_a_time_and_a_kill` |
| **13** | A look at the word beside a store from another CPU | Never asleep with the new value there | **Model:** `a_store_then_a_wake` |
| **14** | The same while a write gives the word's page a copy | The same | **Model:** `a_store_to_a_new_page`. Fake: `a_futex_in_a_page_that_a_fork_copies`, `a_futex_copy_wakes_a_sleeper` |
| **15** | A requeue beside a wake at the second word | The moved one is in one of the two places | **Model:** `a_moved_one_is_woken_there` |
| **16** | Two requeues between two words, in opposite directions | No deadlock, and nobody is lost | **Model:** `requeues_cross`, which is there |
| **17** | A futex in shared memory, whose last mapping goes in one process while another waits there | The one who waits keeps the object, by its own mapping. A new object never has its number | Fake: `a_shared_futex_keeps_its_object` |
| **18** | An owner dies beside a thread that is about to wait for its mutex | It sees the mark, or it sleeps and is woken | **Model:** `two_at_a_word_that_dies`. Real: `robust` |
| **19** | A thread is queued beside a CPU that falls asleep and may not run it | Another CPU is woken, or the one that may. Nobody waits beside a sleeping CPU that could take him | **Model:** the run queue's own, new: `put`, `take` and `sleep` with two CPUs and one restricted thread |
| **20** | `sched_setaffinity` beside the switch of the thread that it means | It runs on a CPU of the old set only until its next look, and the call returns only after that | **Model:** `visits.rs`. Fake: `whoever_moves_another_one_waits_until_it_has_gone` |
| **21** | A slice ends beside a wake of the thread that was waiting | Each thread is in the queue once | Fake. The queue checks it by itself (`sched.rs:433`) |
| **22** | A time is set for a CPU that sleeps with a later alarm | The CPU whose list it is sets it itself, so there is no other | `carrick-sync`'s: `thread_timer_moves_cpu`, which is there |
| **23** | Two threads touch one new page; a touch beside a fork, an `munmap`, an `mprotect` | As in slice 2, now from Linux programs | Fake, Real: 4.11 |
| **24** | A copy to a program beside a sibling's `munmap` | EFAULT or the right bytes. Nothing goes into a page that has gone | Fake, Real: 4.11 |
| **25** | A signal to a process beside a new thread with another mask | The new one has its mask and is known in one hold | Fake: `a_signal_beside_a_new_thread` |
| **26** | A signal to a thread beside its end | It's the thread's, or ESRCH. It never goes to whoever gets the number next | Fake: `a_signal_beside_a_thread_that_goes` |
| **27** | A `vfork` child ends or begins its program beside a kill of the parent | The parent goes at once and is never woken into its program. The memory stays as long as the child has it | **Model:** `a_loan_and_a_kill`. Real: `lent` |
| **28** | Two threads of one process call `vfork` at once | Each wakes only for its own child | Fake: `two_lend_at_once` |
| **29** | A clock that is corrected beside somebody who reads it | Both numbers belong together | **Model:** `a_wall_in_two_halves` |
| **30** | A thread with `rseq` goes to another CPU as its page is missing | The number that it finds is that of the CPU that it's on | Real: `restarts` |
| **31** | One thread closes a descriptor, another's call has it, a third opens a file that gets its number | The call ends on the old one (S8) | Fake: `a_call_keeps_its_file_after_close_and_reuse` (on the fake CPU the close, reopen, and write order is forced every time) |
| **32** | A write to a full pipe beside a sibling's fork | The writer has the pipe's turn and waits for the list of mappings. The fork has the list and never wants a turn. So both go on | Fake: `a_write_to_a_full_pipe_beside_a_fork` (with the pipe's reader waiting too) |
| **33** | `fork` beside another thread's `exit_group` | The child is there before the end and goes with its container, or it never was. The one that forks hears of the end by asking | **Model:** `forks::a_siblings_end` |
| **34** | `fork` beside another thread's `execve` | The child lives on, or it never was. Nobody is alone while the one that forks is still there | **Model:** `forks::a_sibling_that_wants_to_be_alone` |
| **35** | `exit_group` beside another thread's `execve` | One of them has its way: the new program goes on alone, or the process ends with `exit_group`'s code | **Model:** `alone_beside_an_end` |

**Where `DESIGN.md:882`'s list is.** S2: rows 3, 7, 8, 9 and 4.9. S5 and N3: 12, 15, 16, and the scenarios with times that `carrick-sync` has. S6, S7, N7: 23, 24 and 4.11. S8: 31. S9: 27, 28 and 4.10. N5: 32. N8: 1 and 3. Of the rows in `lessons.md`: 11 is 4.4, 12 is 4.5 and `crowd`, 13 is 4.11, 18 and 19 are `ends`, 20 is `replaced`, 21 is 4.10. Row 10, every CPU in a program at once, is `touches` with as many threads as CPUs.

**How large the models are.** A whole exit takes the one lock dozens of times, mostly to give memory back, and `SLICE2.md`'s section 6 says that two of them side by side are too many orders to try. So these scenarios run `joins`, `end`, `narrow`, `retires` and the wait, and not all of a thread's way out, with two or three threads and a small limit on forced switches. The whole way is `ends`'s, on the fake CPU and for real.

### 5.1 Which locks are held together

New pairs, beside those of `SLICE2.md` 5.1. All go down the list, so the compiler agrees with each. A wake takes no lock under the bucket's: a thread that has been woken is queued once its waker holds no spinlock (`drain.rs:141`), and takes its own time out of the clock when it runs.

| Held | Taken under it | By whom | For what |
|---|---|---|---|
| `FamilyL` | `SignalsL` | a new thread, in the look that `commit` runs first | its place among the process's signals |
| `FamilyL` | `ContainerL`, and then `MembersL` | a new thread | is there room in the container, and may it still join? |
| `MembersL` | `CpuL` | whoever tells others to go | `hurry`, for each |
| `MembersL` | `NodeL` | the last thread, or the last but one | whoever waits for the end, or to be alone |
| `ObjectL` | `ObjectL` | a requeue | two buckets, in the order of their addresses (`Gate::hold_pair`) |
| `ObjectL` | – | a futex's look at the word | one load from the program's memory. It never brings a page |
| `LayoutL` | – | `Space::whose` | one look at the list. It's open again before the bucket |

**Four orders that would be wrong, and what is done instead:**

- *A bucket, then the list of mappings:* a page can't be brought under a spinlock. So the look is refused, the bucket is opened, the page comes, and there's a new look.
- *The list, then a wait:* the types forbid it. That's why the design's recipe doesn't build.
- *`MembersL`, then `FamilyL`:* a thread's number becomes free before it `retires`, and not in the same hold. In between it's a thread without a number, which nobody can find any more.
- *`SignalsL` of two processes:* never. A signal to a group goes from one to the next under `FamilyL`.

## 6. Where I'm least sure

1. **Whether one touch of a page is fast enough.** Everything about the demonstration's time hangs on it. All that I have is real Linux's number, a number from nested KVM that would be too slow, and a count of locks. That's why it's measured in the third step and not at the end.
2. **A Mac with four busy CPUs.** I have seen nothing there. A flush is one instruction there, but the one lock's line goes back and forth between CPUs of two kinds.
3. **Telling others in portions.** The argument in 4.3 is short, and it leans on "whoever is told leaves for certain". A wait that a kill doesn't end would break it for everybody. `wait_prompt` is one, and it's only for locks whose holders are quick. A thread that takes such a lock while it leaves must never wait for another that has to be told by it. I found no such pair, and I looked only at what exists today.
4. **The number of a process in the container.** Today it's the first thread's `ThreadId`. I think that nothing else uses it as "the first thread is still there", but the check in `audit.rs` does, and slice 2's drafts may have more.
5. **Who may change what on a lent stack.** A `vfork` child runs on its parent's stack. The parent's registers are safe in the kernel, but the child overwrites what is on the stack below. C libraries know that. I haven't tried a program that doesn't.
6. **`sort` in a small machine.** I ran it with 24 GiB. How it chooses its buffer without `-S` I know only from outside.
7. **The status of a process whose threads all ended by themselves.** It's the last one's. I wasn't sure that 6.12 says the same, and it does.
8. **How `gate.rs` takes a tree.** The list's code is small and well tested, and `queue_up` has two users with different wishes. If the tree makes the gate harder to read than it's worth, a list for each power of two of the distance does nearly as well, and moves a time at most a few times.
9. **Slice 3's plan is a draft too.** If shared memory of zeros or the first stack of 8 MiB come later, `sharedanonfutexfork` and `stackgrowmain` wait, and nothing else does.

**What I haven't looked at:** the soft CPUs, whose way of running several CPUs in one space is their own; the host's side of anything but the clock; Alpine's `sort`, which is another program without `--parallel`; what `perl`, `python` and Java want of threads.

## 7. The end of the slice

**Closed on 28 December 2026.** What showed it:

- **The demonstration ran 1,000 times on each host,** at `754a02d933`: on KVM on x86-64, and on an M4 with macOS 27. Each time the output was right, and nothing was left behind. Half of the sorts had 2 CPUs and half had 4, half read a file and half their input, and half ran beside busy threads (#5146).
- **`debian-sort`, `contended`, `contended-long` and `trees` take less than twice as long as in Docker,** on both hosts, with 2 and with 4 CPUs. The highest median is 1.63, for `trees` on the Mac with 2 CPUs.
- **The limit is four times, and there are three exceptions,** which the owner allowed. All three run eight programs at once on 8 CPUs, and wait most of the time for the kernel's one lock (4.14):

  | x86-64, 8 CPUs | Times Docker's median | With the lock split, not on `main` yet | Allowed |
  |---|---|---|---|
  | `bytes-8-alone`: single bytes, each program through a pipe of its own | 24 | 5.4 to 8.8 | 2026-12-27 |
  | `shells-8`: shells that start programs | 4.95 and 4.90 | 3.56 and 4.00 | 2026-12-28 |
  | `reads-8`: opens and reads small files | 4.82 and 4.94 | 3.54 and 3.52 | 2026-12-28 |

  The last two were measured in two rounds of 10 turns each. The tool gave no verdict on one of these four rounds with `main`'s kernel and on three of the four with the split, because others used the machine. **Slice 5 can't close before all three are under four times.** That is its first speed work.
- **10,000 threads of each kind of end left nothing behind** on both hosts.

**What a piece asked for, and nobody has run:**

| Piece | What | What has run |
|---|---|---|
| 4.3 | the toy personality with 1,000 threads that end in each way. There is no such test | Linux programs do it, with 10,000 threads |
| 4.13 | `restarts` a thousand times on the soft Arm CPU | 50 rounds there, with 2 and with 4 CPUs. A thousand passed on KVM and on a Mac |
| 4, question 6 | what a fork costs the other threads of a large program. Its program isn't written | `touches_beside`, which asks something else |
| 4.14 | `storm`, and `bytes-8-alone` on a Mac | both moved to slice 5 (4.14) |

**Run on the last day, on the M4, at `63ce51eab3`:** 100,000 times `execve` beside a crowd (4.9), 10,000 threads that end while they use `rseq` (4.16), and all programs of this slice beside a container that ends (4.16). All passed.

**What moved to slice 5** stands at the end of this section. **Two things had moved there and came early:** choosing the CPUs of another thread or process (#5363), and how long ended children have worked (#5366).

This is what it had to show. It closes when

- the demonstration has run 1,000 times on both hosts, with 2 and with 4 CPUs,
- all 36 programs and ours say what their records say, with an `UnknownCall` count of 0. Four of the 36 had moved to slice 5: `schedaffinitysibling`, `schedaffinitythreads`, `waitidcputime` and `forkcowwaitoutput` (owner, 2026-12-27). So had the cases of our own programs that need the same two features, such as `sched_setaffinity-others` and `rseq-moved`. All of these run already,
- the exact counts of 4.16 hold,
- the demonstration, `contended` and `trees` are compared with Docker. Twice Docker's time is the goal. One that takes between two and four times as long goes on the list with its number, and more than four times keeps the slice open (CHARTER.md, point 12),
- every scenario of section 5 passes in every order, and each planted mistake is found by the test that it names,
- 10,000 threads of each kind of end leave nothing behind,
- no row of 3.4 is open, but for N1, which moved to slice 5 (#4980),
- 4.14's table is filled in, and the lock is split or the numbers say why not. **Met by an exception** (owner, 2026-12-27): the numbers say split, `bytes-8-alone` takes more than four times as long as in Docker, and this slice may close all the same. Of the runs that 4.14 asks for, `storm` and the Mac's row of `bytes-8-alone` come in slice 5, and bare KVM isn't needed. `shells-8` and `reads-8` are allowed too (owner, 2026-12-28),
- and `docs/linux.md` says what isn't written: `epoll` and so Go, what is missing of handlers and so `pthread_cancel`, mutexes with priorities, a wall clock that is set during a sleep, equal shares for everybody.

**Stop and call the architect** if a wait is needed that `Gate` doesn't have; if telling threads in portions needs a second mechanism; if splitting a lock changes a caller outside `carrick-sync` and the scheduler; or if one touch of a page is still too slow after 4.11's three remedies.

**What it leaves for the next ones.** Slice 5 gets `bytes-8-alone` as its first speed work (4.14), `epoll`, the rest of handlers, timers for processor time and with them `RLIMIT_CPU` and a sleep by that clock (N17), who ends when memory runs out (N1, #4980), the flags of `clone` for a process that are still missing (#5247), Go's allocator as a timed program, and another look at the vDSO. Slice 6 gets `sort` with files of its own. Slice 7 puts users into each thread, and makes `RLIMIT_NPROC` count.

## Handed over from slice 3

- `futex(FUTEX_WAKE)` answers 0 since 3.6, because nobody can wait yet. The first operation that waits (`FUTEX_WAIT` and the rest) has to replace it; a test turns red as soon as one can.
- `/proc/1/stat` field 35 must not be 0 for a process that sleeps, or `regroup` and `another` hang.
