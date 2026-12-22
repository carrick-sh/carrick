# Carrick next: adversarial review of the design

Written 2026-12-22 against `DESIGN.md` (16:49), its five appendices, the charter at `origin/next`, the hand-offs, and issues #4395, #4397, #4398 and #4400 as they stood. Read-only: nothing was built or run. I read no copyleft source. Claims about Linux come from man pages, public changelogs and mailing-list text; claims about hardware come from architecture manuals and public boot logs.

## Verdict

**Build it after changes.** The centre of the design holds: one owner, one word per thread that decides how a wait ends, the changer granting the waiter, page tables as a cache, requests owned by objects. I tried hard to lose a wake in `Gate::wait`, to deadlock the six traces against the rank table, and to break the x86 flush protocol and the reply ring, and I couldn't.

What doesn't hold is the layer of claims around that centre:

- **Three things are wrong as written** and must change before the interface pull request: releasing anything from `Drop` can't obey the lock order (F1), Apple silicon has 256 address-space ids, not 65,535 (F2), and "allocation can always fail" has no mechanism in the crates that forbid `unsafe` (F3).
- **The plan undercounts.** The Linux personality is sized at 11,600 lines for everything from signal frames to terminals to `apt-get`. I think it is three to five times that. Soft CPUs are 45% of all code and the least proven part, and #4397 already says the x86 engine is wrong on seven rows.
- **Two structural costs are waved at, not designed:** one spinlock per address space for every user copy, and strict hand-over on every contended lock.

None of this needs a rethink. All of it is cheaper to fix on paper this week than in slice 4.

**How sure I am, overall:** high on F1, F2, S1, S3, S4 and the size argument; medium on S2, S5 and the performance findings, which need the measurements I list in section 9.

---

## 1. Fatal: the design text must change

### F1. A release from `Drop` can't obey RANK, and half the design releases from `Drop`

**Evidence.** `core.md` 5.1: `At<L>` is the only way to take a lock, "only the sync crate can make one", and every `with` takes `at: &mut At<H>`. `Drop::drop` has no parameters. Yet the design releases by dropping:

- `Permit`: "Dropping it grants the next waiter" (DESIGN 4.8).
- `OldSpace`: "drop `OldSpace`, which frees a vfork parent" (trace 3).
- `Loan`, the sleeping `Mutex` and `RwMutex` (a release "hands the lock to the next in line", which is a `with` on a gate), and the pipe's "no other reader is copying" claim when `?` unwinds out of `Transfer::run`.
- `core.md` 2.4: "Everything finite is a gate ... Giving one back is a `with`."

A `with` needs an `At`. `Drop` has none. So one of three things is true, and the design doesn't say which:

1. `Drop` mints a token with `unsafe`. Then RANK is not "held by a type": every drop site is an unchecked lock acquisition.
2. `Drop` defers to the graveyard. Then a grant waits for the next drain point.
3. There are no guards, and every release is an explicit call that takes `at`. Then "can't be dropped" is a run-time `bug!()`, and every `?` between take and release stops the machine.

**Concrete failure under (1).** DESIGN trace 2, step 2: "mark the slots Filling in one hold ... If another thread got there first, drop the permit."

1. T1 on CPU 0 is inside `object.pages.with(..)`, holding `PagesL` (75). It sees `Filling` and drops its `Permit` there, which is the natural place.
2. `Permit::drop` takes the tree's slot gate (`ObjectL`, 60) to grant the next waiter. That is 75 then 60. It compiles.
3. CPU 1 is in `HostPort::drain`. `InFlight::Fill::complete` returns its permit through the slot gate (60) and settles pages under `PagesL` (75), in whichever nesting the author found convenient. If it is 60 then 75, the two CPUs deadlock.

No compile-fail test catches it, because the test would have to be written against `Drop`.

**Concrete failure under (2).** T drops a permit, then sleeps in `wait`. The graveyard drains "before returning to user mode, during a thread's exit, in `breathe()` ... and when idle". None of those is "before this thread switches away". The permit sits there while other threads wait for it, until whoever runs next on that CPU reaches a drain point. That is the bug `core.md` quotes from #4378: "a returned record sat unused until the next fork swept it up".

**Smallest fix.** Decide in the interface pull request, and write it as RANK's second sentence:

- No type that releases a gate implements a releasing `Drop`. Release is `fn release(self, at: &mut At<H>)`.
- Scoped use is closure-shaped (`with_permit(at, |p, at| ..)`), so `?` can't skip the release.
- `Drop` on such a type is `bug!()` in test builds only. In product builds it queues to the graveyard, and **the graveyard is drained before every switch away**, not only at the four places listed.

This also answers which context runs graveyard destructors that "may sleep" when the CPU is idle and has no thread (see M9).

**Confidence: high.** This is Rust, not opinion.

### F2. Apple silicon has 256 address-space ids. "For life, no rollover" caps the Mac at 255 live processes

**Evidence.** `machine.md` 3: "arm64 has 65,535 address-space ids. A space takes one for its whole life ... There's no rollover scheme." Section 11 rejects rollover: "65,535 is plenty, and rollover adds a race." `core.md` 13: "EAGAIN only if 65,535 are alive."

Sixteen-bit ids are optional in ARMv8 (`ID_AA64MMFR0_EL1.ASIDBits`). Linux boot logs from M1 machines print "ASID allocator initialised with 256 entries" (three separate public captures, Mac mini and MacBook Air). A guest under Hypervisor.framework reads the hardware's own id register for this field, as far as I know. HVF is the only arm64 hardware lane the design has.

**What falls.** On the Mac, the 256th live address space makes `fork` wait or answer EAGAIN. Slice 2's own demonstration is "a C program forks a storm of children". `make -j`, a test runner, or four containers on one machine also get there. Native Linux on the same hardware doesn't, because it rolls ids over.

**Smallest fix.** Pick one now; both are private to the arm64 leaf behind `Arch::Root`:

- **No ids at first.** One id for all user spaces, and `activate` does a local full flush. It is correct by inspection, and matches what the x86 leaf already does ("I use no tag at first").
- **Generation rollover**, about 150 lines, added later with a model. It can't be avoided for speed in the end.

Either way, delete "fork waits while dead spaces are being cleared" from `core.md` 13, and have #4400's bare guest print `ID_AA64MMFR0_EL1` and `CTR_EL0` on the Mac so this is measured.

**Confidence: high** on the hardware; **medium-high** that HVF shows the guest the same field. Ten minutes on the m4 settles it.

### F3. "Allocation can always fail" has no mechanism where most allocation happens

**Evidence.** `core.md` 2.4: "Allocation can always fail. `Ref::new` returns `Result<_, NoMemory>`." Section 6.5: on shortage the core "picks a victim and waits, killably". But `carrick-files`, `carrick-net` and `carrick-guest-linux` forbid `unsafe` (DESIGN 2), and they hold the descriptor tables, pid tables, directory caches, epoll sets and socket queues. `core.md` 3.4 says `poll` uses "a heap-allocated set".

In `no_std` Rust with `alloc`, `Vec::push`, `Box::new`, `BTreeMap::insert` and `String` call `handle_alloc_error` on failure, which is a panic, and "an ordinary Rust panic stops the machine" (`core.md` 2.5). `BTreeMap` has no fallible insert on stable Rust at all. Nor is there a rule, typed or tested, against allocating inside a gate closure, where the thread holds a spinlock and can neither wait for memory nor let the victim run.

**What falls.** One container that fills memory stops the machine and every other container in it. Slice 5's "out-of-memory victim" and N6 can pass only for allocations that go through `Ref::new` and the page allocator. The first `Vec` that grows under pressure ends the run.

**Smallest fix.**

1. A small `carrick-mem::collections`: a fallible vector, map and list, each returning `Result<_, NoMemory>`. About 600 to 900 lines, not in the budget.
2. Deny `alloc::{vec, boxed, collections, string}` in the three safe crates with `clippy::disallowed_types`. That is an existing lint, not a source-text check.
3. A typed rule: a gate closure gets no allocator. Make the fallible constructors take `&mut At<H: MaySleep>`, which a spin level can't supply.
4. Add the allocator to "not yet" injection for *every* allocation, not only frames.

**Confidence: high** on the Rust facts; **medium** on how often it bites before slice 5.

---

## 2. Serious: fix before the slice it touches

### S1. Fork restarts on *any* pending signal, so a periodic signal can starve it for ever (slice 2 rule, bites in slice 5)

**Evidence.** `core.md` 7.4: commit under `FamilyL` goes ahead only if the caller has no "signal to take"; otherwise "drop it, and restart the call". `Space::duplicate` runs before that, with the layout lock held, and costs time in proportion to resident pages.

**Interleaving.** P has 2 GiB resident and `setitimer(ITIMER_PROF, 1 ms)` with a handler (any profiler, or a test harness with a watchdog tick).

1. `sys_fork` → `Space::duplicate`: lower entries, `Shootdown::run`, clone about 500,000 page references. Say 8 ms.
2. Under `FamilyL`: a SIGPROF arrived at 1 ms. "Has a signal to take" → drop `ForkReady`, return to run the handler, restart.
3. Go to 1. Each restart "follows a wait that finished", so NOT-YET's counter ticks and the call never returns.

Linux had exactly this and fixed it in 4.20. The changelog for "signal: Don't restart fork when signals come in" says a periodic signal "can cause fork to continually restart preventing an application from making progress", and that fork only has to restart for a signal *sent to several processes*, so that it is delivered either before the fork to the parent or after it to both.

**Smallest fix.** The sender that walks a group, or `kill(-1)`, sets a "fork must restart" mark on each member under `FamilyL`. Fork's commit checks that mark and `KILL`, not "any signal". About 20 lines, and it is the documented Linux behaviour. Put a 1 ms `ITIMER_PROF` beside the fork storm in rung 2.

**Confidence: high.**

### S2. `publish_code(frame)` through the direct window can leave stale instructions on Apple cores (slice 3, arm64)

**Evidence.** `machine.md` 3: "`publish_code` is the only cache maintenance in the kernel", it takes a `Frame`, and the kernel reaches frames through the direct window. M1 boot logs print "Detected VIPT I-cache" on every core. On a virtually indexed instruction cache, invalidation by address is only guaranteed for the address given. The user executes the frame at a different virtual address from the direct window's, so the cache sets may differ. Linux on arm64 invalidates the whole instruction cache in this case instead of a range.

**Failure.** Frame F held code for process A at user address X. A exits, F is reused for process B's code and mapped at an address that indexes the same sets as X. `publish_code(F)` invalidated the direct-window alias only. B fetches A's old instructions. This is the #4243 symptom ("a sibling ran stale code"), now in a fork-and-exec loop, on the Mac only, and never on the soft CPU or on x86.

**Smallest fix.** In the arm64 leaf: read `CTR_EL0` at boot. If the cache isn't physically indexed (or `DIC` isn't set), `publish_code` does `IC IALLUIS`. Add a ladder program: map, run, unmap, remap different code at a colliding address, 100,000 times across two CPUs.

**Confidence: medium.** The cache type is from public logs; whether the collision shows in practice depends on way size against a 4 KiB guest page. It is cheap to make moot.

### S3. There is a second kind of waiter, and it has no contract

**Evidence.** GATE says "one way to sleep". But the design leans on *observers*: non-thread nodes that run from `settle` or from `drain`.

- `epoll`: "a node whose target is an observer, not a thread" (`core.md` 3.4).
- POSIX timers: "an observer that runs after the CPU's lock is released".
- Streams: `drain` → `stream.out.with(room is back)` → "the same permit starts the next `Send`" (trace 1). This is in **slice 1**.
- Exit reports: "the report waits on the streams" (`core.md` 13, K7), while `LastOut` has no `wait`. So something that isn't a thread waits for the drain and then needs a control slot.
- Write-back, the page cleaner, closing host files on "the tree's next free slot", `Accept` restarts.

Each is a small state machine driven by completions: the hand-written continuations `core.md` 4 rejected, back for everything asynchronous. I found no statement of what an observer may lock, whether it may allocate, what owns it, how it is removed against a concurrent `settle`, or whether the idle audit checks it. The audit's first check is about `Parked` threads only.

**Failure.** The old class D bug ("the event happened, the sleeper never heard") moves here. Example: an exit report observer needs one of the two control slots; both are busy; it can't wait. Unless it enrols as an observer on the slot gate *and* that gate's `settle` knows how to run it, `Report::Exited` is never sent and `Running::wait` hangs with every thread gone. The idle audit says "all asleep, nothing coming" with no thread to name.

**Smallest fix.** One page and one trait in `carrick-sync`, in the interface pull request:

- `Observer::fire(&self, at: &mut At<L>)`: runs under the gate's lock, may take only later levels, never allocates, never waits.
- An observer is owned by the object that enrolled it and is unlinked under the same lock.
- The idle audit walks observers as well as threads: none enrolled on a gate that is ready for it.
- Loom's seeded mistakes include "observer skipped by `settle`" and "observer fired twice".

**Confidence: high** that the contract is missing; **medium** on which observer fails first.

### S4. The Linux personality is sized three to five times too small, and nobody has counted what the proof needs

**Evidence.** DESIGN 2: `carrick-guest-linux` 11,600 lines, `carrick-linux-abi` 1,900, `files` 3,200, `net` 1,800. That is 18,500 lines for everything a Debian image, `apt-get install git gcc`, a compile and a 30-minute threaded stress can see:

- signals in full (frames on two CPU types, alternate stacks, `siginfo`, restart rules, job control, an arm64 return trampoline page, since arm64 C libraries set no restorer);
- a terminal line discipline and pty pair; `/proc` and `/dev`;
- `poll`, `select`, `epoll`, eventfd, timerfd, signalfd;
- futexes with requeue and robust lists; POSIX and interval timers;
- about 70 file calls with their `at` variants, record locks and `flock`; an overlay with copy-up, whiteouts and hard links;
- credentials (apt drops to `_apt`); an ELF loader with interpreters and `#!`;
- 30 socket calls with options; DNS; seven namespace kinds as objects.

Comparable small kernels that run less than this are 15,000 lines and up; the ones that run a package manager are over 100,000. The old tree is no calibration at all (its Linux crate alone is 7.8 MB of source), but it is a warning about where lines go.

The plan's guard is a tripwire: "the count of unwritten calls ... grows for two weeks". That measures the miss after it happens.

**Smallest fix.** Before slice 1 closes, run the proof's own workloads on native Linux under `strace -f` and collect: calls, `ioctl` and `fcntl` commands, socket options, `/proc` and `/dev` paths, `mmap` and `clone` flag sets. One afternoon. Size slices 6 and 7 from that list, and publish the number. My guess is 35,000 to 60,000 lines for the Linux side, which makes the first proof 70,000 to 90,000 new lines, not 42,000.

**Confidence: high** that it is well under; **medium** on the multiple.

### S5. One spinlock per address space carries every user copy, and it is a plain test-and-set lock on virtual CPUs (decide before slice 2)

**Evidence.** DESIGN 6.1: held copies are "the only path". `core.md` 6.4: "For each page, take `TablesL` ... copy up to 4 KiB in that hold." 5.2: spinlocks are "plain test-and-set". So every `read`, `write`, `recv`, `stat`, `futex` and signal frame of every thread in a process takes one lock per page, and holds it across a software table walk and a copy.

**Structure, not tuning.**

- Eight threads of one process streaming data can't copy faster than one. The design's own threshold ("four threads copy under three times as fast as one") will trip on the first run, because the hold *is* the copy.
- If the host deschedules the virtual CPU that holds `TablesL`, every other thread of that process that enters a copy spins for a host time slice.
- The fix the design names, a lock per page-table page, needs table pages to live until the space dies. That is a lifetime rule for `Tables`, cheap now and a rewrite later.

**Smallest fix.** Adopt "table pages are freed only when the space dies" in slice 1, so the split stays private to one file. Run the 1, 4 and 8-thread copy measurement **before** the interface freezes `Arch` without its four copy functions. If held copies lose, the alternative (hardware copy first, held copy on a fault) needs those functions and a recovery table back.

**Confidence: medium-high.** The arithmetic is sure; how much real programs care needs the measurement.

### S6. Strict hand-over on every contended lock is a convoy by construction (slice 4)

**Evidence.** `core.md` 5.2: sleeping locks are FIFO gates, "a release hands the lock to the next in line". 6.6: the layout lock is "first come, first served". 3.5: a pipe is ready for one reader when "no other reader is copying", and the grant names a sleeping thread.

**Failure.** A granted thread owns the resource from the moment of the grant, but runs only after a wake (2 µs to a running CPU, 6 to 10 µs to a sleeping one, `machine.md` 2), or after a 3 ms slice if its CPU is busy, since the kernel isn't preempted. Meanwhile running threads that want the same lock must sleep. Throughput on a contended lock becomes one hand-over per wake latency.

Where it lands: the layout lock in Go, Node and Java (many threads faulting while others `mmap`, `munmap` and `madvise`; once one writer queues, every later reader sleeps behind it); the make jobserver pipe; a pre-fork `accept`. Linux hit this on its own address-space lock and added spinning and barging to escape.

The design lists it as risk 3 with "let internal locks spin briefly first". That helps the waiter, not the grant: the lock still belongs to someone who isn't running.

**Smallest fix.** Allow a *prompt* gate to say "the first arrival that finds it free takes it; hand over only to a waiter that has waited longer than N µs". That is one `const` on `State` beside `FIFO`, and it keeps the starvation bound. Measure the layout lock under a Go allocation benchmark in slice 4, not a toy pipe.

**Confidence: medium.** Known pattern; size unmeasured here.

### S7. The scratch layer has no quota, so a full disk becomes an out-of-memory kill that frees nothing (slice 6)

**Evidence.** DESIGN slice 6: "Scratch lives in guest RAM and must fit there." `core.md` 10.3: the victim is "the container furthest over its limit, then its biggest process by private pages". Scratch pages belong to no process.

**Failure.** `apt-get install git gcc` unpacks about 300 MB and downloads about 70 MB into scratch. With the default 1 GiB (`host.md` 1.3) and a compiler running, a `write` to scratch finds memory short. The core kills the biggest process. Scratch stays. It kills the next. The writer finally waits "killably, for pages to come free", which never happens: a hang with every bystander dead. Linux would have answered ENOSPC to the writer. Before that, `apt` checks free space with `statfs`, and the design doesn't say what scratch reports.

**Smallest fix.** Scratch has a byte limit per container (already in `host.md` 5.4's list), enforced as ENOSPC in `carrick-files`, counted toward the container, and reported by `Usage`. State the RAM the second half of the proof needs; I'd guess 2 GiB.

**Confidence: high.**

### S8. The soft CPUs are 45% of the code, required by the charter, and measured wrong today

**Evidence.** DESIGN 2: 4,900 new and 28,839 imported lines of 74,000. #4397, first result: the unmodified x86 engine runs stale code in three shapes, loses locked updates that cross a page, and hangs a page-crossing `XCHG` lock in 8 of 8 runs. #4398 has no result. arm64 has never run two CPUs. Speed today is 15 to 105 times native through the old stack (`reuse.md` 2.1); the "about 5.5 times" target is, in `machine.md`'s words, "arithmetic, not evidence".

**Where the plan fools itself.** The nightly rule is "any failure stops the line", on 30 minutes of stress per backend. Slices 3 to 5 each add a soft lane. From slice 3 on, the line stops for engine bugs that say nothing about the kernel. DESIGN 10.1 and 10.2 ask the owner to allow soft to lag, which is right, but slices 3 to 5 still list soft lanes in "must pass".

**Smallest fix.** For the first proof, soft means **taking turns on one host thread, with a seed**. The guest still has several CPUs, so the kernel's races are still exercised, and it is the race finder `lessons.md` rates highest. Parallel soft becomes a separate track with its own exit test (#4397's table clean) and joins the nightly only then. See the charter section.

**Confidence: high.**

### S9. An exiting thread can wait for the host or for memory, in a context that promises it can't

**Evidence.** `core.md` 7.2: `ThreadRole::ending` does "things that need user memory (clear the tid word and wake its futex, robust list)". The `Exiting` handle "offers prompt locks, committed waits and user memory, but no `wait` ... can't wait for something that may never happen", and `KILL` "no longer ends its waits". But `Transfer::run` is `H: MayWaitForever`: it can wait for a `Busy` slot, for memory, and for a host fill. 2.4 covers one case: clearing the tid word "gives up if there is none".

**Two failures.**

1. *Silent hang.* A threaded program forks, so every private page is lowered. Thread B exits. Clearing its tid word needs a copy-on-write page. Memory is short, so the kernel "gives up". The word is never cleared, the futex is never woken, and `pthread_join(B)` sleeps for ever. Nothing reports it.
2. *Unkillable.* A robust mutex lives in a shared file mapping (LMDB does this). At exit the kernel walks the list, the page was reclaimed, the fill goes to a folder that doesn't answer. The thread is a member until `leave`, `KILL` is already spent, and the process can't be reaped. This is the same end state as charter decision 10, but for a read.

**Smallest fix.** Say it plainly: `Exiting` user-memory access may wait for memory (the victim logic already exists) and never gives up; a host fill in `Exiting` is a kill-only wait that the exit simply abandons, skipping the rest of the robust list, as Linux does on a fault. Add a rung-6 program for (1) with injection.

**Confidence: high** on (1) by the design's own words; **medium** on (2) being reachable before slice 8.

### S10. Guest RAM and an embedder that forks

**Evidence.** `machine.md` 1 and 6: `create` is "one `mmap`", grown "by being touched". The embedder is an ordinary process (`host.md` 1.4), and ordinary processes call `fork` (every `std::process::Command`, every Python host).

**Failure.** If guest RAM is a private anonymous mapping, the embedder's `fork` write-protects all of it. Every guest page written afterwards takes a host fault and, while the child lives, a copy; on KVM the stage-2 tables for the whole range are dropped and rebuilt. With 8 GiB of guest RAM that is a visible stall on every spawn, and the child holds a snapshot of the guest. Other monitors avoid this with a shared mapping or by marking the range "don't inherit".

**Smallest fix.** One line in `Backend::create`'s contract: RAM is shared-mapped or excluded from `fork` (`MADV_DONTFORK`; `minherit(VM_INHERIT_NONE)` on a Mac). Add "embedder spawns a child 1,000 times while the guest runs" to the "library changed nothing" test.

**Confidence: high** that the hazard is real; I don't know what was intended, because the design doesn't say.

### S11. DNS fails on most Linux hosts as designed (slice 7)

**Evidence.** `host.md` 4.1: "guests send DNS to the servers from `resolvers()`", and routing "picks `Inside` for any address held by a namespace on the same network". On a host using systemd-resolved (Ubuntu, and the hosted CI runners), the resolver is `127.0.0.53`. In the guest that is loopback, so it routes `Inside` and nobody answers.

**Smallest fix.** The guest sees a made-up resolver address; `Outside` maps it to whatever `Net::resolvers` returned. Twenty lines, and row 29 fails on CI without it. While there: glibc's resolver first asks a netlink socket which address families exist, then sorts candidates by connecting UDP sockets and reading back the local address. `Net::datagram` plus `getsockname` must give plausible answers, or name lookup picks IPv6 on a host that has none.

**Confidence: high.**

---

## 3. Minor

| # | Finding | Evidence and failure | Fix | Sure? |
|---|---|---|---|---|
| M1 | `Posted::OnCpu(cpu)` is an obligation the caller can drop | `core.md` 3.3: "the caller wakes that CPU". `Runnable` can't be dropped; this can. A signal to a thread that computes without system calls (S7's T1) is then never delivered. It contradicts "no code sends wake-ups" | Return a token as strict as `Runnable`, or pass a waker into `post` | high |
| M2 | The futex check is "repair and try again", which 6.4 forbids for copies | `core.md` 6.4: `peek_u32` "reads only if the entry is present. Otherwise the caller lets go, faults the page in and starts again." Nothing holds the page between the two, so nothing bounds the tries: the argument used against `machine.md`'s K5 | Take the page reference in `resolve` and peek through it under the bucket lock | high |
| M3 | "Busy can't be expressed" is rhetoric | `try_now` returns `Option`. `.ok_or(EAGAIN)` and `.unwrap()` both compile. Injection covers `wait`, `Transfer` and the allocator, not `try_now` | Inject `None` at every `try_now`; non-blocking calls are its only legitimate users | high |
| M4 | Tokens that "can't be dropped" are run-time checks that stop the machine | `Shootdown`, `Runnable`, `Loan`, `StopComplete`, `ForkReady`: Rust has no linear types. A `?` between making and spending one is a `bug!()`, and SHOOT's "held by type" is really "held by a panic". `mem::forget` on a `Shootdown` leaks pages silently | Make each producer closure-shaped where possible; count the rest and test every early return | high |
| M5 | "A pause was to stop time, which no backend offers" is wrong | HVF has `hv_vcpu_set_vtimer_offset`; KVM has a TSC offset on x86 and a counter offset on arm64 (`machine.md` 1 lists it). The time-page offset still works, but armed hardware deadlines are in raw counter ticks and all fire at once on resume | Either use the backends' offset, or re-arm every CPU's alarm on resume. Say which | high |
| M6 | `Phase` table has a hole | `core.md` 7.1: `retire` with "nobody else active" is defined for Open and Ending. A lone thread killed while Narrowing (NT's terminate-thread, which the same section allows) has no row | Add the row: Narrowing → Ending | high |
| M7 | A wake can be as late as the host scheduler | `machine.md` 3: `wake` does `fetch_or`, then sends the interrupt only if the word was zero. If the host deschedules the first waker between the two, later wakers see non-zero and send nothing; the sleeper waits for the first waker's host thread | Accept and measure, or have the second waker send too when the target is asleep | medium |
| M8 | `ready` may only look at its own state, and Linux has waits that don't | `waitpid(-pgid)`: the child's group lives under `FamilyL`, not in the parent's child gate. `setpgid` must then do a `with` on the parent's gate. The idle audit finds a miss only if a test does it | List every `State` whose `ready` reads data another lock changes; one test each | medium |
| M9 | Nobody says what context runs `drain`, the graveyard and timers when the CPU is idle | `drain<H: MaySleep>`, destructors that "may sleep", and "no worker threads in the kernel" can't all be true on an idle CPU with no thread | Destructors never sleep (the design already avoids host waits there); say so and drop "may sleep" | high |
| M10 | `Broken` ends "as far as the state it was found in" | Where a contradiction is *found* isn't where the damage is. Safe code in `files` can write wrong bytes into a page every container shares, and the rule ends one process | Until there is evidence, every `Broken` stops the machine. Simpler, and it removes a judgement call | medium |
| M11 | `Racy` fixes the reference problem, not the data race | Copying bytes another CPU is writing with `ptr::copy` is still a race in Rust's model | Implement `copy_to`, `copy_from` and `move_to` in assembly, or with volatile accesses. Say so in `carrick-wire` | medium |
| M12 | `kill()` then `wait()` can hang on undrained output | `host.md` 5.3: exit is reported "only after the host has accepted all output". An embedder with `Stdio::piped()` that kills, then waits, then reads, deadlocks against itself | A kill discards undelivered output, or exit and "output complete" are two events | high |
| M13 | 128 host descriptors on a Mac | `host.md` 5.4: "at most half the process's soft limit, which is only 256 by default on macOS", and a shared-tree node "keeps its descriptor" while open, mapped or a working directory | Document that embedders must raise the limit; the CLI raises its own | high |
| M14 | Owner data on links and special files | Linux refuses user extended attributes on symbolic links and device nodes (xattr(7)). `Tree::dir` has nowhere to keep a link's owner on a Linux host | A sidecar record per directory, or accept the mount's default and say so | high |
| M15 | "File's last change" must mean change time, not modify time | `tar`, `rsync -t` and `cp -p` restore modify times. DESIGN 6.2 item 12 then trusts a stale page for ever | `Attr.changed`, and require it of custom `Fs` implementations | high |
| M16 | `Machine::run` "returns once it has loaded" and can't be cancelled | The load runs on the new thread and may wait for a folder. There is no handle to kill until `run` returns | Return `Running` at admit; expose "loaded" as a state | high |
| M17 | Fronts and `mprotect` | Go and glibc split mappings constantly. The design doesn't say whether a split shares or splits the `Front`. Splitting changes futex keys under sleeping waiters (lost wake); sharing needs fork to clone each front once, not per mapping (page counts never return to one, so every later write copies) | Fronts are never split; mappings carry an offset into a shared front; private futexes key on space and address | medium |
| M18 | Zero-exit claims hide host-kernel exits | `machine.md` 2 counts exits "to the monitor". With x2APIC and no hardware interrupt virtualization, each wake or flush is two or three exits to the host kernel; on nested KVM (the CI lane) that is 30 to 80 µs by `machine.md`'s own figure | Count them with the host's own counters in the perf loop, so the numbers aren't a surprise | medium |
| M19 | Loom can't carry the two protocols that need it most | The reply ring and the x86 flush both depend on store-then-fence-then-load across two words. Loom's model of that is partial, and it can't run the leaf's assembly. `machine.md` 9 asks for the old checker's explorer; DESIGN 2 drops it | Keep the small explorer for exactly these two, or accept a hand-written model and say it can drift | medium |
| M20 | Copy-up under an existing mapping | A process maps a lower-layer file; another opens it for writing; copy-up makes a new node and `MemObject`. The first mapping no longer sees writes. Linux's overlay has this wart; ours needn't, but the design doesn't choose | Decide: move the `MemObject` to the upper node on copy-up | medium |

---

## 4. The eight walks: what isn't there

| Program | Gets through on paper? | Missing or unstated |
|---|---|---|
| `bash -c 'yes \| head -1'` | Yes, by slice 5 (bash installs a SIGCHLD handler; `sh` works in slice 3) | What `fstat` says a `Stream` is, which decides the C library's buffering. Whether a host stream that reports "closed" raises SIGPIPE in the guest |
| `apt-get install` with maintainer scripts | Only with S4, S7 and S11 fixed | Scratch quota and `statfs`; credentials and `setgroups` for `_apt`; record locks and `flock`; `/dev/ptmx` when stdout is a terminal; `/proc/self/fd` (or a correct `close_range`); `clone3` must answer ENOSYS exactly; overlay directory rename; time must be right for signature validity |
| Go, thousands of goroutines, network polling | Not before slice 7. Design holds | Edge-triggered `epoll` semantics for observers (S3); eventfd; S6 on the layout lock; a signal to a running thread is one interrupt each 10 ms per busy thread; no vDSO, so every clock read is a system call (fine at 42 ns, but say so) |
| Node server | Same as Go | `/proc/self/maps` early (stack bounds); big `PROT_NONE` reservations; `madvise` at volume; `Net::listen` exists but nothing lets an embedder publish a port after start |
| Python `subprocess` with threads | Yes, slice 5 (S9 scenario is designed) | S1 if anything ticks a timer; `/proc/self/fd` |
| `git clone` over HTTPS | Slice 7, with S11 | IPv6 answer when the host has none; `getsockname` on an outside socket; clone into RAM must fit (S7) |
| Map a file, then truncate it | Yes. I checked this hard: because tables are a cache, the sweep can use a stale list of mappings safely | The file's size must be readable under `PagesL` (a fault holds `LayoutL` and can't take `SizeL`). Not stated. M20 |
| Container killed while writing | To scratch or stdout: yes. To a host folder: waits, by charter decision 10 | **No way for the embedder to give up on a folder.** Add `Tree::abandon()`: it answers every request in flight with an error and retires the tree, which ends `wait_committed` without a cancel verb. Also M12 |

**What an embedder needs and doesn't get** (DESIGN 4.9, against `host.md` 1.2): send a named signal; resize a terminal; publish a port later; usage and events (out-of-memory kill, counts of unwritten calls); a timeout or cancel on `run`; `Tree::abandon`; a graceful answer when the host can't back guest RAM (today the host kernel kills the embedder); and, on a Mac, a second machine, which means a helper-process launcher the library doesn't offer although its own security note says "use two machines". Guest RAM also stays at its high-water mark until shutdown.

---

## 5. Side by side: is the core neutral?

**Mostly, and where it isn't, it is Linux-shaped, not NT-shaped.**

**Linux in the core or the wire:**

- `duplicate`, `narrow`, `Sole`, `commit_space`, `reopen`, `OldSpace`, `Loan` and the whole front-and-back page model exist for fork, exec and vfork. NT uses none of them. "The core has no fork" is true of the word only.
- `carrick-wire::Name` is "1 to 255 bytes". NT names are 255 UTF-16 units, up to 765 bytes as WTF-8. A neutral wire type has an ext4 limit in it.
- `Launch.stdio: [_; 3]`, one-level `Container` (jobs and cgroups both nest), and `Attr.runnable`.
- The toy personality has three calls. It proves that a second trait object links. It doesn't prove neutrality, and the plan leans on it as if it did.

**What real NT would force, and whether it breaks slice-1 work:**

| NT needs | Verdict |
|---|---|
| Suspend a thread that is waiting (every .NET collection, Go on Windows) | **Works, but not as `core.md` 10.5 fears.** NT never grants to a suspended thread: the wait is abandoned and restarted. So suspend must be an alert that every NT user wait accepts. The seven personality bits allow it. Reserve the meaning now |
| Wait for all | Inexact, as admitted. It needs wake-and-look-again, the model 3.7 rejected, for this one call. No core change |
| Overlapped I/O | Fits without pinned pages: the object holds the request as an observer and completes it in the thread's context through `attention`. Depends on S3 |
| The shared user data page (time fields every program reads without a call) | Needs a periodic kernel update of a page mapped in every NT process. "A lone thread gets no timer interrupts" loses a little. No redesign |
| 32-bit programs on x86-64 | **Forces the x86 leaf to change.** `Regs` "can't describe" a code segment and exit "writes constants" (`machine.md` 3). WoW64 switches segments in user mode and needs per-thread descriptor entries. Either rule 32-bit NT out in the charter, or give `Regs` a two-valued mode now |
| Case-insensitive names | A full listing per component on shared trees, which may not be cached (decision 11). Slow by structure on Linux hosts |
| Sections for images | Fits: a derived `MemObject` kept as NT's record on the node |
| Strict priorities, nested jobs | Not kept, as admitted |

Nothing here breaks the word, the gate or the page rule. The honest summary is: **the core is the Linux core with the errno numbers taken out, plus a seam that NT can probably use.** That is a fine place to be. It isn't what "checked against its needs on paper" suggests.

---

## 6. Where it is slow by structure

1. **Shared folders: one host round trip per call, for ever.** `host.md` 3.4: one `Walk` per lookup, "one `Read` per call, no read-ahead". At the design's own 8 to 15 µs, a compiler reading headers in 4 KiB pieces, `git status`, or `npm install` in the user's folder is 10 to 30 times native. AGENTS.md calls such a ratio a correctness bug. It is the charter's decision 11; see section 8.
2. **Every completion is an interrupt.** `HostRing::post` raises one whenever the guest has caught up, which under steady load is every time. On KVM that is an ioctl, a forced exit and an injection. Batching exists on the way out and not on the way back.
3. **User copies:** S5.
4. **Contended locks:** S6.
5. **Fork-heavy shells.** Cloning every front costs time in proportion to resident pages, under the exclusive layout lock, plus a flush. The child then faults on every page it touches, and the parent faults again on every page it writes. On hardware I'd expect 1.5 to 2 times native for subshells, which the stop rule allows. On the soft CPU each fault is a trip through the engine; expect this to dominate shell scripts there.
6. **Cross-CPU wakes.** Placement is "the last CPU if idle, else any idle CPU". A pipe pair therefore lands on two CPUs and pays a sleeping wake (6 to 10 µs) each way, where Linux keeps a synchronous pair on one CPU. This one is tuning, but it is the default.
7. **x86 flushes reload `CR3`,** so one changed page costs every CPU its whole TLB. Go and malloc trimming do this all day.
8. **The soft CPU:** 15 to 105 times today. Row 29 on soft won't fit a 10-minute pull-request loop at any plausible speed.

---

## 7. Size and plan

**Is 42,000 lines believable?** No: S4. The core at 7,300 is tight but honest. The machine and host sides look right to within half as much again. The Linux side is the miss.

**Is five days for slice 1 believable?** As a tripwire, it will trip, and for reasons that say nothing about the design. Slice 1 is: two CPU leaves with entry assembly, two new hypervisor adapters (one driving an Apple interrupt controller that the old experiments never got to deliver a host interrupt), x2APIC, boot, the whole of `carrick-sync` under loom, private memory, `Transfer`, the scheduler, the slot table and reactor, a trace ring, a crash writer, two personalities and a runner, on an interface that has never been compiled. Bare-metal bring-up on two instruction sets is serial debugging, and eight parallel writers don't shorten it. A stop rule that gets overridden in week one teaches everyone that stop rules are advisory.

**Where the plan fools itself:**

- **"Eight people work in separate crates" after one interface pull request with no bodies.** F1, F3 and S3 are all interface changes. Each goes through "one keeper, its own pull request, both sides updated". The first two weeks are serial on that keeper.
- **One Mac carries every arm64 hardware verdict,** for eight writers, in a 10-minute pull-request loop.
- **Native results are missing** for about a third of the ladder (`lessons.md` 6 marks them "none"). Recording them is on nobody's slice.
- **Types with no user.** The plan's own tripwire is "a type has no user in the current slice". `wait_committed`, `HostChange`, eight of the twelve `FileOp`s, `Custody::Shared` writes and `Sync` have none until slice 8.
- **Soft lanes in "must pass"** while #4397 is red: S8.

**Second-system syndrome, and where.** Not in the kernel's mechanisms: those are fewer than the old ones. It is in the **proof obligations**: ten rules each "held by a type", six kinds of token that can't be dropped, a rank lattice, loom with seeded mistakes, an idle audit, injection at every *n*th place, a toy personality, deterministic replay, four backends on two instruction sets, NT on paper. Each is defensible. Together they are "everything we learned goes in at once", and the tripwire for it (core over 9,000 lines) measures size, not the number of things that must all be true before `hello` prints.

**Cut:**

- Parallel soft CPUs from the first proof (S8).
- Every wire operation and wait kind that only writable host folders use, until slice 8.
- The ELF core writer, the gdb server and replay from slice 1. Keep the trace ring and the stall report.
- `Broken`'s three reaches (M10).
- The five-day rule. Replace it with "the bare image runs on KVM and HVF" as slice 0.

**Reorder:** make `machine.md` 10's bare image **slice 0**, with two or three people, before the eight fan out. Slice 1 then starts from a machine that boots, takes interrupts and flushes on both CPU types.

---

## 8. Against the charter

The charter is the owner's. These are arguments, not findings.

1. **Decision 5, soft and hardware as equals from the first day.** This is the most expensive sentence on the page. It puts a two-month-old translator, already measured wrong with two CPUs, on the critical path of a kernel redesign whose whole point is to get races right. Change it to: *the guest has several CPUs on every backend from the first day; soft CPUs take turns until their own proof passes.* DESIGN 10.1 and 10.2 ask for most of this. I'd go further and take parallel soft out of the first proof.
2. **Decision 11, shared folders always correct.** As DESIGN reads it (checked at every `read`, `stat`, `open`, `mmap`), it can't be met and it is ruinous to try. It can't be met because a page already mapped stays old, and because the 1-second rule (6.2 item 12) is a patch over clock granularity. It is ruinous because of section 6, item 1. Network filesystems settled this decades ago: check at `open`, trust until `close`. I'd write: *an edit on the host shows at the next open.* Then shared folders can have a page cache and read-ahead.
3. **Decision 10, a change in flight finishes first.** Right as a default. It needs the escape in section 4 (`Tree::abandon`), or one hung network mount makes a container unkillable and `shutdown` return `Stuck` for ever.
4. **Decision 6, NT side by side, checked on paper before the core is built.** The check was done by the same author as the core, from documentation, with a three-call toy as the proof. I'd keep the seam (it costs one indirect call) and drop the claim. Say instead: *the core will change when NT arrives, and that is allowed.*
5. **Decision 1, our own kernel.** A real Linux kernel in the same small VM, with shared folders over a standard protocol, runs every program in section 4 today and embeds as a library. The charter rules it out, for NT and for ownership. The owner should know that this is the price: about 80,000 lines and the whole of section 4's table, to own the kernel.

---

## 9. The simplest alternative inside the charter

Keep the charter's eleven decisions. Change three things.

**1. One kernel lock first; the gate API unchanged.** Every `Gate` and `Locked` in the machine shares one spinlock. User code still runs on every CPU at once. `State`, `wait`, the word and `settle` are exactly as designed. What disappears for now: the rank lattice, `At<L>` (one level), F1's inversion, same-level ordering by address, `TablesL` against `PagesL`, and most of loom's state space. Split the lock later, by profile, one gate at a time, adding ranks as each split needs them.

**2. Soft CPUs take turns.** One host thread, a seed, the guest still sees *N* CPUs. No parallel correctness to prove in the engines.

**3. Images are memory, not requests.** `carrick-oci` packs each layer into a read-only blob in carrick's own format. The backend maps the blob into the guest beside RAM (one more method on `Backend`). `carrick-files` reads it in place. For the first proof the host request path then carries only streams and control: no file workers, no per-tree slots, no `Fill`, no kill-only waits for a folder, no second copy of every image page. `Tree::dir` and custom `Fs` arrive with slice 8, where writable folders need the request path anyway.

**What it loses, honestly:**

- **Kernel-heavy programs don't scale past two to four CPUs** until the lock is split. Go and Node servers will show it. The split is real work later, and it could bring back ordering bugs; the rank types would be added then, with measurements to justify each.
- **The host file path is unproven until slice 8.** DESIGN moved file reads early precisely to prove "half of this architecture". This moves it back.
- **An image must be packed before it runs,** and host tools can't browse it. `Tree::dir("rootfs")` on a plain directory waits for slice 8.
- **Parallel soft** stays unproven.
- It adds a mapping to the "one flat mapping" rule, and it depends on mapping a 4 KiB-granular blob on a 16 KiB host, which works for one large aligned region but should be tried first.

My estimate is 25 to 30% fewer new lines to the first proof and a much smaller matrix. I would take (2) and (3) outright. I would take (1) only if F1 and loom aren't settled within the first week.

---

## 10. What I'd prove first, in order

1. **Compile the interface.** Section 4's signatures with F1 and F3 decided and S3's observer trait in. Then `carrick-sync` under loom: `wait`, `wait_any`, `requeue`, timer cancel from another CPU, and one observer. The design budgets 1,500 lines for this; it is the right first thing.
2. **Extend #4400's bare guest** to print `ID_AA64MMFR0_EL1` and `CTR_EL0` on the Mac (F2, S2), and to count a million host interrupts against idle. Without this there is no arm64 hardware lane.
3. **The census** (S4): one afternoon of `strace` on native Linux.
4. **Copies and contention** (S5): 1, 4 and 8 threads, held against hardware-first, before `Arch` loses its copy functions.
5. **#4397 to a verdict,** then decide S8.

---

## 11. What I checked and found sound, and what I didn't reach

**Checked hard, sound:**

- **`Gate::wait` and the word** (`core.md` 3.2, 3.3, claims A to E). A gate claims a node only under the gate's lock while it is linked, and the waiter unlinks under that lock before it can arm again, so a stale claim can't hit a later wait. Kill against grant has one winner either way. A dead waiter at the head of a FIFO gate is unlinked by the next `settle`. One condition the text should state: cancelling a timer on another CPU's heap must be synchronous under that CPU's lock.
- **The reply ring** (`host.md` 2.4): store, fence, load on both sides; I couldn't lose a completion against idle.
- **The x86 flush protocol** (`machine.md` 3): activation against an edit, leaving against an edit, and an unrelated flush in between all come out right, because the table changes before the generation moves and the handler loads the generation before it flushes.
- **Lock ranks on the six traces,** including a `write` whose buffer is a mapping of the same file. I expected a self-deadlock there and didn't find one: `fill` takes no size lock.
- **Truncate against fault:** safe because a missing entry is always legal.
- **Exec against exit** (S2 a to e) and the member list, apart from M6.
- **The KVM kick without a handler.** I expected an ignored signal to be lost; kernels since 4.15 deliver it as the API document says.
- **Requests owned by objects:** a kill, a close and an exec each leave the late reply harmless.

**Not reached:**

- The soft engines' internals and `reuse.md`'s import list line by line.
- The counts in `lessons.md` (I took the classes as given).
- The hand-offs beyond `core.md`'s summary of them.
- HVF's interrupt behaviour: #4400 has no data yet, and everything arm64 rests on it.
- The scheduler's fairness claims, overlay semantics in detail, and anything about security, which the design itself disclaims.
