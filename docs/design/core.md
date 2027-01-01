# The guest kernel core, and how personalities plug in

Part of #4395, written against the charter at `da5f037897`. Old-code evidence was read at `main@0dca8939e7` (2026-12-22) and from the cited issues. **Nothing here has been compiled or run.** The Rust is meant to compile after filling in the obvious gaps. Costs marked *(estimate)* are mine and unmeasured. "Rule 1" to "Rule 10" and "S1" to "S10" are from `lessons.md`.

## The design in one page

- **Threads block on their own kernel stack.** Kernel code reads top to bottom. There are no continuations and no `async`.
- **There is one way to wait: a `Gate`.** It is a piece of state, its lock and its waiters. One function answers "may this waiter go?", for the thread about to sleep and for whoever changes the state. The changer hands the waiter its result while it holds the lock.
- **Every lock has a law.** Unlocking restores it. For a gate: *nobody is left waiting for something that is already true*. For a CPU: *it will look again in time for the next thing it owes*. No code sends wakes, so none can be forgotten.
- **Each thread has one atomic word that decides how its wait ends.** Grant, timeout, signal and kill all try to claim it. Exactly one wins.
- **"Busy" doesn't exist.** You get the thing, or you wait for it. A wait ends early only by a kill, by an attention the caller accepted, or by a deadline the caller set. "Not yet", "this failed" and "the kernel contradicts itself" are three different things, and only the second reaches a program.
- **Whenever every CPU is idle, a test build re-checks every sleeper.** A wake that was lost is reported by name, at once.
- **Page tables are a cache.** Fork copies the truth and leaves the child's page tables empty.
- **A copy to user memory is done while the page is held.** It can't be refused halfway.
- **A thread belongs to its process until its last act, `leave`.** One list says who is a member.
- **A personality is an object, not a kind of kernel.** Each thread and process carries its own. The core calls it and never looks inside, so Linux and NT processes run side by side, and a Linux-only build has no NT code in it.

Size: about **6,900 lines** of core for the first proof, with a stop-and-review at **9,000**.

---

## 1. What the old code taught, and what I did with it

### 1.1 The ten rules

| Rule | Here |
|---|---|
| **1.** One table, one entry, one answer | **Adopted.** Every call from every thread goes through its personality object (section 10). There's no "forward". An unwritten call answers ENOSYS and is counted. |
| **2.** "Not yet" can't become an error | **Adopted, by a different type.** `Step::{Done, Wait}` suits code that returns to be called again. With a stack per thread the wait happens inside the call, so there is nothing to return. `Ended` is the only early exit, and it has no conversion to an errno. Matches list every variant, by lint. |
| **2b.** Reserve first, then commit without failing | **Adopted** where several objects change: `ForkReady` and `Sole` (section 7). |
| **2c.** Pin the page before a copy | **Changed.** The copy runs in the same lock hold that makes the page present (section 6.4). Nothing stays pinned afterwards, so fork needs no special case. Pins are needed only for I/O that outlives its call, which is left out for now. |
| **3.** One way to sleep | **Adopted.** No epochs, because the check and the enrolment share one lock hold. The idle re-check is adopted (3.8). |
| **4.** One lock and one state machine for life and death | **Adopted in two parts.** *Who is in this process* is one gate per process, in the core. *Who is whose parent* is one lock per family, in the Linux part, because NT has no such tree. Neither is held during a page-table copy. |
| **5.** One page table, one writer | **Adopted.** `resolve` alone works out an entry. "No side tables of what is resident" I adopt in intent: my page maps are the truth and the page tables a cache of them. They can't disagree harmfully, since a missing entry is always legal and an extra one can't be made (6.1). |
| **6.** No fixed tables, nothing left behind | **Adopted.** The one limit is 64 CPUs. |
| **7.** Locks have an order | **Adopted.** No spinlock is held across a sleep or a wait for another CPU. One is held across a copy of at most a page, which can't fault. |
| **8.** Count work, don't time it | **Adopted.** The core counts switches, wakes, faults and flushes. |
| **9.** Only Linux knows | Agreed. It shapes the slices (section 15). |
| **10.** A machine is a value | **Adopted.** Neutral crates have no mutable statics. |

### 1.2 The old lanes' hand-offs

From `handoffs/exec.md` (#4372, #4373, #4358), `handoffs/fork.md` (#4374, #4378) and `handoffs/l7b4.md` (#4370, #4332).

| Point | Answer |
|---|---|
| One record of who is in a process | **Yes:** `Members`. Exec waits on it, and nothing else counts threads (7.1) |
| Leaving returns the released waiter as a value the caller must spend | **Yes, one step further.** The value is `Runnable`, which can't be dropped. The law spends it inside `leave`'s own lock hold, so no caller ever sees it (3.2) |
| Exec and `exit_group` close by the same rule | **Yes.** One list, one phase. Exec waits to be alone. `exit_group` waits for nobody, because the last thread out does the work |
| The CPU's address space is part of the commit | **Yes.** One function changes the process's space and the CPU's, for every CPU type (7.4) |
| The exit status travels with the event | **Yes.** `Ending`, `Last` and `Closed` all carry an `End`. "Ended, no status" can't be written (7.1) |
| "Not yet", "failed" and "contradiction" are three types | **Yes** (2.5) |
| A direct hand-over queue on the address-space lock, bounded both ways | **Yes.** It's a FIFO gate, and release grants the next in line. The bound is one hold per other thread (6.6) |
| One lock per address space is too coarse. Own each page-table page | **Not yet.** There are two locks here, and a one-byte read takes only the short one. Section 6.6 has the reason, and the measurement that would split it |
| A user copy is one object, with its frames reserved before the lock | **Yes:** `Transfer` (6.4) |
| The last reference frees the storage and wakes whoever needs it | **Yes** (2.4) |
| Giving back isn't the same as reusing | **Yes.** A `Loan` ends when it's given back. Memory is free when the last `Ref` goes |
| A failure's reach: a task, a container or the machine | **Yes,** decided by which crate finds it (2.5) |
| The first process isn't special | **Yes.** `launch` makes it like any other, and there's one route for its pages |
| No fixture with a default answer; tests read what the scheduler reads | **Yes** (11) |
| One thread is answerable for each queued process signal | **Yes,** a law of the Linux signal state (8, S3) |
| One field says where a thread is | **Yes:** the word (3.3) |
| A wait has one deadline, fixed when the call starts | **Yes** (3.1) |

---

## 2. The object model

### 2.1 What lives where

| Core (neutral) | Neutral object crates above it | A personality |
|---|---|---|
| `Thread`: stack, registers, word, scheduling | `carrick-files`: nodes, names, places and mounts, made-up files, page cache, overlay, in-memory trees | **Linux:** tid and pid, credentials, signals, process groups, sessions, `wait4`, zombies, stop and continue |
| `Process`: a set of threads and one address space | `carrick-net`: host streams, ports, loopback | descriptors, `CLOEXEC`, file positions, permission checks, what stands in `/proc`, how a mount looks to a program, terminals |
| `Space`, `MemObject`, `Front`, `Page` | | `mmap` flags, `brk`, stack growth |
| `Container`: members, counters, end, inspect | | the seven Linux namespaces |
| `Gate`, `Mutex`, timers, wait-on-address | | futex, poll, epoll, SysV IPC, POSIX timers |
| Byte streams, `HandleTable<E>` | | pipe and socket calls, and every errno |
| `duplicate`, `narrow`, `end` | | **fork, vfork, clone and exec,** built from those |

The core has no fork, signal, parent, credential, path or errno.

**Every process is in exactly one `Container`.** That is the unit an embedder starts, stops and inspects. The Linux namespaces are `Ref`s in the Linux process data.

### 2.2 The structures

```rust
// Every type is also generic over the CPU, `A: Arch`. I leave that out.

pub struct Thread {
    pub(crate) word: Word,                     // section 3.3
    process: Ref<Process>,
    stack: KernelStack,
    regs: OwnedBy<Running, UserState>,         // only what user code can see
    role: Box<dyn ThreadRole>,                 // the personality's own state for this thread
}

pub struct Process {
    container: Ref<Container>,
    pub members: Gate<Members, MembersL>,      // the only record of who is in the process
    space: Locked<Option<Ref<Space>>, ObjectL>, // replaced only with a `Sole` token
    role: Box<dyn ProcessRole>,
}

pub struct Container { pub census: Gate<Census, ContainerL> }   // Open -> Ending -> Empty; processes; counters

/// How something ended, in words both kinds understand.
#[derive(Copy, Clone, Debug)]
pub struct End { pub how: How, pub native: u32 }             // `native`: the exit code, or the ender's own status
pub enum How { Exited, Faulted, Killed, OutOfMemory, KernelBug }
```

**Saved thread state holds only what user code can see.** The address space, the CPU and the stack are looked up when the thread is loaded. The *CPU* holds the `Ref<Space>` it has active, so a space outlives every CPU on it.

### 2.3 Lifetimes

- **`Ref<T>` is a counted pointer.** Holding one means the memory is valid. The core has no indices, generations or weak handles, so nothing can be stale.
- **Numbers exist only at the edge.** A pid, descriptor or `HANDLE` is looked up once, in a table that returns a `Ref`. The number isn't used again in that call.
- **Alive memory isn't a live object.** A `Ref<Process>` may name a process that has ended. That's ordinary state in its gate.
- **Two counts for things with handles.** A `HandleTable` entry holds a `Handle<T>`: a `Ref` plus one handle count. When the last handle goes, `T::handles_gone` runs, though a blocked call may still hold a `Ref`. Linux needs this: `epoll` forgets a file when its last *descriptor* closes. NT drivers see the same split, cleanup and then close.
- **The one cycle** (process holds threads, thread holds process) is broken by `leave`. A `ProcessRole` never points back at its `Process`. Linux's pid record holds both.

### 2.4 Reclamation

**Dropping the last `Ref` runs no destructor on the spot.** It links the object into this CPU's *graveyard*, which is emptied where no lock is held: before returning to user mode, during a thread's exit, in `breathe()` when the caller holds nothing, and when idle. So a destructor never runs under someone else's lock, may sleep, and doesn't recurse down a small stack.

**The last reference frees the storage, and that wakes whoever needs it.** Everything finite is a gate: free pages, address-space ids, host slots. Giving one back is a `with`, so its law grants the next waiter. Freed pages normally go to the CPU's own cache. While anyone waits for memory, `bury` hands them over instead. In #4378 a returned record sat unused until the next fork swept it up.

**Allocation can always fail.** `Ref::new` returns `Result<_, NoMemory>`. Each type has its own pool, fed from the page allocator, and each pool counts its live objects. *Tests: the same count after N and 2N rounds of fork, exec and exit, and none left when a container ends* (#4394).

**The exit path never depends on an allocation.** Links are inside the records they join, and a fork allocates its child's zombie record. One step may want a page, clearing the thread's tid word, and it gives up if there is none.

**No RCU or epochs.** If a profile shows a table lock above about 5% of time at 8 CPUs, I'd reconsider for that table.

### 2.5 Three kinds of "no", and how far a failure reaches

| | What it is | Where it can go |
|---|---|---|
| **Not yet** | Not a value. The call sleeps inside `wait` and returns when there is an answer | nowhere |
| **This operation failed** | `Errno`, or NT's status, made only by a personality from a typed reason | the program |
| **The kernel contradicts itself** | `Broken` or `bug!()` | never the program as an error of its own |

- **A refusal says why.** Core functions that can refuse return an enum with the reason, never a `bool`. In #4378 "someone still refers to it" and "not my record" were both `false`, and the caller assumed the worst.
- **`Broken` is a value with no way out but up.** Like `Killed`, it has no conversion to an errno. At the top of the call it ends its process or its container, with `How::KernelBug` and a full report. Any test that sees one fails.
- **`bug!()` stops the machine** and writes the crash record.

**Which one is decided by the crate, not by judgement on the spot.** `carrick-linux`, `carrick-files` and `carrick-net` can't contain `unsafe` code, so a contradiction there is confused bookkeeping, not corrupt memory. They use `Broken`: a process's own state ends the process, and shared state such as the family tree ends the container. `carrick-sync`, `carrick-mem` and `carrick-kernel` guard memory itself, so they use `bug!()`. *A limit:* an ordinary Rust panic stops the machine wherever it happens, because the kernel doesn't unwind.

---

## 3. One way to wait

### 3.1 The types

```rust
/// Something a thread can wait for.
pub trait State: Send {
    type Want: Copy + Debug;
    type Got: Send;
    const NAME: &'static str;          // for reports
    const FIFO: bool = false;          // true: nobody overtakes the first waiter
    /// May a waiter with this want go now? Must depend only on `self` and `want`.
    fn ready(&self, want: &Self::Want) -> bool;
    /// Take it. Called only when `ready` has just said yes, under the same lock.
    fn take(&mut self, want: &Self::Want) -> Self::Got;
}

pub struct Gate<T: State, L: Level>(Locked<Waiting<T>, L>);
struct Waiting<T: State> { state: T, waiters: List<Node<T>> }

pub enum Ended { Killed(Killed), Attention(Attention), TimedOut }

impl<T: State, L: Level> Gate<T, L> {
    /// Look at or change the state. Waiters it satisfies are granted before the lock opens.
    pub fn with<H: Level, R>(&self, at: &mut At<H>, f: impl FnOnce(&mut T, &mut At<L>) -> R) -> R;

    /// Take it if it's there. Never sleeps.
    pub fn try_now<H: Level>(&self, at: &mut At<H>, want: &T::Want) -> Option<T::Got>;

    /// Sleep until granted. Always ends for a kill.
    pub fn wait<H: MayWaitForever>(&self, at: &mut At<H>, me: &Current, want: T::Want, until: Until)
        -> Result<T::Got, Ended>;

    /// As `wait`, but `veto` runs under the lock first (futex: does the word still match?).
    pub fn wait_unless<H: MayWaitForever, E>(&self, at: &mut At<H>, me: &Current, want: T::Want,
        until: Until, veto: impl FnOnce(&mut T, &mut At<L>) -> Result<(), E>)
        -> Result<Result<T::Got, Ended>, E>;

    /// For kernel locks whose holder never waits for a guest or the host. Can't fail.
    pub fn wait_prompt<H: MaySleep>(&self, at: &mut At<H>, me: &Current, want: T::Want) -> T::Got
        where T: Prompt;

    /// For memory: whoever waits may have a space's `change`, and a program may have to end first. A kill ends it, and is no "no memory".
    pub fn wait_unless_killed<H: MayAllocate>(&self, at: &mut At<H>, me: &Current, want: T::Want, hears: Hears,
        first: impl FnOnce(&mut T)) -> Result<T::Got, Killed>
        where T: UnlessKilled;

    /// In the one place beside the queue, which `settle` asks last. For a thread of the kernel's own.
    pub fn wait_beside<H: MayWaitForever>(&self, at: &mut At<H>, me: &Current, want: T::Want) -> T::Got;

    /// For a change already sent to the host, such as a rename. Even a kill waits for the answer.
    pub fn wait_committed<H: MayWaitForever>(&self, at: &mut At<H>, me: &Current, want: T::Want) -> T::Got
        where T: HostChange;

    /// Change the state, grant, then change it back, in one hold (FUTEX_WAKE, PulseEvent).
    pub fn pulse<H: Level, R>(&self, at: &mut At<H>, set: impl FnOnce(&mut T),
        clear: impl FnOnce(&mut T) -> R) -> R;

    /// Move up to `n` matching waiters to another gate. Locks both in address order.
    pub fn requeue<H: Level>(&self, to: &Self, at: &mut At<H>, n: u32,
        pick: impl Fn(&T::Want) -> Option<T::Want>) -> u32;
}

/// `deadline` is absolute, so waiting again after an interruption doesn't start it over.
pub struct Until { pub deadline: Option<Instant>, pub accept: Accept }
```

`wait_committed` is charter decision 10. Other programs keep running, and stopping the machine ends it.

`State` has no way to say "wake". `ready` belongs to the gate, so the check before sleeping and the check on a change are the same code.

### 3.2 The law, and the wait

```rust
impl<T: State> Law for Waiting<T> {
    /// Runs at the end of every `with`, under the lock.
    fn settle<L: Level>(&mut self, at: &mut At<L>) {
        loop {
            let mut granted = false;
            let mut c = self.waiters.cursor();
            while let Some(n) = c.node() {
                if self.state.ready(&n.want) {
                    match n.thread.word.claim(n.source) {
                        Claim::Won(run) => {                         // this wait ends here, with this result
                            n.got.set(self.state.take(&n.want));
                            c.unlink();
                            if let Some(run) = run { run.place(at) } // it was asleep: put it on a run queue
                            granted = true;
                        }
                        Claim::Lost => c.unlink(),                   // a kill, timer or other gate got there first
                    }
                } else if T::FIFO { break } else { c.next() }
            }
            if !granted { return }                                   // a take can make another waiter ready
        }
    }
}

pub fn wait<H: MayWaitForever>(&self, at, me, want, until) -> Result<T::Got, Ended> {
    let node = pin!(Node::new(me, want));
    // 1. Check and enrol in one hold of the lock.
    let now = self.0.with(at, |q, _| {
        if q.may_go(&want) && !inject(Site::Wait) {                  // may_go: ready, and it's our turn
            return Ok(Some(q.state.take(&want)))
        }
        me.word.arm(until.accept)?;                                  // refuses if a kill or attention is already posted
        q.waiters.push_back(node.as_ref());
        Ok(None)
    })?;
    if let Some(got) = now { return Ok(got) }
    // 2. Sleep. Returns when something has claimed the word.
    let why = me.sleep(at, until.deadline);
    // 3. Leave the queue and read the result, in one hold of the lock.
    let got = node.home().with(at, |q, _| { q.waiters.unlink(node.as_ref()); node.got.take() });
    got.ok_or(why)
}
```

**A requeue** changes which gate a node calls home, holding both locks. So step 3 locks the gate the node names, and checks the name again under that lock. **A waiter that something has already claimed is unlinked, not moved.** Otherwise a move of "one waiter" could spend itself on one whose timer had just fired, and leave a live one behind (S5). Requeue exists only for gates in a table that is never freed.

What falls out of "the changer takes on the waiter's behalf":

- **Wake-one and wake-all aren't options.** A semaphore's `take` uses up a count, so one waiter goes per count. A manual event's `take` changes nothing, so all go.
- **No herd.** A thread wakes only when it already has what it came for.
- **A dying waiter can't swallow a wake.** If the kill won, `take` never ran for it, and the scan moves on.
- **Futex wake counts are exact.** Each count is a claim that was won.

### 3.3 The thread's word

One `AtomicU64` per thread: `phase | alerts (8 bits) | accept (8) | source (16) | cpu (8)`. It is the only record of where a thread is.

| From | To | Who does it | When |
|---|---|---|---|
| Running | Arming | the thread | Start of a wait. Refused if an accepted alert is already set |
| Arming | Parked | **the CPU, after it has left the thread's stack** | Nothing has claimed it yet |
| Arming or Parked | Woken(source) | a gate, a timer or a poster. **One winner** | The wait's result is decided |
| Woken | Running | the thread | End of the wait |

- **Who queues it to run:** whoever moved it from Parked. If it was claimed while still Arming, the CPU leaving its stack finds that when it tries to park it, and queues it. So a thread is queued once, and never runs before its registers are saved.
- **`claim` returns `Won(Some(Runnable))`** when there is a thread to queue. `Runnable` can only be consumed by placing it. Dropping one is a `bug!()`.

```rust
/// Tell a thread something, whatever it is doing.
pub fn post(&self, bit: Alert) -> Posted {
    let mut old = self.load(Relaxed);
    loop {
        let hit = matches!(old.phase(), Arming | Parked) && old.accept().has(bit);
        let new = if hit { old.with(bit).woken(Source::Alert) } else { old.with(bit) };
        match self.cas(old, new, AcqRel, Relaxed) {
            Ok(_) => return match (old.phase(), hit) {
                (Parked, true) => Posted::Queue(Runnable(self)),
                (Parked, false) => Posted::Noted,        // it sleeps on, and sees the bit later
                _ => Posted::OnCpu(old.cpu()),           // the caller wakes that CPU
            },
            Err(now) => old = now,
        }
    }
}
```

`KILL` belongs to the core. The other seven bits belong to the thread's personality, and only its own personality posts them. Linux uses one, "you have a signal to look at". The bit is a hint. The truth is in the personality's state.

**Kill has priority without a special case.** The bit is never cleared, so the next wait, the next `breathe()?` or the return to user mode ends the thread. Code that swallows `Ended::Killed` still can't get back to user mode.

### 3.4 Several things at once

```rust
let mut set = [ev.watch(Want::Set), child.watch(Want::Closed), sock.watch(Want::Poll(IN))];
let (index, got) = cx.wait_any(&mut set, until)?;
```

`wait_any` arms the word once, then visits the gates in order. Under each lock it either claims its own word because that gate is ready, or enrols. Afterwards it leaves every queue. One word, one winner.

- **`poll` and `select`** use this with a heap-allocated set.
- **`epoll`** uses a node whose target is an *observer*, not a thread. A grant puts the item's object on the drain list. There, with no gate's lock held, it takes the lock of the set's list (`WatchL`), looks at the thing again under that, and puts the item on the list of the ready ones or takes it off. An epoll inside an epoll needs a level per depth, checked at run time. The types don't cover it, and I'd leave it out of the first proof.
- **A timer that isn't a wait** (POSIX timers) is an observer that runs after the CPU's lock is released.
- **Wait for all** (NT) waits until any missing one is ready, locks all the gates in address order, and takes all or none.

### 3.5 Every wait in the system

| Wait | Gate state | Ready when | Who changes it |
|---|---|---|---|
| Futex | hash bucket | a wake budget matches my key | the waker, with `pulse` |
| Pipe read or write | ring | bytes (or room), and no other reader (or writer) is copying | the other side, last close, a finishing copy |
| Child exit (`wait4`) | the parent's child list | a matching child has news, or none can match | the child |
| Page being filled or moved | its page map | the slot is settled | the host's reply, or the thread moving it |
| Kernel mutex, layout lock | lock state (FIFO) | free, or shared and compatible | the holder |
| Host reply | the socket, page or pending call | its own state says so | the CPU that drains the reply |
| Exec draining siblings | `Members` | I am the only member | each `leave` |
| vfork parent | one flag of the thread that made the call | the child has let go of the space | the child, giving back its `Loan` |
| Host queue full | the slot pool | a slot is free | whoever frees one |
| Out of memory | the lock of the free frames | a frame came free, or each CPU that had memory on its drain list has emptied that and no refused program still ends | `bury`, on any CPU |
| **Fork meeting an exit** | — | **There is no such wait.** They share one short spinlock | — |

A TLB flush isn't here. The machine layer spins for the other CPUs, and they answer from an interrupt wherever they are.

### 3.6 Why no wake can be lost

**A. When a gate's lock is free, no enrolled waiter is both unclaimed and ready.** For gates whose state lives inside the lock, the state changes only inside `with`, which ends in `settle`. For `RwMutex`, whose turn word (`RwWord`) sits beside the lock for uncontended fast paths, every hold of the gate sets `PARKED` first and clears it last when the queue is empty; a fast release that sees `PARKED` enters the gate to `settle`. In both cases `settle` stops only when no enrolled waiter is ready, or the gate is FIFO and its first waiter isn't.

**B. A waiter doesn't sleep through a change.** Checking and enrolling share one lock hold. A change happens in another. If the change came first, the waiter saw it. If the enrolment came first, `settle` sees the node.

**C. A claim made before the thread is asleep still counts.** Arming, claiming and parking modify *one* word, so they have one order. If the claim comes first, the park fails and the thread is queued. If it comes second, the claimer sees Parked and queues it.

**D. The same holds for kill, signals and timers.** `post` changes the bits and the phase in one step on that word. The old fix for one such gap needed four sequentially consistent accesses to two variables (PR #4370).

**E. Nothing touches a dead stack frame.** A node is on its waiter's stack. Others touch it only under the gate's lock, and the waiter unlinks it under that lock before returning. `pin!` inside `wait` means no caller can leak it.

**F. "Busy" can't be fatal, because it can't be expressed.** `try_now` returns `None`, which means "not there" to its caller and nothing else.

**Memory ordering.** Spinlocks use acquire and release. The word uses `AcqRel` compare-and-swap. A granter's writes reach the waiter through the gate's lock, and saved registers move through the run queue's lock. Nothing in the core needs `SeqCst`, because no decision spans two atomics. Two protocols beside it do, the TLB flush and the host ring, and each needs its own model.

### 3.7 Alternatives

| Rejected | Why |
|---|---|
| Wake the waiter, which looks again | Another thread can undo the change first. NT's `PulseEvent` can't be built that way (10.5). It also brings herds, and hand-backs when the woken thread dies |
| Epochs: read, check, enrol, re-check (the old `object_wait.rs`, and Rule 3's sketch) | It works, and passed the audit. It has more steps to get in the right order, and needs a generation that never wraps |
| One global lock for all waits | Simplest to prove, but doesn't scale to 8 CPUs |

*What would change my mind:* a loom model that finds a hole in the word, or the hand-off cost in risk 1.

### 3.8 Checking every sleeper when all CPUs are idle

**I adopt this.** Claim A says it can never find anything. Claim A also has one assumption no type can check: that `ready` depends only on its own state. A `ready` that peeks at some other object compiles, and loses wakes. This finds it.

**The last CPU to go to sleep looks at everything, and none of the others leaves idle meanwhile** (`AllIdle`, and `Checker` in `sched.rs`). So no operation is half done, and it can't raise a false alarm. It stops the kernel and names one culprit if

1. a thread sleeps, and what it waits for is there, or it has an alert that it accepts;
2. a thread could run, and it's in no queue;
3. a process ends, or one of its threads wants to be alone, and another thread hasn't heard of it;
4. an object waits, and what it waits for is there;
5. an object waits, and nobody shows it, or one is shown twice;
6. a stream still has something to send or may get it, and doesn't wait for that;
7. a law of a personality's own doesn't hold, through `ProcessRole::audit` and `Personality::audit` (Linux: each pending signal has a thread answerable for it);
8. the memory doesn't add up, somebody has nearly filled a stack, or the threads don't have the stacks that are out.

Two more are looked at where they happen, because the check comes too late for them. **A CPU that goes to sleep** has an alarm no later than the first time that somebody waits for there. **A job that ends** has told the host how its program ended.

"All asleep, and nothing is coming" isn't always a mistake: a program may wait for ever for another one. But then no CPU will ever wake, so the machine ends at once. That replaces time limits in tests. In #4380 nobody could say what queue 532673 stood for.

**What it can't see:**

- **A CPU whose interrupt got lost. That turns the whole check off:** whoever queues a thread takes a sleeping CPU off the list before it wakes that CPU. If the CPU never wakes, "all asleep" never comes again.
- A CPU that computes for ever, or a guest that spins. "All asleep" never comes then either.
- Threads that wait for each other's sleeping locks. Each of them waits rightly.
- An object whose last `Ref` has gone, and that never ended. A walk over a pool steps over it.
- One object shown twice while another one is shown by nobody. The sum is right.
- Frames and pieces of the heap that everybody has forgotten. They count as used. Only the counts at the end of a run show them.
- A `ready` that states the wrong Linux rule.

*Cost:* it walks every thread each time the machine goes idle, so only checked builds do it. With 800 sleeping programs it takes 0.9 to 1.3 ms on x86-64 under nested KVM: about 1 us for each thread and what it waits for, and 0.2 us for its stack.

**Saying "not yet" on purpose** (Rule 2's test) needs a hook in three functions, and nowhere else: `Gate::wait` enrols although it could go, `Transfer::run` treats a present page as absent, and the page allocator fails once. A counter picks the *n*th place.

---

## 4. Stacks and interrupts

**Every thread has its own 16 KiB kernel stack with a guard page. Blocking is an ordinary function call.**

| | Stack per thread | `async` | Hand-written continuations (old) |
|---|---|---|---|
| 1,000 blocked threads | 16 MiB of stacks | 1 to 3 MiB *(estimate)* | small |
| Code | straight-line | coloured functions, boxed recursion | split at every wait |
| Killed mid-operation | an error return, at places you can see | a drop at any `await` | a case per wait |
| Debugging | a backtrace per thread | custom tooling | custom tooling |

**Why.** #4374, #4382 and #4393 are operations that couldn't stop halfway and carry on. With a stack, carrying on is what the code does anyway.

**Is 16 KiB enough?** The old ARM image had 16 KiB stacks and a checked limit of 12,288 bytes per registered call chain (`docs/el1-stack-budget.md`). I expect our chains to be about as deep. No recursion, no page-sized locals, and a test fails if any stack's high-water mark passes 12 KiB. *I'd change my mind* for a real workload with over about 20,000 blocked threads, or a mark that needs 32 KiB.

**Interrupts while the kernel runs.** I adopted `machine.md`'s rule whole. Interrupts stay on in the kernel, and a handler only sets a bit in the CPU's pending word. It takes no lock and calls no core code. The core acts on the bits in four places: on the way to user mode, when idle, in `cx.breathe()?` (or `Sys::pauses`, for a long change of memory), and in `LastOut::pauses`, which is for the end of a process. So there is one kind of spinlock, nothing is interrupted into a deadlock, and a CPU spinning on a lock still answers a TLB flush, which is what S7 step 5 asks for. An earlier draft masked interrupts in the kernel. That conflict is closed, and `machine.md` section 12 can drop it.

Loops that can run long call `breathe` every 512 pages or so. It handles pending work and looks at the clock, so an alarm never waits for the end of the loop. Then it gives up the CPU if someone else should run, and returns `Err(Killed)` if the thread has been killed. A long change of a space is in `carrick-mem`, which has no `Cx`. There `Sys::pauses` does the same, but for the kill, and whoever calls it looks for that. The end of a process has long loops too. There `LastOut::pauses` does the first half of that: no kill ends them, and until programs have time slices the thread keeps its CPU, or its end could wait for ever behind a program that computes. The kernel isn't preempted anywhere else. A wake can therefore wait for one stretch of kernel code, under 50 µs *(estimate)*. The known exception is waking thousands of waiters on one gate.

---

## 5. Locks

### 5.1 Order, checked by the compiler

```rust
pub trait Level { const RANK: u8; }
pub trait MaySleep: Level {}             // no spinlock is held
pub trait MayAllocate: MaySleep {}       // and no space's list, which somebody may have to look through for memory
pub trait MayWaitForever: MayAllocate {} // and nothing that others need promptly is held

/// "The latest lock I hold is L." Zero-sized, not Send. Only the sync crate can make one.
pub struct At<'c, L: Level>(PhantomData<(&'c mut (), *mut L)>);

impl<T: Law, L: Level> Locked<T, L> {
    pub fn with<H: Level, R>(&self, at: &mut At<H>, f: impl FnOnce(&mut T, &mut At<L>) -> R) -> R {
        const { assert!(H::RANK < L::RANK, "lock taken out of order") };
        self.raw.lock();
        // SAFETY: we hold `raw` until the end of this function.
        let (v, mut here) = unsafe { (&mut *self.value.get(), At::<L>::mint()) };
        let r = f(v, &mut here);
        v.settle(&mut here);
        self.raw.unlock();
        r
    }
}
```

`at` is borrowed for the whole call, so inside the closure the only usable token is `At<L>`. A sleep needs `H: MaySleep`, and spinlock levels don't implement it. **Sleeping under a spinlock is a type error.** The idea is from Fuchsia's netstack3 `lock-order` crate (BSD-style licence). Mine uses ranks, so a wrong order fails in `cargo build`, not in `cargo check`.

### 5.2 The levels

| Rank | Level | Kind | Protects | Scope |
|---:|---|---|---|---|
| 0 | `Top` | — | nothing held | |
| 10 | `ClaimL` | sleeping, wait forever | a file position, one name in one directory, one file's size | per object |
| 15 | `ChangeL` | sleeping, wait forever | who may change what is mapped in a space, however long that takes | per space |
| 20 | `LayoutL` | sleeping, prompt | an address space's mappings, its pages and their entries in the page tables | per space |
| 30 | `FamilyL` (Linux) | spin | parents, groups, sessions, pid tables | per Linux family |
| 40 | `SignalsL` (Linux) | spin | pending signals, handlers, stop state | per process |
| 45 | `ContainerL` | spin gate | the processes of a container | per container |
| 50 | `MembersL` | spin gate | threads of a process | per process |
| 53 | `TreeL` | spin | all names of a tree of files that can be written. It's apart from the kernel's one lock, as `ObjectL` is | per tree |
| 55 | `WatchL` | spin | who watches something: an `epoll` set's list, an open file's watchers, and what a timer is set to | per set, file or timer |
| 60 | `ObjectL` | spin gate | pipes, sockets, futex buckets, child lists, mutex words | per object |
| 75 | `PagesL` | spin gate | pages of a memory object | per object |
| 90 | `CpuL` | spin | run queue and timers | per CPU |
| 95 | `HeapL` | spin | page allocator, behind per-CPU caches | global |

Ranks 30 to 44 are free for a personality's own locks. Linux and NT locks never nest, because neither module calls the other.

Two locks of one level are held together only by `requeue` and wait-for-all, which sort by address. Moving a dead parent's children takes the two parents' gates one after the other, under `FamilyL`.

**Sleeping locks are gates:** `Mutex` is built over a FIFO `Gate`, and `RwMutex` pairs a FIFO `Gate` with an atomic `RwWord` beside it so uncontended turns take and release one word without touching `ObjectL`, while contended paths settle through the gate so a release hands the lock to the next in line. Taking a *prompt* one can't fail. Taking a *wait-forever* one returns `Result<_, Ended>`. A holder of `LayoutL` can't start a wait for the host, by type.

**Global locks:** only the page allocator, when a per-CPU cache of 64 pages runs dry. At 8 CPUs forking flat out I expect `FamilyL` under 5% busy *(estimate)*.

**Spinlocks are test-and-set, with a line for whoever waits long.** In a queued lock, the host can stop the vCPU that is next in line, and everyone behind it waits. But a plain test-and-set lock lets a CPU that opens it and wants it again at once shut the others out: on an M4, one waited up to 20 ms (#4521). So there is one rule:

> **Whoever has waited longest goes first. If they don't take an open lock within 50 looks, it's anybody's, once.**

- **A CPU that has looked 50 times gets in line.** It takes a number, one higher than the last, and says it at the lock if it's the lowest there. When the lock opens, it is left to that number. Whoever gets in takes the number down, and the others say theirs again at their next look.
- **Whoever has just been in is new.** It holds back from a lock that is left to somebody. To go first there, it has to look 50 times and take a new number, which is higher than that of everybody who has waited meanwhile.
- **Nobody holds back for ever.** The host may have stopped the one who is next. Then 50 looks are lost, once: whoever gets in takes the number down, and it's only said again by somebody who runs.

**What follows, for N CPUs, holds of length H, and a wait in which the host stops nobody:**

| | It waits for |
|---|---|
| Until it's in line | 50 looks, and then for the hold that goes on. In 50 looks, the others have the lock as often as it fits into that time: a few dozen times if the holds are empty, once or not at all if they are long |
| In line | each of the other N − 1 at most once, because after that its number is higher |
| All in all | about 50 looks and N holds. If a hold is longer than 50 looks, that's N turns |

**A few turns more are possible.** Between the moment when somebody in line gets in and the next look of those who wait, the lock knows no number. If it opens just then, it's anybody's, and that may be whoever has just been in. And its number has to travel before anybody else sees it. So that takes short holds: up to about 0.3 µs, between cores that are far from each other.

**What doesn't follow:**

- **No bound in time.** If the host stops whoever holds the lock, everybody waits until it's back. If it stops one who waits, the others go on. On a host with too few cores that happens again and again: with a load of 18 on 8 cores, a CPU waited for up to 7 ms, and the other one had the lock up to 171 times meanwhile.
- **No order among those who have looked less than 50 times.** Whoever comes to an open lock takes it.
- **No short wait if the kernel holds the lock for long.** A CPU may wait for N such holds.

**Why a number, and not a flag or an age.** Three earlier versions shut a CPU out, and each time because the lock couldn't tell who had waited longest: `SpinLock` in `carrick-sync` tells how. An age, in steps that double, was tried as well. Two CPUs can be of the same age, though one has waited nearly twice as long, and a CPU that looks more slowly ages more slowly. Numbers have neither.

---

## 6. Memory

### 6.1 The one rule for page-table entries

> **Only `Tables` writes an entry. It adds a translation only while the lock of the page's owner is held. It returns every translation it removes as a `Shootdown`, which owns the page until no CPU can still be using it.**

```rust
impl Tables {                                        // reachable only through Space, for whoever has LayoutL alone
    fn fill(&mut self, va: Va, page: &PageRef, prot: Prot) -> Result<(), Occupied>; // absent -> present, or raise the same page
    fn restrict(&mut self, r: Range, to: Prot, out: &mut Shootdown);                // lower or remove
    fn with_page<R>(&mut self, va: Va, k: Access, f: impl FnOnce(&mut [u8]) -> R) -> Option<R>;
}

/// Dropping it unrun is a `bug!()`. `run` flushes through the machine layer, waits, then lets the pages go.
#[must_use]
pub struct Shootdown { space: Ref<Space>, ranges: SmallRanges, pages: PageList }
impl Shootdown { pub fn run<H: MaySleep>(self, at: &mut At<H>); }
```

**Page tables are a cache.** Dropping any entry at any time is legal and costs one fault. Nothing reads an entry to decide who owns a page. An entry never goes from one page straight to another. `mprotect` only ever lowers entries. A right that was added appears at the next fault, worked out by the one function that knows about sharing. So a child's `mprotect` can't make a shared page writable (#3121).

*Rejected: page tables as the record of private memory,* so that a child starts warm. That is where the old fork bugs came from: an absent entry could mean untouched, hidden or protected, and fork had to guess (#4317, #4339).

### 6.2 The truth

- **`Page`**: one 4 KiB frame with a count and a dirty bit. `PageRef` owns one count.
- **`PageMap`**: a radix tree from page index to `Slot { Absent, Busy, Present(PageRef) }`. `host.md` 3.5 gives the finer states of a file page. They live in the slot.
- **`MemObject`**: over an image it only says which pages are meant. Shared memory has a list of its own pages, at `PagesL`, and a size. A file in the machine's memory has its length beside its pages, behind the same lock, and a turn at `SizeL` for whoever writes or cuts (`file.rs`). Its pages stand in no space's front: a shared mapping has only page table entries for them, and a fault asks the object in the hold in which the entry goes in. So a fork hands none on, and a cut finds them all by going over the page tables of every space, newest first, before the pages go. Nobody can have a private mapping of one yet. Each of its pages takes a place in its tree's `TreeRoom` before it takes a frame, and all files in memory together take at most 7/8 of the machine's memory. Slice 9 adds a host's file, whose pages are kept in the same way.
- **`Front`**: the private pages of one space, by address. It has no lock, because it belongs to the list of mappings, and whoever changes a page has that alone (SLICE2.md, section 4, item 1). With one for each mapping, as this plan had it at first, whoever cuts or joins mappings would have to move pages.
- **`Mapping`**: `{ range, prot, max_prot, kind, tag: u64 }`. The tag belongs to the process's personality. The kind is one of:
  - `Reserved`
  - `Shared(Source)`
  - `Private(Option<Source>)`, and a `Source` is an object, the first of its pages that is mapped, and the most rights that anybody can get there
- **`Space`**: `{ change: Mutex<Notes, ChangeL>, layout: RwMutex<Layout, LayoutL> }`. The `Layout` has the mappings, the front and the page tables. **So whoever changes an entry has all of that alone,** and needs no other lock. `change` is for whoever changes the mappings or copies them. The notes are three addresses for the personality.

A private mapping is two levels deep at most: the front, then its back. I rejected chains of shadow objects, which grow with each fork and need collapsing.

### 6.3 A page fault

**Get what you need before you take the lock.** A fault can need one new page and a few table nodes. `resolve` puts those in a `Spare` first, holding nothing. So a shortage is met with no lock held, and nothing inside the lock can fail for memory. An unused `Spare` serves the next page.

Then, with the layout lock held for reading:

1. Find the mapping. If there is none, or the access isn't allowed, return a typed `Fault` to the personality. The *mapping* decides which fault it is, never the page table.
2. Look into the front, and lock the back if needed. If the page is there, `fill` in the same hold.
3. **Copy-on-write.** If this front holds the only count, raise the entry to writable. Otherwise mark the slot `Busy`, remove the old translation, run its `Shootdown`, copy into the spare page, set the slot `Present`, and fill.
4. If the slot is `Busy` or must come from the host: let go of the layout lock, wait on that slot, and start again from 1.

- **Step 2 closes the race with truncation.** Truncation takes the page out of the object first, then removes translations. A fill in the same hold as the lookup is either seen by that sweep, or finds the page gone.
- **Step 3 rules out the symptom in #4243,** a sibling reading the old value after a copy-on-write break. (Its cause was never confirmed.) Nobody can map the new page until the old translation is gone everywhere.
- **Step 4 isn't a retry loop.** Each restart follows a wait that finished, and the page stays held across it.

Nothing waits for the host while it holds a layout lock.

### 6.4 Copies to and from user memory

```rust
/// One copy in progress: what is left, and the frames it has reserved. It lives on its thread's stack.
pub struct Transfer<'s> { space: &'s Space, left: UserRange, done: usize, spare: Spare }

impl Transfer<'_> {
    /// Move bytes until none are left. The only way kernel code reads or writes user memory.
    pub fn run<H: MayWaitForever>(&mut self, at: &mut At<H>, me: &Current, k: Access,
        f: &mut dyn FnMut(&mut [u8])) -> Result<(), AccessError>;   // Killed, or Fault { done }
}
```

Pipes, sockets, `epoll_wait`, `wait4`, file reads and signal frames all use it. In the old code each had its own "refused, park, come back", which is why one bug lived in three places (`handoffs/fork.md`). `f` only copies bytes, so nothing deep runs beneath the lock.

**My rule: the copy happens in the lock hold that proves the page is there.** For each page, take `LayoutL`. If the entry allows the access, copy up to 4 KiB in that hold, through the kernel's own map of RAM. If not, `resolve` makes the page present and does the copy *in the hold that fills the entry*. A fork can't get in between, so every fault delivers its page. Bytes leave a pipe or socket only after they are copied.

**`machine.md`'s rule (its K5): copy through the user address; on a fault, stop, repair the page in thread context, and try again.** It's faster when nothing faults. But nothing holds the page between the repair and the second try, so nothing bounds the tries. That is the shape of #4374.

**There is a third way, and it has evidence.** PR #4383 tries the plain hardware copy once, and sends only a refused copy to a held one. Runs lost went from 7 of 60 to 0 of 60. An uncontended read was no slower on an earlier commit (median 5.64 µs, against 5.91 µs on `main`).

**The smallest measurement that decides:** on the bare image, read 1 byte and 64 KiB from a pipe through both paths, alone and with four threads of one process, on one hardware backend and one soft CPU. About 150 lines.

- *If my path costs under 20% more* on both sizes, it is the only path. There is then no recovery table and no kernel-mode page fault, and the CPU's guard against touching user memory stays on.
- *Otherwise* add the hardware copy as a first try whose only failure path is `Transfer::run`.
- *Either way* "repair and try again" goes. Until it is measured, build only my path.

My guess is 30 to 50 ns for each page's walk *(estimate)*, against 42 ns measured for a whole system call on an M4 (`machine.md`, section 2). So small reads are where it could lose. On a soft CPU it may win, since the kernel's own map needs no TLB lookup there.

The futex check under a bucket lock uses `peek_u32`, which reads only if the entry is present. Otherwise the caller lets go, faults the page in and starts again.

### 6.5 Fork, files, flushing, running out

**`Space::duplicate`**, with the layout lock held for writing:

1. Lower the parent's writable private entries to read-only, and flush.
2. For each mapping, clone the `Ref`s. Make a new front that shares the pages of the old one.
3. Return a space with **empty page tables**.

If memory runs out, drop the half-made child. The parent needs no repair, because its lowered entries just fault again. Pages that are `PROT_NONE`, untouched or shared need no special case. *The price* is a fault for each page the child touches: a handful for fork-then-exec, about 16,000 for fork-and-compute over 64 MiB (risk 3).

**File pages.** A fill is a host operation owned by the page's slot. If the thread that asked is killed, the page still arrives and is kept. Write-back is owned by the object, and `fsync` waits for "clean" on it.

**TLB flush** is the machine layer's. The core decides what to flush, holds the pages until it's done, and never waits for one under a spinlock.

**Who hears that there is no memory** (#4964, #4980). Whoever finds no free frame gets in line, and whatever comes back goes to that line in order. The line is dry once each CPU that had memory on its drain list when somebody became the first has emptied that list, no memory is ending, and nobody is looking for unused pages any more. Then the first in line hears that there is none, if it can do without, such as a call. A page fault can't, and only waits: the picker, a thread of the kernel's own, ends one memory with every program that has it (SLICE2.md, 2.8). The line isn't dry again before all that this memory had is back, so one memory ends where one is enough. An end waits for nobody in line, so everybody's wait ends. A thread that is killed in line leaves it at once and hears that it was killed, never that there is no memory. A sibling's `execve` may have done that, and then its process goes on. Only a thread that still has a last word for its memory stays. Before all that, pages go back that only came along with another one, if nobody has used them (SLICE3.md, "New memory comes in groups").

**Out of memory.** Holding no lock, the core frees clean file pages. If that isn't enough, it picks a victim (10.3) and waits, killably, for pages to come free. Fork is the one operation that can't know its needs beforehand. On a shortage it drops the half-made child, lets go of the lock, waits in the same way, and starts again.

### 6.6 Is one lock per address space too coarse?

**There is one now (#5146).** The plan had the two below. But whoever changes an entry has the list of mappings alone in any case, because pages and entries change together. So the lock on the tables never kept anybody out, and all it did was to make each new page meet the other CPUs four times more. And a copy to or from a page that is there takes no lock at all: the CPU makes it by itself (6.4, the third way).

What the plan said. There are two, with different jobs:

| | Layout lock | Tables lock |
|---|---|---|
| Protects | the list of mappings | page-table entries |
| Kind | FIFO, sleeping, shared or exclusive | spinlock |
| Held for | a fault; an `mmap`; a whole fork | copying one page, or changing 64 entries |

- **A read into pages that are present takes only the tables lock.** It never shuts out a fork or an `mmap` for longer than one page's copy. That was the hand-off's main complaint about the old lock.
- **During a fork,** other threads go on reading and writing memory, and copying into pages that are still writable. Those that write to a page already lowered wait for the fork to end, as they must.
- **The bound, both ways:** a release hands the lock to the next in line. Each thread has at most one place in the line. So a fork waits for at most one hold by each other thread, and a page of a copy waits for at most one hold by each of them. There's no reservation, no hint and no taking of turns, which is what #4383 needed to get a bound from a try-lock.
- **Only in part:** a spinlock has a line too, but only for whoever has looked 50 times (5.2). After that, each other CPU goes first at most once. If the host stops the one who is next, the others lose 50 looks and go on. Its holds are short, and any thread that misses falls back to the fair lock.

**Owning each page-table page separately** would let four threads copy at once without meeting. I'd not start there. Finding the entry's page means walking tables that another CPU may be freeing, so table pages would have to live until the space dies. *What decides:* 6.4's measurement has a four-thread case. If four threads copy less than three times as fast as one, split the tables lock by page-table page. `Tables` is private to one file, so nothing else changes.

---

## 7. Process lifecycle

### 7.1 One list, one phase

```rust
pub struct Members { list: List<Thread>, retired: u32, phase: Phase }
pub enum Phase { Open, Narrowing(ThreadId), Ending(End), Closed(End) }
pub enum Want { Sole, Closed }                   // `Closed` is granted with the `End` in hand

impl Members {
    /// I've finished with everything that matters. Exactly one caller gets `Last`.
    fn retire(&mut self, me: ThreadId, mine: End) -> Retired;      // NotLast, or Last(End)
    /// My last act. Whoever this releases is granted by the law, in the same hold.
    fn leave(&mut self, me: ThreadId);
}
```

| Phase | Event | Who | Next | Who is woken, by the law |
|---|---|---|---|---|
| Open | `join` | creating thread | Open | — |
| Open | `narrow` | exec's caller | Narrowing. Posts `KILL` to the others | — |
| Open, Narrowing | `end(how)` | any thread, a killer | Ending. Posts `KILL` to all | — |
| any | `retire`, others still active | a thread that is exiting | same | — |
| Open, Ending | `retire`, nobody else active | the last thread | Ending. It must run the process's teardown | — |
| any | `leave`, others remain | the leaving thread | same | a waiter for `Sole`, if one member is left |
| Narrowing | `reopen` | the sole thread | Open | — |
| Ending | `leave`, nobody remains | whoever is last out | Closed | waiters for `Closed` |
| Narrowing, Ending, Closed | `join`, `narrow` | anyone | **refused with `Killed`** | — |

- **The first `end` wins,** and its status is the process's. If nobody called `end`, it's the last thread's own. Every reader, a parent, the embedder or a test, gets it from `Closed`. In the old code the status sat in a side field that ten call sites had to remember to read, and a run hung when one didn't (#4358).
- **`narrow` returns a `Sole` token.** Replacing the address space requires it.
- **A new process may have no threads yet.** It is Open and empty until its first `join`.
- **`KILL` can be posted to one thread.** Exec's narrowing needs that.

### 7.2 A thread's exit

1. `ThreadRole::ending`: things that need user memory (clear the tid word and wake its futex, robust list), then leave the personality's own lists.
2. Drop the thread's references and empty the graveyard, so a pipe's last writer is gone before anyone can see the process end.
3. **`retire`.** One lock hold decides whether anyone else is still active. If not, this thread runs `ProcessRole::ending`.
4. **`leave`.** After this the thread touches nothing of the process.
5. Switch away for good. The next thread on the CPU frees its stack.

A thread in steps 1 to 3 is a member, and exec waits for it. That is the whole rule.

**An exiting thread has already obeyed its `KILL`,** so the bit no longer ends its waits. The hooks get an `Exiting` handle instead of `Cx`. It offers prompt locks, committed waits and user memory, but no `wait`. So a teardown can't be cut short, and can't wait for something that may never happen.

### 7.3 A Linux process, seen by its parent

The parent's `Gate<Children>` holds each child's state. Changes happen under `FamilyL`, then the parent's `SignalsL` for `SIGCHLD`, and in that same hold its gate.

| State | Event | Next | Who is woken |
|---|---|---|---|
| Live | every thread has stopped | Stopped, reported once | one matching `wait4` |
| Stopped | continue | Live, reported once | one matching `wait4` |
| Live, Stopped | the process's teardown ends | Zombie(status, usage), or gone if auto-reaped | one matching `wait4` |
| Zombie | `wait4` takes it | gone. The pid number is released | — |
| any | parent exits | moved to the reaper | the reaper's `wait4`, if Zombie |

A zombie keeps its pid record and its group until it is reaped, so `kill(-pgid)` finds it (#4387).

### 7.4 Fork, vfork and exec

**Fork** is private work, then one public step:

1. Allocate the process, thread, stack and pid numbers. `duplicate` the space and copy the descriptors. The result is a `ForkReady`, which nobody can see.
2. **Commit** under `FamilyL`. `ForkReady::commit` first asks whether it may go ahead: not if the caller is killed, which it also is if its container ends, or if a signal was sent to its whole group, which the personality looks for in a closure. Any other signal waits. If not, nothing has happened: the call is made again if it was a signal. If so, the child goes into its container, and its thread is queued as the last spinlock opens. From there on nothing allocates and nothing can fail.
3. **Link** the child into its family, in the same hold.

`SLICE2.md` (F0) has the signatures, and why they are not what this document first said.

The signal check means `kill(-pgid, SIGKILL)` can't miss the child. The sender walks the group under the same lock, so either the child is in the group, or the parent has the signal.

**vfork** gives the child's first thread a `Loan`. It names the thread that made the call. It must be given back, which opens that thread's gate. The child's first thread does so when it becomes another program, or when it leaves. If the child has made more threads, they may go on in the space beside the parent: Linux doesn't wait for them (record `clone-vfork`).

**Exec:** build the whole new space and a private descriptor table. Then `narrow`. Then, as the only thread: commit the space, move the pid if a sibling had it, reset handlers, close `CLOEXEC` descriptors, `reopen`. One thing can still fail after `narrow`: another *process* that shares the descriptor table grew it meanwhile, and there's no memory to copy the rest. The process then dies, as there's nothing to go back to.

```rust
/// The process's space and this CPU's change together. There is no state in between for anyone to see.
fn commit_space(&self, sole: &Sole, at: &mut At<Top>, cpu: &mut ThisCpu, new: Ref<Space>) -> OldSpace;
```

It's one core function for every CPU type. The architecture supplies only `activate`. Between its first and last line nothing looks for a kill, so an exit always starts from a process and a CPU that agree. In #4358 the process already named the new space while the CPU wasn't on it yet, and x86 and ARM did the steps in different orders. The last thread's exit drops the space in the same way: the process and the CPU let go together.

---

## 8. The ten hardest scenarios

"Allowed" results are from `lessons.md` section 7. All ten come out inside them on paper. Three needed a rule that is easy to leave out. I mark those.

**S1. A process exits while a relative forks.** C's fork holds C's own layout lock and nothing about identity. B retires, takes `FamilyL`, moves C to the reaper, becomes a Zombie in A's gate, and that grants A's `waitpid`. C commits D under the same lock, before or after. *Result:* A gets status 0, C has its new parent, D's parent is C. *Variant:* ignored `SIGCHLD` is never queued, so no fork restarts. Auto-reaped children leave nothing, and the last one makes "none can match" true, which is ECHILD.

**S2. Exec meets a sibling.** The caller narrows. (On `main`, 30 of 150 runs of the first process hung here; `handoffs/exec.md`.)
- *(a) The sibling is inside `exit`:* it is a member until `leave`, whose law grants `Sole`.
- *(b) It has finished:* the caller is already alone.
- *(c) It calls `exit_group(7)`:* if that comes before `reopen`, Ending replaces Narrowing and the status is 7. Otherwise the sibling was already gone.
- *(d) It execs too:* `narrow` refuses it, and it leaves. One new program, once.
- *(e) SIGKILL:* before `Sole`, the caller's wait ends `Killed` and the new space is dropped. After it, the commit finishes because nothing in it looks, `reopen` leaves Ending alone, and the return to user mode runs an ordinary exit on the new space. Narrowing's own kills go only to the *others*, so there is none to take back. Taking one back is where #4358 broke.
- *A thread still being created:* `join` refuses it, and it was never visible.

**S3. A signal between the last check and the sleep.** Every source, whatever it is, queues the signal and calls `post` on one thread. Every wait, whatever it is, arms the same word. So table N1 is one case here:
- *Running:* the bit is set, and `arm` refuses.
- *Arming:* `post` moves it to Woken. Parking fails, and the CPU queues it.
- *Parked:* `post` moves it to Woken and queues it.

A process-wide signal is offered to exactly one thread: the main thread if it can take it, else another that can. The signal state's law says *each pending signal that some thread could take has one thread answerable for it*. A thread that exits or blocks the signal triggers the law, and another is offered it. Waking every candidate and letting them race is how the first version of PR #4370 made a P0. An ignored signal is never offered, so it wakes nobody. Which calls restart is the Linux part's table, from signal(7).

**S4. The last CPU goes idle as work arrives.** CPU 1 puts T on CPU 0's queue. That queue's law sees a better thread than "idle", and wakes CPU 0. The wake is a bit CPU 0 checks as part of halting (`machine.md`, section 9). *Bound to one CPU:* T is placed only on a queue it may use. *Machine stopping:* the monitor parks CPUs without their help, and an idle CPU has nothing to finish.

**S5. Futex: requeue, timeout and wake across two processes.** The key is the memory object and offset, which the waiter's node keeps alive, so different addresses match and private keys don't. The timer claims W's word, whichever bucket W is on, so the deadline survives a move. If the timer won, a wake on B gets `Lost` and reports 0. **Rule: a requeue skips waiters that are already claimed.** Without it, moving one waiter at the moment its deadline fires could move the timed-out one and leave a live waiter on A.

**S6. The kernel is copying as another thread forks.** T1 sleeps holding no lock on memory, so the fork finishes. T1's next page faults inside its `Transfer`, which gives the parent a new page and copies into it in one hold. The child keeps the old page. *Never-ending forks:* the layout lock is first come, first served, so T1 gets a turn between two of them. *A socket:* bytes leave the guest's queue after the copy. *Unmapped end:* `Fault { done }` gives a short count, and the rest stays in the pipe. *A blocking `write`* loops until its count is done, and only an attention stops it early.

**S7. Memory changes under running threads.** Fork lowers T1's entry and waits for its flush before it shares the page, so the child sees one frozen value and no increment is lost. `resolve` decides the fault from the mapping, so a read-only P is `SEGV_ACCERR`. The `Shootdown` holds the old frame until every CPU has answered. Step 5 can't deadlock: interrupts are never off in the kernel, and nobody waits for a flush under a spinlock. *Not proven:* that T1 makes progress if T2 forks without pause. It only needs one instruction between two forks. The soak test should count.

**S8. Close under a blocked call, then reuse the number.** T1's call holds a `Ref` to the socket. `close(5)` empties the table entry, and `open` reuses the number. T1 never looks at the number again. *(a)* Data grants T1's wait. *(b)* Its deadline is its own. The socket closes when T1's `Ref` goes, after its call returns. *(c)* A kill ends T1's wait at once. The late reply belongs to the socket, and fills a kernel page. **Rule: "last descriptor closed" is a separate event from "last reference gone".** Without it, `epoll` would go on reporting a closed socket because T1 still holds it (N12).

**S9. vfork from a busy threaded program.** The child shares the `Space`, so the others go on mapping. Only T1 waits, on its own loan. *(a, b, c)* Exec, `_exit` and a kill all give the loan back. *Variant:* `exit_group(5)` ends T1's wait like any other. The child keeps the space alive, and giving back a loan nobody waits for is harmless.

**S10. Stop, continue and kill a group.** Stop state is part of the Linux signal state. Each thread is offered an attention, and stops *inside* its wait by waiting on the process's job gate. **Rule: "everyone has stopped" can become true in two ways, when a thread stops and when a thread exits.** Both are methods that return `Option<StopComplete>`, a token that can't be dropped, and only `Family::report_stop` takes it. That function checks under the locks that the stop still stands. Without this, a thread that exits during a stop would leave the shell waiting for ever.
- *(a) SIGCONT:* the pipe read goes on waiting, without EINTR. The futex wait checks its word, finds its deadline past, and returns ETIMEDOUT. (Linux documents an exception in restart_syscall(2): after a stop, `select` and `ppoll` don't count the stopped time. The Linux part gives those a new deadline.)
- *(b) SIGKILL:* waits on the job gate end for a kill, so P dies without being continued. Each child's news is taken by one waiter, in one lock hold, so the two never get the same child. A third call finds no children: ECHILD.

**Four more, from the core's own brief:**

- **A timed futex wait while other threads take signals.** Their signals touch other words. For this thread, a wake, the timer and a signal each try one claim. If the signal wins and has no handler to run, the thread checks the word and waits again with its original deadline, inside the call.
- **The last thread exits while another process holds its file table.** The table is a `Ref`. Its files close when the last holder goes. Work tied to the *process*, such as its record locks, is in `ProcessRole::ending`.
- **The last two threads exit together.** Each calls `retire` under one lock. The second finds nobody else active and does the teardown.
- **A container ends as one of its processes forks.** The end marks the census first, and then kills everybody in it in portions. So the commit finds its parent killed, or it finds the mark and kills the parent itself, or the child is on the list by then and is ended with the rest.

---

## 9. The scheduler

### 9.1 The CPU's law

> **While a CPU is in user mode or idle, it will come back into the kernel no later than the next thing it owes: a better thread to run, the end of a time slice someone is waiting for, or a timer.**

```rust
pub struct CpuState { current: Option<RunKey>, ready: ReadyQueue, timers: TimerHeap, promised: Instant, id: CpuId }

impl Law for CpuState {
    fn settle<L: Level>(&mut self, _: &mut At<L>) {
        let look = self.next_look();          // now, slice end (only if someone is ready), or first timer
        if look < self.promised {
            self.promised = look;
            wake(self.id);                    // Arch::wake; on this CPU, just sets `replan`
        }
    }
}
```

The hardware deadline is programmed in **one place**, on the way out of the kernel:

```rust
fn leave_kernel(cx: &mut Cx) {
    loop {
        cx.bury();                            // graveyard
        cx.host.flush();                      // one doorbell for everything started since the last
        cx.take_pending();                    // drains host replies; a wake, an alarm or a switch sets `replan`
        if cx.cpu.replan.take() {             // expired timers are claimed and queued in here
            match cx.plan() {
                Plan::Switch => { cx.switch_away(Fate::Requeue); continue }
                Plan::Stay(by) => cx.alarm_no_later_than(by),
            }
        }
        match cx.me.word.alerts() {
            a if a.has(KILL) => cx.exit(),    // doesn't return
            a if a.is_empty() => return,      // to `enter_user`, which looks at the pending word once more
            _ => { let a = cx.me.word.take_attention(); cx.me.role().attention(cx, a) }
        }
    }
}
```

#4356 had a ready thread, no reschedule pending and no slice timer. #4151 and #3656 had a sleeping thread with a deadline and no timer. This law forbids both states. An ordinary system call pays a few loads and no lock. `alarm_no_later_than` moves the timer only to make it earlier, since on x86 each change leaves the VM.

### 9.2 Policy

- **Order:** `RunKey { band, vtime }`. A higher band runs first. Within a band, the thread that has had the least weighted time runs next. Linux `nice` is a weight.
- **Slice:** 3 ms, and only when someone is waiting. A lone thread gets no timer interrupts.
- **Fairness, stated so it can be tested:** a woken thread runs after at most one slice for each thread ahead of it on its CPU. With one busy neighbour, that is Rule 8's "within one time slice".
- **`sched_yield`** goes behind everyone ready in its band (#4002).
- **Placement:** the last CPU if idle, else any idle CPU the affinity allows, else the last CPU.
- **Stealing:** a CPU about to go idle looks through the other queues once. At the end of a slice, a CPU with threads waiting wakes an idle one. So a wrong guess about which CPU was idle costs at most one slice.
- **Idle:** the CPU drops the user mappings, so no program's flush interrupts it. It then watches its pending word for up to 5 µs before sleeping, about what a sleep adds to the next wake (measured at 4 to 8 µs on an M4). The number is a guess for risk 2 to set.

*Rejected:* one global run queue, a lock every CPU would fight over; and strict round-robin, which can't express `nice`.

### 9.3 When the host stops a vCPU

- **Holding a spinlock:** others spin until it's back. Holds are short, so this is rare.
- **With threads queued:** an idle CPU steals them. If no CPU is idle, they wait.
- **Asked to flush its TLB:** the asker spins until it's back. If the stress test shows this hurts, the answer count becomes a gate.
- **Timers** may be late, never lost. The deadline is compared with the clock, not counted.

---

## 10. Personalities, side by side

### 10.1 A personality is a set of objects

```rust
/// One thread's own state in its personality. The core holds it, calls it, and never looks inside.
pub trait ThreadRole: Send + Sync {
    fn syscall(&self, cx: &mut Cx);
    /// The core couldn't resolve this fault or trap. Fix it, or arrange for user code to hear of it.
    fn trap(&self, cx: &mut Cx, t: Trap);
    /// An alert bit was set. It has been cleared, so look at your own state.
    fn attention(&self, cx: &mut Cx, a: Attention);
    fn ending(&self, cx: &mut Exiting);
}

pub trait ProcessRole: Send + Sync {
    fn ending(&self, cx: &mut Exiting, end: End);
    /// A polite request, from the embedder or from a process of another kind.
    fn ask(&self, at: &mut At<Top>, what: Ask);          // Ask::{Interrupt, Finish}
    fn oom_weight(&self) -> u8;
    fn audit(&self, idle: &AllIdle) -> Result<(), Broken>; // its own laws, section 3.8
    fn describe(&self, out: &mut Report);
}

/// One per personality in the image.
pub trait Kind: Send + Sync {
    fn name(&self) -> &'static str;                       // "linux", "nt"
    fn launch(&self, cx: &mut Cx, into: &Ref<Container>, what: &Launch) -> Result<Ref<Process>, StartError>;
}

/// The only way to start a program without a parent of its own kind.
pub struct Launch<'a> { pub kind: &'a str, pub payload: &'a [u8], pub stdio: [Option<Stdio>; 3] }
```

A `LinuxThread` implements `ThreadRole`. When the core calls `role.syscall(cx)`, `self` *is* the `LinuxThread`, fully typed. Nobody downcasts, and there is no "which kind" field to branch on. Linux code that starts from a pid gets its own types from its own table.

**An image lists its kinds, and that list is the whole difference between builds:**

```rust
// carrick-image-linux                               // carrick-image-both, later
run::<X86>(boot, |k| {                                run::<X86>(boot, |k| {
    k.add(Linux::new());                                  k.add(Linux::new());
});                                                       k.add(Nt::new());
                                                      });
```

The Linux image crate doesn't depend on the NT crate, so its code isn't there. A test lists the built image's symbols and fails if any come from another personality.

*Rejected: a type parameter on the whole core,* `Kernel<P>`. For two kinds, `P` becomes an enum of both, and every Linux function has to be written against that enum. *Rejected: an enum in the core.* That is the branch the charter forbids. *Cost of objects:* one indirect call per system call, trap and attention, a few nanoseconds *(estimate)*.

### 10.2 How each thing reaches the right personality

| | Path |
|---|---|
| System call | `enter_user` returns `Trap::Syscall`, then `role.syscall`. Each module has its own number table, with a small crate per CPU for argument registers |
| Page fault | `resolve` first, for everyone. Only a typed `Fault` it can't fix goes to `role.trap` |
| Exception | `role.trap`. Linux builds a signal frame, NT an exception record. Both write through a `Transfer` |
| Thread state | inside the role object. The core saves the same user registers for all |
| Wait result | the core returns `Got` or `Ended` to the caller, which is the personality's own code. Each has one exhaustive match to its errors |
| Kill | `Process::end` posts `KILL`, and the core's exit path calls the `ending` hooks. `End::how` says why, in neutral words |
| Embedder's request | `Launch.kind` picks a `Kind` by name. `Ask::Finish` is SIGTERM to a Linux process, and whatever NT chooses |

### 10.3 Where the two meet

| Meeting point | Rule |
|---|---|
| **Files and page cache** | One `carrick-files` for both: one node, one `MemObject` per file, so writes and shared mappings agree exactly. It knows names as bytes. Places and mounts are the same for both. Paths, case folding and permissions are each kind's own, and so is how a mount is shown: a folder in Linux, a drive letter in NT. |
| **A running program's file** | One "being executed" count on the file. A Linux write to a running NT program gets ETXTBSY, and an NT write to a running Linux program gets a sharing violation. |
| **NT sharing modes** | Kept among NT opens only. A Linux open neither checks nor sets one, and `unlink` always works. |
| **File locks** | Each kind sees its own. |
| **Owner data on a file** | Each kind stores its own record and ignores the other's. A file with no record for you gets the mount's defaults. |
| **Pipes and loopback sockets** | Neutral streams. Processes in one container share its network by default, so a Linux client reaches an NT server on `127.0.0.1`. |
| **Waiting for a process** | Anyone holding a `Ref<Process>` can wait on `members` for `Closed` and read the `End`. |
| **Signalling** | Three things cross: *kill* (`end`), *interrupt* and *finish* (`ask`). Any other Linux signal to an NT process is refused with EPERM. |
| **Process numbers** | Each kind has its own. The core has none. A process gets a number in the other kind's table only if that side created it. |
| **Permission to touch a process** | Holding its `Ref`. You get one by creating the process, never by looking up a number across kinds. So no mapping between uids and security ids is needed. |
| **Time** | One counter, and one setting that makes it the wall clock. The host sets that. Each kind formats both, and neither can set one. |
| **Debugger** | `ptrace` and NT debugging stay within a kind. The monitor's debugger sees both. |
| **CPU time** | One scheduler. Ordinary threads of both kinds share one band, so neither can starve the other (10.5). |
| **Out of memory** | The core chooses, as memory is shared: the container furthest over its limit, then its biggest process by private pages, scaled by `oom_weight`. The result is `End { how: OutOfMemory }`, which Linux reports as SIGKILL. |

**A page with the time.** Some programs read the time from their memory and never ask the kernel. A kind that gives a container such a page (`ProcessRole::clock_page`) says where the two times lie (`ClockFace`), and the core says when they are written (`clock_page.rs`):
- **Only a CPU on its way back into such a program writes the page,** at the last look before it enters. It does so if the page is 1 ms old, if somebody has heard that a later moment has come (`Owed`), or if the wall clock has been set since. No timer and no interrupt writes.
- **A program that computes is brought out by an alarm** when its page is 4 ms old. The way back sets that alarm each time, and nobody remembers it. So a machine without such a program pays nothing, and an idle one writes nothing.
- **Whoever hears that a moment has come finds it in the page,** also at a CPU whose counter is a little behind. And whoever has read the page hears no earlier time from a call. So a sleep begins no earlier than what the page shows, and a moment that the page shows has come for every call (`Cx::now`, `Cx::left_until`, `Cx::wall_deadline`). The other way round there is no such promise: a program that asks for the time and then reads the page may find it up to 1 ms earlier there.
- **Each container has a page of its own, and its own latest moment** (`Container::owed`). Nothing is promised between two of them: if a program in one tells one in another that a moment has come, the second one's page may be up to 1 ms older. No process changes its container. A copy of a process is in the same one, and shares the page. No other container can get at the page, because it has no name and no descriptor. Whoever has it mapped keeps its memory, and so does each process's role. So it goes with the last of them.
- **Whoever hears that a moment has come notes it before it does anything else:** a thread whose wait has ended by its deadline, and one that asks. A clock of a CPU knows nothing of it. If something else has ended the wait at the same moment, nobody has heard of a time. An object that waits for a time, such as a timer, is a `carrick_sync::Timed`: the core notes the moment and then tells the object, which goes by that moment and by no counter of its own. Nobody else can wait at a clock itself, neither an object nor a thread: it doesn't build.
- **If the kernel ever writes "the time is up" into a program's memory, the page comes first and that word second.** Nothing does so yet. A kind asks `Cx::left_until` whether a moment has come, and never compares `Kernel::now` itself, or nobody would note that it was told.
- **One 64-bit store isn't one step on every CPU** if it begins 4 bytes behind a multiple of 8, and neither is a read there (`Arch::store_halves`). So a number has its high half twice, and the second one is written first. Whoever reads the high half, the low one and then the second high one never takes halves of two numbers for one, if the CPU stores in one step or shows the low half first.
- **One case is left:** a CPU that makes two steps of the store and shows the high half first. A reader can then find the new high half twice with the old low one between them. Its number is up to 2³² too large, which is 4.29 s if it counts nanoseconds, and its next read is right again. That can only happen where a number begins 4 bytes behind a multiple of 8, and only when its high half changes. By their manuals, Intel's CPUs inside a line of the cache and arm64 with LSE2 inside 16 bytes make one step of it. AMD's manual doesn't promise it. Nobody here has seen such a store or looked for one, and neither the model nor the fake CPU can show it. Two stores wouldn't help, because some programs read all 8 bytes at once.

**Deliberately not possible between them:** sharing an address space or a descriptor table; moving a thread or process to the other kind; signals beyond those three; `ptrace`; futexes or named events that wake the other side; joining each other's process groups, sessions, jobs or namespaces; enforcing NT's sharing modes on Linux programs. They talk through files, streams and memory-mapped files.

### 10.4 A child of the other kind

**Yes, in two ways, and neither is in the first proof.** An embedder's request goes through `Kernel::launch`: a name, and a `Launch` with a payload, three standard streams and an image. The personality of that name makes the roles, and the program gets a container of its own.

A running program starts one through `Cx::launch_inside`. The child begins empty too, but it is in its maker's container, and **its roles come from the caller**: only the maker's personality knows what the child gets from its maker. No personality is looked up or asked. Beside the roles it takes only a description, the bytes that say what to load, and they count for the container. From there on both are one way: the same first thread, the same `load`, the same end. So a cross-kind child needs roles of the other kind, and whoever starts one gets them from that personality.

**`execve` of an NT program from Linux** should *look* like exec and *be* a launch. The Linux process keeps its pid, parent and group. It drops its memory and other threads, launches the NT program as a new process, and waits for it. It passes on interrupt, finish and kill, and ends with the child's code. Its parent sees an ordinary child. About 250 lines in the Linux part *(estimate)*.

*Rejected: turning the process into an NT one in place.* Its pid, group, pending signals and descriptors would belong to a process whose threads know nothing about them, and every Linux table would have to allow for that.

The other direction is simpler, since NT creates processes instead of replacing them. **Until NT exists, exec of its file format answers ENOEXEC.**

*Still open:* who adopts orphaned Linux processes in a container whose first process is NT. I'd have the Linux part reap them itself.

### 10.5 Checked against Windows NT, on paper

Sources are Microsoft Learn's public pages: [waiting on several objects](https://learn.microsoft.com/en-us/windows/win32/api/synchapi/nf-synchapi-waitformultipleobjectsex), [events](https://learn.microsoft.com/en-us/windows/win32/sync/event-objects), [`PulseEvent`](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-pulseevent), [APCs](https://learn.microsoft.com/en-us/windows/win32/sync/asynchronous-procedure-calls), [`TerminateThread`](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-terminatethread), [priorities](https://learn.microsoft.com/en-us/windows/win32/procthread/scheduling-priorities), [nested jobs](https://learn.microsoft.com/en-us/windows/win32/procthread/nested-jobs), [`VirtualAlloc`](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualalloc), [exception dispatching](https://learn.microsoft.com/en-us/windows/win32/debug/exception-dispatching), [file sharing](https://learn.microsoft.com/en-us/windows/win32/fileio/creating-and-opening-files) and [cleanup against close](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/irp-mj-cleanup). Rows about sections, handles and names are from general knowledge.

| NT needs | How it maps | What it shaped in the core |
|---|---|---|
| Events, semaphores, mutexes, timers, waiting on threads and processes | Each is a `State`. "Abandoned" is a field of `Got` | — |
| An auto-reset event stays signalled "until a single waiting thread is released" | My reading: `SetEvent` releases a waiter *there and then*, so a `ResetEvent` straight after can't undo it | **The changer grants** |
| `PulseEvent` releases those waiting "at the moment it is called" | `pulse`, the same call as `FUTEX_WAKE` | `pulse` |
| Wait for any of 64, lowest ready index first | `wait_any` visits in order | — |
| Alertable waits. An APC runs only if the wait wasn't already satisfied | An alert bit that only alertable waits accept, and one winner | Waits take a set of accepted bits |
| Suspend, resume, terminate one thread, terminate all but me | An alert bit and a gate; `KILL` to one thread; `narrow` | Kill can be per thread |
| Create a process without fork, then add a thread from another process | `Process::new`, `Space::map`, `join` | Processes may be empty, and every verb names its target |
| Sections, images, copy-on-write views | `MemObject`, `Private` over a back | — |
| Reserve, then commit; 64 KiB placement; a region's base | `Reserved`; an alignment argument; the mapping's tag | All three |
| Structured exceptions | `role.trap`. The debugger's first look is a wait inside it | Full register access |
| Handles, cleanup before close | `HandleTable<E>` with NT's own entry, and the handle count | Two counts (2.3) |
| **32 strict priority levels** | **Not kept exactly.** Strict levels would let one NT thread starve every Linux program. Levels 1 to 15 become steep weights in the shared band. 16 to 31, and Linux's real-time classes, are higher bands that a container must be allowed to use | `band` |

**What NT would still need, left out now:**

- **Wait-for-all isn't exact.** Setting and at once resetting the last event can be missed. The documentation accepts this for `PulseEvent`. I don't know how much software relies on it for `SetEvent`.
- **Nested jobs.** `Container` is one level, and job limits form a tree, as Linux cgroups do.
- **I/O into a user buffer after the call returns** needs pinned pages that fork copies at once.
- **Commit limits,** and priority boosts.
- **A suspended thread that is waiting** may be granted something here. I found no public statement of what NT does.

None of these changes the word, the gate, the lock order or the page-table rule.

### 10.6 What side by side costs now

| | Cost |
|---|---|
| Core | About **150 lines**: kinds and launch, neutral `End` and `Ask`, the memory victim. One type parameter goes away |
| Files and sockets | No new features. The code moves from the Linux crate into neutral crates, plus about **100 lines** of error tables that `host.md` asks for anyway |
| Proof that it works | A **toy personality** in the tests, about **250 lines**: three calls and its own exit codes. It shares a pipe and a file with a Linux process in one kernel, and each waits for and kills the other |
| Speed | One indirect call per entry |
| NT code | None |

**The risks:** the neutral file layer has only one real user until NT arrives, so it may turn out Linux-shaped. The guard is that *nothing is added to it for NT now*. And one kernel means a bug in either module can take down both, which a Linux-only image avoids.

---

## 11. Crates and size

| Crate | Holds | May depend on | `unsafe` | Lines |
|---|---|---|---|---:|
| `carrick-sync` | levels, `Locked`, word, `Gate`, `Mutex` | nothing | yes | 800 |
| `carrick-arch` | the guest CPU trait (`machine.md`) | nothing | traits only | — |
| `carrick-mem` | `Ref`, pools, frames, page maps, `Space` | sync, arch | yes | 2,550 |
| `carrick-kernel` | threads, scheduler, processes, containers, host operations, roles | sync, arch, mem, `carrick-hostif` | one module (stack switch) | 3,550 |
| `carrick-files`, `carrick-net` | the guest half of `host.md` | kernel | **forbidden** | separate |
| `carrick-linux` | the Linux personality | kernel, files, net, `linux-abi` | **forbidden** | separate |
| `carrick-nt` (later) | the NT personality | kernel, files, net | **forbidden** | separate |
| ISA leaves, `linux-abi`, image crates | leaves | as needed | yes | — |

**What enforces it.** Following the lessons, no check reads source text.

- **Dependencies:** a test reads `cargo metadata` against this table. A neutral crate that can't depend on `linux-abi` can't name an errno.
- **No global state, no foreign code:** a test reads the built image's symbols. Writable data belongs only to the boot leaf.
- **Lock rules:** compile-fail tests for a wrong order, a sleep or user memory under a spinlock, and a prompt lock held into a host wait.
- **Lost wakes:** `carrick-sync`, the real code, runs under `loom` with seeded mistakes that must be caught: no `settle`, park before leaving the stack, take before claim, two winners, unlink from the old gate after a requeue, move a claimed waiter.
- **Everything else:** the all-idle audit and "not yet" injection, on every program.

**Rules for tests, from the hand-offs:**

- **No default answers.** The core's traits have no default methods. A test double must answer every call it gets, and an unexpected one fails the test. Six old tests passed while every exec they drove died, because a trait's default refused a step nobody had modelled.
- **Tests read what the scheduler reads.** A test learns how a process ended from `Closed`, as its parent does. There are no getters for tests.
- **Reruns are counted.** `resolve` counts its restarts, and each contention test asserts a bound, so a livelock that happens to finish still fails.
- **Take it back between any two steps.** In hosted tests, a sibling's fork, `mprotect` or `munmap` lands before each step of a `Transfer`.
- **Both directions, for ever.** One thread forks without pause beside others in each kind of wait, then the reverse, from the first process and from a forked child.

| Part of the core | Lines |
|---|---:|
| Sync | 800 |
| `Ref`, pools, frames | 650 |
| Page maps, objects, spaces, faults, copies, flush | 1,900 |
| Threads, switch, scheduler, timers | 900 |
| Processes, containers | 650 |
| Entry, exit, roles and launch, boot, out of memory | 550 |
| Host operations | 250 |
| Address waits, byte stream, handle tables | 700 |
| Reports, the idle audit, injection | 500 |
| **Total** | **6,900** |

These are non-test lines, estimated by part. If the core reaches 9,000 before the first proof passes, stop and ask what crept in.

**I'd refuse to add before the first proof:** kernel preemption; worker threads or deferred work; RCU; priority-inheritance futexes; huge pages; swap; NUMA; CPU hot-unplug; real-time guarantees; freezing, and limits beyond counters; page-table prefill at fork; a second copy path, unless 6.4's measurement asks for it; a try-lock that returns "busy"; any generation number; anything only NT would use. From the end of slice 4 on, work on NT may ask the core for something neutral, through the core lane. Its own code has crates of its own.

---

## 12. The riskiest guesses

**1. "The changer grants" is both right and fast enough.** Direct hand-off means a contended lock always goes to a sleeping thread, which can cost throughput.
*Prototype:* the real `carrick-sync` under loom with the seeded mistakes, and a hosted harness with a toy pipe, futex and exec drain. About 800 lines plus 700 of tests.
*It fails if* loom finds a hole, or if contended hand-off is more than twice as slow as letting a running thread barge in. For the second, prompt locks could spin briefly before sleeping.

**2. Waking another CPU is cheap enough, and a kernel that is never preempted responds fast enough, on every backend.** On an M4 a wake was measured at 2 µs for a running CPU and 6 to 10 µs for a sleeping one (`machine.md`, section 2). I have no figure for KVM or the soft CPUs.
*Prototype:* a pipe ping-pong and a futex storm on two and four CPUs, with the real scheduler law. About 600 lines on the bare image `machine.md` builds first.
*It fails if* wake-to-run on the other CPU is more than twice that of a stock Linux guest on the same hypervisor.

**3. Empty page tables after fork are affordable.** A child that touches everything pays a fault per page, and a soft CPU pays most.
*Prototype:* spaces, private mappings, `resolve` and `duplicate` on the guest from risk 2, with 6.4's copy measurement. About 1,350 lines. Measure fork-and-exit and fork-and-touch-64-MiB against native Linux.
*If it fails* (over twice native on hardware), fill the child's entries at fork for pages the parent had mapped. That only warms a cache.

**Watched, not guessed:** 16 KiB stacks, by the high-water test. The neutral file layer, by the toy personality now and by NT later.

---

## 13. Contracts, checked one by one

I read `machine.md` (16:15), `host.md` (16:11), `reuse.md` (16:09) and `lessons.md` (16:17), all from 2026-12-22.

### `machine.md`

| | It asks the core for | |
|---|---|---|
| K1 | A stack per thread, blocking by switching | **Met** |
| K2 | Act on `pending` in three places. Nothing called from an interrupt | **Met** (section 4). Its conflict note is closed |
| K3 | An idle CPU drops the user mappings first | **Met** (9.2) |
| K4 | A live entry never changes frame without absent, flush, wait. Pages freed only after | **Met** by `Shootdown` |
| K5 | A faulting user copy returns to the core, which repairs and tries again | **Refused.** Rule, reason and deciding measurement in 6.4 |
| K6 | A space is destroyed only when no CPU has it active | **Met.** The CPU holds a `Ref` |
| K7 | System-call registers, signal frames and vDSO live in a personality-and-CPU crate | **Met,** one such crate per personality and CPU |
| K8 | Kernel mappings fixed after boot, except stack slots | **Met** |
| §2 | Move the alarm only to make it earlier; hand out frames densely; the core picks the idle poll | **Met:** 5 µs to start |
| §3 | A thread that faults in the copy-on-write gap waits for the space's lock | **Changed.** It waits on the page's slot, so other pages aren't held up |
| §3 | Out of address-space ids is "try again" from fork | **Changed.** Fork waits while dead spaces are being cleared. EAGAIN only if 65,535 are alive |
| §6, H4 | Give blocks back; hear that memory is short | **Refused for now.** Nothing in the allocator prevents it |

**What I need from it:** the first thing to run after a switch is a core hook on the new stack; one clock for all CPUs; on a soft CPU, a kernel write to a page with translated code drops that code. **New, for side by side:** `Trap::Syscall` carries the number inside the `SVC` instruction, and a software interrupt's vector arrives as data, since NT programs use both (to confirm by black-box test). Both x86 segment bases are saved.

### `host.md`

| | It asks the core for | |
|---|---|---|
| K1 | A one-shot that remembers an early reply | **Met:** a `Gate` with a one-time state |
| K2 | Three kinds of wait | **Met:** `wait` that accepts attention, `wait` that accepts only a kill, `wait_committed` |
| K3 | User copies that can fault, block and report progress | **Met** by `Transfer` |
| K4 | Frames owned by the request, not clonable | **Changed.** True for a fill, whose slot is `Busy`. During write-back the page stays mapped, so the request holds a count on it |
| K5 | The scheduler calls `flush` at three points, and `drain` with interrupts off | **Changed.** Each CPU drains its own ring at the pending check, with interrupts on. No handler touches the ring |
| K6 | Threads block while owning a request | **Met** |
| K7 | An exit is reported only after its output has drained | **Met:** the report waits on the streams |
| §2.3 | Requests in flight in a `static` | **Changed.** That table hangs off `Kernel` |
| §3.3 | 48 opaque bytes of owner data per file | **Changed for side by side:** small tagged records, one per kind |
| §1.2 | `System` is an image and *its personality's name*; `Launch` names no kind | **Must change there.** An image lists its kinds, and each launch names one |
| §5.3 | Commands `Freeze` and `Limits` | **Refused before the first proof.** `Stop` is `Ask::Finish`, then `end` |

### `reuse.md`

| | It asks the core for | |
|---|---|---|
| 6 | 4 KiB pages, four levels, and the kernel sets the arm64 access flag | **Met.** The flag is set in `fill` |
| 7 | Only system registers the soft CPU knows; memory-mapped APIC | Not the core's. **`machine.md` wants x2APIC**, and those two must settle it |
| 8 | x86 flushes by interrupt, arm64 by broadcast | **Met,** inside the leaf |
| 9 | The kernel picks its own spare page-table bits | **Met:** it uses none |
| §8 | Whether the core journals page-table edits | **No.** Nothing from the old descriptor transactions is needed |

### `lessons.md`

| It asks the core for | |
|---|---|
| `Step`, `Watch` and `Reserved`, or something as strict | **Changed:** `Gate`, `Ended` and `ForkReady` or `Sole` (section 1) |
| One sleep function | **Met** |
| A walk that re-checks each sleeper when all CPUs are idle | **Met** (3.8) |
| A hook at each place that may say "not yet" | **Met:** three places |

---

## 14. On the charter

I'd change none of its decisions. Two sentences need a second look:

1. **Decision 11, "an edit on the host shows in the guest at once".** That holds for `read` and `stat`. It can't hold for a page a guest program has already *mapped*, unless the host watches the file and tells us. `host.md` 3.5 says the same. The charter should state the exception.
2. **"The core never asks which one it is serving."** The scheduler and the memory victim choose between processes of different kinds without asking which is which. The price is that NT's strict priorities aren't kept (10.5).

---

## 15. The first four slices

Each one runs real programs, and each has every CPU running from the start. **A slice closes when its programs pass on KVM and the soft CPU, on x86-64.** Both run on one Linux machine from the same kernel image (`reuse.md`, section 6). The same programs must then pass on arm64 under HVF before the *next* slice closes. Soft arm64 joins when its engine can run two CPUs at once.

"Rows" are the ladder in `lessons.md` section 6. The idle audit runs with every program from slice 1, and "not yet" injection from slice 2. A call or option that isn't built answers ENOSYS and is counted.

Line counts are non-test estimates for the core, the Linux part and the neutral crates. They leave out the machine layer, the engines and the harness.

### Slice 1. It starts

- **Built:** all of `carrick-sync`. Pages, private memory, `resolve` without copy-on-write, `Transfer`. Threads, the scheduler law, idle and alarms. One process, its exit, `Kind` and `launch`. The idle audit, the report and the trace. A static ELF loader and about 20 calls.
- **Faked, with its limit:** the program arrives as bytes in the launch, so there are no files. Standard input is empty. Any fault ends the process.
- **Must pass:** rows 1 to 3 (`hello`, glibc and musl start-up, registers, heap, mappings). Two kernel threads pass a token between two CPUs a million times, with the wake aimed at the idle gap (S4, N4). Loom, with every seeded mistake caught. The toy personality beside `hello`. No objects left at exit.
- **Lines:** core 4,550, Linux 900, neutral 250. Its size is mostly the sync, memory and scheduler base, which every later slice uses.

### Slice 2. Fork, wait, pipe, exec

- **Built:** `duplicate` and copy-on-write. `Members` in full, families, zombies, `wait4`. Pipes, descriptors with two counts, vfork, exec.
- **Faked:** files are a read-only tree in memory, given at launch. `sigaction` takes only "default" and "ignore", and no signal is delivered except death.
- **Must pass:** rows 4 to 8, in the forms root, forked child and exec'd child. `exitfork` and `subshell` from row 19 (S1). A `Transfer` with its page taken back before each step. The same kernel memory after N and 2N rounds (N6). 6.4's copy measurement, settled here.
- **Lines:** core 1,050, Linux 2,300, neutral 400.

### Slice 3. Threads, futexes and death

- **Built:** `clone` with threads, wait-on-address with requeue, timed waits, slices, stealing, affinity, `wait_any`, `exit_group`, exec with siblings.
- **Faked:** `kill` accepts only SIGKILL. No other signals.
- **Must pass:** rows 10 to 13 and 18. The `exec_witness` rows with threads, and an exec beside a sibling at every stage of leaving. SIGKILL on each side of an exec's commit. A thread that forks without pause beside readers that never stop, and the reverse, with the reruns counted. S2, S5, S6 on pipes, S7, and S9 but for its signals. S8 with a pipe for the socket: close the descriptor under a blocked read, then reuse the number. N3, N5 on pipes, N7, N8. The fourth form, a child forked by a second thread.
- **Lines:** core 600, Linux 1,300.

### Slice 4. Signals and job control

- **Built:** signals with their offering law, handlers and restart on both CPUs' frame formats, interval timers, stop and continue, groups and sessions, `poll` and `epoll` on pipes, `Ask`, the memory victim.
- **Faked:** `/proc` has only `/proc/<pid>/task`, which the stop matrix reads. Standard input is a host stream with no terminal. No sockets.
- **Must pass:** rows 14 to 17, 21 and 22, and `killpgz`. S3 and S10. Table N1 for every wait that exists, N2, N9. A budget for one signal: one `post`, and at most one switch. Then **row 24, the threaded process stress**, without its socket rows, for 30 minutes with twice as many threads as CPUs. That is the first proof's first half, apart from sockets.
- **Lines:** core 250, Linux 2,600, neutral 150.

**After four slices:** about 6,450 lines of core, 7,100 of Linux and 800 neutral. The other 450 core lines are file-backed pages, which come with the fifth slice: files, a terminal and a shell from a real image. Sockets, S8 as written, and the package install follow.

**What this order leaves unproven longest:** the file layer that both personalities will share. If the owner wants that risk earlier, slice 5's files could go before slice 4's signals, because static BusyBox running a simple pipeline needs very little of either.
