# Carrick next: the design

For #4395, against the charter at `da5f037897`. Written 2026-12-22. It combines `core.md`, `machine.md`, `host.md`, `reuse.md` and `lessons.md`, which stay beside it as appendices. **Where they differ from this file, this file wins. What this file doesn't mention stands as they have it,** such as the scheduler (`core.md` 9) and the x86 flush protocol (`machine.md` 3).

Nothing here has been built, and the Rust hasn't been compiled. Sizes are my estimates, in non-test lines. #4397 has a first result, #4398 has prototype code, and #4400 has nothing yet.

## 1. The idea in one page

**What it is.** A library that runs a small virtual machine inside your process. The VM runs carrick's own kernel, and that kernel runs unmodified Linux programs in as many containers as you like. NT programs can join them later. The VM uses KVM or HVF, or a soft CPU on Linux hosts that have neither.

**Who owns what.**

| | Owns |
|---|---|
| **The guest kernel** | Every process, thread, address space, page, signal, pipe, descriptor, name, mount, socket and wait |
| **The host side** | One block of RAM, one host thread per CPU, open host files and sockets. It opens a name, moves bytes, and says what happened |
| **A personality** (Linux, later NT) | What its programs see: numbers, paths, permissions, signals, error codes. It belongs to a process, never to the machine |

The two sides share a table of requests. The guest fills one in and rings a doorbell. The host answers each exactly once and raises an interrupt. No thread owns a request: the file page or the socket does.

**What makes the old bugs impossible.** `lessons.md` found a cause for 367 kernel defects.

| Old bug | Count | What stops it now |
|---|---:|---|
| Two owners, or a second path | 99 | One kernel, one way in for every call. The interface to the host has no word for a thread, a signal or a wait |
| "Not ready yet" became an error or a dead run | 70 | "Not ready" isn't a value. The code sleeps until there is an answer |
| Exit, exec and fork crossing each other | 48 | One list says who is in a process. A thread is on it until its very last act |
| Lost wake-ups | 38 | No code sends wake-ups. Whoever changes a state hands the result to the waiter, under the same lock |
| A page written or reused too early | 27 | A page can't be reused until every CPU has let go of it, and the compiler tracks who holds it |

**What it doesn't fix.**

- **Knowing Linux.** 32 of the 367 were plain mistakes about Linux or a CPU. Only running the same program on real Linux finds those.
- **The soft CPU.** We import those engines. Today the x86 one fails with two CPUs, and the arm64 one can't run two at once (section 6.1).
- **The breadth of Linux.** A package manager needs hundreds of small behaviours. That's work, not design.
- **Isolation between containers.** They share one kernel, so a kernel bug can cross. Nobody has reviewed this design for security. Don't run untrusted code.

## 2. The architecture

```
HOST PROCESS                                 THE VM
embedder, or carrick-cli                     programs: Linux, later NT too
  | Fs, Net, stdio, clock                      | system calls, faults
carrick          API, folders, reactor       carrick-guest-linux   a personality
  ^ | requests and replies                   carrick-files, -net   neutral objects
  | v (slot table in RAM)                    carrick-kernel        threads, processes, requests
carrick-machine  CPU threads, RAM, loader    carrick-mem           pages, address spaces
  |                                          carrick-sync, -arch   waiting, the CPU trait
carrick-kvm | -hvf | -soft-*  <==========>   carrick-cpu-x86 | -arm64
              doorbell, halt ->    <- interrupt, kick
              carrick-wire: the only code that both sides compile
```

| Crate | Holds | May depend on | New lines | Imported |
|---|---|---|---:|---:|
| `carrick-wire` | boot record, slots, requests, replies, `End`, `Racy`, crash and trace records | nothing | 900 | |
| `carrick-sync` | lock order, `Gate`, the thread's word | nothing | 800 | |
| `carrick-arch` | the guest CPU trait | nothing | 200 | |
| `carrick-mem` | `Ref`, frames, page maps, spaces, copies | sync, arch, wire | 2,550 | |
| `carrick-kernel` | threads, scheduler, processes, containers, requests, `Stream` | the four above | 3,950 | |
| `carrick-files` | nodes, names, page cache, overlay, in-memory trees | kernel and below | 3,200 | |
| `carrick-net` | sockets, ports, loopback | kernel and below | 1,800 | |
| `carrick-cpu-x86`, `-arm64` | registers, entry, switch, page-table entries, interrupts (leaves). The assembly builds only for the guest | arch, wire | 2,250 | |
| `carrick-linux-abi` | numbers, structures, signal frames per CPU (leaf) | arch, the CPU leaves | 1,900 | |
| `carrick-guest-linux` | the Linux personality | everything above | 11,600 | |
| `carrick-machine` | backend trait, RAM, CPU threads, loader, crash file | wire | 950 | |
| `carrick-kvm`, `carrick-hvf` | hypervisor adapters (leaves) | machine, cpu-model | 1,400 | 481 |
| `carrick-cpu-model` | the one x86 CPUID we show (leaf) | nothing | | 894 |
| `carrick-soft`, `-soft-x86`, `-soft-arm64` | soft TLB and code arena; the two engines (leaves) | machine, cpu-model | 4,900 | 28,839 |
| `carrick` | embedding API, folders, workers, reactor | machine, backends, wire | 3,150 | |
| `carrick-linux` | host side: Linux container builder | carrick, linux-abi | 450 | |
| `carrick-oci`, `carrick-cli` | image pull, unpack, command line | carrick-linux | 1,200 | 1,704 |
| `carrick-ladder` | test runner, toy personality | anything | 1,250 | |
| **Total** | | | **42,450** | **31,918** |

A tiny binary crate per kernel file lists its personalities. **The core is `sync`, `mem` and `kernel`: 7,300 lines. At 9,000 we stop and ask what crept in.** That's 400 more than `core.md`, for 6.2's changes.

**Dependency rules, checked from `cargo metadata`.** Only leaf crates may name an instruction set, a hypervisor or a host OS. Only `*-linux*` crates may name Linux. `files`, `net` and `guest-linux` forbid `unsafe`. Only the CPU leaves and the boot binary may have writable statics, checked from the kernel file's symbols.

**Merged or dropped.** `carrick-boot` and `carrick-hostif` become `carrick-wire`. The code arena joins `carrick-soft`. One crate per personality *and* CPU becomes `carrick-linux-abi`. The old model checker isn't imported: loom runs the real code.

**Words.** *Space*: an address space. *Flush*: a TLB flush; for requests we *ring*. *Image*: a container image; the file we boot is the *kernel file*. *Tree*: a folder handed to the guest. *Stream*: the guest end of a host byte stream. *Broken*: the kernel contradicts itself.

## 3. Ten rules

Cite them by name in review. Each is held by a type or a test.

| Name | The rule | Held by |
|---|---|---|
| **OWNER** | Every fact has one home, in the guest. The host holds bytes, descriptors and slot numbers | Type: `carrick-wire` has no thread, wait, signal or address space. The host knows a program it started only by a job number |
| **DOOR** | Every call from every thread enters through `ThreadRole::syscall`. An unwritten call answers ENOSYS and is counted | Type: there's no "forward". Test: each program runs as the first process, a forked child, a child forked by a second thread, and an exec'd child |
| **GATE** | One way to sleep. Whoever changes the state grants the waiter, in the same lock hold | Type: no wake function exists. Test: loom on the real code; whenever all CPUs are idle, every sleeper is re-checked |
| **NOT-YET** | "Not ready" is never a value. An operation may start again only after a wait that finished, and each restart is counted | Type: `Ended` and `Broken` don't convert to an error code. Test: say "not yet" at the *n*th place, for every *n* |
| **LEAVE** | A thread is a member of its process until its last act. The end status travels with the event | Type: `Members`, `Sole`, `Closed(End)`. Test: exec beside a sibling at each stage of leaving |
| **HELD** | An entry is added, and user bytes are touched, only under the lock that keeps the page there | Type: `Tables` is private, and `Racy` exists only inside the hold. Test: a fork or unmap lands between any two steps |
| **SHOOT** | A page leaves an address space only inside a `Shootdown`, which owns it until every CPU has flushed | Type: dropping one unrun is a bug. Test: freed frames are poisoned |
| **RANK** | Locks have one order. No sleep under a spinlock, and no host wait under a layout lock | Type: the wrong order doesn't build. Compile-fail tests |
| **SLOT** | A request belongs to an object, has a reserved slot, and is answered exactly once. Take the permit last, and never wait while holding one. No destructor waits for the host | Type: `Permit`, `InFlight` by value, and a `ReplyTo` that answers when dropped. Test: a folder that never answers stops nothing else |
| **LEAF** | Only leaves name an instruction set, a hypervisor, a host OS or a personality | Test: `cargo metadata`, and the kernel file's symbols |

**When the kernel contradicts itself, the damage reaches as far as the state it was found in.** One process's state ends the process. One container's ends the container. Memory, or anything containers share, stops the machine.

## 4. The interfaces

### 4.1 Shared bytes (`carrick-wire`)

```rust
/// Bytes that somebody else may be changing. No method returns a reference to plain bytes.
pub struct Racy<'a> { at: NonNull<u8>, len: usize, life: PhantomData<&'a Cell<u8>> }
impl Racy<'_> {
    pub fn copy_to(&self, out: &mut [u8]);  pub fn copy_from(&self, src: &[u8]);
    pub fn move_to(&self, to: &Racy<'_>);  pub fn word(&self, at: usize) -> Option<&AtomicU32>;
}
pub struct End { pub how: How, pub code: u32 }  // `code` is in the dying process's own terms
pub enum How { Exited, Faulted, Killed, OutOfMemory, KernelBug }
```

User memory is a `Racy` in the kernel, and guest RAM is a `Racy` on the host.

### 4.2 The backend (`carrick-machine`)

```rust
pub trait Backend: Sized + Send + Sync + 'static {
    type Cpu: Cpu;  type Options;  // Cpu isn't Send
    fn create(cfg: &VmConfig, own: Self::Options, bell: Arc<dyn Bell>) -> Result<(Self, HostFacts), CreateError>;
    fn ram(&self) -> &Arc<GuestRam>;  // one mapping, never moved
    fn bind(self: &Arc<Self>, seat: Seat, entry: &EntryState) -> Result<Self::Cpu, CpuError>;
    fn interrupt(&self, cpu: CpuId);  // wakes it if idle; several may merge
    fn kick(&self, cpu: CpuId);  // its current or next `run` returns Kicked
}
pub trait Cpu {
    fn run(&mut self, all: &Sealed) -> Stop;  // doorbells and idle are handled inside
    fn registers(&mut self) -> Result<RegisterFile, CpuError>;
}
pub enum Stop { Kicked, Halted(HaltCode), Broken(BackendFault) }
pub trait Bell: Send + Sync { fn ring(&self, cpu: CpuId); }  // on that CPU's thread; never does I/O
pub struct HostFacts { pub counter_hz: NonZeroU64, pub max_ram: u64, pub platform: [u64; 4] }

impl GuestRam {
    pub fn bytes(&self, at: Gpa, len: u32) -> Result<Racy<'_>, OutsideRam>;
    pub fn wrote(&self, at: Gpa, len: u32);  // the soft CPU drops code made from here
}
```

`bind` uses up a `Seat`, and `Sealed` proves that every CPU exists, because HVF fixes the set once one runs. `platform` carries the interrupt controller's addresses to the CPU leaf.

### 4.3 The guest CPU (`carrick-arch`)

```rust
pub trait Arch: Sized + 'static {
    type Regs: UserRegs;  type Extra: Default + Send;  type Pte: PteFormat;
    type Root: Send + Sync;  // page-table root and hardware tag
    type Flush: Flush;  // must be waited for
    fn enter_user(regs: &mut Self::Regs) -> Trap;  // an ordinary call that returns
    fn save_extra(out: &mut Self::Extra);  fn load_extra(from: &Self::Extra);
    unsafe fn switch(from: &mut SavedSp, to: SavedSp);
    fn prepare_stack(s: &mut KernelStack, entry: extern "C" fn(usize) -> !, arg: usize) -> SavedSp;
    fn activate(root: &Self::Root);  fn activate_kernel();
    fn flush(root: &Self::Root, range: VaRange) -> Self::Flush;
    fn publish_code(frame: Frame);
    fn cpu() -> &'static CpuHead;  // id, and the `pending` word: ALARM | WAKE | HOST
    fn now() -> Ticks;  fn alarm(at: Option<Ticks>);
    fn idle();  // returns once `pending` is non-zero
    fn wake(cpu: CpuId);  fn doorbell();  fn halt(code: HaltCode) -> !;
}
pub enum Trap { Syscall { imm: u16 }, PageFault { va: UserVa, access: Access }, Fault(UserFault), Pending }
```

Interrupts stay on in the kernel. A handler sets a bit in `pending` and returns; on x86 the flush handler also flushes. The kernel acts on the bits before user mode, before sleep, and in `breathe()` inside long loops. There are no user-copy functions here (section 6.1).

### 4.4 Waiting (`carrick-sync`)

```rust
pub trait State: Send {
    type Want: Copy + Debug;  type Got: Send;  const NAME: &'static str;  const FIFO: bool = false;
    fn ready(&self, want: &Self::Want) -> bool;  // may look only at `self` and `want`
    fn take(&mut self, want: &Self::Want) -> Self::Got;
}
impl<T: State, L: Level> Gate<T, L> {
    pub fn with<H: Level, R>(&self, at: &mut At<H>, f: impl FnOnce(&mut T, &mut At<L>) -> R) -> R;  // then grants
    pub fn try_now<H: Level>(&self, at: &mut At<H>, want: &T::Want) -> Option<T::Got>;
    pub fn wait<H: MayWaitForever>(&self, at: &mut At<H>, me: &Current, want: T::Want, until: Until) -> Result<T::Got, Ended>;
    pub fn wait_prompt<H: MaySleep>(&self, at: &mut At<H>, me: &Current, want: T::Want) -> T::Got where T: Prompt;
    pub fn wait_committed<H: MayWaitForever>(&self, at: &mut At<H>, me: &Current, want: T::Want) -> T::Got where T: HostChange;
}  // also wait_unless (futex), pulse (FUTEX_WAKE), requeue; and wait_any over several gates
pub enum Ended { Killed(Killed), Attention(Attention), TimedOut }
pub struct Until { pub deadline: Option<Instant>, pub accept: Accept }  // a kill is always accepted
```

`At<H>` means "the latest lock I hold is H". It may be lent as a later level, never an earlier one. Each thread has one atomic word, which a grant, a timer, a signal and a kill all try to claim. One wins. `core.md` 3 has the proof and every wait.

### 4.5 Memory and user copies (`carrick-mem`)

```rust
pub struct Space<A: Arch>     { layout: RwMutex<Layout<A>, LayoutL>, tables: Locked<Tables<A>, TablesL> }
pub struct MemObject<A: Arch> { pages: Gate<PageMap<A>, PagesL>, source: Option<Ref<dyn PageSource<A>>> }
// PageMap: page index -> slot (Absent, Filling, Present..), and the list of mappings of this object

pub trait PageSource<A: Arch>: Send + Sync {
    /// Ask for absent pages and return. The reply settles the slots; waiters sleep on the object's gate.
    fn fill(&self, at: &mut At<SizeL>, me: &Current, object: &Ref<MemObject<A>>, from: u64) -> Result<(), Ended>;
}
impl<A: Arch> Space<A> {
    pub fn map(&self, at: &mut At<Top>, m: NewMapping<A>) -> Result<UserVa, MapError>;  // also unmap, protect
    pub fn duplicate(&self, at: &mut At<Top>, me: &Current) -> Result<Ref<Space<A>>, NoFork>;  // child tables empty
    pub fn resolve<H: MayWaitForever>(&self, at: &mut At<H>, me: &Current, va: UserVa, k: Access) -> Result<(), AccessError>;
}
/// The only way kernel code touches user memory.
pub struct Transfer<'s, A: Arch> { space: &'s Space<A>, left: UserRange, done: usize, spare: Spare }
impl<A: Arch> Transfer<'_, A> {
    pub fn run<H: MayWaitForever>(&mut self, at: &mut At<H>, me: &Current, k: Access,
        f: &mut dyn FnMut(&Racy<'_>)) -> Result<(), AccessError>;
}
pub enum AccessError { Killed(Killed), Fault { done: usize } }
```

`SizeL` is the last lock that may be held into a host wait. Page tables are a cache of the page maps, and an entry never goes from one page straight to another. `resolve` never waits for the host while it holds the layout lock: it lets go, calls `fill`, waits for the slot, and starts again.

### 4.6 The process and its end (`carrick-kernel`)

```rust
pub enum Phase { Open, Narrowing(ThreadId), Ending(End), Closed(End) }  // in Gate<Members, MembersL>
impl<A: Arch> Process<A> {
    pub fn end<H: Level>(&self, at: &mut At<H>, how: How);  // anyone who holds a Ref; code is 0
    pub fn narrow(&self, at: &mut At<Top>, me: &Current) -> Result<Sole, Ended>;  // exec
    pub fn commit_space(&self, s: &Sole, at: &mut At<Top>, cpu: &mut ThisCpu<A>, new: Ref<Space<A>>) -> OldSpace<A>;
    pub fn reopen(&self, s: Sole, at: &mut At<Top>);
    pub fn closed(&self, at: &mut At<Top>, me: &Current, until: Until) -> Result<End, Ended>;
}
impl<A: Arch> Cx<'_, A> { pub fn end_process(&mut self, end: End); }  // only a process sets its own code
```

**How a thread goes, in this order:** `ThreadRole::ending`, which may touch user memory; drop its references; `retire`. The last one out lets go of the space together with its CPU, which frees a vfork parent. It then runs `ProcessRole::ending`, which closes files first and makes the zombie last. `leave` ends it.

### 4.7 Personalities (`carrick-kernel`)

```rust
pub trait ThreadRole<A: Arch>: Send + Sync {
    fn syscall(&self, cx: &mut Cx<A>, imm: u16);
    fn trouble(&self, cx: &mut Cx<A>, t: Trouble);  // a fault the core couldn't resolve
    fn attention(&self, cx: &mut Cx<A>, bits: Alerts);
    fn ending(&self, cx: &mut Exiting<A>);  // has no `wait`
}
pub trait ProcessRole<A: Arch>: Send + Sync {
    fn ending(&self, cx: &mut LastOut<A>, end: End);  // no `wait`, and no user memory
    fn ask(&self, at: &mut At<Top>, what: Ask);  // Interrupt or Finish
    fn oom_weight(&self) -> u8;
    fn audit(&self, idle: &AllIdle<A>) -> Result<(), Broken>;
    fn describe(&self, out: &mut StallReport);
}
pub trait Personality<A: Arch>: Send + Sync {
    fn name(&self) -> PersonalityName;
    fn admit(&self, what: &Launch) -> Result<Roles<A>, StartError>;  // prompt: no host, no user memory
    fn load(&self, cx: &mut Cx<A>, what: &Launch) -> Result<(), StartError>; // on the new process's first thread
}
pub struct Launch { pub personality: PersonalityName, pub payload: Bytes, pub stdio: [Option<Ref<Stream>>; 3] }
```

| | Linux | NT, on paper |
|---|---|---|
| `syscall` | table per CPU; `imm` ignored | table per CPU; `imm` is the service number on arm64 |
| `trouble` | builds a signal frame | builds an exception record |
| `attention` | "you have a signal to look at" | an APC, or suspend |
| Fork, exec | `duplicate`, `narrow`, `commit_space` | none. It creates an empty process, then adds a thread |
| Handles | descriptors, `CLOEXEC` | `HANDLE`, access rights, cleanup before close |
| `ask(Finish)`; killed by the other kind | SIGTERM; its parent sees SIGKILL | its own choice for both |

They share file nodes and their pages, streams, loopback, `closed`, and one scheduler. `core.md` 10.3 to 10.5 has the full rules and the check against NT's documentation. A **toy personality** of about 250 lines runs in the tests from slice 1, so neutral code always has two users.

### 4.8 Host operations (`carrick-wire`, `carrick-kernel::host`, `carrick`)

```rust
pub enum FileOp    { Walk, List, Read, Write, Make, Link, Rename, Remove, Change, Sync, Usage, Release }
pub enum StreamOp  { Open, Recv, Send, Accept, Option, Close }
pub enum ControlOp { NextCommand, Report }
pub struct Reply   { pub count: u64, pub error: Option<HostError> }  // how much happened, and why it stopped

pub struct Permit { slot: SlotId }  // belongs to one tree, one stream, or control. Dropping it grants the next waiter
enum InFlight<A: Arch> {  // indexed by slot; private to the guest
    Fill { object: Ref<MemObject<A>>, run: PageRun, frames: Frames },
    Call { cell: Ref<Call>, held: Held },  // one thread waits on `cell`, or has died
    Stream { stream: Ref<Stream>, half: Half },
    Command { held: Held },
}
impl<A: Arch> HostPort<A> {  // one per CPU; no interrupt handler touches it
    pub fn start(&mut self, permit: Permit, request: Request, owner: InFlight<A>);
    pub fn ring(&mut self);  // one doorbell for everything started since the last
    fn drain<H: MaySleep>(&mut self, at: &mut At<H>);
}
pub(crate) struct ReplyTo { /* host side */ }  // dropped unanswered, it answers with an error and retires the tree
impl ReplyTo { pub fn send(self, reply: Reply); }
```

**Every slot has an owner from birth:** 64 per tree, 3 per stream, 2 for control. There is no general pool. Host files to close go on a list that the tree's next free slot carries, so closing never waits. The rest is `host.md` section 2.

### 4.9 Embedding (`carrick`, `carrick-linux`)

```rust
let machine = Machine::new(linux())?;  // KVM or HVF, else the soft CPU
let out = machine.run(Container::new(Tree::dir("rootfs")?.frozen()).command(["/bin/echo", "hello"]))?.wait_with_output()?;

impl Machine {  // also builder: cpus, memory limit, backend, clock, entropy
    pub fn new(system: System) -> Result<Machine, Error>;  // a kernel file; it lists its personalities
    pub fn run(&self, what: impl Into<LaunchSpec>) -> Result<Running, Error>;  // returns once it has loaded
    pub fn shutdown(self, grace: Duration) -> Result<(), ShutdownError>;  // joins every thread
}
impl Running {
    pub fn wait(&self) -> Result<End, Error>;  pub fn stop(&self, grace: Duration) -> Result<End, Error>;
    pub fn kill(&self) -> Result<(), Error>;  pub fn exec(&self, what: impl Into<LaunchSpec>) -> Result<Running, Error>;
}
pub trait Fs: Send + Sync + 'static {  // blocking; one directory step at a time, never a path
    type Node: Send + Sync + 'static;
    fn root(&self) -> Result<Found<Self::Node>, HostError>;
    fn lookup(&self, dir: &Self::Node, name: &Name) -> Result<Found<Self::Node>, HostError>;
    fn read(&self, node: &Self::Node, at: u64, into: &mut GuestBuf<'_>) -> Reply;
    // also attr and list. The half that changes things defaults to ReadOnly. host.md 1.3 has it all
}
pub trait Net: Send + Sync + 'static { fn connect(&self, to: SocketAddr) -> Result<HostSocket, HostError>; /* listen, datagram */ }
```

`Reply`, `End`, `HostError`, `Name` and `Attr` are the wire's own types, so both ends use the same ones. The library installs no signal handler and keeps no global state.

## 5. Six traces, end to end

Each becomes a test in the slice shown. `→` is a call, `⇒` crosses the VM boundary.

**1. `write(1, "hi")`** (slice 1)
1. `Arch::enter_user` returns `Trap::Syscall` → `ThreadRole::syscall`, where `self` is a `LinuxThread` → `sys_write` → descriptor table → `Ref<Stream>`.
2. `stream.out.wait(Room)` grants the right to write → `Transfer::run(Read)` → `Tables::with_page` lends the page as `Racy` → `move_to` the stream's buffer.
3. `stream.out.with(commit 2 bytes)`. No `Send` is outstanding → `HostPort::start(permit, Send, InFlight::Stream)`. The call returns 2.
4. `leave_kernel` → `HostPort::ring` → `Arch::doorbell` ⇒ `Cpu::run` → `Bell::ring` copies the slot, parses it once and queues it. The CPU goes straight back in.
5. The reactor writes the bytes → `ReplyTo::send` → `Backend::interrupt` ⇒ `pending |= HOST` → `drain` → `stream.out.with(room is back)`. If more bytes came, the same permit starts the next `Send`.

*One exit. Later writes, made while that `Send` is out, share the next.*

**2. `read(3, buf, 4096)`: the file isn't cached and `buf` was never touched** (slice 3)
1. `sys_read` locks the file position (`PositionL`) → `Node::read` → `object.pages.with`: the slot is Absent.
2. `PageSource::fill`: allocate frames, wait for one of the tree's permits, mark the slots Filling in one hold, `HostPort::start(permit, Read, InFlight::Fill)`. If another thread got there first, drop the permit.
3. `object.pages.wait(Settled, kill only)` → the thread leaves its stack → `ring` ⇒ a worker calls `Fs::read` straight into the frames → `ReplyTo::send` ⇒ `drain` → `Fill` settles the slots, and the gate hands our thread a `PageRef`.
4. `Transfer::run(Write)`: `buf` has no entry → `resolve` takes a zeroed spare page, then the layout lock (shared), the mapping's private pages (`FrontL`) and `TablesL`. It fills the entry and **copies in that same hold**, so no fork can get in between.

*The lock ranks only rise: 8, 20, 70, 80. One exit.*

**3. A dynamically linked program: fork, exec, exit** (fork in slice 2, exec in 3)
1. **Fork.** `Space::duplicate`: layout lock held alone → `Tables::restrict` → `Shootdown::run` (`Arch::flush`, wait) → clone the page references. Then under `FamilyL`: no signal waiting, container still open → `ForkReady::commit`, which can't fail → `Runnable::place`. The child's tables are empty, so its first instruction faults and `resolve` fills the entry.
2. **Exec.** `Dir::lookup` → the loader builds a new `Space`: the program and `ld.so` as private mappings over file objects, and the arguments copied from the old space. All of that can fail harmlessly. Then `narrow` → `Sole` → `commit_space` (process and CPU change together, `Arch::activate`) → reset handlers, close `CLOEXEC` → `reopen` → drop `OldSpace`, which frees a vfork parent.
3. **`ld.so` runs.** A code page faults → `resolve(Execute)` → `publish_code` if the page is new → fill. A write to a data page copies it.
4. **Exit.** `Cx::end_process(End { Exited, 0 })` → the order in 4.6 → the zombie goes into the parent's gate, which grants its `wait4` → `leave` → `Closed`.

**4. A kill reaches a thread that is waiting for the host** (slice 3; a change in flight in slice 8)
1. T sleeps as in trace 2, on a folder that never answers. `sys_kill` → under `FamilyL`, `Process::end(Killed)` → the `KILL` bit goes into T's word. T was parked, so it's queued to run.
2. `wait` takes T off the gate and returns `Err(Killed)`. `?` carries it up and releases the file position. `leave_kernel` sees `KILL` and starts the exit. The process can be reaped at once.
3. The request still belongs to the file. A late reply settles the pages and returns the permit. If none comes, that tree is one slot and a few frames short, and nothing else notices.
4. **If T was renaming a file,** it's in `wait_committed`, which a kill can't end. T exits when the host answers (charter decision 10). If the host never does, `shutdown` returns `Stuck` and names the folder.

**5. Two Linux processes and one toy process share a file** (reading in slice 3, writing in 6)
1. Linux walks a path, the toy uses a flat name, and both end in `carrick_files::Dir::lookup`, which returns the same `Ref<Node>`, because nodes are found by file id.
2. A node has one `MemObject`. Process A maps it shared and B calls `write`: same frame, so A sees the bytes at once. The toy reads through the same `Node::read`.
3. Owner data on a file is a list of tagged records. Each personality reads only its own.
4. The toy started a third Linux process with `launch`, so it holds a `Ref<Process>`. It calls `end(Killed)` and waits in `closed`. The code is 0, so nobody mistakes a toy number for a Linux status.

**6. Boot** (slice 1)
1. `Machine::new` reads the kernel file's note: protocol, instruction set, personalities, first registers → `Backend::create` → copy the segments → write the boot record → one thread per `Seat`: `bind`, `all_bound`, `run(&sealed)`.
2. ⇒ The CPU leaf starts with paging already on, sets up the interrupt controller from `platform`, and calls `carrick_kernel::run::<X86>`. CPU 0 builds the `Kernel`. The others wait for its flag, and each drains its ring once.
3. The kernel starts one **control thread**, which starts `NextCommand`. When that arrives, `Machine::new` returns.
4. `machine.run(..)` answers it with a launch. The control thread calls `Personality::admit`, makes the process and its first thread, and posts the next `NextCommand`. The new thread runs `load`, tells the control thread "started" or why not, and enters user mode.

## 6. Conflicts, decided

### 6.1 The ones we knew about

| Conflict | Decision | What would flip it |
|---|---|---|
| **User copies:** repair and retry (`machine.md`), or copy while the page is held (`core.md`) | **Held, and it's the only path.** The CPU's guard against touching user memory stays on, and `Arch` loses four functions | *Prototype, 150 lines, slice 2:* read 1 byte and 64 KiB from a pipe, with one thread and with four. If held costs over 20% more on hardware at either size, try the plain hardware copy once, then `Transfer`. "Repair and try again" goes either way. If four threads copy under three times as fast as one, split `TablesL` |
| **x86 interrupt controller:** x2APIC, or the memory-mapped one the soft CPU has | **x2APIC everywhere.** RAM has no hole, and a wake is one register write. The soft engine knows the mode switch but not the registers: about 150 lines | Nothing I expect |
| **One personality per kernel file, or a list** | **A list, in the file's own note.** `Launch` names one, and the host library refuses an unknown name | Nothing |
| **LSE atomics for arm64 programs on the soft CPU** | **Required and advertised on every arm64 backend.** #4398's prototype can run each one as a host atomic, so far only under emulation. Older code still uses `LDXR`/`STXR`, so those must work too | Wrong results in #4398 on real arm64 hardware |
| **"An edit on the host shows at once"** in a page a program has mapped | **It shows at the next `read`, `stat`, `open` or `mmap`.** A page already mapped may stay old until then | A real workload that needs it. Then the host watches the folder |

**The first prototype result changes the order of work.** `core.md` and `reuse.md` both start with KVM and the soft x86 CPU. #4397 shows that this engine fails with two CPUs all by itself: it runs stale code, and loses updates that cross a page. KVM doesn't.

**So hardware goes first: KVM on x86-64 and HVF on arm64.** `reuse.md` chose soft partly because hosted CI can run it. Hosted CI can run KVM too: `main`'s `x86-kvm-dispatch.yml` does. Starting on both CPU types also keeps neutral code neutral. **Each soft engine then joins in two steps:**

1. **Taking turns.** One host thread runs all the guest's CPUs, and a seed picks the order. That needs no parallel correctness, it's close to what the arm64 engine does today, and it's the race finder that `lessons.md` rates highest. Any row of #4397's table that also fails this way is fixed first.
2. **In parallel,** once its two-CPU table has no failures, idle and under load.

### 6.2 The ones nobody had noticed

1. **One dead folder could freeze every file.** `host.md` promises it can't, but each CPU had one general pool of 256 slots, and threads stuck on one folder would use them up. → *Each tree and each stream owns its slots.*
2. **Closing a socket had no slot.** A stream's two slots may both be busy when `Close` must go out, often from a reply handler, which can't wait. → *A third slot per stream.*
3. **Nobody ran the embedder's commands.** `host.md` sends the guest a `Start`, `core.md` bans worker threads, and loading a program waits for files. → *One control thread that never waits for a file. Each program loads itself on its own first thread, so a stuck load can be killed.*
4. **Nothing recorded who maps a page.** Truncating, writing back or refreshing a file must change every address space that has the page, and nothing could find them. → *Each `MemObject` lists its mappings, under its own lock.*
5. **A killed thread could strand a file name.** `host.md` gives the lock on a name to the lookup in flight, but in `core.md` a lock can't leave its thread's stack. → *Lookups take no lock. Two threads may ask for the same name twice, which is harmless. Only changes lock names, and their thread always stays for the answer.*
6. **The request table named types above it:** files and sockets, from crates that depend on it. → *It names only `MemObject`, `Call` and `Stream`, and `Stream` moves into the kernel crate.*
7. **User memory was handed out as `&mut [u8]`.** Another thread may be writing it, which is undefined behaviour in Rust. The host side forbade it and the kernel side didn't. → *`Racy` on both sides.*
8. **An ordinary `write` wouldn't have compiled.** It locks a file's position and then its size, and `core.md` gave both the same rank. → *Three ranks: position 8, name 10, size 12.*
9. **Errors could overtake output.** Stdout and stderr were separate streams with no order between them, so `echo a; echo b >&2` could print `b` first. → *When both lead to the same place, they're one stream.*
10. **The clock depended on exits we work to avoid.** The wall clock was refreshed when a CPU left the VM, which may not happen for minutes. A pause was to stop time, which no backend offers. → *A host thread updates a shared time page every second, and a pause changes an offset on it.*
11. **An exit code could be misread.** `End` held "the ender's own status", so an NT process ending a Linux one could pass a number that looks like an exit code. → *Only a process sets its own code.*
12. **A quick edit could be missed.** Comparing a file's times on `open` misses a second edit within one clock tick. → *Cached pages of a shared folder count only if the file's last change is over a second older than the read that filled them.*
13. **A bug in shared state would have ended the wrong thing.** `core.md` ends one container for a contradiction in the file layer, but containers share files. → *The rule at the end of section 3.*
14. **The test plan needed machines that can't exist:** one laptop running both instruction sets on the soft CPU, and one job running both arm64 lanes. → *Section 8.*

**Smaller ones, settled.** `carrick-linux` named two crates, one on each side. A dying kernel had two ways to say so: now it's the crash record and `halt`, and the `Fatal`, `Log` and `Entropy` requests go. The boot record didn't say where the interrupt controller is: `platform` does. An idle wait on a Mac costs no exit, as measured, not one as in `host.md`. We count exits, switches, faults and flushes, not instructions, which not every backend can count.

## 7. The build plan

**Reading files comes before signals.** Half of this architecture is the interface to the host, and `core.md`'s order left it unproven until the fifth slice. A shell pipeline needs files and exec, but only the default action of a signal. Writing files and terminals come after signals, since Ctrl-C needs them.

**A slice closes** when its programs pass on every backend that has joined, with at least two CPUs, and the idle check has found nothing. The next may start in crates the open one doesn't touch.

| | Demonstration | Backends | New lines |
|---|---|---|---:|
| **1** | A static `hello` and a toy program, side by side | KVM x86-64, HVF arm64 | 7,600 |
| **2** | A C program forks a storm of children that exit as it forks | same | 4,550 |
| **3** | `sh -c 'seq 1000 \| sort -rn \| head -3'` from a host folder | + soft x86-64, taking turns | 5,300 |
| **4** | A dynamically linked `sort --parallel=4` | + soft x86-64 in parallel, soft arm64 taking turns | 5,600 |
| **5** | **The threaded process stress: first half of the proof** | + soft arm64 in parallel: all four | 5,200 |
| **6** | A shell in a Debian image: job control, coreutils, a local package | all four | 8,050 |
| **7** | **`apt-get install git gcc`, then compile and run: second half** | all four | 6,150 |

Row, S and N numbers are from `lessons.md` sections 6 and 7.

**Slice 1. Hello.** *First, one interface pull request:* the signatures of section 4, compiling, with no bodies. Then eight people work in separate crates.
- *Built:* boot, CPU leaves, adapters, `Gate`, private memory, `Transfer`, control thread, stdout, trace ring, crash report. #4400 should supply first versions of the leaves and adapters.
- *Faked:* the program arrives as bytes in the launch. Every page is mapped up front, and a page fault ends the program. There are no time slices.
- *Must pass:* row 1. A token passed between two CPUs a million times, aimed at the idle gap (S4, N4). Loom, with every seeded mistake caught. An exact count of exits. Two machines in one process, on KVM.
- *Parallel:* `wire` and `carrick`; `machine` and `kvm`; `hvf`; both CPU leaves; `sync`; `mem`; `kernel`; Linux, toy and runner.
- *Stop if* the Mac loses interrupts both ways (section 9), loom finds a hole that needs a second way to wake, or it isn't running **five working days** after the interface lands. That's a limit, not an estimate.

**Slice 2. Children.**
- *Built:* page faults, copy-on-write, `duplicate`, `Members`, families and zombies, `wait4`, pipes, C library start-up, "not yet" injection.
- *Faked:* the program still arrives in the launch. `sigaction` accepts only default and ignore, and a signal can only kill.
- *Must pass:* rows 2 to 6 and the pipe programs of row 7. `exitfork` and `subshell`, where the old carrier passed 0 of 10. S1. The same kernel memory after N and 2N rounds (N6). The copy and fork measurements.
- *Parallel:* `mem`; `kernel`; Linux processes; Linux pipes and descriptors; runner. The soft x86 import starts beside it.
- *Stop if* fork and then touching 64 MiB costs over twice native, even with the child's tables filled at fork.

**Slice 3. A pipeline from a folder.**
- *Built:* file requests, `Tree::dir`, workers, page cache, exec, two containers from one folder.
- *Faked:* folders are frozen and read-only. Everyone is root. `/dev/null` is the only device.
- *Must pass:* `execpipe`, row 8 without threads, the one-pipeline lines of row 25. A folder that never answers, with 100 threads stuck on 100 of its files, stops nothing else.
- *Parallel:* `files`; `carrick` folders; Linux exec; `soft-x86`.
- *Stop if* handing a request to a worker takes over twice #4400's limits, even when an idle CPU helps.

**Slice 4. Threads.**
- *Built:* `clone`, futexes, timers, time slices, stealing, `exit_group`, exec beside siblings, vfork.
- *Faked:* `kill` accepts only SIGKILL.
- *Must pass:* rows 10 to 13 and 18 to 20. S2, S5, S6, S7. S8 with a pipe, S9 without signals. N3, N5, N7, N8. A thread that forks without pause beside endless readers, and the reverse, with restarts counted.
- *Parallel:* `sync` and scheduler; Linux threads; Linux futexes; each soft engine.
- *Stop if* a contended hand-over is over twice as slow as letting a running thread take the lock, even with a short spin first. If #4397's table isn't clean, the slice closes without parallel soft x86-64 and the owner hears why.

**Slice 5. Signals.**
- *Built:* handlers, restart, stop and continue, groups and sessions, interval timers, `poll` and `epoll`, the out-of-memory victim.
- *Faked:* `/proc` has only what row 22 reads. No terminal, no sockets.
- *Must pass:* rows 14 to 17, 21, 22, and `killpgz`. S3, S9, S10. N1 for every wait that exists, N2, N9. Then row 24 without sockets, for 30 minutes with twice as many threads as CPUs, on all four backends.
- *Parallel:* signal state; frames for each CPU; job control; `poll` and `epoll`; `soft-arm64`.
- *Stop if* any stress failure has no explanation. Nobody builds slice 6 on top of one.

**Slice 6. A distribution image.**
- *Built:* the scratch layer, overlay, permissions, `/proc`, `/dev`, terminals, unpacking.
- *Faked:* the image is a saved file, not pulled. Scratch lives in guest RAM and must fit there.
- *Must pass:* rows 9 and 25 to 28, N10. Trace 5, writing.
- *Parallel:* `files`; Linux paths and permissions; `/proc` and `/dev`; terminals; `carrick-oci`.
- *Stop if* `carrick-files` needs something only Linux wants, or the list of unwritten calls the image hits grows for two weeks.

**Slice 7. The network.**
- *Built:* sockets over host sockets, loopback, DNS, image pull, the command line.
- *Must pass:* rows 23 and 29, row 24 with sockets, S8 as written, N11, N12. **That's the whole first proof.**
- *Parallel:* `net`; `carrick` reactor; Linux sockets; command line; soft CPU speed.
- *Stop if* more than 3 of 25 scripted socket sequences differ from Linux because of the design. That prototype runs before the slice starts.

**Straight after the proof, slice 8: your own folder, writable** (charter decisions 10 and 11). The proof doesn't need it. The design keeps its places: `wait_committed`, the list of mappings, and shared or frozen folders.

## 8. How we work on this branch

| Loop | What runs | Where | Target |
|---|---|---|---|
| **Save** | Neutral crates as ordinary Rust tests with a fake CPU; loom | any laptop | 60 s |
| **Push** | Every ladder program so far, on real Linux and then on what this host has | Linux: KVM and soft. Mac: HVF | 3 min |
| **Pull request** | Five jobs: checks; KVM x86-64; soft x86-64; soft arm64; HVF | hosted Linux for four, one signed Mac | 10 min |
| **Nightly** | The stress, 30 minutes per backend, new seeds | the same | any failure stops the line |

- **`next` is always green.** No baseline, no list of known failures. A lane that didn't run is red. Each run includes one program that must fail, and a list of programs that must have run.
- **Linux first.** A program that has never run on real Linux can't be merged as a test.
- **A verdict never comes from a clock.** The idle check names a hang, and one long limit protects the machine. A soft CPU failure prints its seed.
- **One mechanism per pull request,** with the program it makes pass. Each new test is broken once on purpose.
- **Review** is never by the author's own agent, and cites the ten rules by name. If a second round finds new serious problems, stop and redesign.
- **The interface files have one keeper.** A change to `wire`, `arch` or a trait in section 4 is its own pull request, with both sides updated.
- **An import is two commits,** copy then trim (`reuse.md` 5), and arrives only when something uses it. Whoever writes the Linux part doesn't read the old `kernel/src/dispatch`.

**What we refuse to have:** ledgers, receipts and baselines; checks that read source text; retries; tests that assert a gap; environment switches; a compatibility path beside a new one; stacked pull requests; reports in the repository; worker threads in the kernel; a second way to sleep, wake, copy or exit.

## 9. Size, risks and stops

**First proof: about 42,000 new lines, and 32,000 imported before trimming.** Of the new ones, about 28,000 are guest, 7,000 host, 5,000 soft CPU, 900 shared and 1,300 test runner.

### The riskiest guesses, in order

| | Guess | Prototype | It fails if | Then |
|---|---|---|---|---|
| 1 | The soft engines can be made correct in parallel | **#4397, #4398, running.** x86 fails today. arm64 has only run under emulation | any row still differs from hardware after the fixes | Hardware slices go on. The proof stays open on soft, and the owner decides |
| 2 | On a Mac, a host interrupt always wakes an idle CPU, and a kick always stops one | **#4400, running.** A million of each | one is lost | A kick that its own CPU thread turns into an interrupt. If kicks fail too, stop |
| 3 | "Whoever changes the state grants the waiter" is right and fast enough | `carrick-sync` under loom, and a contended pipe: about 1,500 lines, in slice 1 | loom finds a hole, or it's over twice as slow | Let internal locks spin briefly first |
| 4 | Handing each file request to another host thread is fast enough | **#4400, running** | over 10 µs on KVM or 15 µs on a Mac | A CPU about to idle does the work itself |
| 5 | Held copies, and empty page tables after fork, cost little | slice 2 | over 20% slower; over twice native | One hardware try first (6.1). Fill the tables at fork |
| 6 | The soft CPU is fast enough to use | in-code returns and the kernel window: 500 to 800 lines, before slice 7 | over 10 times native on plain compute | It proves correctness only |
| 7 | Guest sockets over host sockets act like Linux at the edges | host only, 900 lines, before slice 7 | see slice 7 | A packet stack moves up |

### How this redesign could fail

| How | Tripwire |
|---|---|
| **Second-system syndrome.** Everything we learned goes in at once | The core passes 9,000 lines, a slice passes 1.5 times its size, or a type has no user in the current slice |
| **The old split returns.** Someone needs one fact from the host "just this once" | A request that names a thread, signal or wait. OWNER has no exceptions |
| **One wait can't be a `Gate`,** so a second kind appears | The first pull request that sleeps any other way stops the line |
| **Soft becomes the project.** It's almost half of the first proof's code | Two slices in a row wait for an engine. Then the owner decides again |
| **Neutral code turns out Linux-shaped.** Only a toy tests it until NT comes | The toy needs a special case, or `files` gains something only Linux calls |
| **Linux's breadth swallows us** in slices 6 and 7 | The count of unwritten calls hit by rows 25 to 29 grows for two weeks |
| **Tests share the code's misunderstanding** | The stress fails in a way no ladder program shows. Add a program, not a unit test |
| **The old carrier starves this one** | A slice with no merged work for a week |

## 10. Decisions for the owner

1. **Let the soft CPUs join late?** The charter wants several CPUs on every backend from the first day. **Recommended:** start on KVM and HVF, bring each soft engine in taking turns, then in parallel, and require all four by slice 5. The alternative is to wait for engines that aren't ready.
2. **If a soft engine still isn't correct by slice 5, does everything wait?** **I recommend no.** Say plainly that soft isn't proven, and go on with slices 6 and 7 on hardware.
3. **Give this branch a Mac of its own?** Every arm64 hardware result depends on one. **Recommended: the m4,** which already runs signed jobs. Without it, HVF runs nightly and arm64 bugs surface a day late.
4. **Change three sentences of the charter?** **Recommended:**
   - Decision 11: "An edit on the host shows in the guest at the next read, stat, open or mmap. A page already mapped may stay old until then."
   - Decision 3: an embedder *limits* memory. It doesn't supply it.
   - Decision 5: soft and hardware are equal in behaviour, not in speed. The target is 5 times native on compute.
5. **Leave your own writable folders until just after the first proof?** **Recommended,** because the proof runs in an image. If they're what you want to use first, slice 8 can swap with slice 7.

## 11. Not now

- **Host side:** writable host folders (slice 8), and watching them for edits. Mapping host pages into the guest. Packet networking, ping, raw sockets. Named blobs on files. Giving memory back, so a machine keeps its high-water mark.
- **Kernel:** `unshare`, `setns` and user-namespace mapping, though each container has its own namespace objects from the start. Limits, freezing, huge pages, swap, real-time priorities, `ptrace`.
- **Machine:** KVM on arm64, since we have no machine to prove it on. A live debugger, which would add a method to `Cpu`. Snapshots, `/dev/kvm` for guests, bhyve, Windows hosts.
- **Personalities:** all NT code, and anything only NT would use. Starting an NT program with Linux `exec` answers ENOEXEC.
- **Tools:** the LTP and language test suites, a C interface.
