# Host interface and embedding API

Design for carrick next, 2026-12-22. Scope: `CHARTER.md` on `origin/next`, issue #4395. Old-code citations are to `main` at `0dca8939e7`.
Nothing here has been built or measured. Each claim about the old code was read from the source or issue it cites. Everything else is design or inference, and guesses are marked.

## 0. The shape in one page

- **The embedder writes ordinary blocking Rust.** It hands the machine trees of files (`Fs`), a way out to the network (`Net`), and byte streams for stdio and terminals. Whatever it doesn't hand over, the guest can't reach.
- **On the wire there are 24 operations and one mechanism.** The guest kernel fills fixed-size *slots* in one shared table and exits once for a batch. The host answers each slot exactly once, in any order, then interrupts the CPU that sent it.
- **A host request belongs to a kernel object, never to a thread.** A page being filled, a socket's receive queue and a listener own requests. Threads wait on those objects, inside the guest. So a signal, a kill, a `close` or a `fork` never has to reach into the host to end a wait.
- **Paths, names, permissions, overlays, the page cache, socket buffers, ports, loopback and terminals live in the guest kernel.** The host opens one name in one directory, moves bytes, and says what happened.
- **There is no cancel verb.** Closing a stream is the only cancellation, and it reports exactly how many bytes moved.
- **The CPU thread never does I/O.** It copies the slot, checks it, queues it and returns to the guest.

## 1. The embedding API

### 1.1 Three programs

**Run `echo hello` from a directory.**

```rust
use carrick::{Machine, Tree};
use carrick_linux::{linux, Container};

fn main() -> Result<(), carrick::Error> {
    let machine = Machine::new(linux())?;                 // KVM or HVF if present, else the soft CPU
    let output = machine
        .run(Container::new(Tree::dir("rootfs")?).command(["/bin/echo", "hello"]))?
        .wait_with_output()?;
    assert!(output.status.success());
    assert_eq!(output.stdout, b"hello\n");
    Ok(())
}
```

The directory is never modified: a container's root is read-only with an in-memory scratch layer on top, unless it asks for `.writable_root()`. There is no network, and nothing is printed.

**An in-memory filesystem and no network.**

```rust
use carrick::{Machine, MemFs, Tree};
use carrick_linux::{linux, Container};

fn main() -> Result<(), carrick::Error> {
    let root = MemFs::new();
    root.add_program("/bin/convert", include_bytes!("../assets/convert"))?;
    let data = MemFs::new();
    data.add_file("/in.txt", b"one two")?;

    let machine = Machine::builder(linux()).cpus(1).memory_mib(256).start()?;
    let status = machine
        .run(Container::new(Tree::new(root))
            .mount("/data", Tree::new(data.clone()))      // writable: we handed it over to be written
            .command(["/bin/convert", "/data/in.txt", "/data/out.txt"]))?
        .wait()?;

    assert!(status.success());
    println!("{}", String::from_utf8_lossy(&data.read("/out.txt")?));
    Ok(())
}
```

No network is the default, so there is nothing to switch off.

**Two containers in one VM, and an exec into one of them.**

```rust
use std::time::Duration;
use carrick::{HostNet, Machine, Stdio, Tree};
use carrick_linux::{linux, Command, Container};

fn main() -> Result<(), carrick::Error> {
    let machine = Machine::builder(linux()).cpus(4).memory_mib(2048).start()?;
    let image = Tree::dir("images/debian")?.frozen();     // promise: nobody edits this while we run
    let lan = machine.network(HostNet::new())?;           // a network inside the guest; HostNet is its way out

    let web = machine.run(Container::new(image.clone()).hostname("web").network(&lan)
        .publish("127.0.0.1:8080".parse()?, 80)
        .command(["/usr/bin/python3", "-m", "http.server", "80"]))?;
    let job = machine.run(Container::new(image).hostname("job").network(&lan)
        .command(["/bin/sleep", "30"]))?;

    let out = web.exec(Command::new(["/bin/cat", "/proc/1/cmdline"]).stdout(Stdio::piped()))?
        .wait_with_output()?;
    assert!(out.stdout.starts_with(b"/usr/bin/python3"));  // we are inside `web`, not `job`

    web.stop(Duration::from_secs(5))?;                     // ask, then kill
    job.kill(Duration::from_secs(10))?;                   // or NoAnswer, and the machine goes on
    // Ten seconds for the programs, and ten for the machine. Every thread is joined, or named.
    machine.shutdown(Duration::from_secs(10), Duration::from_secs(10))?;
    Ok(())
}
```

Both containers share one kernel, one copy of `image` in memory, and one network that never leaves the guest.

### 1.2 The types behind them

`carrick` is neutral. `carrick_linux` supplies the guest kernel image and the Linux-shaped builders. A builder lowers to a `Launch`, whose payload the neutral layer passes through without reading.

```rust
/// Clone + Send + Sync. The last drop kills the machine; `shutdown` is the orderly way out.
pub struct Machine { /* Arc<Inner> */ }
impl Machine {
    pub fn new(system: System) -> Result<Machine, Error>;
    pub fn builder(system: System) -> Builder;
    pub fn network(&self, outside: impl Net) -> Result<Network, Error>;
    pub fn run(&self, what: impl Launch) -> Result<Container, Error>;   // returns once the program is loaded
    pub fn pause(&self) -> Result<Paused<'_>, Error>;      // dropping `Paused` resumes
    pub fn inspect(&self) -> Result<Snapshot, Error>;
    pub fn shutdown(self, grace: Duration, within: Duration) -> Result<(), ShutdownError>;
}
impl Container {
    pub fn exec(&self, what: impl Launch) -> Result<Process, Error>;
    pub fn wait(&self) -> Result<ExitStatus, Error>;                         // blocks
    pub fn exited(&self) -> impl Future<Output = Result<ExitStatus, Error>>; // needs no runtime
    pub fn freeze(&self) -> Result<(), Error>;   pub fn thaw(&self) -> Result<(), Error>;
    pub fn set_limits(&self, limits: Limits) -> Result<(), Error>;
    pub fn stop(&self, grace: Duration) -> Result<ExitStatus, Error>;
    pub fn kill(&self, within: Duration) -> Result<(), Error>;
}

/// A file system instance. Containers holding clones of one `Tree` share its cached pages.
#[derive(Clone)] pub struct Tree { /* Arc<dyn ServedFs>, Custody */ }
impl Tree {
    pub fn new(fs: impl Fs) -> Tree;                       // Custody::Shared
    pub fn dir(path: impl AsRef<Path>) -> io::Result<Tree>; // Custody::Shared
    pub fn read_only(self) -> Tree;
    pub fn frozen(self) -> Tree;                           // Custody::Frozen, and read-only
}
```

`System` is a guest kernel image per ISA plus its personality name. `Builder` also takes `backend`, `clock`, `entropy`, `log`, `limits` and `threads(FnMut(Role, Box<dyn FnOnce() + Send>) -> io::Result<JoinHandle<()>>)`, for an embedder that wants to name or pin the threads.

### 1.3 The traits

**Files.** Blocking methods, one directory step at a time. The implementor never sees a path, a number standing for a handle, or a guest address.

```rust
pub trait Fs: Send + Sync + 'static {
    /// A file, directory or link. It stays usable until dropped, even after its name is removed.
    type Node: Send + Sync + 'static;

    fn root(&self) -> Result<Found<Self::Node>, FsError>;
    fn lookup(&self, dir: &Self::Node, name: &Name) -> Result<Found<Self::Node>, FsError>;
    fn attr(&self, node: &Self::Node) -> Result<Attr, FsError>;
    fn list(&self, dir: &Self::Node, after: Option<Mark>, out: &mut Listing<'_>) -> Result<(), FsError>;
    fn read(&self, node: &Self::Node, at: u64, buf: &mut GuestBuf<'_>) -> Moved;   // short only at the end
    fn can(&self) -> Can;           // what the file system under it can do. `Can::LEAST`: what each of them can
    fn custody(&self) -> Custody;   // who else may change it (3.4). `Custody::Shared`: right when we know nothing
    fn link_target(&self, _: &Self::Node) -> Result<Vec<u8>, FsError> { Err(FsError::Unsupported) }

    // A read-only tree implements nothing below this line.
    fn write(&self, _: &Self::Node, _: At, _: &GuestBuf<'_>) -> Moved { Moved::none(FsError::ReadOnly) }
    fn make(&self, _dir: &Self::Node, _: &Name, _: &NewNode<'_>) -> Result<Found<Self::Node>, FsError> { Err(FsError::ReadOnly) }
    fn change(&self, _: &Self::Node, _: &AttrChange) -> Result<Attr, FsError> { Err(FsError::ReadOnly) }
    fn rename(&self, _from: (&Self::Node, &Name), _to: (&Self::Node, &Name), _: RenameMode) -> Result<(), FsError> { Err(FsError::ReadOnly) }
    fn link(&self, _: &Self::Node, _dir: &Self::Node, _: &Name) -> Result<(), FsError> { Err(FsError::ReadOnly) }
    fn remove(&self, _dir: &Self::Node, _: &Name, _: RemoveKind) -> Result<(), FsError> { Err(FsError::ReadOnly) }
    fn sync(&self, _: &Self::Node, _: SyncLevel) -> Result<(), FsError> { Ok(()) }
    fn sync_all(&self) -> Result<(), FsError> { Ok(()) }
    fn space(&self) -> Result<Space, FsError> { Ok(Space::UNKNOWN) }
    fn extra(&self, _: &Self::Node, _: ExtraOp<'_>) -> Result<ExtraReply, FsError> { Err(FsError::Unsupported) }
}

/// How far an operation got, and why it stopped. Both halves can be set.
#[must_use] pub struct Moved { pub bytes: u64, pub stopped: Option<FsError> }
pub enum At { Offset(u64), End }                       // End: append atomically, as the host file has it now
pub enum RenameMode { Replace, KeepExisting, Exchange }
pub enum NewNode<'a> { File, Dir, Link(&'a [u8]), Special }   // with `owner_data` and `runnable`
```

`can` and `custody` have no default, because that would be a guess about somebody's file system. The defaults of the writing half are against the same rule of `SLICES.md`, and whoever builds `Fs` decides about them. The one of `sync` has to go: it says "done", and whoever forgets to write it would tell programs that their data is safe.

A complete custom tree, to show the size of the job:

```rust
struct Greeting;                                       // one file, /greeting
const TEXT: &[u8] = b"hello from the host\n";
#[derive(Clone, Copy)] enum Node { Root, File }

impl Fs for Greeting {
    type Node = Node;
    fn root(&self) -> Result<Found<Node>, FsError> { Ok(Found::new(Node::Root, self.attr(&Node::Root)?)) }
    fn lookup(&self, _: &Node, name: &Name) -> Result<Found<Node>, FsError> {
        if name.as_bytes() != b"greeting" { return Err(FsError::NotFound) }
        Ok(Found::new(Node::File, self.attr(&Node::File)?))
    }
    fn attr(&self, n: &Node) -> Result<Attr, FsError> {
        Ok(match n { Node::Root => Attr::dir(1), Node::File => Attr::file(2, TEXT.len() as u64) })
    }
    fn list(&self, _: &Node, after: Option<Mark>, out: &mut Listing<'_>) -> Result<(), FsError> {
        if after.is_none() { out.push(Name::literal("greeting"), Attr::file(2, TEXT.len() as u64), Mark(1)); }
        Ok(())
    }
    fn read(&self, _: &Node, at: u64, buf: &mut GuestBuf<'_>) -> Moved { buf.copy_from(TEXT, at) }
    fn can(&self) -> Can { Can::LEAST }
    fn custody(&self) -> Custody { Custody::Frozen }
}
```

**Network.** The embedder returns operating-system sockets, and carrick moves the bytes. To mock a service, return one end of a `socketpair` and serve the other end from your own thread or runtime. To filter, wrap `HostNet`.

```rust
pub trait Net: Send + Sync + 'static {
    /// Start connecting and return at once; the socket may still be connecting.
    fn connect(&self, to: SocketAddr) -> Result<HostSocket, NetError>;
    fn listen(&self, _at: SocketAddr, _backlog: u32) -> Result<HostSocket, NetError> { Err(NetError::Denied) }
    fn datagram(&self, _peer: Option<SocketAddr>) -> Result<HostSocket, NetError> { Err(NetError::Denied) }
    fn resolvers(&self) -> Vec<IpAddr> { Vec::new() }
}

struct OnlyTheProxy(HostNet, SocketAddr);
impl Net for OnlyTheProxy {
    fn connect(&self, to: SocketAddr) -> Result<HostSocket, NetError> {
        if to == self.1 { self.0.connect(to) } else { Err(NetError::Denied) }
    }
}
```

**The small ones.**

```rust
pub trait Clock: Send + Sync + 'static { fn wall(&self) -> SystemTime; }
pub trait Entropy: Send + Sync + 'static { fn fill(&self, out: &mut [u8]); }
pub trait Log: Send + Sync + 'static { fn line(&self, level: Level, text: &str); }   // already escaped
```

| Supplied by the embedder | Default |
|---|---|
| CPUs and memory (`backend`, from the machine layer) | best hardware backend present, else soft; 2 CPUs, 1 GiB |
| Files | none: every `Container` names a root |
| Network | none: loopback only |
| Stdio | stdin empty, stdout and stderr captured |
| Terminal | none; a byte stream and a size, so it needs no trait (section 5) |
| Clock, entropy | `SystemClock`, the OS random source |
| Log | dropped; a guest kernel panic message is always inside the returned `Error` |

### 1.4 Blocking or async, and threads

**Decision: blocking traits and calls, with `std` futures at the points where a caller waits a long time** (`exited`, plus async forms of `run` and `shutdown`). No runtime is pulled in.

- *Rejected: async traits.* Disk calls block a thread on both hosts whatever the signature says, and an async trait would force every embedder to choose an executor. An async file store can `block_on` in its own worker.
- *Rejected: the old split.* It resolved images on tokio, ran on tokio's blocking pool, and refused `run_blocking` inside a runtime (`crates/carrick-embed/README.md`, `src/lib.rs` module docs).
- *Would change my mind:* a real embedder whose `Fs` has hundreds of slow requests outstanding. The wire is already completion-based, so a submit-style trait could be added beside `Fs` without touching the guest.

Threads per machine:

| Threads | Count | May block on |
|---|---|---|
| CPU | one per guest CPU | guest execution, or idle |
| File workers | up to 4 per tree, started on demand, gone when idle | one `Fs` call each |
| Reactor | 1 | readiness of all non-blocking sockets and pipes |
| Stdin helper | 1, only for `Stdio::inherit()` | that one stream |

Each tree has its own workers, so a dead network mount can't slow the root filesystem.

**What the library promises the host process:**

- **It installs no signal handler.** Every carrick thread blocks all signals, so the embedder's handlers run on the embedder's threads.
- **It keeps no process-wide state.** It never changes the working directory, umask, resource limits, environment or the flags of descriptors it was lent. It never prints or exits the process.
- **Two machines can exist at once, or one after another.** On HVF the OS allows one VM per process, so the second gets `Error::OneMachinePerProcess`.
- **`shutdown` joins every thread.** The exceptions are named in 5.4.

The old code broke each of these. It installed `SIGINT` and nudge handlers (`carrick-vmm-hvf/src/host_signal.rs:1294,1311`) and an empty kick handler (`carrick-hal/src/posix_signal_kick.rs:65,171`). On macOS it briefly set the process umask to 0 (`carrick-vfs/src/fs_backend/host.rs:4750`). An audit found about 675 mutable statics. Most were harmless, but one cluster let two carriers corrupt each other (#3833).

## 2. The request transport

### 2.1 Choice

**One slot table, a synchronous batched submit, and per CPU an asynchronous completion ring as large as the table.**

- **Submit** is one exit. The guest writes slot numbers into its CPU's outbox and exits with the count. The host thread that ran this CPU reads them before resuming it, so no lock-free protocol is needed in this direction.
- **Complete** is a ring of slot numbers on the CPU that submitted. A slot is in one ring at most once and each ring has a place for every slot, so none can overflow.

Rejected:

- **io_uring-style rings both ways.** Two concurrent protocols to prove rather than one. Its completion ring can also fill, which the man page handles with kernel-side buffering and `-EBUSY`/`-EBADR` cases. What it buys is submission with no exit, through a polling thread that burns a CPU. It could be added later behind `Outbox::flush`.
- **Virtqueues.** The invariant I copied is theirs: rings as large as the table. Descriptor chains and feature bits aren't needed when both ends ship together.
- **Doing the operation inside the exit.** That stops a CPU for as long as the disk takes.

### 2.2 Wire types (`carrick-hostif`: `no_std`, no dependencies, names no OS, ISA or personality)

```rust
#[repr(transparent)] pub struct SlotId(u16);
#[repr(transparent)] pub struct NodeId(u32);     // the guest picks it; valid within one tree
#[repr(transparent)] pub struct StreamId(u32);   // the guest picks it

#[repr(C, align(128))]
pub struct Slot {
    kind: AtomicU16, segments: AtomicU16, flags: AtomicU32,
    object: AtomicU64,                 // tree and node, or stream
    args: [AtomicU64; 4],
    data: [Segment; 3],                // guest physical address and length
    count: AtomicU64, error: AtomicU32, _spare: AtomicU32,   // the reply
}

#[repr(C, align(128))]
pub struct RingHeader { tail: AtomicU32 /* host writes */, _pad: [u8; 124], head: AtomicU32 /* guest writes */ }

/// Always both: how much happened, and why it stopped.
pub struct Reply { pub count: u64, pub error: Option<HostError> }
```

A longer transfer points its last segment at one page of up to 256 segments, which the host copies once. One request moves at most 1 MiB.

| Files (13) | Streams (6) | Machine (5) |
|---|---|---|
| `Walk` `List` `Read` `Write` `Make` `Link` `Rename` `Remove` `Change` `Extra` `Sync` `Space` `Release` | `Open` `Recv` `Send` `Accept` `Option` `Close` | `NextCommand` `Report` `Log` `Entropy` `Fatal` |

The old interface had 43 file operations, one of which carried a raw Linux syscall number and six argument words (`carrick-core-abi/src/host_file.rs:19-167`, `NetSyscall`). It also let 119 syscalls cross on ARM (`crossing.rs`, 92 permanent, 25 temporary, 2 terminal). A test there still tolerates 31 crossing outputs that nobody declared (`crossing.rs:590`). Here the operation's type fixes what it may write.

**The guest chooses `NodeId` and `StreamId`,** as a 9P client chooses `newfid`. A handle therefore can't leak between "the host opened it" and "the guest heard about it": the guest already knows the name to release.

### 2.3 The guest side

```rust
/// Everything the host may touch until the reply: frames, name buffers, references.
pub struct Held { frames: Frames, refs: ObjectRefs }

/// Private guest memory, indexed by slot. The host never sees it.
enum InFlight {
    Call   { held: Held, done: Arc<OneShot<(Reply, Held)>> },   // a change; its thread always waits
    Walk   { names: NameClaims, held: Held },
    Fill   { file: Arc<File>, pages: PageRun },
    Clean  { file: Arc<File>, pages: PageRun },
    Open   { stream: Arc<Stream> },
    Recv   { stream: Arc<Stream>, into: Chunk },
    Send   { stream: Arc<Stream>, from: Chunk },
    Accept { listener: Arc<Listener>, stream: Arc<Stream> },
    Command{ held: Held },
}
/// By value: at most once. Never blocks. A long-lived owner restarts with the same permit; others drop it.
impl InFlight { fn complete(self, reply: Reply, permit: Permit); }

/// The right to use one slot. Waiting for one happens before any state changes. Dropping it wakes one waiter.
pub struct Permit { slot: SlotId }
impl Outbox {
    pub fn start(&mut self, permit: Permit, request: Request, owner: InFlight);
    pub fn flush(&mut self);                                    // the one exit
}
```

**A completion wakes exactly the right wait because the slot number indexes `InFlight`,** and each variant names one object with one wait queue. There is no search, no broadcast and no descriptor number to resolve.

- The scheduler calls `flush` before returning to user mode, before switching away from a thread that blocked, and before idling. No request can sit unsent while its CPU does something else.
- `start` moves the frames into `InFlight`, so a frame can't be freed, copied-on-write or reused while the host may write it.

### 2.4 The host side

```rust
fn on_submit(cpu: &Arc<HostRing>, count: u32) -> Result<(), Broken> {      // on the CPU thread
    for slot in cpu.copy_outbox(count)? {
        let reply = cpu.begin(slot)?;                   // refuses a slot the host already holds
        match Request::parse(&cpu.copy_slot(slot))? {   // copied once, then only typed values
            Request::File(op)   => cpu.trees.route(op, reply)?,    // -> that tree's worker queue
            Request::Stream(op) => cpu.reactor.push(op, reply),
            Request::Machine(op) => cpu.control.push(op, reply),
        }
    }
    Ok(())
}

/// Must be answered. Dropping it unanswered answers `Broken` and retires the tree or stream.
pub(crate) struct ReplyTo { ring: Arc<HostRing>, slot: SlotId }
impl ReplyTo { pub fn send(self, reply: Reply); }

impl HostRing {
    fn post(&self, slot: SlotId, reply: Reply) {
        let mut tail = self.tail.lock();
        self.slot(slot).write_reply(reply);
        self.end(slot);                                  // the guest may now submit it again
        self.ring[(*tail & self.mask) as usize].store(slot.0, Relaxed);
        let old = *tail; *tail = old.wrapping_add(1);
        self.header.tail.store(*tail, Release);
        fence(SeqCst);
        let asleep = self.header.head.load(Relaxed) == old;
        drop(tail);
        if asleep { self.cpu.raise(); }
    }
}
```

```rust
fn drain(&mut self) {                                    // guest: interrupt handler, and before idling
    loop {
        while self.head != self.header.tail.load(Acquire) {
            let slot = self.ring_at(self.head); self.head = self.head.wrapping_add(1);
            let (owner, permit) = IN_FLIGHT.take(slot);
            let reply = self.slot(slot).read_reply(owner.most());   // count checked against the request
            owner.complete(reply, permit);
        }
        self.header.head.store(self.head, Release);
        fence(SeqCst);
        if self.header.tail.load(Relaxed) == self.head { return; }
    }
}
```

### 2.5 The slot's life

| State | Owner | Event → next | Who is woken |
|---|---|---|---|
| Free | the pool, or its stream | permit taken → Reserved | |
| Reserved | the thread building it | `start` → Queued; permit dropped → Free | next permit waiter |
| Queued | one CPU's outbox | `flush` → Host | |
| Host | one `ReplyTo` | `send` or drop → Done | the submitting CPU, if it may be asleep |
| Done | that CPU's ring | `drain` completes the `InFlight` owner → Queued again, or Free | that owner's one wait queue; one permit waiter if freed |

A malformed slot, a slot submitted twice, or an unknown operation is not an error reply. Only a broken or captured guest kernel sends one, so the machine stops with `Error::GuestBroke`.

### 2.6 The promises

- **Ordering: none between slots.** To order two requests, start the second when the first completes. Each stream has at most one `Send` and one `Recv` outstanding, so bytes are ordered by construction.
- **Batching:** everything started before a `flush` costs one exit.
- **Back-pressure:** a missing slot is a wait in the guest. The table holds 256 general slots per CPU, 16 reserved for cleaning pages, and two for every stream. Cleaning never waits behind something that needs memory.
- **Long waits can't starve anything.** A stream gets its two slots when it is created and keeps them for life. `Open`, `Accept` and `Recv` use one, `Send` the other. If none are left, creating the socket fails with a real resource error, rather than a stream that silently never receives.
- **No deadlock through slots:** `complete` never blocks and never needs a new slot, so general slots always come back when the host answers.
- **A blocked host operation can't stop a CPU:** the CPU thread only copies, checks and queues.

**Outcomes.** Every request ends in exactly one of three ways:

| Outcome | Reply | Example |
|---|---|---|
| Done | `count` as asked, no error | the rename happened |
| Not done | `count = 0`, an error | `NotFound`, or `Closed` for a `Recv` that got nothing |
| Partly done | `count = n`, an error | a write that hit `NoSpace` after n bytes |

One case can't be definite: an embedder's method panics. The library then retires that tree, so nothing later relies on a state nobody knows.

**Why no cancel.** 9P's flush and FUSE's interrupt both admit that the original may complete anyway. Every caller then has to handle both answers. Here nothing needs it:

- **A thread waiting for a file page or a name is killed.** It stops waiting. The request belongs to the page or the name, so it finishes without the thread.
- **A thread making a change is killed.** It dies once the host has answered, as on Linux. Otherwise its parent could reap it and *then* see the rename happen.
- **A thread in `recv`, `accept`, `connect` or a terminal read gets a signal.** It is waiting on a guest object, so the guest ends that wait alone.
- **The socket is closed.** `Close` ends its outstanding requests with their exact counts and answers last, so the id is free for reuse when `Close` completes.

NT's cancel works the same way, because an NT I/O request would also be waiting on a guest object.

### 2.7 The hard interleavings

1. **Reply before sleep.** The reply arrives between `flush` and blocking. `OneShot` remembers it; the block returns at once. (Contract K1.)
2. **Last reply against going idle.** The guest publishes `head`, fences, re-reads `tail`; the host publishes `tail`, fences, reads `head`. At least one sees the other. This is the only lock-free protocol in the interface, and it gets a loom model before anything uses it.
3. **The thread moved.** It submitted on CPU 0 and now belongs on CPU 2. CPU 0 drains and wakes the thread through the scheduler. The slot is free for any CPU after that.
4. **Killed while in flight.** Frames and references are in `InFlight`, not on the thread's stack. A process killed while reading can be reaped before the reply; one making a change can't.
5. **Close against arriving data.** The reactor owns the stream's host state, so it orders the two. Either `Recv` completes with n bytes and `Close` follows, or `Recv` completes `Closed, 0`. The guest socket object lives until its blocked callers return, so they still get data or their own timeout. In the old code the waiter was forgotten and hung (#4388).
6. **Fork during `recv`.** Bytes are in the guest socket queue. `recv` copies to user memory, resolving copy-on-write, and removes from the queue only what was copied. The old code took bytes from the host first, and lost them if the copy then failed (#4382, by reading).
7. **Accept against closing the listener.** The accepted stream's id was chosen beforehand. `Close` answers last, and the guest then resets any accepted stream that nobody claimed.
8. **Two writes to one page.** See the page table in 3.5.

## 3. Files

### 3.1 Where the line is

| Concern | Where | Why |
|---|---|---|
| Path walking, `.` and `..`, links, mounts, chroot | guest | the root and mount table are guest state, and a path that never reaches the host can't escape there |
| Permission checks, owners, modes, ACLs | guest | users exist only in the guest |
| Name cache and file objects | guest | a warm `stat` or `open` must not exit |
| Page cache | guest | one kernel serves all containers, so one cache makes them coherent |
| Overlay and copy-up | guest, as a filesystem over trees | the host needs no idea of layers |
| tmpfs, `/proc`, `/dev`, pipes, FIFOs, unix sockets, locks, change events | guest | never the host's truth |
| Opening one name in one directory, moving bytes, durability | host | it owns the disk |

- *Rejected: the host keeps the name cache and overlay, and the guest sends paths.* That is the old design. One guest `open` cost about 291 host opens, and a `stat` 15 host calls, before caches were added on the host side (`docs/fs-host-capstd-amplification.md`). Relative links resolved from the wrong directory (#2490), and metadata was read through an absolute host path (#2491).
- *Rejected: the guest runs its own disk filesystem on a block device.* It would be the fastest option. It would also mean writing a crash-safe filesystem before the first proof, and the charter asks for host files.

### 3.2 Walk: one exit per path

`Walk { tree, dir: NodeId, names: up to 16, into: NodeId run }` takes one step per name and returns attributes for each step. It stops at the first thing that isn't a directory. If that is a link, the reply carries its target, and the *guest* decides where to go next. `count` says how many ids are now live. With no names, it returns the starting node's attributes. A path longer than 16 names takes another request.

This is 9P's walk, minus `..`, plus attributes. An embedder implements only `lookup`, and the library loops.

```rust
/// 1 to 255 bytes. No NUL, no '/', and not "." or "..". There is no other way to make one.
pub struct Name([u8]);
impl Name { pub fn new(bytes: &[u8]) -> Option<&Name>; }
```

**Traversal and link races.** Every node was reached from the root by single steps that never follow a link. The host opens each step relative to an open directory (`openat` with `O_NOFOLLOW`), and `Name` can't express "up". Someone swapping a directory for a link mid-walk changes what a step finds, never where it can lead. `Tree::dir` refuses to do I/O on devices, FIFOs and sockets it finds, and refuses macOS's `..namedfork` name (to check: other magic names).

**Host descriptors.** In a frozen tree, `Tree::dir` keeps a small cache of open descriptors, reopens a node through its parent when needed, and checks it is the same file. In a shared tree a node keeps its descriptor, because its name may change. The guest therefore holds shared nodes only while they are open, mapped or a working directory.

### 3.3 Attributes, without Linux

```rust
pub struct Attr {
    pub id: FileId,             // volume and file number: hard links and overlapping trees meet here
    pub kind: Kind,             // File, Dir, Link, Special
    pub size: u64, pub stored: u64, pub links: u32,
    pub runnable: bool, pub writable: bool,             // the host's own idea, for shared directories
    pub modified: Time, pub changed: Time, pub read: Time, pub born: Time,
    pub owner_data: OwnerData,  // up to 48 bytes the personality wrote and only it can read
}
```

`owner_data` is the trick that keeps Linux out. The Linux personality stores uid, gid, mode and device number there. NT would store an index to a security descriptor. The host saves and returns it unread, *in the same reply*. The old code used one host attribute each for mode, uid, gid and socket, and spent 57% of a `stat`'s host time reading them (same document, "UPDATE 3"). Bigger things, such as file capabilities, ACLs and NT streams, are named blobs behind `Extra`.

A file without `owner_data`, as in a user's source tree, gets the mount's owner and a mode from `runnable` and `writable`. `chmod +x` there reaches the host file.

### 3.4 Who else can change it

```rust
pub enum Custody {
    /// Anyone may change it at any time. The host is asked every time.
    Shared,
    /// Nobody changes it while the machine runs. Cached until evicted.
    Frozen,
    /// Only this machine changes it, so names and data can be written back later. Built after slice 9.
    Owned,
}
```

| | Shared (a user's directory, `MemFs`) | Frozen (an image) | Owned (a volume, an embedder's own file system) |
|---|---|---|---|
| Path lookup, `stat` | one `Walk` per call; its results last only as long as the call | cached, including "not there" | remembered, including "not there" |
| `read()` | one `Read` per call, no read-ahead | page cache, with read-ahead | page cache, with read-ahead |
| `write()` | returns after the host has it | refused; goes to the scratch layer | returns once the guest has it |
| Host sees a guest change | when the call returns | n/a | at a `sync`, at the end, or when the cleaner runs |
| Guest sees a host change | at the next call | never: that is the promise | never: nobody else changes it |

Whoever knows nothing about a tree says `Shared`, because that is always right. *Rejected: caching for a second or so, as FUSE allows through its cache durations.* That is a chosen amount of wrongness. *Later:* the host watches a shared tree and withdraws cached entries as they change. That still leaves a short stale window, so it needs evidence that programs tolerate it.

The first proof needs only `Shared` and `Frozen`, plus an in-guest tmpfs as the scratch layer. `Owned` (disk-backed scratch, volumes) comes after.

### 3.5 Pages

Cached pages are ordinary guest frames, filled by the host reading straight into guest memory.

| Page state | Owner | Event → next | Who is woken |
|---|---|---|---|
| Absent | file | a reader or fault claims it → Filling | |
| Filling | one `Fill` | done → Clean; error → Absent, and this fill's waiters get the error | that page's waiters |
| Clean | file | write → Dirty; reclaim or truncate → Absent; `read()` on a shared tree refreshes it → Filling, still readable, writers wait | |
| Dirty | file | `Clean` starts → Writing | |
| Writing | one `Clean` | written again → Rewriting; done → Clean; error → Absent, error to the writer and to later `fsync` | writers whose bytes it carried |
| Rewriting | one `Clean` | done → Dirty, and a new `Clean` starts at once | writers whose bytes it carried |

- **A page has at most one write in flight.** Two overlapping writes can't land on the host in the opposite order from the cache.
- **A dirty page is never refreshed over.** Reads see it as it is until the host has it.
- **Truncate** takes the file's size claim, waits for writes past the new end, asks the host, then drops the pages.
- **Claims are per object.** Exactly two guest claims are held across a host request: one name in one directory while it is looked up or changed, and one file's size while it changes. Rename takes its two names in a fixed order.

**Coherence of `MAP_SHARED`:**

- **Between processes and containers: exact.** File objects are found by `FileId`, so two mounts of one directory, a parent mount, or a hard link reach the same frames. (Ids from a custom `Fs` or a frozen tree count only within that tree.) A shared futex can key on file and offset. In the old code nothing tied two processes' pages of a read-only shared map together (#2838).
- **From guest to host:** at `msync`, `fsync`, `munmap`, exit, and when the page cleaner runs.
- **From host to guest:** at `open`, `mmap` and first touch. A host process and a guest process can't share live memory through a file. That gap is deliberate, and documented.

**Not mapping host pages into the guest.** *Rejected for now.* On macOS host pages are 16K, so a range that is only 4K-aligned can't be mapped. If the host truncates the file, the access fails in the *host*. For the soft CPU and for host copies that means a signal, and we install no handlers (inferred, not tested). The old windows had to forbid shrinking a file for the rest of the run (#2975). Copying costs one extra copy on a cold read and some duplicate memory, and nothing on a warm one. Copies work at any page size.

*Room left:* `Map` and `Unmap` onto a reserved address window for `Frozen` trees only, where nobody truncates. *Evidence that would bring it forward:* risk 2 in section 9.

### 3.6 Writes that must survive

- **Shared:** when `write()` returns, the host kernel has the bytes. Killing carrick loses nothing. `fsync` maps to `SyncLevel::Durable`, which on macOS is `F_FULLFSYNC`, because Linux programs expect to survive power loss.
- **Scratch:** its life is the container's, so `fsync` has nothing to do.
- **Errors belong to someone.** The writer gets them. For mapped pages, the next `msync` or `fsync` does.
- **Copy-up** writes a hidden staging file in the upper layer and renames it into place, so the name shows the old file or the whole new one. The old code published half a file on a full disk (#3615).
- **`syncfs` is its own request,** so it can't quietly become `fsync` of one file (#3284).

### 3.7 Case, encoding, the rest

- **Case-insensitive hosts.** Lookup matches exact spelling: the backend compares the name on disk with the one asked for. Creating `Makefile` beside `makefile` in a user's Mac directory fails with `NameCollision`. In image directories carrick unpacks, it escapes capitals and non-ASCII bytes in file names, so any Linux image fits on any Mac.
- **NT's case-folding** is a guest index over a cached listing. `Walk` has a spare flag for "fold, and return the real spelling".
- **Listing** returns names with attributes, so a cold `ls -l` or `find` costs one or two requests per directory. The guest snapshots a directory when it is opened or rewound.
- **Locks and change events** are guest objects and see every container's activity. Two requests are reserved for shared trees: `Lock` (completes when granted, ended by `Release`) and `Watch` (a standing request). Until they exist, a lock isn't visible to host programs, and `inotify` doesn't see host edits. The docs must say so.

### 3.8 An embedder's own file system

An embedder can put a whole file system of its own under a container: it implements `Fs`, says `Owned` and what it can do (`Can`), and hands the tree over like any other. What is under it is its own business: a pool, a disk, a file. So are snapshots and copies of a whole tree, which it makes with its own calls. The guest never hears of blocks.

Such a crate belongs to the embedder, in its own repository and under its own licence. Carrick neither links it nor reads it. It comes after slice 9 (`DESIGN.md` 4.11).

## 4. Sockets

### 4.1 Choice

**The guest kernel owns sockets. The host carries only the bytes that leave the guest.** A Linux socket is a guest object with its own buffers, state and wait queue. Under it is one of:

```rust
pub trait Transport {                       // guest side, neutral
    fn connect(&self, s: &Arc<Stream>, to: Endpoint) -> Result<(), NetError>;
    fn listen(&self, l: &Arc<Listener>, at: Endpoint) -> Result<(), NetError>;
    fn room(&self, s: &Arc<Stream>);        // the reader made space
    fn data(&self, s: &Arc<Stream>);        // the writer added bytes, or finished
    fn close(&self, s: Arc<Stream>, how: Closing);
}
struct Inside;        // loopback and container to container: joins two guest streams
struct Outside;       // host sockets, through section 2
// later: struct Packets;   // a TCP/IP stack in the guest
```

Each network namespace has its own addresses, routes and port table. Routing picks `Inside` for any address held by a namespace on the same network, else `Outside`. So loopback and container traffic can't reach the host. The old design crossed for these at 40 to 80 times native in release builds (#4325).

`Outside` exists only if the embedder passed a `Net`. A guest `listen` is guest-only unless its port is published. There is no host name lookup: guests send DNS to the servers from `resolvers()`. Asking the host once dragged macOS's resolver into the process and aborted children (`docs/host-facility-boundary.md`).

### 4.2 How a host stream works

- **Receive.** While its receive buffer has room, an open stream keeps one `Recv` outstanding. It completes with bytes, with 0 for end of stream, or with an error. It starts at 4 KiB and grows to 256 KiB when filled. Ten thousand idle connections cost about 40 MB.
- **Send.** `send` copies into the guest's buffer and returns. The stream keeps one `Send` outstanding. The last one carries `fin`, so a half-close can't overtake data.
- **Readiness is a guest fact.** Readable means the guest's queue is non-empty, ended or failed. `epoll` never asks the host. The probe-then-read race in the old stdin path (`native_files.rs:1171`, #4384) has nowhere to live.
- **Accept.** A listener keeps up to 16 `Accept` requests outstanding. Each names the `StreamId` to use, and runs on that new stream's own slot.
- **Datagrams.** One `Recv` returns as many as are ready, each with its sender. One `Send` carries several. Boundaries are kept.

| Stream state | Event → next | Woken |
|---|---|---|
| Opening | `Open` done → Up; failed → Down(error) | connect waiter, pollers |
| Up | `Recv` bytes → Up | readers, pollers |
| Up | `Recv` 0 → PeerDone; `fin` sent → WeDone | readers, or nobody |
| PeerDone, WeDone | the other half ends → Down | readers, pollers |
| any | host error → Down(error), after queued bytes are read | everyone on the stream |
| any | last guest reference gone → Closing | |
| Closing | queued sends finish, or abort → `Close` → gone | |

Closing with unread received bytes aborts, so the peer sees a reset, as with a real TCP stack. The guest knows this because the bytes are in its own queue.

**Options** that change the wire are a short neutral list: no-delay, keep-alive times, hop limit, traffic class, broadcast, multicast membership. Buffer sizes, timeouts, linger and address reuse are guest facts. An unknown option is refused in the guest by name. **Errors** are neutral (`Refused`, `Reset`, `TimedOut`, `HostUnreachable`, `AddressInUse`, ...), and each personality has an exhaustive table to errno or NTSTATUS.

### 4.3 A packet backend later

A packet interface is a datagram stream whose messages are frames: `Open { stream, Packets }`, then the same `Send` and `Recv`. The host side is any message socket, such as a tap device or a user-space router. The new work is `struct Packets`, a TCP/IP stack in the guest. **Nothing that exists changes:** no wire operation, no socket code, and the embedder gets one more optional way to supply a network. It would bring ping, raw sockets and packet filtering, which host sockets never will. *Evidence to do it:* a real workload needing one of those.

## 5. Terminal, clock, entropy, stopping

### 5.1 Terminal

```rust
let tty = Terminal::current()?;                        // raw mode until dropped
let shell = web.exec(Command::new(["/bin/sh"]).terminal(tty.stream()?, tty.size()))?;
shell.resize(Size { cols: 120, rows: 40 })?;           // call it from your own window-change handler
```

The guest kernel owns the pty pair: line editing, echo, `^C`, foreground groups and job control. The host stream is attached to its master side and carries raw bytes, using the machinery of 4.2. The host never interprets a key. `Terminal::current` is a helper the caller asks for by name; nothing else touches the user's terminal.

**Inherited stdin** gets its own helper thread. Making it non-blocking would change it for the parent shell too, and a "ready" descriptor can still block if another process takes the bytes. If that happens, only this thread waits. The guest reads stdin through its own queue, so signals, `epoll` and forked children just work (#4350, #4389 and #4194 all failed here). As with Docker, bytes read ahead and not used are gone.

### 5.2 Clock and entropy

- The guest reads the CPU counter itself. The host publishes a read-only page with the counter's rate and the wall-clock offset, under a sequence counter. A CPU thread refreshes it on an exit when it is over a second old, and always on resume. Monotonic time never steps.
- The guest kernel has its own random generator, seeded with 64 bytes at boot and again after resume. `getrandom` never exits after that.

### 5.3 Commands and results

The host can't call the guest, so the guest keeps one `NextCommand` outstanding, with a buffer. The host answers it with `Start`, `Exec`, `Signal`, `Resize`, `Freeze`, `Limits`, `Inspect` or `Stop`; the guest sends the result with `Report` and posts the next one. Nothing new is needed for messages in this direction. The program, arguments and user are personality bytes that the neutral layer doesn't read.

**Exit status** is `Exited(code)` or `Terminated(reason)`; `carrick_linux` turns `reason` into a signal name. The guest sends `Report::Exited` only after the host has accepted all output written before the exit. **When `wait()` returns, the bytes are there.**

### 5.4 Pause and stop

| Machine state | Event → next | Owner | Woken |
|---|---|---|---|
| Starting | guest posts first `NextCommand` → Running; `Fatal` → Failed | builder thread | `start()` |
| Running | `pause` → Paused; `shutdown` → Draining | caller | |
| Paused | `Paused` dropped → Running | caller | CPU threads |
| Draining | all containers reported → Stopped; grace ran out → Stopped, killed | caller of `shutdown` | it |
| any | guest kernel panic or malformed request → Failed | CPU thread | every waiter gets the error |

- **Pause** needs no guest help. The machine layer parks all CPUs. Host requests under way finish and wait in the ring. Monotonic time stops.
- **Container stop** is a command: ask politely, then kill at the deadline. Freezing and limits are the guest's own control groups.
- **`shutdown`** stops containers, waits for shared writes, closes streams, parks CPUs and joins threads. If the kernel or a CPU takes longer than `within`, it ends the machine without them and says so (`DESIGN.md` 4.9).
- **Dropping the last `Machine`** skips the politeness. Only scratch data is lost.
- **Three threads can't be hurried:** a worker inside a host disk call that never returns, the stdin helper, and a CPU whose thread waits in the host for a page. For the last one, `Wreck::left_behind` has its number. For the others, `shutdown` returns `ShutdownError::Stuck { tree, .. }`. Guest memory stays allocated until that call ends, because the OS may still write to it.

**Limits an embedder sets:** CPUs, memory, nodes (65,536), streams (4,096), workers per tree (4), bytes in flight (64 MiB), log rate, and bytes stored per tree. Host descriptors use at most half the process's soft limit, which is only 256 by default on macOS. Numbers in brackets are starting guesses.

## 6. The trust boundary

**Assume the guest kernel itself is hostile.** A guest program must first break the guest kernel to reach this interface, but the interface doesn't rely on that.

| Attack | Defence |
|---|---|
| Change a request after it was checked | The slot and any names or segment page are copied once. `parse` takes the copy and returns owned values. Only bulk data is touched later, and nobody inspects it. |
| Guest memory changing under Rust | `GuestBuf` never yields `&[u8]`. It copies in or out, or gives the OS an address list. |
| Bad addresses or lengths | Checked against guest memory with overflow-safe arithmetic when the slot is parsed. |
| Forged handles | Table index, bounds and liveness checks. A `NodeId` is looked up only within its tree. |
| Path escape | Section 3.2. There is no path on the wire. |
| Using up the host | The limits in 5.4. Every queue is bounded by the number of slots. |
| Endless log or terminal output | Log lines are escaped and rate-limited. Terminal bytes are passed through, as Docker does. |
| Malformed anything | The machine stops. There is no lenient path to attack. |

The guest checks replies too: a count is clamped to what was asked for.

**An embedder may assume** that a fully captured guest can only read and write the trees it was given, open the connections `Net` allowed, and use its configured CPUs, memory and limits.

**It may not assume:**

- that containers in one machine are safe from each other, whether or not the guest kernel works as it should: they trust each other (`docs/linux.md`), so use two machines;
- that files a guest wrote are safe to follow: a guest may leave a link to `/etc/passwd` in a shared directory;
- protection from side channels, by time or by what a CPU does ahead of itself (Meltdown, Spectre): use one machine for each level of trust;
- that a hypervisor or carrick bug stays contained: the machine shares the embedder's process, so put it in a helper process if that matters.

None of this has had a security review. Until it has, the rule stands: don't run untrusted code.

## 7. Performance budget

Exits are guest-to-host. "Completion" is one interrupt, shared when several replies arrive together. If nothing else can run, HVF adds one idle exit per wait. The only measured figure here is the old exit cost on HVF, about 1.8 µs (`docs/fs-host-capstd-amplification.md`).

| Operation | Exits | Completions | Copies | Host calls |
|---|---:|---:|---|---|
| `getpid` | 0 | 0 | 0 | 0 |
| 4 KB cached read, image or scratch | 0 | 0 | 1 (cache to user) | 0 |
| 4 KB read, shared directory | 1 | 1 | 2 | 1 |
| 1 MB read, warm | 0 | 0 | 1 | 0 |
| 1 MB read, cold image | 1 | 1 to 4 | 2 | 4 of 256 KB |
| `stat`, image, warm (found or not) | 0 | 0 | 0 | 0 |
| `stat`, cold image or shared | 1 per path, plus 1 per link crossed | same | 0 | 1 to 2 per component |
| `open` + `close`, image, warm | 0 | 0 | 0 | 0 |
| `open` + `close`, shared | 1 (`Release` rides with a later batch) | 1 | 0 | 1 to 2 per component |
| loopback round trip | 0 | 0 | 2 each way | 0 |
| accept, guest-internal | 0 | 0 | 0 | 0 |
| accept, from outside | 1, shared by a burst | 1, shared | 0 | `accept` plus options |

Each zero is a test that counts exits, not a timing.

**Why one lock can't cover a disk call.** The old lane held one `Mutex<SyscallDispatcher>` through `fsync`, cold reads and program loading (#4384, first comment; `cpl0.rs:2752-2790`). Here it would not compile:

1. **The work leaves the thread.** A file job is `Box<dyn FnOnce() + Send + 'static>`, and a `MutexGuard` is not `Send`. No lock taken while routing can travel to the worker.
2. **The worker has nothing to lock.** Its job owns an `Arc<Node>`, a `GuestBuf` and a `ReplyTo`. It holds no reference to the machine.
3. **Three kinds of lock exist on the path:** a node table shard, a queue and a ring tail. Each is private to a type whose methods return owned values and take no callbacks.
4. **A test pins it.** `blocked_reads_stop_nothing`: a tree whose `read` blocks on a barrier has all its workers stuck. Another CPU's `getpid` loop, a second tree and a loopback stream must all make progress, on every backend.

An embedder can still put one lock inside its own `Fs`. That slows its tree and nothing else. One rule must be documented: **an `Fs` method may not wait for the guest**, because its workers are limited.

## 8. What the old code and others taught

**Day-one tests from old failures**

| Old failure | What rules it out | Test |
|---|---|---|
| A signal never wakes a host wait (#4350) | threads wait only on guest objects | signal, with and without restart, during a stdin read |
| Close strands `recv` (#4388) | the caller holds the socket object | close from another thread, 1 s timeout |
| Fork loses received bytes (#4382) | bytes leave the queue after the copy | forking thread beside a reader, checksum the stream |
| Forked child can't read stdin (#4194), second thread can't poll it (#4389) | stdin is a guest queue | both, live |
| Child's writes make no `inotify` event (#1348) | one VFS in the guest | watcher and writer in two processes |
| Wrong base for a relative link (#2490) | the guest walks real parents | the tree in that issue |
| Mapped pages differ between processes (#2838) | one page cache keyed by `FileId` | its three cases, two containers |
| Two carriers in one process (#3833) | no statics in the library | two machines, in turn and together |
| The library changed the process | section 1.4 | compare handlers, masks, umask, limits, flags and threads, before and after |

The old allowlist deserves credit for one idea that stays: **decide per operation who has the true answer.** `docs/host-facility-boundary.md` lists what went wrong when the host was asked a guest question, such as a socket peer reported with the Mac's own pid and uid. Its weakness was the unit. It allowed *syscalls*, so Linux numbers, structures and descriptors came along. Here the unit is an operation on a host object.

**From others** (documentation only; no code read)

| Source | Taken | Not taken |
|---|---|---|
| [9P](https://9fans.github.io/plan9port/man/man9/walk.html) | multi-step walk of up to 16 names; the client chooses handles | `..`; [flush](https://9fans.github.io/plan9port/man/man9/flush.html), whose rules show why cancel needs both answers |
| [virtio 1.2](https://docs.oasis-open.org/virtio/virtio/v1.2/csd01/virtio-v1.2-csd01.html) | rings as large as the table; interrupt only if the consumer may be asleep; virtio-fs's separate high-priority queue became reserved slots | chains, feature bits; the DAX window, for now |
| [io_uring](https://man7.org/linux/man-pages/man7/io_uring.7.html) | one completion per submission, matched by a caller's token; batching | a completion ring that [can overflow](https://man7.org/linux/man-pages/man2/io_uring_setup.2.html); polling |
| [FUSE](https://man7.org/linux/man-pages/man4/fuse.4.html) | node handles separate from names; the server never sees a path | timed caching; interrupt |
| [WASI](https://github.com/WebAssembly/wasi-filesystem/blob/main/path-resolution.md) | the program gets only directories it was handed; `openat` step by step | resolving links on the host side |
| Fuchsia ([filesystems](https://fuchsia.dev/fuchsia-src/concepts/filesystems/filesystems), [sockets](https://fuchsia.dev/fuchsia-src/reference/kernel_objects/socket), [Fxfs](https://fuchsia.dev/fuchsia-src/concepts/filesystems/fxfs)) | no `..` in the protocol; ends of a stream disabled separately; caching in the kernel, storage outside it | a channel per open file |

## 9. The three riskiest guesses

1. **Handing every host request to another thread is fast enough.** A cold `stat` costs an exit, a thread wake, the call, an interrupt and maybe an idle wake. I guess 8 to 15 µs. It matters most for `git status` in a shared source tree: 50,000 files at 12 µs is 0.6 s.
   *Prototype:* a guest loop of a few instructions on KVM and on HVF, one worker, one `fstatat`, with the worker sleeping or briefly spinning. About 500 lines. *Settled if* the median is under 15 µs on an M-series Mac and 10 µs on KVM. *If not:* let a CPU that is about to idle run the request itself, which needs an answer for work arriving at that CPU, or bring forward watched caching for shared trees.
2. **Copying file pages is good enough without mapping them.** It costs a second copy and duplicate memory on cold starts of large runtimes.
   *Prototype:* host only. Record which file ranges `python3 -c pass`, `node -e 0` and `go version` touch natively, then replay them as reads into scattered 4K pages and time it against mapping. About 300 lines. *Settled if* it adds under 15% to cold start and under 100 MB for four containers on one image. *If not:* `Map` for frozen trees.
3. **Guest-owned sockets over host sockets behave like Linux TCP at the edges.** Resets, half-close, error timing and `epoll` edges pass through two sets of buffers.
   *Prototype:* host only. The stream state machine of 4.2 driven by a real reactor, compared with native Linux on about 25 scripted sequences. Reuse the cases in `crates/carrick-cli/tests/fixtures/x86_child_socket_wake.c`, plus a loom model of close against receive. About 900 lines. *If not:* the packet backend moves up, and nothing above `Transport` changes.

The ring's sleep and wake protocol isn't on this list only because a loom model of about 150 lines settles it. That model comes first.

## 10. Contracts with neighbours

**Kernel core**

- **K1.** `OneShot<T>` remembers a completion that comes before the wait. Completing it is legal in an interrupt handler, never blocks, and wakes at most one thread.
- **K2.** Waits come in three kinds: a signal ends it, only death ends it, nothing ends it. Waiting for a page or a name uses the second; waiting for a change uses the third.
- **K3.** Copying to user memory can fault, resolve copy-on-write and block. It reports how many bytes it copied.
- **K4.** `Frames` is an owned, non-clonable type. While `InFlight` holds it, reclaim, fork and exit can't take the frames.
- **K5.** The scheduler calls `flush` at the three points in 2.3, and `drain` with interrupts off, each CPU for its own ring.
- **K6.** Threads can block inside the kernel while owning a request. I assume kernel stacks. If the core uses continuations, `InFlight::Call` holds the continuation, and nothing else changes.
- **K7.** The kernel reports a process's exit only after its output has drained.

**Machine layer**

- **M1.** `submit(count)` is one exit. It runs `on_submit` on that CPU's host thread, then resumes.
- **M2.** `raise(cpu)` works from any host thread, merges repeats, never blocks for long, and ends an idle sleep even if it arrives just before the sleep.
- **M3.** Guest memory stays at one host address for the machine's life. In-flight host calls keep it alive.
- **M4.** No backend installs a signal handler, the soft CPU included. From memory, to confirm: on KVM, `KVM_SET_SIGNAL_MASK` with the kick signal blocked on the thread; on HVF, `hv_vcpus_exit`.
- **M5.** Guest and host see coherent memory with real atomics and barriers. The soft CPU must run guest atomics on `RingHeader` as host atomics.
- **M6.** Guest pages are 4K on both ISAs, whatever the host uses.
- **M7.** It can park every CPU without the guest's cooperation, and offers a stable counter with a known rate.
- **M8.** Every host write to guest memory goes through `GuestBuf` or the slot and ring writers, and each reports its range. The soft CPUs need that to drop stale translated code (`reuse.md`, section 7, item 2).

**Reuse and lessons**

- **R1.** An image unpacker, written new as `reuse.md` 2.5 plans, that writes files, `owner_data` and escaped names in the form `Tree::dir` reads.
- **R2.** The exhaustive error tables, and the path (`conformance-probes/src/bin/namei_escape.rs`), socket and `inotify` fixtures with their native results.

**NT, checked on paper.** UTF-16 names travel as WTF-8 bytes. File ids, delete-while-open, replace-or-not renames, streams (`Extra`) and security data fit. Sharing modes, delete-on-close, mandatory locks, overlapped I/O and its cancellation are guest objects. Case-folding uses the spare `Walk` flag. I found nothing that needs a new host operation.

## 11. Where I read the charter narrowly

I would not change any decision. Two readings the owner should confirm:

- **"The same interface an embedder implements."** For files this is literal: `Fs` has the wire's operations, with safe types for the numbers. For the network, the embedder returns OS sockets rather than implementing `Send` and `Recv`. That is far less to write, and policy and mocks still work.
- **"Host sockets"** means no ping, raw sockets or packet filters inside containers until a packet backend exists.

## 12. Order of building, and what is left out

1. **Slots, commands, log, `MemFs`, stdout.** Runs a static `hello` on all four CPU and backend pairs.
2. **`Tree::dir` frozen, tmpfs scratch, overlay, terminal.** Runs a shell session.
3. **`Outside` and DNS.** Runs a package install.
4. **Shared trees, writable.** Runs a build in a user's directory.

The scratch layer lives in guest memory, so in the first proof an install must fit in the RAM the machine was given.

**Left out until after the first proof:** `Owned` trees and lazy write-back (`DESIGN.md` 4.11); `Map`; `Watch` and `Lock` with the host; packets; reflink copies and hole punching; direct I/O (treated as ordinary I/O); urgent TCP data; snapshots; a C interface; Windows hosts; zero-exit submission.
