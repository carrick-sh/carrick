//! Trace 1 of `DESIGN.md` section 5, `write(1, "hi")`, written out from the outside. The bodies
//! under it are `todo!()`, so it only has to compile.
use carrick_arch::{Arch, Ticks};
use carrick_kernel::*;
use carrick_ladder::{fake_cpu::Fake, toy::Toy};
use carrick_machine::GuestRam;
use carrick_mem::*;
use carrick_sync::*;
use carrick_wire::*;
use std::ptr::NonNull;

/// What `carrick-kernel`'s own stream does, with nothing hidden: one writer at a time copies into
/// a buffer, and the object waits for bytes to send.
struct Console<S: Sys> {
    out: Gate<Outgoing, ObjectL, S>,
    sending: Node<Outgoing, ObjectL, S>,
    buffer: NonNull<u8>,
    buffer_at: Gpa,
    /// Owns the request. Only the kernel's own objects can.
    stream: Ref<Stream<S>>,
    id: StreamId,
}
impl<S: Sys> Pooled for Console<S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
// SAFETY: `buffer` is reached only by whoever was granted a part of it.
unsafe impl<S: Sys> Send for Console<S> {}
// SAFETY: as above.
unsafe impl<S: Sys> Sync for Console<S> {}

const SIZE: usize = 4096;

struct Outgoing {
    queued: usize,
    writing: bool,
    /// Here while no `Send` is out.
    slot: Option<OwnedSlot>,
}
#[derive(Clone, Copy, Debug)]
enum Want {
    Room,
    ToSend,
}
enum Got {
    Room { from: usize, len: usize },
    ToSend { slot: OwnedSlot, len: usize },
}
impl State for Outgoing {
    type Want = Want;
    type Got = Got;
    const NAME: &'static str = "a console's output";
    fn ready(&self, want: &Want) -> bool {
        match want {
            Want::Room => !self.writing && self.queued < SIZE,
            Want::ToSend => !self.writing && self.queued > 0 && self.slot.is_some(),
        }
    }
    fn take(&mut self, want: &Want) -> Got {
        match want {
            Want::Room => {
                self.writing = true;
                Got::Room {
                    from: self.queued,
                    len: SIZE - self.queued,
                }
            }
            Want::ToSend => {
                let slot = self.slot.take().expect("`ready` said so");
                Got::ToSend {
                    slot,
                    len: self.queued,
                }
            }
        }
    }
}

/// The system call. Every `?` is where a kill, a bad address or a dead stream leaves it.
fn sys_write<S: Sys>(
    console: &Console<S>,
    cx: &mut Cx<'_, S>,
    range: UserRange,
) -> Result<usize, StreamEnd> {
    let mut from = Transfer::new(&cx.space, range);
    let got = console
        .out
        .wait(&mut cx.at, &cx.me, Want::Room, Until::default())?;
    let Got::Room { from: start, len } = got else {
        unreachable!()
    };
    let len = len.min(from.left());
    // SAFETY: the turn is ours until the commit below, and the buffer outlives the console.
    let room = unsafe { Racy::new(console.buffer.add(start), len) };
    let copied = from.get(&mut cx.at, &cx.me, &room);
    // Commit, or give the turn back. This grants the console's own node, and never fails.
    console.out.with(&mut cx.at, |out, _| {
        out.writing = false;
        if copied.is_ok() {
            out.queued += len;
        }
    });
    copied?;
    Ok(len)
}

/// At the next drain point, the console sends what is queued, and waits again.
impl<S: Sys> Observer<Outgoing> for Console<S> {
    type Ref = Ref<Self>;
    fn granted(this: &Ref<Self>, at: &mut At<'_, Drain>, got: Got) {
        let Got::ToSend { slot, len } = got else {
            unreachable!()
        };
        let none = Span { at: Gpa(0), len: 0 };
        let bytes = Span {
            at: this.buffer_at,
            len: len as u32,
        };
        let request = Request {
            op: Op::Stream(this.id, StreamOp::Send),
            args: [0; 4],
            data: [bytes, none, none],
        };
        let owner = InFlight::Stream {
            stream: this.stream.clone(),
            half: Half::Send,
        };
        let (cpu, mut at) = ThisCpu::here(at);
        cpu.host.start(slot, request, owner);
        this.wait_to_send(&mut at, this);
    }
}
impl<S: Sys> Console<S> {
    fn wait_to_send<H: Level>(&self, at: &mut At<'_, H>, me: &Ref<Self>) {
        self.out.enrol(at, me, |c: &Self| &c.sending, Want::ToSend);
    }
    /// Every CPU is idle. Has anybody forgotten us?
    fn audit(&self, idle: &mut AllIdle<'_, S>, out: &mut StallReport) -> Result<(), Finding> {
        match self.out.check(&mut idle.at(), &self.sending, out) {
            Waits::No | Waits::Rightly => Ok(()),
            Waits::Overlooked => Err(Finding("a console that nobody told")),
        }
    }
    /// The reply came. Room is back, which grants a writer, and so is the slot.
    fn sent(&self, at: &mut At<'_, Drain>, slot: OwnedSlot, reply: Reply) {
        self.out.with(at, |out, _| {
            out.queued -= reply.count as usize;
            out.slot = Some(slot);
        })
    }
}

/// `exec`'s commit: the process and the CPU change together, and then a vfork parent may go on.
fn exec<S: Sys>(cx: &mut Cx<'_, S>, new: Ref<Space<S>>) -> Result<(), Ended> {
    let process = cx.process();
    let sole = process.narrow(&mut cx.at, &cx.me)?;
    let (cpu, mut at) = ThisCpu::here(&mut cx.at);
    let old = process.commit_space(&sole, &mut at, cpu, &mut cx.space, new);
    process.reopen(sole, &mut cx.at);
    old.release(&mut cx.at);
    Ok(())
}

/// A read that a signal may cut short, and that gives up after a while.
fn sys_read<S: Sys>(
    stream: &Stream<S>,
    cx: &mut Cx<'_, S>,
    range: UserRange,
    signal: Alert,
    deadline: Instant,
) -> Result<usize, StreamEnd> {
    let mut to = Transfer::new(&cx.space, range);
    let until = Until {
        deadline: Some(deadline),
        accept: Alerts::NONE.with(signal),
    };
    stream.read(&mut cx.at, &cx.me, &mut to, until)
}

/// A pipe's last writer goes, at whatever moment, and its reader finds the end.
struct WriteEnd<S: Sys> {
    pipe: Ref<Pipe<S>>,
}
struct Pipe<S: Sys> {
    bytes: Gate<Outgoing, ObjectL, S>,
}
impl<S: Sys> Pooled for Pipe<S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl<S: Sys> Pooled for WriteEnd<S> {
    fn last(&mut self, at: &mut At<'_, Drain>) {
        self.pipe.bytes.with(at, |bytes, _| bytes.writing = false)
    }
}

/// What a CPU does before it sleeps, or goes back to a program: its alarm is never later than the
/// first deadline.
fn set_alarm<S: Sys>(at: &mut At<'_, Drain>) {
    let next = S::clock().tick(at, Instant(S::A::now().0));
    S::A::alarm(next.map(|at| Ticks(at.0)));
}

/// The host finds the slots, and one CPU's crash record, in guest memory.
fn link<'a>(
    ram: &'a GuestRam,
    record: &BootRecord,
    cpu: CpuId,
) -> (&'a SlotTable, &'a CrashRecord) {
    fn find<T: Atomics>(ram: &GuestRam, first: u64, n: u32) -> &T {
        let len = size_of::<T>() as u64;
        let bytes = ram.bytes(Gpa(first + u64::from(n) * len), len);
        bytes.ok().and_then(|b| b.view(0)).expect("we put it there")
    }
    (find(ram, record.slots, 0), find(ram, record.crash, cpu.0))
}
/// A CPU rang. A number that makes no sense stops the machine.
fn on_bell(slots: &SlotTable, cpu: CpuId) -> Result<(), BadSlot> {
    while let Some(id) = slots.cpus[cpu.0 as usize].outbox.pop()? {
        let request = slots.slots[id.0 as usize].asked()?;
        if let Op::Control(ControlOp::Report) = request.op {
            let [job, news, ..] = request.args;
            println!("job {job}: {news}");
        }
    }
    Ok(())
}
/// The embedder wants to run something: the start of the buffer that answers `NextCommand`.
fn launch(job: JobId, terminal: Offer, payload: &[u8]) -> Command {
    Command {
        verb: Verb::Launch as u32,
        job,
        personality: carrick_ladder::toy::TOY,
        stdio: [terminal; 3],
        payload: payload.len() as u32,
    }
}

/// The compiler builds a function that something points at, and with it every lock order inside.
#[test]
fn trace_1_builds_in_full() {
    let _: fn(&Console<Fake>, &mut Cx<'_, Fake>, UserRange) -> _ = sys_write::<Fake>;
    let _: fn(&Ref<Console<Fake>>, &mut At<'_, Drain>, Got) = Console::<Fake>::granted;
    let _: fn(&Console<Fake>, &mut At<'_, Drain>, OwnedSlot, Reply) = Console::<Fake>::sent;
    let _: fn(&mut Cx<'_, Fake>, Ref<Space<Fake>>) -> _ = exec::<Fake>;
    let _: fn(&mut Kinds<Fake>, &mut At<'_, Top>) -> _ = |kinds, at| kinds.add(at, Toy::new());
    let _: fn(&Console<Fake>, &mut AllIdle<'_, Fake>, &mut StallReport) -> _ = Console::audit;
    let _: fn(&Stream<Fake>, &mut Cx<'_, Fake>, UserRange, Alert, Instant) -> _ = sys_read::<Fake>;
    let _: fn(&mut WriteEnd<Fake>, &mut At<'_, Drain>) = WriteEnd::last;
    let _: fn(&mut At<'_, Drain>) = set_alarm::<Fake>;
    let _ = (link, on_bell, launch);
}

/// What several CPUs use at once must be shareable.
#[test]
fn shared_objects_can_be_shared() {
    fn shared<T: Send + Sync>() {}
    shared::<Kernel<Fake>>();
    shared::<Process<Fake>>();
    shared::<Ref<Thread<Fake>>>();
    shared::<Ref<Stream<Fake>>>();
    shared::<Ref<Space<Fake>>>();
    shared::<Ref<MemObject<Fake>>>();
    shared::<Ref<dyn ThreadRole<Fake>>>();
    shared::<SlotTable>();
}
/// A type that is `Send`, `Sync` or both implements this more than once, and then `ok` is ambiguous.
trait Neither<Which> {
    fn ok() {}
}
struct IsSend;
struct IsSync;
impl<T: ?Sized> Neither<()> for T {}
impl<T: ?Sized + Send> Neither<IsSend> for T {}
impl<T: ?Sized + Sync> Neither<IsSync> for T {}
#[test]
fn what_belongs_to_one_thread_stays_there() {
    <At<'_, Top> as Neither<_>>::ok();
    <Current<'_, Fake> as Neither<_>>::ok();
    <Watch<'_, Clock, ObjectL, Fake> as Neither<_>>::ok();
    <ActiveSpace<Fake> as Neither<_>>::ok();
    <ThisCpu<Fake> as Neither<_>>::ok();
    <HostPort<Fake> as Neither<_>>::ok();
    <carrick_machine::Seated as Neither<_>>::ok();
}

/// `Locked::with` and `SpinLock` are the only bodies in `carrick-sync` so far.
#[test]
fn a_spinlock_keeps_others_out() {
    struct Count(u64);
    impl Law for Count {
        fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
    }
    let count = Locked::<Count, ObjectL, Fake>::new(Count(0));
    std::thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| {
                // SAFETY: a new thread holds nothing.
                let mut at = unsafe { At::enter() };
                for _ in 0..100_000 {
                    count.with(&mut at, |c, _| c.0 += 1)
                }
            });
        }
    });
    // SAFETY: this thread has no other token.
    count.with(&mut unsafe { At::enter() }, |c, _| assert_eq!(c.0, 400_000));
}
