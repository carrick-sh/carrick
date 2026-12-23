//! The host's end of a running machine: its slots, its rings, and what becomes of each CPU's thread.
//!
//! ```text
//! a CPU rings --> Link, on that CPU's thread --> Board, which has the jobs
//! guest RAM <-- Wire <-- ReplyTo <-- whoever has the answer, on any thread
//! ```
//! Nothing that a slot says is believed. The host has its own list of the slots that are out, and of the
//! streams and offers. What no correct kernel can send stops the machine (`DESIGN.md` 4.8).
use crate::{backend::Vm, jobs::Board, lock};
use carrick_machine::{
    Backend, BackendFault, Bell, Cpu, CpuId, Crash, EntryState, GuestRam, HaltCode, Next, Roster,
    Seat, Stop, counts, crashes, run_cpu,
};
use carrick_wire::{
    BadSlot, BootRecord, Count, CpuRings, Gpa, HostError, Racy, Reply, Request, SLOTS, Slot,
    SlotId, SlotTable, Span, index, wrong,
};
use std::{
    any::Any,
    collections::TryReserveError,
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{
        Arc, Mutex, OnceLock, PoisonError, RwLock,
        atomic::{AtomicBool, Ordering::Relaxed},
    },
};

/// What no correct kernel does. Whoever gets it stops the machine first, and lets go of the reply after
/// that. The other way round, the guest could go on with an answer that it should never have had.
pub(crate) struct Bad {
    pub why: String,
    pub reply: Option<ReplyTo>,
}

/// What a machine's CPUs report to. It is its bell.
pub(crate) struct Link {
    board: Arc<Board>,
    /// The machine wants its bell before it exists, and this needs the machine. It is there before any CPU
    /// runs.
    wire: OnceLock<Arc<Wire>>,
}
impl Link {
    pub fn new(board: Arc<Board>) -> Link {
        Link {
            board,
            wire: OnceLock::new(),
        }
    }
    /// Once, before any CPU runs.
    pub fn connect(&self, vm: Arc<Vm>, record: BootRecord) {
        self.wire.get_or_init(|| Arc::new(Wire::new(vm, record)));
    }
    /// One CPU's whole life, on its own thread. However it ends, somebody hears of it.
    pub fn run(&self, vm: Arc<Vm>, roster: &Arc<Roster>, seat: Seat, entry: &EntryState) {
        let id = seat.id();
        let on_stop = |cpu: &mut <Vm as Backend>::Cpu, stop| self.on_stop(cpu, stop);
        let life = || run_cpu(vm, roster.clone(), seat, entry, &on_stop);
        if let Err(panic) = catch_unwind(AssertUnwindSafe(life)) {
            let why = words(panic.as_ref());
            self.fail(format!("the thread of CPU {} panicked: {why}", id.0));
        }
        self.left(roster);
    }
    fn on_stop(&self, cpu: &mut <Vm as Backend>::Cpu, stop: Stop) -> Next {
        self.board.count_stop();
        let id = cpu.seat().id();
        let why = match stop {
            // Nobody kicks a CPU but to end the machine.
            Stop::Kicked => None,
            Stop::Halted(HaltCode::DONE) if self.board.is_stopping() => return Next::Leave,
            Stop::Halted(HaltCode::DONE) => Some("halted, and nobody had asked for that".into()),
            Stop::Halted(HaltCode::FATAL) => Some("gave up".into()),
            Stop::Halted(HaltCode(code)) => Some(format!("halted with {code}")),
            Stop::Broken(BackendFault(why)) => Some(format!("broke: {why}")),
        };
        if let Some(why) = why {
            self.fail(format!("CPU {} {why}", id.0));
        }
        if self.board.has_failed()
            && let Ok(registers) = cpu.registers()
        {
            self.board.keep_registers(id, registers);
        }
        Next::Leave
    }
    /// The machine is broken. The first to say so is the one to believe.
    pub fn fail(&self, why: String) {
        self.board.note_fault(why);
        self.kick_all();
    }
    /// The caller has told the board why.
    pub fn kick_all(&self) {
        if let Some(wire) = self.wire.get() {
            wire.with_vm(|vm| (0..wire.record.cpus).for_each(|cpu| vm.kick(CpuId(cpu))));
        }
    }
    /// Each CPU's thread calls it once, last of all. So does whoever couldn't start that thread, after
    /// [`Roster::abort`].
    pub fn left(&self, roster: &Roster) {
        if self.board.one_has_left() {
            return;
        }
        // It was the last one, so nothing changes any more.
        let failed = if wrong!(FailureNotLookedAt) {
            None
        } else {
            roster.failure()
        };
        let crashes = self.wire.get().map(|wire| wire.disconnect());
        self.board.end(failed, crashes.unwrap_or_default());
    }
    pub fn entry_refusals(&self) -> u64 {
        self.wire.get().map_or(0, |wire| wire.entry_refusals())
    }
    /// Exact once every CPU has left.
    pub fn counts(&self) -> [u64; Count::ALL] {
        let wire = self.wire.get();
        wire.map_or([0; Count::ALL], |wire| counts(&wire.ram, &wire.record))
    }
    fn asked(&self, wire: &Arc<Wire>, cpu: CpuId, slot: SlotId) -> Result<(), Bad> {
        let reply = wire.take(cpu, slot)?;
        let bad = |why, reply| {
            Err(Bad {
                why,
                reply: Some(reply),
            })
        };
        let Ok(request) = wire.slot(slot).asked() else {
            return bad(format!("sent slot {}, which makes no sense", slot.0), reply);
        };
        let board = &self.board;
        let done = match request {
            Request::NextCommand { into } => match wire.bytes(into) {
                Ok(into) => return board.wants_command(into, reply),
                Err(why) => Err(why),
            },
            Request::Open { stream, offer } => board.open(stream, offer),
            Request::Close { stream } => board.close(stream),
            Request::Recv { stream, into } => wire.bytes(into).and_then(|_| board.recv(stream)),
            Request::Send { stream, from } => {
                match (wire.bytes(from)).and_then(|from| board.send(stream, &from)) {
                    Ok((done, _sending)) => {
                        reply.send(done);
                        return Ok(());
                    }
                    Err(why) => Err(why),
                }
            }
            Request::Report { job, news } => board.report(job, news),
        };
        match done {
            Ok(done) => {
                reply.send(done);
                Ok(())
            }
            Err(why) => bad(why, reply),
        }
    }
}
impl Bell for Link {
    /// Everything here is a copy at most, so it's done on the CPU's own thread.
    fn ring(&self, cpu: CpuId) {
        self.board.count_doorbell();
        let Some(wire) = self.wire.get() else {
            return;
        };
        // This CPU sends nothing while it is here, so a correct kernel has no more than this for us.
        let most = if wrong!(RingNeverEnds) {
            usize::MAX
        } else {
            SLOTS
        };
        for _ in 0..=most {
            // Each may be a long copy, and there may be thousands.
            if self.board.is_ending() && !wrong!(FloodGoesOn) {
                return;
            }
            let slot = match wire.rings(cpu).outbox.pop() {
                Ok(None) => return,
                Ok(Some(slot)) => slot,
                Err(BadSlot) => {
                    let why = "sent a slot that isn't there, or more than there are";
                    return self.fail(format!("the kernel on CPU {} {why}", cpu.0));
                }
            };
            if let Err(Bad { why, reply }) = self.asked(wire, cpu, slot) {
                if wrong!(SlotNotChecked) && reply.is_some() {
                    continue;
                }
                self.fail(format!("the kernel on CPU {} {why}", cpu.0));
                drop(reply);
                return;
            }
        }
        self.fail(format!("the kernel on CPU {} never stops sending", cpu.0));
    }
}
/// What a panic says, if it says anything.
fn words(panic: &(dyn Any + Send)) -> &str {
    let text = panic.downcast_ref::<String>().map(String::as_str);
    text.or_else(|| panic.downcast_ref::<&str>().copied())
        .unwrap_or("it didn't say why")
}

/// The hypervisor's side of the machine.
enum Hypervisor {
    Here(Arc<Vm>),
    /// Every CPU has left, so nobody interrupts or kicks any more. The machine has us as its bell. So if we
    /// kept it, neither would ever go.
    Gone {
        entry_refusals: u64,
    },
}

/// The machine's memory, and what of it is ours to write.
struct Wire {
    vm: RwLock<Hypervisor>,
    ram: Arc<GuestRam>,
    record: BootRecord,
    /// Which slots are out. The ring that brings a slot back orders this for whoever sends it again, so
    /// nothing here has to.
    out: Vec<AtomicBool>,
    /// Several threads may answer the same CPU. This is one for each.
    senders: Vec<Mutex<()>>,
}
impl Wire {
    fn new(vm: Arc<Vm>, record: BootRecord) -> Wire {
        Wire {
            ram: vm.ram().clone(),
            vm: RwLock::new(Hypervisor::Here(vm)),
            record,
            out: (0..SLOTS).map(|_| AtomicBool::new(false)).collect(),
            senders: (0..record.cpus).map(|_| Mutex::default()).collect(),
        }
    }
    /// A slot that this CPU has sent is out from here on, until its [`ReplyTo`] goes.
    fn take(self: &Arc<Self>, cpu: CpuId, slot: SlotId) -> Result<ReplyTo, Bad> {
        if self.is_out(slot).swap(true, Relaxed) && !wrong!(SlotTakenTwice) {
            return Err(Bad {
                why: format!("sent slot {}, which is out already", slot.0),
                reply: None,
            });
        }
        Ok(ReplyTo {
            wire: self.clone(),
            slot,
            cpu,
            reply: Reply {
                count: 0,
                error: (!wrong!(DroppedReplyIsGood)).then_some(HostError::Unanswered),
            },
        })
    }
    fn bytes(&self, span: Span) -> Result<GuestBuf, String> {
        let ram = self.ram.clone();
        match ram.bytes(span.at, span.len.into()) {
            Ok(_) => Ok(GuestBuf { ram, span }),
            Err(_) => {
                let Span { at, len } = span;
                Err(format!("names {len} bytes at {:#x}, outside RAM", at.0))
            }
        }
    }
    /// Nobody runs code from the slots or the rings, so [`GuestRam::wrote`] needn't hear of these writes.
    fn answer(&self, slot: SlotId, cpu: CpuId, reply: Reply) {
        self.slot(slot).answer(reply);
        let give_back = || {
            let was_out = self.is_out(slot).swap(false, Relaxed);
            debug_assert!(was_out, "{slot:?} gets an answer, and it isn't out");
        };
        // Before the number goes out, because the kernel may use the slot again at once.
        let late = wrong!(SlotGivenBackLate);
        if !late {
            give_back()
        }
        let asleep = {
            let _one = (!wrong!(TwoSendInOneRing)).then(|| lock(self.sender(cpu)));
            self.rings(cpu).replies.push(slot)
        };
        if late {
            give_back()
        }
        if asleep && !wrong!(ReplyDoesntInterrupt) {
            let cpu = if wrong!(ReplyWakesTheFirst) {
                CpuId(0)
            } else {
                cpu
            };
            self.with_vm(|vm| vm.interrupt(cpu));
        }
    }
    /// Nothing, once every CPU has left.
    fn with_vm(&self, f: impl FnOnce(&Vm)) {
        if let Hypervisor::Here(vm) = &*self.vm.read().unwrap_or_else(PoisonError::into_inner) {
            f(vm);
        }
    }
    fn entry_refusals(&self) -> u64 {
        match &*self.vm.read().unwrap_or_else(PoisonError::into_inner) {
            Hypervisor::Here(vm) => vm.entry_refusals(),
            Hypervisor::Gone { entry_refusals } => *entry_refusals,
        }
    }
    /// Every CPU has left. What did their kernel say last?
    fn disconnect(&self) -> Vec<Crash> {
        let gone = Hypervisor::Gone {
            entry_refusals: self.entry_refusals(),
        };
        let mut vm = self.vm.write().unwrap_or_else(PoisonError::into_inner);
        *vm = gone;
        drop(vm);
        crashes(&self.ram, &self.record)
    }
}

/// Where things are. The loader placed the table in this RAM, which never moves. [`Ring::pop`](carrick_wire::Ring::pop)
/// returns no slot that isn't there, and no CPU rings that the machine doesn't have.
#[expect(clippy::expect_used, reason = "as above")]
impl Wire {
    fn table(&self) -> &SlotTable {
        let place = (self.ram).bytes(Gpa(self.record.slots), size_of::<SlotTable>() as u64);
        let place = place.ok().and_then(|place| place.view(0));
        place.expect("the slot table")
    }
    fn slot(&self, slot: SlotId) -> &Slot {
        let slot = self.table().slots.get(index(slot.0.into()));
        slot.expect("a slot of the table")
    }
    fn is_out(&self, slot: SlotId) -> &AtomicBool {
        let out = self.out.get(index(slot.0.into()));
        out.expect("a slot of the table")
    }
    fn rings(&self, cpu: CpuId) -> &CpuRings {
        let rings = self.table().cpus.get(index(cpu.0.into()));
        rings.expect("a CPU of this machine")
    }
    /// A ring has one sender at a time.
    fn sender(&self, cpu: CpuId) -> &Mutex<()> {
        let sender = self.senders.get(index(cpu.0.into()));
        sender.expect("a CPU of this machine")
    }
}

/// The right to answer one request, once. Whoever drops it answers too: [`HostError::Unanswered`].
///
/// Nobody can copy it or make one, so only a slot that is out gets an answer.
pub(crate) struct ReplyTo {
    wire: Arc<Wire>,
    slot: SlotId,
    /// The one that asked.
    cpu: CpuId,
    /// What it hears when this goes.
    reply: Reply,
}
impl ReplyTo {
    pub fn send(mut self, reply: Reply) {
        self.reply = reply;
    }
}
impl Drop for ReplyTo {
    fn drop(&mut self) {
        self.wire.answer(self.slot, self.cpu, self.reply);
    }
}

#[cfg(test)]
impl GuestBuf {
    /// Without a machine around it.
    pub fn of(ram: Arc<GuestRam>, span: Span) -> GuestBuf {
        GuestBuf { ram, span }
    }
}
/// The bytes of a request. They are in RAM, which stays for as long as this does.
pub(crate) struct GuestBuf {
    ram: Arc<GuestRam>,
    span: Span,
}
impl GuestBuf {
    pub fn len(&self) -> u32 {
        self.span.len
    }
    #[expect(
        clippy::expect_used,
        reason = "`Wire::bytes` looked, and RAM never shrinks"
    )]
    fn all(&self) -> Racy<'_> {
        let all = self.ram.bytes(self.span.at, self.span.len.into());
        all.expect("these bytes are in RAM")
    }
    /// The first `most` of them, behind what `to` has already. Says how many that were.
    pub fn append_to(&self, to: &mut Vec<u8>, most: usize) -> Result<usize, TryReserveError> {
        let all = self.all();
        let some = all.part(0, most).unwrap_or(all);
        to.try_reserve(some.len())?;
        let old = to.len();
        to.resize(old.saturating_add(some.len()), 0);
        some.copy_to(to.split_at_mut(old).1);
        Ok(some.len())
    }
    /// One behind the other from the start, and how many bytes that were. `None` if they don't fit.
    pub fn fill(&self, parts: [&[u8]; 2]) -> Option<u64> {
        let all = self.all();
        let mut end = 0usize;
        for part in parts {
            all.part(end, part.len())?.copy_from(part);
            end = end.checked_add(part.len())?;
        }
        self.ram.wrote(self.span.at, end as u64);
        Some(end as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use carrick_machine::RAM_BASE;
    use carrick_wire::Cursor;
    use std::{
        hint,
        sync::atomic::{AtomicU32, Ordering::SeqCst},
        thread,
        time::Duration,
    };

    const CPU: CpuId = CpuId(0);

    /// Without a machine. Every CPU has left, so nobody interrupts anybody.
    fn wire() -> Arc<Wire> {
        let zeros = [0; size_of::<BootRecord>()];
        let nothing: BootRecord = Cursor::new(&zeros).take().expect("so many bytes");
        let ram = Arc::new(GuestRam::new(RAM_BASE, 16 << 20).expect("room"));
        let (cpus, slots) = (1, RAM_BASE.0);
        Arc::new(Wire {
            vm: RwLock::new(Hypervisor::Gone { entry_refusals: 0 }),
            ram,
            record: BootRecord {
                cpus,
                slots,
                ..nothing
            },
            out: (0..SLOTS).map(|_| AtomicBool::new(false)).collect(),
            senders: vec![Mutex::default()],
        })
    }
    /// Whoever waits here mostly waits for less than it takes to fall asleep and wake again.
    fn until<R>(mut there: impl FnMut() -> Option<R>) -> R {
        for turn in 1_u32.. {
            if let Some(there) = there() {
                return there;
            }
            hint::spin_loop();
            // Or on a busy machine, the one that this waits for might not run.
            if turn.is_multiple_of(1_000) {
                thread::yield_now()
            }
        }
        unreachable!()
    }

    /// What the kernel and two host threads do with one CPU's slots 0 and 1. In each round, both threads
    /// answer at the same time, and the kernel sends each slot again as soon as it has it back.
    #[derive(Default)]
    struct Rounds {
        /// The replies of this round.
        replies: [Mutex<Option<ReplyTo>>; 2],
        /// How many rounds have begun.
        begun: AtomicU32,
        /// How many threads were ready to answer, in all rounds.
        ready: AtomicU32,
        /// How many answer now.
        inside: AtomicU32,
        /// How often one came while the other answered.
        met: AtomicU32,
        /// How many answers each thread has finished.
        done: [AtomicU32; 2],
        over: AtomicBool,
    }
    impl Rounds {
        fn answer(&self, me: usize) {
            for round in 1.. {
                until(|| {
                    let begun = self.begun.load(SeqCst) == round || self.over.load(SeqCst);
                    begun.then_some(())
                });
                let Some(reply) = lock(&self.replies[me]).take() else {
                    return;
                };
                self.ready.fetch_add(1, SeqCst);
                until(|| (self.ready.load(SeqCst) >= 2 * round).then_some(()));
                if self.inside.fetch_add(1, SeqCst) > 0 {
                    self.met.fetch_add(1, SeqCst);
                }
                reply.send(Reply {
                    count: 1,
                    error: None,
                });
                self.inside.fetch_sub(1, SeqCst);
                self.done[me].store(round, SeqCst);
            }
        }
        /// Until both have happened so many times: two threads answer at once, and a slot is out again before
        /// the thread that has answered it is done with that.
        fn kernel(&self, wire: &Arc<Wire>, meetings: u32) -> Result<(), String> {
            const LOST: &str = "the ring has lost a reply";
            let take = |n: usize| wire.take(CPU, SlotId(n as u32)).map_err(|bad| bad.why);
            let mut replies = [Some(take(0)?), Some(take(1)?)];
            let mut again = 0;
            for round in 1.. {
                for (place, reply) in self.replies.iter().zip(&mut replies) {
                    *lock(place) = reply.take()
                }
                self.begun.store(round, SeqCst);
                let all = || self.done.iter().all(|done| done.load(SeqCst) == round);
                while replies.iter().any(Option::is_none) {
                    // In this order, or the last ones could come in between.
                    let slot = until(|| match (all(), wire.rings(CPU).replies.pop()) {
                        (false, Ok(None)) => None,
                        (_, slot) => Some(slot),
                    });
                    let n = match slot {
                        Ok(Some(SlotId(n @ 0..2))) => n as usize,
                        _ => return Err(LOST.to_owned()),
                    };
                    if replies[n].is_some() {
                        return Err(LOST.to_owned());
                    }
                    replies[n] = Some(take(n)?);
                    again += u32::from(self.done[n].load(SeqCst) < round);
                }
                until(|| all().then_some(()));
                if again >= meetings && self.met.load(SeqCst) >= meetings {
                    println!(
                        "{round} rounds, {again} times out again, {:?} met",
                        self.met
                    );
                    return Ok(());
                }
            }
            unreachable!()
        }
    }
    /// The embedder's thread answers a CPU while that CPU's own thread does too.
    #[test]
    fn two_threads_answer_one_cpu() {
        /// Far longer than it takes.
        const LIMIT: Duration = Duration::from_secs(20);
        carrick_bare::alone(LIMIT, || {
            let (wire, rounds) = (wire(), Rounds::default());
            let end = thread::scope(|s| {
                let all = &rounds;
                for me in [0, 1] {
                    s.spawn(move || all.answer(me));
                }
                let end = rounds.kernel(&wire, 1_000);
                rounds.over.store(true, SeqCst);
                end
            });
            assert_eq!(end, Ok(()));
        })
    }
}
