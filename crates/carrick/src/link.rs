//! The host's end of a running machine: its slots, its rings, and what becomes of each CPU's thread.
//!
//! ```text
//! a CPU rings --> Link, on that CPU's thread --> Board, which has the jobs
//! guest RAM <-- Wire <-- ReplyTo <-- whoever has the answer, on any thread
//! ```
//! Nothing that a slot says is believed. The host has its own list of the slots that are out, and of the
//! streams and offers. What no correct kernel can send stops the machine (`DESIGN.md` 4.8).
use crate::{
    backend::Vm,
    jobs::{Board, Sent, TAKEN},
    lock,
};
use carrick_machine::{
    Backend, BackendFault, Bell, Cpu, CpuId, Crash, EntryState, GuestRam, HaltCode, Next, Roster,
    Seat, Stop, counts, crashes, run_cpu,
};
use carrick_wire::{
    BadSlot, BootRecord, Count, CpuRings, Gpa, HostError, Racy, Reply, Request, SLOTS, Slot,
    SlotId, SlotTable, Span, index, wrong,
};
use std::{
    collections::TryReserveError,
    hint, io,
    sync::{
        Arc, Mutex, OnceLock, PoisonError, RwLock, Weak,
        atomic::{AtomicBool, Ordering::Relaxed},
    },
    time::{Duration, Instant},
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
    /// With its board, whose threads tell it if they panic. That doesn't keep it: once it has gone, nobody waits for
    /// anything any more.
    pub fn new(cpus: u32) -> Arc<Link> {
        Arc::new_cyclic(|link: &Weak<Link>| {
            let link = link.clone();
            let alarm = Arc::new(move |why| {
                if let Some(link) = link.upgrade() {
                    link.fail(why)
                }
            });
            Link {
                board: Arc::new(Board::new(cpus, alarm)),
                wire: OnceLock::new(),
            }
        })
    }
    pub fn board(&self) -> &Arc<Board> {
        &self.board
    }
    /// Once, before any CPU runs.
    pub fn connect(&self, vm: Arc<Vm>, record: BootRecord) {
        self.wire.get_or_init(|| Arc::new(Wire::new(vm, record)));
    }
    /// One CPU's whole life, on its own thread. [`Link::left`] comes after it.
    pub fn run(&self, vm: Arc<Vm>, roster: &Arc<Roster>, seat: Seat, entry: &EntryState) {
        let on_stop = |cpu: &mut <Vm as Backend>::Cpu, stop| self.on_stop(cpu, stop);
        run_cpu(vm, roster.clone(), seat, entry, &on_stop);
    }
    fn on_stop(&self, cpu: &mut <Vm as Backend>::Cpu, stop: Stop) -> Next {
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
        self.board.end_with(|| {
            let failed = if wrong!(FailureNotLookedAt) {
                None
            } else {
                roster.failure()
            };
            let crashes = self.wire.get().map(|wire| wire.disconnect());
            self.board.end(failed, crashes.unwrap_or_default());
        })
    }
    pub fn entry_refusals(&self) -> u64 {
        self.wire.get().map_or(0, |wire| wire.entries().refused)
    }
    /// How often a CPU came back from the guest.
    pub fn exits(&self) -> u64 {
        self.wire.get().map_or(0, |wire| wire.entries().exits)
    }
    /// Exact once every CPU has left.
    pub fn counts(&self) -> [u64; Count::ALL] {
        let wire = self.wire.get();
        wire.map_or([0; Count::ALL], |wire| counts(&wire.ram, &wire.record))
    }
    /// All of the guest's RAM, as it is now.
    pub fn memory(&self) -> Option<Vec<u8>> {
        let ram = &self.wire.get()?.ram;
        let mut all = vec![0; index(ram.len())];
        ram.bytes(ram.base(), ram.len()).ok()?.copy_to(&mut all);
        Some(all)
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
            Request::Close { stream } => match board.close(stream) {
                Ok(Some(way)) => {
                    way.close(reply);
                    return Ok(());
                }
                Ok(None) => Ok(TAKEN),
                Err(why) => Err(why),
            },
            Request::Recv { stream, into } => wire.bytes(into).and_then(|_| board.recv(stream)),
            Request::Send {
                stream,
                ring,
                first,
            } => {
                let from = wire.waiting(slot, ring, first);
                match from.and_then(|from| board.send(stream, from)) {
                    Ok(Sent::Here(done, _sending)) => {
                        reply.send(done);
                        return Ok(());
                    }
                    Ok(Sent::There(way, from)) => {
                        way.send(from, reply);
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
/// The hypervisor's side of the machine.
enum Hypervisor {
    Here(Arc<Vm>),
    /// Every CPU has left, so nobody interrupts or kicks any more. The machine has us as its bell. So if we
    /// kept it, neither would ever go.
    Gone(Entries),
}
/// How often a CPU went to the guest and came back, or couldn't go.
#[derive(Clone, Copy, Default)]
struct Entries {
    refused: u64,
    exits: u64,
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
    /// What a `Send` has for us now. No correct kernel sends one before there is something.
    fn waiting(&self, slot: SlotId, ring: Span, first: u64) -> Result<GuestBuf, String> {
        self.bytes(ring)?;
        match self.slot(slot).waiting(ring, first) {
            Ok(Span { len: 0, .. }) => Err("sends no bytes at all".into()),
            Ok(piece) => self.bytes(piece),
            Err(BadSlot) => Err(format!(
                "has less than nothing in a ring of {} bytes, or more than fits",
                ring.len
            )),
        }
    }
    /// Nobody runs code from the slots or the rings, so [`GuestRam::wrote`] needn't hear of these writes.
    fn answer(&self, slot: SlotId, cpu: CpuId, reply: Reply) {
        if !wrong!(AnswerAfterPush) {
            self.slot(slot).answer(reply);
        }
        let give_back = || {
            let was_out = self.is_out(slot).swap(false, Relaxed);
            debug_assert!(was_out, "{slot:?} gets an answer, and it isn't out");
        };
        // Before the number goes out, because the kernel may use the slot again at once.
        if !wrong!(SlotGivenBackLate) {
            give_back()
        }
        let asleep = {
            let _one = (!wrong!(TwoSendersNoLock)).then(|| lock(self.sender(cpu)));
            self.rings(cpu).replies.push(slot)
        };
        if wrong!(SlotGivenBackLate) {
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
        if wrong!(AnswerAfterPush) {
            let_the_kernel_look();
            self.slot(slot).answer(reply);
        }
    }
    /// Nothing, once every CPU has left.
    fn with_vm(&self, f: impl FnOnce(&Vm)) {
        if let Hypervisor::Here(vm) = &*self.vm.read().unwrap_or_else(PoisonError::into_inner) {
            f(vm);
        }
    }
    fn entries(&self) -> Entries {
        match &*self.vm.read().unwrap_or_else(PoisonError::into_inner) {
            Hypervisor::Here(vm) => Entries {
                refused: vm.entry_refusals(),
                exits: vm.exits(),
            },
            Hypervisor::Gone(entries) => *entries,
        }
    }
    /// Every CPU has left. What did their kernel say last?
    fn disconnect(&self) -> Vec<Crash> {
        let gone = Hypervisor::Gone(self.entries());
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

/// Under a mistake that lasts only a moment.
fn let_the_kernel_look() {
    let start = Instant::now();
    while start.elapsed() < Duration::from_millis(1) {
        hint::spin_loop();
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
    /// All of them, and nothing else.
    pub fn copy_to(&self, to: &mut Vec<u8>) -> io::Result<()> {
        to.clear();
        self.append_to(to, usize::MAX)?;
        Ok(())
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

/// The kernel's end of the wire, without a machine.
#[cfg(test)]
pub(crate) mod fake {
    use super::*;
    use carrick_machine::RAM_BASE;
    use carrick_wire::{Command, Cursor};
    use std::thread;

    /// Behind the slot table.
    const BYTES: usize = size_of::<SlotTable>().next_multiple_of(2 << 20);
    /// Its machine has gone already, so nobody is interrupted.
    pub(super) fn wire() -> Arc<Wire> {
        let len = BYTES + 4 * (2 << 20);
        let ram = GuestRam::new(RAM_BASE, len as u64).unwrap();
        let record = BootRecord {
            protocol: 0,
            bytes: 0,
            cpus: 1,
            planted: 0,
            ram_base: RAM_BASE.0,
            ram_len: len as u64,
            free_base: 0,
            images_base: 0,
            images_len: 0,
            counter_hz: 0,
            slots: RAM_BASE.0,
            trace: 0,
            crash: 0,
            platform: [0; 4],
            seed: 0,
        };
        Arc::new(Wire {
            vm: RwLock::new(Hypervisor::Gone(Entries::default())),
            ram: Arc::new(ram),
            record,
            out: (0..SLOTS).map(|_| AtomicBool::new(true)).collect(),
            senders: vec![Mutex::default()],
        })
    }

    /// It has sent every slot, and waits for the answers.
    pub struct Kernel(Arc<Wire>);
    impl Kernel {
        pub fn new() -> Kernel {
            Kernel(wire())
        }
        pub fn reply_to(&self, slot: u32) -> ReplyTo {
            let slot = SlotId(slot);
            self.0.is_out(slot).store(true, Relaxed);
            ReplyTo {
                wire: self.0.clone(),
                slot,
                cpu: CpuId(0),
                reply: Reply {
                    count: 0,
                    error: Some(HostError::Unanswered),
                },
            }
        }
        /// These bytes, somewhere in guest memory.
        pub fn bytes(&self, at: u64, bytes: &[u8]) -> GuestBuf {
            let at = Gpa(RAM_BASE.0 + BYTES as u64 + at);
            let len = bytes.len() as u32;
            let there = self.0.bytes(Span { at, len }).unwrap();
            there.fill([bytes, &[]]).unwrap();
            there
        }
        /// They lie before its memory. The host looks at that when the kernel sends them, and never later. So
        /// whoever copies these panics.
        pub fn no_bytes(&self) -> GuestBuf {
            let (at, len) = (Gpa(0), 4);
            GuestBuf::of(self.0.ram.clone(), Span { at, len })
        }
        /// What the host has sent, if the first bytes are where the kernel wants its next command.
        pub fn command(&self) -> Command {
            let mut there = Vec::new();
            let at = Gpa(RAM_BASE.0 + BYTES as u64);
            let len = size_of::<Command>() as u32;
            let from = self.0.bytes(Span { at, len }).unwrap();
            from.copy_to(&mut there).unwrap();
            Cursor::new(&there).take().unwrap()
        }
        /// Until this goes, whoever answers waits.
        pub fn holds_up_answers(&self) -> std::sync::MutexGuard<'_, ()> {
            lock(self.0.sender(CpuId(0)))
        }
        pub fn ram(&self) -> std::sync::Weak<GuestRam> {
            Arc::downgrade(&self.0.ram)
        }
        /// The next answer: to which slot, how many bytes, and what was wrong.
        pub fn hears(&self) -> (u32, u64, Option<HostError>) {
            let next = self.hears_within(Duration::from_secs(20));
            next.expect("nobody answers")
        }
        /// If there is one in that time.
        pub fn hears_within(&self, limit: Duration) -> Option<(u32, u64, Option<HostError>)> {
            let start = Instant::now();
            loop {
                if let Some(slot) = self.0.rings(CpuId(0)).replies.pop().unwrap() {
                    let Reply { count, error } = self.0.slot(slot).answered().unwrap();
                    return Some((slot.0, count, error));
                }
                if start.elapsed() > limit {
                    return None;
                }
                thread::yield_now();
            }
        }
    }
}
#[cfg(test)]
mod tests {
    use super::{fake::wire, *};
    use std::{
        array,
        sync::{Barrier, atomic::Ordering::SeqCst},
        thread,
    };

    #[test]
    fn each_answer_comes_once_and_whole() {
        // On a busy machine the threads may take turns, and then nobody gets in anybody's way.
        for _ in 0..40 {
            several_threads_answer_one_cpu()
        }
    }
    /// And it looks all the while.
    fn several_threads_answer_one_cpu() {
        const THREADS: usize = 8;
        let (wire, cpu) = (wire(), CpuId(0));
        let answer = |slot: SlotId| Reply {
            count: 1 + u64::from(slot.0),
            error: None,
        };
        let mut missing: Vec<_> = (0..SLOTS).map(Some).collect();
        let mut odd = Vec::new();
        // Each has so little to do that it would be over before the next one begins.
        let together = Barrier::new(THREADS);
        thread::scope(|all| {
            let threads: [_; THREADS] = array::from_fn(|n| {
                let (wire, together) = (&wire, &together);
                all.spawn(move || {
                    together.wait();
                    for slot in (n..SLOTS).step_by(THREADS) {
                        let slot = SlotId(slot as u32);
                        wire.answer(slot, cpu, answer(slot));
                    }
                })
            });
            loop {
                let over = threads.iter().all(|thread| thread.is_finished());
                while let Some(slot) = wire.rings(cpu).replies.pop().unwrap_or_else(|_| {
                    odd.push("the ring makes no sense".into());
                    None
                }) {
                    let got = wire.slot(slot).answered();
                    if got != Ok(answer(slot)) || missing[slot.0 as usize].take().is_none() {
                        odd.push(format!("{slot:?} brings {got:?}"));
                    }
                }
                if over || !odd.is_empty() {
                    break;
                }
            }
        });
        let missing = missing.iter().flatten().count();
        assert!(
            odd.is_empty() && missing == 0,
            "not every answer comes once and whole: {odd:?}, and {missing} are missing"
        );
    }

    /// A quick kernel sends a slot again as soon as it has the answer's number. So the slot has to be back before
    /// the number goes. It goes under its CPU's lock, and here the test has that.
    #[test]
    fn a_slot_may_come_again_at_once() {
        /// The other thread only has to run.
        const LIMIT: Duration = Duration::from_secs(10);
        let (wire, cpu, slot) = (wire(), CpuId(0), SlotId(0));
        wire.is_out(slot).store(false, SeqCst);
        let ask = || wire.take(cpu, slot).map_err(|bad| bad.why).unwrap();
        let next = || wire.rings(cpu).replies.pop().unwrap();
        let reply = ask();
        let ours = lock(wire.sender(cpu));
        thread::scope(|all| {
            let answers = all.spawn(|| {
                reply.send(Reply {
                    count: 1,
                    error: None,
                })
            });
            let start = Instant::now();
            while wire.is_out(slot).load(SeqCst) {
                let late = start.elapsed() > LIMIT;
                assert!(!late, "the number goes next, and the slot isn't back yet");
                thread::yield_now()
            }
            assert_eq!(next(), None, "the number went without the lock");
            drop(ours);
            answers.join().unwrap();
            assert_eq!(next(), Some(slot));
            ask();
        })
    }
}
