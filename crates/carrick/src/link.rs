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
    jobs::{Board, TAKEN},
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
    any::Any,
    collections::TryReserveError,
    hint, io,
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{
        Arc, Mutex, OnceLock, PoisonError, RwLock,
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
            } => match wire.has_bytes(slot, ring, first) {
                Ok(()) => return board.send(stream, Batch::new(ring, first, reply)),
                Err(why) => Err(why),
            },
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
    /// Whether a `Send` makes sense. No correct kernel sends one before it has something.
    fn has_bytes(&self, slot: SlotId, ring: Span, first: u64) -> Result<(), String> {
        self.bytes(ring)?;
        match self.slot(slot).waiting(ring, first) {
            Ok(Span { len: 1.., .. }) => Ok(()),
            Ok(_) => Err("sends no bytes at all".into()),
            Err(BadSlot) => Err("sends more bytes than its ring holds".into()),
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

/// What a stream has for us, and the right to say once how much of it we took.
///
/// ```text
/// while let Some(piece) = batch.next() { batch.took(piece.len(), what became of it) }
/// batch.answer()
/// ```
/// The program writes on meanwhile, so each look may find more. After an answer, the kernel would have to ask again
/// for that: with an interrupt for one side and an exit for the other (#4570).
pub(crate) struct Batch {
    ring: Span,
    /// The first byte that we hadn't taken when the kernel asked.
    first: u64,
    /// And how many since then.
    taken: u64,
    /// Why there will be no more.
    error: Option<HostError>,
    /// Whoever takes them had no room for all.
    full: bool,
    reply: ReplyTo,
}
impl Batch {
    fn new(ring: Span, first: u64, reply: ReplyTo) -> Batch {
        Batch {
            ring,
            first,
            taken: 0,
            error: None,
            full: false,
            reply,
        }
    }
    /// What lies there behind all that we took. None once it's time to answer: a program that waits for room gets it
    /// only with the answer, so half a ring is enough.
    pub fn next(&self) -> Option<GuestBuf> {
        let half = self.taken.saturating_mul(2) > self.ring.len.into();
        let enough = half && !wrong!(ABatchNeverEnds) || self.has_some() && wrong!(LooksOnlyOnce);
        if self.error.is_some() || self.full || enough {
            return None;
        }
        let ReplyTo { wire, slot, .. } = &self.reply;
        let from = self.first.wrapping_add(self.taken);
        let piece = wire.slot(*slot).waiting(self.ring, from).ok()?;
        (piece.len > 0).then(|| wire.bytes(piece).ok()).flatten()
    }
    /// What became of the last piece, which had so many bytes.
    pub fn took(&mut self, all: u32, done: Reply) {
        self.taken = self.taken.saturating_add(done.count);
        self.error = done.error;
        self.full = done.count < all.into();
    }
    pub fn has_some(&self) -> bool {
        self.taken > 0
    }
    pub fn answer(self) {
        self.reply.send(Reply {
            count: self.taken,
            error: self.error,
        })
    }
    /// Nobody takes any more of it.
    pub fn refuse(mut self, why: HostError) {
        self.error = Some(why);
        self.answer()
    }
    /// For whoever finds that it makes no sense.
    pub fn into_reply(self) -> ReplyTo {
        self.reply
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
            vm: RwLock::new(Hypervisor::Gone { entry_refusals: 0 }),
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
        /// A stream that sends with this slot, and has a ring of so many bytes. Nothing is in there.
        pub fn ring(&self, slot: u32, len: usize) -> FakeStream<'_> {
            let ring = Span {
                at: Gpa(RAM_BASE.0 + BYTES as u64 + (u64::from(slot) << 20)),
                len: len as u32,
            };
            FakeStream {
                kernel: self,
                slot,
                ring,
                written: 0,
            }
        }
        /// Asks us to take these bytes. They fill their ring.
        pub fn sends(&self, slot: u32, bytes: &[u8]) -> Batch {
            let mut stream = self.ring(slot, bytes.len());
            stream.write(bytes);
            stream.send(0)
        }
        /// Asks us to take three bytes. They lie at the end of their ring and at its start.
        pub fn sends_around(&self, slot: u32, bytes: [u8; 3]) -> Batch {
            let mut stream = self.ring(slot, 4);
            stream.write(b"go");
            stream.write(&bytes);
            stream.send(2)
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

    /// One of its streams, and the program that writes into it.
    pub struct FakeStream<'a> {
        kernel: &'a Kernel,
        slot: u32,
        ring: Span,
        written: u64,
    }
    impl FakeStream<'_> {
        /// Around the end of the ring too, and whatever lies there.
        pub fn write(&mut self, mut bytes: &[u8]) {
            while !bytes.is_empty() {
                let piece = self.ring.piece(self.written, bytes.len() as u64);
                let (some, more) = bytes.split_at(piece.len as usize);
                let place = self.kernel.0.bytes(piece).unwrap();
                place.fill([some, &[]]).unwrap();
                self.written += some.len() as u64;
                bytes = more;
            }
            self.kernel.0.slot(SlotId(self.slot)).wrote(self.written)
        }
        pub fn send(&self, first: u64) -> Batch {
            Batch::new(self.ring, first, self.kernel.reply_to(self.slot))
        }
    }
}
#[cfg(test)]
mod tests {
    use super::{
        fake::{Kernel, wire},
        *,
    };
    use crate::reactor::went;
    use std::{
        array,
        sync::{Barrier, atomic::Ordering::SeqCst},
        thread,
    };

    /// The program writes its second line while the host is busy with the first one, and the third while it is with
    /// the second. None of them waits for the next, and all of them need one answer.
    #[test]
    fn what_comes_meanwhile_needs_no_request() {
        let kernel = Kernel::new();
        let mut stream = kernel.ring(1, 64);
        let mut lines = [&b"one "[..], b"two ", b"three"].into_iter();
        stream.write(lines.next().unwrap());
        let (mut batch, mut all) = (stream.send(0), Vec::new());
        while let Some(piece) = batch.next() {
            piece.append_to(&mut all, usize::MAX).unwrap();
            if let Some(line) = lines.next() {
                stream.write(line);
            }
            batch.took(piece.len(), went(Ok(piece.len() as usize)));
        }
        assert_eq!(all, b"one two three");
        batch.answer();
        assert_eq!(kernel.hears(), (1, 13, None));
        assert_eq!(kernel.hears_within(Duration::ZERO), None, "one is enough");
    }
    /// A program that waits for room gets none before the answer. So there is one, though more and more comes.
    #[test]
    fn a_batch_ends_after_half_a_ring() {
        let kernel = Kernel::new();
        let mut stream = kernel.ring(1, 16);
        stream.write(b"four");
        let (mut batch, mut pieces) = (stream.send(0), 0);
        while let Some(piece) = batch.next() {
            assert!(pieces < 100, "the program never gets any room");
            pieces += 1;
            stream.write(b"four");
            batch.took(piece.len(), went(Ok(4)));
        }
        batch.answer();
        assert_eq!(kernel.hears(), (1, 12, None));
    }
    /// Whoever takes it has no room for more, or never will. So nobody looks for more.
    #[test]
    fn a_batch_ends_with_what_was_refused() {
        let kernel = Kernel::new();
        for (slot, count, error) in [(1, 2, None), (2, 4, Some(HostError::Closed))] {
            let mut batch = kernel.sends(slot, b"four");
            let piece = batch.next().unwrap();
            batch.took(piece.len(), Reply { count, error });
            assert!(batch.next().is_none());
            batch.answer();
            assert_eq!(kernel.hears(), (slot, count, error));
        }
    }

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
