//! The host's end of a running machine: its slots, its rings, and what becomes of each CPU's thread.
//!
//! ```text
//! a CPU rings --> Link, on that CPU's thread --> Board, which has the jobs
//! guest RAM <-- Wire <-- ReplyTo <-- whoever has the answer, on any thread
//! ```
//! Nothing that a slot says is believed. The host has its own list of the slots that are out, and of the
//! streams and offers. What no correct kernel can send stops the machine (`DESIGN.md` 4.8).
use crate::{
    backend::{self, Vm},
    jobs::{Board, Sent},
    lock,
};
use carrick_machine::{
    Backend, BackendFault, Bell, Cpu, CpuId, CpuStood, Crash, EntryState, GuestRam, HaltCode,
    ImageFile, KernelStood, MapError, Next, Note, Noted, Owed, Roster, Seat, Sees, Stand, Stop,
    counts, crashes, rings, run_cpu, trace, wall_at_zero_if_prompt, wall_clock,
};
use carrick_wire::{
    BadSlot, BootRecord, Count, CpuRings, Gpa, HostError, Racy, Reply, Request, SLOTS, Slot,
    SlotId, SlotTable, Span, Stumbling, Ticks, index, wrong,
};
use std::{
    collections::TryReserveError,
    fmt, hint, io,
    num::NonZeroU64,
    ops::Range,
    os::fd::AsRawFd,
    sync::{
        Arc, Mutex, OnceLock, PoisonError, RwLock, Weak,
        atomic::{AtomicBool, Ordering::Relaxed},
    },
    time::{Duration, Instant, SystemTime},
};

/// What no correct kernel does. Whoever gets it stops the machine first, and lets go of the reply after
/// that. The other way round, the guest could go on with an answer that it should never have had.
pub(crate) struct Bad {
    pub why: String,
    pub reply: Option<ReplyTo>,
}

/// Why no CPU was asked where it is. Then nobody hears anything.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotAsked {
    /// This host's CPUs can't say it yet, however often somebody asks.
    NotOnThisHost,
    /// The machine is over, or its kernel isn't there yet.
    NoMachine,
}
impl fmt::Display for NotAsked {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            NotAsked::NotOnThisHost => "this host's CPUs can't be asked where they are yet",
            NotAsked::NoMachine => "the machine is over, so none of its CPUs can be asked",
        })
    }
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
        self.board.is_out(id);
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
    /// What the CPUs that gave up have said until now.
    pub fn crashes(&self) -> Vec<Crash> {
        let wire = self.wire.get();
        wire.map_or(Vec::new(), |wire| crashes(&wire.ram, &wire.record))
    }
    pub fn entry_refusals(&self) -> u64 {
        self.wire.get().map_or(0, |wire| wire.says().refused)
    }
    pub fn image_misses(&self) -> u64 {
        self.wire.get().map_or(0, |wire| wire.says().misses)
    }
    /// How often a CPU came back from the guest.
    pub fn exits(&self) -> u64 {
        self.wire.get().map_or(0, |wire| wire.says().exits)
    }
    /// What everybody waits for just now, for when somebody gives up: a CPU that goes on may have changed all of it already.
    pub fn stands(&self) -> Stand {
        Stand {
            programs: self.board.stands(),
            kernel: self.wire.get().map(|wire| wire.stands(&self.board)),
        }
    }
    /// Exact once every CPU has left.
    pub fn counts(&self) -> [u64; Count::ALL] {
        let wire = self.wire.get();
        wire.map_or([0; Count::ALL], |wire| counts(&wire.ram, &wire.record))
    }
    /// What a test tells the kernel, and hears from it. `None` until the machine is there, and for ever in a build that
    /// has none.
    pub fn stumbling(&self) -> Option<&Stumbling> {
        let Wire { ram, record, .. } = &**self.wire.get()?;
        if record.stumbling == 0 {
            return None;
        }
        let len = size_of::<Stumbling>() as u64;
        ram.bytes(Gpa(record.stumbling), len).ok()?.view(0)
    }
    /// Sets the machine's wall clock right, if it isn't. False once every CPU has left. Only one thread calls it. Nobody runs code from
    /// there, so [`GuestRam::wrote`] needn't hear of it.
    ///
    /// Asks `wall` outside `Wire::vm`'s read lock so a slow or blocking embedder clock never blocks
    /// `shutdown`, skips looks whose round-trip span exceeds 200 ms, and tracks the last written
    /// [`carrick_wire::Setting`] on the host side.
    pub fn sets_the_clock(
        &self,
        wall: &dyn Fn() -> SystemTime,
        last: &mut carrick_wire::Setting,
        board: &Board,
    ) -> bool {
        /// A look whose round-trip span exceeds this could be over 100 ms off and trigger a bogus jump.
        const MAX_LOOK_SPAN: Duration = Duration::from_millis(200);
        let Some(wire) = self.wire.get() else {
            return true;
        };
        let hz = wire.hz();
        let Some(right) =
            wall_at_zero_if_prompt(hz, MAX_LOOK_SPAN, || wire.with_vm(|vm| vm.now()), wall)
        else {
            return wire.with_vm(|_| ()).is_some();
        };
        let Some(now) = wire.with_vm(|vm| vm.now()) else {
            return false;
        };
        if let Some(setting) = last.corrected(now, hz, right)
            && !wrong!(NobodySetsTheClock)
        {
            let wall = wall_clock(&wire.ram, &wire.record);
            wall.set(setting);
            let advances = setting.advances_over(*last);
            *last = setting;
            if advances && wall.has_waiters() && !wrong!(HostTellsNobodyOfWallJump) {
                board.wall_clock_changed();
            }
        }
        true
    }
    /// What each CPU has noted last.
    pub fn trace(&self) -> Vec<Vec<Noted>> {
        let wire = self.wire.get();
        wire.map_or(Vec::new(), |wire| trace(&wire.ram, &wire.record))
    }
    /// When it returns, every CPU sees the image. `None` once they have all left.
    pub fn map_image(&self, image: ImageFile) -> Option<Result<Gpa, MapError>> {
        self.wire.get()?.with_vm(|vm| vm.map_image(image))
    }
    /// Where all images go. `None` before the kernel is there.
    pub fn image_area(&self) -> Option<Range<Gpa>> {
        Some(self.wire.get()?.record.images())
    }
    /// For whoever looks at the kernel from outside. `None` before it is there.
    pub fn inside(&self) -> Option<Inside> {
        self.wire.get().cloned().map(Inside)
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
            Request::Close { stream, after } => return board.close(stream, after, reply),
            Request::Recv {
                stream,
                ring,
                first,
                room,
            } => return board.recv(stream, Room::new(ring, first, room, reply)?),
            Request::Send {
                stream,
                ring,
                first,
            } => {
                let batch = Batch::new(ring, first, reply)?;
                return match board.send(stream, &batch.piece) {
                    Ok(Sent::Here(done, _sending)) => {
                        batch.once().1.send(done);
                        Ok(())
                    }
                    Ok(Sent::There(way)) => {
                        way.send(batch);
                        Ok(())
                    }
                    Err(why) => bad(why, batch.once().1),
                };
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
        if wrong!(ABellIsLost) {
            return;
        }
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
    Gone(Says),
}
/// What it says of the machine, or said last.
#[derive(Clone, Copy)]
struct Says {
    /// How often a CPU couldn't go to the guest, and how often one came back from there.
    refused: u64,
    exits: u64,
    /// How often the host couldn't read what the kernel will want of an image.
    misses: u64,
    /// The machine's counter.
    now: Ticks,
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
/// A machine's kernel, seen from outside, for our own tools. It keeps the machine's memory, and not the machine.
#[doc(hidden)]
#[derive(Clone)]
pub struct Inside(Arc<Wire>);
impl Inside {
    /// The guest's memory.
    pub fn ram(&self) -> &Arc<GuestRam> {
        &self.0.ram
    }
    /// What the kernel was told when it started.
    pub fn record(&self) -> &BootRecord {
        &self.0.record
    }
    /// The machine's time. `None` once it's gone.
    pub fn now(&self) -> Option<Ticks> {
        self.0.with_vm(|vm| vm.now())
    }
    /// One round: asks every CPU where it is, and doesn't wait. `to` hears it from each of them, on that CPU's own thread.
    ///
    /// Only one may ask a machine at a time. A CPU has room for one question, so whoever comes second makes the first one's late, and
    /// [`ask_no_more`](Inside::ask_no_more) ends everybody's.
    pub fn ask_cpus(&self, to: &Arc<dyn Sees>) -> Result<(), NotAsked> {
        let cpus = (0..self.0.record.cpus).map(CpuId);
        let asked = self.0.with_vm(|vm| backend::ask(vm, cpus, to));
        // Only here does `to` hear of those that won't answer. The end of the machine needs the lock that `with_vm` had.
        asked.unwrap_or(Err(NotAsked::NoMachine)).map(drop)
    }
    /// Nobody asks any more. A CPU that hasn't answered yet was too late, and `to` hears that.
    pub fn ask_no_more(&self) {
        drop(self.0.with_vm(backend::asks_no_more));
    }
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
    /// What the kernel has asked for and we haven't answered, what lies in the rings, and what each CPU has noted last.
    fn stands(&self, board: &Board) -> KernelStood {
        // Before we look how many of them we have heard. So one that comes meanwhile is never missing.
        let rang = counts(&self.ram, &self.record)
            .get(Count::Doorbell as usize)
            .copied()
            // There is one for each `Count`.
            .unwrap_or_default();
        let heard = board.doorbells();
        let out = self.table().slots.iter().zip(&self.out);
        let out = (0..).map(SlotId).zip(out);
        let out = out.filter(|(_, (_, out))| out.load(Relaxed));
        let owed = out.map(|(slot, (place, _))| Owed {
            slot,
            asked: place.asked().ok().map(|what| format!("{what:?}")),
        });
        let owed = owed.collect();
        let notes = rings(&self.ram, &self.record);
        let known = notes.iter().flat_map(|ring| &ring.notes);
        let latest = known.filter_map(Note::known).map(|note| note.time).max();
        let now = if wrong!(AgesCountFromTheLastNote) {
            Ticks(latest.unwrap_or_default())
        } else {
            // Once every CPU has left, the ages count until then.
            self.says().now
        };
        let cpus = (0..self.record.cpus).map(CpuId).zip(notes);
        let cpus = cpus.map(|(cpu, ring)| {
            let rings = self.rings(cpu);
            CpuStood {
                cpu,
                requests: rings.outbox.waiting(),
                answers: rings.replies.waiting(),
                ring,
            }
        });
        KernelStood {
            rang,
            heard,
            owed,
            now,
            counter_hz: self.hz(),
            cpus: cpus.collect(),
        }
    }
    /// Nothing, once every CPU has left.
    fn with_vm<R>(&self, f: impl FnOnce(&Vm) -> R) -> Option<R> {
        match &*self.vm.read().unwrap_or_else(PoisonError::into_inner) {
            Hypervisor::Here(vm) => Some(f(vm)),
            Hypervisor::Gone(_) => None,
        }
    }
    fn says(&self) -> Says {
        match &*self.vm.read().unwrap_or_else(PoisonError::into_inner) {
            Hypervisor::Here(vm) => Says {
                refused: vm.entry_refusals(),
                exits: vm.exits(),
                misses: vm.image_misses(),
                now: vm.now(),
            },
            Hypervisor::Gone(says) => *says,
        }
    }
    /// How fast its counter is.
    ///
    /// Bare: so many ticks in a second, and never 0.
    fn hz(&self) -> NonZeroU64 {
        NonZeroU64::new(self.record.counter_hz).unwrap_or(NonZeroU64::MIN)
    }
    /// Every CPU has left. What did their kernel say last?
    fn disconnect(&self) -> Vec<Crash> {
        let gone = Hypervisor::Gone(self.says());
        let mut vm = self.vm.write().unwrap_or_else(PoisonError::into_inner);
        let last = std::mem::replace(&mut *vm, gone);
        drop(vm);
        // It may still have a question to end, and nobody else waits for whoever asked that.
        drop(last);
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
    /// For a `Send`: what its ring has from byte `from` on, as far as it lies in one piece. Only for as long as the
    /// kernel has no answer, because it may use that place again then.
    fn waiting(&self, ring: Span, from: u64) -> Result<Option<GuestBuf>, String> {
        self.wire.bytes(ring)?;
        match self.wire.slot(self.slot).waiting(ring, from) {
            Ok(Span { len: 0, .. }) => Ok(None),
            Ok(piece) => self.wire.bytes(piece).map(Some),
            Err(BadSlot) => Err(format!(
                "has less than nothing in a ring of {} bytes, or more than fits",
                ring.len
            )),
        }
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
/// The host answers after so many looks, however little each one has found. A program that writes one byte at a time, as
/// fast as we take it, would otherwise have 32,768 writes before half of its ring has gone, and all other pipes would
/// wait for that. On an M4 a turn has about 160 looks on average (#4570), so this hardly ever ends one there.
const MOST_LOOKS: u32 = 1024;

/// What a stream has for us, piece by piece, and the right to say once how much of it went.
///
/// The program writes on meanwhile. After an answer, the kernel would have to ask again for that, with an interrupt for
/// one side and an exit for the other (#4570). So whoever can't get stuck looks for more before it answers.
pub(crate) struct Batch {
    ring: Span,
    /// The number of the next byte to go.
    next: u64,
    /// How many have gone since the kernel asked.
    gone: u64,
    /// How often it has looked.
    looks: u32,
    /// What to take now.
    pub piece: GuestBuf,
    reply: ReplyTo,
    /// How many copies [`Batch::copy_to`] has made.
    #[cfg(test)]
    pub copies: Arc<std::sync::atomic::AtomicU32>,
}
impl Batch {
    /// No correct kernel sends anything before there is something.
    pub fn new(ring: Span, first: u64, reply: ReplyTo) -> Result<Batch, Bad> {
        let why = match reply.waiting(ring, first) {
            Ok(Some(piece)) => {
                return Ok(Batch {
                    ring,
                    next: first,
                    gone: 0,
                    looks: 1,
                    piece,
                    reply,
                    #[cfg(test)]
                    copies: Arc::default(),
                });
            }
            Ok(None) => "sends no bytes at all".into(),
            Err(why) => why,
        };
        let reply = Some(reply);
        Err(Bad { why, reply })
    }
    /// The whole piece, and nothing else.
    pub fn copy_to(&self, to: &mut Vec<u8>) -> io::Result<()> {
        #[cfg(test)]
        self.copies.fetch_add(1, Relaxed);
        self.piece.copy_to(to)
    }
    /// So many of the piece went. Is there more now? No, if it's time to answer: the pipe is full, or half a ring has
    /// gone, and a program that waits for room gets it only with the answer. Or it was the last of [`MOST_LOOKS`].
    pub fn went(&mut self, count: u64) -> Result<bool, String> {
        self.next = self.next.wrapping_add(count);
        self.gone = self.gone.saturating_add(count);
        let is_full = count < self.piece.len().into();
        let is_enough = self.gone >= u64::from(self.ring.len / 2) && !wrong!(ABatchNeverEnds);
        let is_last = self.looks >= MOST_LOOKS && !wrong!(NobodyCountsTheLooks);
        if is_full || is_enough || is_last || wrong!(LooksOnlyOnce) {
            return Ok(false);
        }
        self.looks = self.looks.saturating_add(1);
        let more = self.reply.waiting(self.ring, self.next)?;
        Ok(more.map(|piece| self.piece = piece).is_some())
    }
    pub fn has_gone(&self) -> bool {
        self.gone > 0
    }
    /// What went, and why no more will.
    pub fn answer(self, error: Option<HostError>) {
        let count = self.gone;
        self.reply.send(Reply { count, error })
    }
    /// For whoever takes the first piece, and never looks again.
    pub fn once(self) -> (GuestBuf, ReplyTo) {
        (self.piece, self.reply)
    }
}

/// Where bytes for a program may go, and the right to say once how many have come. It's what is free of its ring, and that may go on
/// where the ring begins.
pub(crate) struct Room {
    pieces: [GuestBuf; 2],
    /// It stands before the reply, so it also goes first if nobody answers.
    pub only: Option<OnlyOne>,
    reply: ReplyTo,
}
/// An input's `Recv` is out for as long as this is there. It goes before the answer does, because the kernel may ask again at once.
pub(crate) struct OnlyOne(Arc<AtomicBool>);
impl OnlyOne {
    /// `None` if there is one already. Whoever asks after an answer has seen that, and the rings order this too, as for the slots
    /// that are out.
    pub fn of(input: &Arc<AtomicBool>) -> Option<OnlyOne> {
        (!input.swap(true, Relaxed)).then(|| OnlyOne(input.clone()))
    }
}
impl Drop for OnlyOne {
    fn drop(&mut self) {
        self.0.store(false, Relaxed)
    }
}
impl Room {
    /// There is some, and no more than the ring holds, or it would be no request.
    pub fn new(ring: Span, first: u64, room: u32, reply: ReplyTo) -> Result<Room, Bad> {
        if let Err(why) = reply.wire.bytes(ring) {
            let reply = Some(reply);
            return Err(Bad { why, reply });
        }
        let start = ring.piece(first, room.into());
        let rest = Span {
            at: ring.at,
            len: room.saturating_sub(start.len),
        };
        let ram = &reply.wire.ram;
        let pieces = [start, rest].map(|span| GuestBuf {
            ram: ram.clone(),
            span,
        });
        Ok(Room {
            pieces,
            only: None,
            reply,
        })
    }
    pub fn len(&self) -> usize {
        let [start, rest] = &self.pieces;
        (start.len() as usize).saturating_add(rest.len() as usize)
    }
    /// As many of these as there is room for, and that's the answer. Says how many. None at all are the end of the stream.
    ///
    /// Hold no lock that a CPU's thread may want, or only one that a CPU can want while it calls this: a soft CPU's listener waits
    /// for the others.
    pub fn fill(self, bytes: &[u8]) -> usize {
        let mut left = bytes;
        for piece in &self.pieces {
            let (some, more) = left.split_at(left.len().min(piece.len() as usize));
            if piece.fill([some, &[]]).is_none() {
                break;
            }
            left = if wrong!(OnlyToTheEndOfTheRing) {
                &[]
            } else {
                more
            }
        }
        let count = bytes.len().saturating_sub(left.len());
        self.answer(Reply {
            count: count as u64,
            error: None,
        });
        count
    }
    /// One read, of what is there, and nobody has an answer yet. Says how many bytes that were. None at all are the end of the file.
    ///
    /// Hold no lock, as for [`fill`](Room::fill).
    pub fn read_from(&self, file: &impl AsRawFd) -> io::Result<usize> {
        let pieces = self.pieces.each_ref().map(|piece| {
            let all = piece.all();
            libc::iovec {
                iov_base: all.as_ptr().as_ptr().cast(),
                iov_len: all.len(),
            }
        });
        let come = loop {
            // SAFETY: both are in RAM, which stays for as long as the pieces do. Nothing makes a reference to its bytes.
            let come = unsafe { libc::readv(file.as_raw_fd(), pieces.as_ptr(), 2) };
            match usize::try_from(come).map_err(|_| io::Error::last_os_error()) {
                Err(why) if why.kind() == io::ErrorKind::Interrupted => {}
                done => break done?,
            }
        };
        let mut left = come;
        for piece in &self.pieces {
            let some = left.min(piece.len() as usize);
            piece.wrote(some);
            left = left.saturating_sub(some)
        }
        Ok(come)
    }
    pub fn answer(self, reply: Reply) {
        drop(self.only);
        self.reply.send(reply)
    }
    /// For whoever says what is wrong with the request.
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
    /// So many bytes have come to its start without [`fill`](GuestBuf::fill).
    fn wrote(&self, len: usize) {
        if len > 0 && !wrong!(AReadTellsNobody) {
            self.ram.wrote(self.span.at, len as u64)
        }
    }
    /// One behind the other from the start, and how many bytes that were. `None` if they don't fit.
    pub fn fill(&self, parts: [&[u8]; 2]) -> Option<u64> {
        let len = parts[0].len().checked_add(parts[1].len())?;
        let place = self.all().part(0, len)?;
        if wrong!(FillTellsNobody) {
            place.part(0, parts[0].len())?.copy_from(parts[0]);
            place
                .part(parts[0].len(), parts[1].len())?
                .copy_from(parts[1]);
            return Some(len as u64);
        }
        self.ram.write(self.span.at, &parts).ok()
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
            stumbling: 0,
            wall: 0,
        };
        Arc::new(Wire {
            vm: RwLock::new(Hypervisor::Gone(Says {
                refused: 0,
                exits: 0,
                misses: 0,
                now: Ticks(0),
            })),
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
        /// Asks us to take these bytes. They fill their ring.
        pub fn sends(&self, slot: u32, bytes: &[u8]) -> Batch {
            let mut stream = self.stream(slot, bytes.len());
            stream.write(bytes);
            stream.send(0)
        }
        /// They lie before its memory. The host looks at that when the kernel sends them, and never later. So
        /// whoever copies these panics.
        pub fn no_bytes(&self, slot: u32) -> Batch {
            let mut batch = self.sends(slot, b"none");
            batch.piece.span.at = Gpa(0);
            batch
        }
        /// Sends with this slot, and has a ring of so many bytes. Nothing is in there.
        pub fn stream(&self, slot: u32, len: usize) -> FakeStream<'_> {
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

    /// One of its streams, and the program that writes into it.
    pub struct FakeStream<'a> {
        kernel: &'a Kernel,
        slot: u32,
        ring: Span,
        written: u64,
    }
    impl FakeStream<'_> {
        /// Around the end of the ring too, and over whatever lies there.
        pub fn write(&mut self, mut bytes: &[u8]) {
            while !bytes.is_empty() {
                let piece = self.ring.piece(self.written, bytes.len() as u64);
                let (some, more) = bytes.split_at(piece.len as usize);
                let place = self.kernel.0.bytes(piece).unwrap();
                place.fill([some, &[]]).unwrap();
                self.claim(self.written + some.len() as u64);
                bytes = more;
            }
        }
        /// Says that it has had so many bytes in all.
        pub fn claim(&mut self, written: u64) {
            self.written = written;
            self.kernel.0.slot(SlotId(self.slot)).wrote(written)
        }
        /// Asks us for bytes from number `first` on.
        pub fn room(&self, first: u64, room: u32) -> Room {
            let room = Room::new(self.ring, first, room, self.kernel.reply_to(self.slot));
            room.unwrap_or_else(|bad| panic!("the kernel {}", bad.why))
        }
        /// So many bytes from number `first` on.
        pub fn holds(&self, first: u64, len: usize) -> Vec<u8> {
            let bytes = (first..).take(len).map(|n| {
                let mut one = Vec::new();
                let place = self.kernel.0.bytes(self.ring.piece(n, 1)).unwrap();
                place.copy_to(&mut one).unwrap();
                one[0]
            });
            bytes.collect()
        }
        /// Asks us to take what there is from number `first` on.
        pub fn send(&self, first: u64) -> Batch {
            let batch = Batch::new(self.ring, first, self.kernel.reply_to(self.slot));
            batch.unwrap_or_else(|bad| panic!("the kernel {}", bad.why))
        }
    }
}
#[cfg(test)]
mod tests {
    use super::{fake::wire, *};
    use std::{
        array,
        io::Write,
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

    /// The kernel may have had code there. A soft CPU has to hear of all of it, or of nothing if nothing was written.
    #[test]
    fn whoever_listens_hears_what_is_filled() {
        let wire = wire();
        let heard = Arc::new(Mutex::new(Vec::new()));
        let (told, ram) = (heard.clone(), Arc::downgrade(&wire.ram));
        wire.ram.listen(move |at, len| {
            let mut bytes = vec![0; len as usize];
            let ram = ram.upgrade().unwrap();
            ram.bytes(at, len).unwrap().copy_to(&mut bytes);
            lock(&told).push((at, bytes));
        });
        let len = 3 * 4096;
        let at = Gpa(wire.ram.base().0 + wire.ram.len() - u64::from(len));
        let there = wire.bytes(Span { at, len }).unwrap();
        let both = [vec![1; 5000], vec![2; 5001]];
        assert_eq!(there.fill([&both[0], &both[1]]), Some(10_001));
        let all = both.concat();
        let news = std::mem::take(&mut *lock(&heard));
        assert_eq!(news.len(), 1, "it is filled, and nobody hears of it");
        let (heard_at, bytes) = &news[0];
        let place = (*heard_at, bytes.len());
        assert_eq!(place, (at, all.len()), "it tells of another place");
        assert!(*bytes == all, "it isn't there yet");

        // The first part would fit by itself.
        let (first, second) = (vec![3; 5000], vec![4; len as usize - 4999]);
        assert_eq!(there.fill([&first, &second]), None);
        let mut now = Vec::new();
        there.copy_to(&mut now).unwrap();
        assert!(now.starts_with(&all), "half of it is there");
        assert_eq!(lock(&heard).len(), 0, "nothing was written");
    }

    /// The same goes for what is read from a file, and nobody hears of a place that has got nothing.
    #[test]
    fn whoever_listens_hears_what_is_read() {
        let kernel = fake::Kernel::new();
        let heard = Arc::new(Mutex::new(Vec::new()));
        let told = heard.clone();
        let stream = kernel.stream(1, 4096);
        let ram = kernel.ram().upgrade().unwrap();
        ram.listen(move |at, len| lock(&told).push((at.0 % 4096, len)));
        let (reader, mut writer) = io::pipe().unwrap();
        for (first, len, places) in [
            (0, 100, &[(0, 100)][..]),
            (4000, 96, &[(4000, 96)]),
            (4000, 97, &[(4000, 96), (0, 1)]),
        ] {
            let bytes: Vec<u8> = (0..=250).cycle().take(len).collect();
            writer.write_all(&bytes).unwrap();
            let room = stream.room(first, 4096);
            assert_eq!(room.read_from(&reader).unwrap(), len);
            assert_eq!(stream.holds(first, len), bytes);
            assert_eq!(
                std::mem::take(&mut *lock(&heard)),
                places,
                "who hears of it"
            );
        }
        drop(writer);
        assert_eq!(stream.room(0, 1).read_from(&reader).unwrap(), 0);
        assert_eq!(*lock(&heard), [], "nothing came");
    }
}
