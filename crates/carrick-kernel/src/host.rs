//! Requests to the host (SLOT), and what an allocation finds through its CPU.
#![deny(clippy::todo)]
#![expect(
    clippy::disallowed_types,
    reason = "a reply comes to the CPU that asked, so one CPU has a slot's owner to itself"
)]
use crate::{
    Channel, Stream, ThisCpu,
    trace::{count, trace},
};
use carrick_arch::{Arch, CpuId};
use carrick_mem::{Memory, Pool, Ref, Sys, TakeError};
use carrick_sync::{
    Apart, At, Drain, Gate, Keep, Law, Level, Locked, MaySleep, ObjectL, Owed, SpinLock, State,
};
use carrick_wire::{
    Count, CpuRings, Event, News, Reply, Request, SLOTS, Slot, SlotId, SlotTable, Span, StreamId,
    TraceRing, check, index, low_half, must, stop, wrong,
};
use core::{
    cell::Cell,
    marker::PhantomData,
    mem::replace,
    ptr::{self, NonNull, null_mut},
    sync::atomic::{AtomicPtr, Ordering::Relaxed},
};

/// What is there before the kernel. An allocation needs all of it, so none of it needs an allocation.
/// It's the same on every CPU, and stays for as long as the machine runs.
pub struct Ground<S: Sys> {
    pub memory: &'static Memory<S>,
    /// The one lock under every spinlock that isn't [apart](carrick_sync::is_apart).
    pub lock: &'static SpinLock<S, Apart>,
    pub requests: &'static Requests<S>,
    /// The latest moment that any CPU has called over. It's there before the kernel, because each CPU's clock says so there.
    pub owed: &'static Owed<S>,
    /// The first CPU's. The others' follow it, one for each CPU.
    pub rings: NonNull<TraceRing>,
}
impl<S: Sys> Clone for Ground<S> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<S: Sys> Copy for Ground<S> {}

/// The control thread has the first two slots, and each stream has three of the others.
const COMMANDS: OwnedSlot = OwnedSlot(SlotId(0));
const REPORTS: OwnedSlot = OwnedSlot(SlotId(1));
const FIRST: usize = 2;
const EACH: usize = 3;
const STREAMS: usize = (SLOTS - FIRST) / EACH;
/// A stream's slots, for receiving, sending and control.
///
/// Bare until #4616: a stream's number.
fn slots_of(stream: usize) -> [SlotId; EACH] {
    let each = if wrong!(StreamsShareASlot) { 2 } else { EACH };
    [0, 1, 2].map(|n| SlotId(low_half((FIRST + each * stream + n) as u64)))
}

/// Who owns each slot that is out, as `InFlight::into_word` writes it. Null is nobody, so fresh RAM will
/// do.
pub struct Owners([AtomicPtr<()>; SLOTS]);

/// All that is out, whichever CPU sent it, and who may ask for what.
pub struct Requests<S: Sys> {
    table: &'static SlotTable,
    owners: &'static Owners,
    ids: Locked<Ids, ObjectL, S>,
    pub(crate) commands: Gate<Commands, ObjectL, S>,
    pub(crate) reports: Gate<Reports, ObjectL, S>,
    pub(crate) streams: Pool<Stream<S>>,
}
impl<S: Sys> Requests<S> {
    /// It can't allocate: there is no memory yet.
    pub fn new(table: &'static SlotTable, owners: &'static Owners) -> Requests<S> {
        Requests {
            table,
            owners,
            ids: Locked::new(Ids([0; STREAMS.div_ceil(64)])),
            commands: Gate::new(Commands::Unasked(COMMANDS)),
            reports: Gate::new(Reports(Some(REPORTS))),
            streams: Pool::new::<S>(),
        }
    }
    /// A number for a new stream. It says which slots the stream has: for receiving, sending and control.
    pub(crate) fn take_stream<H: MaySleep>(
        &self,
        at: &mut At<'_, H>,
    ) -> Result<(StreamId, [OwnedSlot; 3]), TakeError> {
        let id = self
            .ids
            .with(at, |ids, _| ids.take())
            .ok_or(TakeError::NoMemory)?;
        Ok((StreamId(low_half(id as u64)), slots_of(id).map(OwnedSlot)))
    }
    /// The host has forgotten it, and all its slots are back.
    pub(crate) fn give_stream<H: Level>(&self, at: &mut At<'_, H>, id: StreamId) {
        self.ids.with(at, |ids, _| ids.give(id))
    }
    /// Has everybody who ever had a slot given it back? For when the machine is over.
    pub(crate) fn all_are_back(&self, at: &mut At<'_, Drain>) -> bool {
        let commands = self
            .commands
            .with(at, |commands, _| matches!(commands, Commands::Unasked(_)));
        commands && self.no_other_is_out(at)
    }
    /// Is nothing out but the control thread's question for its next command? For when no program is left.
    pub(crate) fn only_a_command_is_out(&self, at: &mut At<'_, Drain>) -> bool {
        let asked = |commands: &mut Commands| matches!(commands, Commands::Asked);
        self.commands.with(at, |commands, _| asked(commands)) && self.no_other_is_out(at)
    }
    fn no_other_is_out(&self, at: &mut At<'_, Drain>) -> bool {
        let reports = self.reports.with(at, |reports, _| reports.is_here());
        let none = |ids: &mut Ids| ids.0.iter().all(|word| *word == 0);
        reports && self.ids.with(at, |ids, _| none(ids))
    }
    /// The control thread asks for its next command.
    pub(crate) fn ask_for_command<H: Level>(&self, at: &mut At<'_, H>, into: Span) {
        let was = self
            .commands
            .with(at, |commands, _| replace(commands, Commands::Asked));
        let Commands::Unasked(slot) = was else {
            stop("SLOT: the control thread asks for two commands at once")
        };
        let (cpu, _) = ThisCpu::<S>::here(at);
        cpu.host
            .start(slot, Request::NextCommand { into }, InFlight::Command)
    }
    /// So many bytes of the stream lie in its ring now, or did. The host may take them while it has a `Send`.
    ///
    /// Bare until #4616: a position in the stream, in bytes.
    pub(crate) fn wrote(&self, StreamId(stream): StreamId, n: u64) {
        let [_, send, _] = slots_of(index(stream.into()));
        self.slot(send).wrote(n)
    }
    fn owner(&self, slot: SlotId) -> &AtomicPtr<()> {
        must(self.owners.0.get(index(slot.0.into())), NO_SLOT)
    }
    fn slot(&self, slot: SlotId) -> &Slot {
        must(self.table.slots.get(index(slot.0.into())), NO_SLOT)
    }
}
const NO_SLOT: &str = "SLOT: a slot that isn't in the table";

/// The streams that there are, a bit for each.
struct Ids([u64; STREAMS.div_ceil(64)]);
impl Law for Ids {
    /// Without a free one, there's no stream. Nobody waits.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl Ids {
    /// Bare until #4616: a stream's number.
    fn take(&mut self) -> Option<usize> {
        let mut words = self.0.iter_mut().enumerate();
        let (n, word) = words.find(|(_, word)| **word != u64::MAX)?;
        let bit = word.trailing_ones();
        let id = n * 64 + bit as usize;
        if id >= STREAMS {
            return None;
        }
        *word |= 1 << bit;
        Some(id)
    }
    fn give(&mut self, id: StreamId) {
        let word = must(self.0.get_mut(index((id.0 / 64).into())), NO_SLOT);
        let bit = 1 << (id.0 % 64);
        check(*word & bit != 0, "SLOT: a stream's number came back twice");
        *word &= !bit
    }
}

/// The slot for commands, and how long the last one is that has come and that nobody has read.
pub(crate) enum Commands {
    Unasked(OwnedSlot),
    Asked,
    Come(
        OwnedSlot,
        /// Bare: a count of bytes, as the host has sent it.
        u64,
    ),
}
impl State for Commands {
    type Shared = ();
    type Want = ();
    /// How many bytes the host has written.
    ///
    /// Bare: a count of bytes, as the host has sent it.
    type Got = u64;
    const NAME: &'static str = "the embedder's next command";
    fn ready(&self, _: &(), (): &()) -> bool {
        matches!(self, Commands::Come(..))
    }
    fn take(&mut self, _: &(), (): &()) -> u64 {
        let Commands::Come(slot, len) = replace(self, Commands::Asked) else {
            stop("`ready` said so")
        };
        *self = Commands::Unasked(slot);
        len
    }
}
/// The one slot for reports. Whoever gets it sends the news that they asked for it with.
pub(crate) struct Reports(Option<OwnedSlot>);
impl Reports {
    pub(crate) fn is_here(&self) -> bool {
        self.0.is_some()
    }
}
impl State for Reports {
    type Shared = ();
    type Want = News;
    type Got = (OwnedSlot, News);
    const NAME: &'static str = "the slot for reports";
    const FIFO: bool = true;
    fn ready(&self, _: &(), _: &News) -> bool {
        self.is_here()
    }
    fn take(&mut self, _: &(), news: &News) -> (OwnedSlot, News) {
        (must(self.0.take(), "`ready` said so"), *news)
    }
}

/// The right to use one slot. Its owner keeps it for life, so nothing ever waits for a slot. It is
/// away while a request is out.
pub struct OwnedSlot(SlotId);

/// Who gets the reply. No thread is ever in here.
pub enum InFlight<S: Sys> {
    #[expect(private_interfaces, reason = "only this crate sends anything")]
    Channel {
        channel: Ref<Channel<S>>,
        half: Half,
    },
    Command,
    Report,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Half {
    Receive = 1,
    Send,
    Control,
}
impl<S: Sys> InFlight<S> {
    /// No channel's address uses these bits. They say which of the three it is, or that it's none.
    const TAGS: usize = 7;
    const COMMAND: usize = 4;
    const REPORT: usize = 5;
    /// Never null. A channel's count goes into it.
    fn into_word(self) -> *mut () {
        const {
            check(
                align_of::<Channel<S>>() > Self::TAGS,
                "a channel's address has no room for a tag",
            )
        }
        match self {
            InFlight::Channel { channel, half } => {
                let at = channel.into_raw().as_ptr().cast::<()>();
                at.map_addr(|at| at | half as usize)
            }
            InFlight::Command => ptr::without_provenance_mut(Self::COMMAND),
            InFlight::Report => ptr::without_provenance_mut(Self::REPORT),
        }
    }
    /// # Safety
    /// `word` came from `into_word`, or is null, and this is its only use.
    unsafe fn from_word(word: *mut ()) -> Option<Self> {
        let half = match word.addr() & Self::TAGS {
            Self::COMMAND => return Some(InFlight::Command),
            Self::REPORT => return Some(InFlight::Report),
            tag => [Half::Receive, Half::Send, Half::Control]
                .into_iter()
                .find(|half| *half as usize == tag)?,
        };
        let channel = NonNull::new(word.map_addr(|at| at & !Self::TAGS).cast())?;
        // SAFETY: the caller's.
        let channel = unsafe { Ref::from_raw(channel) };
        Some(InFlight::Channel { channel, half })
    }
}

/// One CPU's way to the host. No interrupt handler touches it.
pub struct HostPort<S: Sys> {
    requests: &'static Requests<S>,
    id: CpuId,
    /// How many replies are still to come. They all come here.
    ///
    /// Bare: a count of replies.
    out: Cell<u32>,
    /// The host may have looked for the last time before it saw what was started last.
    pub(crate) must_ring: Cell<bool>,
    /// It stays on its CPU.
    here: PhantomData<*mut ()>,
}
impl<S: Sys> HostPort<S> {
    pub fn new(requests: &'static Requests<S>, cpu: CpuId) -> HostPort<S> {
        HostPort {
            requests,
            id: cpu,
            out: Cell::new(0),
            must_ring: Cell::new(false),
            here: PhantomData,
        }
    }
    fn rings(&self) -> &CpuRings {
        let rings = self.requests.table.cpus.get(index(self.id.0.into()));
        must(rings, "SLOT: a CPU without rings")
    }
    /// The host learns of it at the next `ring`, which every drain point ends with.
    pub fn start(&self, slot: OwnedSlot, request: Request, owner: InFlight<S>) {
        let OwnedSlot(id) = slot;
        let place = self.requests.owner(id);
        check(
            place.load(Relaxed).is_null(),
            "SLOT: a slot was used while it was out",
        );
        place.store(owner.into_word(), Relaxed);
        self.requests.slot(id).ask(&request);
        self.out.set(self.out.get() + 1);
        count::<S>(Count::Request);
        trace::<S>(S::A::now(), Event::RequestSent, id.0.into(), 0);
        if self.rings().outbox.push(id) && !wrong!(NobodyRings) {
            self.must_ring.set(true)
        }
        if wrong!(EachRequestRings) {
            self.must_ring.set(true);
            self.ring()
        }
    }
    /// One doorbell for everything started since the last.
    pub fn ring(&self) {
        if self.must_ring.take() || wrong!(RingsForNothing) {
            if !wrong!(ABellIsntCounted) {
                count::<S>(Count::Doorbell);
            }
            S::A::doorbell()
        }
    }
    /// The host will wake this CPU.
    pub(crate) fn has_requests_out(&self) -> bool {
        self.out.get() != 0
    }
    /// Hands each reply to its owner, and says before the first one that something has [come](crate::sched::ThisCpu::came). So whoever is
    /// woken by it isn't woken by the program that runs here. False if there was none.
    pub(crate) fn drain(&self, at: &mut At<'_, Drain>, came: &Cell<bool>) -> bool {
        let mut any = false;
        loop {
            let next = self.rings().replies.pop();
            let Some(slot) = must(next.ok(), "SLOT: the host answered what isn't a slot") else {
                return any;
            };
            let is_late = wrong!(TheHostsWakeIsTheProgramsOwn);
            if !(is_late || wrong!(OnlyInterruptsCount)) {
                // The host may see that we have it, and then it sends no interrupt.
                came.set(true)
            }
            self.hand_over(at, slot);
            if is_late {
                came.set(true)
            }
            any = true
        }
    }
    fn hand_over(&self, at: &mut At<'_, Drain>, id: SlotId) {
        let out = self.out.get().checked_sub(1);
        self.out.set(must(out, NOT_OUT));
        let word = self.requests.owner(id).swap(null_mut(), Relaxed);
        // SAFETY: `start` wrote it, and it's gone from there now.
        let owner = must(unsafe { InFlight::<S>::from_word(word) }, NOT_OUT);
        let reply = self.requests.slot(id).answered();
        let reply = must(reply.ok(), "SLOT: the host gave an error that there isn't");
        count::<S>(Count::Reply);
        trace::<S>(S::A::now(), Event::ReplySeen, id.0.into(), reply.count);
        let slot = OwnedSlot(id);
        match owner {
            InFlight::Channel { channel, half } => {
                Channel::answered(&channel, at, half, slot, reply)
            }
            InFlight::Command => {
                let why = "SLOT: the host dropped the question for a command";
                check(reply.error.is_none(), why);
                let commands = &self.requests.commands;
                commands.with(at, |it, _| *it = Commands::Come(slot, reply.count))
            }
            InFlight::Report => {
                only_done(&reply);
                let reports = &self.requests.reports;
                reports.with(at, |it, _| it.0 = Some(slot))
            }
        }
    }
}
const NOT_OUT: &str = "SLOT: the host answered a request that isn't out";
/// The host is held to its rules, as it holds us to ours.
pub(crate) fn moved_nothing(reply: &Reply) {
    check(
        reply.count == 0 || wrong!(BytesForNothingPass),
        "SLOT: the host moved bytes that nobody asked for",
    )
}
/// The answer to a report, or to a `Close`. The host can't refuse those: somebody would wait for ever, and
/// nobody would know why.
pub(crate) fn only_done(reply: &Reply) {
    moved_nothing(reply);
    check(
        reply.error.is_none() || wrong!(RefusedReportPasses),
        "SLOT: the host refused what it can't refuse",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const NONE: Ids = Ids([0; STREAMS.div_ceil(64)]);

    #[test]
    fn every_stream_has_slots_of_its_own() {
        let mut ids = NONE;
        let mut owners = [None; SLOTS];
        // The control thread's.
        owners[..FIRST].fill(Some(STREAMS));
        for _ in 0..STREAMS {
            let id = ids.take().expect("a number for each stream");
            for slot in slots_of(id) {
                let was = owners[slot.0 as usize].replace(id);
                assert_eq!(was, None, "{slot:?} has two owners, and one is {id}");
            }
        }
        assert_eq!(ids.take(), None, "there are no more slots");
    }
    #[test]
    fn a_number_that_is_back_is_used_again() {
        let mut ids = NONE;
        let first = [(); 100].map(|()| ids.take());
        assert_eq!(first[99], Some(99));
        ids.give(StreamId(70));
        assert_eq!([(); 2].map(|()| ids.take()), [Some(70), Some(100)]);
    }
    #[test]
    #[should_panic = "SLOT: a stream's number came back twice"]
    fn a_number_comes_back_once() {
        let mut ids = NONE;
        assert_eq!(ids.take(), Some(0));
        ids.give(StreamId(0));
        ids.give(StreamId(0));
    }
}
