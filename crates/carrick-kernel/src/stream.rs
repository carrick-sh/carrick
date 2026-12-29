//! The guest end of a host byte stream. The host moves the bytes; whether there are any to read is
//! known here.
#![deny(clippy::todo)]
mod inbox;

use crate::{
    AllIdle, Finding, Half, InFlight, Kernel, OwnedSlot, Requests, ThisCpu,
    host::{moved_nothing, only_done},
    seen,
};
use carrick_arch::PAGE;
use carrick_mem::{AccessError, Buffer, Pooled, Ref, Sys, TakeError, Transfer, UserRange};
use carrick_sync::{
    At, Current, Drain, Ended, Gate, Level, MayWaitForever, Node, ObjectL, Observer, State, Top,
    Until, Watch, Watched,
};
use carrick_wire::{
    Gpa, HostError, News, Offer, Racy, Reply, Request, Span, StreamId, check, index, low_half,
    must, stop, wrong,
};
use core::hint::spin_loop;
pub use inbox::*;

/// A program's end. When the last one goes, the channel sends what is queued, and closes.
///
/// An object that waits at its own gate keeps itself alive. So whoever counts the programs can't be the one
/// that waits.
pub struct Stream<S: Sys> {
    channel: Ref<Channel<S>>,
}
impl<S: Sys> Pooled for Stream<S> {
    /// The host closes its end once it has taken what is queued.
    fn last(&mut self, at: &mut At<'_, Drain>) {
        if !wrong!(CloseForgotten) {
            self.channel.gate.with(at, |flow, _| flow.hung_up = true)
        }
    }
}
impl<S: Sys> Stream<S> {
    /// Takes up the host's offer. Bytes may be written at once, but the host doesn't get them before it has
    /// answered. For an input, it isn't asked for any before that.
    pub(crate) fn open(
        at: &mut At<'_, Top>,
        kernel: &'static Kernel<S>,
        offer: Offer,
        way: Way,
    ) -> Result<Ref<Stream<S>>, TakeError> {
        let requests = kernel.requests;
        // All that can fail comes first, so the host hears nothing of a stream that never was.
        let ring = Buffer::new(at, FRAMES)?;
        let (id, [receive, send, control]) = requests.take_stream(at)?;
        let (out, incoming) = match way {
            Way::Out => (Some(Outgoing::new(ring)), None),
            Way::In => (None, Some(Incoming::new(ring))),
        };
        let channel = Channel {
            id,
            requests,
            gate: Gate::new(Flow {
                host: HostEnd::Asked,
                hung_up: false,
                over: false,
                release: Release::Held,
                asked: 0,
                control: Some(control),
                send: Some(send),
                receive: Some(receive),
                out,
                incoming,
            }),
            asking: Node::new(),
        };
        let channel = Ref::new(at, kernel.channels, channel).inspect_err(|_| {
            if !wrong!(IdLeaksOnFailure) {
                requests.give_stream(at, id)
            }
        })?;
        let stream = Stream {
            channel: channel.clone(),
        };
        let stream = Ref::new(at, &requests.streams, stream)?;
        let slot = channel.gate.with(at, |flow, _| {
            flow.asked = 1;
            flow.control.take()
        });
        let slot = must(slot, "a new stream has all its slots");
        let open = Request::Open { stream: id, offer };
        Channel::start(&channel, at, Half::Control, slot, open);
        Channel::wait_to_ask(&channel, at);
        Ok(stream)
    }
    /// For a job, which mustn't keep the stream open.
    pub(crate) fn channel(&self) -> &Ref<Channel<S>> {
        &self.channel
    }
}
/// A copy borrows the thread's space from its [`Cx`](crate::Cx), so these take the token and the
/// thread, and never the whole of it. A file's position may be locked meanwhile.
impl<S: Sys> Stream<S> {
    /// Waits for its turn and for room, and returns once some bytes are in the stream's own buffer. The host may
    /// not have them yet. Up to [`WHOLE`] bytes go in as one or not at all, and nobody else's come in between. If they
    /// fail, `from` may be used up all the same. A stream that is closed says so before anybody looks at the bytes, so
    /// wrong ones don't matter there. No bytes at all are allowed: they wait for room for one, and nothing is sent.
    ///
    /// Bare: a count of bytes.
    pub fn write<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        from: &mut Transfer<'_, S, impl Iterator<Item = UserRange>>,
        until: Until,
    ) -> Result<usize, StreamEnd> {
        let room = self.turn(at, me, from.left(), until)?;
        self.put(at, me, from, room)
    }
    /// The same, but if it would have to wait for the host it does nothing: `None`. Somebody else who copies just now is
    /// soon done, so it waits for that one, as on Linux. But not for one that waits for room itself.
    ///
    /// Bare: a count of bytes.
    pub fn write_at_once<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        from: &mut Transfer<'_, S, impl Iterator<Item = UserRange>>,
    ) -> Result<Option<usize>, StreamEnd> {
        let at_once = at_once(from.left());
        let want = OutWant::Now { at_once };
        let got = self.wait_out(at, me, want, Until::default())?;
        let broken = matches!(got, OutGot::Broken(_));
        if matches!(got, OutGot::Full) || broken && wrong!(BrokenLooksFull) {
            return Ok(None);
        }
        self.put(at, me, from, room(got)?).map(Some)
    }
    /// Whoever has the turn copies what it has into the room, and gives the turn back.
    ///
    /// Bare: a count of bytes.
    fn put<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        from: &mut Transfer<'_, S, impl Iterator<Item = UserRange>>,
        room: [Span; 2],
    ) -> Result<usize, StreamEnd> {
        let gate = &self.channel.gate;
        let before = from.left();
        let mut copied = Ok(());
        for span in room {
            let len = from.left().min(index(span.len.into()));
            // SAFETY: it's in the stream's own frames, which stay as long as the stream. Nobody has a reference
            // to it, and until `wrote`, nobody else writes there.
            let into = unsafe { Racy::new(seen::<S::A>(span.at.0), len) };
            copied = from.get(at, me, &into);
            if copied.is_err() || from.left() == 0 || wrong!(StopsAtTheEndOfTheRing) {
                break;
            }
        }
        if matches!(copied, Err(AccessError::NoMemory)) && wrong!(NoMemoryKeepsTheTurn) {
            return Err(StreamEnd::NoMemory);
        }
        if wrong!(KilledWriterKeepsTheRoom) {
            me.word().alive().map_err(Ended::Killed)?
        }
        let n = if before <= WHOLE && copied.is_err() && !wrong!(HalfALineGoes) {
            0
        } else {
            before - from.left()
        };
        let Channel { requests, id, .. } = &*self.channel;
        let late = gate.with(at, |flow, _| {
            if matches!(copied, Err(AccessError::NoMemory)) && wrong!(TheKernelHangs) {
                loop {
                    spin_loop()
                }
            }
            flow.wrote(n);
            if wrong!(CountsOutsideTheLock) {
                return Some(flow.written());
            }
            // In here, so whoever hears that the host has taken these knows of them. And so that the number never goes
            // back: the next writer's is higher, and the host may have taken all of that before a lower one came.
            if flow.send.is_some() || !wrong!(WritesInSilence) {
                requests.wrote(*id, flow.written())
            }
            None
        });
        if let Some(written) = late {
            // Whoever has waited for this one goes first.
            let mut others = false;
            while gate.with(at, |flow, _| flow.out().turn != Turn::Free) {
                others = true
            }
            if others {
                (0..100_000).for_each(|_| spin_loop())
            }
            requests.wrote(*id, written)
        }
        match copied {
            // Whoever asks for the rest hears of it. Only a fault of the program's own buffer answers a count; running out
            // of memory or a kill ends the thread instead.
            Err(AccessError::Fault { .. }) if n > 0 && !wrong!(PartialCopyLost) => Ok(n),
            Err(AccessError::NoMemory) if n > 0 && wrong!(NoMemoryAnswersAPart) => Ok(n),
            Err(AccessError::Killed(_)) if n > 0 && wrong!(AKilledCopyAnswersAPart) => Ok(n),
            Err(why) => Err(why.into()),
            Ok(()) => Ok(n),
        }
    }
    /// Waits until nobody else writes, and then until there is room for these bytes. Whoever gets it calls `wrote`.
    ///
    /// Bare: a count of bytes.
    fn turn<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        bytes: usize,
        until: Until,
    ) -> Result<[Span; 2], StreamEnd> {
        let gate = &self.channel.gate;
        let at_once = at_once(bytes);
        let mut got = self.wait_out(at, me, OutWant::Turn { at_once }, until)?;
        if let OutGot::Turn = got {
            got = self
                .wait_out(at, me, OutWant::Room { at_once }, until)
                .inspect_err(|_| {
                    if !wrong!(KilledWriterKeepsItsTurn) {
                        gate.with(at, |flow, _| flow.wrote(0))
                    }
                })?
        }
        room(got)
    }
    fn wait_out<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        want: OutWant,
        until: Until,
    ) -> Result<OutGot, Ended> {
        match self.channel.gate.wait(at, me, FlowWant::Out(want), until)? {
            FlowGot::Out(got) => Ok(got),
            FlowGot::ToAsk(_) | FlowGot::In(_) | FlowGot::LetGo | FlowGot::Seen(_) => stop(ANOTHER),
        }
    }
    /// What a write would find now. It waits for nothing, and a moment later it may be otherwise.
    pub fn look<H: Level>(&self, at: &mut At<'_, H>) -> Look {
        self.channel.gate.with(at, |flow, _| {
            let enough = if wrong!(AByteLooksLikeRoom) {
                1
            } else {
                WHOLE as u64
            };
            Look {
                room: flow.out().free() >= enough,
                broken: flow.error().is_some() && !wrong!(LooksUnbroken),
            }
        })
    }
    /// No other stream has this number as long as this one is open. A later one may get it.
    pub fn id(&self) -> StreamId {
        self.channel.id
    }
    /// Waits for its turn and for bytes, and copies out as many as there are, but no more than fit into `to`. 0 is the end of
    /// the stream, or that nothing fits. The end stays the end.
    ///
    /// Only one reader has its turn at a time. So two never mix their bytes, and each byte is read once.
    ///
    /// Bare: a count of bytes.
    pub fn read<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        to: &mut Transfer<'_, S, impl Iterator<Item = UserRange>>,
        until: Until,
    ) -> Result<usize, StreamEnd> {
        if to.left() == 0 {
            return Ok(0);
        }
        let mut got = self.wait_in(at, me, InWant::Turn, until)?;
        if let InGot::Turn = got {
            got = self
                .wait_in(at, me, InWant::Bytes, until)
                .inspect_err(|_| {
                    if !wrong!(AKilledReaderKeepsItsTurn) {
                        self.took(at, 0)
                    }
                })?
        }
        // `InWant::Bytes` never gets nothing.
        self.copy_out(at, me, to, got)
            .map(|n| must(n, "it has waited for bytes"))
    }
    /// The same, but if it would have to wait for the host it does nothing: `None`. The host hears all the same that somebody
    /// wants bytes, or none would ever come.
    ///
    /// Bare: a count of bytes.
    pub fn read_at_once<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        to: &mut Transfer<'_, S, impl Iterator<Item = UserRange>>,
    ) -> Result<Option<usize>, StreamEnd> {
        if to.left() == 0 {
            return Ok(Some(0));
        }
        let got = self.wait_in(at, me, InWant::Now, Until::default())?;
        self.copy_out(at, me, to, got)
    }
    /// Whoever has the turn copies out of the ring, and gives the turn back.
    ///
    /// Bare: a count of bytes. `None` is that there are none yet.
    fn copy_out<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        to: &mut Transfer<'_, S, impl Iterator<Item = UserRange>>,
        got: InGot,
    ) -> Result<Option<usize>, StreamEnd> {
        let there = match got {
            InGot::Bytes(there) => there,
            InGot::Nothing => return Ok(None),
            InGot::Over => return Ok(Some(0)),
            InGot::Broken(why) => return Err(StreamEnd::Host(why)),
            InGot::Turn => stop(ANOTHER),
        };
        let before = to.left();
        let mut copied = Ok(());
        for span in there {
            let len = to.left().min(index(span.len.into()));
            // SAFETY: it's in the stream's own frames, which stay as long as the stream. The host has answered, and until
            // `took` nobody writes there again.
            let from = unsafe { Racy::new(seen::<S::A>(span.at.0), len) };
            copied = to.put(at, me, &from);
            if copied.is_err() || to.left() == 0 {
                break;
            }
        }
        let mut n = before - to.left();
        if copied.is_err() && !wrong!(AFaultCountsEachByte) {
            // A pipe's page comes out whole or not at all.
            n -= n % PAGE
        }
        if matches!(copied, Err(AccessError::NoMemory)) && wrong!(NoMemoryCountsTheRest) {
            n = before.min(there.iter().map(|span| index(span.len.into())).sum())
        }
        if wrong!(AKilledCopyKeepsTheTurn) {
            me.word().alive().map_err(Ended::Killed)?
        }
        let gone = if copied.is_err() && wrong!(AFaultTakesTheBytes) {
            there.iter().map(|span| index(span.len.into())).sum()
        } else if matches!(copied, Err(AccessError::NoMemory | AccessError::Killed(_)))
            && wrong!(ADeadReaderLeavesItsBytes)
        {
            0
        } else if wrong!(AReaderTakesWhatItAskedFor) {
            before
        } else {
            n
        };
        self.took(at, gone);
        match copied {
            // Whoever asks for the rest hears of it. Only a fault of the program's own buffer answers a count; running out
            // of memory or a kill ends the thread instead.
            Err(AccessError::Fault { .. }) if n > 0 => Ok(Some(n)),
            Err(AccessError::NoMemory) if n > 0 && wrong!(NoMemoryAnswersAPart) => Ok(Some(n)),
            Err(AccessError::Killed(_)) if n > 0 && wrong!(AKilledCopyAnswersAPart) => Ok(Some(n)),
            Err(why) => Err(why.into()),
            Ok(()) => Ok(Some(n)),
        }
    }
    /// A reader gives its turn back.
    ///
    /// Bare: a count of bytes.
    fn took<H: Level>(&self, at: &mut At<'_, H>, bytes: usize) {
        self.channel.gate.with(at, |flow, _| {
            let incoming = flow.incoming_mut();
            incoming.turn = Turn::Free;
            incoming.inbox.took(low_half(bytes as u64))
        })
    }
    fn wait_in<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        want: InWant,
        until: Until,
    ) -> Result<InGot, Ended> {
        match self.channel.gate.wait(at, me, FlowWant::In(want), until)? {
            FlowGot::In(got) => Ok(got),
            FlowGot::ToAsk(_) | FlowGot::Out(_) | FlowGot::LetGo | FlowGot::Seen(_) => {
                stop(ANOTHER)
            }
        }
    }
    /// What a read would find now. It waits for nothing. If there is nothing, the host hears that somebody wants bytes, as with
    /// [`read_at_once`](Stream::read_at_once).
    pub fn look_for_bytes<H: Level>(&self, at: &mut At<'_, H>) -> Found {
        self.channel.gate.with(at, |flow, _| {
            let inbox = &mut flow.incoming_mut().inbox;
            let found = inbox.found();
            let wants = found == Found::Nothing || wrong!(ALookAsksForMore);
            if wants && !wrong!(ALookAsksForNothing) {
                inbox.want()
            }
            found
        })
    }
    /// The same for somebody to whom it matters how many there are. They may ask until a whole message is there, and read nothing before
    /// that. So the host hears each time that somebody wants more. A look for any bytes doesn't do that: it would fetch some that maybe
    /// nobody wants.
    pub fn count_bytes<H: Level>(&self, at: &mut At<'_, H>) -> Found {
        self.channel.gate.with(at, |flow, _| {
            let inbox = &mut flow.incoming_mut().inbox;
            let found = inbox.found();
            let wants = found == Found::Nothing || !wrong!(OneByteIsEnoughToCount);
            if wants && !wrong!(ALookAsksForNothing) {
                inbox.want_more()
            }
            found
        })
    }
    /// Sleeps until a read would find something: bytes, or that no more will come. It needs no turn and takes nothing, so it goes on beside
    /// whoever reads those bytes.
    ///
    /// The host hears that somebody wants bytes in the lock hold in which this queues: [`comes`](State::comes). A moment before, somebody may
    /// have read all that the host was asked for, and then nobody else would ask.
    pub fn wait_for_bytes<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        until: Until,
    ) -> Result<Found, Ended> {
        match self.channel.gate.wait(at, me, FlowWant::Look, until)? {
            FlowGot::Seen(found) => Ok(found),
            FlowGot::ToAsk(_) | FlowGot::Out(_) | FlowGot::In(_) | FlowGot::LetGo => stop(ANOTHER),
        }
    }
    /// The same as one of several things that a thread waits for. [`look_for_bytes`](Stream::look_for_bytes) says what is there then.
    pub fn watch_for_bytes<'a>(&'a self, me: &Current<'a, S>) -> impl Watched<S> + 'a {
        Watch::new(&self.channel.gate, me, FlowWant::Look)
    }
}
/// How much room a write of so many bytes wants before it begins.
///
/// Bare: counts of bytes.
fn at_once(bytes: usize) -> u64 {
    let whole = (1..=WHOLE).contains(&bytes) && !wrong!(AByteIsRoomEnough);
    if whole { bytes as u64 } else { 1 }
}
fn room(got: OutGot) -> Result<[Span; 2], StreamEnd> {
    match got {
        OutGot::Room(room) => Ok(room),
        OutGot::Broken(why) => Err(StreamEnd::Host(why)),
        OutGot::Turn | OutGot::Full | OutGot::Taken => stop(ANOTHER),
    }
}
const ANOTHER: &str = "a wait for a stream got what it hadn't asked for";

/// Which way the bytes of a stream go. The host's offer doesn't say it, because who opens it knows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Way {
    /// From the host to a program.
    In,
    Out,
}

/// What [`Stream::look`] finds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Look {
    /// [`WHOLE`] bytes would go in at once. For fewer there may be room even if this is false.
    pub room: bool,
    /// The host takes no more, so every write fails. What was queued is gone, and there is room.
    pub broken: bool,
}

/// Why a stream call moved nothing.
#[derive(Debug)]
pub enum StreamEnd {
    Ended(Ended),
    /// The program's buffer isn't there.
    Fault,
    /// There is no memory for the program's buffer. It ends, as [`Kill::OutOfMemory`](crate::Kill::OutOfMemory).
    NoMemory,
    Host(HostError),
}
impl From<Ended> for StreamEnd {
    fn from(e: Ended) -> Self {
        StreamEnd::Ended(e)
    }
}
impl From<AccessError> for StreamEnd {
    fn from(e: AccessError) -> Self {
        match e {
            AccessError::Killed(k) => StreamEnd::Ended(Ended::Killed(k)),
            AccessError::Fault { .. } => StreamEnd::Fault,
            AccessError::NoMemory => StreamEnd::NoMemory,
        }
    }
}

/// The bytes on their way, and all that is out for them. It waits, as an object, until there is something to ask the host:
/// to take bytes, to bring some, and in the end to close. It ends once the host has forgotten the stream.
pub(crate) struct Channel<S: Sys> {
    id: StreamId,
    requests: &'static Requests<S>,
    pub(crate) gate: Gate<Flow<S>, ObjectL, S>,
    asking: Node<Flow<S>, ObjectL, S>,
}
impl<S: Sys> Pooled for Channel<S> {
    fn last(&mut self, at: &mut At<'_, Drain>) {
        let (back, released) = self.gate.with(at, |flow, _| {
            (flow.has_its_slots(), flow.release != Release::Held)
        });
        check(back, "SLOT: a stream went while a request was out for it");
        if !released {
            self.requests.give_stream(at, self.id);
        }
    }
}
impl<S: Sys> Channel<S> {
    fn start<H: Level>(
        this: &Ref<Self>,
        at: &mut At<'_, H>,
        half: Half,
        slot: OwnedSlot,
        request: Request,
    ) {
        let owner = InFlight::Channel {
            channel: this.clone(),
            half,
        };
        let (cpu, _) = ThisCpu::<S>::here(at);
        cpu.host.start(slot, request, owner)
    }
    fn wait_to_ask<H: Level>(this: &Ref<Self>, at: &mut At<'_, H>) {
        this.gate
            .enrol(at, this, |channel: &Self| &channel.asking, FlowWant::ToAsk)
    }
    /// From [`HostPort::drain`](crate::HostPort).
    pub(crate) fn answered(
        this: &Ref<Self>,
        at: &mut At<'_, Drain>,
        half: Half,
        slot: OwnedSlot,
        reply: Reply,
    ) {
        this.gate.with(at, |flow, _| match half {
            Half::Send => flow.sent(slot, reply),
            Half::Control => flow.opened_or_closed(slot, reply),
            Half::Receive => flow.received(slot, reply),
        });
        this.release(at);
    }
    /// Gives back the stream's buffer and stream number once the host is done with it and every slot is back.
    fn release(&self, at: &mut At<'_, Drain>) {
        let buffers = self.gate.with(at, |flow, _| {
            if !flow.over || !flow.has_its_slots() || flow.release != Release::Held {
                return None;
            }
            flow.release = Release::Giving;
            let out = flow.out.as_mut().and_then(|out| out.buffer.take());
            let incoming = flow.incoming.as_mut().and_then(|inc| inc.buffer.take());
            Some((out, incoming))
        });
        let Some((out, incoming)) = buffers else {
            return;
        };
        drop((out, incoming));
        self.requests.give_stream(at, self.id);
        self.gate.with(at, |flow, _| flow.release = Release::Freed);
    }
    /// For the idle check.
    pub(crate) fn audit(&self, idle: &mut AllIdle<'_, S>) -> Result<(), Finding> {
        let before = idle.shown;
        idle.look(&self.gate, &self.asking)?;
        let waits = idle.shown != before;
        let over = self.gate.with(&mut idle.at(), |flow, _| flow.over);
        if !waits && !over {
            idle.report.about(format_args!("stream {}", self.id.0));
            return Err(Finding("nobody tells the host about a stream"));
        }
        Ok(())
    }
}

/// 2ⁿ frames for each stream, which is 64 KiB. A pipe of Linux holds as much: pipe(7). With one page, a program that
/// wrote a million short lines slept about 20 times as often (#4570).
const FRAMES: u8 = 4;
/// Bytes of one write that lie side by side in the stream, whoever else writes. Linux promises that for as many into a
/// pipe: `PIPE_BUF` in pipe(7). Every stream has at least so much room when it is empty. And from so much on, a pipe is
/// writable for poll(2).
pub const WHOLE: usize = PAGE;
pub(crate) struct Outgoing<S: Sys> {
    /// A ring, as long as the run of frames that it got. `None` once released.
    buffer: Option<Buffer<S>>,
    /// How many bytes were ever written.
    ///
    /// Bare until #4616: a position in the stream, in bytes.
    written: u64,
    /// How many of them the host has, or never will. While it has a `Send`, it may have taken more.
    ///
    /// Bare until #4616: a position in the stream, in bytes.
    taken: u64,
    turn: Turn,
}
/// Whether a channel's stream number and ring buffer have been given back.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Release {
    Held,
    Giving,
    Freed,
}
/// What a stream is at the moment. All of it lies behind one gate, because the host's end and the programs' concern both
/// directions: nothing may go out before the host has opened the stream, nor once its `Close` has.
pub(crate) struct Flow<S: Sys> {
    host: HostEnd,
    /// No program has the stream any more.
    hung_up: bool,
    /// And every byte has gone. The channel has heard of it, and has nothing more to ask.
    over: bool,
    /// Whether the stream's number and buffer have been freed for reuse.
    release: Release,
    /// How many requests about this stream have gone out, for its `Close`. It goes up in the same hold that gives a slot out,
    /// and may wrap.
    ///
    /// Bare: a count of requests.
    asked: u32,
    /// Here while neither `Open` nor `Close` is out.
    control: Option<OwnedSlot>,
    /// Here while no `Send` is out.
    send: Option<OwnedSlot>,
    /// Here while no `Recv` is out.
    receive: Option<OwnedSlot>,
    /// A program's input or output has only one of the two. A connection will have both.
    out: Option<Outgoing<S>>,
    incoming: Option<Incoming<S>>,
}
/// The bytes that have come from the host.
struct Incoming<S: Sys> {
    /// A ring, as long as the run of frames that it got. `None` once released.
    buffer: Option<Buffer<S>>,
    inbox: Inbox,
    turn: Turn,
}
/// Whether some writer has its turn, or some reader.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Turn {
    Free,
    /// It waits for room, or for bytes, for as long as the host likes.
    Waits,
    /// It copies into what is free, or out of what has come.
    Copies,
}
/// What we know of the host's end.
#[derive(Clone, Copy, PartialEq, Eq)]
enum HostEnd {
    /// It hasn't said yet whether it opens the stream.
    Asked,
    Open,
    /// It never opened it, so it knows no such stream.
    Refused(HostError),
    /// It takes no more, but it hasn't forgotten the stream.
    Gone(HostError),
}
impl<S: Sys> Outgoing<S> {
    fn new(buffer: Buffer<S>) -> Self {
        Outgoing {
            buffer: Some(buffer),
            written: 0,
            taken: 0,
            turn: Turn::Free,
        }
    }
    /// Bare until #4616: how far two positions in the stream are apart, in bytes.
    fn queued(&self) -> u64 {
        self.written - self.taken
    }
    fn ring(&self) -> Span {
        let buffer = must(self.buffer.as_ref(), "a live stream has its buffer");
        let mut len = buffer.bytes();
        if wrong!(ARingLongerThanItsBuffer) {
            len = PAGE << FRAMES
        }
        if wrong!(OnlyOnePageIsShort) && len != PAGE {
            len = PAGE << FRAMES
        }
        Span {
            at: Gpa(buffer.start().0),
            len: low_half(len as u64),
        }
    }
    /// How many bytes the ring has room for.
    ///
    /// Bare: a count of bytes.
    fn free(&self) -> u64 {
        u64::from(self.ring().len) - self.queued()
    }
}
impl<S: Sys> Incoming<S> {
    fn new(buffer: Buffer<S>) -> Self {
        let size = low_half(buffer.bytes() as u64);
        Incoming {
            buffer: Some(buffer),
            inbox: Inbox::new(size),
            turn: Turn::Free,
        }
    }
    fn ring(&self) -> Span {
        let buffer = must(self.buffer.as_ref(), "a live stream has its buffer");
        Span {
            at: Gpa(buffer.start().0),
            len: low_half(buffer.bytes() as u64),
        }
    }
    /// What a reader gets whose turn it is. With bytes it keeps the turn, and copies.
    fn found(&mut self) -> InGot {
        let found = self.inbox.found();
        self.turn = Turn::Free;
        match found {
            Found::Bytes { first, count } => {
                if !wrong!(NoTurnForReaders) {
                    self.turn = Turn::Copies
                }
                let ring = self.ring();
                let start = ring.piece(first.get(), count.into());
                let rest = Span {
                    at: ring.at,
                    len: count - start.len,
                };
                InGot::Bytes([start, rest])
            }
            Found::Nothing => {
                if !wrong!(AReaderWantsNothing) {
                    self.inbox.want()
                }
                InGot::Nothing
            }
            Found::Over => {
                #[cfg(carrick_planted)]
                if wrong!(TheEndComesOnce) {
                    self.inbox.forgets_its_end()
                }
                InGot::Over
            }
            Found::Broken(why) => InGot::Broken(why),
        }
    }
}
impl<S: Sys> Flow<S> {
    fn out(&self) -> &Outgoing<S> {
        must(self.out.as_ref(), ONE_WAY)
    }
    fn out_mut(&mut self) -> &mut Outgoing<S> {
        must(self.out.as_mut(), ONE_WAY)
    }
    fn incoming(&self) -> &Incoming<S> {
        must(self.incoming.as_ref(), ONE_WAY)
    }
    fn incoming_mut(&mut self) -> &mut Incoming<S> {
        must(self.incoming.as_mut(), ONE_WAY)
    }
    /// What a job waits for before it says that its program is over.
    ///
    /// Of an output of a program that ran, all that was written has to be gone. Of an input, or of any stream of a launch that
    /// never started, the host must have answered `Open` and `Close` so no request, stream number or buffer is still in use.
    pub(crate) fn last_want(&self, news: News) -> FlowWant {
        let failed = matches!(news, News::NotStarted(_)) && !wrong!(FailedOutputReportsBeforeClose);
        if failed {
            return if wrong!(FailedLaunchReportsBeforeStreamFreed) {
                FlowWant::LetGo
            } else {
                FlowWant::Freed
            };
        }
        if self.incoming.is_some() && !wrong!(TheEndLeavesARecvOut) {
            return FlowWant::LetGo;
        }
        let all = if wrong!(WaitsForTheLastEnd) {
            u64::MAX
        } else {
            self.written()
        };
        FlowWant::Out(OutWant::Taken(
            all.saturating_sub(wrong!(OneByteLess).into()),
        ))
    }
    /// How much has ever been written. Nobody writes to an input.
    ///
    /// Bare until #4616: a position in the stream, in bytes.
    fn written(&self) -> u64 {
        self.out.as_ref().map_or(0, |out| out.written)
    }
    /// How many bytes are written and not sent.
    ///
    /// Bare: a count of bytes.
    fn queued(&self) -> u64 {
        self.out.as_ref().map_or(0, Outgoing::queued)
    }
    fn has_its_slots(&self) -> bool {
        self.control.is_some() && self.send.is_some() && self.receive.is_some()
    }
    fn error(&self) -> Option<HostError> {
        match self.host {
            HostEnd::Asked | HostEnd::Open => None,
            HostEnd::Refused(why) | HostEnd::Gone(why) => Some(why),
        }
    }
    /// All that is free, for whoever has the turn. It goes on where the ring begins. Once the host takes no more,
    /// nobody has the turn any longer.
    fn room(&mut self) -> OutGot {
        let error = self.error();
        let out = self.out_mut();
        let over = error.is_some() && !wrong!(BrokenKeepsTheTurn);
        out.turn = if over || wrong!(NoTurnForWriters) {
            Turn::Free
        } else {
            Turn::Copies
        };
        if let Some(why) = error {
            return OutGot::Broken(why);
        }
        let ring = out.ring();
        let first = ring.piece(out.written, out.free());
        let rest = Span {
            at: ring.at,
            len: low_half(out.free() - u64::from(first.len)),
        };
        OutGot::Room([first, rest])
    }
    /// What is queued will never go anywhere, so nobody waits for it, or for its room. And nothing more will come.
    fn give_up(&mut self, host: HostEnd, why: HostError) {
        self.host = host;
        if let Some(out) = &mut self.out {
            out.taken = out.written
        }
        if let Some(incoming) = &mut self.incoming {
            incoming.inbox.breaks(why)
        }
    }
    /// The writer gives its turn back.
    ///
    /// Bare until #4616: how far the position in the stream goes on, in bytes.
    fn wrote(&mut self, n: usize) {
        let broken = self.error().is_some();
        let out = self.out_mut();
        out.turn = Turn::Free;
        out.written += n as u64;
        if broken && !wrong!(WroteAfterBroken) {
            out.taken = out.written
        }
    }
    fn sent(&mut self, slot: OwnedSlot, reply: Reply) {
        self.send = Some(slot);
        let out = self.out_mut();
        check(
            reply.count <= out.queued(),
            "SLOT: the host took more bytes than there were",
        );
        check(
            reply.count > 0 || reply.error.is_some() && !wrong!(ClosedTakesSomething),
            "SLOT: the host took no bytes, and doesn't say why",
        );
        out.taken += if wrong!(TakenNotCounted) {
            out.queued()
        } else {
            reply.count
        };
        if let Some(why) = reply.error
            && !wrong!(HostErrorForgotten)
        {
            self.give_up(HostEnd::Gone(why), why)
        }
    }
    /// This may come after the answer to the stream's `Close`, if another CPU has heard of that one.
    fn received(&mut self, slot: OwnedSlot, reply: Reply) {
        if wrong!(NothingComesAfterTheClose) {
            let is_closed = self.over && self.control.is_some();
            check(!is_closed, "SLOT: an answer came after that of the `Close`")
        }
        self.receive = Some(slot);
        self.incoming_mut().inbox.hear(reply)
    }
    fn opened_or_closed(&mut self, slot: OwnedSlot, reply: Reply) {
        if !wrong!(ControlSlotLost) {
            self.control = Some(slot);
        }
        if self.host != HostEnd::Asked {
            return only_done(&reply);
        }
        moved_nothing(&reply);
        match reply.error {
            None => self.host = HostEnd::Open,
            Some(why) => self.give_up(HostEnd::Refused(why), why),
        }
    }
}
const ONE_WAY: &str = "a stream goes only the way that it was opened for";

#[derive(Clone, Copy, Debug)]
pub(crate) enum FlowWant {
    /// The channel itself: there is something to ask the host, and a slot to do it with.
    ToAsk,
    Out(OutWant),
    In(InWant),
    /// Somebody who reads nothing: there are bytes, or there never will be.
    Look,
    /// A job: the host has said whether it opens the stream, and has let go of it, too. If some program still has it, there is
    /// nothing more to wait for.
    LetGo,
    /// A failed launch's job: the host has let go of the stream, and its stream number and ring buffer are already free.
    Freed,
}
pub(crate) enum FlowGot {
    ToAsk(ToAsk),
    Out(OutGot),
    In(InGot),
    Seen(Found),
    LetGo,
}
/// What the channel does next.
pub(crate) enum ToAsk {
    Send {
        slot: OwnedSlot,
        ring: Span,
        /// The first byte that the host hasn't taken.
        ///
        /// Bare until #4616: a position in the stream, in bytes.
        first: u64,
    },
    Receive {
        slot: OwnedSlot,
        ring: Span,
        fetch: Fetch,
    },
    /// No program has the stream, and every byte has gone.
    Close {
        /// For telling the host, if it knows the stream at all.
        slot: Option<OwnedSlot>,
        /// Bare: how many requests about the stream have gone out.
        after: u32,
    },
}
#[derive(Clone, Copy, Debug)]
pub(crate) enum InWant {
    /// A reader: nobody else has the turn. If there are bytes, it gets them with it.
    Turn,
    /// A reader that mustn't wait for the host: nobody copies.
    Now,
    /// The one that has the turn: there are bytes, or there never will be.
    Bytes,
}
pub(crate) enum InGot {
    /// And there is nothing yet.
    Turn,
    Nothing,
    /// Where they lie in the ring.
    Bytes([Span; 2]),
    Over,
    Broken(HostError),
}
#[derive(Clone, Copy, Debug)]
pub(crate) enum OutWant {
    /// A writer: nobody else has the turn. If so many bytes fit, it gets the room with it.
    Turn {
        /// Bare: a count of bytes.
        at_once: u64,
    },
    /// A writer that mustn't wait for the host: nobody copies. It gets the room if so many bytes fit, and if nobody waits
    /// for some already.
    Now {
        /// Bare: a count of bytes.
        at_once: u64,
    },
    /// The one that has the turn: so many bytes fit.
    Room {
        /// Bare: a count of bytes.
        at_once: u64,
    },
    /// A job: the host has the first `n` bytes, or never will.
    Taken(
        /// Bare until #4616: a position in the stream, in bytes.
        u64,
    ),
}
pub(crate) enum OutGot {
    /// And there is too little room.
    Turn,
    /// There is too little room, and the writer gets no turn.
    Full,
    Room([Span; 2]),
    /// The host takes no more.
    Broken(HostError),
    Taken,
}
impl<S: Sys> State for Flow<S> {
    type Shared = ();
    type Want = FlowWant;
    type Got = FlowGot;
    const NAME: &'static str = "a stream";
    fn ready(&self, _: &(), want: &FlowWant) -> bool {
        match want {
            FlowWant::ToAsk => self.may_send() || self.may_receive() || self.may_close(),
            FlowWant::Out(want) => self.ready_out(want),
            FlowWant::In(want) => self.ready_in(want),
            FlowWant::Look => self.incoming().inbox.found() != Found::Nothing,
            FlowWant::LetGo => {
                if !self.is_answered() && wrong!(FailsBeforeTheInputIsOpen) {
                    return true;
                }
                // The host forgets the offers of a job that is over.
                // It answers all that it had for the stream before it answers the `Close`.
                self.is_answered() && (!self.hung_up || self.over && self.control.is_some())
            }
            FlowWant::Freed => {
                if !self.is_answered() && wrong!(FailsBeforeTheInputIsOpen) {
                    return true;
                }
                self.is_answered() && (!self.hung_up || self.release == Release::Freed)
            }
        }
    }
    fn take(&mut self, _: &(), want: &FlowWant) -> FlowGot {
        match want {
            FlowWant::ToAsk => FlowGot::ToAsk(self.ask()),
            FlowWant::Out(want) => FlowGot::Out(self.take_out(want)),
            FlowWant::In(want) => FlowGot::In(self.take_in(want)),
            FlowWant::Look => FlowGot::Seen(self.incoming().inbox.found()),
            FlowWant::LetGo | FlowWant::Freed => FlowGot::LetGo,
        }
    }
    /// Whoever wants to know when bytes come lines up because there are none. The channel sleeps here too, and asks the host for some.
    fn comes(&mut self, want: &FlowWant) -> bool {
        let looks = matches!(want, FlowWant::Look) && !wrong!(WhoeverWaitsHasAsked);
        if looks {
            self.incoming_mut().inbox.want()
        }
        looks
    }
}
impl<S: Sys> Flow<S> {
    /// The host has said whether it opens the stream.
    fn is_answered(&self) -> bool {
        self.host != HostEnd::Asked
    }
    fn may_send(&self) -> bool {
        self.is_answered() && self.send.is_some() && self.queued() > 0
    }
    fn may_receive(&self) -> bool {
        let is_open = self.host == HostEnd::Open || wrong!(AsksBeforeItIsOpen);
        let asks = |incoming: &Incoming<S>| incoming.inbox.may_ask().is_some();
        is_open
            && self.receive.is_some()
            && !self.hung_up
            && self.incoming.as_ref().is_some_and(asks)
    }
    /// It doesn't wait for the answer to a `Recv`. That one may take for ever, and the `Close` ends it.
    fn may_close(&self) -> bool {
        let too_late = self.receive.is_none() && wrong!(ACloseWaitsForTheRecv);
        self.is_answered() && self.send.is_some() && self.hung_up && !too_late
    }
    fn ask(&mut self) -> ToAsk {
        let said = "`ready` said so";
        let too_early = self.hung_up && wrong!(ClosesBeforeTheBytes);
        if self.queued() > 0 && self.send.is_some() && !too_early {
            let out = self.out();
            let first = if wrong!(SendsFromTheStart) {
                0
            } else {
                out.taken
            };
            let ring = out.ring();
            if !wrong!(ACloseForgetsTheSends) {
                self.asked = self.asked.wrapping_add(1)
            }
            let slot = must(self.send.take(), said);
            return ToAsk::Send { slot, ring, first };
        }
        if self.may_receive() {
            let incoming = self.incoming_mut();
            let (ring, fetch) = (incoming.ring(), must(incoming.inbox.ask(), said));
            if !wrong!(ACloseForgetsTheRecv) {
                self.asked = self.asked.wrapping_add(1)
            }
            let slot = must(self.receive.take(), said);
            return ToAsk::Receive { slot, ring, fetch };
        }
        self.over = true;
        let unknown = matches!(self.host, HostEnd::Refused(_));
        let slot = self.control.take_if(|_| !unknown || wrong!(CloseUnknown));
        let after = self.asked;
        ToAsk::Close { slot, after }
    }
    fn ready_in(&self, want: &InWant) -> bool {
        match want {
            InWant::Turn => self.incoming().turn == Turn::Free,
            InWant::Now if wrong!(WaitsForAnotherReader) => self.incoming().turn == Turn::Free,
            InWant::Now => self.incoming().turn != Turn::Copies,
            InWant::Bytes => self.incoming().inbox.found() != Found::Nothing,
        }
    }
    fn take_in(&mut self, want: &InWant) -> InGot {
        match want {
            InWant::Turn => {
                let got = self.incoming_mut().found();
                if let InGot::Nothing = got {
                    self.incoming_mut().turn = Turn::Waits;
                    return InGot::Turn;
                }
                got
            }
            // Somebody else is before it, and waits for as long as the host likes.
            InWant::Now if self.incoming().turn == Turn::Waits => InGot::Nothing,
            InWant::Now | InWant::Bytes => self.incoming_mut().found(),
        }
    }
    fn ready_out(&self, want: &OutWant) -> bool {
        match want {
            OutWant::Turn { .. } => self.out().turn == Turn::Free,
            OutWant::Now { .. } if wrong!(AnotherWriterLooksFull) => true,
            OutWant::Now { .. } if wrong!(WaitsForWhoeverWaits) => self.out().turn == Turn::Free,
            OutWant::Now { .. } => self.out().turn != Turn::Copies,
            // Once the host takes no more, nothing is queued.
            OutWant::Room { at_once } => self.out().free() >= *at_once,
            OutWant::Taken(n) => {
                let answered = self.is_answered() || wrong!(ReportBeforeTheOpen);
                let taken = self.out.as_ref().map_or(0, |out| out.taken);
                answered && (taken >= *n || wrong!(TakenDoesntCount))
            }
        }
    }
    fn take_out(&mut self, want: &OutWant) -> OutGot {
        match want {
            OutWant::Turn { at_once } if self.out().free() < *at_once => {
                self.out_mut().turn = if wrong!(NobodyWaitsBehindTheFirst) {
                    Turn::Free
                } else {
                    Turn::Waits
                };
                OutGot::Turn
            }
            OutWant::Now { at_once }
                if self.out().turn != Turn::Free || self.out().free() < *at_once =>
            {
                OutGot::Full
            }
            OutWant::Turn { .. } | OutWant::Now { .. } | OutWant::Room { .. } => self.room(),
            OutWant::Taken(_) => OutGot::Taken,
        }
    }
}
impl<S: Sys> Observer<Flow<S>> for Channel<S> {
    type Ref = Ref<Self>;
    fn granted(this: &Ref<Self>, at: &mut At<'_, Drain>, got: FlowGot) {
        let stream = this.id;
        let FlowGot::ToAsk(what) = got else {
            stop(ANOTHER)
        };
        let (half, slot, request) = match what {
            ToAsk::Send { slot, ring, first } => {
                let send = Request::Send {
                    stream,
                    ring,
                    first,
                };
                (Half::Send, slot, send)
            }
            ToAsk::Receive { slot, ring, fetch } => {
                let receive = Request::Recv {
                    stream,
                    ring,
                    first: fetch.first.get(),
                    room: fetch.room,
                };
                (Half::Receive, slot, receive)
            }
            ToAsk::Close { slot, after } => {
                match slot {
                    Some(slot) => {
                        let close = Request::Close { stream, after };
                        Channel::start(this, at, Half::Control, slot, close)
                    }
                    None => this.release(at),
                }
                return;
            }
        };
        Channel::start(this, at, half, slot, request);
        if !wrong!(StreamSendsOnce) {
            Channel::wait_to_ask(this, at)
        }
    }
}
