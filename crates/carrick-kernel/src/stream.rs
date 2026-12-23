//! The guest end of a host byte stream. The host moves the bytes; whether there are any to read is
//! known here.
#![deny(clippy::todo)]
use crate::{
    AllIdle, Finding, Half, InFlight, Kernel, OwnedSlot, Requests, ThisCpu,
    host::{moved_nothing, only_done},
    seen,
};
use carrick_arch::PAGE;
use carrick_mem::{AccessError, Buffer, NoMemory, Pooled, Ref, Sys, Transfer};
use carrick_sync::{
    At, Current, Drain, Ended, Gate, Level, MayWaitForever, Node, ObjectL, Observer, State, Top,
    Until,
};
use carrick_wire::{
    Gpa, HostError, Offer, Racy, Reply, Request, Span, StreamId, check, index, low_half, must,
    stop, wrong,
};
use core::{hint::spin_loop, marker::PhantomData};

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
            self.channel.out.with(at, |out, _| out.hung_up = true)
        }
    }
}
impl<S: Sys> Stream<S> {
    /// Takes up the host's offer. Bytes may be written at once, but the host doesn't get them before it has
    /// answered.
    pub(crate) fn open(
        at: &mut At<'_, Top>,
        kernel: &'static Kernel<S>,
        offer: Offer,
    ) -> Result<Ref<Stream<S>>, NoMemory> {
        let requests = kernel.requests;
        // All that can fail comes first, so the host hears nothing of a stream that never was.
        let buffer = Buffer::new(at, FRAMES)?;
        let (id, [receive, send, control]) = requests.take_stream(at)?;
        let channel = Channel {
            id,
            requests,
            out: Gate::new(Outgoing::new(buffer, send, control)),
            incoming: Gate::new(Incoming {
                slot: Some(receive),
                buffer: PhantomData,
            }),
            sending: Node::new(),
            receiving: Node::new(),
        };
        let channel = Ref::new(at, &kernel.channels, channel).inspect_err(|_| {
            if !wrong!(IdLeaksOnFailure) {
                requests.give_stream(at, id)
            }
        })?;
        let stream = Stream {
            channel: channel.clone(),
        };
        let stream = Ref::new(at, &requests.streams, stream)?;
        let slot = channel.out.with(at, |out, _| out.control.take());
        let slot = must(slot, "a new stream has all its slots");
        let open = Request::Open { stream: id, offer };
        Channel::start(&channel, at, Half::Control, slot, open);
        Channel::wait_to_send(&channel, at);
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
    /// Waits for room, and returns once some bytes are in the stream's own buffer. The host may
    /// not have them yet. A stream that is closed says so before anybody looks at the bytes, so wrong ones
    /// don't matter there. No bytes at all are allowed: they wait for room like others, and nothing is sent.
    pub fn write<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        from: &mut Transfer<'_, S>,
        until: Until,
    ) -> Result<usize, StreamEnd> {
        let out = &self.channel.out;
        let room = match out.wait(at, me, OutWant::Room, until)? {
            OutGot::Room(room) => room,
            OutGot::Broken(why) => return Err(StreamEnd::Host(why)),
            OutGot::ToSend(..) | OutGot::Over(_) | OutGot::Taken => stop(ANOTHER),
        };
        let before = from.left();
        let len = before.min(index(room.len.into()));
        // SAFETY: it's in the stream's own frames, which stay as long as the stream. Nobody has a reference
        // to it, and until `wrote`, nobody else writes there.
        let into = unsafe { Racy::new(seen::<S::A>(room.at.0), len) };
        let copied = from.get(at, me, &into);
        if wrong!(KilledWriterKeepsTheRoom) {
            me.word().alive().map_err(Ended::Killed)?
        }
        let n = before - from.left();
        let Channel { requests, id, .. } = &*self.channel;
        let late = out.with(at, |out, _| {
            out.wrote(n);
            if wrong!(CountsOutsideTheLock) {
                return Some(out.written);
            }
            // In here, so whoever hears that the host has taken these knows of them. And so that the number never goes
            // back: the next writer's is higher, and the host may have taken all of that before a lower one came.
            if out.slot.is_some() || !wrong!(WritesInSilence) {
                requests.wrote(*id, out.written)
            }
            None
        });
        if let Some(written) = late {
            // Whoever has waited for this one goes first.
            let mut others = false;
            while out.with(at, |out, _| out.copying) {
                others = true
            }
            if others {
                (0..100_000).for_each(|_| spin_loop())
            }
            requests.wrote(*id, written)
        }
        match copied {
            // Whoever asks for the rest hears of it.
            Err(_) if n > 0 && !wrong!(PartialCopyLost) => Ok(n),
            Err(why) => Err(why.into()),
            Ok(()) => Ok(n),
        }
    }
    /// What a write would find now. It waits for nothing, and a moment later it may be otherwise.
    pub fn look<H: Level>(&self, at: &mut At<'_, H>) -> Look {
        self.channel.out.with(at, |out, _| {
            let enough = if wrong!(AByteLooksLikeRoom) {
                1
            } else {
                WHOLE as u64
            };
            Look {
                room: out.free() >= enough,
                broken: out.error().is_some() && !wrong!(LooksUnbroken),
            }
        })
    }
    /// No other stream has this number as long as this one is open. A later one may get it.
    pub fn id(&self) -> StreamId {
        self.channel.id
    }
    /// Waits for bytes. 0 is the end of the stream.
    #[expect(clippy::todo, reason = "slice 3: standard input")]
    pub fn read<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        to: &mut Transfer<'_, S>,
        until: Until,
    ) -> Result<usize, StreamEnd> {
        todo!("slice 3: standard input")
    }
}
const ANOTHER: &str = "a wait for a stream got what it hadn't asked for";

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

/// The bytes on their way, and all that is out for them. It waits, as an object, for bytes to send and for
/// room to receive into. It ends once the host has forgotten the stream.
pub(crate) struct Channel<S: Sys> {
    id: StreamId,
    requests: &'static Requests<S>,
    pub(crate) out: Gate<Outgoing<S>, ObjectL, S>,
    incoming: Gate<Incoming<S>, ObjectL, S>,
    sending: Node<Outgoing<S>, ObjectL, S>,
    receiving: Node<Incoming<S>, ObjectL, S>,
}
impl<S: Sys> Pooled for Channel<S> {
    fn last(&mut self, at: &mut At<'_, Drain>) {
        let back = self.out.with(at, |out, _| out.has_its_slots())
            && self
                .incoming
                .with(at, |incoming, _| incoming.slot.is_some());
        check(back, "SLOT: a stream went while a request was out for it");
        self.requests.give_stream(at, self.id);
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
    fn wait_to_send<H: Level>(this: &Ref<Self>, at: &mut At<'_, H>) {
        this.out
            .enrol(at, this, |channel: &Self| &channel.sending, OutWant::ToSend)
    }
    /// From [`HostPort::drain`](crate::HostPort).
    #[expect(clippy::todo, reason = "slice 3: standard input")]
    pub(crate) fn answered(
        this: &Ref<Self>,
        at: &mut At<'_, Drain>,
        half: Half,
        slot: OwnedSlot,
        reply: Reply,
    ) {
        this.out.with(at, |out, _| match half {
            Half::Send => out.sent(slot, reply),
            Half::Control => out.opened_or_closed(slot, reply),
            Half::Receive => todo!("slice 3: standard input"),
        })
    }
    /// For the idle check.
    pub(crate) fn audit(&self, idle: &mut AllIdle<'_, S>) -> Result<(), Finding> {
        let before = idle.shown;
        idle.look(&self.out, &self.sending)?;
        let sends = idle.shown != before;
        let over = self.out.with(&mut idle.at(), |out, _| out.over);
        if !sends && !over {
            idle.report.about(format_args!("stream {}", self.id.0));
            return Err(Finding("nobody sends what a stream may have"));
        }
        idle.look(&self.incoming, &self.receiving)
    }
}

/// 2ⁿ frames for each stream, which is 64 KiB. A pipe of Linux holds as much: pipe(7). With one page, a program that
/// wrote a million short lines slept about 20 times as often (#4570).
const FRAMES: u8 = 4;
/// A pipe of Linux is writable for poll(2) if a write of so many bytes wouldn't wait: `PIPE_BUF` in pipe(7). Every stream
/// has at least so much room when it's empty.
const WHOLE: usize = PAGE;
pub(crate) struct Outgoing<S: Sys> {
    /// A ring, as long as the run of frames that it got.
    buffer: Buffer<S>,
    /// How many bytes were ever written.
    written: u64,
    /// How many of them the host has, or never will. While it has a `Send`, it may have taken more.
    taken: u64,
    /// Somebody copies into what is free.
    copying: bool,
    /// No program has the stream any more.
    hung_up: bool,
    /// And every byte has gone. The channel has heard of it, and waits for nothing more to send.
    over: bool,
    host: HostEnd,
    /// Here while no `Send` is out.
    slot: Option<OwnedSlot>,
    /// Here while neither `Open` nor `Close` is out.
    control: Option<OwnedSlot>,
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
    fn new(buffer: Buffer<S>, slot: OwnedSlot, control: OwnedSlot) -> Self {
        Outgoing {
            buffer,
            written: 0,
            taken: 0,
            copying: false,
            hung_up: false,
            over: false,
            host: HostEnd::Asked,
            slot: Some(slot),
            control: Some(control),
        }
    }
    pub(crate) fn written(&self) -> u64 {
        self.written
    }
    fn has_its_slots(&self) -> bool {
        self.slot.is_some() && self.control.is_some()
    }
    fn queued(&self) -> u64 {
        self.written - self.taken
    }
    fn ring(&self) -> Span {
        let mut len = self.buffer.bytes();
        if wrong!(ARingLongerThanItsBuffer) {
            len = PAGE << FRAMES
        }
        if wrong!(OnlyOnePageIsShort) && len != PAGE {
            len = PAGE << FRAMES
        }
        Span {
            at: Gpa(self.buffer.start().0),
            len: low_half(len as u64),
        }
    }
    /// How many bytes the ring has room for.
    fn free(&self) -> u64 {
        u64::from(self.ring().len) - self.queued()
    }
    fn error(&self) -> Option<HostError> {
        match self.host {
            HostEnd::Asked | HostEnd::Open => None,
            HostEnd::Refused(why) | HostEnd::Gone(why) => Some(why),
        }
    }
    /// What is queued will never go anywhere, so nobody waits for it, or for its room.
    fn give_up(&mut self, host: HostEnd) {
        self.host = host;
        self.taken = self.written;
    }
    fn wrote(&mut self, n: usize) {
        self.copying = false;
        self.written += n as u64;
        if self.error().is_some() && !wrong!(WroteAfterBroken) {
            self.taken = self.written
        }
    }
    fn sent(&mut self, slot: OwnedSlot, reply: Reply) {
        check(
            reply.count <= self.queued(),
            "SLOT: the host took more bytes than there were",
        );
        check(
            reply.count > 0 || reply.error.is_some() && !wrong!(ClosedTakesSomething),
            "SLOT: the host took no bytes, and doesn't say why",
        );
        self.slot = Some(slot);
        self.taken += if wrong!(TakenNotCounted) {
            self.queued()
        } else {
            reply.count
        };
        if let Some(why) = reply.error
            && !wrong!(HostErrorForgotten)
        {
            self.give_up(HostEnd::Gone(why))
        }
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
            Some(why) => self.give_up(HostEnd::Refused(why)),
        }
    }
}
#[derive(Clone, Copy, Debug)]
pub(crate) enum OutWant {
    /// A writer, and nobody else is copying in.
    Room,
    /// The channel itself: there are bytes, and the slot is here.
    ToSend,
    /// A job: the host has the first `n` bytes, or never will.
    Taken(u64),
}
pub(crate) enum OutGot {
    Room(Span),
    /// The host takes no more.
    Broken(HostError),
    /// The ring, and the first byte that the host hasn't taken.
    ToSend(OwnedSlot, Span, u64),
    /// No program has the stream, and every byte has gone. The slot is for telling the host, if it knows
    /// the stream at all.
    Over(Option<OwnedSlot>),
    Taken,
}
impl<S: Sys> State for Outgoing<S> {
    type Want = OutWant;
    type Got = OutGot;
    const NAME: &'static str = "a stream's output";
    fn ready(&self, want: &OutWant) -> bool {
        let answered = self.host != HostEnd::Asked;
        match want {
            // Once the host takes no more, nothing is queued.
            OutWant::Room => !self.copying && self.free() > 0,
            OutWant::ToSend => {
                // The host takes them too quickly to show that mistake, so they are held back.
                let bytes = self.queued() > 0 && !wrong!(ReportBeforeTheBytes);
                answered && self.slot.is_some() && (bytes || self.hung_up)
            }
            OutWant::Taken(n) => {
                let answered = answered || wrong!(ReportBeforeTheOpen);
                answered && (self.taken >= *n || wrong!(TakenDoesntCount))
            }
        }
    }
    fn take(&mut self, want: &OutWant) -> OutGot {
        match want {
            OutWant::Room => match self.error() {
                Some(why) => OutGot::Broken(why),
                None => {
                    self.copying = !wrong!(NoTurnForWriters);
                    OutGot::Room(self.ring().piece(self.written, self.free()))
                }
            },
            OutWant::ToSend
                if self.queued() > 0 && !(self.hung_up && wrong!(ClosesBeforeTheBytes)) =>
            {
                let from = if wrong!(SendsFromTheStart) {
                    0
                } else {
                    self.taken
                };
                let slot = must(self.slot.take(), "`ready` said so");
                OutGot::ToSend(slot, self.ring(), from)
            }
            OutWant::ToSend => {
                self.over = true;
                let unknown = matches!(self.host, HostEnd::Refused(_));
                OutGot::Over(self.control.take_if(|_| !unknown || wrong!(CloseUnknown)))
            }
            OutWant::Taken(_) => OutGot::Taken,
        }
    }
}
impl<S: Sys> Observer<Outgoing<S>> for Channel<S> {
    type Ref = Ref<Self>;
    fn granted(this: &Ref<Self>, at: &mut At<'_, Drain>, got: OutGot) {
        let stream = this.id;
        match got {
            OutGot::ToSend(slot, ring, first) => {
                let send = Request::Send {
                    stream,
                    ring,
                    first,
                };
                Channel::start(this, at, Half::Send, slot, send);
                if !wrong!(StreamSendsOnce) {
                    Channel::wait_to_send(this, at)
                }
            }
            OutGot::Over(Some(slot)) => {
                Channel::start(this, at, Half::Control, slot, Request::Close { stream })
            }
            OutGot::Over(None) => {}
            OutGot::Room(_) | OutGot::Broken(_) | OutGot::Taken => stop(ANOTHER),
        }
    }
}

struct Incoming<S: Sys> {
    /// Here while no `Recv` is out.
    slot: Option<OwnedSlot>,
    buffer: PhantomData<Buffer<S>>,
}
#[derive(Clone, Copy, Debug)]
enum InWant {
    /// A reader, and nobody else is copying out.
    Bytes,
    /// The channel itself: there is room, and the slot is here.
    ToReceive,
}
enum InGot {
    Bytes(Span),
    ToReceive(OwnedSlot, Span),
}
#[expect(clippy::todo, reason = "slice 3: standard input")]
impl<S: Sys> State for Incoming<S> {
    type Want = InWant;
    type Got = InGot;
    const NAME: &'static str = "a stream's input";
    fn ready(&self, want: &InWant) -> bool {
        todo!("slice 3: standard input")
    }
    fn take(&mut self, want: &InWant) -> InGot {
        todo!("slice 3: standard input")
    }
}
#[expect(clippy::todo, reason = "slice 3: standard input")]
impl<S: Sys> Observer<Incoming<S>> for Channel<S> {
    type Ref = Ref<Self>;
    fn granted(this: &Ref<Self>, at: &mut At<'_, Drain>, got: InGot) {
        todo!("slice 3: standard input")
    }
}
