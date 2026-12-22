//! The guest end of a host byte stream. The host moves the bytes; whether there are any to read is
//! known here.
use crate::{Half, OwnedSlot, Requests};
use carrick_mem::{AccessError, Counted, NoMemory, Pooled, Ref, Sys, Transfer};
use carrick_sync::{
    At, Current, Drain, Ended, Gate, Law, Level, Locked, MayWaitForever, Node, ObjectL, Observer,
    State, Top, Until,
};
use carrick_wire::{HostError, Offer, Reply, Span, StreamId};
use core::marker::PhantomData;

/// A program's end of a stream. When the last one goes, the channel is closed.
pub struct Stream<S: Sys> {
    channel: Ref<Channel<S>>,
}
/// The kernel's end. It waits, as an object, for bytes to send and for room to receive into. An object
/// that waits at its own gate never ends by itself, so [`Stream`] tells it when nobody is left.
pub struct Channel<S: Sys> {
    id: StreamId,
    /// For `Open` and `Close`. Here while neither is out.
    control: Locked<Control, ObjectL, S>,
    out: Gate<Outgoing<S>, ObjectL, S>,
    incoming: Gate<Incoming<S>, ObjectL, S>,
    sending: Node<Outgoing<S>, ObjectL, S>,
    receiving: Node<Incoming<S>, ObjectL, S>,
}
struct Control {
    slot: Option<OwnedSlot>,
    closing: bool,
}
impl Law for Control {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<S: Sys> Pooled for Channel<S> {
    /// `Close` has been answered, so its id and its slots are free.
    fn last(&mut self, at: &mut At<'_, Drain>) {
        todo!()
    }
}
impl<S: Sys> Channel<S> {
    /// Nobody will write or read any more. What is queued still goes out, and then `Close`.
    fn hang_up(this: &Ref<Self>, at: &mut At<'_, Drain>) {
        todo!()
    }
    /// The host has answered.
    pub(crate) fn answered(this: &Ref<Self>, at: &mut At<'_, Drain>, half: Half, slot: OwnedSlot, reply: Reply) {
        todo!()
    }
}
impl<S: Sys> Pooled for Stream<S> {
    fn last(&mut self, at: &mut At<'_, Drain>) {
        Channel::hang_up(&self.channel, at)
    }
}
impl<S: Sys> Stream<S> {
    /// It may be written at once. Nothing else goes out before the host has answered the `Open`.
    pub(crate) fn open(
        at: &mut At<'_, Top>,
        requests: &'static Requests<S>,
        offer: Offer,
    ) -> Result<Ref<Stream<S>>, NoMemory> {
        todo!()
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
    /// not have them yet.
    pub fn write<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        from: &mut Transfer<'_, S>,
        until: Until,
    ) -> Result<usize, StreamEnd> {
        todo!()
    }
    /// Waits for bytes. 0 is the end of the stream.
    pub fn read<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        to: &mut Transfer<'_, S>,
        until: Until,
    ) -> Result<usize, StreamEnd> {
        todo!()
    }
}

/// Why a stream call moved nothing.
#[derive(Debug)]
pub enum StreamEnd {
    Ended(Ended),
    /// The program's buffer isn't there.
    Fault,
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
        }
    }
}

pub(crate) struct Outgoing<S: Sys> {
    /// Here while no `Send` is out.
    slot: Option<OwnedSlot>,
    buffer: PhantomData<Counted<S>>,
}
#[derive(Clone, Copy, Debug)]
pub(crate) enum OutWant {
    /// A writer, and nobody else is copying in.
    Room,
    /// The channel itself: there are bytes, and the slot is here.
    ToSend,
    /// A job: the host has the first n bytes that were ever written, or will never have them.
    Taken(u64),
}
pub(crate) enum OutGot {
    Room(Span),
    ToSend(OwnedSlot, Span),
    Taken,
}
impl<S: Sys> State for Outgoing<S> {
    type Want = OutWant;
    type Got = OutGot;
    const NAME: &'static str = "a stream's output";
    fn ready(&self, want: &OutWant) -> bool {
        todo!()
    }
    fn take(&mut self, want: &OutWant) -> OutGot {
        todo!()
    }
}
impl<S: Sys> Observer<Outgoing<S>> for Channel<S> {
    type Ref = Ref<Self>;
    fn granted(this: &Ref<Self>, at: &mut At<'_, Drain>, got: OutGot) {
        todo!()
    }
}

struct Incoming<S: Sys> {
    /// Here while no `Recv` is out.
    slot: Option<OwnedSlot>,
    buffer: PhantomData<Counted<S>>,
}
#[derive(Clone, Copy, Debug)]
enum InWant {
    /// A reader, and nobody else is copying out.
    Bytes,
    /// The stream itself: there is room, and the slot is here.
    ToReceive,
}
enum InGot {
    Bytes(Span),
    ToReceive(OwnedSlot, Span),
}
impl<S: Sys> State for Incoming<S> {
    type Want = InWant;
    type Got = InGot;
    const NAME: &'static str = "a stream's input";
    fn ready(&self, want: &InWant) -> bool {
        todo!()
    }
    fn take(&mut self, want: &InWant) -> InGot {
        todo!()
    }
}
impl<S: Sys> Observer<Incoming<S>> for Channel<S> {
    type Ref = Ref<Self>;
    fn granted(this: &Ref<Self>, at: &mut At<'_, Drain>, got: InGot) {
        todo!()
    }
}
