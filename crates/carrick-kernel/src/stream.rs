//! The guest end of a host byte stream. The host moves the bytes; whether there are any to read is
//! known here.
use crate::OwnedSlot;
use carrick_mem::{AccessError, Counted, Pooled, Ref, Sys, Transfer};
use carrick_sync::{
    At, Current, Drain, Ended, Gate, MayWaitForever, Node, ObjectL, Observer, State, Until,
};
use carrick_wire::{HostError, Span, StreamId};
use core::marker::PhantomData;

/// It waits, as an object, for bytes to send and for room to receive into.
pub struct Stream<S: Sys> {
    id: StreamId,
    out: Gate<Outgoing<S>, ObjectL, S>,
    incoming: Gate<Incoming<S>, ObjectL, S>,
    sending: Node<Outgoing<S>, ObjectL, S>,
    receiving: Node<Incoming<S>, ObjectL, S>,
}
impl<S: Sys> Pooled for Stream<S> {
    /// The host closes its end once it has taken what is queued.
    fn last(&mut self, at: &mut At<'_, Drain>) {
        todo!()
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

struct Outgoing<S: Sys> {
    /// Here while no `Send` is out.
    slot: Option<OwnedSlot>,
    buffer: PhantomData<Counted<S>>,
}
#[derive(Clone, Copy, Debug)]
enum OutWant {
    /// A writer, and nobody else is copying in.
    Room,
    /// The stream itself: there are bytes, and the slot is here.
    ToSend,
}
enum OutGot {
    Room(Span),
    ToSend(OwnedSlot, Span),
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
impl<S: Sys> Observer<Outgoing<S>> for Stream<S> {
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
impl<S: Sys> Observer<Incoming<S>> for Stream<S> {
    type Ref = Ref<Self>;
    fn granted(this: &Ref<Self>, at: &mut At<'_, Drain>, got: InGot) {
        todo!()
    }
}
