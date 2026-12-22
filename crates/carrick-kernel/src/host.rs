//! Requests to the host (SLOT).
use crate::Stream;
use carrick_mem::{Ref, Sys};
use carrick_sync::{At, Drain};
use carrick_wire::{Request, SlotId};
use core::marker::PhantomData;

/// The right to use one slot. Its owner keeps it for life, so nothing ever waits for a slot. It is
/// away while a request is out.
pub struct OwnedSlot(SlotId);

/// Who gets the reply. No thread is ever in here.
pub enum InFlight<S: Sys> {
    Stream { stream: Ref<Stream<S>>, half: Half },
    Command { held: Held },
    Report,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Half {
    Receive,
    Send,
    Control,
}
/// Memory that the host may write until it answers.
pub struct Held(PhantomData<[u8]>);

/// One CPU's way to the host. No interrupt handler touches it.
pub struct HostPort<S: Sys> {
    in_flight: PhantomData<InFlight<S>>,
    cpu: PhantomData<*mut ()>,
}
impl<S: Sys> HostPort<S> {
    /// The host learns of it at the next `ring`, which every drain point ends with.
    pub fn start(&self, slot: OwnedSlot, request: Request, owner: InFlight<S>) {
        todo!()
    }
    /// One doorbell for everything started since the last.
    pub fn ring(&self) {
        todo!()
    }
    /// Hands each reply to its owner. False if there was none.
    pub(crate) fn drain(&self, at: &mut At<'_, Drain>) -> bool {
        todo!()
    }
}
