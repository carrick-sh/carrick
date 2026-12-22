//! Requests to the host (SLOT).
#![expect(clippy::disallowed_types, reason = "an owner's place belongs to one CPU, and the ring orders the rest")]
use crate::{Channel, Finding, StallReport, Stream};
use carrick_mem::{Pool, Ref, Sys};
use carrick_sync::{At, Drain, HeapL, Law, Level, Locked};
use carrick_wire::{Atomics, CpuId, Request, SLOTS, SlotId, SlotTable, StreamId};
use core::{cell::Cell, marker::PhantomData, sync::atomic::AtomicU64};

/// The right to use one slot. Its owner keeps it for life, so nothing ever waits for a slot. It is
/// away while a request is out.
pub struct OwnedSlot(SlotId);

/// Who gets the reply. No thread is ever in here.
pub enum InFlight<S: Sys> {
    Channel { channel: Ref<Channel<S>>, half: Half },
    Command,
    Report,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Half {
    Receive,
    Send,
    Control,
}

/// What the machine's requests share. Slots 0 and 1 are the control thread's. Stream n has the three
/// from 2 + 3n on, in [`Half`]'s order. Making one needs no memory, because it is there before memory is.
pub struct Requests<S: Sys> {
    table: &'static SlotTable,
    /// Who owns each slot that is out. Only the CPU that started a request touches its place, until
    /// the reply has been taken there.
    owners: &'static Owners,
    ids: Locked<FreeIds, HeapL, S>,
    pub(crate) streams: Pool<Stream<S>>,
    pub(crate) channels: Pool<Channel<S>>,
}
/// Zero is nobody.
#[repr(transparent)]
pub struct Owners([AtomicU64; SLOTS]);
// SAFETY: it is all atomics.
unsafe impl Atomics for Owners {}
struct FreeIds {
    never_used: StreamId,
}
impl Law for FreeIds {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<S: Sys> Requests<S> {
    pub fn new(table: &'static SlotTable, owners: &'static Owners) -> Requests<S> {
        Requests {
            table,
            owners,
            ids: Locked::new(FreeIds { never_used: StreamId(0) }),
            streams: Pool::new::<S>(),
            channels: Pool::new::<S>(),
        }
    }
    /// Looks at every channel's nodes, and says how many there were.
    pub(crate) fn audit(&self, at: &mut At<'_, Drain>, out: &mut StallReport) -> Result<isize, Finding> {
        todo!()
    }
}

/// One CPU's way to the host. No interrupt handler touches it.
pub struct HostPort<S: Sys> {
    requests: &'static Requests<S>,
    cpu: CpuId,
    /// The host may have stopped looking since the last doorbell.
    must_ring: Cell<bool>,
    here: PhantomData<*mut ()>,
}
impl<S: Sys> HostPort<S> {
    pub fn new(requests: &'static Requests<S>, cpu: CpuId) -> HostPort<S> {
        HostPort { requests, cpu, must_ring: Cell::new(false), here: PhantomData }
    }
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
