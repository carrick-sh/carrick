//! Requests to the host (SLOT), and what an allocation finds through its CPU.
#![expect(
    clippy::disallowed_types,
    reason = "whoever takes a reply is alone with its slot"
)]
use crate::Stream;
use carrick_arch::CpuId;
use carrick_mem::{Memory, Ref, Sys};
use carrick_sync::{At, Drain, SpinLock};
use carrick_wire::{Request, SLOTS, SlotId, SlotTable, TraceRing};
use core::{marker::PhantomData, ptr::NonNull, sync::atomic::AtomicU64};

/// What is there before the kernel. An allocation needs all of it, so none of it needs an allocation.
/// It's the same on every CPU, and stays for as long as the machine runs.
pub struct Ground<S: Sys> {
    pub memory: &'static Memory<S>,
    /// The one lock under every spinlock.
    pub lock: &'static SpinLock<S>,
    pub requests: &'static Requests<S>,
    /// The first CPU's. The others' follow it, one for each CPU.
    pub rings: NonNull<TraceRing>,
}
impl<S: Sys> Clone for Ground<S> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<S: Sys> Copy for Ground<S> {}

/// Who owns each slot that is out. Zero is nobody, so fresh RAM will do.
pub struct Owners([AtomicU64; SLOTS]);

/// All that is out, whichever CPU sent it.
pub struct Requests<S: Sys> {
    table: &'static SlotTable,
    owners: &'static Owners,
    owner: PhantomData<InFlight<S>>,
}
impl<S: Sys> Requests<S> {
    /// It can't allocate: there is no memory yet.
    pub fn new(table: &'static SlotTable, owners: &'static Owners) -> Requests<S> {
        Requests {
            table,
            owners,
            owner: PhantomData,
        }
    }
}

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
    requests: &'static Requests<S>,
    id: CpuId,
    /// It stays on its CPU.
    here: PhantomData<*mut ()>,
}
impl<S: Sys> HostPort<S> {
    pub fn new(requests: &'static Requests<S>, cpu: CpuId) -> HostPort<S> {
        HostPort {
            requests,
            id: cpu,
            here: PhantomData,
        }
    }
    /// The host learns of it at the next `ring`, which every drain point ends with.
    pub fn start(&self, slot: OwnedSlot, request: Request, owner: InFlight<S>) {
        todo!("T6: requests")
    }
    /// One doorbell for everything started since the last. Nothing can be, before T6.
    pub fn ring(&self) {}
    /// Hands each reply to its owner. False if there was none. Nothing can be out, before T6.
    pub(crate) fn drain(&self, at: &mut At<'_, Drain>) -> bool {
        false
    }
}
