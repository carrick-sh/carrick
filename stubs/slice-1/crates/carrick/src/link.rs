//! The host's end of the slot table.
use crate::backend::Vm;
use carrick_machine::{Bell, CpuId, GuestRam};
use carrick_wire::{BadSlot, BootRecord, Record, Reply, SlotId, Span};
use std::sync::{Arc, OnceLock, Weak, atomic::AtomicU64};

pub(crate) struct Link {
    /// Weak, because the machine has the bell. Set once it exists, before any CPU runs.
    vm: OnceLock<(Weak<dyn Vm>, BootRecord)>,
    bells: AtomicU64,
}
impl Bell for Link {
    fn ring(&self, cpu: CpuId) {
        todo!()
    }
}
impl Link {
    /// The first one wins. Kicks every CPU, so nothing more runs in the guest.
    pub(crate) fn broken(&self, why: String) {
        todo!()
    }
}
/// The duty to answer one slot. Dropped, it answers `Unanswered`.
pub(crate) struct ReplyTo {
    link: Arc<Link>,
    cpu: CpuId,
    slot: SlotId,
}
impl ReplyTo {
    pub(crate) fn send(self, reply: Reply) {
        todo!()
    }
}
impl Drop for ReplyTo {
    fn drop(&mut self) {
        todo!()
    }
}
/// A request's bytes in guest RAM, checked once.
pub(crate) struct GuestBuf {
    ram: Arc<GuestRam>,
    span: Span,
}
impl GuestBuf {
    pub(crate) fn new(ram: Arc<GuestRam>, span: Span) -> Result<GuestBuf, BadSlot> {
        todo!()
    }
    pub(crate) fn len(&self) -> usize {
        todo!()
    }
    /// The host's own `write`, from guest RAM. How much it took.
    pub(crate) fn write_to(&self, skip: usize, to: std::os::fd::BorrowedFd<'_>) -> std::io::Result<usize> {
        todo!()
    }
    /// For captured output.
    pub(crate) fn append_to(&self, to: &mut Vec<u8>) {
        todo!()
    }
    /// A command and its payload. `false` if it doesn't fit.
    pub(crate) fn fill<T: Record>(&self, head: &T, rest: &[u8]) -> bool {
        todo!()
    }
}
