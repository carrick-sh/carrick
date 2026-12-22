//! Every CPU exists before the first one runs, and none goes away until all have stopped.
use crate::{Backend, CpuCount, CpuError, CpuId, EntryState, Stop};
use std::{marker::PhantomData, sync::Arc};

pub struct Roster {
    cpus: CpuCount,
}
impl Roster {
    /// Give each seat to one thread.
    pub fn new(n: CpuCount) -> (Arc<Roster>, Vec<Seat>) {
        todo!()
    }
    /// Waits for every CPU. Fails if any of them did.
    pub fn all_bound(&self) -> Result<Sealed, StartAborted> {
        todo!()
    }
    pub fn abort(&self, id: CpuId, why: CpuError) {
        todo!()
    }
    /// Waits until every CPU has stopped for good.
    pub fn all_left(&self, s: Sealed) {
        todo!()
    }
}

/// The right to make one CPU. `bind` uses it up, so no CPU is made twice.
#[derive(Debug)]
pub struct Seat {
    id: CpuId,
}
impl Seat {
    pub fn id(&self) -> CpuId {
        self.id
    }
    /// This thread runs the CPU from now on.
    pub fn sit(self) -> Seated {
        Seated {
            id: self.id,
            here: PhantomData,
        }
    }
}
/// Which CPU this thread runs. It can't be sent or shared.
#[derive(Debug)]
pub struct Seated {
    id: CpuId,
    here: PhantomData<*mut ()>,
}
impl Seated {
    pub fn id(&self) -> CpuId {
        self.id
    }
}

/// Proof that every CPU is bound, and that no more will come.
#[derive(Debug)]
pub struct Sealed(());

/// Another CPU couldn't be made. [`Roster::abort`] has the reason.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StartAborted;

/// What a CPU's thread does after a stop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Next {
    Again,
    Leave,
}

/// A CPU thread's whole life. `on_stop` decides everything.
pub fn run_cpu<B: Backend>(
    vm: Arc<B>,
    roster: Arc<Roster>,
    seat: Seat,
    entry: &EntryState,
    on_stop: &dyn Fn(CpuId, Stop) -> Next,
) {
    todo!()
}
