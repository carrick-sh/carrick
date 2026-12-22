//! The one thread that belongs to no program. It takes the embedder's commands.
use crate::{Kernel, Real};
use carrick_arch::Arch;
use carrick_mem::Sys;
use carrick_sync::{At, Current, Top};

/// It never waits for a file or a program, so a stuck load can still be killed.
pub(crate) fn control<A: Arch>(
    at: &mut At<'_, Top>,
    me: &Current<'_, Real<A>>,
    kernel: &'static Kernel<Real<A>>,
) -> ! {
    todo!()
}
