//! The one thread that belongs to no program. It takes the embedder's commands.
use crate::Kernel;
use carrick_mem::Sys;
use carrick_sync::{At, Current, Top};

/// It never waits for a file or a program, so a stuck load can still be killed.
pub(crate) fn control<S: Sys>(
    at: &mut At<'_, Top>,
    me: &Current<'_, S>,
    kernel: &'static Kernel<S>,
) {
    todo!("T6: commands")
}
