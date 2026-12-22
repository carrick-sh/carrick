//! The one thread that belongs to no program. It takes the embedder's commands.
use crate::Cx;
use carrick_mem::Sys;

/// It never waits for a file or a program, so a stuck load can still be killed.
pub(crate) fn control<S: Sys>(cx: &mut Cx<'_, S>) -> ! {
    todo!()
}
