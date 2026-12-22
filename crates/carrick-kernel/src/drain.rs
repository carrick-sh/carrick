//! A CPU's loose ends.
use crate::ThisCpu;
use carrick_mem::Sys;
use carrick_sync::{At, Drain};

/// Replies, granted objects, dead objects and the doorbell, until all are empty. Called before user
/// mode, before every switch away, when idle, and in `breathe`.
pub(crate) fn drain<S: Sys>(cpu: &ThisCpu<S>, at: &mut At<'_, Drain>) {
    todo!()
}
