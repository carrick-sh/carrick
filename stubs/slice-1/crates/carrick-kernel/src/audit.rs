//! Looks at every waiter while all CPUs are idle, and names what should have run.
use crate::AllIdle;
use carrick_mem::Sys;

/// A law that doesn't hold, in words for the report.
#[derive(Clone, Copy, Debug)]
pub struct Finding(pub &'static str);

/// Text for whoever has to explain why nothing moves.
pub struct StallReport {
    text: core::marker::PhantomData<[u8]>,
}
impl core::fmt::Write for StallReport {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        todo!()
    }
}

pub(crate) fn audit<S: Sys>(idle: &mut AllIdle<'_, S>) -> Result<(), Finding> {
    todo!()
}
