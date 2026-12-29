//! A machine that runs.
use carrick_inspect::{Memory, NotRead};
use carrick_machine::{Gpa, GuestRam};
use carrick_wire::Racy;

/// A running machine's memory. Its CPUs go on writing to it.
#[derive(Clone, Copy)]
pub struct Running<'a>(pub &'a GuestRam);
impl Memory for Running<'_> {
    fn read(&self, at: Gpa, into: &Racy<'_>) -> Result<(), NotRead> {
        let there = self.0.bytes(at, into.len() as u64);
        there.map_err(|_| NotRead::NoMemory)?.move_to(into);
        Ok(())
    }
}
