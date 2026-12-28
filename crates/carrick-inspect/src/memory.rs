//! Where the bytes come from.
use carrick_machine::Gpa;
use carrick_wire::Racy;

/// A machine's memory. It may change while somebody reads it, so two reads needn't fit together.
pub trait Memory {
    /// Fills `into` with what lies there, all of it or nothing.
    fn read(&self, at: Gpa, into: &Racy<'_>) -> Result<(), NotRead>;
}
/// Why nobody can say what is there.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NotRead {
    /// The machine has no memory there, or not that much.
    NoMemory,
    /// The machine has some, and whoever kept a copy of it left this out.
    NotKept,
}
