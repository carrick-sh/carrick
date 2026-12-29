//! Where the bytes come from.
use carrick_machine::Gpa;
use carrick_wire::Racy;

/// A machine's memory. It may change while somebody reads it.
///
/// Eight bytes that are aligned to eight in the guest, and in `into` too, arrive together: as the guest had them at one moment. Nothing else is
/// promised. Two such words needn't fit together, in one read or in two, and neither need the bytes of any other number. Whoever wants to know
/// that nothing has changed meanwhile has to look at something in there that would show it.
pub trait Memory {
    /// Fills `into` with what lies there. If that fails, `into` may have anything in it.
    fn read(&self, at: Gpa, into: &Racy<'_>) -> Result<(), NotRead>;
}
/// Why nobody can say what is there.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NotRead {
    /// The machine has no memory there, or not that much.
    NoMemory,
    /// The machine has some, and whoever kept a copy of it left this out.
    NotKept,
    /// Whoever kept it has it, and it's damaged.
    Broken,
}
