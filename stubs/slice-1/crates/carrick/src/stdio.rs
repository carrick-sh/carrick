//! Where a program's output goes.
/// Standard output or standard error. Standard input comes in slice 3.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stdio {
    /// Thrown away.
    Null,
    /// Kept, for [`Running::wait_with_output`](crate::Running::wait_with_output).
    Captured,
    /// The caller reads it, from [`Running::take_stdout`](crate::Running::take_stdout).
    Piped,
    /// This process's own. The descriptor is only lent, so its flags stay as they are.
    Inherit,
}
