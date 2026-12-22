//! Linux file descriptors, checked once at the syscall door.

/// A non-negative Linux file descriptor.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Fd(u32);

impl Fd {
    pub const STDIN: Fd = Fd(0);
    pub const STDOUT: Fd = Fd(1);
    pub const STDERR: Fd = Fd(2);

    /// Converts a raw syscall argument into an [`Fd`].
    ///
    /// Linux reads the low 32 bits as a signed C `int`; negative values return `None`.
    pub const fn new(raw: u64) -> Option<Fd> {
        let [b0, b1, b2, b3, ..] = raw.to_le_bytes();
        let low = u32::from_le_bytes([b0, b1, b2, b3]);
        if low > i32::MAX as u32 {
            return None;
        }
        Some(Fd(low))
    }

    pub const fn get(self) -> u32 {
        self.0
    }
}
