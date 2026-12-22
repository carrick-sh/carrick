//! Guest memory, and the image files beside it.
use crate::{CreateError, Gpa, MapError};
use carrick_wire::Racy;
use std::{fs::File, ptr::NonNull};

/// The whole of guest RAM: one mapping, aligned to 2 MiB, which a forked child doesn't inherit. It
/// never moves while this exists.
pub struct GuestRam {
    host: NonNull<u8>,
    base: Gpa,
    len: u64,
}
// SAFETY: a plain mapping, which it owns. All access goes through `Racy`.
unsafe impl Send for GuestRam {}
// SAFETY: as above.
unsafe impl Sync for GuestRam {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutsideRam;

impl GuestRam {
    pub fn new(base: Gpa, len: u64) -> Result<GuestRam, CreateError> {
        todo!()
    }
    /// For the hypervisor. Whoever hands it over keeps the `GuestRam` for as long.
    pub fn mapping(&self) -> (NonNull<u8>, u64) {
        (self.host, self.len)
    }
    pub fn base(&self) -> Gpa {
        self.base
    }
    pub fn len(&self) -> u64 {
        self.len
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    /// One check, and the answer can't go stale.
    pub fn bytes(&self, at: Gpa, len: u64) -> Result<Racy<'_>, OutsideRam> {
        todo!()
    }
    /// Call it after every write, because a soft CPU may have translated what was there.
    pub fn wrote(&self, at: Gpa, len: u64) {
        todo!()
    }
}

/// A packed image, mapped read-only in this process and padded to 2 MiB.
pub struct ImageFile {
    host: NonNull<u8>,
    len: u64,
}
// SAFETY: a read-only mapping, which it owns.
unsafe impl Send for ImageFile {}
// SAFETY: as above.
unsafe impl Sync for ImageFile {}
impl ImageFile {
    pub fn open(file: File) -> Result<ImageFile, MapError> {
        todo!()
    }
    /// For the hypervisor. Whoever hands it over keeps the `ImageFile` for as long.
    pub fn mapping(&self) -> (NonNull<u8>, u64) {
        (self.host, self.len)
    }
}
