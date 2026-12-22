use carrick_wire::Racy;
use std::{cell::UnsafeCell, ptr::NonNull};
#[repr(align(8))]
pub struct Shared(UnsafeCell<[u8; 64]>);
// SAFETY: only reached through `Racy`.
unsafe impl Sync for Shared {}
impl Shared {
    pub const fn new() -> Shared { Shared(UnsafeCell::new([0; 64])) }
    pub fn racy(&self) -> Racy<'_> {
        // SAFETY: it lives as long, and nobody has a reference to its bytes.
        unsafe { Racy::new(NonNull::new(self.0.get().cast()).unwrap(), 64) }
    }
}
/// Both at once, several times.
pub fn both(a: impl Fn(Racy<'_>) + Sync, b: impl Fn(Racy<'_>) + Sync) {
    let m = Shared::new();
    std::thread::scope(|s| {
        s.spawn(|| (0..20).for_each(|_| a(m.racy())));
        (0..20).for_each(|_| b(m.racy()));
    });
}
