//! What a page table means to a fake CPU.
#![expect(clippy::todo, reason = "1.1c: page tables and user programs")]
use carrick_arch::*;

pub struct FakePte;
impl PteFormat for FakePte {
    fn encode(_: Entry) -> u64 {
        todo!("1.1c: page tables")
    }
    fn decode(_: u64) -> Entry {
        todo!("1.1c: page tables")
    }
}
pub struct FakeRoot(());
pub struct FakeFlush(());
impl Flush for FakeFlush {
    fn wait(self) {
        todo!("1.1c: flushes")
    }
}

/// # Safety
/// As [`Arch::new_root`].
pub unsafe fn new_root(_: Frame) -> FakeRoot {
    todo!("1.1c: page tables")
}
/// # Safety
/// As [`Arch::activate`].
pub unsafe fn activate(_: &FakeRoot) {
    todo!("1.1c: page tables")
}
pub fn activate_kernel() {
    todo!("1.1c: page tables")
}
pub fn flush(_: &FakeRoot, _: VaRange) -> FakeFlush {
    todo!("1.1c: flushes")
}
pub fn publish_entries() {
    todo!("1.1c: page tables")
}
pub fn publish_code(_: Frame) {
    todo!("1.1c: user programs")
}
/// # Safety
/// As [`Arch::read_user`].
pub unsafe fn read_user(_: *mut u8, _: UserVa, _: usize) -> usize {
    todo!("1.1c: user copies")
}
/// # Safety
/// As [`Arch::write_user`].
pub unsafe fn write_user(_: UserVa, _: *const u8, _: usize) -> usize {
    todo!("1.1c: user copies")
}
pub fn user_u32(_: UserVa, _: UserOp) -> Result<u32, Refused> {
    todo!("1.1c: user copies")
}
