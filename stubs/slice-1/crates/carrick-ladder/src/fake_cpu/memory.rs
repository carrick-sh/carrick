//! Page tables, translations and user copies.
use carrick_arch::*;

/// Bit 0: there is something. Bit 1: a table. Bit 2: may write. Bit 3: may run. The frame's number starts
/// at bit 12.
pub struct FakePte;
impl PteFormat for FakePte {
    fn encode(entry: Entry) -> u64 {
        match entry {
            Entry::Absent => 0,
            Entry::Table(frame) => frame.0 << 12 | 0b11,
            Entry::Page(frame, r) => frame.0 << 12 | u64::from(r.execute) << 3 | u64::from(r.write) << 2 | 1,
        }
    }
    fn decode(raw: u64) -> Entry {
        let frame = Frame(raw >> 12);
        match raw & 0b11 {
            0b01 => Entry::Page(frame, Rights { write: raw & 4 != 0, execute: raw & 8 != 0 }),
            0b11 => Entry::Table(frame),
            _ => Entry::Absent,
        }
    }
}
pub struct FakeRoot(Frame);
impl FakeRoot {
    pub(super) fn new(table: Frame) -> FakeRoot {
        FakeRoot(table)
    }
}
/// Every CPU keeps what it has translated until this has been waited for.
pub struct FakeFlush(());
impl Flush for FakeFlush {
    fn wait(self) {
        todo!()
    }
}
