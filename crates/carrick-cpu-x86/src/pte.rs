//! One page-table entry: 4 KiB pages, four levels.
use carrick_arch::{Entry, Frame, PAGE, PteFormat, Rights};
use carrick_wire::wrong;

pub(crate) const PRESENT: u64 = 1;
pub(crate) const WRITE: u64 = 1 << 1;
pub(crate) const USER: u64 = 1 << 2;
/// The CPU would set these two itself, with a locked write to the table.
pub(crate) const ACCESSED: u64 = 1 << 5;
pub(crate) const DIRTY: u64 = 1 << 6;
/// A CPU keeps such an entry when it loads another table. No page of a program has it.
pub(crate) const GLOBAL: u64 = 1 << 8;
pub(crate) const NO_EXECUTE: u64 = 1 << 63;
/// One of the bits that the CPU leaves to the kernel. It tells a page from a table, which look the
/// same to the CPU.
const PAGE_ENTRY: u64 = 1 << 9;
pub(crate) const ADDRESS: u64 = 0x000f_ffff_ffff_f000;

/// How this CPU writes an [`Entry`].
pub struct Pte;
impl PteFormat for Pte {
    fn encode(entry: Entry) -> u64 {
        match entry {
            Entry::Absent => 0,
            // Every level must allow a write. The page's own entry decides.
            Entry::Table(frame) => frame.start().0 | PRESENT | WRITE | USER | ACCESSED,
            Entry::Page(frame, rights) => {
                let write = if rights.write { WRITE } else { 0 };
                let execute = if rights.execute { 0 } else { NO_EXECUTE };
                let page = PRESENT | USER | ACCESSED | DIRTY | PAGE_ENTRY;
                let stays = if wrong!(AProgramsPagesAreGlobal) {
                    GLOBAL
                } else {
                    0
                };
                frame.start().0 | page | write | execute | stays
            }
        }
    }
    fn decode(raw: u64) -> Entry {
        let frame = Frame((raw & ADDRESS) / PAGE as u64);
        if raw & PRESENT == 0 {
            Entry::Absent
        } else if raw & PAGE_ENTRY == 0 {
            Entry::Table(frame)
        } else {
            let write = raw & WRITE != 0;
            let execute = raw & NO_EXECUTE == 0;
            Entry::Page(frame, Rights { write, execute })
        }
    }
}
