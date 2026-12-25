//! One page-table entry: 4 KiB pages, four levels.
use carrick_arch::{Entry, Frame, PAGE, PteFormat, Rights};
use carrick_wire::wrong;

/// Valid, and at this size of page the same for a table and for a page.
pub(crate) const VALID: u64 = 3;
pub(crate) const USER: u64 = 1 << 6;
pub(crate) const READ_ONLY: u64 = 1 << 7;
/// Kept coherent between CPUs.
pub(crate) const SHARED: u64 = 3 << 8;
/// Without it the first use faults. Nobody asks the hardware to set it.
pub(crate) const ACCESSED: u64 = 1 << 10;
/// Belongs to one address-space id.
pub(crate) const NOT_GLOBAL: u64 = 1 << 11;
pub(crate) const NO_KERNEL_EXECUTE: u64 = 1 << 53;
pub(crate) const NO_USER_EXECUTE: u64 = 1 << 54;
pub(crate) const ADDRESS: u64 = 0x0000_ffff_ffff_f000;

/// How this CPU writes an [`Entry`].
pub struct Pte;
impl PteFormat for Pte {
    fn encode(entry: Entry) -> u64 {
        match entry {
            Entry::Absent => 0,
            Entry::Table(frame) => frame.start().0 | VALID,
            Entry::Page(frame, rights) => {
                let write = if rights.write { 0 } else { READ_ONLY };
                let execute = if rights.execute { 0 } else { NO_USER_EXECUTE };
                let page = VALID | USER | SHARED | ACCESSED | NO_KERNEL_EXECUTE;
                let goes = if wrong!(AProgramsPagesAreGlobal) {
                    0
                } else {
                    NOT_GLOBAL
                };
                frame.start().0 | page | write | execute | goes
            }
        }
    }
    fn decode(raw: u64) -> Entry {
        let frame = Frame((raw & ADDRESS) / PAGE as u64);
        if raw & VALID != VALID {
            Entry::Absent
        } else if raw & ACCESSED == 0 {
            // The hardware ignores this bit in a table's entry, and every page has it.
            Entry::Table(frame)
        } else {
            let write = raw & READ_ONLY == 0;
            let execute = raw & NO_USER_EXECUTE == 0;
            Entry::Page(frame, Rights { write, execute })
        }
    }
}
