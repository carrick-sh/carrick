//! Guest-virtual addresses. One means something only together with the tables that it goes through, so here it always has them with it.
//!
//! The layouts are those of Intel's manual, volume 3, 4-level paging, and of Arm's architecture manual, VMSAv8-64 with 4 KiB pages and 48-bit
//! addresses.
use crate::{Memory, NotRead};
use carrick_machine::{Gpa, KernelVa, Machine};
use carrick_wire::{Racy, Record, received, wrong};

/// The smallest page, on both CPUs.
const PAGE: u64 = 4096;
/// Bare: how many bits of an address one level looks at.
const LEVEL_BITS: u32 = 9;
/// Bare: how many bits of an address lie inside of the smallest page.
const PAGE_BITS: u32 = 12;

/// How a CPU's page tables are laid out.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Paging {
    /// x86-64 with four levels.
    X86,
    /// arm64 with four levels and pages of 4 KiB.
    Arm64,
}
impl Paging {
    /// `None` for a CPU whose tables this crate can't read.
    pub fn of(machine: Machine) -> Option<Paging> {
        match machine {
            Machine::X86_64 => Some(Paging::X86),
            Machine::AARCH64 => Some(Paging::Arm64),
            _ => None,
        }
    }
    /// The bits that no table looks at must be all alike. On x86-64 the highest one that a table looks at must be like them too.
    fn is_address(self, at: u64) -> bool {
        let unused = match self {
            Paging::X86 => 17,
            Paging::Arm64 => 16,
        };
        at.leading_zeros() >= unused || at.leading_ones() >= unused
    }
    fn is_there(self, Entry(entry): Entry) -> bool {
        match self {
            Paging::X86 | Paging::Arm64 => entry & 1 != 0,
        }
    }
    /// Whether it is a page, and not another table. `left` is how many levels are below it.
    fn is_page(self, Entry(entry): Entry, left: u32) -> bool {
        match (self, left) {
            (_, 0) => true,
            (Paging::X86, _) => entry & (1 << 7) != 0,
            (Paging::Arm64, _) => entry & (1 << 1) == 0,
        }
    }
    /// Whether a page may be there at all: 4 KiB, 2 MiB or 1 GiB.
    fn may_be_page(self, entry: Entry, left: u32) -> bool {
        match (self, left) {
            // On arm64 the last level has bit 1 set, or it is no page.
            (Paging::Arm64, 0) => entry.0 & (1 << 1) != 0,
            (Paging::X86, 0) => true,
            _ => left <= 2,
        }
    }
    fn leads_to(self, Entry(entry): Entry) -> u64 {
        match self {
            Paging::X86 => entry & 0x000f_ffff_ffff_f000,
            Paging::Arm64 => entry & 0x0000_ffff_ffff_f000,
        }
    }
}
/// One entry of a table, as the CPU reads it.
#[derive(Clone, Copy)]
struct Entry(u64);

/// An address space: its first table.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Root {
    /// How to read it.
    pub paging: Paging,
    /// Where it is.
    pub table: Gpa,
}
impl Root {
    /// `at` in this space.
    pub fn at(self, KernelVa(at): KernelVa) -> GuestVa {
        GuestVa { root: self, at }
    }
}
/// A guest-virtual address, with the space that it belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GuestVa {
    /// Whose address it is.
    pub root: Root,
    /// Bare: the address itself, which a program could have made up.
    pub at: u64,
}
impl GuestVa {
    /// So many bytes further on, and `None` past the end of all addresses.
    ///
    /// Bare: a count of bytes.
    pub fn plus(self, bytes: u64) -> Option<GuestVa> {
        let at = self.at.checked_add(bytes)?;
        Some(GuestVa { at, ..self })
    }
}

/// Why an address leads nowhere.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NoWay {
    /// No CPU takes an address like this one.
    NoAddress,
    /// The tables say that nothing is there.
    NotMapped,
    /// An entry says something that no CPU allows.
    BadTable,
    /// A table, or what the tables lead to, can't be read.
    Memory(NotRead),
}
/// Follows the tables as a CPU does.
pub fn translate(memory: &impl Memory, from: GuestVa) -> Result<Gpa, NoWay> {
    way(memory, from).map(|(to, _)| to)
}
/// Where it leads, and how many bytes from there on lie in the same page.
fn way(memory: &impl Memory, GuestVa { root, at }: GuestVa) -> Result<(Gpa, u64), NoWay> {
    let paging = root.paging;
    if !paging.is_address(at) {
        return Err(NoWay::NoAddress);
    }
    let mut table = root.table;
    for left in (0..4).rev() {
        let below = PAGE_BITS + LEVEL_BITS * left;
        let index = (at >> below) & ((1 << LEVEL_BITS) - 1);
        let slot = table.0.checked_add(index * size_of::<u64>() as u64);
        let slot = Gpa(slot.ok_or(NoWay::BadTable)?);
        let entry: u64 = received(|to| memory.read(slot, to)).map_err(NoWay::Memory)?;
        let entry = Entry(entry);
        if !paging.is_there(entry) {
            return Err(NoWay::NotMapped);
        }
        let is_page = paging.is_page(entry, left) && !(wrong!(ALargePageIsATable) && left > 0);
        if !is_page {
            table = Gpa(paging.leads_to(entry));
            continue;
        }
        if !paging.may_be_page(entry, left) {
            return Err(NoWay::BadTable);
        }
        let size = 1_u64 << below;
        let inside = at & (size - 1);
        // A large page has other flags in the low bits of its address.
        let start = paging.leads_to(entry) & !(size - 1);
        return Ok((Gpa(start | inside), size - inside));
    }
    Err(NoWay::BadTable)
}
/// Fills `into` with what lies there, all of it or nothing that counts. It may lie in several pages.
pub fn read_into(memory: &impl Memory, from: GuestVa, into: &Racy<'_>) -> Result<(), NoWay> {
    let mut done = 0;
    while done < into.len() {
        let here = from.plus(done as u64).ok_or(NoWay::NoAddress)?;
        let (to, in_page) = way(memory, here)?;
        // A large page is read in pieces too, so that this fits into any size.
        let in_page = usize::try_from(in_page.min(PAGE)).map_err(|_| NoWay::BadTable)?;
        let len = in_page.min(into.len() - done);
        let part = into.part(done, len).ok_or(NoWay::NoAddress)?;
        memory.read(to, &part).map_err(NoWay::Memory)?;
        done += len;
    }
    Ok(())
}
/// The record that lies there.
pub fn read<T: Record>(memory: &impl Memory, from: GuestVa) -> Result<T, NoWay> {
    received(|to| read_into(memory, from, to))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    /// Words that somebody has put somewhere, and nothing else.
    #[derive(Default)]
    struct Words(BTreeMap<u64, u64>);
    impl Memory for Words {
        fn read(&self, at: Gpa, into: &Racy<'_>) -> Result<(), NotRead> {
            for skip in (0..into.len()).step_by(8) {
                let word = self.0.get(&(at.0 + skip as u64)).ok_or(NotRead::NoMemory)?;
                into.write(skip, word).ok_or(NotRead::NotKept)?;
            }
            Ok(())
        }
    }
    /// The flags of a table and of a page, as our kernels set the ones that the walk looks at.
    fn flags(paging: Paging) -> [u64; 3] {
        match paging {
            Paging::X86 => [0b11, 1 << 7 | 0b11, 0b11],
            Paging::Arm64 => [0b11, 0b01, 0b11],
        }
    }
    /// One page of each size at a place of its own, all in the tables from 0x1000 on.
    fn made(paging: Paging) -> (Words, Root) {
        let [table, large, small] = flags(paging);
        let first = Root {
            paging,
            table: Gpa(0x1000),
        };
        let words = [
            (first_slot(paging), 0x2000 | table),
            (0x2000, 0x3000 | table),
            (0x2000 + 8, 0x4000_0000 | large),
            (0x3000, 0x4000 | table),
            (0x3000 + 8, 0x60_0000 | large),
            (0x4000, 0x9000 | small),
            (0x4000 + 8, 0x7000 | small),
        ];
        (Words(words.into()), first)
    }
    /// Where our kernels' own addresses begin.
    fn start(paging: Paging) -> u64 {
        match paging {
            Paging::X86 => 0xffff_8000_0000_0000,
            Paging::Arm64 => 0xffff_0000_0000_0000,
        }
    }
    /// The entry of the first table that is for them.
    fn first_slot(paging: Paging) -> u64 {
        match paging {
            Paging::X86 => 0x1000 + 256 * 8,
            Paging::Arm64 => 0x1000,
        }
    }

    #[test]
    fn a_walk_finds_pages_of_each_size() {
        for paging in [Paging::X86, Paging::Arm64] {
            let (words, root) = made(paging);
            for (skip, to, size) in [
                (0x18, 0x9018, 0x1000),
                (0x1ff8, 0x7ff8, 0x1000),
                (0x20_1238, 0x60_1238, 0x20_0000),
                (0x4012_3450, 0x4012_3450, 0x4000_0000_u64),
            ] {
                let found = translate(&words, root.at(KernelVa(start(paging) + skip)));
                assert_eq!(found, Ok(Gpa(to)), "a page of {size:#x} bytes, {paging:?}");
            }
        }
    }
    #[test]
    fn what_leads_nowhere_says_why() {
        for paging in [Paging::X86, Paging::Arm64] {
            let (mut words, root) = made(paging);
            let to = |words: &Words, at| translate(words, root.at(KernelVa(at)));
            assert_eq!(to(&words, start(paging) - 1), Err(NoWay::NoAddress));
            words.0.insert(0x4000 + 16, 0);
            assert_eq!(to(&words, start(paging) + 0x2000), Err(NoWay::NotMapped));
            // This table is in no memory.
            words.0.insert(0x3000 + 16, 0x5_0000 | flags(paging)[0]);
            let nothing = Err(NoWay::Memory(NotRead::NoMemory));
            assert_eq!(to(&words, start(paging) + 0x40_0000), nothing);
            // No CPU has a page of 512 GiB.
            words.0.insert(first_slot(paging) + 8, flags(paging)[1]);
            assert_eq!(to(&words, start(paging) + (1 << 39)), Err(NoWay::BadTable));
        }
    }
    #[test]
    fn a_record_may_lie_in_two_pages() {
        for paging in [Paging::X86, Paging::Arm64] {
            let (mut words, root) = made(paging);
            words.0.extend([(0x9ff8, 1), (0x7000, 2)]);
            let both = read::<[u64; 2]>(&words, root.at(KernelVa(start(paging) + 0xff8)));
            assert_eq!(both, Ok([1, 2]), "{paging:?}");
        }
    }
}
