//! Guest-virtual addresses. One means something only together with the tables that it goes through, so here it always has them with it.
//!
//! The layouts are those of Intel's manual, volume 3, 4-level paging, and of Arm's architecture manual, VMSAv8-64 with 4 KiB pages and 48-bit
//! addresses.
use crate::{Memory, NotRead};
use carrick_machine::{Gpa, KernelVa, Machine};
use carrick_wire::{Racy, Record, index, received, wrong};

/// The smallest page, on both CPUs.
const PAGE: u64 = 4096;
/// Bare: how many bits of an address one level looks at.
const LEVEL_BITS: u32 = 9;
/// Bare: how many bits of an address lie inside of the smallest page.
const PAGE_BITS: u32 = 12;

/// How a CPU's page tables are laid out, and which addresses go through them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Paging {
    /// x86-64 with four levels. One table has the kernel's addresses and the program's.
    X86,
    /// arm64 with four levels and pages of 4 KiB, for the upper half of all addresses: `TTBR1_EL1`. The kernel's are there.
    Arm64Upper,
    /// The same for the lower half: `TTBR0_EL1`. A program's are there.
    Arm64Lower,
}
impl Paging {
    /// Of a table for the kernel's addresses. `None` for a CPU whose tables this crate can't read.
    pub fn for_the_kernel(machine: Machine) -> Option<Paging> {
        match machine {
            Machine::X86_64 => Some(Paging::X86),
            Machine::AARCH64 => Some(Paging::Arm64Upper),
            _ => None,
        }
    }
    /// Of a table for a program's addresses.
    pub fn for_a_program(machine: Machine) -> Option<Paging> {
        match machine {
            Machine::X86_64 => Some(Paging::X86),
            Machine::AARCH64 => Some(Paging::Arm64Lower),
            _ => None,
        }
    }
    /// Whether a CPU looks into this table for `at`. The bits that no table looks at choose the table on arm64. On x86-64 they must be like
    /// the highest one that a table looks at.
    fn has(self, at: u64) -> bool {
        match self {
            Paging::X86 => at.leading_zeros() >= 17 || at.leading_ones() >= 17,
            Paging::Arm64Upper => at.leading_ones() >= 16 || wrong!(BothHalvesHaveOneTable),
            Paging::Arm64Lower => at.leading_zeros() >= 16,
        }
    }
    /// What an entry says. `left` is how many levels are below it.
    fn says(self, entry: Entry, left: u32) -> Says {
        if !entry.has(0) {
            return Says::Nothing;
        }
        let is_page = match self {
            Paging::X86 => left == 0 || entry.has(7),
            // The last level has the same bit the other way round.
            Paging::Arm64Upper | Paging::Arm64Lower => entry.has(1) == (left == 0),
        };
        let is_page = is_page && !(wrong!(ALargePageIsATable) && left > 0);
        match (is_page, left) {
            (true, 0..=2) => Says::Page,
            (true, _) | (false, 0) => Says::WhatNoCpuAllows,
            (false, _) => Says::Table,
        }
    }
    fn leads_to(self, Entry(entry): Entry) -> u64 {
        match self {
            Paging::X86 => entry & 0x000f_ffff_ffff_f000,
            Paging::Arm64Upper | Paging::Arm64Lower => entry & 0x0000_ffff_ffff_f000,
        }
    }
    /// What all entries on the way allow, the last one of which is the page's own.
    fn rights(self, steps: &[Step]) -> Rights {
        let each = |bit| steps.iter().all(|step| step.entry.has(bit));
        let none = |bit| steps.iter().all(|step| !step.entry.has(bit));
        let page = steps.last().map_or(Entry(0), |step| step.entry);
        match self {
            Paging::X86 => {
                let (write, program, execute) = (each(1), each(2), none(63));
                let kernel = Allowed {
                    read: true,
                    write,
                    execute,
                };
                let program = Allowed {
                    read: program,
                    write: program && write,
                    execute: program && execute,
                };
                Rights { kernel, program }
            }
            Paging::Arm64Upper | Paging::Arm64Lower => {
                // Bits 59 to 62 of a table's entry take something from all below it. In a page's own entry they say nothing about rights.
                let above = steps.split_last().map_or(steps, |(_, above)| above);
                let none = |bit| above.iter().all(|step| !step.entry.has(bit));
                let write = !page.has(7) && none(62);
                let program = page.has(6) && none(61);
                let kernel = Allowed {
                    read: true,
                    write,
                    // What a program may write, the kernel never runs.
                    execute: !page.has(53) && none(59) && !(program && write),
                };
                let program = Allowed {
                    read: program,
                    write: program && write,
                    execute: !page.has(54) && none(60),
                };
                Rights { kernel, program }
            }
        }
    }
}
enum Says {
    Nothing,
    Table,
    Page,
    WhatNoCpuAllows,
}

/// An address space, or on arm64 half of one: its first table.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Root {
    /// How to read it, and for which addresses.
    pub paging: Paging,
    /// Where it is.
    pub table: Gpa,
}
impl Root {
    /// One of the kernel's own addresses in this space.
    pub fn at(self, KernelVa(at): KernelVa) -> GuestVa {
        GuestVa { root: self, at }
    }
    /// One of a program's.
    pub fn in_a_program(self, ProgramVa(at): ProgramVa) -> GuestVa {
        GuestVa { root: self, at }
    }
}
/// An address that a program uses, or has made up. Which program, only a [`Root`] says.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProgramVa(pub u64);
/// A guest-virtual address, with the space that it belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GuestVa {
    /// Whose address it is.
    root: Root,
    /// Bare: the address itself, whoever uses it.
    at: u64,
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

/// One entry of a table, as the CPU reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry(
    /// Bare: the manual of each CPU says what the bits mean.
    pub u64,
);
impl Entry {
    fn has(self, bit: u32) -> bool {
        self.0 & (1 << bit) != 0
    }
}
/// The way from an address to a page.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Walk {
    /// Each entry on it, from the first table on, also if the way ends there.
    pub steps: Vec<Step>,
    /// Where it leads.
    pub end: Result<Mapped, NoWay>,
}
/// One table on the way.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Step {
    /// Where the entry is.
    pub slot: Gpa,
    /// What it says.
    pub entry: Entry,
}
/// A page, and where in it the address is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mapped {
    /// What the address leads to.
    pub at: Gpa,
    /// Where the page begins.
    pub page: Gpa,
    /// Bare: a count of bytes: 4 KiB, 2 MiB or 1 GiB.
    pub size: u64,
    /// What all entries on the way allow together.
    pub rights: Rights,
    /// Somebody has used the page since this was last cleared.
    pub accessed: bool,
    /// Somebody has written to it since this was last cleared. `None` if the entry doesn't keep that: on arm64 it does so only if its bit 51 is
    /// set.
    pub dirty: Option<bool>,
}
/// What the tables allow. The CPU's own switches may forbid more, such as that the kernel touches a program's page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rights {
    /// For the kernel.
    pub kernel: Allowed,
    /// For a program.
    pub program: Allowed,
}
/// What one of the two may do with a page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(missing_docs, reason = "the names say it")]
pub struct Allowed {
    pub read: bool,
    pub write: bool,
    pub execute: bool,
}
/// Why an address leads nowhere.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NoWay {
    /// No CPU takes an address like this one, or it looks into another table for it.
    NoAddress,
    /// The tables say that nothing is there.
    NotMapped,
    /// An entry says something that no CPU allows.
    BadTable,
    /// A table, or what the tables lead to, can't be read.
    Memory(NotRead),
}
/// Follows the tables as a CPU does, and keeps what it has seen.
pub fn walk(memory: &(impl Memory + ?Sized), from: GuestVa) -> Walk {
    let mut steps = Vec::new();
    let end = follow(memory, from, &mut steps);
    Walk { steps, end }
}
fn follow(
    memory: &(impl Memory + ?Sized),
    GuestVa { root, at }: GuestVa,
    steps: &mut Vec<Step>,
) -> Result<Mapped, NoWay> {
    let paging = root.paging;
    if !paging.has(at) {
        return Err(NoWay::NoAddress);
    }
    let mut table = root.table;
    // Three levels are below the first table.
    for (left, below) in [(3, 39), (2, 30), (1, 21), (0, PAGE_BITS)] {
        let nr = (at >> below) & ((1 << LEVEL_BITS) - 1);
        let slot = table
            .0
            .checked_add(nr.wrapping_mul(size_of::<u64>() as u64));
        let slot = Gpa(slot.ok_or(NoWay::BadTable)?);
        let entry: u64 = received(|to| memory.read(slot, to)).map_err(NoWay::Memory)?;
        let entry = Entry(entry);
        steps.push(Step { slot, entry });
        match paging.says(entry, left) {
            Says::Nothing => return Err(NoWay::NotMapped),
            Says::WhatNoCpuAllows => return Err(NoWay::BadTable),
            Says::Table => table = Gpa(paging.leads_to(entry)),
            Says::Page => {
                let size = 1_u64 << below;
                let inside = size.wrapping_sub(1);
                // A large page has other flags in the low bits of its address.
                let page = paging.leads_to(entry) & !inside;
                let (accessed, dirty) = match paging {
                    Paging::X86 => (entry.has(5), Some(entry.has(6))),
                    Paging::Arm64Upper | Paging::Arm64Lower => {
                        (entry.has(10), entry.has(51).then_some(!entry.has(7)))
                    }
                };
                return Ok(Mapped {
                    at: Gpa(page | at & inside),
                    page: Gpa(page),
                    size,
                    rights: paging.rights(steps),
                    accessed,
                    dirty,
                });
            }
        }
    }
    Err(NoWay::BadTable)
}
/// Where the address leads.
pub fn translate(memory: &(impl Memory + ?Sized), from: GuestVa) -> Result<Gpa, NoWay> {
    walk(memory, from).end.map(|page| page.at)
}
/// Fills `into` with what lies there, all of it or nothing that counts. It may lie in several pages.
pub fn read_into(
    memory: &(impl Memory + ?Sized),
    from: GuestVa,
    into: &Racy<'_>,
) -> Result<(), NoWay> {
    let mut done = 0;
    while done < into.len() {
        let here = from.plus(done as u64).ok_or(NoWay::NoAddress)?;
        let to = translate(memory, here)?;
        // A large page is read in pieces of the smallest too.
        let in_page = index(PAGE.saturating_sub(here.at % PAGE));
        let len = in_page.min(into.len().saturating_sub(done));
        let part = into.part(done, len).ok_or(NoWay::NoAddress)?;
        memory.read(to, &part).map_err(NoWay::Memory)?;
        done = done.saturating_add(len);
    }
    Ok(())
}
/// The record that lies there.
pub fn read<T: Record>(memory: &(impl Memory + ?Sized), from: GuestVa) -> Result<T, NoWay> {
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
            Paging::Arm64Upper | Paging::Arm64Lower => [0b11, 0b01, 0b11],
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
            Paging::Arm64Upper => 0xffff_0000_0000_0000,
            Paging::Arm64Lower => 0,
        }
    }
    /// The entry of the first table that is for them.
    fn first_slot(paging: Paging) -> u64 {
        match paging {
            Paging::X86 => 0x1000 + 256 * 8,
            Paging::Arm64Upper | Paging::Arm64Lower => 0x1000,
        }
    }

    #[test]
    fn a_walk_finds_pages_of_each_size() {
        for paging in [Paging::X86, Paging::Arm64Upper] {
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
        for paging in [Paging::X86, Paging::Arm64Upper] {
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
    fn each_half_of_arm64_has_its_own_table() {
        let (words, upper) = made(Paging::Arm64Upper);
        let lower = Root {
            paging: Paging::Arm64Lower,
            ..upper
        };
        let (low, high) = (0x18, 0xffff_0000_0000_0018);
        let to = |from| translate(&words, from);
        assert_eq!(to(upper.at(KernelVa(high))), Ok(Gpa(0x9018)));
        assert_eq!(to(lower.in_a_program(ProgramVa(low))), Ok(Gpa(0x9018)));
        let nothing = Err(NoWay::NoAddress);
        let programs = to(upper.in_a_program(ProgramVa(low)));
        assert_eq!(
            programs, nothing,
            "a program's address in the kernel's table"
        );
        let kernels = to(lower.at(KernelVa(high)));
        assert_eq!(kernels, nothing, "a kernel's address in a program's table");
    }
    #[test]
    fn a_walk_says_what_each_entry_allows() {
        fn allowed(read: bool, write: bool, execute: bool) -> Allowed {
            Allowed {
                read,
                write,
                execute,
            }
        }
        let nothing = allowed(false, false, false);
        let all = allowed(true, true, true);
        // The entry of the first table, that of the page, and what comes of it.
        let x86 = |first, page| (Paging::X86, first, page);
        let arm = |first, page| (Paging::Arm64Upper, first, page);
        for ((paging, first, page), kernel, program, accessed, dirty) in [
            (x86(0b111, 0b111), all, all, false, Some(false)),
            (x86(0b011, 0b110_0111), all, nothing, true, Some(true)),
            (
                x86(0b101, 0b111),
                allowed(true, false, true),
                allowed(true, false, true),
                false,
                Some(false),
            ),
            (
                x86(0b111 | 1 << 63, 0b111),
                allowed(true, true, false),
                allowed(true, true, false),
                false,
                Some(false),
            ),
            // What a program may write, the kernel never runs.
            (
                arm(0b11, 0b11 | 1 << 6),
                allowed(true, true, false),
                all,
                false,
                None,
            ),
            (
                arm(0b11, 0b11 | 1 << 54 | 1 << 10),
                all,
                nothing,
                true,
                None,
            ),
            (
                arm(0b11, 0b11 | 1 << 6 | 1 << 7 | 1 << 51),
                allowed(true, false, true),
                allowed(true, false, true),
                false,
                Some(false),
            ),
            (
                arm(0b11 | 1 << 61 | 1 << 60, 0b11 | 1 << 6 | 1 << 51),
                all,
                nothing,
                false,
                Some(true),
            ),
            (
                arm(0b11 | 1 << 62 | 1 << 59, 0b11 | 1 << 6),
                allowed(true, false, false),
                allowed(true, false, true),
                false,
                None,
            ),
        ] {
            let (mut words, root) = made(paging);
            for (at, next) in [
                (first_slot(paging), 0x2000),
                (0x2000, 0x3000),
                (0x3000, 0x4000),
            ] {
                let flags = if at == first_slot(paging) {
                    first
                } else {
                    0b111
                };
                words.0.insert(at, next | flags);
            }
            words.0.insert(0x4000, 0x9000 | page);
            let walk = walk(&words, root.at(KernelVa(start(paging) + 0x18)));
            let slots: Vec<_> = walk.steps.iter().map(|step| step.slot.0).collect();
            assert_eq!(slots, [first_slot(paging), 0x2000, 0x3000, 0x4000]);
            let end = Mapped {
                at: Gpa(0x9018),
                page: Gpa(0x9000),
                size: 0x1000,
                rights: Rights { kernel, program },
                accessed,
                dirty,
            };
            assert_eq!(walk.end, Ok(end), "{paging:?}, {first:#b} and {page:#b}");
        }
    }
    #[test]
    fn anybody_may_hand_over_a_memory_without_its_type() {
        let (words, root) = made(Paging::X86);
        let words: &dyn Memory = &words;
        let from = root.at(KernelVa(start(Paging::X86)));
        assert_eq!(translate(words, from), Ok(Gpa(0x9000)));
        assert_eq!(
            read::<u64>(words, from),
            Err(NoWay::Memory(NotRead::NoMemory))
        );
    }
    #[test]
    fn a_record_may_lie_in_two_pages() {
        for paging in [Paging::X86, Paging::Arm64Upper] {
            let (mut words, root) = made(paging);
            words.0.extend([(0x9ff8, 1), (0x7000, 2)]);
            let both = read::<[u64; 2]>(&words, root.at(KernelVa(start(paging) + 0xff8)));
            assert_eq!(both, Ok([1, 2]), "{paging:?}");
        }
    }
}
