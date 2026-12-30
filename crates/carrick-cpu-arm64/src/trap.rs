//! Why user mode stopped, in the CPU's words and in ours.
use carrick_arch::{Access, IdRegister, ReadsId, Trap, UserFault, UserVa};
use carrick_wire::wrong;

/// The class of an exception, and what the class says about it.
pub(crate) const fn class(syndrome: u64) -> u64 {
    syndrome >> 26 & 0x3f
}
/// For a refused access: which kind of refusal, whatever the table's level.
pub(crate) const TRANSLATION: u64 = 0b0001;
const PERMISSION: u64 = 0b0011;
const ALIGNMENT: u64 = 0b10_0001;

/// What a program did. `None` is something that no program can cause, so the machine is broken.
///
/// `address` is the fault address register, and `sp` the program's stack pointer, which that
/// register doesn't report.
pub(crate) fn from_user(syndrome: u64, address: u64, sp: u64) -> Option<Trap> {
    // Programs may keep a tag in an address's top byte, and the CPU ignores it.
    let va = if address >> 55 & 1 == 0 {
        address & ((1 << 56) - 1)
    } else {
        address
    };
    let fault = match class(syndrome) {
        0x15 => {
            return Some(Trap::Syscall {
                imm: (syndrome & 0xffff) as u16,
            });
        }
        0x20 => return refused(syndrome, va, Access::Execute),
        // Cleaning a cache line counts as a write there, but needs only the right to read.
        0x24 if syndrome >> 6 & 1 == 1 && syndrome >> 8 & 1 == 0 => {
            return refused(syndrome, va, Access::Write);
        }
        0x24 => return refused(syndrome, va, Access::Read),
        0x22 => UserFault::Unaligned { va: Some(va) },
        0x26 => UserFault::Unaligned { va: Some(sp) },
        0x18 => reads_id(syndrome).map_or(UserFault::Undefined, UserFault::ReadsId),
        0x2c => UserFault::Float,
        0x30 | 0x34 | 0x3c => UserFault::Breakpoint,
        0x32 => UserFault::Step,
        // An instruction that this CPU doesn't have, or that programs may not use.
        _ => UserFault::Undefined,
    };
    Some(Trap::Fault(fault))
}
/// Whether a system instruction that a program may not use is a read in the feature ID space, where the CPU describes
/// itself. The space, and that a CPU with FEAT_IDST reports each such read like this: DDI 0601, `ID_AA64MMFR2_EL1.IDS`.
/// `carrick_wire::arm64` has every backend look for that.
fn reads_id(syndrome: u64) -> Option<ReadsId> {
    // What the class says is in the lowest 25 bits.
    let details = (syndrome & 0x1ff_ffff) as u32;
    let field = |from: u32, bits: u32| details >> from & ((1 << bits) - 1);
    let is_read = field(0, 1) == 1 || wrong!(AWriteIsARead);
    // The syndrome has the five numbers of a register in an order of its own: DDI 0601, `ESR_EL1`, "ISS encoding for an
    // exception from MSR, MRS, or System instruction execution in AArch64 state".
    let [op0, op1, crn, crm, op2] = [
        field(20, 2),
        field(14, 3),
        field(10, 4),
        field(1, 4),
        field(17, 3),
    ];
    let describes = op0 == 3 && matches!(op1, 0 | 1 | 3) && crn == 0 && crm < 8;
    let register = op0 << 14 | op1 << 11 | crn << 7 | crm << 3 | op2;
    (is_read && describes).then_some(ReadsId {
        from: IdRegister(register),
        into: (details >> 5 & 0x1f) as u8,
    })
}
fn refused(syndrome: u64, va: u64, access: Access) -> Option<Trap> {
    let kind = syndrome & 0x3f;
    match kind >> 2 {
        TRANSLATION | PERMISSION => Some(match UserVa::new(va) {
            Some(va) => Trap::PageFault { va, access },
            None => Trap::Fault(UserFault::OutOfReach { va, access }),
        }),
        _ if kind == ALIGNMENT => Some(Trap::Fault(UserFault::Unaligned { va: Some(va) })),
        // The memory itself failed, or an entry was nonsense.
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PAGE_FAULTS: [u64; 8] = [0x04, 0x05, 0x06, 0x07, 0x0c, 0x0d, 0x0e, 0x0f];
    fn syndrome(class: u64, details: u64) -> u64 {
        class << 26 | 1 << 25 | details
    }
    fn page_fault(va: u64, access: Access) -> Option<Trap> {
        let va = UserVa::new(va).unwrap();
        Some(Trap::PageFault { va, access })
    }

    #[test]
    fn a_refused_access_says_which_kind() {
        for kind in PAGE_FAULTS {
            for (class, details, access) in [
                (0x20, 0, Access::Execute),
                (0x24, 0, Access::Read),
                (0x24, 1 << 6, Access::Write),
                // Cleaning a line of the cache.
                (0x24, 1 << 6 | 1 << 8, Access::Read),
            ] {
                let cause = syndrome(class, details | kind);
                assert_eq!(from_user(cause, 0x1234, 0), page_fault(0x1234, access));
            }
        }
    }

    #[test]
    fn a_tag_is_not_part_of_an_address() {
        let read = syndrome(0x24, 7);
        assert_eq!(
            from_user(read, 0xab00_0000_0000_1234, 0),
            page_fault(0x1234, Access::Read)
        );
        // The kernel's half has no tags. No program reaches it, or the part above its own.
        for va in [0xffff_0001_0000_0000, 0x00ff_ffff_ffff_ffff, UserVa::END] {
            let (access, fault) = (Access::Read, Trap::Fault);
            let want = fault(UserFault::OutOfReach { va, access });
            assert_eq!(from_user(read, va, 0), Some(want));
        }
    }

    #[test]
    fn a_failing_machine_is_nobodys_fault() {
        for class in [0x20, 0x24] {
            for kind in (0..64).filter(|k| !PAGE_FAULTS.contains(k) && *k != ALIGNMENT) {
                assert_eq!(from_user(syndrome(class, kind), 0, 0), None, "{kind:#x}");
            }
        }
    }

    /// `mrs x21, ID_AA64ISAR0_EL1` is `S3_0_C0_C6_0`, and has each of its numbers in a place of its own.
    #[test]
    fn a_read_of_an_id_register_says_which_and_into_what() {
        let [read, into] = [1, 21 << 5];
        let numbers = |op0: u64, op1: u64, crn: u64, crm: u64, op2: u64| {
            op0 << 20 | op2 << 17 | op1 << 14 | crn << 10 | crm << 1
        };
        let trap = |details| from_user(syndrome(0x18, details), 0, 0);
        let reads = |from, into| {
            let from = IdRegister(from);
            Some(Trap::Fault(UserFault::ReadsId(ReadsId { from, into })))
        };
        let isar0 = numbers(3, 0, 0, 6, 0);
        assert_eq!(trap(isar0 | into | read), reads(0xc030, 21));
        assert_eq!(
            trap(numbers(3, 1, 0, 0, 7) | 31 << 5 | read),
            reads(0xc807, 31)
        );
        // A write, and registers that say nothing about the CPU.
        for other in [
            isar0 | into,
            numbers(3, 0, 1, 0, 0) | read,
            numbers(3, 0, 0, 8, 0) | read,
            numbers(3, 2, 0, 0, 0) | read,
            numbers(3, 3, 9, 13, 0) | read,
            numbers(2, 3, 0, 1, 0) | read,
            numbers(1, 3, 7, 11, 1),
        ] {
            assert_eq!(
                trap(other),
                Some(Trap::Fault(UserFault::Undefined)),
                "it isn't a read in the space: {other:#x}"
            );
        }
    }

    #[test]
    fn every_other_class_is_a_fault_with_a_name() {
        let fault = |class| from_user(syndrome(class, 0), 8, 0x99);
        assert_eq!(
            from_user(syndrome(0x15, 0xabcd), 0, 0),
            Some(Trap::Syscall { imm: 0xabcd })
        );
        for (class, want) in [
            (0x00, UserFault::Undefined),
            (0x07, UserFault::Undefined),
            (0x18, UserFault::Undefined),
            (0x22, UserFault::Unaligned { va: Some(8) }),
            (0x26, UserFault::Unaligned { va: Some(0x99) }),
            (0x2c, UserFault::Float),
            (0x30, UserFault::Breakpoint),
            (0x32, UserFault::Step),
            (0x3c, UserFault::Breakpoint),
        ] {
            assert_eq!(fault(class), Some(Trap::Fault(want)), "{class:#x}");
        }
        let unaligned = from_user(syndrome(0x24, ALIGNMENT), 5, 0);
        assert_eq!(
            unaligned,
            Some(Trap::Fault(UserFault::Unaligned { va: Some(5) }))
        );
    }
}
