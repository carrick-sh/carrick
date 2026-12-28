//! Why user mode stopped, in the CPU's words and in ours.
use carrick_arch::{Access, Cause, Trap, UserFault, UserVa};

/// The CPU numbers its exceptions from 0 to 31, and interrupts follow up to 255. This one is ours.
pub(crate) const SYSCALL: u64 = 256;
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub(crate) const DOUBLE_FAULT: u64 = 8;
pub(crate) const PAGE_FAULT: u64 = 14;
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub(crate) fn is_interrupt(cause: u64) -> bool {
    (32..SYSCALL).contains(&cause)
}

/// The same in the CPU's own words.
pub(crate) const fn in_its_words(cause: u64, error: u64) -> Cause {
    if cause == SYSCALL {
        return Cause::NONE;
    }
    Cause(cause << 32 | error & 0xffff_ffff)
}
/// A program that goes on in the kernel's half: from user mode (bit 2), to run something there (bit 4), and the kernel's half always
/// counts as there (bit 0).
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub(crate) const RUNS_IN_THE_KERNELS_HALF: Cause = in_its_words(PAGE_FAULT, 0b1_0101);

/// What a program did. `None` is something that no program can cause, so the machine is broken.
///
/// `address` is what CR2 holds, which only a page fault sets.
pub(crate) fn from_user(cause: u64, error: u64, address: u64) -> Option<Trap> {
    let fault = match cause {
        SYSCALL => return Some(Trap::Syscall { imm: 0 }),
        PAGE_FAULT => return refused(error, address),
        0 => UserFault::Divide,
        1 => UserFault::Step,
        3 => UserFault::Breakpoint,
        6 => UserFault::Undefined,
        // An address that isn't canonical, by way of the stack pointer.
        12 => UserFault::Stack,
        // Any other, and everything else that has no fault of its own.
        13 => UserFault::GeneralProtection,
        16 | 19 => UserFault::Float,
        // A program that has set the AC flag. The CPU doesn't say which address.
        17 => UserFault::Unaligned { va: None },
        // The rest need something that programs don't get: a task, a debug register, a protection
        // key.
        _ => return None,
    };
    Some(Trap::Fault(fault))
}
fn refused(error: u64, va: u64) -> Option<Trap> {
    const WRITE: u64 = 1 << 1;
    const NONSENSE: u64 = 1 << 3;
    const FETCH: u64 = 1 << 4;
    if error & NONSENSE != 0 {
        return None;
    }
    let access = if error & FETCH != 0 {
        Access::Execute
    } else if error & WRITE != 0 {
        Access::Write
    } else {
        Access::Read
    };
    Some(match UserVa::new(va) {
        Some(va) => Trap::PageFault { va, access },
        None => Trap::Fault(UserFault::OutOfReach { va, access }),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refused_access_says_which_kind() {
        const USER: u64 = 4;
        for present in [0, 1] {
            for (details, access) in [
                (0, Access::Read),
                (1 << 1, Access::Write),
                (1 << 4, Access::Execute),
            ] {
                let error = details | USER | present;
                let va = UserVa::new(0x1234).unwrap();
                let want = Trap::PageFault { va, access };
                assert_eq!(from_user(PAGE_FAULT, error, 0x1234), Some(want));
                // The guard page at the top of the user half and everything above it are out of reach.
                for va in [
                    UserVa::END,
                    (1 << 47) - 1,
                    1 << 47,
                    0xffff_8000_0000_0000,
                    u64::MAX,
                ] {
                    let want = Trap::Fault(UserFault::OutOfReach { va, access });
                    assert_eq!(from_user(PAGE_FAULT, error, va), Some(want));
                }
            }
        }
    }

    #[test]
    fn a_mistake_has_the_cpus_words() {
        assert_eq!(in_its_words(PAGE_FAULT, 7), Cause(14 << 32 | 7));
        assert_eq!(in_its_words(17, 0), Cause(17 << 32));
        assert_eq!(in_its_words(SYSCALL, 0), Cause::NONE, "a call is none");
    }

    #[test]
    fn a_broken_table_is_nobodys_fault() {
        assert_eq!(from_user(PAGE_FAULT, 0b1101, 0x1234), None);
    }

    #[test]
    fn every_other_cause_has_a_name_or_is_fatal() {
        let named = [
            (0, UserFault::Divide),
            (1, UserFault::Step),
            (3, UserFault::Breakpoint),
            (6, UserFault::Undefined),
            (12, UserFault::Stack),
            (13, UserFault::GeneralProtection),
            (16, UserFault::Float),
            (17, UserFault::Unaligned { va: None }),
            (19, UserFault::Float),
        ];
        for cause in (0..SYSCALL).filter(|&cause| cause != PAGE_FAULT) {
            let want = named.iter().find(|(number, _)| *number == cause);
            let want = want.map(|&(_, fault)| Trap::Fault(fault));
            assert_eq!(from_user(cause, 0, 0x1234), want, "{cause}");
        }
        assert_eq!(from_user(SYSCALL, 0, 0), Some(Trap::Syscall { imm: 0 }));
    }
}
