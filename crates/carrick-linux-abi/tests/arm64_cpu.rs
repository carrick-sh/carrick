//! What an arm64 program hears of its CPU. What each register and each bit means is here a second time, and on arm64 it's
//! compared with real Linux.
use carrick_arch::IdRegister;
use carrick_linux_abi::{CpuCan, Word, arm64_can, arm64_id};
use std::collections::BTreeSet;

/// The registers that Linux answers, of those that say what a CPU is or can do: `MIDR_EL1`, `MPIDR_EL1`, `REVIDR_EL1`, and
/// then six times eight of the ID registers. Many of them have no name yet.
fn answered() -> BTreeSet<u32> {
    [0xc000, 0xc005, 0xc006]
        .into_iter()
        .chain(0xc010..0xc040)
        .collect()
}
const ID_AA64PFR0_EL1: u32 = 0xc020;
const ID_AA64DFR0_EL1: u32 = 0xc028;
const ID_AA64ISAR0_EL1: u32 = 0xc030;
const ID_AA64MMFR0_EL1: u32 = 0xc038;
/// Bits of `AT_HWCAP`, and which four bits of which register say the same, from which value on. In the first two, all ones
/// say that it isn't there.
const SAME: [(u32, u32, u32, u64); 8] = [
    (0, ID_AA64PFR0_EL1, 16, 0),
    (1, ID_AA64PFR0_EL1, 20, 0),
    (3, ID_AA64ISAR0_EL1, 4, 1),
    (4, ID_AA64ISAR0_EL1, 4, 2),
    (5, ID_AA64ISAR0_EL1, 8, 1),
    (6, ID_AA64ISAR0_EL1, 12, 1),
    (7, ID_AA64ISAR0_EL1, 16, 1),
    (8, ID_AA64ISAR0_EL1, 20, 2),
];
/// Programs may read the registers at all.
const CPUID: u64 = 1 << 11;
/// What `AT_HWCAP` has to be if these are the registers.
fn in_the_vector(read: impl Fn(u32) -> u64) -> u64 {
    let there = |(_, register, shift, level): &&(u32, u32, u32, u64)| {
        let value = read(*register) >> shift & 0xf;
        value != 0xf && value >= *level
    };
    let bits = SAME.iter().filter(there);
    bits.fold(CPUID, |bits, (bit, ..)| bits | 1 << bit)
}

/// The same on every host, so here are the numbers themselves.
#[test]
fn a_program_hears_of_one_cpu() {
    let read = |register| arm64_id(IdRegister(register));
    let answers = |register: &u32| read(*register).is_some();
    let answers: BTreeSet<u32> = (0..0x1_0000).filter(answers).collect();
    assert_eq!(answers, answered(), "the registers with an answer");
    let says: Vec<_> = answers
        .into_iter()
        .filter_map(|register| Some((register, read(register).filter(|value| *value != 0)?)))
        .collect();
    let want = [
        (0xc000, 0xf_0000),
        (0xc005, 0x8000_0000),
        // Floating point and vectors are 0 here, and that says that they are there.
        (ID_AA64PFR0_EL1, 0x11),
        (ID_AA64DFR0_EL1, 6),
        // LSE, CRC32, SHA-256, SHA-1, and AES with PMULL.
        (ID_AA64ISAR0_EL1, 0x21_1120),
        (ID_AA64MMFR0_EL1, 0x111_ff00_0000),
    ];
    assert_eq!(says, want);
    let CpuCan { first, second } = arm64_can();
    let same = in_the_vector(|register| read(register).unwrap());
    assert_eq!(first, Some(same.into()), "the vector and the registers");
    assert_eq!([same, 0].map(|n| Some(Word::from(n))), [first, second]);
    assert_eq!(same, 0x9fb);
}

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
mod linux {
    use super::*;
    use std::{
        arch::{asm, global_asm},
        sync::atomic::{AtomicBool, Ordering::SeqCst},
    };

    // `mrs x0, REGISTER; ret` for each register whose first number is 3. The assembler wants the number at build time.
    global_asm!(
        ".balign 8",
        "reads:",
        ".set n, 0",
        ".rept 0x4000",
        ".inst 0xd5380000 | n << 5",
        "ret",
        ".set n, n + 1",
        ".endr",
    );
    unsafe extern "C" {
        static reads: [[u32; 2]; 0x4000];
    }
    static REFUSED: AtomicBool = AtomicBool::new(false);

    extern "C" fn caught(_: i32, _: *mut libc::siginfo_t, context: *mut libc::c_void) {
        REFUSED.store(true, SeqCst);
        // SAFETY: Linux hands it to us, and the program goes on behind the instruction.
        unsafe { (*context.cast::<libc::ucontext_t>()).uc_mcontext.pc += 4 }
    }
    /// What the register says. `None` if a signal came instead.
    fn read(register: u32) -> Option<u64> {
        REFUSED.store(false, SeqCst);
        let at = (&raw const reads).cast::<[u32; 2]>();
        let at = at.wrapping_add((register - 0xc000) as usize);
        let value;
        // SAFETY: it reads a register, or the handler goes on behind it.
        unsafe { asm!("blr {}", in(reg) at, inout("x0") 0u64 => value, out("x30") _) }
        (!REFUSED.load(SeqCst)).then_some(value)
    }

    /// Linux answers for the same registers and for no others, and what it says there is what its `AT_HWCAP` says.
    #[test]
    fn linux_answers_for_the_same_registers() {
        // SAFETY: it's a handler of this kind, and an empty set of signals.
        unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = caught as *const () as usize;
            action.sa_flags = libc::SA_SIGINFO;
            let nothing = std::ptr::null_mut();
            assert_eq!(libc::sigaction(libc::SIGILL, &action, nothing), 0);
        }
        // `CTR_EL0` and `DCZID_EL0`: a program reads these from the CPU itself, and no kernel hears of it.
        let from_the_cpu = [0xd801, 0xd807];
        // Every other register that a program can read says what goes on, and not what the CPU is.
        let describes = |register: &u32| register & 0x780 == 0 && !from_the_cpu.contains(register);
        for register in (0xc000..0x1_0000).filter(describes) {
            let answers = answered().contains(&register);
            assert_eq!(read(register).is_some(), answers, "Linux and {register:#x}");
        }
        // SAFETY: always allowed.
        let vector = unsafe { libc::getauxval(libc::AT_HWCAP) };
        let known = SAME.iter().fold(CPUID, |bits, (bit, ..)| bits | 1 << bit);
        let same = in_the_vector(|register| read(register).expect("Linux answers"));
        assert_eq!(vector & known, same, "Linux's vector and its registers");
        // What isn't in the vector, and only the fields that we say something about: programs and the kernel are 64-bit, the first
        // version of the debugger's registers, and the sizes of pages. Linux shows more, if the CPU has it. One of GitHub's
        // machines has FEAT_ECV, bits 63 to 60 of `ID_AA64MMFR0_EL1`, and another one hasn't.
        for (register, bits) in [
            (ID_AA64PFR0_EL1, 0xff),
            (ID_AA64DFR0_EL1, 0xf),
            (ID_AA64MMFR0_EL1, 0xfff_fff0_0000),
        ] {
            let [ours, theirs] = [arm64_id(IdRegister(register)), read(register)];
            let [ours, theirs] = [ours, theirs].map(|value| value.map(|value| value & bits));
            assert_eq!(ours, theirs, "{register:#x} here and on Linux");
        }
    }
}
