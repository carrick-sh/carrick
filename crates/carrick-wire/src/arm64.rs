//! What an arm64 kernel file and the backends that run it agree on, beside the boot record.
use crate::wrong;

/// How a CPU starts: at level 1 on its own stack register, with every interrupt masked.
pub const START_FLAGS: u64 = 0x3c5;

// What a `RegisterValue` calls each register: the five numbers that an instruction uses for it, packed as the
// architecture packs them, in 2, 3, 4, 4 and 3 bits. These are the ones that a kernel file sets.
pub const SCTLR_EL1: u32 = 0xc080;
pub const TTBR0_EL1: u32 = 0xc100;
pub const TTBR1_EL1: u32 = 0xc101;
pub const TCR_EL1: u32 = 0xc102;
pub const MAIR_EL1: u32 = 0xc510;

/// Four bits of an ID register, where a CPU says whether it has something, and how much of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Field {
    /// Named as the registers above.
    pub register: u32,
    /// Where it begins there.
    pub shift: u32,
}
impl Field {
    const fn of(register: u32, shift: u32) -> Field {
        Field { register, shift }
    }
    /// Whether a CPU with `value` in this register has at least `level`. More means more, and all ones mean nothing at all:
    /// DDI 0601, `ID_AA64PFR0_EL1.FP`.
    pub fn has(&self, value: u64, level: u64) -> bool {
        let there = value >> self.shift & 0xf;
        there >= level && (there != 0xf || wrong!(AllOnesAreALot))
    }
}
pub const ID_AA64PFR0_EL1: u32 = 0xc020;
pub const ID_AA64ISAR0_EL1: u32 = 0xc030;
pub const ID_AA64MMFR2_EL1: u32 = 0xc03a;
pub const FP: Field = Field::of(ID_AA64PFR0_EL1, 16);
pub const ADV_SIMD: Field = Field::of(ID_AA64PFR0_EL1, 20);
pub const AES: Field = Field::of(ID_AA64ISAR0_EL1, 4);
pub const SHA1: Field = Field::of(ID_AA64ISAR0_EL1, 8);
pub const SHA2: Field = Field::of(ID_AA64ISAR0_EL1, 12);
pub const CRC32: Field = Field::of(ID_AA64ISAR0_EL1, 16);
pub const ATOMIC: Field = Field::of(ID_AA64ISAR0_EL1, 20);
/// How an exception says that a program wanted to read an ID register.
const IDS: Field = Field::of(ID_AA64MMFR2_EL1, 36);

/// What a CPU must have.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Feature {
    pub name: &'static str,
    pub field: Field,
    pub level: u64,
}
const fn feature(name: &'static str, field: Field, level: u64) -> Feature {
    Feature { name, field, level }
}
/// All that an arm64 program is told of its CPU, on every host. So whoever chooses its code by this chooses the same
/// everywhere, and a CPU without one of them starts no machine. No field is here twice. `DESIGN.md`, "What a program sees
/// of its CPU", says why it is these, and why nothing else is.
pub const SHOWN: [Feature; 7] = [
    feature("floating point (FEAT_FP)", FP, 0),
    feature("vectors (FEAT_AdvSIMD)", ADV_SIMD, 0),
    feature("AES with PMULL (FEAT_AES and FEAT_PMULL)", AES, 2),
    feature("SHA-1 (FEAT_SHA1)", SHA1, 1),
    feature("SHA-256 (FEAT_SHA256)", SHA2, 1),
    feature("checksums (FEAT_CRC32)", CRC32, 1),
    feature("atomic instructions (FEAT_LSE)", ATOMIC, 2),
];
/// The kernel can't do without this one, and no program hears of it: an exception says which ID register a program
/// wanted to read.
pub const SAYS_WHICH: Feature = feature("exceptions that name an ID register (FEAT_IDST)", IDS, 1);

/// The first of these that a CPU lacks, if this is what is in its registers.
pub fn lacks<'a>(
    needed: impl IntoIterator<Item = &'a Feature>,
    read: impl Fn(u32) -> u64,
) -> Option<&'static str> {
    let has = |one: &Feature| one.field.has(read(one.field.register), one.level);
    let first = needed.into_iter().find(|one| !has(one));
    first.map(|feature| feature.name)
}

// The number inside the `HVC` instruction says what the guest wants.
/// The doorbell. The CPU goes on after it. X0 has [`BELL_X0`].
pub const HVC_BELL: u16 = 0;
/// What X0 says at a doorbell. The host's hypervisor may look there first, because Arm's calling convention (DEN 0028) puts a
/// function's number there. With one of the numbers for services of the CPU, a Mac's keeps the call for itself: nobody here
/// hears the bell, and the guest goes on as if somebody had (#5233). 0 is no such number.
pub const BELL_X0: u64 = 0;
/// The machine is over. X0 has the [`HaltCode`](crate::HaltCode).
pub const HVC_HALT: u16 = 1;

// What [`BootRecord::platform`](crate::BootRecord::platform) has in each place.
/// Where the interrupt controller's distributor is: a GICv3, below 4 GiB.
pub const DISTRIBUTOR: usize = 0;
/// Where the first of its redistributors is. The rest follow.
pub const REDISTRIBUTORS: usize = 1;
/// The interrupt that the host raises for CPU 0. The next CPU has the next number.
pub const HOST_INTERRUPT: usize = 2;
