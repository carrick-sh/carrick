//! What an arm64 kernel file and the backends that run it agree on, beside the boot record.

/// How a CPU starts: at level 1 on its own stack register, with every interrupt masked.
pub const START_FLAGS: u64 = 0x3c5;

// What a `RegisterValue` calls each register.
/// X1 has the next number, and so on up to X30.
pub const X0: u32 = 1;
pub const PC: u32 = 32;
pub const FLAGS: u32 = 33;
// The others are named by the five numbers that an instruction uses for them, packed as the
// architecture packs them: 2, 3, 4, 4 and 3 bits. These are the ones that a kernel file sets.
pub const SCTLR_EL1: u32 = 0xc080;
pub const TTBR0_EL1: u32 = 0xc100;
pub const TTBR1_EL1: u32 = 0xc101;
pub const TCR_EL1: u32 = 0xc102;
pub const MAIR_EL1: u32 = 0xc510;

// The number inside the `HVC` instruction says what the guest wants.
/// The doorbell. The CPU goes on after it.
pub const HVC_BELL: u16 = 0;
/// The machine is over. X0 has the [`HaltCode`](crate::HaltCode).
pub const HVC_HALT: u16 = 1;

// What [`BootRecord::platform`](crate::BootRecord::platform) has in each place.
/// Where the interrupt controller's distributor is: a GICv3, below 4 GiB.
pub const DISTRIBUTOR: usize = 0;
/// Where the first of its redistributors is. The rest follow.
pub const REDISTRIBUTORS: usize = 1;
/// The interrupt that the host raises for CPU 0. The next CPU has the next number.
pub const HOST_INTERRUPT: usize = 2;
