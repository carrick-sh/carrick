//! Retired-terminal observation and clearing for ring-owned owed returns
//! (#1369 slice 3), shared across both ISAs and every carrier.

use carrick_core_abi::service::refusal::BrokenReason;
use carrick_guest_arch::{AnonymousDescriptorDecode, FrameGpa, UserVa};
use carrick_mmu_core::aarch64::El1PrivateLeafState;

const PAGE_SIZE: u64 = 4096;

/// AArch64 4-level stage-1 anonymous descriptor decoder.
pub struct ArmAnonymousDecode;

impl AnonymousDescriptorDecode for ArmAnonymousDecode {
    fn indices(va: UserVa) -> [usize; 4] {
        carrick_mmu_core::aarch64::indices(va.raw())
    }

    fn next_table(descriptor: u64, level: usize) -> Option<FrameGpa> {
        const VALID: u64 = 1;
        const TABLE: u64 = 0b11;
        const TABLE_PA: u64 = 0x0000_FFFF_FFFF_F000;
        (level < 3 && descriptor & (VALID | TABLE) == VALID | TABLE)
            .then_some(FrameGpa::new(descriptor & TABLE_PA))
    }

    fn private_state(descriptor: u64) -> El1PrivateLeafState {
        carrick_mmu_core::aarch64::el1_private_leaf_state(descriptor)
    }
}

/// x86_64 4-level page-table anonymous descriptor decoder.
pub struct X86AnonymousDecode;

impl AnonymousDescriptorDecode for X86AnonymousDecode {
    fn indices(va: UserVa) -> [usize; 4] {
        [39, 30, 21, 12].map(|shift| ((va.raw() >> shift) & 511) as usize)
    }

    fn next_table(descriptor: u64, level: usize) -> Option<FrameGpa> {
        use carrick_mmu_core::x86::descriptor_txn::{ADDRESS, HUGE, PRESENT};
        (level < 3 && descriptor & PRESENT != 0 && descriptor & HUGE == 0)
            .then_some(FrameGpa::new(descriptor & ADDRESS))
    }

    fn private_state(descriptor: u64) -> El1PrivateLeafState {
        carrick_mmu_core::x86::descriptor_txn::private_leaf_state(descriptor)
    }
}

/// One retired private terminal observed in an owed return range: its table
/// slot physical address, its value, and the VA span it covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetiredTerminal {
    pub slot: u64,
    pub descriptor: u64,
    pub va: u64,
    pub span: u64,
}

/// Why an owed return's terminals could not be observed: a broken invariant,
/// since its root refused every reuse while it was owed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwedTerminalRefusal {
    /// The range is not page-aligned or overflows.
    BadRange,
    /// A word could not be read.
    Unreadable,
    /// A live, prepared or foreign terminal, or a retired one straddling the
    /// range, sits inside the owed range.
    LiveTerminal {
        owed_va: u64,
        owed_len: u64,
        at: u64,
        level: u8,
        descriptor: u64,
    },
}

impl OwedTerminalRefusal {
    /// The broken invariant this refusal reports: every arm is one, never
    /// contention or a guest answer (#3312).
    pub const fn broken(self) -> BrokenReason {
        match self {
            Self::BadRange => BrokenReason::OwedReturnBadRange,
            Self::Unreadable => BrokenReason::OwedReturnUnreadable,
            Self::LiveTerminal { .. } => BrokenReason::OwedReturnLiveTerminal,
        }
    }
}

/// The retired terminals of one owed return `[va, va + len)` in `root`, for
/// either ISA: the observation half of its settlement at an exclusion of the
/// MM (#1369 slice 3), shared by every carrier. An owed range holds only
/// retired private terminals (their retirement left them invalid, with their
/// output kept) and holes. Anything else refuses before anything is visited.
pub fn owed_retired_terminals<A: AnonymousDescriptorDecode>(
    read: &dyn Fn(u64) -> Option<u64>,
    root: u64,
    va: u64,
    len: u64,
    visit: &mut dyn FnMut(RetiredTerminal),
) -> Result<(), OwedTerminalRefusal> {
    const SPANS: [u64; 4] = [1 << 39, 1 << 30, 1 << 21, PAGE_SIZE];
    let end = va.checked_add(len).ok_or(OwedTerminalRefusal::BadRange)?;
    if !va.is_multiple_of(PAGE_SIZE) || !len.is_multiple_of(PAGE_SIZE) {
        return Err(OwedTerminalRefusal::BadRange);
    }
    // Two passes, so a refusal visits nothing.
    for pass in 0..2 {
        let mut cursor = va;
        while cursor < end {
            let index = A::indices(UserVa::new(cursor));
            let mut table = root;
            let mut level = 0;
            let (slot, descriptor) = loop {
                let slot = table + index[level] as u64 * 8;
                let descriptor = read(slot).ok_or(OwedTerminalRefusal::Unreadable)?;
                if let Some(next_table) = A::next_table(descriptor, level) {
                    table = next_table.raw();
                    level += 1;
                    continue;
                }
                break (slot, descriptor);
            };
            let span = SPANS[level];
            let base = cursor & !(span - 1);
            if descriptor != 0 {
                if A::private_state(descriptor) != El1PrivateLeafState::Retired
                    || base < va
                    || base + span > end
                {
                    return Err(OwedTerminalRefusal::LiveTerminal {
                        owed_va: va,
                        owed_len: len,
                        at: cursor,
                        level: level as u8,
                        descriptor,
                    });
                }
                if pass == 1 {
                    visit(RetiredTerminal {
                        slot,
                        descriptor,
                        va: base,
                        span,
                    });
                }
            }
            cursor = base
                .checked_add(span)
                .ok_or(OwedTerminalRefusal::BadRange)?;
        }
    }
    Ok(())
}

/// The edit half of an owed return's settlement: clear each observed retired
/// terminal ([`owed_retired_terminals`]) by compare-and-swap from its exact
/// retired word. The caller holds the MM's editor exclusion, so no ring editor
/// races it, and a retired terminal is invalid, so no hardware walker writes
/// it or caches it. `false`: a word changed under that exclusion, a broken
/// invariant; the terminals cleared before it stay cleared (each was already
/// invalid).
pub fn clear_retired_terminals(
    compare_exchange: &dyn Fn(u64, u64, u64) -> Option<bool>,
    terminals: &[RetiredTerminal],
) -> bool {
    terminals
        .iter()
        .all(|terminal| compare_exchange(terminal.slot, terminal.descriptor, 0) == Some(true))
}
