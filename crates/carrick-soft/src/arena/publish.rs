//! The instruction publication leaf: the only inline assembly in this
//! crate. It runs on the host CPU against this crate's own mapping and makes
//! no system call.
//!
//! Native publication exists on x86_64 and on Linux arm64 only. macOS arm64
//! needs MAP_JIT and `pthread_jit_write_protect_np` rather than raw cache
//! maintenance on an ordinary mapping; that path belongs to the HVF lane, so
//! every host other than those two gets `PublishError::UnsupportedHost`.

/// Why written bytes could not be made visible to instruction fetch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublishError {
    /// This host has no native instruction publication sequence here (every
    /// host but x86_64 and Linux arm64, macOS arm64 included).
    UnsupportedHost,
}

/// Make `len` bytes just stored at `start` visible to this host's instruction fetch.
///
/// The code is written through one address and runs at another. Intel asks for a serializing instruction in between, on
/// the CPU that runs it (Software Developer's Manual, volume 3A, "Self-Modifying Code"). There is none here. What there
/// is: a system call (or the buffer's `mprotect`), and thousands of instructions. 1.7c decides whether that will do.
#[cfg(target_arch = "x86_64")]
pub(crate) fn publish_instructions(_start: *const u8, _len: usize) -> Result<(), PublishError> {
    Ok(())
}

/// Arm ARM DDI0487 B2.4.4 (concurrent modification and execution of
/// instructions): clean each written data-cache line to the point of
/// unification (`DC CVAU`), `DSB ISH`, invalidate each instruction-cache
/// line to the point of unification (`IC IVAU`), `DSB ISH`, then `ISB`.
/// Line sizes come from CTR_EL0 (DminLine 19:16 and IminLine 3:0, log2 of
/// the line in words); IDC (bit 28) and DIC (bit 29) say the clean or the
/// invalidation is not needed for coherence on this host. Linux only: EL0
/// access to CTR_EL0 and the EL0 cache maintenance instructions are what
/// Linux arm64 provides; macOS arm64 is refused below.
#[cfg(all(target_arch = "aarch64", target_os = "linux"))]
pub(crate) fn publish_instructions(start: *const u8, len: usize) -> Result<(), PublishError> {
    let ctr: u64;
    // SAFETY: CTR_EL0 is readable at EL0 on the supported hosts. Its line
    // strides and coherence bits determine which maintenance to issue below.
    unsafe {
        core::arch::asm!("mrs {}, ctr_el0", out(reg) ctr, options(nomem, nostack, preserves_flags));
    }
    let begin = start as usize;
    let end = begin.saturating_add(len);
    if ctr & (1 << 28) == 0 {
        for address in lines(begin, end, ctr >> 16) {
            // SAFETY: `address` lies in a line of this owner's live mapping,
            // which is readable; DC CVAU only cleans the line.
            unsafe {
                core::arch::asm!("dc cvau, {}", in(reg) address, options(nostack, preserves_flags));
            }
        }
    }
    // SAFETY: a barrier with no operands; it orders the cleans before what follows.
    unsafe { core::arch::asm!("dsb ish", options(nostack, preserves_flags)) };
    if ctr & (1 << 29) == 0 {
        for address in lines(begin, end, ctr) {
            // SAFETY: as for DC CVAU; IC IVAU only invalidates the line.
            unsafe {
                core::arch::asm!("ic ivau, {}", in(reg) address, options(nostack, preserves_flags));
            }
        }
        // SAFETY: a barrier with no operands; it completes the invalidations.
        unsafe { core::arch::asm!("dsb ish", options(nostack, preserves_flags)) };
    }
    // SAFETY: a context synchronization event with no operands.
    unsafe { core::arch::asm!("isb", options(nostack, preserves_flags)) };
    Ok(())
}

/// Where each cache line begins that has a byte in `begin..end`. The lowest four bits of `size` say how long a line is, as
/// CTR_EL0 does: 4 bytes, doubled so many times.
#[cfg(any(test, all(target_arch = "aarch64", target_os = "linux")))]
fn lines(begin: usize, end: usize, size: u64) -> impl Iterator<Item = usize> {
    let line = 4usize << (size & 0xf);
    (begin & line.wrapping_neg()..end).step_by(line)
}

#[cfg(test)]
mod tests {
    use super::lines;

    #[test]
    fn each_line_once() {
        let of = |begin, end, size| lines(begin, end, size).collect::<Vec<_>>();
        // 64 bytes, and the bits above the fourth are somebody else's.
        assert_eq!(of(0x1007, 0x1081, 0x54), [0x1000, 0x1040, 0x1080]);
        assert_eq!(of(0x1040, 0x1080, 4), [0x1040], "it ends with its line");
        assert_eq!(of(0x1007, 0x1007, 5), [0x1000], "one too many does no harm");
        assert_eq!(of(0x1000, 0x1000, 4), [], "nothing");
        let last = usize::MAX & !0x3f;
        assert_eq!(of(usize::MAX - 1, usize::MAX, 4), [last], "the very last");
    }
}
