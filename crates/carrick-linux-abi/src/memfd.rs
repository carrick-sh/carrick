//! What memfd_create(2) is asked for.
use crate::{CloseOnExec, FromArg, call::only_here::OnlyHere};
use carrick_wire::{low_half, wrong};

/// The flags that make sense together, with the same numbers on both CPUs. Any other bit is EINVAL, and so are `MFD_EXEC` and `MFD_NOEXEC_SEAL` together
/// *(record: `nameless`)*.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemfdFlags(u32);
impl MemfdFlags {
    const CLOEXEC: u32 = 1;
    /// `MFD_ALLOW_SEALING`: somebody may seal the file later.
    const MAY_BE_SEALED: u32 = 2;
    const LARGE_PAGES: u32 = 4;
    /// `MFD_NOEXEC_SEAL`: nobody may run it, and a seal holds that.
    const NEVER_RUNS: u32 = 8;
    const MAY_RUN: u32 = 16;
    /// How large the large pages are, as a power of two.
    const SIZE_OF_A_PAGE: u32 = 0x3f << 26;
    pub fn closes(self) -> CloseOnExec {
        CloseOnExec(self.0 & Self::CLOEXEC != 0)
    }
    pub fn wants_large_pages(self) -> bool {
        self.0 & Self::LARGE_PAGES != 0
    }
    pub fn never_runs(self) -> bool {
        self.0 & Self::NEVER_RUNS != 0
    }
}
impl OnlyHere for MemfdFlags {}
impl FromArg for MemfdFlags {
    fn from_arg(raw: u64) -> Option<MemfdFlags> {
        let flags = low_half(raw);
        let has = |one: u32| flags & one != 0;
        let mut known = Self::CLOEXEC
            | Self::MAY_BE_SEALED
            | Self::LARGE_PAGES
            | Self::NEVER_RUNS
            | Self::MAY_RUN;
        if has(Self::LARGE_PAGES) {
            known |= Self::SIZE_OF_A_PAGE
        }
        let both = has(Self::NEVER_RUNS) && has(Self::MAY_RUN);
        let is_right = flags & !known == 0 && !both;
        (is_right || wrong!(MemfdTakesAnyFlag)).then_some(MemfdFlags(flags))
    }
}
