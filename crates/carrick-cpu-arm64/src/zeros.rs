//! How much memory this CPU clears with one instruction.
use carrick_arch::PAGE;
use carrick_wire::wrong;

/// So many bytes `DC ZVA` clears at once, wherever in them its address is. A power of two, and at most a page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ZeroBlock(usize);
impl ZeroBlock {
    /// `DZP` in `DCZID_EL0`: the instruction would trap here.
    pub const PROHIBITED: u64 = 1 << 4;
    /// `BS`: the block's size in words of 4 bytes, as a power of two.
    const SIZE: u64 = 15;
    /// What `DCZID_EL0` says. None if the kernel may not use it, or if whole pages can't be made of such blocks.
    pub fn of(id: u64) -> Option<ZeroBlock> {
        let block = ZeroBlock(4 << (id & Self::SIZE));
        let allowed = id & Self::PROHIBITED == 0 || wrong!(NobodyAsksWhetherItMay);
        let fits = block.0 <= PAGE || wrong!(ABlockMayBeTwoPages);
        (allowed && fits).then_some(block)
    }
    pub fn bytes(self) -> usize {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_block_is_used_only_where_it_may_be() {
        for (id, want) in [
            (0b0_0000, Some(4)),
            (0b0_0100, Some(64)), // an M4, a Neoverse, and our own soft CPU
            (0b0_1010, Some(4096)),
            (0b0_1011, None), // two pages at once
            (0b0_1111, None),
            (0b1_0100, None),
            (0b1_0000, None),
        ] {
            let is = ZeroBlock::of(id).map(ZeroBlock::bytes);
            assert_eq!(is, want, "`DCZID_EL0` is {id:#b}");
        }
    }
}
