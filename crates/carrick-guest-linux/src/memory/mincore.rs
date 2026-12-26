//! mincore(2): which pages of a program are in memory. The program `mincore` asks real Linux.
use crate::{
    CpuOf, LinuxRegs, RoomForPages, arguments,
    linux::{Early, LinuxThread},
};
use carrick_arch::{Arch, Pages};
use carrick_kernel::Cx;
use carrick_linux_abi::{Cpu, Errno, InMemory, Length, MarkedVa, Stretch};
use carrick_mem::{AreThere, Behind, Sys};
use carrick_sync::Killed;
use carrick_wire::wrong;

arguments! {
    pub(crate) struct MincoreArgs<C: Cpu> {
        at: MarkedVa<C>,
        len: Length,
        to: RoomForPages,
    }
}
/// After so many looks the others have a turn. That's 2 MiB of the program.
const LOOKS: usize = 8;
/// mincore(2). Nothing comes into memory by it.
///
/// Linux's order *(record of `mincore`)*: an address inside a page (EINVAL), one outside of the user half (ENOMEM), and then a range that
/// isn't all in there (ENOMEM too). A place for the answer that isn't all in the user half is EFAULT, also for no page at all.
/// Then it goes from page to page, and writes as it goes. So a hole is ENOMEM, and what is before it has its answer.
pub(crate) fn mincore<S: Sys>(
    cx: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    args: MincoreArgs<CpuOf<S>>,
) -> Result<(), Early>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    let (at, len) = (args.at.read(), args.len.read());
    if !at.is_whole_page() && !wrong!(APageMayBeginAnywhere) {
        return Err(Errno::EINVAL.into());
    }
    if at.start().is_none() && !wrong!(NoPageIsAnywhere) {
        return Err(Errno::ENOMEM.into());
    }
    let range = match at.stretch(len) {
        _ if len.is_none() => None,
        Stretch::Whole(range) => Some(range),
        Stretch::CutOff(_) | Stretch::Outside | Stretch::Wraps => {
            return Err(Errno::ENOMEM.into());
        }
    };
    let pages = range.map_or(Pages(0), |range| range.pages);
    let mut to = args.to.read().for_all(pages)?;
    let Some(range) = range else {
        return Ok(());
    };
    let (mut next, mut looks) = (range, 0_usize);
    loop {
        let me = &cx.me;
        let there = cx.space.change(&mut cx.at, me, |all, at| {
            Ok::<_, Killed>(all.which_are_there(at, me, next))
        })?;
        let mut all = [InMemory::NO; AreThere::MOST];
        for (says, is_there) in all.iter_mut().zip(there.each()) {
            if *is_there && (next == range || !wrong!(OnlyTheFirstLookSees)) {
                *says = InMemory::YES
            }
        }
        if !(matches!(there.behind, Behind::AHole) && wrong!(AHoleHidesWhatIsBefore)) {
            to.put_next(cx, all, there.each().len())?
        }
        next = match there.behind {
            Behind::Nothing => return Ok(()),
            Behind::AHole => return Err(Errno::ENOMEM.into()),
            Behind::More(range) => range,
        };
        looks = looks.saturating_add(1);
        if looks == LOOKS && !wrong!(ALookAtPagesNeverBreathes) {
            looks = 0;
            cx.breathe()?
        }
    }
}
