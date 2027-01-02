//! Pages that come before anybody touches them: `MAP_POPULATE` and `MAP_LOCKED` of mmap(2), and `MADV_POPULATE_READ` and
//! `MADV_POPULATE_WRITE` of madvise(2). The program `populate` asks real Linux.
//!
//! Each page comes as from a touch: [`Space::brings`](carrick_mem::Space::brings) goes the way of a page fault. So nothing here knows what
//! a page is made of. Others have their turn between two portions, and a kill ends it there.
use crate::linux::Early;
use carrick_arch::{Access, PAGE, UserVa, VaRange};
use carrick_kernel::Cx;
use carrick_linux_abi::Errno;
use carrick_mem::{NoAccess, Shows, Sys, TouchError, UserRange};
use carrick_sync::Killed;
use carrick_wire::{must, wrong};
use core::num::NonZeroUsize;

/// So much comes before others have their turn.
///
/// Bare: a count of bytes.
const PORTION: NonZeroUsize = NonZeroUsize::new(16 * PAGE).unwrap();

/// Why not all pages have come. Those before the first that couldn't are there.
enum Ends {
    Killed(Killed),
    /// This page can't come.
    At(UserVa, TouchError),
}
impl From<Killed> for Ends {
    fn from(why: Killed) -> Ends {
        Ends::Killed(why)
    }
}
#[expect(
    clippy::disallowed_methods,
    reason = "the pages have been checked, and `in_portions` wants bytes"
)]
fn bring<S: Sys>(cx: &mut Cx<'_, S>, range: VaRange, access: Access) -> Result<(), Ends> {
    let len = must(
        usize::try_from(range.pages.bytes()).ok(),
        "it's a part of the user half",
    );
    let all = must(
        UserRange::new(range.start.get(), len),
        "it's in the user half",
    );
    cx.in_portions(all, PORTION, |cx, part| {
        let mut rest = part;
        while let Some(page) = rest.first() {
            let done = cx.space.brings(&mut cx.at, &cx.me, page, access);
            done.map_err(|why| Ends::At(page, why))?;
            rest = must(rest.split_at(PAGE), "these are whole pages").1
        }
        Ok(())
    })
}
/// A new mapping gets its pages. The first that can't come ends that, and nobody hears of it: mmap(2).
///
/// A page that is the program's own comes as if it had written there, so it's a copy already. All others come as if it had read them
/// *(record of `populate`)*.
pub(super) fn of_a_mapping<S: Sys>(
    cx: &mut Cx<'_, S>,
    range: VaRange,
    access: Access,
) -> Result<(), Killed> {
    match bring(cx, range, access) {
        Err(Ends::Killed(why) | Ends::At(_, TouchError::Killed(why))) => Err(why),
        Ok(()) | Err(Ends::At(..)) => Ok(()),
    }
}
/// The same for memory that is there already: madvise(2). The program hears why it ended. A hole is ENOMEM, as no memory is, a page
/// that the program may not use like that is EINVAL, and one that a file doesn't have is EFAULT.
pub(super) fn as_advised<S: Sys>(
    cx: &mut Cx<'_, S>,
    range: VaRange,
    access: Access,
) -> Result<(), Early> {
    let (page, why) = match bring(cx, range, access) {
        Ok(()) => return Ok(()),
        Err(Ends::Killed(why)) => return Err(why.into()),
        Err(Ends::At(page, why)) => (page, why),
    };
    let errno = match why {
        TouchError::Killed(why) => return Err(why.into()),
        TouchError::NoMemory | TouchError::Fault(NoAccess::NothingThere) => Errno::ENOMEM,
        TouchError::Fault(_) if is_kept_free(cx, page)? => Errno::ENOMEM,
        TouchError::Fault(NoAccess::NotAllowed | NoAccess::PageNotAllowed | NoAccess::OnlyData) => {
            Errno::EINVAL
        }
        TouchError::PastTheEnd | TouchError::NoRoom if !wrong!(ThePastOfAFileIsAHole) => {
            Errno::EFAULT
        }
        TouchError::PastTheEnd | TouchError::NoRoom => Errno::ENOMEM,
    };
    Err(errno.into())
}
/// What is kept free below a stack is nothing to a program.
fn is_kept_free<S: Sys>(cx: &mut Cx<'_, S>, page: UserVa) -> Result<bool, Killed> {
    let here = VaRange {
        start: page,
        pages: carrick_arch::Pages(1),
    };
    let me = &cx.me;
    cx.space.change(&mut cx.at, me, |all, at| {
        let part = all.first_in(at, me, here);
        Ok(part.is_some_and(|part| part.shows == Shows::Nothing))
    })
}
