//! The page that a handler goes back to if its program brings no way of its own: no `SA_RESTORER`, sigreturn(2).
//!
//! On x86-64 such a handler can't run at all, and Linux sends SIGSEGV instead. On arm64 a C library needn't bring one, and glibc doesn't.
//! There Linux maps a page of its own into each program, and so does this. It's a page of the kernel's file. So all programs have one
//! together, none may write to it, and it takes no memory. A program may take it out, as on Linux. Then the end of its next handler is a SIGSEGV.
//! If it moves the page to another place, its handlers go back there.
//!
//! Where a program has it is up to its memory: [`About::way_back`](crate::about::About::way_back).
use crate::{
    CpuOf, LinuxRegs,
    load::Loader,
    memory::{Counted, Kept, Promise},
};
use carrick_arch::{Arch, PAGE, Pages, Rights, UserVa};
use carrick_linux_abi::{Cpu, RestorerPolicy, WayBack};
use carrick_mem::{
    KernelPage, MapError, Mapped, MemObject, NewMapping, PageNr, Source, Space, Sys,
};
use carrick_wire::StartError;

const RUNS: Rights = Rights {
    write: false,
    execute: true,
};
static ITS_PAGE: KernelPage<WayBack, { PAGE - size_of::<WayBack>() }> =
    KernelPage::new(WayBack::ARM64);
/// Puts it into a program that is being loaded, where the program's own `mmap` would put a page. `None` if its CPU has none.
pub(crate) fn maps<S: Sys>(
    space: &Space<S>,
    by: &mut impl Loader<S>,
) -> Result<Option<UserVa>, StartError>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    let RestorerPolicy::WayBack = CpuOf::<S>::RESTORER_POLICY else {
        return Ok(None);
    };
    let object = by.with(|at, _| MemObject::of_the_kernel(at, &ITS_PAGE))?;
    let new = NewMapping {
        rights: Some(RUNS),
        mark: is_shared().mark(),
        what: Mapped::Shared(Source {
            object,
            first: PageNr(0),
            most: RUNS,
            keeps: None,
        }),
    };
    let there = by.with(|at, me| {
        space.change(at, me, |all, at| {
            let range = all.gap(at, me, PAGES).ok_or(MapError::NoMemory)?;
            all.map(at, me, range, new)?;
            Ok::<_, MapError>(range.start)
        })
    })?;
    Ok(Some(there))
}
const PAGES: Pages = Pages(1);
fn is_shared() -> Kept {
    Kept {
        is_shared: true,
        ..Promise::Waived.into()
    }
}
/// What a program's limits count of it before it begins.
pub(crate) fn counts<S: Sys>(all: &mut Counted)
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    if let RestorerPolicy::WayBack = CpuOf::<S>::RESTORER_POLICY {
        all.adds(PAGES, Some(RUNS), is_shared())
    }
}
