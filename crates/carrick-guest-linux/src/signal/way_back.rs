//! The page that a handler goes back to if its program brings no way of its own: no `SA_RESTORER`, sigreturn(2).
//!
//! On x86-64 such a handler can't run at all, and Linux sends SIGSEGV instead. On arm64 a C library needn't bring one, and glibc doesn't.
//! There Linux maps a page of its own into each program, and so does this. All programs of the machine have one page together, and none may
//! write to it. A program may take it out, as on Linux. Then the end of its next handler is a SIGSEGV.
//!
//! Where a program has it is up to its memory: [`About::way_back`](crate::about::About::way_back).
use crate::{
    CpuOf, LinuxRegs,
    load::Loader,
    memory::{Counted, Kept, Promise},
};
use carrick_arch::{Arch, Pages, Rights, UserVa};
use carrick_linux_abi::{Cpu, RestorerPolicy, WayBack};
use carrick_mem::{
    MapError, Mapped, MemObject, NewMapping, NoMemory, PageNr, Ref, Source, Space, Sys,
};
use carrick_sync::{At, Law, Level, Locked, ObjectL, Top};
use carrick_wire::{StartError, must};

const RUNS: Rights = Rights {
    write: false,
    execute: true,
};
/// The one page. The first program that needs it brings it, and then it's there for as long as the machine.
pub(crate) struct OnePage<S: Sys>(Locked<Its<S>, ObjectL, S>);
struct Its<S: Sys>(Option<Ref<MemObject<S>>>);
impl<S: Sys> Law for Its<S> {
    /// Nobody waits for it: whoever finds none brings one.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<S: Sys> Default for OnePage<S> {
    fn default() -> Self {
        OnePage(Locked::new(Its(None)))
    }
}
impl<S: Sys> OnePage<S> {
    fn object(&self, at: &mut At<'_, Top>, code: &WayBack) -> Result<Ref<MemObject<S>>, NoMemory> {
        let there = self.0.with(at, |Its(its), _| its.clone());
        if let Some(its) = there {
            return Ok(its);
        }
        let mut new = Some(MemObject::begins_with(at, code)?);
        // Another program may have brought one meanwhile. Then ours goes again.
        let its = self.0.with(at, |Its(its), _| {
            if its.is_none() {
                *its = new.take()
            }
            its.clone()
        });
        Ok(must(its, "somebody has brought it"))
    }
}
/// Puts it into a program that is being loaded, where the program's own `mmap` would put a page. `None` if its CPU has none.
pub(crate) fn maps<S: Sys>(
    space: &Space<S>,
    by: &mut impl Loader<S>,
    page: &OnePage<S>,
) -> Result<Option<UserVa>, StartError>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    let RestorerPolicy::WayBack(code) = CpuOf::<S>::RESTORER_POLICY else {
        return Ok(None);
    };
    let object = by.with(|at, _| page.object(at, &code))?;
    let new = NewMapping {
        rights: Some(RUNS),
        mark: is_shared().mark(),
        what: Mapped::Shared(Source {
            object,
            first: PageNr(0),
            most: RUNS,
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
    if let RestorerPolicy::WayBack(_) = CpuOf::<S>::RESTORER_POLICY {
        all.adds(PAGES, Some(RUNS), is_shared())
    }
}
