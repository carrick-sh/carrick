//! What the scenarios bring: a place where a program hears of its operations, as a personality has one, and a page that comes from far away.
//!
//! **The operations themselves are the kernel's own,** in `operations.rs` of this crate.
use crate::operations::{By, Ends, Here, HowItEnds};
use carrick_mem::{Pooled, Ref, Sys};
use carrick_sync::{At, Drain, Gate, ObjectL, State, Until};
use std::{sync::Arc, vec::Vec};

/// Which operation of its program, as the scenario calls it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Its(pub u8);
/// The memory of an operation waits for this page, if the scenario has one: in its call, or in the thread. In the kernel the copy itself would.
pub type NeedsPage<S> = (By, Arc<Gate<Page, ObjectL, S>>);
/// A page of a program that comes from far away, or never.
pub struct Page {
    pub is_there: bool,
}
impl State for Page {
    type Shared = ();
    type Want = ();
    type Got = ();
    const NAME: &'static str = "a page of the model's";
    fn ready(&self, _: &(), (): &()) -> bool {
        self.is_there
    }
    fn take(&mut self, _: &(), (): &()) {}
}
/// Says how the try ends, if its page never comes.
pub fn waits_for<S: Sys>(
    page: Option<&NeedsPage<S>>,
    here: &mut Here<'_, '_, S>,
    by: By,
) -> Option<crate::pipe::Moved> {
    let (_, page) = page.filter(|(who, _)| *who == by)?;
    let why = page.wait(here.at, here.me, (), Until::default()).err()?;
    let end = why.into();
    Some(crate::pipe::Moved { bytes: 0, end })
}
/// Where a program hears of its operations. The personality's: a port, or a queue.
pub struct Place<S: Sys> {
    pub told: Gate<Told, ObjectL, S>,
    /// So many ends it had heard of as it went. It outlives the place.
    pub last: Arc<std::sync::Mutex<Option<usize>>>,
}
impl<S: Sys> Pooled for Place<S> {
    fn last(&mut self, at: &mut At<'_, Drain>) {
        let many = self.told.with(at, |told, _| told.0.len());
        *self.last.lock().expect("nobody has it") = Some(many)
    }
}
#[derive(Default)]
pub struct Told(Vec<(Its, HowItEnds)>);
impl Told {
    fn hears(&mut self, nr: Its, how: HowItEnds) {
        let twice = self.0.iter().any(|(one, _)| *one == nr);
        assert!(!twice, "an operation has two ends");
        self.0.push((nr, how))
    }
}
/// Waits until so many have ended, and hears of all.
impl State for Told {
    type Shared = ();
    type Want = usize;
    type Got = Vec<(Its, HowItEnds)>;
    const NAME: &'static str = "the ends of operations";
    fn ready(&self, _: &(), many: &usize) -> bool {
        self.0.len() >= *many
    }
    fn take(&mut self, _: &(), _: &usize) -> Self::Got {
        self.0.clone()
    }
}
/// What a personality keeps of one operation: its count on the place.
pub struct Tells<S: Sys> {
    pub nr: Its,
    pub place: Ref<Place<S>>,
}
impl<S: Sys> Pooled for Tells<S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl<S: Sys> Ends<S> for Tells<S> {
    fn ends(&self, here: &mut Here<'_, '_, S>, how: HowItEnds) {
        (self.place.told).with(here.at, |told, _| told.hears(self.nr, how))
    }
}
