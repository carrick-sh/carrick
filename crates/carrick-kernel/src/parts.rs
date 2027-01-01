//! Something of another crate's whose end may be long, such as all names of a tree of files. The kernel's own things with such an end have
//! [`InParts`] themselves.
use crate::lookout::{InParts, ends_in_parts, ends_later, goes_on};
use carrick_mem::{Pooled, Ref, Sys};
use carrick_sync::{At, Drain, NextPart};
use core::{marker::PhantomData, mem::offset_of, ops::Deref};

/// What an end consists of.
pub trait Ends<S: Sys>: Send + Sync + 'static {
    /// Some of it goes. True if there may be more. Each lock that it takes is held for a short time only, and so is the whole part.
    fn loses_a_few(&self, at: &mut At<'_, Drain>) -> bool;
}
/// It ends a few at a time, and between two parts the running thread may do something else.
pub struct Portions<T, S> {
    of: T,
    rest: NextPart,
    its: PhantomData<fn() -> S>,
}
impl<T: Ends<S>, S: Sys> Portions<T, S> {
    pub fn new(of: T) -> Self {
        Portions {
            of,
            rest: NextPart::new(goes_on::<Self, S>),
            its: PhantomData,
        }
    }
    /// A few go now, and the others as the running thread [finishes](crate::finishes) that. Nobody else can reach it any more, so nobody
    /// calls this twice.
    pub fn ends(this: Ref<Self>, at: &mut At<'_, Drain>) {
        ends_in_parts(this, at)
    }
    /// Nothing goes now. For something whose end ends another one like it, and so on: each of them is a part of its own then. As with
    /// [`ends`](Self::ends), nobody else can reach it.
    pub fn ends_later(this: Ref<Self>) {
        ends_later(this)
    }
}
impl<T, S> Deref for Portions<T, S> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.of
    }
}
impl<T: Ends<S>, S: Sys> Pooled for Portions<T, S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl<T: Ends<S>, S: Sys> InParts<S> for Portions<T, S> {
    const REST: usize = offset_of!(Self, rest);
    fn loses_a_few(&self, at: &mut At<'_, Drain>) -> bool {
        self.of.loses_a_few(at)
    }
}
