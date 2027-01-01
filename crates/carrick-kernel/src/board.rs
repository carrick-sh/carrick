//! One gate with all that can be seen of a thing, in an object of its own.
//!
//! **It knows nobody.** So whoever watches has only this, and keeps nothing else there: no file stays open, and no connection.
//!
//! **Any change may have many to tell,** and each hold looks at 64. Whoever may pause goes on with the others itself ([`changes`](Board::changes)). At a
//! drain point nobody may pause ([`changes_at_a_drain`](Board::changes_at_a_drain)). There the running thread goes on before its call goes back, as with
//! all that it has let go.
//!
//! **Two threads may change one board at a drain point.** Only one of them has the rest then. It says that it has it no more *before* it looks, so it
//! sees all that the other one changed before it asked. `model/boards.rs` tries that.
use crate::{
    AllIdle, Finding,
    lookout::{InParts, goes_on, goes_on_later},
};
use carrick_mem::{Pooled, Ref, Sys};
use carrick_sync::{
    At, Current, Drain, Ended, Gate, Law, Left, Level, Locked, MayAllocate, MayWaitForever,
    NextPart, Node, ObjectL, Observer, OnlyLooks, Round, Until, Watch, WatchL,
};
use carrick_wire::wrong;
use core::mem::{offset_of, replace};

/// See above. `T` is what it says.
pub struct Board<T: OnlyLooks, S: Sys> {
    says: Gate<T, ObjectL, S>,
    rest: NextPart,
    whose: Locked<Whose, WatchL, S>,
}
/// Who goes on with those at whom nobody has looked yet.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Whose {
    Nobodys,
    /// Some thread's, and it hasn't begun with its next part.
    Somebodys,
}
impl Law for Whose {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<T: OnlyLooks + Sync, S: Sys> Pooled for Board<T, S> {
    /// Whoever watched has gone before.
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl<T: OnlyLooks + Sync, S: Sys> Board<T, S> {
    pub fn new(says: T) -> Self {
        Board {
            says: Gate::new(says),
            rest: NextPart::new(goes_on::<Self, S>),
            whose: Locked::new(Whose::Nobodys),
        }
    }
    pub fn reads<H: Level>(&self, at: &mut At<'_, H>) -> T {
        self.says.reads(at)
    }
    /// Changes it, and tells all who wait for that. A kill changes nothing.
    pub fn changes<H: MayAllocate>(&self, at: &mut At<'_, H>, f: impl FnOnce(&mut T)) {
        let round = self.changes_now(at, f);
        self.goes_on(at, round)
    }
    /// The first hold of that alone, for whoever may pause only later. Then they [go on](Self::goes_on).
    pub fn changes_now<H: Level>(&self, at: &mut At<'_, H>, f: impl FnOnce(&mut T)) -> Round {
        self.says.changes(at, f)
    }
    pub fn goes_on<H: MayAllocate>(&self, at: &mut At<'_, H>, round: Round) {
        self.says.goes_on(at, round)
    }
    /// The same for whoever can't pause. The running thread [finishes](crate::finishes) it.
    pub fn changes_at_a_drain(this: &Ref<Self>, at: &mut At<'_, Drain>, f: impl FnOnce(&mut T)) {
        let left = this.says.changes_at_a_drain(at, f);
        if this.has_to_go_on(at, left) {
            // SAFETY: it has just been on nobody's way.
            unsafe { goes_on_later(this.clone(), at) }
        }
    }
    /// Somebody is left, and no other thread has them.
    fn has_to_go_on(&self, at: &mut At<'_, Drain>, left: Left) -> bool {
        if left == Left::Nobody || wrong!(ABoardForgetsTheRest) {
            return false;
        }
        let whose = self
            .whose
            .with(at, |whose, _| replace(whose, Whose::Somebodys));
        whose == Whose::Nobodys
    }
    /// Sleeps until `want` is there. It may be gone again by the time that this returns.
    pub fn sleeps<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        want: T::Want,
        until: Until,
    ) -> Result<T::Got, Ended> {
        self.says.wait(at, me, want, until)
    }
    /// One of several that somebody waits for.
    pub fn watch<'a>(&'a self, me: &Current<'a, S>, want: T::Want) -> Watch<'a, T, ObjectL, S> {
        Watch::new(&self.says, me, want)
    }
    /// An object waits here, without a thread.
    pub fn enrol<H: Level, O: Observer<T>>(
        &self,
        at: &mut At<'_, H>,
        of: &O::Ref,
        node: fn(&O) -> &Node<T, ObjectL, S>,
        want: T::Want,
    ) {
        self.says.enrol(at, of, node, want)
    }
    pub fn withdraw<H: Level>(&self, at: &mut At<'_, H>, node: &Node<T, ObjectL, S>) {
        self.says.withdraw(at, node);
    }
    /// For the idle check.
    pub fn audit(
        &self,
        idle: &mut AllIdle<'_, S>,
        node: &Node<T, ObjectL, S>,
    ) -> Result<(), Finding> {
        idle.look(&self.says, node)
    }
}
impl<T: OnlyLooks + Sync, S: Sys> InParts<S> for Board<T, S> {
    const REST: usize = offset_of!(Self, rest);
    /// True if this thread has to go on once more.
    fn loses_a_few(&self, at: &mut At<'_, Drain>) -> bool {
        let says_so_late = wrong!(ABoardSaysLateThatItLooks);
        if !says_so_late {
            self.whose.with(at, |whose, _| *whose = Whose::Nobodys)
        }
        let left = self.says.looks_on(at);
        if says_so_late {
            self.whose.with(at, |whose, _| *whose = Whose::Nobodys)
        }
        self.has_to_go_on(at, left)
    }
}
