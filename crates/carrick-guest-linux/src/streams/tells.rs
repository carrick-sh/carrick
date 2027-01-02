//! Waits at the face of a socket's end, and tells somebody of whatever is new there. Linux's SIGIO is that: `owner.rs` beside this.
//!
//! **The end's face is the only one that says something has happened.** So nobody hears of anything before it can be seen.
//!
//! **One short lock has all that it knows:** who wants to hear, what has been seen, and whether it waits at the face. Whoever changes one of these looks in the
//! same hold whether it has to wait there. It tells with no lock of its own held, so two words may pass each other.
//!
//! **Nobody hears anything once the call is back that has said so** *(record: `unix_pair_off`)*. Whoever is told looks here once more, in the very hold in
//! which it takes the word: is it still the same time, or has somebody switched it off since? And whoever switches it off, gives it to somebody else or closes
//! the end goes through that hold once before its call is over. So a word that is on its way has either come by then, or finds that it's over.
//!
//! **Only the socket's end takes it away from the face.** Whoever wants to hear no more leaves it there, and the next news finds nobody. Otherwise a grant could
//! still be on its way while it waits there again, and would pass for the newer one. The face has it as long as it waits, and it has the face. So without that
//! end both would stay.
//!
//! A loom model compiles this file too, by its path (`tests/model/tells.rs`).
use super::wrong;
use carrick_kernel::lookout::Times;
use carrick_mem::{Pooled, Ref, Sys};
use carrick_net::{Face, Shows, Waits};
use carrick_sync::{At, Drain, FamilyL, Law, Level, Locked, Node, ObjectL, Observer, WatchL};
use core::ptr;

/// Somebody who wants to hear of it.
pub(crate) trait Hears: Send + Sync + Sized + 'static {
    /// There is news. Two of these may overlap. In the hold in which it takes the word it asks `still`, and if that says no, it takes nothing.
    fn hears(
        this: &Ref<Self>,
        at: &mut At<'_, Drain>,
        still: impl FnOnce(&mut At<'_, FamilyL>) -> bool,
    );
    /// Goes through that hold once. Whoever was in it before has taken its word, and whoever comes after it finds what has changed.
    fn lets_others_finish<H: Level>(this: &Ref<Self>, at: &mut At<'_, H>);
}
pub(crate) struct Tells<O: Hears, S: Sys> {
    face: Face<S>,
    its: Locked<Its<O>, WatchL, S>,
    place: Node<Shows, ObjectL, S>,
}
pub(crate) struct Its<O: Hears> {
    pub(crate) who: Option<Ref<O>>,
    /// Whether `who` wants to hear now.
    pub(crate) is_on: bool,
    /// How often somebody has heard the last of it. A word from an earlier time is for nobody.
    ended: Times,
    /// At the face.
    waits: bool,
    seen: News,
}
/// How often it had come to this end, for a reader and for a writer.
#[derive(Clone, Copy)]
struct News {
    came: Times,
    room_came: Times,
}
impl News {
    const NONE: News = News {
        came: Times::NEVER,
        room_came: Times::NEVER,
    };
    /// Grants come out of their order, so an older one changes nothing.
    fn and(self, shows: &Shows) -> News {
        News {
            came: self.came.max(shows.came),
            room_came: self.room_came.max(shows.room_came),
        }
    }
    /// Whether anybody hears of what is new since then. That nothing can be sent any more is news to a writer. But either this side has wanted it so, or the
    /// other one reads no more, and then Linux says nothing *(record: `unix_pair_owner`)*.
    fn is_told(self, now: &Shows) -> bool {
        let has_room = now.room_came > self.room_came
            && (!now.sends_no_more() || wrong!(AnOwnerHearsOfItsOwnEnd));
        now.came > self.came || has_room
    }
}
impl<O: Hears> Law for Its<O> {
    /// Whoever changes it asks for that: [`Tells::changes`].
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<O: Hears> Its<O> {
    fn wanted(&self) -> Option<&Ref<O>> {
        self.who.as_ref().filter(|_| self.is_on)
    }
    fn waits<S: Sys>(&mut self, tells: &Ref<Tells<O, S>>, at: &mut At<'_, WatchL>) {
        if wrong!(WhatComesMeanwhileIsSeen) {
            self.seen = self.seen.and(&tells.face.looks(at))
        }
        let News { came, room_came } = self.seen;
        let news = Waits::News { came, room_came };
        self.waits = true;
        (tells.face).enrol(at, tells, |tells: &Tells<O, S>| &tells.place, news)
    }
}
impl<O: Hears, S: Sys> Pooled for Tells<O, S> {
    /// It isn't at the face any more, or that would have it: [`Tells::ends`].
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl<O: Hears, S: Sys> Tells<O, S> {
    pub(crate) fn new(face: Face<S>) -> Self {
        let its = Its {
            who: None,
            is_on: false,
            ended: Times::NEVER,
            waits: false,
            seen: News::NONE,
        };
        Tells {
            face,
            its: Locked::new(its),
            place: Node::new(),
        }
    }
    pub(crate) fn looks<H: Level, R>(
        &self,
        at: &mut At<'_, H>,
        look: impl FnOnce(&Its<O>) -> R,
    ) -> R {
        self.its.with(at, |its, _| look(its))
    }
    /// What lies there as somebody begins to hear is no news *(record: `unix_pair_owner`)*. That holds too if it still waits there from an earlier time.
    pub(crate) fn changes<H: Level>(
        this: &Ref<Self>,
        at: &mut At<'_, H>,
        change: impl FnOnce(&mut Its<O>),
    ) {
        let before = this.its.with(at, |its, at| {
            let before = its.wanted().cloned();
            change(its);
            let is_the_same = match (&before, its.wanted()) {
                (Some(before), Some(now)) => ptr::eq(&raw const **before, &raw const **now),
                (None, _) | (_, None) => false,
            };
            if before.is_some() && !is_the_same {
                its.ended.once_more()
            }
            if its.wanted().is_none() || before.is_some() {
                return before.filter(|_| !is_the_same);
            }
            if !its.waits || !wrong!(OldNewsIsNews) {
                its.seen = its.seen.and(&this.face.looks(at))
            }
            if !its.waits {
                its.waits(this, at)
            }
            None
        });
        Self::is_over_for(before, at)
    }
    fn is_over_for<H: Level>(who: Option<Ref<O>>, at: &mut At<'_, H>) {
        if let Some(who) = who.filter(|_| !wrong!(NobodyWaitsForALateWord)) {
            O::lets_others_finish(&who, at)
        }
    }
    /// The socket goes, and nobody changes this any more. A grant that is still on its way finds nobody who wants to hear.
    pub(crate) fn ends(&self, at: &mut At<'_, Drain>) {
        if wrong!(AnEndStaysWithItsOwner) {
            return;
        }
        let before = self.its.with(at, |its, at| {
            if its.waits {
                self.face.withdraw(at, &self.place)
            }
            its.ended.once_more();
            if wrong!(AGrantFindsAnOwnerThatHasGone) {
                return None;
            }
            its.who.take()
        });
        Self::is_over_for(before, at)
    }
}
impl<O: Hears, S: Sys> Observer<Shows> for Tells<O, S> {
    type Ref = Ref<Self>;
    fn granted(this: &Self::Ref, at: &mut At<'_, Drain>, now: Shows) {
        let who = this.its.with(at, |its, at| {
            its.waits = false;
            let is_told = its.seen.is_told(&now);
            its.seen = its.seen.and(&now);
            let who = its.wanted().cloned()?;
            if !wrong!(AnOwnerHearsOnlyOnce) {
                its.waits(this, at)
            }
            is_told.then_some((who, its.ended))
        });
        if let Some((who, ended)) = who {
            O::hears(&who, at, |at| {
                let (is_wanted, now) = this.looks(at, |its| (its.wanted().is_some(), its.ended));
                let is_late = now != ended && !(is_wanted && wrong!(AnOldWordIsForTheNextTime));
                !is_late || wrong!(ALateWordIsTaken)
            })
        }
    }
}
