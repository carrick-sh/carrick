//! Whoever gets SIGIO from an end of a pair of Unix sockets: fcntl(2), `F_SETOWN` and `O_ASYNC`, and `FIOASYNC` in ioctl(2).
//!
//! **The end's face is the only one that says something has happened.** Here is an object that waits there for news, as an `epoll` would that wants to hear of
//! each change. So a signal never comes before whatever it's about can be seen.
//!
//! **One short lock has all that it knows:** the owner, whether signals are wanted, and whether it waits at the face. Whoever changes that looks in the same hold
//! whether it has to wait there. It sends with no lock held.
//!
//! **Only the end of the socket takes it away from the face.** Whoever wants no more signals leaves it there, and the next news finds that nobody wants it.
//! Otherwise a grant could still be on its way while it waits there again, and would pass for the newer one.
use super::Socket;
use crate::{
    family::Member,
    linux::{Early, LinuxThread},
};
use carrick_kernel::{Cx, lookout::Times};
use carrick_linux_abi::{Errno, Pid, Whom};
use carrick_mem::{Pooled, Ref, Sys};
use carrick_net::{Face, Shows, Waits};
use carrick_sync::{At, Drain, Law, Level, Locked, Node, ObjectL, Observer, Top, WatchL};
use carrick_wire::wrong;

/// What one end tells its owner.
pub(crate) struct Tells<S: Sys> {
    face: Face<S>,
    its: Locked<Its<S>, WatchL, S>,
    place: Node<Shows, ObjectL, S>,
}
struct Its<S: Sys> {
    /// It may have ended by now, and somebody else may have its number. That one never hears anything.
    owner: Option<Ref<Member<S>>>,
    /// `O_ASYNC`
    is_on: bool,
    at_the_face: AtTheFace,
    seen: News,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum AtTheFace {
    Not,
    Waits,
    /// The socket has gone.
    NeverAgain,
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
    fn of(shows: &Shows) -> News {
        News {
            came: shows.came,
            room_came: shows.room_came,
        }
    }
    /// Whether the owner hears of what is new since then. That nothing can be sent any more is news to a writer. But either this side has wanted it so, or the
    /// other one has, and then Linux says nothing *(record: `unix_pair_owner`)*.
    fn is_a_signal(self, now: &Shows) -> bool {
        let has_room = now.room_came > self.room_came
            && (!now.sends_no_more() || wrong!(AnOwnerHearsOfItsOwnEnd));
        now.came > self.came || has_room
    }
}
impl<S: Sys> Law for Its<S> {
    /// Whoever changes it asks for that: [`Tells::changes`].
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<S: Sys> Its<S> {
    fn wanted(&self) -> Option<&Ref<Member<S>>> {
        self.owner.as_ref().filter(|_| self.is_on)
    }
}
impl<S: Sys> Pooled for Tells<S> {
    /// It isn't at the face any more, or that would have it: [`Tells::ends`].
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl<S: Sys> Tells<S> {
    pub(super) fn new(face: Face<S>) -> Self {
        let its = Its {
            owner: None,
            is_on: false,
            at_the_face: AtTheFace::Not,
            seen: News::NONE,
        };
        Tells {
            face,
            its: Locked::new(its),
            place: Node::new(),
        }
    }
    /// What lies there already is no news *(record: `unix_pair_owner`)*.
    fn changes(this: &Ref<Self>, at: &mut At<'_, Top>, change: impl FnOnce(&mut Its<S>)) {
        this.its.with(at, |its, at| {
            change(its);
            if its.wanted().is_some() && its.at_the_face == AtTheFace::Not {
                its.seen = News::of(&this.face.looks(at));
                its.waits(this, at)
            }
        })
    }
    /// The socket goes, and its own end is no news to its owner.
    pub(super) fn ends(&self, at: &mut At<'_, Drain>) {
        self.its.with(at, |its, at| {
            its.owner = None;
            if its.at_the_face == AtTheFace::Waits {
                self.face.withdraw(at, &self.place)
            }
            its.at_the_face = AtTheFace::NeverAgain
        })
    }
}
impl<S: Sys> Its<S> {
    fn waits(&mut self, tells: &Ref<Tells<S>>, at: &mut At<'_, WatchL>) {
        let News { came, room_came } = self.seen;
        let news = Waits::News { came, room_came };
        self.at_the_face = AtTheFace::Waits;
        (tells.face).enrol(at, tells, |tells: &Tells<S>| &tells.place, news)
    }
}
impl<S: Sys> Observer<Shows> for Tells<S> {
    type Ref = Ref<Self>;
    /// Two of these may overlap. Each has seen something newer than the one before, and two signals that wait are one.
    fn granted(this: &Self::Ref, at: &mut At<'_, Drain>, now: Shows) {
        let owner = this.its.with(at, |its, at| {
            if its.at_the_face == AtTheFace::NeverAgain {
                return None;
            }
            let owner = its.wanted().cloned();
            let has_news = its.seen.is_a_signal(&now);
            its.seen = News::of(&now);
            if owner.is_none() || wrong!(AnOwnerHearsOnlyOnce) {
                its.at_the_face = AtTheFace::Not
            } else {
                its.waits(this, at)
            }
            owner.filter(|_| has_news)
        });
        if let Some(owner) = owner {
            Member::hears_of_a_file(&owner, at)
        }
    }
}
impl<S: Sys> Socket<S> {
    /// `None` if it's none of a pair. TCP comes with N6.
    fn tells(&self) -> Result<&Ref<Tells<S>>, Early> {
        self.rights
            .as_ref()
            .map(|its| &its.tells)
            .ok_or(Early::Unwritten)
    }
    /// `F_SETOWN`. 0 is nobody. A group has more than one, and nobody has written that.
    pub(crate) fn belongs_to(
        &self,
        cx: &mut Cx<'_, S>,
        me: &LinuxThread<S>,
        whom: Option<Whom>,
    ) -> Result<(), Early> {
        let tells = self.tells()?;
        let owner = match whom {
            Some(Whom::OwnGroup) => None,
            Some(Whom::One(pid)) => {
                let owner = me.process.family.member.one(&mut cx.at, pid);
                Some(owner.ok_or(Errno::ESRCH)?)
            }
            Some(Whom::Everybody | Whom::Group(_)) | None => return Err(Early::Unwritten),
        };
        Tells::changes(tells, &mut cx.at, |its| its.owner = owner);
        Ok(())
    }
    /// `F_GETOWN`. Once the owner has ended it's nobody *(record: `unix_pair_owner`)*.
    pub(crate) fn owner(&self, at: &mut At<'_, Top>) -> Result<Option<Pid>, Early> {
        let owner = self.tells()?.its.with(at, |its, _| its.owner.clone());
        Ok(owner.filter(|owner| owner.lives(at)).map(|it| it.pid()))
    }
    /// `FIOASYNC`, and `O_ASYNC` with `F_SETFL`.
    pub(crate) fn signals_its_owner(&self, at: &mut At<'_, Top>, is_on: bool) -> Result<(), Early> {
        Tells::changes(self.tells()?, at, |its| its.is_on = is_on);
        Ok(())
    }
    /// For `F_GETFL`.
    pub(crate) fn has_signals<H: Level>(&self, at: &mut At<'_, H>) -> bool {
        match &self.rights {
            Some(its) => its.tells.its.with(at, |its, _| its.is_on),
            None => false,
        }
    }
}
