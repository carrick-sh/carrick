//! Whoever gets SIGIO from an end of a pair of Unix sockets: fcntl(2), `F_SETOWN` and `O_ASYNC`, and `FIOASYNC` in ioctl(2).
//!
//! **The owner is the process, and never only its number.** Once it has ended nobody hears anything, whoever has the number then. It belongs to the open file,
//! so all descriptors of that share it, also after a `fork`.
use super::{
    Socket,
    tells::{Hears, Tells},
};
use crate::{
    family::Member,
    linux::{Early, LinuxThread},
};
use carrick_kernel::Cx;
use carrick_linux_abi::{Errno, Pid, Whom};
use carrick_mem::{Ref, Sys};
use carrick_sync::{At, Drain, FamilyL, Level, Top};

impl<S: Sys> Hears for Member<S> {
    /// Signals of one number that wait are one. So it doesn't matter which of two comes first.
    fn hears(
        this: &Ref<Self>,
        at: &mut At<'_, Drain>,
        still: impl FnOnce(&mut At<'_, FamilyL>) -> bool,
    ) {
        Member::hears_of_a_file(this, at, still)
    }
    fn lets_others_finish<H: Level>(this: &Ref<Self>, at: &mut At<'_, H>) {
        Member::lets_others_finish(this, at)
    }
}
/// Whether an owner wants to hear now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct OwnerHears(pub(crate) bool);
pub(super) type TellsItsOwner<S> = Tells<Member<S>, S>;
impl<S: Sys> Socket<S> {
    /// ENOSYS for a stream of IPv4, and counted.
    fn tells(&self) -> Result<&Ref<TellsItsOwner<S>>, Early> {
        let its = self.rights.as_ref().map(|its| &its.tells);
        its.ok_or(Early::Unwritten)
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
        Tells::changes(tells, &mut cx.at, |its| its.who = owner);
        Ok(())
    }
    /// `F_GETOWN`. Once the owner has ended it's nobody *(record: `unix_pair_owner`)*.
    pub(crate) fn owner(&self, at: &mut At<'_, Top>) -> Result<Option<Pid>, Early> {
        let owner = self.tells()?.looks(at, |its| its.who.clone());
        Ok(owner.filter(|owner| owner.lives(at)).map(|it| it.pid()))
    }
    /// `FIOASYNC`, and `O_ASYNC` with `F_SETFL`.
    pub(crate) fn signals_its_owner(
        &self,
        at: &mut At<'_, Top>,
        to: OwnerHears,
    ) -> Result<(), Early> {
        Tells::changes(self.tells()?, at, |its| its.is_on = to.0);
        Ok(())
    }
    /// For `F_GETFL`.
    pub(crate) fn has_signals<H: Level>(&self, at: &mut At<'_, H>) -> bool {
        match &self.rights {
            Some(its) => its.tells.looks(at, |its| its.is_on),
            None => false,
        }
    }
}
