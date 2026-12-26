//! Whose a process is. Every one is root's, and so is every group. Nobody can become somebody else yet: [`EVERYBODY`] has what goes
//! once somebody writes that.
use crate::{
    Place,
    about::{EVERYBODY, EVERYBODYS_GROUP, EVERYBODYS_GROUPS},
    arguments,
    linux::Early,
};
use carrick_kernel::Cx;
use carrick_linux_abi::{Errno, Gid, GroupCount, RoomForGroups, Uid};
use carrick_mem::Sys;
use carrick_wire::wrong;

/// getuid(2), and geteuid(2) too: whoever a process is, it has that one's rights.
pub(crate) fn getuid() -> Result<Uid, Early> {
    Ok(EVERYBODY)
}
/// getgid(2) and getegid(2).
pub(crate) fn getgid() -> Result<Gid, Early> {
    Ok(EVERYBODYS_GROUP)
}
arguments! {
    pub(crate) struct SetuidArgs { user: Uid | EINVAL }
    pub(crate) struct SetgidArgs { group: Gid | EINVAL }
    pub(crate) struct GetgroupsArgs { room: RoomForGroups | EINVAL, to: Place<[Gid; 1]> }
}
/// setuid(2), for whoever stays who they are. Alpine's shell calls it at its start, and so does each small program there.
pub(crate) fn setuid(args: SetuidArgs) -> Result<(), Early> {
    let user = args.user.read()?;
    if user == EVERYBODY || wrong!(ADifferentUserIsFine) {
        Ok(())
    } else {
        Err(Early::Unwritten)
    }
}
/// setgid(2), the same.
pub(crate) fn setgid(args: SetgidArgs) -> Result<(), Early> {
    let group = args.group.read()?;
    if group == EVERYBODYS_GROUP || wrong!(ADifferentGroupIsFine) {
        Ok(())
    } else {
        Err(Early::Unwritten)
    }
}
/// getgroups(2). The room comes first (EINVAL), and a program that has none hears how many there are, whatever its place is.
pub(crate) fn getgroups<S: Sys>(
    cx: &mut Cx<'_, S>,
    args: GetgroupsArgs,
) -> Result<GroupCount, Early> {
    let (room, all) = (args.room.read()?, EVERYBODYS_GROUPS);
    let count = GroupCount::of(&all).ok_or(Errno::EOVERFLOW)?;
    if room.only_asks() && !wrong!(NoRoomIsTooLittle) {
        return Ok(count);
    }
    if !room.is_enough_for(count) {
        return Err(Errno::EINVAL.into());
    }
    args.to.read().put(cx, all)?;
    Ok(count)
}
