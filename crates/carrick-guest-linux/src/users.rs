//! Whose a process is. Every one is root's, and so is every group. Nobody can become somebody else yet: [`EVERYBODY`] has what goes
//! once somebody writes that.
use crate::{
    about::{EVERYBODY, EVERYBODYS_GROUP},
    arguments,
    linux::Early,
};
use carrick_linux_abi::{Gid, Uid};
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
