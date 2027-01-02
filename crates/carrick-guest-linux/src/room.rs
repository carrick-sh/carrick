//! fallocate(2): room for bytes that come later.
use crate::{
    arguments,
    descriptors::{Reads, What},
    linux::{Early, LinuxThread},
    names::written_at,
    node::{NodeStays, Place},
    write_file::{longest, too_long},
};
use carrick_files::{ChangeEnd, Grows, KeptRoom};
use carrick_kernel::Cx;
use carrick_linux_abi::{Allocates, Errno, Fd, Offset, Position};
use carrick_mem::Sys;
use carrick_wire::wrong;

arguments! {
    pub(crate) struct FallocateArgs { fd: Fd | EBADF, how: Allocates | EOPNOTSUPP, from: Offset, len: Offset }
}
/// Linux's order *(record: `keeps_room`)*: the descriptor (EBADF), what makes no sense as a part of a file (EINVAL), what it's to do (EOPNOTSUPP), whether the
/// file is open for writing (EBADF), what kind of file it is (ESPIPE or ENODEV), and then how long that one may get (EFBIG) and the room (ENOSPC).
pub(crate) fn fallocate<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: FallocateArgs,
) -> Result<(), Early> {
    let open = me.process.files.open.get(&mut cx.at, args.fd.read()?)?;
    if let What::Place(_) = open.what() {
        return Err(Errno::EBADF.into());
    }
    let (from, len) = (args.from.read().as_a_place(), args.len.read().as_a_place());
    let (Some(from), Some(len)) = (from, len) else {
        return Err(Errno::EINVAL.into());
    };
    if len == Position::START && !wrong!(RoomForNothing) {
        return Err(Errno::EINVAL.into());
    }
    let how = args.how.read()?;
    let writes = open.access().writes() || wrong!(WhoeverReadsGetsRoom);
    let file = match open.what() {
        // These take bytes, and have none *(asked once, 6.12)*.
        What::Device(..) | What::Counter(_) | What::Timer(_) | What::Socket(_) if writes => {
            return Err(Errno::ENODEV.into());
        }
        What::Set(_) | What::Folder(..) | What::Place(_) => return Err(Errno::EBADF.into()),
        // Nobody has asked Linux yet, or not enough to say what it goes by.
        What::Signals(_) | What::Somebody(_) | What::Input(_) | What::Output(_) => {
            return Err(Early::Unwritten);
        }
        _ if !writes => return Err(Errno::EBADF.into()),
        What::Reading(_) | What::Writing(_) | What::Named(_) => return Err(Errno::ESPIPE.into()),
        What::File(_, Reads::Text(_)) => return Err(Errno::EOPNOTSUPP.into()),
        What::File(file, Reads::InPlace(_)) => file,
        What::Device(..) | What::Counter(_) | What::Timer(_) | What::Socket(_) => {
            return Err(Errno::EBADF.into());
        }
    };
    from.behind(len.get()).ok_or(Errno::EFBIG)?;
    let end = match how {
        Allocates::Room => Grows::Yes,
        Allocates::RoomBehindTheEnd => Grows::No,
        Allocates::AHole => return Err(Early::Unwritten),
    };
    keeps(cx, me, file, (from, len), end)
}
#[inline(never)]
fn keeps<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    file: &Place<S>,
    (from, len): (Position, Position),
    end: Grows,
) -> Result<(), Early> {
    let (most, kernel) = (longest(cx, me), cx.kernel());
    let room = KeptRoom {
        from: from.get(),
        len: len.get(),
        most,
        end,
    };
    let times = &|| written_at(kernel.now().wall);
    let done = file.node().keeps_room(cx, me, (room, times));
    done.map_err(|why| match why {
        NodeStays::Because(ChangeEnd::TooLarge) => too_long(cx, me, most),
        why @ (NodeStays::Early(_) | NodeStays::Because(_)) => why.into_early(None),
    })
}

#[cfg(test)]
mod tests;
