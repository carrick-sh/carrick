//! What a program hears that asks for a socket. Nobody has written any yet, so it is as on a Linux that knows no family of them.
//!
//! Each declaration has its call's arguments in the order of its man page.
use crate::{
    arguments,
    descriptors::What,
    linux::{Early, LinuxThread},
};
use carrick_kernel::Cx;
use carrick_linux_abi::{Errno, Fd, SocketFamily, SocketKind};
use carrick_mem::Sys;
use carrick_wire::wrong;

arguments! {
    pub(crate) struct SocketArgs { family: SocketFamily | EAFNOSUPPORT, kind: SocketKind | EINVAL }
    pub(crate) struct GetpeernameArgs { fd: Fd | EBADF }
}
/// socket(2). Linux's order *(record of `no_sockets`)*: an unknown flag, a number that no family can have, a type that there isn't, and only
/// then whether there is this family. The protocol comes last, so nobody asks for that.
pub(crate) fn socket(args: SocketArgs) -> Result<(), Early> {
    let kind: SocketKind = args.kind.read()?;
    let _: SocketFamily = args.family.read()?;
    if !kind.is_one() && !wrong!(AnyTypeIsOne) {
        return Err(Errno::EINVAL.into());
    }
    Err(Errno::EAFNOSUPPORT.into())
}
/// getpeername(2). No descriptor is a socket, and nobody looks at the places for the name.
pub(crate) fn getpeername<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: GetpeernameArgs,
) -> Result<(), Early> {
    let file = me.process.files.open.get(&mut cx.at, args.fd.read()?)?;
    let why = match file.what() {
        // Whoever has only the place of a file can do nothing else with it: open(2), `O_PATH`.
        What::Place(_) if !wrong!(APlaceIsNoSocketEither) => Errno::EBADF,
        What::Place(_)
        | What::Device(..)
        | What::Input(_)
        | What::Output(_)
        | What::Reading(_)
        | What::Writing(_)
        | What::Named(_)
        | What::Counter(_)
        | What::Timer(_)
        | What::Set(_)
        | What::Somebody(_)
        | What::Signals(_)
        | What::File(..)
        | What::Folder(..) => Errno::ENOTSOCK,
    };
    Err(why.into())
}
