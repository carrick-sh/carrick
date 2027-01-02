//! The calls that take a socket. [`streams`](crate::streams) has what a socket is.
//!
//! Each declaration has its call's arguments in the order of its man page. Which mistake comes first is from `tcp_arguments`, where no other record is
//! named.
use crate::{
    args::{NamedAddress, RoomThatIsSaid, ValueOfAnOption},
    arguments,
    descriptors::{Descriptor, FileFlags, OpenFile, What},
    files,
    linux::{Early, LinuxThread},
    streams::{IfItTakesLong, Socket},
};
use carrick_kernel::Cx;
use carrick_linux_abi::{
    AcceptFlags, Access, AnotherFamily, Backlog, Errno, Fd, Feature, OptionLevel, OptionNumber,
    Peer, Protocol, SockaddrIn, SocketFamily, SocketKind, SocketOption,
};
use carrick_mem::{Ref, Sys};
use carrick_wire::wrong;

arguments! {
    pub(crate) struct SocketArgs {
        family: SocketFamily | EAFNOSUPPORT,
        kind: SocketKind | EINVAL,
        protocol: Protocol | EINVAL,
    }
}
/// socket(2). Linux's order *(records: `no_sockets`, `tcp_arguments`)*: an unknown flag (EINVAL), a number that no family can have (EAFNOSUPPORT), a type
/// that there isn't (EINVAL), and only then whether there is this family (EAFNOSUPPORT). A number that no protocol can have (EINVAL) comes before the
/// question whether this family has such a type (ESOCKTNOSUPPORT), and that before whether the type has this protocol (EPROTONOSUPPORT).
pub(crate) fn socket<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: SocketArgs,
) -> Result<Fd, Early> {
    let kind: SocketKind = args.kind.read()?;
    let family: SocketFamily = args.family.read()?;
    if !kind.is_one() && !wrong!(AnyTypeIsOne) {
        return Err(Errno::EINVAL.into());
    }
    match family {
        SocketFamily::Ipv4
            if me.process.features.has(Feature::Internet) || wrong!(TheInternetStaysReachable) => {}
        SocketFamily::Ipv4 | SocketFamily::Another => return Err(Errno::EAFNOSUPPORT.into()),
    }
    let protocol: Protocol = args.protocol.read()?;
    if !kind.is_a_stream() {
        return Err(Errno::ESOCKTNOSUPPORT.into());
    }
    if !protocol.is_for_a_stream() {
        return Err(Errno::EPROTONOSUPPORT.into());
    }
    let numbers = files::from(cx, me, Fd::STDIN);
    let socket = Socket::new(cx, me)?;
    let Descriptor { file, closes } = file_of(cx, me, socket, kind.flags())?;
    let table = me.files.table(&mut cx.at);
    let open = &table.open;
    Ok(open.open(&mut cx.at, file, numbers, closes)?)
}
fn file_of<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    socket: Ref<Socket<S>>,
    flags: AcceptFlags,
) -> Result<Descriptor<S>, Early> {
    let file = OpenFile::new(What::Socket(socket), Access::Both);
    let file = Ref::new(&mut cx.at, &me.process.linux.files, file)?;
    file.change_flags(&mut cx.at, |now| {
        *now = FileFlags {
            nonblocking: flags.never_waits() && !wrong!(ASocketForgetsItsFlag),
            ..FileFlags::default()
        }
    });
    let closes = flags.closes();
    Ok(Descriptor { file, closes })
}
/// The file of a descriptor, and the socket that it has to be: ENOTSOCK.
fn open_at<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    fd: Result<Fd, Errno>,
) -> Result<Ref<OpenFile<S>>, Errno> {
    let file = me.files.table(&mut cx.at).open.get(&mut cx.at, fd?)?;
    // Whoever has only the place of a file can do nothing else with it: open(2), `O_PATH`.
    if let What::Place(_) = file.what()
        && !wrong!(APlaceIsNoSocketEither)
    {
        return Err(Errno::EBADF);
    }
    Ok(file)
}
fn socket_of<S: Sys>(file: &OpenFile<S>) -> Result<&Ref<Socket<S>>, Errno> {
    match file.what() {
        What::Socket(socket) => Ok(socket),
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
        | What::Folder(..) => Err(Errno::ENOTSOCK),
    }
}
/// What `O_NONBLOCK` says of this call.
fn if_it_takes_long<S: Sys>(cx: &mut Cx<'_, S>, file: &OpenFile<S>) -> IfItTakesLong {
    if file.flags(&mut cx.at).nonblocking {
        IfItTakesLong::SaysSo
    } else {
        IfItTakesLong::Sleeps
    }
}
impl From<AnotherFamily> for Early {
    fn from(AnotherFamily: AnotherFamily) -> Early {
        Errno::EAFNOSUPPORT.into()
    }
}

arguments! {
    pub(crate) struct BindArgs { fd: Fd | EBADF, to(at, len): NamedAddress }
}
/// bind(2)
pub(crate) fn bind<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: BindArgs,
) -> Result<(), Early> {
    let file = open_at(cx, me, args.fd.read())?;
    let socket = socket_of(&file)?;
    let to = args.to.read()?.get(cx)?.to_bind()?;
    socket.binds(cx, me, to)
}
arguments! {
    pub(crate) struct ListenArgs { fd: Fd | EBADF, backlog: Backlog }
}
/// listen(2)
pub(crate) fn listen<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: ListenArgs,
) -> Result<(), Early> {
    let file = open_at(cx, me, args.fd.read())?;
    socket_of(&file)?.listens(cx, me, args.backlog.read())
}
arguments! {
    pub(crate) struct AcceptArgs { fd: Fd | EBADF, from(at, len): RoomThatIsSaid }
    pub(crate) struct Accept4Args {
        fd: Fd | EBADF,
        from(at, len): RoomThatIsSaid,
        flags: AcceptFlags | EINVAL,
    }
}
/// accept(2). The new descriptor has none of the flags of the one that listens.
pub(crate) fn accept<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: AcceptArgs,
) -> Result<Fd, Early> {
    let file = open_at(cx, me, args.fd.read())?;
    accepts(cx, me, &file, args.from.read(), AcceptFlags::NONE)
}
/// accept4(2). Its flags (EINVAL) come before the question whether it's a socket.
pub(crate) fn accept4<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: Accept4Args,
) -> Result<Fd, Early> {
    let file = open_at(cx, me, args.fd.read())?;
    let flags = args.flags.read()?;
    accepts(cx, me, &file, args.from.read(), flags)
}
/// The number is there before the connection is taken, so a program without a free one leaves it in the queue. Once it's taken and its address has no
/// place, it goes: EFAULT.
fn accepts<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    file: &OpenFile<S>,
    from: RoomThatIsSaid,
    flags: AcceptFlags,
) -> Result<Fd, Early> {
    let socket = socket_of(file)?;
    let if_long = if_it_takes_long(cx, file);
    let numbers = files::from(cx, me, Fd::STDIN);
    let mut new = Fd::STDIN;
    me.files.table(&mut cx.at).open.open_new(
        cx,
        |cx| &mut cx.at,
        numbers,
        |cx, [fd]| {
            new = fd;
            let (socket, peer) = socket.accepts(cx, me, if_long)?;
            let descriptor = file_of(cx, me, socket, flags)?;
            if from.is_wanted() {
                from.looks(cx)?.puts_address(cx, SockaddrIn::of(peer))?
            }
            Ok::<_, Early>([descriptor])
        },
    )?;
    Ok(new)
}
arguments! {
    pub(crate) struct ConnectArgs { fd: Fd | EBADF, to(at, len): NamedAddress }
}
/// connect(2). The address comes before the question whether it's a socket.
///
/// `AF_UNSPEC`, by which a socket forgets its peer, is refused like any other family (`docs/linux.md`).
pub(crate) fn connect<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: ConnectArgs,
) -> Result<(), Early> {
    let file = open_at(cx, me, args.fd.read())?;
    let to = args.to.read()?.get(cx)?;
    let socket = socket_of(&file)?;
    let to = match to.to_connect()? {
        Peer::At(to) => to,
        Peer::Nobody => return Err(Errno::EAFNOSUPPORT.into()),
    };
    let if_long = if_it_takes_long(cx, &file);
    socket.connects(cx, me, to, if_long)
}
arguments! {
    pub(crate) struct GetsocknameArgs { fd: Fd | EBADF, to(at, len): RoomThatIsSaid }
    pub(crate) struct GetpeernameArgs { fd: Fd | EBADF, to(at, len): RoomThatIsSaid }
}
/// getsockname(2)
pub(crate) fn getsockname<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: GetsocknameArgs,
) -> Result<(), Early> {
    tells(cx, me, (args.fd.read(), args.to.read()), Whose::ItsOwn)
}
/// getpeername(2). ENOTCONN comes before the places for the name.
pub(crate) fn getpeername<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: GetpeernameArgs,
) -> Result<(), Early> {
    tells(cx, me, (args.fd.read(), args.to.read()), Whose::ThePeers)
}
/// Whose name somebody asks for.
#[derive(Clone, Copy)]
enum Whose {
    ItsOwn,
    ThePeers,
}
fn tells<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    (fd, to): (Result<Fd, Errno>, RoomThatIsSaid),
    whose: Whose,
) -> Result<(), Early> {
    let file = open_at(cx, me, fd)?;
    let socket = socket_of(&file)?;
    let end = match whose {
        Whose::ItsOwn => socket.name(cx, me)?,
        Whose::ThePeers => socket.peer(cx, me)?,
    };
    to.looks(cx)?.puts_address(cx, SockaddrIn::of(end))
}

arguments! {
    pub(crate) struct SetsockoptArgs {
        fd: Fd | EBADF,
        level: OptionLevel,
        option: SocketOption | ENOPROTOOPT,
        from(at, len): ValueOfAnOption,
    }
    pub(crate) struct GetsockoptArgs {
        fd: Fd | EBADF,
        level: OptionLevel,
        option: SocketOption | ENOPROTOOPT,
        to(at, len): RoomThatIsSaid,
    }
}
/// setsockopt(2). First whether there is such a level (ENOPROTOOPT), then whether the value has room for a number (EINVAL), whether the number is there
/// (EFAULT), whether there is such an option (ENOPROTOOPT), and last whether a longer value is whole (EINVAL).
pub(crate) fn setsockopt<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: SetsockoptArgs,
) -> Result<(), Early> {
    let file = open_at(cx, me, args.fd.read())?;
    let socket = socket_of(&file)?;
    match args.level.read() {
        OptionLevel::Socket => {}
        OptionLevel::Another => return Err(Errno::ENOPROTOOPT.into()),
    }
    let value = args.from.read()?;
    let number = value.number(cx)?;
    let option = args.option.read()?;
    if option == SocketOption::Linger {
        let linger = value.whole(cx)?;
        socket.sets_linger(&mut cx.at, linger);
        return Ok(());
    }
    socket.sets(cx, me, option, number)
}
/// getsockopt(2). First whether there is such a level (EOPNOTSUPP), then how much room there is (EFAULT, EINVAL), and then whether there is such an option
/// (ENOPROTOOPT). Of a value it gets as much as there is room for.
pub(crate) fn getsockopt<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: GetsockoptArgs,
) -> Result<(), Early> {
    let file = open_at(cx, me, args.fd.read())?;
    let socket = socket_of(&file)?;
    match args.level.read() {
        OptionLevel::Socket => {}
        OptionLevel::Another => return Err(Errno::EOPNOTSUPP.into()),
    }
    let to = args.to.read().looks(cx)?;
    let is_on: OptionNumber = match args.option.read()? {
        SocketOption::Linger => {
            let linger = socket.linger(&mut cx.at);
            return to.puts_option(cx, linger);
        }
        SocketOption::ReuseAddress => socket.shares(&mut cx.at).into(),
        SocketOption::Listens => socket.is_listening(&mut cx.at).into(),
        SocketOption::Kind => OptionNumber::A_STREAM,
        SocketOption::Protocol => OptionNumber::TCP,
        SocketOption::Family => OptionNumber::IPV4,
        // It comes with the bytes (#5840).
        SocketOption::Error => return Err(Early::Unwritten),
    };
    to.puts_option(cx, is_on)
}
