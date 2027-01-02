//! The calls that take a socket. [`streams`](crate::streams) has what a socket is.
//!
//! Each declaration has its call's arguments in the order of its man page. Which mistake comes first is from `tcp_arguments`, where no other record is
//! named.
use crate::{
    Arg, Place, ReadOrWriteBuffer,
    args::{AddressForNobody, IsNamed, NamedAddress, RoomLeft, RoomThatIsSaid, ValueOfAnOption},
    arguments,
    descriptors::{Descriptor, FileFlags, OpenFile, What},
    files,
    linux::{Early, LinuxThread},
    streams::{
        Family, IfItTakesLong, LimitOf, Socket,
        bytes::{By, Moves},
        rights::ItsFiles,
    },
    write::split,
};
use carrick_kernel::Cx;
use carrick_linux_abi::{
    AcceptFlags, Access, AddressOption, AnOption, AnotherFamily, Backlog, ByteCount, Errno, Fd,
    FdWord, Feature, FromArg, MessageFlags, OptionLevel, OptionNumber, Peer, Protocol, Shutdown,
    SockaddrIn, SockaddrUnnamed, SocketFamily, SocketKind, SocketOption, StreamOption, WaitLimit,
};
use carrick_mem::{Ref, Sys};
use carrick_wire::{Count, wrong};
use core::iter;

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
        // Only as a pair: `socketpair`.
        SocketFamily::Ipv4 | SocketFamily::Unix | SocketFamily::Another => {
            return Err(Errno::EAFNOSUPPORT.into());
        }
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
    let open = &me.process.files.open;
    Ok(open.open(&mut cx.at, file, numbers, closes)?)
}
arguments! {
    pub(crate) struct SocketpairArgs {
        family: SocketFamily | EAFNOSUPPORT,
        kind: SocketKind | EINVAL,
        protocol: Protocol | EINVAL,
        to: Place<[FdWord; 2]>,
    }
}
/// socketpair(2). Linux's order *(record: `unix_pair_told`)*: an unknown flag (EINVAL), the place for the numbers (EFAULT), and only then what socket(2)
/// says of the rest. Nobody has more than streams of Unix yet: any other type is ESOCKTNOSUPPORT (`docs/linux.md`).
pub(crate) fn socketpair<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: SocketpairArgs,
) -> Result<(), Early> {
    let kind: SocketKind = args.kind.read()?;
    let numbers = files::from(cx, me, Fd::STDIN);
    me.process.files.open.open_new(
        cx,
        |cx| &mut cx.at,
        numbers,
        |cx, fds| {
            let put = args.to.read().put(cx, fds.map(FdWord::from));
            if !wrong!(NobodyHearsThatAPairHasNoPlace) {
                put?
            }
            if !kind.is_one() {
                return Err(Errno::EINVAL.into());
            }
            match args.family.read()? {
                SocketFamily::Unix => {}
                // No other family has pairs.
                SocketFamily::Ipv4 => return Err(Errno::EOPNOTSUPP.into()),
                SocketFamily::Another => return Err(Errno::EAFNOSUPPORT.into()),
            }
            let protocol: Protocol = args.protocol.read()?;
            if !protocol.is_for_a_pair() {
                return Err(Errno::EPROTONOSUPPORT.into());
            }
            if !kind.is_a_stream() {
                return Err(Errno::ESOCKTNOSUPPORT.into());
            }
            let [one, other] = Socket::pair(cx, me)?;
            let both = [
                file_of(cx, me, one, kind.flags())?,
                file_of(cx, me, other, kind.flags())?,
            ];
            Ok::<_, Early>(both)
        },
    )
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
pub(crate) fn open_at<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    fd: Result<Fd, Errno>,
) -> Result<Ref<OpenFile<S>>, Errno> {
    let file = me.process.files.open.get(&mut cx.at, fd?)?;
    // Whoever has only the place of a file can do nothing else with it: open(2), `O_PATH`.
    if let What::Place(_) = file.what()
        && !wrong!(APlaceIsNoSocketEither)
    {
        return Err(Errno::EBADF);
    }
    Ok(file)
}
pub(crate) fn socket_of<S: Sys>(file: &OpenFile<S>) -> Result<&Ref<Socket<S>>, Errno> {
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
    let to = args.to.read()?.get(cx)?;
    if socket.family() == Family::Unix {
        return Err(Errno::EINVAL.into());
    }
    let to = to.to_bind()?;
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
    me.process.files.open.open_new(
        cx,
        |cx| &mut cx.at,
        numbers,
        |cx, [fd]| {
            new = fd;
            let (socket, peer) = socket.accepts(cx, me, if_long)?;
            let descriptor = file_of(cx, me, socket, flags)?;
            if wrong!(AnAcceptedOneHasTheListenersFlags) {
                let all = file.flags(&mut cx.at);
                descriptor.file.change_flags(&mut cx.at, |now| *now = all)
            }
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
    if socket.family() == Family::Unix {
        return Err(Errno::EINVAL.into());
    }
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
    if socket.family() == Family::Unix {
        // Neither of a pair has a name.
        return to.looks(cx)?.puts_address(cx, SockaddrUnnamed::IT);
    }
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
        option: Arg,
        from(at, len): ValueOfAnOption,
    }
    pub(crate) struct GetsockoptArgs {
        fd: Fd | EBADF,
        level: OptionLevel,
        option: Arg,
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
    let level = args.level.read();
    if level == OptionLevel::Address {
        match ours::<S, AddressOption>(args.option.read(), Errno::ENOPROTOOPT)? {}
    }
    if level == OptionLevel::Another {
        return Err(Errno::ENOPROTOOPT.into());
    }
    knows(socket, level)?;
    let value = args.from.read()?;
    let number = value.number(cx)?;
    let option = args.option.read();
    if level == OptionLevel::Stream {
        let StreamOption::NoDelay = ours::<S, _>(option, Errno::ENOPROTOOPT)?;
        socket.sets_no_delay(&mut cx.at, number);
        return Ok(());
    }
    let option: SocketOption = ours::<S, _>(option, Errno::ENOPROTOOPT)?;
    if option == SocketOption::Linger {
        let linger = value.whole(cx)?;
        socket.sets_linger(&mut cx.at, linger);
        return Ok(());
    }
    if let Some(of) = limit_of(option) {
        let limit = WaitLimit::new(value.whole(cx)?).ok_or(Errno::EDOM)?;
        socket.sets_limit(&mut cx.at, of, limit);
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
    let level = args.level.read();
    if level == OptionLevel::Address {
        match ours::<S, AddressOption>(args.option.read(), Errno::EOPNOTSUPP)? {}
    }
    if level == OptionLevel::Another {
        return Err(Errno::EOPNOTSUPP.into());
    }
    knows(socket, level)?;
    let to = args.to.read().looks(cx)?;
    let option = args.option.read();
    if level == OptionLevel::Stream {
        let StreamOption::NoDelay = ours::<S, _>(option, Errno::ENOPROTOOPT)?;
        let is_on: OptionNumber = socket.has_no_delay(&mut cx.at).into();
        return to.puts_option(cx, is_on);
    }
    let is_on: OptionNumber = match ours::<S, _>(option, Errno::ENOPROTOOPT)? {
        SocketOption::Linger => {
            let linger = socket.linger(&mut cx.at);
            return to.puts_option(cx, linger);
        }
        SocketOption::ReceiveLimit => return tells_limit(cx, socket, LimitOf::Reads, to),
        SocketOption::SendLimit => return tells_limit(cx, socket, LimitOf::Writes, to),
        SocketOption::ReuseAddress => socket.shares(&mut cx.at).into(),
        SocketOption::KeepAlive => socket.keeps_alive(&mut cx.at).into(),
        SocketOption::Error => socket.error(&mut cx.at),
        SocketOption::Listens => socket.is_listening(&mut cx.at).into(),
        SocketOption::Kind => OptionNumber::A_STREAM,
        SocketOption::Protocol => match socket.family() {
            Family::Ipv4 => OptionNumber::TCP,
            Family::Unix => OptionNumber::NO_PROTOCOL,
        },
        SocketOption::Family => match socket.family() {
            Family::Ipv4 => OptionNumber::IPV4,
            Family::Unix => OptionNumber::UNIX,
        },
    };
    to.puts_option(cx, is_on)
}
/// A Unix socket has no level but the one that all sockets have *(record: `unix_pair_told`)*.
fn knows<S: Sys>(socket: &Socket<S>, level: OptionLevel) -> Result<(), Errno> {
    if socket.family() == Family::Unix && level == OptionLevel::Stream {
        return Err(Errno::EOPNOTSUPP);
    }
    Ok(())
}
fn limit_of(option: SocketOption) -> Option<LimitOf> {
    match option {
        SocketOption::ReceiveLimit => Some(LimitOf::Reads),
        SocketOption::SendLimit => Some(LimitOf::Writes),
        SocketOption::ReuseAddress
        | SocketOption::KeepAlive
        | SocketOption::Linger
        | SocketOption::Error
        | SocketOption::Kind
        | SocketOption::Listens
        | SocketOption::Protocol
        | SocketOption::Family => None,
    }
}
fn tells_limit<S: Sys>(
    cx: &mut Cx<'_, S>,
    socket: &Socket<S>,
    of: LimitOf,
    to: RoomLeft,
) -> Result<(), Early> {
    let limit = socket.limit(&mut cx.at, of);
    to.puts_option(cx, limit.shown())
}
/// The program goes on as on a Linux that doesn't know the option. But if Linux may know it, that is a gap in carrick, and it's counted.
fn ours<S: Sys, T: FromArg>(option: Arg, or: Errno) -> Result<T, Errno> {
    match option.any() {
        AnOption::Ours(option) => return Ok(option),
        AnOption::Unwritten if !wrong!(AnUnwrittenOptionIsNoGap) => S::count(Count::UnknownCall),
        AnOption::Unwritten | AnOption::Nobodys => {}
    }
    Err(or)
}

arguments! {
    pub(crate) struct SendtoArgs {
        fd: Fd | EBADF,
        data(from, len): ReadOrWriteBuffer,
        flags: MessageFlags,
        to(at, length): AddressForNobody,
    }
    pub(crate) struct RecvfromArgs {
        fd: Fd | EBADF,
        to(at, len): ReadOrWriteBuffer,
        flags: MessageFlags,
        from(whose, length): RoomThatIsSaid,
    }
    pub(crate) struct ShutdownArgs { fd: Fd | EBADF, which: Shutdown | EINVAL }
}
/// sendto(2). An address has to be there, and nobody looks at what it says *(record: `tcp_messages`)*.
pub(crate) fn sendto<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: SendtoArgs,
) -> Result<ByteCount, Early> {
    let file = &*open_at(cx, me, args.fd.read())?;
    let socket = socket_of(file)?;
    let (all, _) = split(args.data.read()?, ByteCount::MAX);
    if args.to.read().has_to_be_there(cx)? == IsNamed::Yes && socket.family() == Family::Unix {
        return Err(Errno::EISCONN.into());
    }
    let by = By::Message(args.flags.read());
    socket.sends(
        cx,
        me,
        Moves { file, by },
        (all.len(), iter::once(all)),
        None,
    )
}
/// recvfrom(2). Whoever wants to hear whose bytes they are hears nobody's *(record: `tcp_messages`)*.
pub(crate) fn recvfrom<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: RecvfromArgs,
) -> Result<ByteCount, Early> {
    let file = &*open_at(cx, me, args.fd.read())?;
    let socket = socket_of(file)?;
    let (all, _) = split(args.to.read()?, ByteCount::MAX);
    let from = args.from.read();
    // Before any byte has gone. If there is no place for the length, they stay.
    let from = from.is_wanted().then(|| from.looks(cx)).transpose()?;
    let by = By::Message(args.flags.read());
    let to = (all.len(), iter::once(all));
    let got = socket.receives(cx, me, Moves { file, by }, to, &mut ItsFiles::new(0))?;
    if let Some(from) = from {
        from.puts_no_address(cx)?
    }
    Ok(got)
}
/// shutdown(2)
pub(crate) fn shutdown<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: ShutdownArgs,
) -> Result<(), Early> {
    let file = open_at(cx, me, args.fd.read())?;
    let socket = socket_of(&file)?;
    socket.shuts_down(cx, me, args.which.read()?)
}
