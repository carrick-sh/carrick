//! sendmsg(2) and recvmsg(2), for a pair of Unix sockets: bytes in pieces, and the descriptors that go with them: unix(7), `SCM_RIGHTS`.
//!
//! For a stream of IPv4 both are ENOSYS, and counted. That comes with `epoll`, as `docs/design/NETWORK.md` says.
use crate::{
    args::IsNamed,
    args::{
        AMessage, Pieces, PlaceOfAMessage, WhatAReceiverHears, first_of, list_of_pieces,
        puts_first, records_of,
    },
    arguments,
    descriptors::{Descriptor, OpenFile, Rooms},
    files,
    linux::{Early, LinuxThread},
    pieces_of, signal,
    sockets::{open_at, socket_of},
    streams::{
        Family, Socket,
        bytes::{By, Moves},
        rights::{ItsFiles, Ready},
    },
    write::split,
};
use carrick_kernel::Cx;
use carrick_linux_abi::{
    BesideHeader, ByteCount, CameBeside, CloseOnExec, Errno, Fd, FdWord, IsBeside, MessageFlags,
    MessageSays, Word,
};
use carrick_mem::{Array, Ref, Sys, UserRange};
use carrick_wire::{Count, must, wrong};

arguments! {
    pub(crate) struct SendmsgArgs { fd: Fd | EBADF, message: PlaceOfAMessage, flags: MessageFlags }
    pub(crate) struct RecvmsgArgs { fd: Fd | EBADF, message: PlaceOfAMessage, flags: MessageFlags }
}
/// So many headers, and then others may have the CPU.
const A_FEW: usize = 64;
/// The open files that a program names beside its bytes.
type Named<S> = Array<Ref<OpenFile<S>>, S>;

pub(crate) fn sendmsg<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: SendmsgArgs,
) -> Result<ByteCount, Early> {
    let file = &*open_at(cx, me, args.fd.read())?;
    let socket = socket_of(file)?;
    if socket.family() != Family::Unix {
        return Err(Early::Unwritten);
    }
    let ToSend { all, len, ready } = to_send(cx, me, socket, args.message.read())?;
    let by = By::Message(args.flags.read());
    socket.sends(cx, me, Moves { file, by }, (len, pieces_of(&all)?), ready)
}
/// What a program has written down to be sent.
///
/// Bare: `len` counts bytes.
struct ToSend<S: Sys> {
    all: Pieces<S>,
    len: usize,
    ready: Option<Ready<S>>,
}
/// A function of its own, so that none of its steps is on the stack while the message waits for room.
#[inline(never)]
fn to_send<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    socket: &Socket<S>,
    at: PlaceOfAMessage,
) -> Result<ToSend<S>, Early> {
    let (message, _) = at.get(cx)?;
    let (all, len) = its_pieces(cx, &message)?;
    let ready = to_send_beside(cx, me, socket, &message)?;
    Ok(ToSend { all, len, ready })
}
/// Where the bytes of a message are, and how many there is room for.
///
/// Bare: a count of bytes.
#[inline(never)]
fn its_pieces<S: Sys>(cx: &mut Cx<'_, S>, message: &AMessage) -> Result<(Pieces<S>, usize), Early> {
    let all = list_of_pieces(cx, message.pieces()?)?;
    let len = pieces_of(&all)?.map(UserRange::len).sum();
    Ok((all, len))
}
/// What goes beside the bytes, if there is something.
#[inline(never)]
fn to_send_beside<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    socket: &Socket<S>,
    message: &AMessage,
) -> Result<Option<Ready<S>>, Early> {
    let named = message.name().has_to_be_there(cx)?;
    let files = files_beside(cx, me, message.sent_beside()?)?;
    if named == IsNamed::Yes {
        return Err(Errno::EISCONN.into());
    }
    if files.is_empty() {
        return Ok(None);
    }
    let open = me.about().open_files(&mut cx.at).soft;
    Ok(Some(socket.files_to_send(&mut cx.at, files, open)?))
}
/// All that stands beside a message. One that isn't open is EBADF, and then nothing goes.
fn files_beside<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    mut rest: UserRange,
) -> Result<Named<S>, Early> {
    const HEADER: usize = size_of::<BesideHeader>();
    let mut files = Array::new();
    let mut nth = 0usize;
    while rest.len() >= HEADER {
        nth = nth.saturating_add(1);
        if nth.is_multiple_of(A_FEW) && !wrong!(NobodyBreathesBesideAMessage) {
            signal::breathe(cx, me)?
        }
        let header: BesideHeader = first_of(cx, rest)?;
        let (_, body) = split(rest, HEADER);
        let bytes = header.bytes(body.len()).ok_or(Errno::EINVAL)?;
        let many = match header.what(bytes) {
            IsBeside::Files(many) => many,
            IsBeside::Another => {
                S::count(Count::UnknownCall);
                return Err(Errno::EINVAL.into());
            }
        };
        if files.len().saturating_add(many) > BesideHeader::MOST_FILES
            && !wrong!(AMessageTakesAnyCountOfFiles)
        {
            return Err(Errno::EINVAL.into());
        }
        let (list, _) = split(body, many.saturating_mul(size_of::<FdWord>()));
        let numbers: Array<FdWord, S> = records_of(cx, list)?;
        files.reserve(&mut cx.at, numbers.len())?;
        for word in numbers.iter() {
            let file = open_at(cx, me, word.fd().ok_or(Errno::EBADF))?;
            must(files.push(file).ok(), "there is room for each")
        }
        rest = split(body, BesideHeader::with_its_gap(bytes)).1;
    }
    Ok(files)
}

pub(crate) fn recvmsg<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: RecvmsgArgs,
) -> Result<ByteCount, Early> {
    let file = &*open_at(cx, me, args.fd.read())?;
    let socket = socket_of(file)?;
    if socket.family() != Family::Unix {
        return Err(Early::Unwritten);
    }
    let fills = to_fill(cx, args.message.read())?;
    let flags: MessageFlags = args.flags.read();
    let by = By::Message(flags);
    let mut finds = ItsFiles::new(room_for_files(fills.room));
    let to = (fills.len, pieces_of(&fills.all)?);
    let got = socket.receives(cx, me, Moves { file, by }, to, &mut finds)?;
    says_what_came(cx, me, finds, (fills.room, flags.closes()), fills.hears)?;
    Ok(got)
}
/// The room that a program has for a message.
///
/// Bare: `len` counts bytes.
struct ToFill<S: Sys> {
    all: Pieces<S>,
    len: usize,
    /// For what stands beside the bytes.
    room: UserRange,
    hears: WhatAReceiverHears,
}
#[inline(never)]
fn to_fill<S: Sys>(cx: &mut Cx<'_, S>, at: PlaceOfAMessage) -> Result<ToFill<S>, Early> {
    let (message, hears) = at.get(cx)?;
    let (all, len) = its_pieces(cx, &message)?;
    let room = message.beside()?;
    Ok(ToFill {
        all,
        len,
        room,
        hears,
    })
}
#[inline(never)]
fn says_what_came<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    mut finds: ItsFiles<S>,
    (room, closes): (UserRange, CloseOnExec),
    hears: WhatAReceiverHears,
) -> Result<(), Early> {
    let (beside, came) = match finds.files {
        Some(files) => {
            let both = (files.all(), &mut finds.rooms);
            puts_files(cx, me, both, (room, closes))?
        }
        None => (0, CameBeside::All),
    };
    hears.puts(cx, Word::from(beside as u64), MessageSays::of(closes, came))
}
/// Bare: counts of files.
fn room_for_files(beside: UserRange) -> usize {
    let (_, rest) = split(beside, size_of::<BesideHeader>());
    rest.len()
        .checked_div(size_of::<FdWord>())
        .unwrap_or_default()
}
/// As many as there is room for, in the program's message and in its table. The others go, and the program hears that. So does whoever has written
/// nonsense for a place: the bytes are read by now.
///
/// The read has brought a room for each number. Only a fork that copies the table at this moment makes it need more.
///
/// Bare: how many bytes stand beside the message now.
fn puts_files<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    (files, rooms): (&[Ref<OpenFile<S>>], &mut Rooms<S>),
    (room, closes): (UserRange, CloseOnExec),
) -> Result<(usize, CameBeside), Early> {
    const HEADER: usize = size_of::<BesideHeader>();
    let all = room;
    let (_, mut rest) = split(room, HEADER);
    let mut done = 0usize;
    for file in files.iter().take(room_for_files(room)) {
        let (here, behind) = split(rest, size_of::<FdWord>());
        let numbers = files::from(cx, me, Fd::STDIN);
        let put =
            me.process
                .files
                .open
                .open_new_in(rooms, (cx, |cx| &mut cx.at), numbers, |cx, [fd]| {
                    puts_first(cx, here, FdWord::from(fd))?;
                    let file = file.clone();
                    Ok::<_, Early>([Descriptor { file, closes }])
                });
        match put {
            Ok(()) => {}
            Err(Early::Dying) => return Err(Early::Dying),
            Err(_) => break,
        }
        (done, rest) = (done.saturating_add(1), behind)
    }
    if done == 0 {
        return Ok((0, CameBeside::NotAll));
    }
    puts_first(cx, all, BesideHeader::of_files(done))?;
    let bytes = done.saturating_mul(size_of::<FdWord>());
    let len = HEADER.saturating_add(BesideHeader::with_its_gap(bytes));
    let came = if done < files.len() {
        CameBeside::NotAll
    } else {
        CameBeside::All
    };
    Ok((len.min(all.len()), came))
}
