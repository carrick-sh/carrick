//! sendmsg(2) and recvmsg(2), for a pair of Unix sockets: bytes in pieces, and the descriptors that go with them: unix(7), `SCM_RIGHTS`.
//!
//! For a stream of IPv4 both are ENOSYS, and counted. That comes with `epoll`, as `docs/design/NETWORK.md` says.
use crate::{
    args::IsNamed,
    args::{PlaceOfAMessage, first_of, list_of_pieces, puts_first, records_of},
    arguments,
    descriptors::{Descriptor, OpenFile},
    files,
    linux::{Early, LinuxThread},
    pieces_of,
    sockets::{open_at, socket_of},
    streams::{
        Family,
        bytes::{By, Moves},
        rights::Ready,
    },
    write::split,
};
use carrick_kernel::Cx;
use carrick_linux_abi::{
    BesideHeader, ByteCount, CloseOnExec, Errno, Fd, FdWord, IsBeside, MessageFlags, MessageSays,
    Word,
};
use carrick_mem::{Array, Ref, Sys, UserRange};
use carrick_wire::{Count, must, wrong};

arguments! {
    pub(crate) struct SendmsgArgs { fd: Fd | EBADF, message: PlaceOfAMessage, flags: MessageFlags }
    pub(crate) struct RecvmsgArgs { fd: Fd | EBADF, message: PlaceOfAMessage, flags: MessageFlags }
}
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
    let (message, _) = args.message.read().get(cx)?;
    let all = list_of_pieces(cx, message.pieces()?)?;
    let len = pieces_of(&all)?.map(UserRange::len).sum();
    let files = files_beside(cx, me, message.beside()?)?;
    if message.name().has_to_be_there(cx)? == IsNamed::Yes {
        return Err(Errno::EISCONN.into());
    }
    let ready: Option<Ready<S>> = if files.is_empty() {
        None
    } else {
        let open = me.about().open_files(&mut cx.at).soft;
        Some(socket.files_to_send(&mut cx.at, files, open)?)
    };
    let by = By::Message(args.flags.read());
    socket.sends(cx, me, Moves { file, by }, (len, pieces_of(&all)?), ready)
}
/// All that stands beside a message. One that isn't open is EBADF, and then nothing goes.
fn files_beside<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    mut rest: UserRange,
) -> Result<Named<S>, Early> {
    const HEADER: usize = size_of::<BesideHeader>();
    let mut files = Array::new();
    while rest.len() >= HEADER {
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
    let (message, hears) = args.message.read().get(cx)?;
    let all = list_of_pieces(cx, message.pieces()?)?;
    let len = pieces_of(&all)?.map(UserRange::len).sum();
    let room = message.beside()?;
    let flags: MessageFlags = args.flags.read();
    let (by, mut found) = (By::Message(flags), None);
    let to = (len, pieces_of(&all)?);
    let got = socket.receives(cx, me, Moves { file, by }, to, &mut found)?;
    let (beside, is_cut) = match found {
        Some(files) => puts_files(cx, me, files.all(), (room, flags.closes()))?,
        None => (0, false),
    };
    let says = MessageSays::of(flags.closes(), is_cut);
    hears.puts(cx, Word::from(beside as u64), says)?;
    Ok(got)
}
/// As many as there is room for, in the program's message and in its table. The others go, and the program hears that. So does whoever has written
/// nonsense for a place: the bytes are read by now.
///
/// Bare: how many bytes stand beside the message now.
fn puts_files<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    files: &[Ref<OpenFile<S>>],
    (room, closes): (UserRange, CloseOnExec),
) -> Result<(usize, bool), Early> {
    const HEADER: usize = size_of::<BesideHeader>();
    let all = room;
    let (_, mut rest) = split(room, HEADER);
    let mut done = 0usize;
    for file in files {
        if rest.len() < size_of::<FdWord>() {
            break;
        }
        let (here, behind) = split(rest, size_of::<FdWord>());
        let numbers = files::from(cx, me, Fd::STDIN);
        let put = me.process.files.open.open_new(
            cx,
            |cx| &mut cx.at,
            numbers,
            |cx, [fd]| {
                puts_first(cx, here, FdWord::from(fd))?;
                let file = file.clone();
                Ok::<_, Early>([Descriptor { file, closes }])
            },
        );
        match put {
            Ok(()) => {}
            Err(Early::Dying) => return Err(Early::Dying),
            Err(_) => break,
        }
        (done, rest) = (done.saturating_add(1), behind)
    }
    if done == 0 {
        return Ok((0, true));
    }
    puts_first(cx, all, BesideHeader::of_files(done))?;
    let bytes = done.saturating_mul(size_of::<FdWord>());
    let len = HEADER.saturating_add(BesideHeader::with_its_gap(bytes));
    Ok((len.min(all.len()), done < files.len()))
}
