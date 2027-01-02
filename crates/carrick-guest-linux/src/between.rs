//! Bytes from one open file to another, and never through the program: copy_file_range(2), sendfile(2), splice(2) and tee(2).
//!
//! Each of them names its mistakes in an order of its own, and refuses other things *(records: `moving_arguments`, `filetofile`, `filetopipe`,
//! `pipetopipe`)*. How the bytes go is the same: [`Place::copies`], [`Piece::goes_into`] and [`Place::takes_from`].
//!
//! **A call looks at a file's position when it begins, and sets it once the bytes have gone,** to where it began and so many bytes further. Nobody has
//! the position meanwhile, so whoever reads the same open file while a call sleeps at a full pipe isn't kept waiting. In the end
//! the position is where this call says, as if nobody else had read. Linux does the same there *(record: `filetopipe`)*.
//!
//! **A device has no position, and no end as a source.** A place of the program's own is checked as for a file, and stays what it was *(record:
//! `devices_between`)*.
//!
//! **No file gets longer than the process may make one** *(record: `moving_limits`)*. Whoever goes on in rounds says how much had room, and hears of the rest
//! by a signal: sendfile and splice. copy_file_range never begins what has no room.
//!
//! What nobody has built yet is ENOSYS, and the door counts it: the host's streams.
use crate::{
    args::{PlaceOrNull, PlaceToPut},
    arguments,
    descriptors::{Next, OpenFile, Reads, What},
    devices::MemDevice,
    folders::in_turn,
    linux::{Early, LinuxThread},
    names::written_at,
    node::{NodeEnd, NodeStays, Piece, Piped, Place, Uncopied},
    pipe,
    read::attr_of,
    signal::{self, Cut, NotYet, waits},
    write_file::{Unwritten, longest, stays, too_long},
};
use carrick_files::{ChangeEnd, CopyEnd, FileEnd, Origin, PipedEnd, WriteAt, WriteEnd};
use carrick_kernel::{
    Cx,
    pipe::{End, Moved, Pipe, Reader, Stay, There, Writer},
};
use carrick_linux_abi::{ByteCount, CopyFlags, Errno, Fd, Offset, Position, SpliceFlags, ToMove};
use carrick_mem::{Ref, Sys};
use carrick_sync::{Mutex, PositionL, Until};
use carrick_wire::wrong;
use core::ptr;

/// What an open file is to these calls.
enum Is<'a, S: Sys> {
    File(&'a Place<S>, &'a Mutex<Next, PositionL, S>),
    /// Somebody makes up what is in it: `/proc`.
    Text,
    Folder,
    Pipe(ItsEnds<'a, S>),
    Device(MemDevice),
    /// The program's own input or output, which is the host's, or a socket. Nobody has written these yet.
    Stream,
    /// An eventfd and its like.
    Other,
}
/// Those of its pipe that an open file has. One with a name can have both.
struct ItsEnds<'a, S: Sys> {
    reads: Option<&'a Reader<S>>,
    writes: Option<&'a Writer<S>>,
}
impl<'a, S: Sys> ItsEnds<'a, S> {
    fn to_read(&self) -> Result<&'a Reader<S>, Errno> {
        self.reads.ok_or(Errno::EBADF)
    }
    fn to_write(&self) -> Result<&'a Writer<S>, Errno> {
        self.writes.ok_or(Errno::EBADF)
    }
    fn pipe(&self) -> Option<&'a Pipe<S>> {
        let writes = self.writes.map(Writer::pipe);
        self.reads.map(Reader::pipe).or(writes)
    }
    fn is_of_the_same(&self, other: &Self) -> bool {
        let both = self.pipe().zip(other.pipe());
        both.is_some_and(|(one, other)| ptr::eq(one, other))
    }
}
impl<S: Sys> Is<'_, S> {
    fn of(open: &OpenFile<S>) -> Is<'_, S> {
        match open.what() {
            What::File(file, Reads::InPlace(next)) => Is::File(file, next),
            What::File(_, Reads::Text(_)) => Is::Text,
            // Whoever has only a place has nothing open: see [`opened`].
            What::Folder(..) | What::Place(_) => Is::Folder,
            What::Reading(pipe) => Is::Pipe(ItsEnds {
                reads: Some(pipe.takes().end()),
                writes: None,
            }),
            What::Writing(pipe) => Is::Pipe(ItsEnds {
                reads: None,
                writes: Some(pipe.puts().end()),
            }),
            What::Named(pipe) => Is::Pipe(ItsEnds {
                reads: pipe.takes().map(|end| end.end()),
                writes: (pipe.puts().map(|end| end.end()))
                    .filter(|_| pipe.takes().is_none() || !wrong!(APipeWithANameHasOneEnd)),
            }),
            What::Device(device, _) => Is::Device(*device),
            What::Input(_) | What::Output(_) | What::Socket(_) => Is::Stream,
            What::Counter(_)
            | What::Timer(_)
            | What::Set(_)
            | What::Somebody(_)
            | What::Signals(_) => Is::Other,
        }
    }
    fn is_a_pipe(&self) -> bool {
        match self {
            Is::Pipe(_) => true,
            Is::File(..) | Is::Text | Is::Folder | Is::Device(_) | Is::Stream | Is::Other => false,
        }
    }
    /// Whether something in it can have a place, as for pread(2).
    fn has_places(&self) -> bool {
        match self {
            Is::File(..) | Is::Text | Is::Folder | Is::Device(_) => true,
            Is::Pipe(_) | Is::Stream | Is::Other => false,
        }
    }
}
/// EBADF, also if it's only a place in the tree: `O_PATH`.
fn opened<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    fd: Fd,
) -> Result<Ref<OpenFile<S>>, Errno> {
    let open = me.process.files.open.get(&mut cx.at, fd)?;
    match open.what() {
        What::Place(_) => Err(Errno::EBADF),
        What::Device(..)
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
        | What::Socket(_)
        | What::File(..)
        | What::Folder(..) => Ok(open),
    }
}
/// Only its end can be written.
fn appends<S: Sys>(cx: &mut Cx<'_, S>, open: &OpenFile<S>) -> bool {
    open.flags(&mut cx.at).append && !wrong!(AMoveGoesIntoALog)
}

/// A place that the program has given, and where the one behind the bytes goes.
type Given = Option<(Offset, PlaceToPut<Offset>)>;
fn given<S: Sys>(
    cx: &mut Cx<'_, S>,
    place: Option<crate::args::Place<Offset>>,
) -> Result<Given, Early> {
    let given = place.map(|place| place.get_to_change(cx)).transpose();
    Ok(given?)
}
/// Where a call begins in one of its files.
struct Begins<'a, S: Sys> {
    at: Position,
    goes: Goes<'a, S>,
}
/// Who hears where the next one begins.
enum Goes<'a, S: Sys> {
    /// The program, and the file's position stays as it is.
    Back(PlaceToPut<Offset>),
    /// Whoever uses the open file next.
    On(&'a Mutex<Next, PositionL, S>),
    /// The program again, and hears what it has said itself: a device has no places.
    Same(PlaceToPut<Offset>),
    /// It's no file with a position.
    Nowhere,
}
impl<'a, S: Sys> Begins<'a, S> {
    /// `fits` says whether this call can begin there.
    fn of(
        cx: &mut Cx<'_, S>,
        me: &LinuxThread<S>,
        (is, given): (&Is<'a, S>, Given),
        fits: impl FnOnce(Offset) -> Result<Position, Errno>,
    ) -> Result<Self, Early> {
        let (from, goes) = match (given, is) {
            (Some((place, back)), Is::Device(_)) if !wrong!(ADeviceHasPlaces) => {
                (place, Goes::Same(back))
            }
            (Some((place, back)), _) => (place, Goes::Back(back)),
            (None, Is::File(_, next)) => {
                let at = in_turn(cx, me, next, |next, _| next.at())?;
                (at.into(), Goes::On(next))
            }
            (None, _) => (Position::START.into(), Goes::Nowhere),
        };
        let at = fits(from)?;
        Ok(Begins { at, goes })
    }
    /// So many bytes have gone. If the program's place can't be written any more, that's EFAULT, and they have gone all the same.
    ///
    /// Bare: a count of bytes.
    fn goes_on(self, cx: &mut Cx<'_, S>, me: &LinuxThread<S>, bytes: usize) -> Result<(), Early> {
        // It was in the file, or the file couldn't have taken it.
        let behind = self.at.behind(bytes as u64).unwrap_or(self.at);
        match self.goes {
            Goes::Back(_) if wrong!(TheProgramsPlaceStays) => {}
            Goes::Back(back) => back.put(cx, behind.into())?,
            // Somebody else may have gone elsewhere, and this call has done nothing.
            Goes::On(_) if bytes == 0 || wrong!(AMoveLeavesThePosition) => {}
            Goes::On(next) => in_turn(cx, me, next, |next, _| {
                next.set(behind);
            })?,
            Goes::Same(back) => back.put(cx, self.at.into())?,
            Goes::Nowhere => {}
        }
        Ok(())
    }
}

arguments! {
    pub(crate) struct CopyFileRangeArgs {
        from: Fd | EBADF,
        from_place: PlaceOrNull<Offset>,
        to: Fd | EBADF,
        to_place: PlaceOrNull<Offset>,
        len: ToMove,
        flags: CopyFlags | EINVAL,
    }
}
/// copy_file_range(2): only between two files of one tree, and the two ranges mustn't meet.
///
/// Linux's order *(records: `moving_arguments`, `filetofile`)*: both descriptors (EBADF), both places (EFAULT), the flags (EINVAL), what the two are (EISDIR,
/// EINVAL), their rights (EBADF, also with `O_APPEND`), and then the places themselves. Where EXDEV stands in it nobody has asked.
pub(crate) fn copy_file_range<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: CopyFileRangeArgs,
) -> Result<ByteCount, Early> {
    let source = opened(cx, me, args.from.read()?)?;
    let target = opened(cx, me, args.to.read()?)?;
    let from_place = given(cx, args.from_place.read())?;
    let to_place = given(cx, args.to_place.read())?;
    let _: CopyFlags = args.flags.read()?;
    let (from, to) = (Is::of(&source), Is::of(&target));
    let files = match (&from, &to) {
        (Is::Folder, _) | (_, Is::Folder) => return Err(Errno::EISDIR.into()),
        (Is::File(from, _), Is::File(to, _)) => Some((*from, *to)),
        (Is::File(..) | Is::Text, Is::File(..) | Is::Text) => None,
        _ => return Err(Errno::EINVAL.into()),
    };
    if !source.access().reads() || !target.access().writes() || appends(cx, &target) {
        return Err(Errno::EBADF.into());
    }
    let Some((file, other)) =
        files.filter(|(from, to)| from.is_beside(to) || wrong!(ACopyLeavesItsTree))
    else {
        return Err(Errno::EXDEV.into());
    };
    let len = args.len.read();
    copies(
        cx,
        me,
        (&source, file, from_place),
        (&target, other, to_place),
        len,
    )
}
/// From here on nothing is wrong with the two files themselves.
#[inline(never)]
fn copies<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    from: (&OpenFile<S>, &Place<S>, Given),
    to: (&OpenFile<S>, &Place<S>, Given),
    len: ToMove,
) -> Result<ByteCount, Early> {
    let (file, other) = (from.1, to.1);
    let begins = Begins::of(cx, me, (&Is::of(from.0), from.2), |at| len.copies_from(at))?;
    let goes_to = Begins::of(cx, me, (&Is::of(to.0), to.2), |at| len.copies_from(at))?;
    let longest = longest(cx, me);
    let to = goes_to.at.get();
    // Also for no bytes at all.
    if to >= longest && !wrong!(ACopyOfNothingIsNeverTooLong) {
        return Err(too_long(cx, me, longest));
    }
    let room = usize::try_from(longest.saturating_sub(to)).unwrap_or(usize::MAX);
    let room = if wrong!(ACopyIsAsLongAsItAsks) {
        usize::MAX
    } else {
        room
    };
    let most = len.in_one_call().get().min(room);
    let len = has_behind(cx, me, (from.0, file), begins.at)?.min(most);
    if len == 0 {
        return Ok(ByteCount::capped(0));
    }
    // Only what the file has and what has room counts: whoever asks for more than that may begin at its end.
    let way = begins.at.get().abs_diff(to);
    let meet = way < len as u64 || wrong!(ACopyInOneFileIsRefused);
    if file.same(other) && meet && !wrong!(ACopyRunsIntoItself) {
        return Err(Errno::EINVAL.into());
    }
    let piece = Piece {
        of: file.origin(),
        at: begins.at,
        len,
    };
    let bytes = into_a_file(cx, me, &piece, (other, goes_to.at), longest)?;
    // Both of them, also if the first place can't be written.
    let first = begins.goes_on(cx, me, bytes);
    let second = goes_to.goes_on(cx, me, bytes);
    first.and(second)?;
    Ok(ByteCount::capped(bytes))
}

/// How many bytes a file has behind this place.
///
/// Bare: a count of bytes.
#[inline(never)]
fn has_behind<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    (open, file): (&OpenFile<S>, &Place<S>),
    at: Position,
) -> Result<usize, Early> {
    let size = attr_of(cx, me, open, file, Errno::EINVAL)?.size;
    Ok(usize::try_from(size.saturating_sub(at.get())).unwrap_or(usize::MAX))
}

/// The same of anything that gives bytes to sendfile(2). A device has no end.
///
/// Bare: a count of bytes.
fn gives_still<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    (open, is): (&OpenFile<S>, &Is<'_, S>),
    at: Position,
) -> Result<usize, Early> {
    match is {
        Is::File(file, _) => has_behind(cx, me, (open, file), at),
        Is::Device(_) => Ok(usize::MAX),
        Is::Text | Is::Folder | Is::Pipe(_) | Is::Stream | Is::Other => Ok(0),
    }
}

arguments! {
    pub(crate) struct SendfileArgs {
        to: Fd | EBADF,
        from: Fd | EBADF,
        place: PlaceOrNull<Offset>,
        len: ToMove,
    }
}
/// sendfile(2): from a file or a device into a file, a pipe or a device, also of another tree, and also over itself.
///
/// Linux's order *(records: `moving_arguments`, `filetofile`, `devices_between`)*: the place (EFAULT), the source (EBADF, and ESPIPE if it has no places),
/// where it begins (EINVAL), the target (EBADF), and then what the two are (EINVAL). Of no bytes at all a folder has as many as a file. The place is
/// written back also if nothing has gone.
pub(crate) fn sendfile<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: SendfileArgs,
) -> Result<ByteCount, Early> {
    let place = given(cx, args.place.read())?;
    let source = opened(cx, me, args.from.read()?)?;
    if !source.access().reads() {
        return Err(Errno::EBADF.into());
    }
    let from = Is::of(&source);
    if place.is_some() && !from.has_places() {
        return Err(Errno::ESPIPE.into());
    }
    let len = args.len.read();
    let begins = Begins::of(cx, me, (&from, place), |at| len.begins_at(at))?;
    let target = opened(cx, me, args.to.read()?)?;
    if !target.access().writes() {
        return Err(Errno::EBADF.into());
    }
    let made;
    let of = match from {
        Is::File(file, _) => Some(file.origin()),
        Is::Device(device) => {
            made = device.gives(cx.kernel());
            made.as_ref().map(|made| Origin::Made(made))
        }
        Is::Text | Is::Folder => None,
        Is::Pipe(_) | Is::Stream | Is::Other => return Err(Errno::EINVAL.into()),
    };
    if appends(cx, &target) {
        return Err(Errno::EINVAL.into());
    }
    let len = len.in_one_call().get();
    let of = match of {
        Some(of) => of,
        None if len == 0 && !wrong!(NothingIsRefused) => {
            begins.goes_on(cx, me, 0)?;
            return Ok(ByteCount::capped(0));
        }
        None => return Err(Errno::EINVAL.into()),
    };
    let piece = Piece {
        of,
        at: begins.at,
        len,
    };
    let bytes = sends(cx, me, &piece, (&source, &from), &target)?;
    begins.goes_on(cx, me, bytes)?;
    Ok(ByteCount::capped(bytes))
}

/// What the target is decides how they go there.
///
/// Bare: a count of bytes.
#[inline(never)]
fn sends<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    piece: &Piece<'_, S>,
    from: (&OpenFile<S>, &Is<'_, S>),
    target: &OpenFile<S>,
) -> Result<usize, Early> {
    let len = piece.len;
    let to = Is::of(target);
    Ok(match &to {
        Is::File(other, _) => sends_into_a_file(cx, me, piece, from, (&to, other))?,
        Is::Pipe(_) if len == 0 => 0,
        Is::Pipe(ItsEnds {
            writes: Some(pipe), ..
        }) => into_a_pipe(cx, me, piece, |cx| (*pipe, target.waits(&mut cx.at)))?,
        Is::Device(_) if len == 0 => 0,
        // It looks at nothing, so nobody reads the file either.
        Is::Device(device) => {
            device.swallows()?;
            gives_still(cx, me, from, piece.at)?.min(len)
        }
        // Nobody has asked Linux, or nobody has built it.
        Is::Text | Is::Folder | Is::Pipe(_) | Is::Stream | Is::Other => {
            return Err(Early::Unwritten);
        }
    })
}
/// At the target's own position. That stays if nothing goes.
///
/// Bare: a count of bytes.
#[inline(never)]
fn sends_into_a_file<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    piece: &Piece<'_, S>,
    from: (&OpenFile<S>, &Is<'_, S>),
    (to, file): (&Is<'_, S>, &Place<S>),
) -> Result<usize, Early> {
    let len = piece.len;
    let begins = Begins::of(cx, me, (to, None), |at| {
        let at = at.as_a_place().ok_or(Errno::EINVAL)?;
        at.behind(len as u64).map(|_| at).ok_or(Errno::EINVAL)
    })?;
    if len == 0 {
        return Ok(0);
    }
    let longest = longest(cx, me);
    let bytes = into_a_file(cx, me, piece, (file, begins.at), longest)?;
    let end = begins.at.behind(bytes as u64);
    if is_cut_short((bytes, len), end, longest) {
        let next = piece.at.behind(bytes as u64).unwrap_or(piece.at);
        if gives_still(cx, me, from, next)? > 0 {
            let _: Early = too_long(cx, me, longest);
        }
    }
    begins.goes_on(cx, me, bytes)?;
    Ok(bytes)
}

arguments! {
    pub(crate) struct SpliceArgs {
        from: Fd | EBADF,
        from_place: PlaceOrNull<Offset>,
        to: Fd | EBADF,
        to_place: PlaceOrNull<Offset>,
        len: ToMove,
        flags: SpliceFlags | EINVAL,
    }
}
/// splice(2): from a file or a device into a pipe, from a pipe into one of them, or from one pipe into another.
///
/// Linux's order *(records: `moving_arguments`, `filetopipe`)*: no bytes are 0 before anything else. Then the flags (EINVAL), both descriptors (EBADF), a
/// place for a pipe (ESPIPE), both places (EFAULT), the rights (EBADF), and only then what the two are and where it begins (EINVAL).
pub(crate) fn splice<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: SpliceArgs,
) -> Result<ByteCount, Early> {
    let len = args.len.read();
    if len.is_nothing() {
        return Ok(ByteCount::capped(0));
    }
    let flags = args.flags.read()?;
    let source = opened(cx, me, args.from.read()?)?;
    let target = opened(cx, me, args.to.read()?)?;
    let (from_place, to_place) = (args.from_place.read(), args.to_place.read());
    let has_none = |open| Is::of(open).is_a_pipe();
    if from_place.is_some() && has_none(&source) || to_place.is_some() && has_none(&target) {
        return Err(Errno::ESPIPE.into());
    }
    let from_place = given(cx, from_place)?;
    let to_place = given(cx, to_place)?;
    if !source.access().reads() || !target.access().writes() {
        return Err(Errno::EBADF.into());
    }
    through_a_pipe(
        cx,
        me,
        (&source, from_place),
        (&target, to_place),
        (len, flags),
    )
}
/// What the two are decides who moves the bytes. It's a function of its own, so that the door above it keeps little on the stack while somebody waits.
#[inline(never)]
fn through_a_pipe<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    (source, from_place): (&OpenFile<S>, Given),
    (target, to_place): (&OpenFile<S>, Given),
    how: (ToMove, SpliceFlags),
) -> Result<ByteCount, Early> {
    match (&Is::of(source), &Is::of(target)) {
        (Is::Pipe(one), Is::Pipe(other)) if one.is_of_the_same(other) => Err(Errno::EINVAL.into()),
        (Is::Pipe(one), Is::Pipe(other)) => {
            from_pipe_to_pipe(cx, me, (source, one), (target, other), how, Stay::Gone)
        }
        (Is::File(file, _), Is::Pipe(pipe)) => {
            let to = (target, pipe.to_write()?);
            fills_a_pipe(cx, me, (source, file.origin(), from_place), to, how)
        }
        (Is::Device(device), Is::Pipe(pipe)) => {
            let to = (target, pipe.to_write()?);
            let made = device.gives(cx.kernel()).ok_or(Errno::EINVAL)?;
            let from = (source, Origin::Made(&made), from_place);
            fills_a_pipe(cx, me, from, to, how)
        }
        (Is::Pipe(pipe), Is::File(file, _)) => {
            let from = (source, pipe.to_read()?);
            empties_a_pipe(cx, me, from, (target, file, to_place), how)
        }
        (Is::Pipe(pipe), Is::Device(device)) => {
            let from = (source, pipe.to_read()?);
            device.swallows()?;
            throws_away(cx, me, from, (target, to_place), how)
        }
        (Is::Stream, Is::Pipe(_)) | (Is::Pipe(_), Is::Stream) => Err(Early::Unwritten),
        // Neither is a pipe, or the other one can't.
        _ => Err(Errno::EINVAL.into()),
    }
}
arguments! {
    pub(crate) struct TeeArgs {
        from: Fd | EBADF,
        to: Fd | EBADF,
        len: ToMove,
        flags: SpliceFlags | EINVAL,
    }
}
/// tee(2): what is in one pipe is in another one too.
///
/// Linux's order *(record: `pipetopipe`)*: the flags (EINVAL), also for no bytes, which are 0 then. Then both descriptors and their rights (EBADF), and
/// only then whether both are pipes, and not the same one (EINVAL).
pub(crate) fn tee<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: TeeArgs,
) -> Result<ByteCount, Early> {
    let len = args.len.read();
    if len.is_nothing() && wrong!(ATeeOfNothingIsAlwaysFine) {
        return Ok(ByteCount::capped(0));
    }
    let flags = args.flags.read()?;
    if len.is_nothing() {
        return Ok(ByteCount::capped(0));
    }
    let source = opened(cx, me, args.from.read()?)?;
    let target = opened(cx, me, args.to.read()?)?;
    if !source.access().reads() || !target.access().writes() {
        return Err(Errno::EBADF.into());
    }
    match (&Is::of(&source), &Is::of(&target)) {
        (Is::Pipe(one), Is::Pipe(other)) if !one.is_of_the_same(other) => {
            let (from, to) = ((&*source, one), (&*target, other));
            from_pipe_to_pipe(cx, me, from, to, (len, flags), Stay::There)
        }
        _ => Err(Errno::EINVAL.into()),
    }
}
/// How long this call may wait for a pipe. Both the open file and the call can say that it may not.
fn may_wait<S: Sys>(cx: &mut Cx<'_, S>, pipe: &OpenFile<S>, flags: SpliceFlags) -> Option<Until> {
    let waits = pipe.waits(&mut cx.at);
    let waits = if wrong!(APipesOwnMarkSaysNothing) {
        waits.or(Some(signal::until_a_signal()))
    } else {
        waits
    };
    waits.filter(|_| !flags.never_waits() || wrong!(ASpliceWaitsAnyway))
}
#[inline(never)]
fn fills_a_pipe<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    (source, of, place): (&OpenFile<S>, Origin<'_, S>, Given),
    (target, pipe): (&OpenFile<S>, &Writer<S>),
    (len, flags): (ToMove, SpliceFlags),
) -> Result<ByteCount, Early> {
    let begins = Begins::of(cx, me, (&Is::of(source), place), |at| len.begins_at(at))?;
    let piece = Piece {
        of,
        at: begins.at,
        len: len.in_one_call().get(),
    };
    let to = |cx: &mut Cx<'_, S>| (pipe, may_wait(cx, target, flags));
    let bytes = into_a_pipe(cx, me, &piece, to)?;
    begins.goes_on(cx, me, bytes)?;
    Ok(ByteCount::capped(bytes))
}
#[inline(never)]
fn empties_a_pipe<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    (source, pipe): (&OpenFile<S>, &Reader<S>),
    (target, file, place): (&OpenFile<S>, &Place<S>, Given),
    (len, flags): (ToMove, SpliceFlags),
) -> Result<ByteCount, Early> {
    if appends(cx, target) {
        return Err(Errno::EINVAL.into());
    }
    let begins = Begins::of(cx, me, (&Is::of(target), place), |at| len.begins_at(at))?;
    let (longest, kernel) = (longest(cx, me), cx.kernel());
    let times = &|| written_at(kernel.now().wall);
    let to = (WriteAt::Place(begins.at.get()), longest, times as _);
    let most = len.in_one_call().get();
    let bytes = waits(cx, me, Cut::Restarts, |cx| {
        let first = may_wait(cx, source, flags);
        let came = file.takes_from(cx, me, to, (pipe, most), first);
        came_through(cx, me, came, longest)
    })?;
    let end = begins.at.behind(bytes as u64);
    if is_cut_short((bytes, most), end, longest) && pipe.look(&mut cx.at).there == There::Something
    {
        let _: Early = too_long(cx, me, longest);
    }
    begins.goes_on(cx, me, bytes)?;
    Ok(ByteCount::capped(bytes))
}
/// Whether only some of the bytes had room in a file that may be no longer.
///
/// Bare: two counts of bytes, and a file's length in bytes.
fn is_cut_short((bytes, most): (usize, usize), end: Option<Position>, longest: u64) -> bool {
    let is_full = end.is_some_and(|end| end.get() >= longest);
    bytes > 0 && bytes < most && is_full && !wrong!(NobodyHearsOfTheRest)
}
/// Into a device that has no use for them.
#[inline(never)]
fn throws_away<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    (source, pipe): (&OpenFile<S>, &Reader<S>),
    (target, place): (&OpenFile<S>, Given),
    (len, flags): (ToMove, SpliceFlags),
) -> Result<ByteCount, Early> {
    if appends(cx, target) {
        return Err(Errno::EINVAL.into());
    }
    // The length counts as for a file, although nothing gets any longer here *(record: `devices_between`)*.
    let begins = Begins::of(cx, me, (&Is::of(target), place), |at| {
        if wrong!(NoLengthIsTooMuchForADevice) {
            return at.as_a_place().ok_or(Errno::EINVAL);
        }
        len.begins_at(at)
    })?;
    let most = len.in_one_call().get();
    let bytes = waits(cx, me, Cut::Restarts, |cx| {
        let first = may_wait(cx, source, flags);
        let came = pipe.throws_away(&mut cx.at, &cx.me, most, |_| first);
        pipe::so_far(came).map_err(|why| why.early(cx, me))
    })?;
    begins.goes_on(cx, me, bytes)?;
    Ok(ByteCount::capped(bytes))
}

/// Each of the two can say that the call may not wait, for both.
#[inline(never)]
fn from_pipe_to_pipe<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    (source, from): (&OpenFile<S>, &ItsEnds<'_, S>),
    (target, to): (&OpenFile<S>, &ItsEnds<'_, S>),
    (len, flags): (ToMove, SpliceFlags),
    stay: Stay,
) -> Result<ByteCount, Early> {
    let (from, to) = (from.to_read()?, to.to_write()?);
    let most = len.in_one_call().get();
    let bytes = waits(cx, me, Cut::Restarts, |cx| {
        let first = may_wait(cx, source, flags);
        let second = may_wait(cx, target, flags);
        let until = first.and(second);
        let what = (to, most, stay);
        let Moved { bytes, end } = from.goes_into(&mut cx.at, &cx.me, what, until);
        let end = PipedEnd::Pipe(end);
        came_through(cx, me, Piped { bytes, end }, u64::MAX)
    })?;
    Ok(ByteCount::capped(bytes))
}

/// Bare: a file's length in bytes, and a count of bytes.
#[inline(never)]
fn into_a_file<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    piece: &Piece<'_, S>,
    (to, at): (&Place<S>, Position),
    longest: u64,
) -> Result<usize, Early> {
    let kernel = cx.kernel();
    let times = &|| written_at(kernel.now().wall);
    let done = to.copies(cx, me, (WriteAt::Place(at.get()), longest, times), piece);
    done.map(|done| done.count).map_err(|why| match why {
        Uncopied::Source(why) => why.into_early(Errno::EINVAL),
        Uncopied::Target(why) => stays(cx, me, why, longest),
    })
}
/// `to` says for each try which pipe it is, and how long it may wait for room there.
///
/// Bare: a count of bytes.
#[inline(never)]
fn into_a_pipe<'a, S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    piece: &Piece<'_, S>,
    to: impl Fn(&mut Cx<'_, S>) -> (&'a Writer<S>, Option<Until>),
) -> Result<usize, Early> {
    waits(cx, me, Cut::Restarts, |cx| {
        let (pipe, room) = to(cx);
        let went = piece.goes_into(cx, me, pipe, room);
        came_through(cx, me, went, u64::MAX)
    })
}
/// Bare: a file's length in bytes, and a count of bytes.
#[inline(never)]
fn came_through<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    Piped { bytes, end }: Piped,
    longest: u64,
) -> Result<usize, NotYet> {
    let why = match end {
        PipedEnd::Done => return Ok(bytes),
        PipedEnd::Pipe(end) => {
            if matches!(end, End::NobodyReads) {
                signal::Writer::new(cx, me).finds_nobody(&mut cx.at)
            }
            return pipe::so_far(Moved { bytes, end }).map_err(|why| why.early(cx, me));
        }
        PipedEnd::File(why) => why,
    };
    Err(match why {
        CopyEnd::Source(FileEnd::Ended(why))
        | CopyEnd::Target(WriteEnd::Change(ChangeEnd::File(FileEnd::Ended(why)))) => why.into(),
        CopyEnd::Source(why) => NodeEnd::File(why).into_early(Errno::EINVAL).into(),
        CopyEnd::Target(WriteEnd::Memory(why)) => {
            stays(cx, me, Unwritten::Memory(why), longest).into()
        }
        CopyEnd::Target(WriteEnd::Change(why)) => {
            let why = Unwritten::Stays(NodeStays::Because(why));
            stays(cx, me, why, longest).into()
        }
    })
}

#[cfg(test)]
mod tests;
