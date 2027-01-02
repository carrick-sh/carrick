//! Reading a file, and where in it: read(2) and readv(2) of a file, pread(2) and lseek(2).
//!
//! The next read of an open file begins where the last one ended, also if that was a child's. A reader takes its stretch of the
//! file in one short turn and moves that place behind it, before it copies anything. So two of them never get the same
//! bytes, nobody waits for a long copy, and each gets as much as it would alone.
use crate::{
    ReadOrWriteBuffer,
    args::not_copied,
    arguments,
    descriptors::{Next, OpenFile, Reads, TextState, What},
    devices,
    folders::in_turn,
    linux::{Early, LinuxThread},
    node::{NodeReadEnd, Place},
    signal::{self, AtWait},
    write::{behind, split},
};
use carrick_files::{Attr, Sought};
use carrick_kernel::Cx;
use carrick_linux_abi::{ByteCount, ControlNumber, Errno, Fd, Offset, Position, Whence};
use carrick_mem::{Sys, Transfer, UserRange};
use carrick_sync::{Mutex, PositionL};
use carrick_wire::wrong;
use core::iter;

/// So much is copied before others get a turn, and a kill is heard.
const IN_ONE_STRETCH: usize = 1 << 20;

/// A part of a file.
#[derive(Clone, Copy)]
struct Stretch {
    from: Position,
    /// Bare: a count of bytes, and no more than the file has.
    len: usize,
}
impl Stretch {
    /// What there is from `from` on, and at most `len` bytes. Nothing behind the end. EINVAL if a file can't be so long
    /// that the program gets all that it has `asked` for.
    ///
    /// Bare: counts of bytes.
    fn of(file: &Attr, from: Position, asked: usize, len: usize) -> Result<Stretch, Errno> {
        from.behind(asked as u64).ok_or(Errno::EINVAL)?;
        let rest = usize::try_from(file.size.saturating_sub(from.get()));
        let len = rest.unwrap_or(usize::MAX).min(len);
        Ok(Stretch { from, len })
    }
    /// The place behind so many of its bytes.
    ///
    /// Bare: a count of bytes.
    fn after(self, done: usize) -> Position {
        // It's in the file, and `of` has looked how far that can go.
        self.from.behind(done as u64).unwrap_or(self.from)
    }
}
/// Asks an open file for its attributes anew each time; nothing from `open` is kept.
pub(crate) fn attr_of<S: Sys, W: AtWait<S>>(
    at: &mut W,
    me: &LinuxThread<S>,
    #[cfg_attr(
        not(carrick_planted),
        expect(
            unused_variables,
            reason = "only planted builds inspect OpenFile::kept_attr"
        )
    )]
    open: &OpenFile<S>,
    file: &Place<S>,
    other_kind: Errno,
) -> Result<Attr, Early> {
    #[cfg(carrick_planted)]
    if wrong!(AStatusIsKept)
        && let Some(kept) = open.kept_attr()
    {
        return Ok(kept);
    }
    file.attr(at, me).map_err(|why| why.into_early(other_kind))
}
fn attr<S: Sys, W: AtWait<S>>(
    at: &mut W,
    me: &LinuxThread<S>,
    open: &OpenFile<S>,
    file: &Place<S>,
) -> Result<Attr, Early> {
    attr_of(at, me, open, file, Errno::EINVAL)
}

/// Goes on where the last read has ended.
///
/// If it can't copy its whole stretch, the next one begins where it stopped. But if somebody has read or gone elsewhere in
/// the meantime, their place stays, and nobody gets the rest.
///
/// Bare: counts of bytes, as [`Stretch::of`] takes them.
pub(crate) fn on<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    (open, file, reads): (&OpenFile<S>, &Place<S>, &Reads<S>),
    asked: usize,
    len: usize,
    buffers: impl Iterator<Item = UserRange> + Clone,
) -> Result<ByteCount, Early> {
    match reads {
        Reads::InPlace(next) => read_in_place(cx, me, (open, file, next), asked, len, buffers),
        Reads::Text(state) => read_text(cx, me, file, state, len, buffers),
    }
}

/// Sequential read of a made-up (generated text) file.
///
/// Generates text on the first read and whenever the position is 0 (e.g. after `lseek(0)`).
/// Subsequent reads at `pos > 0` return the remaining bytes of the existing snapshot without
/// regenerating, even if the backing entity has since exited.
///
/// Bare: `len` is the requested byte count.
fn read_text<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    file: &Place<S>,
    state: &Mutex<TextState<S>, PositionL, S>,
    len: usize,
    buffers: impl Iterator<Item = UserRange> + Clone,
) -> Result<ByteCount, Early> {
    if len == 0 {
        return Ok(ByteCount::capped(0));
    }
    let call = cx.current_call();
    let (done, end) = in_turn(cx, me, state, |state, mut turn| {
        let mut refresh = state.pos.at() == Position::START;
        if wrong!(ASeekBackShowsTheOldText) {
            refresh = false;
        }
        if wrong!(ATextIsMadeAtOpen) {
            refresh = false;
        }
        if state.shown.bytes().is_none() || refresh {
            file.fill(&mut turn, me, call, &mut state.shown)
                .map_err(|why| why.into_early(Errno::EINVAL))?;
        }
        let slice = state.shown.bytes().unwrap_or(&[]);
        let (done, end) = copy_text_slice(&mut turn, slice, state.pos.at(), len, buffers);
        let advance = if wrong!(TextReadMovesByAsked) {
            len
        } else {
            done
        };
        let here = state.pos.at();
        state.pos.set(here.behind(advance as u64).unwrap_or(here));
        Ok::<_, Early>((done, end))
    })??;
    so_far(done, end.map_err(|why| not_copied(cx, why).into()))
}

/// Copies a slice of a generated text buffer into user memory starting at `from`.
///
/// Bare: `slice` is generated text bytes, `len` is the requested byte count, returning
/// `(bytes_copied, transfer_result)`.
fn copy_text_slice<S: Sys>(
    turn: &mut crate::folders::Turn<'_, '_, S>,
    slice: &[u8],
    from: Position,
    len: usize,
    buffers: impl Iterator<Item = UserRange>,
) -> (usize, Result<(), carrick_mem::AccessError>) {
    let start = usize::try_from(from.get()).unwrap_or(slice.len());
    let rest = slice.get(start..).unwrap_or(&[]);
    let want = rest.len().min(len);
    let to_copy = rest.get(..want).unwrap_or(&[]);
    turn.put_pieces(buffers, to_copy)
}

/// Sequential read of an in-place (image) file, cutting the stretch at `attr.size`.
///
/// Bare: counts of bytes, as [`Stretch::of`] takes them.
fn read_in_place<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    (open, file, next): (&OpenFile<S>, &Place<S>, &Mutex<Next, PositionL, S>),
    asked: usize,
    len: usize,
    buffers: impl Iterator<Item = UserRange> + Clone,
) -> Result<ByteCount, Early> {
    #[cfg(carrick_planted)]
    let asked_before = if wrong!(AReaderAsksTooEarly) {
        Some(attr(cx, me, open, file)?)
    } else {
        None
    };
    let (stretch, mine) = in_turn(cx, me, next, |next, mut turn| {
        // In the turn: whoever stands there by now may have written what this finds.
        let attr = attr(&mut turn, me, open, file)?;
        #[cfg(carrick_planted)]
        let attr = asked_before.unwrap_or(attr);
        let stretch = Stretch::of(&attr, next.at(), asked, len)?;
        // Nobody has moved it if there is nothing to read. Otherwise whoever stands before a hole would leave its rest to nobody.
        let only_asks = stretch.len == 0 && !wrong!(WhoeverAsksHasSetIt);
        let copies_first = wrong!(AReaderCopiesFirst);
        let stays = only_asks || copies_first || wrong!(ReadersHaveTheirOwnPosition);
        let mine = (!stays).then(|| next.set(stretch.after(stretch.len)));
        Ok::<_, Early>((stretch, mine))
    })??;
    let (done, end) = copy(cx, me, file, stretch, buffers);
    has_read(cx, open, file, (done, &end));
    if wrong!(AReaderCopiesFirst) {
        in_turn(cx, me, next, |next, _| {
            next.set(stretch.after(done));
        })?
    }
    if done < stretch.len && !wrong!(AHoleIsPassedOver) {
        in_turn(cx, me, next, |next, _| {
            let is_mine = if wrong!(OnlyThePlaceIsCompared) {
                next.at() == stretch.after(stretch.len)
            } else {
                mine.is_some_and(|mine| next.is_as_of(mine))
            };
            if is_mine || wrong!(ThePositionGoesBackAnyway) {
                let was = stretch.after(done);
                match mine {
                    // Somebody else may stand before a hole too, and has set it before.
                    Some(mine) if done == 0 && !wrong!(WhoeverGotNothingHasSetIt) => {
                        next.undo(mine, was)
                    }
                    _ => {
                        next.set(was);
                    }
                }
            }
        })?
    }
    so_far(done, end)
}
/// Also if there was nothing to read, or no place for it *(record: `last_read`)*.
///
/// Bare: a count of bytes.
fn has_read<S: Sys>(
    cx: &mut Cx<'_, S>,
    open: &OpenFile<S>,
    file: &Place<S>,
    (done, end): (usize, &Result<(), Early>),
) {
    let is_none = match end {
        Ok(()) => wrong!(OnlyBytesAreARead),
        Err(_) => wrong!(OnlyBytesAreARead) || wrong!(AFailedReadIsNone),
    };
    if done > 0 || !is_none {
        was_read(cx, open, file)
    }
}
/// Whoever has it open may have said with `O_NOATIME` that nobody should see that.
pub(crate) fn was_read<S: Sys>(cx: &mut Cx<'_, S>, open: &OpenFile<S>, file: &Place<S>) {
    if !open.flags(&mut cx.at).no_atime || wrong!(AQuietReadIsSeen) {
        file.was_read(cx)
    }
}
/// Why nobody reads a folder. As with a file, the first question is whether a file can be so long.
///
/// Bare: a count of bytes, what the program has asked for.
pub(crate) fn of_a_folder<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    next: &Mutex<Next, PositionL, S>,
    asked: usize,
) -> Early {
    match in_turn(cx, me, next, |next, _| next.at()) {
        Ok(from) if from.behind(asked as u64).is_none() && !wrong!(AFolderHasNoFarPlaces) => {
            Errno::EINVAL.into()
        }
        Ok(_) => Errno::EISDIR.into(),
        Err(why) => why,
    }
}
/// What was copied before the program's memory had a hole counts. If its thread has to end, nobody hears of it.
///
/// Bare: a count of bytes.
fn so_far(done: usize, end: Result<(), Early>) -> Result<ByteCount, Early> {
    let all = ByteCount::capped(done);
    match end {
        Err(Early::Refused(_)) if done > 0 => Ok(all),
        Ok(()) | Err(_) => end.map(|()| all),
    }
}
/// How many bytes went to the program, and why there weren't more.
///
/// Nothing is held meanwhile, so it can breathe. A signal ends it only if it ends the process. A handler doesn't: signal(7) has
/// files among what is never interrupted.
///
/// Bare: a count of bytes.
fn copy<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    file: &Place<S>,
    stretch: Stretch,
    buffers: impl Iterator<Item = UserRange> + Clone,
) -> (usize, Result<(), Early>) {
    let mut done = 0;
    while done < stretch.len {
        if done > 0 && !wrong!(ALongReadNeverBreathes) {
            let goes_on = if wrong!(ALongReadIsDeafToSignals) {
                cx.breathe().map_err(Early::from)
            } else {
                signal::breathe(cx, me)
            };
            if goes_on.is_err() {
                return (done, goes_on);
            }
        }
        let some = stretch.len.saturating_sub(done).min(IN_ONE_STRETCH);
        let from = stretch.after(done).get();
        let mut to = Transfer::of_pieces(&cx.space, behind(buffers.clone(), done), some);
        let (process, thread) = (cx.process(), cx.thread());
        let mut at = (&mut cx.at, &cx.me, &**process, &**thread);
        let end = file.read(&mut at, me, from, &mut to);
        let copied = some.saturating_sub(to.left());
        if done == 0 || copied == some || !wrong!(ALaterHoleTakesItsStretch) {
            done = done.saturating_add(copied)
        }
        match end {
            Ok(all) if all == some => {}
            // The file has become shorter. An image doesn't.
            Ok(_) => break,
            Err(NodeReadEnd::Memory(why)) => return (done, Err(not_copied(cx, why).into())),
            Err(NodeReadEnd::Node(why)) => {
                return (done, Err(why.into_early(Errno::EISDIR)));
            }
        }
    }
    (done, Ok(()))
}

/// How many bytes are left behind the place where the next read begins: `FIONREAD` in ioctl(2). If that is behind the end, it's less
/// than none.
pub(crate) fn left<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    open: &OpenFile<S>,
    file: &Place<S>,
    reads: &Reads<S>,
) -> Result<ControlNumber, Early> {
    match reads {
        Reads::InPlace(next) => {
            let size = attr(cx, me, open, file)?.size;
            let here = in_turn(cx, me, next, |next, _| next.at())?;
            let left = size.cast_signed().saturating_sub(here.get().cast_signed());
            Ok(ControlNumber::new(left))
        }
        Reads::Text(_) => Ok(ControlNumber::new(0)),
    }
}

arguments! {
    pub(crate) struct Pread64Args {
        fd: Fd | EBADF,
        to(at, len): ReadOrWriteBuffer,
        from: Offset,
    }
}
/// pread(2). It neither asks nor changes where the next `read` begins.
///
/// Linux's order: a place below 0 (EINVAL), the descriptor (EBADF), whether it has places at all (ESPIPE), whether it's open
/// for reading (EBADF), and then as in `read`.
pub(crate) fn pread64<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: Pread64Args,
) -> Result<ByteCount, Early> {
    let from = args.from.read().as_a_place().ok_or(Errno::EINVAL)?;
    let open = me.process.files.open.get(&mut cx.at, args.fd.read()?)?;
    if let What::Input(_)
    | What::Output(_)
    | What::Reading(_)
    | What::Writing(_)
    | What::Named(_)
    | What::Counter(_)
    | What::Signals(_)
    | What::Socket(_) = open.what()
    {
        return Err(Errno::ESPIPE.into());
    }
    // EINVAL on Linux 6.12, and there is no record of it yet.
    if let What::Somebody(_) = open.what() {
        return Err(Early::Unwritten);
    }
    if !open.access().reads() {
        return Err(Errno::EBADF.into());
    }
    let whole = args.to.read()?;
    from.behind(whole.len() as u64).ok_or(Errno::EINVAL)?;
    let (file, reads) = match open.what() {
        What::File(file, reads) => (file, reads),
        What::Device(device, _) => {
            let (all, _) = split(whole, ByteCount::MAX);
            return devices::read(cx, me, *device, iter::once(all));
        }
        What::Folder(..) => return Err(Errno::EISDIR.into()),
        // Not one of them gets here.
        What::Input(_)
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
        | What::Place(_) => {
            return Err(Early::Unwritten);
        }
    };
    let (all, _) = split(whole, ByteCount::MAX);
    match reads {
        Reads::InPlace(next) => pread_in_place(cx, me, (&open, file, next), from, whole.len(), all),
        Reads::Text(state) => pread_text(cx, me, file, state, from, whole.len(), all),
    }
}

/// Positional read of a made-up (generated text) file without moving its open position.
///
/// Per real Linux (`proc_walk`): `pread(0)` regenerates the text even if already buffered;
/// `pread(offset > 0)` generates text once if not yet buffered, then slices from `offset`.
///
/// Bare: `asked` is the requested byte count.
fn pread_text<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    file: &Place<S>,
    state: &Mutex<TextState<S>, PositionL, S>,
    from: Position,
    asked: usize,
    all: UserRange,
) -> Result<ByteCount, Early> {
    if asked == 0 {
        return Ok(ByteCount::capped(0));
    }
    let call = cx.current_call();
    let (done, end) = in_turn(cx, me, state, |state, mut turn| {
        let needs_text = state.shown.bytes().is_none()
            || (from == Position::START && !wrong!(ASeekBackShowsTheOldText));
        if needs_text {
            file.fill(&mut turn, me, call, &mut state.shown)
                .map_err(|why| why.into_early(Errno::EINVAL))?;
        }
        let slice = state.shown.bytes().unwrap_or(&[]);
        Ok::<_, Early>(copy_text_slice(
            &mut turn,
            slice,
            from,
            asked,
            iter::once(all),
        ))
    })??;
    so_far(done, end.map_err(|why| not_copied(cx, why).into()))
}

/// Positional read of an in-place (image) file, cutting the stretch at `attr.size`.
///
/// Bare: `asked` is the requested byte count.
fn pread_in_place<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    (open, file, next): (&OpenFile<S>, &Place<S>, &Mutex<Next, PositionL, S>),
    from: Position,
    asked: usize,
    all: UserRange,
) -> Result<ByteCount, Early> {
    let attr = attr(cx, me, open, file)?;
    let stretch = Stretch::of(&attr, from, asked, all.len())?;
    let (done, end) = copy(cx, me, file, stretch, iter::once(all));
    has_read(cx, open, file, (done, &end));
    if wrong!(PreadMovesThePosition) {
        in_turn(cx, me, next, |next, _| {
            next.set(stretch.after(done));
        })?
    }
    so_far(done, end)
}

arguments! {
    pub(crate) struct LseekArgs {
        fd: Fd | EBADF,
        by: Offset,
        whence: Whence | EINVAL,
    }
}
/// lseek(2). Linux's order: the descriptor (EBADF), what it counts from (EINVAL), and then whether there are any places (ESPIPE).
///
/// In the image no file has a hole but the one at its end. Of a folder nobody knows an end.
pub(crate) fn lseek<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: LseekArgs,
) -> Result<Position, Early> {
    let open = me.process.files.open.get(&mut cx.at, args.fd.read()?)?;
    if let What::Place(_) = open.what() {
        return Err(Errno::EBADF.into());
    }
    let (whence, by) = (args.whence.read()?, args.by.read());
    match open.what() {
        // An eventfd has no places either, as `pread64` says of it. But it's 0 for every place, and no error.
        What::Device(..) | What::Counter(_) | What::Signals(_) => Ok(Position::START),
        // Nobody has asked Linux yet.
        What::Timer(_) => Err(Early::Unwritten),
        What::Input(_)
        | What::Output(_)
        | What::Reading(_)
        | What::Writing(_)
        | What::Named(_)
        | What::Place(_) => Err(Errno::ESPIPE.into()),
        What::Set(_) => Err(Early::Unwritten),
        // ESPIPE on Linux 6.12, and there is no record of it yet.
        What::Somebody(_) => Err(Early::Unwritten),
        What::Socket(_) => Err(Errno::ESPIPE.into()),
        What::File(file, reads) => match reads {
            Reads::InPlace(next) => in_turn(cx, me, next, |next, mut turn| {
                let sought = match whence {
                    Whence::Data => Sought::Bytes,
                    Whence::Hole => Sought::AHole,
                    Whence::Start | Whence::Here | Whence::End => {
                        let end = Position::new(attr(&mut turn, me, &open, file)?.size);
                        return Ok(next.moves(whence, by, end)?);
                    }
                };
                next.moves_to_what(&mut turn, me, (file, sought), by)
            })?,
            Reads::Text(state) => Ok(in_turn(cx, me, state, |state, _| {
                state.pos.moves(whence, by, None)
            })??),
        },
        What::Folder(_, next) => Ok(in_turn(cx, me, next, |next, _| {
            next.moves(whence, by, None)
        })??),
    }
}
impl Next {
    /// To the next bytes from there on, or to the next hole. ENXIO if there are none, and then it stays where it was *(record: `keeps_room`)*.
    fn moves_to_what<S: Sys, W: AtWait<S>>(
        &mut self,
        at: &mut W,
        me: &LinuxThread<S>,
        (file, sought): (&Place<S>, Sought),
        from: Offset,
    ) -> Result<Position, Early> {
        let from = from.as_a_place().ok_or(Errno::ENXIO)?;
        let found = file.node().finds(at, me, from.get(), sought);
        let found = found.map_err(|why| why.into_early(Errno::EIO))?;
        let to = found.and_then(Position::new).ok_or(Errno::ENXIO)?;
        if !wrong!(WhoeverFindsStaysThere) {
            self.set(to);
        }
        Ok(to)
    }
    /// `end` is the file's, if anybody knows one.
    fn moves(
        &mut self,
        whence: Whence,
        by: Offset,
        end: Option<Position>,
    ) -> Result<Position, Errno> {
        let end = end.ok_or(Errno::EINVAL);
        let to = match whence {
            Whence::Start => by.as_a_place(),
            Whence::Here => self.at().moved(by),
            Whence::End => end?.moved(by),
            // A folder and a text have neither.
            Whence::Data | Whence::Hole => return Err(Errno::EINVAL),
        };
        let to = to.ok_or(Errno::EINVAL)?;
        // Whoever goes nowhere from here only asks.
        let only_asks = whence == Whence::Here && to == self.at();
        if !only_asks || wrong!(WhoeverAsksHasSetIt) {
            self.set(to);
        }
        Ok(to)
    }
}

#[cfg(test)]
pub(crate) mod tests;
