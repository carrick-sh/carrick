//! What goes through a stream, and how it ends: recv(2), send(2), shutdown(2), and the error that a socket has kept: socket(7), `SO_ERROR`.
//!
//! **An error is told once.** The face has it, and whoever takes it out is the one who hears it. A write tells it before anything else, a read only behind
//! the last byte, and `SO_ERROR` always *(records: `tcp_breaks`, `tcp_ends`, `tcp_told`)*. Afterwards a read says the end, and a write EPIPE.
//!
//! **No call holds `NameL` while it moves bytes or waits for the turn of somebody who does.** It takes its own reference to the connection, and lets go of
//! the lock first. Otherwise a `getsockname` would wait for a writer, and that one for memory.
use super::{
    Family, Had, IfItTakesLong, Is, LimitOf, Place, Socket,
    rights::{Files, Reading, Ready, Sending},
    time::{self, ItsTime},
};
use crate::{
    descriptors::OpenFile,
    linux::{Early, LinuxThread},
    signal::{self, NotYet},
    write::{self, behind},
};
use carrick_kernel::{
    Cx, StreamEnd,
    half::{Begins, Takes},
    lookout::There,
};
use carrick_linux_abi::{ByteCount, ControlNumber, Errno, MessageFlags, OptionNumber, Shutdown};
use carrick_mem::{Ref, Sys, Transfer, UserRange};
use carrick_net::{
    BeforeABreak, Connected, Direction, Moved, OneLife, Phase, Shows, Stood, Unheard, Why,
};
use carrick_sync::{At, Ended, Level, MayAllocate, NameL, Top, Until};
use carrick_wire::{must, stop, wrong};
use core::mem::replace;

/// Which call it is. read(2) and write(2) are as the other two without a flag, but for one thing: a read of no bytes is never a mistake *(record:
/// `tcp_messages`)*.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum By {
    ReadOrWrite,
    Message(MessageFlags),
}
/// One call that moves bytes: whose file it is, and what its flags say.
pub(crate) struct Moves<'a, S: Sys> {
    pub(crate) file: &'a OpenFile<S>,
    pub(crate) by: By,
}
impl<S: Sys> Clone for Moves<'_, S> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<S: Sys> Copy for Moves<'_, S> {}
impl<S: Sys> Moves<'_, S> {
    fn flags(&self) -> MessageFlags {
        match self.by {
            By::ReadOrWrite => MessageFlags::NONE,
            By::Message(flags) => flags,
        }
    }
    /// How long it may wait. `None` is not at all.
    fn until<H: Level>(&self, at: &mut At<'_, H>, time: ItsTime) -> Option<Until> {
        if self.flags().never_waits() && !wrong!(AFlagOfOneCallIsForgotten) {
            return None;
        }
        match time.or_says_so(IfItTakesLong::Sleeps) {
            IfItTakesLong::SaysSo => None,
            IfItTakesLong::Sleeps => Some(time.of(self.file.waits(at)?)),
        }
    }
    fn takes(&self, family: Family) -> Takes {
        let flags = self.flags();
        // `MSG_TRUNC` is a word of TCP: a pair gives the bytes all the same *(record: `unix_pair_told`)*.
        let away = flags.throws_away()
            && match family {
                Family::Ipv4 => true,
                Family::Unix => wrong!(APairThrowsBytesAway),
            };
        match (flags.only_looks(), away) {
            (false, false) => Takes::Them,
            (true, false) => Takes::ALook,
            (false, true) => Takes::ThemAway,
            (true, true) if wrong!(ACountTakesThem) => Takes::ThemAway,
            (true, true) => Takes::ACount,
        }
    }
}
/// What a call finds that wants to move bytes.
enum Finds<S: Sys> {
    End(Ref<Connected<S>>),
    /// It may be one soon. This is the connect that the turn has found: by the time somebody waits for it, the socket may have begun another one.
    Connects(OneLife<S>),
    Nobody,
}
fn error_of(unheard: Unheard) -> Option<Errno> {
    match unheard {
        Unheard::Nothing => None,
        Unheard::Broke | Unheard::CalledOff => Some(Errno::ECONNRESET),
        Unheard::BrokeAfterItsEnd => Some(Errno::EPIPE),
        Unheard::NobodyListened => Some(Errno::ECONNREFUSED),
    }
}
/// The error of this connection, and never one of a later connect of the same socket: another thread may have begun one.
fn error_of_an_end<S: Sys>(at: &mut At<'_, Top>, end: &Connected<S>) -> Option<Errno> {
    if wrong!(ACallHearsTheNextConnectsError) {
        return error_of(end.face().hears_what_went_wrong(at));
    }
    error_of(end.hears_what_went_wrong(at))
}
/// Nothing is open any more. By this Linux calls it unconnected, whatever can still be read there *(record: `tcp_told`)*.
pub(super) fn is_over(shows: &Shows) -> bool {
    shows.comes != Direction::Open && shows.goes != Direction::Open
}
impl<S: Sys> Socket<S> {
    /// The error that nobody has heard yet. By this somebody has.
    pub(super) fn hears_its_error<H: MayAllocate>(&self, at: &mut At<'_, H>) -> Option<Errno> {
        error_of(self.face.hears_what_went_wrong(at))
    }
    /// For `SO_ERROR`.
    pub(crate) fn error<H: MayAllocate>(&self, at: &mut At<'_, H>) -> OptionNumber {
        self.hears_its_error(at).into()
    }
    /// Its end of the connection, or none. A socket that still connects waits for that first, and a call that mustn't wait is EAGAIN *(record:
    /// `tcp_backlog`)*.
    fn its_end(
        &self,
        cx: &mut Cx<'_, S>,
        me: &LinuxThread<S>,
        (call, time): (Moves<'_, S>, ItsTime),
    ) -> Result<Option<Ref<Connected<S>>>, Early> {
        loop {
            let finds = self.in_turn(cx, me, |is, at| match is {
                Is::Connected { end, .. } | Is::Pair(end) => Finds::End(end.clone()),
                Is::Connects { stands, .. } => match self.face.looks(at).phase {
                    Phase::Connected => Finds::End(stands.its_end().clone()),
                    Phase::Connecting => Finds::Connects(self.face.now(at)),
                    Phase::New | Phase::Listens | Phase::Stopped | Phase::Refused => Finds::Nobody,
                },
                Is::Free(_) | Is::Listens { .. } | Is::Refused(_) => Finds::Nobody,
            })?;
            match finds {
                Finds::End(end) => return Ok(Some(end)),
                Finds::Nobody => return Ok(None),
                Finds::Connects(its) => time::waits(cx, me, (time, Errno::EAGAIN), |cx| {
                    let until = call.until(&mut cx.at, time).ok_or(Errno::EAGAIN)?;
                    // Whatever has come of it, the next turn looks what the socket is by then.
                    its.waits_for_an_answer(&mut cx.at, &cx.me, until)?;
                    Ok(())
                })?,
            }
        }
    }

    // ---- recv(2) ----

    /// Waits for bytes, and takes those that there are, one buffer behind the other, and `len` at most. 0 is the end.
    ///
    /// With `MSG_WAITALL` it goes on until all of it is there, or something else has happened. It always ends behind bytes that came with files, and those
    /// are in `found` then. Whoever doesn't want them lets go of them.
    ///
    /// Bare: a count of bytes.
    pub(crate) fn receives(
        &self,
        cx: &mut Cx<'_, S>,
        me: &LinuxThread<S>,
        call: Moves<'_, S>,
        (len, buffers): (usize, impl Iterator<Item = UserRange> + Clone),
        found: &mut Option<Ref<Files<S>>>,
    ) -> Result<ByteCount, Early> {
        let flags = call.flags();
        if flags.is_urgent() {
            return Err(Errno::EINVAL.into());
        }
        // We have none of those. Linux doesn't wait for one either.
        if flags.wants_errors() && !wrong!(BytesAreErrorsToo) {
            return Err(Errno::EAGAIN.into());
        }
        if len == 0 && call.by == By::ReadOrWrite {
            return Ok(ByteCount::capped(0));
        }
        let time = self.its_time(cx, LimitOf::Reads);
        let Some(end) = self.its_end(cx, me, (call, time))? else {
            if let Some(why) = self.hears_its_error(&mut cx.at) {
                return Err(why.into());
            }
            // Whoever was refused reads the end from then on.
            return match self.face.looks(&mut cx.at).phase {
                Phase::Refused => Ok(ByteCount::capped(0)),
                Phase::New
                | Phase::Listens
                | Phase::Stopped
                | Phase::Connecting
                | Phase::Connected => Err(Errno::ENOTCONN.into()),
            };
        };
        if len == 0 && self.family() == Family::Unix && !wrong!(ATakeOfNothingNeverWaits) {
            return until_it_can_read(cx, me, (call, time), &end);
        }
        if len == 0 {
            return Ok(ByteCount::capped(0));
        }
        let wants_all = flags.wants_all() && !flags.only_looks() && !wrong!(SomeOfItIsAll);
        time::waits(cx, me, (time, Errno::EAGAIN), |cx| {
            let (mut done, mut time) = (0usize, time);
            loop {
                let rest = behind(buffers.clone(), done);
                let mut to = Transfer::of_pieces(&cx.space, rest, len.saturating_sub(done));
                let how = (
                    Begins::New,
                    BeforeABreak::CanBeRead,
                    call.takes(self.family()),
                );
                let mut files = Reading {
                    from: self.comes(),
                    only_looks: flags.only_looks(),
                    files: None,
                };
                let both = (&mut to, &mut files);
                let Moved { bytes, why } =
                    end.reads_both(&mut cx.at, &cx.me, both, how, |at| call.until(at, time));
                done = done.saturating_add(bytes);
                *found = files.files;
                let why = match why {
                    Why::Done if wants_all && done < len && found.is_none() => {
                        if wrong!(EachByteGivesTimeAgain) {
                            time = self.its_time(cx, LimitOf::Reads)
                        }
                        signal::breathe(cx, me)?;
                        continue;
                    }
                    Why::Done | Why::Pause => return Ok(ByteCount::capped(done)),
                    Why::Ended | Why::Broken if done > 0 => return Ok(ByteCount::capped(done)),
                    Why::Ended | Why::Broken => {
                        // What was sent after the end of the other side is a write's error, and never a read's.
                        let breaks = end.looks(&mut cx.at).comes == Direction::Broken;
                        return match breaks.then(|| error_of_an_end(&mut cx.at, &end)).flatten() {
                            Some(why) => Err(why.into()),
                            // The socket is connected anew, or about to be. An end would say that the other side has sent all *(record: `tcp_next_connect`)*.
                            None if end.has_a_successor(&mut cx.at)
                                && !wrong!(AnOldReadComesToAnEnd) =>
                            {
                                Err(Errno::EPIPE.into())
                            }
                            None => Ok(ByteCount::capped(0)),
                        };
                    }
                    Why::WouldWait => Errno::EAGAIN.into(),
                    Why::NoPage => Errno::ENOMEM.into(),
                    Why::Refused => stop("only a write is refused"),
                    Why::Closed => stop("only a system whose close ends the waits has that"),
                    Why::Stopped(why) => stopped(cx, me, why)?,
                };
                return so_far(done, why);
            }
        })
    }

    // ---- send(2) ----

    /// Waits until all of it is on its way: `len` bytes, one buffer behind the other. Once some are, that is the answer to whatever ends it.
    ///
    /// Bare: a count of bytes.
    pub(crate) fn sends(
        &self,
        cx: &mut Cx<'_, S>,
        me: &LinuxThread<S>,
        call: Moves<'_, S>,
        (len, buffers): (usize, impl Iterator<Item = UserRange> + Clone),
        files: Option<Ready<S>>,
    ) -> Result<ByteCount, Early> {
        // We have no urgent data, and nobody should believe that it came as such.
        if call.flags().is_urgent() {
            return Err(Errno::EOPNOTSUPP.into());
        }
        let time = self.its_time(cx, LimitOf::Writes);
        let Some(end) = self.its_end(cx, me, (call, time))? else {
            let why = self.hears_its_error(&mut cx.at);
            return Err(goes_nowhere(cx, me, call, why).into());
        };
        if end.looks(&mut cx.at).sends_no_more() {
            let why = self.error_of_a_write(&mut cx.at, &end);
            return Err(goes_nowhere(cx, me, call, why).into());
        }
        if len == 0 {
            return Ok(ByteCount::capped(0));
        }
        let mut files = Sending {
            to: self.goes(),
            files,
        };
        time::waits(cx, me, (time, Errno::EAGAIN), |cx| {
            let (mut done, mut begins) = (0usize, Begins::New);
            loop {
                let rest = behind(buffers.clone(), done);
                let mut from = Transfer::of_pieces(&cx.space, rest, len.saturating_sub(done));
                let both = (&mut from, &mut files);
                let Moved { bytes, why } =
                    end.writes_both(&mut cx.at, &cx.me, both, begins, |at| call.until(at, time));
                done = done.saturating_add(bytes);
                let why = match why {
                    Why::Done => return Ok(ByteCount::capped(done)),
                    Why::Pause => {
                        signal::breathe(cx, me)?;
                        begins = Begins::GoesOn(time.until());
                        continue;
                    }
                    // Whoever asks for the rest hears why.
                    Why::Ended | Why::Broken if done > 0 => return Ok(ByteCount::capped(done)),
                    Why::Ended | Why::Broken => {
                        let why = self.error_of_a_write(&mut cx.at, &end);
                        goes_nowhere(cx, me, call, why).into()
                    }
                    Why::WouldWait => Errno::EAGAIN.into(),
                    // A ring of ends could come of it (`docs/linux.md`).
                    Why::Refused => Errno::ETOOMANYREFS.into(),
                    Why::NoPage => Errno::ENOMEM.into(),
                    Why::Closed => stop("only a system whose close ends the waits has that"),
                    Why::Stopped(why) => stopped(cx, me, why)?,
                };
                return so_far(done, why);
            }
        })
    }

    /// On TCP a write tells the error that nobody has heard yet. In a pair it's always EPIPE, and the error is left for a read *(record: `unix_pair_told`)*.
    fn error_of_a_write(&self, at: &mut At<'_, Top>, end: &Connected<S>) -> Option<Errno> {
        if self.family() == Family::Unix && !wrong!(AWriteToAPairTellsTheError) {
            return None;
        }
        error_of_an_end(at, end)
    }

    // ---- shutdown(2) ----

    /// Ends one direction or both. A listener stops if it's about reading. A connect is called off, whichever it is.
    pub(crate) fn shuts_down(
        &self,
        cx: &mut Cx<'_, S>,
        me: &LinuxThread<S>,
        which: Shutdown,
    ) -> Result<(), Early> {
        let end = loop {
            let finds = self.in_turn(cx, me, |is, at| self.stops(at, is, which))?;
            match finds {
                None => return Ok(()),
                Some(Finds::End(end)) => break end,
                Some(Finds::Nobody) => return Err(Errno::ENOTCONN.into()),
                // Somebody has just taken it from the door, and tells it in a moment what has become of it.
                Some(Finds::Connects(its)) => signal::wait_until_fatal(cx, me, |cx, fatal| {
                    let until = fatal.until();
                    its.waits_for_an_answer(&mut cx.at, &cx.me, until)
                        .map(|_| ())
                })?,
            }
        };
        // In a pair that is no mistake *(record: `unix_pair_told`)*.
        let may_be_over = self.family() == Family::Unix && !wrong!(APairEndsOnlyOnce);
        if !may_be_over && is_over(&end.looks(&mut cx.at)) {
            return Err(Errno::ENOTCONN.into());
        }
        if which.ends_writing() {
            // It waits for the turn of a writer. So it has no `NameL` any more.
            let ended = end.ends_sending(&mut cx.at, &cx.me);
            ended.map_err(|why| NotYet::from(why).without_a_signal())?
        }
        if which.ends_reading() {
            end.ends_reading(&mut cx.at)
        }
        Ok(())
    }

    /// What the turn can do of it. `None` is all.
    fn stops(&self, at: &mut At<'_, NameL>, is: &mut Is<S>, which: Shutdown) -> Option<Finds<S>> {
        match is {
            Is::Connected { end, .. } | Is::Pair(end) => Some(Finds::End(end.clone())),
            Is::Free(_) | Is::Refused(_) => Some(Finds::Nobody),
            Is::Listens { .. } => {
                if which.ends_reading() || wrong!(AListenerStopsWhenItSendsNoMore) {
                    stops_listening(at, is)
                }
                None
            }
            Is::Connects { stands, .. } => match self.face.looks(at).phase {
                Phase::Connected => Some(Finds::End(stands.its_end().clone())),
                Phase::Connecting => match stands.gives_up(&mut at.lend()) {
                    Stood::NotThere => Some(Finds::Connects(self.face.now(at))),
                    Stood::AtTheDoor => {
                        connects_no_more(at, is);
                        None
                    }
                },
                Phase::New | Phase::Listens | Phase::Stopped | Phase::Refused => {
                    Some(Finds::Nobody)
                }
            },
        }
    }

    // ---- ioctl(2) ----

    /// `FIONREAD`: tcp(7). Nothing is there unless it's connected, and for one that listens it's EINVAL.
    pub(crate) fn ready(
        &self,
        cx: &mut Cx<'_, S>,
        me: &LinuxThread<S>,
    ) -> Result<ControlNumber, Early> {
        let end = self.in_turn(cx, me, |is, at| match is {
            Is::Connected { end, .. } | Is::Pair(end) => Ok(Some(end.clone())),
            Is::Connects { stands, .. } if self.face.looks(at).phase == Phase::Connected => {
                Ok(Some(stands.its_end().clone()))
            }
            Is::Listens { .. } => Err(Errno::EINVAL),
            Is::Free(_) | Is::Connects { .. } | Is::Refused(_) => Ok(None),
        })??;
        let bytes = match end {
            Some(end) => {
                let ready = end.ready(&mut cx.at, &cx.me);
                ready.map_err(|why| NotYet::from(why).without_a_signal())?
            }
            None => 0,
        };
        Ok(ControlNumber::new(bytes.cast_signed() as i64))
    }
}
/// Somebody who wants no bytes of a pair waits all the same until there are some, or the end is there *(record: `unix_pair_told`)*.
fn until_it_can_read<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    (call, time): (Moves<'_, S>, ItsTime),
    end: &Connected<S>,
) -> Result<ByteCount, Early> {
    time::waits(cx, me, (time, Errno::EAGAIN), |cx| {
        let shows = end.looks(&mut cx.at);
        if shows.bytes != There::Something && !shows.reads_to_an_end() {
            let until = call.until(&mut cx.at, time).ok_or(Errno::EAGAIN)?;
            end.waits_to_read(&mut cx.at, &cx.me, until)?
        }
        Ok(ByteCount::capped(0))
    })
}
/// Nobody gets what it sends. If that's all there is to say, it's EPIPE, and the thread gets SIGPIPE *(record: `tcp_told`)*.
fn goes_nowhere<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    call: Moves<'_, S>,
    why: Option<Errno>,
) -> Errno {
    let why = why.unwrap_or(Errno::EPIPE);
    let is_wanted = !call.flags().has_no_signal() || wrong!(NobodyCanRefuseTheSignal);
    if why == Errno::EPIPE && is_wanted && !wrong!(AStreamBreaksWithoutASignal) {
        signal::Writer::new(cx, me).finds_nobody(&mut cx.at)
    }
    why
}
/// Its clients hear of it, and the socket is as good as new.
#[inline(never)]
fn stops_listening<S: Sys>(at: &mut At<'_, NameL>, is: &mut Is<S>) {
    let Is::Listens {
        its,
        at: from,
        named,
    } = is
    else {
        stop("only a listener stops listening")
    };
    let claim = must(
        its.stops(at),
        "whoever has a socket's turn is the only one who ends its listening",
    );
    let (bound, from) = (from.ip, *from);
    let place = Place::is_left(claim, *named, Had { bound, from }, at);
    *is = Is::Free(place)
}
/// It has left the door, and the socket is as good as new.
#[inline(never)]
fn connects_no_more<S: Sys>(at: &mut At<'_, NameL>, is: &mut Is<S>) {
    let Is::Connects {
        claim,
        who,
        bound,
        named,
        ..
    } = replace(is, Is::Free(Place::Nowhere))
    else {
        stop("only a client calls its connect off")
    };
    let from = who.from;
    *is = Is::Free(Place::is_left(claim, named, Had { bound, from }, at))
}
/// Why a call goes no further. If the program has to end, nobody hears how much went before.
fn stopped<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    why: StreamEnd,
) -> Result<NotYet, NotYet> {
    let ends = matches!(
        why,
        StreamEnd::NoMemory | StreamEnd::Ended(Ended::Killed(_))
    );
    let why = write::early(cx, me, why);
    if ends { Err(why) } else { Ok(why) }
}
/// Bare: a count of bytes.
fn so_far(done: usize, why: NotYet) -> Result<ByteCount, NotYet> {
    if done > 0 {
        Ok(ByteCount::capped(done))
    } else {
        Err(why)
    }
}
