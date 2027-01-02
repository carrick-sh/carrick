//! What a program passes, and how a call says what it is (NUMBER). Behind this file nobody sees a program's number.
//!
//! Whoever writes a call declares its arguments with [`arguments!`](crate::arguments!), above its function, and reads them
//! there one after the other:
//!
//! ```
//! use carrick_guest_linux::{ReadOrWriteBuffer, arguments};
//! use carrick_linux_abi::{Errno, Fd};
//! arguments! {
//!     /// write(2)
//!     pub struct WriteArgs { fd: Fd | EBADF, data(from, len): ReadOrWriteBuffer }
//! }
//! fn write(args: WriteArgs) -> Result<(), Errno> {
//!     let fd = args.fd.read()?;     // A bad descriptor comes first,
//!     let data = args.data.read()?; // and only then a bad buffer.
//!     Ok(())
//! }
//! ```
use crate::{CpuOf, LinuxRegs, linux::Early};
use carrick_arch::{Arch, PAGE, Pages, UserVa};
use carrick_kernel::{Cx, Kill};
use carrick_linux_abi::{
    AddressLen, Asked, ByteCount, ChildNews, ChildStack, ChildTid, ChosenTid, ChosenTids,
    CloneRecord, CloneRecordLen, Cpu, CpuMask, EpollRoom, Errno, Event, ExitCode, Fd, FdBits,
    FdRange, FdWord, FromAnyArg, FromArg, FutexNumber, Gives, InMemory, Iovec, Many, MessageHeader,
    MessageSays, OptionLen, OptionNumber, ParentTid, PollFd, Refusal, Rlimit, RoomFor as RoomSaid,
    RseqArea, RseqCpus, RseqPlace, SetForPselect, SigInfo, SignalSet, SockaddrIn, ToGroup,
    WaitKind, WaitidBounds, WaitsFor, Word,
};
use carrick_mem::{AccessError, Array, Space, Sys, Transfer, UserRange};
use carrick_sync::{At, Current, Top};
use carrick_wire::{
    Cursor, Racy, Record, bytes_of, check, index, low_half, must, received, sent, wrong,
};
use core::{
    cmp::Ordering,
    marker::PhantomData,
    mem::offset_of,
    num::NonZeroU64,
    ops::{Deref, Range},
};

/// What a call's arguments are. [`arguments!`](crate::arguments!) makes one.
pub trait Arguments {
    /// From the six that every call has, in the order of its man page.
    fn of(all: [Arg; 6]) -> Self;
}
/// Says what a call's arguments are, in the order of its man page: a name and a type for each, and the error that the call
/// answers to a number that means nothing.
///
/// - `whom: Whom | ESRCH`: the type is a [`FromArg`].
/// - `code: ExitCode`: there is no such number, or the type has errors of its own. It's a [`FromAnyArg`] or an
///   [`Argument`].
/// - `data(from, len): ReadOrWriteBuffer`: one that takes two registers.
///
/// Each becomes an [`Unread`]. While nobody has written the call, it's an `unwritten struct`. As soon as one argument is
/// read, the compiler wants that word gone, and then it warns of each that nobody reads. It does so only in this crate,
/// because it's silent about what another crate's macro has made.
#[macro_export]
macro_rules! arguments {
    ($(#[$about:meta])* $see:vis unwritten struct $call:ident $(<$cpu:ident: $bound:path>)? {
        $($(#[$what:meta])* $name:ident $(($($register:ident),+))?: $type:ty $(| $or:ident)?),* $(,)?
    }) => {
        $crate::arguments! { $(#[$about])* $see struct $call $(<$cpu: $bound>)? {
            // On each, or one that is forgotten would hide behind another.
            $(#[expect(dead_code, reason = "nobody has written it yet")]
            $(#[$what])* $name $(($($register),+))?: $type $(| $or)?,)*
        } }
    };
    ($($(#[$about:meta])* $see:vis struct $call:ident $(<$cpu:ident: $bound:path>)? {
        $($(#[$what:meta])* $name:ident $(($($register:ident),+))?: $type:ty $(| $or:ident)?),* $(,)?
    })+) => {$(
        $(#[$about])*
        $see struct $call $(<$cpu: $bound>)? {
            $($(#[$what])* $see $name: $crate::Unread<
                $type,
                $crate::arguments!(@or $($or)?),
                { $crate::arguments!(@count $($($register)+)?) },
            >,)*
        }
        impl $(<$cpu: $bound>)? $crate::Arguments for $call $(<$cpu>)? {
            #[inline]
            fn of(all: [$crate::Arg; 6]) -> Self {
                $crate::arguments!(@name all [] $($name $(($($register),+))?,)*);
                $call { $($name: $crate::Unread::<
                    $type,
                    $crate::arguments!(@or $($or)?),
                    { $crate::arguments!(@count $($($register)+)?) },
                >::new($crate::arguments!(@from $name $($($register)+)?)),)* }
            }
        }
    )+};
    (@or) => { $crate::Always };
    (@or $or:ident) => { $crate::or::$or };
    (@count) => { 1 };
    (@count $one:ident $($more:ident)*) => { 1 $(+ $crate::arguments!(@one $more))* };
    (@one $register:ident) => { 1 };
    (@from $name:ident) => { [$name] };
    (@from $name:ident $($register:ident)+) => { [$($register),+] };
    // Gives each register its name. More than six don't build, nor does a name that is there twice.
    (@name $all:ident [$($done:ident)*]) => { let [$($done,)* ..]: [$crate::Arg; 6] = $all; };
    (@name $all:ident [$($done:ident)*] $name:ident, $($rest:tt)*) => {
        $crate::arguments!(@name $all [$($done)* $name] $($rest)*);
    };
    (@name $all:ident [$($done:ident)*] $name:ident($($register:ident),+), $($rest:tt)*) => {
        $crate::arguments!(@name $all [$($done)* $($register)+] $($rest)*);
    };
}

arguments! {
    /// For a call that has its place, and that nobody has written yet. Whoever writes it declares its arguments beside it.
    pub(crate) struct NotYet {}
}
/// An argument that nobody has looked at yet. [`read`](Unread::read) says what it is, and uses it up.
///
/// So the order in which a call reads its arguments is the order of its errors, and that is Linux's to choose.
pub struct Unread<T, Or = Always, const N: usize = 1> {
    from: [Arg; N],
    what: PhantomData<fn() -> (T, Or)>,
}
/// Stands where a declaration names no error.
pub enum Always {}
impl<T: FromArg, Or: Refusal> Unread<T, Or> {
    #[doc(hidden)]
    #[inline]
    pub fn new(from: [Arg; 1]) -> Self {
        let what = PhantomData;
        Unread { from, what }
    }
    #[inline]
    pub fn read(self) -> Result<T, Errno> {
        let [arg] = self.from;
        arg.read(Or::WHY)
    }
}
impl<T: Argument<N>, const N: usize> Unread<T, Always, N> {
    #[doc(hidden)]
    #[inline]
    pub fn new(from: [Arg; N]) -> Self {
        let what = PhantomData;
        Unread { from, what }
    }
    #[inline]
    #[must_use]
    pub fn read(self) -> T::Read {
        T::read(self.from)
    }
}

/// What a declaration can name without an error, and how it's read out of so many registers.
pub trait Argument<const N: usize> {
    /// A `Result` if some numbers are an error whatever the others are.
    type Read;
    fn read(from: [Arg; N]) -> Self::Read;
}
impl<T: FromAnyArg> Argument<1> for T {
    type Read = T;
    #[inline]
    fn read([arg]: [Arg; 1]) -> T {
        arg.any()
    }
}
/// [`Arg::buffer_of_read_or_write`]
pub enum ReadOrWriteBuffer {}
impl Argument<2> for ReadOrWriteBuffer {
    type Read = Result<UserRange, Errno>;
    #[inline]
    fn read([at, len]: [Arg; 2]) -> Self::Read {
        at.buffer_of_read_or_write(len)
    }
}
/// [`Arg::buffer_of_getrandom`]
pub enum GetrandomBuffer {}
impl Argument<2> for GetrandomBuffer {
    type Read = Result<UserRange, Errno>;
    fn read([at, len]: [Arg; 2]) -> Self::Read {
        at.buffer_of_getrandom(len)
    }
}
/// Where getcwd(2) puts its path.
pub struct RoomForAPath {
    at: Arg,
    len: Arg,
}
impl RoomForAPath {
    /// Where so many bytes of it go. If there isn't room for all, that is ERANGE, and comes before a bad address.
    ///
    /// Bare: a count of bytes.
    pub fn whole(self, n: usize) -> Result<UserRange, Errno> {
        if self.len.0 < n as u64 {
            return Err(Errno::ERANGE);
        }
        self.at.range(n as u64)
    }
}
impl Argument<2> for RoomForAPath {
    type Read = RoomForAPath;
    fn read([at, len]: [Arg; 2]) -> RoomForAPath {
        RoomForAPath { at, len }
    }
}
/// Where readlink(2) puts what a link leads to. Its length is an `int`, and 0 or less is EINVAL, before anything else.
pub struct RoomForALink {
    at: Arg,
    /// Bare: a count of bytes.
    len: u32,
}
impl RoomForALink {
    /// Where the first bytes of so many go, as many as there is room for. Nobody else has to be there.
    ///
    /// Bare: a count of bytes.
    pub fn first(self, n: usize) -> Result<UserRange, Errno> {
        self.at.range((n as u64).min(self.len.into()))
    }
}
impl Argument<2> for RoomForALink {
    type Read = Result<RoomForALink, Errno>;
    fn read([at, len]: [Arg; 2]) -> Self::Read {
        let len = low_half(len.0);
        if len.cast_signed() <= 0 {
            return Err(Errno::EINVAL);
        }
        Ok(RoomForALink { at, len })
    }
}
/// Where getdents64(2) puts its names. Whether anything is there is asked for each of them alone, so a bad address is no mistake if
/// there is no name left, and none if there is no room. Its length is an `int`, and less than 0 is room for nothing.
pub struct RoomForNames {
    /// Bare: an address as the program passed it.
    at: u64,
    /// Bare: a count of bytes.
    len: u32,
}
impl RoomForNames {
    /// Bare: a count of bytes. No answer can be longer than this.
    #[expect(
        clippy::len_without_is_empty,
        reason = "that there is room for nothing is no question of its own"
    )]
    pub fn len(&self) -> usize {
        if self.len.cast_signed() < 0 && !wrong!(RoomForLessThanNothing) {
            return 0;
        }
        (self.len as usize).min(ByteCount::MAX)
    }
    /// So many bytes of it, behind the first `done`.
    ///
    /// Bare: two counts of bytes.
    pub(crate) fn part(&self, done: usize, len: usize) -> Result<UserRange, Errno> {
        let at = self.at.checked_add(done as u64).ok_or(Errno::EFAULT)?;
        Arg(at).range(len as u64)
    }
}
impl Argument<2> for RoomForNames {
    type Read = RoomForNames;
    fn read([at, len]: [Arg; 2]) -> RoomForNames {
        at.room_for_names(len)
    }
}
/// Where mincore(2) says of each page whether it's in memory: a byte for each, one behind the other. Linux looks first whether all of them
/// have a place in the user half, and whether there is memory only as it writes.
pub struct RoomForPages {
    /// Where the next byte goes.
    next: u64,
}
impl RoomForPages {
    /// EFAULT if the bytes of so many pages aren't all in the user half. Even if there is none, it can't be in the kernel's.
    pub fn for_all(self, Pages(all): Pages) -> Result<RoomForPages, Errno> {
        let all = if wrong!(OnlyItsBeginningIsInTheHalf) {
            0
        } else {
            all
        };
        Arg(self.next).range(all as u64).map(|_| self)
    }
    /// What it says of the next `n` pages, which are the first of these.
    ///
    /// Bare: a count of pages.
    pub(crate) fn put_next<S: Sys, const N: usize>(
        &mut self,
        cx: &mut Cx<'_, S>,
        all: [InMemory; N],
        n: usize,
    ) -> Result<(), NotCopied> {
        const { check(size_of::<InMemory>() == 1, "each is one byte") };
        let here = Arg(self.next).range(n as u64);
        let mut to = Transfer::new(&cx.space, here.map_err(|_| NotCopied::Fault)?);
        let done = sent(all, |from| {
            let from = must(from.part(0, n), "at most all of them");
            to.put(&mut cx.at, &cx.me, &from)
        });
        if !wrong!(EachLookWritesOverTheLast) {
            self.next = self.next.saturating_add(n as u64)
        }
        done.map_err(|why| not_copied(cx, why))
    }
}
impl Argument<1> for RoomForPages {
    type Read = RoomForPages;
    fn read([next]: [Arg; 1]) -> RoomForPages {
        RoomForPages { next: next.0 }
    }
}
/// Where the list of `readv` and `writev` is: [`Arg::pieces`].
pub enum PieceList {}
impl Argument<2> for PieceList {
    type Read = Result<UserRange, Errno>;
    fn read([at, count]: [Arg; 2]) -> Self::Read {
        at.pieces(count)
    }
}
/// Where `poll`'s list is. How long it may be depends on the process.
pub struct PollList {
    at: Arg,
    count: Arg,
}
impl PollList {
    /// [`Arg::polled`]
    pub fn within(self, open_files: Rlimit) -> Result<UserRange, Errno> {
        self.at.polled(self.count, open_files)
    }
}
impl Argument<2> for PollList {
    type Read = PollList;
    fn read([at, count]: [Arg; 2]) -> PollList {
        PollList { at, count }
    }
}
/// Where `epoll_wait` puts its events, and for how many a program has room.
pub(crate) struct RoomForEvents<C> {
    left: UserRange,
    what: PhantomData<fn() -> C>,
}
impl<C: Cpu> RoomForEvents<C> {
    /// The place of the next event. `None` if there is no more room.
    pub(crate) fn next_place(&mut self) -> Option<UserRange> {
        let (next, left) = self.left.split_at(size_of::<Event<C>>())?;
        self.left = left;
        Some(next)
    }
    /// The same room for a call that begins anew.
    pub(crate) fn again(&self) -> Self {
        let RoomForEvents { left, what } = *self;
        RoomForEvents { left, what }
    }
}
impl<C: Cpu> Argument<2> for RoomForEvents<C> {
    /// Linux looks at how much room there is before it looks where. All of it together has to be an `int` too (record: `epoll-wait`, with 2^31 - 1
    /// events).
    type Read = Result<RoomForEvents<C>, Errno>;
    fn read([at, room]: [Arg; 2]) -> Self::Read {
        let events = u64::from(room.read::<EpollRoom>(Errno::EINVAL)?.count());
        let len = events.saturating_mul(size_of::<Event<C>>() as u64);
        if len > i32::MAX as u64 && !wrong!(RoomForAnyCountOfEvents) {
            return Err(Errno::EINVAL);
        }
        let (left, what) = (at.range(len)?, PhantomData);
        Ok(RoomForEvents { left, what })
    }
}
/// An address that a program names, and how long it says that is: bind(2) and connect(2).
pub(crate) struct NamedAddress {
    at: Arg,
    len: AddressLen,
}
impl NamedAddress {
    /// All of it has to be there (EFAULT), also what is behind an address of IPv4, and only then it may be too short (EINVAL) *(record:
    /// `tcp_arguments`)*.
    pub(crate) fn get<S: Sys>(self, cx: &mut Cx<'_, S>) -> Result<SockaddrIn, Early> {
        let mut all = [0u8; AddressLen::MOST];
        let to = must(all.get_mut(..self.len.bytes()), "no address is longer");
        let from = self.at.range(to.len() as u64)?;
        Transfer::new(&cx.space, from)
            .get(&mut cx.at, &cx.me, &Racy::of(to))
            .map_err(|why| not_copied(cx, why))?;
        if !self.len.is_enough() {
            return Err(Errno::EINVAL.into());
        }
        Ok(must(
            Cursor::new(&all).take(),
            "the longest address has room for one of IPv4",
        ))
    }
}
impl Argument<2> for NamedAddress {
    type Read = Result<NamedAddress, Errno>;
    fn read([at, len]: [Arg; 2]) -> Self::Read {
        let len = len.read(Errno::EINVAL)?;
        Ok(NamedAddress { at, len })
    }
}
/// An address that a call takes and then does nothing with: a stream goes only to its other end, sendto(2). A null pointer is none. All of it has to be
/// there *(record: `tcp_messages`)*.
pub(crate) struct AddressForNobody {
    at: Arg,
    len: Arg,
}
/// Whether a call has an address at all.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum IsNamed {
    Yes,
    No,
}
impl AddressForNobody {
    pub(crate) fn has_to_be_there<S: Sys>(self, cx: &mut Cx<'_, S>) -> Result<IsNamed, Early> {
        if self.at.0 == 0 || wrong!(NobodyLooksWhetherAnAddressIsThere) {
            return Ok(IsNamed::No);
        }
        let len: AddressLen = self.len.read(Errno::EINVAL)?;
        let mut all = [0u8; AddressLen::MOST];
        let to = must(all.get_mut(..len.bytes()), "no address is longer");
        let from = self.at.range(to.len() as u64)?;
        let copied = Transfer::new(&cx.space, from).get(&mut cx.at, &cx.me, &Racy::of(to));
        copied.map_err(|why| not_copied(cx, why))?;
        Ok(IsNamed::Yes)
    }
}
impl Argument<2> for AddressForNobody {
    type Read = AddressForNobody;
    fn read([at, len]: [Arg; 2]) -> AddressForNobody {
        AddressForNobody { at, len }
    }
}
/// Where a message's record is: sendmsg(2) and recvmsg(2).
pub(crate) struct PlaceOfAMessage(Arg);
impl Argument<1> for PlaceOfAMessage {
    type Read = PlaceOfAMessage;
    fn read([at]: [Arg; 1]) -> PlaceOfAMessage {
        PlaceOfAMessage(at)
    }
}
impl PlaceOfAMessage {
    /// It's copied once, and whoever changes it after that changes nothing.
    pub(crate) fn get<S: Sys>(
        self,
        cx: &mut Cx<'_, S>,
    ) -> Result<(AMessage, WhatAReceiverHears), Early> {
        let hears = WhatAReceiverHears(Arg(self.0.0));
        Ok((AMessage(self.0.place().get(cx)?), hears))
    }
}
/// The same place, for a receiver once its bytes have come.
pub(crate) struct WhatAReceiverHears(Arg);
impl WhatAReceiverHears {
    /// Its message has no address, so much is beside it, and what went wrong with that. Nothing else there changes.
    pub(crate) fn puts<S: Sys>(
        self,
        cx: &mut Cx<'_, S>,
        beside: Word,
        says: MessageSays,
    ) -> Result<(), Early> {
        let at = |offset: usize| Arg(self.0.0.wrapping_add(offset as u64));
        let named = at(offset_of!(MessageHeader, name_len));
        named.place().put(cx, RoomSaid::NO_ADDRESS)?;
        let len = at(offset_of!(MessageHeader, beside_len));
        len.place().put(cx, beside)?;
        Ok(at(offset_of!(MessageHeader, says)).place().put(cx, says)?)
    }
}
/// What a program has written there.
pub(crate) struct AMessage(MessageHeader);
impl AMessage {
    pub(crate) fn name(&self) -> AddressForNobody {
        AddressForNobody {
            at: left_in_memory(self.0.name),
            len: Arg(u64::from(must(
                Cursor::new(bytes_of(&self.0.name_len)).take::<u32>(),
                "a length has 4 bytes",
            ))),
        }
    }
    /// Its pieces. More than 1,024 are EMSGSIZE.
    pub(crate) fn pieces(&self) -> Result<UserRange, Errno> {
        let all = left_in_memory(self.0.pieces).pieces(left_in_memory(self.0.count));
        all.map_err(|why| match why {
            Errno::EINVAL => Errno::EMSGSIZE,
            _ => why,
        })
    }
    /// What stands beside the bytes that are sent. How much that is comes before where it is *(record: `unix_beside`)*.
    pub(crate) fn sent_beside(&self) -> Result<UserRange, Errno> {
        if left_in_memory(self.0.beside_len).0 > MessageHeader::MOST_BESIDE
            && !wrong!(AnyLengthIsBesideAMessage)
        {
            return Err(Errno::ENOBUFS);
        }
        self.beside()
    }
    /// The same with any length, or the room for it.
    pub(crate) fn beside(&self) -> Result<UserRange, Errno> {
        left_in_memory(self.0.beside).range(left_in_memory(self.0.beside_len).0)
    }
}
/// So many of a list's records, from its beginning.
pub(crate) fn records_of<S: Sys, T: Record>(
    cx: &mut Cx<'_, S>,
    range: UserRange,
) -> Result<Array<T, S>, Early> {
    let Copied { all, done } = as_far_as_it_goes(cx, range)?;
    done?;
    Ok(all)
}
/// The first record of a range, which is long enough.
pub(crate) fn first_of<S: Sys, T: Record>(
    cx: &mut Cx<'_, S>,
    range: UserRange,
) -> Result<T, Early> {
    let mut from = Transfer::new(&cx.space, range);
    let one = received(|to| from.get(&mut cx.at, &cx.me, to));
    one.map_err(|why| not_copied(cx, why).into())
}
/// Puts a record at the beginning of a range, which is long enough.
pub(crate) fn puts_first<S: Sys>(
    cx: &mut Cx<'_, S>,
    range: UserRange,
    record: impl Record,
) -> Result<(), Early> {
    let mut to = Transfer::new(&cx.space, range);
    let done = sent(record, |from| to.put(&mut cx.at, &cx.me, from));
    done.map_err(|why| not_copied(cx, why).into())
}
/// Where a call puts an address or an option, and the place of a number that says how much room there is. Then the call says there how long it was.
pub(crate) struct RoomThatIsSaid {
    at: Arg,
    len: Arg,
}
impl RoomThatIsSaid {
    /// Whoever doesn't want to hear it passes a null pointer: accept(2).
    pub(crate) fn is_wanted(&self) -> bool {
        self.at.0 != 0
    }
    /// How much room there is. What a program says there is an `int`, and less than none is EINVAL.
    pub(crate) fn looks<S: Sys>(self, cx: &mut Cx<'_, S>) -> Result<RoomLeft, Early> {
        let RoomThatIsSaid { at, len } = self;
        let (room, len): (RoomSaid, _) = len.place().get_to_change(cx)?;
        room.of(0).ok_or(Errno::EINVAL)?;
        Ok(RoomLeft { at, room, len })
    }
}
impl Argument<2> for RoomThatIsSaid {
    type Read = RoomThatIsSaid;
    fn read([at, len]: [Arg; 2]) -> RoomThatIsSaid {
        RoomThatIsSaid { at, len }
    }
}
/// The same, once the call has looked how much that is.
pub(crate) struct RoomLeft {
    at: Arg,
    room: RoomSaid,
    len: PlaceToPut<RoomSaid>,
}
impl RoomLeft {
    /// Bare: `says` takes a count of bytes.
    fn puts<S: Sys, T: Record>(
        self,
        cx: &mut Cx<'_, S>,
        record: T,
        says: impl FnOnce(usize) -> RoomSaid,
    ) -> Result<(), Early> {
        let n = self.room.of(size_of::<T>()).ok_or(Errno::EINVAL)?;
        let here = self.at.range(n as u64)?;
        let mut to = Transfer::new(&cx.space, here);
        let done = sent(record, |from| {
            let from = must(from.part(0, n), "at most all of it");
            to.put(&mut cx.at, &cx.me, &from)
        });
        done.map_err(|why| not_copied(cx, why))?;
        Ok(self.len.put(cx, says(n))?)
    }
    /// There is no address for it, and it hears that.
    pub(crate) fn puts_no_address<S: Sys>(self, cx: &mut Cx<'_, S>) -> Result<(), Early> {
        Ok(self.len.put(cx, RoomSaid::NO_ADDRESS)?)
    }
    /// As much of an option as there is room for, and how much that was: getsockopt(2).
    pub(crate) fn puts_option<S: Sys>(
        self,
        cx: &mut Cx<'_, S>,
        value: impl Record,
    ) -> Result<(), Early> {
        self.puts(cx, value, RoomSaid::so_many)
    }
    /// An address says its whole length, also if only some of it has come: accept(2).
    pub(crate) fn puts_address<S: Sys, A: Record>(
        self,
        cx: &mut Cx<'_, S>,
        address: A,
    ) -> Result<(), Early> {
        let says = |n| {
            if wrong!(AnAddressSaysOnlyWhatCame) {
                RoomSaid::so_many(n)
            } else {
                RoomSaid::so_many(size_of::<A>())
            }
        };
        self.puts(cx, address, says)
    }
}
/// The value that a program gives an option, and how long it says that is: setsockopt(2).
pub(crate) struct ValueOfAnOption {
    at: Option<UserVa>,
    len: OptionLen,
}
impl ValueOfAnOption {
    /// Each value begins with a number. EFAULT if that isn't there, whatever the option is.
    pub(crate) fn number<S: Sys>(&self, cx: &mut Cx<'_, S>) -> Result<OptionNumber, NotCopied> {
        let (at, what) = (self.at, PhantomData);
        Place { at, what }.get(cx)
    }
    /// EINVAL if it's shorter.
    pub(crate) fn whole<S: Sys, T: Record>(self, cx: &mut Cx<'_, S>) -> Result<T, Early> {
        if !self.len.has::<T>() {
            return Err(Errno::EINVAL.into());
        }
        let (at, what) = (self.at, PhantomData);
        Ok(Place { at, what }.get(cx)?)
    }
}
impl Argument<2> for ValueOfAnOption {
    /// EINVAL if there is no room for a number, before anything else.
    type Read = Result<ValueOfAnOption, Errno>;
    fn read([at, len]: [Arg; 2]) -> Self::Read {
        let len = len.read(Errno::EINVAL)?;
        Ok(ValueOfAnOption {
            at: at.address(),
            len,
        })
    }
}
/// `dup3`'s two descriptors. The same one twice is EINVAL, even if there can't be such a descriptor: `dup3(-1, -1, 0)`
/// is EINVAL, and `dup3(-1, -2, 0)` is EBADF. `dup2` has no such rule.
pub struct Dup3Fds {
    pub old: Fd,
    pub new: Fd,
}
impl Argument<2> for Dup3Fds {
    type Read = Result<Dup3Fds, Errno>;
    fn read([old, new]: [Arg; 2]) -> Self::Read {
        if low_half(old.0) == low_half(new.0) && !wrong!(TheSameTwiceIsABadDescriptor) {
            return Err(Errno::EINVAL);
        }
        let (old, new) = (old.fd()?, new.fd()?);
        Ok(Dup3Fds { old, new })
    }
}
/// `close_range`'s two. EINVAL if the first one is behind the last.
impl Argument<2> for FdRange {
    type Read = Result<FdRange, Errno>;
    fn read([first, last]: [Arg; 2]) -> Self::Read {
        FdRange::new(first.0, last.0).ok_or(Errno::EINVAL)
    }
}
/// `waitid`'s first two. EINVAL if they mean nobody.
impl Argument<2> for WaitsFor {
    type Read = Result<WaitsFor, Errno>;
    fn read([kind, id]: [Arg; 2]) -> Self::Read {
        let kind = kind.read::<WaitKind>(Errno::EINVAL)?;
        WaitsFor::new(kind, id.word()).ok_or(Errno::EINVAL)
    }
}
/// `setpgid`'s two.
impl Argument<2> for ToGroup {
    type Read = Result<ToGroup, Errno>;
    fn read([who, group]: [Arg; 2]) -> Self::Read {
        ToGroup::new(who.word(), group.word())
    }
}
/// `sched_setaffinity`'s length and pointer: a mask that may be shorter or longer than a [`CpuMask`].
/// If `len` is 0, nothing is read from user memory and the mask is empty (so `ESRCH` comes before `EINVAL`,
/// and no fault is raised).
pub struct MaskBytes {
    at: Arg,
    /// Bare: byte length from the caller, truncated to `u32` as on Linux.
    len: u32,
}
impl Argument<2> for MaskBytes {
    type Read = MaskBytes;
    fn read([len, at]: [Arg; 2]) -> MaskBytes {
        MaskBytes {
            at,
            len: low_half(len.0),
        }
    }
}
impl MaskBytes {
    pub(crate) fn get<S: Sys>(self, cx: &mut Cx<'_, S>) -> Result<CpuMask, NotCopied> {
        if self.len == 0 {
            return Ok(CpuMask::from_bytes(&[]));
        }
        let n = (self.len as usize).min(size_of::<CpuMask>());
        let range = range(self.at.0, n).ok_or(NotCopied::Fault)?;
        let mut buf = [0u8; size_of::<CpuMask>()];
        let slice = must(buf.get_mut(..n), "capped at CpuMask size");
        Transfer::new(&cx.space, range)
            .get(&mut cx.at, &cx.me, &Racy::of(slice))
            .map_err(|why| not_copied(cx, why))?;
        Ok(CpuMask::from_bytes(slice))
    }
}

/// Where `clone3`'s record is, and how long the program says that it is.
pub(crate) struct PlaceOfCloneRecord {
    at: Arg,
    len: Arg,
}
impl Argument<2> for PlaceOfCloneRecord {
    type Read = PlaceOfCloneRecord;
    fn read([at, len]: [Arg; 2]) -> PlaceOfCloneRecord {
        PlaceOfCloneRecord { at, len }
    }
}
/// What [`CloneRecord`] says, once it's all read.
pub(crate) struct CloneAsked {
    pub(crate) asked: Asked,
    pub(crate) stack: ChildStack,
    pub(crate) parent_tid: Place<ParentTid>,
    pub(crate) pidfd: Place<FdWord>,
    pub(crate) child_tid: PlaceInTheChild<ChildTid>,
    pub(crate) tls: Arg,
}
impl PlaceOfCloneRecord {
    /// First whether it can be so long, wherever it is. Then the record as far as we know it. A shorter one ends with zeros, and a longer one has to: whoever asks for something that this
    /// kernel hasn't heard of gets E2BIG. Then what it says, and which mistake comes first is the record `clone3-order`.
    pub(crate) fn get<S: Sys>(self, cx: &mut Cx<'_, S>) -> Result<CloneAsked, Early> {
        if wrong!(TheSizeComesAfterThePlace) {
            let (at, what) = (UserVa::new(self.at.0), PhantomData::<fn() -> Word>);
            Place { at, what }.get(cx)?;
        }
        let size = CloneRecordLen::new(self.len.word())?;
        let len = size.bytes();
        if len > size_of::<CloneRecord>() && wrong!(ALongerRecordIsRefused) {
            return Err(Errno::E2BIG.into());
        }
        let all = range(self.at.0, len).ok_or(Errno::EFAULT)?;
        let record = record_without_more(cx, all)?;
        let chosen = record.chosen_tids(size)?;
        if let Some(chosen) = chosen {
            can_be_chosen(cx, chosen)?
        }
        let (asked, stack) = record.asked(chosen)?;
        Ok(CloneAsked {
            asked,
            stack,
            parent_tid: left_in_memory(record.parent_tid).place(),
            pidfd: left_in_memory(record.pidfd).place(),
            child_tid: PlaceInTheChild::read([left_in_memory(record.child_tid)]),
            tls: left_in_memory(record.tls),
        })
    }
}
/// The record, if a program asks for nothing behind its end. What is behind comes first, also if nobody can read the record (record:
/// `clone3-order`).
fn record_without_more<S: Sys>(cx: &mut Cx<'_, S>, all: UserRange) -> Result<CloneRecord, Early> {
    let known = all.len().min(size_of::<CloneRecord>());
    let (known, behind) = must(all.split_at(known), "no more than there is");
    if wrong!(TheRecordComesFirst) {
        let first: Result<CloneRecord, _> = copied_once(cx, known);
        first.map_err(|why| not_copied(cx, why))?;
    }
    let is_more = asks_for_more(cx, behind);
    if is_more.map_err(|why| not_copied(cx, why))? && !wrong!(NonsenseBehindTheEndIsFine) {
        return Err(Errno::E2BIG.into());
    }
    Ok(copied_once(cx, known).map_err(|why| not_copied(cx, why))?)
}
/// Whether a child could have the first of these numbers. Linux looks at the next one only if the caller has the right to choose the one before
/// it, and nobody has written that yet (record: `clone3-rights`).
fn can_be_chosen<S: Sys>(
    cx: &mut Cx<'_, S>,
    ChosenTids { at, count }: ChosenTids,
) -> Result<(), Early> {
    let all = range(
        left_in_memory(at).0,
        count.saturating_mul(size_of::<ChosenTid>()),
    );
    let mut from = Transfer::new(&cx.space, all.ok_or(Errno::EFAULT)?);
    let list: Result<[ChosenTid; ChosenTids::MOST], _> = received(|to| {
        let to = to.part(0, from.left());
        from.get(&mut cx.at, &cx.me, &must(to, "no more than the most"))
    });
    let list = list.map_err(|why| not_copied(cx, why))?;
    let looks_at = if wrong!(EachChosenNumberCounts) {
        count
    } else {
        1
    };
    if list.iter().take(looks_at).all(|one| one.is_possible()) {
        Ok(())
    } else {
        Err(Errno::EINVAL.into())
    }
}

/// The first bytes of a record. The rest of it is zeros.
fn copied_once<S: Sys, T: Record>(cx: &mut Cx<'_, S>, known: UserRange) -> Result<T, AccessError> {
    let mut from = Transfer::new(&cx.space, known);
    received(|to| {
        let to = to.part(0, from.left());
        from.get(&mut cx.at, &cx.me, &must(to, "no longer than what we know"))
    })
}
/// A record can be a page long, so nobody has all of it on the stack: only so many bytes of it at a time.
const PIECE: NonZeroU64 = NonZeroU64::new(64).unwrap();
/// Whether a program has anything but zeros behind the last byte that this kernel knows of a record.
///
/// The first piece ends where an address can be divided by [`PIECE`], and so does each other one. So none lies in two pages, and what is in
/// the first page counts, also if nobody can read the next one (record: `clone3-order`).
fn asks_for_more<S: Sys>(cx: &mut Cx<'_, S>, behind: UserRange) -> Result<bool, AccessError> {
    type Piece = [Word; 8];
    const _: () = check(
        size_of::<Piece>() as u64 == PIECE.get(),
        "a piece has room for it",
    );
    let mut from = Transfer::new(&cx.space, behind);
    let mut len = if wrong!(APieceLiesInTwoPages) {
        size_of::<Piece>()
    } else {
        index(behind.to_a_multiple_of(PIECE))
    };
    while from.left() > 0 {
        let piece: Piece = received(|to| {
            let to = to.part(0, from.left().min(len));
            from.get(
                &mut cx.at,
                &cx.me,
                &must(to, "no more than there is room for"),
            )
        })?;
        if piece.iter().any(|&word| word != Word::ZERO) {
            return Ok(true);
        }
        len = size_of::<Piece>()
    }
    Ok(false)
}

/// How long the program thinks that a record is: [`Arg::length_of`].
pub struct LengthOf<T>(PhantomData<T>);
impl<T: Record> Argument<1> for LengthOf<T> {
    type Read = Result<(), Errno>;
    fn read([len]: [Arg; 1]) -> Self::Read {
        len.length_of::<T>()
    }
}
/// How much room the program has for a record, where Linux takes less than all of it too.
pub struct RoomFor<T>(PhantomData<T>);
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fits {
    Whole,
    /// Only the first bytes of it.
    Shorter,
    Longer,
}
impl<T: Record> Argument<1> for RoomFor<T> {
    type Read = Fits;
    fn read([len]: [Arg; 1]) -> Fits {
        match len.0.cmp(&(size_of::<T>() as u64)) {
            Ordering::Less => Fits::Shorter,
            Ordering::Equal => Fits::Whole,
            Ordering::Greater => Fits::Longer,
        }
    }
}
/// What it is depends on another argument, as in fcntl(2). Whoever knows that asks the [`Arg`].
impl Argument<1> for Arg {
    type Read = Arg;
    fn read([arg]: [Arg; 1]) -> Arg {
        arg
    }
}
/// Nobody has said yet what this is, because its call isn't written. Nothing can be done with it.
#[must_use = "say what it is, or leave it unread"]
pub struct Undecided(());
impl Argument<1> for Undecided {
    type Read = Undecided;
    fn read(_: [Arg; 1]) -> Undecided {
        Undecided(())
    }
}

/// Where a string is that ends with a zero, such as a path. How long it is, nobody knows before that zero has come.
///
/// So it's read piece by piece, and no piece goes on into the next page: behind the zero there may be nothing any more.
/// A string that runs into a hole before its zero is EFAULT, and so is one that isn't in the user half at all.
pub struct Text {
    /// Its next byte. `None` is outside the user half.
    at: Option<UserVa>,
}
impl Text {
    /// Its next bytes: as many as `into` holds or fewer, but one at least. Its zero may be among them, and what follows
    /// that isn't part of the string.
    ///
    /// Bare: a piece of a string, and room for it.
    pub(crate) fn piece<'b, S: Sys>(
        &mut self,
        space: &Space<S>,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
        into: &'b mut [u8],
    ) -> Result<&'b [u8], AccessError> {
        let here = self.at.ok_or(NOT_THERE)?.get();
        let most = into.len().min(left_in_its_page(here));
        let into = must(into.get_mut(..most), "at most all of it");
        let from = range(here, most).ok_or(NOT_THERE)?;
        Transfer::new(space, from).get(at, me, &Racy::of(into))?;
        self.at = here.checked_add(most as u64).and_then(UserVa::new);
        Ok(into)
    }
    /// `None` for a null pointer, if a call takes that for no string at all.
    pub(crate) fn unless_null(self) -> Option<Text> {
        let is_null = self.at.is_some_and(|at| at.get() == 0);
        (!is_null).then_some(self)
    }
}
impl Argument<1> for Text {
    type Read = Text;
    fn read([at]: [Arg; 1]) -> Text {
        at.text()
    }
}
/// Where a list of strings is, with a null pointer at its end: what execve(2) gives to a new program.
pub struct TextList {
    /// `None` is a null pointer. That is a list with nothing in it, as on Linux: execve(2) says so, and that other
    /// systems don't do it.
    first: Option<Arg>,
}
impl TextList {
    /// Some of its pointers. Of more than [`Texts::AT_ONCE`] only the first.
    ///
    /// Bare: which of them, counted from the list's first.
    pub(crate) fn some<S: Sys>(
        &self,
        space: &Space<S>,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
        which: Range<usize>,
    ) -> Result<Texts, AccessError> {
        let n = which.len().min(Texts::AT_ONCE);
        let Some(first) = &self.first else {
            let all = [Word::ZERO; Texts::AT_ONCE];
            return Ok(Texts { all, n });
        };
        let from = pointers(first, which.start, n).ok_or(NOT_THERE)?;
        let mut from = Transfer::new(space, from);
        let all = received(|to| {
            let to = to.part(0, from.left());
            from.get(at, me, &must(to, "no more than there is room for"))
        })?;
        Ok(Texts { all, n })
    }
    /// Where the `nth` string is. A null pointer is a bad address here, like any other.
    ///
    /// On the kernel's stack it has one pointer, and no room for [more](Texts) below whoever brings it (#6012).
    ///
    /// Bare: which of them, counted from the list's first.
    pub(crate) fn one<S: Sys>(
        &self,
        space: &Space<S>,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
        nth: usize,
    ) -> Result<Text, AccessError> {
        let one = match &self.first {
            None => Word::ZERO,
            Some(first) => {
                let from = pointers(first, nth, 1).ok_or(NOT_THERE)?;
                received(|to| Transfer::new(space, from).get(at, me, to))?
            }
        };
        Ok(Text::read([left_in_memory(one)]))
    }
    /// The `from`-th pointer, and those behind it in the same page. Nobody knows yet where the list ends, and behind its
    /// end there may be nothing any more.
    ///
    /// Bare: which of them, counted from the list's first.
    pub(crate) fn in_one_page(&self, from: usize) -> Range<usize> {
        let first = self.first.as_ref().map_or(0, |first| first.0);
        let before = (from as u64).saturating_mul(size_of::<Word>() as u64);
        let left = left_in_its_page(first.saturating_add(before));
        let n = left.checked_div(size_of::<Word>()).unwrap_or(1);
        let n = n.clamp(1, Texts::AT_ONCE);
        from..from.saturating_add(n)
    }
}
impl Argument<1> for TextList {
    type Read = TextList;
    fn read([at]: [Arg; 1]) -> TextList {
        let first = (at.0 != 0).then_some(at);
        TextList { first }
    }
}
/// A few pointers of a [`TextList`].
pub(crate) struct Texts {
    all: [Word; Texts::AT_ONCE],
    /// Bare: how many of `all` there are.
    n: usize,
}
impl Texts {
    /// So many cross the kernel's own stack at once.
    pub(crate) const AT_ONCE: usize = 16;
    fn all(&self) -> &[Word] {
        must(self.all.get(..self.n), "at most all of them")
    }
    /// How many come before the null pointer. `None` if that isn't among these.
    ///
    /// Bare: a count of pointers.
    pub(crate) fn before_the_end(&self) -> Option<usize> {
        self.all().iter().position(|one| *one == Word::ZERO)
    }
    /// Where each string is. A null pointer is a bad address here, like any other.
    pub(crate) fn each(&self) -> impl DoubleEndedIterator<Item = Text> + '_ {
        let text = |one: &Word| Text::read([left_in_memory(*one)]);
        self.all().iter().map(text)
    }
}
/// A string or a list isn't in the user half, so nobody has to look.
const NOT_THERE: AccessError = AccessError::Fault { done: 0 };
/// Bare: an address as a program passed it, and a count of bytes.
fn left_in_its_page(at: u64) -> usize {
    let into = at.checked_rem(PAGE as u64).map_or(0, index);
    PAGE.saturating_sub(into)
}
/// Where so many pointers of a list are, from the `start`-th on. `None` if they aren't all in the user half.
///
/// Bare: two counts of pointers.
fn pointers(first: &Arg, start: usize, n: usize) -> Option<UserRange> {
    let bytes = |n: usize| n.checked_mul(size_of::<Word>());
    let from = first.0.checked_add(bytes(start)? as u64)?;
    range(from, bytes(n)?)
}
/// `None` if it isn't all in the user half.
///
/// Bare: an address as a program passed it, and how many bytes somebody reads there.
#[expect(
    clippy::disallowed_methods,
    reason = "a string's length comes with no call, and neither does a list's"
)]
fn range(at: u64, len: usize) -> Option<UserRange> {
    UserRange::new(at, len)
}

/// Where a record is in the program's memory, or where one goes.
///
/// A bad address is EFAULT, but only when somebody copies, as on Linux: `prlimit64` with a bad place for the old limit
/// has set the new one. So reading it out of its register is no error, and [`get`](Place::get) and [`put`](Place::put)
/// answer the fault. `clone` doesn't even hear of it, so there it's right to forget what `put` says.
///
/// In a declaration, [`PlaceOrNull`] is for a pointer that may be null.
///
/// Another thread of the program can change its memory at any time. So the record is copied out once, and whoever checks
/// it checks the copy. [`get`](Place::get) uses the place up, so nobody can look a second time. A call that changes the
/// record, such as `ppoll`, takes it with [`get_to_change`](Place::get_to_change).
pub struct Place<T> {
    /// Where it begins. `None` if it isn't in the user half at all. Whether the rest of it fits is asked when somebody
    /// copies, and only for the bytes that are actually touched.
    at: Option<UserVa>,
    what: PhantomData<fn() -> T>,
}
impl<T: Record> Place<T> {
    /// All of `T` in the user half, or a fault.
    fn whole(&self) -> Result<UserRange, NotCopied> {
        let start = self.at.ok_or(NotCopied::Fault)?;
        range(start.get(), size_of::<T>()).ok_or(NotCopied::Fault)
    }
    pub fn get<S: Sys>(self, cx: &mut Cx<'_, S>) -> Result<T, NotCopied> {
        let mut get = || self.copy(cx, |mut from, at, me| received(|to| from.get(at, me, to)));
        if wrong!(ARecordIsFetchedTwice) {
            drop(get().map(|_: T| ()))
        }
        get()
    }
    /// The record, and where the changed one goes: back to the same place, which nobody can read any more.
    pub fn get_to_change<S: Sys>(
        self,
        cx: &mut Cx<'_, S>,
    ) -> Result<(T, PlaceToPut<T>), NotCopied> {
        let Place { at, what } = self;
        let back = PlaceToPut(Place { at, what });
        Ok((self.get(cx)?, back))
    }
    pub fn put<S: Sys>(self, cx: &mut Cx<'_, S>, record: T) -> Result<(), NotCopied>
    where
        T: Gives,
    {
        give(cx, self.at, record)
    }
    /// The same, for a sleep, which writes there at each stop of its process.
    pub(crate) fn put_each_time<S: Sys>(
        &self,
        cx: &mut Cx<'_, S>,
        record: T,
    ) -> Result<(), NotCopied>
    where
        T: Gives,
    {
        give(cx, self.at, record)
    }
    fn copy<S: Sys, R>(
        &self,
        cx: &mut Cx<'_, S>,
        copy: impl FnOnce(Transfer<'_, S>, &mut At<'_, Top>, &Current<'_, S>) -> Result<R, AccessError>,
    ) -> Result<R, NotCopied> {
        let range = self.whole()?;
        let done = copy(Transfer::new(&cx.space, range), &mut cx.at, &cx.me);
        done.map_err(|why| not_copied(cx, why))
    }
}
impl Place<ParentTid> {
    /// `clone` has one place for that number and for a descriptor, and no call asks for both.
    pub(crate) fn for_a_descriptor(&self) -> Place<FdWord> {
        let (at, what) = (self.at, PhantomData);
        Place { at, what }
    }
}
impl<T> Place<T> {
    /// So many bytes behind its start.
    ///
    /// Bare: an offset in bytes, which the record has worked out itself.
    fn behind(&self, at: usize) -> Option<UserVa> {
        let start = self.at?.get().checked_add(at as u64)?;
        UserVa::new(start)
    }
    /// One part of it, so many bytes behind its start.
    ///
    /// Bare: an offset in bytes, which the record has worked out itself.
    fn put_part<S: Sys, P: Gives>(
        &self,
        cx: &mut Cx<'_, S>,
        at: usize,
        part: P,
    ) -> Result<(), NotCopied> {
        give(cx, self.behind(at), part)
    }
}
impl Place<SigInfo> {
    /// The two parts that `waitid` writes. The four bytes between them, and all that come behind them, stay as they are.
    pub(crate) fn put_news<S: Sys>(
        self,
        cx: &mut Cx<'_, S>,
        news: ChildNews,
    ) -> Result<(), NotCopied>
    where
        <S::A as Arch>::Regs: LinuxRegs,
    {
        if CpuOf::<S>::WAITID_BOUNDS == WaitidBounds::WholeSigInfo {
            self.whole()?;
        }
        let ((what_at, what), (child_at, child)) = news.parts();
        self.put_part(cx, what_at, what)?;
        self.put_part(cx, child_at, child)
    }
}
/// `struct rseq` stays where it is as long as its thread has it, and each of these is one step there.
impl Place<RseqArea> {
    pub(crate) fn of_a_thread(at: UserVa) -> Self {
        Place {
            at: Some(at),
            what: PhantomData,
        }
    }
    /// Where the sequence is described that the thread says it's in, or 0.
    pub(crate) fn sequence<S: Sys>(&self, cx: &mut Cx<'_, S>) -> Result<Word, NotCopied> {
        let at = self.behind(offset_of!(RseqArea, sequence));
        let what = PhantomData;
        Place { at, what }.get(cx)
    }
    /// It's in none any more.
    pub(crate) fn is_in_no_sequence<S: Sys>(&self, cx: &mut Cx<'_, S>) -> Result<(), NotCopied> {
        self.put_part(cx, offset_of!(RseqArea, sequence), Word::ZERO)
    }
    pub(crate) fn runs_on<S: Sys>(
        &self,
        cx: &mut Cx<'_, S>,
        cpus: RseqCpus,
        place: RseqPlace,
    ) -> Result<(), NotCopied> {
        self.put_part(cx, offset_of!(RseqArea, cpus), cpus)?;
        self.put_part(cx, offset_of!(RseqArea, place), place)
    }
}
/// Where the program says that something is, in a record of its own. It's no better than an address in a register.
pub(crate) fn named_there<T: Record>(at: Word) -> Place<T> {
    left_in_memory(at).place()
}
/// As Linux does it: whole numbers, one after the other, or byte by byte. So if the end of the record has no place, the program may have
/// what comes before.
///
/// Records copied byte by byte (`Whole = u8`) must fit as a whole in the user half up front (matching `copy_to_user`). Records written
/// whole number by whole number (`Whole > u8`) ask only for each number's bytes in turn, so what fits before `UserVa::END` is written
/// before EFAULT (#5040).
fn give<S: Sys, T: Gives>(
    cx: &mut Cx<'_, S>,
    at: Option<UserVa>,
    record: T,
) -> Result<(), NotCopied> {
    let whole = size_of::<T::Whole>();
    if whole == 1 {
        let to = at
            .and_then(|start| range(start.get(), size_of::<T>()))
            .ok_or(NotCopied::Fault)?;
        return give_in_range(cx, to, record);
    }
    let start = at.ok_or(NotCopied::Fault)?.get();
    sent(record, |from| {
        (0..size_of::<T>()).step_by(whole).try_for_each(|n| {
            let piece = start
                .checked_add(n as u64)
                .and_then(|here| range(here, whole))
                .ok_or(NotCopied::Fault)?;
            let number = must(from.part(n, whole), "a number is inside of its record");
            let mut to = Transfer::new(&cx.space, piece);
            to.put_whole(&mut cx.at, &cx.me, &number)
                .map_err(|why| not_copied(cx, why))
        })
    })
}
fn give_in_range<S: Sys, T: Gives>(
    cx: &mut Cx<'_, S>,
    range: UserRange,
    record: T,
) -> Result<(), NotCopied> {
    let mut to = Transfer::new(&cx.space, range);
    let whole = size_of::<T::Whole>();
    let done = sent(record, |from| {
        if whole == 1 {
            return to.put(&mut cx.at, &cx.me, from);
        }
        (0..size_of::<T>()).step_by(whole).try_for_each(|n| {
            let number = must(from.part(n, whole), "a number is inside of its record");
            to.put_whole(&mut cx.at, &cx.me, &number)
        })
    });
    done.map_err(|why| not_copied(cx, why))
}
/// Why a program's bytes weren't copied. Whoever has this needn't do anything more: if the program can't go on, it has
/// been ended.
///
/// `not_copied` makes it. A bare [`Transfer`] says [`AccessError`], and that never becomes a call's answer by itself,
/// because nobody would have ended the program then.
#[derive(Debug, PartialEq, Eq)]
pub enum NotCopied {
    /// The program's mistake: EFAULT.
    Fault,
    /// It ends, or has been ended just now. There is no answer, because nobody will read it.
    Dying,
}
/// For a copy to or from the running program itself, and not into a space that `execve` is still making: a page that has
/// no memory ends the program, even if its call forgets what this says.
pub(crate) fn not_copied<S: Sys>(cx: &mut Cx<'_, S>, why: AccessError) -> NotCopied {
    match why {
        AccessError::Fault { .. } => NotCopied::Fault,
        AccessError::Killed(_) => NotCopied::Dying,
        AccessError::NoMemory => {
            if !wrong!(NobodyHearsOfNoMemory) {
                cx.process().end(&mut cx.at, Kill::OutOfMemory)
            }
            NotCopied::Dying
        }
    }
}
/// The records of a list before the first one that isn't all there, and why it ends with them.
struct Copied<T, S: Sys> {
    all: Array<T, S>,
    done: Result<(), NotCopied>,
}
/// All that is in `range`, one record behind the other, so that whoever checks them checks the copy. If it isn't all there, it has
/// whatever comes before. ENOMEM if there's no room for it.
///
/// An [`Array`] ends at 2 MiB, and needs frames side by side if it's longer than a page. For what may be longer there is
/// [`LongList`](crate::long_list::LongList).
fn as_far_as_it_goes<S: Sys, T: Record>(
    cx: &mut Cx<'_, S>,
    range: UserRange,
) -> Result<Copied<T, S>, Early> {
    let count = must(
        range.len().checked_div(size_of::<T>()),
        "a record has a size",
    );
    let mut all = Array::new();
    all.reserve(&mut cx.at, count)?;
    let mut from = Transfer::new(&cx.space, range);
    let done = (0..count).try_for_each(|_| {
        let one = received(|to| from.get(&mut cx.at, &cx.me, to))?;
        check(all.push(one).is_ok(), "there is room for all of them");
        Ok(())
    });
    let done = done.map_err(|why| not_copied(cx, why));
    Ok(Copied { all, done })
}
/// How many [`Iovec`]s of `readv(2)` or `writev(2)` stay on the kernel stack without asking the heap:
/// 8 pieces (128 bytes) cover a shell's small vector reads and writes within the stack frame limit.
const FAST_PIECES: usize = 8;

/// The copied [`Iovec`] list of `readv(2)` or `writev(2)`. Up to [`FAST_PIECES`] stay on the stack
/// so small calls (such as musl/Alpine's `sh` writing two pieces) need no heap memory; longer lists
/// fall back to an [`Array`].
pub(crate) enum Pieces<S: Sys> {
    Small {
        all: [Iovec; FAST_PIECES],
        /// Bare: how many of `all` were copied.
        len: usize,
    },
    Many(Array<Iovec, S>),
}
impl<S: Sys> Deref for Pieces<S> {
    type Target = [Iovec];
    fn deref(&self) -> &[Iovec] {
        match self {
            Pieces::Small { all, len } => must(all.get(..*len), "at most all of them"),
            Pieces::Many(all) => all,
        }
    }
}
/// The list of readv(2) or writev(2). The first piece that is wrong counts: if its length is negative, that is EINVAL, also if a later
/// piece isn't there. Linux 7.0 (x86-64) said so of 5112 lists that begin or end in a hole.
pub(crate) fn list_of_pieces<S: Sys>(
    cx: &mut Cx<'_, S>,
    range: UserRange,
) -> Result<Pieces<S>, Early> {
    let count = must(
        range.len().checked_div(size_of::<Iovec>()),
        "a record has a size",
    );
    let (all, done) = if count <= FAST_PIECES && !wrong!(SmallPiecesNeedMemory) {
        let mut all = [Iovec {
            base: Word::ZERO,
            len: Word::ZERO,
        }; FAST_PIECES];
        let mut len = 0usize;
        let mut from = Transfer::new(&cx.space, range);
        let done = (0..count).try_for_each(|_| {
            let one: Iovec = received(|to| from.get(&mut cx.at, &cx.me, to))?;
            *must(all.get_mut(len), "count <= FAST_PIECES") = one;
            len = len.saturating_add(1);
            Ok(())
        });
        let done = done.map_err(|why| not_copied(cx, why));
        (Pieces::Small { all, len }, done)
    } else {
        let Copied::<Iovec, S> { all, done } = as_far_as_it_goes(cx, range)?;
        (Pieces::Many(all), done)
    };
    let negative = all.iter().any(|piece| is_negative(piece.len));
    if done == Err(NotCopied::Fault) && negative && !wrong!(AHoleHidesALength) {
        return Err(Errno::EINVAL.into());
    }
    done?;
    Ok(all)
}
fn is_negative(len: Word) -> bool {
    left_in_memory(len).0.cast_signed() < 0
}
/// What poll(2) has found, for each of the [`PollFd`]s in `range`. Nothing else there changes, because it's the program's.
pub(crate) fn tell_what_poll_found<S: Sys>(
    cx: &mut Cx<'_, S>,
    range: UserRange,
    all: &[PollFd],
) -> Result<(), Early> {
    const AT: usize = offset_of!(PollFd, revents);
    const SHORT: &str = "the list is as long as it was";
    let mut rest = range;
    for one in all {
        let (this, later) = must(rest.split_at(size_of::<PollFd>()), SHORT);
        let (_, found) = must(this.split_at(AT), SHORT);
        give_in_range(cx, found, one.revents)?;
        rest = later
    }
    Ok(())
}
/// All of a list, back to where it came from.
pub(crate) fn tell_all<S: Sys, T: Gives>(
    cx: &mut Cx<'_, S>,
    range: UserRange,
    all: &[T],
) -> Result<(), Early> {
    let mut rest = range;
    for one in all {
        let (this, later) = must(
            rest.split_at(size_of::<T>()),
            "the list is as long as it was",
        );
        give_in_range(cx, this, *one)?;
        rest = later
    }
    Ok(())
}
impl Place<FdBits> {
    /// So many of these, one behind the other: a set of descriptors for select(2).
    ///
    /// Bare: a count of records.
    pub(crate) fn so_many(self, count: usize) -> Result<UserRange, Errno> {
        let len = count.checked_mul(size_of::<FdBits>());
        (self.at.zip(len))
            .and_then(|(at, len)| range(at.get(), len))
            .ok_or(Errno::EFAULT)
    }
}
/// The signals that `pselect6` holds back. Nobody looks at their length if there are none.
pub(crate) fn held_back_by<S: Sys>(
    cx: &mut Cx<'_, S>,
    SetForPselect { at, len }: SetForPselect,
) -> Result<Option<SignalSet>, Early> {
    if at == Word::ZERO {
        return Ok(None);
    }
    left_in_memory(len).length_of::<SignalSet>()?;
    Ok(Some(left_in_memory(at).place::<SignalSet>().get(cx)?))
}
/// Where a record has come from, and where it goes once the call has changed it. It can't be read, because it has been.
pub struct PlaceToPut<T>(Place<T>);
impl<T: Gives> PlaceToPut<T> {
    pub fn put<S: Sys>(self, cx: &mut Cx<'_, S>, record: T) -> Result<(), NotCopied> {
        self.0.put(cx, record)
    }
}
impl<T: Record> Argument<1> for Place<T> {
    type Read = Place<T>;
    fn read([at]: [Arg; 1]) -> Place<T> {
        at.place()
    }
}
/// `None` is a null pointer, and then the call leaves the record out.
pub struct PlaceOrNull<T>(PhantomData<T>);
impl<T: Record> Argument<1> for PlaceOrNull<T> {
    type Read = Option<Place<T>>;
    fn read([at]: [Arg; 1]) -> Self::Read {
        at.place_or_null()
    }
}

/// Where a record goes in the memory of the process that `clone` makes, and not in the caller's. After a `clone` without
/// `CLONE_VM` the same address is another place there. So it goes to the child, which writes there itself: its number
/// (`CLONE_CHILD_SETTID`). It can also keep the place until it ends (`CLONE_CHILD_CLEARTID`).
pub struct PlaceInTheChild<T> {
    place: Place<T>,
}
impl<T: Gives> PlaceInTheChild<T> {
    /// Only for the child itself. Anybody else would write into their own memory.
    pub(crate) fn put_as_the_child<S: Sys>(
        self,
        cx: &mut Cx<'_, S>,
        record: T,
    ) -> Result<(), NotCopied> {
        self.place.put(cx, record)
    }
}
impl PlaceInTheChild<ChildTid> {
    /// The same place, for a thread that puts a 0 there when it ends. `None` if there can be nothing.
    pub(crate) fn to_clear(&self) -> Option<UserVa> {
        self.place.at.filter(|at| at.get() != 0)
    }
}
impl<T: Record> Argument<1> for PlaceInTheChild<T> {
    type Read = PlaceInTheChild<T>;
    fn read([at]: [Arg; 1]) -> PlaceInTheChild<T> {
        PlaceInTheChild { place: at.place() }
    }
}

/// What came with a call. Every call that has arguments gets them here, so whatever has to be asked of each call before
/// anybody reads one is asked in the door's `Passed::to`.
pub(crate) struct Passed([Arg; 6]);
impl Passed {
    #[inline]
    pub(crate) fn new(all: [Arg; 6]) -> Passed {
        Passed(all)
    }
    /// Only for the door, which asks once: a second one would be a second look at each argument.
    #[inline]
    pub(crate) fn declared<A: Arguments>(&self) -> A {
        let [a, b, c, d, e, f] = &self.0;
        A::of([a, b, c, d, e, f].map(|arg| Arg(arg.0)))
    }
}

/// What a program passed to a call. Any number at all, until somebody says what it's meant to be, and that uses it up.
pub struct Arg(u64);
impl Arg {
    /// Bare: a register, and this makes the type of it.
    pub(crate) const fn new(n: u64) -> Arg {
        Arg(n)
    }
    /// Whatever has a type in `carrick-linux-abi`: a process, a signal, flags. If the number means nothing there,
    /// Linux answers with an error, and which one that is depends on the call.
    pub fn read<T: FromArg>(self, or: Errno) -> Result<T, Errno> {
        T::from_arg(self.0).ok_or(or)
    }
    /// A descriptor that may be open. Linux looks at the low half only.
    pub fn fd(self) -> Result<Fd, Errno> {
        self.read(Errno::EBADF)
    }
    /// `len` bytes from here on, all in the user half. Whether anything is there is for whoever copies them.
    ///
    /// Without any bytes the address still has to be in the user half, or just behind it.
    ///
    /// Bare: a count of bytes.
    #[expect(
        clippy::disallowed_methods,
        reason = "here a number that a program passed becomes a range"
    )]
    fn range(self, len: u64) -> Result<UserRange, Errno> {
        UserRange::new(self.0, index(len)).ok_or(Errno::EFAULT)
    }
    /// What read(2) and write(2) are given, and no other call: all of `len` counts, although they never move more than
    /// [`ByteCount::MAX`]. So a negative length is EFAULT.
    pub fn buffer_of_read_or_write(self, len: Arg) -> Result<UserRange, Errno> {
        self.range(len.0)
    }
    /// What getrandom(2) is given: at most [`ByteCount::MAX`] bytes, and only those have to be in the user half. A
    /// negative length is a very long one.
    pub fn buffer_of_getrandom(self, len: Arg) -> Result<UserRange, Errno> {
        let most = if wrong!(GetrandomTakesAllOfItsLength) {
            len.0
        } else {
            len.0.min(ByteCount::MAX as u64)
        };
        self.range(most)
    }
    /// What getdents64(2) is given.
    pub fn room_for_names(self, len: Arg) -> RoomForNames {
        let (at, len) = (self.0, low_half(len.0));
        RoomForNames { at, len }
    }
    /// Where a string is, for a call that takes one only sometimes.
    pub(crate) fn text(self) -> Text {
        Text { at: self.address() }
    }
    /// Where a record is. A null pointer is a bad address like any other, but nobody knows that before the copy.
    pub fn place<T: Record>(self) -> Place<T> {
        if wrong!(ABadAddressStopsTheKernel) {
            check(self.0 < UserVa::END, "a record is outside the user half")
        }
        let what = PhantomData;
        let at = if wrong!(ARecordAtTheEndWantsAllItsRoom) {
            let raw = self.0;
            self.range(size_of::<T>() as u64)
                .ok()
                .and_then(|_| UserVa::new(raw))
        } else {
            self.address()
        };
        Place { at, what }
    }
    /// Where the number of futex(2) is. Not at a multiple of its size is EINVAL, and that comes before EFAULT, for one that isn't in the
    /// user half. Whether anything is there, nobody has asked then.
    pub(crate) fn futex_number(self) -> Result<UserVa, Errno> {
        const LEN: u64 = size_of::<FutexNumber>() as u64;
        if !self.0.is_multiple_of(LEN) && !wrong!(AFutexIsAnywhere) {
            return Err(Errno::EINVAL);
        }
        let raw = self.0;
        self.range(LEN)?;
        UserVa::new(raw).ok_or(Errno::EFAULT)
    }
    /// The same if null is how a program leaves the record out.
    pub fn place_or_null<T: Record>(self) -> Option<Place<T>> {
        (self.0 != 0).then(|| self.place())
    }
    /// Where the list of readv(2) or writev(2) is: so many [`Iovec`]s, one behind the other. [`pieces_of`] is for what's in it.
    /// More than 1024 are EINVAL, wherever they are. And if there are none, nobody looks at the address.
    pub fn pieces(self, count: Arg) -> Result<UserRange, Errno> {
        let count = count.read::<Many>(Errno::EINVAL)?;
        let count = count.up_to(Many::MOST_PIECES).ok_or(Errno::EINVAL)?;
        if count.is_none() && !wrong!(NoPiecesNeedAPlace) {
            return Arg(0).range(0);
        }
        self.range(count.bytes_of::<Iovec>() as u64)
    }
    /// What poll(2) and ppoll(2) are asked: so many [`PollFd`]s. More than the process may have open (the soft
    /// `RLIMIT_NOFILE`) are EINVAL, wherever they are. Unlike in `writev`, a bad address is EFAULT with none too.
    ///
    /// It wants both limits, and takes the right one itself.
    pub fn polled(self, count: Arg, open_files: Rlimit) -> Result<UserRange, Errno> {
        let may_be_open = if wrong!(PollGoesByTheHardLimit) {
            open_files.hard
        } else {
            open_files.soft
        };
        let count = count.read::<Many>(Errno::EINVAL)?;
        let count = count.up_to(may_be_open).ok_or(Errno::EINVAL)?;
        if count.is_none() && wrong!(NoListIsAnywhere) {
            return Arg(0).range(0);
        }
        self.range(count.bytes_of::<PollFd>() as u64)
    }
    /// Some calls want to hear how long a record is, and answer EINVAL to any other length than ours.
    pub fn length_of<T: Record>(self) -> Result<(), Errno> {
        if self.0 == size_of::<T>() as u64 {
            Ok(())
        } else {
            Err(Errno::EINVAL)
        }
    }
    /// For a type that any number is one of: flags, a mask, a word to keep.
    pub fn any<T: FromAnyArg>(self) -> T {
        T::from_any_arg(self.0)
    }
    /// `None` if it's outside the user half. Whether anything is there is for somebody else.
    pub fn address(self) -> Option<UserVa> {
        self.any()
    }
    /// As it came, all 64 bits. It can be kept and given back to the program, but it isn't a number to work with.
    pub fn word(self) -> Word {
        self.any()
    }
    pub fn exit_code(self) -> ExitCode {
        self.any()
    }
}
/// The bytes that readv(2) reads or writev(2) writes, piece by piece, and no more than [`ByteCount::MAX`] of them.
///
/// **Never put the list on the stack.** It's up to 16 KiB, as much as a whole kernel stack. Copy it into a
/// `carrick_mem::Array`, which takes its memory from the heap. And don't pass it in parts: Linux looks at all of it
/// before anything moves.
///
/// 1. A negative length anywhere is EINVAL, whatever is wrong with an address.
/// 2. Then each piece has to be in the user half with all of its length, or it's EFAULT. That goes for those behind the
///    last byte that will move, too. Only a piece without company is cut first, as in `getrandom`.
pub fn pieces_of(all: &[Iovec]) -> Result<impl Iterator<Item = UserRange> + Clone, Errno> {
    let len_of = |piece: &Iovec| left_in_memory(piece.len).0;
    if all.iter().any(|piece| is_negative(piece.len)) && !wrong!(ANegativePieceIsAFault) {
        return Err(Errno::EINVAL);
    }
    if let [one] = all {
        left_in_memory(one.base).buffer_of_getrandom(left_in_memory(one.len))?;
    } else {
        for piece in all {
            left_in_memory(piece.base).range(len_of(piece))?;
        }
    }
    let mut left = ByteCount::MAX as u64;
    Ok(all.iter().map(move |piece| {
        let len = len_of(piece).min(left);
        if !wrong!(PiecesHaveNoLimitTogether) {
            left = left.saturating_sub(len)
        }
        let part = left_in_memory(piece.base).range(len).ok();
        must(part, "the whole piece is in the user half")
    }))
}
/// What a program left in its memory, as if it had come in a register. It's no better than that. And what a length means
/// there depends on the call too.
///
/// Only this file does it. A [`Word`] can be read again and again, so to anybody else it would be a way to fetch a
/// record twice.
fn left_in_memory(word: Word) -> Arg {
    let number = Cursor::new(bytes_of(&word)).take();
    Arg(must(number, "both are 8 bytes long"))
}

/// Nobody gets the number back:
/// ```compile_fail,E0616
/// fn f(arg: carrick_guest_linux::Arg) -> u64 { arg.0 }
/// ```
/// ```compile_fail,E0277
/// use carrick_linux_abi::Errno;
/// fn f(arg: carrick_guest_linux::Arg) -> Result<u64, Errno> { arg.read(Errno::EINVAL) }
/// ```
/// Not on the way through a [`Word`] either, whether it came in a register or from memory:
/// ```compile_fail,E0599
/// fn f(arg: carrick_guest_linux::Arg) -> u64 { arg.word().get() }
/// ```
/// ```compile_fail,E0616
/// fn f(piece: carrick_linux_abi::Iovec) -> u64 { piece.len.0 }
/// ```
/// ```compile_fail,E0277
/// fn f(piece: carrick_linux_abi::Iovec) -> u64 { piece.len.into() }
/// ```
/// `poll` goes by the soft limit, so nobody can pass it the hard one:
/// ```compile_fail,E0308
/// use carrick_guest_linux::Arg;
/// fn f(at: Arg, count: Arg, open: carrick_linux_abi::Rlimit) -> bool { at.polled(count, open.hard).is_ok() }
/// ```
/// Nor can it be printed or compared:
/// ```compile_fail,E0277
/// fn f(arg: carrick_guest_linux::Arg) -> String { format!("{arg:?}") }
/// ```
/// ```compile_fail,E0369
/// fn f(a: carrick_guest_linux::Arg, b: carrick_guest_linux::Arg) -> bool { a == b }
/// ```
/// It becomes what a call wants, or an error:
/// ```
/// use carrick_linux_abi::{Errno, Fd, Whom};
/// fn f(arg: carrick_guest_linux::Arg) -> Result<Fd, Errno> { arg.fd() }
/// fn g(arg: carrick_guest_linux::Arg) -> Result<Whom, Errno> { arg.read(Errno::ESRCH) }
/// ```
#[cfg(doctest)]
mod an_argument_has_no_number {}

/// The usual mistakes with a declaration, each beside what does build.
#[cfg(doctest)]
mod must_not_compile {
    /// ```compile_fail,E0308
    /// use carrick_guest_linux::{ReadOrWriteBuffer, arguments};
    /// use carrick_linux_abi::{Errno, Fd};
    /// use carrick_mem::UserRange;
    /// arguments! { struct WriteArgs { fd: Fd | EBADF, data(from, len): ReadOrWriteBuffer } }
    /// fn send(to: Fd, data: UserRange) {}
    /// fn write(args: WriteArgs) -> Result<(), Errno> { Ok(send(args.data.read()?, args.fd.read()?)) }
    /// ```
    /// ```
    /// use carrick_guest_linux::{ReadOrWriteBuffer, arguments};
    /// use carrick_linux_abi::{Errno, Fd};
    /// use carrick_mem::UserRange;
    /// arguments! { struct WriteArgs { fd: Fd | EBADF, data(from, len): ReadOrWriteBuffer } }
    /// fn send(to: Fd, data: UserRange) {}
    /// fn write(args: WriteArgs) -> Result<(), Errno> { Ok(send(args.fd.read()?, args.data.read()?)) }
    /// ```
    mod two_arguments_that_change_places {}

    /// `prlimit64`'s two limits are the same record, so they could still change places: the man page and real Linux say
    /// which is which.
    /// ```compile_fail,E0308
    /// use carrick_guest_linux::{Place, arguments};
    /// use carrick_linux_abi::*;
    /// arguments! { struct Wait4Args { status: Place<WaitStatus>, usage: Place<Rlimit> } }
    /// fn tell(status: Place<WaitStatus>) {}
    /// fn wait4(args: Wait4Args) { tell(args.usage.read()) }
    /// ```
    /// ```
    /// use carrick_guest_linux::{Place, arguments};
    /// use carrick_linux_abi::*;
    /// arguments! { struct Wait4Args { status: Place<WaitStatus>, usage: Place<Rlimit> } }
    /// fn tell(status: Place<WaitStatus>) {}
    /// fn wait4(args: Wait4Args) { tell(args.status.read()) }
    /// ```
    mod one_records_place_for_anothers {}

    /// ```compile_fail,E0382
    /// use carrick_guest_linux::arguments;
    /// use carrick_linux_abi::Fd;
    /// arguments! { struct CloseArgs { fd: Fd | EBADF } }
    /// fn close(args: CloseArgs) { let _ = (args.fd.read(), args.fd.read()); }
    /// ```
    /// ```
    /// use carrick_guest_linux::arguments;
    /// use carrick_linux_abi::Fd;
    /// arguments! { struct CloseArgs { fd: Fd | EBADF } }
    /// fn close(args: CloseArgs) { let _ = args.fd.read(); }
    /// ```
    mod an_argument_that_is_read_twice {}

    /// Reading a place is no error, so without a warning nobody would see that nothing is ever written there.
    /// ```compile_fail
    /// #![deny(unused_must_use)]
    /// use carrick_guest_linux::{Place, arguments};
    /// use carrick_linux_abi::WaitStatus;
    /// arguments! { struct Wait4Args { status: Place<WaitStatus> } }
    /// fn wait4(args: Wait4Args) { args.status.read(); }
    /// ```
    /// ```
    /// #![deny(unused_must_use)]
    /// use carrick_guest_linux::{Place, arguments};
    /// use carrick_linux_abi::WaitStatus;
    /// arguments! { struct Wait4Args { status: Place<WaitStatus> } }
    /// fn wait4(args: Wait4Args) -> Place<WaitStatus> { args.status.read() }
    /// ```
    mod an_argument_that_is_read_and_dropped {}

    /// The second copy may not be what was checked.
    /// ```compile_fail,E0382
    /// use carrick_guest_linux::Place;
    /// fn f<S: carrick_mem::Sys>(cx: &mut carrick_kernel::Cx<'_, S>, at: Place<carrick_linux_abi::Rlimit>) {
    ///     let _ = (at.get(cx), at.get(cx));
    /// }
    /// ```
    /// ```
    /// use carrick_guest_linux::Place;
    /// fn f<S: carrick_mem::Sys>(cx: &mut carrick_kernel::Cx<'_, S>, at: Place<carrick_linux_abi::Rlimit>) {
    ///     let _ = at.get(cx);
    /// }
    /// ```
    /// Whoever wants to change it gets it with a place that can only be written.
    /// ```compile_fail,E0382
    /// use carrick_guest_linux::Place;
    /// fn f<S: carrick_mem::Sys>(cx: &mut carrick_kernel::Cx<'_, S>, at: Place<carrick_linux_abi::Rlimit>) {
    ///     let _ = (at.get_to_change(cx), at.get(cx));
    /// }
    /// ```
    /// ```compile_fail,E0599
    /// use carrick_guest_linux::Place;
    /// fn f<S: carrick_mem::Sys>(cx: &mut carrick_kernel::Cx<'_, S>, at: Place<carrick_linux_abi::Rlimit>) {
    ///     if let Ok((_, back)) = at.get_to_change(cx) { let _ = back.get(cx); }
    /// }
    /// ```
    /// ```
    /// use carrick_guest_linux::Place;
    /// fn f<S: carrick_mem::Sys>(cx: &mut carrick_kernel::Cx<'_, S>, at: Place<carrick_linux_abi::Rlimit>) {
    ///     if let Ok((record, back)) = at.get_to_change(cx) { let _ = back.put(cx, record); }
    /// }
    /// ```
    /// A [`Word`] can be read as often as one likes, so there is no way from it to a place. What a record points at is
    /// for this file to say, as [`pieces_of`](crate::pieces_of) does.
    /// ```compile_fail,E0308
    /// use carrick_guest_linux::Arg;
    /// fn f(at: carrick_linux_abi::Word) { let _ = (Arg::from(at), Arg::from(at)); }
    /// ```
    /// ```
    /// use carrick_guest_linux::Arg;
    /// fn f(at: Arg) -> carrick_linux_abi::Word { at.word() }
    /// ```
    mod a_record_that_is_fetched_twice {}

    /// Not every number is a descriptor.
    /// ```compile_fail,E0599
    /// use carrick_guest_linux::arguments;
    /// use carrick_linux_abi::Fd;
    /// arguments! { struct CloseArgs { fd: Fd } }
    /// ```
    /// ```compile_fail,E0599
    /// use carrick_guest_linux::arguments;
    /// arguments! { struct CloseArgs { fd: u32 } }
    /// ```
    /// Every number is some code:
    /// ```compile_fail,E0599
    /// use carrick_guest_linux::arguments;
    /// use carrick_linux_abi::ExitCode;
    /// arguments! { struct ExitArgs { code: ExitCode | EINVAL } }
    /// ```
    /// ```
    /// use carrick_guest_linux::arguments;
    /// use carrick_linux_abi::{ExitCode, Fd};
    /// arguments! { struct CloseArgs { fd: Fd | EBADF } }
    /// arguments! { struct ExitArgs { code: ExitCode } }
    /// ```
    mod an_error_that_is_missing_or_too_many {}

    /// ```compile_fail,E0599
    /// use carrick_guest_linux::{ReadOrWriteBuffer, arguments};
    /// arguments! { struct ReadArgs { data: ReadOrWriteBuffer } }
    /// ```
    /// ```compile_fail,E0528
    /// use carrick_guest_linux::{Arg, arguments};
    /// arguments! { struct MmapArgs { a: Arg, b: Arg, c: Arg, d: Arg, e: Arg, f: Arg, g: Arg } }
    /// ```
    /// ```
    /// use carrick_guest_linux::{Arg, ReadOrWriteBuffer, arguments};
    /// arguments! { struct ReadArgs { data(from, len): ReadOrWriteBuffer } }
    /// arguments! { struct MmapArgs { a: Arg, b: Arg, c: Arg, d: Arg, e: Arg, f: Arg } }
    /// ```
    mod too_few_registers_or_too_many {}

    /// What depends on another argument is used up too.
    /// ```compile_fail,E0382
    /// use carrick_linux_abi::{Rlimit, Word};
    /// fn f(with: carrick_guest_linux::Arg) { let _ = (with.place::<Rlimit>(), with.place::<Rlimit>()); }
    /// ```
    /// ```
    /// use carrick_linux_abi::{Rlimit, Word};
    /// fn f(with: carrick_guest_linux::Arg) { let _ = with.place::<Rlimit>(); }
    /// ```
    /// And a place says to nobody where it is, or there would be two ways to the same record.
    /// ```compile_fail,E0599
    /// fn f(at: carrick_guest_linux::Place<carrick_linux_abi::Rlimit>) { at.range(); }
    /// ```
    mod an_argument_that_is_used_twice {}

    /// `clone` has two places for the same number, and each is in somebody else's memory. The parent can't write to the
    /// child's.
    /// ```compile_fail,E0308
    /// use carrick_guest_linux::{Place, PlaceInTheChild, arguments};
    /// use carrick_linux_abi::{ChildTid, ParentTid};
    /// arguments! { struct CloneArgs { parent_tid: Place<ParentTid>, child_tid: PlaceInTheChild<ChildTid> } }
    /// fn tell(parent: Place<ParentTid>, child: PlaceInTheChild<ChildTid>) {}
    /// fn clone(args: CloneArgs) { tell(args.child_tid.read(), args.parent_tid.read()) }
    /// ```
    /// ```compile_fail,E0599
    /// use carrick_guest_linux::PlaceInTheChild;
    /// use carrick_linux_abi::ChildTid;
    /// fn f<S: carrick_mem::Sys>(cx: &mut carrick_kernel::Cx<'_, S>, at: PlaceInTheChild<ChildTid>, child: ChildTid) {
    ///     let _ = at.put(cx, child);
    /// }
    /// ```
    /// ```
    /// use carrick_guest_linux::{Place, PlaceInTheChild, arguments};
    /// use carrick_linux_abi::{ChildTid, ParentTid};
    /// arguments! { struct CloneArgs { parent_tid: Place<ParentTid>, child_tid: PlaceInTheChild<ChildTid> } }
    /// fn tell(parent: Place<ParentTid>, child: PlaceInTheChild<ChildTid>) {}
    /// fn clone(args: CloneArgs) { tell(args.parent_tid.read(), args.child_tid.read()) }
    /// ```
    /// ```
    /// use carrick_guest_linux::Place;
    /// use carrick_linux_abi::ParentTid;
    /// fn f<S: carrick_mem::Sys>(cx: &mut carrick_kernel::Cx<'_, S>, at: Place<ParentTid>, child: ParentTid) {
    ///     let _ = at.put(cx, child);
    /// }
    /// ```
    mod the_two_places_of_clone {}

    /// Not every flag is one that `pipe2` and `dup3` know, and the others are EINVAL.
    /// ```compile_fail,E0599
    /// use carrick_guest_linux::arguments;
    /// use carrick_linux_abi::{PipeFlags, X86_64};
    /// arguments! { struct Pipe2Args { flags: PipeFlags<X86_64> } }
    /// ```
    /// ```compile_fail,E0599
    /// use carrick_guest_linux::arguments;
    /// use carrick_linux_abi::Dup3Flags;
    /// arguments! { struct Dup3Args { flags: Dup3Flags } }
    /// ```
    /// ```
    /// use carrick_guest_linux::arguments;
    /// use carrick_linux_abi::{Dup3Flags, PipeFlags, X86_64};
    /// arguments! { struct Pipe2Args { flags: PipeFlags<X86_64> | EINVAL } }
    /// arguments! { struct Dup3Args { flags: Dup3Flags | EINVAL } }
    /// ```
    mod a_flag_that_nobody_knows {}

    /// A stream takes a [`Transfer`], and that is always the program's own memory. So bytes that somebody has put into
    /// a buffer first have no way on.
    /// ```compile_fail,E0308
    /// use carrick_kernel::{Cx, Stream};
    /// use carrick_mem::{Sys, Transfer};
    /// fn f<S: Sys>(cx: &mut Cx<'_, S>, to: &Stream<S>, buffer: &mut [u8]) {
    ///     let _ = to.write(&mut cx.at, &cx.me, buffer, Default::default());
    /// }
    /// ```
    /// ```
    /// use carrick_kernel::{Cx, Stream};
    /// use carrick_mem::{Sys, Transfer, UserRange};
    /// fn f<S: Sys>(cx: &mut Cx<'_, S>, to: &Stream<S>, from: UserRange) {
    ///     let mut from = Transfer::new(&cx.space, from);
    ///     let _ = to.write(&mut cx.at, &cx.me, &mut from, Default::default());
    /// }
    /// ```
    mod a_buffer_in_between {}
}

#[cfg(test)]
mod a_place {
    use super::{Arg, Place};
    use carrick_arch::UserVa;
    use carrick_linux_abi::{Aarch64, Cpu, Rlimit, WaitidBounds, X86_64};
    use carrick_mem::UserRange;

    /// A bad one is no error here. `carrick-ladder/tests/copies.rs` sees that it is one for whoever copies.
    #[test]
    #[expect(clippy::disallowed_methods, reason = "what a place should be")]
    fn is_all_in_the_user_half() {
        const TOP: u64 = UserVa::END;
        let range = |place: Place<Rlimit>| place.whole().ok();
        for (from, good) in [
            (0, true),
            (1, true),
            (TOP - 16, true),
            (TOP - 15, false),
            (TOP, false),
            (u64::MAX, false),
        ] {
            let want = good.then(|| UserRange::new(from, 16).unwrap());
            assert_eq!(range(Arg(from).place()), want, "at {from:#x}");
            let or_null = Arg(from).place_or_null().map(range);
            assert_eq!(or_null, (from != 0).then_some(want), "at {from:#x}");
        }
        assert_eq!(Arg(TOP - 15).place::<Rlimit>().at, UserVa::new(TOP - 15));
        assert_eq!(Arg(TOP).place::<Rlimit>().at, None);
        assert_eq!(X86_64::WAITID_BOUNDS, WaitidBounds::WrittenParts);
        assert_eq!(Aarch64::WAITID_BOUNDS, WaitidBounds::WholeSigInfo);
    }
}
/// Only the compiler can say that it notices, and only in this crate. If it stopped warning of a forgotten argument
/// beside one that is read, the `expect` here would have nothing to expect, and that is a warning too.
#[cfg(test)]
mod a_forgotten_argument {
    use super::{Arg, Arguments};
    use carrick_linux_abi::Word;
    arguments! {
        struct HalfReadArgs {
            read: Word,
            #[expect(dead_code, reason = "the compiler notices each that nobody reads")]
            forgotten: Word,
        }
    }
    #[test]
    fn is_noticed_beside_one_that_is_read() {
        let args = HalfReadArgs::of([1, 2, 3, 4, 5, 6].map(Arg));
        assert_eq!(args.read.read(), Word::from(1u64));
    }
}
