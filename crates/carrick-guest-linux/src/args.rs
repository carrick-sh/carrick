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
use carrick_arch::UserVa;
use carrick_kernel::Cx;
use carrick_linux_abi::{
    ByteCount, Errno, ExitCode, Fd, FromAnyArg, FromArg, Iovec, Many, PollFd, Refusal, Rlimit,
    WaitKind, WaitsFor, Word,
};
use carrick_mem::{AccessError, Sys, Transfer, UserRange};
use carrick_wire::{Cursor, Record, bytes_of, index, must, received, sent, wrong};
use core::marker::PhantomData;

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
/// Each becomes an [`Unread`]. The compiler warns of one that nobody ever reads. While a call isn't written, it says
/// `#[expect(dead_code, reason = "..")]`, and once all of them are read, the compiler wants that line gone.
#[macro_export]
macro_rules! arguments {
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
    pub fn read(self) -> T::Read {
        T::read(self.from)
    }
}

/// What a declaration can name without an error, and how it's read out of so many registers.
pub trait Argument<const N: usize> {
    /// Often a `Result`: an address that is wrong is EFAULT for every call.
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
/// Where `writev`'s list is: [`Arg::pieces`].
pub enum WritevPieces {}
impl Argument<2> for WritevPieces {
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
/// `waitid`'s first two. EINVAL if they mean nobody.
impl Argument<2> for WaitsFor {
    type Read = Result<WaitsFor, Errno>;
    fn read([kind, id]: [Arg; 2]) -> Self::Read {
        let kind = kind.read::<WaitKind>(Errno::EINVAL)?;
        WaitsFor::new(kind, id.word()).ok_or(Errno::EINVAL)
    }
}
/// How long the program thinks that a record is: [`Arg::is_length_of`].
pub struct LengthOf<T>(PhantomData<T>);
impl<T: Record> Argument<1> for LengthOf<T> {
    type Read = Result<(), Errno>;
    fn read([len]: [Arg; 1]) -> Self::Read {
        len.is_length_of::<T>()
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

/// Where a record is in the program's memory, or where one goes. All of it is in the user half, or it's EFAULT.
///
/// In a declaration, [`PlaceOrNull`] is for a pointer that may be null.
///
/// Another thread of the program can change its memory at any time. So the record is copied out once, and whoever checks
/// it checks the copy. [`get`](Place::get) uses the place up, so nobody can look a second time.
pub struct Place<T> {
    range: UserRange,
    what: PhantomData<fn() -> T>,
}
impl<T: Record> Place<T> {
    fn new(range: UserRange) -> Place<T> {
        let what = PhantomData;
        Place { range, what }
    }
    pub fn get<S: Sys>(self, cx: &mut Cx<'_, S>) -> Result<T, AccessError> {
        let mut copy = || {
            let mut from = Transfer::new(&cx.space, self.range);
            received(|to| from.get(&mut cx.at, &cx.me, to))
        };
        if wrong!(ARecordIsFetchedTwice) {
            copy().map(|_: T| ())?
        }
        copy()
    }
    pub fn put<S: Sys>(self, cx: &mut Cx<'_, S>, record: T) -> Result<(), AccessError> {
        let mut to = Transfer::new(&cx.space, self.range);
        sent(record, |from| to.put(&mut cx.at, &cx.me, from))
    }
    /// For a record that isn't copied in one piece.
    pub fn range(self) -> UserRange {
        self.range
    }
}
impl<T: Record> Argument<1> for Place<T> {
    type Read = Result<Place<T>, Errno>;
    fn read([at]: [Arg; 1]) -> Self::Read {
        at.range(size_of::<T>() as u64).map(Place::new)
    }
}
/// `None` is a null pointer, and then the call leaves the record out.
pub struct PlaceOrNull<T>(PhantomData<T>);
impl<T: Record> Argument<1> for PlaceOrNull<T> {
    type Read = Result<Option<Place<T>>, Errno>;
    fn read([at]: [Arg; 1]) -> Self::Read {
        Ok(at.record::<T>()?.map(Place::new))
    }
}

/// What a program passed to a call. Any number at all, until somebody says what it's meant to be.
#[derive(Clone, Copy)]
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
    /// The same for a record. `None` is a null pointer, which is an error for some calls, and others then leave the
    /// record out.
    pub fn record<T: Record>(self) -> Result<Option<UserRange>, Errno> {
        if self.0 == 0 {
            return Ok(None);
        }
        self.range(size_of::<T>() as u64).map(Some)
    }
    /// Where the list of writev(2) is: so many [`Iovec`]s, one behind the other. [`pieces_of_writev`] is for what's in it.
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
        self.range(count.bytes_of::<PollFd>() as u64)
    }
    /// Some calls want to hear how long a record is, and answer EINVAL to any other length than ours.
    pub fn is_length_of<T: Record>(self) -> Result<(), Errno> {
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
/// The bytes that writev(2) writes, piece by piece, and no more than [`ByteCount::MAX`] of them.
///
/// **Never put the list on the stack.** It's up to 16 KiB, as much as a whole kernel stack. Copy it into a
/// `carrick_mem::Array`, which takes its memory from the heap. And don't pass it in parts: Linux looks at all of it
/// before anything moves.
///
/// 1. A negative length anywhere is EINVAL, whatever is wrong with an address.
/// 2. Then each piece has to be in the user half with all of its length, or it's EFAULT. That goes for those behind the
///    last byte that will move, too. Only a piece without company is cut first, as in `getrandom`.
pub fn pieces_of_writev(all: &[Iovec]) -> Result<impl Iterator<Item = UserRange>, Errno> {
    let len_of = |piece: &Iovec| Arg::from(piece.len).0;
    let negative = |piece: &Iovec| len_of(piece).cast_signed() < 0;
    if all.iter().any(negative) && !wrong!(ANegativePieceIsAFault) {
        return Err(Errno::EINVAL);
    }
    if let [one] = all {
        Arg::from(one.base).buffer_of_getrandom(one.len.into())?;
    } else {
        for piece in all {
            Arg::from(piece.base).range(len_of(piece))?;
        }
    }
    let mut left = ByteCount::MAX as u64;
    Ok(all.iter().map(move |piece| {
        let len = len_of(piece).min(left);
        if !wrong!(PiecesHaveNoLimitTogether) {
            left = left.saturating_sub(len)
        }
        let part = Arg::from(piece.base).range(len).ok();
        must(part, "the whole piece is in the user half")
    }))
}
/// What a program left in its memory, as if it had come in a register. It's no better than that. And what a length means
/// there depends on the call too.
impl From<Word> for Arg {
    fn from(word: Word) -> Arg {
        let number = Cursor::new(bytes_of(&word)).take();
        Arg(must(number, "both are 8 bytes long"))
    }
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

    /// `prlimit64` has two limits, and wants one of them from the program and gives it the other.
    /// ```compile_fail,E0308
    /// use carrick_guest_linux::{Place, arguments};
    /// use carrick_linux_abi::*;
    /// arguments! { struct Wait4Args { status: Place<WaitStatus>, usage: Place<Rlimit> } }
    /// fn tell(status: Place<WaitStatus>) {}
    /// fn wait4(args: Wait4Args) -> Result<(), Errno> { Ok(tell(args.usage.read()?)) }
    /// ```
    /// ```
    /// use carrick_guest_linux::{Place, arguments};
    /// use carrick_linux_abi::*;
    /// arguments! { struct Wait4Args { status: Place<WaitStatus>, usage: Place<Rlimit> } }
    /// fn tell(status: Place<WaitStatus>) {}
    /// fn wait4(args: Wait4Args) -> Result<(), Errno> { Ok(tell(args.status.read()?)) }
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
}
