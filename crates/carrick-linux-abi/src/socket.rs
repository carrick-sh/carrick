//! What a program asks of a socket, and the records that go with it: an address, its length, the options, and the flags of a message.
//!
//! What Linux takes here is from `tcp_arguments`, where the man pages say nothing. Only IPv4 is here so far.
use crate::{
    CloseOnExec, Errno, FdWord, FromAnyArg, FromArg, TimeVal, Word, call::only_here::OnlyHere,
};
use carrick_wire::{laid_out, low_half, record, wrong};
use core::{
    mem::offset_of,
    net::Ipv4Addr,
    num::{NonZeroU16, NonZeroU32},
    time::Duration,
};

/// `SOCK_CLOEXEC` and `SOCK_NONBLOCK`, which socket(2) has beside its type and accept4(2) has alone. They have the same numbers on both CPUs.
const CLOSES: u32 = 0o2_000_000;
const NONBLOCKING: u32 = 0o4_000;

// ---- socket(2) ----

/// A number that a family of sockets can have on Linux: address_families(7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SocketFamily {
    /// `AF_UNIX`. There are only pairs of them so far.
    Unix,
    /// `AF_INET`.
    Ipv4,
    /// Nobody has written this one.
    Another,
}
impl SocketFamily {
    const UNSPEC: u16 = 0;
    const UNIX: u16 = 1;
    const INET: u16 = 2;
}
impl OnlyHere for SocketFamily {}
impl FromArg for SocketFamily {
    /// The first number that no family can have. Linux 6.12 says so: from here on it doesn't look at the type any more.
    fn from_arg(raw: u64) -> Option<SocketFamily> {
        const FAMILIES: u32 = 46;
        let raw = low_half(raw);
        if raw >= FAMILIES && !wrong!(AnyNumberIsAFamily) {
            return None;
        }
        Some(if raw == u32::from(Self::INET) {
            SocketFamily::Ipv4
        } else if raw == u32::from(Self::UNIX) {
            SocketFamily::Unix
        } else {
            SocketFamily::Another
        })
    }
}
/// The type of a socket, and beside it `SOCK_CLOEXEC` and `SOCK_NONBLOCK`. Any other bit is EINVAL, before anybody asks for the family.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SocketKind {
    /// One of the page's types, or a number that is none.
    ///
    /// Bare: what the low bits of the argument say.
    kind: u32,
    flags: AcceptFlags,
}
impl SocketKind {
    /// Whether Linux has such a type. If not, that is EINVAL for each number that a family can have, and comes before the question whether
    /// there is that family *(record of `no_sockets`)*. Whether a family has this type, only the family could say.
    pub fn is_one(self) -> bool {
        const PACKET: u32 = 10;
        self.kind <= PACKET && !(wrong!(ThePacketIsNoType) && self.kind == PACKET)
    }
    pub fn is_a_stream(self) -> bool {
        const STREAM: u32 = 1;
        self.kind == STREAM
    }
    pub fn flags(self) -> AcceptFlags {
        self.flags
    }
}
impl OnlyHere for SocketKind {}
impl FromArg for SocketKind {
    fn from_arg(raw: u64) -> Option<SocketKind> {
        const KIND: u32 = 0xf;
        let raw = low_half(raw);
        let flags = AcceptFlags(raw & AcceptFlags::KNOWN);
        let others = raw & !(KIND | AcceptFlags::KNOWN);
        let kind = raw & KIND;
        (others == 0 || wrong!(ASocketTakesAnyFlag)).then_some(SocketKind { kind, flags })
    }
}
/// What accept4(2) takes. Any other bit is EINVAL *(record of `tcp_arguments`)*.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AcceptFlags(u32);
impl AcceptFlags {
    /// For accept(2), which has none.
    pub const NONE: AcceptFlags = AcceptFlags(0);
    const KNOWN: u32 = CLOSES | NONBLOCKING;
    pub fn never_waits(self) -> bool {
        self.0 & NONBLOCKING != 0
    }
    pub fn closes(self) -> CloseOnExec {
        CloseOnExec(self.0 & CLOSES != 0)
    }
}
impl OnlyHere for AcceptFlags {}
impl FromArg for AcceptFlags {
    fn from_arg(raw: u64) -> Option<AcceptFlags> {
        let raw = low_half(raw);
        (raw & !Self::KNOWN == 0 || wrong!(AnAcceptTakesAnyFlag)).then_some(AcceptFlags(raw))
    }
}
/// The third argument of socket(2), an `int`. What is no protocol of any family is EINVAL, and that comes before the question whether there is such a type
/// *(record of `tcp_arguments` for -1, and 6.12 was asked once for the highest one)*.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Protocol(u32);
impl Protocol {
    const ITS_OWN: u32 = 0;
    /// Any other is EPROTONOSUPPORT for a stream. 0 asks for the one that a type has of itself.
    pub fn is_for_a_stream(self) -> bool {
        const TCP: u32 = 6;
        matches!(self.0, Self::ITS_OWN | TCP)
    }
    /// The same for a pair of Unix sockets: it can also be called by its family's number *(record: `unix_pair`)*.
    pub fn is_for_a_pair(self) -> bool {
        const UNIX: u32 = 1;
        matches!(self.0, Self::ITS_OWN | UNIX) || wrong!(APairTakesAnyProtocol)
    }
}
impl OnlyHere for Protocol {}
impl FromArg for Protocol {
    fn from_arg(raw: u64) -> Option<Protocol> {
        const PROTOCOLS: u32 = 263;
        let raw = low_half(raw);
        (raw < PROTOCOLS || wrong!(AnyNumberIsAProtocol)).then_some(Protocol(raw))
    }
}

// ---- Addresses: ip(7) ----

record! {
    /// A port as it goes over a wire: the high byte comes first. 0 is none.
    ///
    /// Bare: `high` and `low` are the number's two halves.
    pub struct WirePort {
        high: u8,
        low: u8,
    }
}
impl WirePort {
    /// Bare: the number as people write it. `None` asks for any that is free.
    pub fn nr(self) -> Option<NonZeroU16> {
        let WirePort { high, low } = self;
        let (high, low) = if wrong!(APortIsAsTheCpuHasIt) {
            (low, high)
        } else {
            (high, low)
        };
        NonZeroU16::new(u16::from(high) << 8 | u16::from(low))
    }
}
/// Bare: the number as people write it.
impl From<Option<NonZeroU16>> for WirePort {
    fn from(nr: Option<NonZeroU16>) -> WirePort {
        let nr = nr.map_or(0, NonZeroU16::get);
        WirePort {
            high: (nr >> 8) as u8,
            low: (nr & 0xff) as u8,
        }
    }
}
record! {
    /// An address of IPv4, in the order in which people write it.
    pub struct WireIpv4([u8; 4]);
}
record! {
    /// `struct sockaddr_in` of ip(7), the address of a socket of IPv4. A program may have written anything.
    ///
    /// Bare: `family` is the program's own number, and `rest` says nothing.
    pub struct SockaddrIn {
        family: u16,
        port: WirePort,
        ip: WireIpv4,
        rest: [u8; 8],
    }
}
const _: () = {
    laid_out(size_of::<SockaddrIn>() == 16);
    laid_out(offset_of!(SockaddrIn, port) == 2);
    laid_out(offset_of!(SockaddrIn, ip) == 4);
};
record! {
    /// The address of a Unix socket that has no name: its family, and nothing else. unix(7).
    pub struct SockaddrUnnamed {
        family: u16,
    }
}
impl SockaddrUnnamed {
    pub const IT: SockaddrUnnamed = SockaddrUnnamed {
        family: SocketFamily::UNIX,
    };
}
/// One end of a stream as a program names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EndIpv4 {
    pub ip: Ipv4Addr,
    /// Bare: the number as people write it. `None` if the program leaves it to us, or there is none yet.
    pub port: Option<NonZeroU16>,
}
/// Whom a connect(2) names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Peer {
    At(EndIpv4),
    /// `AF_UNSPEC`: the socket is to forget its peer.
    Nobody,
}
/// The address is of another family: EAFNOSUPPORT.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AnotherFamily;
impl SockaddrIn {
    /// Bytes 9 to 16 are 0, whatever stood there: ip(7).
    #[expect(
        clippy::disallowed_methods,
        reason = "here an address becomes the bytes of a record"
    )]
    pub fn of(EndIpv4 { ip, port }: EndIpv4) -> SockaddrIn {
        SockaddrIn {
            family: SocketFamily::INET,
            port: port.into(),
            ip: WireIpv4(ip.octets()),
            rest: [0; 8],
        }
    }
    fn end(self) -> EndIpv4 {
        EndIpv4 {
            ip: Ipv4Addr::from(self.ip.0),
            port: self.port.nr(),
        }
    }
    /// For bind(2). An old program may leave the family at 0 if it means all addresses, and only then *(record of `tcp_arguments`)*.
    pub fn to_bind(self) -> Result<EndIpv4, AnotherFamily> {
        let end = self.end();
        let is_old = self.family == SocketFamily::UNSPEC
            && (end.ip.is_unspecified() || wrong!(NoFamilyIsIpv4));
        if self.family == SocketFamily::INET || is_old {
            Ok(end)
        } else {
            Err(AnotherFamily)
        }
    }
    /// For connect(2).
    pub fn to_connect(self) -> Result<Peer, AnotherFamily> {
        match self.family {
            SocketFamily::INET => Ok(Peer::At(self.end())),
            SocketFamily::UNSPEC => Ok(Peer::Nobody),
            _ => Err(AnotherFamily),
        }
    }
}
/// How long an address is that a program passes. More than any address has is EINVAL, and so is a negative one: Linux says that before it looks at the
/// address *(record of `tcp_arguments`)*.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AddressLen(u32);
impl AddressLen {
    /// `struct sockaddr_storage` of sockaddr(3type), in bytes.
    pub const MOST: usize = 128;
    /// So many bytes have to be there, also those behind the address. EFAULT if they aren't.
    ///
    /// Bare: a count of bytes.
    pub const fn bytes(self) -> usize {
        self.0 as usize
    }
    /// Whether it has room for an address of IPv4. If not, that is EINVAL, and it comes after EFAULT.
    pub fn is_enough(self) -> bool {
        self.bytes() >= size_of::<SockaddrIn>() || wrong!(HalfAnAddressIsEnough)
    }
}
impl OnlyHere for AddressLen {}
impl FromArg for AddressLen {
    fn from_arg(raw: u64) -> Option<AddressLen> {
        let len = low_half(raw);
        (len as usize <= Self::MOST || wrong!(AnAddressHasAnyLength)).then_some(AddressLen(len))
    }
}
record! {
    /// A length in the program's memory: how much room it has for an address or an option, and then how long that is. An `int`, though its type in C
    /// has no sign.
    pub struct RoomFor(u32);
}
impl RoomFor {
    /// Nobody's address came: a stream has said who is there long ago.
    pub const NO_ADDRESS: RoomFor = RoomFor(0);
    /// A value of an option says how much of it has come: getsockopt(2). An address says its whole length, also if only some of it fitted: accept(2).
    ///
    /// Bare: a count of bytes.
    pub fn so_many(bytes: usize) -> RoomFor {
        RoomFor(u32::try_from(bytes).unwrap_or(u32::MAX))
    }
    /// How many bytes of something so long fit. `None` if the room is negative, which is EINVAL.
    ///
    /// Bare: counts of bytes.
    pub fn of(self, len: usize) -> Option<usize> {
        let is_one = self.0.cast_signed() >= 0 || wrong!(LessThanNoRoomForAnAddress);
        is_one.then_some(len.min(self.0 as usize))
    }
}
/// Bare: a count of bytes that have come.
impl From<u32> for RoomFor {
    fn from(bytes: u32) -> RoomFor {
        RoomFor(bytes)
    }
}

// ---- listen(2) and shutdown(2) ----

/// How many connections may wait for an accept, as listen(2) gets it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Backlog(u32);
impl Backlog {
    /// What `/proc/sys/net/core/somaxconn` says: listen(2).
    pub const MOST: u32 = 4_096;
    /// Linux takes one more than it says *(record of `tcp_backlog`)*. A negative number is a large one.
    ///
    /// Bare: a count of connections.
    pub fn places(self) -> NonZeroU32 {
        let most = self.0.min(Self::MOST);
        if wrong!(AQueueIsAsLongAsItSays) {
            return NonZeroU32::new(most).unwrap_or(NonZeroU32::MIN);
        }
        NonZeroU32::MIN.saturating_add(most)
    }
}
impl OnlyHere for Backlog {}
impl FromAnyArg for Backlog {
    fn from_any_arg(raw: u64) -> Backlog {
        Backlog(low_half(raw))
    }
}
/// Which directions a shutdown(2) ends. Any other number is EINVAL, also for a socket that isn't connected *(record of `tcp_arguments`)*.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shutdown {
    Reading,
    Writing,
    Both,
}
impl Shutdown {
    pub fn ends_reading(self) -> bool {
        match self {
            Shutdown::Reading | Shutdown::Both => true,
            Shutdown::Writing => false,
        }
    }
    pub fn ends_writing(self) -> bool {
        match self {
            Shutdown::Writing | Shutdown::Both => true,
            Shutdown::Reading => false,
        }
    }
}
impl OnlyHere for Shutdown {}
impl FromArg for Shutdown {
    fn from_arg(raw: u64) -> Option<Shutdown> {
        match low_half(raw) {
            0 => Some(Shutdown::Reading),
            1 => Some(Shutdown::Writing),
            2 => Some(Shutdown::Both),
            _ => None,
        }
    }
}

// ---- send(2) and recv(2) ----

/// The flags of a message. Linux takes any bit, and for a stream it forgets those that it doesn't know *(record of `tcp_arguments`)*.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MessageFlags(u32);
impl MessageFlags {
    pub const NONE: MessageFlags = MessageFlags(0);
    const OOB: u32 = 1;
    const PEEK: u32 = 2;
    const TRUNC: u32 = 0x20;
    const DONTWAIT: u32 = 0x40;
    const WAITALL: u32 = 0x100;
    const ERRQUEUE: u32 = 0x2000;
    const NOSIGNAL: u32 = 0x4000;
    const CMSG_CLOEXEC: u32 = 0x4000_0000;
    /// `MSG_OOB`: urgent data. We have none.
    pub fn is_urgent(self) -> bool {
        self.0 & Self::OOB != 0
    }
    /// `MSG_PEEK`: the bytes stay there.
    pub fn only_looks(self) -> bool {
        self.0 & Self::PEEK != 0
    }
    /// `MSG_TRUNC`: the bytes go unseen: tcp(7).
    pub fn throws_away(self) -> bool {
        self.0 & Self::TRUNC != 0
    }
    /// `MSG_DONTWAIT`, for this call alone.
    pub fn never_waits(self) -> bool {
        self.0 & Self::DONTWAIT != 0
    }
    /// `MSG_WAITALL`: until all of it is there.
    pub fn wants_all(self) -> bool {
        self.0 & Self::WAITALL != 0
    }
    /// `MSG_ERRQUEUE`: errors, and never bytes. We have none.
    pub fn wants_errors(self) -> bool {
        self.0 & Self::ERRQUEUE != 0
    }
    /// `MSG_CMSG_CLOEXEC`: descriptors that come with a message close at an execve(2).
    pub fn closes(self) -> CloseOnExec {
        CloseOnExec(self.0 & Self::CMSG_CLOEXEC != 0)
    }
    /// `MSG_NOSIGNAL`: no SIGPIPE.
    pub fn has_no_signal(self) -> bool {
        self.0 & Self::NOSIGNAL != 0
    }
}
impl OnlyHere for MessageFlags {}
impl FromAnyArg for MessageFlags {
    fn from_any_arg(raw: u64) -> MessageFlags {
        MessageFlags(low_half(raw))
    }
}

// ---- sendmsg(2) and recvmsg(2) ----

record! {
    /// `struct msghdr`: where a message's bytes are, and what stands beside them. [`Word`]s are addresses and lengths, and a call reads them as if they
    /// had come in registers.
    ///
    /// Bare: `gap` and `last_gap` are nobody's.
    pub struct MessageHeader {
        pub name: Word,
        pub name_len: RoomFor,
        gap: u32,
        pub pieces: Word,
        pub count: Word,
        pub beside: Word,
        pub beside_len: Word,
        pub says: MessageSays,
        last_gap: u32,
    }
    /// `struct cmsghdr`, which is before each of the things beside a message's bytes: cmsg(3).
    ///
    /// What they mean is in [`what`](Self::what).
    ///
    /// Bare: `level` and `kind` are numbers of C.
    pub struct BesideHeader {
        len: Word,
        level: u32,
        kind: u32,
    }
}
record! {
    /// `msg_flags`: what a receiver hears about its message.
    pub struct MessageSays(u32);
}
/// Whether what stood beside the bytes of a message has all come.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CameBeside {
    All,
    /// There was no room for some of it.
    NotAll,
}
impl MessageHeader {
    /// So many bytes may stand beside a message that is sent. One more is ENOBUFS *(record: `unix_beside`)*. Whoever receives may have any room.
    pub const MOST_BESIDE: u64 = 131_071;
}
const _: () = laid_out(size_of::<MessageHeader>() == 56 && size_of::<BesideHeader>() == 16);
impl MessageSays {
    const CTRUNC: u32 = 8;
    /// `closes` is what the program has asked for, and it hears that again *(record: `unix_rights`)*.
    pub fn of(closes: CloseOnExec, came: CameBeside) -> MessageSays {
        let closes = if closes.0 {
            MessageFlags::CMSG_CLOEXEC
        } else {
            0
        };
        let cut = if came == CameBeside::NotAll && !wrong!(NobodyHearsOfLostFiles) {
            Self::CTRUNC
        } else {
            0
        };
        MessageSays(closes | cut)
    }
}
/// What stands beside the bytes of a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IsBeside {
    /// `SCM_RIGHTS`: so many descriptors.
    Files(
        /// Bare: a count.
        usize,
    ),
    /// Nobody has written it yet.
    Another,
}
impl BesideHeader {
    /// So many files go with one message at most, and one more is EINVAL *(record: `unix_rights`)*.
    pub const MOST_FILES: usize = 253;
    const SOCKET: u32 = 1;
    const RIGHTS: u32 = 1;
    /// For so many files.
    ///
    /// Bare: a count.
    pub fn of_files(many: usize) -> BesideHeader {
        let bytes = many.saturating_mul(size_of::<FdWord>());
        BesideHeader {
            len: Word(size_of::<BesideHeader>().saturating_add(bytes) as u64),
            level: Self::SOCKET,
            kind: Self::RIGHTS,
        }
    }
    /// How long it is without its header. `None` is EINVAL: it says less than its header has, or more than there is.
    ///
    /// Bare: counts of bytes.
    pub fn bytes(self, left: usize) -> Option<usize> {
        let len = usize::try_from(self.len.0).ok()?;
        len.checked_sub(size_of::<BesideHeader>())
            .filter(|bytes| *bytes <= left)
    }
    /// Bare: a count of bytes, from [`bytes`](Self::bytes).
    pub fn what(self, bytes: usize) -> IsBeside {
        if (self.level, self.kind) == (Self::SOCKET, Self::RIGHTS) {
            IsBeside::Files(bytes.checked_div(size_of::<FdWord>()).unwrap_or_default())
        } else {
            IsBeside::Another
        }
    }
    /// The next one begins at a multiple of 8.
    ///
    /// Bare: counts of bytes.
    pub fn with_its_gap(bytes: usize) -> usize {
        bytes.next_multiple_of(size_of::<Word>())
    }
}

// ---- setsockopt(2) and getsockopt(2) ----

/// To whom an option belongs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OptionLevel {
    /// `SOL_SOCKET`.
    Socket,
    /// `IPPROTO_TCP`.
    Stream,
    /// `IPPROTO_IP`. Nobody has written any of its options, and the answers are those of a level that there isn't.
    Address,
    /// Nobody here knows it. Setting one there is ENOPROTOOPT, and asking for one EOPNOTSUPP *(record of `tcp_arguments`)*.
    Another,
}
impl OnlyHere for OptionLevel {}
impl FromAnyArg for OptionLevel {
    fn from_any_arg(raw: u64) -> OptionLevel {
        match low_half(raw) {
            0 => OptionLevel::Address,
            1 => OptionLevel::Socket,
            6 => OptionLevel::Stream,
            _ => OptionLevel::Another,
        }
    }
}
/// The options of `IPPROTO_TCP` that we have: tcp(7). Any other number is ENOPROTOOPT.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamOption {
    /// `TCP_NODELAY`. No byte ever waits for others here.
    NoDelay,
}
impl OnlyHere for StreamOption {}
impl FromArg for StreamOption {
    fn from_arg(raw: u64) -> Option<StreamOption> {
        (low_half(raw) == 1).then_some(StreamOption::NoDelay)
    }
}
/// The options of `SOL_SOCKET` that we have: socket(7). Any other number is ENOPROTOOPT.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SocketOption {
    ReuseAddress,
    /// `SO_KEEPALIVE`. Nobody gets lost between two programs of one machine, so nobody asks.
    KeepAlive,
    Linger,
    /// `SO_RCVTIMEO` and `SO_SNDTIMEO`: a [`WaitLimit`].
    ReceiveLimit,
    SendLimit,
    /// These can only be asked for.
    Error,
    Kind,
    Listens,
    Protocol,
    Family,
}
impl OnlyHere for SocketOption {}
impl FromArg for SocketOption {
    fn from_arg(raw: u64) -> Option<SocketOption> {
        Some(match low_half(raw) {
            2 => SocketOption::ReuseAddress,
            3 => SocketOption::Kind,
            4 => SocketOption::Error,
            9 => SocketOption::KeepAlive,
            13 => SocketOption::Linger,
            20 => SocketOption::ReceiveLimit,
            21 => SocketOption::SendLimit,
            30 => SocketOption::Listens,
            38 => SocketOption::Protocol,
            39 => SocketOption::Family,
            _ => return None,
        })
    }
}
/// The options of `IPPROTO_IP` that we have: none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddressOption {}
impl OnlyHere for AddressOption {}
impl FromArg for AddressOption {
    fn from_arg(_: u64) -> Option<AddressOption> {
        None
    }
}
/// The number of an option of one level.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AnOption<T> {
    Ours(T),
    /// Linux may know it. It gives out its numbers one by one, so it won't come to 1000 for a long time.
    Unwritten,
    Nobodys,
}
impl<T> OnlyHere for AnOption<T> {}
impl<T: FromArg> FromAnyArg for AnOption<T> {
    fn from_any_arg(raw: u64) -> AnOption<T> {
        match T::from_arg(raw) {
            Some(option) => AnOption::Ours(option),
            None if (1..1000).contains(&low_half(raw)) => AnOption::Unwritten,
            None => AnOption::Nobodys,
        }
    }
}
/// How long the value is that a program passes to setsockopt(2).
///
/// *(Record of `tcp_arguments`:)* first comes whether it has room for a number, for every option alike. Then whether the number is there. Only then
/// whether a longer value is whole.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OptionLen(u32);
impl OptionLen {
    /// Whether all of `T` is there. What is behind it says nothing.
    pub const fn has<T>(self) -> bool {
        self.0 as usize >= size_of::<T>()
    }
}
impl OnlyHere for OptionLen {}
impl FromArg for OptionLen {
    fn from_arg(raw: u64) -> Option<OptionLen> {
        let len = low_half(raw);
        let is_one = len.cast_signed() >= 0 && OptionLen(len).has::<OptionNumber>();
        (is_one || wrong!(AnOptionHasAnyLength)).then_some(OptionLen(len))
    }
}
record! {
    /// The value of most options, an `int`.
    pub struct OptionNumber(u32);
}
impl OptionNumber {
    /// `SOCK_STREAM`, for `SO_TYPE`.
    pub const A_STREAM: OptionNumber = OptionNumber(1);
    /// `IPPROTO_TCP`, for `SO_PROTOCOL`.
    pub const TCP: OptionNumber = OptionNumber(6);
    /// Of a pair of Unix sockets, for `SO_PROTOCOL`.
    pub const NO_PROTOCOL: OptionNumber = OptionNumber(0);
    /// `AF_INET` and `AF_UNIX`, for `SO_DOMAIN`.
    pub const IPV4: OptionNumber = OptionNumber(SocketFamily::INET as u32);
    pub const UNIX: OptionNumber = OptionNumber(SocketFamily::UNIX as u32);
    /// Any number but 0 switches an option on.
    pub fn is_on(self) -> bool {
        self.0 != 0
    }
}
/// For `SO_ERROR`. 0 is none.
impl From<Option<Errno>> for OptionNumber {
    fn from(why: Option<Errno>) -> OptionNumber {
        OptionNumber(why.map_or(0, |why| why.code().into()))
    }
}
impl From<bool> for OptionNumber {
    fn from(is_on: bool) -> OptionNumber {
        OptionNumber(is_on.into())
    }
}
record! {
    /// `struct linger` of socket(7): what a close does with bytes that are still on their way.
    ///
    /// Bare: `is_on` and `seconds` are numbers of C. Only 0 means something else than any other number, because a close here never waits.
    pub struct Linger {
        is_on: u32,
        seconds: u32,
    }
}
const _: () = laid_out(size_of::<Linger>() == 8);
impl Linger {
    /// Of a new socket.
    pub const OFF: Linger = Linger {
        is_on: 0,
        seconds: 0,
    };
    /// What it is after a program has set this. If it's off, the seconds from before stay *(record of `tcp_arguments`)*.
    #[must_use]
    pub fn and_then(self, to: Linger) -> Linger {
        if to.is_on == 0 && !wrong!(ALingerThatIsOffHasSeconds) {
            return Linger { is_on: 0, ..self };
        }
        Linger {
            is_on: u32::from(to.is_on != 0),
            ..to
        }
    }
    /// The close breaks the connection off: on, and no time for it.
    pub fn breaks_off(self) -> bool {
        self.is_on != 0 && (self.seconds == 0 || wrong!(AnyLingerBreaksOff))
    }
}
/// How long a call of a socket may wait: `SO_RCVTIMEO` and `SO_SNDTIMEO` of socket(7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitLimit {
    /// There is no limit, as for a new socket. A program says so with nothing but zeros.
    ForEver,
    /// A program has said less than no time. Its calls are as with `O_NONBLOCK`.
    NotAtAll,
    Until(Duration),
}
impl WaitLimit {
    /// `None` if the microseconds are less than none or a whole second: EDOM. As many seconds as a program can say are no limit *(record:
    /// `tcp_time_limits`)*. Nobody has asked Linux where such a long time begins. Here it's what doesn't fit into 63 bits of nanoseconds, and no program
    /// waits for 292 years.
    pub fn new(asked: TimeVal) -> Option<WaitLimit> {
        const TOO_LONG: Duration = Duration::from_nanos(1 << 63);
        let has_no_second = asked.micros < 1_000_000 || wrong!(ALimitHasAnyMicroseconds);
        let micros = Some(asked.micros).filter(|_| has_no_second)?;
        let Ok(secs) = i64::try_from(asked.secs) else {
            return Some(if wrong!(LessThanNoTimeIsForEver) {
                WaitLimit::ForEver
            } else {
                WaitLimit::NotAtAll
            });
        };
        let secs = Duration::from_secs(secs.unsigned_abs());
        let all = secs.saturating_add(Duration::from_micros(micros));
        let is_one = all < TOO_LONG && (!all.is_zero() || wrong!(NoTimeIsALimit));
        Some(if is_one {
            WaitLimit::Until(all)
        } else {
            WaitLimit::ForEver
        })
    }
    /// 0 is no limit, and no time at all too. So a program can't ask which of them it is.
    pub fn shown(self) -> TimeVal {
        match self {
            WaitLimit::ForEver | WaitLimit::NotAtAll => Duration::ZERO,
            WaitLimit::Until(all) => all,
        }
        .into()
    }
}
