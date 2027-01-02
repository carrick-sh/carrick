//! What a program asks for with socket(2) and the calls that take a socket.
use carrick_linux_abi::{
    AcceptFlags, AddressLen, AnotherFamily, Backlog, CloseOnExec, EndIpv4, FromAnyArg, FromArg,
    Linger, MessageFlags, OptionLen, OptionLevel, OptionNumber, Peer, Protocol, RoomFor, Shutdown,
    SockaddrIn, SocketFamily, SocketKind, SocketOption, TimeVal, WaitLimit,
};
use carrick_wire::{Cursor, Record, Writer, bytes_of};
use core::{net::Ipv4Addr, num::NonZeroU16, time::Duration};

/// The type is in the lowest four bits, and `SOCK_NONBLOCK` and `SOCK_CLOEXEC` stand beside it.
#[test]
fn only_two_flags_stand_beside_a_type() {
    const NONBLOCK: u64 = 0o4_000;
    const CLOEXEC: u64 = 0o2_000_000;
    for (raw, is_one) in [
        (1, true),
        (2 | NONBLOCK, true),
        (1 | CLOEXEC | NONBLOCK, true),
        // Whether there is such a type comes later.
        (0, true),
        (15, true),
        // What is above says nothing.
        (1 << 32 | 1, true),
        (16, false),
        (1 | 0o10_000, false),
        (u32::MAX.into(), false),
    ] {
        assert_eq!(
            SocketKind::from_arg(raw).is_some(),
            is_one,
            "a type of {raw:#x}"
        );
    }
}
/// `SOCK_STREAM` is 1, and `SOCK_PACKET` is 10. The flags beside a type change nothing.
#[test]
fn there_are_so_many_types() {
    for raw in 0..=15 {
        for flags in [0, 0o2_004_000] {
            let kind = SocketKind::from_arg(raw | flags).expect("no other flag");
            assert_eq!(kind.is_one(), raw <= 10, "type {raw} with {flags:#o}");
        }
    }
}
/// `AF_UNIX` is 1, and 45 is the last one that Linux 6.12 can have. Only the lower half counts.
#[test]
fn a_family_has_a_small_number() {
    for (raw, can_be) in [
        (0, true),
        (1, true),
        (45, true),
        (46, false),
        (255, false),
        (1 << 32 | 1, true),
        (u64::MAX, false),
    ] {
        let family = SocketFamily::from_arg(raw);
        assert_eq!(family.is_some(), can_be, "family {raw:#x}");
    }
}
/// 0 is a type's own protocol, and 6 is TCP. 17 is UDP.
#[test]
fn a_protocol_is_for_a_stream_or_not() {
    for (raw, is) in [
        (0, Some(true)),
        (6, Some(true)),
        (1 << 32, Some(true)),
        (1, Some(false)),
        (17, Some(false)),
        (255, Some(false)),
        (262, Some(false)),
        (263, None),
        (u64::MAX, None),
    ] {
        let protocol = Protocol::from_arg(raw);
        assert_eq!(
            protocol.map(Protocol::is_for_a_stream),
            is,
            "protocol {raw:#x}"
        );
    }
}
/// The flags of a new socket are those of an accept.
#[test]
fn an_accept_takes_two_flags() {
    const NONBLOCK: u64 = 0o4_000;
    const CLOEXEC: u64 = 0o2_000_000;
    for (raw, waits, closes) in [
        (0, true, false),
        (NONBLOCK, false, false),
        (CLOEXEC, true, true),
        (1 << 32 | NONBLOCK | CLOEXEC, false, true),
    ] {
        let flags = AcceptFlags::from_arg(raw).expect("both are known");
        let of_a_socket = SocketKind::from_arg(raw | 1).expect("a stream").flags();
        assert_eq!(flags, of_a_socket);
        let has = (!flags.never_waits(), flags.closes());
        assert_eq!(has, (waits, CloseOnExec(closes)), "flags {raw:#o}");
    }
    for raw in [1, 2, 0o10_000, 1 << 31, u64::MAX] {
        let flags = AcceptFlags::from_arg(raw);
        assert!(flags.is_none(), "a flag of {raw:#x}");
    }
    assert_eq!(AcceptFlags::from_arg(0), Some(AcceptFlags::NONE));
}
#[test]
fn a_family_and_a_type_that_we_have() {
    for (raw, family) in [
        (2, SocketFamily::Ipv4),
        (1, SocketFamily::Unix),
        (10, SocketFamily::Another),
    ] {
        assert_eq!(SocketFamily::from_arg(raw), Some(family), "family {raw}");
    }
    for raw in 0..=10 {
        let kind = SocketKind::from_arg(raw).expect("no flag");
        assert_eq!(kind.is_a_stream(), raw == 1, "type {raw}");
    }
}

/// What a program has written there.
fn read<T: Record>(bytes: &[u8]) -> T {
    Cursor::new(bytes).take().expect("all of it")
}
/// As a program writes it: the family as its CPU has it, and then the port and the address with the high byte first.
fn address(family: u16, rest: [u8; 14]) -> SockaddrIn {
    let mut bytes = [0; 16];
    let mut to = Writer::new(&mut bytes);
    to.put(&family).expect("there is room");
    to.bytes(&rest).expect("there is room");
    read(&bytes)
}
const LOOPBACK: Ipv4Addr = Ipv4Addr::LOCALHOST;
fn end(ip: Ipv4Addr, port: u16) -> EndIpv4 {
    let port = NonZeroU16::new(port);
    EndIpv4 { ip, port }
}
/// ip(7): the port and the address come with the high byte first. What is behind them says nothing, and we write 0 there.
#[test]
fn an_address_lies_as_ip_says() {
    let rest = [0, 80, 127, 0, 0, 1, 9, 9, 9, 9, 9, 9, 9, 9];
    let it = address(2, rest);
    assert_eq!(it.to_bind(), Ok(end(LOOPBACK, 80)), "port 80 at 127.0.0.1");
    let rest = [0x12, 0x34, 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0];
    let ours = SockaddrIn::of(end(LOOPBACK, 0x1234));
    assert_eq!(bytes_of(&ours), bytes_of(&address(2, rest)));
    let none = SockaddrIn::of(end(LOOPBACK, 0));
    assert_eq!(none.to_bind(), Ok(end(LOOPBACK, 0)), "no port");
}
#[test]
fn a_family_may_be_missing_for_all_addresses() {
    let all = [0, 80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let one = [0, 80, 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0];
    let any = Ipv4Addr::UNSPECIFIED;
    assert_eq!(address(0, all).to_bind(), Ok(end(any, 80)));
    let bind = address(0, one).to_bind();
    assert_eq!(bind, Err(AnotherFamily), "127.0.0.1 without a family");
    for family in [1, 10, 0xffff] {
        for it in [all, one].map(|rest| address(family, rest)) {
            assert_eq!(it.to_bind(), Err(AnotherFamily), "family {family}");
            assert_eq!(it.to_connect(), Err(AnotherFamily), "family {family}");
        }
    }
    // At a connect it always means that the socket forgets its peer.
    assert_eq!(address(0, one).to_connect(), Ok(Peer::Nobody));
    let peer = Peer::At(end(LOOPBACK, 80));
    assert_eq!(address(2, one).to_connect(), Ok(peer));
}
#[test]
fn an_address_has_so_many_bytes() {
    for (raw, enough) in [
        (0, Some(false)),
        (15, Some(false)),
        (16, Some(true)),
        (17, Some(true)),
        (128, Some(true)),
        (1 << 32 | 16, Some(true)),
        (129, None),
        (0x7fff_ffff, None),
        (u64::MAX, None),
    ] {
        let len = AddressLen::from_arg(raw);
        assert_eq!(len.is_some(), enough.is_some(), "a length of {raw:#x}");
        if let Some(len) = len {
            assert_eq!(Some(len.is_enough()), enough, "{raw} bytes are an address");
            assert_eq!(len.bytes() as u64, raw & 0xff);
        }
    }
}
/// An address says its whole length, and an option how much has come.
#[test]
fn room_is_never_negative() {
    for (raw, fits) in [
        (0, Some(0)),
        (15, Some(15)),
        (16, Some(16)),
        (17, Some(16)),
        (0x7fff_ffff, Some(16)),
        (0x8000_0000, None),
        (u32::MAX, None),
    ] {
        assert_eq!(RoomFor::from(raw).of(16), fits, "room for {raw:#x}");
    }
    assert_eq!(RoomFor::so_many(size_of::<SockaddrIn>()), RoomFor::from(16));
}
#[test]
fn a_queue_has_room_for_one_more() {
    for (raw, places) in [
        (0, 1),
        (1, 2),
        (511, 512),
        (4_096, 4_097),
        (4_097, 4_097),
        (u64::MAX, 4_097),
        (1 << 32, 1),
    ] {
        let many = Backlog::from_any_arg(raw).places().get();
        assert_eq!(many, places, "a backlog of {raw:#x}");
    }
}
/// No mistake: each number has one meaning, and the next line of the table would be wrong.
#[test]
fn a_shutdown_ends_one_direction_or_both() {
    for (raw, ends) in [
        (0, Some([true, false])),
        (1, Some([false, true])),
        (2, Some([true, true])),
        (1 << 32, Some([true, false])),
        (3, None),
        (u64::MAX, None),
    ] {
        let it = Shutdown::from_arg(raw);
        let both = it.map(|it| [it.ends_reading(), it.ends_writing()]);
        assert_eq!(both, ends, "{raw:#x}");
    }
}
/// No mistake: this is the table of send(2) and recv(2), as their header has it. Nobody hears of a bit that isn't in it.
#[test]
fn each_flag_of_a_message_is_one_bit() {
    type Asks = fn(MessageFlags) -> bool;
    let all: [(u64, Asks); 7] = [
        (0x1, MessageFlags::is_urgent),
        (0x2, MessageFlags::only_looks),
        (0x20, MessageFlags::throws_away),
        (0x40, MessageFlags::never_waits),
        (0x100, MessageFlags::wants_all),
        (0x2000, MessageFlags::wants_errors),
        (0x4000, MessageFlags::has_no_signal),
    ];
    for bit in 0..64 {
        let flags = MessageFlags::from_any_arg(1 << bit);
        for (one, asks) in all {
            assert_eq!(asks(flags), one == 1 << bit, "bit {bit} beside {one:#x}");
        }
    }
    assert_eq!(MessageFlags::from_any_arg(0), MessageFlags::NONE);
}
/// No mistake: this is the table of socket(7), as its header has it.
#[test]
fn an_option_has_a_level_and_a_number() {
    for (raw, level) in [
        (1, OptionLevel::Socket),
        (1 << 32 | 1, OptionLevel::Socket),
        (0, OptionLevel::Address),
        (6, OptionLevel::Stream),
        (7, OptionLevel::Another),
        (u64::MAX, OptionLevel::Another),
    ] {
        assert_eq!(OptionLevel::from_any_arg(raw), level, "level {raw:#x}");
    }
    for (raw, option) in [
        (2, Some(SocketOption::ReuseAddress)),
        (3, Some(SocketOption::Kind)),
        (4, Some(SocketOption::Error)),
        (9, Some(SocketOption::KeepAlive)),
        (13, Some(SocketOption::Linger)),
        (30, Some(SocketOption::Listens)),
        (38, Some(SocketOption::Protocol)),
        (39, Some(SocketOption::Family)),
        (1 << 32 | 13, Some(SocketOption::Linger)),
        (0, None),
        (9_999, None),
        (u64::MAX, None),
    ] {
        assert_eq!(SocketOption::from_arg(raw), option, "option {raw:#x}");
    }
}
#[test]
fn an_option_is_a_number_at_least() {
    for (raw, has) in [
        (4, Some([true, false])),
        (7, Some([true, false])),
        (8, Some([true, true])),
        (0x7fff_ffff, Some([true, true])),
        (1 << 32 | 4, Some([true, false])),
        (0, None),
        (3, None),
        (0x8000_0000, None),
        (u64::MAX, None),
    ] {
        let len = OptionLen::from_arg(raw);
        let both = len.map(|len| [len.has::<OptionNumber>(), len.has::<Linger>()]);
        assert_eq!(both, has, "a value of {raw:#x} bytes");
    }
    for (bytes, is_on) in [([0; 4], false), ([0, 1, 0, 0], true), ([0xff; 4], true)] {
        let number = read::<OptionNumber>(&bytes);
        assert_eq!(number.is_on(), is_on, "{bytes:?}");
        assert!(OptionNumber::from(is_on).is_on() == is_on);
    }
}
fn linger(is_on: i32, seconds: i32) -> Linger {
    let mut bytes = [0; 8];
    let mut to = Writer::new(&mut bytes);
    for number in [is_on, seconds] {
        to.put(&number.cast_unsigned()).expect("there is room")
    }
    read(&bytes)
}
/// In the order of `tcp_arguments`, and with its answers.
#[test]
fn a_linger_keeps_its_seconds() {
    let mut now = Linger::OFF;
    for (set, is) in [
        ((1, 0), (1, 0)),
        ((5, 3), (1, 3)),
        ((-1, 1), (1, 1)),
        ((1, 3_600), (1, 3_600)),
        ((0, 9), (0, 3_600)),
    ] {
        now = now.and_then(linger(set.0, set.1));
        let off = if is.0 == 0 { "off" } else { "on" };
        assert_eq!(now, linger(is.0, is.1), "{off}, after {set:?}");
    }
}
/// With the answers of `tcp_time_limits`.
#[test]
fn a_limit_is_what_linux_makes_of_it() {
    const A_HUNDRED_YEARS: i64 = 100 * 365 * 86_400;
    let time = |secs: i64, micros: i64| {
        let mut bytes = [0; 16];
        let mut to = Writer::new(&mut bytes);
        for number in [secs, micros] {
            to.put(&number.cast_unsigned()).expect("there is room")
        }
        read::<TimeVal>(&bytes)
    };
    let until = |secs: i64, micros| {
        let secs = Duration::from_secs(secs.unsigned_abs());
        WaitLimit::Until(secs + Duration::from_micros(micros))
    };
    let (for_ever, not_at_all) = (WaitLimit::ForEver, WaitLimit::NotAtAll);
    for (what, asked, is, shown) in [
        (
            "two seconds and a half",
            (2, 500_000),
            until(2, 500_000),
            (2, 500_000),
        ),
        ("-1 second", (-1, 0), not_at_all, (0, 0)),
        ("-1 second and a half", (-1, 500_000), not_at_all, (0, 0)),
        ("as much as there is", (i64::MAX, 0), for_ever, (0, 0)),
        (
            "a hundred years",
            (A_HUNDRED_YEARS, 0),
            until(A_HUNDRED_YEARS, 0),
            (A_HUNDRED_YEARS, 0),
        ),
        ("no time", (0, 0), for_ever, (0, 0)),
    ] {
        let limit = WaitLimit::new(time(asked.0, asked.1));
        assert_eq!(limit, Some(is), "{what}");
        assert_eq!(is.shown(), time(shown.0, shown.1), "{what}, as it's shown");
    }
    for (what, asked) in [
        ("a million microseconds", (0, 1_000_000)),
        ("-1 microsecond", (1, -1)),
    ] {
        assert_eq!(WaitLimit::new(time(asked.0, asked.1)), None, "{what}");
    }
}
#[test]
fn only_no_time_breaks_off() {
    assert!(linger(1, 0).breaks_off());
    assert!(!linger(1, 3).breaks_off(), "it has 3 seconds");
    assert!(!Linger::OFF.breaks_off());
}
/// As a program passes an `int`.
#[cfg(target_os = "linux")]
fn arg(raw: i32) -> u64 {
    raw.cast_unsigned().into()
}
/// No mistake: the C library's headers say the same about each number and place, for this CPU.
#[cfg(target_os = "linux")]
#[test]
fn the_numbers_are_those_of_the_headers() {
    use carrick_linux_abi::{AddressOption, AnOption, StreamOption};
    use core::mem::{offset_of, size_of};
    use libc::{sockaddr_in, sockaddr_storage};
    assert_eq!(size_of::<SockaddrIn>(), size_of::<sockaddr_in>());
    assert_eq!(offset_of!(sockaddr_in, sin_port), 2);
    assert_eq!(offset_of!(sockaddr_in, sin_addr), 4);
    assert_eq!(size_of::<sockaddr_storage>(), 128);
    assert_eq!(size_of::<Linger>(), size_of::<libc::linger>());
    let flag = |raw: i32| MessageFlags::from_any_arg(arg(raw));
    assert!(flag(libc::MSG_OOB).is_urgent());
    assert!(flag(libc::MSG_PEEK).only_looks());
    assert!(flag(libc::MSG_TRUNC).throws_away());
    assert!(flag(libc::MSG_DONTWAIT).never_waits());
    assert!(flag(libc::MSG_WAITALL).wants_all());
    assert!(flag(libc::MSG_ERRQUEUE).wants_errors());
    assert!(flag(libc::MSG_NOSIGNAL).has_no_signal());
    for (raw, option) in [
        (libc::SO_REUSEADDR, SocketOption::ReuseAddress),
        (libc::SO_KEEPALIVE, SocketOption::KeepAlive),
        (libc::SO_TYPE, SocketOption::Kind),
        (libc::SO_ERROR, SocketOption::Error),
        (libc::SO_LINGER, SocketOption::Linger),
        (libc::SO_ACCEPTCONN, SocketOption::Listens),
        (libc::SO_PROTOCOL, SocketOption::Protocol),
        (libc::SO_DOMAIN, SocketOption::Family),
    ] {
        assert_eq!(SocketOption::from_arg(arg(raw)), Some(option));
    }
    let level = OptionLevel::from_any_arg(arg(libc::SOL_SOCKET));
    assert_eq!(level, OptionLevel::Socket);
    let level = OptionLevel::from_any_arg(arg(libc::IPPROTO_TCP));
    assert_eq!(level, OptionLevel::Stream);
    let level = OptionLevel::from_any_arg(arg(libc::IPPROTO_IP));
    assert_eq!(level, OptionLevel::Address);
    for (raw, option) in [
        (0, AnOption::Nobodys),
        (1, AnOption::Ours(StreamOption::NoDelay)),
        (2, AnOption::Unwritten),
        (999, AnOption::Unwritten),
        (1 << 32 | 999, AnOption::Unwritten),
        (1000, AnOption::Nobodys),
        (u64::MAX, AnOption::Nobodys),
    ] {
        assert_eq!(AnOption::from_any_arg(raw), option, "option {raw:#x}");
    }
    let option = AnOption::<AddressOption>::from_any_arg(arg(libc::IP_TOS));
    assert_eq!(option, AnOption::Unwritten);
    let option = StreamOption::from_arg(arg(libc::TCP_NODELAY));
    assert_eq!(option, Some(StreamOption::NoDelay));
    assert_eq!(StreamOption::from_arg(arg(libc::TCP_MAXSEG)), None);
    let family = SocketFamily::from_arg(arg(libc::AF_INET));
    assert_eq!(family, Some(SocketFamily::Ipv4));
    let kind = libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC;
    let kind = SocketKind::from_arg(arg(kind)).expect("the page has them");
    let flags = kind.flags();
    assert!(kind.is_a_stream() && flags.never_waits() && flags.closes().0);
    let tcp = Protocol::from_arg(arg(libc::IPPROTO_TCP));
    assert!(tcp.is_some_and(Protocol::is_for_a_stream));
    for (raw, how) in [
        (libc::SHUT_RD, Shutdown::Reading),
        (libc::SHUT_WR, Shutdown::Writing),
        (libc::SHUT_RDWR, Shutdown::Both),
    ] {
        assert_eq!(Shutdown::from_arg(arg(raw)), Some(how));
    }
}
/// Each family has its own protocols, and 0 is what a type has of itself.
#[test]
fn a_protocol_is_for_one_family() {
    let protocol = |raw| Protocol::from_arg(arg(raw)).expect("there is such a one");
    for raw in [0, libc::AF_UNIX] {
        assert!(protocol(raw).is_for_a_pair(), "{raw}")
    }
    let tcp = protocol(libc::IPPROTO_TCP);
    assert!(!tcp.is_for_a_pair(), "TCP is none of a pair's");
    assert!(!protocol(libc::AF_UNIX).is_for_a_stream())
}
