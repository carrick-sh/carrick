#![no_std]
#![no_main]

//! What Linux takes for an argument of its calls for streams, and which of two mistakes it names. The man pages name the errors, and not their order,
//! nor how long an address or an option has to be.
//!
//! Nobody else is here, and nothing waits. Each question has a socket of its own, or one that no answer changes.

mod shared;
mod shared_tcp;
use shared::*;
use shared_tcp::*;

/// A descriptor, or the error.
fn or_0(answer: i64) -> i64 {
    if answer < 0 {
        return answer;
    }
    must(call(CLOSE, [answer as u64]));
    0
}
fn to_loopback(port: u16) -> Address {
    Address::new(LOOPBACK, port)
}
const MINUS_1: u64 = u64::MAX;
/// An open file that is no socket.
#[track_caller]
fn no_socket() -> Reader {
    Pipe::new().reader()
}

fn kinds() {
    title(b"socket, by its type and protocol:");
    /// Others depend on what this Linux was built with, or on who asks.
    const KINDS: [(u64, u64); 15] = [
        (1, 0),
        (1, 6),
        (1, 17),
        (1, 1),
        (1, 255),
        (1, MINUS_1),
        (1, HIGH),
        (0, 0),
        (0, MINUS_1),
        (4, 0),
        (4, 6),
        (5, 6),
        (6, 0),
        (11, 0),
        (2, 6),
    ];
    for (kind, protocol) in KINDS {
        say(b"  type ", kind as i64);
        say(b"    protocol ", protocol as i64);
        let answer = or_0(call(SOCKET, [INET, kind, protocol]));
        say(b"    it is ", answer)
    }
    title(b"an unknown flag beside a protocol that there isn't:");
    say(b"  it is ", call(SOCKET, [INET, 1 | 0o10_000, MINUS_1]));
}

/// More than any address has.
static MUCH: Memory<256> = Memory([0; 256]);
/// The address, and behind it what isn't 0.
#[repr(C)]
struct Long(Address, [u8; 240]);
const LENGTHS: [u64; 15] = [
    0,
    1,
    2,
    4,
    8,
    15,
    16,
    17,
    64,
    128,
    129,
    0x7fff_ffff,
    0x8000_0000,
    MINUS_1,
    HIGH | 16,
];
fn lengths() {
    let listener = Tcp::listens(64);
    let at = Long(listener.address(), [0xa5; 240]);
    let free = Long(to_loopback(0), [0xa5; 240]);
    title(b"how long an address is:");
    for len in LENGTHS {
        say(b"  ", len as i64);
        let one = Tcp::new(0);
        say(
            b"    bind ",
            call(BIND, [one.0, &raw const free as u64, len]),
        );
        say(
            b"    bind, from nowhere ",
            call(BIND, [one.0, NOWHERE, len]),
        );
        one.close();
        let one = Tcp::new(0);
        say(
            b"    connect, from nowhere ",
            call(CONNECT, [one.0, NOWHERE, len]),
        );
        say(
            b"    connect ",
            call(CONNECT, [one.0, &raw const at as u64, len]),
        );
        one.close()
    }
    listener.close();
    title(b"which mistake comes first:");
    let pipe = no_socket();
    for (words, fd) in [
        (&b"  no descriptor "[..], MINUS_1),
        (b"  no socket ", pipe.0),
    ] {
        title(words);
        say(b"    bind ", call(BIND, [fd, NOWHERE, MINUS_1]));
        say(b"    connect ", call(CONNECT, [fd, NOWHERE, MINUS_1]));
        say(b"    listen ", call(LISTEN, [fd, 1]));
        say(b"    accept4 ", call(ACCEPT4, [fd, 0, 0, 1]));
        say(b"    getsockname ", call(GETSOCKNAME, [fd, 0, 0]));
        say(b"    getpeername ", call(GETPEERNAME, [fd, 0, 0]));
        say(b"    shutdown ", call(SHUTDOWN, [fd, 7]));
        say(
            b"    setsockopt ",
            call(SETSOCKOPT, [fd, 99, 99, NOWHERE, MINUS_1]),
        );
        say(
            b"    getsockopt ",
            call(GETSOCKOPT, [fd, 99, 99, NOWHERE, NOWHERE]),
        );
        say(b"    send ", call(SENDTO, [fd, NOWHERE, 1, MINUS_1]));
        say(b"    recv ", call(RECVFROM, [fd, NOWHERE, 1, MINUS_1]));
    }
    pipe.close()
}

fn families() {
    title(b"bind, by family and address:");
    #[repr(C)]
    struct Of(u16, [u8; 2], [u8; 4], [u8; 8]);
    for (family, at) in [
        (0, [0, 0, 0, 0]),
        (0, LOOPBACK),
        (1, LOOPBACK),
        (10, LOOPBACK),
        (0xffff, LOOPBACK),
        (2, [8, 8, 8, 8]),
        (2, [224, 0, 0, 1]),
        (2, [255, 255, 255, 255]),
    ] {
        let to = Of(family, [0; 2], at, [7; 8]);
        say(b"  family ", family.into());
        say(
            b"    address ",
            u32::from_ne_bytes([at[3], at[2], at[1], at[0]]).into(),
        );
        let one = Tcp::new(0);
        say(b"    bind ", call(BIND, [one.0, &raw const to as u64, 16]));
        one.close();
        if matches!(family, 1 | 10 | 0xffff) {
            let one = Tcp::new(0);
            say(
                b"    connect ",
                call(CONNECT, [one.0, &raw const to as u64, 16]),
            );
            say(b"    poll ", one.signs());
            one.close()
        }
    }
    let one = Tcp::new(0);
    must(one.bind(to_loopback(0)));
    say(b"  a second bind ", one.bind(to_loopback(0)));
    say(b"  the same with a family that is wrong ", {
        let to = Of(1, [0; 2], LOOPBACK, [0; 8]);
        call(BIND, [one.0, &raw const to as u64, 16])
    });
    say(
        b"  and with an address of somebody else ",
        one.bind(Address::new([8; 4], 0)),
    );
    one.close();
    title(b"connect to port 0, and to no address:");
    let one = Tcp::new(0);
    say(b"  port 0 ", one.connect(to_loopback(0)));
    one.close();
    let listener = Tcp::listens(1);
    let one = Tcp::new(0);
    let port = listener.address().port();
    say(b"  0.0.0.0 ", one.connect(Address::new(SOMEWHERE, port)));
    let mut other = Address::new(SOMEWHERE, 0);
    let mut len = 16u32;
    let to = [one.0, &raw mut other as u64, &raw mut len as u64];
    must(call(GETPEERNAME, to));
    say(
        b"  the other one is 127.0.0.1 ",
        (other.at == LOOPBACK).into(),
    );
    one.close();
    listener.close()
}

fn listens() {
    title(b"listen, and how many:");
    for many in [0, 1, MINUS_1, 0x7fff_ffff, 0x8000_0000, HIGH] {
        let one = Tcp::new(0);
        say(b"  ", many as i64);
        say(b"    listen ", call(LISTEN, [one.0, many]));
        say(b"    it has a port ", (one.address().port() != 0).into());
        say(
            b"    a client ",
            or_error(Tcp::new(NONBLOCKING), one.address()),
        );
        one.close()
    }
    title(b"listen where it can't:");
    let [client, server] = Tcp::pair();
    say(b"  a client ", call(LISTEN, [client.0, 1]));
    say(b"  a server ", call(LISTEN, [server.0, 1]));
    server.close();
    client.waits_for(RDHUP);
    say(
        b"  and once the other one has closed ",
        call(LISTEN, [client.0, 1]),
    );
    client.close();
    title(b"accept4:");
    let one = Tcp::new(NONBLOCKING);
    say(b"  nobody listens ", call(ACCEPT4, [one.0]));
    say(b"  with an unknown flag ", call(ACCEPT4, [one.0, 0, 0, 1]));
    one.listen(1);
    say(b"  nobody has come ", call(ACCEPT4, [one.0]));
    say(b"  with an unknown flag ", call(ACCEPT4, [one.0, 0, 0, 1]));
    say(
        b"  and nowhere for the address ",
        call(ACCEPT4, [one.0, NOWHERE, NOWHERE]),
    );
    one.close()
}
fn or_error(client: Tcp, to: Address) -> i64 {
    let answer = client.connect(to);
    if answer == IN_PROGRESS {
        client.waits_for(OUT)
    }
    client.close();
    if answer == IN_PROGRESS { 0 } else { answer }
}

fn names() {
    title(b"getsockname, by the length that it's given:");
    let one = Tcp::new(0);
    must(one.bind(to_loopback(0)));
    for len in [0, 1, 2, 8, 15, 16, 17, 0x7fff_ffff, 0x8000_0000, u32::MAX] {
        let (mut to, mut its) = ([OLD; 32], len);
        let args = [one.0, to.as_mut_ptr() as u64, &raw mut its as u64];
        say(b"  ", len.into());
        say(b"    it says ", call(GETSOCKNAME, args));
        say(b"    the length is ", its.into());
        if its == 16 && len >= 4 {
            // The port is another one each time, and may look like what was there.
            to[2..4].fill(0)
        }
        say(b"    bytes that came ", changed(&to))
    }
    let mut len = 16u32;
    say(
        b"  nowhere for the address ",
        call(GETSOCKNAME, [one.0, NOWHERE, &raw mut len as u64]),
    );
    say(b"    the length is ", len.into());
    len = 0;
    say(
        b"  the same, and none is wanted ",
        call(GETSOCKNAME, [one.0, NOWHERE, &raw mut len as u64]),
    );
    say(b"    the length is ", len.into());
    let mut to = [OLD; 32];
    say(
        b"  nowhere for the length ",
        call(GETSOCKNAME, [one.0, to.as_mut_ptr() as u64, NOWHERE]),
    );
    say(b"    bytes that came ", changed(&to));
    say(
        b"  nobody is at the other end, and nowhere for its address ",
        call(GETPEERNAME, [one.0, NOWHERE, NOWHERE]),
    );
    one.close()
}

const LINGER_LENGTHS: [u64; 8] = [0, 4, 7, 8, 9, 0x7fff_ffff, 0x8000_0000, MINUS_1];
fn options() {
    title(b"setsockopt, by the length of a number:");
    for len in [
        0,
        1,
        3,
        4,
        5,
        8,
        0x7fff_ffff,
        0x8000_0000,
        MINUS_1,
        HIGH | 4,
    ] {
        let one = Tcp::new(0);
        let on = [1u32, 0];
        let it = |at| call(SETSOCKOPT, [one.0, SOL_SOCKET, SO_REUSEADDR, at, len]);
        say(b"  ", len as i64);
        say(b"    from nowhere ", it(NOWHERE));
        say(b"    it says ", it(&raw const on as u64));
        say(b"    it is on ", one.option(SOL_SOCKET, SO_REUSEADDR));
        one.close()
    }
    let one = Tcp::new(0);
    title(b"what it makes of a number:");
    for to in [2, -1, 256, 0] {
        say(b"  ", to.into());
        say(b"    SO_REUSEADDR ", one.sets(SOL_SOCKET, SO_REUSEADDR, to));
        say(b"    it is ", one.option(SOL_SOCKET, SO_REUSEADDR))
    }
    title(b"what nobody can set:");
    const SO_TYPE: u64 = 3;
    const SO_ACCEPTCONN: u64 = 30;
    for option in [SO_TYPE, SO_ERROR, SO_ACCEPTCONN, 38, 39, 9_999, MINUS_1] {
        say(b"  option ", option as i64);
        say(b"    with 4 bytes ", one.sets(SOL_SOCKET, option, 1));
        let none = [one.0, SOL_SOCKET, option, NOWHERE, 0];
        say(b"    with none ", call(SETSOCKOPT, none));
    }
    for level in [MINUS_1, 7, 99, 255] {
        say(b"  level ", level as i64);
        say(b"    set ", one.sets(level, 1, 1));
        say(
            b"    set from nowhere ",
            call(SETSOCKOPT, [one.0, level, 1, NOWHERE, 4]),
        );
        let (mut it, mut len) = (0u32, 4u32);
        let to = [&raw mut it as u64, &raw mut len as u64];
        say(
            b"    get ",
            call(GETSOCKOPT, [one.0, level, 1, to[0], to[1]]),
        )
    }
    title(b"SO_LINGER, by its length:");
    for len in LINGER_LENGTHS {
        say(b"  ", len as i64);
        let linger = [1i32, 7, 0];
        let it = |at| call(SETSOCKOPT, [one.0, SOL_SOCKET, SO_LINGER, at, len]);
        say(b"    from nowhere ", it(NOWHERE));
        say(b"    it says ", it(&raw const linger as u64));
        says_linger(one);
        must(call(
            SETSOCKOPT,
            [one.0, SOL_SOCKET, SO_LINGER, MUCH.0.as_ptr() as u64, 8],
        ));
    }
    title(b"SO_LINGER, by its numbers:");
    for linger in [[1, 0], [5, 3], [-1, 1], [1, 3_600], [0, 9]] {
        say(b"  on ", linger[0].into());
        say(b"  seconds ", linger[1].into());
        say(
            b"    it says ",
            call(
                SETSOCKOPT,
                [one.0, SOL_SOCKET, SO_LINGER, &raw const linger as u64, 8],
            ),
        );
        says_linger(one)
    }
    title(b"getsockopt, by the length that it's given:");
    must(one.sets(SOL_SOCKET, SO_REUSEADDR, 1));
    for len in [0, 1, 3, 4, 5, 8, 0x7fff_ffff, 0x8000_0000, u32::MAX] {
        say(b"  ", len.into());
        for (words, option) in [
            (&b"    SO_REUSEADDR "[..], SO_REUSEADDR),
            (b"    SO_LINGER ", SO_LINGER),
            (b"    SO_ERROR ", SO_ERROR),
            (b"    one that there isn't ", 9_999),
        ] {
            let (mut to, mut its) = ([OLD; 16], len);
            let args = [
                one.0,
                SOL_SOCKET,
                option,
                to.as_mut_ptr() as u64,
                &raw mut its as u64,
            ];
            say(words, call(GETSOCKOPT, args));
            say(b"      the length is ", its.into());
            say(b"      bytes that came ", changed(&to))
        }
    }
    let (mut it, mut len) = (0u32, 4u32);
    let [it, its] = [&raw mut it as u64, &raw mut len as u64];
    say(
        b"  nowhere for the number ",
        call(GETSOCKOPT, [one.0, SOL_SOCKET, SO_TYPE, NOWHERE, its]),
    );
    say(
        b"  nowhere for the length ",
        call(GETSOCKOPT, [one.0, SOL_SOCKET, SO_TYPE, it, NOWHERE]),
    );
    one.close()
}
#[track_caller]
fn says_linger(one: Tcp) {
    let (mut linger, mut len) = ([0i32; 2], 8u32);
    let to = [&raw mut linger as u64, &raw mut len as u64];
    must(call(
        GETSOCKOPT,
        [one.0, SOL_SOCKET, SO_LINGER, to[0], to[1]],
    ));
    say(b"    it is on ", linger[0].into());
    say(b"    with seconds ", linger[1].into())
}

fn halves_and_flags() {
    title(b"shutdown, by its number:");
    for how in [0, 1, 2, 3, MINUS_1, HIGH] {
        say(b"  ", how as i64);
        let one = Tcp::new(0);
        say(b"    a new one ", call(SHUTDOWN, [one.0, how]));
        one.close();
        let [client, server] = Tcp::pair();
        say(b"    a client ", call(SHUTDOWN, [client.0, how]));
        client.close();
        server.close()
    }
    title(b"send and recv with one flag, 5 bytes each:");
    let [client, server] = Tcp::pair();
    let mut to = [0u8; 64];
    for bit in 0..32 {
        // Urgent data, what is to come more, a connect with the first bytes, and no copy: each changes what comes, or asks for more than a flag.
        if matches!(bit, 0 | 15 | 26 | 29) {
            continue;
        }
        let flag = 1u64 << bit;
        say(b"  flag ", flag as i64);
        let from = b"hello".as_ptr() as u64;
        let sent = call(
            SENDTO,
            [client.0, from, 5, flag | MSG_NOSIGNAL | MSG_DONTWAIT],
        );
        say(b"    send ", sent);
        if sent != 5 {
            must(client.sends(b"hello"));
        }
        server.has_come(5);
        let at = to.as_mut_ptr() as u64;
        say(
            b"    recv ",
            call(RECVFROM, [server.0, at, 5, flag | MSG_DONTWAIT]),
        );
        say(b"    and what is left ", server.takes())
    }
    title(b"send and recv where nobody is at the other end:");
    let one = Tcp::new(0);
    let at = to.as_mut_ptr() as u64;
    for len in [0, 1] {
        say(b"  send ", call(SENDTO, [one.0, at, len, MSG_NOSIGNAL]));
        say(
            b"  send, from nowhere ",
            call(SENDTO, [one.0, NOWHERE, len, MSG_NOSIGNAL]),
        );
        say(b"  recv ", call(RECVFROM, [one.0, at, len]));
        say(
            b"  recv, to nowhere ",
            call(RECVFROM, [one.0, NOWHERE, len]),
        );
        say(b"  read ", call(READ, [one.0, at, len]))
    }
    one.listen(1);
    say(
        b"  a listener: send ",
        call(SENDTO, [one.0, at, 1, MSG_NOSIGNAL]),
    );
    say(b"  a listener: recv ", call(RECVFROM, [one.0, at, 1]));
    one.close();
    title(b"send to an address, and recv with a place for one:");
    let other = server.address();
    let with = |it: Tcp, at: u64, len: u64| {
        let args = [
            it.0,
            b"x".as_ptr() as u64,
            1,
            MSG_NOSIGNAL | MSG_DONTWAIT,
            at,
            len,
        ];
        call(SENDTO, args)
    };
    say(
        b"  the right one ",
        with(client, &raw const other as u64, 16),
    );
    say(b"  from nowhere ", with(client, NOWHERE, 16));
    say(
        b"  a length of -1 ",
        with(client, &raw const other as u64, MINUS_1),
    );
    say(b"  a length of 0 ", with(client, NOWHERE, 0));
    let one = Tcp::new(0);
    say(
        b"  before a connect ",
        with(one, &raw const other as u64, 16),
    );
    one.close();
    must(client.sends(b"more"));
    server.waits_for(IN);
    let (mut from, mut len) = ([OLD; 32], 32u32);
    let args = [
        server.0,
        at,
        64,
        MSG_DONTWAIT,
        from.as_mut_ptr() as u64,
        &raw mut len as u64,
    ];
    say(b"  recv gets some ", (call(RECVFROM, args) > 0).into());
    say(b"    the length is ", len.into());
    say(b"    bytes that came ", changed(&from));
    must(client.sends(b"more"));
    server.waits_for(IN);
    let args = [
        server.0,
        at,
        64,
        MSG_DONTWAIT,
        from.as_mut_ptr() as u64,
        NOWHERE,
    ];
    say(b"  nowhere for the length ", call(RECVFROM, args));
    say(b"    and then ", server.takes());
    client.close();
    server.close()
}

pub fn main(_: Start) {
    kinds();
    lengths();
    families();
    listens();
    names();
    options();
    halves_and_flags()
}
