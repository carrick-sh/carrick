#![no_std]
#![no_main]

//! What Linux takes for an argument of its calls that move the bytes of a stream, and which of two mistakes it names: send(2), recv(2), shutdown(2), and
//! the error that a socket has kept, by getsockopt(2). `tcp_arguments` asks the same of the other calls.
//!
//! Nobody else is here, and nothing waits. Each question has a socket of its own, or one that no answer changes.

mod shared;
mod shared_tcp;
use shared::*;
use shared_tcp::*;

const MINUS_1: u64 = u64::MAX;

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

fn which_first() {
    title(b"which mistake comes first:");
    let pipe = Pipe::new().reader();
    for (words, fd) in [
        (&b"  no descriptor "[..], MINUS_1),
        (b"  no socket ", pipe.0),
    ] {
        title(words);
        say(b"    shutdown ", call(SHUTDOWN, [fd, 7]));
        say(b"    send ", call(SENDTO, [fd, NOWHERE, 1, MINUS_1]));
        say(b"    recv ", call(RECVFROM, [fd, NOWHERE, 1, MINUS_1]));
    }
    pipe.close()
}
fn errors() {
    title(b"SO_ERROR, by the length that it's given:");
    let one = Tcp::new(0);
    for len in [0, 1, 3, 4, 5, 8, 0x7fff_ffff, 0x8000_0000, u32::MAX] {
        say(b"  ", len.into());
        let (mut to, mut its) = ([OLD; 16], len);
        let args = [
            one.0,
            SOL_SOCKET,
            SO_ERROR,
            to.as_mut_ptr() as u64,
            &raw mut its as u64,
        ];
        say(b"    it says ", call(GETSOCKOPT, args));
        say(b"    the length is ", its.into());
        say(b"    bytes that came ", changed(&to))
    }
    one.close()
}

pub fn main(_: Start) {
    which_first();
    halves_and_flags();
    errors()
}
