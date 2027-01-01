#![no_std]
#![no_main]

//! Two ends of a connection over loopback talk to each other: tcp(7). Who they are for each other, what an accepted one has from its listener, how
//! bytes come in other pieces than they were sent, and how a program that waits gets all of them.

mod shared;
mod shared_tcp;
use shared::*;
use shared_tcp::*;

const ACCEPT: u64 = number(43, 202);
const READV: u64 = number(19, 65);
const WRITEV: u64 = number(20, 66);
const TCP: u64 = 6;
const TCP_NODELAY: u64 = 1;
const SO_KEEPALIVE: u64 = 9;
const SO_TYPE: u64 = 3;
const SO_DOMAIN: u64 = 39;
const SO_PROTOCOL: u64 = 38;
const SO_ACCEPTCONN: u64 = 30;
const GET_DESCRIPTOR_FLAGS: u64 = 1;
const CLOSE_ON_EXEC: u64 = 0o2_000_000;
const MSG_PEEK: u64 = 2;
const MSG_WAITALL: u64 = 0x100;
const MSG_TRUNC: u64 = 0x20;

fn who_they_are() {
    title(b"who they are:");
    let listener = Tcp::listens(4);
    let client = Tcp::new(0);
    must(client.connect(listener.address()));
    let (mut from, mut len) = (Address::new(SOMEWHERE, 0), 16u32);
    let to = [listener.0, &raw mut from as u64, &raw mut len as u64, 0];
    let server = Tcp(must(call(ACCEPT4, to)));
    say(
        b"  accept tells the client ",
        (from == client.address()).into(),
    );
    say(b"  in so many bytes ", len.into());
    say(b"  the server is where the listener is ", {
        (server.address() == listener.address()).into()
    });
    let asks = |it: Tcp, len: &mut u32| {
        let mut at = [OLD; 32];
        let answer = call(
            GETPEERNAME,
            [it.0, at.as_mut_ptr() as u64, &raw mut *len as u64],
        );
        (answer, changed(&at))
    };
    for (words, given) in [
        (
            &b"  the other one's address, with room for 16 bytes "[..],
            16,
        ),
        (b"  for 32 ", 32),
        (b"  for 5 ", 5),
        (b"  for none ", 0),
        (b"  for -1 ", u32::MAX),
    ] {
        let mut len = given;
        let (answer, _) = asks(client, &mut len);
        say(words, answer);
        say(b"    its length ", (len as i32).into())
    }
    say(b"  nothing is mapped there ", {
        call(GETPEERNAME, [client.0, NOWHERE, &raw mut len as u64])
    });
    let nobody = Tcp::new(0);
    let (answer, _) = asks(nobody, &mut 16);
    say(b"  a new socket's other one ", answer);
    let (answer, _) = asks(listener, &mut 16);
    say(b"  a listener's ", answer);
    for it in [listener, client, server, nobody] {
        it.close()
    }
}
/// What `accept` gives, if it can't say who has come.
fn no_place_for_its_address() {
    title(b"an accept that can't write the address:");
    let listener = Tcp::listens(4);
    must(call(FCNTL, [listener.0, SET_FLAGS, NONBLOCKING]));
    let client = Tcp::gets_in(listener.address());
    listener.waits_for(IN);
    let mut len = 16u32;
    let next = must(call(DUP, [listener.0]));
    must(call(CLOSE, [next]));
    let to = [listener.0, NOWHERE, &raw mut len as u64, NONBLOCKING];
    say(b"  accept ", call(ACCEPT4, to));
    client.waits_for(RDHUP);
    say(b"  poll at the client ", client.signs());
    say(b"  poll at the listener ", listener.signs());
    say(
        b"  another accept ",
        call(ACCEPT4, [listener.0, 0, 0, NONBLOCKING]),
    );
    let after = must(call(DUP, [listener.0]));
    say(b"  a descriptor is lost ", (next != after).into());
    must(call(CLOSE, [after]));
    client.close();
    let client = Tcp::gets_in(listener.address());
    listener.waits_for(IN);
    title(b"a length of -1:");
    let (mut from, mut len) = (Address::new(SOMEWHERE, 0), u32::MAX);
    let to = [
        listener.0,
        &raw mut from as u64,
        &raw mut len as u64,
        NONBLOCKING,
    ];
    say(b"  accept ", call(ACCEPT4, to));
    client.waits_for(RDHUP);
    say(b"  poll at the client ", client.signs());
    client.close();
    listener.close()
}
fn what_it_has_from_its_listener() {
    title(b"what an accepted one has from its listener:");
    let listener = Tcp::listens(4);
    let flags = |it: Tcp| must(call(FCNTL, [it.0, GET_FLAGS])) as i64;
    let closes = |it: Tcp| must(call(FCNTL, [it.0, GET_DESCRIPTOR_FLAGS])) as i64;
    must(call(FCNTL, [listener.0, SET_FLAGS, NONBLOCKING]));
    must(listener.sets(SOL_SOCKET, SO_KEEPALIVE, 1));
    must(listener.sets(SOL_SOCKET, SO_REUSEADDR, 1));
    must(listener.sets(TCP, TCP_NODELAY, 1));
    listener.breaks_off();
    say(b"  the listener's flags ", flags(listener));
    for (words, which, asked) in [
        (&b"  accept:"[..], ACCEPT, 0),
        (b"  accept4 with nothing:", ACCEPT4, 0),
        (
            b"  accept4 with both:",
            ACCEPT4,
            NONBLOCKING | CLOSE_ON_EXEC,
        ),
    ] {
        title(words);
        let client = Tcp::gets_in(listener.address());
        listener.waits_for(IN);
        let server = Tcp(must(call(which, [listener.0, 0, 0, asked])));
        say(b"    its flags ", flags(server));
        say(b"    closes at an exec ", closes(server));
        say(
            b"    SO_KEEPALIVE ",
            server.option(SOL_SOCKET, SO_KEEPALIVE),
        );
        say(
            b"    SO_REUSEADDR ",
            server.option(SOL_SOCKET, SO_REUSEADDR),
        );
        say(b"    TCP_NODELAY ", server.option(TCP, TCP_NODELAY));
        say(
            b"    SO_ACCEPTCONN ",
            server.option(SOL_SOCKET, SO_ACCEPTCONN),
        );
        server.close();
        client.waits_for(RDHUP);
        say(b"    it breaks off ", client.signs());
        client.close()
    }
    title(b"  what they say about themselves:");
    say(
        b"    SO_ACCEPTCONN ",
        listener.option(SOL_SOCKET, SO_ACCEPTCONN),
    );
    say(b"    SO_TYPE ", listener.option(SOL_SOCKET, SO_TYPE));
    say(b"    SO_DOMAIN ", listener.option(SOL_SOCKET, SO_DOMAIN));
    say(
        b"    SO_PROTOCOL ",
        listener.option(SOL_SOCKET, SO_PROTOCOL),
    );
    listener.close()
}
fn in_pieces() {
    title(b"bytes come in other pieces than they were sent:");
    let [one, other] = Tcp::pair();
    for piece in [&b"abc"[..], b"defg", b"hi"] {
        say(b"  sent ", one.sends(piece))
    }
    other.has_come(9);
    let mut at = [OLD; 32];
    let mut takes = |len: u64, flags: u64| {
        let to = [other.0, at.as_mut_ptr() as u64, len, flags | MSG_DONTWAIT];
        let answer = call(RECVFROM, to);
        say(b"    it begins with ", at[0].into());
        answer
    };
    say(b"  looks at 20 ", takes(20, MSG_PEEK));
    say(b"  takes 2 ", takes(2, 0));
    say(b"  looks at 1 ", takes(1, MSG_PEEK));
    say(b"  takes none ", takes(0, 0));
    say(b"  takes 20 ", takes(20, 0));
    say(b"  and then ", takes(20, 0));
    say(b"  looks at what isn't there ", takes(20, MSG_PEEK));
    say(b"  sends none ", one.sends(b""));
    say(b"  nothing comes of that ", other.signs());
    title(b"  read and write, and several places at once:");
    let part = |bytes: &[u8]| [bytes.as_ptr() as u64, bytes.len() as u64];
    let from = [part(b"over"), part(b""), part(b" here")];
    say(
        b"    writev ",
        call(WRITEV, [one.0, from.as_ptr() as u64, 3]),
    );
    other.has_come(9);
    let (mut first, mut second) = ([OLD; 4], [OLD; 16]);
    let to = [
        [first.as_mut_ptr() as u64, 4],
        [second.as_mut_ptr() as u64, 16],
    ];
    say(b"    readv ", call(READV, [other.0, to.as_ptr() as u64, 2]));
    say(b"    the same ", {
        (first == *b"over" && second[..5] == *b" here").into()
    });
    say(
        b"    write ",
        call(WRITE, [other.0, b"back".as_ptr() as u64, 4]),
    );
    one.has_come(4);
    say(
        b"    read ",
        call(READ, [one.0, first.as_mut_ptr() as u64, 4]),
    );
    say(b"    the same ", (first == *b"back").into());
    title(b"  places that aren't there:");
    say(
        b"    send ",
        call(SENDTO, [one.0, NOWHERE, 4, MSG_DONTWAIT]),
    );
    say(b"    sent ", one.sends(b"kept"));
    other.has_come(4);
    say(
        b"    receive ",
        call(RECVFROM, [other.0, NOWHERE, 4, MSG_DONTWAIT]),
    );
    say(b"    they are still there ", other.takes());
    title(b"  bytes that go unseen:");
    say(b"    sent ", one.sends(b"unseen"));
    other.has_come(6);
    let of = [
        other.0,
        first.as_mut_ptr() as u64,
        4,
        MSG_TRUNC | MSG_DONTWAIT,
    ];
    first = [OLD; 4];
    say(b"    received ", call(RECVFROM, of));
    say(b"    written ", changed(core::hint::black_box(&first)));
    say(b"    left ", other.takes());
    one.close();
    other.close()
}
/// Both sides wait in their calls: more bytes than any connection holds at a time, there and back.
fn a_lot() {
    title(b"more than fits, there and back:");
    const PIECE: usize = 16_384;
    const PIECES: u64 = 1_024;
    let [here, there] = Tcp::pair();
    let child = fork();
    if child == 0 {
        here.close();
        let mut bytes = [0u8; PIECE];
        loop {
            let got = must(call(
                READ,
                [there.0, bytes.as_mut_ptr() as u64, PIECE as u64],
            ));
            if got == 0 {
                break;
            }
            let mut from = 0;
            while from < got {
                let rest = [there.0, bytes.as_ptr() as u64 + from, got - from];
                from += must(call(WRITE, rest))
            }
        }
        must(call(SHUTDOWN, [there.0, SHUT_WR]));
        exit(0)
    }
    there.close();
    let writer = fork();
    if writer == 0 {
        for piece in 0..PIECES {
            let bytes = [piece as u8 ^ 0x5a; PIECE];
            let from = [here.0, bytes.as_ptr() as u64, PIECE as u64];
            if must(call(WRITE, from)) != PIECE as u64 {
                stop(b"  a write that waits has taken less ", 0)
            }
        }
        exit(0)
    }
    let (mut pieces, mut wrong) = (0, 0);
    while pieces < PIECES as i64 {
        let mut bytes = [0u8; PIECE];
        let to = [here.0, bytes.as_mut_ptr() as u64, PIECE as u64, MSG_WAITALL];
        let got = must(call(RECVFROM, to));
        if got == 0 {
            stop(b"  the end has come too early. Pieces: ", pieces)
        }
        if got != PIECE as u64 || bytes.iter().any(|byte| *byte != pieces as u8 ^ 0x5a) {
            wrong += 1
        }
        pieces += 1
    }
    ended(writer, 0);
    must(call(SHUTDOWN, [here.0, SHUT_WR]));
    ended(child, 0);
    say(b"  so many pieces ", pieces);
    say(b"  another one than was sent ", wrong);
    here.waits_for(RDHUP);
    say(b"  and then ", here.takes());
    here.waits_for(0);
    say(b"  poll ", here.signs());
    here.close()
}
fn waits_for_all() {
    title(b"it waits for 8, and 5 come before the end:");
    let [one, other] = Tcp::pair();
    must(one.sends(b"hello"));
    must(call(SHUTDOWN, [one.0, SHUT_WR]));
    let mut at = [OLD; 8];
    let takes =
        |flags: u64, at: &mut [u8; 8]| call(RECVFROM, [other.0, at.as_mut_ptr() as u64, 8, flags]);
    say(b"  looks ", takes(MSG_WAITALL | MSG_PEEK, &mut at));
    say(b"  takes ", takes(MSG_WAITALL, &mut at));
    say(b"  again ", takes(MSG_WAITALL, &mut at));
    say(b"  looks ", takes(MSG_PEEK, &mut at));
    one.close();
    other.close()
}

pub fn main(_: Start) {
    who_they_are();
    no_place_for_its_address();
    what_it_has_from_its_listener();
    in_pieces();
    a_lot();
    waits_for_all()
}
