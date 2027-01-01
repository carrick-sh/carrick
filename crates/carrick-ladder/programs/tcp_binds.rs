#![no_std]
#![no_main]

//! Who may have an address: bind(2), and socket(7) for `SO_REUSEADDR`. Two sockets ask for the same port, at one address of loopback, at another
//! one, or at all of them, with the option or without it, and the first one listens or doesn't. The pages say little about the pairs.
//!
//! The first one gets a free port, and the second one asks for the same. So nobody else can have it in between.

mod shared;
mod shared_tcp;
use shared::*;
use shared_tcp::*;

const ALSO_LOOPBACK: [u8; 4] = [127, 0, 0, 2];
/// For examples in documents, so no machine has it: RFC 5737.
const NOT_OURS: [u8; 4] = [203, 0, 113, 1];
const WHO_HAS_IT: [(&[u8], bool, bool); 4] = [
    (b"    nobody has the option ", false, false),
    (b"    the first one has it ", true, false),
    (b"    the second one has it ", false, true),
    (b"    both have it ", true, true),
];

#[track_caller]
fn with(reuse: bool) -> Tcp {
    let it = Tcp::new(0);
    if reuse {
        must(it.sets(SOL_SOCKET, SO_REUSEADDR, 1));
    }
    it
}
fn pairs() {
    for (words, first, second) in [
        (&b"127.0.0.1 and 127.0.0.1:"[..], LOOPBACK, LOOPBACK),
        (b"127.0.0.1 and 127.0.0.2:", LOOPBACK, ALSO_LOOPBACK),
        (b"127.0.0.1 and all:", LOOPBACK, SOMEWHERE),
        (b"all and 127.0.0.1:", SOMEWHERE, LOOPBACK),
        (b"all and all:", SOMEWHERE, SOMEWHERE),
    ] {
        title(words);
        for (words, listens) in [
            (&b"  the first one is bound:"[..], false),
            (b"  the first one listens:", true),
        ] {
            title(words);
            for (words, one, other) in WHO_HAS_IT {
                let (one, other) = (with(one), with(other));
                must(one.bind(Address::new(first, 0)));
                if listens {
                    one.listen(1)
                }
                let bound = other.bind(Address::new(second, one.address().port()));
                say(words, bound);
                if bound == 0 {
                    say(b"      it listens ", call(LISTEN, [other.0, 1]));
                    say(b"      and the first one ", call(LISTEN, [one.0, 1]))
                }
                one.close();
                other.close()
            }
        }
    }
}
/// Nobody listens there any more, but a connection that somebody has accepted there still lives.
fn a_connection_lives() {
    title(b"a connection from there lives, and its listener has closed:");
    for (words, one, other) in WHO_HAS_IT {
        let (listener, next) = (with(one), with(other));
        must(listener.bind(Address::new(LOOPBACK, 0)));
        listener.listen(1);
        let at = listener.address();
        let client = Tcp::gets_in(at);
        listener.waits_for(IN);
        let server = listener.accept();
        listener.close();
        say(words, next.bind(at));
        client.close();
        server.close();
        next.close()
    }
}
fn when_it_closes() {
    title(b"it closes, and the next one asks for the same:");
    let it = Tcp::listens(1);
    let at = it.address();
    it.close();
    let next = Tcp::new(0);
    say(b"  ", next.bind(at));
    title(b"another one has the same socket, and it closes:");
    let same = Tcp(must(call(DUP, [next.0])));
    next.close();
    let other = Tcp::new(0);
    say(b"  ", other.bind(at));
    title(b"and then the other one closes too:");
    same.close();
    say(b"  ", other.bind(at));
    other.close()
}
fn alone() {
    title(b"one socket:");
    let it = Tcp::new(0);
    say(b"  its port before ", it.address().port().into());
    say(b"  to port 0 ", it.bind(Address::new(LOOPBACK, 0)));
    let at = it.address();
    say(b"  then it has one ", (at.port() != 0).into());
    say(b"  above 1023 ", (at.port() > 1023).into());
    say(b"  once more to the same ", it.bind(at));
    say(
        b"  once more to port 0 ",
        it.bind(Address::new(LOOPBACK, 0)),
    );
    let next = Tcp::listens(1);
    let differs = next.address().port() != at.port();
    say(b"  the next one gets another ", differs.into());
    say(b"  an address that isn't here ", {
        Tcp::new(0).bind(Address::new(NOT_OURS, 0))
    });
    it.close();
    next.close();
    title(b"what isn't an address:");
    let it = Tcp::new(0);
    let good = Address::new(LOOPBACK, 0);
    let from = &raw const good as u64;
    let binds = |of: u64, at: u64, len: u64| call(BIND, [of, at, len]);
    say(b"  15 bytes ", binds(it.0, from, 15));
    say(b"  none ", binds(it.0, from, 0));
    say(b"  129 bytes ", binds(it.0, READ_ONLY.as_ptr() as u64, 129));
    say(b"  a length of -1 ", binds(it.0, from, u32::MAX.into()));
    say(b"  nothing is mapped there ", binds(it.0, NOWHERE, 16));
    let other_family = [1u16, 0, 0, 0, 0, 0, 0, 0];
    say(b"  another family ", {
        binds(it.0, other_family.as_ptr() as u64, 16)
    });
    let no_family = [0u16; 8];
    say(b"  no family, and all addresses ", {
        binds(it.0, no_family.as_ptr() as u64, 16)
    });
    it.close();
    let pipe = Pipe::new().reader();
    say(b"  a pipe ", binds(pipe.0, from, 16));
    pipe.close();
    say(b"  nothing is open there ", binds(999, from, 16));
    // 128 bytes are the most that an address of any family may have, and these are of IPv4 with more behind them.
    let mut long = [0u8; 128];
    long[0] = INET as u8;
    let it = Tcp::new(0);
    say(b"  128 bytes ", binds(it.0, long.as_ptr() as u64, 128));
    it.close()
}

pub fn main(_: Start) {
    pairs();
    a_connection_lives();
    when_it_closes();
    alone()
}
