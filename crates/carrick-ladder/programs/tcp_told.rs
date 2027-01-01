#![no_std]
#![no_main]

//! An error that a socket has kept is told once: socket(7), `SO_ERROR`. Which call tells it, which of them comes with a signal, and what the socket is
//! afterwards, no page says. And what shutdown(2) does to a socket that isn't connected, or not any more.
//!
//! Nobody sleeps here but for bytes that are on their way already.

mod shared;
mod shared_cpus;
mod shared_tcp;
use shared::*;
use shared_cpus::takes_cpu;
use shared_tcp::*;

const SHUT_RDWR: u64 = 2;
const MSG_WAITALL: u64 = 0x100;

#[derive(Clone, Copy)]
enum Does {
    Reads,
    /// As read(2) does it.
    JustReads,
    Writes,
    Asks,
    Connects,
    Binds,
    Listens,
    AsksForItsPeer,
    EndsReading,
    EndsSending,
}
use Does::*;
fn does(it: Tcp, what: Does, to: Address) {
    match what {
        Reads => say(b"    read ", it.takes()),
        JustReads => {
            let mut bytes = [0u8; 64];
            say(
                b"    just read ",
                call(READ, [it.0, bytes.as_mut_ptr() as u64, 64]),
            )
        }
        Writes => say(b"    write ", it.sends(b"a")),
        Asks => say(b"    SO_ERROR ", it.error()),
        Connects => say(b"    connect ", it.connect(to)),
        Binds => say(b"    bind ", it.bind(Address::new(LOOPBACK, 0))),
        Listens => say(b"    listen ", call(LISTEN, [it.0, 1])),
        AsksForItsPeer => {
            let (mut at, mut len) = (Address::new(SOMEWHERE, 0), 16u32);
            let to = [it.0, &raw mut at as u64, &raw mut len as u64];
            say(b"    its peer ", call(GETPEERNAME, to))
        }
        EndsReading => say(
            b"    shutdown for reading ",
            call(SHUTDOWN, [it.0, SHUT_RD]),
        ),
        EndsSending => say(
            b"    shutdown for writing ",
            call(SHUTDOWN, [it.0, SHUT_WR]),
        ),
    }
    say(b"      poll ", it.signs())
}
/// A socket that has gone to an address at which nobody listens. It is a bound one, so nobody else gets it.
fn refused() {
    for (words, all) in [
        (
            &b"refused, and it reads first:"[..],
            &[Reads, Reads, Writes, Asks][..],
        ),
        (
            b"refused, and it writes first:",
            &[Writes, Writes, Reads, Asks],
        ),
        (
            b"refused, and it asks for its peer:",
            &[AsksForItsPeer, Asks, AsksForItsPeer],
        ),
        (
            b"refused, and it ends its sending:",
            &[EndsSending, Asks, EndsSending, Writes],
        ),
        (
            b"refused, and it ends its reading:",
            &[EndsReading, Asks, EndsReading, Reads],
        ),
        (
            b"refused, it asks, and connects:",
            &[Asks, Connects, Connects],
        ),
        (
            b"refused, it reads, and connects:",
            &[Reads, Connects, Connects],
        ),
        (b"refused, it asks, and listens:", &[Asks, Listens]),
        (b"refused, it asks, and binds:", &[Asks, Binds, Listens]),
    ] {
        title(words);
        let (bound, somebody) = (Tcp::new(0), Tcp::listens(4));
        must(bound.bind(Address::new(LOOPBACK, 0)));
        let it = Tcp::new(NONBLOCKING);
        say(b"  connect ", it.connect(bound.address()));
        it.waits_for(0);
        say(b"  poll ", it.signs());
        for one in all {
            does(it, *one, somebody.address())
        }
        for one in [it, bound, somebody] {
            one.close()
        }
    }
}
/// It stands at the door of a queue that is full.
fn at_the_door() {
    for (words, how) in [
        (&b"it still connects, and ends its reading:"[..], SHUT_RD),
        (b"it still connects, and ends its sending:", SHUT_WR),
        (b"it still connects, and ends both:", SHUT_RDWR),
    ] {
        title(words);
        let (listener, somebody) = (Tcp::listens(0), Tcp::listens(4));
        let inside = Tcp::gets_in(listener.address());
        let it = Tcp::new(NONBLOCKING);
        say(b"  connect ", it.connect(listener.address()));
        let port = it.address().port();
        say(b"  shutdown ", call(SHUTDOWN, [it.0, how]));
        say(b"  poll ", it.signs());
        say(
            b"  its port is the same ",
            (it.address().port() == port).into(),
        );
        say(b"  it has one ", (it.address().port() != 0).into());
        for one in [Asks, Reads, Writes, Connects, Connects] {
            does(it, one, somebody.address())
        }
        for one in [it, inside, listener, somebody] {
            one.close()
        }
    }
}
/// The same, and then it does these things in another order.
fn no_connect_any_more() {
    for all in [
        [Connects, Connects],
        [Reads, Connects],
        [Writes, Connects],
        [JustReads, Asks],
        [EndsReading, Asks],
        [AsksForItsPeer, Asks],
        [Listens, Asks],
        [Binds, Asks],
    ] {
        title(b"it has connected no longer since a shutdown:");
        let (listener, somebody) = (Tcp::listens(0), Tcp::listens(4));
        let inside = Tcp::gets_in(listener.address());
        let it = Tcp::new(NONBLOCKING);
        say(b"  connect ", it.connect(listener.address()));
        say(b"  shutdown ", call(SHUTDOWN, [it.0, SHUT_WR]));
        for one in all {
            does(it, one, somebody.address())
        }
        for one in [it, inside, listener, somebody] {
            one.close()
        }
    }
}
/// Who is at the other end, as long as a direction is open and afterwards.
fn peers() {
    title(b"an end asks for its peer:");
    let [it, other] = Tcp::pair();
    let nobody = Address::new(LOOPBACK, 1);
    must(other.sends(b"abc"));
    it.has_come(3);
    does(it, EndsSending, nobody);
    does(it, AsksForItsPeer, nobody);
    does(other, AsksForItsPeer, nobody);
    does(other, EndsReading, nobody);
    does(other, AsksForItsPeer, nobody);
    must(call(SHUTDOWN, [other.0, SHUT_WR]));
    it.waits_for(0);
    other.waits_for(0);
    title(b"  and after both have ended their sending:");
    for it in [it, other] {
        for one in [AsksForItsPeer, EndsReading, EndsSending, Connects] {
            does(it, one, nobody)
        }
        say(
            b"    it has its address ",
            (it.address().port() != 0).into(),
        )
    }
    does(it, JustReads, nobody);
    does(it, JustReads, nobody);
    it.close();
    other.close()
}
/// An end that closes breaks it off or doesn't.
fn broken(breaks: bool) -> Tcp {
    let [it, other] = Tcp::pair();
    if breaks {
        other.breaks_off();
        other.close()
    } else {
        // It has ended, and a byte has come back since.
        other.close();
        it.waits_for(RDHUP);
        must(it.sends(b"a"));
    }
    it.waits_for(0);
    it
}
fn ends_afterwards() {
    for (words, breaks) in [
        (&b"broken off:"[..], true),
        (b"ended, and then broken:", false),
    ] {
        title(words);
        for all in [
            [EndsSending, Asks, EndsSending, Writes],
            [EndsReading, Reads, Asks, EndsReading],
            [Asks, EndsReading, EndsSending, AsksForItsPeer],
            [AsksForItsPeer, JustReads, AsksForItsPeer, Connects],
        ] {
            let it = broken(breaks);
            say(b"  poll ", it.signs());
            for one in all {
                does(it, one, Address::new(LOOPBACK, 1))
            }
            it.close()
        }
    }
    title(b"it has ended its reading, and then the other one breaks off:");
    for all in [[Reads, Asks], [Asks, Reads], [Writes, Reads]] {
        let [it, other] = Tcp::pair();
        must(call(SHUTDOWN, [it.0, SHUT_RD]));
        other.breaks_off();
        other.close();
        it.waits_for(ERR);
        // `poll` has said HUP or ERR, or only that there is an end. Both are here once the error is.
        say(b"  poll ", it.signs());
        for one in all {
            does(it, one, Address::new(LOOPBACK, 1))
        }
        it.close()
    }
}
/// How a program ends that writes there without MSG_NOSIGNAL. 13 is SIGPIPE: signal(7).
fn with_a_signal() {
    title(b"a write without MSG_NOSIGNAL, and how its program ends:");
    #[track_caller]
    fn writes(words: &[u8], it: Tcp, times: u32) {
        for _ in 0..times {
            let child = fork();
            if child == 0 {
                call(WRITE, [it.0, b"a".as_ptr() as u64, 1]);
                exit(0)
            }
            let end = end_of(child);
            say(words, end.into());
        }
        it.close()
    }
    writes(b"  to one that has broken off ", broken(true), 2);
    writes(b"  to one that had ended before ", broken(false), 2);
    writes(b"  from a new one ", Tcp::new(0), 1);
    writes(b"  from a listener ", Tcp::listens(1), 1);
    let [it, other] = Tcp::pair();
    must(call(SHUTDOWN, [it.0, SHUT_WR]));
    writes(b"  after its own end ", it, 1);
    other.close();
    let bound = Tcp::new(0);
    must(bound.bind(Address::new(LOOPBACK, 0)));
    let it = Tcp::new(NONBLOCKING);
    it.connect(bound.address());
    it.waits_for(0);
    writes(b"  from one that was refused ", it, 2);
    bound.close();
    let [it, other] = Tcp::pair();
    must(call(SHUTDOWN, [it.0, SHUT_WR]));
    let child = fork();
    if child == 0 {
        call(WRITE, [it.0, b"a".as_ptr() as u64, 0]);
        exit(0)
    }
    say(b"  no bytes, after its own end ", end_of(child).into());
    say(b"  and what it answers ", {
        call(SENDTO, [it.0, b"a".as_ptr() as u64, 0, MSG_NOSIGNAL])
    });
    it.close();
    other.close()
}
/// `MSG_WAITALL` wants all of it: recv(2).
fn all_of_it() {
    let mut bytes = [0u8; 8];
    let mut wants =
        |it: Tcp, flags: u64| call(RECVFROM, [it.0, bytes.as_mut_ptr() as u64, 8, flags]);
    title(b"it wants 8 bytes, and 3 have come:");
    let [it, other] = Tcp::pair();
    must(other.sends(b"abc"));
    it.has_come(3);
    say(b"  without a wait ", wants(it, MSG_WAITALL | MSG_DONTWAIT));
    must(other.sends(b"abc"));
    it.has_come(3);
    other.close();
    it.waits_for(RDHUP);
    say(b"  and then the end ", wants(it, MSG_WAITALL));
    say(b"  once more ", wants(it, MSG_WAITALL));
    it.close();
    let [it, other] = Tcp::pair();
    must(other.sends(b"abc"));
    it.has_come(3);
    other.breaks_off();
    other.close();
    it.waits_for(0);
    say(b"  and then a break ", wants(it, MSG_WAITALL));
    say(b"  poll ", it.signs());
    say(b"  once more ", wants(it, MSG_WAITALL));
    say(b"  and again ", wants(it, MSG_WAITALL));
    it.close()
}

pub fn main(_: Start) {
    // So its packets stay in their order.
    takes_cpu(0);
    refused();
    at_the_door();
    no_connect_any_more();
    peers();
    ends_afterwards();
    with_a_signal();
    all_of_it()
}
