#![no_std]
#![no_main]

//! A stream that is told to forget its peer: connect(2) says that an address of the family `AF_UNSPEC` does that, and not what becomes of its port, of
//! bytes that nobody has read, of its error, or of somebody who sleeps there. And what else the other programs about streams leave open: an end
//! that breaks off after a direction has ended, or while somebody sleeps in `recv`.
//!
//! `/proc` says that a thread sleeps in its call, before and after. So nobody guesses. And nobody else is at the CPU of the loopback's packets.

mod shared;
mod shared_cpus;
mod shared_in_call;
mod shared_proc;
mod shared_signals;
mod shared_tcp;
use shared::*;
use shared_cpus::takes_cpu;
use shared_in_call::InCall;
use shared_tcp::*;

/// An address that says only that its family is none: `AF_UNSPEC` is 0.
static NOBODYS: [u64; 2] = [0; 2];
fn forgets(it: Tcp) -> i64 {
    call(CONNECT, [it.0, &raw const NOBODYS as u64, Address::LEN])
}
/// Its own port is this one, or it has none, or another one.
#[track_caller]
fn says_its_port(it: Tcp, before: Address) {
    let now = it.address();
    say(
        b"    its port is the same ",
        (now.port() == before.port()).into(),
    );
    say(b"    it has none ", (now.port() == 0).into());
    say(
        b"    its address is the same ",
        (now.at == before.at).into(),
    );
}
#[track_caller]
fn all_of(it: Tcp) {
    say(b"    poll ", it.signs());
    say(b"    read ", it.takes());
    say(b"    write ", it.sends(b"a"));
    say(b"    SO_ERROR ", it.error());
}
/// A port that nobody else gets, and where nobody listens.
#[track_caller]
fn bound() -> Tcp {
    let it = Tcp::new(0);
    must(it.bind(Address::new(LOOPBACK, 0)));
    it
}
/// It connects to a new listener, and this gives the other end.
#[track_caller]
fn connects_anew(it: Tcp) -> Tcp {
    let listener = Tcp::listens(1);
    say(b"    it connects anew ", it.connect(listener.address()));
    let other = listener.accept();
    listener.close();
    other
}

fn a_connection() {
    title(b"it has connected, and 4 bytes have come that it hasn't read:");
    let [client, server] = Tcp::pair();
    must(server.sends(b"rest"));
    client.has_come(4);
    let before = client.address();
    say(b"  it forgets ", forgets(client));
    says_its_port(client, before);
    all_of(client);
    title(b"  the other end:");
    server.waits_for(0);
    all_of(server);
    title(b"  and then:");
    say(b"    it forgets once more ", forgets(client));
    let next = connects_anew(client);
    server.close();
    say(b"    the older one closes, and poll here ", client.signs());
    must(next.sends(b"hello"));
    client.has_come(5);
    say(b"    it gets ", client.takes());
    next.close();
    client.close();
    title(b"it has bound a port itself:");
    let client = bound();
    let before = client.address();
    let server = connects_anew(client);
    say(b"  it forgets ", forgets(client));
    says_its_port(client, before);
    server.close();
    client.close();
    title(b"the one that was accepted:");
    let [client, server] = Tcp::pair();
    let before = server.address();
    say(b"  it forgets ", forgets(server));
    says_its_port(server, before);
    client.waits_for(0);
    all_of(client);
    client.close();
    server.close();
    title(b"the other end has closed, and all is read:");
    let [client, server] = Tcp::pair();
    server.close();
    client.waits_for(RDHUP);
    say(b"  it forgets ", forgets(client));
    all_of(client);
    connects_anew(client).close();
    client.close();
    title(b"the other end has broken off:");
    let [client, server] = Tcp::pair();
    server.breaks_off();
    server.close();
    client.waits_for(0);
    say(b"  it forgets ", forgets(client));
    all_of(client);
    connects_anew(client).close();
    client.close()
}
fn no_connection() {
    title(b"a new socket:");
    let it = Tcp::new(0);
    say(b"  it forgets ", forgets(it));
    it.close();
    title(b"it has bound a port itself:");
    let it = bound();
    let before = it.address();
    say(b"  it forgets ", forgets(it));
    says_its_port(it, before);
    it.close();
    title(b"nobody has listened, and it hasn't heard of it yet:");
    let nobody = bound();
    let it = Tcp::begins(nobody.address());
    it.waits_for(0);
    say(b"  it forgets ", forgets(it));
    all_of(it);
    it.close();
    nobody.close();
    title(b"it stands at a full queue:");
    let listener = Tcp::listens(0);
    let inside = Tcp::gets_in(listener.address());
    let it = Tcp::begins(listener.address());
    say(b"  it forgets ", forgets(it));
    all_of(it);
    connects_anew(it).close();
    listener.accept().close();
    for one in [it, inside, listener] {
        one.close()
    }
    title(b"it listens, and somebody is in its queue:");
    let listener = Tcp::listens(1);
    let before = listener.address();
    let inside = Tcp::gets_in(before);
    say(b"  it forgets ", forgets(listener));
    says_its_port(listener, before);
    say(b"    poll ", listener.signs());
    inside.waits_for(0);
    all_of(inside);
    say(b"  the next client ", Tcp::new(0).connect(before));
    inside.close();
    listener.close()
}

/// More than any connection holds.
const A_LOT: u64 = 32 << 20;
#[track_caller]
fn zeros() -> u64 {
    const READ_ONLY: u64 = 1;
    const PRIVATE_ANONYMOUS: u64 = 0x22;
    let args = [0, A_LOT, READ_ONLY, PRIVATE_ANONYMOUS, u64::MAX, 0];
    must(call(MMAP, args))
}
static INTO: Memory<PAGE> = Memory([0; PAGE]);
fn receives(it: Tcp) -> InCall {
    /// The bytes go unseen: tcp(7).
    const MSG_TRUNC: u64 = 0x20;
    let at = &raw const INTO as u64;
    InCall::new(RECVFROM, [it.0, at, PAGE as u64, MSG_TRUNC])
}
fn sleepers() {
    title(b"a thread sleeps in recv, and another one lets the socket forget:");
    let [client, server] = Tcp::pair();
    let one = receives(client);
    say(b"  it forgets ", forgets(client));
    let sleeps = one.waits();
    say(b"  it sleeps on ", sleeps.into());
    if sleeps {
        let next = connects_anew(client);
        must(next.sends(b"hello"));
        say(b"  recv, after the next one has sent 5 ", one.answer());
        next.close()
    } else {
        say(b"  recv ", one.answer())
    }
    say(b"    SO_ERROR ", client.error());
    server.close();
    client.close();
    title(b"a thread sleeps in send:");
    let [client, server] = Tcp::pair();
    let one = InCall::new(SENDTO, [client.0, zeros(), A_LOT, MSG_NOSIGNAL]);
    say(b"  it forgets ", forgets(client));
    let sleeps = one.waits();
    say(b"  it sleeps on ", sleeps.into());
    let next = sleeps.then(|| {
        let next = connects_anew(client);
        // It reads nothing and breaks off, so the sleeper has to go.
        next.breaks_off();
        next.close()
    });
    let sent = one.answer();
    if sent > 0 && sent < A_LOT as i64 {
        say(b"  send has sent some of it ", 1)
    } else {
        say(b"  send ", sent)
    }
    say(b"    SO_ERROR ", client.error());
    let _ = next;
    server.close();
    client.close();
    title(b"a thread sleeps in accept:");
    let listener = Tcp::listens(1);
    let one = InCall::new(ACCEPT4, [listener.0]);
    say(b"  it forgets ", forgets(listener));
    let sleeps = one.waits();
    say(b"  it sleeps on ", sleeps.into());
    if sleeps {
        listener.listen(1);
        let client = Tcp::gets_in(listener.address());
        say(
            b"  it listens again, and accept gives a socket ",
            (one.answer() >= 0).into(),
        );
        client.close()
    } else {
        say(b"  accept ", one.answer())
    }
    listener.close();
    title(b"a thread sleeps in connect, at a full queue:");
    let listener = Tcp::listens(0);
    let at = listener.address();
    let inside = Tcp::gets_in(at);
    let it = Tcp::new(0);
    let one = InCall::new(CONNECT, [it.0, &raw const at as u64, Address::LEN]);
    say(b"  it forgets ", forgets(it));
    let sleeps = one.waits();
    say(b"  it sleeps on ", sleeps.into());
    if sleeps {
        connects_anew(it).close()
    }
    say(b"  connect ", one.answer());
    say(b"    SO_ERROR ", it.error());
    for one in [it, inside, listener] {
        one.close()
    }
    title(b"a thread sleeps in recv, and another one closes the socket, which then breaks off:");
    let [here, there] = Tcp::pair();
    here.breaks_off();
    let one = receives(here);
    here.close();
    say(b"  it sleeps on ", one.waits().into());
    say(b"  poll at the other end ", there.signs());
    must(there.sends(b"hello"));
    say(b"  recv ", one.answer());
    there.waits_for(0);
    all_of(there);
    there.close()
}

#[derive(Clone, Copy)]
enum First {
    Reads,
    ReadsAndThenAsks,
    Writes,
    AsksForTheError,
}
/// Four ends that are alike, and a program that does its calls in another order at each. `poll` says after each call what is left to hear.
#[track_caller]
fn each_first(words: &[u8], makes: impl Fn() -> Tcp) {
    title(words);
    let orders = [
        First::Reads,
        First::ReadsAndThenAsks,
        First::Writes,
        First::AsksForTheError,
    ];
    for first in orders {
        let it = makes();
        say(b"  poll ", it.signs());
        let and_poll = |words: &[u8], answer: i64| {
            say(words, answer);
            say(b"      poll ", it.signs())
        };
        let reads = || and_poll(b"    read ", it.takes());
        let writes = || and_poll(b"    write ", it.sends(b"a"));
        let asks = || and_poll(b"    SO_ERROR ", it.error());
        match first {
            First::Reads => {
                reads();
                reads();
                writes();
                asks()
            }
            First::ReadsAndThenAsks => {
                reads();
                asks();
                reads();
                writes()
            }
            First::Writes => {
                writes();
                asks();
                reads();
                reads()
            }
            First::AsksForTheError => {
                asks();
                writes();
                reads();
                reads()
            }
        };
        it.close()
    }
}
#[track_caller]
fn ends(it: Tcp) {
    must(call(SHUTDOWN, [it.0, SHUT_WR]));
}
fn ends_and_breaks() {
    each_first(
        b"the other one has ended its sending, and closes with something unread:",
        || {
            let [it, other] = Tcp::pair();
            must(it.sends(b"hello"));
            other.has_come(5);
            ends(other);
            it.waits_for(RDHUP);
            other.close();
            it.waits_for(0);
            it
        },
    );
    each_first(
        b"it has ended its sending, 2 bytes come, and the other one breaks off:",
        || {
            let [it, other] = Tcp::pair();
            ends(it);
            must(other.sends(b"ab"));
            it.has_come(2);
            other.breaks_off();
            other.close();
            it.waits_for(0);
            it
        },
    );
    each_first(
        b"both have ended their sending, and then the other one breaks off:",
        || {
            let [it, other] = Tcp::pair();
            ends(it);
            ends(other);
            it.waits_for(0);
            other.breaks_off();
            other.close();
            it
        },
    );
    each_first(
        b"the other one has closed, and a byte has been written since:",
        || {
            let [it, other] = Tcp::pair();
            other.close();
            it.waits_for(RDHUP);
            must(it.sends(b"a"));
            it.waits_for(0);
            it
        },
    )
}

fn addresses() {
    title(b"SO_REUSEADDR at both, and after the bind of the first one:");
    let (one, other) = (bound(), Tcp::new(0));
    must(other.sets(SOL_SOCKET, SO_REUSEADDR, 1));
    say(b"  before ", other.bind(one.address()));
    must(one.sets(SOL_SOCKET, SO_REUSEADDR, 1));
    say(b"  after ", other.bind(one.address()));
    must(one.sets(SOL_SOCKET, SO_REUSEADDR, 0));
    let third = Tcp::new(0);
    must(third.sets(SOL_SOCKET, SO_REUSEADDR, 1));
    say(
        b"  the first one has taken it back, and a third one binds ",
        third.bind(one.address()),
    );
    for one in [one, other, third] {
        one.close()
    }
    for (words, at) in [
        (&b"127.0.0.0:"[..], [127, 0, 0, 0]),
        (b"127.255.255.255:", [127, 255, 255, 255]),
        (b"127.255.255.254:", [127, 255, 255, 254]),
    ] {
        title(words);
        let it = Tcp::new(0);
        say(b"  bind ", it.bind(Address::new(at, 0)));
        say(b"  listen ", call(LISTEN, [it.0, 1]));
        say(b"  connect ", Tcp::new(0).connect(it.address()));
        it.close()
    }
}

pub fn main(_: Start) {
    takes_cpu(0);
    a_connection();
    no_connection();
    sleepers();
    ends_and_breaks();
    addresses()
}
