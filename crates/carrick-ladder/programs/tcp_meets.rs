#![no_std]
#![no_main]

//! How two sockets find each other, and what each of them is called: bind(2), listen(2), accept(2), connect(2), getsockname(2) and getpeername(2). No
//! byte goes over any connection here. Which mistake comes first, what an accepted socket has from the one that listens, and which numbers are free
//! while a thread sleeps in `accept`, no page says.
//!
//! `/proc` says that a thread sleeps in its call. So nobody guesses.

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

const ACCEPT: u64 = number(43, 202);
const GET_DESCRIPTOR_FLAGS: u64 = 1;
const SO_TYPE: u64 = 3;
const SO_ACCEPTCONN: u64 = 30;
const SO_PROTOCOL: u64 = 38;
const SO_DOMAIN: u64 = 39;
const CLOSES: u64 = 0o2_000_000;

/// The name of the other end, or the error.
fn peer(it: Tcp) -> Result<Address, i64> {
    let (mut to, mut len) = (Address::new(SOMEWHERE, 0), Address::LEN as u32);
    let args = [it.0, &raw mut to as u64, &raw mut len as u64];
    let answer = call(GETPEERNAME, args);
    if answer == 0 { Ok(to) } else { Err(answer) }
}
#[track_caller]
fn says_who(words: &[u8], at: [u8; 4]) {
    title(words);
    say(b"      ", u32::from_be_bytes(at).into())
}
#[track_caller]
fn bound(to: [u8; 4]) -> Tcp {
    let it = Tcp::new(0);
    must(it.bind(Address::new(to, 0)));
    it
}
fn has_a_port(words: &[u8], it: Tcp) {
    say(words, (it.address().port() != 0).into())
}
fn or_0(answer: i64) -> i64 {
    if answer < 0 {
        return answer;
    }
    must(call(CLOSE, [answer as u64]));
    0
}

fn names() {
    title(b"a client and a server:");
    let listener = Tcp::listens(1);
    let client = Tcp::new(0);
    has_a_port(b"  a new one has a port ", client);
    say(b"  its peer ", peer(client).err().unwrap_or(0));
    must(client.connect(listener.address()));
    let (mut from, mut len) = (Address::new(SOMEWHERE, 0), Address::LEN as u32);
    let args = [listener.0, &raw mut from as u64, &raw mut len as u64];
    let server = Tcp(must(call(ACCEPT, args)));
    say(
        b"  accept says who it is ",
        (from == client.address()).into(),
    );
    say(b"    and how long that is ", len.into());
    for (words, one, other) in [
        (&b"  the client's peer is the server "[..], client, server),
        (b"  the server's peer is the client ", server, client),
    ] {
        say(words, (peer(one) == Ok(other.address())).into())
    }
    say(
        b"  the server has the listener's name ",
        (server.address() == listener.address()).into(),
    );
    for one in [client, server] {
        say(b"    poll ", one.signs());
        say(b"    bind ", one.bind(Address::new(LOOPBACK, 0)));
        say(b"    it listens ", one.option(SOL_SOCKET, SO_ACCEPTCONN))
    }
    title(b"  the listener:");
    say(b"    its peer ", peer(listener).err().unwrap_or(0));
    say(b"    bind ", listener.bind(Address::new(LOOPBACK, 0)));
    say(b"    connect ", listener.connect(listener.address()));
    say(
        b"    it listens ",
        listener.option(SOL_SOCKET, SO_ACCEPTCONN),
    );
    title(b"  what they are:");
    for option in [SO_TYPE, SO_PROTOCOL, SO_DOMAIN] {
        say(b"    ", client.option(SOL_SOCKET, option))
    }
    for one in [client, server, listener] {
        one.close()
    }
    title(b"where a client is:");
    const SECOND: [u8; 4] = [127, 0, 0, 2];
    for (words, from, to) in [
        (&b"  to 127.0.0.2:"[..], None, SECOND),
        (b"  bound to all, to 127.0.0.1:", Some(SOMEWHERE), LOOPBACK),
        (b"  bound to all, to 127.0.0.2:", Some(SOMEWHERE), SECOND),
        (
            b"  bound to 127.0.0.2, to 127.0.0.1:",
            Some(SECOND),
            LOOPBACK,
        ),
    ] {
        title(words);
        let listener = bound(SOMEWHERE);
        listener.listen(1);
        let client = from.map_or_else(|| Tcp::new(0), bound);
        let before = client.address();
        must(client.connect(Address::new(to, listener.address().port())));
        let server = listener.accept();
        says_who(b"    the client is at", client.address().at);
        says_who(b"    and the server at", server.address().at);
        if from.is_some() {
            let stays = client.address().port() == before.port();
            say(b"    its port stays ", stays.into())
        }
        for one in [client, server, listener] {
            one.close()
        }
    }
}
/// Nobody listens there as long as this one is there.
fn refused() {
    let nobody = bound(LOOPBACK);
    title(b"nobody listens, and it waits:");
    for (words, it) in [
        (&b"  it has no port:"[..], Tcp::new(0)),
        (b"  it has bound one:", bound(LOOPBACK)),
    ] {
        title(words);
        let before = it.address();
        say(b"    connect ", it.connect(nobody.address()));
        say(b"    poll ", it.signs());
        say(b"    its peer ", peer(it).err().unwrap_or(0));
        has_a_port(b"    it has a port ", it);
        say(b"    the same ", (it.address() == before).into());
        say(b"    once more ", it.connect(nobody.address()));
        let listener = Tcp::listens(1);
        say(b"    to one that listens ", it.connect(listener.address()));
        it.close();
        listener.close()
    }
    title(b"nobody listens, and it doesn't wait:");
    let it = Tcp::new(NONBLOCKING);
    say(b"  connect ", it.connect(nobody.address()));
    it.waits_for(0);
    say(b"  poll ", it.signs());
    say(b"  its peer ", peer(it).err().unwrap_or(0));
    say(b"  listen ", call(LISTEN, [it.0, 1]));
    say(b"  again ", it.connect(nobody.address()));
    say(b"  poll ", it.signs());
    has_a_port(b"  it has a port ", it);
    let listener = Tcp::listens(1);
    say(b"  to one that listens ", it.connect(listener.address()));
    it.waits_for(OUT);
    say(b"  again ", it.connect(listener.address()));
    say(b"  and again ", it.connect(listener.address()));
    listener.close();
    it.close();
    nobody.close()
}
fn full() {
    title(b"the queue is full:");
    let listener = Tcp::listens(0);
    let inside = Tcp::gets_in(listener.address());
    let it = Tcp::new(NONBLOCKING);
    say(b"  connect ", it.connect(listener.address()));
    say(b"  again ", it.connect(listener.address()));
    say(b"  its peer ", peer(it).err().unwrap_or(0));
    has_a_port(b"  it has a port ", it);
    say(b"  listen ", call(LISTEN, [it.0, 1]));
    say(b"  bind ", it.bind(Address::new(LOOPBACK, 0)));
    say(b"  poll ", it.signs());
    listener.accept().close();
    it.waits_for(OUT);
    title(b"  there is room:");
    say(b"    its peer ", peer(it).err().unwrap_or(0));
    say(b"    connect ", it.connect(listener.address()));
    say(b"    again ", it.connect(listener.address()));
    it.close();
    inside.close();
    listener.close()
}

fn accepted() {
    title(b"what an accepted one has from the one that listens:");
    for (words, flags) in [
        (&b"  accept:"[..], None),
        (b"  accept4:", Some(0)),
        (b"  accept4, with both flags:", Some(NONBLOCKING | CLOSES)),
    ] {
        title(words);
        let listener = Tcp::new(0);
        must(listener.bind(Address::new(LOOPBACK, 0)));
        must(listener.sets(SOL_SOCKET, SO_REUSEADDR, 1));
        listener.breaks_off();
        listener.listen(1);
        let client = Tcp::gets_in(listener.address());
        must(call(FCNTL, [listener.0, SET_FLAGS, NONBLOCKING]));
        listener.waits_for(IN);
        let it = Tcp(must(match flags {
            None => call(ACCEPT, [listener.0]),
            Some(flags) => call(ACCEPT4, [listener.0, 0, 0, flags]),
        }));
        let now = must(call(FCNTL, [it.0, GET_FLAGS]));
        say(b"    it doesn't wait ", (now & NONBLOCKING != 0).into());
        say(b"    execve closes it ", {
            call(FCNTL, [it.0, GET_DESCRIPTOR_FLAGS])
        });
        say(b"    SO_REUSEADDR ", it.option(SOL_SOCKET, SO_REUSEADDR));
        say(b"    SO_LINGER ", it.option(SOL_SOCKET, SO_LINGER));
        for one in [client, it, listener] {
            one.close()
        }
    }
    title(b"its address has no place:");
    for (words, at, len) in [
        (&b"  nowhere for the address:"[..], NOWHERE, 16u32),
        (b"  nowhere, and room for nothing:", NOWHERE, 0),
        (b"  less than no room:", 0, u32::MAX),
    ] {
        title(words);
        let listener = Tcp::listens(1);
        let client = Tcp::gets_in(listener.address());
        listener.waits_for(IN);
        let mut room = len;
        let mut to = [0u64; 2];
        let at = if at == 0 { to.as_mut_ptr() as u64 } else { at };
        let args = [listener.0, at, &raw mut room as u64, NONBLOCKING];
        say(b"    accept ", or_0(call(ACCEPT4, args)));
        say(b"    poll at the client ", {
            client.waits_for(RDHUP);
            client.signs()
        });
        say(b"    poll at the listener ", listener.signs());
        client.close();
        listener.close()
    }
    title(b"no number is free:");
    const NUMBERS: u64 = 7;
    let listener = Tcp::listens(1);
    let client = Tcp::gets_in(listener.address());
    listener.waits_for(IN);
    let (empty, new) = (Tcp::listens(1), Tcp::new(0));
    must(call(FCNTL, [empty.0, SET_FLAGS, NONBLOCKING]));
    let mut before = [0u64; 2];
    must(call(PRLIMIT64, [0, NUMBERS, 0, before.as_mut_ptr() as u64]));
    let none = [3, before[1]];
    must(call(PRLIMIT64, [0, NUMBERS, none.as_ptr() as u64, 0]));
    say(b"  accept ", call(ACCEPT, [listener.0]));
    say(b"  accept, and nobody has come ", call(ACCEPT, [empty.0]));
    say(b"  accept, and it doesn't listen ", call(ACCEPT, [new.0]));
    say(b"  socket ", call(SOCKET, [INET, STREAM]));
    say(b"  socket, with a type that there isn't ", {
        call(SOCKET, [INET, 0])
    });
    must(call(PRLIMIT64, [0, NUMBERS, before.as_ptr() as u64, 0]));
    say(b"  the client is still there ", listener.signs());
    say(b"  accept ", or_0(call(ACCEPT, [listener.0])));
    for one in [listener, client, empty, new] {
        one.close()
    }
}

/// How far behind the lowest number the second of two new descriptors comes: 2 if somebody has one of these three, and otherwise 1.
///
/// Two, because whoever looks into `/proc` has a descriptor too. A thread that got its number just then has the one behind it.
fn second_of_two(words: &[u8], lowest: u64) {
    let two = [Tcp::new(0), Tcp::new(0)];
    say(words, two[1].0 as i64 - lowest as i64);
    for one in two {
        one.close()
    }
}
fn sleepers() {
    title(b"a thread sleeps in accept:");
    let listener = Tcp::listens(1);
    let at = listener.address();
    let lowest = Tcp::new(0);
    lowest.close();
    let one = InCall::new(ACCEPT, [listener.0]);
    say(b"  getsockname ", (listener.address() == at).into());
    second_of_two(
        b"  the second of two new descriptors comes so far behind the lowest one ",
        lowest.0,
    );
    say(b"  a longer queue ", call(LISTEN, [listener.0, 5]));
    say(b"  it sleeps on ", one.waits().into());
    say(b"  another accept, without waiting ", {
        must(call(FCNTL, [listener.0, SET_FLAGS, NONBLOCKING]));
        call(ACCEPT, [listener.0])
    });
    say(b"  it sleeps on ", one.waits().into());
    title(b"  its descriptor is closed:");
    listener.close();
    say(b"    it sleeps on ", one.waits().into());
    let other = Tcp::new(0);
    say(b"    its port is taken ", other.bind(at));
    let client = Tcp::new(0);
    say(b"    connect ", client.connect(at));
    let server = Tcp(must(one.answer()));
    say(
        b"    accept ",
        (peer(server) == Ok(client.address())).into(),
    );
    say(b"    the port, beside that connection ", other.bind(at));
    client.close();
    server.close();
    say(b"    and after it ", other.bind(at));
    other.close();
    title(b"a thread sleeps in connect:");
    let listener = Tcp::listens(0);
    let at = listener.address();
    let inside = Tcp::gets_in(at);
    let it = Tcp::new(0);
    let one = InCall::new(CONNECT, [it.0, &raw const at as u64, Address::LEN]);
    has_a_port(b"  it has a port ", it);
    must(call(FCNTL, [it.0, SET_FLAGS, NONBLOCKING]));
    say(b"  another connect, without waiting ", it.connect(at));
    say(b"  it sleeps on ", one.waits().into());
    listener.accept().close();
    say(b"  there is room, and it says ", one.answer());
    say(b"  another connect ", it.connect(at));
    for one in [it, inside, listener] {
        one.close()
    }
    title(b"a thread sleeps in connect, and the listener closes:");
    let listener = Tcp::listens(0);
    let at = listener.address();
    let inside = Tcp::gets_in(at);
    let it = Tcp::new(0);
    let one = InCall::new(CONNECT, [it.0, &raw const at as u64, Address::LEN]);
    listener.close();
    say(b"  connect ", one.answer());
    inside.waits_for(0);
    say(b"  poll at the one in the queue ", inside.signs());
    it.close();
    inside.close()
}
fn others() {
    title(b"a child has the same sockets:");
    let listener = Tcp::listens(1);
    let at = listener.address();
    let child = fork();
    if child == 0 {
        let client = Tcp::new(0);
        say(b"  it connects ", client.connect(at));
        exit(0)
    }
    ended(child, 0);
    let server = listener.accept();
    server.waits_for(RDHUP);
    say(b"  it has ended, and poll says ", server.signs());
    server.close();
    let child = fork();
    if child == 0 {
        listener.close();
        exit(0)
    }
    ended(child, 0);
    let client = Tcp::new(0);
    say(
        b"  another one has closed the listener, and ended. connect ",
        client.connect(at),
    );
    client.close();
    listener.close();
    say(b"  and now ", Tcp::new(0).connect(at));
}

fn addresses() {
    title(b"SO_REUSEADDR at both, and after the bind of the first one:");
    let (one, other) = (bound(LOOPBACK), Tcp::new(0));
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
    title(b"a connection gets the option after its listener has gone:");
    let [client, server] = Tcp::pair();
    let next = Tcp::new(0);
    must(next.sets(SOL_SOCKET, SO_REUSEADDR, 1));
    say(b"  before ", next.bind(server.address()));
    must(server.sets(SOL_SOCKET, SO_REUSEADDR, 1));
    say(b"  after ", next.bind(server.address()));
    for one in [client, server, next] {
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
    // So its packets stay in their order. On several CPUs a client can be connected a moment before the listener has counted it.
    takes_cpu(0);
    names();
    refused();
    full();
    accepted();
    sleepers();
    others();
    addresses()
}
