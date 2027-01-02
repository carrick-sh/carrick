#![no_std]
#![no_main]

//! What a socket has left after nobody listened where it wanted to go. connect(2) says that its state isn't specified then, and that a portable program
//! makes a new one. Programs try again with the same one all the same. Each tries from nowhere, from one address and from all of them.

mod shared;
mod shared_cpus;
mod shared_tcp;
use shared::*;
use shared_cpus::takes_cpu;
use shared_tcp::*;

const SECOND: [u8; 4] = [127, 0, 0, 2];

fn bound(from: Option<[u8; 4]>, flags: u64) -> Tcp {
    let it = Tcp::new(flags);
    if let Some(at) = from {
        must(it.bind(Address::new(at, 0)));
    }
    it
}
#[track_caller]
fn says_where(it: Tcp) -> Address {
    let name = it.address();
    say(b"    it is at ", u32::from_be_bytes(name.at).into());
    say(b"    and has a port ", (name.port() != 0).into());
    name
}
/// Somebody else binds the port that it names.
#[track_caller]
fn another(name: Address) -> Tcp {
    let other = Tcp::new(0);
    say(b"    another one binds that port ", other.bind(name));
    other
}
#[track_caller]
fn is_the_same(it: Tcp, name: Address) {
    say(
        b"    its port is the same ",
        (it.address().port() == name.port()).into(),
    )
}

pub fn main(_: Start) {
    takes_cpu(0);
    // Nobody listens there, and nobody else gets the port.
    let nobody = bound(Some(LOOPBACK), 0);
    for (words, from) in [
        (&b"from nowhere:"[..], None),
        (b"from 127.0.0.2:", Some(SECOND)),
        (b"from all of them:", Some(SOMEWHERE)),
    ] {
        title(words);
        title(b"  it waits:");
        let it = bound(from, 0);
        say(b"    connect ", it.connect(nobody.address()));
        let name = says_where(it);
        let other = another(name);
        title(b"   and tries again:");
        say(b"    connect ", it.connect(nobody.address()));
        is_the_same(it, name);
        let listener = bound(Some(SOMEWHERE), 0);
        listener.listen(1);
        let to = Address::new(LOOPBACK, listener.address().port());
        say(b"    to one that listens ", it.connect(to));
        is_the_same(it, name);
        says_where(it);
        // Nobody has accepted it, so after a mere close this connection would still have its port. Once in 14,000 times the next connect gets the same one,
        // and then nobody else can bind it.
        it.breaks_off();
        for one in [it, other] {
            one.close()
        }
        title(b"  it waits, and then it listens:");
        let it = bound(from, 0);
        say(b"    connect ", it.connect(nobody.address()));
        let name = it.address();
        let other = another(name);
        say(b"    listen ", call(LISTEN, [it.0, 1]));
        says_where(it);
        is_the_same(it, name);
        for one in [it, other] {
            one.close()
        }
        title(b"  it waits, and then it binds another port:");
        let it = bound(from, 0);
        say(b"    connect ", it.connect(nobody.address()));
        say(b"    bind ", it.bind(Address::new(LOOPBACK, 0)));
        says_where(it);
        say(b"    bind ", it.bind(Address::new(LOOPBACK, 0)));
        say(b"    listen ", call(LISTEN, [it.0, 1]));
        it.close();
        title(b"  it doesn't wait:");
        let it = bound(from, NONBLOCKING);
        say(b"    connect ", it.connect(nobody.address()));
        it.waits_for(0);
        let name = says_where(it);
        let other = another(name);
        say(b"    listen ", call(LISTEN, [it.0, 1]));
        say(b"    connect ", it.connect(nobody.address()));
        says_where(it);
        say(b"    listen ", call(LISTEN, [it.0, 1]));
        for one in [it, other] {
            one.close()
        }
        title(b"  it doesn't wait, and binds another port before it has heard:");
        let it = bound(from, NONBLOCKING);
        say(b"    connect ", it.connect(nobody.address()));
        it.waits_for(0);
        say(b"    bind ", it.bind(Address::new(LOOPBACK, 0)));
        let name = says_where(it);
        say(b"    poll ", it.signs());
        say(b"    connect ", it.connect(nobody.address()));
        is_the_same(it, name);
        say(b"    listen ", call(LISTEN, [it.0, 1]));
        for one in [it, listener] {
            one.close()
        }
    }
}
