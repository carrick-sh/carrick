#![no_std]
#![no_main]

//! What a connect answers: connect(2). Nobody listens, somebody does, the queue is full, it's asked again and again, a signal comes, or its time is
//! over.
//!
//! **Each wait here is certain to happen.** The queue is full, and nobody makes room before the connect has been seen to wait: `/proc` says so. Only
//! then the signal comes, too. Linux lets somebody at a full queue try again after a second, so this takes a few seconds there.

mod shared;
mod shared_caught;
mod shared_cpus;
mod shared_proc;
mod shared_signals;
mod shared_tcp;
use shared::*;
use shared_caught::*;
use shared_cpus::takes_cpu;
use shared_signals::{Action, SA_RESTORER, SIGUSR1, back};
use shared_tcp::*;

const SO_SNDTIMEO: u64 = 21;
const SA_RESTART: u64 = 0x1000_0000;

/// A full queue of one. Whoever connects now has to wait.
#[track_caller]
fn full() -> [Tcp; 2] {
    let listener = Tcp::listens(0);
    [listener, Tcp::gets_in(listener.address())]
}
/// The address of somebody who listened there until now.
#[track_caller]
fn nobody() -> Address {
    let listener = Tcp::listens(1);
    let at = listener.address();
    listener.close();
    at
}
fn refused() {
    title(b"nobody listens there:");
    let at = nobody();
    for (words, flags) in [
        (&b"  it waits:"[..], 0),
        (b"  it doesn't wait:", NONBLOCKING),
    ] {
        title(words);
        let it = Tcp::new(flags);
        say(b"    connect ", it.connect(at));
        it.waits_for(0);
        say(b"    poll ", it.signs());
        say(b"    its error ", it.error());
        say(b"    again ", it.error());
        say(b"    poll ", it.signs());
        say(b"    read ", it.takes());
        say(b"    write ", it.sends(b"a"));
        it.close()
    }
    title(b"  the next connect tells the error:");
    let it = Tcp::new(NONBLOCKING);
    say(b"    connect ", it.connect(at));
    it.waits_for(0);
    say(b"    again ", it.connect(at));
    it.close();
    title(b"  then it can connect to somebody else:");
    let it = Tcp::new(0);
    say(b"    connect ", it.connect(at));
    let listener = Tcp::listens(1);
    say(b"    to one that listens ", it.connect(listener.address()));
    it.close();
    listener.close()
}
fn again() {
    title(b"it connects, and asks again:");
    let listener = Tcp::listens(4);
    let it = Tcp::new(0);
    say(b"  connect ", it.connect(listener.address()));
    say(b"  again ", it.connect(listener.address()));
    say(b"  to nobody ", it.connect(nobody()));
    it.close();
    title(b"it doesn't wait:");
    let it = Tcp::new(NONBLOCKING);
    say(b"  connect ", it.connect(listener.address()));
    it.waits_for(OUT);
    say(b"  its error ", it.error());
    say(b"  again ", it.connect(listener.address()));
    say(b"  and again ", it.connect(listener.address()));
    it.close();
    title(b"from a port of its own:");
    let it = Tcp::new(0);
    must(it.bind(Address::new(LOOPBACK, 0)));
    let port = it.address().port();
    say(b"  connect ", it.connect(listener.address()));
    say(
        b"  it's still the same ",
        is(port.into(), it.address().port().into()),
    );
    it.close();
    title(b"to the address that means all:");
    let it = Tcp::new(0);
    let port = listener.address().port();
    say(b"  connect ", it.connect(Address::new(SOMEWHERE, port)));
    let (mut peer, mut len) = (Address::new(SOMEWHERE, 0), Address::LEN as u32);
    let to = [it.0, &raw mut peer as u64, &raw mut len as u64];
    must(call(GETPEERNAME, to));
    say(
        b"  the other one is at 127.0.0.1 ",
        (peer.at == LOOPBACK).into(),
    );
    say(b"  and it itself ", (it.address().at == LOOPBACK).into());
    it.close();
    title(b"one that listens:");
    let it = Tcp::listens(1);
    say(b"  connect ", it.connect(listener.address()));
    it.close();
    listener.close()
}
fn has_to_wait() {
    title(b"the queue is full, and it doesn't wait:");
    let [listener, inside] = full();
    let it = Tcp::new(NONBLOCKING);
    say(b"  connect ", it.connect(listener.address()));
    say(b"  again ", it.connect(listener.address()));
    say(b"  poll ", it.signs());
    say(b"  shutdown ", call(SHUTDOWN, [it.0, SHUT_WR]));
    it.close();
    title(b"it waits for a twentieth of a second at most:");
    let it = Tcp::new(0);
    let time = [0u64, 50_000];
    let most = [it.0, SOL_SOCKET, SO_SNDTIMEO, &raw const time as u64, 16];
    must(call(SETSOCKOPT, most));
    say(b"  connect ", it.connect(listener.address()));
    say(b"  again ", it.connect(listener.address()));
    say(b"  poll ", it.signs());
    listener.accept().close();
    it.waits_for(OUT);
    title(b"  then there is room:");
    say(b"  connect ", it.connect(listener.address()));
    say(b"  and again ", it.connect(listener.address()));
    it.close();
    inside.close();
    listener.close()
}
fn a_signal() {
    for (words, flags) in [
        (
            &b"a signal comes, and its handler doesn't ask to go on:"[..],
            0,
        ),
        (b"its handler asks to go on:", SA_RESTART),
    ] {
        title(words);
        let [listener, inside] = full();
        let (it, at) = (Tcp::new(0), listener.address());
        let handler = Action {
            handler: is_handled as *const () as u64,
            flags: flags | SA_RESTORER,
            restorer: back as *const () as u64,
            mask: 0,
        };
        let one = Caught::new(CONNECT, || handler.set(SIGUSR1), || it.connect(at));
        one.hears(SIGUSR1);
        one.has_handled(1);
        let sleeps = one.sleeps();
        say(b"  it sleeps on ", sleeps.into());
        if sleeps {
            listener.accept().close()
        }
        say(b"  connect ", one.answer());
        // The other program has gone, and this one has the same socket.
        say(b"  poll ", it.signs());
        say(b"  its error ", it.error());
        must(call(FCNTL, [it.0, SET_FLAGS, NONBLOCKING]));
        if !sleeps {
            say(b"  again ", it.connect(at));
            listener.accept().close()
        }
        it.waits_for(OUT);
        say(b"  then there is room ", it.connect(at));
        say(b"  and again ", it.connect(at));
        it.close();
        inside.close();
        listener.close()
    }
}
fn no_address() {
    title(b"what isn't an address:");
    let it = Tcp::new(0);
    let good = nobody();
    let from = &raw const good as u64;
    let connects = |of: u64, at: u64, len: u64| call(CONNECT, [of, at, len]);
    say(b"  15 bytes ", connects(it.0, from, 15));
    say(b"  none ", connects(it.0, from, 0));
    say(b"  a length of -1 ", connects(it.0, from, u32::MAX.into()));
    say(b"  nothing is mapped there ", connects(it.0, NOWHERE, 16));
    let other_family = [1u16, 0, 0, 0, 0, 0, 0, 0];
    say(b"  another family ", {
        connects(it.0, other_family.as_ptr() as u64, 16)
    });
    it.close();
    let pipe = Pipe::new().reader();
    say(b"  a pipe ", connects(pipe.0, from, 16));
    pipe.close();
    say(b"  nothing is open there ", connects(999, from, 16));
    title(b"no family, after a connect:");
    let [client, server] = Tcp::pair();
    let none = [0u16; 8];
    say(b"  connect ", connects(client.0, none.as_ptr() as u64, 16));
    server.waits_for(0);
    say(b"  poll at the other one ", server.signs());
    say(b"  its error ", server.error());
    say(b"  poll ", client.signs());
    say(b"  write ", client.sends(b"a"));
    let listener = Tcp::listens(1);
    say(b"  it connects anew ", client.connect(listener.address()));
    listener.close();
    client.close();
    server.close()
}

pub fn main(_: Start) {
    // So its packets stay in their order. On several CPUs a client can be connected a moment before the listener has counted it.
    takes_cpu(0);
    refused();
    again();
    has_to_wait();
    a_signal();
    no_address()
}
