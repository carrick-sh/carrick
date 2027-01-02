#![no_std]
#![no_main]

//! What is left once a connection has broken: an error that `SO_ERROR` can't write down, because there is no place for it, and a port that the program has
//! named itself. Does the next one get the error, and does the port stay?

mod shared;
mod shared_tcp;
use shared::*;
use shared_tcp::*;

/// The address of somebody who listened there until now.
#[track_caller]
fn nobody() -> Address {
    let listener = Tcp::listens(1);
    let at = listener.address();
    listener.close();
    at
}
fn an_error_without_a_place() {
    title(b"SO_ERROR, and its answer can't be written:");
    let it = Tcp::begins(nobody());
    it.waits_for(ERR);
    let (error, len) = (0i32, 4u32);
    let asks = |to: u64, len: u64| call(GETSOCKOPT, [it.0, SOL_SOCKET, SO_ERROR, to, len]);
    say(
        b"  there is no length ",
        asks(&raw const error as u64, NOWHERE),
    );
    say(b"  poll ", it.signs());
    say(
        b"  there is no place ",
        asks(NOWHERE, &raw const len as u64),
    );
    say(b"  poll ", it.signs());
    say(b"  its error ", it.error());
    it.close()
}
fn a_port_of_its_own() {
    title(b"a program has named its port, and the connect breaks:");
    let listener = Tcp::listens(1);
    let named = nobody();
    let it = Tcp::new(NONBLOCKING);
    must(it.bind(named));
    let answer = it.connect(listener.address());
    if answer != IN_PROGRESS {
        stop(b"  a connect says ", answer)
    }
    let there = listener.accept();
    there.breaks_off();
    there.close();
    it.waits_for(ERR);
    say(b"  connect ", it.connect(listener.address()));
    let has = |other: Tcp| is(other.address().port().into(), named.port().into());
    say(b"  it still says that port ", has(it));
    say(b"  and again ", it.connect(listener.address()));
    say(b"  it still says that port ", has(it));
    let next = Tcp::new(0);
    say(b"  somebody else binds there ", next.bind(named));
    say(b"  a bind of its own ", it.bind(named));
    for one in [listener, it, next] {
        one.close()
    }
}

pub fn main(_: Start) {
    an_error_without_a_place();
    a_port_of_its_own()
}
