#![no_std]
#![no_main]

//! A thread sleeps in `accept`, in `recv`, in `send` or in `connect`, and another one does something to the same socket, or the other end does. Does
//! the thread hear of it, and what? The pages don't say what a `close` means for somebody who sleeps there.
//!
//! `/proc` says that it sleeps in its call, before and after. So nobody guesses.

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

/// More than any connection holds. So whoever sends that has to sleep, however much room there is.
const A_LOT: u64 = 32 << 20;
/// Nobody looks at the bytes, and the kernel only reads them: the same pages, all 0.
#[track_caller]
fn zeros() -> u64 {
    const READ_ONLY: u64 = 1;
    const PRIVATE_ANONYMOUS: u64 = 0x22;
    must(call(
        MMAP,
        [0, A_LOT, READ_ONLY, PRIVATE_ANONYMOUS, u64::MAX, 0],
    ))
}
static INTO: Memory<PAGE> = Memory([0; PAGE]);
fn receives(it: Tcp) -> InCall {
    let at = &raw const INTO as u64;
    InCall::new(RECVFROM, [it.0, at, PAGE as u64, MSG_TRUNC])
}
/// The bytes go unseen: tcp(7).
const MSG_TRUNC: u64 = 0x20;
fn in_accept() {
    title(b"a thread sleeps in accept, and another one closes the listener:");
    let listener = Tcp::listens(1);
    let at = listener.address();
    let one = InCall::new(ACCEPT4, [listener.0]);
    listener.close();
    say(b"  it sleeps on ", one.waits().into());
    let client = Tcp::new(0);
    say(b"  a client comes all the same ", client.connect(at));
    let accepted = one.answer();
    say(b"  accept gives a socket ", (accepted >= 0).into());
    Tcp(must(accepted)).close();
    client.close();
    say(b"  and the next client ", Tcp::new(0).connect(at));
    title(b"another one ends its reading:");
    let listener = Tcp::listens(1);
    let one = InCall::new(ACCEPT4, [listener.0]);
    say(b"  shutdown ", call(SHUTDOWN, [listener.0, SHUT_RD]));
    say(b"  accept ", one.answer());
    listener.close()
}
fn in_receive() {
    title(b"a thread sleeps in recv, and another one closes the socket:");
    let [here, there] = Tcp::pair();
    let one = receives(here);
    here.close();
    say(b"  it sleeps on ", one.waits().into());
    say(b"  the other end sends ", there.sends(b"hello"));
    say(b"  recv ", one.answer());
    // Nobody has the socket any more. So now it closes, and everything is read.
    there.waits_for(RDHUP);
    say(b"  poll at the other end ", there.signs());
    there.close();
    for (words, which) in [
        (&b"another one ends its reading:"[..], SHUT_RD),
        (b"another one ends its sending:", SHUT_WR),
    ] {
        title(words);
        let [here, there] = Tcp::pair();
        let one = receives(here);
        must(call(SHUTDOWN, [here.0, which]));
        let sleeps = one.waits();
        say(b"  it sleeps on ", sleeps.into());
        there.close();
        say(b"  recv ", one.answer());
        here.close()
    }
    for (words, breaks) in [
        (&b"the other end closes:"[..], false),
        (b"the other end breaks off:", true),
    ] {
        title(words);
        let [here, there] = Tcp::pair();
        let one = receives(here);
        if breaks {
            there.breaks_off()
        }
        there.close();
        say(b"  recv ", one.answer());
        say(b"  its error ", here.error());
        say(b"  once more ", here.takes());
        here.close()
    }
}
fn in_send() {
    let from = zeros();
    let sends = |it: Tcp| InCall::new(SENDTO, [it.0, from, A_LOT, MSG_NOSIGNAL]);
    let some = |answer: i64| {
        if answer > 0 && answer < A_LOT as i64 {
            say(b"  send has sent some of it ", 1)
        } else {
            say(b"  send ", answer)
        }
    };
    title(b"a thread sleeps in send, and another one closes the socket:");
    let [here, there] = Tcp::pair();
    let one = sends(here);
    here.close();
    say(b"  it sleeps on ", one.waits().into());
    let mut got = 0;
    while got < A_LOT {
        let at = &raw const INTO as u64;
        got += must(call(RECVFROM, [there.0, at, A_LOT, MSG_TRUNC]))
    }
    say(b"  the other end reads all ", is(got as i64, A_LOT));
    say(b"  send has sent all ", is(one.answer(), A_LOT));
    there.waits_for(RDHUP);
    say(b"  poll at the other end ", there.signs());
    there.close();
    title(b"another one ends its sending:");
    let [here, there] = Tcp::pair();
    let one = sends(here);
    must(call(SHUTDOWN, [here.0, SHUT_WR]));
    some(one.answer());
    say(b"  its error ", here.error());
    say(b"  once more ", here.sends(b"a"));
    here.close();
    there.close();
    title(b"another one ends its reading:");
    let [here, there] = Tcp::pair();
    let one = sends(here);
    must(call(SHUTDOWN, [here.0, SHUT_RD]));
    say(b"  it sleeps on ", one.waits().into());
    title(b"  and then the other end closes, and hasn't read it:");
    there.close();
    some(one.answer());
    say(b"  poll ", here.signs());
    say(b"  once more ", here.sends(b"a"));
    say(b"  its error ", here.error());
    here.close()
}
fn in_connect() {
    for (words, ends) in [
        (
            &b"a thread sleeps in connect, and another one closes the socket:"[..],
            None,
        ),
        (b"another one ends its reading:", Some(SHUT_RD)),
        (b"another one ends its sending:", Some(SHUT_WR)),
        (b"another one ends both:", Some(2)),
    ] {
        title(words);
        let listener = Tcp::listens(0);
        let at = listener.address();
        let inside = Tcp::gets_in(at);
        let it = Tcp::new(0);
        let one = InCall::new(CONNECT, [it.0, &raw const at as u64, Address::LEN]);
        match ends {
            None => it.close(),
            Some(which) => say(b"  shutdown ", call(SHUTDOWN, [it.0, which])),
        }
        let sleeps = one.waits();
        say(b"  it sleeps on ", sleeps.into());
        if sleeps {
            listener.accept().close()
        }
        say(b"  connect ", one.answer());
        if ends.is_some() {
            say(b"  poll ", it.signs());
            it.close()
        }
        inside.close();
        listener.close()
    }
}

pub fn main(_: Start) {
    // So its packets stay in their order.
    takes_cpu(0);
    in_accept();
    in_receive();
    in_send();
    in_connect()
}
