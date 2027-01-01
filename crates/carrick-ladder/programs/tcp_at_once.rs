#![no_std]
#![no_main]

//! Two threads have one socket, and both wait there as something goes wrong. An error is told once: socket(7), `SO_ERROR`. What the other one hears, no
//! page says. Who is first isn't said here, because nobody decides that.
//!
//! And a thread that asks for the socket's name while others write there and end that: no wait of theirs is its own.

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

static INTO: Memory<PAGE> = Memory([0; PAGE]);
fn receives(it: Tcp) -> InCall {
    InCall::new(RECVFROM, [it.0, &raw const INTO as u64, PAGE as u64, 0])
}
/// Both answers, the smaller one first.
fn both(words: &[u8], all: [InCall; 2]) {
    let [one, other] = all.map(|it| it.answer());
    title(words);
    say(b"    one of them ", one.min(other));
    say(b"    the other one ", one.max(other))
}
fn in_connect() {
    for (words, ends) in [
        (&b"two sleep in connect, and the listener closes:"[..], None),
        (b"and another one ends its sending:", Some(SHUT_WR)),
    ] {
        title(words);
        let listener = Tcp::listens(0);
        let at = listener.address();
        let inside = Tcp::gets_in(at);
        let it = Tcp::new(0);
        let to = [it.0, &raw const at as u64, Address::LEN];
        let all = [(); 2].map(|()| InCall::new(CONNECT, to));
        if let Some(which) = ends {
            say(b"  shutdown ", call(SHUTDOWN, [it.0, which]))
        } else {
            listener.close()
        }
        both(b"  they hear", all);
        say(b"  poll ", it.signs());
        say(b"  its error ", it.error());
        if ends.is_some() {
            listener.close()
        }
        for one in [it, inside] {
            one.close()
        }
    }
}
fn in_receive() {
    for (words, breaks) in [
        (
            &b"two sleep in recv, and the other end breaks off:"[..],
            true,
        ),
        (b"and the other end closes:", false),
    ] {
        title(words);
        let [here, there] = Tcp::pair();
        let all = [(); 2].map(|()| receives(here));
        if breaks {
            there.breaks_off()
        }
        there.close();
        both(b"  they hear", all);
        say(b"  poll ", here.signs());
        say(b"  its error ", here.error());
        here.close()
    }
}
/// More than any connection holds.
const A_LOT: u64 = 32 << 20;
fn its_name() {
    title(b"two sleep in send, and a third one asks for the name:");
    const READ_ONLY: u64 = 1;
    const PRIVATE_ANONYMOUS: u64 = 0x22;
    let nowhere = [0, A_LOT, READ_ONLY, PRIVATE_ANONYMOUS, u64::MAX, 0];
    let from = must(call(MMAP, nowhere));
    let [here, there] = Tcp::pair();
    let all = [(); 2].map(|()| InCall::new(SENDTO, [here.0, from, A_LOT, MSG_NOSIGNAL]));
    say(b"  it has a port ", (here.address().port() != 0).into());
    say(b"  shutdown ", call(SHUTDOWN, [here.0, SHUT_WR]));
    say(b"  it has a port ", (here.address().port() != 0).into());
    // How much the first one has sent is its own affair, and the second one may have sent some too, or hears that it can't.
    for one in all {
        let answer = one.answer();
        say(
            b"  some of it, or EPIPE ",
            (answer == -32 || answer > 0 && answer < A_LOT as i64).into(),
        )
    }
    here.close();
    there.close()
}

pub fn main(_: Start) {
    // So its packets stay in their order.
    takes_cpu(0);
    in_connect();
    in_receive();
    its_name()
}
