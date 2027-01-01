#![no_std]
#![no_main]

//! One end of a TCP connection ends one of its two directions, and goes on with the other: shutdown(2). The page says what each number means. It
//! doesn't say what the other end sees, what `poll` says at both, and what becomes of bytes that come after the end of reading.
//!
//! Nobody waits in a call here, as in `tcp_breaks`. The number behind `poll` is its bits: 1 in, 4 out, 8 error, 16 hung up, 8192 the other side
//! sends no more.

mod shared;
mod shared_tcp;
use shared::*;
use shared_tcp::*;

const SHUT_RDWR: u64 = 2;
const IOCTL: u64 = number(16, 29);
const FIONREAD: u64 = 0x541b;

fn ends(it: Tcp, which: u64) -> i64 {
    call(SHUTDOWN, [it.0, which])
}
#[track_caller]
fn polls(one: Tcp, other: Tcp) {
    say(b"  poll here ", one.signs());
    say(b"  and there ", other.signs());
}

/// Waits until so many bytes are there to be read: tcp(7), `FIONREAD`. `poll` can't tell, because whoever has ended its reading can always read.
#[track_caller]
fn has_come(it: Tcp, bytes: i32) {
    for _ in 0..10_000 {
        let mut there = 0i32;
        must(call(IOCTL, [it.0, FIONREAD, &raw mut there as u64]));
        if there == bytes {
            return;
        }
        let time = [0u64, 1_000_000];
        must(call(PPOLL, [0, 0, &raw const time as u64]));
    }
    stop(b"  nothing has come, after ten seconds ", bytes.into())
}

fn sends_no_more() {
    title(b"it ends its sending, after 4 bytes:");
    let [here, there] = Tcp::pair();
    say(b"  write ", here.sends(b"last"));
    say(b"  shutdown ", ends(here, SHUT_WR));
    there.waits_for(RDHUP);
    polls(here, there);
    say(b"  write here ", here.sends(b"a"));
    say(b"  the error that it has kept ", here.error());
    say(b"  read here ", here.takes());
    say(b"  read there ", there.takes());
    say(b"  again ", there.takes());
    say(b"  write there ", there.sends(b"more"));
    here.waits_for(IN);
    say(b"  read here ", here.takes());
    say(b"  again ", here.takes());
    say(b"  shutdown once more ", ends(here, SHUT_WR));
    title(b"and the other one does the same:");
    say(b"  shutdown there ", ends(there, SHUT_WR));
    here.waits_for(RDHUP);
    // Until the first one has said that it has heard, the other one's direction isn't over.
    there.waits_for(0);
    here.waits_for(0);
    polls(here, there);
    say(b"  read here ", here.takes());
    say(b"  write there ", there.sends(b"a"));
    for (words, which) in [
        (&b"  shutdown for reading "[..], SHUT_RD),
        (b"  for writing ", SHUT_WR),
    ] {
        say(words, ends(here, which))
    }
    here.close();
    there.close()
}
fn reads_no_more() {
    title(b"it ends its reading:");
    let [here, there] = Tcp::pair();
    say(b"  shutdown ", ends(here, SHUT_RD));
    polls(here, there);
    say(b"  read ", here.takes());
    say(b"  write there ", there.sends(b"late"));
    say(b"  write here ", here.sends(b"on"));
    there.waits_for(IN);
    say(b"  read there ", there.takes());
    has_come(here, 4);
    title(b"  after bytes have come all the same:");
    polls(here, there);
    say(b"  read ", here.takes());
    say(b"  again ", here.takes());
    say(b"  write there ", there.sends(b"more"));
    say(b"  write here ", here.sends(b"on"));
    there.waits_for(IN);
    has_come(here, 4);
    title(b"  it closes, and hasn't read the next ones:");
    here.close();
    there.waits_for(0);
    say(b"  poll there ", there.signs());
    say(b"  read there ", there.takes());
    say(b"  again ", there.takes());
    there.close()
}
fn both() {
    title(b"it ends both, and something is unread:");
    let [here, there] = Tcp::pair();
    say(b"  write there ", there.sends(b"unread"));
    here.waits_for(IN);
    say(b"  shutdown ", ends(here, SHUT_RDWR));
    there.waits_for(RDHUP);
    polls(here, there);
    say(b"  read here ", here.takes());
    say(b"  again ", here.takes());
    say(b"  write here ", here.sends(b"a"));
    say(b"  read there ", there.takes());
    say(b"  write there ", there.sends(b"a"));
    here.close();
    there.close()
}
fn nobody() {
    title(b"a socket that isn't connected:");
    let it = Tcp::new(0);
    say(b"  poll ", it.signs());
    for (words, which) in [
        (&b"  shutdown for reading "[..], SHUT_RD),
        (b"  for writing ", SHUT_WR),
        (b"  for both ", SHUT_RDWR),
        (b"  for nothing that there is ", 3),
    ] {
        say(words, ends(it, which))
    }
    it.close();
    let it = Tcp::listens(1);
    title(b"one that listens:");
    say(b"  poll ", it.signs());
    say(b"  shutdown for writing ", ends(it, SHUT_WR));
    say(b"  it still listens ", Tcp::new(0).connect(it.address()));
    it.waits_for(IN);
    let at = it.address();
    say(b"  shutdown for reading ", ends(it, SHUT_RD));
    say(b"  poll ", it.signs());
    say(b"  connect ", Tcp::new(0).connect(at));
    say(
        b"  its port ",
        is(at.port().into(), it.address().port().into()),
    );
    say(b"  listen ", call(LISTEN, [it.0, 1]));
    say(b"  connect ", Tcp::new(0).connect(it.address()));
    it.close()
}

pub fn main(_: Start) {
    sends_no_more();
    reads_no_more();
    both();
    nobody()
}
