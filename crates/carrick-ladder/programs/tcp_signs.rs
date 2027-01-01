#![no_std]
#![no_main]

//! What `poll` and `epoll` say about a socket in each of its states, and what an edge is for it: epoll(7), EPOLLET. An event loop hangs if one edge
//! never comes, and the page doesn't say what makes one for a socket. `epoll_edges` has asked that for pipes.
//!
//! The numbers are bits: 1 in, 4 out, 8 error, 16 hung up, 8192 the other side sends no more. Two edges before anybody asks are told as one. So before
//! each question this program waits until `poll` or the number of bytes shows that the news has come, and asks then.

mod shared;
mod shared_cpus;
mod shared_signals;
mod shared_tcp;
use shared::*;
use shared_cpus::takes_cpu;
use shared_signals::{AT_ONCE, EPOLLET, Epoll, OLD_EVENT};
use shared_tcp::*;

/// A set that watches one socket for the edges of everything.
struct Edges(Epoll);
impl Edges {
    #[track_caller]
    fn of(it: Tcp) -> Edges {
        let set = Epoll::new();
        set.add(it.0, (IN | OUT | RDHUP) as u32 | EPOLLET, 1);
        Edges(set)
    }
    #[track_caller]
    fn next(&self, milliseconds: u64) -> i64 {
        let mut event = OLD_EVENT;
        match self.0.wait_raw(&raw mut event as u64, 1, milliseconds) {
            0 => 0,
            1 => { event.events }.into(),
            answer => stop(b"  epoll_pwait says ", answer),
        }
    }
    /// The edge that is there now, or 0, and that it doesn't come once more.
    #[track_caller]
    fn say(&self, words: &[u8]) {
        self.say_within(words, AT_ONCE)
    }
    /// The same for one that has to come, and may need a moment. Without it this takes ten seconds, and says 0.
    #[track_caller]
    fn comes(&self, words: &[u8]) {
        self.say_within(words, 10_000)
    }
    #[track_caller]
    fn say_within(&self, words: &[u8], milliseconds: u64) {
        say(words, self.next(milliseconds));
        let again = self.next(AT_ONCE);
        if again != 0 {
            say(b"    and once more ", again)
        }
    }
    #[track_caller]
    fn end(self) {
        self.0.close()
    }
}

fn each_state() {
    title(b"what poll says, asked for everything:");
    let it = Tcp::new(0);
    say(b"  a new one ", it.each_sign());
    must(it.bind(Address::new(LOOPBACK, 0)));
    say(b"  it has an address ", it.each_sign());
    it.listen(0);
    say(b"  it listens ", it.each_sign());
    let inside = Tcp::gets_in(it.address());
    it.waits_for(IN);
    say(b"  one has come ", it.each_sign());
    say(b"  that one ", inside.each_sign());
    let outside = Tcp::begins(it.address());
    say(b"  one that isn't in ", outside.each_sign());
    for one in [outside, inside, it] {
        one.close()
    }
    let [here, there] = Tcp::pair();
    there.sends(b"hello");
    here.has_come(5);
    say(b"  something is there ", here.each_sign());
    must(call(SHUTDOWN, [there.0, SHUT_WR]));
    here.waits_for(RDHUP);
    say(b"  and then the end ", here.each_sign());
    must(here.takes());
    say(b"  all is read ", here.each_sign());
    here.close();
    there.close()
}
fn a_connect() {
    title(b"edges, and it was watched before its connect:");
    let listener = Tcp::listens(0);
    let it = Tcp::new(NONBLOCKING);
    let edges = Edges::of(it);
    edges.say(b"  at first ");
    it.connect(listener.address());
    it.waits_for(OUT);
    edges.comes(b"  it's connected ");
    title(b"another one has to wait until there is room:");
    let next = Tcp::new(NONBLOCKING);
    let its = Edges::of(next);
    its.say(b"  at first ");
    next.connect(listener.address());
    its.say(b"  it waits ");
    listener.accept().close();
    next.waits_for(OUT);
    its.comes(b"  there was room ");
    title(b"nobody listens:");
    let refused = Tcp::new(NONBLOCKING);
    let hears = Edges::of(refused);
    hears.say(b"  at first ");
    let nobody = Tcp::listens(1);
    let at = nobody.address();
    nobody.close();
    refused.connect(at);
    refused.waits_for(0);
    hears.comes(b"  it's refused ");
    for one in [edges, its, hears] {
        one.end()
    }
    for one in [it, next, refused, listener] {
        one.close()
    }
}
fn a_listener() {
    title(b"a listener's:");
    let listener = Tcp::listens(4);
    let edges = Edges::of(listener);
    edges.say(b"  at first ");
    let one = Tcp::gets_in(listener.address());
    listener.waits_for(IN);
    edges.comes(b"  one has come ");
    let two = Tcp::gets_in(listener.address());
    edges.comes(b"  another one, and nobody has accepted ");
    let first = listener.accept();
    edges.say(b"  one is accepted ");
    let second = listener.accept();
    edges.say(b"  both are ");
    must(call(SHUTDOWN, [listener.0, SHUT_RD]));
    edges.comes(b"  it has stopped listening ");
    edges.end();
    for it in [one, two, first, second, listener] {
        it.close()
    }
}
fn bytes() {
    title(b"bytes come, 5 at a time:");
    let [here, there] = Tcp::pair();
    let edges = Edges::of(here);
    edges.say(b"  at first ");
    there.sends(b"first");
    here.has_come(5);
    edges.comes(b"  the first 5 ");
    there.sends(b"other");
    here.has_come(10);
    edges.comes(b"  5 more, and nobody has read ");
    let mut bytes = [0u8; 3];
    let part = [here.0, bytes.as_mut_ptr() as u64, 3, MSG_DONTWAIT];
    must(call(RECVFROM, part));
    edges.say(b"  3 are read ");
    must(here.takes());
    edges.say(b"  all are read ");
    must(here.sends(b"back"));
    there.has_come(4);
    edges.say(b"  it has sent some itself ");
    must(there.takes());
    edges.say(b"  and the other end has read them ");
    edges.end();
    here.close();
    there.close()
}
fn ends() {
    title(b"ends:");
    let [here, there] = Tcp::pair();
    let edges = Edges::of(here);
    edges.say(b"  at first ");
    must(call(SHUTDOWN, [there.0, SHUT_WR]));
    here.waits_for(RDHUP);
    edges.comes(b"  the other one sends no more ");
    must(call(SHUTDOWN, [here.0, SHUT_WR]));
    here.waits_for(0);
    there.waits_for(0);
    edges.comes(b"  and it itself doesn't ");
    edges.end();
    here.close();
    there.close();
    title(b"it ends its own reading:");
    let [here, there] = Tcp::pair();
    let edges = Edges::of(here);
    edges.say(b"  at first ");
    must(call(SHUTDOWN, [here.0, SHUT_RD]));
    edges.comes(b"  and then ");
    there.sends(b"hello");
    here.has_come(5);
    edges.comes(b"  bytes come all the same ");
    edges.end();
    here.close();
    there.close();
    for (words, unread) in [
        (&b"the other one closes:"[..], false),
        (b"the other one closes, and hasn't read all:", true),
    ] {
        title(words);
        let [here, there] = Tcp::pair();
        if unread {
            here.sends(b"hello");
            there.has_come(5)
        }
        let edges = Edges::of(here);
        edges.say(b"  at first ");
        there.close();
        here.waits_for(RDHUP);
        edges.comes(b"  and then ");
        say(b"  its error ", here.error());
        edges.say(b"  nothing new comes of that ");
        edges.end();
        here.close()
    }
}
/// A program that writes until there is no more room, and then sleeps until the next edge. If one were missing, it would sleep for ever.
fn room() {
    title(b"a lot, and its writer sleeps until the next edge:");
    const PIECE: usize = 16_384;
    const ALL: u64 = 32 << 20;
    static mut PIECES: Memory<PIECE> = Memory([0; PIECE]);
    let bytes = &raw mut PIECES as u64;
    let [here, there] = Tcp::pair();
    let is_full = Pipe::new();
    let child = fork();
    if child == 0 {
        here.close();
        // It reads nothing before the writer has found no room. So that happens, however fast this one is.
        is_full.reader().wait();
        let mut got = 0;
        loop {
            match must(call(READ, [there.0, bytes, PIECE as u64])) {
                0 => break,
                more => got += more,
            }
        }
        exit((got != ALL).into())
    }
    there.close();
    let mut is_full = Some(is_full.writer());
    let edges = Edges::of(here);
    let mut sent = 0;
    while sent < ALL {
        let rest = (ALL - sent).min(PIECE as u64);
        match call(SENDTO, [here.0, bytes, rest, MSG_DONTWAIT]) {
            -11 => {
                if let Some(first) = is_full.take() {
                    title(b"  there is no room");
                    first.give(1);
                    first.close()
                }
                // Ten seconds are for somebody who would never hear of it.
                if edges.next(10_000) & i64::from(OUT) == 0 {
                    stop(
                        b"  no edge says that there is room. Bytes sent: ",
                        sent as i64,
                    )
                }
            }
            answer => sent += must(answer),
        }
    }
    say(b"  all are sent ", is(sent as i64, ALL));
    must(call(SHUTDOWN, [here.0, SHUT_WR]));
    ended(child, 0);
    title(b"  and all have come");
    edges.end();
    here.close()
}

pub fn main(_: Start) {
    // So its packets stay in their order.
    takes_cpu(0);
    each_state();
    a_connect();
    a_listener();
    bytes();
    ends();
    room()
}
