#![no_std]
#![no_main]

//! A listener has a queue: listen(2). How many get into it, what becomes of one more, and what everybody hears if the listener goes. And what an
//! `accept` gives whose client has sent something already, or has gone.
//!
//! Nobody waits in a call here. Somebody who doesn't get in shows that by not being connected as long as the queue is full, and Linux lets it try
//! again after a second. So this program takes a few seconds there, and none of its answers depends on them. The number behind `poll` is its bits:
//! 1 in, 4 out, 8 error, 16 hung up, 8192 the other side sends no more.

mod shared;
mod shared_cpus;
mod shared_tcp;
use shared::*;
use shared_cpus::takes_cpu;
use shared_tcp::*;

const MOST: usize = 8;

/// So many get in, and then one doesn't. It isn't connected, and the last of these is the one.
#[track_caller]
fn fills(listener: Tcp, room: usize) -> [Tcp; MOST] {
    let mut all = [Tcp(0); MOST];
    for one in &mut all[..room] {
        *one = Tcp::gets_in(listener.address())
    }
    all[room] = Tcp::begins(listener.address());
    all
}
fn how_many() {
    title(b"a queue of this length, and one more than fits:");
    for length in [0, 1, 4] {
        say(b"  ", length as i64);
        let listener = Tcp::listens(length);
        let room = length as usize + 1;
        let all = fills(listener, room);
        say(b"    poll at one that is in ", all[0].signs());
        say(b"    at the one more ", all[room].signs());
        say(
            b"    its connect again ",
            all[room].connect(listener.address()),
        );
        say(b"    its error ", all[room].error());
        say(b"    it writes ", all[room].sends(b"a"));
        say(b"    it reads ", all[room].takes());
        say(b"    poll at the listener ", listener.signs());
        listener.accept().close();
        all[room].waits_for(OUT);
        title(b"    after an accept it's connected:");
        say(b"    poll ", all[room].signs());
        let mut accepted = 0;
        for _ in 0..room {
            listener.waits_for(IN);
            listener.accept().close();
            accepted += 1
        }
        say(b"    so many more were accepted ", accepted);
        say(b"    poll at the listener ", listener.signs());
        all[..=room].iter().for_each(|one| one.close());
        listener.close()
    }
}
fn grows() {
    title(b"the queue gets longer, and nobody accepts:");
    let listener = Tcp::listens(0);
    let all = fills(listener, 1);
    say(b"  at the one more ", all[1].signs());
    say(b"  listen ", call(LISTEN, [listener.0, 4]));
    all[1].waits_for(OUT);
    say(b"  and then ", all[1].signs());
    all[..2].iter().for_each(|one| one.close());
    listener.close()
}
fn goes() {
    for (words, closes) in [
        (&b"the listener closes:"[..], true),
        (b"the listener ends its reading:", false),
    ] {
        title(words);
        let listener = Tcp::listens(0);
        let [inside, outside, ..] = fills(listener, 1);
        say(b"  one that is in has sent ", inside.sends(b"hello"));
        if closes {
            listener.close()
        } else {
            say(b"  shutdown ", call(SHUTDOWN, [listener.0, SHUT_RD]))
        }
        inside.waits_for(0);
        title(b"  one that was in:");
        say(b"    poll ", inside.signs());
        say(b"    read ", inside.takes());
        say(b"    again ", inside.takes());
        outside.waits_for(0);
        title(b"  the one more:");
        say(b"    poll ", outside.signs());
        say(b"    its error ", outside.error());
        say(b"    poll ", outside.signs());
        say(b"    read ", outside.takes());
        say(b"    write ", outside.sends(b"a"));
        inside.close();
        outside.close();
        if !closes {
            say(b"  accept ", call(ACCEPT4, [listener.0, 0, 0, NONBLOCKING]));
            listener.close()
        }
    }
}
fn before_the_accept() {
    title(b"what a client does before the accept:");
    title(b"  it sends:");
    let listener = Tcp::listens(4);
    let client = Tcp::gets_in(listener.address());
    say(b"    write ", client.sends(b"early"));
    let server = listener.accept();
    server.waits_for(IN);
    say(b"    read ", server.takes());
    server.close();
    client.close();
    title(b"  it sends and closes:");
    let client = Tcp::gets_in(listener.address());
    say(b"    write ", client.sends(b"early"));
    client.close();
    listener.waits_for(IN);
    let server = listener.accept();
    server.waits_for(RDHUP);
    say(b"    poll ", server.signs());
    say(b"    read ", server.takes());
    say(b"    again ", server.takes());
    server.close();
    title(b"  it sends and breaks off:");
    let client = Tcp::gets_in(listener.address());
    say(b"    write ", client.sends(b"early"));
    client.breaks_off();
    client.close();
    listener.waits_for(IN);
    let server = listener.accept();
    server.waits_for(0);
    say(b"    poll ", server.signs());
    say(b"    read ", server.takes());
    say(b"    again ", server.takes());
    say(b"    and again ", server.takes());
    server.close();
    listener.close()
}
fn wrong_ones() {
    title(b"who can't accept or listen:");
    let accepts = |it: Tcp| call(ACCEPT4, [it.0, 0, 0, NONBLOCKING]);
    let it = Tcp::new(NONBLOCKING);
    say(b"  a new socket accepts ", accepts(it));
    say(b"  it listens without an address ", call(LISTEN, [it.0, 1]));
    say(b"  and has a port then ", (it.address().port() != 0).into());
    say(b"  nobody is there ", accepts(it));
    say(
        b"  a flag that there isn't ",
        call(ACCEPT4, [it.0, 0, 0, 1]),
    );
    it.close();
    let it = Tcp::listens(u32::MAX as u64);
    let three = [(); 3].map(|()| Tcp::gets_in(it.address()));
    say(b"  a length of -1, and so many get in ", 3);
    three.iter().for_each(|one| one.close());
    it.close();
    let [client, server] = Tcp::pair();
    say(b"  a client accepts ", accepts(client));
    say(b"  a client listens ", call(LISTEN, [client.0, 1]));
    say(b"  a server listens ", call(LISTEN, [server.0, 1]));
    client.close();
    server.close();
    let pipe = Pipe::new().reader();
    say(b"  a pipe accepts ", accepts(Tcp(pipe.0)));
    say(b"  a pipe listens ", call(LISTEN, [pipe.0, 1]));
    pipe.close();
    say(b"  nothing accepts ", accepts(Tcp(999)));
    say(b"  nothing listens ", call(LISTEN, [999, 1]))
}

pub fn main(_: Start) {
    // So its packets stay in their order. On several CPUs a client can be connected a moment before the listener has counted it.
    takes_cpu(0);
    how_many();
    grows();
    goes();
    before_the_accept();
    wrong_ones()
}
