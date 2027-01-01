#![no_std]
#![no_main]

//! How one end of a TCP connection hears that the other one has gone: with everything read, with something unread, broken off, or with its program
//! killed. tcp(7), socket(7), poll(2) and send(2) say which errors there are. They don't say which call tells which of them, how often, and what
//! becomes of bytes that had come before.
//!
//! `read` is `recvfrom` here and `write` is `sendto`, so that nobody waits and nobody gets a signal. The number behind `poll` is its bits: 1 in,
//! 4 out, 8 error, 16 hung up, 8192 the other side sends no more.

mod shared;
mod shared_tcp;
use shared::*;
use shared_tcp::*;

const KILL: u64 = number(62, 129);
const SIGPIPE: u32 = 13;

/// What a program does with its end.
#[derive(Clone, Copy)]
enum Does {
    Reads,
    Writes,
    AsksForTheError,
}
use Does::*;
fn all(it: Tcp, does: &[Does]) {
    for one in does {
        match one {
            Reads => say(b"    read ", it.takes()),
            Writes => say(b"    write ", it.sends(b"a")),
            AsksForTheError => say(b"    SO_ERROR ", it.error()),
        }
    }
}
/// Every order in which a program may come upon it.
const ORDERS: [(&[u8], [Does; 5]); 3] = [
    (
        b"  it reads first",
        [Reads, Reads, Writes, AsksForTheError, Reads],
    ),
    (
        b"  it writes first",
        [Writes, Writes, AsksForTheError, Reads, Reads],
    ),
    (
        b"  it asks for the error first",
        [AsksForTheError, AsksForTheError, Reads, Writes, Reads],
    ),
];
#[track_caller]
fn sends(from: Tcp, bytes: &[u8], to: Tcp) {
    say(b"    the other one has sent ", from.sends(bytes));
    to.waits_for(IN);
}
#[track_caller]
fn has_broken(it: Tcp) {
    it.waits_for(0);
    say(b"    poll ", it.signs());
}

fn unread() {
    title(b"the other one closes, and hasn't read all:");
    for (words, does) in ORDERS {
        title(words);
        let [client, server] = Tcp::pair();
        sends(client, b"hello", server);
        server.close();
        has_broken(client);
        all(client, &does);
        say(b"    poll ", client.signs());
        client.close()
    }
    title(b"the same, and it has sent something before:");
    for (words, does) in ORDERS {
        title(words);
        let [client, server] = Tcp::pair();
        sends(client, b"hello", server);
        sends(server, b"rest", client);
        server.close();
        has_broken(client);
        all(client, &does);
        client.close()
    }
}
fn broken_off() {
    title(b"the other one breaks off:");
    for (words, does) in ORDERS {
        title(words);
        let [client, server] = Tcp::pair();
        sends(server, b"rest", client);
        server.breaks_off();
        server.close();
        has_broken(client);
        all(client, &does);
        client.close()
    }
}
fn clean() {
    title(b"the other one closes, and has read all:");
    for (words, reads) in [
        (&b"  it reads, then writes"[..], true),
        (b"  it writes, then reads", false),
    ] {
        title(words);
        let [client, server] = Tcp::pair();
        sends(server, b"rest", client);
        server.close();
        client.waits_for(RDHUP);
        say(b"    poll ", client.signs());
        if reads {
            all(client, &[Reads, Reads])
        }
        all(client, &[Writes]);
        has_broken(client);
        all(client, &[Writes, AsksForTheError, Reads, Reads]);
        client.close()
    }
}
fn with_a_signal() {
    title(b"a write without MSG_NOSIGNAL:");
    let [client, server] = Tcp::pair();
    sends(client, b"hello", server);
    server.close();
    has_broken(client);
    for words in [
        &b"  how the program ends that hears of the break by it "[..],
        b"  and the next one ",
    ] {
        let child = fork();
        if child == 0 {
            call(WRITE, [client.0, b"a".as_ptr() as u64, 1]);
            exit(0)
        }
        let end = end_of(child);
        say(words, end.into());
        if end & 0x7f != 0 && end & 0x7f != SIGPIPE {
            stop(b"  another signal: ", end.into())
        }
    }
    client.close()
}
fn killed() {
    title(b"the other one's program is killed:");
    for (words, reads) in [(&b"  it has read all"[..], true), (b"  it hasn't", false)] {
        title(words);
        let [client, server] = Tcp::pair();
        say(b"    it gets ", client.sends(b"hello"));
        let ready = Pipe::new();
        let child = fork();
        if child == 0 {
            client.close();
            server.waits_for(IN);
            if reads {
                must(server.takes());
            }
            ready.writer().give(1);
            // Until the kill.
            loop {
                call(PPOLL, [0, 0, 0]);
            }
        }
        server.close();
        ready.reader().wait();
        must(call(KILL, [child, 9]));
        say(b"    how it ended ", end_of(child).into());
        client.waits_for(RDHUP);
        say(b"    poll ", client.signs());
        all(client, &[Reads, Reads]);
        client.close()
    }
}

pub fn main(_: Start) {
    unread();
    broken_off();
    clean();
    with_a_signal();
    killed()
}
