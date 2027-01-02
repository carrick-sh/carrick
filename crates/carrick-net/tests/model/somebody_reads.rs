//! Whoever reads from a socket for datagrams, sleeps there, or peeks, and what else can happen to it meanwhile.
use super::{
    datagram::{self, CantBind, NoMail, Reads, Sent},
    ports::Lets,
    post::{
        Here, Socket, ends, friend, has_mail, reads_at_once, says_what_is_there, stranger, there,
        this,
    },
    server::goes_back,
};
use carrick_kernel::model::{
    machine::join_all,
    platform::{top, whole},
};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering::SeqCst},
};

carrick_kernel::scenarios! {
    a_reader_and_a_message = a_reader_and_a_message::<SHIPS>, None, None;
    two_messages_and_two_readers = two_messages_and_two_readers::<SHIPS>, Some(1), Some(2);
    a_peek_beside_a_read = a_peek_beside_a_read::<SHIPS>, None, None;
    an_error_beside_a_message = an_error_beside_a_message::<SHIPS>, Some(2), Some(2);
    two_senders_and_room_for_one = two_senders_and_room_for_one::<SHIPS>, Some(3), Some(3);
    a_reader_beside_the_end_of_reading = a_reader_beside_the_end_of_reading::<SHIPS>, None, None;
    a_reader_beside_a_close = a_reader_beside_a_close::<SHIPS>, None, None;
    a_bind_beside_the_end = a_bind_beside_the_end::<SHIPS>, None, None;
}

/// This thread sleeps in a read, looks, or is about to.
fn gets_one<const SHIPS: bool>(here: &Here<SHIPS>, who: usize, socket: Socket<SHIPS>) {
    let got = here.reads(who, &socket, Reads::Takes);
    goes_back::<SHIPS>((got.expect("as many come as read"), socket))
}
/// One of each.
fn a_reader_and_a_message<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let (socket, sender) = (here.bound(this()), here.socket());
        let (its, letter) = (socket.clone(), here.letter(friend()));
        here.beside(move |here| gets_one(here, 1, its));
        assert_eq!(here.sends(&sender, letter, there()), Sent::Went);
        join_all::<SHIPS>();
        says_what_is_there(&socket);
        goes_back::<SHIPS>((socket, sender))
    })
}
/// Two of each. Nobody has to pass a wake on, and nobody sleeps beside a message.
fn two_messages_and_two_readers<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let (socket, sender) = (here.bound(this()), here.socket());
        let letters = [friend(), stranger()].map(|from| here.letter(from));
        for who in [1, 2] {
            let its = socket.clone();
            here.beside(move |here| gets_one(here, who, its))
        }
        for letter in letters {
            assert_eq!(here.sends(&sender, letter, there()), Sent::Went)
        }
        join_all::<SHIPS>();
        assert!(!has_mail(&socket), "two have come, and two have read");
        says_what_is_there(&socket);
        goes_back::<SHIPS>((socket, sender))
    })
}
/// Somebody peeks while another one takes the message. Whoever has it has all of it, and it counts until both let go.
fn a_peek_beside_a_read<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let (socket, sender) = (here.bound(this()), here.socket());
        let letter = here.letter(friend());
        assert_eq!(here.sends(&sender, letter, there()), Sent::Went);
        let its = socket.clone();
        here.beside(move |here| gets_one(here, 1, its));
        if let Some(got) = reads_at_once(&socket, Reads::Peeks) {
            assert_eq!(got.from(), friend());
            join_all::<SHIPS>();
            assert_eq!(here.messages(), 1, "somebody still has it");
            goes_back::<SHIPS>(got)
        }
        join_all::<SHIPS>();
        assert_eq!(here.messages(), 0, "nobody has it any more");
        goes_back::<SHIPS>((socket, sender))
    })
}
/// A socket sends to nobody, and a message comes for it. Whoever reads there twice hears of both, each once.
fn an_error_beside_a_message<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let (socket, sender) = (here.who_hears(), here.socket());
        let end = here.binds(&socket, (this(), Lets::NOTHING), here.room());
        end.expect("nobody has it");
        let [letter, to_nobody] = [friend(), there()].map(|from| here.letter(from));
        let its = socket.clone();
        here.beside(move |here| {
            let mut heard = [0, 0];
            for _ in 0..2 {
                let [messages, errors] = &mut heard;
                match here.reads(1, &its, Reads::Takes) {
                    Ok(got) => {
                        goes_back::<SHIPS>(got);
                        *messages += 1
                    }
                    Err(NoMail::NobodyWasThere) => *errors += 1,
                    Err(other) => panic!("nobody has ended it: {other:?}"),
                }
            }
            assert_eq!(heard, [1, 1], "messages and errors");
            goes_back::<SHIPS>(its)
        });
        assert_eq!(here.sends(&sender, letter, there()), Sent::Went);
        let nobody = here.sends(&socket, to_nobody, stranger());
        assert_eq!(nobody, Sent::NobodyIsThere);
        join_all::<SHIPS>();
        says_what_is_there(&socket);
        goes_back::<SHIPS>((socket, sender))
    })
}
/// One of the two is lost, whichever comes last.
fn two_senders_and_room_for_one<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let socket = here.socket_with(datagram::Holds(0));
        let end = here.binds(&socket, (this(), Lets::NOTHING), here.room());
        end.expect("nobody has it");
        let went = Arc::new(AtomicUsize::new(0));
        let sends = |from| {
            let (sender, letter, went) = (here.socket(), here.letter(from), went.clone());
            move |here: &Here<SHIPS>| {
                match here.sends(&sender, letter, there()) {
                    Sent::Went => drop(went.fetch_add(1, SeqCst)),
                    Sent::Lost => {}
                    Sent::NobodyIsThere => panic!("somebody was there all the time"),
                }
                goes_back::<SHIPS>(sender)
            }
        };
        let (one, other) = (sends(friend()), sends(stranger()));
        here.beside(one);
        other(here);
        join_all::<SHIPS>();
        assert_eq!(went.load(SeqCst), 1, "how many went");
        assert_eq!(here.messages(), 1, "the other one is lost");
        says_what_is_there(&socket);
        goes_back::<SHIPS>(socket)
    })
}
/// A thread sleeps in a read, looks, or is about to, and another one ends the reading. What was there can still be read.
fn a_reader_beside_the_end_of_reading<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let (socket, sender) = (here.bound(this()), here.socket());
        let (its, letter) = (socket.clone(), here.letter(friend()));
        here.beside(move |here| {
            let got = here.reads(1, &its, Reads::Takes);
            assert!(matches!(got, Err(NoMail::Ended)), "nothing was there");
            goes_back::<SHIPS>(its)
        });
        socket.ends_reading(&mut top());
        goes_back::<SHIPS>(());
        join_all::<SHIPS>();
        assert_eq!(here.sends(&sender, letter, there()), Sent::Went);
        let got = here.reads(0, &socket, Reads::Takes);
        goes_back::<SHIPS>((got.expect("it can still be read"), socket, sender))
    })
}
/// The same, and the other one closes the last number.
fn a_reader_beside_a_close<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let socket = here.bound(this());
        let its = socket.clone();
        here.beside(move |here| {
            let got = here.reads(1, &its, Reads::Takes);
            assert!(matches!(got, Err(NoMail::Closed)), "nothing was there");
            goes_back::<SHIPS>(its)
        });
        ends(&socket);
        goes_back::<SHIPS>(socket)
    })
}
/// A socket ends in the middle of its bind. Whoever of the two comes last gives the port back.
fn a_bind_beside_the_end<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let (socket, next) = (here.socket(), here.socket());
        let rooms = [(); 2].map(|()| here.room());
        let [room, other] = rooms;
        let its = socket.clone();
        here.beside(move |here| {
            match here.binds(&its, (this(), Lets::NOTHING), room) {
                Ok(_) | Err(CantBind::Closed) => {}
                Err(why) => panic!("nobody else wants the port: {why:?}"),
            }
            goes_back::<SHIPS>(its)
        });
        ends(&socket);
        join_all::<SHIPS>();
        let end = here.binds(&next, (this(), Lets::NOTHING), other);
        assert!(end.is_ok(), "the port isn't free after the end");
        goes_back::<SHIPS>((socket, next))
    })
}
