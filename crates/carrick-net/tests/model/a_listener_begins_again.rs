//! A socket stops listening, and begins again or connects: `shutdown`, and then `listen` or `connect`. Each listener is a new one, with the same face.
use super::{
    Phase,
    a_listener_goes::{come, is_whole},
    face::Signs,
    listener::{Began, CantListen, IfFull, No},
    server::{Close, Fate, Here, Server, all, closes, fate, goes_back, looks, most, this},
};
use carrick_kernel::{
    lookout::There,
    model::{
        machine::join_all,
        platform::{top, whole},
    },
};

carrick_kernel::scenarios! {
    a_client_beside_a_stop_and_a_listen = a_client_beside_both::<SHIPS>, Some(2), Some(2);
    an_accept_beside_a_stop_and_a_listen = an_accept_beside_both::<SHIPS>, None, None;
    a_stop_beside_the_last_close = a_stop_beside_the_last_close::<SHIPS>, Some(3), Some(3);
    a_late_word_beside_the_next_listener = a_late_word::<SHIPS>, None, None;
    a_listener_after_a_refused_connect = after_a_refused_connect::<SHIPS>, None, None;
    a_watcher_beside_a_refused_connect = a_watcher_beside_a_refusal::<SHIPS>, None, None;
    a_client_beside_the_first_listen = a_client_beside_the_first_listen::<SHIPS>, Some(3), Some(3);
    a_stop_beside_the_first_listen = a_stop_beside_the_first_listen::<SHIPS>, Some(3), Some(3);
    a_close_beside_the_first_listen = a_close_beside_the_first_listen::<SHIPS>, Some(1), Some(2);
    a_watcher_beside_the_first_listen = a_watcher_beside_the_first_listen::<SHIPS>, Some(2), Some(2);
    a_client_and_a_stop_beside_the_first_listen = a_client_and_a_stop::<SHIPS>, Some(2), Some(3);
    an_accept_lets_one_in_beside_a_stop = an_accept_lets_one_in::<SHIPS>, Some(3), Some(3);
    a_connect_after_a_stop = a_connect_after_a_stop::<SHIPS>, None, None;
    a_port_stays_with_its_socket = a_port_stays::<SHIPS>, None, None;
    somebody_else_listens_there = somebody_else_listens_there::<SHIPS>, None, None;
}

/// It stops. Nobody is there any more, whoever was in its queue.
fn stops<const SHIPS: bool>(server: &Server<SHIPS>) -> super::server::Claim<SHIPS> {
    let claim = server.stops().expect("nobody else has ended it");
    let shows = looks(&server.face);
    assert_eq!(
        shows.phase,
        Phase::Stopped,
        "it has stopped, and nobody is told"
    );
    assert_eq!(
        shows.bytes,
        There::Nothing,
        "it has stopped, and says that somebody is there"
    );
    claim
}
/// Accepts all that are there, and says how many that were.
fn accepts_all<const SHIPS: bool>(server: &Server<SHIPS>) -> usize {
    let next = || server.accepts_at_once().expect("it listens");
    core::iter::from_fn(next).map(closes).count()
}
/// One is in the queue, and one stands at the door. The socket stops and begins again, as another client comes. That one is with the old listener, or with
/// the new one, or nobody listens just then. Of the first two nobody is in the new queue.
fn a_client_beside_both<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let server = here.listens(most(1));
        let (client, again) = (
            here.client(),
            here.next(server.face.clone(), this(), most(1)),
        );
        let late = client.face.clone();
        let (ways, stand) = come::<SHIPS, 2>(here);
        here.beside(move |here| drop(here.connects(client, IfFull::ToTheDoor)));
        let claim = stops(&server);
        let fates = ways.each_ref().map(fate);
        let want = [Fate::Breaks, Fate::Refused];
        assert_eq!(fates, want, "what those hear who came before the stop");
        let heard = looks(&again.face).came;
        let again = here.begins(again.with(claim)).expect("it has the port");
        join_all::<SHIPS>();
        again.says_what_is_there();
        let shows = looks(&again.face);
        let is_news = shows.bytes == There::Nothing || shows.came > heard;
        assert!(is_news, "a client came, and that was no news");
        let is_in = accepts_all(&again) == 1;
        assert_eq!(
            is_in,
            fate(&late) == Fate::Accepted,
            "who is in the new queue"
        );
        goes_back::<SHIPS>((ways, stand, late, server));
        here.stops(again)
    })
}
/// Somebody is in an accept as the socket stops and begins again, and no client ever comes. That call is over, also if it goes to sleep only now.
fn an_accept_beside_both<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let server = here.listens(most(1));
        let again = here.next(server.face.clone(), this(), most(1));
        let its = server.clone();
        here.beside(move |here| {
            let it = here.accepts(1, &its).map(|_| ());
            assert!(matches!(it, Err(No::Stopped)), "nobody comes: {it:?}");
            goes_back::<SHIPS>(its)
        });
        let claim = stops(&server);
        let again = here.begins(again.with(claim)).expect("it has the port");
        join_all::<SHIPS>();
        again.is_empty();
        goes_back::<SHIPS>(server);
        here.stops(again)
    })
}
/// One thread stops a socket, and another one closes its handle. Whichever is the last one, the port is free, and each client hears of one end.
fn a_stop_beside_the_last_close<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let server = here.listens(most(1));
        let (ways, stand) = come::<SHIPS, 2>(here);
        let its = server.clone();
        here.beside(move |here| here.goes(its, Close::Shutdown));
        here.goes(server, Close::EndsTheWaits);
        join_all::<SHIPS>();
        here.is_free(this());
        assert_eq!(ways.each_ref().map(fate), [Fate::Breaks, Fate::Refused]);
        goes_back::<SHIPS>((ways, stand))
    })
}
/// Somebody makes the queue longer as the socket stops and begins again. What that says of the old queue never reaches the face of the new one.
fn a_late_word<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let server = here.listens(most(1));
        let again = here.next(server.face.clone(), this(), most(1));
        let old = server.clone();
        here.beside(move |_| {
            old.listening.has_room_for(&mut top(), most(3));
            goes_back::<SHIPS>(old)
        });
        let claim = stops(&server);
        let again = here.begins(again.with(claim)).expect("it has the port");
        join_all::<SHIPS>();
        again.is_empty();
        goes_back::<SHIPS>(server);
        here.stops(again)
    })
}
/// A socket's connect was refused, which was news. Then it listens. Whoever has heard of the first hears of a client too.
fn after_a_refused_connect<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let (first, client) = (here.client(), here.client());
        let face = first.face.clone();
        let refused = here.connects(first, IfFull::SaysSo);
        assert!(matches!(refused, Err(No::NobodyListens)), "nobody listens");
        let bound = here.binds_with(face.clone(), this(), most(1));
        // Its next call has told the program.
        face.is_new_again(&mut top());
        assert_eq!(looks(&face).phase, Phase::New, "it's as good as new");
        here.watches(&face, |it| it.bytes == There::Something);
        let server = here.begins(bound).expect("a refused one may listen");
        let stands = here.connects(client, IfFull::SaysSo);
        goes_back::<SHIPS>(stands.expect("it listens now"));
        join_all::<SHIPS>();
        server.says_what_is_there();
        goes_back::<SHIPS>(face);
        here.stops(server)
    })
}
/// Nobody listens where a socket connects. Its thread hears that, and the socket is as good as new. Another one polls it, and has seen that it connects.
/// As `poll` does on Linux, it finds something to say of a new socket. So it mustn't sleep there, whenever it comes.
fn a_watcher_beside_a_refusal<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let client = here.client();
        let (face, its) = (client.face.clone(), client.face.clone());
        here.beside(move |here| {
            if looks(&its).phase == Phase::Connecting {
                let asked = Signs {
                    is_new: true,
                    ..Signs::default()
                };
                let shows = here.waits_for_any_of(1, &its, asked);
                assert_ne!(shows.phase, Phase::Connecting, "it wakes too early")
            }
            goes_back::<SHIPS>(its)
        });
        let refused = here.connects(client, IfFull::SaysSo);
        assert!(matches!(refused, Err(No::NobodyListens)), "nobody listens");
        face.is_new_again(&mut top());
        join_all::<SHIPS>();
        goes_back::<SHIPS>(face)
    })
}
/// A socket's connect was refused, and then it listens. A client comes at that very moment, and whoever watches the socket hears of it.
fn a_client_beside_the_first_listen<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let (first, client) = (here.client(), here.client());
        let face = first.face.clone();
        let refused = here.connects(first, IfFull::SaysSo);
        assert!(matches!(refused, Err(No::NobodyListens)), "nobody listens");
        let bound = here.binds_with(face.clone(), this(), most(1));
        here.beside(move |here| drop(here.connects(client, IfFull::SaysSo)));
        let server = here.begins(bound).expect("a refused one may listen");
        join_all::<SHIPS>();
        server.says_what_is_there();
        goes_back::<SHIPS>(face);
        here.stops(server)
    })
}
/// A client comes as soon as it finds the listener, and another thread stops it, whether the `listen` has returned or not. One of the two has the claim
/// after that, and nobody listens.
fn a_stop_beside_the_first_listen<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let (client, bound) = (here.client(), here.binds_with(here.face(), this(), most(1)));
        let (server, way) = (bound.server.clone(), client.face.clone());
        here.beside(move |here| {
            let begins = here.begins_beside_an_end(bound);
            let (server, began) = begins.expect("it's new, and nobody listens");
            match began {
                // The stop has the claim, or it is still to come.
                Began::Listens => {}
                Began::Stopped(claim) => here.gives_back(Ok(claim)),
                Began::Closed => panic!("it was a stop"),
            }
            goes_back::<SHIPS>(server)
        });
        let is_in = here.connects(client, IfFull::SaysSo).is_ok();
        if let Some(claim) = server.stops() {
            here.gives_back(Ok(claim))
        }
        join_all::<SHIPS>();
        let phase = looks(&server.face).phase;
        assert_eq!(
            phase,
            Phase::Stopped,
            "a stop came early, and it listens on"
        );
        let want = if is_in { Fate::Breaks } else { Fate::Refused };
        assert_eq!(fate(&way), want, "what the client hears");
        goes_back::<SHIPS>((server, way));
        here.is_free(this())
    })
}
/// The same with a close that ends the waits, and somebody is in an accept already. That call hears that it's over.
fn a_close_beside_the_first_listen<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let bound = here.binds_with(here.face(), this(), most(1));
        let (server, its) = (bound.server.clone(), bound.server.clone());
        here.beside(move |here| {
            let begins = here.begins_beside_an_end(bound);
            let (server, began) = begins.expect("it's new, and nobody listens");
            assert!(
                matches!(began, Began::Listens | Began::Closed),
                "it was a close"
            );
            goes_back::<SHIPS>(server)
        });
        here.beside(move |here| {
            let it = here.accepts(2, &its).map(|_| ());
            assert!(matches!(it, Err(No::Stopped)), "nobody comes: {it:?}");
            goes_back::<SHIPS>(its)
        });
        here.goes(server, Close::EndsTheWaits);
        join_all::<SHIPS>();
        here.is_free(this())
    })
}
/// Somebody watches the socket. A client comes as soon as it finds the listener, and another one after the `listen`. Whoever hears that somebody is there
/// can accept that one, whether the `listen` has returned or not.
fn a_watcher_beside_the_first_listen<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let (client, later) = (here.client(), here.client());
        let bound = here.binds_with(here.face(), this(), most(2));
        let (its, mut heard) = (bound.server.clone(), looks(&bound.server.face));
        here.beside(move |here| {
            here.hears(1, &its.face, |it| it.bytes == There::Something, &mut heard);
            match its.accepts_at_once() {
                Ok(Some(it)) => closes(it),
                Ok(None) => panic!("somebody is there, and an accept finds nobody"),
                Err(why) => panic!("somebody is there, and an accept hears: {why:?}"),
            }
            goes_back::<SHIPS>(its)
        });
        here.beside(move |here| drop(here.connects(client, IfFull::SaysSo)));
        let server = here.begins(bound).expect("it's new, and nobody listens");
        drop(here.connects(later, IfFull::SaysSo));
        join_all::<SHIPS>();
        here.stops(server)
    })
}
/// A client comes and another thread stops the listener, both before its `listen` has returned or after that. The client hears of one end.
fn a_client_and_a_stop<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let (client, bound) = (here.client(), here.binds_with(here.face(), this(), most(1)));
        let (server, way) = (bound.server.clone(), client.face.clone());
        let its = server.clone();
        here.beside(move |here| here.goes(its, Close::Shutdown));
        here.beside(move |here| drop(here.connects(client, IfFull::SaysSo)));
        let begins = here.begins_beside_an_end(bound);
        let (its, began) = begins.expect("it's new, and nobody listens");
        if let Began::Stopped(claim) = began {
            here.gives_back(Ok(claim))
        }
        join_all::<SHIPS>();
        let shows = looks(&server.face);
        assert_eq!(
            (shows.phase, shows.bytes),
            (Phase::Stopped, There::Nothing),
            "what a socket shows that has stopped"
        );
        let heard = fate(&way);
        assert_ne!(heard, Fate::Accepted, "nobody has accepted it");
        goes_back::<SHIPS>((its, server, way));
        here.is_free(this())
    })
}
/// An accept has just taken one and let in the next one, and the socket stops. What the accept says of the queue comes too late, and nobody believes it.
fn an_accept_lets_one_in<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let server = here.listens(most(1));
        let (ways, stand) = come::<SHIPS, 2>(here);
        let its = server.clone();
        here.beside(move |_| {
            let it = its.accepts_at_once();
            if let Ok(Some(it)) = it {
                closes(it)
            }
            goes_back::<SHIPS>(its)
        });
        let claim = server.stops().expect("nobody else has ended it");
        here.gives_back(Ok(claim));
        join_all::<SHIPS>();
        let bytes = looks(&server.face).bytes;
        assert_eq!(
            bytes,
            There::Nothing,
            "it has stopped, and an accept says that somebody is there"
        );
        let fates = ways.each_ref().map(fate);
        let is_right =
            fates == [Fate::Breaks, Fate::Refused] || fates == [Fate::Accepted, Fate::Breaks];
        assert!(is_right, "what each client hears: {fates:?}");
        goes_back::<SHIPS>((ways, stand, server))
    })
}
/// As on Linux. Nothing of the old queue shows at the connection.
fn a_connect_after_a_stop<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let server = here.listens(most(1));
        let (ways, stand) = come::<SHIPS, 2>(here);
        let claim = stops(&server);
        here.gives_back(Ok(claim));
        let client = here.client_with(&server.face);
        let other = here.listens(most(1));
        let stands = here.connects(client, IfFull::SaysSo);
        is_whole(looks(&server.face));
        goes_back::<SHIPS>((stands, ways, stand, server));
        here.stops(other)
    })
}
/// Between a stop and the next `listen` nobody else gets the port.
fn a_port_stays<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let server = here.listens(most(1));
        let claim = stops(&server);
        let other = here.claims(this(), here.room());
        assert!(
            other.is_err(),
            "somebody else gets the port of a socket that has stopped"
        );
        let again = here.next(server.face.clone(), this(), most(1));
        let again = here.begins(again.with(claim)).expect("it has the port");
        goes_back::<SHIPS>(server);
        here.stops(again)
    })
}
/// Another one listens there. The `listen` says so, and the socket can still connect.
fn somebody_else_listens_there<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let face = here.face();
        let [one, other] =
            [here.face(), face.clone()].map(|face| here.shares(face, all(), most(1)));
        let server = here.begins(one).expect("nobody else listens");
        let why = here.begins(other).map(|_| ());
        assert!(matches!(why, Err(CantListen::Taken)), "{why:?}");
        let phase = looks(&face).phase;
        assert_eq!(phase, Phase::New, "its port is taken, and it is as new");
        let stands = here.connects(here.client_with(&face), IfFull::SaysSo);
        goes_back::<SHIPS>((stands.expect("there is room"), face));
        here.stops(server)
    })
}
