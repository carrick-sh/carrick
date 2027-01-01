//! A listener ends, and each client hears of one end.
use super::{
    listeners::{Close, Direction, IfFull, No, Phase, Shows, Stands, Stood, Way},
    server::{Here, Server, all, most, this},
};
use carrick_kernel::model::{
    machine::join_all,
    platform::{Loom, drain, top, whole},
};
use carrick_mem::Ref;
use carrick_sync::Until;
use loom::sync::atomic::{AtomicU32, Ordering::SeqCst};
use std::sync::Arc;

carrick_kernel::scenarios! {
    a_connect_beside_the_end = a_connect_beside_the_end::<SHIPS>, None, None;
    a_port_is_free_at_once = a_port_is_free_at_once::<SHIPS>, None, None;
    an_accept_beside_the_end = an_accept_beside_the_end::<SHIPS>, None, None;
    all_three_beside_each_other = all_three::<SHIPS>, Some(2), Some(2);
    a_client_gives_up_beside_the_end = a_client_gives_up::<SHIPS>, None, None;
    a_longer_queue_beside_the_end = a_longer_queue::<SHIPS>, None, None;
    a_close_lets_an_accept_wait = a_close_lets_it_wait::<SHIPS>, None, None;
    a_close_ends_an_accept = a_close_ends_it::<SHIPS>, Some(4), Some(4);
    a_close_ends_two_accepts = a_close_ends_two::<SHIPS>, Some(2), Some(2);
    who_ends_it_stands_at_its_door = who_ends_it::<SHIPS>, None, None;
    two_wait_at_one_face = two_wait_at_one_face::<SHIPS>, Some(2), Some(2);
    one_address_beside_all = one_address_beside_all::<SHIPS>, None, None;
}

pub type Its<const SHIPS: bool> = Ref<Way<Loom<SHIPS>>>;
/// What a client hears in the end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fate {
    Accepted,
    Breaks,
    Refused,
}
/// Whoever accepts says so with a clean close. Nothing else makes one here.
pub fn fate<const SHIPS: bool>(way: &Its<SHIPS>) -> Fate {
    let shows = way.client.looks(&mut top());
    match (shows.phase, shows.comes) {
        (Phase::Connected, Direction::Ended) => Fate::Accepted,
        (Phase::Connected, Direction::Broken) => Fate::Breaks,
        (Phase::Refused, Direction::Open) => Fate::Refused,
        other => panic!("nobody has told a client of the end: {other:?}"),
    }
}
/// As many clients, and they stand where they came to.
pub fn come<const SHIPS: bool, const N: usize>(
    here: &Here<SHIPS>,
) -> ([Its<SHIPS>; N], [Stands<Loom<SHIPS>>; N]) {
    let clients = [(); N].map(|()| here.client());
    let ways = clients.each_ref().map(|it| it.way.clone());
    let stand = clients.map(|it| here.connects(it, IfFull::ToTheDoor));
    (ways, stand.map(|it| it.expect("somebody listens")))
}
/// Accepts once, and counts that.
fn accepts_one<const SHIPS: bool>(server: &Server<SHIPS>, count: &AtomicU32) {
    match server.accepts_at_once() {
        Ok(Some(it)) => {
            count.fetch_add(1, SeqCst);
            it.closes(&mut top());
            drain()
        }
        Ok(None) | Err(No::Stopped) => {}
        Err(why) => panic!("{why:?}"),
    }
}

/// A client comes as the only handle goes. It's in and hears a break, or nobody listens.
fn a_connect_beside_the_end<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let (server, client) = (here.listens(most(1)), here.client());
        let way = client.way.clone();
        here.beside(move |here| match here.connects(client, IfFull::SaysSo) {
            Ok(stands) => drop(stands),
            Err(why) => assert!(matches!(why, No::NobodyListens), "{why:?}"),
        });
        here.goes(server, Close::LetsThemWait);
        join_all::<SHIPS>();
        here.is_free(this());
        assert_ne!(fate(&way), Fate::Accepted)
    })
}
/// The same, and somebody else wants the port. It's free once the close is over, wherever the connect is by then.
fn a_port_is_free_at_once<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let (server, client) = (here.listens(most(1)), here.client());
        let next = here.room();
        here.beside(move |here| drop(here.connects(client, IfFull::SaysSo)));
        here.goes(server, Close::LetsThemWait);
        let next = here.claims(this(), next);
        join_all::<SHIPS>();
        here.gives_back(next)
    })
}
/// One is in the queue, and two stand at the door, as somebody accepts beside the end. One is accepted and another one let in, or none. Whoever is in hears a
/// break, and whoever stands at the door hears that nobody listens.
fn an_accept_beside_the_end<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let server = here.listens(most(1));
        let (ways, stand) = come::<SHIPS, 3>(here);
        let (its, count) = (server.clone(), Arc::new(AtomicU32::new(0)));
        let counts = count.clone();
        here.beside(move |_| accepts_one(&its, &counts));
        here.goes(server, Close::LetsThemWait);
        join_all::<SHIPS>();
        here.is_free(this());
        let fates = ways.each_ref().map(fate);
        let want = match count.load(SeqCst) {
            0 => [Fate::Breaks, Fate::Refused, Fate::Refused],
            _ => [Fate::Accepted, Fate::Breaks, Fate::Refused],
        };
        assert_eq!(fates, want, "what each client hears");
        drop((ways, stand))
    })
}
/// The same with a client that comes meanwhile.
fn all_three<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let (server, client) = (here.listens(most(1)), here.client());
        let way = client.way.clone();
        let ([first], [stands]) = come(here);
        let (its, count) = (server.clone(), Arc::new(AtomicU32::new(0)));
        let counts = count.clone();
        here.beside(move |_| {
            accepts_one(&its, &counts);
            accepts_one(&its, &counts)
        });
        here.beside(move |here| drop(here.connects(client, IfFull::ToTheDoor)));
        here.goes(server, Close::LetsThemWait);
        join_all::<SHIPS>();
        here.is_free(this());
        let fates = [&first, &way].map(fate);
        let accepted = fates.iter().filter(|it| **it == Fate::Accepted).count();
        let taken = count.load(SeqCst) as usize;
        assert_eq!(accepted, taken, "a client is accepted and hears: {fates:?}");
        assert_ne!(fates[0], Fate::Refused, "it was in");
        drop((stands, first, way))
    })
}
/// Two stand at the door, and the first of them gives up as the listener ends. Nobody else notices.
fn a_client_gives_up<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let server = here.listens(most(1));
        let (ways, [first, second, last]) = come::<SHIPS, 3>(here);
        let way = ways[1].clone();
        here.beside(move |_| {
            let stood = second.gives_up(&mut top());
            drain();
            let client = way.client.looks(&mut top());
            if stood == Stood::AtTheDoor {
                assert_eq!(client.phase, Phase::Connecting, "nobody tells it anything")
            }
        });
        here.goes(server, Close::LetsThemWait);
        join_all::<SHIPS>();
        here.is_free(this());
        assert_eq!(fate(&ways[0]), Fate::Breaks);
        assert_eq!(fate(&ways[2]), Fate::Refused);
        drop((ways, first, last))
    })
}
/// A queue gets longer as its listener ends. Whoever was let in hears a break, and the others that nobody listens.
fn a_longer_queue<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let server = here.listens(most(1));
        let (ways, stand) = come::<SHIPS, 3>(here);
        // Found before the end. Looked up beside it, the two parts that this needs would never pass meanwhile: after each part loom lets another one go first.
        let its = server.listener().expect("it listens");
        here.beside(move |_| {
            its.has_room_for(&mut top(), most(3));
            drop(its);
            drain()
        });
        here.goes(server, Close::LetsThemWait);
        join_all::<SHIPS>();
        here.is_free(this());
        let fates = ways.each_ref().map(fate);
        assert_eq!(fates[0], Fate::Breaks);
        let goes_past = fates[1] == Fate::Refused && fates[2] != Fate::Refused;
        assert!(!goes_past, "somebody is let in after the end: {fates:?}");
        drop((ways, stand))
    })
}
/// As on Linux. Somebody is in an accept as the only handle goes. Still a client gets in, and is accepted. Then that call ends, and the listener with it.
fn a_close_lets_it_wait<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let (server, client) = (here.listens(most(1)), here.client());
        let way = client.way.clone();
        let its = server.clone();
        its.socket.enters(&mut top());
        here.beside(move |here| {
            let it = here.accepts(1, &its).expect("its socket is still there");
            it.closes(&mut top());
            here.leaves(its)
        });
        here.goes(server, Close::LetsThemWait);
        let stands = here.connects(client, IfFull::SaysSo);
        assert!(
            stands.is_ok(),
            "somebody is in an accept, and nobody listens any more"
        );
        drop(stands);
        join_all::<SHIPS>();
        assert_eq!(fate(&way), Fate::Accepted);
        here.is_free(this())
    })
}
/// As on Windows. Somebody is in an accept as a client comes and the handle goes. The accept gets the client, or hears that it's over.
fn a_close_ends_it<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let (server, client) = (here.listens(most(1)), here.client());
        let way = client.way.clone();
        let its = server.clone();
        its.socket.enters(&mut top());
        drop(here.connects(client, IfFull::SaysSo));
        here.beside(move |here| {
            let first = here.accepts(1, &its).map(|it| it.closes(&mut top()));
            assert!(matches!(first, Ok(()) | Err(No::Stopped)), "{first:?}");
            let next = here.accepts(1, &its).map(|_| ());
            assert!(
                matches!(next, Err(No::Stopped)),
                "nobody else comes: {next:?}"
            );
            here.leaves(its)
        });
        here.goes(server, Close::EndsTheWaits);
        join_all::<SHIPS>();
        here.is_free(this());
        assert_ne!(fate(&way), Fate::Refused, "it was in")
    })
}
/// The same with two who sleep, one behind the other. Each of them hears it.
fn a_close_ends_two<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let server = here.listens(most(1));
        for who in [1, 2] {
            let its = server.clone();
            its.socket.enters(&mut top());
            here.beside(move |here| {
                let it = here.accepts(who, &its).map(|_| ());
                assert!(matches!(it, Err(No::Stopped)), "nobody comes: {it:?}");
                here.leaves(its)
            })
        }
        here.goes(server, Close::EndsTheWaits);
        join_all::<SHIPS>();
        here.is_free(this())
    })
}
/// One listens at this very address, and another one at all of them. The first one ends as a client comes. It gets to one of the two: there is always
/// somebody who listens.
fn one_address_beside_all<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let (very, others) = (
            here.listens_at(this(), most(1)),
            here.listens_at(all(), most(1)),
        );
        let client = here.client();
        let way = client.way.clone();
        here.beside(move |here| {
            let stands = here.connects(client, IfFull::SaysSo);
            assert!(
                stands.is_ok(),
                "somebody listens all the time, and a client hears that nobody does"
            )
        });
        here.goes(very, Close::LetsThemWait);
        join_all::<SHIPS>();
        here.is_free(this());
        if let Some(it) = others.accepts_at_once().expect("it listens") {
            assert!(here.is(&it, &way), "another one is accepted");
            it.closes(&mut top())
        } else {
            assert_eq!(fate(&way), Fate::Breaks, "it was with the first one")
        }
        here.stops(others)
    })
}
/// A program stands at the door of its own listener, closes that, and sleeps until its connect is through. What the close has left to do comes before that
/// sleep, or nobody would ever do it.
fn who_ends_it<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let server = here.listens(most(1));
        let (ways, [first, second, last]) = come::<SHIPS, 3>(here);
        here.goes_in_a_call(server, Close::LetsThemWait);
        here.is_free(this());
        let shows = here.waits(0, &last, Until::default());
        assert_eq!(shows.expect("nobody ends it").phase, Phase::Refused);
        here.goes_back();
        let fates = ways.each_ref().map(fate);
        assert_eq!(fates, [Fate::Breaks, Fate::Refused, Fate::Refused]);
        drop((ways, first, second, last))
    })
}
/// Two watch a client in the queue, as the listener goes. Both hear of it. A part of its end looks at one who waits.
fn two_wait_at_one_face<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let server = here.listens(most(1));
        let ([way], [stands]) = come::<SHIPS, 1>(here);
        for who in [1, 2] {
            let face = way.client.clone();
            here.beside(move |here| {
                let shows = face.looks(&mut top());
                let mut heard = (shows.came, shows.room);
                if shows.comes == Direction::Open {
                    let breaks = |it: Shows| it.comes == Direction::Broken;
                    here.hears(who, &face, breaks, &mut heard)
                }
            })
        }
        here.goes(server, Close::LetsThemWait);
        join_all::<SHIPS>();
        here.is_free(this());
        assert_eq!(fate(&way), Fate::Breaks);
        drop((way, stands))
    })
}
