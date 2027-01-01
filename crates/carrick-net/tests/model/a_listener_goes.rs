//! A listener ends, and each client hears of one end.
//!
//! Whoever is in a call there keeps the listener. So where somebody else should meet its end, a shutdown ends it, or a close that ends the waits.
use super::{
    Direction, Face, Phase, Shows,
    listener::{IfFull, No, Stands, Stood},
    server::{Close, Fate, Here, Server, all, closes, fate, goes_back, is, looks, most, this},
};
use carrick_kernel::{
    lookout::There,
    model::{
        machine::join_all,
        platform::{Loom, drain, top, whole},
    },
};
use carrick_sync::Until;
use loom::sync::atomic::{AtomicU32, Ordering::SeqCst};
use std::sync::Arc;

carrick_kernel::scenarios! {
    a_connect_beside_the_end = a_connect_beside_the_end::<SHIPS>, Some(3), Some(3);
    a_port_is_free_at_once = a_port_is_free_at_once::<SHIPS>, Some(3), Some(3);
    an_accept_beside_the_end = an_accept_beside_the_end::<SHIPS>, Some(3), Some(3);
    all_three_beside_each_other = all_three::<SHIPS>, Some(1), Some(2);
    a_client_gives_up_beside_the_end = a_client_gives_up::<SHIPS>, Some(2), Some(2);
    a_longer_queue_beside_the_end = a_longer_queue::<SHIPS>, None, None;
    a_close_lets_an_accept_wait = a_close_lets_it_wait::<SHIPS>, Some(3), Some(3);
    a_close_ends_an_accept = a_close_ends_it::<SHIPS>, Some(3), Some(3);
    a_close_ends_two_accepts = a_close_ends_two::<SHIPS>, Some(2), Some(2);
    a_shutdown_ends_an_accept = a_shutdown_ends_it::<SHIPS>, None, None;
    who_ends_it_stands_at_its_door = who_ends_it::<SHIPS>, None, None;
    two_wait_at_one_face = two_wait_at_one_face::<SHIPS>, Some(2), Some(2);
    two_watch_the_listener = two_watch_the_listener::<SHIPS>, Some(2), Some(2);
    a_watcher_at_the_door = a_watcher_at_the_door::<SHIPS>, None, None;
    a_client_sleeps_at_the_door = a_client_sleeps_at_the_door::<SHIPS>, Some(3), Some(3);
    an_old_end_beside_the_next_connect = an_old_end::<SHIPS>, Some(3), Some(3);
    an_old_end_goes_unheard = goes_unheard::<SHIPS>, Some(3), Some(3);
    an_old_end_goes_by_hand = goes_by_hand::<SHIPS>, Some(1), Some(1);
    one_address_beside_all = one_address_beside_all::<SHIPS>, Some(3), Some(3);
}

pub type Its<const SHIPS: bool> = Face<Loom<SHIPS>>;
/// As many clients, and they stand where they came to.
pub fn come<const SHIPS: bool, const N: usize>(
    here: &Here<SHIPS>,
) -> ([Its<SHIPS>; N], [Stands<Loom<SHIPS>>; N]) {
    let clients = [(); N].map(|()| here.client());
    let ways = clients.each_ref().map(|it| it.face.clone());
    let stand = clients.map(|it| here.connects(it, IfFull::ToTheDoor));
    (ways, stand.map(|it| it.expect("somebody listens")))
}
/// Accepts once, and counts that.
fn accepts_one<const SHIPS: bool>(server: &Server<SHIPS>, count: &AtomicU32) {
    match server.accepts_at_once() {
        Ok(Some(it)) => {
            count.fetch_add(1, SeqCst);
            closes(it);
        }
        Ok(None) | Err(No::Stopped) => {}
        Err(why) => panic!("{why:?}"),
    }
}

/// A client comes as the only handle goes. It's in and hears a break, or nobody listens.
fn a_connect_beside_the_end<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let (server, client) = (here.listens(most(1)), here.client());
        let way = client.face.clone();
        here.beside(move |here| match here.connects(client, IfFull::SaysSo) {
            Ok(stands) => drop(stands),
            Err(why) => assert!(matches!(why, No::NobodyListens), "{why:?}"),
        });
        here.goes(server, Close::LetsThemWait);
        join_all::<SHIPS>();
        here.is_free(this());
        assert_ne!(
            fate(&way),
            Fate::Accepted,
            "it hears that somebody took it, and nobody did"
        )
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
        here.goes(server, Close::Shutdown);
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
        let way = client.face.clone();
        let ([first], [stands]) = come(here);
        let (its, count) = (server.clone(), Arc::new(AtomicU32::new(0)));
        let counts = count.clone();
        here.beside(move |_| {
            accepts_one(&its, &counts);
            accepts_one(&its, &counts)
        });
        here.beside(move |here| drop(here.connects(client, IfFull::ToTheDoor)));
        here.goes(server, Close::Shutdown);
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
        here.beside(move |here| {
            let stood = here.gives_up(second);
            let client = looks(&way);
            if stood == Stood::AtTheDoor {
                assert_eq!(client.phase, Phase::New, "it is as good as new")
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
        let its = server.clone();
        here.beside(move |_| {
            its.listening.has_room_for(&mut top(), most(3));
            drop(its);
        });
        here.goes(server, Close::Shutdown);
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
        let way = client.face.clone();
        let its = server.clone();
        here.beside(move |here| {
            let it = here.accepts(1, &its).expect("its socket is still there");
            closes(it);
            here.goes(its, Close::LetsThemWait)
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
        let way = client.face.clone();
        let its = server.clone();
        drop(here.connects(client, IfFull::SaysSo));
        here.beside(move |here| {
            let first = here.accepts(1, &its).map(closes);
            assert!(matches!(first, Ok(()) | Err(No::Stopped)), "{first:?}");
            let next = here.accepts(1, &its).map(|_| ());
            assert!(
                matches!(next, Err(No::Stopped)),
                "nobody else comes: {next:?}"
            );
            here.goes(its, Close::EndsTheWaits)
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
            here.beside(move |here| {
                let it = here.accepts(who, &its).map(|_| ());
                assert!(matches!(it, Err(No::Stopped)), "nobody comes: {it:?}");
                here.goes(its, Close::EndsTheWaits)
            })
        }
        here.goes(server, Close::EndsTheWaits);
        join_all::<SHIPS>();
        here.is_free(this())
    })
}
/// The same with a shutdown, as on Linux. The one that sleeps hears it, and the socket is still there.
fn a_shutdown_ends_it<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let server = here.listens(most(1));
        let its = server.clone();
        here.beside(move |here| {
            let it = here.accepts(1, &its).map(|_| ());
            assert!(matches!(it, Err(No::Stopped)), "nobody comes: {it:?}");
            here.goes(its, Close::LetsThemWait)
        });
        here.goes(server, Close::Shutdown);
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
        let way = client.face.clone();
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
            assert!(is(&it, &way), "another one is accepted");
            closes(it)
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
        // In the middle of a call: this doesn't finish what it has left.
        drop(server);
        drain();
        let shows = here.waits(0, &last, Until::default());
        assert_eq!(shows.expect("nobody ends it").phase, Phase::Refused);
        here.is_free(this());
        let fates = ways.each_ref().map(fate);
        assert_eq!(fates, [Fate::Breaks, Fate::Refused, Fate::Refused]);
        goes_back::<SHIPS>((ways, first, second, last))
    })
}
/// Two watch a client in the queue, as the listener goes. Both hear of it. One hold at its face looks at one who waits.
fn two_wait_at_one_face<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let server = here.listens(most(1));
        let ([way], [stands]) = come::<SHIPS, 1>(here);
        let before = looks(&way).came;
        for _ in 0..2 {
            here.watches(&way, |it| it.comes == Direction::Broken)
        }
        here.goes(server, Close::LetsThemWait);
        join_all::<SHIPS>();
        here.is_free(this());
        assert_eq!(fate(&way), Fate::Breaks);
        let is_news = looks(&way).came > before;
        assert!(is_news, "a break is no news for whoever reads");
        goes_back::<SHIPS>((way, stands))
    })
}
/// The same with two who watch the listener itself, as `epoll` does. Nobody is there any more once it has stopped, whoever was in its queue.
fn two_watch_the_listener<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let server = here.listens(most(1));
        let face = server.face.clone();
        for _ in 0..2 {
            here.watches(&face, |it| it.phase == Phase::Stopped)
        }
        here.goes(server, Close::LetsThemWait);
        join_all::<SHIPS>();
        here.is_free(this());
        goes_back::<SHIPS>(face)
    })
}
/// As `epoll` does that has a socket whose connect mustn't wait, and the queue was full.
fn a_watcher_at_the_door<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let server = here.listens(most(1));
        let (ways, stand) = come::<SHIPS, 2>(here);
        let before = looks(&ways[1]);
        here.watches(&ways[1], |it| it.phase == Phase::Refused);
        here.goes(server, Close::LetsThemWait);
        join_all::<SHIPS>();
        here.is_free(this());
        let after = looks(&ways[1]);
        assert!(
            after.came > before.came,
            "a refusal is no news for whoever reads"
        );
        assert!(
            after.room_came > before.room_came,
            "a refusal is no news for whoever sends"
        );
        goes_back::<SHIPS>((ways, stand))
    })
}
/// A client sleeps in its connect as the listener ends, and hears that nobody listens.
fn a_client_sleeps_at_the_door<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let server = here.listens(most(1));
        let (ways, [first, second]) = come::<SHIPS, 2>(here);
        here.beside(move |here| {
            let shows = here.waits(1, &second, Until::default());
            assert_eq!(shows.expect("nobody ends it").phase, Phase::Refused)
        });
        here.goes(server, Close::LetsThemWait);
        join_all::<SHIPS>();
        here.is_free(this());
        goes_back::<SHIPS>((ways, first))
    })
}
/// A client stands at the door, and is refused as the listener ends. As soon as it hears that, its socket connects once more, to another listener, and only
/// then the end of its first try goes. The server's old end may go even later. Neither says anything there.
fn an_old_end<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let very = here.listens_at(this(), most(1));
        let others = here.listens_at(all(), most(1));
        let first = here.connects(here.client(), IfFull::SaysSo);
        let face = here.face();
        let old = here.connects(here.client_with(&face), IfFull::ToTheDoor);
        let old = old.expect("it stands at the door");
        let again = here.client_with(&face);
        here.beside(move |here| here.goes(very, Close::LetsThemWait));
        let heard = here.waits(0, &old, Until::default());
        assert_eq!(heard.expect("nobody ends it").phase, Phase::Refused);
        let new = here.connects(again, IfFull::SaysSo);
        goes_back::<SHIPS>(old);
        join_all::<SHIPS>();
        is_whole(looks(&face));
        goes_back::<SHIPS>((first, new, face));
        here.stops(others)
    })
}
/// A new connection, and nobody has written yet.
pub fn is_whole(shows: Shows) {
    let now = (shows.phase, shows.bytes);
    assert_eq!(now, (Phase::Connected, There::Nothing), "it is as new");
    let both = (shows.comes, shows.goes);
    assert!(
        both == (Direction::Open, Direction::Open) && !shows.has_gone,
        "an old end speaks at the face of the next connect"
    )
}
/// As `an_old_end_beside_the_next_connect`, but another thread lets go of the old end, and never hears of the refusal. This one should fail, and holds.
fn goes_unheard<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let very = here.listens_at(this(), most(1));
        let others = here.listens_at(all(), most(1));
        let first = here.connects(here.client(), IfFull::SaysSo);
        let face = here.face();
        let old = here.connects(here.client_with(&face), IfFull::ToTheDoor);
        let old = old.expect("it stands at the door");
        let again = here.client_with(&face);
        here.beside(move |_| goes_back::<SHIPS>(old));
        here.goes(very, Close::LetsThemWait);
        assert_eq!(looks(&face).phase, Phase::Refused);
        let new = here.connects(again, IfFull::SaysSo);
        join_all::<SHIPS>();
        is_whole(looks(&face));
        goes_back::<SHIPS>((first, new, face));
        here.stops(others)
    })
}
/// The same, and the order is made by hand. Only with the kernel that ships.
fn goes_by_hand<const SHIPS: bool>() {
    use carrick_kernel::model::machine::{HOLDS_BACK, reach, wait_for};
    use std::sync::atomic::Ordering::Relaxed;
    Here::<SHIPS>::with(|here| {
        let very = here.listens_at(this(), most(1));
        let others = here.listens_at(all(), most(1));
        let first = here.connects(here.client(), IfFull::SaysSo);
        let face = here.face();
        let old = here.connects(here.client_with(&face), IfFull::ToTheDoor);
        let old = old.expect("it stands at the door");
        let again = here.client_with(&face);
        HOLDS_BACK.store(true, Relaxed);
        here.beside(move |_| goes_back::<SHIPS>(old));
        wait_for::<SHIPS>(1);
        HOLDS_BACK.store(false, Relaxed);
        here.goes(very, Close::LetsThemWait);
        assert_eq!(looks(&face).phase, Phase::Refused);
        let new = here.connects(again, IfFull::SaysSo);
        reach::<SHIPS>(2);
        join_all::<SHIPS>();
        is_whole(looks(&face));
        goes_back::<SHIPS>((first, new, face));
        here.stops(others)
    })
}
