//! Clients that come to a listener, and who accepts them.
use super::{
    Direction, Phase, Question, Unheard, Waits,
    listener::{CantListen, IfFull, No, Stood},
    server::{Here, Server, all, closes, goes_back, is, looks, most, sends, this},
};
use carrick_kernel::{
    lookout::There,
    model::{
        machine::{join_all, reach, wait_for},
        platform::{top, whole},
    },
};
use carrick_sync::{Alert, Alerts, Ended, Until};
use loom::sync::atomic::{AtomicU32, Ordering::SeqCst};
use std::sync::{Arc, Mutex};

carrick_kernel::scenarios! {
    two_connects_and_an_accept = two_connects_and_an_accept::<SHIPS>, Some(1), Some(1);
    an_accept_is_faster_than_the_connect = an_accept_is_faster::<SHIPS>, None, None;
    an_accept_sleeps = an_accept_sleeps::<SHIPS>, Some(3), Some(3);
    two_accepts_sleep = two_accepts_sleep::<SHIPS>, Some(1), Some(2);
    an_accept_is_killed = an_accept_is_killed::<SHIPS>, Some(1), Some(2);
    a_full_queue = a_full_queue::<SHIPS>, None, None;
    a_longer_queue = a_longer_queue::<SHIPS>, None, None;
    a_shorter_queue = a_shorter_queue::<SHIPS>, None, None;
    two_tell_of_one_queue = two_tell_of_one_queue::<SHIPS>, None, None;
    a_client_gives_up_beside_an_accept = a_client_gives_up::<SHIPS>, Some(3), Some(3);
    a_connect_is_called_off_beside_a_sleeper = || a_connect_is_called_off::<SHIPS>(Who::Sleeps), None, None;
    a_connect_is_called_off_beside_a_watcher = || a_connect_is_called_off::<SHIPS>(Who::Watches), None, None;
    a_sleeper_beside_the_next_connect = a_sleeper_beside_the_next_connect::<SHIPS>, None, None;
    a_client_is_killed_at_the_door = a_client_is_killed::<SHIPS>, Some(3), Some(3);
    a_signal_at_the_door = a_signal_at_the_door::<SHIPS>, Some(3), Some(3);
    a_watcher_from_before = a_watcher_from_before::<SHIPS>, Some(1), Some(2);
    a_watcher_from_before_the_listen = a_watcher_from_before_the_listen::<SHIPS>, None, None;
    two_connect_one_socket = two_connect_one_socket::<SHIPS>, Some(3), Some(3);
    a_connect_beside_a_listen = a_connect_beside_a_listen::<SHIPS>, Some(3), Some(3);
}

const SIGNAL: Alert = Alert::new(1);
/// As `poll` asks that looks only for errors.
const WENT_WRONG: Question = Question::new(0, |shows, _| shows.unheard != Unheard::Nothing);

/// There is room for one, and two connect and sleep until they are in. Whoever is accepted gets bytes at once. Both are connected, once each.
fn two_connects_and_an_accept<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let server = here.listens(most(1));
        for who in [1, 2] {
            let client = here.client();
            here.beside(move |here| {
                let stands = here.connects(client, IfFull::ToTheDoor);
                let stands = stands.expect("somebody listens");
                let shows = here.waits(who, &stands, Until::default());
                assert_eq!(shows.expect("nobody ends it").phase, Phase::Connected);
                drop(stands)
            })
        }
        let both = [(); 2].map(|()| {
            let it = here.accepts(0, &server).expect("two come");
            sends(&it);
            it
        });
        let [one, other] = &both;
        let other = other.end.client().face();
        assert!(!is(one, other), "one client is accepted twice");
        join_all::<SHIPS>();
        server.is_empty();
        for it in both {
            let shows = looks(it.end.client().face());
            assert_eq!(
                (shows.phase, shows.bytes),
                (Phase::Connected, There::Something)
            );
            closes(it)
        }
        here.stops(server)
    })
}
/// Somebody accepts and sends before whoever has connected goes on. Bytes never come to a client that isn't connected.
fn an_accept_is_faster<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let (server, client) = (here.listens(most(1)), here.client());
        let way = client.face.clone();
        here.beside(move |here| {
            let stands = here.connects(client, IfFull::SaysSo);
            drop(stands.expect("there is room"))
        });
        if let Ok(Some(it)) = server.accepts_at_once() {
            sends(&it);
            join_all::<SHIPS>();
            let shows = looks(&way);
            assert_eq!(
                (shows.phase, shows.bytes),
                (Phase::Connected, There::Something)
            );
            closes(it)
        }
        join_all::<SHIPS>();
        drop(way);
        here.stops(server)
    })
}
/// Somebody sleeps in an accept, looks, or is about to, as the only client comes.
fn an_accept_sleeps<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let (server, client) = (here.listens(most(1)), here.client());
        let its = server.clone();
        here.beside(move |here| {
            let it = here.accepts(1, &its).expect("somebody comes");
            closes(it)
        });
        let stands = here.connects(client, IfFull::SaysSo);
        drop(stands.expect("there is room"));
        join_all::<SHIPS>();
        server.is_empty();
        here.stops(server)
    })
}
/// The same with two of each. Nobody has to pass a wake on.
fn two_accepts_sleep<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let server = here.listens(most(2));
        let clients = [(); 2].map(|()| here.client());
        for who in [1, 2] {
            let its = server.clone();
            here.beside(move |here| {
                let it = here.accepts(who, &its).expect("two come");
                closes(it)
            })
        }
        for client in clients {
            let stands = here.connects(client, IfFull::SaysSo);
            drop(stands.expect("there is room"))
        }
        join_all::<SHIPS>();
        server.is_empty();
        here.stops(server)
    })
}
/// Two accept, and one of them is killed as a client comes. The other one gets that client, or the killed one does, and then another client comes.
fn an_accept_is_killed<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let server = here.listens(most(1));
        let [client, another] = [(); 2].map(|()| here.client());
        let (its, others) = (server.clone(), server.clone());
        here.beside(move |here| match here.accepts(1, &its) {
            Ok(it) => {
                closes(it);
                drop(here.connects(another, IfFull::ToTheDoor))
            }
            Err(why) => assert!(matches!(why, No::Ended(Ended::Killed(_))), "{why:?}"),
        });
        here.beside(move |here| {
            let it = here.accepts(2, &others).expect("somebody comes");
            closes(it)
        });
        here.world.word[1].kill(&mut top());
        drop(here.connects(client, IfFull::SaysSo));
        join_all::<SHIPS>();
        server.is_empty();
        here.stops(server)
    })
}
/// There is room for one. The second client hears that, or waits, as it wants. Whoever has heard it may try again.
fn a_full_queue<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let server = here.listens(most(1));
        let [first, second, third] = [(); 3].map(|()| here.client());
        let ways = [&first, &second, &third].map(|it| it.face.clone());
        let phases = || ways.each_ref().map(|it| looks(it).phase);
        let first = here.connects(first, IfFull::SaysSo);
        let second = here.connects(second, IfFull::SaysSo).map(|_| ());
        assert!(matches!(second, Err(No::Full)), "{second:?}");
        let third = here.connects(third, IfFull::ToTheDoor);
        assert!(
            third.is_ok(),
            "whoever wanted to wait hears that the queue is full"
        );
        assert_eq!(phases(), [Phase::Connected, Phase::New, Phase::Connecting]);
        for _ in 0..2 {
            let it = server.accepts_at_once().expect("it listens");
            closes(it.expect("one is there"))
        }
        assert_eq!(phases(), [Phase::Connected, Phase::New, Phase::Connected]);
        server.is_empty();
        drop((first, third, ways));
        here.stops(server)
    })
}
/// One is in the queue, and two stand at the door. The queue gets longer, and another client comes meanwhile. Three of them are in then, whoever they are,
/// and one waits.
fn a_longer_queue<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let server = here.listens(most(1));
        let clients = [(); 4].map(|()| here.client());
        let ways = clients.each_ref().map(|it| it.face.clone());
        let [first, second, third, last] = clients;
        let stand = [first, second, third].map(|it| here.connects(it, IfFull::ToTheDoor));
        let its = server.clone();
        here.beside(move |_| its.listening.has_room_for(&mut top(), most(3)));
        let another = here.connects(last, IfFull::ToTheDoor);
        join_all::<SHIPS>();
        let phases = ways.each_ref().map(|it| looks(it).phase);
        let are_in = phases.iter().filter(|it| **it == Phase::Connected).count();
        assert_eq!(are_in, 3, "how many are in: {phases:?}");
        assert!(phases.contains(&Phase::Connecting), "one waits: {phases:?}");
        server.says_what_is_there();
        drop((stand, another, ways));
        here.stops(server)
    })
}
/// Two are in the queue, and it gets shorter. One that comes then waits until there are fewer than it may have now.
fn a_shorter_queue<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let server = here.listens(most(2));
        let [first, second, last] = [(); 3].map(|()| here.client());
        let way = last.face.clone();
        let stand = [first, second].map(|it| here.connects(it, IfFull::SaysSo));
        server.listening.has_room_for(&mut top(), most(1));
        let last = here.connects(last, IfFull::ToTheDoor);
        for phase in [Phase::Connecting, Phase::Connected, Phase::Connected] {
            let it = server.accepts_at_once().expect("it listens");
            closes(it.expect("one is there"));
            assert_eq!(looks(&way).phase, phase, "who waits")
        }
        server.is_empty();
        drop((stand, last, way));
        here.stops(server)
    })
}
/// One is in the queue, and whoever watches knows that. Somebody accepts it, as another one comes. So two tell the face what is there, in any order. It says
/// in the end that one is there, and that one has come.
fn two_tell_of_one_queue<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let server = here.listens(most(2));
        let [first, second] = [(); 2].map(|()| here.client());
        drop(here.connects(first, IfFull::SaysSo));
        let heard = looks(&server.face).came;
        here.beside(move |here| drop(here.connects(second, IfFull::SaysSo)));
        let it = server.accepts_at_once().expect("it listens");
        closes(it.expect("one is there"));
        join_all::<SHIPS>();
        server.says_what_is_there();
        let shows = looks(&server.face);
        assert_eq!(shows.bytes, There::Something);
        assert!(shows.came > heard, "a client came, and that was no news");
        here.stops(server)
    })
}
/// One is in the queue, and one at the door gives up, as somebody accepts. If it stood at the door, nobody ever hears of it. If it was in, it's accepted and
/// has gone.
fn a_client_gives_up<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let server = here.listens(most(1));
        let [first, second] = [(); 2].map(|()| here.client());
        let way = second.face.clone();
        let first = here.connects(first, IfFull::SaysSo);
        let second = here.connects(second, IfFull::ToTheDoor);
        let second = second.expect("somebody listens");
        let its = server.clone();
        here.beside(move |_| {
            let it = its.accepts_at_once().expect("it listens");
            closes(it.expect("one is there"))
        });
        let stood = here.gives_up(second);
        join_all::<SHIPS>();
        let next = server.accepts_at_once().expect("it listens");
        match stood {
            Stood::AtTheDoor => assert!(next.is_none(), "somebody is let in who has given up"),
            Stood::NotThere => {
                let next = next.expect("it was let in");
                assert!(is(&next, &way), "another one is accepted");
                let comes = next.end.looks(&mut top()).comes;
                assert_eq!(comes, Direction::Ended, "its client has gone");
                closes(next)
            }
        }
        drop((first, way));
        here.stops(server)
    })
}
#[derive(Clone, Copy)]
enum Who {
    Sleeps,
    Watches,
}
/// A thread waits for a connect, and another one calls it off. The first one hears of it, and who asks later doesn't hear it again.
fn a_connect_is_called_off<const SHIPS: bool>(who: Who) {
    Here::<SHIPS>::with(|here| {
        let server = here.listens(most(1));
        let [first, second] = [(); 2].map(|()| here.client());
        let way = second.face.clone();
        let first = here.connects(first, IfFull::SaysSo);
        let second = here.connects(second, IfFull::ToTheDoor);
        let second = second.expect("somebody listens");
        let its = way.clone();
        here.beside(move |here| {
            let (at, me, until) = (&mut top(), here.world.me(1), Until::default());
            let shows = match who {
                Who::Sleeps => its.now(at).waits_for_an_answer(at, &me, until),
                Who::Watches => its.sleeps(at, &me, Waits::For(WENT_WRONG), until).map(Some),
            };
            let shows = shows
                .expect("nobody is killed")
                .expect("nobody tries again");
            assert_eq!(shows.phase, Phase::Stopped);
            let heard = its.hears_what_went_wrong(&mut top());
            assert_eq!(heard, Unheard::CalledOff);
        });
        assert_eq!(here.gives_up(second), Stood::AtTheDoor);
        join_all::<SHIPS>();
        assert_eq!(way.hears_what_went_wrong(&mut top()), Unheard::Nothing);
        drop((first, way));
        here.stops(server)
    })
}
/// The same, and it connects anew before the first thread has looked or gone to sleep. That one waits for its own connect, and never for the next one.
fn a_sleeper_beside_the_next_connect<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let server = here.listens(most(1));
        let [first, second] = [(); 2].map(|()| here.client());
        let way = second.face.clone();
        let first = here.connects(first, IfFull::SaysSo);
        let second = here.connects(second, IfFull::ToTheDoor);
        let its = way.now(&mut top());
        here.beside(move |here| {
            let (at, me) = (&mut top(), here.world.me(1));
            let shows = its.waits_for_an_answer(at, &me, Until::default());
            match shows.expect("nobody is killed") {
                // It has heard before the next one began.
                Some(shows) => assert_eq!(shows.phase, Phase::Stopped),
                None => assert!(its.is_over(at), "its own connect goes on"),
            }
        });
        let stood = here.gives_up(second.expect("somebody listens"));
        assert_eq!(stood, Stood::AtTheDoor);
        let next = here.connects(here.client_with(&way), IfFull::ToTheDoor);
        let next = next.expect("somebody listens");
        join_all::<SHIPS>();
        assert_eq!(looks(&way).phase, Phase::Connecting, "nobody has let it in");
        here.gives_up(next);
        drop((first, way));
        here.stops(server)
    })
}
/// The same with a client that sleeps at the door and is killed there. Its program closes the socket after that.
fn a_client_is_killed<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let server = here.listens(most(1));
        let [first, second] = [(); 2].map(|()| here.client());
        let first = here.connects(first, IfFull::SaysSo);
        here.beside(move |here| {
            let stands = here.connects(second, IfFull::ToTheDoor);
            let stands = stands.expect("somebody listens");
            match here.waits(1, &stands, Until::default()) {
                Ok(shows) => assert_eq!(shows.phase, Phase::Connected),
                Err(why) => assert!(matches!(why, Ended::Killed(_)), "{why:?}"),
            }
            here.gives_up(stands);
        });
        here.world.word[1].kill(&mut top());
        let it = server.accepts_at_once().expect("it listens");
        closes(it.expect("one is there"));
        join_all::<SHIPS>();
        // It was in before it gave up, or nobody hears of it.
        if let Some(it) = server.accepts_at_once().expect("it listens") {
            closes(it)
        }
        server.is_empty();
        drop(first);
        here.stops(server)
    })
}
/// A signal ends the call of somebody who stands at the door. The connect goes on without it, and the next wait hears how it ends.
fn a_signal_at_the_door<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let server = here.listens(most(1));
        let [first, second] = [(); 2].map(|()| here.client());
        let first = here.connects(first, IfFull::SaysSo);
        here.beside(move |here| {
            let stands = here.connects(second, IfFull::ToTheDoor);
            let stands = stands.expect("somebody listens");
            let until = Until {
                accept: Alerts::NONE.with(SIGNAL),
                ..Until::default()
            };
            let shows = match here.waits(1, &stands, until) {
                Err(Ended::Attention(_)) => here.waits(1, &stands, Until::default()),
                shows => shows,
            };
            assert_eq!(shows.expect("nobody is killed").phase, Phase::Connected)
        });
        here.world.word[1].post(&mut top(), SIGNAL);
        let it = server.accepts_at_once().expect("it listens");
        closes(it.expect("one is there"));
        join_all::<SHIPS>();
        let it = server.accepts_at_once().expect("it listens");
        closes(it.expect("its connect goes on without the call"));
        drop(first);
        here.stops(server)
    })
}
/// Somebody watches a socket from before its connect. It stands at the door and is let in, and then bytes come. The watcher hears of both.
fn a_watcher_from_before<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let server = here.listens(most(1));
        let [first, second] = [(); 2].map(|()| here.client());
        let (way, face) = (second.face.clone(), second.face.clone());
        let first = here.connects(first, IfFull::SaysSo);
        let new = looks(&face);
        here.beside(move |here| {
            let mut heard = new;
            here.hears(1, &face, |it| it.phase == Phase::Connected, &mut heard);
            reach::<SHIPS>(1);
            here.hears(1, &face, |it| it.bytes == There::Something, &mut heard)
        });
        let its = server.clone();
        here.beside(move |here| {
            let it = here.accepts(2, &its).expect("one is there");
            closes(it)
        });
        let second = here.connects(second, IfFull::ToTheDoor);
        wait_for::<SHIPS>(1);
        let it = here.accepts(0, &server).expect("the other one is in");
        assert!(is(&it, &way), "another one is accepted");
        sends(&it);
        closes(it);
        join_all::<SHIPS>();
        drop((first, second, way));
        here.stops(server)
    })
}
/// The same with a socket that listens: somebody watches it from before its `listen`, and a client comes.
fn a_watcher_from_before_the_listen<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let (face, client) = (here.face(), here.client());
        let (its, new) = (face.clone(), looks(&face));
        here.beside(move |here| {
            let mut heard = new;
            here.hears(1, &its, |it| it.bytes == There::Something, &mut heard)
        });
        let server = here.listens_with(face, this(), most(1));
        let stands = here.connects(client, IfFull::SaysSo);
        drop(stands.expect("it listens now"));
        join_all::<SHIPS>();
        here.stops(server)
    })
}
/// Two threads connect one socket. One of them gets in, and the other one hears that it's too late.
fn two_connect_one_socket<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let (server, face) = (here.listens(most(2)), here.face());
        let [one, other] = [(); 2].map(|()| here.client_with(&face));
        let is_in = Arc::new(AtomicU32::new(0));
        let connects = |client, is_in: Arc<AtomicU32>| {
            move |here: &Here<SHIPS>| match here.connects(client, IfFull::SaysSo) {
                Ok(stands) => {
                    is_in.fetch_add(1, SeqCst);
                    goes_back::<SHIPS>(stands)
                }
                Err(No::Already(Phase::Connecting | Phase::Connected)) => {}
                Err(why) => panic!("{why:?}"),
            }
        };
        here.beside(connects(one, is_in.clone()));
        connects(other, is_in.clone())(here);
        join_all::<SHIPS>();
        assert_eq!(is_in.load(SeqCst), 1, "connects of one socket that got in");
        let it = server.accepts_at_once().expect("it listens");
        closes(it.expect("one is there"));
        server.is_empty();
        goes_back::<SHIPS>(face);
        here.stops(server)
    })
}
/// One thread connects a socket, and another one makes it listen. It becomes one of the two, and nobody keeps a port that it doesn't need.
fn a_connect_beside_a_listen<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let server: Server<SHIPS> = here.listens(most(1));
        let client = here.client();
        let bound = here.binds_with(client.face.clone(), all(), most(1));
        let listens = Arc::new(Mutex::new(None));
        let its = listens.clone();
        here.beside(move |here| match here.begins(bound) {
            Ok(server) => *its.lock().unwrap() = Some(server),
            Err(CantListen::Already(Phase::Connecting | Phase::Connected)) => {}
            Err(why) => panic!("{why:?}"),
        });
        let connects = here
            .connects(client, IfFull::SaysSo)
            .map(goes_back::<SHIPS>);
        join_all::<SHIPS>();
        let other = listens.lock().unwrap().take();
        assert_ne!(
            other.is_some(),
            connects.is_ok(),
            "a socket listens and connects"
        );
        goes_back::<SHIPS>(other);
        here.is_free(all());
        here.stops(server)
    })
}
