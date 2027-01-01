//! One socket and one face, for more than one connect or listen.
use super::{
    Direction, Face, Phase, Shows,
    listener::{IfFull, No},
    server::{Client, Close, Here, all, closes, goes_back, looks, most, this},
};
use carrick_kernel::{
    lookout::There,
    model::{
        machine::join_all,
        platform::{Loom, top, whole},
    },
};
use carrick_sync::Until;

carrick_kernel::scenarios! {
    it_listens_after_a_refusal = it_listens_after_a_refusal::<SHIPS>, None, None;
    it_listens_again = it_listens_again::<SHIPS>, None, None;
    it_listens_again_and_somebody_sleeps = it_listens_again_and_somebody_sleeps::<SHIPS>, Some(2), Some(2);
    it_connects_after_a_shutdown = it_connects_after_a_shutdown::<SHIPS>, None, None;
    two_connect_one_socket = two_connect_one_socket::<SHIPS>, Some(3), Some(3);
    it_connects_anew_as_its_old_ends_go = it_connects_anew::<SHIPS>, Some(3), Some(3);
    each_end_is_news = each_end_is_news::<SHIPS>, None, None;
    a_longer_queue_is_news = a_longer_queue_is_news::<SHIPS>, None, None;
}

type Its<const SHIPS: bool> = Face<Loom<SHIPS>>;
/// A client comes to a listener with this face. Its face says so, and that is news.
fn somebody_comes<const SHIPS: bool>(here: &Here<SHIPS>, face: &Its<SHIPS>) {
    let heard = looks(face);
    let stands = here.connects(here.client(), IfFull::SaysSo);
    goes_back::<SHIPS>(stands.expect("there is room"));
    let shows = looks(face);
    assert_eq!(shows.phase, Phase::Listens);
    assert!(
        shows.came > heard.came,
        "a client came, and that was no news"
    )
}
/// Nobody listened as it connected, and then it listens itself.
fn it_listens_after_a_refusal<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let client = here.client();
        let face = client.face.clone();
        let no = here.connects(client, IfFull::SaysSo).map(|_| ());
        assert!(matches!(no, Err(No::NobodyListens)), "{no:?}");
        let server = here.listens_with(face, this(), most(1));
        somebody_comes(here, &server.face);
        server.says_what_is_there();
        here.stops(server)
    })
}
/// It has listened, somebody was in its queue, and a shutdown ended that.
fn stopped<const SHIPS: bool>(here: &Here<SHIPS>) -> Its<SHIPS> {
    let server = here.listens(most(1));
    let face = server.face.clone();
    somebody_comes(here, &face);
    here.goes(server, Close::Shutdown);
    let shows = looks(&face);
    assert_eq!((shows.phase, shows.bytes), (Phase::Stopped, There::Nothing));
    face
}
fn it_listens_again<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let face = stopped(here);
        let server = here.listens_with(face, this(), most(1));
        server.is_empty();
        let stands = here.connects(here.client(), IfFull::SaysSo);
        goes_back::<SHIPS>(stands.expect("there is room"));
        server.says_what_is_there();
        here.stops(server)
    })
}
fn it_listens_again_and_somebody_sleeps<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let (face, client) = (stopped(here), here.client());
        let server = here.listens_with(face, this(), most(1));
        let its = server.clone();
        here.beside(move |here| {
            let it = here.accepts(1, &its).expect("somebody comes");
            closes(it)
        });
        goes_back::<SHIPS>(here.connects(client, IfFull::SaysSo));
        join_all::<SHIPS>();
        here.stops(server)
    })
}
/// Nothing of the old queue shows at the connection.
fn it_connects_after_a_shutdown<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let face = stopped(here);
        let client = here.client_with(&face);
        let server = here.listens(most(1));
        let stands = here.connects(client, IfFull::SaysSo);
        is_whole(looks(&face));
        goes_back::<SHIPS>(stands);
        here.stops(server)
    })
}
/// A new connection, and nobody has written yet.
fn is_whole(shows: Shows) {
    let Shows {
        phase,
        bytes,
        comes,
        goes,
        ..
    } = shows;
    assert_eq!(
        (phase, bytes),
        (Phase::Connected, There::Nothing),
        "it is connected"
    );
    assert!(
        (comes, goes) == (Direction::Open, Direction::Open) && !shows.has_gone,
        "an old end speaks for a new connection: {shows:?}"
    )
}
/// Two threads connect one socket. One of them does it, and the other one hears that somebody has begun.
fn two_connect_one_socket<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let (server, face) = (here.listens(most(2)), here.face());
        let [one, other] = [(); 2].map(|()| here.client_with(&face));
        fn connects<const SHIPS: bool>(here: &Here<SHIPS>, client: Client<SHIPS>) {
            match here.connects(client, IfFull::SaysSo) {
                Ok(stands) => goes_back::<SHIPS>(stands),
                Err(No::Already(Phase::Connecting | Phase::Connected)) => {}
                Err(why) => panic!("{why:?}"),
            }
        }
        here.beside(move |here| connects(here, one));
        connects(here, other);
        join_all::<SHIPS>();
        let first = server.accepts_at_once().expect("it listens");
        closes(first.expect("one of them has connected"));
        let second = server.accepts_at_once().expect("it listens");
        assert!(second.is_none(), "one socket is connected twice");
        goes_back::<SHIPS>(face);
        here.stops(server)
    })
}
/// It stands at a door, and that listener ends. As soon as it hears that, it connects to another one, and only then lets go of its old end. The server's old
/// end may go even later. Neither says anything at the new connection.
fn it_connects_anew<const SHIPS: bool>() {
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
fn is_news(what: &str, heard: Shows, shows: Shows) {
    assert!(
        shows.came > heard.came,
        "{what}: it was no news for whoever watches"
    )
}
/// A listener ends. One is in the queue and one at the door, and somebody watches all three sockets.
fn each_end_is_news<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let server = here.listens(most(1));
        let [one, other] = [(); 2].map(|()| here.client());
        let faces = [&server.face, &one.face, &other.face].map(Face::clone);
        let stand = [one, other].map(|it| here.connects(it, IfFull::ToTheDoor));
        let before = faces.each_ref().map(looks);
        here.goes(server, Close::Shutdown);
        let after = faces.each_ref().map(looks);
        let phases = after.map(|it| it.phase);
        assert_eq!(phases, [Phase::Stopped, Phase::Connected, Phase::Refused]);
        for ((what, heard), shows) in ["a stop", "a break", "a refusal"]
            .into_iter()
            .zip(before)
            .zip(after)
        {
            is_news(what, heard, shows)
        }
        goes_back::<SHIPS>((stand, faces))
    })
}
fn a_longer_queue_is_news<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let server = here.listens(most(1));
        let stand = [(); 2].map(|()| here.connects(here.client(), IfFull::ToTheDoor));
        let heard = looks(&server.face);
        server.listening.has_room_for(&mut top(), most(2));
        is_news("one is let in", heard, looks(&server.face));
        goes_back::<SHIPS>(stand);
        here.stops(server)
    })
}
