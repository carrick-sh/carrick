//! A socket stops listening, and may begin again: `shutdown`, and then `listen`.
use super::{
    a_listener_goes::{Fate, come, fate},
    listeners::{Close, IfFull, ItsPort, No},
    server::{Here, Server, most, this},
};
use carrick_kernel::{
    lookout::There,
    model::{
        machine::join_all,
        platform::{drain, top, whole},
    },
};

carrick_kernel::scenarios! {
    a_client_beside_a_stop_and_a_listen = a_client_beside_both::<SHIPS>, None, None;
    an_accept_beside_a_stop_and_a_listen = an_accept_beside_both::<SHIPS>, Some(5), Some(5);
    a_stop_beside_the_last_close = a_stop_beside_the_last_close::<SHIPS>, None, None;
    a_late_word_beside_the_next_listener = a_late_word::<SHIPS>, None, None;
    a_listener_after_a_refused_connect = after_a_refused_connect::<SHIPS>, None, None;
    a_port_stays_or_goes = a_port_stays_or_goes::<SHIPS>, None, None;
}

impl<const SHIPS: bool> Server<SHIPS> {
    /// Accepts all that are there, and says how many that were.
    fn accepts_all(&self) -> usize {
        let next = || self.accepts_at_once().expect("it listens");
        let all = core::iter::from_fn(next).map(|it| it.closes(&mut top()));
        let many = all.count();
        drain();
        many
    }
}

/// One is in the queue, and one stands at the door. The socket stops and begins again, as another client comes. That one is with the old listener, or with
/// the new one, or nobody listens just then. Of the first two nobody is in the new queue.
fn a_client_beside_both<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let server = here.listens(most(1));
        let (client, again) = (here.client(), here.another(&server, most(1)));
        let late = client.way.clone();
        let (ways, stand) = come::<SHIPS, 2>(here);
        here.beside(move |here| drop(here.connects(client, IfFull::ToTheDoor)));
        here.stops_listening(0, &server, ItsPort::Stays);
        let fates = ways.each_ref().map(fate);
        assert_eq!(
            fates,
            [Fate::Breaks, Fate::Refused],
            "what those hear who came before the stop"
        );
        let heard = server.face().looks(&mut top()).came;
        here.begins_with(0, &again, None).expect("it has the port");
        join_all::<SHIPS>();
        server.says_what_is_there();
        let shows = server.face().looks(&mut top());
        let is_news = shows.there == There::Nothing || shows.came > heard;
        assert!(is_news, "a client came, and that was no news");
        let many = server.accepts_all();
        let is_in = fate(&late) == Fate::Accepted;
        assert_eq!(many, usize::from(is_in), "who is in the new queue");
        drop((ways, stand, late, again));
        here.stops(server)
    })
}
/// Somebody sleeps in an accept as the socket stops and begins again. That call is over, or it began only after that. Then the next client is accepted.
fn an_accept_beside_both<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let (server, client) = (here.listens(most(1)), here.client());
        let (its, again) = (server.clone(), here.another(&server, most(1)));
        here.beside(move |here| match here.accepts(1, &its) {
            Ok(it) => it.closes(&mut top()),
            Err(why) => assert!(matches!(why, No::Stopped), "{why:?}"),
        });
        here.stops_listening(0, &server, ItsPort::Stays);
        here.begins_with(0, &again, None).expect("it has the port");
        let stands = here.connects(client, IfFull::SaysSo);
        drop(stands.expect("it listens again"));
        join_all::<SHIPS>();
        server.accepts_all();
        server.is_empty();
        drop(again);
        here.stops(server)
    })
}
/// A socket stops as its only handle goes. The call that stops it is in it too, so whichever of the two is the last one gives the port back. The client
/// hears of one end.
fn a_stop_beside_the_last_close<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let server = here.listens(most(1));
        let (ways, stand) = come::<SHIPS, 2>(here);
        let its = server.clone();
        its.socket.enters(&mut top());
        here.beside(move |here| {
            here.stops_listening(1, &its, ItsPort::Stays);
            here.leaves(its)
        });
        here.goes(server, Close::LetsThemWait);
        join_all::<SHIPS>();
        here.is_free(this());
        assert_eq!(ways.each_ref().map(fate), [Fate::Breaks, Fate::Refused]);
        drop((ways, stand))
    })
}
/// A socket keeps its port after a stop, or somebody else can have it. Then the next `listen` needs another claim.
fn a_port_stays_or_goes<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let server = here.listens(most(1));
        here.stops_listening(0, &server, ItsPort::Stays);
        let other = here.claims(this(), here.room());
        assert!(
            other.is_err(),
            "somebody else gets the port of a socket that has stopped"
        );
        let again = here.another(&server, most(1));
        here.begins_with(0, &again, None).expect("it has the port");
        drop(again);
        here.stops_listening(0, &server, ItsPort::Goes);
        here.is_free(this());
        let again = here.another(&server, most(1));
        here.begins(&again);
        drop(again);
        let client = here.connects(here.client(), IfFull::SaysSo);
        drop(client.expect("it listens again"));
        assert_eq!(server.accepts_all(), 1, "the client of the third listener");
        here.stops(server)
    })
}
/// Somebody makes the queue longer as the socket stops and begins again. What that says of the old queue never reaches the new one's face.
fn a_late_word<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let server = here.listens(most(1));
        let (old, again) = (server.listener(), here.another(&server, most(1)));
        let old = old.expect("it listens");
        here.beside(move |_| {
            old.has_room_for(&mut top(), most(3));
            drop(old);
            drain()
        });
        here.stops_listening(0, &server, ItsPort::Stays);
        here.begins_with(0, &again, None).expect("it has the port");
        join_all::<SHIPS>();
        server.says_what_is_there();
        drop(again);
        here.stops(server)
    })
}
/// A socket's connect was refused, which was news. Then it listens. Whoever has heard of the first hears of a client too.
fn after_a_refused_connect<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let (server, client) = (here.binds(most(1)), here.client());
        let refused = here.connects(here.client_at(server.face().clone()), IfFull::SaysSo);
        assert!(matches!(refused, Err(No::NobodyListens)), "nobody listens");
        let face = server.face().clone();
        let shows = face.looks(&mut top());
        here.beside(move |here| {
            let mut heard = (shows.came, shows.room);
            here.hears(1, &face, |it| it.there == There::Something, &mut heard)
        });
        here.begins(&server);
        let stands = here.connects(client, IfFull::SaysSo);
        drop(stands.expect("it listens now"));
        join_all::<SHIPS>();
        server.says_what_is_there();
        here.stops(server)
    })
}
