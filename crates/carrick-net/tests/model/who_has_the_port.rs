//! One network, and what several CPUs do with its ports at once. A search looks at one port in a hold here, so something can come between any two.
//!
//! Each has its memory before the CPUs begin. Otherwise most of the orders would be those of the heap.
use super::ports::{Claim, Lets, Network, NoPort, Room, Taken, Wants, Which};
use carrick_kernel::model::{
    machine::{beside, join_all, nothing_is_left, start},
    platform::{Loom, drain, top, whole},
};
use carrick_mem::{Pool, Pooled, Purse, Ref, Tally};
use carrick_net::{End, Host, Ours, Port, PortRange};
use carrick_sync::{At, Drain};
use std::sync::{Arc, Mutex};

carrick_kernel::scenarios! {
    two_bind = two_bind::<SHIPS>, None, None;
    two_search = two_search::<SHIPS>, None, None;
    two_listen = two_listen::<SHIPS>, None, None;
    a_connect_still_looks = a_connect_still_looks::<SHIPS>, None, None;
    two_bind_beside_a_close = two_bind_beside_a_close::<SHIPS>, Some(3), Some(3);
    a_search_beside_a_close = a_search_beside_a_close::<SHIPS>, None, None;
}

/// Somebody who listens. All that matters is that a connect may still have it.
struct Listener;
impl Pooled for Listener {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
type Lo<const SHIPS: bool> = Loom<SHIPS>;
type Its<const SHIPS: bool> = Claim<Ref<Listener>, Lo<SHIPS>>;
type Need<const SHIPS: bool> = Room<Ref<Listener>, Lo<SHIPS>>;
type Net<const SHIPS: bool> = Network<Ref<Listener>, Lo<SHIPS>>;

fn port(nr: u16) -> Port {
    Port::new(nr).expect("a port")
}
/// The one that everybody wants.
fn this() -> Port {
    port(80)
}
fn ours() -> Ours {
    Ours::new([127, 0, 0, 1].into()).expect("it's ours")
}
/// Two ports, and no more.
fn two() -> Which {
    Which::AnyOf(PortRange::new(port(7), port(8)).expect("the last comes last"))
}

/// A network, and where its things come from.
struct Here<const SHIPS: bool> {
    net: Ref<Net<SHIPS>>,
    purse: Ref<Purse<Lo<SHIPS>>>,
    listeners: &'static Pool<Listener>,
}
impl<const SHIPS: bool> Clone for Here<SHIPS> {
    fn clone(&self) -> Self {
        Here {
            net: self.net.clone(),
            purse: self.purse.clone(),
            ..*self
        }
    }
}
fn pool<T, const SHIPS: bool>() -> &'static Pool<T>
where
    T: Pooled,
{
    Box::leak(Box::new(Pool::new::<Lo<SHIPS>>()))
}
impl<const SHIPS: bool> Here<SHIPS> {
    /// At the end nobody has a port. The network itself looks at that as it goes.
    fn with(does: impl FnOnce(&Self)) {
        start::<SHIPS>(|_, _| Ok(()));
        let at = &mut top();
        let tally = Tally::new(at).expect("there is memory");
        let purse = Ref::new(at, pool::<_, SHIPS>(), Purse::new(tally));
        let net = Ref::new(at, pool::<_, SHIPS>(), Network::new(1));
        let here = Here {
            net: net.expect("there is memory"),
            purse: purse.expect("there is memory"),
            listeners: pool::<_, SHIPS>(),
        };
        does(&here);
        drop(here);
        drain();
        nothing_is_left::<SHIPS>()
    }
    fn room(&self) -> Need<SHIPS> {
        let room = Room::new(&mut top(), &self.purse).expect("there is memory");
        drain();
        room
    }
    fn claims(&self, which: Which, lets: Lets, room: Need<SHIPS>) -> Result<Its<SHIPS>, NoPort> {
        let wants = Wants {
            host: Host::One(ours()),
            which,
            lets,
        };
        let claim = Network::claims(&self.net, &mut top(), wants, room);
        drain();
        claim
    }
    fn binds(&self, lets: Lets, room: Need<SHIPS>) -> Result<Its<SHIPS>, NoPort> {
        self.claims(Which::This(this()), lets, room)
    }
    fn searches(&self, room: Need<SHIPS>) -> Result<Its<SHIPS>, NoPort> {
        self.claims(two(), Lets::NOTHING, room)
    }
    fn listener(&self) -> Ref<Listener> {
        Ref::new(&mut top(), self.listeners, Listener).expect("there is memory")
    }
    fn listens(&self, claim: &mut Its<SHIPS>, listener: Ref<Listener>) -> Result<(), Taken> {
        let done = claim.listens(&mut top(), listener, Lets::EVERYTHING);
        drain();
        done
    }
    fn closes(&self, claim: Its<SHIPS>) {
        drop(claim.closes(&mut top()));
        drain()
    }
    fn connects(&self) -> Option<Ref<Listener>> {
        self.net.who_listens(&mut top(), (ours(), this()))
    }
}
/// What the CPUs leave for the end.
struct Left<T>(Arc<Mutex<Vec<T>>>);
impl<T> Clone for Left<T> {
    fn clone(&self) -> Self {
        Left(self.0.clone())
    }
}
impl<T> Left<T> {
    fn new() -> Self {
        Left(Arc::default())
    }
    fn has(&self, one: T) {
        self.0.lock().expect("nobody has stopped").push(one)
    }
    fn all(&self) -> Vec<T> {
        std::mem::take(&mut self.0.lock().expect("nobody has stopped"))
    }
}

/// Two CPUs do this, each with a room of its own.
fn two_do<const SHIPS: bool>(
    here: &Here<SHIPS>,
    does: fn(&Here<SHIPS>, Need<SHIPS>) -> Result<Its<SHIPS>, NoPort>,
) -> Vec<Result<Its<SHIPS>, NoPort>> {
    let left = Left::new();
    for room in [(); 2].map(|()| here.room()) {
        let (here, left) = (here.clone(), left.clone());
        beside::<SHIPS>(move || left.has(does(&here, room)))
    }
    join_all::<SHIPS>();
    left.all()
}

fn two_bind<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let both = two_do(here, |here, room| here.binds(Lets::NOTHING, room));
        let (got, not): (Vec<_>, Vec<_>) = both.into_iter().partition(Result::is_ok);
        assert_eq!((got.len(), not.len()), (1, 1), "how many have the port");
        for claim in got {
            here.closes(claim.expect("they got it"))
        }
    })
}
/// There are two ports, and one of them is taken. Two search for the last one.
fn two_search<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let first = here.searches(here.room()).expect("both are free");
        let both = two_do(here, Here::searches).into_iter();
        let (mut got, mut not) = (Vec::new(), Vec::new());
        for one in both {
            match one {
                Ok(claim) => got.push(claim),
                Err(why) => not.push(why),
            }
        }
        assert!(got.len() < 2, "two have one port");
        assert_eq!(not, [NoPort::NoneLeft], "what the other one hears");
        let ends = got.iter().map(Claim::end);
        assert!(ends.eq([other(first.end())]), "the one that was free");
        got.push(first);
        got.into_iter().for_each(|claim| here.closes(claim))
    })
}
/// The other one of the two.
fn other(end: End) -> End {
    let port = if end.port == port(7) { 8 } else { 7 };
    End {
        port: self::port(port),
        ..end
    }
}
/// Both let everything pass, and still a connection can go to only one of them.
fn two_listen<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let left = Left::new();
        for _ in 0..2 {
            let claim = here.binds(Lets::EVERYTHING, here.room());
            let (mut claim, listener) = (claim.expect("both let it pass"), here.listener());
            let (here, left) = (here.clone(), left.clone());
            beside::<SHIPS>(move || {
                let listens = here.listens(&mut claim, listener);
                left.has((listens, claim))
            })
        }
        join_all::<SHIPS>();
        let all = left.all();
        let listen = all.iter().filter(|(listens, _)| listens.is_ok()).count();
        assert!(listen < 2, "two listen at one address");
        assert_eq!(listen, 1, "how many listen");
        all.into_iter().for_each(|(_, claim)| here.closes(claim))
    })
}
impl<const SHIPS: bool> Here<SHIPS> {
    /// Somebody has the port and listens there.
    fn a_listener(&self) -> Its<SHIPS> {
        let claim = self.binds(Lets::NOTHING, self.room());
        let mut claim = claim.expect("nobody has it");
        let listens = self.listens(&mut claim, self.listener());
        listens.expect("nobody else listens");
        claim
    }
}
/// Whoever connects has the listener for a while, and it's closed meanwhile.
fn a_connect_still_looks<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let (claim, room, its) = (here.a_listener(), here.room(), here.clone());
        beside::<SHIPS>(move || drop(its.connects()));
        here.closes(claim);
        let next = here.binds(Lets::NOTHING, room);
        let next = next.unwrap_or_else(|_| panic!("the port isn't free after its close"));
        let found = here.connects();
        assert!(
            found.is_none(),
            "a connect finds a listener that has closed"
        );
        join_all::<SHIPS>();
        here.closes(next)
    })
}
/// The same, and somebody else wants the port too. Once it's closed, one of the two gets it.
fn two_bind_beside_a_close<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let (claim, rooms, left) = (
            here.a_listener(),
            [(); 2].map(|()| here.room()),
            Left::new(),
        );
        let [ours, theirs] = rooms;
        let (one, other, others) = (here.clone(), here.clone(), left.clone());
        beside::<SHIPS>(move || drop(one.connects()));
        beside::<SHIPS>(move || others.has(other.binds(Lets::NOTHING, theirs)));
        here.closes(claim);
        left.has(here.binds(Lets::NOTHING, ours));
        join_all::<SHIPS>();
        let got: Vec<_> = left.all().into_iter().flatten().collect();
        assert_eq!(got.len(), 1, "how many have it after the close");
        got.into_iter().for_each(|claim| here.closes(claim))
    })
}
/// Both ports are taken, and one comes back. The search finds that one, or none if it was there before.
fn a_search_beside_a_close<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let [goes, stays] = [(); 2].map(|()| here.searches(here.room()).expect("one is free"));
        let (its, room, free) = (here.clone(), here.room(), goes.end());
        let (left, others) = (Left::new(), Left::new());
        let found = others.clone();
        left.has(stays);
        beside::<SHIPS>(move || found.has(its.searches(room)));
        here.closes(goes);
        join_all::<SHIPS>();
        for found in others.all() {
            match found {
                Ok(claim) => {
                    assert_eq!(claim.end(), free, "the only one that was free");
                    left.has(claim)
                }
                Err(why) => assert_eq!(why, NoPort::NoneLeft),
            }
        }
        left.all().into_iter().for_each(|claim| here.closes(claim))
    })
}
