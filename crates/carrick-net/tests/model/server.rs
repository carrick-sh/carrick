//! A network with a server in it, and its clients.
//!
//! Each has its memory before the CPUs begin. Otherwise most of the orders would be those of the heap.
use super::{
    Connected, Direction, Face, Faces, OneLife, Phase, Shows,
    face::{Question, Waits},
    listener::{
        self, Accepted, Began, CantListen, IfFull, Listeners, Listening, Most, Net, No, Ready,
        Stands, Stood, connects,
    },
    ports::{self, Lets, Network, NoPort, Pass, Wants, Which},
    way::{AClose, By, Ways},
};
use carrick_arch::Pages;
use carrick_kernel::{
    drain_here, finishes,
    lookout::There,
    model::{
        machine::{beside, join_all, nothing_is_left, runs, start_with},
        platform::{Loom, World, top},
    },
};
use carrick_mem::{Pool, Pooled, Purse, Ref, Tally};
use carrick_net::{End, Host, Ours, Port};
use carrick_sync::{Ended, Until, Watched, wait_any};
use std::{
    cell::{Cell, RefCell},
    pin::{Pin, pin},
};

type Lo<const SHIPS: bool> = Loom<SHIPS>;
pub type Its<const SHIPS: bool> = Accepted<Lo<SHIPS>>;
pub type Claim<const SHIPS: bool> = listener::ItsClaim<Lo<SHIPS>>;
type Need<const SHIPS: bool> = ports::Room<listener::Its<Lo<SHIPS>>, Lo<SHIPS>>;

pub fn most(most: u32) -> Most {
    Most::new(most).expect("at least one")
}
/// The address that everybody means.
fn to() -> (Ours, Port) {
    let ours = Ours::new([127, 0, 0, 1].into());
    (ours.expect("it's ours"), Port::new(80).expect("a port"))
}
/// At this address, or at all of them.
pub fn this() -> Host {
    Host::One(to().0)
}
pub fn all() -> Host {
    Host::All(to().0.family())
}
/// This thread's call goes back, and it has let go of these.
pub fn goes_back<const SHIPS: bool>(all: impl Sized) {
    drop(all);
    let drains = || {
        drain_here::<Lo<SHIPS>>(&mut top().lend());
        finishes::<Lo<SHIPS>>(&mut top().lend());
        drain_here::<Lo<SHIPS>>(&mut top().lend())
    };
    drains();
    while RESTS.get().is_some_and(|has_a_turn| has_a_turn()) {
        drains()
    }
}
std::thread_local! {
    /// What the kernel's thread for the rests does in one turn. No scenario here has that thread, so whoever goes back does it: that's one of the
    /// orders in which the thread might. Loom runs all of an execution on one thread of the host.
    pub static RESTS: Cell<Option<&'static dyn Fn() -> bool>> = const { Cell::new(None) };
}

/// A client that hasn't connected yet.
pub struct Client<const SHIPS: bool> {
    pub face: Face<Lo<SHIPS>>,
    /// For the first listener that it finds.
    ready: Ready<Lo<SHIPS>>,
}
/// How a listener ends, or its handle goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Close {
    /// The handle goes. The listener goes on until the last of them has gone, as on Linux.
    LetsThemWait,
    /// The same, and before that it ends the waits, as on Windows.
    EndsTheWaits,
    /// As `shutdown` on Linux: it listens no more, and keeps its port for now.
    Shutdown,
}
/// A socket that listens, and a handle of it.
pub struct Server<const SHIPS: bool> {
    pub listening: Ref<Listening<Lo<SHIPS>>>,
    pub face: Face<Lo<SHIPS>>,
    host: Host,
}
/// It has its port, and doesn't listen yet.
pub struct Bound<const SHIPS: bool> {
    pub server: Server<SHIPS>,
    pub claim: Claim<SHIPS>,
}
/// One more handle, or a call that is in it.
impl<const SHIPS: bool> Clone for Server<SHIPS> {
    fn clone(&self) -> Self {
        Server {
            listening: self.listening.clone(),
            face: self.face.clone(),
            host: self.host,
        }
    }
}
impl<const SHIPS: bool> Server<SHIPS> {
    pub fn with(self, claim: Claim<SHIPS>) -> Bound<SHIPS> {
        Bound {
            server: self,
            claim,
        }
    }
    pub fn accepts_at_once(&self) -> Result<Option<Its<SHIPS>>, No> {
        let it = self.listening.accepts_at_once(&mut top());
        goes_back::<SHIPS>(());
        it.map(Result::ok)
    }
    /// When nobody tells it anything any more, its face says what its queue has.
    pub fn says_what_is_there(&self) {
        assert!(
            self.listening.says_what_is_there(&mut top()),
            "a listener's face says something else than its queue"
        )
    }
    /// Nobody is left to accept.
    pub fn is_empty(&self) {
        let next = self.accepts_at_once().expect("it listens");
        assert!(next.is_none(), "somebody comes whom nobody knows");
        self.says_what_is_there()
    }
    /// It listens no more, and has its port. `None` if somebody else has ended it.
    pub fn stops(&self) -> Option<Claim<SHIPS>> {
        let claim = self.listening.stops(&mut top());
        goes_back::<SHIPS>(());
        claim
    }
}
pub fn looks<const SHIPS: bool>(face: &Face<Lo<SHIPS>>) -> Shows {
    face.looks(&mut top())
}
/// Bytes come to its client. They are only in what it sees, because here nobody reads them.
pub fn sends<const SHIPS: bool>(it: &Its<SHIPS>) {
    it.end.client().face().changes(&mut top(), |face| {
        assert!(
            face.phase == Phase::Connected,
            "a client gets bytes before it is connected"
        );
        face.bytes = There::Something;
        face.came.once_more()
    })
}
/// Cleanly.
pub fn closes<const SHIPS: bool>(it: Its<SHIPS>) {
    goes_back::<SHIPS>(it)
}
pub fn is_one<const SHIPS: bool>(face: &Face<Lo<SHIPS>>, other: &Face<Lo<SHIPS>>) -> bool {
    core::ptr::eq(&raw const **face, &raw const **other)
}
/// It's this client whom somebody has accepted.
pub fn is<const SHIPS: bool>(it: &Its<SHIPS>, client: &Face<Lo<SHIPS>>) -> bool {
    is_one(it.end.client().face(), client)
}

struct Pools<const SHIPS: bool> {
    faces: &'static Faces<Lo<SHIPS>>,
    ways: &'static Ways<Lo<SHIPS>>,
    listeners: &'static Listeners<Lo<SHIPS>>,
}
impl<const SHIPS: bool> Clone for Pools<SHIPS> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<const SHIPS: bool> Copy for Pools<SHIPS> {}
pub fn one<T: Default>() -> &'static T {
    Box::leak(Box::default())
}
pub fn pool<T: Pooled, const SHIPS: bool>() -> &'static Pool<T> {
    Box::leak(Box::new(Pool::new::<Lo<SHIPS>>()))
}
pub struct Here<const SHIPS: bool> {
    pub net: Ref<Net<Lo<SHIPS>>>,
    pub tally: Ref<Tally<Lo<SHIPS>>>,
    pub purse: Ref<Purse<Lo<SHIPS>>>,
    pub world: &'static World<SHIPS>,
    pools: Pools<SHIPS>,
    /// So many are beside the first thread.
    others: Cell<usize>,
}
impl<const SHIPS: bool> Clone for Here<SHIPS> {
    fn clone(&self) -> Self {
        Here {
            net: self.net.clone(),
            tally: self.tally.clone(),
            purse: self.purse.clone(),
            world: self.world,
            pools: self.pools,
            others: Cell::new(0),
        }
    }
}
impl<const SHIPS: bool> Here<SHIPS> {
    /// At the end nobody is left: no listener, no connection and no port. Each of them looks at that as it goes.
    pub fn with(does: impl FnOnce(&Self)) {
        start_with::<SHIPS>(1024, |_, _| Ok(()));
        let world: &'static World<SHIPS> = Box::leak(Box::new(World::new()));
        runs(world.me(0));
        let at = &mut top();
        let tally = Tally::new(at).expect("there is memory");
        let purse = Ref::new(at, pool::<_, SHIPS>(), Purse::new(tally.clone()));
        let net = Ref::new(at, pool::<_, SHIPS>(), Network::default());
        let here = Here {
            net: net.expect("there is memory"),
            tally,
            purse: purse.expect("there is memory"),
            world,
            pools: Pools {
                faces: one(),
                ways: one(),
                listeners: one(),
            },
            others: Cell::new(0),
        };
        does(&here);
        join_all::<SHIPS>();
        goes_back::<SHIPS>(here);
        nothing_is_left::<SHIPS>()
    }
    /// The first one that comes beside is thread 1.
    pub fn beside(&self, does: impl FnOnce(&Self) + 'static) {
        let here = self.clone();
        let who = self.others.get() + 1;
        self.others.set(who);
        beside::<SHIPS>(move || {
            runs(here.world.me(who));
            does(&here);
            goes_back::<SHIPS>(here)
        })
    }
    fn by(&self) -> By<'_, Lo<SHIPS>> {
        By {
            bytes: &self.tally,
            itself: &self.purse,
        }
    }
    /// Two ends that are connected, each with room for one page.
    pub fn pair(&self) -> [Ref<Connected<Lo<SHIPS>>>; 2] {
        let ends = (self.pools.ways).pair(
            &mut top(),
            Pages(1),
            [self.by(), self.by()],
            AClose::EndsWhatItSends,
        );
        goes_back::<SHIPS>(());
        ends.expect("there is memory")
    }
    pub fn face(&self) -> Face<Lo<SHIPS>> {
        let face = self.pools.faces.new_one(&mut top());
        face.expect("there is memory")
    }
    fn ready(&self, connect: &OneLife<Lo<SHIPS>>, server: By<'_, Lo<SHIPS>>) -> Ready<Lo<SHIPS>> {
        let (at, room) = (&mut top(), Pages(1));
        let ends = self
            .pools
            .ways
            .connects(at, connect, room, [self.by(), server]);
        let ready = Ready::new(at, ends.expect("there is memory"), &self.purse);
        ready.expect("there is memory")
    }
    pub fn client(&self) -> Client<SHIPS> {
        self.client_with(&self.face())
    }
    pub fn client_with(&self, face: &Face<Lo<SHIPS>>) -> Client<SHIPS> {
        let ready = self.ready(&face.next_life(&mut top()), self.by());
        goes_back::<SHIPS>(());
        Client {
            face: face.clone(),
            ready,
        }
    }
    /// What a claim needs.
    pub fn room(&self) -> Need<SHIPS> {
        let room = ports::Room::new(&mut top(), &self.purse);
        goes_back::<SHIPS>(());
        room.expect("there is memory")
    }
    /// Somebody has the port there. Others may have it at another address.
    pub fn claims(&self, host: Host, room: Need<SHIPS>) -> Result<Claim<SHIPS>, NoPort> {
        let lets = Lets {
            same_address: Pass::Refused,
            ..Lets::EVERYTHING
        };
        self.claims_with(host, lets, room)
    }
    fn claims_with(
        &self,
        host: Host,
        lets: Lets,
        room: Need<SHIPS>,
    ) -> Result<Claim<SHIPS>, NoPort> {
        let wants = Wants {
            host,
            which: Which::This(to().1),
            lets,
        };
        let claim = Network::claims(&self.net, &mut top(), wants, room);
        goes_back::<SHIPS>(());
        claim
    }
    /// A socket with this face that will listen, and its claim. All the memory that it needs is there.
    pub fn binds_with(&self, face: Face<Lo<SHIPS>>, host: Host, most: Most) -> Bound<SHIPS> {
        let claim = self.claims(host, self.room()).expect("nobody has it");
        self.next(face, host, most).with(claim)
    }
    /// The same at an address that others may have too.
    pub fn shares(&self, face: Face<Lo<SHIPS>>, host: Host, most: Most) -> Bound<SHIPS> {
        let claim = self.claims_with(host, Lets::EVERYTHING, self.room());
        let server = self.next(face, host, most);
        server.with(claim.expect("they share it"))
    }
    /// The same without a claim: it gets that of a socket that has stopped.
    pub fn next(&self, face: Face<Lo<SHIPS>>, host: Host, most: Most) -> Server<SHIPS> {
        let listening = self
            .pools
            .listeners
            .new_one(&mut top(), &face, most, self.by());
        goes_back::<SHIPS>(());
        Server {
            listening: listening.expect("there is memory"),
            face,
            host,
        }
    }
    /// It listens from now on, or gives its claim back. Nobody ends it meanwhile.
    pub fn begins(&self, bound: Bound<SHIPS>) -> Result<Server<SHIPS>, CantListen> {
        let (server, began) = self.begins_beside_an_end(bound)?;
        assert!(
            matches!(began, Began::Listens),
            "it has ended, and nobody has ended it"
        );
        Ok(server)
    }
    /// The same if somebody may end it before its `listen` has returned.
    pub fn begins_beside_an_end(
        &self,
        bound: Bound<SHIPS>,
    ) -> Result<(Server<SHIPS>, Began<Lo<SHIPS>>), CantListen> {
        let Bound { server, claim } = bound;
        let how = (claim, Lets::EVERYTHING);
        let listens = server.listening.listens(&mut top(), how);
        goes_back::<SHIPS>(());
        match listens {
            Ok(began) => Ok((server, began)),
            Err((why, claim)) => {
                self.gives_back(Ok(claim));
                Err(why)
            }
        }
    }
    pub fn listens_with(&self, face: Face<Lo<SHIPS>>, host: Host, most: Most) -> Server<SHIPS> {
        let bound = self.binds_with(face, host, most);
        self.begins(bound).expect("it's new, and nobody listens")
    }
    pub fn listens_at(&self, host: Host, most: Most) -> Server<SHIPS> {
        self.listens_with(self.face(), host, most)
    }
    pub fn listens(&self, most: Most) -> Server<SHIPS> {
        self.listens_at(this(), most)
    }
    pub fn connects(
        &self,
        client: Client<SHIPS>,
        if_full: IfFull,
    ) -> Result<Stands<Lo<SHIPS>>, No> {
        let Client { face, ready } = client;
        let ready = RefCell::new(Some(ready));
        let (ip, port) = (to().0.ip(), Port::new(40_000).expect("a port"));
        let way = (End { ip, port }, to());
        let stands = connects(
            &self.net,
            &mut top(),
            &face,
            way,
            if_full,
            |_, connect, by| {
                let ready = ready.take();
                Ok(ready.unwrap_or_else(|| self.ready(connect, by)))
            },
        );
        if let Some(ready) = ready.take() {
            ready.goes(&mut top())
        }
        goes_back::<SHIPS>(face);
        stands
    }
    pub fn waits(
        &self,
        who: usize,
        stands: &Stands<Lo<SHIPS>>,
        until: Until,
    ) -> Result<Shows, Ended> {
        let shows = stands.waits(&mut top(), &self.world.me(who), until);
        goes_back::<SHIPS>(());
        shows.map(|shows| shows.expect("it connects once"))
    }
    pub fn gives_up(&self, stands: Stands<Lo<SHIPS>>) -> Stood {
        let stood = stands.gives_up(&mut top().lend());
        goes_back::<SHIPS>(());
        stood
    }
    pub fn accepts(&self, who: usize, server: &Server<SHIPS>) -> Result<Its<SHIPS>, No> {
        let me = self.world.me(who);
        let it = server.listening.accepts(&mut top(), &me, Until::default());
        goes_back::<SHIPS>(());
        it
    }
    /// As `epoll` does for an edge: it sleeps until there is news, and looks. True when it has seen what it wants.
    pub fn hears(
        &self,
        who: usize,
        face: &Face<Lo<SHIPS>>,
        wants: impl Fn(Shows) -> bool,
        heard: &mut Shows,
    ) {
        loop {
            let shows = looks(face);
            let is_news = shows.came > heard.came || shows.room_came > heard.room_came;
            *heard = shows;
            if is_news && wants(shows) {
                return;
            }
            let me = self.world.me(who);
            let watch = pin!(face.watched(&me, news(shows)));
            let set = [watch.as_ref() as Pin<&dyn Watched<_>>];
            let came = wait_any(&mut top(), &me, &set, Until::default());
            assert_eq!(came.expect("nobody ends it"), 0)
        }
    }
    /// As `poll` does: it sleeps until a look finds this.
    pub fn waits_for(
        &self,
        who: usize,
        face: &Face<Lo<SHIPS>>,
        finds: fn(&Shows, u32) -> bool,
    ) -> Shows {
        let me = self.world.me(who);
        {
            let watch = pin!(face.watched(&me, Waits::For(Question::new(0, finds))));
            let set = [watch.as_ref() as Pin<&dyn Watched<_>>];
            let came = wait_any(&mut top(), &me, &set, Until::default());
            assert_eq!(came.expect("nobody ends it"), 0)
        }
        looks(face)
    }
    /// Somebody watches from before, and hears of this. It has heard all that was before.
    pub fn watches(&self, face: &Face<Lo<SHIPS>>, wants: impl Fn(Shows) -> bool + 'static) {
        let (face, mut heard) = (face.clone(), looks(face));
        let who = self.others.get() + 1;
        self.beside(move |here| here.hears(who, &face, wants, &mut heard))
    }
    /// This handle goes, or this call is over.
    pub fn goes(&self, server: Server<SHIPS>, close: Close) {
        match close {
            Close::LetsThemWait => {}
            Close::EndsTheWaits => server.listening.ends_waits(&mut top().lend()),
            Close::Shutdown => {
                if let Some(claim) = server.stops() {
                    self.gives_back(Ok(claim))
                }
            }
        }
        goes_back::<SHIPS>(server)
    }
    /// Its only handle goes, and the port is free at once.
    pub fn stops(&self, server: Server<SHIPS>) {
        let host = server.host;
        self.goes(server, Close::LetsThemWait);
        self.is_free(host)
    }
    /// Nobody has the port there.
    pub fn is_free(&self, host: Host) {
        self.gives_back(self.claims(host, self.room()))
    }
    pub fn gives_back(&self, claim: Result<Claim<SHIPS>, NoPort>) {
        let claim = claim.unwrap_or_else(|_| panic!("the port isn't free after its listener"));
        drop(claim.closes(&mut top()));
        goes_back::<SHIPS>(())
    }
}
/// What a client hears in the end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fate {
    Accepted,
    Breaks,
    Refused,
}
/// Whoever accepts says so with a clean close. Nothing else makes one here.
pub fn fate<const SHIPS: bool>(client: &Face<Lo<SHIPS>>) -> Fate {
    let shows = looks(client);
    match (shows.phase, shows.comes) {
        (Phase::Connected, Direction::Ended) => Fate::Accepted,
        (Phase::Connected, Direction::Broken) => Fate::Breaks,
        (Phase::Refused, Direction::Open) => Fate::Refused,
        other => panic!("nobody has told a client of the end: {other:?}"),
    }
}
pub fn news(shows: Shows) -> Waits {
    Waits::News {
        came: shows.came,
        room_came: shows.room_came,
    }
}
