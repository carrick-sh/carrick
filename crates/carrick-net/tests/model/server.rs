//! A network with a server in it, and its clients.
//!
//! Each has its memory before the CPUs begin. Otherwise most of the orders would be those of the heap.
use super::{
    listeners::{self, Accepted, Close, IfFull, Listener, Most, Net, No, Room, Shows, Stands, Way},
    ports::{self, Lets, Network, NoPort, Pass, Wants, Which},
};
use carrick_kernel::model::{
    machine::{beside, join_all, nothing_is_left, start},
    platform::{Loom, World, drain, top},
};
use carrick_mem::{Pool, Pooled, Purse, Ref, Tally, Vacant};
use carrick_net::{Host, Ours, Port};
use carrick_sync::{Ended, Until};
use std::sync::Arc;

type Lo<const SHIPS: bool> = Loom<SHIPS>;
pub type Face<const SHIPS: bool> = listeners::Face<Lo<SHIPS>>;
pub type Its<const SHIPS: bool> = Accepted<Lo<SHIPS>>;
type Need<const SHIPS: bool> = ports::Room<Ref<Listener<Lo<SHIPS>>>, Lo<SHIPS>>;
type Claim<const SHIPS: bool> = listeners::Claim<Lo<SHIPS>>;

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

/// A client that hasn't connected yet.
pub struct Client<const SHIPS: bool> {
    pub way: Ref<Way<Lo<SHIPS>>>,
    room: Room<Lo<SHIPS>>,
}
/// A socket that listens, and its handle.
pub struct Server<const SHIPS: bool> {
    pub listener: Ref<Listener<Lo<SHIPS>>>,
    pub face: Ref<Face<SHIPS>>,
    host: Host,
}
impl<const SHIPS: bool> Clone for Server<SHIPS> {
    fn clone(&self) -> Self {
        Server {
            listener: self.listener.clone(),
            face: self.face.clone(),
            host: self.host,
        }
    }
}
impl<const SHIPS: bool> Server<SHIPS> {
    pub fn accepts_at_once(&self) -> Result<Option<Its<SHIPS>>, No> {
        let it = self.listener.accepts_at_once(&mut top());
        drain();
        it
    }
    /// When nobody tells it anything any more, its face says what its queue has.
    pub fn says_what_is_there(&self) {
        assert!(
            self.listener.says_what_is_there(&mut top()),
            "a listener's face says something else than its queue"
        )
    }
    /// Nobody is left to accept.
    pub fn is_empty(&self) {
        let next = self.accepts_at_once().expect("it listens");
        assert!(next.is_none(), "somebody comes whom nobody knows");
        self.says_what_is_there()
    }
}

struct Pools<const SHIPS: bool> {
    faces: &'static Pool<Face<SHIPS>>,
    ways: &'static Pool<Way<Lo<SHIPS>>>,
    listeners: &'static Pool<Listener<Lo<SHIPS>>>,
}
impl<const SHIPS: bool> Clone for Pools<SHIPS> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<const SHIPS: bool> Copy for Pools<SHIPS> {}
fn pool<T: Pooled, const SHIPS: bool>() -> &'static Pool<T> {
    Box::leak(Box::new(Pool::new::<Lo<SHIPS>>()))
}
pub struct Here<const SHIPS: bool> {
    net: Ref<Net<Lo<SHIPS>>>,
    purse: Ref<Purse<Lo<SHIPS>>>,
    pub world: Arc<World<SHIPS>>,
    pools: Pools<SHIPS>,
}
impl<const SHIPS: bool> Clone for Here<SHIPS> {
    fn clone(&self) -> Self {
        Here {
            net: self.net.clone(),
            purse: self.purse.clone(),
            world: self.world.clone(),
            pools: self.pools,
        }
    }
}
impl<const SHIPS: bool> Here<SHIPS> {
    /// At the end nobody is left: no listener, no connection and no port. Each of them looks at that as it goes.
    pub fn with(does: impl FnOnce(&Self)) {
        let world = World::new();
        start::<SHIPS>(|_, _| Ok(()));
        let at = &mut top();
        let tally = Tally::new(at).expect("there is memory");
        let purse = Ref::new(at, pool::<_, SHIPS>(), Purse::new(tally));
        let net = Ref::new(at, pool::<_, SHIPS>(), Network::default());
        let here = Here {
            net: net.expect("there is memory"),
            purse: purse.expect("there is memory"),
            world,
            pools: Pools {
                faces: pool::<_, SHIPS>(),
                ways: pool::<_, SHIPS>(),
                listeners: pool::<_, SHIPS>(),
            },
        };
        does(&here);
        join_all::<SHIPS>();
        drop(here);
        drain();
        nothing_is_left::<SHIPS>()
    }
    pub fn beside(&self, does: impl FnOnce(&Self) + 'static) {
        let here = self.clone();
        beside::<SHIPS>(move || does(&here))
    }
    fn face(&self) -> Ref<Face<SHIPS>> {
        let face = Ref::new(&mut top(), self.pools.faces, Face::default());
        face.expect("there is memory")
    }
    pub fn client(&self) -> Client<SHIPS> {
        let way = Way {
            client: self.face(),
            server: self.face(),
        };
        let way = Ref::new(&mut top(), self.pools.ways, way);
        let room = Vacant::new(&mut top());
        drain();
        Client {
            way: way.expect("there is memory"),
            room: room.expect("there is memory"),
        }
    }
    /// What a claim needs.
    pub fn room(&self) -> Need<SHIPS> {
        let room = ports::Room::new(&mut top(), &self.purse);
        drain();
        room.expect("there is memory")
    }
    /// Somebody has the port there. Others may have it at another address.
    pub fn claims(&self, host: Host, room: Need<SHIPS>) -> Result<Claim<SHIPS>, NoPort> {
        let wants = Wants {
            host,
            which: Which::This(to().1),
            lets: Lets {
                same_address: Pass::Refused,
                ..Lets::EVERYTHING
            },
        };
        let claim = Network::claims(&self.net, &mut top(), wants, room);
        drain();
        claim
    }
    /// A socket that has all that it needs to listen, and doesn't yet.
    pub fn binds(&self, most: Most) -> Server<SHIPS> {
        self.binds_at(this(), most)
    }
    fn binds_at(&self, host: Host, most: Most) -> Server<SHIPS> {
        let face = self.face();
        let listener = Listener::new(&mut top(), self.pools.listeners, &face, most);
        drain();
        Server {
            listener: listener.expect("there is memory"),
            face,
            host,
        }
    }
    pub fn begins(&self, server: &Server<SHIPS>) {
        let mut claim = self
            .claims(server.host, self.room())
            .expect("nobody has it");
        let (listener, lets) = (server.listener.clone(), Lets::EVERYTHING);
        let listens = claim.listens(&mut top(), listener, lets);
        listens.expect("nobody else listens there");
        server.listener.begins(&mut top(), claim);
        drain()
    }
    pub fn listens_at(&self, host: Host, most: Most) -> Server<SHIPS> {
        let server = self.binds_at(host, most);
        self.begins(&server);
        server
    }
    pub fn listens(&self, most: Most) -> Server<SHIPS> {
        self.listens_at(this(), most)
    }
    pub fn connects(
        &self,
        client: Client<SHIPS>,
        if_full: IfFull,
    ) -> Result<Stands<Lo<SHIPS>>, No> {
        let Client { way, room } = client;
        let stands = Listener::connects(&self.net, &mut top(), to(), &way, (room, if_full));
        drop(way);
        drain();
        stands
    }
    pub fn waits(
        &self,
        who: usize,
        stands: &Stands<Lo<SHIPS>>,
        until: Until,
    ) -> Result<Shows, Ended> {
        let shows = stands.waits(&mut top(), &self.world.me(who), until);
        drain();
        shows
    }
    pub fn accepts(&self, who: usize, server: &Server<SHIPS>) -> Result<Its<SHIPS>, No> {
        let me = self.world.me(who);
        let it = server.listener.accepts(&mut top(), &me, Until::default());
        drain();
        it
    }
    /// This handle goes, or this call is over.
    pub fn goes(&self, server: Server<SHIPS>, close: Close) {
        server.listener.goes(&mut top(), close);
        drop(server);
        drain()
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
        drain()
    }
    pub fn is(&self, it: &Its<SHIPS>, way: &Ref<Way<Lo<SHIPS>>>) -> bool {
        core::ptr::eq(&raw const *it.0, &raw const **way)
    }
    pub fn is_one(&self, one: &Its<SHIPS>, other: &Its<SHIPS>) -> bool {
        self.is(one, &other.0)
    }
}
