//! A network with a server in it, and its clients.
//!
//! Each has its memory before the CPUs begin. Otherwise most of the orders would be those of the heap.
use super::{
    listeners::{
        self, Accepted, Awaits, Close, IfFull, ItsPort, Listener, Most, Net, No, Room, Shows,
        Socket, Stands, Way,
    },
    ports::{self, Lets, Network, NoPort, Pass, Wants, Which},
    wrong,
};
use carrick_kernel::{
    lookout::Times,
    model::{
        machine::{beside, join_all, nothing_is_left, start},
        platform::{Loom, World, drain, top},
    },
};
use carrick_mem::{Pool, Pooled, Purse, Ref, Tally, Vacant};
use carrick_net::{Host, Ours, Port};
use carrick_sync::{Ended, Until, Watched, finishes, wait_any};
use loom::sync::atomic::AtomicBool;
use std::{
    ops::Deref,
    pin::{Pin, pin},
    sync::Arc,
};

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
/// A socket for a listener, and a handle on it.
///
/// Its clones are the test's own, and no count of the kernel's moves with them. Otherwise most of the orders would be theirs.
pub struct Server<const SHIPS: bool>(Arc<Handle<SHIPS>>);
pub struct Handle<const SHIPS: bool> {
    pub socket: Ref<Socket<Lo<SHIPS>>>,
    /// The next one that it will have. It's made before the CPUs begin.
    next: Ref<Listener<Lo<SHIPS>>>,
    host: Host,
}
impl<const SHIPS: bool> Clone for Server<SHIPS> {
    fn clone(&self) -> Self {
        Server(self.0.clone())
    }
}
impl<const SHIPS: bool> Deref for Server<SHIPS> {
    type Target = Handle<SHIPS>;
    fn deref(&self) -> &Handle<SHIPS> {
        &self.0
    }
}
impl<const SHIPS: bool> Server<SHIPS> {
    pub fn face(&self) -> &Ref<Face<SHIPS>> {
        &self.socket.face
    }
    /// The one that it has now.
    pub fn listener(&self) -> Result<Ref<Listener<Lo<SHIPS>>>, No> {
        self.socket.listener(&mut top()).ok_or(No::Stopped)
    }
    pub fn accepts_at_once(&self) -> Result<Option<Its<SHIPS>>, No> {
        let it = self.listener()?.accepts_at_once(&mut top());
        drain();
        it
    }
    /// When nobody tells it anything any more, its face says what its queue has.
    pub fn says_what_is_there(&self) {
        let listener = self.listener().expect("it listens");
        assert!(
            listener.says_what_is_there(&mut top()),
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
    sockets: &'static Pool<Socket<Lo<SHIPS>>>,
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
    /// Each socket and each listener, until nobody runs beside the scenario any more. Who frees which memory isn't the question here.
    keeps: Arc<std::sync::Mutex<Vec<Server<SHIPS>>>>,
}
impl<const SHIPS: bool> Clone for Here<SHIPS> {
    fn clone(&self) -> Self {
        Here {
            net: self.net.clone(),
            purse: self.purse.clone(),
            world: self.world.clone(),
            pools: self.pools,
            keeps: self.keeps.clone(),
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
                sockets: pool::<_, SHIPS>(),
            },
            keeps: Arc::default(),
        };
        does(&here);
        join_all::<SHIPS>();
        let keeps = core::mem::take(&mut *here.keeps.lock().expect("nobody has panicked"));
        drop((keeps, here));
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
        self.client_at(self.face())
    }
    /// A connect of the socket that has this face.
    pub fn client_at(&self, client: Ref<Face<SHIPS>>) -> Client<SHIPS> {
        let way = Way {
            client,
            server: self.face(),
            was_in: AtomicBool::new(false),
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
    pub fn binds_at(&self, host: Host, most: Most) -> Server<SHIPS> {
        let socket = Socket::new(self.face());
        let socket = Ref::new(&mut top(), self.pools.sockets, socket);
        let socket = socket.expect("there is memory");
        let next = self.listener(&socket.face, most);
        self.keeps(Handle { socket, next, host })
    }
    fn keeps(&self, handle: Handle<SHIPS>) -> Server<SHIPS> {
        let server = Server(Arc::new(handle));
        let mut keeps = self.keeps.lock().expect("nobody has panicked");
        keeps.push(server.clone());
        server
    }
    fn listener(&self, face: &Ref<Face<SHIPS>>, most: Most) -> Ref<Listener<Lo<SHIPS>>> {
        let own = wrong!(AListenerHasAFaceOfItsOwn).then(|| self.face());
        let face = own.as_ref().unwrap_or(face);
        let listener = Listener::new(&mut top(), self.pools.listeners, face, most);
        drain();
        listener.expect("there is memory")
    }
    /// What it needs to listen once more.
    pub fn another(&self, server: &Server<SHIPS>, most: Most) -> Server<SHIPS> {
        self.keeps(Handle {
            socket: server.socket.clone(),
            next: self.listener(server.face(), most),
            host: server.host,
        })
    }
    /// It listens at the port that it has, or with a new claim.
    pub fn begins_with(
        &self,
        who: usize,
        server: &Server<SHIPS>,
        new: Option<Claim<SHIPS>>,
    ) -> Result<(), No> {
        let me = self.world.me(who);
        let listens = (server.socket).listens(&mut top(), &me, &server.next, new);
        drain();
        listens
    }
    pub fn begins(&self, server: &Server<SHIPS>) {
        let claim = self.claims(server.host, self.room());
        let claim = claim.expect("nobody has it");
        let listens = self.begins_with(0, server, Some(claim));
        listens.expect("nobody else listens there")
    }
    /// It doesn't listen any more when this returns, and each client has heard of it.
    pub fn stops_listening(&self, who: usize, server: &Server<SHIPS>, port: ItsPort) {
        let me = self.world.me(who);
        let stops = server.socket.stops(&mut top(), &me, port);
        self.goes_back();
        stops.expect("nobody is killed")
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
        let it = (server.listener()?).accepts(&mut top(), &me, Until::default());
        drain();
        it
    }
    /// This handle goes, or this call is over. Then the thread has nothing left to do for others.
    pub fn goes(&self, server: Server<SHIPS>, close: Close) {
        self.goes_in_a_call(server, close);
        self.goes_back()
    }
    /// A call is over, and its thread goes back to its program. Before that it finishes what it has left.
    pub fn goes_back(&self) {
        finishes::<_, Lo<SHIPS>>(&mut top())
    }
    /// A call that was in a socket is over.
    pub fn leaves(&self, server: Server<SHIPS>) {
        server.socket.leaves(&mut top().lend());
        drop(server);
        self.goes_back()
    }
    /// The same as [`goes`](Self::goes) in the middle of a call. What is left to do comes at its next sleep, or at the call's end.
    pub fn goes_in_a_call(&self, server: Server<SHIPS>, close: Close) {
        server.socket.goes(&mut top().lend(), close);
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
    /// As `epoll` does for an edge: it sleeps until there is news, and looks. True when it has seen what it wants.
    pub fn hears(
        &self,
        who: usize,
        face: &Face<SHIPS>,
        wants: impl Fn(Shows) -> bool,
        (came, room): &mut (Times, Times),
    ) {
        loop {
            let shows = face.looks(&mut top());
            let is_news = shows.came > *came || shows.room > *room;
            (*came, *room) = (shows.came, shows.room);
            if is_news && wants(shows) {
                return;
            }
            let me = self.world.me(who);
            let news = Awaits::News {
                came: *came,
                room: *room,
            };
            let watch = pin!(face.watch(&me, news));
            let set = [watch.as_ref() as Pin<&dyn Watched<_>>];
            let came = wait_any(&mut top(), &me, &set, Until::default());
            assert_eq!(came.expect("nobody ends it"), 0)
        }
    }
}
