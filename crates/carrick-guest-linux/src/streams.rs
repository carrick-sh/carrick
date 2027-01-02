//! Streams of IPv4, which go from one program of a container to another one: ip(7) and tcp(7). And pairs of Unix sockets: unix(7).
//!
//! **[`carrick_net`] has the network, the listeners and the connections.** Here is what Linux makes of that: what a socket has become, who may share a
//! port, which error that is, and what poll(2) says.
//!
//! ```text
//! open file ──► Socket ──► its face            what poll(2) looks at, and where everybody sleeps
//!                 ├──────► what it has become   NameL: one bind, listen or connect at a time
//!                 └──────► its options          one short lock
//! process   ──► its network                     a fork passes it on
//! ```
//!
//! **Nobody sleeps for another program with `NameL`.** A call takes its own reference to the listener out, or the face, and lets go of it first.
//!
//! **The next connect turns "it connects" into "it's connected", with `NameL`.** The face has said so already, so nobody is late for it, and no accept needs
//! to know the client's socket.
//!
//! **A close takes no lock:** the socket goes with the last call that has it, and lets go of all that it has become. The port is free when that close
//! returns.
use crate::{
    linux::{Early, LinuxThread},
    signal::{self, NotYet},
};
use carrick_kernel::{Cx, lookout::There, parts::Portions};
use carrick_linux_abi::{
    Backlog, EndIpv4, Errno, Linger, OptionNumber, PollEvent, PollEvents, SocketOption, WaitLimit,
};
use carrick_mem::{Pool, Pooled, Purse, Ref, Sys, TakeError, Tally};
use carrick_net::{
    AClose, Accepted, Began, By, CantListen, Connected, End, Face, Faces, Host, IfFull, Its,
    ItsClaim, Lets, Listeners, Listening, Most, Net, Network, No, NoPort, Ours, Phase, Port,
    PortRange, Question, ROOM, Ready, Room, Shows, Stands, Stood, Takes, Unheard, Waits, Wants,
    Ways, Which, Who, connects,
};
use carrick_sync::{At, Current, Drain, Law, Level, Locked, Mutex, NameL, ObjectL, Top, Watched};
use carrick_wire::{must, stop, wrong};
use core::{
    mem::replace,
    net::{IpAddr, Ipv4Addr},
};

pub(crate) mod bytes;
mod owner;
pub(crate) mod rights;
mod tells;
mod time;
pub(crate) use owner::OwnerHears;
use owner::TellsItsOwner;
use rights::{Files, Incoming, OnTheirWay, Rights};
pub(crate) use time::LimitOf;

/// Where everything here comes from.
pub(crate) struct Streams<S: Sys> {
    faces: Faces<S>,
    ways: Ways<S>,
    listeners: Listeners<S>,
    networks: Pool<Net<S>>,
    internets: Pool<Internet<S>>,
    purses: Pool<Purse<S>>,
    sockets: Pool<Socket<S>>,
    pairs: &'static OfPairs<S>,
}
/// The same for what only a pair of Unix sockets needs. It's an object of its own, so that neither is large on the stack.
struct OfPairs<S: Sys> {
    incoming: Pool<Portions<Incoming<S>, S>>,
    files: Pool<Files<S>>,
    on_their_way: Pool<OnTheirWay<S>>,
    tells: Pool<TellsItsOwner<S>>,
}
impl<S: Sys> Default for OfPairs<S> {
    fn default() -> Self {
        OfPairs {
            incoming: Pool::new::<S>(),
            files: Pool::new::<S>(),
            on_their_way: Pool::new::<S>(),
            tells: Pool::new::<S>(),
        }
    }
}
impl<S: Sys> Streams<S> {
    pub(crate) fn kept(at: &mut At<'_, Top>) -> Result<&'static Self, TakeError> {
        let pairs = S::memory().keep(at, OfPairs::default())?;
        S::memory().keep(at, Self::with(pairs))
    }
    fn with(pairs: &'static OfPairs<S>) -> Self {
        Streams {
            faces: Faces::default(),
            ways: Ways::default(),
            listeners: Listeners::default(),
            networks: Pool::new::<S>(),
            internets: Pool::new::<S>(),
            purses: Pool::new::<S>(),
            sockets: Pool::new::<S>(),
            pairs,
        }
    }
}

/// The network of a container, as its launch has made it. Its first socket brings what counts for the container.
struct Internet<S: Sys> {
    network: Ref<Net<S>>,
    on_their_way: Ref<OnTheirWay<S>>,
    counts: Locked<Counts<S>, ObjectL, S>,
}
impl<S: Sys> Pooled for Internet<S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
struct Counts<S: Sys>(Option<Ref<Purse<S>>>);
impl<S: Sys> Law for Counts<S> {
    /// Once it's there it stays.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
/// A child has the network of its parent.
pub(crate) struct OfProcess<S: Sys> {
    its: Ref<Internet<S>>,
}
impl<S: Sys> Clone for OfProcess<S> {
    fn clone(&self) -> Self {
        let its = self.its.clone();
        OfProcess { its }
    }
}
impl<S: Sys> OfProcess<S> {
    /// For the first process of a container: a network in which nobody has a port.
    pub(crate) fn new(at: &mut At<'_, Top>, from: &'static Streams<S>) -> Result<Self, TakeError> {
        let network = Ref::new(at, &from.networks, Network::default())?;
        let counts = Locked::new(Counts(None));
        let on_their_way = Ref::new(at, &from.pairs.on_their_way, OnTheirWay::default())?;
        let internet = Internet {
            network,
            on_their_way,
            counts,
        };
        let its = Ref::new(at, &from.internets, internet)?;
        Ok(OfProcess { its })
    }
    /// What a new socket of the running program has from its birth.
    fn belongs(
        &self,
        cx: &mut Cx<'_, S>,
        from: &'static Streams<S>,
    ) -> Result<Belongs<S>, TakeError> {
        let bytes = cx.process().container().tally().clone();
        let counts = &self.its.counts;
        let now = counts.with(&mut cx.at, |counts, _| counts.0.clone());
        let itself = match now {
            Some(itself) => itself,
            None => {
                let new = Ref::new(&mut cx.at, &from.purses, Purse::new(bytes.clone()))?;
                // Another thread may have been faster.
                counts.with(&mut cx.at, |counts, _| {
                    counts.0.get_or_insert_with(|| new.clone()).clone()
                })
            }
        };
        Ok(Belongs {
            from,
            network: self.its.network.clone(),
            on_their_way: self.its.on_their_way.clone(),
            bytes,
            itself,
        })
    }
}
/// In which network a socket is, and for whom it counts. That never changes.
struct Belongs<S: Sys> {
    from: &'static Streams<S>,
    network: Ref<Net<S>>,
    on_their_way: Ref<OnTheirWay<S>>,
    bytes: Ref<Tally<S>>,
    itself: Ref<Purse<S>>,
}
impl<S: Sys> Clone for Belongs<S> {
    fn clone(&self) -> Self {
        let Belongs {
            from,
            network,
            on_their_way,
            bytes,
            itself,
        } = self;
        Belongs {
            from,
            network: network.clone(),
            on_their_way: on_their_way.clone(),
            bytes: bytes.clone(),
            itself: itself.clone(),
        }
    }
}
impl<S: Sys> Belongs<S> {
    fn by(&self) -> By<'_, S> {
        By {
            bytes: &self.bytes,
            itself: &self.itself,
        }
    }
}

/// What `SOL_SOCKET` has of it: socket(7).
#[derive(Clone, Copy)]
struct Options {
    /// `SO_REUSEADDR`.
    shares: bool,
    /// `SO_KEEPALIVE`, and `TCP_NODELAY` of tcp(7). Both are only remembered.
    keeps_alive: bool,
    has_no_delay: bool,
    linger: Linger,
    /// `SO_RCVTIMEO` and `SO_SNDTIMEO`.
    reads: WaitLimit,
    writes: WaitLimit,
}
impl Law for Options {
    /// Any of them go together.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl Options {
    /// Of a new socket.
    const AT_FIRST: Options = Options {
        shares: false,
        keeps_alive: false,
        has_no_delay: false,
        linger: Linger::OFF,
        reads: WaitLimit::ForEver,
        writes: WaitLimit::ForEver,
    };
    /// Whom it lets have the same address, as long as it doesn't listen: whoever has the option too *(record: `tcp_binds`)*.
    fn lets(self) -> Lets {
        if self.shares && !wrong!(NobodySharesAnAddress) {
            Lets::EVERYTHING
        } else {
            Lets::NOTHING
        }
    }
}

/// From where a free port is taken: ip(7), `ip_local_port_range`.
const FREE: PortRange = {
    let (Some(first), Some(last)) = (Port::new(32_768), Port::new(60_999)) else {
        panic!("0 is no port");
    };
    match PortRange::new(first, last) {
        Some(range) => range,
        None => panic!("it ends before it begins"),
    }
};

/// The address that a socket has before it listens or connects.
enum Place<S: Sys> {
    Nowhere,
    Has(ItsClaim<S>, Named),
    /// Nobody listened where it wanted to go. Its port is free for everybody by that, also one that it had bound, and only its name still says it
    /// *(record: `tcp_refused`)*.
    Had(Had),
}
/// Who has chosen its port. Linux keeps one that the program has named, and lets go of its own once the socket neither listens nor connects any more
/// *(record: `a_port_after_a_stop`)*.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Named {
    ByTheProgram,
    ByUs,
}
#[derive(Clone, Copy)]
struct Had {
    /// Where its bind has put it, or nowhere. There it gets its next port.
    bound: IpAddr,
    /// From where it has tried. It says so until it has heard of the refusal.
    from: End,
}
/// What a socket without a port had before its connect got one. If there is no memory for the connect, it has that again.
struct Before(Option<Had>);
impl<S: Sys> Place<S> {
    fn claim(&mut self) -> Option<&mut ItsClaim<S>> {
        match self {
            Place::Has(claim, _) => Some(claim),
            Place::Nowhere | Place::Had(_) => None,
        }
    }
    fn closes(self, at: &mut At<'_, Drain>) {
        match self {
            Place::Has(claim, _) => drop(claim.closes(at)),
            Place::Nowhere | Place::Had(_) => {}
        }
    }
    /// The refusal of a connect that came from there.
    fn is_refused(claim: ItsClaim<S>, had: Had, at: &mut At<'_, NameL>) -> Place<S> {
        if wrong!(ARefusedOneKeepsItsPort) {
            return Place::Has(claim, Named::ByUs);
        }
        drop(claim.closes(at));
        Place::Had(had)
    }
    /// It listened or connected, and its program has ended that, or the connection has broken.
    fn is_left(claim: ItsClaim<S>, named: Named, had: Had, at: &mut At<'_, NameL>) -> Place<S> {
        if named == Named::ByTheProgram || wrong!(AStoppedOneKeepsAnyPort) {
            return Place::Has(claim, named);
        }
        drop(claim.closes(at));
        Place::Had(had)
    }
}
enum Is<S: Sys> {
    /// It may still become anything.
    Free(Place<S>),
    Listens {
        its: Ref<Listening<S>>,
        at: End,
        named: Named,
    },
    /// The face says how far it is. It stays this until a connect has said that it's in: only the one after that is EISCONN.
    Connects {
        stands: Stands<S>,
        who: Who,
        claim: ItsClaim<S>,
        /// Where its bind had put it, or nowhere.
        bound: IpAddr,
        named: Named,
    },
    /// Nobody has listened, and no call has said so yet.
    Refused(Place<S>),
    Connected {
        end: Ref<Connected<S>>,
        here: End,
        there: End,
        claim: ItsClaim<S>,
    },
    /// One of a pair, from its birth to its end. It has no address, and is never anything else.
    Pair(Ref<Connected<S>>),
}
/// Of which family it is. That never changes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Family {
    Ipv4,
    /// Only pairs, so far.
    Unix,
}
/// A socket of a stream.
pub(crate) struct Socket<S: Sys> {
    face: Face<S>,
    /// Only a pair of Unix sockets has them.
    rights: Option<Rights<S>>,
    belongs: Belongs<S>,
    is: Mutex<Is<S>, NameL, S>,
    options: Locked<Options, ObjectL, S>,
}
impl<S: Sys> Pooled for Socket<S> {
    /// The last number of its file is closed, and no call is in there any more.
    fn last(&mut self, at: &mut At<'_, Drain>) {
        let was = self
            .is
            .last_look(|is| replace(is, Is::Free(Place::Nowhere)));
        // With everything read and sent, too: socket(7), `SO_LINGER`.
        let breaks_off =
            self.options_now(at).linger.breaks_off() && !wrong!(ALingerOfNoTimeIsForgotten);
        if let Some(rights) = &self.rights {
            rights.tells.ends(at);
            // There may be files in there that are ends of pairs too, each with files of its own. So each of them is a part of its own. The other end of this
            // pair can still reach the list, and finds there that it's over.
            let comes = rights.comes.clone();
            if wrong!(EndsInAnEndGoAtOnce) {
                Portions::ends(comes, at)
            } else {
                Portions::ends_later(comes)
            }
        }
        let claim = match was {
            Is::Free(place) | Is::Refused(place) => return place.closes(at),
            // What a linger says counts only for TCP *(record: `unix_pair_told`)*.
            Is::Pair(end) => {
                drop(end);
                None
            }
            // Its own end closes the port.
            Is::Listens { its, .. } => {
                drop(its);
                None
            }
            Is::Connects { stands, claim, .. } => {
                if stands.gives_up(at) == Stood::NotThere && breaks_off {
                    stands.its_end().breaks_off_when_it_goes(at)
                }
                Some(claim)
            }
            Is::Connected { end, claim, .. } => {
                if breaks_off {
                    end.breaks_off_when_it_goes(at)
                }
                drop(end);
                Some(claim)
            }
        };
        if let Some(claim) = claim {
            drop(claim.closes(at))
        }
    }
}

/// What a connect has done.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Step {
    /// It's in.
    IsIn,
    /// This call has begun it, and its end isn't there yet.
    HasBegun,
    /// One before this has.
    GoesOn,
}
/// Whether a call may sleep, or hears that it would have to.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum IfItTakesLong {
    Sleeps,
    SaysSo,
}
impl From<NoPort> for Early {
    /// For a `bind` and a `listen`: bind(2).
    fn from(why: NoPort) -> Early {
        match why {
            NoPort::Taken | NoPort::NoneLeft => Errno::EADDRINUSE.into(),
        }
    }
}

/// A port, or why there is none.
type Claimed<S> = Result<Result<ItsClaim<S>, NoPort>, TakeError>;

impl<S: Sys> Socket<S> {
    /// socket(2)
    pub(crate) fn new(cx: &mut Cx<'_, S>, me: &LinuxThread<S>) -> Result<Ref<Self>, TakeError> {
        let from = me.process.linux.streams;
        let belongs = me.process.streams.belongs(cx, from)?;
        let face = from.faces.new_one(&mut cx.at)?;
        Self::free(&mut cx.at, belongs, face, Options::AT_FIRST)
    }
    /// One of IPv4 that may still become anything.
    #[inline(never)]
    fn free(
        at: &mut At<'_, Top>,
        belongs: Belongs<S>,
        face: Face<S>,
        options: Options,
    ) -> Result<Ref<Self>, TakeError> {
        let is = Is::Free(Place::Nowhere);
        Self::with(at, belongs, face, options, (is, None))
    }
    /// socketpair(2): both ends of a stream, and nobody else ever gets in.
    pub(crate) fn pair(
        cx: &mut Cx<'_, S>,
        me: &LinuxThread<S>,
    ) -> Result<[Ref<Self>; 2], TakeError> {
        let from = me.process.linux.streams;
        let belongs = me.process.streams.belongs(cx, from)?;
        let both = [belongs.by(), belongs.by()];
        let [one, other] = from.ways.pair(&mut cx.at, ROOM, both, AClose::EndsBoth)?;
        let mut comes = || {
            Ref::new(
                &mut cx.at,
                &from.pairs.incoming,
                Portions::new(Incoming::default()),
            )
        };
        let (to_one, to_other) = (comes()?, comes()?);
        let mut socket = |end: Ref<Connected<S>>, [comes, goes]: [rights::Its<S>; 2]| {
            let (belongs, face) = (belongs.clone(), end.face().clone());
            let len =
                size_of::<Portions<Incoming<S>, S>>().saturating_add(size_of::<TellsItsOwner<S>>());
            let _share = Purse::also(&belongs.itself, len);
            let tells = Ref::new(
                &mut cx.at,
                &from.pairs.tells,
                TellsItsOwner::new(face.clone()),
            )?;
            let rights = Rights {
                comes,
                goes,
                tells,
                _share,
            };
            let is = (Is::Pair(end), Some(rights));
            Self::with(&mut cx.at, belongs, face, Options::AT_FIRST, is)
        };
        let one = socket(one, [to_one.clone(), to_other.clone()])?;
        Ok([one, socket(other, [to_other, to_one])?])
    }
    fn with(
        at: &mut At<'_, Top>,
        belongs: Belongs<S>,
        face: Face<S>,
        options: Options,
        (is, rights): (Is<S>, Option<Rights<S>>),
    ) -> Result<Ref<Self>, TakeError> {
        let from = belongs.from;
        let socket = Socket {
            face,
            rights,
            belongs,
            is: Mutex::new(is),
            options: Locked::new(options),
        };
        Ref::new(at, &from.sockets, socket)
    }
    pub(crate) fn family(&self) -> Family {
        if self.rights.is_some() {
            Family::Unix
        } else {
            Family::Ipv4
        }
    }
    fn options_now<H: Level>(&self, at: &mut At<'_, H>) -> Options {
        self.options.with(at, |options, _| *options)
    }
    /// One after the other. Only a signal that ends the process ends the wait for that.
    fn in_turn<R>(
        &self,
        cx: &mut Cx<'_, S>,
        me: &LinuxThread<S>,
        does: impl FnOnce(&mut Is<S>, &mut At<'_, NameL>) -> R,
    ) -> Result<R, Early> {
        let mut does = Some(does);
        signal::wait_until_fatal(cx, me, |cx, fatal| {
            self.is.with(&mut cx.at, &cx.me, fatal.until(), |is, at| {
                let does = must(does.take(), "a turn comes once");
                does(is, at)
            })
        })
    }
    /// A port, by this one's rules.
    fn claims(&self, at: &mut At<'_, NameL>, (host, which): (Host, Which)) -> Claimed<S> {
        let room = Room::new(at, &self.belongs.itself)?;
        let lets = self.options_now(at).lets();
        let wants = Wants { host, which, lets };
        Ok(Network::claims(&self.belongs.network, at, wants, room))
    }

    // ---- its name ----

    /// bind(2). Linux's order: whether the address is ours (EADDRNOTAVAIL), whether the socket has one already (EINVAL), and then whether somebody else
    /// has it (EADDRINUSE) *(records: `tcp_arguments`, `tcp_binds`)*.
    pub(crate) fn binds(
        &self,
        cx: &mut Cx<'_, S>,
        me: &LinuxThread<S>,
        to: EndIpv4,
    ) -> Result<(), Early> {
        let host = Host::new(to.ip.into(), Takes::ItsFamily).or(Err(Errno::EADDRNOTAVAIL))?;
        let port = to.port.and_then(|port| Port::new(port.get()));
        let which = port.map_or(Which::AnyOf(FREE), Which::This);
        self.in_turn(cx, me, |is, at| {
            let place = match is {
                // One that was refused gets a new port, also before it has heard of that.
                Is::Free(place) | Is::Refused(place) => place,
                Is::Listens { .. } | Is::Connects { .. } | Is::Connected { .. } | Is::Pair(_) => {
                    return Err(Errno::EINVAL.into());
                }
            };
            match place {
                Place::Nowhere | Place::Had(_) => {}
                Place::Has(..) if wrong!(ASecondBindIsTaken) => return Ok(()),
                Place::Has(..) => return Err(Errno::EINVAL.into()),
            }
            let named = match which {
                Which::This(_) => Named::ByTheProgram,
                Which::AnyOf(_) => Named::ByUs,
            };
            *place = Place::Has(self.claims(at, (host, which))??, named);
            Ok(())
        })?
    }
    /// getsockname(2)
    pub(crate) fn name(&self, cx: &mut Cx<'_, S>, me: &LinuxThread<S>) -> Result<EndIpv4, Early> {
        let end = self.in_turn(cx, me, |is, _| match is {
            Is::Free(Place::Nowhere) | Is::Refused(Place::Nowhere) | Is::Pair(_) => None,
            Is::Free(Place::Has(claim, _)) | Is::Refused(Place::Has(claim, _)) => Some(claim.end()),
            Is::Free(Place::Had(Had { bound: ip, from })) => Some(End {
                ip: *ip,
                port: from.port,
            }),
            Is::Refused(Place::Had(had)) => Some(had.from),
            Is::Listens { at, .. } => Some(*at),
            Is::Connects { who, .. } => Some(who.from),
            Is::Connected { here, .. } => Some(*here),
        })?;
        Ok(end.map_or(NOWHERE, ipv4))
    }
    /// getpeername(2). ENOTCONN as long as nobody has let it in, and once nothing is open there any more *(record: `tcp_told`)*.
    pub(crate) fn peer(&self, cx: &mut Cx<'_, S>, me: &LinuxThread<S>) -> Result<EndIpv4, Early> {
        let end = self.in_turn(cx, me, |is, at| {
            let shows = self.face.looks(at);
            if bytes::is_over(&shows) && !wrong!(WhoeverHasGoneHasAName) {
                return None;
            }
            match is {
                Is::Connects { who, .. } if shows.phase == Phase::Connected => Some(who.to),
                Is::Connected { there, .. } => Some(*there),
                Is::Free(_)
                | Is::Listens { .. }
                | Is::Connects { .. }
                | Is::Refused(_)
                | Is::Pair(_) => None,
            }
        })?;
        Ok(ipv4(end.ok_or(Errno::ENOTCONN)?))
    }

    // ---- who waits for others ----

    /// listen(2). Without an address it gets a free port at all of them. Once it listens, only the length of its queue changes.
    pub(crate) fn listens(
        &self,
        cx: &mut Cx<'_, S>,
        me: &LinuxThread<S>,
        backlog: Backlog,
    ) -> Result<(), Early> {
        let most = must(
            Most::new(backlog.places().get()),
            "there is room for one at least",
        );
        self.in_turn(cx, me, |is, at| match is {
            Is::Free(place) => {
                let listeners = &self.belongs.from.listeners;
                let its = listeners.new_one(at, &self.face, most, self.belongs.by())?;
                let claim = self.port_to_listen(at, place)?;
                self.begins_to_listen(at, is, its, claim)
            }
            Is::Listens { its, .. } => {
                if !wrong!(ALongerQueueIsForgotten) {
                    its.has_room_for(at, most)
                }
                Ok(())
            }
            Is::Connects { .. } | Is::Refused(_) | Is::Connected { .. } | Is::Pair(_) => {
                Err(Errno::EINVAL.into())
            }
        })?
    }
    fn port_to_listen(
        &self,
        at: &mut At<'_, NameL>,
        place: &mut Place<S>,
    ) -> Result<(ItsClaim<S>, Named), Early> {
        let ip = match place {
            Place::Has(..) => match replace(place, Place::Nowhere) {
                Place::Has(claim, named) => return Ok((claim, named)),
                Place::Nowhere | Place::Had(_) => stop("it has just had one"),
            },
            Place::Nowhere => Ipv4Addr::UNSPECIFIED.into(),
            Place::Had(had) => had.bound,
        };
        let host = must(Host::new(ip, Takes::ItsFamily).ok(), "the address is ours");
        let claim = self.claims(at, (host, Which::AnyOf(FREE)))??;
        Ok((claim, Named::ByUs))
    }
    fn begins_to_listen(
        &self,
        at: &mut At<'_, NameL>,
        is: &mut Is<S>,
        its: Ref<Listening<S>>,
        (claim, named): (ItsClaim<S>, Named),
    ) -> Result<(), Early> {
        let end = claim.end();
        // While it listens nobody gets its address, whatever its option says.
        let lets = if wrong!(AListenerSharesItsAddress) {
            self.options_now(at).lets()
        } else {
            Lets::NOTHING
        };
        match its.listens(at, (claim, lets)) {
            Ok(Began::Listens) => {
                *is = Is::Listens {
                    its,
                    at: end,
                    named,
                };
                Ok(())
            }
            Ok(Began::Stopped(_) | Began::Closed) | Err((CantListen::Already(_), _)) => {
                stop("whoever has a socket's turn is the only one who makes it listen")
            }
            Err((CantListen::Taken, claim)) => {
                *is = Is::Free(Place::Has(claim, named));
                Err(Errno::EADDRINUSE.into())
            }
        }
    }
    /// accept(2): a socket for whoever has come, and who that is. It has the options of the one that listens *(records: `tcp_binds`,
    /// `tcp_time_limits`)*.
    pub(crate) fn accepts(
        &self,
        cx: &mut Cx<'_, S>,
        me: &LinuxThread<S>,
        if_long: IfItTakesLong,
    ) -> Result<(Ref<Self>, EndIpv4), Early> {
        let time = self.its_time(cx, LimitOf::Reads);
        let if_long = time.or_says_so(if_long);
        let listening = self.in_turn(cx, me, |is, _| match is {
            Is::Listens { its, .. } => Ok(its.clone()),
            Is::Free(_)
            | Is::Connects { .. }
            | Is::Refused(_)
            | Is::Connected { .. }
            | Is::Pair(_) => Err(Errno::EINVAL),
        })??;
        let room = Room::new(&mut cx.at, &self.belongs.itself)?;
        let accepted = time::waits(cx, me, (time, Errno::EAGAIN), |cx| {
            let got = match if_long {
                IfItTakesLong::Sleeps => listening
                    .accepts(&mut cx.at, &cx.me, time.until())
                    .map(Some),
                IfItTakesLong::SaysSo => listening.accepts_at_once(&mut cx.at).map(Result::ok),
            };
            match got {
                Ok(Some(it)) => Ok(it),
                Ok(None) => Err(Errno::EAGAIN.into()),
                Err(why) => Err(not_accepted(why)),
            }
        })?;
        let there = accepted.who.from;
        let socket = self.a_server(cx, me, accepted, room)?;
        // Only now: nobody else gets the port while somebody still listens there.
        drop(listening);
        Ok((socket, ipv4(there)))
    }
    /// The socket of whoever has just come, with a port of its own. Without memory for it the connection is over.
    ///
    /// The socket comes first. Once it has the port, it also gives it back.
    fn a_server(
        &self,
        cx: &mut Cx<'_, S>,
        me: &LinuxThread<S>,
        Accepted { end, who }: Accepted<S>,
        room: Room<Its<S>, S>,
    ) -> Result<Ref<Self>, Early> {
        let (here, there) = (who.to, who.from);
        let ours = must(Ours::new(here.ip).ok(), "a client comes to one of ours");
        let options = if wrong!(AnAcceptedOneForgetsTheOption) {
            Options::AT_FIRST
        } else {
            self.options_now(&mut cx.at)
        };
        let (place, lets) = ((ours, here.port), options.lets());
        let (belongs, face) = (self.belongs.clone(), end.face().clone());
        #[cfg(carrick_planted)]
        if wrong!(AnAcceptedOneHasItsPortFirst) {
            let accepted = Accepted { end, who };
            return self.a_server_with_its_port(cx, accepted, room, options);
        }
        let socket = Self::free(&mut cx.at, belongs, face, options)?;
        socket.in_turn(cx, me, |is, at| {
            let claim = Network::accepted(&self.belongs.network, at, place, lets, room);
            *is = Is::Connected {
                end,
                here,
                there,
                claim,
            }
        })?;
        Ok(socket)
    }
    /// Planted mistake `AnAcceptedOneHasItsPortFirst`.
    #[cfg(carrick_planted)]
    #[inline(never)]
    fn a_server_with_its_port(
        &self,
        cx: &mut Cx<'_, S>,
        Accepted { end, who }: Accepted<S>,
        room: Room<Its<S>, S>,
        options: Options,
    ) -> Result<Ref<Self>, Early> {
        let (here, there) = (who.to, who.from);
        let ours = must(Ours::new(here.ip).ok(), "a client comes to one of ours");
        let (place, lets) = ((ours, here.port), options.lets());
        let (belongs, face) = (self.belongs.clone(), end.face().clone());
        let claim = Network::accepted(&self.belongs.network, &mut cx.at, place, lets, room);
        let is = Is::Connected {
            end,
            here,
            there,
            claim,
        };
        Ok(Self::with(&mut cx.at, belongs, face, options, (is, None))?)
    }

    // ---- who connects ----

    /// connect(2)
    pub(crate) fn connects(
        &self,
        cx: &mut Cx<'_, S>,
        me: &LinuxThread<S>,
        to: EndIpv4,
        if_long: IfItTakesLong,
    ) -> Result<(), Early> {
        let time = self.its_time(cx, LimitOf::Writes);
        let if_long = time.or_says_so(if_long);
        let (step, its) = self.in_turn(cx, me, |is, at| {
            let step = self.begins(at, is, to, if_long)?;
            Ok::<_, Early>((step, self.face.now(at)))
        })??;
        match (step, if_long) {
            (Step::IsIn, _) => return Ok(()),
            (Step::HasBegun, IfItTakesLong::SaysSo) => return Err(Errno::EINPROGRESS.into()),
            (Step::GoesOn, IfItTakesLong::SaysSo) => return Err(Errno::EALREADY.into()),
            (Step::HasBegun | Step::GoesOn, IfItTakesLong::Sleeps) => {}
        }
        // It goes on behind this, and says so as if it hadn't waited *(record: `tcp_connects`)*.
        let over = match step {
            _ if wrong!(AConnectTriesAgainLater) => Errno::EAGAIN,
            Step::GoesOn => Errno::EALREADY,
            Step::HasBegun | Step::IsIn => Errno::EINPROGRESS,
        };
        let shows = time::waits(cx, me, (time, over), |cx| {
            let until = time.until();
            let shows = its.waits_for_an_answer(&mut cx.at, &cx.me, until)?;
            Ok(shows)
        });
        let shows = shows?;
        let heard = self.in_turn(cx, me, |is, at| {
            // As it was in the turn that found its connect.
            let its = if wrong!(AConnectAsksTooLateWhoseItIs) {
                self.face.now(at)
            } else {
                its
            };
            // Another thread was faster, and has begun the next connect. What comes of that is for others.
            let Some(shows) = shows.filter(|_| !its.is_over(at)) else {
                return Err(Errno::EPIPE);
            };
            let heard = self.hears(at, is);
            heard.unwrap_or_else(|| {
                if shows.phase == Phase::Connected || wrong!(ASecondSleeperIsIn) {
                    return Ok(());
                }
                // Whoever has called it off leaves the error to one who sleeps, and to the others it's EPIPE. So it is if another one has heard of a
                // refusal before *(record: `tcp_at_once`)*.
                Err(self.hears_its_error(at).unwrap_or(Errno::EPIPE))
            })
        })?;
        Ok(heard?)
    }
    /// What has come of an earlier connect, if nobody has said that yet. By this it's said. `None` if it still connects, or doesn't.
    fn hears(&self, at: &mut At<'_, NameL>, is: &mut Is<S>) -> Option<Result<(), Errno>> {
        let shows = self.face.looks(at);
        let phase = shows.phase;
        match is {
            Is::Connects { .. } | Is::Refused(_) => {}
            Is::Free(_) | Is::Listens { .. } | Is::Connected { .. } | Is::Pair(_) => return None,
        }
        if phase == Phase::Connecting {
            return None;
        }
        // It may have broken already. Then nothing has come of it either, and whatever had arrived is gone *(record: `tcp_before_it_hears`)*.
        let is_in =
            phase == Phase::Connected && (!shows.is_broken() || wrong!(ABrokenConnectHasWorked));
        let heard = if is_in && bytes::is_over(&shows) {
            Err(Errno::EISCONN)
        } else if is_in {
            Ok(())
        } else {
            Err(self.why_it_isnt_in(at))
        };
        *is = match replace(is, Is::Free(Place::Nowhere)) {
            Is::Connects {
                stands, who, claim, ..
            } if is_in => Is::Connected {
                end: stands.end(),
                here: who.from,
                there: who.to,
                claim,
            },
            Is::Connects {
                claim,
                who,
                bound,
                named,
                ..
            } => {
                self.face.is_new_again(at);
                let from = who.from;
                let had = Had { bound, from };
                // It was in, and has broken: that is no refusal *(record: `tcp_after_a_break`)*.
                let was_in = phase == Phase::Connected && !wrong!(ABreakIsARefusal);
                Is::Free(if was_in {
                    Place::is_left(claim, named, had, at)
                } else {
                    Place::is_refused(claim, had, at)
                })
            }
            Is::Refused(place) => {
                self.face.is_new_again(at);
                Is::Free(place)
            }
            Is::Free(_) | Is::Listens { .. } | Is::Connected { .. } | Is::Pair(_) => {
                stop("it was one of two")
            }
        };
        Some(heard)
    }
    /// If a read has told it already, or `SO_ERROR`, all that a connect can say is that this one came to nothing *(record: `tcp_told`)*.
    fn why_it_isnt_in(&self, at: &mut At<'_, NameL>) -> Errno {
        let told = if wrong!(AConnectTellsItAgain) {
            Errno::ECONNREFUSED
        } else {
            Errno::ECONNABORTED
        };
        self.hears_its_error(at).unwrap_or(told)
    }
    fn begins(
        &self,
        at: &mut At<'_, NameL>,
        is: &mut Is<S>,
        to: EndIpv4,
        if_long: IfItTakesLong,
    ) -> Result<Step, Early> {
        if let Some(heard) = self.hears(at, is) {
            return Ok(heard.map(|()| Step::IsIn)?);
        }
        match is {
            Is::Free(place) => {
                let to = way_to(to)?;
                let bound = match &*place {
                    Place::Nowhere => Ipv4Addr::UNSPECIFIED.into(),
                    Place::Has(claim, _) => claim.end().ip,
                    Place::Had(had) => had.bound,
                };
                let (claim, named, before) = self.port_to_connect(at, place, bound)?;
                let ip = or_here(bound);
                let port = claim.end().port;
                let had = Had {
                    bound,
                    from: End { ip, port },
                };
                match self.reaches(at, had.from, to) {
                    Ok(stands) => {
                        *is = connecting(stands, (claim, named), had, to);
                        Ok(Step::HasBegun)
                    }
                    Err(why) => {
                        self.reaches_nobody(at, is, why, (claim, named, had, before), if_long)
                    }
                }
            }
            Is::Connects { .. } => Ok(Step::GoesOn),
            Is::Listens { .. } | Is::Connected { .. } => Err(Errno::EISCONN.into()),
            // A pair goes nowhere else *(record: `unix_pair_told`)*.
            Is::Pair(_) => Err(Errno::EINVAL.into()),
            Is::Refused(_) => stop("it has just been heard"),
        }
    }
    /// A port for its connect, and if it's a new one, what the socket had before.
    fn port_to_connect(
        &self,
        at: &mut At<'_, NameL>,
        place: &mut Place<S>,
        bound: IpAddr,
    ) -> Result<(ItsClaim<S>, Named, Option<Before>), Early> {
        let before = match place {
            Place::Has(..) => match replace(place, Place::Nowhere) {
                Place::Has(claim, named) => return Ok((claim, named, None)),
                Place::Nowhere | Place::Had(_) => stop("it has just had one"),
            },
            Place::Nowhere => Before(None),
            Place::Had(had) => Before(Some(*had)),
        };
        Ok((self.new_port(at, bound)?, Named::ByUs, Some(before)))
    }
    fn new_port(&self, at: &mut At<'_, NameL>, bound: IpAddr) -> Result<ItsClaim<S>, Early> {
        let ours = must(Ours::new(or_here(bound)).ok(), "a socket is at one of ours");
        let claim = self.claims(at, (Host::One(ours), Which::AnyOf(FREE)))?;
        Ok(claim.or(Err(Errno::EADDRNOTAVAIL))?)
    }
    fn reaches(
        &self,
        at: &mut At<'_, NameL>,
        from: End,
        to: (Ours, Port),
    ) -> Result<Stands<S>, No> {
        let Belongs {
            from: pools,
            network,
            itself,
            ..
        } = &self.belongs;
        let way = (from, to);
        connects(
            network,
            at,
            &self.face,
            way,
            IfFull::ToTheDoor,
            |at, face, by| {
                let by = [self.belongs.by(), by];
                let ends = pools.ways.connects(at, face, ROOM, by)?;
                Ready::new(at, ends, itself)
            },
        )
    }
    fn reaches_nobody(
        &self,
        at: &mut At<'_, NameL>,
        is: &mut Is<S>,
        why: No,
        (claim, named, had, before): (ItsClaim<S>, Named, Had, Option<Before>),
        if_long: IfItTakesLong,
    ) -> Result<Step, Early> {
        match why {
            No::NobodyListens => {
                let place = Place::is_refused(claim, had, at);
                if if_long == IfItTakesLong::SaysSo {
                    *is = Is::Refused(place);
                    return Ok(Step::HasBegun);
                }
                self.face.is_new_again(at);
                *is = Is::Free(place);
                Err(Errno::ECONNREFUSED.into())
            }
            No::OutOfMemory(why) => {
                *is = Is::Free(match before {
                    None => Place::Has(claim, named),
                    Some(Before(had)) => {
                        drop(claim.closes(at));
                        had.map_or(Place::Nowhere, Place::Had)
                    }
                });
                Err(why.into())
            }
            No::Already(_) | No::Full | No::Stopped | No::Ended(_) => {
                stop("whoever has a socket's turn is the only one who makes it connect")
            }
        }
    }

    // ---- its options ----

    /// setsockopt(2), for a number.
    pub(crate) fn sets(
        &self,
        cx: &mut Cx<'_, S>,
        me: &LinuxThread<S>,
        option: SocketOption,
        to: OptionNumber,
    ) -> Result<(), Early> {
        match option {
            SocketOption::ReuseAddress => self.in_turn(cx, me, |is, at| {
                let lets = self.options.with(at, |options, _| {
                    options.shares = to.is_on();
                    options.lets()
                });
                // It counts for a port that it has already *(record: `tcp_meets`)*.
                let claim = match is {
                    Is::Free(place) | Is::Refused(place) => place.claim(),
                    Is::Connects { claim, .. } | Is::Connected { claim, .. } => Some(claim),
                    // Nobody gets its address, whatever its option says.
                    Is::Listens { .. } | Is::Pair(_) => None,
                };
                if let Some(claim) = claim
                    && !wrong!(TheOptionCountsOnlyBeforeTheBind)
                {
                    claim.has_rules(at, lets)
                }
            }),
            SocketOption::KeepAlive => {
                self.options
                    .with(&mut cx.at, |options, _| options.keeps_alive = to.is_on());
                Ok(())
            }
            SocketOption::Linger
            | SocketOption::ReceiveLimit
            | SocketOption::SendLimit
            | SocketOption::Error
            | SocketOption::Kind
            | SocketOption::Listens
            | SocketOption::Protocol
            | SocketOption::Family => Err(Errno::ENOPROTOOPT.into()),
        }
    }
    pub(crate) fn sets_linger<H: Level>(&self, at: &mut At<'_, H>, to: Linger) {
        self.options.with(at, |options, _| {
            options.linger = options.linger.and_then(to)
        })
    }
    pub(crate) fn linger<H: Level>(&self, at: &mut At<'_, H>) -> Linger {
        self.options_now(at).linger
    }
    pub(crate) fn sets_no_delay<H: Level>(&self, at: &mut At<'_, H>, to: OptionNumber) {
        self.options
            .with(at, |options, _| options.has_no_delay = to.is_on())
    }
    pub(crate) fn has_no_delay<H: Level>(&self, at: &mut At<'_, H>) -> bool {
        self.options_now(at).has_no_delay
    }
    pub(crate) fn keeps_alive<H: Level>(&self, at: &mut At<'_, H>) -> bool {
        self.options_now(at).keeps_alive
    }
    pub(crate) fn shares<H: Level>(&self, at: &mut At<'_, H>) -> bool {
        self.options_now(at).shares
    }
    /// For `SO_ACCEPTCONN`.
    pub(crate) fn is_listening<H: Level>(&self, at: &mut At<'_, H>) -> bool {
        self.face.looks(at).phase == Phase::Listens
    }

    // ---- what poll(2) says ----

    pub(crate) fn look<H: Level>(&self, at: &mut At<'_, H>) -> PollEvents {
        says_of(self.family(), self.face.looks(at))
    }
    /// Wakes whoever waits once [`look`](Self::look) finds something of what counts.
    pub(crate) fn watch<'a>(
        &'a self,
        me: &Current<'a, S>,
        counts: PollEvents,
    ) -> impl Watched<S> + use<'a, S> {
        // Both ends look with `says_of`.
        let finds = match self.family() {
            Family::Ipv4 => finds_of_ipv4,
            Family::Unix => finds_of_unix,
        };
        let counts = if wrong!(ASleeperIsntToldWhatItAsksFor) {
            PollEvents::NONE
        } else {
            counts
        };
        self.face
            .watched(me, Waits::For(Question::new(counts.to_keep(), finds)))
    }
}
/// Where a stream can go: the machine's own addresses. Without a network there is no way to anybody else: connect(2).
fn way_to(to: EndIpv4) -> Result<(Ours, Port), Errno> {
    let ours = Ours::reached_by(to.ip.into()).or(Err(Errno::ENETUNREACH))?;
    if to.ip == TO_EVERYBODY && !wrong!(SomebodyListensForEverybody) {
        return Err(Errno::ENETUNREACH);
    }
    // Nobody can listen at 0.
    let port = to.port.and_then(|port| Port::new(port.get()));
    Ok((ours, port.ok_or(Errno::ECONNREFUSED)?))
}
/// From where a socket connects.
fn or_here(bound: IpAddr) -> IpAddr {
    if bound.is_unspecified() { HERE } else { bound }
}
fn connecting<S: Sys>(
    stands: Stands<S>,
    (claim, named): (ItsClaim<S>, Named),
    Had { bound, from }: Had,
    (ours, port): (Ours, Port),
) -> Is<S> {
    let ip = ours.ip();
    Is::Connects {
        stands,
        who: Who {
            from,
            to: End { ip, port },
        },
        claim,
        bound,
        named,
    }
}
fn not_accepted(why: No) -> NotYet {
    match why {
        No::Stopped => Errno::EINVAL.into(),
        No::Ended(why) => why.into(),
        No::OutOfMemory(why) => why.into(),
        No::Already(_) | No::NobodyListens | No::Full => stop("only a connect hears that"),
    }
}
/// A question is no more than a function and a number, so each family has its own.
///
/// Bare: what [`Question`] keeps of the signs that somebody asks for.
fn finds_of_ipv4(shows: &Shows, counts: u32) -> bool {
    finds(Family::Ipv4, shows, counts)
}
/// Bare: as above.
fn finds_of_unix(shows: &Shows, counts: u32) -> bool {
    finds(Family::Unix, shows, counts)
}
/// Bare: as above.
fn finds(family: Family, shows: &Shows, counts: u32) -> bool {
    let counts = PollEvents::kept(counts);
    says_of(family, *shows).only(counts) != PollEvents::NONE
}
/// A Unix socket says with two signs that it has room *(record: `unix_pair_told`)*.
fn says_of(family: Family, shows: Shows) -> PollEvents {
    let all = says(shows);
    let has_room = all.only(PollEvents::NONE.with(PollEvent::WRNORM)) != PollEvents::NONE;
    if family == Family::Unix && has_room && !wrong!(APairSaysOnlyOneSign) {
        all.with(PollEvent::WRBAND)
    } else {
        all
    }
}
/// Each sign of a socket, by the records `tcp_signs` and `tcp_connects`.
fn says(shows: Shows) -> PollEvents {
    let bytes = PollEvent::IN.with(PollEvent::RDNORM);
    let room = PollEvent::OUT.with(PollEvent::WRNORM);
    // An error that nobody has heard. Telling it takes the sign away.
    let error = if shows.unheard != Unheard::Nothing || wrong!(AnErrorShowsForEver) {
        PollEvents::NONE.with(PollEvent::ERR)
    } else {
        PollEvents::NONE
    };
    let nobody_is_there = room.with(PollEvent::HUP) | error;
    let mut all = PollEvents::NONE;
    match shows.phase {
        Phase::New | Phase::Stopped => return nobody_is_there,
        Phase::Refused => return nobody_is_there | bytes.with(PollEvent::RDHUP),
        Phase::Connecting => return PollEvents::NONE,
        // A listener never shows one *(record: `tcp_told`)*.
        Phase::Listens => {}
        Phase::Connected => all = error,
    }
    let (reads_to_an_end, sends_no_more) = (shows.reads_to_an_end(), shows.sends_no_more());
    if shows.bytes == There::Something || reads_to_an_end {
        all = all | bytes
    }
    if reads_to_an_end {
        all = all.with(PollEvent::RDHUP)
    }
    if shows.room == There::Something || sends_no_more {
        all = all | room
    }
    if reads_to_an_end && sends_no_more {
        all = all.with(PollEvent::HUP)
    }
    all
}

/// Of a socket without an address.
const NOWHERE: EndIpv4 = EndIpv4 {
    ip: Ipv4Addr::UNSPECIFIED,
    port: None,
};
/// The one of `127.0.0.0/8` that means all machines there. A program may listen there, and no stream leads to it *(record: `tcp_meets`)*.
const TO_EVERYBODY: Ipv4Addr = Ipv4Addr::new(127, 255, 255, 255);
/// Where a client is that hasn't said anything else.
const HERE: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
fn ipv4(end: End) -> EndIpv4 {
    let IpAddr::V4(ip) = end.ip else {
        stop("a socket of IPv4 has no other address")
    };
    EndIpv4 {
        ip,
        port: core::num::NonZeroU16::new(end.port.nr()),
    }
}
