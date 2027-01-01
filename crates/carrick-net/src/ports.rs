//! Who has which port of one network (`docs/design/NETWORK.md`, section 7).
//!
//! **One short lock has the whole table,** and each change is one hold of it.
//!
//! **A claim is good if both sides let it pass:** the one that comes, and each that is there. What they let pass is data, so the table can look at it
//! in its hold, and no personality learns the rules of another.
//!
//! **The table has numbers and no lists.** For each port, and for each address there, it knows how many refuse what. So a hold takes the same steps
//! with one claim and with ten thousand.
//!
//! **A claim goes by [`Claim::closes`],** and never with a reference to whoever listens. So the port is free before the close returns, whoever still
//! looks at the listener.
//!
//! **All memory comes before the hold,** as a [`Room`], and what a hold takes out is dropped after it.
//!
//! The model in `tests/model` runs this file, with a few ports in a hold.
use super::{End, Family, Host, Ours, Port, PortRange, wrong};
use carrick_mem::{Map, Pooled, Purse, Ref, Share, Sys, TakeError, Vacant};
use carrick_sync::{At, Drain, Law, Level, Locked, MayAllocate, MaySleep, ObjectL};
use carrick_wire::{check, must};

/// How two claims at one port can meet. If none of these is so, they have nothing to do with each other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Meets {
    /// Both have the very same address. `::` is one address, with IPv4 and without.
    SameAddress,
    /// One has an address, and the other all of that family.
    OneBesideAll,
    /// One is for IPv4, and the other is a `::` that takes IPv4 too.
    OtherFamily,
}
/// Something for each way to meet.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ForEach<T> {
    pub same_address: T,
    pub one_beside_all: T,
    pub other_family: T,
}
impl<T> ForEach<T> {
    pub fn of(&self, meets: Meets) -> &T {
        match meets {
            Meets::SameAddress => &self.same_address,
            Meets::OneBesideAll => &self.one_beside_all,
            Meets::OtherFamily => &self.other_family,
        }
    }
    fn each(&mut self) -> [(Meets, &mut T); 3] {
        [
            (Meets::SameAddress, &mut self.same_address),
            (Meets::OneBesideAll, &mut self.one_beside_all),
            (Meets::OtherFamily, &mut self.other_family),
        ]
    }
}
/// Does a claim bear another one that it meets?
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pass {
    Passes,
    Refused,
}
/// What a claim lets pass beside it.
pub type Lets = ForEach<Pass>;
impl Lets {
    pub const NOTHING: Lets = Lets {
        same_address: Pass::Refused,
        one_beside_all: Pass::Refused,
        other_family: Pass::Refused,
    };
    pub const EVERYTHING: Lets = Lets {
        same_address: Pass::Passes,
        one_beside_all: Pass::Passes,
        other_family: Pass::Passes,
    };
}

/// Somebody has that already, and one of the two doesn't let the other pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Taken;
/// Why somebody gets no port.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoPort {
    Taken,
    /// Each port of the range had somebody as the search came by.
    NoneLeft,
}
impl From<Taken> for NoPort {
    fn from(Taken: Taken) -> NoPort {
        NoPort::Taken
    }
}

/// Which port somebody wants.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Which {
    This(Port),
    /// The next one of these that nobody has, for no address at all.
    AnyOf(PortRange),
}
/// What somebody asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Wants {
    pub host: Host,
    pub which: Which,
    pub lets: Lets,
}

/// The claims at a port, by what they can meet. Two of the same kind for one address each meet only if it's the same address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    One(Family),
    All(Family),
    Everything,
}
impl Kind {
    const ALL: [Kind; 5] = [
        Kind::One(Family::V4),
        Kind::One(Family::V6),
        Kind::All(Family::V4),
        Kind::All(Family::V6),
        Kind::Everything,
    ];
    fn of(host: Host) -> Kind {
        match host {
            Host::One(ours) => Kind::One(ours.family()),
            Host::All(family) => Kind::All(family),
            Host::Everything => Kind::Everything,
        }
    }
    /// It's the same whoever of the two asks.
    fn meets(self, other: Kind) -> Option<Meets> {
        use Kind::{All, Everything, One};
        match (self, other) {
            (Everything, Everything)
            | (Everything, All(Family::V6))
            | (All(Family::V6), Everything) => Some(Meets::SameAddress),
            (Everything, One(Family::V6)) | (One(Family::V6), Everything) => {
                Some(Meets::OneBesideAll)
            }
            (Everything, One(Family::V4) | All(Family::V4))
            | (One(Family::V4) | All(Family::V4), Everything) => Some(Meets::OtherFamily),
            (One(one), One(other)) | (All(one), All(other)) => {
                (one == other).then_some(Meets::SameAddress)
            }
            (One(one), All(other)) | (All(one), One(other)) => {
                (one == other).then_some(Meets::OneBesideAll)
            }
        }
    }
}

/// So many claims, and how many of them refuse what.
#[derive(Clone, Copy, Default)]
struct Numbers {
    /// Bare: a count of claims.
    claims: u32,
    refuse: ForEach<u32>,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Change {
    OneMore,
    OneLess,
}
impl Change {
    fn to(self, number: &mut u32) {
        let new = match self {
            Change::OneMore => number.checked_add(1),
            Change::OneLess => number.checked_sub(1),
        };
        // Each claim takes far more than a byte, so there are never so many, and each goes once.
        *number = must(new, "a claim on a port is counted once")
    }
}
impl Numbers {
    fn counts(&mut self, lets: &Lets, change: Change) {
        change.to(&mut self.claims);
        for (meets, number) in self.refuse.each() {
            if *lets.of(meets) == Pass::Refused {
                change.to(number)
            }
        }
    }
}
/// All claims, and those of them that listen.
#[derive(Clone, Copy, Default)]
struct Both {
    all: Numbers,
    listen: Numbers,
}
/// Whom somebody asks.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Asks {
    Everybody,
    WhoeverListens,
}
impl Both {
    fn of(&self, asks: Asks) -> &Numbers {
        match asks {
            Asks::Everybody => &self.all,
            Asks::WhoeverListens => &self.listen,
        }
    }
    fn of_mut(&mut self, asks: Asks) -> &mut Numbers {
        match asks {
            Asks::Everybody => &mut self.all,
            Asks::WhoeverListens => &mut self.listen,
        }
    }
}
/// One for each [`Kind`].
#[derive(Default)]
struct Kinds {
    one_v4: Both,
    one_v6: Both,
    all_v4: Both,
    all_v6: Both,
    everything: Both,
}
impl Kinds {
    fn of(&self, kind: Kind) -> &Both {
        match kind {
            Kind::One(Family::V4) => &self.one_v4,
            Kind::One(Family::V6) => &self.one_v6,
            Kind::All(Family::V4) => &self.all_v4,
            Kind::All(Family::V6) => &self.all_v6,
            Kind::Everything => &self.everything,
        }
    }
    fn of_mut(&mut self, kind: Kind) -> &mut Both {
        match kind {
            Kind::One(Family::V4) => &mut self.one_v4,
            Kind::One(Family::V6) => &mut self.one_v6,
            Kind::All(Family::V4) => &mut self.all_v4,
            Kind::All(Family::V6) => &mut self.all_v6,
            Kind::Everything => &mut self.everything,
        }
    }
}

/// Whoever listens. The table only gives out more references to it.
pub trait Listens: Clone + Send + Sync + 'static {}
impl<T: Send + Sync + 'static> Listens for Ref<T> {}

/// What is at one address of a port.
struct AtHost<L> {
    both: Both,
    listens: Option<L>,
    /// Somebody has looked at the listener.
    #[cfg(carrick_planted)]
    looked_at: bool,
}
impl<L> AtHost<L> {
    fn new() -> Self {
        AtHost {
            both: Both::default(),
            listens: None,
            #[cfg(carrick_planted)]
            looked_at: false,
        }
    }
}
/// A port that somebody has.
struct AtPort<L, S: Sys> {
    kinds: Kinds,
    hosts: Map<Host, AtHost<L>, S>,
}
impl<L, S: Sys> AtPort<L, S> {
    fn new() -> Self {
        AtPort {
            kinds: Kinds::default(),
            hosts: Map::new(),
        }
    }
    /// The one place where two claims meet.
    fn lets_in(&self, host: Host, lets: &Lets, asks: Asks) -> Result<(), Taken> {
        let kind = Kind::of(host);
        for theirs in Kind::ALL {
            let Some(meets) = kind.meets(theirs) else {
                continue;
            };
            let both = match theirs {
                // The others of this kind have another address.
                Kind::One(_) if meets == Meets::SameAddress => {
                    self.hosts.get(&host).map(|its| &its.both)
                }
                Kind::One(_) | Kind::All(_) | Kind::Everything => Some(self.kinds.of(theirs)),
            };
            let Some(numbers) = both.map(|both| both.of(asks)) else {
                continue;
            };
            let they_refuse = *numbers.refuse.of(meets) > 0 && !wrong!(OnlyWhoComesIsAsked);
            let we_refuse = *lets.of(meets) == Pass::Refused;
            // Whatever they let pass, a connection could go to only one of them.
            let both_listen = asks == Asks::WhoeverListens && meets == Meets::SameAddress;
            if they_refuse || numbers.claims > 0 && (we_refuse || both_listen) {
                return Err(Taken);
            }
        }
        Ok(())
    }
    /// For an address that has a claim.
    fn counts(&mut self, host: Host, asks: Asks, lets: &Lets, change: Change) {
        (self.kinds.of_mut(Kind::of(host)).of_mut(asks)).counts(lets, change);
        let its = self.hosts.get_mut(&host);
        let its = must(its, "whoever has a claim is in the table");
        its.both.of_mut(asks).counts(lets, change)
    }
}
type PortRoom<L, S> = Vacant<Port, AtPort<L, S>, S>;
type HostRoom<L, S> = Vacant<Host, AtHost<L>, S>;
/// What one claim may need in the table, and what counts for it. It comes before the hold.
pub struct Room<L: Listens, S: Sys> {
    port: Option<PortRoom<L, S>>,
    host: Option<HostRoom<L, S>>,
    share: Share<S>,
}
impl<L: Listens, S: Sys> Room<L, S> {
    /// Bare: a count of bytes. Each claim counts for so many, also if another one has brought the room that it uses. Whichever of the two goes first,
    /// the other one counts for that room.
    pub const LEN: usize = PortRoom::<L, S>::LEN.saturating_add(HostRoom::<L, S>::LEN);
    /// It counts for the container with this purse, from now until the claim goes.
    pub fn new<H: MayAllocate>(
        at: &mut At<'_, H>,
        by: &Ref<Purse<S>>,
    ) -> Result<Room<L, S>, TakeError> {
        Ok(Room {
            port: Some(Vacant::new(at)?),
            host: Some(Vacant::new(at)?),
            share: Purse::also(
                by,
                if wrong!(AClaimCountsForNobody) {
                    0
                } else {
                    Self::LEN
                },
            ),
        })
    }
}

struct Table<L, S: Sys> {
    ports: Map<Port, AtPort<L, S>, S>,
    /// Where the next search begins, if that is in its range.
    next: Option<Port>,
}
impl<L, S: Sys> Law for Table<L, S> {
    fn settle<K: Level>(&mut self, _: &mut At<'_, K>) {}
}
/// How far a search has come.
enum Search {
    Found(Port),
    GoesOnAt(Port),
    Over,
}
/// What has left the table. Whoever took it out drops it after the hold.
struct Gone<L: Listens, S: Sys> {
    listens: Option<L>,
    _host: Option<(HostRoom<L, S>, AtHost<L>)>,
    _port: Option<(PortRoom<L, S>, AtPort<L, S>)>,
}
impl<L: Listens, S: Sys> Default for Gone<L, S> {
    fn default() -> Self {
        Gone {
            listens: None,
            _host: None,
            _port: None,
        }
    }
}
impl<L: Listens, S: Sys> Table<L, S> {
    /// One more claim, and nobody is asked.
    fn adds(&mut self, (host, port): (Host, Port), lets: &Lets, room: &mut Room<L, S>) {
        const ROOM: &str = "each claim brings its room";
        if self.ports.get(&port).is_none() {
            let new = must(room.port.take(), ROOM);
            self.ports.insert(new, port, AtPort::new());
        }
        let its = must(self.ports.get_mut(&port), "it's there since just now");
        if its.hosts.get(&host).is_none() {
            let new = must(room.host.take(), ROOM);
            its.hosts.insert(new, host, AtHost::new());
        }
        its.counts(host, Asks::Everybody, lets, Change::OneMore)
    }
    fn of(&mut self, port: Port) -> &mut AtPort<L, S> {
        must(
            self.ports.get_mut(&port),
            "whoever has a claim has its port in the table",
        )
    }
    /// A claim goes, and with the last one its address and its port.
    fn removes(&mut self, (host, port): (Host, Port), lets: &Lets, was: Was) -> Gone<L, S> {
        let its = self.of(port);
        #[cfg(carrick_planted)]
        if wrong!(TheLastLookKeepsThePort) && its.hosts.get(&host).is_some_and(|it| it.looked_at) {
            return Gone::default();
        }
        its.counts(host, Asks::Everybody, lets, Change::OneLess);
        let mut gone = Gone::default();
        if was == Was::Listening {
            its.counts(host, Asks::WhoeverListens, lets, Change::OneLess);
            gone.listens = its.hosts.get_mut(&host).and_then(|it| it.listens.take())
        }
        let is_there = |it: &AtHost<L>| it.both.all.claims > 0;
        if !its.hosts.get(&host).is_some_and(is_there) {
            gone._host = its.hosts.take(&host)
        }
        if its.hosts.first().is_none() && !wrong!(APortStaysInTheTable) {
            gone._port = self.ports.take(&port)
        }
        gone
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Was {
    Bound,
    Listening,
}

/// One network: each process in it has a reference, and each claim. So it goes after the last of them, and then nobody has a port.
pub struct Network<L: Listens, S: Sys> {
    table: Locked<Table<L, S>, ObjectL, S>,
    /// Bare: so many ports does a search look at in one hold.
    portion: u32,
}
impl<L: Listens, S: Sys> Pooled for Network<L, S> {
    fn last(&mut self, at: &mut At<'_, Drain>) {
        let is_empty = (self.table).with(at, |table, _| table.ports.first().is_none());
        check(
            is_empty,
            "a network has gone, and somebody has a port there",
        )
    }
}
/// How many ports a search looks at in one hold. `each_hold_is_short` counts the steps of that.
pub const PORTS_IN_A_HOLD: u32 = 64;
impl<L: Listens, S: Sys> Network<L, S> {
    /// Nobody has a port. `portion` is [`PORTS_IN_A_HOLD`], and fewer in a model.
    ///
    /// Bare: a count of ports.
    pub fn new(portion: u32) -> Self {
        let table = Table {
            ports: Map::new(),
            next: None,
        };
        Network {
            table: Locked::new(table),
            portion,
        }
    }
    /// What a `bind` does, and a connect that has no port yet.
    pub fn claims<H: MaySleep>(
        this: &Ref<Self>,
        at: &mut At<'_, H>,
        wants: Wants,
        mut room: Room<L, S>,
    ) -> Result<Claim<L, S>, NoPort> {
        let Wants { host, which, lets } = wants;
        let port = match which {
            Which::This(port) => {
                this.table.with(at, |table, _| {
                    if let Some(its) = table.ports.get(&port) {
                        its.lets_in(host, &lets, Asks::Everybody)?
                    }
                    table.adds((host, port), &lets, &mut room);
                    Ok::<_, Taken>(())
                })?;
                port
            }
            Which::AnyOf(range) => this.finds(at, (host, range), &lets, &mut room)?,
        };
        Ok(Claim::new(this, (host, port), lets, room.share))
    }
    /// Goes once through the range, from where the last search has ended. Whoever finds a port has it in the same hold.
    fn finds<H: MaySleep>(
        &self,
        at: &mut At<'_, H>,
        (host, range): (Host, PortRange),
        lets: &Lets,
        room: &mut Room<L, S>,
    ) -> Result<Port, NoPort> {
        let (mut left, mut from) = (range.many(), None);
        loop {
            let search = self.table.with(at, |table, _| {
                let begins = from.or(table.next).filter(|port| range.has(*port));
                let mut port = begins.unwrap_or(range.first());
                if from.is_none() && wrong!(ASearchStopsAtTheLastPort) {
                    left = PortRange::new(port, range.last()).map_or(left, PortRange::many)
                }
                let portion = if wrong!(ASearchNeverPauses) {
                    u32::MAX
                } else {
                    self.portion
                };
                for _ in 0..portion {
                    if left == 0 {
                        return Search::Over;
                    }
                    left = left.saturating_sub(1);
                    if table.ports.get(&port).is_none() {
                        table.next = Some(range.after(port));
                        if !wrong!(WhatASearchFindsIsTakenLater) {
                            table.adds((host, port), lets, room)
                        }
                        return Search::Found(port);
                    }
                    port = range.after(port)
                }
                Search::GoesOnAt(port)
            });
            match search {
                Search::Found(port) => {
                    if wrong!(WhatASearchFindsIsTakenLater) {
                        (self.table).with(at, |table, _| table.adds((host, port), lets, room))
                    }
                    return Ok(port);
                }
                Search::GoesOnAt(port) => from = Some(port),
                Search::Over => return Err(NoPort::NoneLeft),
            }
            S::pauses(&mut at.lend())
        }
    }
    /// For a connection that an accept has just taken. Nobody is asked, because whoever listens there has let it in.
    pub fn accepted<H: Level>(
        this: &Ref<Self>,
        at: &mut At<'_, H>,
        (ours, port): (Ours, Port),
        lets: Lets,
        mut room: Room<L, S>,
    ) -> Claim<L, S> {
        let place = (Host::One(ours), port);
        if !wrong!(AnAcceptedOneIsForgotten) {
            (this.table).with(at, |table, _| table.adds(place, &lets, &mut room))
        }
        Claim::new(this, place, lets, room.share)
    }
    /// To whom a connection to this address goes: whoever listens at the very address, or else at the one for all addresses of its family, or else
    /// at the one for both families.
    ///
    /// It may have stopped listening by the time that somebody reads this answer. It knows that itself.
    pub fn who_listens<H: Level>(
        &self,
        at: &mut At<'_, H>,
        (ours, port): (Ours, Port),
    ) -> Option<L> {
        let mut order = [Host::One(ours), Host::All(ours.family()), Host::Everything];
        if wrong!(TheOneForAllComesFirst) {
            order.reverse()
        }
        self.table.with(at, |table, _| {
            let its = table.ports.get_mut(&port)?;
            order.iter().find_map(|host| {
                let it = its.hosts.get_mut(host)?;
                let listens = it.listens.clone();
                #[cfg(carrick_planted)]
                {
                    it.looked_at |= listens.is_some()
                }
                listens
            })
        })
    }
}

/// Somebody has this port at this address. **Whoever has it closes it,** or nobody gets the port again, and the kernel stops when the network goes.
#[must_use = "a port stays taken until its claim closes"]
pub struct Claim<L: Listens, S: Sys> {
    of: Ref<Network<L, S>>,
    place: (Host, Port),
    lets: Lets,
    /// What it lets pass while it listens.
    listens: Option<Lets>,
    _share: Share<S>,
}
impl<L: Listens, S: Sys> Claim<L, S> {
    fn new(of: &Ref<Network<L, S>>, place: (Host, Port), lets: Lets, share: Share<S>) -> Self {
        Claim {
            of: of.clone(),
            place,
            lets,
            listens: None,
            _share: share,
        }
    }
    pub fn host(&self) -> Host {
        self.place.0
    }
    pub fn end(&self) -> End {
        let (host, port) = self.place;
        End {
            ip: host.ip(),
            port,
        }
    }
    /// From now on connections go to `listener`. Only the others that listen are asked again. Whoever has a claim beside this one and doesn't
    /// listen has been let in already, and stays.
    ///
    /// Until it stops, `lets` says what it lets pass. Nobody else listens at the very same address, whatever both let pass.
    pub fn listens<H: Level>(
        &mut self,
        at: &mut At<'_, H>,
        listener: L,
        lets: Lets,
    ) -> Result<(), Taken> {
        let (host, port) = self.place;
        check(
            self.listens.is_none(),
            "whoever listens says to the listener itself what is new",
        );
        let lets = if wrong!(AListenerKeepsItsOldRules) {
            self.lets
        } else {
            lets
        };
        // If it isn't wanted, it goes after the hold.
        let mut listener = Some(listener);
        self.of.table.with(at, |table, _| {
            let its = table.of(port);
            if !wrong!(ListenAsksNobody) {
                its.lets_in(host, &lets, Asks::WhoeverListens)?
            }
            its.counts(host, Asks::Everybody, &self.lets, Change::OneLess);
            its.counts(host, Asks::Everybody, &lets, Change::OneMore);
            its.counts(host, Asks::WhoeverListens, &lets, Change::OneMore);
            if let Some(it) = its.hosts.get_mut(&host) {
                it.listens = listener.take()
            }
            Ok(())
        })?;
        self.listens = Some(lets);
        Ok(())
    }
    /// No connection goes there any more, and the claim stays. Returns whoever has listened.
    pub fn stops<H: Level>(&mut self, at: &mut At<'_, H>) -> Option<L> {
        let (host, port) = self.place;
        let lets = self.listens.take()?;
        self.of.table.with(at, |table, _| {
            let its = table.of(port);
            its.counts(host, Asks::WhoeverListens, &lets, Change::OneLess);
            its.counts(host, Asks::Everybody, &lets, Change::OneLess);
            its.counts(host, Asks::Everybody, &self.lets, Change::OneMore);
            its.hosts.get_mut(&host).and_then(|it| it.listens.take())
        })
    }
    /// The port is free when this returns, if nobody else has it. Returns whoever has listened: what waits there is for the caller to end.
    pub fn closes<H: Level>(self, at: &mut At<'_, H>) -> Option<L> {
        let (lets, was) = match &self.listens {
            Some(lets) => (lets, Was::Listening),
            None => (&self.lets, Was::Bound),
        };
        let table = &self.of.table;
        let gone = table.with(at, |table, _| table.removes(self.place, lets, was));
        gone.listens
    }
}
