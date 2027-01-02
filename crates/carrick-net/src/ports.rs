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
//! **Who gets what comes to an address is a type,** the table's [`Rule`]: [`OneListener`] for streams, and [`TheNewest`](super::TheNewest) of several for
//! datagrams. The rest here serves both. So nobody can ask a table for the other kind, and no claim has to say which one it is.
//!
//! The model in `tests/model` runs this file.
use super::{End, Family, Host, Ours, Port, PortRange, wrong};
use carrick_mem::{Map, Pooled, Purse, Ref, Row, Share, Sys, TakeError, Vacant};
use carrick_sync::{At, Drain, Law, Level, Locked, MayAllocate, ObjectL};
use carrick_wire::{check, must};
use core::marker::PhantomData;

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

/// Whoever gets what comes to an address. The table only gives out more references to it.
pub trait Gets: Clone + Send + Sync + 'static {}
impl<T: Send + Sync + 'static> Gets for Ref<T> {}

/// How claims share an address: who of them gets what comes there.
pub trait Rule<S: Sys>: Sized + 'static {
    /// What the rule keeps at one address of a port.
    type AtHost: Default + Send + 'static;
    /// What it keeps at a port for all its addresses.
    type AtPort: Default + Send + 'static;
    /// What a claim knows about itself by this rule.
    type Is;
    /// What a claim needs by this rule, beside its port and its address.
    type Room;
    /// Bare: a count of bytes, in such a room.
    const ROOM: usize;
    fn room<H: MayAllocate>(at: &mut At<'_, H>) -> Result<Self::Room, TakeError>;
}
/// For streams: at most one of those who have an address listens there, and gets each connection.
pub struct OneListener<L>(PhantomData<fn() -> L>);
/// Who listens at one address.
pub struct Listens<L> {
    its: Option<L>,
    /// Somebody has looked at the listener.
    #[cfg(carrick_planted)]
    looked_at: bool,
}
impl<L> Default for Listens<L> {
    fn default() -> Self {
        Listens {
            its: None,
            #[cfg(carrick_planted)]
            looked_at: false,
        }
    }
}
impl<L: Gets, S: Sys> Rule<S> for OneListener<L> {
    type AtHost = Listens<L>;
    type AtPort = ();
    /// What it lets pass while it listens.
    type Is = Option<Lets>;
    type Room = ();
    const ROOM: usize = 0;
    fn room<H: MayAllocate>(_: &mut At<'_, H>) -> Result<(), TakeError> {
        Ok(())
    }
}

/// What is at one address of a port.
struct AtHost<A> {
    both: Both,
    rule: A,
}
impl<A: Default> AtHost<A> {
    fn new() -> Self {
        AtHost {
            both: Both::default(),
            rule: A::default(),
        }
    }
}
/// A port that somebody has.
struct AtPort<R: Rule<S>, S: Sys> {
    kinds: Kinds,
    hosts: Map<Host, AtHost<R::AtHost>, S>,
    rule: R::AtPort,
}
impl<R: Rule<S>, S: Sys> AtPort<R, S> {
    fn new() -> Self {
        AtPort {
            kinds: Kinds::default(),
            hosts: Map::new(),
            rule: R::AtPort::default(),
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
type PortRoom<R, S> = Vacant<Port, AtPort<R, S>, S, Row<Port>>;
type HostRoom<R, S> = Vacant<Host, AtHost<<R as Rule<S>>::AtHost>, S>;
/// What one claim may need in the table, and what counts for it. It comes before the hold.
pub struct RoomIn<R: Rule<S>, S: Sys> {
    port: Option<PortRoom<R, S>>,
    host: Option<HostRoom<R, S>>,
    rule: Option<R::Room>,
    share: Share<S>,
}
impl<R: Rule<S>, S: Sys> RoomIn<R, S> {
    /// Bare: a count of bytes. Each claim counts for so many, also if another one has brought the room that it uses. Whichever of the two goes first,
    /// the other one counts for that room.
    pub const LEN: usize = PortRoom::<R, S>::LEN
        .saturating_add(HostRoom::<R, S>::LEN)
        .saturating_add(R::ROOM);
    /// It counts for the container with this purse, from now until the claim goes.
    pub fn new<H: MayAllocate>(at: &mut At<'_, H>, by: &Ref<Purse<S>>) -> Result<Self, TakeError> {
        Ok(RoomIn {
            port: Some(Vacant::new(at)?),
            host: Some(Vacant::new(at)?),
            rule: Some(R::room(at)?),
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

pub(crate) struct Table<R: Rule<S>, S: Sys> {
    /// It knows its rows of taken ports, so a search is one way down.
    ports: Map<Port, AtPort<R, S>, S, Row<Port>>,
    /// Where the next search begins, if that is in its range. It is behind the port that the last one has found. So a port that was closed just now
    /// isn't given out at once, and whoever still connects there finds nobody, and no stranger.
    next: Option<Port>,
}
impl<R: Rule<S>, S: Sys> Law for Table<R, S> {
    fn settle<K: Level>(&mut self, _: &mut At<'_, K>) {}
}
/// What has left the table. Whoever took it out drops it after the hold.
pub(crate) struct TakenOut<R: Rule<S>, S: Sys> {
    _host: Option<HostOut<R, S>>,
    _port: Option<PortOut<R, S>>,
}
/// An entry's memory, and what was in it.
type HostOut<R, S> = (HostRoom<R, S>, AtHost<<R as Rule<S>>::AtHost>);
type PortOut<R, S> = (PortRoom<R, S>, AtPort<R, S>);
impl<R: Rule<S>, S: Sys> Table<R, S> {
    /// From where the last search has ended to the end of the range, and then from its beginning.
    fn next_free(&self, range: PortRange) -> Option<Port> {
        let free = |from| {
            let free = self.ports.lowest_free(from);
            free.filter(|port| range.has(*port))
        };
        let behind = self.next.filter(|next| range.has(*next)).and_then(free);
        if behind.is_some() || wrong!(ASearchStopsAtTheLastPort) && self.next.is_some() {
            return behind;
        }
        free(range.first())
    }
    fn searches(&mut self, range: PortRange) -> Option<Port> {
        let port = self.next_free(range)?;
        self.next = Some(range.after(port));
        Some(port)
    }
    /// One more claim, and nobody is asked. In the same hold `enters` does what the rule needs for it, so nobody finds the one without the other.
    fn adds(
        &mut self,
        (host, port): (Host, Port),
        lets: &Lets,
        room: &mut RoomIn<R, S>,
        enters: impl FnOnce(&mut R::AtPort, Host, R::Room) -> R::Is,
    ) -> R::Is {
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
        its.counts(host, Asks::Everybody, lets, Change::OneMore);
        enters(&mut its.rule, host, must(room.rule.take(), ROOM))
    }
    fn of(&mut self, port: Port) -> &mut AtPort<R, S> {
        must(
            self.ports.get_mut(&port),
            "whoever has a claim has its port in the table",
        )
    }
    /// What the rule keeps there, for a port with a claim.
    pub(crate) fn rule_at(&mut self, port: Port) -> &mut R::AtPort {
        &mut self.of(port).rule
    }
    /// The same, if anybody has that port.
    pub(crate) fn rule_if(&self, port: Port) -> Option<&R::AtPort> {
        self.ports.get(&port).map(|its| &its.rule)
    }
    /// A claim goes, and with the last one its address and its port. What the rule has had for it is out already.
    pub(crate) fn removes(&mut self, (host, port): (Host, Port), lets: &Lets) -> TakenOut<R, S> {
        let its = self.of(port);
        its.counts(host, Asks::Everybody, lets, Change::OneLess);
        let mut gone = TakenOut {
            _host: None,
            _port: None,
        };
        let is_there = |it: &AtHost<R::AtHost>| it.both.all.claims > 0;
        if !its.hosts.get(&host).is_some_and(is_there) {
            gone._host = its.hosts.take(&host)
        }
        if its.hosts.first().is_none() && !wrong!(APortStaysInTheTable) {
            gone._port = self.ports.take(&port)
        }
        gone
    }
}

/// The ports of one network for one kind of traffic: each process in it has a reference, and each claim. So it goes after the last of them, and then nobody
/// has a port.
pub struct Ports<R: Rule<S>, S: Sys> {
    pub(crate) table: Locked<Table<R, S>, ObjectL, S>,
}
/// The ports of a network's streams.
pub type Network<L, S> = Ports<OneListener<L>, S>;
/// What a stream's claim may need.
pub type Room<L, S> = RoomIn<OneListener<L>, S>;
/// Somebody has this port for streams.
pub type Claim<L, S> = ClaimIn<OneListener<L>, S>;
impl<R: Rule<S>, S: Sys> Pooled for Ports<R, S> {
    fn last(&mut self, at: &mut At<'_, Drain>) {
        let is_empty = (self.table).with(at, |table, _| table.ports.first().is_none());
        check(
            is_empty,
            "a network has gone, and somebody has a port there",
        )
    }
}
impl<R: Rule<S>, S: Sys> Default for Ports<R, S> {
    /// Nobody has a port.
    fn default() -> Self {
        let table = Table {
            ports: Map::new(),
            next: None,
        };
        Ports {
            table: Locked::new(table),
        }
    }
}
impl<R: Rule<S>, S: Sys> Ports<R, S> {
    /// As [`claims`](Ports::claims), for any rule.
    pub(crate) fn claims_by<H: Level>(
        this: &Ref<Self>,
        at: &mut At<'_, H>,
        wants: Wants,
        mut room: RoomIn<R, S>,
        enters: impl FnOnce(&mut R::AtPort, Host, R::Room) -> R::Is,
    ) -> Result<ClaimIn<R, S>, NoPort> {
        let Wants { host, which, lets } = wants;
        let (port, is) = match which {
            Which::This(port) => {
                let is = this.table.with(at, |table, _| {
                    if let Some(its) = table.ports.get(&port) {
                        its.lets_in(host, &lets, Asks::Everybody)?
                    }
                    Ok::<_, Taken>(table.adds((host, port), &lets, &mut room, enters))
                })?;
                (port, is)
            }
            Which::AnyOf(range) => this.finds(at, (host, range), &lets, &mut room, enters)?,
        };
        Ok(ClaimIn::new(this, (host, port), lets, is, room.share))
    }
    /// The next port that nobody has, from where the last search has ended. Whoever finds one has it in the same hold.
    fn finds<H: Level>(
        &self,
        at: &mut At<'_, H>,
        (host, range): (Host, PortRange),
        lets: &Lets,
        room: &mut RoomIn<R, S>,
        enters: impl FnOnce(&mut R::AtPort, Host, R::Room) -> R::Is,
    ) -> Result<(Port, R::Is), NoPort> {
        if wrong!(WhatASearchFindsIsTakenLater) {
            let port = (self.table).with(at, |table, _| table.searches(range));
            let port = port.ok_or(NoPort::NoneLeft)?;
            let adds = |table: &mut Table<R, S>| table.adds((host, port), lets, room, enters);
            return Ok((port, self.table.with(at, |table, _| adds(table))));
        }
        let found = self.table.with(at, |table, _| {
            let port = table.searches(range)?;
            Some((port, table.adds((host, port), lets, room, enters)))
        });
        found.ok_or(NoPort::NoneLeft)
    }
}
impl<L: Gets, S: Sys> Network<L, S> {
    /// What a `bind` does, and a connect that has no port yet.
    pub fn claims<H: Level>(
        this: &Ref<Self>,
        at: &mut At<'_, H>,
        wants: Wants,
        room: Room<L, S>,
    ) -> Result<Claim<L, S>, NoPort> {
        Self::claims_by(this, at, wants, room, |(), _, ()| None)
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
            (this.table).with(at, |table, _| {
                table.adds(place, &lets, &mut room, |(), _, ()| None)
            });
        }
        ClaimIn::new(this, place, lets, None, room.share)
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
                let listens = it.rule.its.clone();
                #[cfg(carrick_planted)]
                {
                    it.rule.looked_at |= listens.is_some()
                }
                listens
            })
        })
    }
}

/// Somebody has this port at this address. **Whoever has it closes it,** or nobody gets the port again, and the kernel stops when the network goes.
#[must_use = "a port stays taken until its claim closes"]
pub struct ClaimIn<R: Rule<S>, S: Sys> {
    pub(crate) of: Ref<Ports<R, S>>,
    pub(crate) place: (Host, Port),
    pub(crate) lets: Lets,
    pub(crate) is: R::Is,
    _share: Share<S>,
}
impl<R: Rule<S>, S: Sys> ClaimIn<R, S> {
    fn new(
        of: &Ref<Ports<R, S>>,
        place: (Host, Port),
        lets: Lets,
        is: R::Is,
        share: Share<S>,
    ) -> Self {
        ClaimIn {
            of: of.clone(),
            place,
            lets,
            is,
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
    /// What it lets pass is new, for whoever comes from now on.
    pub(crate) fn lets_now<H: Level>(&mut self, at: &mut At<'_, H>, lets: Lets) {
        if !wrong!(NewRulesCountForTheNextClaim) {
            let (host, port) = self.place;
            self.of.table.with(at, |table, _| {
                let its = table.of(port);
                its.counts(host, Asks::Everybody, &self.lets, Change::OneLess);
                its.counts(host, Asks::Everybody, &lets, Change::OneMore);
            });
            self.lets = lets
        }
    }
}
impl<L: Gets, S: Sys> Claim<L, S> {
    /// What it lets pass from now on. While it listens, that is what its `listen` has said, and this counts once it stops. Whoever has a claim beside this
    /// one has been let in already, and stays.
    pub fn has_rules<H: Level>(&mut self, at: &mut At<'_, H>, lets: Lets) {
        if self.is.is_some() {
            self.lets = lets
        } else {
            self.lets_now(at, lets)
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
            self.is.is_none(),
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
                it.rule.its = listener.take()
            }
            Ok(())
        })?;
        self.is = Some(lets);
        Ok(())
    }
    /// No connection goes there any more, and the claim stays. Returns whoever has listened.
    pub fn stops<H: Level>(&mut self, at: &mut At<'_, H>) -> Option<L> {
        let (host, port) = self.place;
        let lets = self.is.take()?;
        self.of.table.with(at, |table, _| {
            let its = table.of(port);
            its.counts(host, Asks::WhoeverListens, &lets, Change::OneLess);
            its.counts(host, Asks::Everybody, &lets, Change::OneLess);
            its.counts(host, Asks::Everybody, &self.lets, Change::OneMore);
            its.hosts.get_mut(&host).and_then(|it| it.rule.its.take())
        })
    }
    /// The port is free when this returns, if nobody else has it. Returns whoever has listened: what waits there is for the caller to end.
    pub fn closes<H: Level>(self, at: &mut At<'_, H>) -> Option<L> {
        let (host, port) = self.place;
        let (listens, _gone) = self.of.table.with(at, |table, _| {
            let its = table.of(port);
            let it = must(its.hosts.get_mut(&host), "whoever has a claim is there");
            #[cfg(carrick_planted)]
            if wrong!(TheLastLookKeepsThePort) && it.rule.looked_at {
                return (None, None);
            }
            let Some(lets) = &self.is else {
                // Another one may listen there.
                return (None, Some(table.removes(self.place, &self.lets)));
            };
            let listens = it.rule.its.take();
            its.counts(host, Asks::WhoeverListens, lets, Change::OneLess);
            (listens, Some(table.removes(self.place, lets)))
        });
        listens
    }
}
