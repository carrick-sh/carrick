//! Who gets a message that comes to a port (`docs/design/DATAGRAMS.md`, section 1).
//!
//! **Each socket has a claim and a place.** The claim says who else may bind there, and is the same for streams and datagrams. The place says whose messages come here:
//! all for an address, or once the socket is connected only those of its peer. Several may have the same one, and the newest is in front.
//!
//! **A connect changes the place and never the claim,** in one hold, and needs no memory. So each message in between finds the old place or the new one, and
//! whoever couldn't bind beside the socket still can't.
//!
//! A hold takes the same steps with one socket and with ten thousand, also when the newest goes: all places of a port are in one order, and each look
//! is one way down.
use super::ports::{ClaimIn, Gets, NoPort, Ports, RoomIn, Rule, Wants};
use super::{Host, Ours, Port, wrong};
use carrick_mem::{Map, Ref, Sys, TakeError, Vacant};
use carrick_sync::{At, Level, MayAllocate};
use carrick_wire::{check, must};
use core::marker::PhantomData;

/// Where a message comes from or goes to: an address that this machine has, and a port there.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Spot {
    pub ours: Ours,
    pub port: Port,
}
/// Of two that stand at the same address, the one with the higher number came last.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
struct Nr(u64);
impl Nr {
    const LAST: Nr = Nr(u64::MAX);
}
/// Where a socket stands. In the order of these, those for one address and one sender are side by side, and the newest is the last of them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Place {
    host: Host,
    /// Whose messages it gets. `None`: everybody's that go to no connected one.
    from: Option<Spot>,
    nr: Nr,
}
/// All places at one port.
pub struct Places<W, S: Sys> {
    all: Map<Place, W, S>,
    next: Nr,
}
impl<W, S: Sys> Default for Places<W, S> {
    fn default() -> Self {
        Places {
            all: Map::new(),
            next: Nr::default(),
        }
    }
}
impl<W, S: Sys> Places<W, S> {
    /// In front of all others that have the same one.
    fn stands(
        &mut self,
        room: PlaceRoom<W, S>,
        (host, from): (Host, Option<Spot>),
        who: W,
    ) -> Place {
        let nr = self.next;
        // One more for each bind and connect at this port. That many never come.
        self.next = Nr(must(
            nr.0.checked_add(1),
            "each place has a number of its own",
        ));
        let place = Place { host, from, nr };
        let before = self.all.insert(room, place, who);
        check(before.is_none(), "two sockets stand at one place");
        place
    }
    fn leaves(&mut self, place: &Place) -> (PlaceRoom<W, S>, W) {
        must(self.all.take(place), "whoever has a claim has its place")
    }
    fn newest(&self, host: Host, from: Option<Spot>) -> Option<&W> {
        let is_there = |place: &Place| (place.host, place.from) == (host, from);
        let (place, who) = if wrong!(TheOldestGetsIt) {
            let nr = Nr::default();
            self.all.starting_at(&Place { host, from, nr })?
        } else {
            let nr = Nr::LAST;
            self.all.up_to(&Place { host, from, nr })?
        };
        is_there(place).then_some(who)
    }
}
type PlaceRoom<W, S> = Vacant<Place, W, S>;

/// For datagrams: each that has the address stands there, and the newest gets what comes.
pub struct TheNewest<W>(PhantomData<fn() -> W>);
impl<W: Gets, S: Sys> Rule<S> for TheNewest<W> {
    type AtHost = ();
    type AtPort = Places<W, S>;
    type Is = Place;
    type Room = PlaceRoom<W, S>;
    const ROOM: usize = PlaceRoom::<W, S>::LEN;
    fn room<H: MayAllocate>(at: &mut At<'_, H>) -> Result<Self::Room, TakeError> {
        Vacant::new(at)
    }
}
/// The ports of a network's datagrams.
pub type Mail<W, S> = Ports<TheNewest<W>, S>;
/// What a socket for datagrams may need to bind.
pub type MailRoom<W, S> = RoomIn<TheNewest<W>, S>;
/// Somebody has this port for datagrams.
pub type MailClaim<W, S> = ClaimIn<TheNewest<W>, S>;

impl<W: Gets, S: Sys> Mail<W, S> {
    /// What a `bind` does, and a first send. From this hold on `who` gets what comes there.
    pub fn binds<H: Level>(
        this: &Ref<Self>,
        at: &mut At<'_, H>,
        wants: Wants,
        room: MailRoom<W, S>,
        who: W,
    ) -> Result<MailClaim<W, S>, NoPort> {
        // If nobody has a port for it, it goes after the hold.
        let mut who = Some(who);
        Self::claims_by(this, at, wants, room, |places, host, room| {
            let who = must(who.take(), "a bind takes one port");
            places.stands(room, (host, None), who)
        })
    }
    /// Who gets a message: whoever is connected to its sender, or else has the very address, or else all of its family, or else all of both. By the time
    /// that somebody reads this answer, that one may take it no more. It knows that itself.
    pub fn who_gets<H: Level>(&self, at: &mut At<'_, H>, from: Spot, to: Spot) -> Option<W> {
        let Spot { ours, port } = to;
        let one = Host::One(ours);
        let all = Host::All(ours.family());
        let mut order = [
            (one, Some(from)),
            (one, None),
            (all, None),
            (Host::Everything, None),
        ];
        if wrong!(AllAddressesGetItFirst) {
            order.reverse()
        }
        self.table.with(at, |table, _| {
            let places = table.rule_if(port)?;
            let mut all = order.iter().map(|(host, from)| places.newest(*host, *from));
            all.find_map(|it| it.cloned())
        })
    }
}
/// With whom a connected socket talks, and by which address of its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Talks {
    pub by: Ours,
    pub with: Spot,
}
impl<W: Gets, S: Sys> MailClaim<W, S> {
    /// From this hold on it gets only what this one sends, or with `None` again all that comes to its address. It's the newest there, and its claim is as
    /// before.
    pub fn connects<H: Level>(&mut self, at: &mut At<'_, H>, to: Option<Talks>) {
        let (claimed, port) = self.place;
        let new = match to {
            Some(Talks { by, with }) => {
                check(
                    covers(claimed, by),
                    "it talks by an address that it hasn't got",
                );
                (Host::One(by), Some(with))
            }
            None => (claimed, None),
        };
        let old = self.is;
        if wrong!(AConnectIsTwoHolds) {
            let (room, who) = (self.of.table).with(at, |table, _| table.rule_at(port).leaves(&old));
            self.is =
                (self.of.table).with(at, |table, _| table.rule_at(port).stands(room, new, who));
            return;
        }
        self.is = self.of.table.with(at, |table, _| {
            let places = table.rule_at(port);
            let (room, who) = places.leaves(&old);
            places.stands(room, new, who)
        })
    }
    /// What it lets pass from now on. Whoever has a claim beside this one has been let in already, and stays.
    pub fn has_rules<H: Level>(&mut self, at: &mut At<'_, H>, lets: super::Lets) {
        self.lets_now(at, lets)
    }
    /// Nobody finds it any more when this returns, and its port is free if nobody else has it. Returns whoever got what came: what is still there is for
    /// the caller to end.
    pub fn closes<H: Level>(self, at: &mut At<'_, H>) -> W {
        let (_, port) = self.place;
        let ((_room, who), _gone) = self.of.table.with(at, |table, _| {
            let out = table.rule_at(port).leaves(&self.is);
            (out, table.removes(self.place, &self.lets))
        });
        who
    }
}
/// Is this address one of those that somebody has claimed?
fn covers(claimed: Host, ours: Ours) -> bool {
    match claimed {
        Host::One(one) => one == ours,
        Host::All(family) => family == ours.family(),
        Host::Everything => true,
    }
}
