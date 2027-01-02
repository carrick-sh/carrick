//! The table of ports of `carrick-net` on the fake CPU, without any personality (`docs/design/NETWORK.md`, section 7): who gets which port, what a hold
//! costs, and memory that runs out. Where several CPUs meet there, `tests/model` of that crate tries the orders.
//!
//! **What a claim lets pass is made up here.** Each of the eight things that one can say is somebody's rule in these tests, and none of them is Linux's
//! or Windows'.
use carrick_arch::Pages;
use carrick_ladder::{
    alone::{alone, stops},
    fake_cpu::{Fake, Refuse, Setup},
    one_each::{OneEach, own_errands},
    random::Rng,
};
use carrick_mem::{Pool, Pooled, Purse, Ref, STEPS_IN_ONE_HOLD, Tally};
use carrick_net::{
    Claim, Family, Host, IpAddr, Ipv4Addr, Ipv6Addr, Lets, Meets, Network, NoPort, NotOurs, Ours,
    Pass, Port, PortRange, Room, Taken, Takes, Wants, Which,
};
use carrick_sync::{At, Drain, Top};
use carrick_wire::Count;
use std::iter;

/// Whoever listens. The number tells one from another.
struct Listener(u32);
impl Pooled for Listener {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
type Its = Claim<Ref<Listener>, Fake>;
type Net = Network<Ref<Listener>, Fake>;
static NETWORKS: Pool<Net> = Pool::new::<Fake>();
static PURSES: Pool<Purse<Fake>> = Pool::new::<Fake>();
static LISTENERS: Pool<Listener> = Pool::new::<Fake>();

const ONE: [u8; 4] = [127, 0, 0, 1];
const ANOTHER: [u8; 4] = [127, 0, 0, 2];
fn host(ip: impl Into<IpAddr>, takes: Takes) -> Host {
    Host::new(ip.into(), takes).expect("it's ours")
}
fn one() -> Host {
    host(ONE, Takes::ItsFamily)
}
/// Each kind of address that somebody can ask for, and two of the first kind.
fn hosts() -> [Host; 6] {
    [
        one(),
        host(ANOTHER, Takes::ItsFamily),
        host(Ipv4Addr::UNSPECIFIED, Takes::ItsFamily),
        host(Ipv6Addr::LOCALHOST, Takes::ItsFamily),
        host(Ipv6Addr::UNSPECIFIED, Takes::ItsFamily),
        host(Ipv6Addr::UNSPECIFIED, Takes::BothFamilies),
    ]
}
/// Where a connection can go.
fn ours() -> [Ours; 3] {
    let all: [IpAddr; 3] = [ONE.into(), ANOTHER.into(), Ipv6Addr::LOCALHOST.into()];
    all.map(|ip| Ours::new(ip).expect("it's ours"))
}
/// Everything that a claim can say.
fn rules() -> impl Iterator<Item = Lets> + Clone {
    let pass = |bits: u8, bit: u8| match bits & bit {
        0 => Pass::Refused,
        _ => Pass::Passes,
    };
    (0..8).map(move |bits| Lets {
        same_address: pass(bits, 1),
        one_beside_all: pass(bits, 2),
        other_family: pass(bits, 4),
    })
}
fn port(nr: u16) -> Port {
    Port::new(nr).expect("a port")
}
fn range(first: u16, last: u16) -> PortRange {
    PortRange::new(port(first), port(last)).expect("the last comes last")
}

/// How two claims meet, said in another way than in the table: is there an address to which a connection could reach both?
fn meets(one: Host, other: Host) -> Option<Meets> {
    let has = |host: Host, ours: Ours| match host {
        Host::One(its) => its == ours,
        Host::All(Family::V4) => ours.ip().is_ipv4(),
        Host::All(Family::V6) => ours.ip().is_ipv6(),
        Host::Everything => true,
    };
    let both = ours()
        .into_iter()
        .any(|ours| has(one, ours) && has(other, ours));
    both.then(|| {
        if one.ip() == other.ip() {
            Meets::SameAddress
        } else if one.ip().is_ipv4() == other.ip().is_ipv4() {
            Meets::OneBesideAll
        } else {
            Meets::OtherFamily
        }
    })
}
/// The rule, for two: both let it pass.
fn both_let((one, its): (Host, Lets), (other, theirs): (Host, Lets)) -> bool {
    meets(one, other).is_none_or(|meets| {
        [its, theirs]
            .iter()
            .all(|lets| *lets.of(meets) == Pass::Passes)
    })
}

/// What is out just now: frames and pieces.
fn out() -> [u64; 2] {
    let counts = Fake::counts();
    [
        [Count::FrameOut, Count::FrameBack],
        [Count::PieceOut, Count::PieceBack],
    ]
    .map(|both| {
        let [out, back] = both.map(|what| counts[what as usize]);
        out - back
    })
}
/// The only CPU, and one network with one container.
struct Cx<'a, 'b> {
    at: &'a mut At<'b, Top>,
    net: Ref<Net>,
    tally: Ref<Tally<Fake>>,
    purse: Ref<Purse<Fake>>,
}
/// At the end the network looks whether somebody still has a port, and nothing is left.
fn run(ram: u64, test: impl Fn(&mut Cx) + Sync) {
    let setup = Setup {
        cpus: 1,
        ram,
        drain: own_errands,
    };
    Fake::run(setup, |_, at, _| {
        let net = Network::default();
        let net = Ref::new(at, &NETWORKS, net).expect("there is memory");
        let tally = Tally::new(at).expect("there is memory");
        let purse = Purse::new(tally.clone());
        let purse = Ref::new(at, &PURSES, purse).expect("there is memory");
        let mut cx = Cx {
            at,
            net,
            tally,
            purse,
        };
        test(&mut cx);
        cx.drains()
    });
    assert_eq!(out()[1], 0, "pieces stayed behind")
}
fn once(name: &str, test: impl Fn(&mut Cx) + Sync) {
    alone(name, || run(64 << 20, test))
}
impl Cx<'_, '_> {
    fn drains(&mut self) {
        own_errands(&mut self.at.lend())
    }
    fn claims(&mut self, host: Host, which: Which, lets: Lets) -> Result<Its, NoPort> {
        let room = Room::new(self.at, &self.purse).expect("there is memory");
        let claim = Network::claims(&self.net, self.at, Wants { host, which, lets }, room);
        self.drains();
        claim
    }
    fn binds(&mut self, host: Host, nr: u16, lets: Lets) -> Result<Its, NoPort> {
        self.claims(host, Which::This(port(nr)), lets)
    }
    fn searches(&mut self, range: PortRange) -> Result<Its, NoPort> {
        self.claims(one(), Which::AnyOf(range), Lets::NOTHING)
    }
    fn accepts(&mut self, ours: Ours, nr: u16, lets: Lets) -> Its {
        let room = Room::new(self.at, &self.purse).expect("there is memory");
        let claim = Network::accepted(&self.net, self.at, (ours, port(nr)), lets, room);
        self.drains();
        claim
    }
    fn listens(&mut self, claim: &mut Its, nr: u32, lets: Lets) -> Result<(), Taken> {
        let listener = Ref::new(self.at, &LISTENERS, Listener(nr)).expect("there is memory");
        let done = claim.listens(self.at, listener, lets);
        self.drains();
        done
    }
    /// Returns the number of whoever has listened.
    fn closes(&mut self, claim: Its) -> Option<u32> {
        let nr = claim.closes(self.at).map(|listener| listener.0);
        self.drains();
        nr
    }
    fn close(&mut self, claims: impl IntoIterator<Item = Its>) {
        for claim in claims {
            self.closes(claim);
        }
    }
    fn connects(&mut self, ours: Ours, nr: u16) -> Option<u32> {
        let listener = self.net.who_listens(self.at, (ours, port(nr)));
        let nr = listener.map(|listener| listener.0);
        self.drains();
        nr
    }
}

#[test]
fn which_addresses_are_ours() {
    let ip = |ip: &str| ip.parse::<IpAddr>().expect("an address");
    for its in ["127.0.0.1", "127.255.255.255", "::1"] {
        assert_eq!(Ours::new(ip(its)).map(Ours::ip), Ok(ip(its)), "{its}");
        assert_eq!(Ours::reached_by(ip(its)), Ours::new(ip(its)), "{its}")
    }
    for other in ["10.0.0.1", "128.0.0.1", "fe80::1", "::ffff:127.0.0.1"] {
        assert_eq!(Ours::new(ip(other)), Err(NotOurs), "{other}");
        assert_eq!(Ours::reached_by(ip(other)), Err(NotOurs), "{other}");
        let host = Host::new(ip(other), Takes::BothFamilies);
        assert_eq!(host, Err(NotOurs), "{other}")
    }
    for (all, one) in [("0.0.0.0", "127.0.0.1"), ("::", "::1")] {
        assert_eq!(
            Ours::new(ip(all)),
            Err(NotOurs),
            "no connection is at {all}"
        );
        let reached = Ours::reached_by(ip(all));
        assert_eq!(reached.map(Ours::ip), Ok(ip(one)), "a connect to {all}")
    }
    for host in hosts() {
        let takes = match host {
            Host::Everything => Takes::BothFamilies,
            Host::One(_) | Host::All(_) => Takes::ItsFamily,
        };
        assert_eq!(Host::new(host.ip(), takes), Ok(host), "what somebody wrote")
    }
}
#[test]
fn a_range_goes_round() {
    assert_eq!(Port::new(0), None, "0 is no port");
    assert_eq!(PortRange::new(port(8), port(7)), None, "backwards");
    for (range, many) in [
        (range(7, 9), 3),
        (range(7, 7), 1),
        (range(1, 65_535), 65_535),
    ] {
        assert_eq!(range.many(), many, "{range:?}");
        assert_eq!(range.after(range.last()), range.first(), "{range:?}")
    }
    assert_eq!(range(7, 9).after(port(7)), port(8))
}

/// Each address with each rule, beside each address with each rule.
#[test]
fn every_pair_gets_the_same_answer_in_both_orders() {
    once("every_pair_gets_the_same_answer_in_both_orders", |cx| {
        let each = || (hosts().into_iter()).flat_map(|host| rules().map(move |lets| (host, lets)));
        let mut pairs = [0, 0];
        for one in each() {
            for other in each() {
                let [there, back] = [[one, other], [other, one]].map(|[one, other]| {
                    let first = cx.binds(one.0, 80, one.1).expect("nobody is there");
                    let second = cx.binds(other.0, 80, other.1);
                    let is_good = second.is_ok();
                    cx.close(iter::once(first).chain(second));
                    is_good
                });
                assert_eq!(
                    there, back,
                    "who comes first makes a difference: {one:?} and {other:?}"
                );
                assert_eq!(there, both_let(one, other), "{one:?} and {other:?}");
                pairs[usize::from(there)] += 1
            }
        }
        let [refused, good] = pairs;
        println!("{good} pairs are good, and {refused} are not");
        assert!(good > 0 && refused > 0, "both answers come")
    })
}
/// `listen` asks only the others that listen, with what it lets pass then. At one address there is one, whatever both say.
#[test]
fn two_claims_and_one_listener() {
    once("two_claims_and_one_listener", |cx| {
        for one in hosts() {
            for other in hosts() {
                for (its, theirs) in
                    rules().flat_map(|its| rules().map(move |theirs| (its, theirs)))
                {
                    let mut first = cx.binds(one, 80, Lets::EVERYTHING).expect("all may");
                    let mut second = cx.binds(other, 80, Lets::EVERYTHING).expect("all may");
                    // The first is let in, though it lets nobody pass from now on.
                    assert_eq!(cx.listens(&mut first, 1, its), Ok(()), "the first one");
                    let listens = cx.listens(&mut second, 2, theirs);
                    let is_same = meets(one, other) == Some(Meets::SameAddress);
                    assert!(
                        !is_same || listens == Err(Taken),
                        "two listen at one address: {one:?} and {other:?}"
                    );
                    let good = !is_same && both_let((one, its), (other, theirs));
                    assert_eq!(
                        listens.is_ok(),
                        good,
                        "{one:?} {its:?}, {other:?} {theirs:?}"
                    );
                    // After the first has stopped, the other one may.
                    let stopped = first.stops(cx.at).map(|listener| listener.0);
                    assert_eq!(stopped, Some(1), "who has stopped");
                    if listens.is_err() {
                        assert_eq!(cx.listens(&mut second, 2, theirs), Ok(()), "now it may")
                    }
                    assert_eq!(cx.closes(first), None, "it has stopped");
                    assert_eq!(cx.closes(second), Some(2), "who goes with the claim")
                }
            }
        }
    })
}
/// A claim beside one that listens is asked what that one lets pass now, and not what it did before.
#[test]
fn a_listener_has_rules_of_its_own() {
    once("a_listener_has_rules_of_its_own", |cx| {
        let mut claim = cx
            .binds(one(), 80, Lets::EVERYTHING)
            .expect("nobody has it");
        cx.listens(&mut claim, 1, Lets::NOTHING)
            .expect("nobody listens");
        let second = cx.binds(one(), 80, Lets::EVERYTHING).err();
        assert_eq!(second, Some(NoPort::Taken), "a claim beside a listener");
        drop(claim.stops(cx.at));
        let second = cx.binds(one(), 80, Lets::EVERYTHING);
        let second = second.expect("it lets everything pass again");
        cx.close([claim, second])
    })
}
/// Its rules are those that it has now, and not those that it came with.
#[test]
fn a_claim_gets_other_rules() {
    once("a_claim_gets_other_rules", |cx| {
        let mut first = cx.binds(one(), 80, Lets::NOTHING).expect("nobody has it");
        let refused = cx.binds(one(), 80, Lets::EVERYTHING).err();
        assert_eq!(refused, Some(NoPort::Taken), "it lets nothing pass yet");
        first.has_rules(cx.at, Lets::EVERYTHING);
        let second = cx.binds(one(), 80, Lets::EVERYTHING);
        let second = second.expect("it lets everything pass now");
        first.has_rules(cx.at, Lets::NOTHING);
        let refused = cx.binds(one(), 80, Lets::EVERYTHING).err();
        assert_eq!(refused, Some(NoPort::Taken), "it has taken that back");
        cx.closes(second);
        cx.listens(&mut first, 1, Lets::NOTHING)
            .expect("nobody listens");
        first.has_rules(cx.at, Lets::EVERYTHING);
        let refused = cx.binds(one(), 80, Lets::EVERYTHING).err();
        assert_eq!(
            refused,
            Some(NoPort::Taken),
            "it listens, and that has rules of its own"
        );
        drop(first.stops(cx.at));
        let second = cx.binds(one(), 80, Lets::EVERYTHING);
        let second = second.expect("they count once it has stopped");
        cx.close([first, second])
    })
}
#[test]
fn the_very_address_comes_first() {
    once("the_very_address_comes_first", |cx| {
        // Each set of hosts that listen, one of each kind.
        for set in 0..1_u32 << hosts().len() {
            let listen: Vec<_> = (0..)
                .zip(hosts())
                .filter(|(nr, _)| set >> nr & 1 == 1)
                .collect();
            let (mut claims, mut those) = (Vec::new(), Vec::new());
            for (nr, host) in listen {
                let mut claim = cx.binds(host, 80, Lets::EVERYTHING).expect("all may");
                if cx.listens(&mut claim, nr, Lets::EVERYTHING).is_ok() {
                    those.push((nr, host))
                }
                claims.push(claim)
            }
            for ours in ours() {
                let wanted = [Host::One(ours), Host::All(ours.family()), Host::Everything];
                let first = wanted
                    .iter()
                    .find_map(|host| those.iter().find(|(_, its)| its == host));
                let found = cx.connects(ours, 80);
                let first = first.map(|(nr, _)| *nr);
                assert_eq!(
                    found, first,
                    "who gets a connection to {ours:?}, of {those:?}"
                );
                assert_eq!(cx.connects(ours, 81), None, "nobody is at the next port")
            }
            cx.close(claims)
        }
    })
}
/// The server has gone, and one of its connections goes on.
#[test]
fn a_connection_has_its_port() {
    once("a_connection_has_its_port", |cx| {
        let [ours, ..] = ours();
        for all in [one(), host(Ipv4Addr::UNSPECIFIED, Takes::ItsFamily)] {
            let mut server = cx.binds(all, 80, Lets::NOTHING).expect("nobody has it");
            cx.listens(&mut server, 1, Lets::NOTHING)
                .expect("nobody listens");
            let connection = cx.accepts(ours, 80, Lets::NOTHING);
            assert_eq!(connection.end().ip, IpAddr::from(ONE), "where it is");
            assert_eq!(cx.closes(server), Some(1));
            assert_eq!(cx.connects(ours, 80), None, "nobody listens any more");
            let next = cx.binds(all, 80, Lets::EVERYTHING).err();
            assert_eq!(
                next,
                Some(NoPort::Taken),
                "a living connection has lost its port"
            );
            cx.closes(connection);
            let next = cx.binds(all, 80, Lets::NOTHING).expect("it's free now");
            cx.closes(next);
        }
    })
}

/// One claim, as a list has it.
struct Listed {
    claim: Its,
    nr: u16,
    host: Host,
    lets: Lets,
    listens: Option<(u32, Lets)>,
}
impl Listed {
    fn lets_now(&self) -> Lets {
        self.listens.map_or(self.lets, |(_, lets)| lets)
    }
}
/// Whatever happens in whatever order, the table says what somebody says who has a list of all claims and goes through it each time.
#[test]
fn the_numbers_say_what_a_list_would() {
    once("the_numbers_say_what_a_list_would", |cx| {
        let mut random = Rng::new(5840);
        let mut pick = |n: usize| random.range(n);
        let all_rules: Vec<_> = rules().collect();
        let mut list: Vec<Listed> = Vec::new();
        let mut came = [0_u32; 8];
        for step in 0..60_000_u32 {
            let (host, nr) = (hosts()[pick(6)], 80 + pick(3) as u16);
            // Most of them let much pass, or there would never be many.
            let lets = match pick(3) {
                0 => all_rules[pick(8)],
                _ => Lets::EVERYTHING,
            };
            let at_port = |one: &&Listed| one.nr == nr;
            // So that it's empty now and then, and full.
            let goes = if step / 500 % 2 == 0 { 2 } else { 6 };
            let listed = (!list.is_empty()).then(|| pick(list.len()));
            let what = match (pick(5 + goes), listed) {
                (0 | 1, _) | (_, None) => {
                    let good = list
                        .iter()
                        .filter(at_port)
                        .all(|one| both_let((host, lets), (one.host, one.lets_now())));
                    let claim = cx.binds(host, nr, lets);
                    assert_eq!(claim.is_ok(), good, "step {step}: a claim");
                    if let Ok(claim) = claim {
                        let listens = None;
                        list.push(Listed {
                            claim,
                            nr,
                            host,
                            lets,
                            listens,
                        })
                    }
                    usize::from(good)
                }
                (2, Some(n)) if list[n].listens.is_none() => {
                    let its = &list[n];
                    let good = (list.iter().filter(|one| one.nr == its.nr)).all(|one| {
                        one.listens.is_none_or(|(_, theirs)| {
                            meets(its.host, one.host) != Some(Meets::SameAddress)
                                && both_let((its.host, lets), (one.host, theirs))
                        })
                    });
                    let done = cx.listens(&mut list[n].claim, step, lets);
                    assert_eq!(done.is_ok(), good, "step {step}: a listen");
                    if good {
                        list[n].listens = Some((step, lets))
                    }
                    2 + usize::from(good)
                }
                (2, Some(n)) => {
                    let stopped = list[n].claim.stops(cx.at).map(|listener| listener.0);
                    let listened = list[n].listens.take().map(|(nr, _)| nr);
                    assert_eq!(stopped, listened, "step {step}: who stops");
                    4
                }
                (3, _) => {
                    let ours = ours()[pick(3)];
                    let claim = cx.accepts(ours, nr, lets);
                    list.push(Listed {
                        claim,
                        nr,
                        host: Host::One(ours),
                        lets,
                        listens: None,
                    });
                    5
                }
                (4, Some(n)) => {
                    list[n].claim.has_rules(cx.at, lets);
                    list[n].lets = lets;
                    7
                }
                (_, Some(n)) => {
                    let gone = list.swap_remove(n);
                    let listened = gone.listens.map(|(nr, _)| nr);
                    assert_eq!(cx.closes(gone.claim), listened, "step {step}: who goes");
                    6
                }
            };
            came[what] += 1;
            for ours in ours() {
                let order = [Host::One(ours), Host::All(ours.family()), Host::Everything];
                let found = order.iter().find_map(|host| {
                    let its = |one: &&Listed| one.host == *host && one.listens.is_some();
                    list.iter().filter(at_port).find(its)
                });
                let found = found.and_then(|one| one.listens).map(|(nr, _)| nr);
                assert_eq!(cx.connects(ours, nr), found, "step {step}: who is found")
            }
        }
        println!(
            "{came:?}: refused, claimed, no listen, a listen, a stop, accepted, closed, other rules"
        );
        assert!(
            came.iter().all(|n| *n > 100),
            "each of them comes often: {came:?}"
        );
        cx.close(list.into_iter().map(|one| one.claim))
    })
}

/// Every port that there is has somebody, but for one.
#[test]
fn the_last_free_port_is_found() {
    alone("the_last_free_port_is_found", || {
        run(1 << 30, |cx| {
            let all = range(1, 65_535);
            let mut claims: Vec<_> = (0..all.many())
                .map(|_| cx.searches(all).expect("there is one for each"))
                .collect();
            claims.sort_by_key(|claim| claim.end().port);
            let ports = claims.iter().map(|claim| claim.end().port.nr());
            assert!(ports.eq(1..=65_535), "each port has one");
            for nr in [30_000, 1, 65_535, 2, 29_999] {
                let place = usize::from(nr) - 1;
                // The search that comes now begins right behind the free one, and goes all the way round.
                let goes = claims.swap_remove(place);
                cx.closes(goes);
                let found = cx.searches(all);
                let found =
                    found.unwrap_or_else(|_| panic!("one port is free, and nobody finds it: {nr}"));
                assert_eq!(found.end().port.nr(), nr, "the free one");
                cx.closes(found);
                let found = cx.searches(all);
                let found =
                    found.unwrap_or_else(|_| panic!("one port is free, and nobody finds it: {nr}"));
                claims.push(found);
                let last = claims.len() - 1;
                claims.swap(place, last);
                let more = cx.claims(one(), Which::AnyOf(all), Lets::EVERYTHING).err();
                assert_eq!(more, Some(NoPort::NoneLeft), "one more")
            }
            // In a range of its own, a search finds only what is free there.
            let (few, goes) = (range(100, 102), claims.swap_remove(100));
            assert_eq!(goes.end().port.nr(), 101);
            cx.closes(goes);
            let none = cx.searches(range(102, 65_535)).err();
            assert_eq!(
                none,
                Some(NoPort::NoneLeft),
                "the free one isn't in this range"
            );
            claims.push(cx.searches(few).expect("101 is free"));
            cx.close(claims)
        })
    })
}
/// The ports come one after the other, and then from the beginning. So one that has just closed isn't the next one.
#[test]
fn a_search_goes_on_from_the_last_one() {
    once("a_search_goes_on_from_the_last_one", |cx| {
        let found = [(); 7].map(|()| {
            let claim = cx.searches(range(7, 9)).expect("all are free");
            let nr = claim.end().port.nr();
            cx.closes(claim);
            nr
        });
        assert_eq!(found, [7, 8, 9, 7, 8, 9, 7])
    })
}

/// A map of so many levels has more entries than there are addresses of ours: 2^24, and never more than 1.44 times the logarithm.
const HIGHEST: u64 = 35;
/// And no map with ten thousand entries has fewer than this.
const AT_LEAST: u64 = 14;
const MANY: u32 = 10_000;
/// The longest hold of what somebody does, and what it would be with the highest maps that there can be.
fn short<R>(cx: &mut Cx, what: &str, does: impl FnOnce(&mut Cx) -> R) -> R {
    let (done, steps) = OneEach::longest_hold(|| does(cx));
    let at_most = (steps * HIGHEST).div_ceil(AT_LEAST);
    println!("{what:45} {steps:5} steps, and never more than {at_most:5}");
    assert!(
        at_most <= STEPS_IN_ONE_HOLD.into(),
        "too many steps in one hold: {what}, {at_most}"
    );
    done
}
/// Each port is taken, and one of them at ten thousand addresses.
#[test]
fn each_hold_is_short() {
    alone("each_hold_is_short", || {
        run(1 << 30, |cx| {
            let all = range(1, 65_535);
            let mut claims: Vec<_> = (0..all.many())
                .map(|_| cx.searches(all).expect("there is one for each"))
                .collect();
            let none = short(cx, "a search finds nothing", |cx| cx.searches(all).err());
            assert_eq!(none, Some(NoPort::NoneLeft));
            short(cx, "a search goes round and finds the last one", |cx| {
                // The next search begins behind it.
                let goes = claims.pop().expect("there are many");
                let free = goes.end();
                cx.closes(goes);
                let found = cx.searches(all).expect("one is free");
                assert_eq!(found.end(), free, "the only free one");
                claims.push(found)
            });
            short(cx, "the other addresses of a port", |cx| {
                for nr in 1..=MANY {
                    let (high, low) = ((nr >> 8) as u8, nr as u8);
                    let its = host([127, 1, high, low], Takes::ItsFamily);
                    claims.push(cx.binds(its, 80, Lets::NOTHING).expect("nobody has it"))
                }
            });
            let everything = host(Ipv4Addr::UNSPECIFIED, Takes::ItsFamily);
            let none = short(cx, "a claim is refused", |cx| {
                cx.binds(everything, 80, Lets::EVERYTHING).err()
            });
            assert_eq!(none, Some(NoPort::Taken));
            let mut last = claims.pop().expect("there are many");
            let [ours, ..] = ours();
            short(cx, "a listen and a stop", |cx| {
                for n in 0..2 {
                    let done = cx.listens(&mut last, n, Lets::NOTHING);
                    done.expect("nobody else is there");
                    assert!(last.stops(cx.at).is_some())
                }
            });
            short(cx, "an accepted connection", |cx| {
                claims.push(cx.accepts(ours, 80, Lets::NOTHING))
            });
            short(cx, "a connect looks", |cx| cx.connects(ours, 80));
            claims.push(last);
            short(cx, "all claims go", |cx| cx.close(claims))
        })
    })
}
/// A server with ten thousand connections: each step costs what it did with one.
#[test]
fn many_claims_cost_what_one_does() {
    once("many_claims_cost_what_one_does", |cx| {
        let [ours, ..] = ours();
        let steps = |cx: &mut Cx| {
            let ((), steps) = OneEach::steps_of(|| {
                let none = cx.binds(one(), 80, Lets::NOTHING).err();
                assert_eq!(none, Some(NoPort::Taken));
                let more = cx.accepts(ours, 80, Lets::NOTHING);
                cx.closes(more);
            });
            steps
        };
        let mut claims = vec![cx.accepts(ours, 80, Lets::NOTHING)];
        let with_one = steps(cx);
        claims.extend((1..MANY).map(|_| cx.accepts(ours, 80, Lets::NOTHING)));
        let with_many = steps(cx);
        println!("{with_one} steps with one claim, and {with_many} with {MANY}");
        assert_eq!(with_one, with_many, "steps with one claim and with many");
        cx.close(claims)
    })
}

#[test]
fn nothing_is_left_behind() {
    once("nothing_is_left_behind", |cx| {
        let [ours, ..] = ours();
        let rounds = |cx: &mut Cx| {
            for nr in 0..1_000 {
                let server = cx.searches(range(7, 7));
                let mut server =
                    server.unwrap_or_else(|_| panic!("a port that nobody has is taken"));
                cx.listens(&mut server, nr, Lets::NOTHING)
                    .expect("nobody listens");
                let client = cx.searches(range(8, 9)).expect("one is free");
                let connection = cx.accepts(ours, 7, Lets::NOTHING);
                let refused = cx.binds(one(), 7, Lets::EVERYTHING).err();
                assert_eq!(refused, Some(NoPort::Taken));
                assert_eq!(cx.closes(server), Some(nr));
                cx.close([connection, client])
            }
            (out(), cx.tally.held())
        };
        let after_1000 = rounds(cx);
        let after_2000 = rounds(cx);
        assert_eq!(after_1000, after_2000, "what is in use, and what counts")
    })
}
/// The room of each claim counts for the container of whoever has it.
#[test]
fn each_claim_counts_for_its_container() {
    once("each_claim_counts_for_its_container", |cx| {
        let [ours, ..] = ours();
        let claims: Vec<_> = (0..MANY)
            .map(|_| cx.accepts(ours, 80, Lets::NOTHING))
            .collect();
        let bytes = MANY as usize * Room::<Ref<Listener>, Fake>::LEN;
        let held = cx.tally.held();
        assert_eq!(
            held,
            Pages(bytes.div_ceil(4096)),
            "what {MANY} claims count"
        );
        cx.close(claims);
        assert_eq!(cx.tally.held(), Pages(0), "what counts after them")
    })
}
/// Memory may be missing at each place where a claim wants some. Then nobody has the port, and nothing counts.
#[test]
fn a_claim_may_find_no_memory() {
    once("a_claim_may_find_no_memory", |cx| {
        let (mut claims, mut refusals) = (Vec::new(), 0);
        // So many that the heap has no spare piece now and then, and has to ask.
        for nr in 1..=200 {
            for n in 0.. {
                let before = (out()[1], cx.tally.held());
                let (room, refused) =
                    Refuse::From(n).during(|| Room::new(cx.at, &cx.purse).map_err(drop));
                let Ok(room) = room else {
                    assert!(refused, "why else?");
                    cx.drains();
                    let after = (out()[1], cx.tally.held());
                    assert_eq!(after, before, "port {nr}, place {n}: what stayed behind");
                    refusals += 1;
                    continue;
                };
                let wants = Wants {
                    host: one(),
                    which: Which::This(port(nr)),
                    lets: Lets::NOTHING,
                };
                // From here on nobody asks for any.
                let (claim, refused) =
                    Refuse::From(0).during(|| Network::claims(&cx.net, cx.at, wants, room));
                assert!(!refused, "a claim has its room, and asks for more");
                claims.push(claim.expect("nobody has it"));
                break;
            }
        }
        println!("{refusals} times there was no memory");
        assert!(refusals > 1, "nobody was refused");
        let ((), refused) = Refuse::From(0).during(|| cx.close(claims));
        assert!(!refused, "a close asks for memory")
    })
}
/// It would keep its port for ever. So the kernel stops as the network goes.
#[test]
fn a_claim_that_nobody_closes() {
    stops(
        "a_claim_that_nobody_closes",
        "a network has gone, and somebody has a port there",
        || run(64 << 20, |cx| drop(cx.binds(one(), 80, Lets::NOTHING))),
    )
}
