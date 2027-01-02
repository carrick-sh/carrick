//! Listeners on the fake CPU: toy programs that connect and accept, a listener that ends with many clients, and memory that runs out.
use super::*;
use carrick_ladder::alone::stops;
use carrick_net::{
    AClose, Accepted, Began, Direction, End as Place, Face, Faces, Host, IfFull, ItsClaim, Lets,
    Listeners, Listening, Most, Net, Network, No, Ours, Pass, Phase, Port, Ready, Room, Stands,
    Wants, Which, connects,
};

static FACES: LazyLock<Faces<Fake>> = LazyLock::new(Faces::default);
static LISTENERS: LazyLock<Listeners<Fake>> = LazyLock::new(Listeners::default);
static NETWORKS: Pool<Net<Fake>> = Pool::new::<Fake>();
pub(super) type Its = Ref<Net<Fake>>;
pub(super) type Server = Ref<Listening<Fake>>;

pub(super) fn to() -> (Ours, Port) {
    let ours = Ours::new([127, 0, 0, 1].into());
    (ours.expect("it's ours"), Port::new(80).expect("a port"))
}
/// Whoever comes says its number with the port that it comes from.
pub(super) fn from(nr: u16) -> Place {
    Place {
        ip: to().0.ip(),
        port: Port::new(nr).expect("a port"),
    }
}
pub(super) fn most(most: u32) -> Most {
    Most::new(most).expect("at least one")
}
/// Its first container has the clients, and the second one the servers.
impl Program<'_, '_> {
    pub(super) fn network(&mut self) -> Its {
        Ref::new(self.at, &NETWORKS, Network::default()).expect("there is memory")
    }
    pub(super) fn face(&mut self) -> Face<Fake> {
        FACES.new_one(self.at).expect("there is memory")
    }
    fn claims(&mut self, net: &Its) -> Option<ItsClaim<Fake>> {
        let room = Room::new(self.at, &self.purses[1]).ok()?;
        let wants = Wants {
            host: Host::One(to().0),
            which: Which::This(to().1),
            lets: Lets {
                same_address: Pass::Refused,
                ..Lets::EVERYTHING
            },
        };
        Some(Network::claims(net, self.at, wants, room).unwrap_or_else(|_| panic!("it's free")))
    }
    pub(super) fn tries_to_listen(
        &mut self,
        net: &Its,
        face: &Face<Fake>,
        many: u32,
    ) -> Option<Server> {
        let claim = self.claims(net)?;
        let by = By {
            bytes: &self.tallies[1],
            itself: &self.purses[1],
        };
        let new = LISTENERS.new_one(self.at, face, most(many), by);
        let Ok(new) = new else {
            drop(claim.closes(self.at));
            self.goes_back();
            return None;
        };
        let listens = new.listens(self.at, (claim, Lets::EVERYTHING));
        assert!(
            matches!(listens, Ok(Began::Listens)),
            "nobody else listens there"
        );
        Some(new)
    }
    pub(super) fn listens(&mut self, net: &Its, many: u32) -> Server {
        let face = self.face();
        let new = self.tries_to_listen(net, &face, many);
        new.expect("there is memory")
    }
    pub(super) fn tries_to_reach(
        &mut self,
        net: &Its,
        face: &Face<Fake>,
        nr: u16,
        if_full: IfFull,
    ) -> Result<Stands<Fake>, No> {
        let stands = self.tries_and_stays(net, face, nr, if_full);
        self.goes_back();
        stands
    }
    /// The same, and its call isn't over yet. So whatever it has let go of is still there.
    fn tries_and_stays(
        &mut self,
        net: &Its,
        face: &Face<Fake>,
        nr: u16,
        if_full: IfFull,
    ) -> Result<Stands<Fake>, No> {
        let (tally, purse) = (self.tallies[0].clone(), self.purses[0].clone());
        let way = (from(nr), to());
        connects(net, self.at, face, way, if_full, |at, connect, its| {
            let by = By {
                bytes: &tally,
                itself: &purse,
            };
            let ends = WAYS.connects(at, connect, Pages(4), [by, its])?;
            Ready::new(at, ends, &purse)
        })
    }
    /// The other end has gone already.
    fn lone_end(&mut self) -> End {
        let by = |which: usize| By {
            bytes: &self.tallies[which],
            itself: &self.purses[which],
        };
        let ends = WAYS.pair(self.at, Pages(4), [by(0), by(1)], AClose::EndsWhatItSends);
        let [one, other] = ends.expect("there is memory");
        self.lets_go(other);
        one
    }
    /// It sleeps until it's in.
    fn reaches(&mut self, net: &Its, nr: u16) -> End {
        let face = self.face();
        let stands = self.tries_to_reach(net, &face, nr, IfFull::ToTheDoor);
        let stands = stands.expect("somebody listens");
        let shows = stands.waits(self.at, self.me, FOREVER);
        assert_eq!(
            shows.expect("nobody is killed").map(|shows| shows.phase),
            Some(Phase::Connected)
        );
        stands.end()
    }
    fn accepts(&mut self, server: &Server) -> Accepted<Fake> {
        let it = server.accepts(self.at, self.me, FOREVER);
        self.goes_back();
        it.expect("somebody comes")
    }
    pub(super) fn lets_all_go(&mut self, all: impl Sized) {
        drop(all);
        self.goes_back()
    }
}

/// Three programs connect to a server so often. There is room for one, so they wait at its door. Each says its number, and hears the answer to just that.
#[test]
fn each_client_gets_its_own_answer() {
    const ROUNDS: u16 = 200;
    static BEGINS: Barrier = Barrier::new();
    static HERE: Mutex<Option<(Its, Server)>> = Mutex::new(None);
    on("listeners::each_client_gets_its_own_answer", 4, |program| {
        if program.cpu == 0 {
            let net = program.network();
            let server = program.listens(&net, 1);
            *HERE.lock().unwrap() = Some((net, server))
        }
        meet(&BEGINS, 4);
        let (net, server) = HERE.lock().unwrap().clone().expect("a server");
        meet(&BEGINS, 4);
        if program.cpu == 0 {
            drop(HERE.lock().unwrap().take());
            let mut came = vec![];
            for _ in 0..3 * ROUNDS {
                let Accepted { end, who } = program.accepts(&server);
                assert_eq!((who.to.ip, who.to.port), (to().0.ip(), to().1));
                let its = program.reads(&end, 5, Waits::Forever);
                let its = String::from_utf8(its.expect("its number")).expect("digits");
                let nr = its.parse().expect("a number");
                assert_eq!(who.from, from(nr), "who has come");
                program.writes(&end, format!("{its}!").as_bytes());
                came.push(nr);
                program.lets_go(end)
            }
            came.sort_unstable();
            let all: Vec<u16> = (1..=3 * ROUNDS).collect();
            assert_eq!(came, all, "each of them once");
            let next = server.accepts_at_once(program.at).expect("it listens");
            assert!(next.is_err(), "nobody else came")
        } else {
            for round in 0..ROUNDS {
                let nr = round * 3 + program.cpu as u16;
                let end = program.reaches(&net, nr);
                let its = format!("{nr:05}");
                program.writes(&end, its.as_bytes());
                let answer = program.reads(&end, 6, Waits::Forever);
                let answer = answer.expect("an answer");
                assert_eq!(answer, format!("{its}!").as_bytes());
                program.lets_go(end)
            }
        }
        program.lets_all_go((net, server))
    })
}
/// So many clients, some in the queue and the others at the door, as the last handle goes. That does as much at once as with a few of them, and the others
/// hear of it before the call is over.
#[test]
fn a_listener_with_many_clients_ends_in_portions() {
    let name = "listeners::a_listener_with_many_clients_ends_in_portions";
    on(name, 1, |program| {
        let mut ends = |many: u16| {
            let net = program.network();
            let server = program.listens(&net, 100);
            let all: Vec<_> = (1..=many)
                .map(|nr| {
                    let face = program.face();
                    let stands = program.tries_to_reach(&net, &face, nr, IfFull::ToTheDoor);
                    (face, stands.expect("it listens"))
                })
                .collect();
            let ((), at_once) = Fake::holds_of(|| {
                drop(server);
                own_errands(&mut program.at.lend())
            });
            let heard = |program: &mut Program| {
                all.iter()
                    .filter(|(face, _)| {
                        let shows = face.looks(program.at);
                        shows.phase == Phase::Refused || shows.comes != Direction::Open
                    })
                    .count()
            };
            let first = heard(program);
            program.goes_back();
            assert_eq!(heard(program), usize::from(many), "each of them hears");
            let refused =
                |(face, _): &&(Face<Fake>, _)| face.looks(program.at).phase == Phase::Refused;
            assert_eq!(
                all.iter().filter(refused).count(),
                usize::from(many) - 100,
                "those at the door"
            );
            program.lets_all_go((all, net));
            assert_eq!(program.counts(), [0, 0], "after all of them");
            (at_once, first)
        };
        let few = ends(200);
        let many = ends(4_096);
        println!("holds at once, and clients who hear then: {few:?} and {many:?}");
        assert_eq!(few, many, "what it does at once, with few and with many");
        assert!(many.1 < 100, "many hear at once: {}", many.1)
    })
}
/// Memory may be missing at each place. Then a socket is as good as new, nobody has come, and nothing counts.
#[test]
fn a_listen_and_a_connect_may_find_no_memory() {
    let name = "listeners::a_listen_and_a_connect_may_find_no_memory";
    on(name, 1, |program| {
        let mut refusals = [0, 0];
        // So many that each piece has to come from a new frame now and then.
        let mut all = vec![];
        for nr in 1..=100 {
            let (net, face) = (program.network(), program.face());
            let server = loop_until(program, &mut refusals[0], |program| {
                let server = program.tries_to_listen(&net, &face, 1);
                if server.is_none() {
                    assert_eq!(face.looks(program.at).phase, Phase::New, "a listen")
                }
                server
            });
            let face = program.face();
            let is_new = face.looks(program.at);
            let stands = loop_until(program, &mut refusals[1], |program| {
                match program.tries_to_reach(&net, &face, nr, IfFull::SaysSo) {
                    Ok(stands) => Some(stands),
                    Err(No::OutOfMemory(_)) => {
                        let shows = face.looks(program.at);
                        let now = (shows.phase, shows.room, shows.comes, shows.goes);
                        let new = (is_new.phase, is_new.room, is_new.comes, is_new.goes);
                        assert_eq!(now, new, "a connect that found no memory");
                        None
                    }
                    Err(why) => panic!("{why:?}"),
                }
            });
            assert_eq!(face.looks(program.at).phase, Phase::Connected);
            all.push((net, server, stands))
        }
        println!("no memory for a listen and for a connect: {refusals:?} times");
        assert!(refusals.iter().all(|it| *it > 1), "{refusals:?}");
        let ((), refused) = Refuse::From(0).during(|| program.lets_all_go(all));
        assert!(!refused, "a close asks for memory")
    })
}
/// A connect finds no memory, and before its call is over its socket connects again. What the first one has made by then goes only now, and the new
/// connection hears nothing of it.
#[test]
fn a_connect_that_found_no_memory_is_silent() {
    let name = "listeners::a_connect_that_found_no_memory_is_silent";
    on(name, 1, |program| {
        let (mut refusals, mut lone) = (0, vec![]);
        let (mut all, mut servers) = (vec![], vec![]);
        for nr in 1..=100 {
            let net = program.network();
            let server = program.listens(&net, 1);
            if nr % 10 == 0 {
                // Ends are made two at a time. With one more that stays, a new frame is now and then needed for the second one of two.
                lone.push(program.lone_end())
            }
            for n in 0.. {
                let face = program.face();
                let tries = |program: &mut Program| {
                    program.tries_and_stays(&net, &face, nr, IfFull::SaysSo)
                };
                let (first, refused) = Refuse::From(n).during(|| tries(program));
                let stands = match first {
                    Ok(stands) => stands,
                    Err(No::OutOfMemory(_)) => tries(program).expect("there is memory now"),
                    Err(why) => panic!("{why:?}"),
                };
                program.goes_back();
                let Accepted { end, .. } = program.accepts(&server);
                program.writes(&end, b"x");
                let shows = end.looks(program.at);
                assert_eq!(
                    (shows.comes, shows.goes),
                    (Direction::Open, Direction::Open),
                    "an older connect has ended this one, place {n}"
                );
                all.push((end, stands.end()));
                if !refused {
                    break;
                }
                refusals += 1
            }
            servers.push((net, server))
        }
        println!("no memory for a connect: {refusals} times");
        assert!(refusals > 1, "{refusals}");
        program.lets_all_go((all, servers, lone))
    })
}
/// A socket's first connect comes to nothing, and both its ends are still somewhere: whoever lets go of one may have looked before that, and speak only
/// now. Meanwhile the socket has connected anew. So the old ends do there all that an end can say to a face, and the new connection hears nothing of it.
#[test]
fn the_ends_of_an_older_connect_are_silent() {
    let name = "listeners::the_ends_of_an_older_connect_are_silent";
    on(name, 1, |program| {
        let net = program.network();
        let server = program.listens(&net, 1);
        let face = program.face();
        let (tally, purse) = (program.tallies[0].clone(), program.purses[0].clone());
        let mut old = None;
        let first = connects(
            &net,
            program.at,
            &face,
            (from(1), to()),
            IfFull::SaysSo,
            |at, connect, its| {
                let by = By {
                    bytes: &tally,
                    itself: &purse,
                };
                old = Some(WAYS.connects(at, connect, Pages(4), [by, its])?);
                Err(TakeError::NoMemory)
            },
        );
        assert!(matches!(first, Err(No::OutOfMemory(_))), "it comes nowhere");
        let [client, its] = old.expect("somebody listens");
        let stands = program.tries_to_reach(&net, &face, 2, IfFull::SaysSo);
        let new = stands.expect("there is room").end();
        let Accepted { end, .. } = program.accepts(&server);
        let is_new = face.looks(program.at);
        let silent = |program: &mut Program, what: &str| {
            assert_eq!(
                face.looks(program.at),
                is_new,
                "an older connect speaks at the face of this one: {what}"
            )
        };
        program.writes(&its, b"old");
        silent(program, "bytes");
        // Its own connection is over, and the socket has another one. So nothing goes there any more.
        let Moved { bytes, why } = program.sends(&client, 3, Waits::Forever);
        assert!(bytes == 0 && matches!(why, Why::Broken), "{bytes}: {why:?}");
        silent(program, "a write");
        client.ends_reading(program.at);
        silent(program, "its own reading ends");
        client.ends_waits(&mut program.at.lend());
        silent(program, "its waits end");
        client.breaks_off_when_it_goes(&mut program.at.lend());
        silent(program, "it will break off");
        program.ends_sending(&its);
        silent(program, "an end");
        program.ends_sending(&client);
        silent(program, "its own end");
        program.lets_go(client);
        silent(program, "nobody has it any more");
        its.breaks_off_when_it_goes(&mut program.at.lend());
        program.lets_go(its);
        silent(program, "a break");
        program.writes(&end, b"new");
        let read = program.reads(&new, 3, Waits::Never);
        assert_eq!(read.expect("3 bytes"), b"new");
        program.lets_all_go((new, end, server, net, face))
    })
}
/// A listener counts for whoever listens, and a place in its queue for whoever connects.
#[test]
fn a_listener_and_a_place_count_for_their_containers() {
    let name = "listeners::a_listener_and_a_place_count_for_their_containers";
    on(name, 1, |program| {
        let face = program.face();
        let servers = || By {
            bytes: &program.tallies[1],
            itself: &program.purses[1],
        };
        let listener = LISTENERS.new_one(program.at, &face, most(1), servers());
        let listener = listener.expect("there is memory");
        assert_eq!(program.counts(), [0, 1], "a listener counts");
        // Both ends are the server's here, so only the place counts for the client.
        let life = face.next_life(program.at);
        let ends = WAYS.connects(program.at, &life, Pages(4), [servers(), servers()]);
        let ends = ends.expect("there is memory");
        let ready = Ready::new(program.at, ends, &program.purses[0]);
        let ready = ready.unwrap_or_else(|_| panic!("there is memory"));
        assert_eq!(program.counts(), [1, 1], "a place counts");
        ready.goes(program.at);
        program.lets_all_go((listener, life, face));
        assert_eq!(program.counts(), [0, 0], "after both")
    })
}
/// Each listens once. Otherwise its port would lead to a listener that is over, and a connect would look there again and again.
#[test]
fn a_listener_that_is_over_listens_no_more() {
    let name = "listeners::a_listener_that_is_over_listens_no_more";
    stops(name, "a listener that is over listens again", || {
        on(name, 1, |program| {
            let net = program.network();
            let server = program.listens(&net, 1);
            let claim = server.stops(program.at).expect("nobody else ends it");
            let again = server.listens(program.at, (claim, Lets::EVERYTHING));
            println!("it listens again: {}", again.is_ok())
        })
    })
}
/// A stop and then a close, and its `listen` hasn't come so far yet. So that one closes it, and the port is free.
#[test]
fn a_close_after_a_stop_before_the_listen() {
    let name = "listeners::a_close_after_a_stop_before_the_listen";
    closes_before_the_listen(name, |at, server| {
        assert!(server.stops(at).is_none(), "it has no claim yet");
        server.ends_waits(&mut at.lend())
    })
}
/// The other way round it's closed too.
#[test]
fn a_stop_after_a_close_before_the_listen() {
    let name = "listeners::a_stop_after_a_close_before_the_listen";
    closes_before_the_listen(name, |at, server| {
        server.ends_waits(&mut at.lend());
        assert!(server.stops(at).is_none(), "it has no claim yet")
    })
}
fn closes_before_the_listen(name: &str, both: impl Fn(&mut At<'_, Top>, &Server) + Sync) {
    on(name, 1, |program| {
        let net = program.network();
        let face = program.face();
        let claim = program.claims(&net).expect("there is memory");
        let by = By {
            bytes: &program.tallies[1],
            itself: &program.purses[1],
        };
        let server = LISTENERS.new_one(program.at, &face, most(1), by);
        let server = server.expect("there is memory");
        both(program.at, &server);
        let began = server.listens(program.at, (claim, Lets::EVERYTHING));
        assert!(
            matches!(began, Ok(Began::Closed)),
            "somebody has closed it, and it only stops"
        );
        // It panics if somebody has the port.
        let claim = program.claims(&net).expect("there is memory");
        drop(claim.closes(program.at));
        program.lets_all_go((server, face, net))
    })
}
/// One is in the queue, which is full, and one stands at the door. An accept takes the first, and the face says that somebody is there: the other one.
#[test]
fn whoever_is_let_in_shows() {
    let name = "listeners::whoever_is_let_in_shows";
    on(name, 1, |program| {
        let net = program.network();
        let face = program.face();
        let server = program.tries_to_listen(&net, &face, 1);
        let server = server.expect("there is memory");
        let clients = [1, 2].map(|nr| {
            let face = program.face();
            let stands = program.tries_to_reach(&net, &face, nr, IfFull::ToTheDoor);
            (face, stands.expect("somebody listens"))
        });
        let first = program.accepts(&server);
        let shows = face.looks(program.at);
        assert_eq!(
            shows.bytes,
            There::Something,
            "the one from the door is there now"
        );
        let second = program.accepts(&server);
        assert_eq!(face.looks(program.at).bytes, There::Nothing, "after both");
        program.lets_all_go((first, second, clients, server, face, net))
    })
}
/// With no memory at the first place, then at the second, and so on.
fn loop_until<T>(
    program: &mut Program,
    refusals: &mut u32,
    mut does: impl FnMut(&mut Program) -> Option<T>,
) -> T {
    for n in 0.. {
        let before = (out()[1], program.counts());
        let (it, refused) = Refuse::From(n).during(|| does(program));
        if let Some(it) = it {
            return it;
        }
        assert!(refused, "why else?");
        program.goes_back();
        let after = (out()[1], program.counts());
        assert_eq!(after, before, "place {n}: what stayed behind");
        *refusals += 1
    }
    unreachable!("there is memory in the end")
}
#[test]
fn nothing_is_left_behind_after_many_listeners() {
    let name = "listeners::nothing_is_left_behind_after_many_listeners";
    on(name, 1, |program| {
        let net = program.network();
        let rounds = |program: &mut Program| {
            for nr in 0..1_000 {
                let server = program.listens(&net, 2);
                // One is accepted, one is in the queue, and one at the door. Now and then that one gives up.
                let [one, other, last] = [1, 2, 3].map(|nr| {
                    let face = program.face();
                    let stands = program.tries_to_reach(&net, &face, nr, IfFull::ToTheDoor);
                    stands.expect("it listens")
                });
                if nr % 2 == 0 {
                    last.gives_up(&mut program.at.lend());
                } else {
                    drop(last)
                }
                let Accepted { end, .. } = program.accepts(&server);
                let one = one.end();
                program.writes(&one, b"x");
                program.lets_go(end);
                if nr % 3 == 0 {
                    let claim = server.stops(program.at).expect("nobody else ends it");
                    drop(claim.closes(program.at))
                }
                program.lets_all_go((server, one, other))
            }
            (out(), program.counts())
        };
        let after_1000 = rounds(program);
        let after_2000 = rounds(program);
        assert_eq!(after_1000, after_2000, "what is in use, and what counts");
        program.lets_all_go(net)
    })
}
