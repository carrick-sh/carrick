//! Sockets for datagrams on the fake CPU: toy programs that send and read, who gets a message, what is lost, what counts for whom, and memory that runs
//! out. Where several CPUs meet there, `tests/model` of `carrick-net` tries the orders.
use super::*;
use carrick_kernel::{Board, parts::Portions};
use carrick_ladder::one_each::OneEach;
use carrick_mem::{AccessError, NotTaken, STEPS_IN_ONE_HOLD, Vacant};
use carrick_net::{
    CantBind, Family, Hears, Holds, Host, Inbox, ItsInbox, Lets, MailRoom, Mailbox, Mailboxes,
    Message, NoMail, NoPort, Ours, Pass, Port, Ports, Post, Reads, Sent, Shows, Spot, Stamp, Talks,
    TooMuch, Wants, Which, Words,
};

static MAILBOXES: LazyLock<Mailboxes<Fake>> = LazyLock::new(Mailboxes::default);
static POSTS: Pool<Post<Fake>> = Pool::new::<Fake>();
type Socket = Ref<Mailbox<Fake>>;
type Got = Ref<Message<Fake>>;

/// What Linux has, if nobody says anything else.
const ROOM: Holds = Holds(212_992);
/// The longest one over IPv4.
const LONGEST: usize = 65_507;
fn ours(last: u8) -> Ours {
    Ours::new([127, 0, 0, last].into()).expect("it's ours")
}
fn spot(last: u8, nr: u16) -> Spot {
    Spot {
        ours: ours(last),
        port: Port::new(nr).expect("a port"),
    }
}
/// Where everybody sends, if nothing else is said, and from where.
fn there() -> Spot {
    spot(1, 80)
}
fn here() -> Spot {
    spot(1, 7)
}
fn this() -> Host {
    Host::One(ours(1))
}
fn to(with: Spot) -> Option<Talks> {
    let by = ours(1);
    Some(Talks { by, with })
}
/// A network, and what each of the two containers has sent.
struct Net {
    post: Ref<Post<Fake>>,
    sent: [Ref<Purse<Fake>>; 2],
}
/// Why nobody has a message.
#[derive(Debug)]
enum No {
    TooMuch,
    Words(NotTaken),
    Memory,
}
/// Its first container sends, and the second one has the sockets.
impl Program<'_, '_> {
    fn net(&mut self) -> Net {
        let sent = [0, 1].map(|nth| {
            let purse = Purse::new(self.tallies[nth].clone());
            Ref::new(self.at, &PURSES, purse).expect("there is memory")
        });
        let post = Ref::new(self.at, &POSTS, Ports::default()).expect("there is memory");
        Net { post, sent }
    }
    fn mailbox(&mut self, holds: Holds) -> Socket {
        let new = MAILBOXES.new_one(self.at, holds, &self.purses[1]);
        new.expect("there is memory")
    }
    fn binds(
        &mut self,
        net: &Net,
        its: &Socket,
        (host, lets): (Host, Lets),
    ) -> Result<(), CantBind> {
        let room = MailRoom::<ItsInbox<Fake>, Fake>::new(self.at, &self.purses[1]);
        let which = Which::This(there().port);
        let wants = Wants { host, which, lets };
        let end = its.binds(self.at, &net.post, wants, room.expect("there is memory"));
        self.goes_back();
        end.map(|end| assert_eq!((end.ip, end.port), (host.ip(), there().port)))
    }
    /// A socket at an address that others may have too.
    fn bound(&mut self, net: &Net, host: Host) -> Socket {
        let its = self.mailbox(ROOM);
        let done = self.binds(net, &its, (host, Lets::EVERYTHING));
        done.expect("they share it");
        its
    }
    /// The first bytes of its memory, in two pieces.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test says itself where its bytes are"
    )]
    fn words(&mut self, len: usize) -> Result<Words<Fake>, NotTaken> {
        let first = len / 3;
        let pieces = [(0, first), (first, len - first)];
        let start = self.start;
        let pieces = pieces.map(|(at, len)| UserRange::new(start + at as u64, len).unwrap());
        Words::copied(self.at, self.me, self.space, pieces.into_iter(), len)
    }
    fn tries(
        &mut self,
        net: &Net,
        its: &Socket,
        (from, to): (Spot, Spot),
        len: usize,
    ) -> Result<Sent, No> {
        let stamp = Stamp::new(&net.sent[0], len).map_err(|TooMuch| No::TooMuch)?;
        let words = self.words(len).map_err(No::Words)?;
        let letter = MAILBOXES.letter(self.at, from, words, stamp);
        let letter = letter.map_err(|_| No::Memory)?;
        let sent = its.sends(self.at, &net.post, letter, to);
        self.goes_back();
        Ok(sent)
    }
    /// An empty one.
    fn sends_one(&mut self, net: &Net, its: &Socket, from: Spot) -> Sent {
        let sent = self.tries(net, its, (from, there()), 0);
        sent.expect("there is memory")
    }
    fn message(&mut self, its: &Socket, reads: Reads) -> Option<Got> {
        let got = its.reads_at_once(self.at, reads);
        self.goes_back();
        got.expect("nothing has gone wrong").ok()
    }
    /// Takes the message and writes it into its memory, and says what is there then.
    fn copies(&mut self, got: &Got, most: usize) -> Vec<u8> {
        let mut to = self.memory(most);
        let copied = got.copies(self.at, self.me, &mut to);
        let mut own = vec![0; copied.expect("its own")];
        let read = self
            .memory(own.len())
            .get(self.at, self.me, &Racy::of(&mut own));
        read.expect("its own");
        own
    }
    fn lets_go_of(&mut self, all: impl Sized) {
        drop(all);
        self.goes_back()
    }
}
/// So many of one kind count as many bytes each, to the last one.
///
/// Bare: whose tally that is, and a count of bytes.
fn each_counts<T>(
    program: &mut Program,
    (whose, what, bytes): (usize, &str, usize),
    makes: impl Fn(&mut Program) -> T,
) {
    const MANY: usize = PAGE;
    let all: Vec<_> = (0..MANY).map(|_| makes(program)).collect();
    // So many count a whole frame for each byte of one.
    let counted = program.counts()[whose];
    assert_eq!(counted, bytes, "{what} counts all that it takes");
    program.lets_go_of(all);
    assert_eq!(program.counts(), [0, 0], "after all of them")
}
/// How many are there. They go.
fn empties(program: &mut Program, its: &Socket) -> usize {
    let mut many = 0;
    while let Some(got) = program.message(its, Reads::Takes) {
        program.lets_go_of(got);
        many += 1
    }
    many
}

/// Each length that is special for pages, and the shortest and the longest one. Whoever peeks has all of it, and so has whoever takes it then.
#[test]
fn a_message_comes_whole() {
    on("datagrams::a_message_comes_whole", 1, |program| {
        let net = program.net();
        let (sender, its) = (program.mailbox(ROOM), program.bound(&net, this()));
        let lengths = [0, 1, 2, PAGE - 1, PAGE, PAGE + 1, 2 * PAGE, LONGEST];
        for len in lengths {
            let bytes: Vec<u8> = (0..len).map(|at| byte(0, at)).collect();
            program.has(bytes.clone());
            let sent = program.tries(&net, &sender, (here(), there()), len);
            assert_eq!(sent.expect("there is memory"), Sent::Went, "{len}");
            program.has(vec![0; len]);
            assert_eq!(its.next_len(program.at), Some(len));
            for reads in [Reads::Peeks, Reads::Takes] {
                let got = program.message(&its, reads).expect("it went");
                assert_eq!((got.len(), got.from()), (len, here()));
                assert!(program.copies(&got, len) == bytes, "{len}, {reads:?}");
                program.lets_go_of(got)
            }
            assert!(program.message(&its, Reads::Takes).is_none(), "one came")
        }
        // A reader with less room gets the first bytes, and learns how many there were.
        program.has(b"a long one".to_vec());
        for _ in 0..2 {
            let sent = program.tries(&net, &sender, (here(), there()), 10);
            assert_eq!(sent.expect("there is memory"), Sent::Went)
        }
        let got = program.message(&its, Reads::Takes).expect("it went");
        assert_eq!(
            (program.copies(&got, 6), got.len()),
            (b"a long".to_vec(), 10)
        );
        program.lets_go_of(got);
        let next = program.message(&its, Reads::Takes).expect("another one");
        assert_eq!(next.len(), 10, "the rest of a message isn't the next one");
        program.lets_go_of((next, sender, its, net))
    })
}
/// Its bytes aren't where the program says, or are too many. Then nothing has gone, and nothing counts.
#[test]
fn a_message_from_nowhere() {
    on("datagrams::a_message_from_nowhere", 1, |program| {
        let net = program.net();
        let (sender, its) = (program.mailbox(ROOM), program.bound(&net, this()));
        let before = program.counts();
        let way = (here(), there());
        let sent = program.tries(&net, &sender, way, PAGES * PAGE);
        assert!(
            matches!(sent, Err(No::Words(NotTaken::TooLong))),
            "{sent:?}"
        );
        program.goes_back();
        let (start, behind) = (program.start, PAGES * PAGE - 5);
        program.start += behind as u64;
        let sent = program.tries(&net, &sender, way, 2 * PAGE);
        program.start = start;
        let fault = matches!(
            sent,
            Err(No::Words(NotTaken::Access(AccessError::Fault { .. })))
        );
        assert!(fault, "{sent:?}");
        program.goes_back();
        assert_eq!(program.counts(), before, "nothing counts");
        assert!(program.message(&its, Reads::Takes).is_none(), "half of one");
        program.lets_go_of((sender, its, net))
    })
}

/// Three have one address. The newest gets what comes, and once it has gone the one before it does. Who connects, also to nothing, is the newest again.
#[test]
fn the_newest_gets_it() {
    on("datagrams::the_newest_gets_it", 1, |program| {
        let net = program.net();
        let sender = program.mailbox(ROOM);
        let [first, second, third] = [(); 3].map(|()| program.bound(&net, this()));
        let gets = |program: &mut Program, its: &Socket, what: &str| {
            assert_eq!(program.sends_one(&net, &sender, here()), Sent::Went);
            assert_eq!(empties(program, its), 1, "the newest gets it: {what}")
        };
        gets(program, &third, "three are there");
        program.lets_go_of(third);
        gets(program, &second, "the third one has gone");
        first
            .connects(program.at, to(spot(1, 9)))
            .expect("it goes on");
        gets(program, &second, "the first one wants somebody else's");
        first.connects(program.at, None).expect("it goes on");
        gets(program, &first, "the first one is the newest now");
        second.has_no_port(program.at).expect("it goes on");
        program.lets_go_of(first);
        assert_eq!(
            program.sends_one(&net, &sender, here()),
            Sent::NobodyIsThere
        );
        program.lets_go_of((second, sender, net))
    })
}
/// A socket was connected, gives its port back and has it again. Now it gets everybody's messages, as a new one does.
#[test]
fn a_port_given_back_ends_the_connection() {
    let name = "datagrams::a_port_given_back_ends_the_connection";
    on(name, 1, |program| {
        let net = program.net();
        let sender = program.mailbox(ROOM);
        let its = program.bound(&net, this());
        its.connects(program.at, to(spot(1, 9)))
            .expect("it goes on");
        its.has_no_port(program.at).expect("it goes on");
        let done = program.binds(&net, &its, (this(), Lets::EVERYTHING));
        done.expect("it has none");
        assert_eq!(
            program.sends_one(&net, &sender, here()),
            Sent::Went,
            "a stranger's message after the new bind"
        );
        assert_eq!(empties(program, &its), 1, "it is there");
        program.lets_go_of((its, sender, net))
    })
}
/// The one that is connected to the sender, then the very address, then all of the family, then all of both.
#[test]
fn the_very_address_gets_it_first() {
    on("datagrams::the_very_address_gets_it_first", 1, |program| {
        let net = program.net();
        let sender = program.mailbox(ROOM);
        let connected = program.bound(&net, Host::All(Family::V4));
        connected
            .connects(program.at, to(here()))
            .expect("it goes on");
        let all = [this(), Host::All(Family::V4), Host::Everything];
        let mut all = all.map(|host| program.bound(&net, host)).to_vec();
        all.insert(0, connected);
        while !all.is_empty() {
            assert_eq!(program.sends_one(&net, &sender, here()), Sent::Went);
            let have: Vec<_> = all.iter().map(|its| empties(program, its)).collect();
            let mut want = vec![0; all.len()];
            want[0] = 1;
            assert_eq!(have, want, "who gets a message to {:?}", there());
            program.lets_go_of(all.remove(0))
        }
        program.lets_go_of((sender, net))
    })
}
/// Each address with each rule, beside each address with each rule. The answer is the same whoever comes first, and it's the one that streams get.
#[test]
fn two_claims_get_one_answer_in_both_orders() {
    let name = "datagrams::two_claims_get_one_answer_in_both_orders";
    on(name, 1, |program| {
        let net = program.net();
        let hosts = [
            this(),
            Host::One(ours(2)),
            Host::All(Family::V4),
            Host::Everything,
        ];
        let pass = |bit: u8| {
            if bit == 0 {
                Pass::Refused
            } else {
                Pass::Passes
            }
        };
        let rules = (0..8u8).map(|bits| Lets {
            same_address: pass(bits & 1),
            one_beside_all: pass(bits & 2),
            other_family: pass(bits & 4),
        });
        let each: Vec<_> = hosts
            .into_iter()
            .flat_map(|host| rules.clone().map(move |lets| (host, lets)))
            .collect();
        let mut answers = [0, 0];
        for one in &each {
            for other in &each {
                let both = [[one, other], [other, one]].map(|[first, second]| {
                    let sockets = [(); 2].map(|()| program.mailbox(ROOM));
                    let done = program.binds(&net, &sockets[0], *first);
                    done.expect("nobody is there");
                    // Whoever is connected still has its claim.
                    let by = if first.0 == Host::One(ours(2)) { 2 } else { 1 };
                    let talks = Talks {
                        by: ours(by),
                        with: here(),
                    };
                    let connects = sockets[0].connects(program.at, Some(talks));
                    connects.expect("it goes on");
                    let done = program.binds(&net, &sockets[1], *second);
                    program.lets_go_of(sockets);
                    assert!(matches!(
                        done,
                        Ok(()) | Err(CantBind::NoPort(NoPort::Taken))
                    ));
                    done.is_ok()
                });
                let [there, back] = both;
                assert_eq!(there, back, "{one:?} and {other:?}");
                answers[usize::from(there)] += 1
            }
        }
        println!("{answers:?} are refused and let in");
        assert!(answers.iter().all(|many| *many > 100), "{answers:?}");
        program.lets_go_of(net)
    })
}

/// So many empty ones as on Linux. The next one is lost, and there is room again after a read.
#[test]
fn a_full_inbox_loses_the_newest() {
    on("datagrams::a_full_inbox_loses_the_newest", 1, |program| {
        let net = program.net();
        let (sender, its) = (program.mailbox(ROOM), program.bound(&net, this()));
        let fills = |program: &mut Program, len: usize| {
            let mut many = 0;
            loop {
                let sent = program.tries(&net, &sender, (here(), there()), len);
                match sent.expect("there is memory") {
                    Sent::Went => many += 1,
                    Sent::Lost => return many,
                    Sent::NobodyIsThere => panic!("somebody is there"),
                }
            }
        };
        assert_eq!(fills(program, 0), 238, "how many fit in");
        let got = program.message(&its, Reads::Takes);
        program.lets_go_of(got);
        assert_eq!(fills(program, 0), 1, "after one read");
        assert_eq!(empties(program, &its), 238);
        // What is there before counts, and not the one that comes.
        assert_eq!(fills(program, LONGEST), 4, "long ones");
        its.has_room_for(program.at, Holds(0));
        assert_eq!(fills(program, 0), 0, "it has less room now");
        assert_eq!(empties(program, &its), 4, "what was there stays");
        assert_eq!(fills(program, 0), 1, "one always fits in");
        assert_eq!(program.counts()[0], 1, "what is lost counts no more");
        program.lets_go_of((sender, its, net));
        assert_eq!(program.counts(), [0, 0])
    })
}
/// It counts for the container of its sender, as long as anybody has it. If that one has sent too much, it's refused before anybody takes memory.
#[test]
fn a_message_counts_until_nobody_has_it() {
    let name = "datagrams::a_message_counts_until_nobody_has_it";
    on(name, 1, |program| {
        let net = program.net();
        let (sender, its) = (program.mailbox(ROOM), program.bound(&net, this()));
        let [nothing, sockets] = program.counts();
        assert_eq!(nothing, 0);
        let sent = program.tries(&net, &sender, (here(), there()), 5 * PAGE);
        assert_eq!(sent.expect("there is memory"), Sent::Went);
        let counts = program.counts();
        assert_eq!(counts, [6, sockets], "a message counts for its sender");
        let peeked = program.message(&its, Reads::Peeks);
        let taken = program.message(&its, Reads::Takes);
        for one in [peeked, taken] {
            assert_eq!(program.counts(), counts, "somebody has it");
            program.lets_go_of(one.expect("it went"))
        }
        assert_eq!(program.counts(), [0, sockets], "nobody has it");
        // The limit, and nobody needs the memory for that here.
        let weight = LONGEST + 896;
        let most = (16 << 20) / weight;
        let stamps: Vec<_> = (0..most)
            .map(|_| Stamp::new(&net.sent[0], LONGEST).expect("there is room"))
            .collect();
        let way = (here(), there());
        let (sent, refused) = Refuse::From(0).during(|| program.tries(&net, &sender, way, LONGEST));
        assert!(matches!(sent, Err(No::TooMuch)), "{sent:?}");
        assert!(!refused, "it asks for memory before the limit");
        let other = Stamp::new(&net.sent[1], LONGEST);
        assert!(other.is_ok(), "the limit is each container's own");
        program.lets_go_of((stamps, other));
        assert_eq!(program.sends_one(&net, &sender, here()), Sent::Went);
        program.lets_go_of((sender, its, net));
        assert_eq!(program.counts(), [0, 0])
    })
}
/// Whoever wants to hear it is told by its next call, before any message, and once. Whoever doesn't is never told.
#[test]
fn nobody_is_there_is_told_once() {
    on("datagrams::nobody_is_there_is_told_once", 1, |program| {
        let net = program.net();
        let (sender, its) = (program.mailbox(ROOM), program.bound(&net, this()));
        let nowhere = (there(), spot(1, 9));
        for hears in [Hears::Nothing, Hears::OfNobody] {
            its.wants_to_hear(program.at, hears);
            assert_eq!(program.sends_one(&net, &sender, here()), Sent::Went);
            let fails = |program: &mut Program| {
                let sent = program.tries(&net, &its, nowhere, 0);
                assert_eq!(sent.expect("there is memory"), Sent::NobodyIsThere)
            };
            fails(program);
            if hears == Hears::OfNobody {
                let got = its.reads_at_once(program.at, Reads::Takes);
                assert!(
                    matches!(got, Err(NoMail::NobodyWasThere)),
                    "before the message"
                );
                let after = its.hears_what_went_wrong(program.at);
                assert_eq!(after, Unheard::Nothing, "it has been told");
                fails(program);
                let asked = [(); 2].map(|()| its.hears_what_went_wrong(program.at));
                let want = [Unheard::NobodyListened, Unheard::Nothing];
                assert_eq!(asked, want, "a call that reads nothing")
            }
            assert_eq!(empties(program, &its), 1, "the message is still there");
            assert!(its.says_what_is_there(program.at))
        }
        program.lets_go_of((sender, its, net))
    })
}

/// A socket counts for whoever made it, and a message for whoever sent it: each record of its own that it has.
#[test]
fn a_socket_and_a_message_count_their_records() {
    let name = "datagrams::a_socket_and_a_message_count_their_records";
    on(name, 1, |program| {
        let net = program.net();
        let inbox = size_of::<Portions<Inbox<Fake>, Fake>>();
        let face = size_of::<Board<Shows, Fake>>();
        let socket = size_of::<Mailbox<Fake>>() + inbox + face;
        each_counts(program, (1, "a socket", socket), |program| {
            program.mailbox(ROOM)
        });
        // And its place in an inbox.
        let place = Vacant::<u64, Got, Fake>::LEN;
        let message = size_of::<Message<Fake>>() + place;
        each_counts(program, (0, "a message", message), |program| {
            let stamp = Stamp::new(&net.sent[0], 0).expect("there is room");
            let letter = MAILBOXES.letter(program.at, here(), Words::NONE, stamp);
            letter.expect("there is memory")
        });
        program.lets_go_of(net)
    })
}
/// A socket ends with many messages in it. That does as much at once as with a few, and the others go before the call is over.
#[test]
fn a_full_inbox_ends_in_portions() {
    on("datagrams::a_full_inbox_ends_in_portions", 1, |program| {
        let mut ends = |many: usize| {
            let net = program.net();
            let (sender, its) = (program.mailbox(ROOM), program.bound(&net, this()));
            for _ in 0..many {
                assert_eq!(program.sends_one(&net, &sender, here()), Sent::Went)
            }
            let ((), at_once) = Fake::holds_of(|| {
                drop(its);
                own_errands(&mut program.at.lend())
            });
            let left = net.sent[0].many();
            program.goes_back();
            assert_eq!(net.sent[0].many(), 0, "all of them go");
            program.lets_go_of((sender, net));
            (at_once, many as u64 - left)
        };
        let (few, many) = (ends(20), ends(200));
        println!("holds at once, and messages that go then: {few:?} and {many:?}");
        assert_eq!(few, many, "what it does at once, with few and with many")
    })
}
/// Memory may be missing at each place. Then nobody has a port, or nothing has gone, and nothing counts.
#[test]
fn a_bind_and_a_send_may_find_no_memory() {
    let name = "datagrams::a_bind_and_a_send_may_find_no_memory";
    on(name, 1, |program| {
        let net = program.net();
        let (mut refusals, mut all) = ([0, 0], vec![]);
        // Its own pages are there before.
        program.has(vec![b'x'; PAGE + 1]);
        program.goes_back();
        // So many that each piece has to come from a new frame now and then.
        for _ in 0..100 {
            let its = listeners::loop_until(program, &mut refusals[0], |program| {
                let its = MAILBOXES
                    .new_one(program.at, ROOM, &program.purses[1])
                    .ok()?;
                let room = MailRoom::<ItsInbox<Fake>, Fake>::new(program.at, &program.purses[1]);
                let (host, lets) = (this(), Lets::EVERYTHING);
                let which = Which::This(there().port);
                let wants = Wants { host, which, lets };
                let bound = its.binds(program.at, &net.post, wants, room.ok()?);
                bound.expect("they share it");
                // The port is there already, so a part of the room goes back.
                program.goes_back();
                Some(its)
            });
            let sent = listeners::loop_until(program, &mut refusals[1], |program| {
                match program.tries(&net, &its, (here(), there()), PAGE + 1) {
                    Ok(sent) => Some(sent),
                    Err(No::Memory | No::Words(NotTaken::NoRoom)) => None,
                    Err(why) => panic!("{why:?}"),
                }
            });
            assert_eq!(sent, Sent::Went);
            all.push(its)
        }
        println!("no memory for a socket and for a message: {refusals:?} times");
        assert!(refusals.iter().all(|it| *it > 1), "{refusals:?}");
        // Neither does a connect.
        let ((), refused) = Refuse::From(0).during(|| {
            for its in &all {
                its.connects(program.at, to(here())).expect("it goes on")
            }
            program.lets_go_of(all)
        });
        assert!(!refused, "a connect or a close asks for memory");
        program.lets_go_of(net);
        assert_eq!(program.counts(), [0, 0])
    })
}
/// Each hold stays short, however many sockets share one address.
#[test]
fn each_hold_is_short_with_many_sockets() {
    const MANY: usize = 4_000;
    // As in `fake_ports.rs`: the highest map that there can be, and the lowest one with so many entries.
    const HIGHEST: u64 = 35;
    const AT_LEAST: u64 = 12;
    let name = "datagrams::each_hold_is_short_with_many_sockets";
    on(name, 1, |program| {
        let net = program.net();
        let sender = program.mailbox(ROOM);
        let mut all: Vec<_> = (0..MANY).map(|_| program.bound(&net, this())).collect();
        let mut short = |what: &str, does: &mut dyn FnMut(&mut Program)| {
            let ((), steps) = OneEach::longest_hold(|| does(program));
            let most = (steps * HIGHEST).div_ceil(AT_LEAST);
            println!("{what:30} {steps:5} steps, and never more than {most:5}");
            assert!(most <= STEPS_IN_ONE_HOLD.into(), "too many: {what}, {most}")
        };
        short("a send", &mut |program| {
            assert_eq!(program.sends_one(&net, &sender, here()), Sent::Went)
        });
        short("a connect", &mut |program| {
            let its = all[MANY / 2].clone();
            its.connects(program.at, to(here())).expect("it goes on")
        });
        short("the newest goes", &mut |program| {
            program.lets_go_of(all.pop())
        });
        short("one more", &mut |program| {
            let its = program.bound(&net, this());
            all.push(its)
        });
        program.lets_go_of((all, sender, net))
    })
}
#[test]
fn nothing_is_left_behind_after_many_messages() {
    let name = "datagrams::nothing_is_left_behind_after_many_messages";
    on(name, 1, |program| {
        let net = program.net();
        let rounds = |program: &mut Program| {
            for nr in 0..1_000 {
                let [its, other] = [(); 2].map(|()| program.bound(&net, this()));
                other.wants_to_hear(program.at, Hears::OfNobody);
                let len = [0, 1, PAGE + 1][nr % 3];
                // Some are read, some are lost with their socket, and some find nobody.
                for _ in 0..2 {
                    let sent = program.tries(&net, &its, (here(), there()), len);
                    assert_eq!(sent.expect("there is memory"), Sent::Went)
                }
                let got = program.message(&other, Reads::Takes);
                assert_eq!(got.as_ref().expect("the newest has it").len(), len);
                other
                    .connects(program.at, to(spot(1, 9)))
                    .expect("it goes on");
                let sent = program.tries(&net, &other, (there(), spot(1, 9)), len);
                assert_eq!(sent.expect("there is memory"), Sent::NobodyIsThere);
                if nr % 2 == 0 {
                    other.ends_waits(&mut program.at.lend())
                }
                program.lets_go_of((got, its, other))
            }
            (out(), program.counts())
        };
        let after_1000 = rounds(program);
        let after_2000 = rounds(program);
        assert_eq!(after_1000, after_2000, "what is in use, and what counts");
        program.lets_go_of(net)
    })
}
