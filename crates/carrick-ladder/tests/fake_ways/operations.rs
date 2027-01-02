//! Operations at sockets on the fake CPU: an echo that only they make, memory that runs out, and what counts for whom. Each test does the hidden
//! thread's rounds itself. `tests/model/operations.rs` of `carrick-net` tries the orders.
use super::{
    listeners::{Its, Server},
    *,
};
use carrick_kernel::{
    operations::{
        AllOperations, Ends, Here, HowItEnds, NewOperation, NotBegun, Operations, Pieces, Side,
        Why as Over,
    },
    shown::Rests,
};
use carrick_mem::{Pooled, as_dyn};
use carrick_net::{
    Accepted, Brought, Face, HasCome, IfFull, Lets, NetAsks, NetEnd, Phase, Room, Stands,
    a_connection_closes, a_listener_closes,
};
use carrick_sync::Drain;
use std::{iter::zip, mem::take, sync::OnceLock};

type OurSide = Ref<Side<Fake, NetEnd<Fake>>>;
type Ours = Ref<Operations<Fake, NetEnd<Fake>>>;
type New = NewOperation<Fake, NetEnd<Fake>>;

static BROUGHT: LazyLock<Brought<Fake>> = LazyLock::new(Brought::default);
fn all(at: &mut At<'_, Top>) -> &'static AllOperations<Fake, NetEnd<Fake>> {
    static ALL: OnceLock<AllOperations<Fake, NetEnd<Fake>>> = OnceLock::new();
    static RESTS: LazyLock<Rests<Fake>> = LazyLock::new(Rests::default);
    ALL.get_or_init(|| AllOperations::new(at, &RESTS, 1_000).expect("there is memory"))
}
/// What each of the two programs has heard, in its order.
static HEARD: [Mutex<Vec<Heard>>; 2] = [const { Mutex::new(Vec::new()) }; 2];
struct Heard {
    nr: u8,
    how: HowItEnds,
    brings: Brings,
}
enum Brings {
    Nothing,
    Somebody(HasCome<Fake>),
    AConnection(End),
}
/// The program, and the test's own number of the operation.
struct Hears(usize, u8);
impl Pooled for Hears {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl Ends<Fake, NetAsks<Fake>> for Hears {
    fn ends(&self, _: &mut Here<'_, '_, Fake>, _: HowItEnds) {
        panic!("each of them brings something")
    }
    fn ends_with(&self, here: &mut Here<'_, '_, Fake>, how: HowItEnds, asks: NetAsks<Fake>) {
        let brings = match asks {
            NetAsks::HasCome(comes) => Brings::Somebody(comes.takes(here.at).expect("once")),
            NetAsks::Connects(connects) => {
                Brings::AConnection(connects.takes(here.at).expect("once"))
            }
            NetAsks::Nothing => Brings::Nothing,
            NetAsks::Receives(..) | NetAsks::Sends(_) | NetAsks::Accepts(..) => {
                panic!("an operation is over, and keeps something open")
            }
        };
        let &Hears(who, nr) = self;
        let mut heard = HEARD[who].lock().expect("a panic ends the test");
        heard.push(Heard { nr, how, brings })
    }
}
/// A connection, with its two sides and the program's own count.
struct Socket {
    end: End,
    receives: OurSide,
    sends: OurSide,
}
impl Program<'_, '_> {
    fn operations(&mut self) -> Result<Ours, TakeError> {
        let by = self.tallies[0].clone();
        let all = all(self.at);
        Operations::new(self.at, self.me, all, by)
    }
    fn side(&mut self, of: NetEnd<Fake>) -> Result<OurSide, TakeError> {
        let all = all(self.at);
        Side::new(self.at, all, of)
    }
    fn socket(&mut self, end: End) -> Result<Socket, TakeError> {
        let receives = self.side(NetEnd::receives(&end))?;
        match self.side(NetEnd::sends(&end)) {
            Ok(sends) => Ok(Socket {
                end,
                receives,
                sends,
            }),
            Err(why) => {
                Side::the_last_handle_goes(receives, &mut self.at.lend());
                Err(why)
            }
        }
    }
    fn closes(&mut self, socket: Socket) {
        let Socket {
            end,
            receives,
            sends,
        } = socket;
        a_connection_closes(&mut self.at.lend(), [receives, sends], end);
        self.goes_back()
    }
    fn stops_listening(&mut self, side: OurSide, server: Server) {
        a_listener_closes(&mut self.at.lend(), Some(side), server);
        self.goes_back()
    }
    /// What the hidden thread does as the program ends.
    fn ends(&mut self, its: Ours) {
        its.lets_go(self.at);
        self.lets_all_go(its)
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "a test says itself where its bytes are"
    )]
    pub(super) fn bytes(&self, from: usize, len: usize) -> UserRange {
        UserRange::new(self.start + from as u64, len).expect("an address")
    }
    /// It says its end to this CPU's program, with that number.
    fn makes(
        &mut self,
        its: &Ours,
        nr: u8,
        asks: NetAsks<Fake>,
        bytes: UserRange,
    ) -> Result<New, NotBegun> {
        static HEARS: Pool<Hears> = Pool::new::<Fake>();
        let hears = Ref::new(self.at, &HEARS, Hears(self.cpu as usize, nr))?;
        let hears = as_dyn!(hears, dyn Ends<Fake, NetAsks<Fake>>);
        let memory = Pieces::one(self.at, bytes)?;
        its.operation_with(self.at, memory, asks, hears)
    }
    fn begins(
        &mut self,
        its: &Ours,
        side: &OurSide,
        nr: u8,
        (asks, bytes): (NetAsks<Fake>, UserRange),
    ) -> Result<(), NotBegun> {
        let new = self.makes(its, nr, asks, bytes)?;
        let here = &mut Here {
            at: self.at,
            me: self.me,
            space: self.space,
        };
        let begun = its.begins(here, side, new);
        self.goes_back();
        begun
    }
    /// The next end that it hears of. It does the hidden thread's rounds for that, and sleeps in them.
    fn hears_of_one(&mut self, its: &Ours) -> Vec<Heard> {
        loop {
            let heard = take(&mut *HEARD[self.cpu as usize].lock().expect("no panic"));
            if !heard.is_empty() {
                return heard;
            }
            let here = &mut Here {
                at: self.at,
                me: self.me,
                space: self.space,
            };
            assert!(its.a_round(here), "nobody ends it");
            self.goes_back()
        }
    }
    fn accepts_later(
        &mut self,
        net: &Its,
        server: &Server,
    ) -> Result<(NetAsks<Fake>, UserRange), TakeError> {
        let by = self.purses[1].clone();
        let comes = BROUGHT.comes(self.at, net, Lets::EVERYTHING, &by)?;
        Ok((NetAsks::Accepts(server.clone(), comes), self.bytes(0, 0)))
    }
}
const IT_GOES_ON: &str = "there is memory, and a handle";
const FROM_THE_START: BeforeABreak = BeforeABreak::CanBeRead;

/// So many bytes go there and back. The connection has room for 4 pages each way.
const MANY: usize = 10 * PAGE + 77;
/// The client connects to the door of a server that is full, sends all its bytes with one operation, and has one receive after the other meanwhile. The
/// server accepts, receives and sends, with operations only. Each program hears all ends by itself, and the bytes come back in their order.
#[test]
fn an_echo_that_only_operations_make() {
    static BEGINS: Barrier = Barrier::new();
    static HERE: Mutex<Option<(Its, Server)>> = Mutex::new(None);
    on(
        "operations::an_echo_that_only_operations_make",
        2,
        |program| {
            let its = program.operations().expect("there is memory");
            if program.cpu == 0 {
                let net = program.network();
                let at = program.face();
                let server = program.tries_to_listen(&net, &at, 1);
                let server = server.expect("there is memory");
                // The only place in the queue is this one's.
                let face = program.face();
                let first = program.tries_to_reach(&net, &face, 1, IfFull::SaysSo);
                let first = first.expect("there is room");
                *HERE.lock().unwrap() = Some((net.clone(), server.clone()));
                meet(&BEGINS, 2);
                meet(&BEGINS, 2);
                let side = program.side(NetEnd::accepts(&at));
                let side = side.expect("there is memory");
                let mut came = vec![];
                for nr in [1, 2] {
                    let asks = program.accepts_later(&net, &server).expect("memory");
                    program.begins(&its, &side, nr, asks).expect(IT_GOES_ON);
                    for Heard { how, brings, .. } in program.hears_of_one(&its) {
                        assert_eq!(how.why, Over::Done, "somebody has come");
                        let Brings::Somebody(it) = brings else {
                            panic!("an accept is done, and nobody has come")
                        };
                        came.push(it)
                    }
                }
                program.stops_listening(side, server);
                let [
                    HasCome {
                        it: first_one,
                        claim: one,
                    },
                    HasCome { it, claim },
                ] = <[_; 2]>::try_from(came).unwrap_or_else(|_| panic!("two have come"));
                program.lets_all_go((first_one, first));
                drop(one.closes(program.at));
                let Accepted { end, .. } = it;
                let socket = program.socket(end).expect("there is memory");
                let all = server_echoes(program, &its, &socket);
                assert_eq!(all, MANY, "what has come");
                program.closes(socket);
                drop(claim.closes(program.at));
                program.lets_all_go((net, face, at))
            } else {
                meet(&BEGINS, 2);
                let (net, server) = HERE.lock().unwrap().take().expect("a server");
                let face = program.face();
                let stands = program.tries_to_reach(&net, &face, 2, IfFull::ToTheDoor);
                let stands = stands.expect("it listens");
                assert_eq!(face.looks(program.at).phase, Phase::Connecting);
                let side = program.side(NetEnd::connects(&face, &stands));
                let side = side.expect("there is memory");
                let by = program.purses[0].clone();
                let connects = BROUGHT.connects(program.at, &by).expect("there is memory");
                connects.stands(program.at, stands);
                let asks = (NetAsks::Connects(connects), program.bytes(0, 0));
                program.begins(&its, &side, 1, asks).expect(IT_GOES_ON);
                program.lets_all_go((net, server));
                meet(&BEGINS, 2);
                let [
                    Heard {
                        how,
                        brings: Brings::AConnection(end),
                        ..
                    },
                ] = <[_; 1]>::try_from(program.hears_of_one(&its))
                    .unwrap_or_else(|_| panic!("one"))
                else {
                    panic!("a connect is done, and has no connection")
                };
                assert_eq!(how.why, Over::Done, "it's in");
                Side::the_last_handle_goes(side, &mut program.at.lend());
                let socket = program.socket(end).expect("there is memory");
                client_hears_its_echo(program, &its, &socket);
                program.closes(socket);
                program.lets_all_go(face)
            }
            program.ends(its)
        },
    )
}
/// It sends back what it receives, up to the end. How many bytes that was.
fn server_echoes(program: &mut Program, its: &Ours, socket: &Socket) -> usize {
    let mut all = 0;
    loop {
        let asks = NetAsks::Receives(socket.end.clone(), FROM_THE_START);
        let to = (asks, program.bytes(0, 3 * PAGE));
        program
            .begins(its, &socket.receives, 3, to)
            .expect(IT_GOES_ON);
        let HowItEnds { bytes, why } = one_end(program, its, 3);
        match why {
            Over::Done => all += bytes,
            Over::NobodyIsThere => return all,
            Over::Cancelled
            | Over::TheLastHandleHasGone
            | Over::Broken
            | Over::ItsOwnSideIsOver
            | Over::Failed(_) => {
                panic!("a receive: {why:?}")
            }
        }
        let from = (NetAsks::Sends(socket.end.clone()), program.bytes(0, bytes));
        program
            .begins(its, &socket.sends, 4, from)
            .expect(IT_GOES_ON);
        let sent = HowItEnds {
            bytes,
            why: Over::Done,
        };
        assert_eq!(one_end(program, its, 4), sent, "all of it goes back")
    }
}
fn one_end(program: &mut Program, its: &Ours, nr: u8) -> HowItEnds {
    let heard = program.hears_of_one(its);
    let [Heard { nr: of, how, .. }] = heard[..] else {
        panic!("one operation, and one end")
    };
    assert_eq!(of, nr, "which one is over");
    how
}
fn client_hears_its_echo(program: &mut Program, its: &Ours, socket: &Socket) {
    /// Behind what it sends.
    const THERE: usize = 16 * PAGE;
    let all: Vec<u8> = (0..MANY).map(|place| byte(0, place)).collect();
    program.has(all.clone());
    let from = (NetAsks::Sends(socket.end.clone()), program.bytes(0, MANY));
    program
        .begins(its, &socket.sends, 5, from)
        .expect(IT_GOES_ON);
    let (mut came, mut is_sent, mut has_asked) = (0, false, false);
    while came < MANY || !is_sent {
        if came < MANY && !has_asked {
            let asks = NetAsks::Receives(socket.end.clone(), FROM_THE_START);
            let to = (asks, program.bytes(THERE + came, MANY - came));
            program
                .begins(its, &socket.receives, 6, to)
                .expect(IT_GOES_ON);
            has_asked = true
        }
        for Heard { nr, how, .. } in program.hears_of_one(its) {
            assert_eq!(how.why, Over::Done, "operation {nr}");
            if nr == 5 {
                assert_eq!(how.bytes, MANY, "one end for all of it");
                is_sent = true
            } else {
                came += how.bytes;
                has_asked = false
            }
        }
    }
    let mut own = vec![0; MANY];
    let got = Transfer::new(program.space, program.bytes(THERE, MANY)).get(
        program.at,
        program.me,
        &Racy::of(&mut own),
    );
    got.expect("its own");
    let wrong = zip(&own, &all).position(|(got, sent)| got != sent);
    assert_eq!(wrong, None, "the first byte that is another one");
    program.ends_sending(&socket.end)
}

/// Which operation a program makes and begins.
#[derive(Clone, Copy, Debug)]
enum Which {
    Receive,
    Accept,
    Connect,
}
/// All of it new: a side, the program's operations, and the first one of them.
fn makes_one(
    program: &mut Program,
    (net, server, listens, end): (&Its, &Server, &Face<Fake>, &End),
    which: Which,
    stands: &mut Option<(Face<Fake>, Stands<Fake>)>,
) -> Option<(Ours, OurSide)> {
    let (of, does) = match which {
        Which::Receive => {
            let asks = NetAsks::Receives(end.clone(), FROM_THE_START);
            (NetEnd::receives(end), (asks, program.bytes(0, 1)))
        }
        Which::Accept => {
            let does = program.accepts_later(net, server).ok()?;
            (NetEnd::accepts(listens), does)
        }
        Which::Connect => {
            let by = program.purses[0].clone();
            let connects = BROUGHT.connects(program.at, &by).ok()?;
            let (face, stands) = stands.take().expect("it stands there");
            let of = NetEnd::connects(&face, &stands);
            connects.stands(program.at, stands);
            (of, (NetAsks::Connects(connects), program.bytes(0, 0)))
        }
    };
    let side = program.side(of).ok()?;
    if let Ok(its) = program.operations() {
        match program.begins(&its, &side, 0, does) {
            Ok(()) => return Some((its, side)),
            Err(why) => assert!(matches!(why, NotBegun::NoMemory), "{why:?}"),
        }
        program.ends(its)
    }
    Side::the_last_handle_goes(side, &mut program.at.lend());
    None
}
/// A receive of 0 bytes takes none. It says whether some are there, whether more can come, and whether the connection is broken.
#[test]
fn a_receive_of_nothing_has_five_answers() {
    on(
        "operations::a_receive_of_nothing_has_five_answers",
        1,
        |program| {
            let its = program.operations().expect("there is memory");
            let all = [
                // What the other end has sent, whether it breaks off, whether it has gone, and whether the program wants what came before a break.
                (
                    "some are there",
                    &b"some"[..],
                    false,
                    false,
                    FROM_THE_START,
                    Over::Done,
                ),
                (
                    "some are there, and then the end",
                    b"some",
                    false,
                    true,
                    FROM_THE_START,
                    Over::Done,
                ),
                (
                    "the end",
                    b"",
                    false,
                    true,
                    FROM_THE_START,
                    Over::NobodyIsThere,
                ),
                (
                    "broken, and some are left",
                    b"some",
                    true,
                    true,
                    FROM_THE_START,
                    Over::Done,
                ),
                (
                    "broken, and nothing is left",
                    b"",
                    true,
                    true,
                    FROM_THE_START,
                    Over::Broken,
                ),
                (
                    "broken, and what had come is lost",
                    b"some",
                    true,
                    true,
                    BeforeABreak::AreLost,
                    Over::Broken,
                ),
            ];
            for (nr, (what, sent, breaks, goes, before, answer)) in zip(1.., all) {
                let [one, other] = program.connects(4);
                if !sent.is_empty() {
                    program.writes(&one, sent)
                }
                if breaks {
                    one.breaks_off_when_it_goes(&mut program.at.lend())
                }
                let mut one = Some(one);
                if goes && let Some(one) = one.take() {
                    program.lets_go(one)
                }
                let socket = program.socket(other).expect("there is memory");
                let asks = NetAsks::Receives(socket.end.clone(), before);
                let asks = (asks, program.bytes(0, 0));
                program
                    .begins(&its, &socket.receives, nr, asks)
                    .expect(IT_GOES_ON);
                let heard = program.hears_of_one(&its);
                let [Heard { how, .. }] = &heard[..] else {
                    panic!("one operation, and one end")
                };
                assert_eq!((how.why, how.bytes), (answer, 0), "{what}");
                program.closes(socket);
                if let Some(one) = one {
                    program.lets_go(one)
                }
            }
            // Nothing is there, and something can come. So it waits.
            let [one, other] = program.connects(4);
            let socket = program.socket(other).expect("there is memory");
            let asks = NetAsks::Receives(socket.end.clone(), FROM_THE_START);
            let asks = (asks, program.bytes(0, 0));
            program
                .begins(&its, &socket.receives, 9, asks)
                .expect(IT_GOES_ON);
            let heard = take(&mut *HEARD[0].lock().expect("no panic"));
            assert!(heard.is_empty(), "nothing is there yet");
            program.writes(&one, b"now");
            let heard = program.hears_of_one(&its);
            assert!(heard.iter().all(|one| one.how.why == Over::Done));
            program.closes(socket);
            program.lets_go(one);
            program.ends(its)
        },
    )
}
/// Memory runs out at one place after the other, as a program makes and begins one of these. It hears so, nothing has begun, and nothing stays behind. A
/// connect that comes to nothing so stands at the door no more.
#[test]
fn whoever_begins_may_find_no_memory() {
    let name = "operations::whoever_begins_may_find_no_memory";
    on(name, 1, |program| {
        let net = program.network();
        let server = program.listens(&net, 1);
        let face = program.face();
        let before = program.tries_to_reach(&net, &face, 1, IfFull::SaysSo);
        let before = before.expect("there is room");
        let [end, other] = program.connects(4);
        let quiet = program.network();
        let listens = program.face();
        let waits = program.tries_to_listen(&quiet, &listens, 1);
        let waits = waits.expect("there is memory");
        let mut kept = vec![];
        for which in [Which::Receive, Which::Accept, Which::Connect] {
            let mut refusals = 0;
            for _ in 0..100 {
                for n in 0.. {
                    let held = (out()[1], program.counts());
                    let mut stands = matches!(which, Which::Connect).then(|| {
                        let face = program.face();
                        let stands = program.tries_to_reach(&net, &face, 2, IfFull::ToTheDoor);
                        (face, stands.expect("it listens"))
                    });
                    let from = (&quiet, &waits, &listens, &end);
                    let (made, refused) =
                        Refuse::From(n).during(|| makes_one(program, from, which, &mut stands));
                    // Its operation has no memory, so nobody else takes it out of the door.
                    if let Some((_face, stands)) = stands {
                        stands.gives_up(&mut program.at.lend());
                    }
                    program.goes_back();
                    if let Some(made) = made {
                        assert!(!refused, "it has all that it wants");
                        kept.push(made);
                        break;
                    }
                    assert!(refused, "why else?");
                    let after = (out()[1], program.counts());
                    assert_eq!(after, held, "{which:?}, place {n}: what stayed behind");
                    refusals += 1
                }
            }
            println!("no memory for this: {which:?}, {refusals} times");
            assert!(refusals >= 10, "{which:?}: only {refusals} refusals")
        }
        for (its, side) in kept {
            program.ends(its);
            Side::the_last_handle_goes(side, &mut program.at.lend());
            program.goes_back()
        }
        let heard = take(&mut *HEARD[0].lock().expect("no panic"));
        assert!(heard.is_empty(), "nobody hears of an end");
        program.lets_all_go((before, face, end, other, server, net, waits, listens, quiet))
    })
}
/// What an accept and a connect get counts for whoever makes them, from before they begin.
#[test]
fn a_place_for_an_accept_and_one_for_a_connect_count() {
    const MANY: usize = 200;
    let name = "operations::a_place_for_an_accept_and_one_for_a_connect_count";
    on(name, 1, |program| {
        let net = program.network();
        let by = program.purses[0].clone();
        let connects = BROUGHT.connects(program.at, &by).expect("there is memory");
        assert_eq!(program.counts(), [1, 0], "a place counts");
        program.lets_all_go(connects);
        // The room for a port counts too, so the place has to show beside it.
        let ports: [Room<Its, Fake>; MANY] =
            [(); MANY].map(|()| Room::new(program.at, &by).expect("there is memory"));

        let [alone, _] = program.counts();
        program.lets_all_go(ports);
        let comes = [(); MANY].map(|()| {
            let comes = BROUGHT.comes(program.at, &net, Lets::EVERYTHING, &by);
            comes.expect("there is memory")
        });
        let [both, _] = program.counts();
        assert!(
            both > alone,
            "a place counts beside its port: {both}, {alone}"
        );
        program.lets_all_go((comes, net, by));
        assert_eq!(program.counts(), [0, 0], "after all of them")
    })
}
