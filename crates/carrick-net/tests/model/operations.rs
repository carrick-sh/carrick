//! Operations at a connection, at a listener and at a door (`NETWORK.md`, section 11, N7). The kernel's rows, its lookout and its hidden thread are its
//! own, and so is `ends.rs`. What the rows do by themselves is in the kernel's `model/operations.rs`, with pipes.
//!
//! Loom switches threads by force only as often as the list below says. Each case still happens: for each there is a planted mistake that only an order
//! of that case notices.
use super::{
    Accepted, BeforeABreak, Direction, Face, Moved, Phase, Stands, Unheard, Why as Stopped, ends,
    ends::{Brought, HasCome, NetAsks, NetEnd},
    listener::{IfFull, No},
    server::{Close, Fate, Here, RESTS, Server, fate, goes_back, looks, most, one, pool, this},
    ways::{End, HERE, Program},
};
use carrick_arch::PAGE;
use carrick_kernel::{
    AllIdle, Finding,
    half::{Begins, Takes},
    lookout::{Awaits, Entry, Kind, Sight, There},
    model::{
        machine::{have_pages, join_all, reach, wait_for},
        platform::{Loom, top, whole},
    },
    operations::{
        self, APart, AllOperations, HowItEnds, NewOperation, NotBegun, OpEnd, Operations, Pieces,
        SoFar, Tried, Way, What, Why,
    },
    shown::Rests,
};
use carrick_mem::{Pool, Pooled, Ref, UserRange, as_dyn};
use carrick_sync::{At, Drain, Gate, Level, ObjectL, State, Until};
use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering::Relaxed},
    },
    vec::Vec,
};

carrick_kernel::scenarios! {
    a_byte_beside_a_receive = a_byte_beside_a_receive::<SHIPS>, Some(1);
    two_want_to_hear_of_one_byte = two_want_to_hear_of_one_byte::<SHIPS>, Some(1);
    an_echo = an_echo::<SHIPS>, Some(1);
    a_cancel_of_half_a_send = a_cancel_of_half_a_send::<SHIPS>, Some(1);
    a_byte_a_break_and_a_cancel = a_byte_a_break_and_a_cancel::<SHIPS>, Some(1);
    the_last_handle_cuts_off_a_receive = the_last_handle_cuts_off_a_receive::<SHIPS>, Some(1);
    the_last_handle_cuts_off_a_send = the_last_handle_cuts_off_a_send::<SHIPS>, Some(1);
    two_each_way_as_the_last_handle_goes = two_each_way_as_the_last_handle_goes::<SHIPS>, Some(1);
    the_last_handle_beside_half_a_send = the_last_handle_beside_half_a_send::<SHIPS>, Some(1);
    one_is_over_and_nobody_is_told = one_is_over_and_nobody_is_told::<SHIPS>, Some(1);
    a_receive_beside_the_next_connect = a_receive_beside_the_next_connect::<SHIPS>, Some(1);
    a_program_goes_beside_its_try = a_program_goes_beside_its_try::<SHIPS>, Some(1);
    another_programs_receive_goes_on = another_programs_receive_goes_on::<SHIPS>, Some(1);
    a_client_beside_an_accept = a_client_beside_an_accept::<SHIPS>, Some(2);
    two_accepts_and_one_client = two_accepts_and_one_client::<SHIPS>, Some(1);
    the_last_handle_beside_a_try_to_accept = the_last_handle_beside_a_try_to_accept::<SHIPS>, Some(1);
    a_client_a_cancel_and_the_end = a_client_a_cancel_and_the_end::<SHIPS>, Some(1);
    an_accept_goes_with_its_program = an_accept_goes_with_its_program::<SHIPS>, Some(2);
    a_cancel_beside_whoever_lets_it_in = a_cancel_beside_whoever_lets_it_in::<SHIPS>, Some(1);
    a_connect_goes_with_its_program = a_connect_goes_with_its_program::<SHIPS>, Some(2);
    refused_and_connected_anew = refused_and_connected_anew::<SHIPS>, Some(1);
    refused_and_then_in = refused_and_then_in::<SHIPS>, Some(1);
}

type S<const SHIPS: bool> = Loom<SHIPS>;
type Asks<const SHIPS: bool> = NetAsks<S<SHIPS>>;
type Side<const SHIPS: bool> = Ref<operations::Side<S<SHIPS>, AnyEnd<SHIPS>>>;
type Its<const SHIPS: bool> = Ref<Operations<S<SHIPS>, AnyEnd<SHIPS>>>;
type New<const SHIPS: bool> = NewOperation<S<SHIPS>, AnyEnd<SHIPS>>;
type Place<const SHIPS: bool> = Ref<Hears<SHIPS>>;

// ---- what a personality has ---------------------------------------------------------------------

/// Something that a thread waits for, and that comes when the scenario says so.
type Comes<const SHIPS: bool> = Arc<Gate<IsThere, ObjectL, S<SHIPS>>>;
struct IsThere(bool);
impl State for IsThere {
    type Shared = ();
    type Want = ();
    type Got = ();
    const NAME: &'static str = "something of the scenario's";
    fn ready(&self, _: &(), (): &()) -> bool {
        self.0
    }
    fn take(&mut self, _: &(), (): &()) {}
}
fn waits_here<const SHIPS: bool>() -> Comes<SHIPS> {
    Arc::new(Gate::new(IsThere(false)))
}
fn comes<const SHIPS: bool>(it: &Comes<SHIPS>) {
    it.with(&mut top(), |it, _| it.0 = true);
    goes_back::<SHIPS>(())
}
/// The one type of all ends that a personality has. This one also counts the tries, and a try may wait for a page of its program.
struct AnyEnd<const SHIPS: bool> {
    of: NetEnd<S<SHIPS>>,
    tries: Arc<AtomicUsize>,
    page: Arc<Mutex<Option<Comes<SHIPS>>>>,
}
impl<const SHIPS: bool> OpEnd<S<SHIPS>> for AnyEnd<SHIPS> {
    type Places = <NetEnd<S<SHIPS>> as OpEnd<S<SHIPS>>>::Places;
    type Asks = Asks<SHIPS>;
    fn looks<H: Level>(&self, at: &mut At<'_, H>) -> Sight {
        self.of.looks(at)
    }
    fn enrols<H: Level, K: Kind<S<SHIPS>>, W: Way<K, S<SHIPS>, Self::Places>>(
        &self,
        at: &mut At<'_, H>,
        entry: &Ref<Entry<K, S<SHIPS>>>,
        awaits: Awaits,
    ) {
        self.of.enrols::<_, _, W>(at, entry, awaits)
    }
    fn withdraws<H: Level>(&self, at: &mut At<'_, H>, places: &Self::Places) {
        self.of.withdraws(at, places)
    }
    fn audits(&self, idle: &mut AllIdle<'_, S<SHIPS>>, its: &Self::Places) -> Result<(), Finding> {
        self.of.audits(idle, its)
    }
    fn a_part(&self) -> APart {
        self.of.a_part()
    }
    fn tries(
        &self,
        here: &mut operations::Here<'_, '_, S<SHIPS>>,
        what: What<'_, S<SHIPS>, Asks<SHIPS>>,
    ) -> Tried {
        let before = self.tries.fetch_add(1, Relaxed);
        // No scenario here has as many operations at one side.
        assert!(before < 8, "it tries again and again");
        let page = self.page.lock().unwrap().clone();
        if let Some(page) = page {
            reach::<SHIPS>(1);
            if page.wait(here.at, here.me, (), Until::default()).is_err() {
                let (bytes, so_far) = (0, SoFar::IsKilled);
                return Tried { bytes, so_far };
            }
        }
        self.of.tries(here, what)
    }
    fn is_left_by(&self, at: &mut At<'_, Drain>, asks: &mut Asks<SHIPS>, why: Why) {
        self.of.is_left_by(at, asks, why)
    }
    fn closes(&self, at: &mut At<'_, Drain>) {
        self.of.closes(at)
    }
}
/// Where a program hears of its operations, and what it gets there.
struct Hears<const SHIPS: bool> {
    told: Gate<Told<SHIPS>, ObjectL, S<SHIPS>>,
    /// Whoever tells waits for this first.
    first: Option<Comes<SHIPS>>,
}
impl<const SHIPS: bool> Pooled for Hears<SHIPS> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
struct Told<const SHIPS: bool> {
    ends: Vec<(u8, HowItEnds)>,
    got: Vec<Got<SHIPS>>,
}
enum Got<const SHIPS: bool> {
    Somebody(HasCome<S<SHIPS>>),
    AConnection(End<SHIPS>),
}
impl<const SHIPS: bool> State for Told<SHIPS> {
    type Shared = ();
    type Want = usize;
    type Got = Vec<(u8, HowItEnds)>;
    const NAME: &'static str = "the ends of operations";
    fn ready(&self, _: &(), many: &usize) -> bool {
        self.ends.len() >= *many
    }
    fn take(&mut self, _: &(), _: &usize) -> Self::Got {
        self.ends.clone()
    }
}
struct Tells<const SHIPS: bool> {
    nr: u8,
    place: Place<SHIPS>,
}
impl<const SHIPS: bool> Pooled for Tells<SHIPS> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl<const SHIPS: bool> operations::Ends<S<SHIPS>, Asks<SHIPS>> for Tells<SHIPS> {
    fn ends(&self, _: &mut operations::Here<'_, '_, S<SHIPS>>, _: HowItEnds) {
        panic!("nobody calls this, because there is the other one")
    }
    fn ends_with(
        &self,
        here: &mut operations::Here<'_, '_, S<SHIPS>>,
        how: HowItEnds,
        asks: Asks<SHIPS>,
    ) {
        let Hears { told, first } = &*self.place;
        if let Some(first) = first {
            reach::<SHIPS>(1);
            let came = first.wait(here.at, here.me, (), Until::default());
            came.expect("nobody is killed")
        }
        let got = match &asks {
            NetAsks::HasCome(comes) => comes.takes(here.at).map(Got::Somebody),
            NetAsks::Connects(connects) => connects.takes(here.at).map(Got::AConnection),
            NetAsks::Nothing => None,
            NetAsks::Receives(..) | NetAsks::Sends(_) | NetAsks::Accepts(..) => {
                panic!("an operation is over, and keeps something open")
            }
        };
        told.with(here.at, |told, _| {
            let twice = told.ends.iter().any(|(nr, _)| *nr == self.nr);
            assert!(!twice, "an operation has two ends");
            told.ends.push((self.nr, how));
            told.got.extend(got)
        })
    }
}

// ---- the stage ----------------------------------------------------------------------------------

struct Stage<'a, const SHIPS: bool> {
    here: &'a Here<SHIPS>,
    from: &'static AllOperations<S<SHIPS>, AnyEnd<SHIPS>>,
    brought: &'static Brought<S<SHIPS>>,
    places: &'static Pool<Hears<SHIPS>>,
    tells: &'static Pool<Tells<SHIPS>>,
}
/// A connection with its two sides, and the count of whoever has the handle.
struct Socket<const SHIPS: bool> {
    end: End<SHIPS>,
    receives: Side<SHIPS>,
    sends: Side<SHIPS>,
    /// A try at one of the two waits for this.
    page: Arc<Mutex<Option<Comes<SHIPS>>>>,
}
/// What an operation does, and where its bytes are.
type Does<const SHIPS: bool> = (Asks<SHIPS>, UserRange);

impl<'a, const SHIPS: bool> Stage<'a, SHIPS> {
    /// In the end nothing is left.
    fn with(does: impl FnOnce(&Stage<'_, SHIPS>)) {
        Here::<SHIPS>::with(|here| {
            have_pages();
            let rests: &'static Rests<S<SHIPS>> = one();
            let has_a_turn = || rests.has_a_turn(&mut top().lend());
            RESTS.set(Some(Box::leak(Box::new(has_a_turn))));
            let from = AllOperations::new(&mut top(), rests, 100).expect("there is memory");
            let stage = Stage {
                here,
                from: Box::leak(Box::new(from)),
                brought: one(),
                places: pool::<_, SHIPS>(),
                tells: pool::<_, SHIPS>(),
            };
            does(&stage);
            goes_back::<SHIPS>(());
            RESTS.set(None)
        })
    }
    fn program(&self, n: usize) -> Program<SHIPS> {
        Program::new(self.here.world, n)
    }
    fn operations(&self, of: &Program<SHIPS>) -> Its<SHIPS> {
        let its = Operations::new(&mut top(), &of.me, self.from, self.here.tally.clone());
        goes_back::<SHIPS>(());
        its.expect("there is memory")
    }
    fn side(&self, of: NetEnd<S<SHIPS>>) -> (Side<SHIPS>, Arc<AtomicUsize>) {
        let (tries, page) = (Arc::default(), Arc::default());
        self.side_with(of, tries, page)
    }
    fn side_with(
        &self,
        of: NetEnd<S<SHIPS>>,
        tries: Arc<AtomicUsize>,
        page: Arc<Mutex<Option<Comes<SHIPS>>>>,
    ) -> (Side<SHIPS>, Arc<AtomicUsize>) {
        let counts = tries.clone();
        let end = AnyEnd { of, tries, page };
        let side = operations::Side::new(&mut top(), self.from, end);
        (side.expect("there is memory"), counts)
    }
    fn socket(&self, end: End<SHIPS>) -> Socket<SHIPS> {
        let page: Arc<Mutex<_>> = Arc::default();
        let [receives, sends] = [NetEnd::receives(&end), NetEnd::sends(&end)]
            .map(|of| self.side_with(of, Arc::default(), page.clone()).0);
        Socket {
            end,
            receives,
            sends,
            page,
        }
    }
    fn place(&self) -> Place<SHIPS> {
        self.place_that(None)
    }
    fn place_that(&self, first: Option<Comes<SHIPS>>) -> Place<SHIPS> {
        let (ends, got) = (Vec::new(), Vec::new());
        let told = Gate::new(Told { ends, got });
        let place = Ref::new(&mut top(), self.places, Hears { told, first });
        place.expect("there is memory")
    }
    /// It tells this place of its end, with that number.
    fn op(
        &self,
        its: &Its<SHIPS>,
        nr: u8,
        (asks, memory): Does<SHIPS>,
        place: &Place<SHIPS>,
    ) -> New<SHIPS> {
        let place = place.clone();
        let tells = Ref::new(&mut top(), self.tells, Tells { nr, place }).expect("memory");
        let ends = as_dyn!(tells, dyn operations::Ends<S<SHIPS>, Asks<SHIPS>>);
        let memory = Pieces::one(&mut top(), memory).expect("there is memory");
        let new = its.operation_with(&mut top(), memory, asks, ends);
        new.expect("there is memory")
    }
    /// An accept at this server, with the place for whoever comes.
    fn accepts(&self, at: &Server<SHIPS>) -> Does<SHIPS> {
        let Here { net, purse, .. } = self.here;
        let lets = super::Lets::EVERYTHING;
        let comes = self.brought.comes(&mut top(), net, lets, purse);
        let comes = comes.expect("there is memory");
        (NetAsks::Accepts(at.listening.clone(), comes), bytes(0, 0))
    }
    /// A connect that stands there, and its side.
    fn connects(
        &self,
        face: &Face<S<SHIPS>>,
        stands: Stands<S<SHIPS>>,
    ) -> (Side<SHIPS>, Does<SHIPS>) {
        let (side, _) = self.side(NetEnd::connects(face, &stands));
        let connects = self.brought.connects(&mut top(), &self.here.purse);
        let connects = connects.expect("there is memory");
        connects.stands(&mut top(), stands);
        (side, (NetAsks::Connects(connects), bytes(0, 0)))
    }
    /// The hidden thread of this program, on a CPU of its own. It lives until somebody kills it. The first one is thread 1.
    fn has_a_thread(&self, n: usize, its: &Its<SHIPS>, of: &Program<SHIPS>) {
        let (its, space) = (its.clone(), of.space.clone());
        self.here.beside(move |here| {
            let me = here.world.me(n);
            let at = &mut top();
            let mut here = operations::Here {
                at,
                me: &me,
                space: &space,
            };
            while here.me.word().alive().is_ok() && its.a_round(&mut here) {
                goes_back::<SHIPS>(())
            }
            its.lets_go(&mut top());
            goes_back::<SHIPS>((its, space))
        })
    }
    /// These hidden threads go, and nothing that was told is left behind.
    fn over(&self, threads: &[usize], rest: impl Sized) {
        for n in threads {
            self.here.world.word[*n].kill(&mut top())
        }
        join_all::<SHIPS>();
        goes_back::<SHIPS>(rest)
    }
}
impl<const SHIPS: bool> Socket<SHIPS> {
    fn receive(&self, from: usize, len: usize) -> Does<SHIPS> {
        let before = BeforeABreak::CanBeRead;
        (
            NetAsks::Receives(self.end.clone(), before),
            bytes(from, len),
        )
    }
    fn send(&self, from: usize, len: usize) -> Does<SHIPS> {
        (NetAsks::Sends(self.end.clone()), bytes(from, len))
    }
    /// The last handle goes.
    fn closes(self) {
        let Socket {
            end,
            receives,
            sends,
            ..
        } = self;
        ends::a_connection_closes(&mut top().lend(), [receives, sends], end);
        goes_back::<SHIPS>(())
    }
}
#[expect(
    clippy::disallowed_methods,
    reason = "a test says itself where its bytes are"
)]
fn bytes(from: usize, len: usize) -> UserRange {
    UserRange::new(HERE + from as u64, len).expect("a program's address")
}
const GOES_ON: &str = "nobody ends the program, and it has a handle";
impl<const SHIPS: bool> Program<SHIPS> {
    fn begins(&self, its: &Its<SHIPS>, side: &Side<SHIPS>, op: New<SHIPS>) -> Result<(), NotBegun> {
        let at = &mut top();
        let (me, space) = (&self.me, &*self.space);
        let begun = its.begins(&mut operations::Here { at, me, space }, side, op);
        goes_back::<SHIPS>(());
        begun
    }
    fn cancels(&self, its: &Its<SHIPS>, side: &Side<SHIPS>, nr: operations::OpNr) {
        let at = &mut top();
        let (me, space) = (&self.me, &*self.space);
        // It may be over by now.
        let _ = its.cancels(&mut operations::Here { at, me, space }, side, nr);
        goes_back::<SHIPS>(())
    }
    /// Sleeps until so many of its operations have ended.
    fn hears(&self, place: &Place<SHIPS>, many: usize) -> Vec<(u8, HowItEnds)> {
        let ends = (place.told).wait(&mut top(), &self.me, many, Until::default());
        ends.expect("nobody ends it")
    }
    /// A whole call, with what it does on its way back.
    fn sends_a_byte(&self, to: &End<SHIPS>) {
        let why = self.writes(to, 1);
        goes_back::<SHIPS>(());
        assert!(matches!(why, Stopped::Done), "{why:?}")
    }
    /// The call is over. This thread does now what the program's hidden thread does, until so many have ended. So that one is no third CPU beside a
    /// scenario with two: what it does beside a call is in the other ones.
    fn serves(&self, its: &Its<SHIPS>, place: &Place<SHIPS>, many: usize) -> Vec<(u8, HowItEnds)> {
        let (me, space) = (&self.me, &*self.space);
        loop {
            let ends = (place.told).with(&mut top(), |told, _| told.ends.clone());
            if ends.len() >= many {
                return ends;
            }
            let at = &mut top();
            let goes_on = its.a_round(&mut operations::Here { at, me, space });
            assert!(goes_on, "nobody ends it");
            goes_back::<SHIPS>(())
        }
    }
    /// What is there now, and it waits for nobody.
    fn takes_what_is_there(&self, from: &End<SHIPS>) -> Moved {
        let to = &mut self.memory(PAGE, PAGE);
        let how = (Begins::New, BeforeABreak::CanBeRead, Takes::Them);
        let moved = from.reads(&mut top(), &self.me, to, how, |_| None);
        goes_back::<SHIPS>(());
        moved
    }
}
/// What the operations have brought to this place.
fn got<const SHIPS: bool>(place: &Place<SHIPS>) -> Vec<Got<SHIPS>> {
    let told = &place.told;
    told.with(&mut top(), |told, _| std::mem::take(&mut told.got))
}
/// Whoever was accepted closes, and then its port does.
fn closes_all<const SHIPS: bool>(here: &Here<SHIPS>, place: &Place<SHIPS>) {
    for got in got(place) {
        match got {
            Got::Somebody(HasCome { it, claim }) => {
                let Accepted { end, .. } = it;
                goes_back::<SHIPS>(end);
                here.gives_back(Ok(claim))
            }
            Got::AConnection(end) => goes_back::<SHIPS>(end),
        }
    }
}
fn done(nr: u8, bytes: usize) -> (u8, HowItEnds) {
    ended(nr, bytes, Why::Done)
}
fn ended(nr: u8, bytes: usize, why: Why) -> (u8, HowItEnds) {
    (nr, HowItEnds { bytes, why })
}
fn hears_of_what_comes<const SHIPS: bool>(end: &End<SHIPS>) -> Direction {
    end.looks(&mut top()).comes
}

// ---- a connection -------------------------------------------------------------------------------

/// The other end sends a byte as a program asks for one.
fn a_byte_beside_a_receive<const SHIPS: bool>() {
    Stage::<SHIPS>::with(|stage| {
        let [first, second] = [0, 2].map(|n| stage.program(n));
        let [one, other] = stage.here.pair();
        let (socket, its, place) = (stage.socket(one), stage.operations(&first), stage.place());
        stage.has_a_thread(1, &its, &first);
        let to = other.clone();
        stage.here.beside(move |_| {
            second.sends_a_byte(&to);
            goes_back::<SHIPS>((second, to))
        });
        let op = stage.op(&its, 1, socket.receive(0, 1), &place);
        first.begins(&its, &socket.receives, op).expect(GOES_ON);
        assert_eq!(first.hears(&place, 1), [done(1, 1)], "how it ended");
        socket.closes();
        stage.over(&[1], (its, first, place));
        let comes = hears_of_what_comes(&other);
        assert_eq!(comes, Direction::Ended, "nobody was cut off");
        goes_back::<SHIPS>(other)
    })
}
/// Two receives of 0 bytes wait, and one byte comes. Both end on it, and it's still there.
fn two_want_to_hear_of_one_byte<const SHIPS: bool>() {
    Stage::<SHIPS>::with(|stage| {
        let [first, second] = [0, 0].map(|n| stage.program(n));
        let [one, other] = stage.here.pair();
        let (socket, its, place) = (stage.socket(one), stage.operations(&first), stage.place());
        for nr in [1, 2] {
            let op = stage.op(&its, nr, socket.receive(0, 0), &place);
            first.begins(&its, &socket.receives, op).expect(GOES_ON)
        }
        stage.has_a_thread(1, &its, &first);
        second.sends_a_byte(&other);
        let ends = first.hears(&place, 2);
        assert_eq!(ends, [done(1, 0), done(2, 0)], "both hear of it");
        let Moved { bytes, .. } = first.takes_what_is_there(&socket.end);
        assert_eq!(
            bytes, 1,
            "a receive of nothing is over, and nothing is there"
        );
        socket.closes();
        stage.over(&[1], (its, first, second, place, other))
    })
}
/// A byte goes there and back, with operations only. Each program has a CPU.
fn an_echo<const SHIPS: bool>() {
    Stage::<SHIPS>::with(|stage| {
        let programs = [0, 1].map(|n| stage.program(n));
        let sockets = stage.here.pair().map(|end| stage.socket(end));
        let all = programs.each_ref().map(|program| stage.operations(program));
        let places = [(); 2].map(|()| stage.place());
        let [near, far] = &sockets;
        let asks = |n: usize, nr, does| stage.op(&all[n], nr, does, &places[n]);
        let [gets, sends] = [asks(0, 1, near.receive(0, 1)), asks(0, 2, near.send(0, 1))];
        let [hears, answers] = [asks(1, 1, far.receive(0, 1)), asks(1, 2, far.send(0, 1))];
        let [first, second] = programs;
        let (its, place) = (all[1].clone(), places[1].clone());
        let [receives, back] = [&far.receives, &far.sends].map(Ref::clone);
        stage.here.beside(move |_| {
            second.begins(&its, &receives, hears).expect(GOES_ON);
            let ends = second.serves(&its, &place, 1);
            assert_eq!(ends, [done(1, 1)], "it's there");
            second.begins(&its, &back, answers).expect(GOES_ON);
            let ends = second.serves(&its, &place, 2);
            assert_eq!(ends, [done(1, 1), done(2, 1)], "and sent back");
            its.lets_go(&mut top());
            goes_back::<SHIPS>((its, second, place, receives, back))
        });
        first.begins(&all[0], &near.receives, gets).expect(GOES_ON);
        first.begins(&all[0], &near.sends, sends).expect(GOES_ON);
        let ends = first.serves(&all[0], &places[0], 2);
        assert_eq!(ends, [done(2, 1), done(1, 1)], "and back");
        all[0].lets_go(&mut top());
        join_all::<SHIPS>();
        for socket in sockets {
            socket.closes()
        }
        goes_back::<SHIPS>((all, first, places))
    })
}
/// Half of a long send is in, and the program wants no more of it.
fn a_cancel_of_half_a_send<const SHIPS: bool>() {
    Stage::<SHIPS>::with(|stage| {
        let first = stage.program(0);
        let [one, other] = stage.here.pair();
        let (socket, its, place) = (stage.socket(one), stage.operations(&first), stage.place());
        stage.has_a_thread(1, &its, &first);
        let op = stage.op(&its, 1, socket.send(0, PAGE + 1), &place);
        let nr = op.nr();
        first.begins(&its, &socket.sends, op).expect(GOES_ON);
        first.cancels(&its, &socket.sends, nr);
        let ends = first.hears(&place, 1);
        assert_eq!(ends, [ended(1, PAGE, Why::Cancelled)], "how much is in");
        socket.closes();
        let comes = hears_of_what_comes(&other);
        assert_eq!(comes, Direction::Ended, "the program wanted it no more");
        stage.over(&[1], (its, first, place, other))
    })
}
/// A byte comes and then a break, and the program cancels its receive. The byte is told, or still there. Then the break is heard.
fn a_byte_a_break_and_a_cancel<const SHIPS: bool>() {
    Stage::<SHIPS>::with(|stage| {
        let [first, second] = [0, 2].map(|n| stage.program(n));
        let [one, other] = stage.here.pair();
        let (socket, its, place) = (stage.socket(one), stage.operations(&first), stage.place());
        let op = stage.op(&its, 1, socket.receive(0, 1), &place);
        let nr = op.nr();
        first.begins(&its, &socket.receives, op).expect(GOES_ON);
        stage.here.beside(move |_| {
            second.sends_a_byte(&other);
            other.breaks_off_when_it_goes(&mut top().lend());
            goes_back::<SHIPS>((second, other));
            reach::<SHIPS>(1)
        });
        first.cancels(&its, &socket.receives, nr);
        let has = match first.serves(&its, &place, 1)[..] {
            [it] if it == done(1, 1) => 1,
            [it] if it == ended(1, 0, Why::Cancelled) => 0,
            ref ends => panic!("how it ended: {ends:?}"),
        };
        wait_for::<SHIPS>(1);
        if has == 0 {
            let Moved { bytes, .. } = first.takes_what_is_there(&socket.end);
            assert_eq!(bytes, 1, "a byte is lost")
        }
        let op = stage.op(&its, 2, socket.receive(0, 1), &place);
        first.begins(&its, &socket.receives, op).expect(GOES_ON);
        let ends = first.serves(&its, &place, 2);
        assert_eq!(ends[1], ended(2, 0, Why::Broken), "after the last byte");
        socket.closes();
        its.lets_go(&mut top());
        stage.over(&[], (its, first, place))
    })
}
/// A receive waits, and the last handle goes. It's over, and the other end hears a break. A thread of another program may stand still with the side in its
/// hand all that time. Whoever comes later is refused, and that breaks nothing.
fn the_last_handle_cuts_off_a_receive<const SHIPS: bool>() {
    Stage::<SHIPS>::with(|stage| {
        let first = stage.program(0);
        let [one, other] = stage.here.pair();
        let (socket, its, place) = (stage.socket(one), stage.operations(&first), stage.place());
        let op = stage.op(&its, 1, socket.receive(0, 1), &place);
        let late = stage.op(&its, 2, socket.receive(0, 1), &place);
        first.begins(&its, &socket.receives, op).expect(GOES_ON);
        stage.has_a_thread(1, &its, &first);
        let in_its_hand = socket.receives.clone();
        socket.closes();
        let refused = first.begins(&its, &in_its_hand, late);
        assert!(matches!(refused, Err(NotBegun::NobodyHasAHandle)));
        let ends = first.hears(&place, 1);
        let want = [ended(1, 0, Why::TheLastHandleHasGone)];
        assert_eq!(ends, want, "how it ended");
        stage.over(&[1], ());
        let comes = hears_of_what_comes(&other);
        assert_eq!(comes, Direction::Broken, "a receive was cut off");
        goes_back::<SHIPS>((in_its_hand, its, first, place, other))
    })
}
/// A send alone waits for room, with a page in, and the last handle goes. It says how much is in. The other end gets just that, and then it hears that the rest is missing.
fn the_last_handle_cuts_off_a_send<const SHIPS: bool>() {
    Stage::<SHIPS>::with(|stage| {
        let [first, second] = [0, 0].map(|n| stage.program(n));
        let [one, other] = stage.here.pair();
        let (socket, its, place) = (stage.socket(one), stage.operations(&first), stage.place());
        let op = stage.op(&its, 1, socket.send(0, PAGE + 1), &place);
        first.begins(&its, &socket.sends, op).expect(GOES_ON);
        stage.has_a_thread(1, &its, &first);
        socket.closes();
        let ends = first.hears(&place, 1);
        let want = [ended(1, PAGE, Why::TheLastHandleHasGone)];
        assert_eq!(ends, want, "how it ended");
        stage.over(&[1], (its, first, place));
        assert_eq!(second.takes_what_is_there(&other).bytes, PAGE);
        let comes = hears_of_what_comes(&other);
        assert_eq!(comes, Direction::Broken, "a send was cut off");
        goes_back::<SHIPS>((second, other))
    })
}
/// Two receives and two sends wait as the last handle goes. All four are over, and the other end hears one break.
fn two_each_way_as_the_last_handle_goes<const SHIPS: bool>() {
    Stage::<SHIPS>::with(|stage| {
        let first = stage.program(0);
        let [one, other] = stage.here.pair();
        let (socket, its, place) = (stage.socket(one), stage.operations(&first), stage.place());
        for nr in [1, 2] {
            let op = stage.op(&its, nr, socket.receive(0, 1), &place);
            first.begins(&its, &socket.receives, op).expect(GOES_ON);
            let op = stage.op(&its, nr + 2, socket.send(0, PAGE + 1), &place);
            first.begins(&its, &socket.sends, op).expect(GOES_ON)
        }
        stage.has_a_thread(1, &its, &first);
        socket.closes();
        let mut ends = first.hears(&place, 4);
        ends.sort_by_key(|(nr, _)| *nr);
        let want = [(1, 0), (2, 0), (3, PAGE), (4, 0)]
            .map(|(nr, bytes)| ended(nr, bytes, Why::TheLastHandleHasGone));
        assert_eq!(ends, want, "how they ended");
        stage.over(&[1], (its, first, place));
        assert_eq!(hears_of_what_comes(&other), Direction::Broken);
        goes_back::<SHIPS>(other)
    })
}
/// A send has a page in, and its next try waits for a page of its program as the last handle goes. It says how much is in, the other end gets just that,
/// and then the break if it was cut off.
fn the_last_handle_beside_half_a_send<const SHIPS: bool>() {
    Stage::<SHIPS>::with(|stage| {
        let [first, second] = [0, 0].map(|n| stage.program(n));
        let [one, other] = stage.here.pair();
        let (socket, its, place) = (stage.socket(one), stage.operations(&first), stage.place());
        let op = stage.op(&its, 1, socket.send(0, PAGE + 1), &place);
        first.begins(&its, &socket.sends, op).expect(GOES_ON);
        let page = waits_here::<SHIPS>();
        *socket.page.lock().unwrap() = Some(page.clone());
        stage.has_a_thread(1, &its, &first);
        let mut there = second.takes_what_is_there(&other).bytes;
        wait_for::<SHIPS>(1);
        socket.closes();
        comes(&page);
        let [(1, how)] = first.hears(&place, 1)[..] else {
            panic!("one operation, and one end")
        };
        stage.over(&[1], (its, first, place));
        there += second.takes_what_is_there(&other).bytes;
        assert_eq!(there, how.bytes, "it says how much is in");
        let want = match how.why {
            Why::Done => Direction::Ended,
            Why::TheLastHandleHasGone => Direction::Broken,
            Why::Cancelled
            | Why::NobodyIsThere
            | Why::Broken
            | Why::ItsOwnSideIsOver
            | Why::Failed(_) => {
                panic!("how it ended: {how:?}")
            }
        };
        assert_eq!(hears_of_what_comes(&other), want, "behind the last byte");
        goes_back::<SHIPS>((second, other, page))
    })
}
/// A receive is done, and its hidden thread stands still before it tells that. The last handle goes, and the other end hears of the end at once.
fn one_is_over_and_nobody_is_told<const SHIPS: bool>() {
    Stage::<SHIPS>::with(|stage| {
        let [first, second] = [0, 0].map(|n| stage.program(n));
        let [one, other] = stage.here.pair();
        let (socket, its) = (stage.socket(one), stage.operations(&first));
        let goes_on = waits_here::<SHIPS>();
        let place = stage.place_that(Some(goes_on.clone()));
        let op = stage.op(&its, 1, socket.receive(0, 1), &place);
        first.begins(&its, &socket.receives, op).expect(GOES_ON);
        stage.has_a_thread(1, &its, &first);
        second.sends_a_byte(&other);
        wait_for::<SHIPS>(1);
        socket.closes();
        let hears = hears_of_what_comes(&other);
        assert_eq!(hears, Direction::Ended, "nobody has told the other end");
        comes(&goes_on);
        assert_eq!(first.hears(&place, 1), [done(1, 1)], "how it ended");
        stage.over(&[1], (its, first, second, place, other, goes_on))
    })
}
/// A receive waits, and its connection breaks. Somebody hears that, so the socket is as good as new, and it connects anew before the receive is tried. That
/// one was at the older connection, and is broken. What the next connect shows is nothing to it.
fn a_receive_beside_the_next_connect<const SHIPS: bool>() {
    Stage::<SHIPS>::with(|stage| {
        let first = stage.program(0);
        let [one, other] = stage.here.pair();
        let (socket, its, place) = (stage.socket(one), stage.operations(&first), stage.place());
        let op = stage.op(&its, 1, socket.receive(0, 1), &place);
        first.begins(&its, &socket.receives, op).expect(GOES_ON);
        stage.has_a_thread(1, &its, &first);
        other.breaks_off_when_it_goes(&mut top().lend());
        goes_back::<SHIPS>(other);
        let face = socket.end.face();
        assert_eq!(face.hears_what_went_wrong(&mut top()), Unheard::Broke);
        face.is_new_again(&mut top());
        let next = face.begins(&mut top(), Phase::Connecting);
        next.expect("it's as good as new");
        goes_back::<SHIPS>(());
        let ends = first.hears(&place, 1);
        assert_eq!(ends, [ended(1, 0, Why::Broken)], "how it ended");
        socket.closes();
        stage.over(&[1], (its, first, place))
    })
}
/// A call tries its receive, and its program goes. Another program has the socket too, and closes it later. So nobody has cut anything off.
fn a_program_goes_beside_its_try<const SHIPS: bool>() {
    Stage::<SHIPS>::with(|stage| {
        let first = stage.program(1);
        let [one, other] = stage.here.pair();
        let (socket, its, place) = (stage.socket(one), stage.operations(&first), stage.place());
        let page = waits_here::<SHIPS>();
        *socket.page.lock().unwrap() = Some(page.clone());
        let op = stage.op(&its, 1, socket.receive(0, 1), &place);
        let (all, side) = (its.clone(), socket.receives.clone());
        stage.here.beside(move |_| {
            let _ = first.begins(&all, &side, op);
            goes_back::<SHIPS>((first, all, side))
        });
        wait_for::<SHIPS>(1);
        // As its hidden thread does on the way out.
        its.lets_go(&mut top());
        comes(&page);
        join_all::<SHIPS>();
        let heard = (place.told).with(&mut top(), |told, _| told.ends.clone());
        assert_eq!(heard, [], "who goes hears of nothing");
        socket.closes();
        let hears = hears_of_what_comes(&other);
        assert_eq!(hears, Direction::Ended, "another program had it still");
        goes_back::<SHIPS>((its, place, other, page))
    })
}
/// Two programs have a receive at one socket. The first one goes, and a byte comes. The second one gets it.
fn another_programs_receive_goes_on<const SHIPS: bool>() {
    Stage::<SHIPS>::with(|stage| {
        let programs = [0, 0].map(|n| stage.program(n));
        let [one, other] = stage.here.pair();
        let (socket, place) = (stage.socket(one), stage.place());
        let all = programs.each_ref().map(|program| stage.operations(program));
        for ((program, its), nr) in programs.iter().zip(&all).zip([1, 2]) {
            let op = stage.op(its, nr, socket.receive(0, 1), &place);
            program.begins(its, &socket.receives, op).expect(GOES_ON)
        }
        stage.has_a_thread(1, &all[0], &programs[0]);
        stage.here.world.word[1].kill(&mut top());
        programs[0].sends_a_byte(&other);
        join_all::<SHIPS>();
        // The first one may have been in time for that byte, whether it still heard of that or not. Then the second one gets the next.
        let heard = (place.told).with(&mut top(), |told, _| told.ends.len());
        if socket.end.looks(&mut top()).bytes == There::Nothing {
            programs[0].sends_a_byte(&other)
        }
        let ends = programs[1].serves(&all[1], &place, heard + 1);
        assert_eq!(ends[heard], done(2, 1), "it goes on");
        socket.closes();
        all[1].lets_go(&mut top());
        goes_back::<SHIPS>((all, programs, place, other))
    })
}

// ---- a listener ---------------------------------------------------------------------------------

/// A client comes as a program accepts.
fn a_client_beside_an_accept<const SHIPS: bool>() {
    Stage::<SHIPS>::with(|stage| {
        let here = stage.here;
        let (server, client) = (here.listens(most(1)), here.client());
        let (way, first) = (client.face.clone(), stage.program(0));
        let (side, _) = stage.side(NetEnd::accepts(&server.face));
        let (its, place) = (stage.operations(&first), stage.place());
        let op = stage.op(&its, 1, stage.accepts(&server), &place);
        here.beside(move |here| {
            let stands = here.connects(client, IfFull::SaysSo);
            goes_back::<SHIPS>(stands.expect("there is room"))
        });
        first.begins(&its, &side, op).expect(GOES_ON);
        assert_eq!(first.serves(&its, &place, 1), [done(1, 0)], "how it ended");
        ends::a_listener_closes(&mut top().lend(), Some(side), server.listening);
        its.lets_go(&mut top());
        stage.over(&[], ());
        closes_all(here, &place);
        assert_eq!(fate(&way), Fate::Accepted, "what the client hears");
        here.is_free(this());
        goes_back::<SHIPS>((its, first, place, way, server.face))
    })
}
/// One client is there, and two programs accept. Whoever is later finds nobody, and may look as the face still says "somebody": the first one hasn't told
/// it yet. The second one makes one try, and then it waits for somebody newer.
fn two_accepts_and_one_client<const SHIPS: bool>() {
    Stage::<SHIPS>::with(|stage| {
        let here = stage.here;
        let (server, client) = (here.listens(most(1)), here.client());
        let way = client.face.clone();
        let stands = here.connects(client, IfFull::SaysSo);
        goes_back::<SHIPS>(stands.expect("there is room"));
        let programs = [0, 1].map(|n| stage.program(n));
        let (side, tries) = stage.side(NetEnd::accepts(&server.face));
        let (all, place) = (
            programs.each_ref().map(|program| stage.operations(program)),
            stage.place(),
        );
        let [one, other] = [0, 1].map(|n| {
            let accepts = stage.accepts(&server);
            stage.op(&all[n], n as u8, accepts, &place)
        });
        let [first, second] = programs;
        let (its, its_side) = (all[1].clone(), side.clone());
        here.beside(move |_| {
            second.begins(&its, &its_side, other).expect(GOES_ON);
            goes_back::<SHIPS>((second, its, its_side))
        });
        stage.has_a_thread(2, &all[0], &first);
        first.begins(&all[0], &side, one).expect(GOES_ON);
        first.hears(&place, 1);
        stage.over(&[2], ());
        assert_eq!(tries.load(Relaxed), 2, "each of the two tries once");
        ends::a_listener_closes(&mut top().lend(), Some(side), server.listening);
        all[1].lets_go(&mut top());
        closes_all(here, &place);
        assert_eq!(fate(&way), Fate::Accepted, "what the client hears");
        goes_back::<SHIPS>((all, first, place, server.face))
    })
}
/// An accept is being tried as the last handle goes: it has looked at nothing yet. The listener is over then, and the program hears that the last handle has
/// gone. It has never said that it listens no more.
fn the_last_handle_beside_a_try_to_accept<const SHIPS: bool>() {
    Stage::<SHIPS>::with(|stage| {
        let (here, first) = (stage.here, stage.program(1));
        let server = here.listens(most(1));
        let page = waits_here::<SHIPS>();
        let waits = Arc::new(Mutex::new(Some(page.clone())));
        let (side, _) = stage.side_with(NetEnd::accepts(&server.face), Arc::default(), waits);
        let (its, place) = (stage.operations(&first), stage.place());
        let op = stage.op(&its, 1, stage.accepts(&server), &place);
        let (all, its_side) = (its.clone(), side.clone());
        here.beside(move |_| {
            first.begins(&all, &its_side, op).expect(GOES_ON);
            goes_back::<SHIPS>((first, all, its_side))
        });
        wait_for::<SHIPS>(1);
        ends::a_listener_closes(&mut top().lend(), Some(side), server.listening);
        comes(&page);
        join_all::<SHIPS>();
        // Its hidden thread does this, if the call hasn't told it.
        let first = stage.program(0);
        let want = [ended(1, 0, Why::TheLastHandleHasGone)];
        assert_eq!(first.serves(&its, &place, 1), want, "how it ended");
        its.lets_go(&mut top());
        goes_back::<SHIPS>((its, first, place, page, server.face))
    })
}
/// A client comes, the program cancels its accept, and then the last handle goes. The client is told to the program, or it hears that nobody took it.
fn a_client_a_cancel_and_the_end<const SHIPS: bool>() {
    Stage::<SHIPS>::with(|stage| {
        let here = stage.here;
        let (server, client) = (here.listens(most(1)), here.client());
        let (way, first) = (client.face.clone(), stage.program(0));
        let (side, _) = stage.side(NetEnd::accepts(&server.face));
        let (its, place) = (stage.operations(&first), stage.place());
        let op = stage.op(&its, 1, stage.accepts(&server), &place);
        let nr = op.nr();
        first.begins(&its, &side, op).expect(GOES_ON);
        stage.has_a_thread(1, &its, &first);
        here.beside(move |here| match here.connects(client, IfFull::SaysSo) {
            Ok(stands) => goes_back::<SHIPS>(stands),
            Err(why) => assert!(matches!(why, No::NobodyListens), "{why:?}"),
        });
        first.cancels(&its, &side, nr);
        ends::a_listener_closes(&mut top().lend(), Some(side), server.listening);
        goes_back::<SHIPS>(());
        let [(1, how)] = first.hears(&place, 1)[..] else {
            panic!("one operation, and one end")
        };
        stage.over(&[1], ());
        closes_all(here, &place);
        match (how.why, fate(&way)) {
            (Why::Done, Fate::Accepted) | (Why::Cancelled, Fate::Breaks | Fate::Refused) => {}
            both => panic!("what the program and the client hear: {both:?}"),
        }
        here.is_free(this());
        goes_back::<SHIPS>((its, first, place, server.face))
    })
}
/// An accept has somebody, and its program goes before it hears so. The client hears a break, and the port of the connection is free.
fn an_accept_goes_with_its_program<const SHIPS: bool>() {
    Stage::<SHIPS>::with(|stage| {
        let here = stage.here;
        let (server, client) = (here.listens(most(1)), here.client());
        let (way, first) = (client.face.clone(), stage.program(1));
        let (side, _) = stage.side(NetEnd::accepts(&server.face));
        let (its, place) = (stage.operations(&first), stage.place());
        let op = stage.op(&its, 1, stage.accepts(&server), &place);
        here.world.word[1].kill(&mut top());
        let (all, its_side) = (its.clone(), side.clone());
        here.beside(move |_| {
            let _ = first.begins(&all, &its_side, op);
            all.lets_go(&mut top());
            goes_back::<SHIPS>((first, all, its_side))
        });
        match here.connects(client, IfFull::SaysSo) {
            Ok(stands) => goes_back::<SHIPS>(stands),
            Err(why) => panic!("it listens: {why:?}"),
        }
        join_all::<SHIPS>();
        ends::a_listener_closes(&mut top().lend(), Some(side), server.listening);
        goes_back::<SHIPS>(());
        assert_eq!(fate(&way), Fate::Breaks, "nobody has ever had it");
        here.is_free(this());
        goes_back::<SHIPS>((its, place, server.face))
    })
}

// ---- a door -------------------------------------------------------------------------------------

/// One client is in the queue and another one at the door, as a program cancels that one's connect. Beside it somebody accepts the first and lets it in.
/// If the program hears "cancelled", its socket shows no connection.
fn a_cancel_beside_whoever_lets_it_in<const SHIPS: bool>() {
    Stage::<SHIPS>::with(|stage| {
        let here = stage.here;
        let server = here.listens(most(1));
        let before = here.connects(here.client(), IfFull::SaysSo);
        let (client, first) = (here.client(), stage.program(0));
        let way = client.face.clone();
        let stands = here.connects(client, IfFull::ToTheDoor).expect("a door");
        let (side, does) = stage.connects(&way, stands);
        let (its, place) = (stage.operations(&first), stage.place());
        let op = stage.op(&its, 1, does, &place);
        let nr = op.nr();
        first.begins(&its, &side, op).expect(GOES_ON);
        stage.has_a_thread(1, &its, &first);
        let accepts = server.clone();
        here.beside(move |_| {
            let it = accepts.accepts_at_once().expect("it listens");
            goes_back::<SHIPS>((it.expect("one is there"), accepts))
        });
        first.cancels(&its, &side, nr);
        let ends = first.hears(&place, 1);
        stage.over(&[1], ());
        match ends[..] {
            [it] if it == done(1, 0) => {
                assert_eq!(looks(&way).phase, Phase::Connected);
                assert_eq!(got(&place).len(), 1, "it has its connection")
            }
            [it] if it == ended(1, 0, Why::Cancelled) => {
                let phase = looks(&way).phase;
                assert_eq!(phase, Phase::Stopped, "a connection that nobody has")
            }
            ref ends => panic!("how it ended: {ends:?}"),
        }
        operations::Side::the_last_handle_goes(side, &mut top().lend());
        here.goes(server, Close::EndsTheWaits);
        goes_back::<SHIPS>((its, first, place, before))
    })
}
/// A connect stands at the door, and its program goes. Another program has the socket, and sees that it isn't connected. Nobody is let in who has gone.
fn a_connect_goes_with_its_program<const SHIPS: bool>() {
    Stage::<SHIPS>::with(|stage| {
        let here = stage.here;
        let server = here.listens(most(1));
        let before = here.connects(here.client(), IfFull::SaysSo);
        let (client, first) = (here.client(), stage.program(0));
        let way = client.face.clone();
        let stands = here.connects(client, IfFull::ToTheDoor).expect("a door");
        let (side, does) = stage.connects(&way, stands);
        let (its, place) = (stage.operations(&first), stage.place());
        let op = stage.op(&its, 1, does, &place);
        first.begins(&its, &side, op).expect(GOES_ON);
        let accepts = server.clone();
        here.beside(move |_| {
            let it = accepts.accepts_at_once().expect("it listens");
            goes_back::<SHIPS>((it.expect("one is there"), accepts))
        });
        its.lets_go(&mut top());
        goes_back::<SHIPS>(());
        join_all::<SHIPS>();
        let phase = looks(&way).phase;
        assert_eq!(phase, Phase::Stopped, "its program has gone");
        operations::Side::the_last_handle_goes(side, &mut top().lend());
        here.goes(server, Close::EndsTheWaits);
        goes_back::<SHIPS>((its, first, place, before))
    })
}
/// A connect is refused at the door, and its socket connects anew before anybody has tried the first one. That one has failed, and doesn't wait for the
/// answer of the second.
fn refused_and_connected_anew<const SHIPS: bool>() {
    refused_and_then::<SHIPS>(Phase::Connecting)
}
/// The same, and the second one is in at once. The first one has failed all the same.
fn refused_and_then_in<const SHIPS: bool>() {
    refused_and_then::<SHIPS>(Phase::Connected)
}
fn refused_and_then<const SHIPS: bool>(second: Phase) {
    Stage::<SHIPS>::with(|stage| {
        let here = stage.here;
        let (way, first) = (here.face(), stage.program(0));
        let connects = || {
            let client = here.client_with(&way);
            here.connects(client, IfFull::ToTheDoor).expect("a place")
        };
        let server = here.listens(most(1));
        let before = here.connects(here.client(), IfFull::SaysSo);
        let (side, does) = stage.connects(&way, connects());
        let (its, place) = (stage.operations(&first), stage.place());
        let op = stage.op(&its, 1, does, &place);
        first.begins(&its, &side, op).expect(GOES_ON);
        here.goes(server, Close::EndsTheWaits);
        let server = here.listens(most(1));
        let others =
            (second == Phase::Connecting).then(|| here.connects(here.client(), IfFull::SaysSo));
        let stands = connects();
        assert_eq!(looks(&way).phase, second, "the second connect");
        stage.has_a_thread(1, &its, &first);
        let ends = first.hears(&place, 1);
        assert_eq!(ends, [ended(1, 0, Why::NobodyIsThere)], "how it ended");
        assert_eq!(looks(&way).phase, second, "the second goes on");
        here.gives_up(stands);
        stage.over(&[1], (its, first, place, before, others));
        operations::Side::the_last_handle_goes(side, &mut top().lend());
        here.goes(server, Close::EndsTheWaits)
    })
}
