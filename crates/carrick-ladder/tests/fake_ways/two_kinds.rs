//! A personality whose programs have operations at pipes and at sockets has one type for both. This is all that it has to write for that.
use super::*;
use carrick_kernel::{
    AllIdle, Finding,
    lookout::{Awaits, Entry, Kind, Sight},
    operations::{
        APart, AllOperations, Ends, Here, HowItEnds, OpEnd, Operations, Pieces, PipeEnd, Side,
        Tried, Way, What, Why as Over,
    },
    pipe::Pipes,
    shown::Rests,
};
use carrick_mem::{Pooled, as_dyn};
use carrick_net::{NetAsks, NetEnd, a_connection_closes};
use carrick_sync::{Drain, Level};
use std::{marker::PhantomData, sync::OnceLock};

enum AnyEnd {
    Pipe(PipeEnd<Fake>),
    Socket(NetEnd<Fake>),
}
type OfThePipe = <PipeEnd<Fake> as OpEnd<Fake>>::Places;
type OfTheSocket = <NetEnd<Fake> as OpEnd<Fake>>::Places;
/// An entry waits at one of them.
#[derive(Default)]
struct AnyPlaces {
    pipe: OfThePipe,
    socket: OfTheSocket,
}
struct ToThePipe<W>(PhantomData<W>);
impl<K: Kind<Fake>, W: Way<K, Fake, AnyPlaces>> Way<K, Fake, OfThePipe> for ToThePipe<W> {
    fn place(entry: &Entry<K, Fake>) -> &OfThePipe {
        &W::place(entry).pipe
    }
}
struct ToTheSocket<W>(PhantomData<W>);
impl<K: Kind<Fake>, W: Way<K, Fake, AnyPlaces>> Way<K, Fake, OfTheSocket> for ToTheSocket<W> {
    fn place(entry: &Entry<K, Fake>) -> &OfTheSocket {
        &W::place(entry).socket
    }
}
struct AnyAsks {
    /// What a pipe brings along.
    pipe: (),
    /// And a socket. It's `Nothing` for an operation at a pipe.
    socket: NetAsks<Fake>,
}
impl OpEnd<Fake> for AnyEnd {
    type Places = AnyPlaces;
    type Asks = AnyAsks;
    fn looks<H: Level>(&self, at: &mut At<'_, H>) -> Sight {
        match self {
            AnyEnd::Pipe(end) => end.looks(at),
            AnyEnd::Socket(end) => end.looks(at),
        }
    }
    fn enrols<H: Level, K: Kind<Fake>, W: Way<K, Fake, AnyPlaces>>(
        &self,
        at: &mut At<'_, H>,
        entry: &Ref<Entry<K, Fake>>,
        awaits: Awaits,
    ) {
        match self {
            AnyEnd::Pipe(end) => end.enrols::<_, _, ToThePipe<W>>(at, entry, awaits),
            AnyEnd::Socket(end) => end.enrols::<_, _, ToTheSocket<W>>(at, entry, awaits),
        }
    }
    fn withdraws<H: Level>(&self, at: &mut At<'_, H>, places: &AnyPlaces) {
        match self {
            AnyEnd::Pipe(end) => end.withdraws(at, &places.pipe),
            AnyEnd::Socket(end) => end.withdraws(at, &places.socket),
        }
    }
    fn audits(&self, idle: &mut AllIdle<'_, Fake>, places: &AnyPlaces) -> Result<(), Finding> {
        match self {
            AnyEnd::Pipe(end) => end.audits(idle, &places.pipe),
            AnyEnd::Socket(end) => end.audits(idle, &places.socket),
        }
    }
    fn a_part(&self) -> APart {
        match self {
            AnyEnd::Pipe(end) => end.a_part(),
            AnyEnd::Socket(end) => end.a_part(),
        }
    }
    fn tries(&self, here: &mut Here<'_, '_, Fake>, what: What<'_, Fake, AnyAsks>) -> Tried {
        match self {
            AnyEnd::Pipe(end) => end.tries(here, what.with(|asks| &mut asks.pipe)),
            AnyEnd::Socket(end) => end.tries(here, what.with(|asks| &mut asks.socket)),
        }
    }
    fn is_left_by(&self, at: &mut At<'_, Drain>, asks: &mut AnyAsks, why: Over) {
        match self {
            AnyEnd::Pipe(end) => end.is_left_by(at, &mut asks.pipe, why),
            AnyEnd::Socket(end) => end.is_left_by(at, &mut asks.socket, why),
        }
    }
    fn closes(&self, at: &mut At<'_, Drain>) {
        match self {
            AnyEnd::Pipe(end) => end.closes(at),
            AnyEnd::Socket(end) => end.closes(at),
        }
    }
}

static HEARD: Mutex<Vec<(u8, HowItEnds)>> = Mutex::new(Vec::new());
struct Hears(u8);
impl Pooled for Hears {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
/// It wants nothing of what they bring along.
impl Ends<Fake, AnyAsks> for Hears {
    fn ends(&self, _: &mut Here<'_, '_, Fake>, how: HowItEnds) {
        HEARD.lock().unwrap().push((self.0, how))
    }
}
impl<'b> Program<'_, 'b> {
    fn here(&mut self) -> Here<'_, 'b, Fake> {
        let Program { at, me, space, .. } = self;
        Here { at, me, space }
    }
}
/// One thread of a program goes on with a read at a pipe and a receive at a socket. Each gets its own byte, and then each hears of its own end.
#[test]
fn a_pipe_and_a_socket_have_one_thread() {
    static ALL: OnceLock<AllOperations<Fake, AnyEnd>> = OnceLock::new();
    static RESTS: LazyLock<Rests<Fake>> = LazyLock::new(Rests::default);
    static PIPES: LazyLock<Pipes<Fake>> = LazyLock::new(Pipes::default);
    static HEARS: Pool<Hears> = Pool::new::<Fake>();
    let name = "two_kinds::a_pipe_and_a_socket_have_one_thread";
    on(name, 1, |program| {
        let by = program.tallies[0].clone();
        let all = AllOperations::new(program.at, &RESTS, 8).expect("there is memory");
        let all = ALL.get_or_init(|| all);
        let its = Operations::new(program.at, program.me, all, by.clone());
        let its = its.expect("there is memory");
        let (reader, writer) = PIPES.open(program.at, Pages(1), &by).expect("memory");
        let [one, other] = program.connects(4);
        let [pipe, receives, sends] = [
            AnyEnd::Pipe(PipeEnd::reads(&reader)),
            AnyEnd::Socket(NetEnd::receives(&one)),
            AnyEnd::Socket(NetEnd::sends(&one)),
        ]
        .map(|end| Side::new(program.at, all, end).expect("there is memory"));
        let begins = |program: &mut Program, nr, side, socket| {
            let hears = Ref::new(program.at, &HEARS, Hears(nr)).expect("there is memory");
            let hears = as_dyn!(hears, dyn Ends<Fake, AnyAsks>);
            let memory = Pieces::one(program.at, program.bytes(0, 1)).expect("there is memory");
            let asks = AnyAsks { pipe: (), socket };
            let new = its.operation_with(program.at, memory, asks, hears);
            let here = &mut program.here();
            let begun = its.begins(here, side, new.expect("there is memory"));
            begun.expect("it has a handle");
            program.goes_back()
        };
        let receive = || NetAsks::Receives(one.clone(), BeforeABreak::CanBeRead);
        // It does the hidden thread's rounds until it hears of one, and sleeps in them.
        let hears = |program: &mut Program, nr, bytes, why| {
            let heard = loop {
                let heard = std::mem::take(&mut *HEARD.lock().unwrap());
                if !heard.is_empty() {
                    break heard;
                }
                assert!(its.a_round(&mut program.here()), "nobody ends it");
                program.goes_back()
            };
            assert_eq!(heard, [(nr, HowItEnds { bytes, why })], "who is over")
        };
        begins(program, 1, &pipe, NetAsks::Nothing);
        begins(program, 2, &receives, receive());
        program.writes(&other, b"x");
        program.goes_back();
        hears(program, 2, 1, Over::Done);
        let mut byte = program.memory(1);
        let wrote = writer.write(program.at, program.me, &mut byte, Begins::New, |_| None);
        assert_eq!(wrote.bytes, 1);
        program.goes_back();
        hears(program, 1, 1, Over::Done);
        begins(program, 3, &pipe, NetAsks::Nothing);
        begins(program, 4, &receives, receive());
        program.lets_go(other);
        hears(program, 4, 0, Over::NobodyIsThere);
        writer.close(&mut program.at.lend());
        program.goes_back();
        hears(program, 3, 0, Over::NobodyIsThere);
        Side::the_last_handle_goes(pipe, &mut program.at.lend());
        a_connection_closes(&mut program.at.lend(), [receives, sends], one);
        its.lets_go(program.at);
        drop((its, reader));
        program.goes_back()
    })
}
