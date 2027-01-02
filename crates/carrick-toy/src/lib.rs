//! A small personality, with few calls: write a line to one of two outputs, or 16 times over, or only if there is room, look at an output, copy
//! from the input to the output, or only if something is there, exit,
//! start a program in a container of its own or in the same one and wait for it or not, kill it, go on twice, pass a token in two ways, count what the whole kernel
//! has in use, read a file of its image, go down its kernel stack, and break up all free memory. It shows that nothing in the core belongs to Linux: it needs no crate of Linux's, and neither does a kernel file that has only this one.
#![no_std]

pub mod hoard;
#[cfg(carrick_planted)]
pub mod mistakes;

use carrick_arch::{Arch, PAGE, Pages, Rights, UserRegs, UserVa, VaRange};
use carrick_files::{FileEnd, Kind, Name, Node, ReadEnd};
use carrick_kernel::*;
use carrick_mem::*;
use carrick_sync::{
    Alerts, At, Current, Drain, Ended, FamilyL, Gate, Killed, Law, Level, Locked, ObjectL, State,
    Top, Until,
};
use carrick_wire::{
    End, How, Out, PersonalityName, Racy, StartError, WallDeadline, WallTime, atomics, index, sent,
    stop, wrong,
};
use core::{
    convert::Infallible,
    fmt::Write,
    hint::{black_box, spin_loop},
    mem::{offset_of, replace},
    ops::ControlFlow,
    sync::atomic::{AtomicBool, AtomicU32, Ordering::Relaxed},
    time::Duration,
};
use hoard::{Free, Hoard};

pub const TOY: PersonalityName = PersonalityName::of(b"toy");
/// The same calls, and its programs have a page with the time at [`CLOCK`].
pub const TOY_WITH_A_CLOCK: PersonalityName = PersonalityName::of(b"toy+clock");
/// Behind a program's code and its stack.
pub const CLOCK: u64 = UserVa::LOWEST.get() + 2 * PAGE as u64;
/// How long the counter has run, in nanoseconds: 64 bits, and the high 32 of them once more.
pub const SINCE: u64 = CLOCK + offset_of!(Clock, since) as u64;
/// What the wall clock shows, in the same way. It doesn't begin at a multiple of 8.
pub const WALL: u64 = CLOCK + offset_of!(Clock, wall) as u64;

/// Answers with how many bytes went out. If some did and the rest can't, only the next call hears why.
pub const WRITE_LINE: u64 = 1;
pub const EXIT: u64 = 2;
pub const START: u64 = 3;
/// Takes nothing. Waits for the token, hands it on, and answers with how often that has been done in all, this
/// time included. Whoever did so last has to let somebody else go first.
pub const PASS: u64 = 4;
/// As `START`, and answers 0 at once. Both programs have the same streams.
pub const START_BESIDE: u64 = 5;
/// As `WRITE_LINE`, but to standard error.
pub const WRITE_ERROR: u64 = 6;
/// Takes nothing. Kills the program that it has started last, if there is one, and answers 0 at once.
pub const KILL: u64 = 7;
/// As `PASS`, but answers with how often two CPUs have met at the token: one was told to wait for it while another was
/// already on its way to hand it on. On one CPU that never happens.
pub const MEET: u64 = 8;
/// As `WRITE_LINE`, but all of the line [`AGAIN`] times. A program has two pages, and this way one call can still write
/// more than a stream holds.
pub const WRITE_AGAIN: u64 = 9;
pub const AGAIN: usize = 16;
/// Takes nothing. Ends the program, and its exit code is what a look at its standard output has found: [`HAS_ROOM`] and
/// [`IS_BROKEN`], or 0.
pub const LOOK: u64 = 10;
pub const HAS_ROOM: u32 = 1;
pub const IS_BROKEN: u32 = 2;
/// Takes nothing. A copy of the program goes on beside it, in the same container and with the same streams. The answer is
/// 0 there, and 1 here.
pub const FORK: u64 = 11;
/// As `WRITE_LINE`, but it doesn't wait for the host. If there is no room for the line, nothing goes out.
pub const WRITE_NOW: u64 = 12;
/// Writes an [`InUse`] to the range, and answers 0. It waits until nobody else does anything: every other CPU sleeps, and no
/// thread waits for one. So a program that computes for ever makes it wait for ever, and so do two programs that ask at once.
/// [What it can't see](Cx::out_if_alone).
pub const COUNT: u64 = 13;
/// Reads the first file that lies in the root folder of the program's image, from its beginning, until the range is full or
/// the file ends. Answers with how long the file is.
pub const READ_FIRST: u64 = 14;
/// Reads from standard input into the range, writes just that to standard output, and answers with how many bytes it was. 0 is
/// the end.
pub const COPY: u64 = 15;
/// As `COPY`, but it doesn't wait for bytes.
pub const COPY_NOW: u64 = 16;
/// Uses at least so many bytes of the kernel's stack beside what the call itself needs, and answers 0 once it's back from there.
/// All of them have a [`MARK`] then. With 0 as its second argument it goes down in many small frames. With anything else it asks
/// for no number, and there is one frame that is larger than a stack: [`TOO_LARGE`].
///
/// Nobody refuses too much. The thread runs over the end of its stack then, as with a mistake in the kernel.
pub const GO_DOWN: u64 = 17;
/// Takes nothing. Sleeps until standard input has bytes or ends, and leaves them there. The answer is 1, or 0 at the end.
pub const AWAIT: u64 = 19;
/// From now on [`APART`] frames of the whole machine are free, and no two of them are side by side. Then it writes the range to standard
/// output, and copies its input there. At the end of that, all the other frames are free again. The answer is [`WAS_APART`], or 0 if two
/// were side by side all the same.
pub const HOARD: u64 = 18;
pub const APART: usize = 4_000;
/// Takes nothing, and answers how long the counter has run, in nanoseconds.
pub const NOW: u64 = 20;
/// Sleeps for so many nanoseconds, and answers 0.
pub const SLEEP: u64 = 21;
/// Has the counter run for so many nanoseconds? 1 is yes, and 0 is no.
pub const IS_OVER: u64 = 22;
/// Does the wall clock show so many nanoseconds, or more? 1 is yes, and 0 is no.
pub const WALL_IS_THERE: u64 = 23;
/// Goes on as another program, in new memory: that many bytes of code from the caller's. It answers only if it can't.
pub const EXEC: u64 = 24;
/// Asks for the right to write to the page that begins there, beside reading it. It answers 0, or refuses if nobody may ever write there.
pub const LET_ME_WRITE: u64 = 25;
/// Takes nothing, and never comes back. It is for two callers on two CPUs. Once each is on a CPU and stays there, the first takes the kernel's lock
/// for good, and the second wants it in `wants_the_lock`. So that one waits there until the machine is stopped.
pub const JAM: u64 = 26;
/// As `START`, but the program is a process of the caller's own container, and nobody asks a personality for it. It refuses a program that
/// doesn't load, as `START` does.
pub const START_INSIDE: u64 = 27;
/// Not a number that a refusal has.
pub const WAS_APART: u32 = 42;
/// Nothing else in a machine's memory has many of these in a row.
pub const MARK: u64 = 0x5bad_57ac_c0de_d017;
/// The stack below begins 32 KiB below the top of this one, and has 16. So the lowest byte of such a frame would be in there.
pub const TOO_LARGE: usize = 40 << 10;
carrick_wire::record! {
    /// What [`COUNT`] finds.
    ///
    /// Bare: `free` is a count of frames.
    pub struct InUse {
        pub out: Out,
        /// So many frames nobody has. What the kernel keeps for later isn't free.
        pub free: u64,
    }
}
/// Bytes in a toy program. They cross the kernel's stack, which is small.
pub const MAX_CODE: usize = 384;

/// Where a toy program keeps a call's number and arguments. Each CPU's registers say.
pub trait ToyRegs: UserRegs {
    fn call(&self) -> [u64; 3];
    fn answer(&mut self, value: u64);
}
#[cfg(any(target_arch = "x86_64", not(target_os = "none")))]
impl ToyRegs for carrick_cpu_x86::Regs {
    fn call(&self) -> [u64; 3] {
        [self.rax, self.rdi, self.rsi]
    }
    fn answer(&mut self, value: u64) {
        self.rax = value
    }
}
#[cfg(any(target_arch = "aarch64", not(target_os = "none")))]
impl ToyRegs for carrick_cpu_arm64::Regs {
    fn call(&self) -> [u64; 3] {
        [self.general[8], self.general[0], self.general[1]]
    }
    fn answer(&mut self, value: u64) {
        self.general[0] = value
    }
}
/// The toy's error codes. They count down from the top, so a program can tell them from a length.
#[repr(u64)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    NoSuchCall = u64::MAX,
    BadAddress = u64::MAX - 1,
    NoOutput = u64::MAX - 2,
    NoMemory = u64::MAX - 3,
    /// The program never started, or it didn't end by itself. So there is no exit code.
    NoStart = u64::MAX - 4,
    /// `WRITE_NOW` found no room.
    NoRoom = u64::MAX - 5,
    /// The program has no image, or there is no file in the root folder, or the image is damaged.
    NoFile = u64::MAX - 6,
    /// The program has no input, or the host can't say what comes next.
    NoInput = u64::MAX - 7,
    /// `COPY_NOW` found nothing.
    NotYet = u64::MAX - 8,
}
/// Why a call returned early. A dying thread gets no answer, because nobody will read it.
enum Early {
    Refused(Refusal),
    /// A page of the program itself has no memory. So the program ends.
    OutOfMemory,
    Dying,
}
impl From<Refusal> for Early {
    fn from(r: Refusal) -> Self {
        Early::Refused(r)
    }
}
impl From<TakeError> for Early {
    fn from(why: TakeError) -> Self {
        match why {
            TakeError::NoMemory => NoMemory.into(),
            TakeError::Killed(why) => why.into(),
        }
    }
}
impl From<NoMemory> for Early {
    fn from(_: NoMemory) -> Self {
        Early::Refused(Refusal::NoMemory)
    }
}
impl From<FileEnd> for Early {
    fn from(why: FileEnd) -> Self {
        match why {
            FileEnd::Ended(why) => why.into(),
            FileEnd::NoMemory => NoMemory.into(),
            FileEnd::Damaged
            | FileEnd::OtherKind
            | FileEnd::Gone
            | FileEnd::Perm
            | FileEnd::Denied
            | FileEnd::TooLong => Refusal::NoFile.into(),
        }
    }
}
impl From<NotTaken> for Early {
    fn from(why: NotTaken) -> Self {
        match why {
            NotTaken::TooLong => Refusal::NoStart.into(),
            NotTaken::NoRoom => NoMemory.into(),
            NotTaken::Access(why) => StreamEnd::from(why).into(),
        }
    }
}
impl From<NoFork> for Early {
    fn from(why: NoFork) -> Self {
        match why {
            NoFork::NoMemory => NoMemory.into(),
            NoFork::TooMany => Refusal::NoStart.into(),
            NoFork::Killed(why) => why.into(),
        }
    }
}
impl From<Killed> for Early {
    fn from(_: Killed) -> Self {
        Early::Dying
    }
}
impl From<Ended> for Early {
    fn from(e: Ended) -> Self {
        match e {
            // The toy accepts no alerts, and whoever sets a deadline looks for it itself.
            Ended::Killed(_) | Ended::Attention(_) | Ended::TimedOut => Early::Dying,
        }
    }
}
impl From<StreamEnd> for Early {
    fn from(e: StreamEnd) -> Self {
        match e {
            StreamEnd::Ended(e) => e.into(),
            StreamEnd::Fault => Early::Refused(Refusal::BadAddress),
            StreamEnd::Host(_) => Early::Refused(Refusal::NoOutput),
            StreamEnd::NoMemory => Early::OutOfMemory,
        }
    }
}

atomics! {
    /// The page with the time, as a program sees it.
    pub struct Clock {
        /// Zeros.
        nothing: [AtomicU32; 2],
        since: Halves,
        wall: Halves,
    }
}
impl ClockFace for Clock {
    fn show<A: Arch>(&self, now: Now) {
        self.since.show::<A>(nanoseconds(now.since_zero));
        self.wall.show::<A>(now.wall.0.cast_unsigned())
    }
}
/// Bare: a number for a program. It's right for 584 years.
fn nanoseconds(time: Duration) -> u64 {
    u64::try_from(time.as_nanos()).unwrap_or(u64::MAX)
}

pub struct Toy<S: Sys> {
    /// Of the kind that a program of this one starts: the same.
    name: PersonalityName,
    clocks: Option<ClockPages<S, Clock>>,
    threads: Pool<ToyThread<S>>,
    processes: Pool<ToyProcess<S>>,
    token: Gate<Token, ObjectL, S>,
    never: Gate<Never, ObjectL, S>,
    /// A child is committed under this. No toy ever asks for its children, so there is nothing in it. Its lock is the kernel's one lock.
    family: Locked<Family, FamilyL, S>,
    passed: fn(),
    /// How many are in `MEET` and haven't had the token's lock yet.
    coming: AtomicU32,
    /// In `MEET`, whoever is refused has the token's lock.
    refuses: AtomicBool,
    /// How far the two in `JAM` are.
    jam: AtomicU32,
}
/// How often one in `MEET` looks for the other at most. That one may be on the same CPU, or have ended.
const LOOKS: u32 = 10_000;
impl<S: Sys> Toy<S> {
    /// Calls `passed` each time that somebody has handed the token on.
    pub fn new(passed: fn()) -> Self {
        Toy {
            name: TOY,
            clocks: None,
            threads: Pool::new::<S>(),
            processes: Pool::new::<S>(),
            token: Gate::new(Token::default()),
            never: Gate::new(Never),
            family: Locked::new(Family),
            passed,
            coming: AtomicU32::new(0),
            refuses: AtomicBool::new(false),
            jam: AtomicU32::new(0),
        }
    }
    /// For a program whose memory is its own, if its kind has one.
    fn new_clock(
        &'static self,
        at: &mut At<'_, Top>,
    ) -> Result<Option<ClockMemory<S, Clock>>, TakeError> {
        let clocks = self.clocks.as_ref();
        clocks.map(|clocks| clocks.new_page(at)).transpose()
    }
    fn roles(
        &'static self,
        at: &mut At<'_, Top>,
        stdio: [Option<Ref<Stream<S>>>; 3],
        image: Option<ImageBytes>,
        clock: Option<ClockMemory<S, Clock>>,
    ) -> Result<Roles<S>, TakeError>
    where
        <S::A as Arch>::Regs: ToyRegs,
    {
        let stdio = Locked::new(Stdio(stdio));
        let process = ToyProcess {
            stdio,
            image,
            clock,
        };
        let process = Ref::new(at, &self.processes, process)?;
        let number = self.token.with(at, |token, _| {
            token.threads += 1;
            token.threads
        });
        let thread = ToyThread {
            toy: self,
            number,
            process: process.clone(),
            child: Locked::new(Child(None)),
        };
        let thread = Ref::new(at, &self.threads, thread)?;
        Ok(Roles {
            process: as_dyn!(process, dyn ProcessRole<S>),
            thread: as_dyn!(thread, dyn ThreadRole<S>),
        })
    }
}
struct Family;
impl Law for Family {
    /// Nobody waits for it.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}

#[derive(Default)]
struct Token {
    /// How often it has been handed on.
    passes: u64,
    /// The thread that did so last. 0 is none.
    last: u64,
    /// How many threads there ever were. Each has its number from here.
    threads: u64,
    /// What `MEET` answers with.
    meetings: u64,
}
/// What the token said when it was handed on.
struct Handed {
    passes: u64,
    meetings: u64,
}
impl State for Token {
    type Shared = ();
    /// The number of the thread that wants it.
    type Want = u64;
    type Got = Handed;
    const NAME: &'static str = "the toy's token";
    fn ready(&self, _: &(), who: &u64) -> bool {
        self.last != *who
    }
    /// Whoever gets it has handed it on at once.
    fn take(&mut self, _: &(), who: &u64) -> Handed {
        self.last = *who;
        self.passes += 1;
        Handed {
            passes: self.passes,
            meetings: self.meetings,
        }
    }
}
/// What a load waits for that is stuck.
struct Never;
impl State for Never {
    type Shared = ();
    type Want = ();
    type Got = ();
    const NAME: &'static str = "a toy program's code";
    fn ready(&self, _: &(), (): &()) -> bool {
        false
    }
    fn take(&mut self, _: &(), (): &()) {}
}
impl<S: Sys> Named for Toy<S> {
    const NAME: PersonalityName = TOY;
}
impl<S: Sys> Linked<S> for Toy<S>
where
    <S::A as Arch>::Regs: ToyRegs,
{
    fn make(_: &Kinds<S>, _: &mut At<'_, Top>) -> Result<Self, TakeError> {
        Ok(Toy::new(|| ()))
    }
}
impl<S: Sys> Personality<S> for Toy<S>
where
    <S::A as Arch>::Regs: ToyRegs,
{
    fn admit(
        &'static self,
        at: &mut At<'_, Top>,
        what: &Launch<S>,
    ) -> Result<Roles<S>, StartError> {
        let clock = self.new_clock(at)?;
        Ok(self.roles(at, what.stdio.clone(), what.image, clock)?)
    }
    /// Nothing of its own waits.
    fn audit(&self, _: &mut AllIdle<'_, S>) -> Result<(), Finding> {
        Ok(())
    }
}
/// [`TOY_WITH_A_CLOCK`]: a toy whose programs have a page with the time. Each name in a kernel file has a type of its own.
pub struct ToyWithAClock<S: Sys>(Toy<S>);
impl<S: Sys> ToyWithAClock<S> {
    pub fn new(kinds: &Kinds<S>) -> Self {
        ToyWithAClock(Toy {
            name: Self::NAME,
            clocks: Some(kinds.clock_pages()),
            ..Toy::new(|| ())
        })
    }
}
impl<S: Sys> Named for ToyWithAClock<S> {
    const NAME: PersonalityName = TOY_WITH_A_CLOCK;
}
impl<S: Sys> Linked<S> for ToyWithAClock<S>
where
    <S::A as Arch>::Regs: ToyRegs,
{
    fn make(kinds: &Kinds<S>, _: &mut At<'_, Top>) -> Result<Self, TakeError> {
        Ok(ToyWithAClock::new(kinds))
    }
}
impl<S: Sys> Personality<S> for ToyWithAClock<S>
where
    <S::A as Arch>::Regs: ToyRegs,
{
    fn admit(
        &'static self,
        at: &mut At<'_, Top>,
        what: &Launch<S>,
    ) -> Result<Roles<S>, StartError> {
        self.0.admit(at, what)
    }
    fn audit(&self, idle: &mut AllIdle<'_, S>) -> Result<(), Finding> {
        self.0.audit(idle)
    }
}
/// New pages, for a personality that keeps nothing with them.
pub fn map_pages<S: Sys>(
    space: &Space<S>,
    at: &mut At<'_, Top>,
    me: &Current<'_, S>,
    range: VaRange,
    rights: Rights,
) -> Result<(), MapError> {
    let new = NewMapping {
        rights: Some(rights),
        mark: carrick_mem::Mark::default(),
        what: Mapped::Private(None),
    };
    space.change(at, me, |all, at| all.map(at, me, range, new))
}
/// Other rights for all of `range`.
pub fn allow<S: Sys>(
    space: &Space<S>,
    at: &mut At<'_, Top>,
    me: &Current<'_, S>,
    range: VaRange,
    rights: Option<Rights>,
) -> Result<(), MapError> {
    space.change(at, me, |all, at| {
        all.protect(at, me, range, |part| {
            let mark = part.mark;
            Some(Allowed { rights, mark })
        })
    })
}
/// Maps a page with `code`, the lowest that a program may have, and one behind it for a stack. The program begins with
/// the first byte.
pub fn load_code<S: Sys>(cx: &mut Cx<'_, S>, code: &[u8]) -> Result<(), StartError> {
    let space = &cx.space;
    let mut page = |n: usize| {
        let at = UserVa::LOWEST.get() + (n * PAGE) as u64;
        let rights = Rights {
            write: true,
            execute: false,
        };
        let start = UserVa::new(at).ok_or(StartError::BadProgram)?;
        let page = VaRange {
            start,
            pages: Pages(1),
        };
        let done = map_pages(space, &mut cx.at, &cx.me, page, rights);
        done.map(|()| start).map_err(StartError::from)
    };
    let (start, stack) = (page(0)?, page(1)?);

    let mut copy = [0; MAX_CODE];
    let copy = copy.get_mut(..code.len()).ok_or(StartError::BadProgram)?;
    copy.copy_from_slice(code);
    let to = range_of(start.get(), copy.len()).ok_or(StartError::BadProgram)?;
    Transfer::new(space, to)
        .put(&mut cx.at, &cx.me, &Racy::of(copy))
        .map_err(|e| match e {
            AccessError::Killed(_) => StartError::Killed,
            AccessError::NoMemory => StartError::NoMemory,
            AccessError::Fault { .. } => StartError::BadProgram,
        })?;
    let run = Some(Rights {
        write: false,
        execute: true,
    });
    let page = VaRange {
        start,
        pages: Pages(1),
    };
    allow(space, &mut cx.at, &cx.me, page, run)?;

    let top = UserVa::new(stack.get() + PAGE as u64).ok_or(StartError::BadProgram)?;
    *cx.regs() = UserRegs::start(start, top);
    Ok(())
}

/// A program that the caller has in its memory.
fn its_code<'c, S: Sys>(
    cx: &mut Cx<'_, S>,
    program: UserRange,
    code: &'c mut [u8; MAX_CODE],
) -> Result<&'c mut [u8], Early> {
    let mut from = Transfer::new(&cx.space, program);
    let code = code.get_mut(..from.left()).ok_or(Refusal::NoStart)?;
    from.get(&mut cx.at, &cx.me, &Racy::of(code))
        .map_err(StreamEnd::from)?;
    Ok(code)
}
struct ToyThread<S: Sys> {
    toy: &'static Toy<S>,
    number: u64,
    process: Ref<ToyProcess<S>>,
    child: Locked<Child<S>, ObjectL, S>,
}
/// The program that it has started last.
struct Child<S: Sys>(Option<Ref<Process<S>>>);
impl<S: Sys> Law for Child<S> {
    /// Nobody waits for it here.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<S: Sys> Pooled for ToyThread<S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl<S: Sys> ToyThread<S> {
    fn write_line(
        &self,
        cx: &mut Cx<'_, S>,
        out: &Option<Ref<Stream<S>>>,
        line: UserRange,
        times: usize,
    ) -> Result<u64, Early> {
        let Some(out) = out else {
            return Ok((line.len() * times) as u64);
        };
        let mut done = 0;
        for _ in 0..times {
            let mut from = Transfer::new(&cx.space, line);
            while from.left() > 0 {
                match out.write(&mut cx.at, &cx.me, &mut from, Until::default()) {
                    Ok(n) => done += n,
                    // The next call hears why.
                    Err(_) if done > 0 => return Ok(done as u64),
                    Err(why) => return Err(why.into()),
                }
            }
        }
        Ok(done as u64)
    }
    fn write_now(
        &self,
        cx: &mut Cx<'_, S>,
        out: &Option<Ref<Stream<S>>>,
        line: UserRange,
    ) -> Result<u64, Early> {
        let out = out.as_ref().ok_or(Refusal::NoOutput)?;
        let mut from = Transfer::new(&cx.space, line);
        let sent = out.write_at_once(&mut cx.at, &cx.me, &mut from)?;
        Ok(sent.ok_or(Refusal::NoRoom)? as u64)
    }
    fn copy(
        &self,
        cx: &mut Cx<'_, S>,
        [input, out]: [&Option<Ref<Stream<S>>>; 2],
        by: UserRange,
        waits: bool,
    ) -> Result<u64, Early> {
        let input = input.as_ref().ok_or(Refusal::NoInput)?;
        let mut to = Transfer::new(&cx.space, by);
        let read = if waits {
            let read = input.read(&mut cx.at, &cx.me, &mut to, Until::default());
            read.map(Some)
        } else {
            input.read_at_once(&mut cx.at, &cx.me, &mut to)
        };
        let n = match read {
            Ok(n) => n.ok_or(Refusal::NotYet)?,
            Err(StreamEnd::Host(_)) => return Err(Refusal::NoInput.into()),
            Err(why) => return Err(why.into()),
        };
        let some = by.split_at(n).ok_or(Refusal::BadAddress)?.0;
        self.write_line(cx, out, some, 1)
    }
    fn await_bytes(
        &self,
        cx: &mut Cx<'_, S>,
        input: &Option<Ref<Stream<S>>>,
    ) -> Result<u64, Early> {
        let input = input.as_ref().ok_or(Refusal::NoInput)?;
        let found = input.wait_for_bytes(&mut cx.at, &cx.me, Until::default());
        match found.map_err(StreamEnd::from)? {
            Found::Bytes { .. } => Ok(1),
            Found::Over => Ok(0),
            Found::Broken(_) => Err(Refusal::NoInput.into()),
            Found::Nothing => stop("it has waited for something"),
        }
    }
    fn hoard(
        &self,
        cx: &mut Cx<'_, S>,
        [input, out]: [&Option<Ref<Stream<S>>>; 2],
        line: UserRange,
    ) -> Result<u64, Early> {
        /// Whoever wants more than a page in one piece finds nothing.
        fn are_apart<S: Sys>(at: &mut At<'_, Top>) -> bool {
            Array::<u8, S>::new().reserve(at, PAGE + 1).is_err()
        }
        let free = S::memory().frames.free(&mut cx.at.lend());
        let mut hoard = Hoard::<S>::new(&mut cx.at, (free.0 * PAGE) as u64);
        hoard.leave(&mut cx.at, Free::Apart(APART), None, None);
        let before = are_apart::<S>(&mut cx.at);
        self.write_line(cx, out, line, 1)?;
        while self.copy(cx, [input, out], line, true)? > 0 {}
        let after = are_apart::<S>(&mut cx.at);
        hoard.give_back(&mut cx.at);
        let were = before && after;
        Ok(if were { WAS_APART.into() } else { 0 })
    }
    /// Whoever else is about to go to sleep needs no word from us, and nobody tells us once all of them do. So this looks
    /// again and again, as `meet` does.
    fn count(&self, cx: &mut Cx<'_, S>, into: UserRange) -> Result<u64, Early> {
        let frames = &S::memory().frames;
        let (out, free) = loop {
            // The pockets first: a CPU that is asked for its own wakes for that.
            let free = frames.free_without_pockets(&mut cx.at.lend());
            if let (Some(free), Some(out)) = (free, cx.out_if_alone()) {
                break (out, free.0 as u64);
            }
            cx.breathe()?;
            spin_loop()
        };
        let mut to = Transfer::new(&cx.space, into);
        if to.left() != size_of::<InUse>() {
            return Err(Refusal::BadAddress.into());
        }
        sent(InUse { out, free }, |from| to.put(&mut cx.at, &cx.me, from))
            .map_err(StreamEnd::from)?;
        Ok(0)
    }
    fn read_first(&self, cx: &mut Cx<'_, S>, into: UserRange) -> Result<u64, Early> {
        let image = self.process.image.ok_or(Refusal::NoFile)?;
        let file = first_file(cx, image)?.ok_or(Refusal::NoFile)?;
        let mut to = Transfer::new(&cx.space, into);
        let (at, me) = (&mut cx.at, &cx.me);
        file.read(at, me, 0, &mut to, Until::default())
            .map_err(|why| match why {
                ReadEnd::File(why) => why.into(),
                ReadEnd::Memory(why) => Early::from(StreamEnd::from(why)),
            })?;
        let asker = carrick_files::Asker::new(me, self);
        Ok(file.attr(at, &asker, Until::default())?.size)
    }
    fn pass(&self, cx: &mut Cx<'_, S>) -> Result<u64, Early> {
        let token = &self.toy.token;
        let handed = token.wait(&mut cx.at, &cx.me, self.number, Until::default())?;
        (self.toy.passed)();
        Ok(handed.passes)
    }
    /// Nothing interrupts a thread between its two steps here. So if one is refused while another has done only the
    /// first, that one is on another CPU, and is the next to hand the token on. A gate that looks and queues in two
    /// holds of its lock would let it in between them. So that this isn't left to chance, we keep the lock until it
    /// stands in line there.
    ///
    /// Those steps are only a few instructions apart, so two CPUs seldom come there together. So whoever will be refused
    /// waits for the other's first step, and that one waits with its second until the lock is taken.
    fn meet(&self, cx: &mut Cx<'_, S>) -> Result<u64, Early> {
        let Toy {
            token,
            coming,
            refuses,
            ..
        } = self.toy;
        if token.with(&mut cx.at, |token, _| token.ready(&(), &self.number)) {
            coming.fetch_add(1, Relaxed);
            // It keeps its CPU, or whoever has the lock would wait for a thread that doesn't run.
            for _ in (0..LOOKS).take_while(|_| !refuses.load(Relaxed)) {
                spin_loop()
            }
        } else {
            for _ in (0..LOOKS).take_while(|_| coming.load(Relaxed) == 0) {
                cx.breathe()?;
                spin_loop()
            }
            coming.fetch_add(1, Relaxed);
        }
        let gate = token;
        let look = |token: &mut Token, at: &mut At<'_, ObjectL>| {
            let others = coming.fetch_sub(1, Relaxed) > 1;
            if others && !token.ready(&(), &self.number) {
                refuses.store(true, Relaxed);
                while !gate.others_want_it(at) {
                    spin_loop()
                }
                refuses.store(false, Relaxed);
                token.meetings += 1
            }
            Ok(())
        };
        let until = Until::default();
        let Ok::<_, Infallible>(handed) =
            token.wait_unless(&mut cx.at, &cx.me, self.number, until, look);
        let handed = handed?;
        (self.toy.passed)();
        Ok(handed.meetings)
    }
    fn jam(&self, cx: &mut Cx<'_, S>) -> Result<u64, Early> {
        const BOTH_CAME: u32 = 2;
        const FIRST_STAYS: u32 = 3;
        const BOTH_STAY: u32 = 4;
        const LOCKED: u32 = 5;
        let jam = &self.toy.jam;
        let is_first = jam.fetch_add(1, Relaxed) == 0;
        let before = if is_first { BOTH_CAME } else { FIRST_STAYS };
        while jam.load(Relaxed) < before {
            cx.breathe()?;
            spin_loop()
        }
        // From here on this thread doesn't breathe, so it stays on its CPU. The other one goes on only after that, so it is on another CPU. And
        // whoever breathes may take the kernel's lock, and would wait for it there.
        if is_first {
            jam.store(FIRST_STAYS, Relaxed);
            while jam.load(Relaxed) < BOTH_STAY {
                spin_loop()
            }
            self.toy.family.with(&mut cx.at, |_, _| {
                jam.store(LOCKED, Relaxed);
                while jam.load(Relaxed) == LOCKED {
                    spin_loop()
                }
            });
            return Ok(0);
        }
        jam.store(BOTH_STAY, Relaxed);
        while jam.load(Relaxed) < LOCKED {
            spin_loop()
        }
        Ok(wants_the_lock(&self.toy.family, cx))
    }
    /// The program is code in the caller's memory. Returns its exit code once it has ended.
    fn start(&self, cx: &mut Cx<'_, S>, program: UserRange) -> Result<u64, Early> {
        let child = self.start_beside(cx, program)?;
        let end = child.closed(&mut cx.at, &cx.me, Until::default())?;
        if end.how != How::Exited {
            return Err(Refusal::NoStart.into());
        }
        Ok(end.code.into())
    }
    fn start_beside(
        &self,
        cx: &mut Cx<'_, S>,
        program: UserRange,
    ) -> Result<Ref<Process<S>>, Early> {
        let mut code = [0; MAX_CODE];
        let code = its_code(cx, program, &mut code)?;
        let payload = Bytes::new(&mut cx.at, code)?.share(&mut cx.at)?;
        let stdio = self.process.streams(&mut cx.at);
        let child = cx
            .kernel()
            .launch(
                &mut cx.at,
                self.toy.name,
                Launch {
                    payload,
                    stdio,
                    image: self.process.image,
                    most_threads: None,
                },
            )
            .or(Err(Refusal::NoStart))?;
        self.child
            .with(&mut cx.at, |last, _| last.0 = Some(child.clone()));
        Ok(child)
    }
    /// Its code is copied once, and that copy counts for the container until the program has loaded.
    fn start_inside(&self, cx: &mut Cx<'_, S>, program: UserRange) -> Result<u64, Early>
    where
        <S::A as Arch>::Regs: ToyRegs,
    {
        if program.len() > MAX_CODE {
            return Err(Refusal::NoStart.into());
        }
        let what = cx.description_from(program)?;
        let stdio = self.process.streams(&mut cx.at);
        let clock = self.toy.new_clock(&mut cx.at)?;
        let roles = self
            .toy
            .roles(&mut cx.at, stdio, self.process.image, clock)?;
        let ready = cx.launch_inside(roles, what)?;
        let child = self.toy.family.with(&mut cx.at, |_, at| {
            ready.commit(at, |_| Ok::<_, Killed>(()))
        });
        let child = child?.process;
        let loaded = child.loaded_or_gone(&mut cx.at, &cx.me, Until::default())?;
        loaded.or(Err(Refusal::NoStart))?;
        let end = child.closed(&mut cx.at, &cx.me, Until::default())?;
        match end.how {
            How::Exited => Ok(end.code.into()),
            How::Faulted | How::Killed | How::OutOfMemory => Err(Refusal::NoStart.into()),
        }
    }
    /// The answer to [`LET_ME_WRITE`].
    fn let_it_write(&self, cx: &mut Cx<'_, S>, page: u64) -> Result<u64, Early> {
        const REFUSED: Early = Early::Refused(Refusal::BadAddress);
        let start = UserVa::new(page).ok_or(REFUSED)?;
        let pages = Pages(1);
        let rights = Rights {
            write: true,
            execute: false,
        };
        let range = VaRange { start, pages };
        match allow(&cx.space, &mut cx.at, &cx.me, range, Some(rights)) {
            Ok(()) => Ok(0),
            Err(MapError::NoMemory) => Err(NoMemory.into()),
            Err(MapError::Refused) => Err(REFUSED),
            Err(MapError::Killed(why)) => Err(why.into()),
        }
    }
    /// The code, and the page with the time if its programs have one.
    fn load_program(&self, cx: &mut Cx<'_, S>, code: &[u8]) -> Result<(), StartError> {
        load_code(cx, code)?;
        let Some(clock) = &self.process.clock else {
            return Ok(());
        };
        let start = UserVa::new(CLOCK).ok_or(StartError::BadProgram)?;
        let range = VaRange {
            start,
            pages: Pages(1),
        };
        let new = clock.mapping(carrick_mem::Mark::default());
        let mapped = (cx.space).change(&mut cx.at, &cx.me, |all, at| {
            all.map(at, &cx.me, range, new)
        });
        Ok(mapped?)
    }
    /// The old memory has gone before the new program is there. So if that can't be loaded, the process ends.
    fn exec(&self, cx: &mut Cx<'_, S>, program: UserRange) -> Result<(), Early> {
        let mut code = [0; MAX_CODE];
        let code = its_code(cx, program, &mut code)?;
        let new = Space::new(&mut cx.at)?;
        let sole = cx.narrow()?;
        let old = cx.commit_space(&sole, new);
        cx.reopen(sole);
        if let Some(lent) = old.leaves(&mut cx.at, &cx.me) {
            lent.release(&mut cx.at)
        }
        if self.load_program(cx, code).is_err() {
            cx.end_process(End {
                how: How::Faulted,
                code: 0,
            })
        }
        Ok(())
    }
    fn fork(&self, cx: &mut Cx<'_, S>) -> Result<u64, Early>
    where
        <S::A as Arch>::Regs: ToyRegs,
    {
        let stdio = self.process.streams(&mut cx.at);
        let roles = self.toy.roles(
            &mut cx.at,
            stdio,
            self.process.image,
            self.process.clock.clone(),
        )?;
        let ready = cx.fork(roles, |_| Goes::Too, |regs| regs.answer(0))?;
        let family = &self.toy.family;
        let child = family.with(&mut cx.at, |_, at| {
            ready.commit(at, |_| Ok::<_, Killed>(()))
        });
        drop(child?);
        Ok(1)
    }
    fn sleep(&self, cx: &mut Cx<'_, S>, time: Duration) -> Result<u64, Early> {
        let until = Until {
            deadline: cx.kernel().deadline(cx.moment_after(time)),
            ..Until::default()
        };
        match self.toy.never.wait(&mut cx.at, &cx.me, (), until) {
            Err(Ended::TimedOut) => Ok(0),
            other => Ok(other.map(|()| 0)?),
        }
    }
    fn kill(&self, cx: &mut Cx<'_, S>) {
        let child = self.child.with(&mut cx.at, |last, _| last.0.clone());
        if let Some(child) = child {
            child.end(&mut cx.at, Kill::Asked)
        }
    }
}
/// [`JAM`]: whoever looks at the kernel's lock from outside has to find this name.
#[inline(never)]
fn wants_the_lock<S: Sys>(family: &Locked<Family, FamilyL, S>, cx: &mut Cx<'_, S>) -> u64 {
    family.with(&mut cx.at, |_, _| ());
    // Something is left to do here. Otherwise the compiler may leave this function before it goes there, and nothing on the stack knows of it.
    black_box(0)
}
/// [`GO_DOWN`], until so many bytes are full. Each frame has a few words, and is still in use while the next one is made.
///
/// Bare: a count of bytes.
#[inline(never)]
fn go_down(bytes: usize) {
    let mut words = [MARK; 64];
    let words = black_box(&mut words);
    if let Some(more @ 1..) = bytes.checked_sub(size_of_val(words)) {
        go_down(more)
    }
    black_box(words);
}
/// The same in one frame. The compiler has to touch each of its pages, from the top, before anything else is written there.
#[inline(never)]
fn go_down_at_once() {
    black_box(&mut [MARK; TOO_LARGE / size_of::<u64>()]);
}
/// The toy has no paths. What it opens has a flat name, in the image's root folder.
fn first_file<S: Sys>(cx: &mut Cx<'_, S>, image: ImageBytes) -> Result<Option<Node<S>>, FileEnd> {
    let root = Node::root_of(image).map_err(|_| FileEnd::Damaged)?;
    let (at, me, from) = (&mut cx.at, &cx.me, carrick_files::Mark::default());
    let asker = carrick_files::Asker::nobody(me);
    let end = root.list(at, &asker, from, Until::default(), |at, one| {
        match one.kind {
            Kind::File => ControlFlow::Break(Bytes::<S>::new(at, one.name.bytes())),
            Kind::Folder | Kind::Link | Kind::Special => ControlFlow::Continue(()),
        }
    })?;
    let carrick_files::ListedEnd::Break(name) = end else {
        return Ok(None);
    };
    let name = name?;
    let name = Name::new(&name).map_err(|_| FileEnd::Damaged)?;
    root.lookup(at, &asker, name, Until::default())
}
/// The toy's calls have numbers, and no declaration.
#[expect(clippy::disallowed_methods, reason = "no call of Linux comes this way")]
fn range_of(at: u64, len: usize) -> Option<UserRange> {
    UserRange::new(at, len)
}
impl<S: Sys> ThreadRole<S> for ToyThread<S>
where
    <S::A as Arch>::Regs: ToyRegs,
{
    /// Without any code it waits for ever, as a load does whose file never comes.
    fn load(&self, cx: &mut Cx<'_, S>, payload: &Bytes<S>) -> Result<(), StartError> {
        if payload.is_empty() {
            // Somebody has killed it. This isn't what the host should hear of that.
            let never = self
                .toy
                .never
                .wait(&mut cx.at, &cx.me, (), Until::default());
            return never.or(Err(StartError::BadProgram));
        }
        self.load_program(cx, payload)
    }
    fn syscall(&self, cx: &mut Cx<'_, S>, _: u16) {
        let [call, a, b] = cx.regs().call();
        let range = range_of(a, b as usize).ok_or(Early::Refused(Refusal::BadAddress));
        let [input, out, error] = &self.process.streams(&mut cx.at);
        let answer = match call {
            WRITE_LINE => range.and_then(|line| self.write_line(cx, out, line, 1)),
            WRITE_AGAIN => range.and_then(|line| self.write_line(cx, out, line, AGAIN)),
            WRITE_ERROR => range.and_then(|line| self.write_line(cx, error, line, 1)),
            WRITE_NOW => range.and_then(|line| self.write_now(cx, out, line)),
            COPY => range.and_then(|by| self.copy(cx, [input, out], by, true)),
            COPY_NOW => range.and_then(|by| self.copy(cx, [input, out], by, false)),
            AWAIT => self.await_bytes(cx, input),
            EXIT => {
                return cx.end_process(End {
                    how: How::Exited,
                    code: a as u32,
                });
            }
            LOOK => match out {
                Some(out) => {
                    let Look { room, broken } = out.look(&mut cx.at);
                    let code = u32::from(room) * HAS_ROOM + u32::from(broken) * IS_BROKEN;
                    let how = How::Exited;
                    return cx.end_process(End { how, code });
                }
                None => Err(Early::Refused(Refusal::NoOutput)),
            },
            START => range.and_then(|program| self.start(cx, program)),
            START_INSIDE => range.and_then(|program| self.start_inside(cx, program)),
            START_BESIDE => range.and_then(|program| self.start_beside(cx, program).map(|_| 0)),
            PASS => self.pass(cx),
            MEET => self.meet(cx),
            COUNT => range.and_then(|into| self.count(cx, into)),
            READ_FIRST => range.and_then(|into| self.read_first(cx, into)),
            HOARD => range.and_then(|line| self.hoard(cx, [input, out], line)),
            FORK => self.fork(cx),
            JAM => self.jam(cx),
            GO_DOWN => {
                match b {
                    0 => go_down(index(a)),
                    _ => go_down_at_once(),
                }
                Ok(0)
            }
            NOW => Ok(nanoseconds(cx.now().since_zero)),
            SLEEP => self.sleep(cx, Duration::from_nanos(a)),
            IS_OVER => {
                let then = Moment::since_zero(Duration::from_nanos(a));
                Ok(cx.left_until(then).is_none().into())
            }
            EXEC => match range.and_then(|program| self.exec(cx, program)) {
                Ok(()) => return,
                Err(why) => Err(why),
            },
            WALL_IS_THERE => {
                let (when, _) = cx.wall_deadline(WallTime(a.cast_signed()));
                Ok((when == WallDeadline::Reached).into())
            }
            LET_ME_WRITE => self.let_it_write(cx, a),
            KILL => {
                self.kill(cx);
                Ok(0)
            }
            _ => Err(Early::Refused(Refusal::NoSuchCall)),
        };
        match answer {
            Ok(n) => cx.regs().answer(n),
            Err(Early::Refused(why)) => cx.regs().answer(why as u64),
            Err(Early::OutOfMemory) => cx.process().end(&mut cx.at, Kill::OutOfMemory),
            Err(Early::Dying) => {}
        }
    }
    fn trouble(&self, cx: &mut Cx<'_, S>, _: Trouble) {
        cx.end_process(End {
            how: How::Faulted,
            code: 0,
        })
    }
    fn attention(&self, _: &mut Cx<'_, S>, _: Alerts) {
        unreachable!("the toy posts no alerts")
    }
    fn ending(&self, _: &mut Exiting<'_, S>) {}
}

struct ToyProcess<S: Sys> {
    stdio: Locked<Stdio<S>, ObjectL, S>,
    image: Option<ImageBytes>,
    clock: Option<ClockMemory<S, Clock>>,
}
/// All that it has until it ends.
struct Stdio<S: Sys>([Option<Ref<Stream<S>>>; 3]);
impl<S: Sys> Law for Stdio<S> {
    /// Nobody waits for it here.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<S: Sys> ToyProcess<S> {
    fn streams(&self, at: &mut At<'_, Top>) -> [Option<Ref<Stream<S>>>; 3] {
        self.stdio.with(at, |stdio, _| stdio.0.clone())
    }
}
impl<S: Sys> Pooled for ToyProcess<S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl<S: Sys> ProcessRole<S> for ToyProcess<S> {
    fn ending(&self, last: &mut LastOut<'_, S>, _: End) {
        if wrong!(AToyKeepsItsStreams) {
            return;
        }
        let none = [None, None, None];
        let its = &self.stdio;
        drop(its.with(&mut last.at(), |stdio, _| replace(&mut stdio.0, none)))
    }
    /// A toy program can't be asked, only killed.
    fn ask(&self, _: &mut At<'_, Top>, _: Ask) {}
    fn oom_weight(&self) -> u8 {
        1
    }
    fn audit(&self, _: &mut AllIdle<'_, S>) -> Result<(), Finding> {
        Ok(())
    }
    fn describe(&self, out: &mut StallReport) {
        // A report that is full has no room to say so.
        let _ = out.write_str("a toy process");
    }
    fn clock_page(&self) -> Option<Ref<ClockPage<S>>> {
        self.clock.as_ref().map(ClockMemory::page)
    }
}
