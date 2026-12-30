//! How many copies there are between a program and the kernel: one for a record, and whoever checks it checks that copy.
//! One for each piece of a `write` too, from the program's memory to where the host takes them. A copy from one place in
//! the kernel to another isn't counted.
//!
//! And the long copy that a personality takes of its program's memory, [`Cx::bytes_from`]: what ends it, and what is left then.
use carrick_arch::{Arch, Pages, Rights, UserVa, VaRange};
use carrick_cpu_x86::Regs;
use carrick_guest_linux::{Arguments, LinuxRegs, NotCopied, Place, PlaceOrNull, arguments};
use carrick_kernel::{
    AllIdle, Cx, Exiting, Finding, Kill, Launch, Named, Personality, Real, Roles, ThreadRole,
    Trouble, run,
};
use carrick_ladder::{
    alone::alone,
    fake_cpu::{FakeCpu, Host, Step},
    hoard::{Free, Hoard},
    hosted::{
        CODE, EXITED, KILLED, LEAVE, PAGE, Slow, WAIT, boot_with, code, kill, launch,
        only_one_is_at, stop,
    },
    toy::{EXIT, TOY, Toy, ToyRegs, load_code, map_pages},
};
use carrick_linux_abi::{Limit, Rlimit, Word};
use carrick_mem::{
    AccessError, Bytes, Goes, NotTaken, Pool, Pooled, Ref, Sys, Transfer, Unfilled, UserRange,
    as_dyn,
};
use carrick_sync::{Alerts, At, Drain, Top};
use carrick_wire::{Count, End, How, News, PersonalityName, Racy, StartError, bytes_of};
use std::{mem::take, sync::Mutex};

arguments! {
    /// Takes a record from one place to another.
    struct MoveArgs { from: Place<Rlimit>, to: Place<Rlimit> }
    /// Changes one where it is, as `ppoll` does with the time.
    struct ChangeArgs { at: PlaceOrNull<Rlimit>, was: Word }
}
const MOVE: u64 = 100;
const CHANGE: u64 = 102;
/// `MOVE`, while the program shares all its pages and somebody else has all the memory. It forgets how that went, as
/// `clone` may.
const MOVE_WITHOUT_MEMORY: u64 = 103;
/// What `MOVE` answers to a bad place.
const FAULT: u64 = 14;
/// Copies nothing.
const NOTHING: u64 = 101;
/// A page of zeros that the program may write to.
const ROOM: u64 = CODE + 16 * PAGE as u64;

/// Maps [`FIELD`] with [`sown`] in it, and [`FAR`] with nothing.
const SOW: u64 = 104;
/// Takes so many bytes from there with [`Cx::bytes_from`], and notes in [`TOOK`] how that went.
const TAKE: u64 = 105;
/// Its first page comes and the second one doesn't, because nothing is there. Then it wants to read both.
const TAKE_AFTER_A_FAULT: u64 = 108;
/// Takes so many bytes of [`FAR`], while somebody else has all the memory but for so many frames.
const TAKE_WITHOUT: u64 = 106;
/// The same with nothing free, and one page on its way back. Somebody has ended the program.
const TAKE_KILLED: u64 = 109;
/// Takes half of `FIELD` with an [`Unfilled`], and wants to read it.
const TAKE_HALF: u64 = 107;
/// These pages are there, then one is missing.
const FIELD: u64 = CODE + 32 * PAGE as u64;
const SOWN: usize = 3;
const FIELD_LEN: usize = SOWN * PAGE;
/// The most that anybody can take, and nobody has touched any of it.
const FAR: u64 = 1 << 30;
const MOST: usize = 2 << 20;
/// No two pages have the same.
fn sown(at: usize) -> u8 {
    (at / PAGE * 100 + at % 97) as u8
}
#[derive(Debug, PartialEq, Eq)]
enum Took {
    All(Vec<u8>),
    Fault(usize),
    TooLong,
    NoRoom,
    /// For a page of its own.
    NoMemory,
    Killed,
}
static TOOK: Mutex<Vec<Took>> = Mutex::new(Vec::new());
fn took() -> Vec<Took> {
    take(&mut TOOK.lock().unwrap())
}
#[expect(clippy::disallowed_methods, reason = "this is the program's door here")]
fn range(from: u64, len: u64) -> UserRange {
    UserRange::new(from, len as usize).expect("in the user half")
}
fn takes<S: Sys>(cx: &mut Cx<'_, S>, from: UserRange) {
    let how = match cx.bytes_from(from) {
        Ok(all) => Took::All(all.to_vec()),
        Err(NotTaken::TooLong) => Took::TooLong,
        Err(NotTaken::NoRoom) => Took::NoRoom,
        Err(NotTaken::Access(AccessError::Fault { done })) => Took::Fault(done),
        Err(NotTaken::Access(AccessError::NoMemory)) => Took::NoMemory,
        Err(NotTaken::Access(AccessError::Killed(_))) => Took::Killed,
    };
    TOOK.lock().unwrap().push(how)
}
fn sows<S: Sys>(cx: &mut Cx<'_, S>) {
    let rights = Rights {
        write: true,
        execute: false,
    };
    for (start, len) in [(FIELD, FIELD_LEN), (FAR, MOST)] {
        let room = VaRange {
            start: UserVa::new(start).expect("in the user half"),
            pages: Pages(len / PAGE),
        };
        map_pages(&cx.space, &mut cx.at, &cx.me, room, rights).expect("there is memory yet");
    }
    let mut all: Vec<u8> = (0..FIELD_LEN).map(sown).collect();
    Transfer::new(&cx.space, range(FIELD, FIELD_LEN as u64))
        .put(&mut cx.at, &cx.me, &Racy::of(&mut all))
        .expect("the pages are there")
}
fn takes_half<S: Sys>(cx: &mut Cx<'_, S>) {
    let mut room = Unfilled::<S>::new(&mut cx.at, 2 * PAGE).expect("there is memory");
    let half = range(FIELD, PAGE as u64);
    let done = room.take(&mut cx.at, &cx.me, &cx.space, half);
    done.expect("the page is there");
    let read = room.filled().map(|half| half.len());
    assert_eq!(read, None, "half of them were given out")
}
fn takes_after_a_fault<S: Sys>(cx: &mut Cx<'_, S>) {
    let mut room = Unfilled::<S>::new(&mut cx.at, 2 * PAGE).expect("there is memory");
    for (page, comes) in [(SOWN - 1, true), (SOWN, false)] {
        let page = range(FIELD + (page * PAGE) as u64, PAGE as u64);
        let done = room.take(&mut cx.at, &cx.me, &cx.space, page);
        assert_eq!(done.is_ok(), comes, "whether the page is there")
    }
    let read = room.filled().map(|both| both.len());
    assert_eq!(read, None, "it never came, and counts")
}
fn takes_without<S: Sys>(cx: &mut Cx<'_, S>, len: u64, frames: u64) {
    let mut all = Hoard::<S>::new(&mut cx.at, RAM);
    all.leave(&mut cx.at, Free::SideBySide(frames as usize), None, None);
    takes(cx, range(FAR, len))
}
/// One page is on its way back, so whoever wants room waits for that. It isn't enough.
fn takes_killed<S: Sys>(cx: &mut Cx<'_, S>, len: u64) {
    let page = Bytes::<S>::new(&mut cx.at, &[1; PAGE]).expect("there is memory yet");
    let mut all = Hoard::<S>::new(&mut cx.at, RAM);
    all.leave(&mut cx.at, Free::SideBySide(0), None, None);
    cx.process().end(&mut cx.at, Kill::Asked);
    drop(page);
    takes(cx, range(FAR, len))
}

/// The toy, but its threads have calls with a declaration.
struct Mover<S: Sys> {
    toy: Toy<S>,
    threads: Pool<Thread>,
}
struct Thread;
impl Pooled for Thread {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl<S: Sys> Named for Mover<S> {
    const NAME: PersonalityName = TOY;
}
impl<S: Sys> Personality<S> for Mover<S>
where
    <S::A as Arch>::Regs: ToyRegs,
{
    fn admit(
        &'static self,
        at: &mut At<'_, Top>,
        what: &Launch<S>,
    ) -> Result<Roles<S>, StartError> {
        let process = self.toy.admit(at, what)?.process;
        let thread = Ref::new(at, &self.threads, Thread)?;
        let thread = as_dyn!(thread, dyn ThreadRole<S>);
        Ok(Roles { process, thread })
    }
    fn audit(&self, _: &mut AllIdle<'_, S>) -> Result<(), Finding> {
        Ok(())
    }
}
/// What a program has for us.
const RECORD: [u64; 2] = [0x1111, 0x2222];
fn moves<S: Sys>(cx: &mut Cx<'_, S>, args: MoveArgs) -> Result<(), NotCopied> {
    let (from, to) = (args.from.read(), args.to.read());
    let record = from.get(cx)?;
    assert_eq!(bytes_of(&record), bytes_of(&RECORD), "what came");
    to.put(cx, record)
}
fn changes<S: Sys>(cx: &mut Cx<'_, S>, args: ChangeArgs) -> Result<(), NotCopied> {
    let at = args.at.read().expect("it isn't null");
    let (mut record, back) = at.get_to_change(cx)?;
    assert_eq!(Word::from(record.soft.0), args.was.read(), "what is there");
    record.soft = Limit(record.soft.0 + 1);
    back.put(cx, record)
}
fn answer(done: Result<(), NotCopied>) -> u64 {
    match done {
        Ok(()) => 0,
        Err(NotCopied::Fault) => FAULT,
        Err(why) => unreachable!("{why:?}"),
    }
}
impl<S: Sys> ThreadRole<S> for Thread
where
    <S::A as Arch>::Regs: ToyRegs,
{
    fn load(&self, cx: &mut Cx<'_, S>, what: &Launch<S>) -> Result<(), StartError> {
        let room = VaRange {
            start: UserVa::new(ROOM).ok_or(StartError::BadProgram)?,
            pages: Pages(1),
        };
        let rights = Rights {
            write: true,
            execute: false,
        };
        let mapped = map_pages(&cx.space, &mut cx.at, &cx.me, room, rights);
        mapped.or(Err(StartError::NoMemory))?;
        load_code(cx, &what.payload)
    }
    fn syscall(&self, cx: &mut Cx<'_, S>, _: u16) {
        let [call, a, b] = cx.regs().call();
        // As they come from a program on x86-64.
        let regs = Regs {
            rdi: a,
            rsi: b,
            ..Regs::default()
        };
        #[expect(clippy::disallowed_methods, reason = "this is the program's door here")]
        let (_, all_args) = LinuxRegs::call(&regs);
        let answer = match call {
            MOVE => answer(moves(cx, MoveArgs::of(all_args))),
            CHANGE => answer(changes(cx, ChangeArgs::of(all_args))),
            MOVE_WITHOUT_MEMORY => {
                // So its first write to a page needs a new one.
                let shared = cx.space.duplicate(&mut cx.at, &cx.me, |_| Goes::Too);
                let _shared = shared.expect("there is memory yet");
                let mut all = Hoard::<S>::new(&mut cx.at, RAM);
                all.leave(&mut cx.at, Free::Apart(0), None, None);
                let _ = moves(cx, MoveArgs::of(all_args));
                0
            }
            NOTHING => 0,
            SOW => {
                sows(cx);
                0
            }
            TAKE => {
                takes(cx, range(a, b));
                0
            }
            TAKE_WITHOUT => {
                takes_without(cx, a, b);
                0
            }
            TAKE_KILLED => {
                takes_killed(cx, a);
                0
            }
            TAKE_AFTER_A_FAULT => {
                takes_after_a_fault(cx);
                0
            }
            TAKE_HALF => {
                takes_half(cx);
                0
            }
            EXIT => {
                let (how, code) = (How::Exited, a as u32);
                return cx.end_process(End { how, code });
            }
            _ => unreachable!("it has no such call"),
        };
        cx.regs().answer(answer)
    }
    fn trouble(&self, cx: &mut Cx<'_, S>, _: Trouble) {
        let (how, code) = (How::Faulted, 0);
        cx.end_process(End { how, code })
    }
    fn attention(&self, _: &mut Cx<'_, S>, _: Alerts) {
        unreachable!("nobody posts any")
    }
    fn ending(&self, _: &mut Exiting<'_, S>) {}
}

const RAM: u64 = 16 << 20;
fn boots() -> Host {
    boot_with(1, RAM, |record, cpu| {
        run::<FakeCpu>(record, cpu, |kinds, at| {
            let (toy, threads) = (Toy::new(|| ()), Pool::new::<Real<FakeCpu>>());
            kinds.add(at, Mover { toy, threads })
        })
    })
}
/// A record goes to a page that the program shares, and there is no memory for one of its own. The program ends, though its call
/// has forgotten what `put` said. The next one has memory again.
#[test]
fn a_place_without_memory_ends_the_program() {
    alone("a_place_without_memory_ends_the_program", || {
        let (mut host, mut slow) = (boots(), Slow::new(PAGE));
        let from = CODE + 2 * Step::LEN;
        let killed = News::Ended(End {
            how: How::OutOfMemory,
            code: 0,
        });
        for (job, call, end) in [(1, MOVE_WITHOUT_MEMORY, killed), (2, MOVE, EXITED)] {
            let steps = code(&[Step::Call([call, from, ROOM]), LEAVE]);
            launch(
                &mut host,
                job,
                [0; 3],
                &[&steps, bytes_of(&RECORD)].concat(),
            );
            slow.serve(&mut host, |_, _| ());
            assert_eq!(slow.news.last(), Some(&(job, end)), "a page without memory");
        }
        stop(host)
    })
}

/// Once out of the program and once back. The second time it's taken from where the first has put it.
///
/// With a bad place to go to it has been taken out all the same. That is Linux's order: `prlimit64` has set the new limit
/// by the time it finds that the old one has nowhere to go.
#[test]
fn a_record_is_copied_once() {
    alone("a_record_is_copied_once", || {
        let mut host = boots();
        let mut slow = Slow::new(PAGE);
        let from = CODE + 3 * Step::LEN;
        let mut copies = |job, first, second| {
            let steps = [Step::Call(first), Step::Call(second), LEAVE];
            let before = host.counts()[Count::Copy as usize];
            let code = [&code(&steps), bytes_of(&RECORD)].concat();
            launch(&mut host, job, [0; 3], &code);
            slow.serve(&mut host, |_, _| ());
            assert_eq!(slow.news.last(), Some(&(job, EXITED)));
            host.counts()[Count::Copy as usize] - before
        };
        let without = copies(1, [NOTHING, 0, 0], [NOTHING, 0, 0]);
        let with = copies(2, [MOVE, from, ROOM], [MOVE, ROOM, ROOM + 16]) - without;
        assert_eq!(with, 4, "copies for a record, twice");
        let bad = copies(3, [MOVE, from, ROOM], [MOVE, ROOM, UserVa::END]) - without;
        assert_eq!(bad, 3, "copies when the second has nowhere to go");
        // The second finds what the first has left there.
        let changed = copies(4, [CHANGE, ROOM, 0], [CHANGE, ROOM, 1]) - without;
        assert_eq!(changed, 4, "copies for a record that is changed, twice");
        stop(host)
    })
}

/// The first program leaves a spare stack to all others, so each of them finds the same.
fn has_run_one() -> (Host, Slow) {
    let (mut host, mut slow) = (boots(), Slow::new(PAGE));
    launch(&mut host, 99, [0; 3], &code(&[LEAVE]));
    slow.serve(&mut host, |_, _| ());
    assert_eq!(slow.news.pop(), Some((99, EXITED)));
    slow.news.clear();
    (host, slow)
}
/// Runs one program with these steps to its end, and wants as much in use as before.
fn runs(host: &mut Host, slow: &mut Slow, job: u32, steps: &[Step], end: News) {
    assert_eq!(end_of(host, slow, job, steps), end, "how it ended")
}
/// The same, and says how it has ended.
fn end_of(host: &mut Host, slow: &mut Slow, job: u32, steps: &[Step]) -> News {
    let before = host.out();
    launch(host, job, [0; 3], &code(steps));
    slow.serve(host, |_, _| ());
    assert_eq!(host.out(), before, "what is out after it");
    let (who, end) = slow.news.pop().expect("the host hears of its end");
    assert_eq!(who, job, "whose end it is");
    end
}
/// Each byte is where it was, wherever the range begins and ends, and each portion is one copy. A range without bytes is one too.
#[test]
fn a_long_copy_has_every_byte() {
    alone("a_long_copy_has_every_byte", || {
        let (mut host, mut slow) = has_run_one();
        let sow = Step::Call([SOW, 0, 0]);
        let mut copies = |job, steps: &[Step]| {
            let before = host.counts()[Count::Copy as usize];
            runs(&mut host, &mut slow, job, steps, EXITED);
            host.counts()[Count::Copy as usize] - before
        };
        let without = copies(1, &[sow, LEAVE]);
        let ranges = [
            (0, 0, 0),
            (5, 1, 1),
            (0, PAGE, 1),
            (0, PAGE + 1, 2),
            (PAGE - 8, 16, 1),
            (100, FIELD_LEN - 100, 3),
        ];
        for (job, (at, len, portions)) in (2..).zip(ranges) {
            let take = Step::Call([TAKE, FIELD + at as u64, len as u64]);
            let with = copies(job, &[sow, take, LEAVE]);
            let all = (at..at + len).map(sown).collect();
            assert_eq!(took(), [Took::All(all)], "{len} bytes from {at} on");
            assert_eq!(
                with - without,
                portions,
                "copies for {len} bytes from {at} on"
            );
        }
        stop(host)
    })
}
/// The third page is there and the fourth isn't. The copy says how much came before it, over all of its portions, and its room is free
/// again.
#[test]
fn a_missing_page_ends_a_long_copy() {
    alone("a_missing_page_ends_a_long_copy", || {
        let (mut host, mut slow) = has_run_one();
        for (job, at) in [(1, 0), (2, 100), (3, FIELD_LEN)] {
            let take = Step::Call([TAKE, FIELD + at as u64, 5 * PAGE as u64]);
            let steps = [Step::Call([SOW, 0, 0]), take, LEAVE];
            runs(&mut host, &mut slow, job, &steps, EXITED);
            let before = Took::Fault(FIELD_LEN - at);
            assert_eq!(took(), [before], "what came before the page, from {at} on");
        }
        stop(host)
    })
}
/// There is one CPU, so nobody even hears of the kill unless the copy gives way between two portions.
#[test]
fn a_kill_ends_a_long_copy() {
    const LAST: u64 = FIELD + 2 * PAGE as u64;
    alone("a_kill_ends_a_long_copy", || {
        let (mut host, mut slow) = has_run_one();
        let before = host.out();
        let steps = [
            Step::Call([SOW, 0, 0]),
            Step::Load(WAIT),
            Step::Call([TAKE, FIELD, FIELD_LEN as u64]),
            LEAVE,
        ];
        host.hold(WAIT);
        launch(&mut host, 1, [0; 3], &code(&steps));
        slow.serve(&mut host, |_, _| ());
        only_one_is_at(&host, WAIT);
        host.hold(FIELD);
        host.hold(LAST);
        host.let_go(WAIT);
        slow.serve(&mut host, |_, _| ());
        only_one_is_at(&host, FIELD);
        kill(&mut host, 1);
        host.let_go(FIELD);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(host.held(), [], "it went on after the kill");
        assert_eq!(took(), [Took::Killed]);
        assert_eq!(slow.news, [(1, News::Loaded), (1, KILLED)]);
        assert_eq!(host.out(), before, "what is out after it");
        stop(host)
    })
}
/// Somebody else has all the memory but for so many frames, one more each time. First there is none for the room, and nobody looks at
/// the program's memory: it goes on. Then there is none for a page of the program's own. It can't do without that, and it's the one that has
/// the most, so it ends. Nothing is left behind each time.
#[test]
fn no_memory_for_a_long_copy() {
    /// Two frames for the room, so that there are fewer left than its pages need.
    const LEN: usize = 2 * PAGE;
    alone("no_memory_for_a_long_copy", || {
        let (mut host, mut slow) = has_run_one();
        let copies = |host: &Host| host.counts()[Count::Copy as usize];
        // Without any memory there is no copy but that of its code and of what it has sown.
        let mut others = None;
        let mut ways = Vec::new();
        for (job, frames) in (1..).zip(0..100) {
            let without = Step::Call([TAKE_WITHOUT, LEN as u64, frames]);
            let steps = [Step::Call([SOW, 0, 0]), without, LEAVE];
            let before = copies(&host);
            let end = end_of(&mut host, &mut slow, job, &steps);
            let all = copies(&host) - before;
            let has_begun = all > *others.get_or_insert(all);
            let how = took().pop().expect("the call has come back");
            let is_there = matches!(how, Took::All(_));
            ways.push((has_begun, how, end));
            if is_there {
                break;
            }
        }
        ways.dedup();
        let all = Took::All(vec![0; LEN]);
        let no_page = News::Ended(End {
            how: How::OutOfMemory,
            code: 0,
        });
        let want = [
            (false, Took::NoRoom, EXITED),
            (true, Took::Killed, no_page),
            (true, all, EXITED),
        ];
        assert!(ways == want, "no room, then no page, then neither");
        stop(host)
    })
}
/// Somebody ends the program, and then it stands in line for a long copy's room: a page is on its way back. It hears that it was killed, and not that there is
/// no room: with that it could answer its program, as if that went on.
#[test]
fn a_kill_is_no_lack_of_room() {
    alone("a_kill_is_no_lack_of_room", || {
        let (mut host, mut slow) = has_run_one();
        let steps = [
            Step::Call([SOW, 0, 0]),
            Step::Call([TAKE_KILLED, 2 * PAGE as u64, 0]),
            LEAVE,
        ];
        runs(&mut host, &mut slow, 1, &steps, KILLED);
        assert_eq!(
            took(),
            [Took::Killed],
            "it was killed, and hears something else"
        );
        stop(host)
    })
}
/// 2 MiB have room, and a byte more hasn't. That is said before anybody takes memory for it, or looks at the program's.
#[test]
fn a_long_copy_has_an_end() {
    alone("a_long_copy_has_an_end", || {
        let (mut host, mut slow) = has_run_one();
        let mut costs = |job, call| {
            let before = host.counts();
            let steps = [Step::Call([SOW, 0, 0]), Step::Call(call), LEAVE];
            runs(&mut host, &mut slow, job, &steps, EXITED);
            let after = host.counts();
            [Count::FrameOut, Count::PieceOut, Count::Copy]
                .map(|what| after[what as usize] - before[what as usize])
        };
        let nothing = costs(1, [NOTHING, 0, 0]);
        costs(2, [TAKE, FAR, MOST as u64]);
        assert!(took() == [Took::All(vec![0; MOST])], "2 MiB of zeros");
        for (job, len) in [(3, MOST as u64 + 1), (4, 1 << 40)] {
            assert_eq!(
                costs(job, [TAKE, FAR, len]),
                nothing,
                "what {len} bytes cost"
            );
            assert_eq!(took(), [Took::TooLong], "{len} bytes")
        }
        stop(host)
    })
}
/// The program has as much after 2,000 rounds as after 1,000. In each are a copy that works, one with a missing page, and one that
/// is too long.
#[test]
fn long_copies_leave_nothing() {
    const ROUNDS: u64 = 1_000;
    alone("long_copies_leave_nothing", || {
        let (mut host, mut slow) = has_run_one();
        let steps = [
            Step::Call([SOW, 0, 0]),
            Step::Call([TAKE, FIELD, FIELD_LEN as u64]),
            Step::Call([TAKE, FIELD, 5 * PAGE as u64]),
            Step::Call([TAKE, FIELD, MOST as u64 + 1]),
            Step::Repeat {
                back: 3,
                times: ROUNDS - 1,
            },
            Step::Load(WAIT),
            // That was 0, so this is for ever.
            Step::Until { back: 5, n: 1 },
        ];
        host.hold(WAIT);
        launch(&mut host, 1, [0; 3], &code(&steps));
        let has = [(); 2].map(|()| {
            slow.serve(&mut host, |_, _| ());
            only_one_is_at(&host, WAIT);
            assert_eq!(took().len(), 3 * ROUNDS as usize, "copies");
            let out = host.out();
            host.let_one_pass(WAIT);
            out
        });
        assert_eq!(has[0], has[1], "what is out after 1,000 and after 2,000");
        kill(&mut host, 1);
        host.let_go(WAIT);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news.last(), Some(&(1, KILLED)));
        stop(host)
    })
}
/// Whoever goes on after a portion that didn't come gets nothing, although there was one for each place.
#[test]
fn a_portion_that_never_came_doesnt_count() {
    alone("a_portion_that_never_came_doesnt_count", || {
        let (mut host, mut slow) = has_run_one();
        let take = Step::Call([TAKE_AFTER_A_FAULT, 0, 0]);
        let steps = [Step::Call([SOW, 0, 0]), take, LEAVE];
        runs(&mut host, &mut slow, 1, &steps, EXITED);
        stop(host)
    })
}
/// No way leads from half of the bytes to somebody who reads them.
#[test]
fn nobody_reads_bytes_before_all_are_there() {
    alone("nobody_reads_bytes_before_all_are_there", || {
        let (mut host, mut slow) = has_run_one();
        let steps = [
            Step::Call([SOW, 0, 0]),
            Step::Call([TAKE_HALF, 0, 0]),
            LEAVE,
        ];
        runs(&mut host, &mut slow, 1, &steps, EXITED);
        stop(host)
    })
}

/// `asks` writes so many bytes to standard output, or none. All else that it does is the same.
#[cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "linux", target_arch = "aarch64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
mod on_carrick {
    use carrick::{Machine, System};
    use carrick_arch::PAGE;
    use carrick_bare::{HangLimit, alone, build_kernel};
    use carrick_ladder::{
        programs::{ASKS, TargetArch, committed_bytes},
        run::{ANSWERS, launch_file, parsed, watched},
    };
    use carrick_wire::{Count, How};
    use std::time::Duration;

    /// Far longer than it takes, without the build of the kernel.
    const LIMIT: HangLimit = HangLimit::secs(30);

    /// The stream takes a piece whole or not at all, so nobody has to look at it before.
    #[test]
    fn a_write_copies_each_piece_once() {
        // Before the limit begins: if anything in the kernel is new, this alone may take longer.
        let kernel = build_kernel("carrick-ladder", "kernel-test");
        alone(LIMIT, move || {
            let host = TargetArch::host().expect("one of our two CPUs");
            let file = committed_bytes(&ASKS, host).expect("its file");
            let write = if cfg!(target_arch = "x86_64") { 1 } else { 64 };
            // Its own buffer, which ends with the program.
            let last = parsed(&file).parts().last().expect("it has a buffer");
            let from = last.pages.end() - 4 * PAGE as u64;
            let life = |len: usize| {
                let machine = Machine::builder(System::from_kernel_file(kernel.clone()));
                let machine = machine.cpus(1).memory(64 << 20);
                let machine = watched(machine.start(LIMIT.time() / 2).expect("a machine"));
                // As long in both, so that the program's stack is the same.
                let call = format!("call:{write:x},1,{from:x},{len:04x}");
                let running = machine.run(launch_file(file.clone(), "asks", &[&call]));
                let output = running.expect("a launch").wait_with_output();
                let output = output.expect("it runs");
                assert_eq!(
                    (output.end.how, output.stdout.bytes.len()),
                    (How::Exited, len)
                );
                let counts = machine.shutdown_counted(Duration::ZERO, ANSWERS.time());
                counts.expect("the CPU halts").kernel[Count::Copy as usize]
            };
            let nothing = life(0);
            for (len, pieces) in [(100, 1), (PAGE, 1), (3 * PAGE + 100, 4)] {
                assert_eq!(life(len) - nothing, pieces, "copies for a write of {len}");
            }
        })
    }
}
