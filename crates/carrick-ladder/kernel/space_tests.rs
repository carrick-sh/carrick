//! The tests of `kernel/memory.rs` about spaces: mappings, rights, and copies to and from a program.
use crate::{
    memory_tests::{free_frames, out},
    start::Cx,
};
use carrick_arch::{Access, Arch, Frame, PAGE, Pages, Rights, Trap, UserRegs, UserVa, VaRange};
use carrick_cpu_x86::{WAY, WAYS, X86};
use carrick_ladder::one_each::{Cpu, OneEach};
use carrick_mem::{
    AccessError, MapError, Mapped, NewMapping, Ref, Space as AnySpace, Transfer, UserRange,
};
use carrick_wire::{Count, Racy, bytes_of};
use core::{
    ops::Deref,
    ptr::{from_ref, null_mut},
    sync::atomic::{
        AtomicPtr, AtomicU32, AtomicU64,
        Ordering::{Acquire, Relaxed, Release, SeqCst},
    },
};

type Space = AnySpace<OneEach>;
const READ: Rights = Rights {
    write: false,
    execute: false,
};
const WRITE: Rights = Rights {
    write: true,
    execute: false,
};
const RUN: Rights = Rights {
    write: false,
    execute: true,
};

/// The space that this CPU's user addresses mean.
struct Active(Option<Ref<Space>>);
impl Active {
    fn new(space: Ref<Space>) -> Active {
        // SAFETY: `drop` calls `deactivate` before the space goes.
        unsafe { space.activate() };
        Active(Some(space))
    }
    /// One for this CPU alone.
    fn own(cx: &mut Cx) -> Active {
        Active::new(Space::new(&mut cx.at).expect("room"))
    }
    /// The same one for everybody. The first CPU makes it.
    fn shared(cx: &mut Cx) -> Active {
        static MADE: AtomicPtr<Ref<Space>> = AtomicPtr::new(null_mut());
        let made = (cx.cpu.0 == 0).then(|| Space::new(&mut cx.at).expect("room"));
        if let Some(made) = &made {
            MADE.store(from_ref(made).cast_mut(), Release)
        }
        cx.meet();
        // SAFETY: the first CPU keeps it until everybody has cloned it.
        let space = unsafe { MADE.load(Acquire).as_ref() }
            .expect("made")
            .clone();
        cx.meet();
        Active::new(space)
    }
}
impl Deref for Active {
    type Target = Space;
    fn deref(&self) -> &Space {
        self.0.as_ref().expect("until it's dropped")
    }
}
impl Drop for Active {
    fn drop(&mut self) {
        Space::deactivate();
        self.0 = None;
    }
}

fn va(at: u64) -> UserVa {
    UserVa::new(at).expect("a user address")
}
fn range(start: UserVa, pages: usize) -> VaRange {
    let pages = Pages(pages);
    VaRange { start, pages }
}
/// New pages. `None` lets the space choose the place.
fn map(
    cx: &mut Cx,
    space: &Space,
    at: Option<UserVa>,
    pages: usize,
    rights: Rights,
) -> Result<UserVa, MapError> {
    let new = NewMapping {
        at,
        pages: Pages(pages),
        rights,
        what: Mapped::Private(None),
    };
    space.map(&mut cx.at, &cx.me, new)
}
fn protect(cx: &mut Cx, space: &Space, range: VaRange, to: Option<Rights>) -> Result<(), MapError> {
    space.protect(&mut cx.at, &cx.me, range, to)
}
/// Whether all of it was written. If not, how much was.
fn put(cx: &mut Cx, space: &Space, at: u64, bytes: &mut [u8]) -> Result<(), usize> {
    let range = UserRange::new(at, bytes.len()).expect("in the user half");
    let done = Transfer::new(space, range).put(&mut cx.at, &cx.me, &Racy::of(bytes));
    done.map_err(how_far)
}
fn get(cx: &mut Cx, space: &Space, at: u64, bytes: &mut [u8]) -> Result<(), usize> {
    let range = UserRange::new(at, bytes.len()).expect("in the user half");
    let done = Transfer::new(space, range).get(&mut cx.at, &cx.me, &Racy::of(bytes));
    done.map_err(how_far)
}
fn how_far(e: AccessError) -> usize {
    match e {
        AccessError::Fault { done } => done,
        AccessError::Killed(_) => panic!("nobody kills anybody here"),
    }
}

/// Four for each round, so that a CPU can tell what is certain from what is just changing.
static STEP: AtomicU32 = AtomicU32::new(0);
const THERE: u32 = 0;
const GONE: u32 = 2;
/// How often some CPU has seen for itself what a step promises.
static SEEN: AtomicU32 = AtomicU32::new(0);
/// More pages than one hold of the lock changes, and more than any CPU flushes one by one.
const MANY: usize = 70;

/// The first CPU takes a right away and gives it back, in one mapping and then in the other. The other
/// CPUs use the pages all the time. Whatever `protect` has said is so on every CPU.
///
/// `reads` if they only read while the right is gone. So they remember the page without the right, and a
/// refused write doesn't make them forget it.
fn change_rights(cx: &mut Cx, away: &[Option<Rights>], reads: bool) {
    let space = Active::shared(cx);
    let lens = [1, MANY];
    let places = lens.map(|pages| (1 << 21) + (pages * PAGE) as u64);
    if cx.cpu.0 == 0 {
        for (at, pages) in places.into_iter().zip(lens) {
            map(cx, &space, Some(va(at)), pages, WRITE).expect("room");
        }
    }
    cx.meet();
    if cx.cpu.0 != 0 {
        return use_until_the_end(cx, &space, places, reads);
    }
    let mut step = 0;
    let mut next = || {
        step += 1;
        STEP.store(step, SeqCst);
    };
    let mut seen = 0;
    let mut everybody_sees = |cx: &Cx| {
        seen += cx.cpus - 1;
        while SEEN.load(SeqCst) < seen {
            core::hint::spin_loop()
        }
    };
    for round in 0..cx.rounds() as usize {
        let which = round % 2;
        let range = range(va(places[which]), lens[which]);
        let to = away[round / 2 % away.len()];
        everybody_sees(cx);

        next();
        protect(cx, &space, range, to).expect("it's mapped");
        next();
        everybody_sees(cx);
        let at = cx.shared.out[13].load(Relaxed);
        if at != 0 && cx.shared.out[12].load(Relaxed) == 0 {
            cx.shared.out[12].store(entry_of(at), Relaxed)
        }

        next();
        protect(cx, &space, range, Some(WRITE)).expect("it's mapped");
        next();
        cx.drain();
        cx.round_done();
    }
    everybody_sees(cx);
    for (out, way) in cx.shared.out.iter().zip(&WAYS[1..]) {
        out.store(way.load(SeqCst), Relaxed);
    }
    STEP.store(u32::MAX, SeqCst);
}
/// EXPERIMENT (#4498). This CPU forgets the page, and every entry on the way to it leaves the cache.
fn slow_walk(at: u64) {
    let mut table: u64;
    // SAFETY: only reads CR3.
    unsafe { core::arch::asm!("mov {}, cr3", out(reg) table) };
    for level in [39, 30, 21, 12] {
        let frame = Frame((table & 0x000f_ffff_ffff_f000) / PAGE as u64);
        // SAFETY: a table is a frame of entries, and all its uses are atomic.
        let entries = unsafe { Cpu::window(frame).cast::<[AtomicU64; 512]>().as_ref() };
        let entry = &entries[(at >> level) as usize % 512];
        table = entry.load(SeqCst);
        // SAFETY: changes no byte.
        unsafe { core::arch::asm!("clflush [{}]", in(reg) entry) };
    }
    // SAFETY: only drops a cached translation.
    unsafe { core::arch::asm!("mfence", "invlpg [{}]", in(reg) at) };
}
/// EXPERIMENT (#4498). What this CPU finds in the page table for `at`, through its window.
fn entry_of(at: u64) -> u64 {
    let mut table: u64;
    // SAFETY: only reads CR3.
    unsafe { core::arch::asm!("mov {}, cr3", out(reg) table) };
    for level in [39, 30, 21, 12] {
        let frame = Frame((table & 0x000f_ffff_ffff_f000) / PAGE as u64);
        // SAFETY: a table is a frame of entries, and all its uses are atomic.
        let entries = unsafe { Cpu::window(frame).cast::<[AtomicU64; 512]>().as_ref() };
        table = entries[(at >> level) as usize % 512].load(SeqCst);
    }
    table
}
fn use_until_the_end(cx: &mut Cx, space: &Space, places: [u64; 2], reads: bool) {
    let mut told = u32::MAX;
    // The page of each mapping that this CPU used last while the right was gone.
    let mut remembers = [0; 2];
    loop {
        let step = STEP.load(SeqCst);
        if step == u32::MAX {
            break;
        }
        let which = step as usize / 4 % 2;
        let page = [0, [0, 63, 64, MANY - 1][cx.below(4)]][which];
        let own = 8 * u64::from(cx.cpu.0);
        let place = |which: usize, page: usize| places[which] + (page * PAGE) as u64 + own;
        let at = place(which, page);
        // What has just been given back, before another change makes the CPU forget the old entry.
        let at_once = step % 4 != THERE || step == 0 || {
            let other = 1 - which;
            put(cx, space, place(other, remembers[other]), &mut [1; 8]).is_ok()
        };
        if step % 4 == GONE {
            remembers[which] = page
        }
        // EXPERIMENT (#4498): the write that follows has to walk through the whole table, slowly.
        let slow = step / 32 % 2 == 1 && told == step;
        if step % 4 == GONE && slow {
            slow_walk(at)
        }
        let wrote = if reads && step % 4 != THERE {
            get(cx, space, at, &mut [0; 8]).expect("reading was always allowed");
            false
        } else {
            put(cx, space, at, &mut [1; 8]).is_ok()
        };
        // EXPERIMENT (#4498): may the second look come before the write has its translation?
        let fenced = step / 16 % 2 == 0;
        if fenced {
            core::sync::atomic::fence(SeqCst)
        }
        if STEP.load(SeqCst) != step {
            continue;
        }
        if step % 4 == GONE && wrote && told == step {
            let what = 14 + usize::from(fenced) + 2 * usize::from(slow);
            cx.shared.out[what].fetch_add(1, Relaxed);
        }
        match step % 4 {
            THERE => assert!(
                wrote && at_once,
                "a CPU refused what is allowed, in round {}",
                step / 4
            ),
            GONE if wrote && told != step => {
                // EXPERIMENT (#4498). The first CPU waits for us, so nothing changes meanwhile.
                let out = &cx.shared.out;
                let start = X86::now().0;
                const LOOK: u64 = 5_000_000;
                out[2 + WAY.load(SeqCst) as usize].fetch_add(1, Relaxed);
                let mut there = |cx: &mut Cx| put(cx, space, at, &mut [1; 8]).is_ok();
                // Some ten million ticks at first, without any reason to leave the guest.
                let mut again = 0;
                while X86::now().0 - start < LOOK && there(cx) {
                    again += 1
                }
                out[8].fetch_add(u64::from(again > 0), Relaxed);
                out[10].fetch_max(X86::now().0 - start, Relaxed);
                static FOUND: AtomicU32 = AtomicU32::new(0);
                if FOUND.fetch_add(1, Relaxed) < 20 {
                    // The host says where both CPUs are.
                    X86::doorbell();
                    out[9].fetch_add(u64::from(there(cx)), Relaxed);
                    while X86::now().0 - start < 1_000_000_000 && there(cx) {}
                }
                out[6].fetch_max(X86::now().0 - start, Relaxed);
                out[13].store(at, Relaxed);
                out[11].store(entry_of(at), Relaxed);
                // SAFETY: it's the space that this CPU has already.
                unsafe { space.activate() };
                out[7].fetch_add(u64::from(there(cx)), Relaxed);
            }
            GONE => {}
            _ => continue,
        }
        if told != step {
            told = step;
            SEEN.fetch_add(1, SeqCst);
        }
    }
    for _ in 0..cx.rounds() {
        cx.round_done()
    }
}
/// Once `protect` returns, no CPU writes there any more.
pub fn a_right_goes_everywhere(cx: &mut Cx) {
    change_rights(cx, &[Some(READ), None], false)
}
/// It costs one flush, however many pages there are, and none if no CPU can remember anything. And this
/// CPU, which has just used them all, does in each of them as the new rights say.
///
/// Only the first CPU does anything, because the flushes of all are counted.
pub fn a_change_costs_one_flush(cx: &mut Cx) {
    for _ in 0..cx.rounds() {
        if cx.cpu.0 == 0 {
            // x86-64 drops the whole space for the first, and goes page by page for the second.
            flush_once(cx, MANY);
            flush_once(cx, 20)
        }
        cx.drain();
        cx.round_done()
    }
}
fn flush_once(cx: &mut Cx, pages: usize) {
    let space = Active::own(cx);
    let at = map(cx, &space, None, pages, WRITE).expect("room");
    for (to, flushes) in [
        (Some(WRITE), 0),
        (Some(READ), 1),
        (Some(READ), 0),
        (Some(WRITE), 1),
        (None, 1),
        (None, 0),
        (Some(READ), 0),
        (Some(RUN), 1),
        (Some(READ), 1),
    ] {
        let before = OneEach::counts()[Count::Flush as usize];
        protect(cx, &space, range(at, pages), to).expect("it's mapped");
        let after = OneEach::counts()[Count::Flush as usize];
        assert_eq!(
            after - before,
            flushes,
            "flushes, once the rights are {to:?}"
        );
        for page in 0..pages {
            let at = at.get() + (page * PAGE) as u64;
            let reads = get(cx, &space, at, &mut [0]).is_ok();
            let writes = put(cx, &space, at, &mut [1]).is_ok();
            // Whatever the bytes there mean, the CPU says if it may not even look at them.
            let (trap, _) = run(va(at));
            let access = Access::Execute;
            let runs = trap != (Trap::PageFault { va: va(at), access });
            let may = |right: fn(Rights) -> bool| to.is_some_and(right);
            let may = (to.is_some(), may(|to| to.write), may(|to| to.execute));
            assert_eq!((reads, writes, runs), may, "page {page}, with {to:?}");
        }
    }
}
/// A CPU that has just read there may write as soon as `protect` returns.
pub fn a_right_that_is_added_works_at_once(cx: &mut Cx) {
    change_rights(cx, &[Some(READ)], true)
}

/// Every CPU maps in the same space at once. Nobody gets a place that somebody has, each page is new,
/// and at the end every frame comes back.
pub fn a_space_gives_back_every_frame(cx: &mut Cx) {
    const EACH: usize = 6;
    for round in 0..cx.rounds() {
        let space = Active::shared(cx);
        let who = cx.cpu.0 as usize;
        let mut pages_of = [0; EACH];
        let mut mine = [0; EACH];
        for (n, (at, pages)) in mine.iter_mut().zip(&mut pages_of).enumerate() {
            *pages = 1 + cx.below([4, 700][n % 2]);
            // Some far from each other and up to the last page, so that they need tables of all kinds.
            let far = UserVa::END - (((EACH * who + n) as u64 * 3) << 38) - (*pages * PAGE) as u64;
            let far = (n % 3 == 0).then_some(va(far));
            let got = map(cx, &space, far, *pages, WRITE).expect("room");
            assert!(far.is_none_or(|far| far == got));
            *at = got.get();
        }
        // Once to write and once to look, with everybody's writes in between.
        for look in [false, true] {
            for (n, (at, pages)) in mine.into_iter().zip(pages_of).enumerate() {
                for page in 0..pages {
                    let at = at + (page * PAGE) as u64;
                    let mut mark = [round as usize, who + 1, n, page].map(|n| n as u8);
                    let mut was = [1; 4];
                    get(cx, &space, at, &mut was).expect("it's there");
                    if look {
                        assert_eq!(was, mark, "two mappings have this page");
                        continue;
                    }
                    assert_eq!(was, [0; 4], "a page isn't new");
                    put(cx, &space, at, &mut mark).expect("it may be written");
                }
            }
            cx.meet();
        }
        drop(space);
        cx.drain();
        cx.meet();
        assert_eq!(
            out(Count::FrameOut, Count::FrameBack),
            0,
            "a frame stayed behind"
        );
        assert_eq!(out(Count::ObjectMade, Count::ObjectEnded), 0);
        cx.meet();
        cx.round_done();
    }
    if cx.cpu.0 == 0 {
        find_the_lowest_gap(cx);
        run_out_of_memory(cx)
    }
}
/// The lowest place that is large enough, and it may lie between two others.
fn find_the_lowest_gap(cx: &mut Cx) {
    let space = Active::own(cx);
    let place = |page: usize| va((1 << 16) + (page * PAGE) as u64);
    for (first, pages) in [(2, 1), (6, 3)] {
        map(cx, &space, Some(place(first)), pages, WRITE).expect("room");
    }
    for (pages, first) in [(4, 9), (3, 3), (2, 0), (1, 13)] {
        assert_eq!(map(cx, &space, None, pages, WRITE), Ok(place(first)));
    }
}
/// `map` takes pages, then room for the list, then page tables. Wherever it runs out, it gives back
/// everything that it took, and nothing is mapped.
fn run_out_of_memory(cx: &mut Cx) {
    // The heap keeps its own pages, so it gets them before anything is counted.
    let space = Active::own(cx);
    let most = free_frames(cx) - 200;
    map(cx, &space, None, most, WRITE).expect("room");
    drop(space);
    cx.drain();

    let space = Active::own(cx);
    let free = free_frames(cx);
    let mut refused = 0;
    let at = loop {
        match map(cx, &space, None, free + 64 - 5 * refused, WRITE) {
            Ok(at) => break at,
            Err(e) => assert_eq!(e, MapError::NoMemory),
        }
        refused += 1;
        assert_eq!(free_frames(cx), free, "it kept something");
    };
    cx.shared.out[3].store(refused as u64, Relaxed);
    assert!(refused > 0, "there was room for everything");
    assert_eq!(at.get(), 1 << 16, "something is mapped already");
    drop(space);
    cx.drain();
    assert_eq!(
        out(Count::FrameOut, Count::FrameBack),
        0,
        "a frame stayed behind"
    );
}

/// Byte number `n` of a text that is another one for each `seed`.
fn text(seed: usize, n: usize) -> u8 {
    (seed + n * 7 + n / 256) as u8
}
/// However it's cut into pieces, a copy says exactly how far it got: up to a hole, or to the end of the
/// user half.
pub fn a_transfer_stops_at_a_hole(cx: &mut Cx) {
    const LEN: usize = 3 * PAGE;
    let space = Active::own(cx);
    let top = UserVa::END - LEN as u64;
    let before_hole = map(cx, &space, None, 3, WRITE).expect("room").get();
    map(cx, &space, Some(va(top)), 3, WRITE).expect("room");
    for round in 0..cx.rounds() as usize {
        let (first, past) = [(before_hole, cx.below(5000)), (top, 0)][round % 2];
        let whole = 1 + cx.below(LEN);
        let start = first + (LEN - whole) as u64;
        let range = UserRange::new(start, whole + past).expect("in the user half");
        for writes in [true, false] {
            let mut transfer = Transfer::new(&*space, range);
            let mut done = 0;
            let end = loop {
                let mut piece = [0; 1000];
                let piece = &mut piece[..cx.below(1000).min(transfer.left())];
                if writes {
                    let new = |(n, byte): (usize, &mut u8)| *byte = text(round, done + n);
                    piece.iter_mut().enumerate().for_each(new);
                }
                let bytes = Racy::of(piece);
                let end = if writes {
                    transfer.put(&mut cx.at, &cx.me, &bytes)
                } else {
                    transfer.get(&mut cx.at, &cx.me, &bytes)
                };
                let end = end.map_err(how_far);
                let came = end.map_or_else(|all| all - done, |()| piece.len());
                let same = |(n, byte): (usize, &u8)| *byte == text(round, done + n);
                assert!(piece[..came].iter().enumerate().all(same), "other bytes");
                done += came;
                assert_eq!(transfer.left(), whole + past - done);
                if end.is_err() || transfer.left() == 0 {
                    break end;
                }
            };
            assert_eq!(done, whole);
            assert_eq!(end, if past > 0 { Err(whole) } else { Ok(()) });
        }
        cx.round_done();
    }
    // A range that is used up may end where the user half does.
    let nothing = UserRange::new(UserVa::END, 0).expect("in the user half");
    let mut transfer = Transfer::new(&*space, nothing);
    let end = transfer.put(&mut cx.at, &cx.me, &Racy::of(&mut []));
    assert_eq!(end.map_err(how_far), Ok(()));
}

/// The hole has a page by the time that the same copy goes on.
pub fn a_copy_carries_on_where_it_stopped(cx: &mut Cx) {
    for round in 0..cx.rounds() as usize {
        let space = Active::own(cx);
        let at = 1 << 21;
        map(cx, &space, Some(va(at)), 1, WRITE).expect("room");
        let before = 1 + cx.below(20);
        let start = at + (PAGE - before) as u64;
        let mut bytes = [0; 100];
        (bytes.iter_mut().enumerate()).for_each(|(n, byte)| *byte = text(round, n));
        let user = UserRange::new(start, bytes.len()).expect("in the user half");
        let mut copy = Transfer::new(&*space, user);
        let end = copy.put(&mut cx.at, &cx.me, &Racy::of(&mut bytes));
        assert_eq!(end.map_err(how_far), Err(before));
        map(cx, &space, Some(va(at + PAGE as u64)), 1, WRITE).expect("room");
        let end = copy.put(&mut cx.at, &cx.me, &Racy::of(&mut bytes[before..]));
        assert_eq!(end.map_err(how_far), Ok(()));
        let mut there = [0; 100];
        get(cx, &space, start, &mut there).expect("it's there");
        assert_eq!(there, bytes, "it went on somewhere else");
        drop(space);
        cx.drain();
        cx.round_done();
    }
}
/// The CPU's own copy would go to the program that runs here, and not to the one that was named.
pub fn control_copy_into_another_space(cx: &mut Cx) {
    let other = Active::own(cx);
    let at = map(cx, &other, None, 1, WRITE).expect("room").get();
    let mine = Active::own(cx);
    map(cx, &mine, None, 1, WRITE).expect("room");
    let done = put(cx, &other, at, &mut [1]);
    panic!("it went somewhere: {done:?}")
}

/// What a program may ask for by mistake is an answer, and changes nothing.
pub fn what_a_space_refuses(cx: &mut Cx) {
    assert!(UserRange::new(UserVa::END, 0).is_some());
    for (at, len) in [(UserVa::END - 1, 2), (UserVa::END, 1), (u64::MAX, 2)] {
        assert_eq!(UserRange::new(at, len), None);
    }
    for _ in 0..cx.rounds() {
        let space = Active::own(cx);
        let last = va(UserVa::END - PAGE as u64);
        for (at, pages, why) in [
            (Some(va(PAGE as u64 + 1)), 1, MapError::Refused),
            (Some(last), 2, MapError::Refused),
            (Some(last), usize::MAX, MapError::Refused),
            (Some(last), 0, MapError::Refused),
            (None, 0, MapError::Refused),
            (None, usize::MAX, MapError::NoRoom),
            (None, UserVa::END as usize / PAGE, MapError::NoRoom),
        ] {
            assert_eq!(
                map(cx, &space, at, pages, WRITE),
                Err(why),
                "{at:?} {pages}"
            );
        }
        // Addresses alone need no memory, and nobody can have a right to them.
        let all = range(va(PAGE as u64), UserVa::END as usize / PAGE - 2);
        let new = NewMapping {
            at: Some(all.start),
            pages: all.pages,
            rights: WRITE,
            what: Mapped::Reserved,
        };
        assert_eq!(space.map(&mut cx.at, &cx.me, new), Ok(all.start));
        assert_eq!(map(cx, &space, None, 2, WRITE), Err(MapError::NoRoom));
        assert_eq!(put(cx, &space, 1 << 30, &mut [1]), Err(0));
        let refused = Err(MapError::Refused);
        assert_eq!(protect(cx, &space, all, Some(READ)), refused);
        assert_eq!(protect(cx, &space, all, None), Ok(()));
        // The last page is still free.
        for (start, pages) in [(last, 1), (last, 2), (last, 0), (va(1), 1)] {
            assert_eq!(
                protect(cx, &space, range(start, pages), Some(READ)),
                refused
            );
        }
        assert_eq!(map(cx, &space, Some(last), 1, READ), Ok(last));
        assert_eq!(
            put(cx, &space, last.get(), &mut [1]),
            Err(0),
            "it's only for reading"
        );
        assert_eq!(get(cx, &space, last.get(), &mut [1]), Ok(()));
        cx.round_done();
    }
}

/// A program that puts `n` in a register and calls the kernel.
fn says(n: u16) -> u64 {
    #[cfg(target_arch = "x86_64")]
    return 0xb8 | u64::from(n) << 8 | 0x050f << 40; // mov eax, n; syscall
    #[cfg(target_arch = "aarch64")]
    return 0xd280_0000 | u64::from(n) << 5 | 0xd400_0001 << 32; // movz x0, n; svc 0
}
/// Runs what is at `at`, and returns what it said.
fn run(at: UserVa) -> (Trap, u64) {
    let mut regs = <Cpu as Arch>::Regs::start(at, at);
    loop {
        let trap = Cpu::enter_user(&mut regs);
        if trap == Trap::Pending {
            Cpu::cpu().pending.swap(0, SeqCst);
            continue;
        }
        #[cfg(target_arch = "x86_64")]
        return (trap, regs.rax);
        #[cfg(target_arch = "aarch64")]
        return (trap, regs.general[0]);
    }
}
/// The way of every program's code: written, made runnable, and run at once, by every CPU. The page is
/// always the same, so a CPU could still have the code of last time.
pub fn code_runs_once_it_may(cx: &mut Cx) {
    static CODE: AtomicU64 = AtomicU64::new(0);
    let space = Active::shared(cx);
    let first = cx.cpu.0 == 0;
    if first {
        let at = map(cx, &space, None, 1, WRITE).expect("room");
        CODE.store(at.get(), SeqCst);
    }
    cx.meet();
    let at = va(CODE.load(SeqCst));
    for round in 0..cx.rounds() {
        let n = round as u16;
        if first {
            let mut code = [0; 8];
            code.copy_from_slice(bytes_of(&says(n)));
            put(cx, &space, at.get(), &mut code).expect("it may be written");
        }
        cx.meet();
        let access = Access::Execute;
        assert_eq!(
            run(at).0,
            Trap::PageFault { va: at, access },
            "it may not run"
        );
        cx.meet();
        if first {
            protect(cx, &space, range(at, 1), Some(RUN)).expect("it\'s mapped");
        }
        cx.meet();
        let says = (Trap::Syscall { imm: 0 }, u64::from(n));
        assert_eq!(run(at), says, "a CPU ran old code");
        assert_eq!(
            put(cx, &space, at.get(), &mut [0]),
            Err(0),
            "it may not be written"
        );
        cx.meet();
        if first {
            protect(cx, &space, range(at, 1), Some(WRITE)).expect("it\'s mapped");
        }
        cx.round_done();
    }
}

/// Two other ways to a page that may run: its rights had all gone, or it could run from the start. Then it
/// holds zeros, and not what another program ran there. The last of several pages, not the first.
pub fn code_runs_whichever_way_it_comes(cx: &mut Cx) {
    const PAGES: usize = 3;
    let page = |at: UserVa, n: usize| va(at.get() + (n * PAGE) as u64);
    for round in 0..cx.rounds() {
        let n = round as u16;
        let space = Active::own(cx);
        let at = map(cx, &space, None, PAGES, WRITE).expect("room");
        let last = page(at, PAGES - 1);
        let mut code = [0; 8];
        code.copy_from_slice(bytes_of(&says(n)));
        put(cx, &space, last.get(), &mut code).expect("it may be written");
        for rights in [None, Some(RUN)] {
            protect(cx, &space, range(at, PAGES), rights).expect("it's mapped");
        }
        let says = (Trap::Syscall { imm: 0 }, u64::from(n));
        assert_eq!(run(last), says, "a CPU ran old code");
        drop(space);
        cx.drain();

        // Enough of them, so that the frame with the old code is among them.
        const MORE: usize = 16;
        let space = Active::own(cx);
        let at = map(cx, &space, None, MORE, RUN).expect("room");
        for n in 0..MORE {
            let (trap, _) = run(page(at, n));
            let old = matches!(trap, Trap::Syscall { .. });
            assert!(!old, "a CPU ran old code, and it was another program's");
        }
        drop(space);
        cx.drain();
        cx.round_done();
    }
}
