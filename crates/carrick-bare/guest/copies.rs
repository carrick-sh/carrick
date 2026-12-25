//! Copies between the kernel and a program.
use crate::support::*;
use carrick_arch::*;

/// Two pages that a program may write, one that it may only read, and nothing before or after.
const START: u64 = 0x7f_0000_1000;
const READ_ONLY: u64 = START + 2 * PAGE as u64;
const END: u64 = READ_ONLY + PAGE as u64;
const ROOM: usize = 3 * PAGE;

/// A copy moves every byte up to the first that the program couldn't use, no byte after it, and
/// says how many are left. One round is one copy each way.
pub fn stop_at_a_hole(cx: &mut Cx) {
    assert!(programs::kernel_is_kept_out(), "PAN off at test start");
    let space = Space::new();
    let pages = [new_frame(), new_frame(), new_frame()];
    for (page, at) in pages.iter().zip((START..).step_by(PAGE)) {
        let write = at < READ_ONLY;
        let execute = false;
        space.map(at, *page, Rights { write, execute });
    }
    space.activate();
    let kernel = new_bytes(ROOM);
    // The same three pages, as the kernel sees them.
    let theirs = pages.map(|page| A::window(page).as_ptr());
    let byte = |at: u64| {
        let at = (at - START) as usize;
        // SAFETY: inside one of the three pages.
        unsafe { theirs[at / PAGE].add(at % PAGE) }
    };
    let edges = [START, START + PAGE as u64, READ_ONLY, END];
    for round in 0..cx.rounds() {
        // Most copies are short and start near an edge, where the odd cases are.
        let near = edges[cx.chance.below(4) as usize];
        let at = near - 40 + cx.chance.below(80);
        let most = [16, 80, ROOM as u64][cx.chance.below(3) as usize];
        let len = cx.chance.below(most) as usize;
        let skip = cx.chance.below(16) as usize;
        let len = len.min(ROOM - skip);
        for into_program in [false, true] {
            let end = if into_program { READ_ONLY } else { END };
            let (old, new) = (cx.chance.next() as u8, cx.chance.next() as u8 | 1);
            let new = |i: usize| new.wrapping_mul(i as u8 | 1).wrapping_add(i as u8);
            let fits = if (START..end).contains(&at) {
                len.min((end - at) as usize)
            } else {
                0
            };
            // SAFETY: inside `kernel` and the three pages. No program runs.
            unsafe {
                for i in 0..ROOM {
                    let mine = kernel.add(i);
                    let theirs = byte(START + i as u64);
                    let (from, to) = if into_program {
                        (mine, theirs)
                    } else {
                        (theirs, mine)
                    };
                    from.write(new(i));
                    to.write(old);
                }
                let (mine, theirs) = (kernel.add(skip), user(at));
                let left = if into_program {
                    A::write_user(theirs, mine, len)
                } else {
                    A::read_user(mine, theirs, len)
                };
                assert!(
                    programs::kernel_is_kept_out(),
                    "kernel flags dirty after a copy"
                );
                let what = (round, into_program, at, len, skip);
                assert_eq!(
                    left,
                    len - fits,
                    "it's wrong about how many are left: {what:x?}"
                );
                let first = at.wrapping_sub(START) as usize;
                for i in 0..ROOM {
                    let (to, start, shift) = if into_program {
                        (byte(START + i as u64), first, skip.wrapping_sub(first))
                    } else {
                        (kernel.add(i), skip, first.wrapping_sub(skip))
                    };
                    let copied = i.wrapping_sub(start) < fits;
                    let want = if copied {
                        new(i.wrapping_add(shift))
                    } else {
                        old
                    };
                    #[expect(clippy::disallowed_methods, reason = "one byte, which assembly wrote")]
                    let is = to.read();
                    assert_eq!(is, want, "{what:x?} byte {i:#x}");
                }
            }
        }
        words(cx);
        assert!(programs::kernel_is_kept_out(), "round {round}");
        if cx.cpu == FIRST {
            cx.shared.out[0].store((round + 1) as u64, Relaxed);
        }
        cx.record_done(round + 1);
    }
}

/// The most bytes that a row below moves in one go: many turns of any loop, and a rest.
const LONG: usize = 3 * PAGE;
/// Before and behind what they write.
const BESIDE: usize = 80;
/// One place in the kernel's memory. Whatever moves bytes there, each has to be what a plain loop would leave.
struct Bytes {
    start: *mut u8,
    seed: u8,
}
impl Bytes {
    const LEN: usize = 2 * LONG + 4 * BESIDE;
    fn new(chance: &mut Chance) -> Bytes {
        let (start, seed) = (new_bytes(Self::LEN), chance.next() as u8);
        Bytes { start, seed }
    }
    /// What is in byte `i` at first. Bytes a power of two apart differ.
    fn before(&self, i: usize) -> u8 {
        (i * 167 + (i >> 8) * 31) as u8 ^ self.seed
    }
    /// Fills the first `len` with that. The compiler knows a loop that fills memory, and would call one of those that are tested
    /// here. So it may not know this one.
    fn fill(&self, len: usize) {
        for i in 0..len {
            // SAFETY: one of ours.
            unsafe { self.start.add(i).write_volatile(self.before(i)) }
        }
    }
    /// The first of these `len` that is wrong: which one, what it is, and what it should be.
    fn wrong(&self, len: usize, want: impl Fn(usize) -> u8) -> Option<(usize, u8, u8)> {
        let mut all = (0..len).map(|i| {
            #[expect(
                clippy::disallowed_methods,
                reason = "one byte, and assembly may have written it"
            )]
            // SAFETY: one of ours.
            let is = unsafe { self.start.add(i).read_volatile() };
            (i, is, want(i))
        });
        all.find(|(_, is, want)| is != want)
    }
}
/// What the compiler calls to copy, to move and to fill does it as a plain loop would, and writes nothing beside it.
///
/// 256 rounds have all lengths up to 300 with each pair of alignments, as far as 16 bytes, and with each distance up to 128 bytes for what
/// moves over itself. Each round has one long one of each too.
#[expect(
    clippy::disallowed_methods,
    reason = "it's these that are tested, on bytes that mean nothing"
)]
pub fn as_one_by_one(cx: &mut Cx) {
    let mut bytes = Bytes::new(&mut cx.chance);
    for round in 0..cx.rounds() {
        let n = round as usize;
        let (one, two) = (n % 16, n / 16 % 16);
        let long = 301 + cx.chance.below((LONG - 301) as u64) as usize;
        let far = cx.chance.below(LONG as u64) as usize;
        for len in (0..=300).chain([long]) {
            bytes.seed = cx.chance.next() as u8;
            let inside = |i: usize, to: usize| (to..to + len).contains(&i);

            let (from, to) = (BESIDE + one, 2 * BESIDE + len + two);
            let end = to + len + BESIDE;
            bytes.fill(end);
            // SAFETY: both are in `bytes`, and they don't meet.
            unsafe {
                bytes
                    .start
                    .add(from)
                    .copy_to_nonoverlapping(bytes.start.add(to), len)
            };
            let wrong = bytes.wrong(end, |i| {
                bytes.before(if inside(i, to) { i - to + from } else { i })
            });
            assert_eq!(wrong, None, "copied {len} bytes from {from} to {to}");

            // Up to 128 bytes up or down. The long one goes any way.
            let (from, to) = match len {
                0..=300 => (BESIDE + 128 + two, BESIDE + two + n % 256),
                _ if n.is_multiple_of(2) => (BESIDE + one, BESIDE + far),
                _ => (BESIDE + far, BESIDE + one),
            };
            let end = from.max(to) + len + BESIDE;
            bytes.fill(end);
            // SAFETY: both are in `bytes`.
            unsafe { bytes.start.add(from).copy_to(bytes.start.add(to), len) };
            let wrong = bytes.wrong(end, |i| {
                bytes.before(if inside(i, to) { i - to + from } else { i })
            });
            assert_eq!(
                wrong, None,
                "moved over each other: {len} bytes from {from} to {to}"
            );

            let (to, byte) = (BESIDE + one, cx.chance.next() as u8);
            let end = to + len + BESIDE;
            bytes.fill(end);
            // SAFETY: it is in `bytes`.
            unsafe { bytes.start.add(to).write_bytes(byte, len) };
            let wrong = bytes.wrong(end, |i| if inside(i, to) { byte } else { bytes.before(i) });
            assert_eq!(
                wrong, None,
                "filled {len} bytes from {to} on with {byte:#x}"
            );
        }
        cx.record_done(round + 1)
    }
}
/// Frames that are cleared are zeros from the first byte to the last, and the ones beside them stay as they are. In all the ways that this
/// CPU's kernel has for it.
pub fn cleared_frames(cx: &mut Cx) {
    const ALL: usize = 7;
    let frame = new_frames(ALL * PAGE);
    let first = A::window(frame).cast::<AtomicU64>().as_ptr();
    let words = |page: usize| {
        // SAFETY: in the page of that number, which is ours, and nobody clears it while this is in use.
        (0..PAGE / 8).map(move |n| unsafe { &*first.add(page * PAGE / 8 + n) })
    };
    for round in 0..cx.rounds() {
        let old = cx.chance.next() | 1;
        for (way, clear) in programs::WAYS_TO_CLEAR.iter().enumerate() {
            for (skip, pages) in [(1, 1), (2, 1), (1, 2), (1, 5)] {
                for page in 0..ALL {
                    words(page).for_each(|word| word.store(old, Relaxed))
                }
                // SAFETY: they are this CPU's own, and nobody looks meanwhile.
                unsafe { clear(Frame(frame.0 + skip as u64), Pages(pages)) };
                for page in 0..ALL {
                    let cleared = (skip..skip + pages).contains(&page);
                    let want = if cleared { 0 } else { old };
                    let wrong = words(page).position(|word| word.load(Relaxed) != want);
                    let what = if cleared {
                        "isn't zero"
                    } else {
                        "has changed beside it"
                    };
                    assert_eq!(
                        wrong, None,
                        "this word of page {page} {what}: {pages} pages from {skip} on, way {way}, round {round}"
                    )
                }
            }
        }
        cx.record_done(round + 1)
    }
}

/// The same for one number, read or swapped.
fn words(cx: &mut Cx) {
    let old = cx.chance.next() as u32;
    let new = !old;
    let load = |at| A::user_u32(user(at), UserOp::Load);
    let swap = |at, old, new| A::user_u32(user(at), UserOp::CompareAndSwap { old, new });
    let at = START + 4 * cx.chance.below(2 * PAGE as u64 / 4);
    let was = load(at).unwrap();
    assert!(
        programs::kernel_is_kept_out(),
        "kernel flags dirty after user_u32 load"
    );
    assert_eq!(swap(at, was, old), Ok(was));
    assert!(
        programs::kernel_is_kept_out(),
        "PAN off after successful swap"
    );
    assert_eq!(
        swap(at, new, new),
        Ok(old),
        "it wasn't there, so nothing changes"
    );
    assert!(
        programs::kernel_is_kept_out(),
        "PAN off after non-matching swap"
    );
    assert_eq!(load(at), Ok(old));
    assert!(
        programs::kernel_is_kept_out(),
        "kernel flags dirty after second user_u32 load"
    );
    assert!(load(END - 4).is_ok());
    assert_eq!(swap(END - 4, old, new), Err(Refused));
    for hole in [START - 4, END] {
        assert_eq!(load(hole), Err(Refused));
        assert!(
            programs::kernel_is_kept_out(),
            "kernel flags dirty after refused user_u32 load"
        );
        assert_eq!(swap(hole, old, new), Err(Refused));
    }
}
