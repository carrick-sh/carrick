//! `Racy`, first over bytes that nobody else changes, then over some that another thread does.
use carrick_wire::{Cursor, Racy, bytes_of, index, record};
use std::{
    cell::UnsafeCell,
    panic::catch_unwind,
    ptr::NonNull,
    sync::atomic::{
        AtomicBool, AtomicU32,
        Ordering::{Relaxed, SeqCst},
    },
    thread,
    time::{Duration, Instant},
};

/// Aligned like a word, so that an offset is also a misalignment.
#[repr(align(8))]
struct Aligned([u8; 64]);

/// Bytes that several threads use at once.
struct Shared(UnsafeCell<Aligned>);
// SAFETY: only reached through `Racy`.
unsafe impl Sync for Shared {}
impl Shared {
    const fn new() -> Shared {
        Shared(UnsafeCell::new(Aligned([0; 64])))
    }
    fn racy(&self) -> Racy<'_> {
        // SAFETY: it lives as long, and there is no reference to its bytes.
        unsafe { Racy::new(NonNull::new(self.0.get().cast()).unwrap(), 64) }
    }
}

#[test]
fn copies_move_exactly_their_bytes() {
    let source = Aligned(std::array::from_fn(|i| i as u8 + 1));
    for from in 0..9 {
        for to in 0..9 {
            for len in 0..32 {
                let src = &source.0[from..from + len];
                let mut want = [0; 64];
                want[to..to + len].copy_from_slice(src);
                let expect = |got: &Aligned| assert_eq!(got.0, want, "{from}->{to}, {len} long");
                let (mut a, mut b, mut c) = (Aligned([0; 64]), Aligned([0; 64]), Aligned([0; 64]));
                Racy::of(&mut a.0[to..to + len]).copy_from(src);
                expect(&a);
                let mut copy = Aligned(source.0);
                let copy = Racy::of(&mut copy.0[from..from + len]);
                copy.copy_to(&mut b.0[to..to + len]);
                expect(&b);
                copy.move_to(&Racy::of(&mut c.0[to..to + len]));
                expect(&c);
            }
        }
    }
}

#[test]
fn a_copy_of_another_length_is_refused() {
    let refused = |copy: fn(Racy<'_>)| {
        let copy = || copy(Racy::of(&mut [0; 8]));
        let why = catch_unwind(copy).unwrap_err();
        assert_eq!(
            why.downcast_ref::<String>().map(String::as_str),
            Some("a copy from one length to another")
        );
    };
    refused(|racy| racy.copy_from(&[0; 9]));
    refused(|racy| racy.copy_to(&mut [0; 9]));
    refused(|racy| racy.move_to(&Racy::of(&mut [0; 9])));
}

#[test]
fn a_word_is_aligned_and_inside() {
    let mut bytes = Aligned([0; 64]);
    let racy = Racy::of(&mut bytes.0[..14]);
    for at in 0..20 {
        assert_eq!(
            racy.view::<AtomicU32>(at).is_some(),
            matches!(at, 0 | 4 | 8),
            "{at}"
        );
    }
    assert!(racy.view::<AtomicU32>(usize::MAX).is_none());
    racy.view::<AtomicU32>(4).unwrap().store(u32::MAX, SeqCst);
    assert_eq!(bytes.0[..10], [0, 0, 0, 0, 255, 255, 255, 255, 0, 0]);
}

/// One thread writes a buffer, another copies it on, and this one reads both. They go on until each buffer
/// has changed so often under the reader's eyes. A fixed number of rounds would prove nothing if one of the
/// threads were done before another had started. The reader never yields, because a word can be in pieces
/// only if the others get on in the middle of its copy.
#[test]
fn an_aligned_word_never_arrives_in_pieces() {
    const CHANGES: u32 = if cfg!(miri) { 5 } else { 40 };
    let (one, two) = (Shared::new(), Shared::new());
    let over = AtomicBool::new(false);
    let limit = Instant::now() + Duration::from_secs(60);
    let goes_on = || !over.load(Relaxed);
    let (torn, seen) = thread::scope(|s| {
        s.spawn(|| {
            // One byte past a word, as a buffer on the stack may well be.
            let bytes =
                [Aligned([0; 64]), Aligned([0xff; 64])].map(|a| [[0; 1].as_slice(), &a.0].concat());
            for bytes in bytes.iter().cycle().take_while(|_| goes_on()) {
                one.racy().copy_from(&bytes[1..]);
            }
        });
        s.spawn(|| {
            while goes_on() {
                one.racy().move_to(&two.racy())
            }
        });
        let mut copy = [0; 65];
        let mut seen = [(0, 0); 2];
        let torn = 'all: loop {
            for (from, (last, changes)) in [&one, &two].into_iter().zip(&mut seen) {
                from.racy().copy_to(&mut copy[1..]);
                let mut words = copy[1..].chunks_exact(8);
                if let Some(word) = words.find(|word| word.iter().any(|b| *b != word[0])) {
                    break 'all Some(word.to_vec());
                }
                *changes += u32::from(copy[1] != *last);
                *last = copy[1];
            }
            if seen.iter().all(|(_, changes)| *changes >= CHANGES) || Instant::now() > limit {
                break None;
            }
        };
        over.store(true, Relaxed);
        (torn, seen.map(|(_, changes)| changes))
    });
    assert_eq!(torn, None, "a word in pieces");
    let enough = seen.iter().all(|changes| *changes >= CHANGES);
    assert!(
        enough,
        "after a minute the buffers had changed only {seen:?} times"
    );
}

record! {
    struct Message { kind: u8, flags: u8, id: u16, len: u32, at: u64, end: [u8; 3], last: u8, sum: u32 }
}

#[test]
fn a_record_is_read_and_written_anywhere_inside() {
    let source = Aligned(std::array::from_fn(|i| i as u8 + 1));
    let message: Message = Cursor::new(&source.0).take().unwrap();
    let size = size_of::<Message>();
    for from in 0..8 {
        for len in 0..size + 9 {
            for at in 0..len + 2 {
                let mut there = Aligned([0xee; 64]);
                let racy = Racy::of(&mut there.0[from..from + len]);
                let fits = at + size <= len;
                assert_eq!(racy.write(at, &message).is_some(), fits, "{at} of {len}");
                assert_eq!(racy.read(at), fits.then_some(message), "{at} of {len}");
                let moved = if fits { size } else { 0 };
                let (before, rest) = there.0.split_at(from + at.min(len));
                let (written, after) = rest.split_at(moved);
                assert_eq!(written, &bytes_of(&message)[..moved]);
                assert_eq!(before, &[0xee; 64][..before.len()], "{at} of {len}");
                assert_eq!(after, &[0xee; 64][..after.len()], "{at} of {len}");
            }
        }
    }
}

#[test]
fn a_part_is_inside() {
    let mut bytes = Aligned(std::array::from_fn(|i| i as u8));
    let len = 10;
    let racy = Racy::of(&mut bytes.0[..len]);
    let far = [usize::MAX, usize::MAX - 1, usize::MAX - 9, 1 << 63];
    for at in (0..13).chain(far) {
        for n in (0..13).chain(far) {
            let part = racy.part(at, n);
            let fits = at as u128 + n as u128 <= len as u128;
            assert_eq!(part.is_some(), fits, "{n} at {at}");
            if let Some(part) = part {
                let mut copy = vec![0xee; n];
                part.copy_to(&mut copy);
                assert_eq!(copy, (at..at + n).map(|i| i as u8).collect::<Vec<_>>());
                // A part of a part ends where the part does.
                assert!(part.part(1, n).is_none() && part.read::<[u8; 13]>(0).is_none());
            }
        }
        assert_eq!(racy.read::<u8>(at).is_some(), at < len, "{at}");
        assert_eq!(racy.write(at, &0u8).is_some(), at < len, "{at}");
        if at < len {
            racy.write(at, &(at as u8)).unwrap();
        }
    }
}

record! {
    /// Eight bytes, so that it arrives in one piece where it's aligned.
    struct Header { kind: u32, len: u32 }
}

/// What was checked is what is used, although another thread changes it in between, each time.
#[test]
fn a_header_that_changes_while_we_read_it() {
    const ROUNDS: u32 = if cfg!(miri) { 20 } else { 1_000 };
    const GOOD: Header = Header { kind: 1, len: 56 };
    const BAD: Header = Header {
        kind: 2,
        len: u32::MAX,
    };
    /// Set on the way out, so that a failure ends the other thread too.
    struct Over<'a>(&'a AtomicBool);
    impl Drop for Over<'_> {
        fn drop(&mut self) {
            self.0.store(true, SeqCst);
        }
    }

    let (memory, over) = (Shared::new(), AtomicBool::new(false));
    memory.racy().write(0, &GOOD).unwrap();
    thread::scope(|s| {
        let _over = Over(&over);
        s.spawn(|| {
            while !over.load(SeqCst) {
                for header in [BAD, GOOD] {
                    memory.racy().write(0, &header).unwrap();
                    // There may be only one CPU for the two of us.
                    thread::yield_now();
                }
            }
        });
        let look_until = |fits: bool| loop {
            let header: Header = memory.racy().read(0).unwrap();
            assert!(header == GOOD || header == BAD, "in pieces: {header:?}");
            if (header.len <= 56) == fits {
                return header;
            }
            thread::yield_now();
        };
        for _ in 0..ROUNDS {
            let header = look_until(true);
            // It has been checked. Whoever looks there again finds something else by now.
            look_until(false);
            let contents = memory.racy().part(8, index(header.len.into()));
            assert!(
                contents.is_some(),
                "it was checked, and now it's {header:?}"
            );
        }
    });
}
