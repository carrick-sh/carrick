//! `Racy`, first over bytes that nobody else changes, then over some that another thread does.
use carrick_wire::Racy;
use std::{
    cell::UnsafeCell,
    panic::catch_unwind,
    ptr::NonNull,
    sync::atomic::{AtomicU32, Ordering::SeqCst},
    thread,
};

/// Aligned like a word, so that an offset is also a misalignment.
#[repr(align(8))]
struct Aligned([u8; 64]);

#[test]
fn copies_move_exactly_their_bytes() {
    let source = Aligned(std::array::from_fn(|i| i as u8 + 1));
    for from in 0..9 {
        for to in 0..9 {
            for len in 0..32 {
                let src = &source.0[from..from + len];
                let expect = |got: &Aligned| {
                    for (i, byte) in got.0.iter().enumerate() {
                        let moved = (to..to + len).contains(&i);
                        let want = if moved { src[i - to] } else { 0 };
                        assert_eq!(*byte, want, "byte {i}: {from}->{to}, {len} long");
                    }
                };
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
        catch_unwind(copy).is_err()
    };
    assert!(refused(|racy| racy.copy_from(&[0; 9])));
    assert!(refused(|racy| racy.copy_to(&mut [0; 9])));
    assert!(refused(|racy| racy.move_to(&Racy::of(&mut [0; 9]))));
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

#[test]
fn an_aligned_word_never_arrives_in_pieces() {
    const ROUNDS: u32 = if cfg!(miri) { 20 } else { 200_000 };
    struct Shared(UnsafeCell<Aligned>);
    // SAFETY: only reached through `Racy`.
    unsafe impl Sync for Shared {}
    impl Shared {
        fn racy(&self) -> Racy<'_> {
            // SAFETY: it lives as long, and there is no reference to its bytes.
            unsafe { Racy::new(NonNull::new(self.0.get().cast()).unwrap(), 64) }
        }
    }
    let (one, two) = (
        Shared(UnsafeCell::new(Aligned([0; 64]))),
        Shared(UnsafeCell::new(Aligned([0; 64]))),
    );
    thread::scope(|s| {
        s.spawn(|| {
            // One byte past a word, as a buffer on the stack may well be.
            let bytes =
                [Aligned([0; 64]), Aligned([0xff; 64])].map(|a| [[0; 1].as_slice(), &a.0].concat());
            for i in 0..ROUNDS {
                one.racy().copy_from(&bytes[i as usize % 2][1..]);
            }
        });
        s.spawn(|| (0..ROUNDS).for_each(|_| one.racy().move_to(&two.racy())));
        let mut copy = [0; 65];
        for i in 0..2 * ROUNDS {
            [&one, &two][i as usize % 2].racy().copy_to(&mut copy[1..]);
            for word in copy[1..].chunks_exact(8) {
                assert!(word.iter().all(|b| *b == word[0]), "{word:x?}");
            }
        }
    });
}
