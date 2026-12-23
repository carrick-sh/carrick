//! How a stack's use is measured.
use carrick_arch::{KernelStack, StackUse};
use std::ptr::NonNull;

/// Whatever is written into a stack, its use goes from the lowest word that has changed up to the top.
#[test]
fn a_stack_shows_its_deepest_use() {
    const WORDS: usize = 64;
    let mut stack = [0u64; WORDS];
    let lowest = NonNull::from(&mut stack).cast::<u8>();
    let used = || {
        // SAFETY: an array of words, and `start` has filled it.
        unsafe { StackUse::of(lowest, WORDS * 8) }
    };
    assert_eq!(used().deepest, WORDS * 8, "it isn't filled yet");
    // SAFETY: nobody else looks at the array.
    unsafe { StackUse::start(lowest, WORDS * 8) };
    let mut deepest = 0;
    assert_eq!(used().deepest, deepest);
    for word in [WORDS - 1, WORDS - 2, 40, 60, 40, 7, 1, 0] {
        // SAFETY: inside the array.
        unsafe { lowest.cast::<u64>().add(word).write(1) };
        deepest = deepest.max((WORDS - word) * 8);
        let len = WORDS * 8;
        assert_eq!(used(), StackUse { deepest, len }, "word {word}");
    }
}

/// The fuller of two is the one with less room for its size, and three quarters are allowed.
#[test]
fn three_quarters_of_a_stack_are_allowed() {
    let used = |deepest, len| StackUse { deepest, len };
    let (thread, trap) = (KernelStack::LEN, KernelStack::LEN / 2);
    assert!(used(12 << 10, thread).leaves_a_quarter());
    assert!(!used((12 << 10) + 8, thread).leaves_a_quarter());
    assert!(used(6 << 10, trap).leaves_a_quarter());
    assert!(!used((6 << 10) + 8, trap).leaves_a_quarter());
    for (a, b, fuller) in [
        (used(5 << 10, thread), used(3 << 10, trap), 1),
        (used(7 << 10, thread), used(3 << 10, trap), 0),
        (used(0, thread), used(8, trap), 1),
        (used(8, thread), used(0, trap), 0),
    ] {
        assert_eq!(a.fuller(b), [a, b][fuller]);
        assert_eq!(b.fuller(a), [a, b][fuller]);
    }
}
