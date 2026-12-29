//! The number of an eventfd, and what `eventfd2` takes: `eventfd2` in `programs` asked real Linux.
use carrick_linux_abi::*;
use carrick_wire::Cursor;

fn count(number: u64) -> EventCount {
    Cursor::new(&number.to_ne_bytes())
        .take()
        .expect("eight bytes")
}
#[test]
fn what_is_in_an_eventfd() {
    let most = u64::MAX - 1;
    for (number, more, both) in [
        (0, 0, Some(0)),
        (3, 4, Some(7)),
        (most, 0, Some(most)),
        (most - 1, 1, Some(most)),
        (most, 1, None),
        (most - 1, 2, None),
        (most, most, None),
    ] {
        assert_eq!(
            count(number).and(count(more)),
            both.map(count),
            "{number} and {more}"
        )
    }
    assert_eq!(EventCount::MOST, count(most));
    assert!(EventCount::MOST.is_one(), "the largest");
    assert!(!count(u64::MAX).is_one(), "all ones");
    assert_eq!(count(7).without(count(7)), EventCount::NONE);
    assert_eq!(count(7).without(EventCount::ONE), count(6));
    // Only the lower half of the register counts.
    let first = FirstCount::from_any_arg(1 << 32 | 7);
    assert_eq!(EventCount::from(first), count(7));
}
#[test]
fn what_eventfd2_takes() {
    let flags = [1, 0x800, 0x8_0000];
    for (n, flag) in flags.into_iter().enumerate() {
        let all = EventFdFlags::from_arg(flag | 1 << 32).expect("a flag");
        let has = [
            all.gives_one_by_one(),
            all.never_waits(),
            all.closes() == CloseOnExec(true),
        ];
        assert_eq!(has, [n == 0, n == 1, n == 2], "{flag:#x}")
    }
    for bit in (0..32).map(|bit| 1 << bit) {
        let is_known = flags.contains(&bit);
        assert_eq!(EventFdFlags::from_arg(bit).is_some(), is_known, "{bit:#x}")
    }
}
