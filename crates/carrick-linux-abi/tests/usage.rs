//! What a program reads of its own use: getrusage(2).
use carrick_arch::{PAGE, Pages};
use carrick_linux_abi::{FromArg, InUse, Rusage, WhoseUsage};
use carrick_wire::{Cursor, bytes_of};
use std::time::Duration;

/// Each number has the place that the page gives it. The ones that Linux doesn't count, and those that nobody counts here, are 0.
#[test]
fn a_usage_has_each_number_in_its_place() {
    let used = InUse {
        program: Duration::new(3, 456_789_999),
        kernel: Duration::new(4, 999),
        memory: Pages(5),
        faults: 6,
        slept: 7,
        gave_way: 8,
    };
    let words: Option<[u64; 18]> = Cursor::new(bytes_of(&Rusage::from(used))).take();
    let kibibytes = 5 * PAGE as u64 / 1024;
    assert_eq!(
        words.expect("144 bytes"),
        [
            3, 456_789, 4, 0, kibibytes, 0, 0, 0, 6, 0, 0, 0, 0, 0, 0, 0, 7, 8
        ]
    );
}
/// It's an int, and three numbers mean something.
#[test]
fn whose_usage_is_an_int() {
    let whose =
        [0, 1, u64::MAX, u32::MAX.into(), 1 << 32, 2, u64::MAX - 1].map(WhoseUsage::from_arg);
    let all = Some(WhoseUsage::TheProcess);
    let children = Some(WhoseUsage::ItsChildren);
    let thread = Some(WhoseUsage::TheThread);
    assert_eq!(whose, [all, thread, children, children, all, None, None]);
}
