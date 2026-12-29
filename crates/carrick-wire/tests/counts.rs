//! The host reads the counters out of raw guest memory, so each one's number is part of the layout.
use carrick_wire::{Count, Racy, TraceRing};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

/// As the host sees a ring: bytes, at an address that suits it.
#[repr(C, align(128))]
struct Raw([u8; size_of::<TraceRing>()]);

#[test]
fn the_host_finds_each_count() {
    const ORDER: [Count; Count::ALL] = [
        Count::Call,
        Count::UnknownCall,
        Count::HandlerMissed,
        Count::Fault,
        Count::Switch,
        Count::Wake,
        Count::Request,
        Count::Doorbell,
        Count::Reply,
        Count::Flush,
        Count::PageCopied,
        Count::FrameOut,
        Count::FrameBack,
        Count::PieceOut,
        Count::PieceBack,
        Count::StackOut,
        Count::StackBack,
        Count::Copy,
        Count::FrameUnused,
        Count::ListCopied,
        Count::GaveWay,
        Count::Slept,
        Count::SliceEnd,
        Count::LeftCpu,
        Count::Preempted,
        Count::Alarm,
        Count::WantedSoon,
        Count::RightBack,
        Count::LostTooMuch,
        Count::StaleRefusal,
        Count::SpaceStays,
        Count::ClockPageWritten,
    ];
    let mut raw = Box::new(Raw([0; size_of::<TraceRing>()]));
    let bytes = Racy::of(&mut raw.0);
    let ring: &TraceRing = bytes.view(0).unwrap();
    let word = |at| bytes.view::<AtomicU64>(at).unwrap().load(Relaxed);
    for (number, what) in ORDER.into_iter().enumerate() {
        ring.counts[what as usize].store(number as u64 + 1, Relaxed);
        assert_eq!(word(8 + 8 * number), number as u64 + 1, "{what:?}");
    }
    // What stands before the counters and after them is untouched.
    assert_eq!((word(0), word(8 + 8 * Count::ALL)), (0, 0));
}
