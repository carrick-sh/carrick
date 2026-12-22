//! The host reads the counters out of raw guest memory.
use carrick_wire::*;
use std::{ptr::NonNull, sync::atomic::Ordering::*};
#[repr(C, align(128))]
struct Raw([u8; size_of::<TraceRing>()]);
#[test]
fn the_host_finds_each_count() {
    let mut raw = Box::new(Raw([0; _]));
    let all = unsafe { Racy::new(NonNull::from(&mut raw.0).cast(), size_of::<TraceRing>()) };
    let ring: &TraceRing = all.view(0).unwrap();
    use Count::*;
    let order = [Call, UnknownCall, Fault, Switch, Wake, Request, Doorbell, Reply, Flush, FrameOut, FrameBack, ObjectMade, ObjectEnded, StackOut, StackBack];
    assert_eq!(order.len(), Count::ALL);
    for (i, what) in order.into_iter().enumerate() {
        ring.counts[what as usize].fetch_add(i as u64 + 1, Relaxed);
        assert_eq!(all.read::<u64>(8 + 8 * i), Some(i as u64 + 1), "{what:?}");
    }
    assert_eq!((all.read::<u64>(0), all.read::<u64>(128)), (Some(0), Some(0)));
}
