//! Stable Linux uprobe site for #3977's released-window capture.
//!
//! Events: 1 = alias deferred (value is alias count), 2 = shootdown
//! deferred (value is the owing root GPA), 3 = revoked, 4 = alias settled
//! (value is remaining alias count), 5 = reclaim pass ended (slot is the
//! live-window count, value is the released-window count, aux is reclaimed).
//! A tracer attaches to this symbol; an unattached call has no I/O or state.

#[inline(never)]
#[unsafe(no_mangle)]
pub extern "C" fn carrick_window_reclaim_probe(event: u64, slot: u64, value: u64, aux: u64) {
    std::hint::black_box((event, slot, value, aux));
}
