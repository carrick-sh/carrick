//! The loop of `a_header_that_changes_while_we_read_it`, with a limit: how many changes does it see in 15 seconds? It wants 1,000.
use carrick_wire::record;
use racy_review::Shared;
use std::{sync::atomic::{AtomicBool, Ordering::SeqCst}, thread, time::{Duration, Instant}};
record! { struct Header { kind: u32, len: u32 } }
fn main() {
    let (good, bad) = (Header { kind: 1, len: 56 }, Header { kind: 2, len: u32::MAX });
    let (m, over, start) = (Shared::new(), AtomicBool::new(false), Instant::now());
    m.racy().write(0, &good).unwrap();
    thread::scope(|s| {
        s.spawn(|| while !over.load(SeqCst) { m.racy().write(0, &bad).unwrap(); m.racy().write(0, &good).unwrap(); });
        let (mut changes, mut reads) = (0, 0u64);
        while changes < 1000 && start.elapsed() < Duration::from_secs(15) {
            for _ in 0..1000 {
                reads += 1;
                let h: Header = m.racy().read(0).unwrap();
                if h.len > 56 { continue }
                let again: Header = m.racy().read(0).unwrap();
                changes += u32::from(again != h);
            }
        }
        println!("{changes} changes in {reads} rounds, {:?}", start.elapsed());
        over.store(true, SeqCst);
    });
}
