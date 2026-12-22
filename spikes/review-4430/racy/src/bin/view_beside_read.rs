//! The number that says "ready" is an `AtomicU32`, and the record around it is read whole.
use std::sync::atomic::{AtomicU32, Ordering::SeqCst};
fn main() { racy_review::both(|r| r.view::<AtomicU32>(0).unwrap().store(1, SeqCst), |r| { r.read::<[u32; 2]>(0).unwrap(); }) }
