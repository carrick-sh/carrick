#[cfg(target_os = "none")]
pub fn enters(_: usize, _: u32, _: bool) {}
#[cfg(not(target_os = "none"))]
pub use real::enters;
#[cfg(not(target_os = "none"))]
mod real {
use std::{cell::RefCell, vec::Vec, collections::BTreeSet, sync::Mutex, panic::Location, format, string::String, io::Write};
type L = &'static Location<'static>;
struct Hold { addr: usize, rank: u32, apart: bool, at: L, seen: Vec<(usize, L)> }
std::thread_local! { static HELD: RefCell<Vec<Hold>> = const { RefCell::new(Vec::new()) }; }
static TOLD: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());
pub struct Out;
impl Drop for Out { fn drop(&mut self) {
    let _ = HELD.try_with(|h| { let mut h = h.borrow_mut();
        let Some(me) = h.pop() else { return };
        if let Some(up) = h.last_mut() {
            up.seen.extend(me.seen);
            if me.apart { up.seen.push((me.addr, me.at)) }
        } });
} }
#[track_caller]
pub fn enters(addr: usize, rank: u32, apart: bool) -> Out {
    let at = Location::caller();
    let _ = HELD.try_with(|h| { let mut h = h.borrow_mut();
        if apart { 
            for o in h.iter().rev() {
                let mut any = false;
                for (_, before) in o.seen.iter().filter(|(a, _)| *a == addr) {
                    any = true;
                    let line = format!("outer rank {} {} | rank {} first {} | then {}\n", o.rank, o.at, rank, before, at);
                    let mut told = TOLD.lock().unwrap_or_else(|e| e.into_inner());
                    if told.insert(line.clone()) {
                        if let Ok(p) = std::env::var("TWICE") {
                            if let Ok(mut f) = std::fs::OpenOptions::new().append(true).create(true).open(p) { let _ = f.write_all(line.as_bytes()); }
                        }
                    }
                }
                if any { break }
            }
        }
        h.push(Hold { addr, rank, apart, at, seen: Vec::new() });
    });
    Out
}
}
