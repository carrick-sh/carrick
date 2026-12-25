//! [`Everyone`](crate::Everyone) and [`Code`](crate::code::Code) in every order of their threads. This compiles `everyone.rs`
//! and `code.rs` once more, with loom's locks and numbers in place of `std`'s. `src/mistakes.rs` says which mistakes each
//! scenario must notice.
//!
//! What it leaves out: a CPU that looks more than once before it sleeps, and more than three CPUs. And from `code.rs`, the
//! CPUs that store there themselves.
use carrick_wire::wrong;
use loom::{
    cell::UnsafeCell,
    sync::Arc,
    sync::atomic::{AtomicBool, AtomicU32},
    thread,
};

mod sync {
    pub use loom::sync::{
        Condvar, Mutex, MutexGuard,
        atomic::{AtomicU64, AtomicUsize, Ordering, fence},
    };
    /// Once, because that look has no fence of its own before it. The next one is the sleeper's, and has.
    pub const LOOKS: usize = 1;
    pub fn look_again() {}
}
#[path = "code.rs"]
#[expect(
    clippy::duplicate_mod,
    dead_code,
    reason = "this one has loom's locks, and in the models no CPU stores into code"
)]
mod code;
#[path = "everyone.rs"]
#[expect(clippy::duplicate_mod, reason = "this one has loom's locks")]
mod everyone;
use code::{Code, Open};
use everyone::Everyone;
use sync::Ordering::{Acquire, Relaxed, Release};

mod holds {
    carrick_model::scenarios! {
        a_cpu_comes_in_as_another_stops_it = super::a_cpu_comes_in_as_another_stops_it, Some(5);
        two_want_to_be_alone = super::two_want_to_be_alone, Some(4);
        three_want_to_be_alone = super::three_want_to_be_alone, Some(2);
        a_sleeper_is_stopped_meanwhile = super::a_sleeper_is_stopped_meanwhile, Some(4);
        two_want_something_of_each_other = super::two_want_something_of_each_other, Some(3);
        the_host_writes_as_a_cpu_runs = super::the_host_writes_as_a_cpu_runs, Some(5);
        the_host_writes_as_a_page_becomes_code = super::the_host_writes_as_a_page_becomes_code, Some(5);
        two_hosts_write_at_once = super::two_hosts_write_at_once, Some(2);
        the_host_writes_as_a_cpu_stops_the_others = super::the_host_writes_as_a_cpu_stops_the_others, Some(2);
    }
}

/// The CPUs, and what each may touch only while it is in, or alone. If two do so at once, loom says that.
struct All {
    everyone: Everyone,
    /// Every CPU that is in reads it. Whoever is alone writes.
    memory: UnsafeCell<u32>,
    flags: [AtomicBool; 2],
}
fn all() -> Arc<All> {
    Arc::new(All {
        everyone: Everyone::default(),
        memory: UnsafeCell::new(0),
        flags: [AtomicBool::new(false), AtomicBool::new(false)],
    })
}
impl All {
    fn runs(&self, cpu: usize) {
        self.everyone.come_in(cpu);
        self.memory.with(|_| ());
        self.everyone.go_out(cpu);
    }
    /// What the engine does for a locked access: out, alone, in, and the access.
    fn locks(&self, cpu: usize) {
        let alone = self.everyone.stop(cpu);
        self.everyone.come_in(cpu);
        self.memory.with_mut(|_| ());
        self.everyone.go(alone);
        self.everyone.go_out(cpu);
    }
    /// Waits for the other CPU, and is out meanwhile.
    fn waits_for(&self, flag: usize) {
        self.everyone.wait_until(|| self.flags[flag].load(Acquire));
    }
    fn sets(&self, flag: usize) {
        self.flags[flag].store(true, Release);
        self.everyone.wake();
    }
}
fn beside(all: &Arc<All>, f: impl FnOnce(&All) + 'static) -> thread::JoinHandle<()> {
    let all = all.clone();
    thread::spawn(move || f(&all))
}

fn a_cpu_comes_in_as_another_stops_it() {
    let all = all();
    let other = beside(&all, |all| {
        all.runs(1);
        all.runs(1);
    });
    all.locks(0);
    other.join().unwrap();
}
fn two_want_to_be_alone() {
    let all = all();
    let other = beside(&all, |all| {
        all.runs(1);
        all.locks(1);
    });
    all.locks(0);
    other.join().unwrap();
}
fn three_want_to_be_alone() {
    let all = all();
    let others = [1, 2].map(|cpu| beside(&all, move |all| all.locks(cpu)));
    all.locks(0);
    for other in others {
        other.join().unwrap();
    }
}
/// CPU 1 waits for something that CPU 0 does only after it was alone.
fn a_sleeper_is_stopped_meanwhile() {
    let all = all();
    let other = beside(&all, |all| {
        all.runs(1);
        all.waits_for(0);
        all.runs(1);
    });
    all.locks(0);
    all.sets(0);
    other.join().unwrap();
}
/// Each waits for a flag that the other sets only when it comes out, and one of them wants to be alone too.
fn two_want_something_of_each_other() {
    let all = all();
    let other = beside(&all, |all| {
        all.everyone.come_in(1);
        all.memory.with(|_| ());
        all.everyone.go_out(1);
        all.sets(0);
        all.waits_for(1);
        all.runs(1);
    });
    all.everyone.come_in(0);
    all.memory.with(|_| ());
    all.everyone.go_out(0);
    all.sets(1);
    all.locks(0);
    all.waits_for(0);
    other.join().unwrap();
}

/// A page with two words of code, and how the CPUs and the host use it.
struct Page {
    everyone: Everyone,
    code: Code,
    /// 0 at first. Each is written once.
    words: [AtomicU32; 2],
    /// Whoever runs a translation of the old word reads its number here. The host writes it as soon as its own write is
    /// back. If somebody still runs the old word then, or does so later, loom says that.
    old: [UnsafeCell<u32>; 2],
}
/// What a CPU has made of the page, and what it knows about it.
struct Translation {
    words: [u32; 2],
    version: u64,
    epoch: u64,
}
fn page() -> crate::domains::AuthenticatedGpa {
    crate::domains::AuthenticatedGpa::from_authenticated_raw(0x5000)
}
fn page_of(code: bool) -> Arc<Page> {
    let it = Page {
        everyone: Everyone::default(),
        code: Code::new(1),
        words: [AtomicU32::new(0), AtomicU32::new(0)],
        old: [UnsafeCell::new(0), UnsafeCell::new(0)],
    };
    if code {
        assert_eq!(it.code.open(page()), Open::Becoming(1));
        it.code.became(page(), 1);
    }
    Arc::new(it)
}
impl Page {
    /// As in `block.rs`: the version, then the bytes, then the version once more.
    fn translate(&self) -> Translation {
        let epoch = self.code.epoch();
        loop {
            match self.code.open(page()) {
                Open::Code(version) => {
                    let words = self.words.each_ref().map(|word| word.load(Relaxed));
                    if self.code.is_still(page(), version) {
                        return Translation {
                            words,
                            version,
                            epoch,
                        };
                    }
                }
                // No CPU has it among its writable pages, so there is nobody to wait for.
                Open::Becoming(since) | Open::HalfWay(since) => self.code.became(page(), since),
                Open::Changing => unreachable!("no CPU stores here"),
            }
        }
    }
    /// As in `cpu.rs`: the CPU is in, and runs what it has if that is still right.
    fn run(&self, has: &mut Option<Translation>) {
        let still = |its: &mut Translation| {
            let epoch = self.code.epoch();
            let same = its.epoch == epoch || self.code.is_still(page(), its.version);
            if same {
                its.epoch = epoch;
            }
            same
        };
        if !has.as_mut().is_some_and(still) {
            *has = Some(self.translate());
        }
        let words = has.as_ref().expect("it was made just now").words;
        for (word, old) in words.into_iter().zip(&self.old) {
            if word == 0 {
                old.with(|_| ());
            }
        }
    }
    fn stays(&self, cpu: usize, has: &mut Option<Translation>) {
        self.everyone.come_in(cpu);
        self.run(has);
        self.everyone.go_out(cpu);
    }
    /// What `GuestRam::write` does, and the listener.
    fn host_writes(&self, word: usize) {
        let tell = || self.code.host_wrote(0x5000..0x6000, &self.everyone);
        if wrong!(CpusStopBeforeTheBytes) {
            tell();
        }
        self.words[word].store(1, Relaxed);
        if !wrong!(CpusStopBeforeTheBytes) {
            tell();
        }
        self.old[word].with_mut(|_| ());
    }
}
fn beside_page(page: &Arc<Page>, f: impl FnOnce(&Page) + 'static) -> thread::JoinHandle<()> {
    let page = page.clone();
    thread::spawn(move || f(&page))
}

/// The CPU has a translation already, and uses it once more, or makes a new one.
fn the_host_writes_as_a_cpu_runs() {
    let page = page_of(true);
    let mut has = Some(page.translate());
    let cpu = beside_page(&page, move |page| {
        page.stays(0, &mut has);
        page.stays(0, &mut has);
    });
    page.host_writes(0);
    cpu.join().unwrap();
}
/// The host finds data there, or something that is half way to code.
fn the_host_writes_as_a_page_becomes_code() {
    let page = page_of(false);
    let cpu = beside_page(&page, move |page| {
        let mut has = None;
        page.stays(0, &mut has);
        page.stays(0, &mut has);
    });
    page.host_writes(0);
    cpu.join().unwrap();
}
/// Each of the two is back only when nobody runs what it has replaced itself.
fn two_hosts_write_at_once() {
    let page = page_of(true);
    let mut has = Some(page.translate());
    let cpu = beside_page(&page, move |page| {
        page.stays(0, &mut has);
        page.stays(0, &mut has);
    });
    let other = beside_page(&page, |page| page.host_writes(1));
    page.host_writes(0);
    other.join().unwrap();
    cpu.join().unwrap();
}
/// CPU 1 stops everybody for a locked access. The host waits for that, or the CPU waits for the host. CPU 0 runs the code.
fn the_host_writes_as_a_cpu_stops_the_others() {
    let page = page_of(true);
    let mut has = Some(page.translate());
    let cpu = beside_page(&page, move |page| page.stays(0, &mut has));
    let alone = beside_page(&page, |page| {
        let mut has = None;
        let alone = page.everyone.stop(1);
        page.everyone.come_in(1);
        page.run(&mut has);
        page.everyone.go(alone);
        page.everyone.go_out(1);
    });
    page.host_writes(0);
    alone.join().unwrap();
    cpu.join().unwrap();
}
