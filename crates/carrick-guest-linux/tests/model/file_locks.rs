//! The locks of flock(2) on one file, and who waits for them (#5819, 6.7).
//!
//! **It runs the library's own `file_locks.rs`,** compiled in here by its path. Whoever has a lock writes that down beside it, and everybody
//! who comes looks whether the others may be there.
use super::{
    at_file::AtAFile,
    machine::{beside, join_all, nothing_is_left, runs, start_with},
    platform::{Loom, World, top, whole},
    wrong,
};
use carrick_kernel::{drain_here, shown::Rests};
use carrick_linux_abi::LockKind as Kind;
use carrick_mem::{Pool, Ref};
use carrick_sync::{Ended, Until};
pub(crate) use locks::{AllLocks, Locks};
use locks::{Asked, Lock};
use loom::sync::atomic::{AtomicU32, Ordering::SeqCst};
use std::{boxed::Box, rc::Rc};

#[path = "../../src/file_locks.rs"]
mod locks;

carrick_kernel::scenarios! {
    two_want_to_be_alone = two_want_to_be_alone::<SHIPS>, Some(3);
    alone_beside_two_who_share = alone_beside_two_who_share::<SHIPS>, Some(2);
    two_change_at_once = two_change_at_once::<SHIPS>, Some(3);
    a_file_is_closed_beside_one_who_waits = a_file_is_closed_beside_one_who_waits::<SHIPS>, Some(2);
    a_thread_waits_beside_its_own_file = a_thread_waits_beside_its_own_file::<SHIPS>, Some(3);
    one_who_waits_is_killed = one_who_waits_is_killed::<SHIPS>, Some(2);
    two_lock_it_first = two_lock_it_first::<SHIPS>, Some(3);
    from_alone_to_shared = from_alone_to_shared::<SHIPS>, Some(3);
}

/// Who does something with the file just now: [`SHARES`] for each that shares it, and [`IS_ALONE`] for each that is alone with it.
///
/// **It's loom's, and not a plain cell.** Loom tries two steps in both orders only if both meet at something that it knows. Two who have
/// different locks meet nowhere else, and that is just what nobody may overlook.
type Inside = AtomicU32;
const SHARES: u32 = 1;
const IS_ALONE: u32 = 1 << 16;
/// What one of this kind adds to [`Inside`].
const fn counts(kind: Kind) -> u32 {
    match kind {
        Kind::Shared => SHARES,
        Kind::Alone => IS_ALONE,
    }
}
/// A file, and a thread for each CPU.
struct File<const SHIPS: bool> {
    from: &'static AllLocks<Loom<SHIPS>>,
    locks: Ref<Locks<Loom<SHIPS>>>,
    world: &'static World<SHIPS>,
    inside: Rc<Inside>,
}
impl<const SHIPS: bool> Clone for File<SHIPS> {
    fn clone(&self) -> Self {
        File {
            from: self.from,
            locks: self.locks.clone(),
            world: self.world,
            inside: self.inside.clone(),
        }
    }
}
type Open<const SHIPS: bool> = Ref<Lock<Loom<SHIPS>>>;
const MAIN: usize = 0;
impl<const SHIPS: bool> File<SHIPS> {
    fn new() -> Self {
        start_with::<SHIPS>(1024, |_, _| Ok(()));
        let world: &'static World<SHIPS> = Box::leak(Box::new(World::new()));
        runs(world.me(MAIN));
        let rests: &'static Rests<_> = Box::leak(Box::default());
        let from = Box::leak(Box::new(AllLocks::new(rests)));
        let locks = Locks::new(&mut top(), from).expect("there is memory");
        File {
            from,
            locks,
            world,
            inside: Rc::default(),
        }
    }
    /// The same file, as somebody finds it who comes by its note.
    fn by(&self, note: &AtAFile<Loom<SHIPS>>) -> Self {
        let locks = note.locks(&mut top(), self.from);
        File {
            locks: locks.expect("there is memory"),
            ..self.clone()
        }
    }
    fn open(&self) -> Open<SHIPS> {
        Lock::new(&mut top(), self.from, self.locks.clone()).expect("there is memory")
    }
    /// The next CPU does this, with what it gets.
    fn beside(&self, who: usize, f: impl FnOnce(&Self) + 'static) {
        let it = self.clone();
        beside::<SHIPS>(move || {
            runs(it.world.me(who));
            f(&it);
            drop(it);
            drains::<SHIPS>()
        })
    }
    fn waits(&self, who: usize, open: &Open<SHIPS>, kind: Kind) -> Result<Asked, Ended> {
        open.asks(
            &mut top(),
            &self.world.me(who),
            kind,
            Some(Until::default()),
        )
    }
    fn has(&self, who: usize, open: &Open<SHIPS>, kind: Kind) {
        let got = self.waits(who, open, kind).expect("nobody kills it");
        assert_eq!(got, Asked::HasIt, "what thread {who} hears")
    }
    fn tries(&self, open: &Open<SHIPS>, kind: Kind) -> Asked {
        let asked = open.asks(&mut top(), &self.world.me(MAIN), kind, None);
        asked.expect("it doesn't wait")
    }
    /// From here to [`leaves`](Self::leaves) it does something with the file.
    fn comes_in(&self, kind: Kind) {
        let inside = self.inside.fetch_add(counts(kind), SeqCst) + counts(kind);
        let (alone, shared) = (inside / IS_ALONE, inside % IS_ALONE);
        let is_right = alone == 0 || (alone, shared) == (1, 0);
        assert!(
            is_right,
            "one is alone, but {alone} are, and {shared} share it"
        )
    }
    fn leaves(&self, kind: Kind) {
        self.inside.fetch_sub(counts(kind), SeqCst);
    }
    fn uses(&self, who: usize, open: &Open<SHIPS>, kind: Kind) {
        self.has(who, open, kind);
        self.comes_in(kind);
        // It has the lock already, so that changes nothing. But another CPU may come in between.
        self.has(who, open, kind);
        self.leaves(kind);
        open.lets_go(&mut top())
    }
    fn ends(self) {
        join_all::<SHIPS>();
        let last = self.open();
        let free = self.tries(&last, Kind::Alone);
        assert_eq!(free, Asked::HasIt, "somebody has left a lock behind");
        drop(last);
        drop(self);
        drains::<SHIPS>();
        nothing_is_left::<SHIPS>()
    }
}
fn drains<const SHIPS: bool>() {
    drain_here::<Loom<SHIPS>>(&mut top().lend())
}

/// Two open files, and each wants the lock for itself.
fn two_want_to_be_alone<const SHIPS: bool>() {
    let it = File::<SHIPS>::new();
    it.beside(1, |it| it.uses(1, &it.open(), Kind::Alone));
    it.uses(MAIN, &it.open(), Kind::Alone);
    it.ends()
}
/// Two share the lock, and a third one wants it alone. It hears of the last of them, whoever that is.
fn alone_beside_two_who_share<const SHIPS: bool>() {
    let it = File::<SHIPS>::new();
    it.beside(1, |it| it.uses(1, &it.open(), Kind::Shared));
    it.beside(2, |it| it.uses(2, &it.open(), Kind::Alone));
    it.uses(MAIN, &it.open(), Kind::Shared);
    it.ends()
}
/// Both share the lock, and both want to be alone. One of them has to let go of the old one while it waits.
fn two_change_at_once<const SHIPS: bool>() {
    let it = File::<SHIPS>::new();
    let [one, two] = [(); 2].map(|()| it.open());
    for open in [&one, &two] {
        assert_eq!(it.tries(open, Kind::Shared), Asked::HasIt, "both share it")
    }
    it.beside(1, move |it| it.uses(1, &one, Kind::Alone));
    it.uses(MAIN, &two, Kind::Alone);
    drop(two);
    it.ends()
}
/// Nobody says `LOCK_UN`. The last descriptor goes, and with it the lock, where nobody may pause.
fn a_file_is_closed_beside_one_who_waits<const SHIPS: bool>() {
    let it = File::<SHIPS>::new();
    let open = it.open();
    it.has(MAIN, &open, Kind::Alone);
    it.beside(1, |it| it.uses(1, &it.open(), Kind::Alone));
    it.beside(2, |it| it.uses(2, &it.open(), Kind::Shared));
    drop(open);
    drains::<SHIPS>();
    it.ends()
}
/// Two threads have the same open file. One waits to be alone, because somebody else shares the lock, and meanwhile the other one shares it too. Once that
/// somebody has let go, only their own file has it, and that is in nobody's way.
fn a_thread_waits_beside_its_own_file<const SHIPS: bool>() {
    let it = File::<SHIPS>::new();
    let [other, own] = [(); 2].map(|()| it.open());
    it.has(MAIN, &other, Kind::Shared);
    let same = own.clone();
    it.beside(1, move |it| it.has(1, &same, Kind::Alone));
    // It may come after that one has the lock. Then it only makes it a shared one again.
    let asked = it.tries(&own, Kind::Shared);
    assert_eq!(asked, Asked::HasIt, "nobody is alone");
    other.lets_go(&mut top());
    drop((own, other));
    it.ends()
}
/// Two wait, and one of them is killed just as the lock is let go of. The other one gets it, whoever heard of it first.
fn one_who_waits_is_killed<const SHIPS: bool>() {
    let it = File::<SHIPS>::new();
    let open = it.open();
    it.has(MAIN, &open, Kind::Alone);
    it.beside(1, |it| {
        let own = it.open();
        match it.waits(1, &own, Kind::Alone) {
            Ok(asked) => assert_eq!(asked, Asked::HasIt, "it may wait"),
            Err(why) => assert!(matches!(why, Ended::Killed(_)), "{why:?}"),
        }
    });
    it.beside(2, |it| it.uses(2, &it.open(), Kind::Alone));
    it.world.word[1].kill(&mut top());
    open.lets_go(&mut top());
    drop(open);
    it.ends()
}
/// Nobody has locked the file yet, and two open files do it at once. They find the same locks.
fn two_lock_it_first<const SHIPS: bool>() {
    let it = File::<SHIPS>::new();
    let notes: &'static Pool<_> = Box::leak(Box::new(Pool::new::<Loom<SHIPS>>()));
    let note = Ref::new(&mut top(), notes, AtAFile::new()).expect("there is memory");
    let other = note.clone();
    it.beside(1, move |it| {
        let it = it.by(&other);
        it.uses(1, &it.open(), Kind::Alone)
    });
    let file = it.by(&note);
    file.uses(MAIN, &file.open(), Kind::Alone);
    drop((file, note));
    drains::<SHIPS>();
    it.ends()
}
/// Whoever is alone goes on with a shared one. Somebody else who waited for that goes in beside it.
fn from_alone_to_shared<const SHIPS: bool>() {
    let it = File::<SHIPS>::new();
    let open = it.open();
    it.has(MAIN, &open, Kind::Alone);
    it.comes_in(Kind::Alone);
    it.beside(1, |it| it.uses(1, &it.open(), Kind::Shared));
    it.leaves(Kind::Alone);
    assert_eq!(it.tries(&open, Kind::Shared), Asked::HasIt, "its own lock");
    join_all::<SHIPS>();
    assert_eq!(it.tries(&open, Kind::Shared), Asked::HasIt, "once more");
    // With `LOCK_NB`, and somebody else shares it: the answer is no, and the old lock has gone all the same.
    let other = it.open();
    assert_eq!(
        it.tries(&other, Kind::Shared),
        Asked::HasIt,
        "both share it"
    );
    assert_eq!(it.tries(&open, Kind::Alone), Asked::IsHeld, "two share it");
    assert_eq!(
        it.tries(&other, Kind::Alone),
        Asked::HasIt,
        "a change that was refused has kept the old lock"
    );
    drop(other);
    drop(open);
    drains::<SHIPS>();
    it.ends()
}
