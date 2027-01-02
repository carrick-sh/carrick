//! Who writes to a file and who runs it (#5819, 6.4).
//!
//! **It runs the library's own `at_file.rs`,** compiled in here by its path. The file's tree is a sketch: one lock with the notes of one file, in which
//! each asks as in a look. Whoever has been let in writes that down, and everybody looks whether the other kind is in too.
use super::{
    at_file::{AtAFile, Runs, Writes, at_a_file},
    machine::{beside, join_all, nothing_is_left, start},
    platform::{Loom, top, whole},
};
use carrick_files::{
    Attr, FileId, HasNames, Kind, Mapped, Notes, OwnerBytes, SeenNode, Times, TreeId,
};
use carrick_kernel::drain_here;
use carrick_linux_abi::Errno;
use carrick_mem::{Pool, Ref};
use carrick_sync::{At, Law, Level, Locked, TreeL};
use carrick_wire::WallTime;
use std::{boxed::Box, cell::Cell, rc::Rc};

carrick_kernel::scenarios! {
    one_writes_and_one_runs = one_writes_and_one_runs::<SHIPS>, Some(3);
    one_writer_goes_beside_another = one_writer_goes_beside_another::<SHIPS>, Some(3);
    two_run_it_beside_one_who_writes = two_run_it_beside_one_who_writes::<SHIPS>, Some(3);
}

struct Record(Notes);
impl Law for Record {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
/// Who is in just now.
#[derive(Clone, Copy, Default)]
struct Inside {
    write: u32,
    run: u32,
}
struct File<const SHIPS: bool> {
    record: &'static Locked<Record, TreeL, Loom<SHIPS>>,
    notes: &'static Pool<AtAFile<Loom<SHIPS>>>,
    inside: Rc<Cell<Inside>>,
}
impl<const SHIPS: bool> Clone for File<SHIPS> {
    fn clone(&self) -> Self {
        File {
            record: self.record,
            notes: self.notes,
            inside: self.inside.clone(),
        }
    }
}
impl<const SHIPS: bool> File<SHIPS> {
    fn new() -> Self {
        start::<SHIPS>(|_, _| Ok(()));
        File {
            record: Box::leak(Box::new(Locked::new(Record(Notes::new())))),
            notes: Box::leak(Box::new(Pool::new::<Loom<SHIPS>>())),
            inside: Rc::default(),
        }
    }
    /// The next CPU does this.
    fn beside(&self, f: impl FnOnce(&Self) + 'static) {
        let it = self.clone();
        beside::<SHIPS>(move || {
            f(&it);
            drop(it);
            drains::<SHIPS>()
        })
    }
    /// As each call does it: a note is made, and then there is one look.
    fn looks<R>(
        &self,
        counts: fn(&Ref<AtAFile<Loom<SHIPS>>>) -> Result<R, Errno>,
    ) -> Result<R, Errno> {
        let at = &mut top();
        let new = Ref::new(at, self.notes, AtAFile::new()).expect("there is memory");
        let attr = Attr {
            id: FileId {
                tree: TreeId::next::<Loom<SHIPS>>(),
                nr: 1,
            },
            kind: Kind::File,
            size: 0,
            links: 1,
            times: Times::all(WallTime(0)),
            runnable: true,
            owner: OwnerBytes::ZERO,
        };
        self.record.with(at, |Record(notes), _| {
            let mut node = SeenNode {
                attr: &attr,
                entry: None,
                name: None,
                names: HasNames::No,
                mapped: Mapped::No,
                notes: Some(notes),
            };
            counts(&at_a_file(&mut node, &new).expect("there is a place"))
        })
    }
    fn is_in(&self, change: impl FnOnce(&mut Inside)) {
        let mut inside = self.inside.get();
        change(&mut inside);
        self.inside.set(inside);
        let Inside { write, run } = inside;
        assert!(write == 0 || run == 0, "a file is written and runs")
    }
    /// It's inside for a while. Without this, loom would never stop one who is in, and so never see two.
    fn stays(&self) {
        loom::thread::yield_now()
    }
    /// From here to [`written`](Self::written) it writes.
    fn writes(&self) -> Result<Writes<Loom<SHIPS>>, Errno> {
        let writes = self.looks(AtAFile::is_written)?;
        self.is_in(|inside| inside.write += 1);
        Ok(writes)
    }
    fn written(&self, writes: Writes<Loom<SHIPS>>) {
        self.stays();
        self.is_in(|inside| inside.write -= 1);
        drop(writes)
    }
    fn runs(&self) -> Result<Runs<Loom<SHIPS>>, Errno> {
        let runs = self.looks(AtAFile::is_run)?;
        self.is_in(|inside| inside.run += 1);
        Ok(runs)
    }
    fn has_run(&self, runs: Runs<Loom<SHIPS>>) {
        self.stays();
        self.is_in(|inside| inside.run -= 1);
        drop(runs)
    }
    /// Nobody uses it any more, so either kind may come. Then the file goes, and its note with it.
    fn ends(self) {
        join_all::<SHIPS>();
        let writes = self.writes().expect("NOTE: nobody runs it");
        self.written(writes);
        let runs = self.runs().expect("NOTE: nobody writes to it");
        self.has_run(runs);
        let notes = (self.record).with(&mut top(), |Record(notes), _| std::mem::take(notes));
        drop(notes);
        drop(self);
        drains::<SHIPS>();
        nothing_is_left::<SHIPS>()
    }
}
fn drains<const SHIPS: bool>() {
    drain_here::<Loom<SHIPS>>(&mut top().lend())
}
fn or_busy<R>(got: Result<R, Errno>) -> Option<R> {
    got.map_err(|why| assert_eq!(why, Errno::ETXTBSY)).ok()
}

/// Nobody has looked at the file yet, so both bring a note. Whoever comes later hears that it's busy, or the first one has gone by then.
fn one_writes_and_one_runs<const SHIPS: bool>() {
    let it = File::<SHIPS>::new();
    it.beside(|it| {
        if let Some(writes) = or_busy(it.writes()) {
            it.written(writes)
        }
    });
    if let Some(runs) = or_busy(it.runs()) {
        it.has_run(runs)
    }
    it.ends()
}
/// One who writes goes, which takes no lock, and another one comes.
fn one_writer_goes_beside_another<const SHIPS: bool>() {
    let it = File::<SHIPS>::new();
    let first = it.writes().expect("nobody runs it");
    it.beside(|it| {
        let writes = it.writes().expect("NOTE: nobody has ever run it");
        it.written(writes)
    });
    it.written(first);
    it.ends()
}
/// Two programs run the file, and one ends before the other. Somebody else wants to write all the time.
fn two_run_it_beside_one_who_writes<const SHIPS: bool>() {
    let it = File::<SHIPS>::new();
    let [first, second] = [(); 2].map(|()| it.runs().expect("nobody writes"));
    it.beside(|it| {
        if let Some(writes) = or_busy(it.writes()) {
            it.written(writes)
        }
    });
    it.has_run(first);
    it.has_run(second);
    it.ends()
}
