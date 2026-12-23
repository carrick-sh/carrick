//! What a page table means to a fake CPU.
//!
//! The tables are real ones in the machine's RAM: four levels of 512 entries. A CPU remembers every
//! translation that it has used, and never forgets one by itself. Only a flush that was waited for takes
//! them out. So a flush that is missing, or that nobody waits for, always shows. Some real CPUs also keep
//! the old rights when only a right was added, so this one does.
use super::{FakeCpu, here, machine};
use carrick_arch::*;
use carrick_wire::{Racy, check, index, wrong};
use std::{
    collections::HashMap,
    ptr::NonNull,
    sync::{
        MutexGuard,
        atomic::{
            AtomicU32, AtomicU64,
            Ordering::{Acquire, Relaxed, SeqCst},
        },
    },
};

/// Bit 0: something is there. Bit 1: it's a table. Bit 2: a program may write. Bit 3: it may run. The
/// frame's number is above bit 12.
pub struct FakePte;
const THERE: u64 = 1;
const TABLE: u64 = 2;
const WRITE: u64 = 4;
const RUN: u64 = 8;
const FRAME: u32 = 12;
impl PteFormat for FakePte {
    fn encode(entry: Entry) -> u64 {
        let (frame, bits) = match entry {
            Entry::Absent => return 0,
            Entry::Table(frame) => (frame, TABLE),
            Entry::Page(frame, rights) => {
                let write = if rights.write { WRITE } else { 0 };
                (frame, write | if rights.execute { RUN } else { 0 })
            }
        };
        frame.0 << FRAME | bits | THERE
    }
    fn decode(raw: u64) -> Entry {
        let (frame, bits) = (Frame(raw >> FRAME), raw & (PAGE as u64 - 1));
        match bits {
            0 if raw == 0 => Entry::Absent,
            _ if bits == THERE | TABLE => Entry::Table(frame),
            _ if bits & !(WRITE | RUN) == THERE => Entry::Page(
                frame,
                Rights {
                    write: bits & WRITE != 0,
                    execute: bits & RUN != 0,
                },
            ),
            _ => panic!("nobody wrote {raw:#x} as a page-table entry"),
        }
    }
}

/// A space's first table, and a number that no other space ever has. So what a CPU remembers of a space
/// that is gone never fits a new one.
pub struct FakeRoot {
    table: Frame,
    space: u64,
}
impl Drop for FakeRoot {
    fn drop(&mut self) {
        for cpu in &machine().cpus {
            let mut user = lock(cpu);
            let gone = user.active.is_none_or(|(_, space)| space != self.space);
            assert!(gone, "a space goes while CPU {} uses it", cpu.head.id.0);
            user.known.retain(|(space, _), _| *space != self.space);
        }
    }
}

/// What a CPU knows about programs' memory.
#[derive(Default)]
pub(super) struct User {
    active: Option<(Frame, u64)>,
    /// By the space's number and the page's.
    known: HashMap<(u64, u64), (Frame, Rights)>,
}
fn lock(cpu: &super::One) -> MutexGuard<'_, User> {
    cpu.user.lock().expect("a panic ends the process")
}
impl User {
    /// Where the page at `at` is, if the program may do that.
    fn find(&mut self, at: u64, access: Access) -> Result<Frame, Refused> {
        let (first, space) = self.active.ok_or(Refused)?;
        UserVa::new(at).ok_or(Refused)?;
        let page = at / PAGE as u64;
        let known = self.known.get(&(space, page)).copied();
        let known = known.filter(|_| !wrong!(NothingIsRemembered));
        let found = known.or_else(|| look_up(first, page)).ok_or(Refused)?;
        self.known.insert((space, page), found);
        let (frame, rights) = found;
        let may = match access {
            Access::Read => true,
            Access::Write => rights.write || wrong!(EveryPageMayBeWritten),
            Access::Execute => rights.execute || wrong!(EveryPageMayRun),
        };
        if may { Ok(frame) } else { Err(Refused) }
    }
}
/// What the tables say now.
fn look_up(first: Frame, page: u64) -> Option<(Frame, Rights)> {
    const ENTRIES: u64 = (PAGE / 8) as u64;
    let entry = |table: Frame, level: u32| {
        let n = index(page / ENTRIES.pow(level) % ENTRIES);
        // SAFETY: inside the table's frame, and all uses of an entry are atomic.
        let raw = unsafe { FakeCpu::window(table).cast::<AtomicU64>().add(n).as_ref() };
        FakePte::decode(raw.load(Acquire))
    };
    let mut table = first;
    for level in [3, 2, 1] {
        table = match entry(table, level) {
            Entry::Table(next) => next,
            Entry::Absent => return None,
            Entry::Page(..) => panic!("a page is where a table should be"),
        }
    }
    match entry(table, 0) {
        Entry::Page(frame, rights) => Some((frame, rights)),
        Entry::Absent => None,
        Entry::Table(_) => panic!("a table is where a page should be"),
    }
}

/// Gives `f` the `len` bytes that the program has at `at`, all in one page. A flush waits until it's done.
pub(super) fn reach<R>(
    at: u64,
    len: usize,
    access: Access,
    f: impl FnOnce(Racy<'_>) -> R,
) -> Result<R, Refused> {
    let within = index(at % PAGE as u64);
    check(within + len <= PAGE, "more than one page");
    let mut user = lock(machine().cpu(here()));
    let start: NonNull<u8> = FakeCpu::window(user.find(at, access)?);
    // SAFETY: inside the frame. It stays mapped, and a program's page is never plain bytes to anybody.
    Ok(f(unsafe { Racy::new(start.add(within), len) }))
}

/// # Safety
/// As [`Arch::new_root`].
pub(super) unsafe fn new_root(table: Frame) -> FakeRoot {
    static SPACES: AtomicU64 = AtomicU64::new(0);
    FakeRoot {
        table,
        space: SPACES.fetch_add(1, Relaxed),
    }
}
/// # Safety
/// As [`Arch::activate`].
pub(super) unsafe fn activate(root: &FakeRoot) {
    lock(machine().cpu(here())).active = Some((root.table, root.space))
}
pub(super) fn activate_kernel() {
    lock(machine().cpu(here())).active = None
}

pub struct FakeFlush {
    space: u64,
    range: VaRange,
}
pub(super) fn flush(root: &FakeRoot, range: VaRange) -> FakeFlush {
    FakeFlush {
        space: root.space,
        range,
    }
}
impl Flush for FakeFlush {
    /// Whatever a CPU was doing with an old translation is over once we have had its lock.
    fn wait(self) {
        let start = self.range.start.get() / PAGE as u64;
        let pages = start..start + self.range.pages.0 as u64;
        for cpu in &machine().cpus {
            if wrong!(FlushForgetsTheOthers) && cpu.head.id != here() {
                continue;
            }
            let old = |(space, page): &(u64, u64)| *space == self.space && pages.contains(page);
            lock(cpu).known.retain(|which, _| !old(which));
        }
    }
}

/// # Safety
/// As [`Arch::read_user`].
pub(super) unsafe fn read_user(to: *mut u8, from: UserVa, len: usize) -> usize {
    let read = |program: &Racy<'_>, ours: &Racy<'_>| program.move_to(ours);
    // SAFETY: the caller's.
    unsafe { copy(from, to, len, Access::Read, read) }
}
/// Nothing to do yet: a CPU looks again each time that it finds nothing.
pub(super) fn publish_entries() {}
/// Nor here: a CPU runs what is in the frame now.
pub(super) fn publish_code(_: Frame) {}
/// # Safety
/// As [`Arch::write_user`].
pub(super) unsafe fn write_user(to: UserVa, from: *const u8, len: usize) -> usize {
    let write = |program: &Racy<'_>, ours: &Racy<'_>| ours.move_to(program);
    // SAFETY: the caller's.
    unsafe { copy(to, from.cast_mut(), len, Access::Write, write) }
}
/// Page by page. How many bytes are left.
///
/// # Safety
/// `ours` has `len` bytes, as [`Racy::new`] wants them.
unsafe fn copy(
    program: UserVa,
    ours: *mut u8,
    len: usize,
    access: Access,
    piece: impl Fn(&Racy<'_>, &Racy<'_>),
) -> usize {
    let ours = NonNull::new(ours).expect("kernel memory");
    let mut done = 0;
    while done < len {
        let at = program.get() + done as u64;
        let most = (PAGE - index(at % PAGE as u64)).min(len - done);
        // SAFETY: inside what the caller gave us.
        let ours = unsafe { Racy::new(ours.add(done), most) };
        let refused = reach(at, most, access, |program| piece(&program, &ours)).is_err();
        if refused && !wrong!(ACopyJumpsOverAHole) {
            break;
        }
        done += most;
    }
    len - done
}

pub(super) fn user_u32(at: UserVa, op: UserOp) -> Result<u32, Refused> {
    let access = match op {
        UserOp::Load => Access::Read,
        UserOp::CompareAndSwap { .. } => Access::Write,
    };
    if !at.get().is_multiple_of(4) {
        return Err(Refused);
    }
    reach(at.get(), 4, access, |there| {
        let word = there.view::<AtomicU32>(0).expect("four aligned bytes");
        match op {
            UserOp::Load => word.load(Relaxed),
            UserOp::CompareAndSwap { old, new } => word
                .compare_exchange(old, new, SeqCst, SeqCst)
                .unwrap_or_else(|was| was),
        }
    })
}
