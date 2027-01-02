//! On the fake CPU. Where two CPUs meet, the second one acts at a certain place in the first one's call: after it has got
//! its memory, and before it has the lock. So each meeting happens in every run.
extern crate std;

use super::*;
use carrick_ladder::{
    alone::alone,
    barrier::Barrier,
    fake_cpu::{Fake, Refuse, Setup},
    one_each::{Place, own_errands},
};
use carrick_mem::{Pool, STEPS_IN_ONE_HOLD, TakeError};
use carrick_wire::Count;
use std::{
    cell::Cell,
    collections::BTreeSet,
    println,
    sync::{
        LazyLock,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    thread::yield_now,
    time::Instant,
    vec,
    vec::Vec,
};

type File = Ref<OpenFile<Fake>>;
const KEEPS: CloseOnExec = CloseOnExec(false);
const CLOSES: CloseOnExec = CloseOnExec(true);
const LIMIT: Limit = Limit(16);

fn fd(n: u32) -> Fd {
    Fd::new(n.into()).unwrap()
}
fn from(n: u32) -> Numbers {
    let (from, below) = (fd(n), LIMIT);
    Numbers { from, below }
}
/// Every open file of the machine comes from here.
fn pool() -> &'static Pool<OpenFile<Fake>> {
    static POOL: LazyLock<Pool<OpenFile<Fake>>> = LazyLock::new(Pool::new::<Fake>);
    &POOL
}
fn null(at: &mut At<'_, Top>) -> File {
    Ref::new(at, pool(), OpenFile::new(What::Device(MemDevice::Null, None), Access::Both)).unwrap()
}
/// A table with so many files, and the files.
fn with_files(at: &mut At<'_, Top>, n: u32) -> (Files<Fake>, Vec<File>) {
    let (files, all): (_, Vec<_>) = (Files::new(), (0..n).map(|_| null(at)).collect());
    for (n, file) in (0..).zip(&all) {
        assert_eq!(files.open(at, file.clone(), from(0), KEEPS), Ok(fd(n)));
    }
    (files, all)
}
/// Verifies that `free_low` and `kept_closed` match the low entries in `all`.
fn check_low_books(at: &mut At<'_, Top>, files: &Files<Fake>) {
    files.table.with(at, |table, _| {
        for n in 0..KEPT_BELOW {
            let f = fd(n);
            let entry = table.all.get(&f);
            let is_free = matches!(entry, None | Some(Entry::Closed));
            let is_kept = matches!(entry, Some(Entry::Closed));
            assert_eq!(
                table.free_low.has(f),
                is_free,
                "free_low disagrees at fd {n}"
            );
            assert_eq!(
                table.kept_closed.has(f),
                is_kept,
                "kept_closed disagrees at fd {n}"
            );
        }
    });
}
/// Which of `all` each number means.
fn names(at: &mut At<'_, Top>, files: &Files<Fake>, all: &[File]) -> Vec<(u32, usize)> {
    let name = |file: &File| {
        let same = |other: &File| core::ptr::eq(&raw const **file, &raw const **other);
        all.iter().position(same).expect("one of ours")
    };
    let table = |table: &mut Table<Fake>, _: &mut At<'_, _>| {
        let each = table.each().map(|(fd, d)| (fd.get(), name(&d.file)));
        each.collect()
    };
    files.table.with(at, table)
}
impl<S: Sys> Files<S> {
    fn reserve(&self, at: &mut At<'_, Top>, numbers: Numbers) -> Result<Fd, NoChange> {
        self.reserve_in(at, &mut Rooms::new(), numbers)
    }
}
fn fill(at: &mut At<'_, Top>, files: &Files<Fake>, fd: Fd, file: File, closes: CloseOnExec) {
    files.fill(at, [(fd, Descriptor { file, closes })].into_iter())
}
fn start_copy<'a>(
    files: &'a Files<Fake>,
    at: &mut At<'_, Top>,
    me: &Current<'_, Fake>,
) -> Result<Copying<'a, Fake>, TakeError> {
    Copying::new_with_until(files, at, me, Until::default()).expect("not killed")
}
/// All of a child's table, as a fork takes it.
fn copied(
    at: &mut At<'_, Top>,
    me: &Current<'_, Fake>,
    files: &Files<Fake>,
) -> Result<Files<Fake>, TakeError> {
    let mut copying = start_copy(files, at, me)?;
    loop {
        if let Some(copy) = copying.goes_on(at)? {
            return Ok(copy);
        }
    }
}
/// As `pipe2` does it. In `make`, both numbers are nobody else's.
fn open_two(
    at: &mut At<'_, Top>,
    files: &Files<Fake>,
    make: impl FnOnce(&mut At<'_, Top>, [Fd; 2]) -> Result<(), Errno>,
) -> Result<(), NoChange> {
    files.open_new(
        at,
        |at| at,
        from(0),
        |at, both| {
            make(at, both)?;
            Ok([KEEPS, CLOSES].map(|closes| Descriptor {
                file: null(at),
                closes,
            }))
        },
    )
}
/// Every number, its file, and whether an exec closes it.
fn rows(at: &mut At<'_, Top>, files: &Files<Fake>) -> Vec<(Fd, *const OpenFile<Fake>, bool)> {
    let row = |(fd, d): (Fd, &Descriptor<Fake>)| (fd, &raw const *d.file, d.closes.0);
    files
        .table
        .with(at, |table, _| table.each().map(row).collect())
}
/// The whole range, one stretch after the other. A real call gives way in between.
fn close_range(at: &mut At<'_, Top>, files: &Files<Fake>, which: FdRange, flags: CloseRangeFlags) {
    let mut left = Some(which);
    while let Some(which) = left {
        left = files.close_range(at, which, flags)
    }
}
/// The same for `execve`.
fn close_for_exec(at: &mut At<'_, Top>, files: &Files<Fake>) {
    let mut next = Some(Fd::STDIN);
    while let Some(first) = next {
        next = files.close_for_exec(at, first)
    }
}
/// One hold of a fork's copy, in which it gets so many descriptors at most.
fn piece(at: &mut At<'_, Top>, copying: &mut Copying<'_, Fake>, n: usize) -> Option<Files<Fake>> {
    copying.missing = n;
    copying.goes_on(at).expect("memory")
}
fn drain(at: &mut At<'_, Top>) {
    own_errands(&mut at.lend())
}
fn pieces() -> u64 {
    let counts = Fake::counts();
    counts[Count::PieceOut as usize] - counts[Count::PieceBack as usize]
}
fn on(cpus: u32, test: impl Fn(u32, &mut At<'_, Top>) + Sync) {
    on_me(cpus, |cpu, at, _| test(cpu, at))
}
fn on_me(cpus: u32, test: impl Fn(u32, &mut At<'_, Top>, &Current<'_, Fake>) + Sync) {
    let setup = Setup {
        cpus,
        ram: 8 << 20,
        drain: own_errands,
    };
    Fake::run(setup, |cpu, at, me| test(cpu.0, at, me));
    assert_eq!((pool().live(), pieces()), (0, 0), "something stayed behind");
}

fn come(meeting: &Barrier) {
    let waits = || {
        yield_now();
        true
    };
    assert!(meeting.come(2, waits))
}
/// CPU 0 does `body`, and CPU 1 does `other` as soon as CPU 0 has got its first piece of memory. Then CPU 0 goes on.
fn in_the_middle<R>(
    cpu: u32,
    meeting: &Barrier,
    at: &mut At<'_, Top>,
    body: impl FnOnce(&mut At<'_, Top>) -> R,
    other: impl FnOnce(&mut At<'_, Top>),
) -> Option<R> {
    in_the_middle_after(0, cpu, meeting, at, body, other)
}
/// The same, but CPU 0 gets so many pieces before the one at which they meet.
fn in_the_middle_after<R>(
    mut pieces: u64,
    cpu: u32,
    meeting: &Barrier,
    at: &mut At<'_, Top>,
    body: impl FnOnce(&mut At<'_, Top>) -> R,
    other: impl FnOnce(&mut At<'_, Top>),
) -> Option<R> {
    if cpu == 0 {
        let mut met = false;
        let meet = || {
            if let Some(left) = pieces.checked_sub(1) {
                pieces = left;
                return false;
            }
            come(meeting);
            come(meeting);
            met = true;
            true
        };
        let done = Fake::during_if(Place::Counts(Count::PieceOut), meet, || body(at));
        assert!(met, "nobody met");
        Some(done)
    } else {
        come(meeting);
        other(at);
        drain(at);
        come(meeting);
        None
    }
}

/// The numbers are Linux's: the records `null` and `descriptors` in `carrick-ladder/native`.
#[test]
fn what_a_file_is() {
    let null = the_null_device();
    let [out, error] = [3, 4].map(|n| a_stream(StreamId(n)));
    let numbers = |file: &FileInfo| {
        let owner = (file.user.0, file.group.0);
        (
            file.mode.0,
            file.links.0,
            owner,
            file.is.0,
            file.size,
            file.at_once,
            file.blocks.0,
        )
    };
    assert_eq!(numbers(&null), (8630, 1, (0, 0), 259, 0, 4096, 0));
    assert_eq!(numbers(&out), (4480, 1, (0, 0), 0, 0, 4096, 0));
    let which = |file: &FileInfo| (file.device, file.inode);
    assert_ne!(which(&out), which(&error), "two outputs");
    assert_eq!(which(&out), which(&a_stream(StreamId(3))), "the same twice");
    for id in 0..2 {
        assert_ne!(which(&null), which(&a_stream(StreamId(id))));
    }
}
#[test]
fn what_a_look_finds() {
    alone("descriptors::tests::what_a_look_finds", || {
        on(1, |_, at| {
            let both = PollEvent::OUT.with(PollEvent::WRNORM);
            let null = null(at);
            assert_eq!(null.info().ok(), Some(the_null_device()));
            assert_eq!(
                null.found(at),
                both.with(PollEvent::IN).with(PollEvent::RDNORM)
            );
            let output = |room, broken| found_at(Look { room, broken });
            assert_eq!(output(true, false), both);
            assert_eq!(output(false, false), PollEvents::NONE);
            assert_eq!(output(true, true), both.with(PollEvent::ERR));
        })
    })
}
#[test]
fn a_descriptor_outlives_its_number() {
    alone(
        "descriptors::tests::a_descriptor_outlives_its_number",
        || {
            on(1, |_, at| {
                let (files, all) = with_files(at, 1);
                drop(all);
                let used = files.get(at, fd(0)).expect("it's open");
                assert_eq!(files.close(at, fd(0)), Ok(()));
                assert_eq!(files.close(at, fd(0)), Err(Errno::EBADF));
                assert_eq!(files.get(at, fd(0)).err(), Some(Errno::EBADF));
                drain(at);
                assert_eq!(pool().live(), 1, "somebody still reads from it");
                assert!(matches!(used.what(), What::Device(MemDevice::Null, None)) && used.access() == Access::Both);
                drop(used);
                drain(at);
                assert_eq!(pool().live(), 0, "files that nobody has");
            })
        },
    )
}
#[test]
fn the_lowest_free_number() {
    alone("descriptors::tests::the_lowest_free_number", || {
        on(1, |_, at| {
            let (files, _all) = with_files(at, 6);
            for n in [4, 1] {
                assert_eq!(files.close(at, fd(n)), Ok(()));
            }
            let mut dup = |start, want| {
                let got = files.dup(at, fd(0), from(start), KEEPS);
                assert_eq!(got, want, "from {start} on");
            };
            dup(2, Ok(fd(4)));
            dup(0, Ok(fd(1)));
            dup(0, Ok(fd(6)));
            dup(15, Ok(fd(15)));
            dup(15, Err(NoChange::Refused(Errno::EMFILE)));
            dup(16, Err(NoChange::Refused(Errno::EMFILE)));
            for n in 7..15 {
                dup(0, Ok(fd(n)));
            }
            dup(0, Err(NoChange::Refused(Errno::EMFILE)));
            // A number that isn't open comes before none that is free.
            let missing = files.dup(at, fd(16), from(0), KEEPS);
            assert_eq!(missing, Err(NoChange::Refused(Errno::EBADF)));
            drop(files.close_all(at));
            assert_eq!(files.get(at, fd(0)).err(), Some(Errno::EBADF));
        })
    })
}
/// Whatever has been opened and closed before, and in a child too — both below [`KEPT_BELOW`]
/// (through [`LowSet`]) and across the border at [`KEPT_BELOW`] (through `Map::lowest_free` and `Row<Fd>`).
#[test]
fn each_number_is_the_lowest() {
    const STEPS: u32 = if cfg!(miri) { 100 } else { 10_000 };
    alone("descriptors::tests::each_number_is_the_lowest", || {
        on_me(1, |_, at, me| {
            for (base, span) in [(0, 16), (56, 24)] {
                let below = Limit(u64::from(base + span));
                let range = |start| Numbers {
                    from: fd(start),
                    below,
                };
                let (mut files, _all) = with_files(at, 1);
                // The first number stays open, for `dup`.
                let mut open = if base == 0 {
                    BTreeSet::from([0])
                } else {
                    BTreeSet::new()
                };
                // Taken as well, and no program can use them.
                let mut reserved: Vec<Fd> = vec![];
                let mut seed = 1u32;
                let mut any = |below: u32| {
                    // From Knuth: a full period, and its high bits are good enough.
                    seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    (seed >> 16) % below
                };
                for step in 0..STEPS {
                    let n = base + any(span);
                    let is_reserved = reserved.contains(&fd(n));
                    match any(15) {
                        0..5 => {
                            let start = if any(2) == 0 { base } else { n };
                            let taken = |n: &u32| open.contains(n) || reserved.contains(&fd(*n));
                            let want = (start..base + span).find(|n| !taken(n));
                            let got = files.dup(at, fd(0), range(start), CloseOnExec(any(8) == 0));
                            let got = got.ok().map(Fd::get);
                            assert_eq!(got, want, "the lowest from {start}, step {step}");
                            open.extend(want);
                        }
                        5..9 if n > 0 => {
                            assert_eq!(files.close(at, fd(n)).is_ok(), open.remove(&n));
                        }
                        9 => {
                            let got = files.dup_over(at, fd(0), fd(n), below, KEEPS);
                            if is_reserved {
                                assert_eq!(got, Err(NoChange::Refused(Errno::EBUSY)), "over {n}, step {step}")
                            } else {
                                assert_eq!(got, Ok(fd(n)));
                                open.insert(n);
                            }
                        }
                        10 => {
                            files = copied(at, me, &files).expect("memory");
                            reserved.clear()
                        }
                        11 => {
                            open.retain(|n| files.closes_on_exec(at, fd(*n)) == Ok(KEEPS));
                            close_for_exec(at, &files);
                        }
                        12 => reserved.extend(files.reserve(at, range(n))),
                        13 => {
                            if let Some(one) = reserved.pop() {
                                let file = files.get(at, fd(0)).expect("it stays open");
                                fill(at, &files, one, file, KEEPS);
                                open.insert(one.get());
                            }
                        }
                        14 => {
                            if let Some(one) = reserved.pop() {
                                files.give_back(at, [one].into_iter())
                            }
                        }
                        _ => {}
                    }
                    drain(at);
                }
                check_low_books(at, &files);
                drop(files.close_all(at));
                drain(at);
            }
        })
    })
}
/// No hold of the lock copies more than [`AT_ONCE`].
#[test]
fn a_copy_of_very_many() {
    const MANY: u32 = 1_300;
    alone("descriptors::tests::a_copy_of_very_many", || {
        on_me(1, |_, at, me| {
            let (files, all) = with_files(at, 1);
            let below = Limit(MANY.into());
            for n in 1..MANY {
                let numbers = Numbers { from: fd(0), below };
                assert_eq!(files.dup(at, fd(0), numbers, KEEPS), Ok(fd(n)));
            }
            let child = copied(at, me, &files).expect("memory");
            let mut copying = start_copy(&files, at, me).expect("memory");
            let mut holds = 1;
            let same = loop {
                match copying.goes_on(at).expect("memory") {
                    Some(copy) => break copy,
                    None => holds += 1,
                }
            };
            let at_least = (MANY as usize).div_ceil(AT_ONCE);
            assert_eq!(holds, at_least, "too many are copied in one hold");
            drop(files.close_all(at));
            let want: Vec<_> = (0..MANY).map(|n| (n, 0)).collect();
            for child in [child, same] {
                assert_eq!(names(at, &child, &all), want);
            }
        })
    })
}
#[test]
fn a_file_over_another_number() {
    alone("descriptors::tests::a_file_over_another_number", || {
        on(1, |_, at| {
            let (files, mut all) = with_files(at, 3);
            let mut over = |old, new, below| {
                let got = files.dup_over(at, fd(old), fd(new), Limit(below), CLOSES);
                got.map(Fd::get)
            };
            assert_eq!(over(0, 1, 16), Ok(1));
            assert_eq!(over(0, 15, 16), Ok(15));
            assert_eq!(over(0, 16, 16), Err(NoChange::Refused(Errno::EBADF)));
            assert_eq!(over(9, 2, 16), Err(NoChange::Refused(Errno::EBADF)));
            assert_eq!(over(9, 9, 16), Err(NoChange::Refused(Errno::EBADF)));
            // Linux looks at the limit even if the number is open, but not if it's the same one.
            assert_eq!(over(0, 15, 10), Err(NoChange::Refused(Errno::EBADF)));
            assert_eq!(over(15, 15, 10), Ok(15));
            assert_eq!(over(2, 2, 16), Ok(2));
            assert_eq!(names(at, &files, &all), [(0, 0), (1, 0), (2, 2), (15, 0)]);
            assert_eq!(files.closes_on_exec(at, fd(1)), Ok(CLOSES));
            assert_eq!(files.closes_on_exec(at, fd(2)), Ok(KEEPS), "the same twice");
            // Nobody has the second file any more but us.
            drop(all.remove(1));
            drain(at);
            assert_eq!(pool().live(), 2, "files after one was covered");
        })
    })
}
#[test]
fn a_copy_shares_the_flags() {
    alone("descriptors::tests::a_copy_shares_the_flags", || {
        on_me(1, |_, at, me| {
            let (files, _all) = with_files(at, 2);
            assert_eq!(files.dup(at, fd(0), from(0), KEEPS), Ok(fd(2)));
            let child = copied(at, me, &files).expect("memory");
            let new = FileFlags {
                nonblocking: true,
                direct: true,
                ..FileFlags::default()
            };
            files
                .get(at, fd(2))
                .expect("open")
                .change_flags(at, |flags| *flags = new);
            for (whose, files) in [("the parent's", &files), ("the child's", &child)] {
                for (n, want) in [(0, new), (1, FileFlags::default()), (2, new)] {
                    let file = files.get(at, fd(n)).expect("open");
                    assert_eq!(file.flags(at), want, "{whose} {n}");
                }
            }
            // The tables are two all the same.
            assert_eq!(child.close(at, fd(0)), Ok(()));
            assert!(files.get(at, fd(0)).is_ok());
        })
    })
}
#[test]
fn close_on_exec_belongs_to_the_number() {
    alone(
        "descriptors::tests::close_on_exec_belongs_to_the_number",
        || {
            on_me(1, |_, at, me| {
                let (files, _all) = with_files(at, 1);
                assert_eq!(files.set_closes_on_exec(at, fd(0), CLOSES), Ok(()));
                assert_eq!(files.dup(at, fd(0), from(0), KEEPS), Ok(fd(1)));
                assert_eq!(files.dup(at, fd(1), from(0), CLOSES), Ok(fd(2)));
                let child = copied(at, me, &files).expect("memory");
                for files in [&files, &child] {
                    let all = [0, 1, 2].map(|n| files.closes_on_exec(at, fd(n)));
                    assert_eq!(all, [Ok(CLOSES), Ok(KEEPS), Ok(CLOSES)], "close on exec");
                }
                let missing = files.set_closes_on_exec(at, fd(3), CLOSES);
                assert_eq!(missing, Err(Errno::EBADF));
                assert_eq!(files.closes_on_exec(at, fd(3)), Err(Errno::EBADF));
            })
        },
    )
}
#[test]
fn an_exec_closes_only_what_asked() {
    alone("descriptors::tests::an_exec_closes_only_what_asked", || {
        on(1, |_, at| {
            let (files, all) = with_files(at, 12);
            for n in [0, 3, 4, 5, 11] {
                assert_eq!(files.set_closes_on_exec(at, fd(n), CLOSES), Ok(()));
            }
            close_for_exec(at, &files);
            let left = [1, 2, 6, 7, 8, 9, 10].map(|n| (n, n as usize));
            assert_eq!(names(at, &files, &all), left, "open after an exec");
            drop(all);
            drain(at);
            assert_eq!(pool().live(), left.len());
        })
    })
}

#[test]
fn two_never_get_one_number() {
    alone("descriptors::tests::two_never_get_one_number", || {
        let (shared, meeting) = (LazyLock::new(Files::<Fake>::new), Barrier::new());
        on(2, |cpu, at| {
            if cpu == 0 {
                let file = null(at);
                assert_eq!(shared.open(at, file, from(0), KEEPS), Ok(fd(0)));
            }
            let dup = |at: &mut At<'_, Top>| shared.dup(at, fd(0), from(0), KEEPS);
            let ours = in_the_middle(cpu, &meeting, at, dup, |at| {
                assert_eq!(dup(at), Ok(fd(1)), "it comes first");
            });
            if let Some(ours) = ours {
                assert_eq!(ours, Ok(fd(2)), "both got one number");
                drop(shared.close_all(at))
            }
        })
    })
}
/// `close` comes in the middle of `dup` of the same number. Whichever is first, `dup` never answers with the number that it
/// was asked about.
#[test]
fn a_close_beside_a_dup() {
    alone("descriptors::tests::a_close_beside_a_dup", || {
        let (shared, meeting) = (LazyLock::new(Files::<Fake>::new), Barrier::new());
        on(2, |cpu, at| {
            if cpu == 0 {
                let file = null(at);
                assert_eq!(shared.open(at, file, from(0), KEEPS), Ok(fd(0)));
            }
            let dup = |at: &mut At<'_, Top>| shared.dup(at, fd(0), from(0), KEEPS);
            let close = |at: &mut At<'_, Top>| assert_eq!(shared.close(at, fd(0)), Ok(()));
            if let Some(ours) = in_the_middle(cpu, &meeting, at, dup, close) {
                assert_eq!(ours, Err(NoChange::Refused(Errno::EBADF)));
                assert_eq!(pool().live(), 0, "the closed file");
                drop(shared.close_all(at))
            }
        })
    })
}
#[test]
fn two_that_dup_crosswise() {
    alone("descriptors::tests::two_that_dup_crosswise", || {
        let (shared, meeting) = (LazyLock::new(Files::<Fake>::new), Barrier::new());
        on(2, |cpu, at| {
            let mut all = vec![];
            if cpu == 0 {
                all = vec![null(at), null(at)];
                for file in &all {
                    assert!(shared.open(at, file.clone(), from(0), KEEPS).is_ok());
                }
            }
            let over = |at: &mut At<'_, Top>, old, new| {
                assert_eq!(
                    shared.dup_over(at, fd(old), fd(new), LIMIT, KEEPS),
                    Ok(fd(new))
                )
            };
            let both = if cpu == 0 {
                let mut met = false;
                let meet = || {
                    come(&meeting);
                    come(&meeting);
                    met = true;
                    true
                };
                Fake::during_if(Place::Opens, meet, || over(at, 0, 1));
                assert!(met, "nobody met");
                true
            } else {
                come(&meeting);
                over(at, 1, 0);
                drain(at);
                come(&meeting);
                false
            };
            if both {
                assert_eq!(names(at, &shared, &all), [(0, 0), (1, 0)], "one file twice");
                drop(shared.close_all(at))
            }
        })
    })
}
/// A fork has copied the first half of a table. Now files move to other numbers, from either half to the other one, some are
/// closed, and new ones come. The child gets what is there at the end, and nothing else.
#[test]
fn a_copy_is_of_one_moment() {
    alone("descriptors::tests::a_copy_is_of_one_moment", || {
        on_me(1, |_, at, me| {
            let (files, mut all) = with_files(at, 10);
            let mut copying = start_copy(&files, at, me).expect("memory");
            let early = piece(at, &mut copying, 5);
            assert!(early.is_none(), "the child's has only the first ones");
            let new = null(at);
            all.push(new.clone());
            for old in [1, 2, 6, 7] {
                assert_eq!(files.close(at, fd(old)), Ok(()));
            }
            assert_eq!(files.open(at, new, from(0), KEEPS), Ok(fd(1)));
            for (old, to) in [(3, 11), (8, 4), (9, 2), (0, 5)] {
                assert_eq!(
                    files.dup_over(at, fd(old), fd(to), LIMIT, KEEPS),
                    Ok(fd(to))
                );
            }
            for old in [3, 8] {
                assert_eq!(files.close(at, fd(old)), Ok(()));
            }
            for n in [0, 9] {
                assert_eq!(files.set_closes_on_exec(at, fd(n), CLOSES), Ok(()));
            }
            let child = piece(at, &mut copying, 16).expect("all of them");
            let want = [(0, 0), (1, 10), (2, 9), (4, 8), (5, 0), (9, 9), (11, 3)];
            assert_eq!(names(at, &files, &all), want);
            assert_eq!(names(at, &child, &all), want, "the child's");
            for closed in [3, 6, 7, 8] {
                assert_eq!(
                    child.get(at, fd(closed)).err(),
                    Some(Errno::EBADF),
                    "the child's"
                );
            }
            check_low_books(at, &files);
            check_low_books(at, &child);
            let (ours, childs) = (rows(at, &files), rows(at, &child));
            assert_eq!(childs, ours, "close on exec, in the child");
            // From now on each has its own.
            assert_eq!(files.close(at, fd(0)), Ok(()));
            assert!(child.get(at, fd(0)).is_ok(), "the child's is its own");
        })
    })
}
/// Several threads of a process may fork at once, and each has a number while it copies. It is free again when that is over,
/// whether the copy is whole, there was no memory for it, or its thread was killed in the middle.
#[test]
fn each_fork_has_its_own_number() {
    alone("descriptors::tests::each_fork_has_its_own_number", || {
        on_me(1, |_, at, me| {
            let (files, _all) = with_files(at, 3);
            let begins = |at: &mut At<'_, Top>| start_copy(&files, at, me).expect("memory");
            let [mut whole, mut fails, mut stays] = [(); 3].map(|()| begins(at));
            assert_eq!([whole.nth, fails.nth, stays.nth], [0, 1, 2].map(Nth));
            assert!(piece(at, &mut whole, 16).is_some());
            let mut next = begins(at);
            assert_eq!(next.nth, Nth(0), "after one that is whole");
            fails.missing = 1;
            with_rooms(at, 0, |at| assert!(fails.goes_on(at).is_err()));
            let mut last = begins(at);
            assert_eq!(last.nth, Nth(1), "after one that failed");
            last.breaks_off(at);
            let mut last = begins(at);
            assert_eq!(last.nth, Nth(1), "after one that was killed");
            for copying in [&mut stays, &mut next, &mut last] {
                assert!(piece(at, copying, 16).is_some())
            }
            drop(files.close_all(at));
            drain(at)
        })
    })
}
/// Four calls have a number and no file yet, and a fork has gone past three of these. Then two files come, and there is no
/// memory. The child has both. A number that still waits at the end is free in the child, and so is one that was given back.
#[test]
fn a_file_comes_beside_a_fork() {
    alone("descriptors::tests::a_file_comes_beside_a_fork", || {
        on_me(1, |_, at, me| {
            let (files, all) = with_files(at, 3);
            let mut reserve = || files.reserve(at, from(0)).expect("there are more");
            let [behind, waits, undone, ahead] = [(); 4].map(|()| reserve());
            assert_eq!([behind, waits, undone, ahead], [3, 4, 5, 6].map(fd));
            assert_eq!(files.dup(at, fd(0), from(0), KEEPS), Ok(fd(7)));
            let mut copying = start_copy(&files, at, me).expect("memory");
            let early = piece(at, &mut copying, 6);
            assert!(early.is_none(), "it has gone past three of them");
            with_rooms(at, 0, |at| {
                fill(at, &files, behind, all[1].clone(), CLOSES);
                fill(at, &files, ahead, all[2].clone(), KEEPS);
                files.give_back(at, [undone].into_iter())
            });
            let child = piece(at, &mut copying, 16).expect("all of them");
            let want = [(0, 0), (1, 1), (2, 2), (3, 1), (6, 2), (7, 0)];
            assert_eq!(names(at, &files, &all), want);
            assert_eq!(names(at, &child, &all), want, "the child's");
            assert_eq!(rows(at, &child), rows(at, &files), "the child's marks");
            for n in [4, 5] {
                let next = child.dup(at, fd(0), from(0), KEEPS);
                assert_eq!(next, Ok(fd(n)), "it's free in a child")
            }
            let next = files.dup(at, fd(0), from(0), KEEPS);
            assert_eq!(next, Ok(undone), "only one still waits");
            files.give_back(at, [waits].into_iter())
        })
    })
}
/// Two forks copy one table at the same time. Between any two of their holds somebody may change it, and an `execve` may close
/// what asked for that. Each child gets what was there in the last hold of its own fork, and its numbers go on from there.
#[test]
fn two_copies_beside_any_change() {
    const STEPS: u32 = if cfg!(miri) { 300 } else { 40_000 };
    alone("descriptors::tests::two_copies_beside_any_change", || {
        on_me(1, |_, at, me| {
            let (files, _all) = with_files(at, 1);
            let mut copies = [None, None];
            let (mut whole, mut without) = (0, 0);
            // Taken as well, and in no child.
            let mut reserved: Vec<Fd> = vec![];
            let mut seed = 1u32;
            let mut any = |below: u32| {
                // As in `each_number_is_the_lowest`.
                seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                (seed >> 16) % below
            };
            for step in 0..STEPS {
                let (n, start, closes) = (fd(any(15) + 1), any(16), CloseOnExec(any(2) == 0));
                match any(18) {
                    0..3 => drop(files.dup(at, fd(0), from(start), closes)),
                    3 => {
                        let new = null(at);
                        assert_ne!(files.open(at, new, from(start), closes), Err(NoChange::Refused(Errno::ENOMEM)));
                    }
                    4 => drop(files.dup_over(at, fd(0), n, LIMIT, closes)),
                    5 | 6 => drop(files.close(at, n)),
                    7 => drop(files.set_closes_on_exec(at, n, closes)),
                    8 | 9 => reserved.extend(files.reserve(at, from(start))),
                    10 => {
                        if let Some(one) = reserved.pop() {
                            let file = null(at);
                            fill(at, &files, one, file, closes)
                        }
                    }
                    11 => {
                        if let Some(one) = reserved.pop() {
                            files.give_back(at, [one].into_iter())
                        }
                    }
                    12 => {
                        let (range, marks) = (FdRange { first: n, last: n }, true);
                        let marks = CloseRangeFlags {
                            only_on_exec: marks,
                        };
                        close_range(at, &files, range, marks)
                    }
                    13 => close_for_exec(at, &files),
                    _ => {
                        let mine = &mut copies[any(2) as usize];
                        if mine.is_none() {
                            *mine = Some(start_copy(&files, at, me).expect("memory"))
                        } else if let Some(child) = mine
                            .as_mut()
                            .and_then(|copying| piece(at, copying, any(4) as usize))
                        {
                            *mine = None;
                            whole += 1;
                            assert_eq!(
                                rows(at, &child),
                                rows(at, &files),
                                "the child's, step {step}"
                            );
                            let open: Vec<_> = rows(at, &child).iter().map(|row| row.0).collect();
                            let free = (0..16).map(fd).find(|fd| !open.contains(fd));
                            let next = child.dup(at, fd(0), from(0), KEEPS).ok();
                            assert_eq!(next, free, "the child's next one, step {step}");
                            without += u32::from(!reserved.is_empty());
                        }
                    }
                }
                drain(at)
            }
            assert!(whole > STEPS / 100, "only {whole} forks");
            assert!(
                without > STEPS / 200,
                "only {without} beside an unfinished call"
            );
            for mut copying in copies.into_iter().flatten() {
                while piece(at, &mut copying, 4).is_none() {}
            }
        })
    })
}
/// While one CPU copies the table, the other one moves a file from the lowest number to the highest, or back. The file always has
/// one of the two, so every child has it. They are never copied in the same hold.
///
/// A copy needs memory before each of its holds: one piece before it begins, then some for the first half, and some for the
/// second. The move comes at the first piece of all, at the one after it, and at the last. So it's between any two holds.
#[test]
fn a_file_on_the_move_is_in_every_copy() {
    alone(
        "descriptors::tests::a_file_on_the_move_is_in_every_copy",
        || {
            let (shared, meeting) = (LazyLock::new(Files::<Fake>::new), Barrier::new());
            let last_piece = AtomicU64::new(0);
            let (low, high, below) = (fd(0), fd(AT_ONCE as u32 + 15), Limit(100));
            on_me(2, |cpu, at, me| {
                if cpu == 0 {
                    for _ in 0..AT_ONCE + 12 {
                        let (file, from) = (null(at), fd(1));
                        let numbers = Numbers { from, below };
                        assert!(shared.open(at, file, numbers, KEEPS).is_ok());
                    }
                    let file = null(at);
                    assert_eq!(shared.open(at, file, from(0), KEEPS), Ok(low));
                    let out = || Fake::counts()[Count::PieceOut as usize];
                    let before = out();
                    drop(copied(at, me, &shared).expect("memory"));
                    last_piece.store(out() - before - 1, Relaxed);
                    drain(at)
                }
                come(&meeting);
                for piece in [0, 1, last_piece.load(Relaxed)] {
                    for (old, new) in [(low, high), (high, low)] {
                        let copies = |at: &mut At<'_, Top>| copied(at, me, &shared);
                        let moves = |at: &mut At<'_, Top>| {
                            assert_eq!(shared.dup_over(at, old, new, below, KEEPS), Ok(new));
                            assert_eq!(shared.close(at, old), Ok(()))
                        };
                        let child = in_the_middle_after(piece, cpu, &meeting, at, copies, moves);
                        if let Some(child) = child {
                            let child = child.expect("memory");
                            let there = [low, high].map(|fd| child.get(at, fd).is_ok());
                            assert_ne!(there, [false; 2], "a child has lost a file, piece {piece}");
                            drop(child);
                            drain(at)
                        }
                    }
                }
                come(&meeting);
                if cpu == 0 {
                    drop(shared.close_all(at))
                }
            })
        },
    )
}
/// No meeting is arranged here. Both CPUs do all of it at once, and at the end nothing is left.
#[test]
fn two_cpus_with_one_table() {
    const ROUNDS: u32 = if cfg!(miri) { 20 } else { 5_000 };
    alone("descriptors::tests::two_cpus_with_one_table", || {
        let (shared, meeting) = (LazyLock::new(Files::<Fake>::new), Barrier::new());
        on_me(2, |cpu, at, me| {
            if cpu == 0 {
                let file = null(at);
                assert_eq!(shared.open(at, file, from(0), KEEPS), Ok(fd(0)));
            }
            come(&meeting);
            for _ in 0..ROUNDS {
                let mine = shared.dup(at, fd(0), from(0), KEEPS).expect("a number");
                assert_ne!(mine, fd(0));
                let file = null(at);
                let other = shared.open(at, file, from(4), CLOSES).expect("a number");
                assert_eq!(shared.dup_over(at, mine, other, LIMIT, KEEPS), Ok(other));
                let child = copied(at, me, &shared).expect("memory");
                for fd in [mine, other] {
                    assert_eq!(shared.close(at, fd), Ok(()), "somebody else closed ours");
                    assert!(child.get(at, fd).is_ok(), "the child's {fd:?}");
                }
                drop(child);
                drain(at);
            }
            come(&meeting);
            if cpu == 0 {
                let first = shared.get(at, fd(0)).expect("open");
                assert_eq!(names(at, &shared, &[first]), [(0, 0)]);
                drop(shared.close_all(at))
            }
        })
    })
}

/// Takes every spare piece that a descriptor could have, and leaves so many. Then `f` runs, and no frame is free.
fn with_rooms<R>(at: &mut At<'_, Top>, n: usize, f: impl FnOnce(&mut At<'_, Top>) -> R) -> R {
    drain(at);
    let mut all = Vec::new();
    // So that there are enough to leave some.
    all.extend((0..n).map(|_| Room::<Fake>::new(at).expect("memory")));
    let (done, _) = Refuse::From(0).during(|| {
        while let Ok(room) = Room::<Fake>::new(at) {
            all.push(room)
        }
        all.truncate(all.len() - n);
        drain(at);
        f(at)
    });
    drop(all);
    drain(at);
    done
}
#[test]
fn no_memory_for_a_descriptor() {
    alone("descriptors::tests::no_memory_for_a_descriptor", || {
        on_me(1, |_, at, me| {
            let (files, all) = with_files(at, 3);
            let new = null(at);
            let before = pieces();
            let none = Err(NoChange::Refused(Errno::ENOMEM));
            with_rooms(at, 0, |at| {
                assert_eq!(files.dup(at, fd(0), from(0), KEEPS), none);
                assert_eq!(files.open(at, new.clone(), from(0), KEEPS), none);
                assert_eq!(files.dup_over(at, fd(0), fd(5), LIMIT, KEEPS), none);
                assert_eq!(
                    names(at, &files, &all),
                    [(0, 0), (1, 1), (2, 2)],
                    "after ENOMEM"
                );
                // The program's mistakes are what they were.
                let missing = files.dup(at, fd(9), from(0), KEEPS);
                assert_eq!(missing, Err(NoChange::Refused(Errno::EBADF)));
                let full = files.dup(at, fd(0), from(16), KEEPS);
                assert_eq!(full, Err(NoChange::Refused(Errno::EMFILE)));
                assert_eq!(files.dup_over(at, fd(1), fd(1), LIMIT, KEEPS), Ok(fd(1)));
                // Overwriting an open descriptor needs no memory, and never closes it and fails.
                let over = files.dup_over(at, fd(0), fd(1), LIMIT, KEEPS);
                assert_eq!(
                    names(at, &files, &all),
                    [(0, 0), (1, 0), (2, 2)],
                    "after ENOMEM"
                );
                assert_eq!(over, Ok(fd(1)));
            });
            assert_eq!(files.close(at, fd(1)), Ok(()));
            assert_eq!(files.open(at, all[1].clone(), from(0), KEEPS), Ok(fd(1)));
            drain(at);
            // One for each descriptor, one for the list of them, and one for the copy while it isn't whole.
            for rooms in 0..=5 {
                let copy = with_rooms(at, rooms, |at| copied(at, me, &files).ok());
                let got = copy.map(|child| names(at, &child, &all));
                let want = (rooms == 5).then(|| vec![(0, 0), (1, 1), (2, 2)]);
                assert_eq!(got, want, "with {rooms} rooms");
                drain(at);
                assert_eq!(pieces(), before, "left behind, with {rooms} rooms");
            }
            // A fork has copied past fd(64). Closing a high descriptor frees it in both, so inserting
            // into it goes to the child too: two rooms and a list.
            let high_limit = Limit(128);
            assert_eq!(
                files.dup_over(at, fd(0), fd(64), high_limit, KEEPS),
                Ok(fd(64))
            );
            assert_eq!(
                files.dup_over(at, fd(0), fd(65), high_limit, KEEPS),
                Ok(fd(65))
            );
            let mut copying = start_copy(&files, at, me).expect("memory");
            assert!(piece(at, &mut copying, 4).is_none());
            assert_eq!(files.close(at, fd(64)), Ok(()));
            for rooms in 0..=3 {
                let over =
                    |at: &mut At<'_, Top>| files.dup_over(at, fd(2), fd(64), high_limit, KEEPS);
                let got = with_rooms(at, rooms, over);
                if rooms == 3 {
                    assert_eq!(got, Ok(fd(64)), "with {rooms} rooms, beside a fork");
                    assert_eq!(
                        names(at, &files, &all),
                        [(0, 0), (1, 1), (2, 2), (64, 2), (65, 0)]
                    );
                } else {
                    assert_eq!(got, none, "with {rooms} rooms, beside a fork");
                    assert_eq!(names(at, &files, &all), [(0, 0), (1, 1), (2, 2), (65, 0)]);
                }
            }
            // Now that one runs out of memory, and nobody has to help it any more.
            copying.missing = 1;
            with_rooms(at, 0, |at| assert!(copying.goes_on(at).is_err()));
            drop(copying);
            assert_eq!(files.close(at, fd(64)), Ok(()));
            let over = |at: &mut At<'_, Top>| files.dup_over(at, fd(1), fd(64), high_limit, KEEPS);
            let got = with_rooms(at, 1, over);
            assert_eq!(
                got,
                Ok(fd(64)),
                "one room is enough beside a fork that failed"
            );
            assert_eq!(files.close(at, fd(64)), Ok(()));
            assert_eq!(files.close(at, fd(65)), Ok(()));
            drain(at);
            assert_eq!(pieces(), before, "left behind by a fork that failed");
            // It needs none to close.
            with_rooms(at, 0, |at| {
                assert_eq!(files.set_closes_on_exec(at, fd(0), CLOSES), Ok(()));
                close_for_exec(at, &files);
                assert_eq!(files.close(at, fd(1)), Ok(()));
                drop(files.close_all(at));
            });
        })
    })
}

/// 0 to 5 are open.
#[test]
fn a_range_is_closed_or_marked() {
    alone("descriptors::tests::a_range_is_closed_or_marked", || {
        on(1, |_, at| {
            let (files, all) = with_files(at, 6);
            let range = |first, last| {
                let (first, last) = (fd(first), fd(last));
                FdRange { first, last }
            };
            let marks = |only_on_exec| CloseRangeFlags { only_on_exec };
            close_range(at, &files, range(1, 2), marks(true));
            let marked = (0..6).map(|n| files.closes_on_exec(at, fd(n)));
            let marked: Vec<_> = marked.collect();
            let want = [KEEPS, CLOSES, CLOSES, KEEPS, KEEPS, KEEPS].map(Ok);
            assert_eq!(marked, want, "on exec");
            files.close(at, fd(3)).unwrap();
            close_range(at, &files, range(2, 4), marks(false));
            let left = [(0, 0), (1, 1), (5, 5)];
            assert_eq!(names(at, &files, &all), left, "from 2 to 4");
            close_range(at, &files, range(1000, i32::MAX as u32), marks(false));
            close_range(at, &files, range(0, i32::MAX as u32), marks(false));
            assert_eq!(names(at, &files, &all), []);
            drop((files, all));
            drain(at)
        })
    })
}

/// Linux 7.0 on x86-64 says the same of a number whose `open` of a FIFO still waits, in a forked child too.
#[test]
fn a_reserved_number_is_nobodys() {
    alone("descriptors::tests::a_reserved_number_is_nobodys", || {
        on_me(1, |_, at, me| {
            const BAD: Option<Errno> = Some(Errno::EBADF);
            let (files, all) = with_files(at, 2);
            let one = files.reserve(at, from(0)).expect("there are more");
            assert_eq!(one, fd(2));
            let next = files.dup(at, fd(0), from(0), KEEPS);
            assert_eq!(next, Ok(fd(3)), "past a reserved number");
            assert_eq!(files.close(at, fd(2)).err(), BAD, "close of a reserved one");
            assert_eq!(files.get(at, fd(2)).err(), BAD);
            assert_eq!(files.closes_on_exec(at, fd(2)).err(), BAD);
            assert_eq!(files.set_closes_on_exec(at, fd(2), CLOSES).err(), BAD);
            let mut over = |old, new| files.dup_over(at, fd(old), fd(new), LIMIT, KEEPS);
            assert_eq!(over(0, 2), Err(NoChange::Refused(Errno::EBUSY)), "dup2 onto a reserved one");
            assert_eq!(over(2, 2).err(), BAD.map(NoChange::from));
            assert_eq!(over(2, 1).err(), BAD.map(NoChange::from));
            let above = files.dup_over(at, fd(0), fd(2), Limit(2), KEEPS);
            assert_eq!(above.err(), BAD.map(NoChange::from), "the limit comes first");

            let child = copied(at, me, &files).expect("memory");
            let two = [(0, 0), (1, 1), (3, 0)];
            assert_eq!(names(at, &child, &all), two);
            let lowest = child.dup(at, fd(1), from(0), KEEPS);
            assert_eq!(lowest, Ok(fd(2)), "it's free in a child");

            // Whoever closes everything leaves it alone, and whoever marks everything marks it too.
            for only_on_exec in [true, false] {
                let (first, last) = (fd(1), fd(9));
                close_range(
                    at,
                    &files,
                    FdRange { first, last },
                    CloseRangeFlags { only_on_exec },
                );
                let next = files.closes_on_exec(at, fd(3)).ok();
                let want = only_on_exec.then_some(CLOSES);
                assert_eq!(next, want, "what is behind a reserved one");
            }
            close_for_exec(at, &files);
            let file = files.get(at, fd(0)).expect("it's open");
            fill(at, &files, one, file, KEEPS);
            assert_eq!(names(at, &files, &all), [(0, 0), (2, 0)]);
            let marked = files.closes_on_exec(at, fd(2));
            assert_eq!(marked, Ok(CLOSES), "marked before its file was there");
        })
    })
}
/// The calls of pipe2(2) on real Linux: two numbers or none, and both are free again if the place for them is bad.
#[test]
fn two_numbers_or_none() {
    alone("descriptors::tests::two_numbers_or_none", || {
        on(1, |_, at| {
            let (files, _all) = with_files(at, 14);
            for _ in 0..2 {
                let bad = open_two(at, &files, |_, both| {
                    assert_eq!(both, [fd(14), fd(15)], "both are free again");
                    Err(Errno::EFAULT)
                });
                assert_eq!(bad, Err(NoChange::Refused(Errno::EFAULT)), "both are free again");
            }
            for n in [14, 15] {
                assert_eq!(files.dup(at, fd(0), from(0), KEEPS), Ok(fd(n)));
            }
            // `open` wants one number. If none is free, it makes no file, and cuts none.
            let makes = |_: &mut _, [_]: [Fd; 1]| panic!("a file without a number");
            let none_free = files.open_new(at, |at| at, from(0), makes);
            assert_eq!(none_free, Err(NoChange::Refused(Errno::EMFILE)));
            assert_eq!(files.close(at, fd(15)), Ok(()));
            let one_free = open_two(at, &files, |_, _| panic!("there's only one"));
            assert_eq!(one_free, Err(NoChange::Refused(Errno::EMFILE)));
            assert_eq!(files.dup(at, fd(0), from(0), KEEPS), Ok(fd(15)));
            for n in [3, 7] {
                assert_eq!(files.close(at, fd(n)), Ok(()));
            }
            let two = open_two(at, &files, |_, both| {
                assert_eq!(both, [fd(3), fd(7)]);
                Ok(())
            });
            assert_eq!(two, Ok(()));
            assert_eq!(files.closes_on_exec(at, fd(3)), Ok(KEEPS));
            assert_eq!(files.closes_on_exec(at, fd(7)), Ok(CLOSES));
        })
    })
}
/// One CPU opens two files, and its call fails. Meanwhile another one closes both numbers, and opens a file of its own. That
/// one stays. With `open` twice and `close` to undo it, it was gone.
#[test]
fn an_undone_call_closes_no_strangers_file() {
    alone(
        "descriptors::tests::an_undone_call_closes_no_strangers_file",
        || {
            let (shared, meeting) = (LazyLock::new(Files::<Fake>::new), Barrier::new());
            on(2, |cpu, at| {
                if cpu == 0 {
                    let undone = open_two(at, &shared, |_, both| {
                        assert_eq!(both, [fd(0), fd(1)]);
                        come(&meeting);
                        come(&meeting);
                        Err(Errno::EFAULT)
                    });
                    assert_eq!(undone, Err(NoChange::Refused(Errno::EFAULT)));
                    assert!(shared.get(at, fd(2)).is_ok(), "the stranger's file");
                    assert_eq!(shared.dup(at, fd(2), from(0), KEEPS), Ok(fd(0)));
                    drop(shared.close_all(at))
                } else {
                    come(&meeting);
                    for n in [0, 1] {
                        let gone = shared.close(at, fd(n));
                        assert_eq!(gone, Err(Errno::EBADF), "a stranger closes it")
                    }
                    let file = null(at);
                    assert_eq!(shared.open(at, file, from(0), KEEPS), Ok(fd(2)));
                    come(&meeting)
                }
            })
        },
    )
}
/// Memory for a number is there once it's reserved. If there's none for the second one, the first is free again.
#[test]
fn a_reserved_number_needs_no_more_memory() {
    alone(
        "descriptors::tests::a_reserved_number_needs_no_more_memory",
        || {
            on(1, |_, at| {
                // Each room count starts from a fresh table so a closed low slot kept from an earlier
                // failed reservation does not leave a spare room behind for `fill`.
                for rooms in [0, 1, 2] {
                    let (files, all) = with_files(at, 2);
                    let new = [0, 1].map(|n| Descriptor {
                        file: all[n].clone(),
                        closes: KEEPS,
                    });
                    let done = with_rooms(at, rooms, |at| {
                        files.open_new(at, |at| at, from(0), |_, _| Ok(new))
                    });
                    let mut want = vec![(0, 0), (1, 1)];
                    let expected = if rooms == 2 {
                        want.extend([(2, 0), (3, 1)]);
                        Ok(())
                    } else {
                        Err(NoChange::Refused(Errno::ENOMEM))
                    };
                    assert_eq!(
                        (done, names(at, &files, &all)),
                        (expected, want),
                        "with {rooms} rooms"
                    );
                    drop(files.close_all(at));
                    drop(all);
                    drain(at);
                }
            })
        },
    )
}
/// A lower number becomes free after the first one has been reserved.
#[test]
fn the_second_number_is_the_lowest_too() {
    alone(
        "descriptors::tests::the_second_number_is_the_lowest_too",
        || {
            on(1, |_, at| {
                let (files, all) = with_files(at, 5);
                let asked = Cell::new(0);
                let done = files.open_new(
                    at,
                    |at| {
                        asked.set(asked.get() + 1);
                        if asked.get() == 2 {
                            assert_eq!(files.close(at, fd(3)), Ok(()))
                        }
                        at
                    },
                    from(0),
                    |_, both| {
                        assert_eq!(both, [fd(5), fd(3)]);
                        Ok([0, 1].map(|n| Descriptor {
                            file: all[n].clone(),
                            closes: KEEPS,
                        }))
                    },
                );
                assert_eq!(done, Ok::<_, NoChange>(()));
            })
        },
    )
}
/// Another CPU forks as soon as the call has opened a lock after its files were made. By then both have their numbers, so the
/// child has both.
#[test]
fn a_child_gets_both_files_or_none() {
    alone(
        "descriptors::tests::a_child_gets_both_files_or_none",
        || {
            let (shared, meeting) = (LazyLock::new(Files::<Fake>::new), Barrier::new());
            on_me(2, |cpu, at, me| {
                if cpu == 0 {
                    let two = [KEEPS, CLOSES].map(|closes| {
                        let file = null(at);
                        Descriptor { file, closes }
                    });
                    let (made, met) = (Cell::new(false), Cell::new(false));
                    let forks = || {
                        if made.get() {
                            come(&meeting);
                            come(&meeting);
                            met.set(true)
                        }
                        made.get()
                    };
                    let done = Fake::during_if(Place::Opens, forks, || {
                        shared.open_new(
                            at,
                            |at| at,
                            from(0),
                            |_, _| {
                                made.set(true);
                                Ok(two)
                            },
                        )
                    });
                    assert_eq!(done, Ok::<_, NoChange>(()));
                    assert!(met.get(), "nobody met");
                    drop(shared.close_all(at))
                } else {
                    come(&meeting);
                    let child = copied(at, me, &shared).expect("memory");
                    let marks = [0, 1].map(|n| child.closes_on_exec(at, fd(n)).ok());
                    match marks.map(|mark| mark.is_some()) {
                        [true, true] => {
                            let want = [KEEPS, CLOSES].map(Some);
                            assert_eq!(marks, want, "a file without its mark")
                        }
                        // It would be right too. But then nobody has looked where it matters.
                        [false, false] => panic!("the fork came before the files"),
                        _ => panic!("a child has one of two files"),
                    }
                    drop(child);
                    drain(at);
                    come(&meeting)
                }
            })
        },
    )
}

/// All of the kernel's spinlocks are one lock for now, so whoever holds one keeps every CPU waiting. However many files are
/// open, none of these holds takes longer than [`STEPS_IN_ONE_HOLD`]. `how_long_the_lock_is_held` has the times.
#[test]
fn no_hold_is_long() {
    const MANY: u32 = if cfg!(miri) { 200 } else { 30_000 };
    alone("descriptors::tests::no_hold_is_long", || {
        let setup = Setup {
            cpus: 1,
            ram: 32 << 20,
            drain: own_errands,
        };
        Fake::run(setup, |_, at, me| {
            let (files, _all) = with_files(at, 1);
            let below = Limit(u64::from(MANY) + 2);
            let numbers = |from| Numbers {
                from: fd(from),
                below,
            };
            for n in 1..MANY {
                assert_eq!(files.dup(at, fd(0), numbers(n), KEEPS), Ok(fd(n)));
            }
            assert_eq!(files.close(at, fd(1)), Ok(()));
            short(at, "dup behind a gap", |at| {
                assert_eq!(files.dup(at, fd(0), numbers(2), KEEPS), Ok(fd(MANY)))
            });
            short(at, "dup into a gap", |at| {
                assert_eq!(files.dup(at, fd(0), numbers(0), KEEPS), Ok(fd(1)))
            });
            // With no gap left, from the lowest on and from another one.
            assert_eq!(files.close(at, fd(MANY)), Ok(()));
            for from in [0, 2, MANY / 2] {
                short(at, "dup at the end", |at| {
                    assert_eq!(files.dup(at, fd(0), numbers(from), KEEPS), Ok(fd(MANY)))
                });
                assert_eq!(files.close(at, fd(MANY)), Ok(()));
            }
            short(at, "dup2", |at| {
                let done = files.dup_over(at, fd(0), fd(MANY / 2), below, CLOSES);
                assert_eq!(done, Ok(fd(MANY / 2)))
            });
            short(at, "a new file", |at| {
                let new = [Descriptor {
                    file: null(at),
                    closes: KEEPS,
                }];
                let done = files.open_new(at, |at| at, numbers(2), |_, _| Ok::<_, NoChange>(new));
                assert_eq!(done, Ok(()))
            });
            let (child, asked) = Refuse::nothing(|| {
                short(at, "a fork", |at| copied(at, me, &files).expect("memory"))
            });
            // A copy that isn't whole goes too, after most of the work.
            let (_, refused) = Refuse::From(asked * 5 / 6).during(|| {
                short(at, "a fork without enough memory", |at| {
                    assert!(copied(at, me, &files).is_err())
                })
            });
            assert!(refused, "all {asked} frames of a fork were there");
            let numbers = Numbers {
                from: fd(MANY + 1),
                below,
            };
            let undone = files.open_new(
                at,
                |at| at,
                numbers,
                |at, [new]| {
                    let child = short(at, "a fork beside a reserved number", |at| {
                        copied(at, me, &files).expect("memory")
                    });
                    assert_eq!(
                        child.reserve(at, numbers),
                        Ok(new),
                        "it's free in the child"
                    );
                    Err::<[Descriptor<Fake>; 1], _>(NoChange::Refused(Errno::EIO))
                },
            );
            assert_eq!(undone, Err(NoChange::Refused(Errno::EIO)));
            // Also keep 63 closed low slots before exec so `drop_closed_low` is timed on a full table.
            for n in 1..64.min(MANY) {
                assert_eq!(child.close(at, fd(n)), Ok(()));
            }
            short(at, "an exec", |at| close_for_exec(at, &child));
            assert!(child.get(at, fd(MANY / 2)).is_err() && files.get(at, fd(MANY / 2)).is_ok());
            short(at, "close_range", |at| {
                let (first, last) = (fd(0), fd(MANY / 2));
                let only_on_exec = false;
                close_range(
                    at,
                    &files,
                    FdRange { first, last },
                    CloseRangeFlags { only_on_exec },
                )
            });
            // All of the range is closed, and nothing else, however many stretches it took.
            let half = MANY / 2;
            let open = |at: &mut At<'_, Top>, n| files.get(at, fd(n)).is_ok();
            assert_eq!((0..=half).find(|&n| open(at, n)), None, "still open");
            assert!((half + 1..=MANY).all(|n| open(at, n)), "closed too much");
            short(at, "an end", |at| {
                drop(files.close_all(at));
                drop(child.close_all(at))
            });
        });
    })
}
fn short<R>(at: &mut At<'_, Top>, what: &str, does: impl FnOnce(&mut At<'_, Top>) -> R) -> R {
    let (done, steps) = Fake::longest_hold(|| {
        let done = does(at);
        drain(at);
        done
    });
    println!("{what}: {steps} steps");
    assert!(
        steps <= STEPS_IN_ONE_HOLD.into(),
        "too many steps in one hold: {what}, {steps}"
    );
    done
}
/// How long the lock of a table is held. It prints numbers, and proves nothing:
/// `cargo test --release -p carrick-guest-linux --lib how_long_the_lock_is_held -- --ignored --nocapture`
#[test]
#[ignore = "it only measures"]
fn how_long_the_lock_is_held() {
    /// What takes less than a microsecond is done so often for each time.
    const OFTEN: u32 = 1_000;
    let setup = Setup {
        cpus: 1,
        ram: 512 << 20,
        drain: own_errands,
    };
    Fake::run(setup, |_, at, me| {
        for many in [8, 1_024, 524_288] {
            let (files, _all) = with_files(at, 1);
            let below = Limit(u64::from(many) + 1);
            let numbers = |from| Numbers {
                from: fd(from),
                below,
            };
            for n in 1..many {
                assert_eq!(files.dup(at, fd(0), numbers(0), KEEPS), Ok(fd(n)));
            }
            let dup_and_close = |at: &mut At<'_, Top>, from, want| {
                assert_eq!(files.dup(at, fd(0), numbers(from), KEEPS), Ok(fd(want)));
                assert_eq!(files.close(at, fd(want)), Ok(()));
                drain(at)
            };
            row(at, many, "copy, one hold", |at| {
                let mut copying = start_copy(&files, at, me).expect("memory");
                copying.rooms.add(at, copying.missing).expect("memory");
                let start = Instant::now();
                let more = files.table.with(at, |table, _| {
                    table.copies_on(copying.nth, &mut copying.rooms)
                });
                let took = start.elapsed();
                let whole = many as usize <= AT_ONCE;
                assert_eq!(more.is_ok(), whole, "is there more to copy?");
                if whole {
                    copying.release_slot(at);
                } else {
                    copying.breaks_off(at);
                }
                took
            });
            row(at, many, "all of a fork's copy", |at| {
                let start = Instant::now();
                let copy = copied(at, me, &files);
                let took = start.elapsed();
                assert!(copy.is_ok());
                took
            });
            row(at, many, "dup and close at the end", |at| {
                let start = Instant::now();
                (0..OFTEN).for_each(|_| dup_and_close(at, 0, many));
                start.elapsed() / OFTEN
            });
            assert_eq!(files.close(at, fd(1)), Ok(()));
            row(at, many, "the same, from 2 on, and 1 is free", |at| {
                let start = Instant::now();
                dup_and_close(at, 2, many);
                start.elapsed()
            });
            row(at, many, "dup and close of 1", |at| {
                let start = Instant::now();
                (0..OFTEN).for_each(|_| dup_and_close(at, 0, 1));
                start.elapsed() / OFTEN
            });
            drop(files.close_all(at));
            drain(at)
        }
    });
}
fn row(at: &mut At<'_, Top>, many: u32, what: &str, each: impl Fn(&mut At<'_, Top>) -> Duration) {
    let once = |at: &mut At<'_, Top>| {
        let took = each(at);
        drain(at);
        took
    };
    let (_, steps) = Fake::longest_hold(|| once(at));
    let mut all = [0; 9].map(|_| once(at));
    all.sort_unstable();
    let ([first, .., last], middle) = (all, all[4]);
    println!(
        "{many:7} open, {what:35} {middle:9.1?} ({first:.1?} to {last:.1?}), longest hold: {steps} steps"
    )
}

/// Overwriting an open descriptor with `dup2` or `dup3` replaces the slot in place and needs no
/// memory — including beside an in-flight fork whose copy already has that number. The old file
/// closes exactly once and `FD_CLOEXEC` is set or cleared as asked.
#[test]
fn dup_over_an_open_number_needs_no_memory() {
    alone(
        "descriptors::tests::dup_over_an_open_number_needs_no_memory",
        || {
            on_me(1, |_, at, me| {
                let (files, mut all) = with_files(at, 3);
                // Drop our extra reference to file 1 so fd(1) is its sole owner.
                let _ = all.remove(1);
                drain(at);
                let live = pool().live();
                assert_eq!(live, 3, "three open files before dup_over");
                with_rooms(at, 0, |at| {
                    // dup3(..., O_CLOEXEC) over an open number: right answer, old file closed once, cloexec set.
                    assert_eq!(
                        files.dup_over(at, fd(0), fd(1), LIMIT, CLOSES),
                        Ok(fd(1)),
                        "dup3 over an open number needs no memory"
                    );
                    assert_eq!(files.closes_on_exec(at, fd(1)), Ok(CLOSES));
                    assert_eq!(files.closes_on_exec(at, fd(0)), Ok(KEEPS));
                    drain(at);
                    assert_eq!(pool().live(), 2, "old file closed exactly once");
                    // dup2(...) over an open number: clears FD_CLOEXEC, keeps fd(0)'s file alive.
                    assert_eq!(
                        files.dup_over(at, fd(2), fd(1), LIMIT, KEEPS),
                        Ok(fd(1)),
                        "dup2 over an open number needs no memory"
                    );
                    assert_eq!(files.closes_on_exec(at, fd(1)), Ok(KEEPS));
                    drain(at);
                    assert_eq!(pool().live(), 2, "file 0 stays open on fd 0");
                    // Same descriptor twice: no-op, leaves FD_CLOEXEC alone, needs no memory.
                    assert_eq!(
                        files.dup_over(at, fd(1), fd(1), LIMIT, CLOSES),
                        Ok(fd(1)),
                        "same descriptor twice needs no memory"
                    );
                    assert_eq!(files.closes_on_exec(at, fd(1)), Ok(KEEPS));
                    // A free number still needs a map node and returns ENOMEM.
                    assert_eq!(
                        files.dup_over(at, fd(0), fd(5), LIMIT, KEEPS),
                        Err(NoChange::Refused(Errno::ENOMEM)),
                        "a free number still needs memory"
                    );
                });
                assert_eq!(names(at, &files, &all), [(0, 0), (1, 1), (2, 1)]);

                // Beside an in-flight fork that already copied 0 and 1: overwriting fd(0) updates
                // both tables in place with zero memory.
                let mut copying = start_copy(&files, at, me).expect("memory");
                assert!(piece(at, &mut copying, 2).is_none());
                // Drop our extra reference to file 0 so only parent + copy hold it.
                let _ = all.remove(0);
                drain(at);
                assert_eq!(pool().live(), 2);
                with_rooms(at, 0, |at| {
                    assert_eq!(
                        files.dup_over(at, fd(2), fd(0), LIMIT, CLOSES),
                        Ok(fd(0)),
                        "dup_over beside a fork needs no memory for an open number"
                    );
                });
                let child = loop {
                    if let Some(child) = copying.goes_on(at).expect("memory again") {
                        break child;
                    }
                };
                drain(at);
                assert_eq!(
                    pool().live(),
                    1,
                    "old file 0 closed in parent and child copy"
                );
                for (whose, table) in [("parent", &files), ("child", &child)] {
                    assert_eq!(names(at, table, &all), [(0, 0), (1, 0), (2, 0)], "{whose}");
                    assert_eq!(table.closes_on_exec(at, fd(0)), Ok(CLOSES), "{whose} fd 0");
                    assert_eq!(table.closes_on_exec(at, fd(1)), Ok(KEEPS), "{whose} fd 1");
                }
            })
        },
    )
}

/// Closing a low descriptor keeps its slot in the table until the table goes, so `dup2`, `dup`,
/// `open`, and `open_new` back into it need no memory — even after another number is opened.
/// Closed low slots cost nothing at a fork (0 rooms / 0 pieces in the child) or an exec (0 extra
/// lock holds / 0 pieces), drop their `OpenFile` (`pool().live()`) immediately on close, and free
/// all table memory (`pieces()`) when the table goes. A high number does not keep its slot.
#[test]
fn a_closed_low_number_keeps_its_place() {
    alone(
        "descriptors::tests::a_closed_low_number_keeps_its_place",
        || {
            on_me(1, |_, at, me| {
                let high_limit = Limit(128);
                let high = fd(70);
                let before_table = pieces();
                {
                    let (files, mut all) = with_files(at, 3);
                    let new = null(at);
                    assert_eq!(files.dup_over(at, fd(0), high, high_limit, KEEPS), Ok(high));
                    // Drop our extra reference to file 1 so fd 1 and saved fd 10 are its only owners.
                    let saved = Numbers {
                        from: fd(10),
                        below: high_limit,
                    };
                    // Shell redirect pattern: save fd 1 at 10, close 1, open 11; 1 still keeps its place.
                    assert_eq!(files.dup(at, fd(1), saved, CLOSES), Ok(fd(10)));
                    // Closing a sole-owner low fd drops its OpenFile immediately (1 piece from
                    // pool().live()) while keeping its table slot (pieces() - pool().live() unchanged).
                    let table_pieces = || pieces() - pool().live() as u64;
                    let solo = null(at);
                    assert_eq!(files.open(at, solo, saved, KEEPS), Ok(fd(11)));
                    drain(at);
                    let live_before_close = pool().live();
                    let table_pieces_before = table_pieces();
                    assert_eq!(files.close(at, fd(11)), Ok(()));
                    drain(at);
                    assert_eq!(
                        pool().live(),
                        live_before_close - 1,
                        "OpenFile (pool().live()) goes immediately on close of a low number"
                    );
                    assert_eq!(
                        table_pieces(),
                        table_pieces_before,
                        "table slot (pieces() - pool().live()) stays on close of a low number"
                    );

                    assert_eq!(files.close(at, fd(1)), Ok(()));
                    // Closing a high number frees its table slot (pieces() - pool().live()) immediately.
                    let table_pieces_before_high = table_pieces();
                    assert_eq!(files.close(at, high), Ok(()));
                    drain(at);
                    assert_eq!(
                        table_pieces(),
                        table_pieces_before_high - 1,
                        "table slot (pieces() - pool().live()) goes immediately on close of a high number"
                    );
                    assert_eq!(files.get(at, fd(1)).err(), Some(Errno::EBADF));
                    assert_eq!(files.close(at, fd(1)), Err(Errno::EBADF));

                    with_rooms(at, 0, |at| {
                        // dup2/dup3 back into closed fd 1 needs no memory.
                        assert_eq!(
                            files.dup_over(at, fd(10), fd(1), high_limit, CLOSES),
                            Ok(fd(1)),
                            "dup_over into a closed low number needs no memory"
                        );
                        assert_eq!(files.closes_on_exec(at, fd(1)), Ok(CLOSES));
                        assert_eq!(files.close(at, fd(1)), Ok(()));
                        // dup back into closed fd 1 needs no memory.
                        assert_eq!(
                            files.dup(at, fd(10), from(0), KEEPS),
                            Ok(fd(1)),
                            "dup into a closed low number needs no memory"
                        );
                        assert_eq!(files.close(at, fd(1)), Ok(()));
                        // open back into closed fd 1 needs no memory.
                        assert_eq!(
                            files.open(at, new.clone(), from(0), KEEPS),
                            Ok(fd(1)),
                            "open into a closed low number needs no memory"
                        );
                        assert_eq!(files.close(at, fd(1)), Ok(()));
                        // open_new (reserve + fill) back into closed fd 1 needs no memory.
                        let opened = files.open_new(
                            at,
                            |at| at,
                            from(0),
                            |_, [got]| {
                                assert_eq!(got, fd(1));
                                Ok::<_, NoChange>([Descriptor {
                                    file: all[1].clone(),
                                    closes: KEEPS,
                                }])
                            },
                        );
                        assert_eq!(
                            opened,
                            Ok(()),
                            "open_new into a closed low number needs no memory"
                        );
                        // Reopening closed fd 11 (still < 64) also needs no memory.
                        assert_eq!(
                            files.dup(at, fd(2), saved, KEEPS),
                            Ok(fd(11)),
                            "reusing closed fd 11 needs no memory"
                        );
                        // A closed high number does not keep its slot and still needs memory.
                        assert_eq!(
                            files.dup_over(at, fd(0), high, high_limit, KEEPS),
                            Err(NoChange::Refused(Errno::ENOMEM)),
                            "a closed high number still needs memory"
                        );
                    });

                    // Open 3..40 and close all of them so the table holds 37 closed low slots beside
                    // the 3 open descriptors (0, 1, 2).
                    assert_eq!(files.close(at, fd(10)), Ok(()));
                    assert_eq!(files.close(at, fd(11)), Ok(()));
                    for n in 3..40 {
                        assert_eq!(
                            files.dup_over(at, fd(0), fd(n), high_limit, KEEPS),
                            Ok(fd(n))
                        );
                    }
                    for n in 3..40 {
                        assert_eq!(files.close(at, fd(n)), Ok(()));
                    }
                    drain(at);

                    // Fork cost: copying the table with 3 open + 37 closed low slots needs only the
                    // exact 5 rooms (1 Half + 1 Array + 3 open fds) and adds only 3 map pieces.
                    let pieces_before_fork = pieces();
                    let child = with_rooms(at, 5, |at| copied(at, me, &files));
                    let child = child.expect("closed low numbers cost nothing at a fork");
                    drain(at);
                    assert_eq!(
                        pieces() - pieces_before_fork,
                        3,
                        "forked child's table pieces (pieces()): only the 3 open descriptors"
                    );
                    assert_eq!(names(at, &child, &all), [(0, 0), (1, 1), (2, 2)]);

                    // Exec cost: `close_for_exec` takes 0 new pieces, walks only open descriptors
                    // (0 extra lock holds for closed low slots), and gives back all closed low
                    // places (including any newly closed close-on-exec low descriptor).
                    assert_eq!(
                        files.dup_over(at, fd(0), fd(10), high_limit, CLOSES),
                        Ok(fd(10))
                    );
                    let count_exec_holds = |at: &mut At<'_, Top>, table: &Files<Fake>| {
                        let mut holds = 0usize;
                        let before_exec = pieces();
                        Fake::during_if(
                            Place::Opens,
                            || {
                                holds += 1;
                                false
                            },
                            || close_for_exec(at, table),
                        );
                        assert!(
                            pieces() <= before_exec,
                            "close_for_exec takes no table pieces (pieces())"
                        );
                        holds
                    };
                    // `files` has 3 surviving fds (0, 1, 2), 1 close-on-exec fd (10), and 36 closed low slots;
                    // `child` holds 3 open descriptors (0, 1, 2) and 0 closed slots.
                    let parent_holds = count_exec_holds(at, &files);
                    drain(at);
                    assert_eq!(
                        table_pieces() - before_table,
                        6,
                        "close_for_exec gives back all closed low places (3 left in files + 3 in child)"
                    );
                    // Now `files` has only 0, 1, 2 (same as `child`); walking takes the exact same holds.
                    let child_holds = count_exec_holds(at, &child);
                    let parent_after_holds = count_exec_holds(at, &files);
                    assert_eq!(
                        parent_holds,
                        child_holds + 1,
                        "closed low numbers cost no extra lock holds at exec"
                    );
                    assert_eq!(
                        parent_after_holds, child_holds,
                        "after exec, lock holds match a fresh table"
                    );

                    // Dropping both tables frees every OpenFile (pool().live()) and every table slot
                    // (pieces()), including all 37 closed low slots.
                    drop(child.close_all(at));
                    drop(files.close_all(at));
                    all.clear();
                    drop(new);
                }
                drain(at);
                assert_eq!(
                    pool().live(),
                    0,
                    "all OpenFiles (pool().live()) go when the last process ends"
                );
                assert_eq!(
                    pieces(),
                    before_table,
                    "all table slots (pieces()), including closed low ones, go when the table goes"
                );
            })
        },
    )
}

/// Only `MOST_COPIES` (8) forks may copy a table at once. An extra fork waits in the gate
/// until one finishes or breaks off, so every mutation's spinlock hold stays well below
/// `STEPS_IN_ONE_HOLD`.
#[test]
fn concurrent_copies_are_bounded() {
    alone("descriptors::tests::concurrent_copies_are_bounded", || {
        let (shared, ready, waiting) = (
            LazyLock::new(Files::<Fake>::new),
            Barrier::new(),
            Barrier::new(),
        );
        on_me(2, |cpu, at, me| {
            let below = Limit(256);
            let numbers = Numbers { from: fd(0), below };
            if cpu == 0 {
                let first = null(at);
                assert_eq!(shared.open(at, first, numbers, KEEPS), Ok(fd(0)));
                for n in 1..70 {
                    assert_eq!(shared.dup(at, fd(0), numbers, KEEPS), Ok(fd(n)));
                }
                for break_off in [false, true] {
                    let mut copies = Vec::new();
                    for _ in 0..MOST_COPIES {
                        let mut c = start_copy(&shared, at, me).expect("memory");
                        assert!(c.goes_on(at).expect("memory").is_none());
                        copies.push(c);
                    }
                    if !break_off {
                        assert_eq!(shared.close(at, fd(1)), Ok(()));
                        short(at, "dup beside 8 active copies", |at| {
                            assert_eq!(shared.dup(at, fd(0), numbers, KEEPS), Ok(fd(1)));
                        });
                    }
                    come(&ready);
                    come(&waiting);
                    let mut first_copy = copies.remove(0);
                    if break_off {
                        first_copy.breaks_off(at);
                    } else {
                        while first_copy.goes_on(at).expect("memory").is_none() {}
                    }
                    drop(first_copy);
                    for mut c in copies {
                        while c.goes_on(at).expect("memory").is_none() {}
                    }
                    come(&waiting);
                }
                drop(shared.close_all(at));
                drain(at);
            } else {
                let mut slept_both = true;
                for _ in 0..2 {
                    come(&ready);
                    let mut slept = false;
                    let on_sleep = || {
                        slept = true;
                        come(&waiting);
                        true
                    };
                    let mut ninth = Fake::during_if(Place::Sleeps, on_sleep, || {
                        start_copy(&shared, at, me).expect("memory")
                    });
                    if !slept {
                        come(&waiting);
                    }
                    slept_both &= slept;
                    while ninth.goes_on(at).expect("memory").is_none() {}
                    drop(ninth);
                    come(&waiting);
                }
                drain(at);
                assert!(slept_both, "extra fork did not wait for a copy slot");
            }
        })
    })
}

/// A fork that runs out of memory before registering its copy, or breaks off in the middle
/// (directly or after `NoMemory` in `goes_on`), releases its copy slot so later forks never starve.
#[test]
fn failed_copy_releases_its_slot() {
    alone("descriptors::tests::failed_copy_releases_its_slot", || {
        on_me(1, |_, at, me| {
            let below = Limit(256);
            let numbers = Numbers { from: fd(0), below };
            let (files, _all) = with_files(at, 1);
            for n in 1..70 {
                assert_eq!(files.dup(at, fd(0), numbers, KEEPS), Ok(fd(n)));
            }
            // Out of memory before registering the copy in `Copying::new`.
            let oom = with_rooms(at, 0, |at| {
                Copying::new_with_until(&files, at, me, Until::default())
            });
            assert!(matches!(oom, Ok(Err(TakeError::NoMemory))));
            assert_eq!(
                files.copy_slots.with(at, |slots, _| slots.0),
                0,
                "slot leaked after NoMemory"
            );

            // Explicit `breaks_off` in the middle of a multi-hold copy (e.g. fatal signal in breathe).
            let mut broken = start_copy(&files, at, me).expect("memory");
            assert!(broken.goes_on(at).expect("memory").is_none());
            broken.breaks_off(at);
            drop(broken);
            assert_eq!(
                files.copy_slots.with(at, |slots, _| slots.0),
                0,
                "slot leaked after breaks_off"
            );

            // Out of memory during `goes_on`, which breaks off the copy internally.
            let mut fails = start_copy(&files, at, me).expect("memory");
            fails.missing = 1;
            with_rooms(at, 0, |at| assert!(fails.goes_on(at).is_err()));
            drop(fails);
            assert_eq!(
                files.copy_slots.with(at, |slots, _| slots.0),
                0,
                "slot leaked after breaks_off"
            );

            // All MOST_COPIES slots remain free and usable.
            let mut copies = Vec::new();
            for _ in 0..MOST_COPIES {
                let mut c = start_copy(&files, at, me).expect("memory");
                assert!(c.goes_on(at).expect("memory").is_none());
                copies.push(c);
            }
            for mut c in copies {
                while c.goes_on(at).expect("memory").is_none() {}
            }
            assert_eq!(files.copy_slots.with(at, |slots, _| slots.0), 0);
            drop(files.close_all(at));
            drain(at);
        })
    })
}

/// A fork waiting for a copy slot wakes up immediately when killed, without leaking a slot.
#[test]
fn copy_slot_waiter_hears_a_kill() {
    alone("descriptors::tests::copy_slot_waiter_hears_a_kill", || {
        let (shared, ready, waiting) = (
            LazyLock::new(Files::<Fake>::new),
            Barrier::new(),
            Barrier::new(),
        );
        on_me(2, |cpu, at, me| {
            let below = Limit(256);
            let numbers = Numbers { from: fd(0), below };
            if cpu == 0 {
                let first = null(at);
                assert_eq!(shared.open(at, first, numbers, KEEPS), Ok(fd(0)));
                for n in 1..70 {
                    assert_eq!(shared.dup(at, fd(0), numbers, KEEPS), Ok(fd(n)));
                }
                let mut copies = Vec::new();
                for _ in 0..MOST_COPIES {
                    let mut c = start_copy(&shared, at, me).expect("memory");
                    assert!(c.goes_on(at).expect("memory").is_none());
                    copies.push(c);
                }
                come(&ready);
                come(&waiting);
                Fake::kill(at, carrick_arch::CpuId(1));
                come(&waiting);
                for mut c in copies {
                    while c.goes_on(at).expect("memory").is_none() {}
                }
                assert_eq!(shared.copy_slots.with(at, |slots, _| slots.0), 0);
                drop(shared.close_all(at));
                drain(at);
            } else {
                come(&ready);
                let mut slept = false;
                let on_sleep = || {
                    slept = true;
                    come(&waiting);
                    true
                };
                let got = Fake::during_if(Place::Sleeps, on_sleep, || {
                    Copying::new_with_until(&shared, at, me, Until::default())
                });
                if !slept {
                    come(&waiting);
                }
                come(&waiting);
                drain(at);
                assert!(slept, "waiter never slept for a copy slot");
                assert!(
                    matches!(got, Err(Ended::Killed(_))),
                    "killed waiter should return Ended::Killed"
                );
            }
        })
    })
}
