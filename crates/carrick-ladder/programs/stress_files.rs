#![no_std]
#![no_main]

//! The stress for files: names, folders, writes, cuts and programs meet each other, on as many CPUs as there are.
//!
//! `stress_files SEED ROUNDS THREADS [WORD...]` plays like `stress`, which says what the numbers mean, what `counts` and `heard` do, and how
//! `F4/1/17` plays one round again. A word that begins with `/` is the folder that it works in. Without one it's the folder where it is.
//!
//! | | What meets in one round |
//! |---|---|
//! | `F1` | A list of a folder, and others that make, remove and rename names in it |
//! | `F2` | Two folders are moved into each other |
//! | `F3` | Several make the same name, then several remove it, and somebody opens it |
//! | `F4` | A file is replaced again and again, and others open and read it by its name |
//! | `F5` | A folder is removed, and somebody makes something in it |
//! | `F6` | Several write at the end of one file |
//! | `F7` | A file is cut, and others touch a mapping of it, read it or fork. Then it grows again |
//! | `F8` | Programs fill a tree, and others write a little and remove it again. Only for a tree with a small limit, and alone in it |
//! | `F9` | A program is replaced or opened for writing, and another process starts it |
//!
//! **Each scenario knows all that Linux may answer,** as in `stress`. After each round the group's folder is empty, and is removed. With the
//! word `alone`, nobody else uses the file system, and it has as much room after each round as before the first one.
//!
//! `disk` is for a folder on a disk of real Linux. There Linux 7.0 sometimes lets a mapping keep its page for good if somebody writes to it
//! beside the cut: later writes go in behind the file's end, and are no SIGBUS. The page is all zeros, and the file has its new length. Without
//! the word that is wrong, and carrick goes without it.
//!
//! `broken` leaves one record of `F6` out, so that a test sees that somebody hears of it.

use core::{
    ffi::CStr,
    sync::atomic::{AtomicU32, AtomicU64, Ordering::SeqCst},
};

mod shared;
mod shared_files;
mod shared_proc;
mod shared_rounds;
mod shared_signals;
use shared::*;
use shared_files::*;
use shared_rounds::*;
use shared_signals::{Action, EVERY_ONE, EXECVE, Info, O_CLOEXEC, Thread};

const MKDIRAT: u64 = number(258, 34);
const UNLINKAT: u64 = number(263, 35);
const RENAMEAT2: u64 = number(316, 276);
const FTRUNCATE: u64 = number(77, 46);
const FCHDIR: u64 = number(81, 50);
const STATFS: u64 = number(137, 43);
const AT_REMOVEDIR: u64 = 0x200;
const O_APPEND: u64 = 0o2000;
/// `O_CREAT`, and it has to be new.
const IS_NEW: u64 = O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC;

const ENOENT: i64 = -2;
const EEXIST: i64 = -17;
const EINVAL: i64 = -22;
const ETXTBSY: i64 = -26;
const ENOSPC: i64 = -28;
const ENOTEMPTY: i64 = -39;

const P: u64 = PAGE as u64;

static ALL: [Scenario; 9] = [
    Scenario {
        name: b"F1",
        threads: 2,
        kinds: &[
            |chance| in_a_folder(|| f1::list_beside_changes(chance, false)),
            |chance| in_a_folder(|| f1::list_beside_changes(chance, true)),
        ],
        results: &[
            b"a list shows a name that goes",
            b"a list doesn't show a name that goes",
            b"a list shows a new name",
            b"a list doesn't show a new name",
            b"a list shows a renamed file by its old name",
            b"a list shows a renamed file by its new name",
            b"a list shows a renamed file by both names",
            b"a list shows a renamed file by neither name",
        ],
    },
    Scenario {
        name: b"F2",
        threads: 2,
        kinds: &[
            |chance| in_a_folder(|| f2::into_each_other(chance, false)),
            |chance| in_a_folder(|| f2::into_each_other(chance, true)),
        ],
        results: &[
            b"the first folder is in the second one",
            b"the second folder is in the first one",
            b"the new place of the other one is gone",
            b"the other one would go into itself",
        ],
    },
    Scenario {
        name: b"F3",
        threads: 3,
        kinds: &[|chance| in_a_folder(|| f3::one_name(chance))],
        results: &[
            b"a file is opened before its name has gone",
            b"a file's name has gone before it's opened",
        ],
    },
    Scenario {
        name: b"F4",
        threads: 3,
        kinds: &[|chance| in_a_folder(|| f4::replaced(chance))],
        results: &[
            b"a file is replaced while somebody reads it",
            b"a file is read, and nobody has replaced it meanwhile",
        ],
    },
    Scenario {
        name: b"F5",
        threads: 2,
        kinds: &f5::KINDS,
        results: &[
            b"a folder goes before somebody makes a name in it",
            b"a folder stays, because somebody has made a name in it",
        ],
    },
    Scenario {
        name: b"F6",
        threads: 3,
        kinds: &[
            |chance| in_a_folder(|| f6::at_the_end(chance, f6::Writers::OfTheirOwn)),
            |chance| in_a_folder(|| f6::at_the_end(chance, f6::Writers::Inherited)),
            |chance| in_a_folder(|| f6::at_the_end(chance, f6::Writers::Threads)),
        ],
        results: &[
            b"records of several writers alternate",
            b"each writer's records are together",
        ],
    },
    Scenario {
        name: b"F7",
        threads: 3,
        kinds: &f7::KINDS,
        results: &[
            b"a touch finds the old bytes, and the cut comes later",
            b"a touch finds nothing before the cut has returned",
            b"a touch comes after the cut",
            b"a read beside the cut finds a zero",
            b"on a disk, a write still goes in behind the cut",
        ],
    },
    Scenario {
        name: b"F8",
        threads: 3,
        kinds: &[|chance| in_a_folder(|| f8::full(chance))],
        results: &[
            b"a small file is written beside a full tree",
            b"there is no room for a small file",
        ],
    },
    Scenario {
        name: b"F9",
        threads: 2,
        kinds: &[
            |chance| in_a_folder(|| f9::replaced(chance)),
            |_| in_a_folder(f9::open_or_running),
            |chance| in_a_folder(|| f9::open_or_started(chance)),
        ],
        results: &[
            b"a program starts as it's being replaced",
            b"a program starts, and it's the latest one",
            b"a program starts, so nobody opens it for writing",
            b"a program is open for writing, so nobody starts it",
        ],
    },
];

/// Where it works, if the command line says so.
static FOLDER: AtomicU64 = AtomicU64::new(0);
/// Where this program is.
static PATH: AtomicU64 = AtomicU64::new(0);
/// 1 if a record is to be left out: `broken`.
static IS_BROKEN: AtomicU32 = AtomicU32::new(0);
/// 1 if a write may still go in behind a cut: `disk`.
static IS_A_DISK: AtomicU32 = AtomicU32::new(0);
/// 1 if nobody else uses the file system: `alone`.
static IS_ALONE: AtomicU32 = AtomicU32::new(0);

/// A short name: a letter and a number.
#[derive(Clone, Copy)]
struct Name([u8; 24]);
impl Name {
    fn of(letter: u8, number: u64) -> Name {
        let mut name = [0; 24];
        name[0] = letter;
        let mut digits = [0; 20];
        let digits = decimal(number, &mut digits);
        name[1..][..digits.len()].copy_from_slice(digits);
        Name(name)
    }
    fn path(&self) -> &CStr {
        CStr::from_bytes_until_nul(&self.0).unwrap_or(c"")
    }
    /// The letter and the number, if it's such a name.
    fn read(name: &[u8]) -> Option<(u8, usize)> {
        let (letter, digits) = name.split_first()?;
        let number = digits.iter().try_fold(0usize, |all, digit| {
            let is_digit = digit.is_ascii_digit();
            is_digit.then(|| all * 10 + usize::from(digit - b'0'))
        })?;
        (!digits.is_empty()).then_some((*letter, number))
    }
}

/// It has to go well. If it doesn't, this says where that was.
fn well(answer: i64, what: &[u8]) -> u64 {
    is_right(answer >= 0, what, answer);
    answer as u64
}
fn says(answer: i64, should: i64, what: &[u8]) {
    is_right(answer == should, what, answer)
}
fn on(n: u64, folder: u64, path: &CStr, with: u64) -> i64 {
    at_once(|| call(n, [folder, path.as_ptr() as u64, with]))
}
fn remove(path: &CStr) -> i64 {
    on(UNLINKAT, AT_FDCWD, path, 0)
}
fn remove_folder(path: &CStr) -> i64 {
    on(UNLINKAT, AT_FDCWD, path, AT_REMOVEDIR)
}
fn make_folder(folder: u64, path: &CStr) -> i64 {
    on(MKDIRAT, folder, path, 0o755)
}
fn rename(from: &CStr, folder: u64, to: &CStr) -> i64 {
    let (from, to) = (from.as_ptr() as u64, to.as_ptr() as u64);
    at_once(|| call(RENAMEAT2, [AT_FDCWD, from, folder, to, 0]))
}
fn close(file: u64) {
    says(at_once(|| call(CLOSE, [file])), 0, b"a close says ");
}
fn new_file(path: &CStr) -> u64 {
    well(open(path, IS_NEW), b"a new file says ")
}
fn open_folder(path: &CStr) -> u64 {
    well(
        open(path, O_DIRECTORY | O_CLOEXEC),
        b"to open a folder says ",
    )
}
fn length(file: u64) -> u64 {
    match Stat::opened(file) {
        Ok(stat) => stat.size as u64,
        Err(why) => wrong(b"fstat says ", why),
    }
}
/// All of it, in one call.
fn writes(file: u64, words: &[u64]) {
    let len = size_of_val(words);
    let answer = call(WRITE, [file, words.as_ptr() as u64, len as u64]);
    says(answer, len as i64, b"a write says ")
}
/// What is there, up to this much. Fewer bytes only where the file ends.
fn reads(file: u64, from: u64, words: &mut [u64]) -> u64 {
    let len = size_of_val(words) as u64;
    let answer = call(PREAD64, [file, words.as_mut_ptr() as u64, len, from]);
    well(answer, b"a pread says ")
}

/// Each round has a folder of its own, where its processes are. It has to be empty afterwards.
fn in_a_folder(plays: impl FnOnce()) {
    let scenario = ALL[SCENARIO.load(SeqCst) as usize].name[1];
    let name = Name::of(scenario, GROUP.load(SeqCst));
    let above = open_folder(c".");
    says(
        make_folder(AT_FDCWD, name.path()),
        0,
        b"to make a folder for the round says ",
    );
    must(call(CHDIR, [name.path().as_ptr() as u64]));
    plays();
    must(call(FCHDIR, [above]));
    close(above);
    says(
        remove_folder(name.path()),
        0,
        b"to remove the round's folder says ",
    );
}

/// statfs(2). Blocks and files, all that there may be and those that are free.
#[repr(C)]
struct Room {
    kind: u64,
    block: u64,
    blocks: u64,
    free: u64,
    for_programs: u64,
    files: u64,
    files_free: u64,
    _rest: [u64; 9],
}
impl Room {
    fn now() -> Room {
        // SAFETY: any bytes are numbers.
        let mut room = unsafe { core::mem::zeroed::<Room>() };
        must(call(STATFS, [c".".as_ptr() as u64, &raw mut room as u64]));
        room
    }
}
/// What was free before the first round: blocks and files.
static FREE: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
/// The referee asks this before the first round and after each one, when nobody else is at work.
fn at_rest(is_first: bool) {
    if IS_ALONE.load(SeqCst) == 0 {
        return;
    }
    let now = Room::now();
    for (was, now) in FREE.iter().zip([now.free, now.files_free]) {
        if is_first {
            was.store(now, SeqCst)
        }
        let lost = was.load(SeqCst) as i64 - now as i64;
        if lost != 0 {
            // It may have been any of the groups, so this names none.
            Line::new()
                .words(b"seed ")
                .number(SEED.load(SeqCst) as i64)
                .words(b", after round ")
                .number(ROUND.load(SeqCst) as i64)
                .words(b": so many blocks or files haven't come back: ")
                .number(lost)
                .write();
            exit(1)
        }
    }
}

mod f1 {
    use super::*;

    /// Those that stay, and those of each kind that change.
    const STAY: usize = 40;
    const CHANGE: usize = 8;
    /// Their letters: one that stays, one that goes, a new one, and one that is renamed from one to the other.
    const LETTERS: [u8; 5] = *b"sgnrm";

    /// How often a list has shown each name.
    struct Shown([[u8; STAY]; 5]);
    impl Shown {
        /// How many names there are with this letter, before and after.
        fn names(which: usize) -> usize {
            if which == 0 { STAY } else { CHANGE }
        }
        /// It reads the list from here to its end. After the first part it does this.
        fn read(folder: u64, mut after_the_first: impl FnMut()) -> Shown {
            let mut shown = Shown([[0; STAY]; 5]);
            let mut is_first = true;
            loop {
                // Small, so that a list takes several calls.
                let mut entries = [0u64; 32];
                let args = [folder, entries.as_mut_ptr() as u64, 256];
                let len = well(call(GETDENTS64, args), b"getdents64 says ") as usize;
                if len == 0 {
                    return shown;
                }
                // SAFETY: all of them are numbers, and it's that long.
                let bytes = unsafe { &*entries.as_ptr().cast::<[u8; 256]>() };
                let mut at = 0;
                while at < len {
                    // getdents64(2): its length is 16 bytes behind its begin, and its name 19.
                    let its = usize::from(bytes[at + 16]) | usize::from(bytes[at + 17]) << 8;
                    let name = &bytes[at + 19..at + its];
                    let end = name.iter().position(|byte| *byte == 0);
                    shown.counts(&name[..end.unwrap_or(name.len())]);
                    at += its
                }
                if is_first {
                    after_the_first();
                    is_first = false
                }
            }
        }
        fn counts(&mut self, name: &[u8]) {
            if name == b"." || name == b".." {
                return;
            }
            let is_one = Name::read(name).and_then(|(letter, number)| {
                let which = LETTERS.iter().position(|its| *its == letter)?;
                (number < Shown::names(which)).then_some((which, number))
            });
            let Some((which, number)) = is_one else {
                wrong(
                    b"a list shows a name that never was, with this length: ",
                    name.len() as i64,
                )
            };
            self.0[which][number] += 1
        }
        /// Each name with this letter is there at least and at most so often.
        fn has(&self, which: usize, least: u8, most: u8) {
            for its in &self.0[which][..Shown::names(which)] {
                let line = [
                    &b"a name that stays is there so often: "[..],
                    b"a name that goes is there so often: ",
                    b"a new name is there so often: ",
                    b"an old name is there so often: ",
                    b"a name that a file gets is there so often: ",
                ];
                is_right((least..=most).contains(its), line[which], (*its).into())
            }
        }
    }

    /// Each name is made, removed or renamed once. So none of them may come twice. `is_made` changes them all after the list has begun and
    /// before it ends.
    pub fn list_beside_changes(chance: &mut Chance, is_made: bool) {
        for (which, letter) in LETTERS.into_iter().enumerate() {
            // Neither the new ones nor the new names.
            if [0, 1, 3].contains(&which) {
                for number in 0..Shown::names(which) {
                    close(new_file(Name::of(letter, number as u64).path()))
                }
            }
        }
        let pauses = [chance.pause(), chance.pause(), chance.pause()];
        let lists = child(|| {
            let folder = open_folder(c".");
            table().line(0, 2);
            pauses[0].wait();
            let shown = Shown::read(folder, || {
                if is_made {
                    table().line(1, 2);
                    table().line(2, 2)
                }
            });
            shown.has(0, 1, 1);
            (1..5).for_each(|which| shown.has(which, 0, 1));
            for number in 0..CHANGE {
                let [_, goes, comes, old, new] = shown.0.map(|its| its[number] == 1);
                result(usize::from(!goes));
                result(2 + usize::from(!comes));
                result(match (old, new) {
                    (true, false) => 4,
                    (false, true) => 5,
                    (true, true) => 6,
                    (false, false) => 7,
                })
            }
        });
        let changes = child(|| {
            table().line(0, 2);
            if is_made {
                table().line(1, 2)
            }
            pauses[1].wait();
            for number in 0..CHANGE as u64 {
                let [_, goes, comes, old, new] = LETTERS.map(|letter| Name::of(letter, number));
                says(remove(goes.path()), 0, b"to remove a name says ");
                close(new_file(comes.path()));
                let renamed = rename(old.path(), AT_FDCWD, new.path());
                says(renamed, 0, b"a rename says ");
                if !is_made {
                    pauses[2].wait()
                }
            }
            if is_made {
                table().line(2, 2)
            }
        });
        ends_with(lists, code(0), b"whoever lists: ");
        ends_with(changes, code(0), b"whoever changes names: ");
        // Now nobody is at it, and a list shows just what is there.
        let folder = open_folder(c".");
        let shown = Shown::read(folder, || {});
        close(folder);
        for (which, letter) in LETTERS.into_iter().enumerate() {
            let is_there = u8::from([0, 2, 4].contains(&which));
            shown.has(which, is_there, is_there);
            if is_there == 1 {
                for number in 0..Shown::names(which) {
                    let name = Name::of(letter, number as u64);
                    says(remove(name.path()), 0, b"to remove a name says ")
                }
            }
        }
    }
}

mod f2 {
    use super::*;

    /// `a` goes into `b`, and `b` into `a`. Whoever comes first does it. Then the other one's folder isn't where it was, or it would go into
    /// itself.
    pub fn into_each_other(chance: &mut Chance, by_open_folder: bool) {
        let names = [c"a", c"b"];
        for name in names {
            says(make_folder(AT_FDCWD, name), 0, b"to make a folder says ")
        }
        let open = names.map(open_folder);
        let number = |folder: u64| match Stat::opened(folder) {
            Ok(stat) => stat.inode,
            Err(why) => wrong(b"fstat of a folder says ", why),
        };
        let pauses = [chance.pause(), chance.pause()];
        let moves = [0, 1].map(|me: usize| {
            child(|| {
                table().line(0, 2);
                pauses[me].wait();
                let other = 1 - me;
                let answer = if by_open_folder {
                    rename(names[me], open[other], c"in")
                } else {
                    rename(names[me], AT_FDCWD, [c"b/in", c"a/in"][me])
                };
                if answer == 0 {
                    table().seen[me].store(1, SeqCst);
                    result(me)
                } else {
                    // By name, its new place may be gone. Or it has been found before, and is in the folder by now that should go there.
                    let is_gone = answer == ENOENT && !by_open_folder;
                    let is_right_so = is_gone || answer == EINVAL;
                    is_right(is_right_so, b"a folder that goes into itself says ", answer);
                    result(if is_gone { 2 } else { 3 })
                }
            })
        });
        for moves in moves {
            ends_with(moves, code(0), b"whoever moves a folder: ")
        }
        let went = [0, 1].map(|me: usize| table().seen[me].load(SeqCst));
        let count = went[0] + went[1];
        is_right(count == 1, b"so many folders have moved: ", count as i64);
        let (inner, outer) = if went[0] == 1 { (0, 1) } else { (1, 0) };
        // Both can be reached from above, and from the inner one the way leads back up.
        let inside = [c"b/in", c"a/in"][inner];
        let way = open_folder(inside);
        is_right(
            number(way) == number(open[inner]),
            b"another folder is there: ",
            number(way) as i64,
        );
        close(way);
        let up = well(
            open_from(open[inner], c"..", O_DIRECTORY | O_CLOEXEC),
            b"the way up says ",
        );
        is_right(
            number(up) == number(open[outer]),
            b"up there is another folder: ",
            number(up) as i64,
        );
        close(up);
        open.into_iter().for_each(close);
        says(
            remove_folder(names[outer]),
            ENOTEMPTY,
            b"to remove the outer folder first says ",
        );
        says(
            remove_folder(inside),
            0,
            b"to remove the inner folder says ",
        );
        says(
            remove_folder(names[outer]),
            0,
            b"to remove the outer folder says ",
        )
    }
}

mod f3 {
    use super::*;

    const ALL_OF_THEM: usize = 3;
    /// More than two pages.
    const WORDS: usize = 1100;

    /// All make one name, and one of them gets it. Then one opens it as the others remove it, and one of those does.
    pub fn one_name(chance: &mut Chance) {
        let opens = chance.below(ALL_OF_THEM as u64) as usize;
        let pauses = [(); ALL_OF_THEM * 2].map(|()| chance.pause());
        let word = chance.next();
        let everybody = [0, 1, 2].map(|me: usize| {
            child(|| {
                let all = ALL_OF_THEM as u64;
                table().line(0, all);
                pauses[me].wait();
                match open(c"one", IS_NEW) {
                    EEXIST => {}
                    file => {
                        let file = well(file, b"to make a name says ");
                        table().seen[0].fetch_add(1, SeqCst);
                        writes(file, &[word; WORDS]);
                        close(file)
                    }
                }
                table().line(1, all);
                pauses[ALL_OF_THEM + me].wait();
                if me == opens {
                    match open(c"one", O_CLOEXEC) {
                        ENOENT => result(1),
                        file => {
                            let file = well(file, b"to open a name says ");
                            table().line(2, all);
                            // It has no name any more, and is still all there.
                            let mut there = [0u64; WORDS + 1];
                            let len = reads(file, 0, &mut there);
                            let is_whole = there[..WORDS] == [word; WORDS];
                            is_right(
                                is_whole && len == WORDS as u64 * 8,
                                b"of a file without a name, so much is there: ",
                                len as i64,
                            );
                            return result(0);
                        }
                    }
                } else {
                    match remove(c"one") {
                        ENOENT => {}
                        answer => {
                            says(answer, 0, b"to remove a name says ");
                            table().seen[1].fetch_add(1, SeqCst);
                        }
                    }
                }
                table().line(2, all)
            })
        });
        for one in everybody {
            ends_with(one, code(0), b"whoever is at one name: ")
        }
        for (seen, what) in [
            (0, &b"so many have made one name: "[..]),
            (1, b"so many have removed one name: "),
        ] {
            let count = table().seen[seen].load(SeqCst);
            is_right(count == 1, what, count as i64)
        }
    }
}

mod f4 {
    use super::*;

    const VERSIONS: u64 = 8;
    /// More than two pages.
    const WORDS: usize = 1250;
    /// In the table: the version that somebody is about to put there, the one that is there for sure, and whether it was the last one.
    const BEGUN: usize = 0;
    const THERE: usize = 1;

    fn has_version(path: &CStr, version: u64) {
        let file = new_file(path);
        writes(file, &[version; WORDS]);
        close(file)
    }
    pub fn replaced(chance: &mut Chance) {
        has_version(c"it", 0);
        let pauses = [chance.pause(), chance.pause()];
        let replaces = child(|| {
            table().line(0, 3);
            for version in 1..=VERSIONS {
                has_version(c"new", version);
                table().seen[BEGUN].store(version, SeqCst);
                says(rename(c"new", AT_FDCWD, c"it"), 0, b"a rename says ");
                table().seen[THERE].store(version, SeqCst);
                pauses[0].wait()
            }
        });
        let everybody = [0, 1].map(|_| {
            child(|| {
                table().line(0, 3);
                loop {
                    let least = table().seen[THERE].load(SeqCst);
                    let file = well(
                        open(c"it", O_CLOEXEC),
                        b"to open a file that is always there says ",
                    );
                    let most = table().seen[BEGUN].load(SeqCst);
                    let mut there = [0u64; WORDS];
                    let (first, rest) = there.split_at_mut(WORDS / 2);
                    let mut len = reads(file, 0, first);
                    pauses[1].wait();
                    len += reads(file, first.len() as u64 * 8, rest);
                    close(file);
                    is_right(
                        len == WORDS as u64 * 8,
                        b"so much of a version is there: ",
                        len as i64,
                    );
                    let its = there[0];
                    is_right(there == [its; WORDS], b"two versions in one file: ", 2);
                    is_right(
                        (least..=most).contains(&its),
                        b"a version that isn't there any more, or not yet: ",
                        its as i64 - least as i64,
                    );
                    let now = table().seen[THERE].load(SeqCst);
                    result(usize::from(now == its));
                    if least == VERSIONS {
                        break;
                    }
                }
            })
        });
        ends_with(replaces, code(0), b"whoever replaces a file: ");
        for one in everybody {
            ends_with(one, code(0), b"whoever reads a file: ")
        }
        says(remove(c"it"), 0, b"to remove a name says ")
    }
}

mod f5 {
    use super::*;

    /// What comes into the folder.
    #[derive(Clone, Copy)]
    enum New {
        File,
        Folder,
        /// It was elsewhere before.
        Moved,
    }
    pub const KINDS: [fn(&mut Chance); 6] = [
        |chance| in_a_folder(|| removed(chance, New::File, false)),
        |chance| in_a_folder(|| removed(chance, New::File, true)),
        |chance| in_a_folder(|| removed(chance, New::Folder, false)),
        |chance| in_a_folder(|| removed(chance, New::Folder, true)),
        |chance| in_a_folder(|| removed(chance, New::Moved, false)),
        |chance| in_a_folder(|| removed(chance, New::Moved, true)),
    ];
    fn removed(chance: &mut Chance, what: New, by_open_folder: bool) {
        says(make_folder(AT_FDCWD, c"d"), 0, b"to make a folder says ");
        let folder = open_folder(c"d");
        if let New::Moved = what {
            close(new_file(c"x"))
        }
        let pauses = [chance.pause(), chance.pause()];
        let removes = child(|| {
            table().line(0, 2);
            pauses[0].wait();
            match remove_folder(c"d") {
                0 => table().seen[0].store(1, SeqCst),
                answer => says(
                    answer,
                    ENOTEMPTY,
                    b"to remove a folder that isn't empty says ",
                ),
            }
        });
        let makes = child(|| {
            table().line(0, 2);
            pauses[1].wait();
            let (at, path) = match by_open_folder {
                true => (folder, c"x"),
                false => (AT_FDCWD, c"d/x"),
            };
            let answer = match what {
                New::File => opens(open_from(at, path, IS_NEW)).min(0),
                New::Folder => make_folder(at, path),
                New::Moved => rename(c"x", at, path),
            };
            match answer {
                0 => table().seen[1].store(1, SeqCst),
                _ => says(answer, ENOENT, b"a name in a folder that has gone says "),
            }
        });
        ends_with(removes, code(0), b"whoever removes a folder: ");
        ends_with(makes, code(0), b"whoever makes a name in it: ");
        close(folder);
        let [removed, made] = [0, 1].map(|who: usize| table().seen[who].load(SeqCst));
        is_right(
            removed + made == 1,
            b"a folder is removed, and a name made in it. So many went well: ",
            (removed + made) as i64,
        );
        result(made as usize);
        if made == 1 {
            let gone = match what {
                New::Folder => remove_folder(c"d/x"),
                _ => remove(c"d/x"),
            };
            says(gone, 0, b"to remove the new name says ");
            says(
                remove_folder(c"d"),
                0,
                b"to remove a folder that is empty again says ",
            )
        } else if let New::Moved = what {
            says(
                remove(c"x"),
                0,
                b"a name that hasn't moved isn't there, but ",
            )
        }
    }
}

mod f6 {
    use super::*;

    #[derive(Clone, Copy, PartialEq, Eq)]
    pub enum Writers {
        /// Processes, and each has opened the file itself, to write at its end.
        OfTheirOwn,
        /// Processes that have one place in the file together, and it doesn't say that they write at the end.
        Inherited,
        /// Threads with one descriptor.
        Threads,
    }
    const WRITERS: u64 = 3;
    const RECORDS: u64 = 12;
    /// More than a page, so that half a record would show.
    const WORDS: usize = 625;

    /// Each word of a record says whose it is, and which one.
    fn record(writer: u64, number: u64) -> u64 {
        (writer + 1) << 32 | (number + 1)
    }
    fn writes_all(file: u64, writer: u64) {
        for number in 0..RECORDS {
            let is_left_out = IS_BROKEN.load(SeqCst) == 1 && (writer, number) == (1, RECORDS - 1);
            if !is_left_out {
                writes(file, &[record(writer, number); WORDS])
            }
        }
    }
    /// The descriptor and the writer's number.
    extern "C" fn thread(both: u64) {
        table().line(0, WRITERS);
        writes_all(both >> 32, both & 0xffff_ffff)
    }
    pub fn at_the_end(chance: &mut Chance, writers: Writers) {
        let its_end = if writers == Writers::Inherited {
            0
        } else {
            O_APPEND
        };
        let file = well(open(c"it", IS_NEW | its_end), b"a new file says ");
        if writers == Writers::Threads {
            let all = child(|| {
                let others = [1, 2].map(|writer| Thread::new(thread, file << 32 | writer));
                thread(file << 32);
                others.into_iter().for_each(Thread::join)
            });
            ends_with(all, code(0), b"whose threads write at the end: ")
        } else {
            let pauses = [(); WRITERS as usize].map(|()| chance.pause());
            let all = [0, 1, 2].map(|writer: u64| {
                child(|| {
                    let its = match writers {
                        Writers::OfTheirOwn => well(
                            open(c"it", O_WRONLY | O_APPEND | O_CLOEXEC),
                            b"to open a file says ",
                        ),
                        _ => file,
                    };
                    table().line(0, WRITERS);
                    pauses[writer as usize].wait();
                    writes_all(its, writer)
                })
            });
            for writer in all {
                ends_with(writer, code(0), b"whoever writes at the end: ")
            }
        }
        let len = length(file);
        let record_len = WORDS as u64 * 8;
        is_right(
            len == WRITERS * RECORDS * record_len,
            b"so much is missing at the end: ",
            (WRITERS * RECORDS * record_len) as i64 - len as i64,
        );
        // Each record once and whole, and those of one writer in their order.
        let (mut next, mut turns, mut last) = ([0u64; WRITERS as usize], 0, WRITERS);
        for at in 0..WRITERS * RECORDS {
            let mut words = [0u64; WORDS];
            let has = reads(file, at * record_len, &mut words);
            says(has as i64, record_len as i64, b"a pread of a record says ");
            let writer = (words[0] >> 32).wrapping_sub(1);
            is_right(writer < WRITERS, b"a record of nobody: ", words[0] as i64);
            let should = record(writer, next[writer as usize]);
            is_right(
                words == [should; WORDS],
                b"a record isn't whole, or not the next one: ",
                at as i64,
            );
            next[writer as usize] += 1;
            turns += u64::from(writer != last);
            last = writer
        }
        result(usize::from(turns == WRITERS));
        close(file);
        says(remove(c"it"), 0, b"to remove a name says ")
    }
}

mod f7 {
    use super::*;

    const SIGBUS: u64 = 7;
    const READ_WRITE: u64 = 3;
    const SHARED: u64 = 1;
    const PRIVATE: u64 = 2;
    const PAGES: u64 = 4;
    /// The file ends there after the cut. The page that everybody looks at is behind that.
    const CUT: u64 = P + 100;
    const PAGE_BEHIND: u64 = 2 * P;
    const OLD_BYTE: u8 = 0x5a;
    const OWN_BYTE: u8 = 0x6b;
    /// In the table: 1 once the cut has returned.
    const IS_CUT: usize = 0;

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Looks {
        /// It reads in a mapping that all have together.
        Shared,
        /// It writes there.
        Writes,
        /// It reads in a mapping of its own.
        Private,
        /// It has a copy of the page for itself.
        Copied,
        /// It asks the file.
        Reads,
        /// The first or the third one, and it forks at that moment. Its child looks as well.
        Forks,
        ForksCopied,
    }
    pub const KINDS: [fn(&mut Chance); 7] = [
        |chance| in_a_folder(|| cut(chance, Looks::Shared)),
        |chance| in_a_folder(|| cut(chance, Looks::Writes)),
        |chance| in_a_folder(|| cut(chance, Looks::Private)),
        |chance| in_a_folder(|| cut(chance, Looks::Copied)),
        |chance| in_a_folder(|| cut(chance, Looks::Reads)),
        |chance| in_a_folder(|| cut(chance, Looks::Forks)),
        |chance| in_a_folder(|| cut(chance, Looks::ForksCopied)),
    ];

    /// How many times nothing was there.
    static MISSED: AtomicU64 = AtomicU64::new(0);
    /// sigreturn(2): where the program goes on, in words of eight bytes from the begin of `ucontext_t`.
    const PROGRAM_COUNTER: usize = number(21, 55) as usize;
    /// The program goes on behind the touch.
    extern "C" fn misses(_: i32, _: &Info, context: *mut u64) {
        MISSED.fetch_add(1, SeqCst);
        // SAFETY: the kernel has put a whole context there, and nobody else uses it now. Both touches are this long.
        unsafe { *context.add(PROGRAM_COUNTER) += number(2, 4) }
    }
    /// The byte there, or `None` if that is a SIGBUS.
    fn look(at: u64) -> Option<u8> {
        let before = MISSED.load(SeqCst);
        let byte: u64;
        // SAFETY: a page of a mapping of ours. If nothing is there, `misses` goes on behind it.
        unsafe {
            #[cfg(target_arch = "x86_64")]
            core::arch::asm!("mov cl, [rax]", in("rax") at, inout("rcx") 0u64 => byte);
            #[cfg(target_arch = "aarch64")]
            core::arch::asm!("ldrb w9, [x8]", in("x8") at, inout("x9") 0u64 => byte);
        }
        (MISSED.load(SeqCst) == before).then_some(byte as u8)
    }
    /// Whether it could be written.
    fn put(at: u64, byte: u8) -> bool {
        let before = MISSED.load(SeqCst);
        // SAFETY: as in `look`.
        unsafe {
            #[cfg(target_arch = "x86_64")]
            core::arch::asm!("mov [rax], cl", in("rax") at, in("rcx") u64::from(byte));
            #[cfg(target_arch = "aarch64")]
            core::arch::asm!("strb w9, [x8]", in("x8") at, in("x9") u64::from(byte));
        }
        MISSED.load(SeqCst) == before
    }

    impl Looks {
        fn is_copied(self) -> bool {
            matches!(self, Looks::Copied | Looks::ForksCopied)
        }
        fn forks(self) -> bool {
            matches!(self, Looks::Forks | Looks::ForksCopied)
        }
        /// What is in the page behind the cut, at some place in it. `None` if the file ends before it.
        fn finds(self, file: u64, at: u64, place: u64) -> Option<u8> {
            match self {
                Looks::Reads => {
                    let mut byte = 0u8;
                    let from = PAGE_BEHIND + place;
                    let args = [file, &raw mut byte as u64, 1, from];
                    (well(call(PREAD64, args), b"a pread says ") == 1).then_some(byte)
                }
                Looks::Writes => put(at + PAGE_BEHIND + place, OLD_BYTE).then_some(OLD_BYTE),
                _ => look(at + PAGE_BEHIND + place),
            }
        }
        fn old(self) -> u8 {
            if self.is_copied() { OWN_BYTE } else { OLD_BYTE }
        }
        /// Until the cut has returned, and once after that.
        fn looks(self, file: u64, at: u64, place: u64) {
            loop {
                // First this. So if it says so, the cut comes before the look.
                let is_cut = table().seen[IS_CUT].load(SeqCst) == 1;
                let found = self.finds(file, at, place);
                match found {
                    None => result(if is_cut { 2 } else { 1 }),
                    // A read may have asked for the length before the cut, and for the page after it. In a tree in memory there is none then.
                    Some(0) if !is_cut && self == Looks::Reads => result(3),
                    Some(byte) if !is_cut => {
                        is_right(
                            byte == self.old(),
                            b"before the cut has returned there is ",
                            byte.into(),
                        );
                        result(0)
                    }
                    Some(_) if self == Looks::Writes && IS_A_DISK.load(SeqCst) == 1 => {
                        // The page is there still. But what was in it isn't, but for this very write.
                        for other in (0..P).filter(|other| *other != place) {
                            let byte = look(at + PAGE_BEHIND + other).unwrap_or(0);
                            is_right(
                                byte == 0,
                                b"behind the cut there is still an old byte, ",
                                byte.into(),
                            )
                        }
                        result(4)
                    }
                    Some(byte) => wrong(b"behind the cut there is still ", byte.into()),
                }
                if is_cut {
                    break;
                }
            }
        }
    }

    fn cut(chance: &mut Chance, how: Looks) {
        let file = new_file(c"it");
        const WORD: u64 = u64::from_ne_bytes([OLD_BYTE; 8]);
        writes(file, &[WORD; (PAGES * P / 8) as usize]);
        let place = chance.below(P);
        let pauses = [chance.pause(), chance.pause()];
        let all = if how.forks() { 3 } else { 2 };
        let cuts = child(|| {
            table().line(0, 2);
            pauses[0].wait();
            let answer = at_once(|| call(FTRUNCATE, [file, CUT]));
            says(answer, 0, b"a cut says ");
            table().seen[IS_CUT].store(1, SeqCst);
            // Whoever looks has seen that nothing is there.
            table().line(1, all);
            let answer = at_once(|| call(FTRUNCATE, [file, PAGES * P]));
            says(answer, 0, b"to let a file grow says ");
            table().line(2, all)
        });
        let touches = child(|| {
            Action {
                handler: misses as *const () as u64,
                mask: EVERY_ONE,
                ..Action::heard(0)
            }
            .set(SIGBUS);
            let kind = match how {
                Looks::Shared | Looks::Writes | Looks::Forks | Looks::Reads => SHARED,
                _ => PRIVATE,
            };
            let args = [0, PAGES * P, READ_WRITE, kind, file, 0];
            let at = must(call(MMAP, args));
            if how.is_copied() {
                (0..P).for_each(|place| {
                    let is_there = put(at + PAGE_BEHIND + place, OWN_BYTE);
                    is_right(is_there, b"a page before the cut isn't there: ", 0)
                })
            }
            let looks = || {
                how.looks(file, at, place);
                table().line(1, all);
                table().line(2, all);
                // The file is as long as before, and nothing of the old is in it.
                let found = how.finds(file, at, place);
                let should = if how == Looks::Writes { OLD_BYTE } else { 0 };
                is_right(
                    found == Some(should),
                    b"in a file that has grown again there is ",
                    found.map_or(-1, i64::from),
                )
            };
            table().line(0, 2);
            pauses[1].wait();
            let forked = how.forks().then(|| child(looks));
            looks();
            if let Some(forked) = forked {
                ends_with(forked, code(0), b"a child of whoever looks: ")
            }
        });
        ends_with(cuts, code(0), b"whoever cuts a file: ");
        ends_with(touches, code(0), b"whoever looks at a file: ");
        // What was before the cut is still there, and zeros behind it, also in the same page.
        let mut words = [0u64; (PAGES * P / 8) as usize];
        says(
            reads(file, 0, &mut words) as i64,
            (PAGES * P) as i64,
            b"a pread of it all says ",
        );
        // SAFETY: numbers are bytes, and there are so many.
        let bytes = unsafe { &*words.as_ptr().cast::<[u8; (PAGES * P) as usize]>() };
        for (at, byte) in bytes.iter().enumerate() {
            let at = at as u64;
            let is_put = how == Looks::Writes && at == PAGE_BEHIND + place;
            let should = if at < CUT || is_put { OLD_BYTE } else { 0 };
            is_right(*byte == should, b"the file isn't right at ", at as i64)
        }
        close(file);
        says(remove(c"it"), 0, b"to remove a name says ")
    }
}

mod f8 {
    use super::*;

    /// So much is written at once to fill the tree.
    const MUCH: usize = 16 * PAGE;
    /// 128 MiB, in blocks of a page.
    const SMALL: u64 = 1 << 15;
    /// In the table: whoever fills the tree and is done, and whoever looks that it was so.
    const IS_FULL: usize = 0;

    /// It writes until there is no room. What the writes have said is just what is there.
    fn fills(path: &CStr) -> u64 {
        let file = new_file(path);
        let much = [0x5au8; MUCH];
        let mut has = 0;
        loop {
            match call(WRITE, [file, much.as_ptr() as u64, MUCH as u64]) {
                ENOSPC => break,
                answer => has += well(answer, b"a write into a tree that gets full says "),
            }
        }
        let len = length(file);
        is_right(
            len == has,
            b"the writes said so much less than is there: ",
            len as i64 - has as i64,
        );
        file
    }
    pub fn full(chance: &mut Chance) {
        // Another one would fill it again just as this one wants room.
        let group = GROUP.load(SeqCst);
        is_right(
            group == 0,
            b"this is only for one group, so for at most 3 threads: ",
            group as i64,
        );
        let room = Room::now();
        let is_small = room.blocks != 0 && room.blocks * room.block <= SMALL * P;
        is_right(
            is_small,
            b"this is only for a tree of at most 128 MiB, and here are so many blocks: ",
            room.blocks as i64,
        );
        let pauses = [(); 3].map(|()| chance.pause());
        // It's there before, and nobody who only reads hears of a full tree.
        let before = new_file(c"before");
        writes(before, &[7; PAGE / 8]);
        let fill = [(c"f0", 0), (c"f1", 1)].map(|(path, me): (&CStr, usize)| {
            child(|| {
                table().line(0, 3);
                pauses[me].wait();
                let file = fills(path);
                table().seen[IS_FULL].fetch_add(1, SeqCst);
                table().line(1, 3);
                close(file);
                says(remove(path), 0, b"to remove a name from a full tree says ")
            })
        });
        let writes_a_little = child(|| {
            table().line(0, 3);
            pauses[2].wait();
            loop {
                let is_last = table().seen[IS_FULL].load(SeqCst) == 2;
                match open(c"small", IS_NEW) {
                    ENOSPC => result(1),
                    file => {
                        let file = well(file, b"a small file says ");
                        let page = [1u64; PAGE / 8];
                        let has = match call(WRITE, [file, page.as_ptr() as u64, P]) {
                            ENOSPC => {
                                result(1);
                                0
                            }
                            answer => {
                                says(answer, P as i64, b"a write of one page says ");
                                result(0);
                                P
                            }
                        };
                        let len = length(file);
                        is_right(len == has, b"a small file is this long: ", len as i64);
                        close(file);
                        says(remove(c"small"), 0, b"to remove a small file says ")
                    }
                }
                let mut page = [0u64; PAGE / 8];
                reads(before, 0, &mut page);
                is_right(
                    page == [7; PAGE / 8],
                    b"a page that was there has changed: ",
                    page[0] as i64,
                );
                if is_last {
                    break;
                }
            }
            table().line(1, 3)
        });
        for one in fill {
            ends_with(one, code(0), b"whoever fills a tree: ")
        }
        ends_with(writes_a_little, code(0), b"whoever writes a little: ");
        // They have let go of it all, so there is room again.
        let file = new_file(c"small");
        writes(file, &[1; PAGE / 8]);
        close(file);
        close(before);
        for name in [c"small", c"before"] {
            says(remove(name), 0, b"to remove a name says ")
        }
    }
}

mod f9 {
    use super::*;

    const VERSIONS: u64 = 4;
    /// The last byte says which version this is. In the file that this program is from, it's a 0.
    #[used]
    static MARK: [u8; 16] = *b"This version is\0";

    /// What a version of this program does when it's started: it says which one it is. With two descriptors it says first that it runs, and
    /// waits until somebody lets it go.
    pub fn is_started(mut numbers: impl Iterator<Item = u64>) -> ! {
        if let (Some(says), Some(waits)) = (numbers.next(), numbers.next()) {
            Writer(says).give(1);
            Reader(waits).wait()
        }
        // SAFETY: it's a byte of ours. The compiler doesn't know that the file may say something else.
        exit(unsafe { (&raw const MARK[15]).read_volatile() }.into())
    }
    /// This program's own file, in memory. It has the mark once.
    struct Program {
        bytes: &'static mut [u8],
        mark: usize,
    }
    impl Program {
        fn read() -> Program {
            const READ_WRITE: u64 = 3;
            const PRIVATE: u64 = 2;
            let args = [AT_FDCWD, PATH.load(SeqCst), O_CLOEXEC];
            let file = well(call(OPENAT, args), b"to open this program says ");
            let len = length(file);
            let at = must(call(MMAP, [0, len, READ_WRITE, PRIVATE, file, 0]));
            close(file);
            // SAFETY: a mapping of our own, and that long. The file doesn't change, and nobody else knows of it.
            let bytes = unsafe { core::slice::from_raw_parts_mut(at as *mut u8, len as usize) };
            // Its words aren't in the program a second time.
            let is_mark = |place: &[u8]| (0..16).all(|at| place[at] == MARK[at]);
            let mut marks = (0..bytes.len() - 16).filter(|at| is_mark(&bytes[*at..]));
            let (Some(mark), None) = (marks.next(), marks.next()) else {
                wrong(b"this program doesn't have its mark once: ", len as i64)
            };
            Program { bytes, mark }
        }
        fn writes(&mut self, path: &CStr, version: u64) {
            const MODE: u64 = 0o755;
            self.bytes[self.mark + 15] = version as u8;
            let args = [AT_FDCWD, path.as_ptr() as u64, IS_NEW, MODE];
            let file = well(call(OPENAT, args), b"a new program says ");
            let len = self.bytes.len();
            let answer = call(WRITE, [file, self.bytes.as_ptr() as u64, len as u64]);
            says(answer, len as i64, b"to write a program says ");
            close(file)
        }
        fn is_done(self) {
            let (at, len) = (self.bytes.as_ptr() as u64, self.bytes.len() as u64);
            must(call(MUNMAP, [at, len]));
        }
    }
    /// It becomes the program `./it`. This comes back with the error.
    fn starts(numbers: Option<[u64; 2]>) -> i64 {
        let mut digits = [[0u8; 21]; 2];
        let mut words = [core::ptr::null::<u8>(); 5];
        words[0] = c"./it".as_ptr().cast();
        words[1] = c"version".as_ptr().cast();
        for (at, number) in numbers.into_iter().flatten().enumerate() {
            let mut its = [0; 20];
            let its = decimal(number, &mut its);
            digits[at][..its.len()].copy_from_slice(its);
            words[2 + at] = digits[at].as_ptr()
        }
        let args = [
            words[0] as u64,
            words.as_ptr() as u64,
            &raw const words[4] as u64,
        ];
        at_once(|| call(EXECVE, args))
    }
    /// How a child ends that becomes the program: with its version.
    fn version() -> u64 {
        let starts = child(|| {
            let answer = starts(None);
            wrong(b"to start a program says ", answer)
        });
        let (_, how) = waits_for(starts);
        let is_well = how & 0xff == 0;
        is_right(is_well, b"a new program ends with ", how.into());
        u64::from(how >> 8)
    }

    /// In the table: the version that somebody is about to put there, and the one that is there for sure.
    const BEGUN: usize = 0;
    const THERE: usize = 1;
    /// The versions begin with 2, because whoever has seen something wrong ends with 1.
    const FIRST: u64 = 2;
    /// A new version is written beside it, and takes its name.
    pub fn replaced(chance: &mut Chance) {
        let mut program = Program::read();
        program.writes(c"it", FIRST);
        table().seen[BEGUN].store(FIRST, SeqCst);
        table().seen[THERE].store(FIRST, SeqCst);
        let pause = chance.pause();
        let last = FIRST + VERSIONS;
        let replaces = child(|| {
            table().line(0, 2);
            for version in FIRST + 1..=last {
                program.writes(c"new", version);
                table().seen[BEGUN].store(version, SeqCst);
                says(rename(c"new", AT_FDCWD, c"it"), 0, b"a rename says ");
                table().seen[THERE].store(version, SeqCst);
                pause.wait()
            }
        });
        let starts = child(|| {
            table().line(0, 2);
            loop {
                let least = table().seen[THERE].load(SeqCst);
                let its = version();
                let most = table().seen[BEGUN].load(SeqCst);
                is_right(
                    (least..=most).contains(&its),
                    b"a version starts that isn't there any more, or not yet: ",
                    its as i64,
                );
                result(usize::from(least == most));
                if least == last {
                    break;
                }
            }
        });
        ends_with(replaces, code(0), b"whoever replaces a program: ");
        ends_with(starts, code(0), b"whoever starts a program: ");
        says(remove(c"it"), 0, b"to remove a name says ");
        program.is_done()
    }

    /// A child that becomes the program and waits there. Whoever has this lets it go.
    struct Running {
        child: u64,
        says: Reader,
        go: Writer,
    }
    impl Running {
        fn new(before: impl FnOnce()) -> Running {
            let ((says, it_says), (it_waits, go)) = (Pipe::ends(), Pipe::ends());
            let child = child(|| {
                // So that the reader hears if nobody is there.
                must(call(CLOSE, [says.descriptor()]));
                must(call(CLOSE, [go.descriptor()]));
                before();
                let answer = starts(Some([it_says.descriptor(), it_waits.descriptor()]));
                says_busy(answer)
            });
            it_says.close();
            it_waits.close();
            Running { child, says, go }
        }
        /// Whether it runs, or couldn't start.
        fn runs(&self) -> bool {
            let mut number = 0;
            match self.says.read_to(&mut number) {
                8 => true,
                answer => {
                    super::says(answer, 0, b"a program that starts says ");
                    false
                }
            }
        }
        fn ends(self, version: u64, runs: bool) {
            if runs {
                self.go.give(1)
            }
            let should = if runs { code(version as u32) } else { code(0) };
            ends_with(self.child, should, b"a program that waited: ");
            must(call(CLOSE, [self.says.descriptor()]));
            must(call(CLOSE, [self.go.descriptor()]));
        }
    }
    fn says_busy(answer: i64) {
        says(
            answer,
            ETXTBSY,
            b"to start a program that is open for writing says ",
        )
    }
    fn opens_it() -> i64 {
        open(c"it", O_WRONLY | O_CLOEXEC)
    }
    fn may_open(answer: i64) -> u64 {
        well(answer, b"to open a program that nobody runs says ")
    }

    /// The program makes each of them happen.
    pub fn open_or_running() {
        let mut program = Program::read();
        program.writes(c"it", FIRST);
        let running = Running::new(|| {});
        is_right(
            running.runs(),
            b"nobody has it open, and it can't start: ",
            0,
        );
        says(
            opens_it(),
            ETXTBSY,
            b"to open a program that runs for writing says ",
        );
        running.ends(FIRST, true);
        let file = may_open(opens_it());
        let running = Running::new(|| {});
        is_right(!running.runs(), b"it's open for writing, and starts: ", 1);
        running.ends(FIRST, false);
        close(file);
        let its = version();
        says(its as i64, FIRST as i64, b"it says it's version ");
        says(remove(c"it"), 0, b"to remove a name says ");
        program.is_done()
    }
    /// One process opens it for writing and another one starts it, both at once. Each of them keeps it for a while. So one of them has it, and
    /// the other one hears that.
    pub fn open_or_started(chance: &mut Chance) {
        let mut program = Program::read();
        program.writes(c"it", FIRST);
        let pauses = [chance.pause(), chance.pause()];
        let opens = child(|| {
            table().line(0, 2);
            pauses[0].wait();
            let answer = opens_it();
            if answer != ETXTBSY {
                may_open(answer);
                table().seen[0].store(1, SeqCst)
            }
            table().line(1, 2);
            // It keeps the file until then.
            table().line(2, 2)
        });
        let running = Running::new(|| {
            table().line(0, 2);
            pauses[1].wait()
        });
        let runs = running.runs();
        table().line(1, 2);
        let is_open = table().seen[0].load(SeqCst) == 1;
        is_right(
            runs != is_open,
            b"a program is open for writing and runs, or neither: ",
            runs.into(),
        );
        result(if runs { 2 } else { 3 });
        table().line(2, 2);
        running.ends(FIRST, runs);
        ends_with(opens, code(0), b"whoever opens a program: ");
        says(remove(c"it"), 0, b"to remove a name says ");
        program.is_done()
    }
}

fn main(start: Start) {
    PATH.store(start.path.as_ptr() as u64, SeqCst);
    let mut arguments = start.arguments().skip(1).peekable();
    if arguments.next_if(|word| *word == c"version").is_some() {
        f9::is_started(arguments.map(number_of))
    }
    // The folder is the first thing to know, because the referee asks it how much room it has.
    for word in start.arguments() {
        if word.to_bytes().first() == Some(&b'/') && word != start.path {
            FOLDER.store(word.as_ptr() as u64, SeqCst)
        }
    }
    let folder = FOLDER.load(SeqCst);
    if folder != 0 {
        must(call(CHDIR, [folder]));
    }
    plays(
        arguments,
        |word| {
            let switch = match word.to_bytes() {
                b"broken" => &IS_BROKEN,
                b"alone" => &IS_ALONE,
                b"disk" => &IS_A_DISK,
                [b'/', ..] => return true,
                _ => return false,
            };
            switch.store(1, SeqCst);
            true
        },
        at_rest,
    )
}
