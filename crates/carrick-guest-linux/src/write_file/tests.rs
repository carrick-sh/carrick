//! Bytes into a file, on the fake CPU. The ladder's `writes_files` has what Linux says, and compares it on a whole machine.
extern crate std;

use crate::{
    calls::{ANSWERS, DATA, PAGE, Texts, boot_on, call, forks, no, runs_in},
    exec::tests::both_are_at,
    mounting::tests::{at, image, mounted},
    names::tests::{Row, each_says},
};
use carrick_ladder::{
    alone::alone,
    fake_cpu::Step,
    hosted::{Slow, launch_linux_in, stop},
};
use carrick_linux_abi::{Errno, MountAt, Programs, x86_64::*};
use carrick_wire::{Request, bytes_of};
use core::mem;
use std::vec;

/// Where a call puts its answer.
const TO: u32 = DATA + PAGE as u32;
const O_CREAT: u32 = 0o100;
const O_APPEND: u32 = 0o2000;
const WRONLY: u32 = 1;
const RDWR: u32 = 2;
const ROOM: usize = 64;
const SET: u32 = 0;
const CUR: u32 = 1;
/// The first two files of a program.
const FILE: u32 = 3;
const OTHER: u32 = 4;

fn opens(path: u32, flags: u32, nr: u32) -> Row {
    ("open", call(SYS_OPEN, [path, flags, 0o644]), nr.into())
}
fn writes(what: &'static str, file: u32, text: u32, len: u32) -> Row {
    (what, call(SYS_WRITE, [file, text, len]), len.into())
}
fn stands(what: &'static str, file: u32, at: i64) -> Row {
    (what, call(SYS_LSEEK, [file, 0, CUR]), at)
}
/// So many bytes are in the file, and the program writes them where the test sees them.
fn shows(file: u32, len: u32) -> [Row; 2] {
    let reads = call(SYS_PREAD64, [file, TO, PAGE as u32, 0]);
    [
        ("how much is in", reads, len.into()),
        writes("it's shown", 1, TO, len),
    ]
}

/// Two writes, one behind the other. A dup shares the place, and a place behind the end leaves zeros.
#[test]
fn one_write_goes_behind_the_other() {
    alone("write_file::tests::one_write_goes_behind_the_other", || {
        let mut host = boot_on(1);
        let mut texts = Texts::default();
        let [file, abc, de] = ["file", "abc", "de"].map(|text| texts.at(text));
        let rows = [
            &[
                opens(file, O_CREAT | RDWR, FILE),
                writes("three bytes", FILE, abc, 3),
                stands("the place behind it", FILE, 3),
                writes("two more", FILE, de, 2),
                ("its twin", call(SYS_DUP, [FILE]), OTHER.into()),
                writes("the twin", OTHER, abc, 1),
                stands("the place behind them", FILE, 6),
                ("behind the end", call(SYS_LSEEK, [FILE, 8, SET]), 8),
                writes("there", FILE, de, 1),
            ][..],
            &shows(FILE, 9),
        ]
        .concat();
        let said = each_says(&mut host, (image(), 1), &rows, &texts);
        assert_eq!(said, b"abcdea\0\0d", "what is in");
        stop(host)
    })
}

/// Two have one log open, each by itself, and neither writes over the other. Not even with a place of its own.
#[test]
fn an_append_goes_to_the_end() {
    alone("write_file::tests::an_append_goes_to_the_end", || {
        let mut host = boot_on(1);
        let mut texts = Texts::default();
        let [file, abc, de] = ["file", "abc", "de"].map(|text| texts.at(text));
        let rows = [
            &[
                opens(file, O_CREAT | RDWR | O_APPEND, FILE),
                opens(file, WRONLY | O_APPEND, OTHER),
                writes("one", FILE, abc, 3),
                writes("the other", OTHER, de, 2),
                stands("behind the other one's", OTHER, 5),
                writes("one again", FILE, abc, 1),
                stands("behind all", FILE, 6),
                ("at a place", call(SYS_PWRITE64, [FILE, de, 1, 0]), 1),
                stands("as before", FILE, 6),
            ][..],
            &shows(FILE, 7),
        ]
        .concat();
        let said = each_says(&mut host, (image(), 1), &rows, &texts);
        assert_eq!(said, b"abcdead", "what is in");
        stop(host)
    })
}

/// `pwrite` has its own place, and the next `write` goes on where the last one has ended.
#[test]
fn a_write_at_a_place_moves_nothing() {
    alone(
        "write_file::tests::a_write_at_a_place_moves_nothing",
        || {
            let mut host = boot_on(1);
            let mut texts = Texts::default();
            let [file, abc, de] = ["file", "abc", "de"].map(|text| texts.at(text));
            let rows = [
                &[
                    opens(file, O_CREAT | RDWR, FILE),
                    writes("three bytes", FILE, abc, 3),
                    ("at a place", call(SYS_PWRITE64, [FILE, de, 2, 0]), 2),
                    stands("the place stays", FILE, 3),
                    writes("one more", FILE, abc, 1),
                ][..],
                &shows(FILE, 4),
            ]
            .concat();
            let said = each_says(&mut host, (image(), 1), &rows, &texts);
            assert_eq!(said, b"deca", "what is in");
            stop(host)
        },
    )
}

/// A parent and its child have one open file. The child comes while the parent's bytes are still on their way, and stands behind all of them.
#[test]
fn two_programs_write_at_one_position() {
    alone(
        "write_file::tests::two_programs_write_at_one_position",
        || {
            const ALL: u32 = u32::MAX;
            const END: u32 = 2;
            let mut host = boot_on(2);
            let mut texts = Texts::default();
            let [file, abc] = ["file", "abc"].map(|text| texts.at(text));
            // Each of them stops when it comes here.
            let (bytes, child) = (DATA + PAGE as u32, DATA + 1024);
            let its = [Step::Load(child.into()), call(SYS_WRITE, [FILE, abc, 3])];
            let parents = [
                call(SYS_WRITE, [FILE, bytes, 96]),
                call(SYS_WAIT4, [ALL, 0, 0, 0]),
                call(SYS_LSEEK, [FILE, 0, END]),
            ];
            let open = call(SYS_OPEN, [file, O_CREAT | RDWR, 0o644]);
            let steps = [&[open][..], &forks(&its, &parents)].concat();
            let what = mounted(&[at(c"/folder")], c"/folder", &steps, &texts);
            host.hold(child.into());
            host.hold(bytes.into());
            let mut slow = Slow::new(ROOM);
            launch_linux_in(&mut host, image(), 1, [0; 3], &what);
            slow.serve(&mut host, |_, _| ());
            both_are_at(&host, [child, bytes]);
            host.let_go(child.into());
            slow.serve(&mut host, |_, _| ());
            host.let_go(bytes.into());
            slow.serve(&mut host, |_, _| ());
            let answers = mem::take(&mut *ANSWERS.lock().unwrap());
            assert_eq!(answers.last(), Some(&99), "how long it is");
            stop(host)
        },
    )
}

/// Three programs. One makes a file longer, with a descriptor of its own. Meanwhile two others stand behind it: one that writes three bytes at a position,
/// and one that reads on from there. By then the file is as long as the first one has made it.
#[test]
fn whoever_reads_behind_a_writer_finds_its_bytes() {
    alone(
        "write_file::tests::whoever_reads_behind_a_writer_finds_its_bytes",
        || {
            const ALL: u32 = u32::MAX;
            let mut host = boot_on(3);
            let mut texts = Texts::default();
            let [file, abc] = ["file", "abc"].map(|text| texts.at(text));
            // Each of them stops when it comes here.
            let bytes = DATA + PAGE as u32;
            let [writes, reads] = [1024, 1032].map(|at| DATA + at);
            let writer = [Step::Load(writes.into()), call(SYS_WRITE, [FILE, abc, 3])];
            let reader = [
                Step::Load(reads.into()),
                call(SYS_READ, [FILE, DATA + 2048, 2048]),
            ];
            let waits = call(SYS_WAIT4, [ALL, 0, 0, 0]);
            let first = [call(SYS_WRITE, [OTHER, bytes, 96]), waits, waits];
            let open = |flags| call(SYS_OPEN, [file, flags, 0o644]);
            let opens = [open(O_CREAT | RDWR), open(WRONLY)];
            let steps = [&opens[..], &forks(&writer, &forks(&reader, &first))].concat();
            let what = mounted(&[at(c"/folder")], c"/folder", &steps, &texts);
            for at in [bytes, writes, reads] {
                host.hold(at.into())
            }
            let mut slow = Slow::new(ROOM);
            launch_linux_in(&mut host, image(), 1, [0; 3], &what);
            slow.serve(&mut host, |_, _| ());
            assert_eq!(host.held().len(), 3, "each is at its place");
            // The writer has the position now and waits for the file, and then the reader waits for the position.
            for at in [writes, reads, bytes] {
                host.let_go(at.into());
                slow.serve(&mut host, |_, _| ());
            }
            let answers = mem::take(&mut *ANSWERS.lock().unwrap());
            assert!(answers.contains(&93), "how much is behind it: {answers:?}");
            stop(host)
        },
    )
}

/// However a program got its descriptor: one that was opened to write writes, and any other hears EBADF. Nothing that it says later changes that.
#[test]
fn each_way_to_a_descriptor_writes_or_hears_ebadf() {
    alone(
        "write_file::tests::each_way_to_a_descriptor_writes_or_hears_ebadf",
        || {
            const O_PATH: u32 = 0o10000000;
            const F_DUPFD: u32 = 0;
            const F_SETFL: u32 = 4;
            const TWIN: u32 = 4;
            let mut host = boot_on(1);
            let mut texts = Texts::default();
            let [file, abc] = ["file", "abc"].map(|text| texts.at(text));
            let bad = no(Errno::EBADF);
            let closes = |file| ("close", call(SYS_CLOSE, [file]), 0);
            let mut rows = vec![opens(file, O_CREAT, FILE), closes(FILE)];
            for (flags, answer) in [
                (0, bad),
                (WRONLY, 1),
                (RDWR, 1),
                (3, bad),
                (O_PATH, bad),
                (O_PATH | WRONLY, bad),
                (O_APPEND, bad),
                (O_APPEND | WRONLY, 1),
            ] {
                let tries = |what, fd| (what, call(SYS_WRITE, [fd, abc, 1]), answer);
                let at_a_place = call(SYS_PWRITE64, [FILE, abc, 1, 0]);
                rows.extend([
                    opens(file, flags, FILE),
                    tries("itself", FILE),
                    ("at a place", at_a_place, answer),
                    ("dup", call(SYS_DUP, [FILE]), TWIN.into()),
                    tries("its dup", TWIN),
                    closes(TWIN),
                    ("F_DUPFD", call(SYS_FCNTL, [FILE, F_DUPFD, 0]), TWIN.into()),
                    tries("its other dup", TWIN),
                    closes(TWIN),
                ]);
                if flags & O_PATH == 0 {
                    let says = call(SYS_FCNTL, [FILE, F_SETFL, RDWR | O_APPEND]);
                    rows.extend([("F_SETFL", says, 0), tries("after F_SETFL", FILE)])
                }
                rows.push(closes(FILE))
            }
            each_says(&mut host, (image(), 1), &rows, &texts);
            stop(host)
        },
    )
}

/// `RLIMIT_FSIZE`: what has room goes in, and what has none is EFBIG and a SIGXFSZ. Nobody may make a file longer than that, and everybody shorter.
#[test]
fn a_limit_holds_for_a_files_length() {
    alone(
        "write_file::tests::a_limit_holds_for_a_files_length",
        || {
            const FSIZE: u32 = 1;
            const BLOCK: u32 = 0;
            let mut host = boot_on(1);
            let mut texts = Texts::default();
            // SIGXFSZ alone, and a limit of 4 twice, each as a record of Linux's.
            let signal = "\0\0\0\u{1}\0\0\0\0";
            let four = "\u{4}\0\0\0\0\0\0\0\u{4}\0\0\0\0\0\0\0";
            let [file, text, signal, four] =
                ["file", "abcdef", signal, four].map(|text| texts.at(text));
            let pending = call(SYS_RT_SIGPENDING, [TO, 8]);
            let too_long = no(Errno::EFBIG);
            let rows = [
                opens(file, O_CREAT | RDWR, FILE),
                (
                    "it waits",
                    call(SYS_RT_SIGPROCMASK, [BLOCK, signal, 0, 8]),
                    0,
                ),
                ("a limit", call(SYS_PRLIMIT64, [0, FSIZE, four, 0]), 0),
                ("what has room", call(SYS_WRITE, [FILE, text, 6]), 4),
                ("which signals", pending, 0),
                writes("none yet", 1, TO, 8),
                ("longer", call(SYS_FTRUNCATE, [FILE, 5]), too_long),
                ("shorter", call(SYS_FTRUNCATE, [FILE, 2]), 0),
                ("up to it", call(SYS_FTRUNCATE, [FILE, 4]), 0),
                ("one more", call(SYS_WRITE, [FILE, text, 1]), too_long),
                ("which signals", pending, 0),
                writes("it's shown", 1, TO, 8),
            ];
            let said = each_says(&mut host, (image(), 1), &rows, &texts);
            let waits = [0, 0, 0, 1, 0, 0, 0, 0];
            assert_eq!(said, [[0; 8], waits].concat(), "which signals wait");
            stop(host)
        },
    )
}

/// A descriptor that only reads changes nothing: EINVAL, and EBADF for a write. The bytes that are cut away are zeros if the file gets longer again.
#[test]
fn whoever_only_reads_cuts_nothing() {
    alone("write_file::tests::whoever_only_reads_cuts_nothing", || {
        let mut host = boot_on(1);
        let mut texts = Texts::default();
        let [file, abc] = ["file", "abc"].map(|text| texts.at(text));
        let [bad, not_so] = [Errno::EBADF, Errno::EINVAL].map(no);
        let rows = [
            &[
                opens(file, O_CREAT | RDWR, FILE),
                writes("three bytes", FILE, abc, 3),
                opens(file, 0, OTHER),
                ("write", call(SYS_WRITE, [OTHER, abc, 1]), bad),
                ("pwrite", call(SYS_PWRITE64, [OTHER, abc, 1, 0]), bad),
                ("ftruncate", call(SYS_FTRUNCATE, [OTHER, 1]), not_so),
                ("by the other", call(SYS_FTRUNCATE, [FILE, 1]), 0),
                ("by its path", call(SYS_TRUNCATE, [file, 3]), 0),
                ("fsync", call(SYS_FSYNC, [OTHER]), 0),
                ("fdatasync", call(SYS_FDATASYNC, [FILE]), 0),
            ][..],
            &shows(FILE, 3),
        ]
        .concat();
        let said = each_says(&mut host, (image(), 1), &rows, &texts);
        assert_eq!(said, b"a\0\0", "what is in");
        stop(host)
    })
}

/// A program writes another one and becomes it. That one runs now, so nobody may make its file shorter or longer, by whatever way.
#[test]
fn a_program_that_runs_keeps_its_bytes() {
    alone(
        "write_file::tests::a_program_that_runs_keeps_its_bytes",
        || {
            const TRUNC: u32 = 0o1000;
            let mut its = Texts::default();
            let itself = its.at("program");
            let tries = [
                // If that went through, the program would still have its bytes, and could say so.
                ("truncate", call(SYS_TRUNCATE, [itself, 1 << 16])),
                ("O_TRUNC to read", call(SYS_OPEN, [itself, TRUNC])),
                ("O_TRUNC to write", call(SYS_OPEN, [itself, TRUNC | WRONLY])),
            ];
            let bytes = crate::calls::file(&tries.map(|(_, step)| step), &its.0);
            let mut texts = Texts::default();
            let program = texts.at("program");
            let from = DATA + u32::try_from(texts.0.len()).expect("a few");
            texts.0.extend(&bytes);
            let len = u32::try_from(bytes.len()).expect("a few pages");
            let steps = [
                call(SYS_OPEN, [program, O_CREAT | WRONLY, 0o755]),
                call(SYS_WRITE, [FILE, from, len]),
                call(SYS_TRUNCATE, [program, len]),
                call(SYS_CLOSE, [FILE]),
                call(SYS_EXECVE, [program, 0, 0]),
            ];
            let may_run = MountAt {
                programs: Programs::MayRun,
                ..at(c"/folder")
            };
            let what = mounted(&[may_run], c"/folder", &steps, &texts);
            let mut host = boot_on(1);
            let (_, answers) = runs_in(&mut host, image(), 1, &what);
            let before = [i64::from(FILE), len.into(), 0, 0, 0];
            assert_eq!(answers[..5], before, "nobody runs it yet, and then it does");
            for ((what, _), is) in tries.iter().zip(&answers[5..]) {
                assert_eq!(*is, no(Errno::ETXTBSY), "{what}, and it runs")
            }
            assert!(answers.len() >= 8, "{answers:?}");
            stop(host)
        },
    )
}
/// One writes and has the file's turn. Another one only reads, but empties the file first, and stands behind it. It may only run on one CPU.
/// Once it waits there, somebody else gets that CPU, so it can't go on when the turn is free. The writer closes the file and starts it: ETXTBSY. If the
/// other one didn't count any more, the file would run and then be emptied.
#[test]
fn whoever_empties_a_file_counts_until_its_empty() {
    const O_TRUNC: u32 = 0o1000;
    alone(
        "write_file::tests::whoever_empties_a_file_counts_until_its_empty",
        || {
            let mut host = boot_on(2);
            let mut texts = Texts::default();
            let file = texts.at("program");
            texts.0.resize(texts.0.len().next_multiple_of(8), 0);
            let masks = DATA + texts.0.len() as u32;
            texts.0.extend(bytes_of(&[1_u64, 2]));
            let only_on = |cpu: u32| call(SYS_SCHED_SETAFFINITY, [0, 8, masks + 8 * cpu]);
            // Each of them stops when it comes here.
            let bytes = DATA + PAGE as u32;
            let [empties, busy] = [1024, 1032].map(|at| DATA + at);
            let opens = [call(SYS_OPEN, [file, O_TRUNC])];
            // It sleeps until the host gives it a byte.
            let waits = [call(SYS_READ, [0, DATA + 1040, 1]), Step::Load(busy.into())];
            let other = forks(&waits, &opens);
            let begins = [
                only_on(1),
                call(SYS_CLOSE, [FILE]),
                Step::Load(empties.into()),
            ];
            let writer = [
                only_on(0),
                call(SYS_WRITE, [FILE, bytes, 96]),
                call(SYS_CLOSE, [FILE]),
                call(SYS_EXECVE, [file, 0, 0]),
            ];
            let makes = [call(SYS_OPEN, [file, O_CREAT | WRONLY, 0o755])];
            let steps = [&makes[..], &forks(&[&begins[..], &other].concat(), &writer)].concat();
            let may_run = MountAt {
                programs: Programs::MayRun,
                ..at(c"/folder")
            };
            let what = mounted(&[may_run], c"/folder", &steps, &texts);
            for at in [bytes, empties, busy] {
                host.hold(at.into())
            }
            let mut slow = Slow::new(ROOM);
            launch_linux_in(&mut host, image(), 1, [1, 0, 0], &what);
            slow.serve(&mut host, |_, _| ());
            both_are_at(&host, [empties, bytes]);
            host.let_go(empties.into());
            let input = slow.keep(&mut host, |_, it| matches!(it, Request::Recv { .. }));
            let [input] = <[_; 1]>::try_from(input).expect("one of them reads");
            let held = host.held().into_iter().map(|(_, at)| at);
            assert!(held.eq([u64::from(bytes)]), "the one that empties waits");
            host.brings(input, &[1]);
            slow.serve(&mut host, |_, _| ());
            both_are_at(&host, [busy, bytes]);
            ANSWERS.lock().unwrap().clear();
            host.let_go(bytes.into());
            slow.serve(&mut host, |_, _| ());
            let answers = mem::take(&mut *ANSWERS.lock().unwrap());
            let starts = [96, 0, no(Errno::ETXTBSY)];
            assert_eq!(answers[..3], starts, "somebody is about to empty it");
            host.let_go(busy.into());
            slow.serve(&mut host, |_, _| ());
            stop(host)
        },
    )
}
