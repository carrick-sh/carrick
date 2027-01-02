//! Bytes between open files, on the fake CPU. The ladder's `moving_arguments` has what Linux says to each mistake, and compares it on a whole machine.
extern crate std;

use crate::{
    calls::{DATA, PAGE, Texts, boot_on, call, moves, no},
    mounting::tests::image,
    names::tests::{Row, each_says},
};
use carrick_ladder::{alone::alone, hosted::stop};
use carrick_linux_abi::{Errno, x86_64::*};

/// Where a call puts its answer.
const TO: u32 = DATA + PAGE as u32;
const O_CREAT: u32 = 0o100;
const O_APPEND: u32 = 0o2000;
const WRONLY: u32 = 1;
const RDWR: u32 = 2;
const CUR: u32 = 1;
/// The files of a program, in the order in which it opens them.
const ONE: u32 = 3;
const TWO: u32 = 4;
const THREE: u32 = 5;
const FOUR: u32 = 6;
/// Two places in a file, both 0. Nothing in front of them in the program's memory moves them off their addresses.
const PLACES: &str = "\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";
/// `SPLICE_F_NONBLOCK`
const DOESNT_WAIT: u8 = 2;

fn opens(path: u32, flags: u32, nr: u32) -> Row {
    ("open", call(SYS_OPEN, [path, flags, 0o644]), nr.into())
}
fn writes(what: &'static str, file: u32, text: u32, len: u32) -> Row {
    (what, call(SYS_WRITE, [file, text, len]), len.into())
}
fn stands(what: &'static str, file: u32, at: i64) -> Row {
    (what, call(SYS_LSEEK, [file, 0, CUR]), at)
}
fn goes_to(file: u32, at: u32) -> Row {
    ("lseek", call(SYS_LSEEK, [file, at, 0]), at.into())
}
fn copies(what: &'static str, from: u32, to: u32, len: u32, answer: i64) -> Row {
    let call = moves(SYS_COPY_FILE_RANGE, [from, 0], [to, 0], len, 0);
    (what, call, answer)
}
/// So many bytes are in the file, and the program writes them where the test sees them.
fn shows(file: u32, len: u32) -> [Row; 2] {
    let reads = call(SYS_PREAD64, [file, TO, PAGE as u32, 0]);
    [
        ("how much is in", reads, len.into()),
        writes("it's shown", 1, TO, len),
    ]
}
/// Two places as the program has them. Both CPUs have the lowest byte first.
///
/// Bare: places in a file, in front of byte 256.
fn both(one: u8, other: u8) -> [u8; 16] {
    let mut all = [0; 16];
    (all[0], all[8]) = (one, other);
    all
}

/// Both files have a position, and each call begins where the last one ended. At the end there is nothing more.
#[test]
fn a_copy_goes_on_where_the_last_one_ended() {
    alone(
        "between::tests::a_copy_goes_on_where_the_last_one_ended",
        || {
            let mut host = boot_on(1);
            let mut texts = Texts::default();
            let [from, to, text] = ["from", "to", "abcdef"].map(|text| texts.at(text));
            let sends = |what, len, answer| (what, call(SYS_SENDFILE, [TWO, ONE, 0, len]), answer);
            let rows = [
                &[
                    opens(from, O_CREAT | RDWR, ONE),
                    opens(to, O_CREAT | RDWR, TWO),
                    writes("six bytes", ONE, text, 6),
                    goes_to(ONE, 0),
                    copies("two bytes", ONE, TWO, 2, 2),
                    stands("the first position", ONE, 2),
                    stands("the second position", TWO, 2),
                    sends("one is sent", 1, 1),
                    copies("more than there is", ONE, TWO, 9, 3),
                    copies("at the end", ONE, TWO, 9, 0),
                    sends("nothing is sent", 9, 0),
                    stands("the first at the end", ONE, 6),
                    stands("the second at the end", TWO, 6),
                ][..],
                &shows(TWO, 6),
            ]
            .concat();
            let said = each_says(&mut host, (image(), 1), &rows, &texts);
            assert_eq!(said, b"abcdef", "what is in");
            stop(host)
        },
    )
}

/// The program hears where the next one would begin, and whoever shares the open file is where it was.
#[test]
fn a_place_of_its_own_leaves_the_position() {
    alone(
        "between::tests::a_place_of_its_own_leaves_the_position",
        || {
            let mut host = boot_on(1);
            let mut texts = Texts::default();
            let places = texts.at(PLACES);
            let [from, to, text] = ["from", "to", "abcdef"].map(|text| texts.at(text));
            let copy = moves(SYS_COPY_FILE_RANGE, [ONE, places], [TWO, places + 8], 2, 0);
            let sends = call(SYS_SENDFILE, [TWO, ONE, places, 3]);
            let rows = [
                &[
                    opens(from, O_CREAT | RDWR, ONE),
                    opens(to, O_CREAT | RDWR, TWO),
                    writes("six bytes", ONE, text, 6),
                    ("two bytes", copy, 2),
                    stands("the first stays", ONE, 6),
                    stands("the second stays", TWO, 0),
                    writes("the places", 1, places, 16),
                    goes_to(TWO, 2),
                    ("the next three are sent", sends, 3),
                    stands("the first stays", ONE, 6),
                    stands("the second has no place", TWO, 5),
                    writes("the places again", 1, places, 16),
                ][..],
                &shows(TWO, 5),
            ]
            .concat();
            let said = each_says(&mut host, (image(), 1), &rows, &texts);
            let wants = [&both(2, 2)[..], &both(5, 2), b"abcde"].concat();
            assert_eq!(said, wants, "both places, before and after, and what is in");
            stop(host)
        },
    )
}

/// Each of these leaves the target as it was.
#[test]
fn what_a_copy_refuses() {
    alone("between::tests::what_a_copy_refuses", || {
        let mut host = boot_on(1);
        let mut texts = Texts::default();
        let places = texts.at(PLACES);
        let paths = ["from", "log", "/other/covered", "abcdef"];
        let [from, log, covered, text] = paths.map(|text| texts.at(text));
        let [bad, not_so, elsewhere] = [Errno::EBADF, Errno::EINVAL, Errno::EXDEV].map(no);
        // Its own six bytes, and the other place is 0.
        let itself = moves(SYS_COPY_FILE_RANGE, [ONE, 0], [ONE, places], 6, 0);
        let sends = |from, to| call(SYS_SENDFILE, [to, from, 0, 3]);
        let rows = [
            &[
                opens(from, O_CREAT | RDWR, ONE),
                opens(log, O_CREAT | WRONLY | O_APPEND, TWO),
                opens(covered, 0, THREE),
                opens(log, RDWR, FOUR),
                writes("six bytes", ONE, text, 6),
                goes_to(ONE, 0),
                copies("into a log", ONE, TWO, 3, bad),
                ("sent into a log", sends(ONE, TWO), not_so),
                copies("into what only reads", ONE, THREE, 3, bad),
                copies("from another tree", THREE, FOUR, 3, elsewhere),
                ("over itself", itself, not_so),
                copies("from where nobody has a file", 9, FOUR, 3, bad),
                stands("the position stays", ONE, 0),
                // sendfile(2) asks for neither: the image is another tree, and the file is its own target.
                ("sent from another tree", sends(THREE, FOUR), 3),
                ("sent over itself", sends(ONE, ONE), 3),
                // Its last three bytes, to its first three places.
                goes_to(ONE, 3),
                (
                    "within one file",
                    moves(SYS_COPY_FILE_RANGE, [ONE, 0], [ONE, places], 9, 0),
                    3,
                ),
            ][..],
            &shows(FOUR, 3),
            &shows(ONE, 6),
        ]
        .concat();
        let said = each_says(&mut host, (image(), 1), &rows, &texts);
        assert_eq!(said, b"xxxdefdef", "what is in");
        stop(host)
    })
}

/// From a file into a pipe and out of it again, each time at the file's position.
#[test]
fn bytes_go_through_a_pipe() {
    alone("between::tests::bytes_go_through_a_pipe", || {
        let mut host = boot_on(1);
        let mut texts = Texts::default();
        let ends = texts.at(PLACES);
        let [from, to, text] = ["from", "to", "abcdef"].map(|text| texts.at(text));
        const OUT: u32 = THREE;
        const INTO: u32 = FOUR;
        const LOG: u32 = 7;
        let goes = |from, to, len| moves(SYS_SPLICE, [from, 0], [to, 0], len, 0);
        let refused = no(Errno::EINVAL);
        let rows = [
            &[
                opens(from, O_CREAT | RDWR, ONE),
                opens(to, O_CREAT | RDWR, TWO),
                ("pipe", call(SYS_PIPE, [ends]), 0),
                opens(to, O_APPEND | RDWR, LOG),
                writes("six bytes", ONE, text, 6),
                goes_to(ONE, 1),
                ("two go in", goes(ONE, INTO, 2), 2),
                stands("where the file is then", ONE, 3),
                ("one is sent", call(SYS_SENDFILE, [INTO, ONE, 0, 1]), 1),
                ("into a log", goes(OUT, LOG, 1), refused),
                ("from file to file", goes(ONE, TWO, 9), refused),
                ("into the same pipe", goes(OUT, INTO, 9), refused),
                ("all that is in goes out", goes(OUT, TWO, 9), 3),
                stands("where the other file is then", TWO, 3),
            ][..],
            &shows(TWO, 3),
        ]
        .concat();
        let said = each_says(&mut host, (image(), 1), &rows, &texts);
        assert_eq!(said, b"bcd", "what is in");
        stop(host)
    })
}

/// Whoever opens a pipe with a name for both has both of its ends, so it can be the source and the target. Two open files of it are still one pipe.
#[test]
fn a_pipe_with_a_name_has_both_ends() {
    alone("between::tests::a_pipe_with_a_name_has_both_ends", || {
        let mut host = boot_on(1);
        let mut texts = Texts::default();
        let paths = ["from", "to", "pipe", "abcdef"];
        let [from, to, pipe, text] = paths.map(|text| texts.at(text));
        const PIPE: u32 = THREE;
        const AGAIN: u32 = FOUR;
        // Nobody sleeps here, whatever goes wrong before.
        let goes = |from, to, len| moves(SYS_SPLICE, [from, 0], [to, 0], len, DOESNT_WAIT);
        let refused = no(Errno::EINVAL);
        let rows = [
            &[
                opens(from, O_CREAT | RDWR, ONE),
                opens(to, O_CREAT | RDWR, TWO),
                ("mknod", call(SYS_MKNOD, [pipe, 0o10_600, 0]), 0),
                opens(pipe, RDWR, PIPE),
                opens(pipe, RDWR, AGAIN),
                writes("six bytes", ONE, text, 6),
                goes_to(ONE, 0),
                ("two go in", goes(ONE, PIPE, 2), 2),
                ("one is sent", call(SYS_SENDFILE, [AGAIN, ONE, 0, 1]), 1),
                ("into itself", goes(PIPE, PIPE, 9), refused),
                ("into itself, opened again", goes(PIPE, AGAIN, 9), refused),
                ("all that is in goes out", goes(AGAIN, TWO, 9), 3),
            ][..],
            &shows(TWO, 3),
        ]
        .concat();
        let said = each_says(&mut host, (image(), 1), &rows, &texts);
        assert_eq!(said, b"abc", "what is in");
        stop(host)
    })
}

/// A call that mustn't wait says EAGAIN at an empty pipe. Where nobody reads any more it's EPIPE, and SIGPIPE waits for whoever holds it back.
#[test]
fn nobody_has_to_wait() {
    alone("between::tests::nobody_has_to_wait", || {
        const OUT: u32 = TWO;
        const INTO: u32 = THREE;
        const BLOCK: u32 = 0;
        let mut host = boot_on(1);
        let mut texts = Texts::default();
        let ends = texts.at(PLACES);
        // SIGPIPE alone, as a record of Linux's.
        let [from, sigpipe] = ["from", "\0\u{10}\0\0\0\0\0\0"].map(|text| texts.at(text));
        let goes = |from, to, flags| moves(SYS_SPLICE, [from, 0], [to, 0], 9, flags);
        let pending = call(SYS_RT_SIGPENDING, [TO, 8]);
        let rows = [
            opens(from, O_CREAT | RDWR, ONE),
            ("pipe", call(SYS_PIPE, [ends]), 0),
            (
                "nothing is in",
                goes(OUT, ONE, DOESNT_WAIT),
                no(Errno::EAGAIN),
            ),
            (
                "it holds SIGPIPE back",
                call(SYS_RT_SIGPROCMASK, [BLOCK, sigpipe, 0, 8]),
                0,
            ),
            ("nobody reads", call(SYS_CLOSE, [OUT]), 0),
            ("into nowhere", goes(ONE, INTO, 0), no(Errno::EPIPE)),
            ("which signals", pending, 0),
            writes("it's shown", 1, TO, 8),
        ];
        let said = each_says(&mut host, (image(), 1), &rows, &texts);
        assert_eq!(said, [0, 16, 0, 0, 0, 0, 0, 0], "which signals wait");
        stop(host)
    })
}

/// Two pipes. What `tee` shows stays in the first one, and what `splice` takes doesn't. Nobody writes into the other one's page.
#[test]
fn bytes_go_from_pipe_to_pipe() {
    alone("between::tests::bytes_go_from_pipe_to_pipe", || {
        let mut host = boot_on(1);
        let mut texts = Texts::default();
        let ends = texts.at(PLACES);
        let [text, more] = ["abcd", "X"].map(|text| texts.at(text));
        let [out, into, its_out, its_into] = [3, 4, 5, 6];
        const NO_FLAG: u32 = 16;
        let tees = |from, to, len, flags| call(SYS_TEE, [from, to, len, flags]);
        let goes = |len| moves(SYS_SPLICE, [out, 0], [its_into, 0], len, DOESNT_WAIT);
        let (refused, bad) = (no(Errno::EINVAL), no(Errno::EBADF));
        let rows = [
            ("pipe", call(SYS_PIPE, [ends]), 0),
            ("another one", call(SYS_PIPE, [ends]), 0),
            ("no bytes of nothing", tees(99, 98, 0, 0), 0),
            (
                "a flag that nobody knows",
                tees(99, 98, 0, NO_FLAG),
                refused,
            ),
            ("the wrong ends", tees(into, out, 9, 0), bad),
            ("into the same pipe", tees(out, into, 9, 0), refused),
            (
                "an empty one",
                tees(out, its_into, 9, DOESNT_WAIT.into()),
                no(Errno::EAGAIN),
            ),
            writes("four bytes", into, text, 4),
            ("two are shown", tees(out, its_into, 2, 0), 2),
            writes("one more there", its_into, more, 1),
            ("three go", goes(3), 3),
            ("the rest goes", goes(9), 1),
            ("nothing is left", goes(9), no(Errno::EAGAIN)),
            ("all of it", call(SYS_READ, [its_out, TO, 99]), 7),
            writes("it's shown", 1, TO, 7),
        ];
        let said = each_says(&mut host, (image(), 1), &rows, &texts);
        assert_eq!(said, b"abXabcd", "what is in");
        stop(host)
    })
}

/// The same where the pipe itself says it, and not the call.
#[test]
fn a_pipe_says_itself_that_nobody_waits() {
    alone(
        "between::tests::a_pipe_says_itself_that_nobody_waits",
        || {
            const O_NONBLOCK: u32 = 0o4000;
            let mut host = boot_on(1);
            let mut texts = Texts::default();
            let ends = texts.at(PLACES);
            let to = texts.at("to");
            let rows = [
                ("pipe", call(SYS_PIPE2, [ends, O_NONBLOCK]), 0),
                opens(to, O_CREAT | RDWR, THREE),
                (
                    "nothing is in",
                    moves(SYS_SPLICE, [ONE, 0], [THREE, 0], 9, 0),
                    no(Errno::EAGAIN),
                ),
            ];
            each_says(&mut host, (image(), 1), &rows, &texts);
            stop(host)
        },
    )
}

/// `RLIMIT_FSIZE`: what has room goes in. Whoever had more for a full file hears of that by SIGXFSZ, but for `copy_file_range`, which hears only if nothing
/// has room. Real Linux says so in the record of `moving_limits`.
#[test]
fn a_limit_holds_for_what_comes() {
    alone("between::tests::a_limit_holds_for_what_comes", || {
        const FSIZE: u32 = 1;
        const BLOCK: u32 = 0;
        const OUT: u32 = THREE;
        const INTO: u32 = FOUR;
        let mut host = boot_on(1);
        let mut texts = Texts::default();
        // SIGXFSZ alone, and a limit of 4 twice, each as a record of Linux's. Then a place, and how long nobody waits.
        let signal = texts.at("\0\0\0\u{1}\0\0\0");
        let four = texts.at("\u{4}\0\0\0\0\0\0\0\u{4}\0\0\0\0\0\0");
        let places = texts.at("\u{3}\0\0\0\0\0\0");
        let ends = texts.at(PLACES);
        let [from, to, text] = ["from", "to", "abcdef"].map(|text| texts.at(text));
        let at_once = texts.at(PLACES);
        let pending = call(SYS_RT_SIGPENDING, [TO, 8]);
        let takes = call(SYS_RT_SIGTIMEDWAIT, [signal, 0, at_once, 8]);
        let sends = |len| call(SYS_SENDFILE, [TWO, ONE, 0, len]);
        let goes = |len| moves(SYS_SPLICE, [OUT, 0], [TWO, 0], len, DOESNT_WAIT);
        let too_long = no(Errno::EFBIG);
        const SIGXFSZ: i64 = 25;
        let rows = [
            opens(from, O_CREAT | RDWR, ONE),
            opens(to, O_CREAT | RDWR, TWO),
            ("pipe", call(SYS_PIPE, [ends]), 0),
            writes("six bytes", ONE, text, 6),
            writes("six more", INTO, text, 6),
            (
                "it waits",
                call(SYS_RT_SIGPROCMASK, [BLOCK, signal, 0, 8]),
                0,
            ),
            ("a limit", call(SYS_PRLIMIT64, [0, FSIZE, four, 0]), 0),
            goes_to(ONE, 0),
            copies("what has room", ONE, TWO, 9, 4),
            (
                "in one file, and what has room is in front",
                moves(SYS_COPY_FILE_RANGE, [ONE, 0], [ONE, places], 9, 0),
                1,
            ),
            goes_to(TWO, 3),
            ("there is no more", sends(9), 1),
            ("which signals", pending, 0),
            writes("none yet", 1, TO, 8),
            copies("no bytes behind it", ONE, TWO, 0, too_long),
            ("its signal", takes, SIGXFSZ),
            goes_to(ONE, 0),
            copies("nothing has room", ONE, TWO, 9, too_long),
            ("its signal", takes, SIGXFSZ),
            goes_to(TWO, 2),
            ("some is sent", sends(9), 2),
            ("the signal for the rest", takes, SIGXFSZ),
            goes_to(TWO, 2),
            ("some goes", goes(9), 2),
            ("its signal", takes, SIGXFSZ),
            ("nothing goes", goes(9), too_long),
            ("its signal", takes, SIGXFSZ),
            goes_to(TWO, 0),
            ("the rest goes", goes(9), 4),
            ("which signals", pending, 0),
            writes("none any more", 1, TO, 8),
        ];
        let said = each_says(&mut host, (image(), 1), &rows, &texts);
        assert_eq!(said, [0; 16], "which signals wait");
        stop(host)
    })
}

/// A device gives as much as is asked for, or nothing at all, and takes everything, or nothing at all. A place for it stays what the program has said.
///
/// The ladder's `devices_between` has every answer of Linux's. What isn't in it was asked on Linux 6.12: `/dev/random`, and `O_APPEND`.
#[test]
fn devices_give_and_take() {
    alone("between::tests::devices_give_and_take", || {
        const FILE: u32 = ONE;
        const ZERO: u32 = TWO;
        const FULL: u32 = THREE;
        const NULL: u32 = FOUR;
        const RANDOM: u32 = 7;
        const FOLDER: u32 = 8;
        const OUT: u32 = 9;
        const INTO: u32 = 10;
        const LOG: u32 = 11;
        let mut host = boot_on(1);
        let mut texts = Texts::default();
        // At the front, where a number of 64 bits may be.
        let nine = texts.at("\u{9}\0\0\0\0\0\0");
        let ends = texts.at(PLACES);
        let paths = [
            "file",
            "/dev/zero",
            "/dev/full",
            "/dev/null",
            "/dev/random",
            "/folder",
            "abcdef",
        ];
        let [file, zero, full, null, random, folder, text] = paths.map(|text| texts.at(text));
        let sends = |from, to, len| call(SYS_SENDFILE, [to, from, 0, len]);
        let goes = |from, to, len| moves(SYS_SPLICE, [from, 0], [to, 0], len, DOESNT_WAIT);
        let refused = no(Errno::EINVAL);
        let rows = [
            &[
                opens(file, O_CREAT | RDWR, FILE),
                opens(zero, RDWR, ZERO),
                opens(full, RDWR, FULL),
                opens(null, RDWR, NULL),
                opens(random, RDWR, RANDOM),
                opens(folder, 0, FOLDER),
                ("pipe", call(SYS_PIPE, [ends]), 0),
                opens(null, O_APPEND | RDWR, LOG),
                writes("six bytes", FILE, text, 6),
                goes_to(FILE, 1),
                // Into a file, at a place that the program gives, which stays.
                ("zeros", call(SYS_SENDFILE, [FILE, ZERO, nine, 2]), 2),
                writes("the place", 1, nine, 8),
                ("zeros of the full one", sends(FULL, FILE, 1), 1),
                ("null gives nothing", sends(NULL, FILE, 1), refused),
                (
                    "null gives nothing, also to a pipe",
                    goes(NULL, INTO, 1),
                    refused,
                ),
                ("nothing of a folder", sends(FOLDER, FILE, 0), 0),
                ("one byte of a folder", sends(FOLDER, FILE, 1), refused),
                ("random bytes", sends(RANDOM, NULL, 5_000), 5_000),
                // Through the pipe, and into nowhere.
                ("two pages and a bit", goes(ZERO, INTO, 9_000), 9_000),
                ("random bytes too", goes(RANDOM, INTO, 9), 9),
                ("full takes nothing", goes(OUT, FULL, 9), refused),
                ("a log takes nothing", goes(OUT, LOG, 9), refused),
                ("null takes some", goes(OUT, NULL, 5_000), 5_000),
                (
                    "zero takes some, at a place",
                    moves(SYS_SPLICE, [OUT, 0], [ZERO, nine], 1_000, 0),
                    1_000,
                ),
                writes("the place again", 1, nine, 8),
                ("random takes the rest", goes(OUT, RANDOM, 9_999), 3_009),
                ("it's empty", goes(OUT, NULL, 9), no(Errno::EAGAIN)),
                // From a file it's as much as that has.
                goes_to(FILE, 1),
                ("into the full one", sends(FILE, FULL, 9), refused),
                ("nothing into the full one", sends(FILE, FULL, 0), 0),
                ("into the other one", sends(FILE, ZERO, 9), 5),
                stands("the file's position", FILE, 6),
                ("nobody writes", call(SYS_CLOSE, [INTO]), 0),
                ("its end", goes(OUT, NULL, 9), 0),
            ][..],
            &shows(FILE, 6),
        ]
        .concat();
        let said = each_says(&mut host, (image(), 1), &rows, &texts);
        let nine = [9, 0, 0, 0, 0, 0, 0, 0];
        let want = [&nine[..], &nine, b"a\0\0\0ef"].concat();
        assert_eq!(said, want, "the place, twice, and what is in the file");
        stop(host)
    })
}
