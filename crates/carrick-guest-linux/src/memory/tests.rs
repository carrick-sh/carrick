//! Whole programs on the fake CPU that map a file of an image. What each call answers was asked on Linux 6.12 (x86-64), with a
//! file, a folder, a pipe and the null device.
extern crate std;

use crate::{
    calls::{DATA, F_SETFL, PAGE, Texts, boot_on, call, forks, maps, no, program, runs, runs_in},
    read::tests::{numbers, words},
};
use carrick_ladder::{
    alone::alone,
    fake_cpu::Step,
    hosted::{ROOM, Slow, launch_linux_in, stop},
};
use carrick_linux_abi::{Errno, x86_64::*};
use carrick_wire::{End, How, News, bytes_of};
use std::vec::Vec;

const P: u32 = PAGE as u32;
const READ: u32 = 1;
const WRITE: u32 = 2;
const SHARED: u32 = 1;
const PRIVATE: u32 = 2;
/// Shared, and a flag that nobody knows is a mistake.
const VALIDATE: u32 = 3;
const DROPPABLE: u32 = 8;
const FIXED: u32 = 0x10;
const ANONYMOUS: u32 = 0x20;
/// `MAP_32BIT`. On arm64 it's a bit that means nothing.
const LOW: u32 = 0x40;
const GROWSDOWN: u32 = 0x100;
const UNKNOWN: u32 = 0x200;
const LOCKED: u32 = 0x2000;
const HUGETLB: u32 = 0x4_0000;
const SYNC: u32 = 0x8_0000;
const LARGE: u32 = PRIVATE | ANONYMOUS | HUGETLB;
const IF_FREE: u32 = 0x10_0000;
const O_PATH: u32 = 0o10_000_000;
/// Nothing is there at first.
const FREE: u32 = 0x1000_0000;
/// The null device, open for reading, standard output, and the null device once more, open for writing.
const NULL: u32 = 0;
const OUT: u32 = 1;
const NULL_TO_WRITE: u32 = 2;
/// The first that a program opens.
const FILE: u32 = 3;

/// Which mistake comes first. Nothing changes at a fixed place if the call is refused.
#[test]
fn a_mistake_with_a_file_is_linuxs() {
    const FOLDER: u32 = 4;
    const PLACE: u32 = 5;
    const PIPE: u32 = 6;
    const PIPE_TO_WRITE: u32 = 7;
    const MISSING: u32 = 99;
    alone("memory::tests::a_mistake_with_a_file_is_linuxs", || {
        let mut texts = Texts::default();
        let (file, folder) = (texts.at("/numbers"), texts.at("/folder"));
        let two = DATA + 1024;
        let opens = [
            call(SYS_OPEN, [file, 0]),
            call(SYS_OPEN, [folder, 0]),
            call(SYS_OPEN, [file, O_PATH]),
            call(SYS_PIPE2, [two, 0]),
            maps(FREE, P, READ, PRIVATE | FIXED, FILE, 1),
        ];
        let there = i64::from(FREE);
        let refused = [
            // What it is.
            (0, P, READ, PRIVATE, FOLDER, 0, Errno::ENODEV),
            (0, P, READ, PRIVATE, PIPE, 0, Errno::ENODEV),
            (0, P, READ, PRIVATE, NULL, 0, Errno::ENODEV),
            (0, P, READ, SHARED, FOLDER, 0, Errno::ENODEV),
            (0, P, READ, PRIVATE, PLACE, 0, Errno::EBADF),
            (0, P, READ, PRIVATE, MISSING, 0, Errno::EBADF),
            (0, 0, READ, PRIVATE, MISSING, 0, Errno::EBADF),
            (0, 0, READ, PRIVATE, FOLDER, 0, Errno::EINVAL),
            // How it's open, which comes before that.
            (0, P, READ, PRIVATE, PIPE_TO_WRITE, 0, Errno::EACCES),
            (0, P, READ, SHARED, NULL_TO_WRITE, 0, Errno::EACCES),
            (0, P, 0, PRIVATE, OUT, 0, Errno::EACCES),
            (0, P, WRITE, SHARED, FILE, 0, Errno::EACCES),
            (0, P, WRITE, SHARED, FOLDER, 0, Errno::EACCES),
            // Its kind comes before both.
            (0, P, READ, 0, FILE, 0, Errno::EINVAL),
            (0, P, READ, 0, PIPE_TO_WRITE, 0, Errno::EINVAL),
            (0, P, READ, DROPPABLE, FILE, 0, Errno::EINVAL),
            // And so does a flag that nobody knows, if it asks for that.
            (0, P, READ, VALIDATE | UNKNOWN, FILE, 0, Errno::EOPNOTSUPP),
            (0, P, READ, VALIDATE | SYNC, FILE, 0, Errno::EOPNOTSUPP),
            (0, P, WRITE, VALIDATE | UNKNOWN, FILE, 0, Errno::EOPNOTSUPP),
            (
                0,
                P,
                READ,
                VALIDATE | UNKNOWN | GROWSDOWN,
                FOLDER,
                0,
                Errno::EOPNOTSUPP,
            ),
            (
                0,
                P,
                READ,
                VALIDATE | UNKNOWN,
                PIPE_TO_WRITE,
                0,
                Errno::EOPNOTSUPP,
            ),
            (0, P, WRITE, VALIDATE, FILE, 0, Errno::EACCES),
            // After all of these comes that it can't grow downwards.
            (0, P, READ, PRIVATE | GROWSDOWN, FILE, 0, Errno::EINVAL),
            (0, P, READ, SHARED | GROWSDOWN, FILE, 0, Errno::EINVAL),
            (0, P, WRITE, SHARED | GROWSDOWN, FILE, 0, Errno::EACCES),
            (
                0,
                P,
                READ,
                PRIVATE | GROWSDOWN,
                PIPE_TO_WRITE,
                0,
                Errno::EACCES,
            ),
            (0, P, READ, PRIVATE | GROWSDOWN, FOLDER, 0, Errno::ENODEV),
            // And before that, how far it reaches. Only a file has to end before 2^63.
            (0, 2 * P, READ, PRIVATE, FILE, -1, Errno::EOVERFLOW),
            (0, P, READ, PRIVATE, FILE, -2, Errno::EOVERFLOW),
            (0, P, WRITE, SHARED, FILE, -2, Errno::EOVERFLOW),
            (0, P, READ, 0, FILE, -2, Errno::EOVERFLOW),
            (0, P, READ, PRIVATE, FOLDER, -1, Errno::EOVERFLOW),
            (0, P, READ, PRIVATE, FOLDER, -2, Errno::ENODEV),
            // Or large pages. They need no descriptor.
            (0, P, READ, LARGE, NULL, -1, Errno::EOVERFLOW),
            (0, P, READ, LARGE & !PRIVATE, NULL, -1, Errno::EOVERFLOW),
            (FREE, P, READ, LARGE | IF_FREE, NULL, -1, Errno::EEXIST),
            // There are none, and none that have to be low either.
            (0, P, READ, LARGE, NULL, 0, Errno::ENOMEM),
            (0, P, READ, LARGE | LOW, NULL, 0, Errno::ENOMEM),
            (FREE, P, READ, LARGE | FIXED, NULL, -512, Errno::EOVERFLOW),
            // The place comes first of all.
            (0, 2 * P, READ, PRIVATE | FIXED, FILE, -1, Errno::EPERM),
            (FREE, P, READ, PRIVATE | IF_FREE, FILE, -1, Errno::EEXIST),
            (FREE, P, READ, PRIVATE | IF_FREE, FOLDER, 0, Errno::EEXIST),
            (0, 64 << 20, READ, PRIVATE | LOCKED, FILE, -1, Errno::EAGAIN),
            // No file has large pages.
            (0, P, READ, PRIVATE | HUGETLB, FILE, 0, Errno::EINVAL),
            (
                0,
                P,
                READ,
                PRIVATE | HUGETLB | FIXED,
                FILE,
                0,
                Errno::EINVAL,
            ),
            (0, P, READ, PRIVATE | HUGETLB, PLACE, 0, Errno::EBADF),
            // At a place that somebody has.
            (FREE, P, READ, PRIVATE | FIXED, FOLDER, 0, Errno::ENODEV),
            (FREE, P, READ, SHARED | FIXED, OUT, 0, Errno::EACCES),
            (FREE, P, WRITE, SHARED | FIXED, FILE, 0, Errno::EACCES),
            (FREE, P, READ, PRIVATE | FIXED, FILE, -1, Errno::EOVERFLOW),
        ];
        let mut host = boot_on(1);
        let image = || numbers(1280);
        // A program has room for so many steps.
        for (job, some) in refused.chunks(20).enumerate() {
            let calls = some.iter().map(|&(at, len, rights, flags, fd, from, _)| {
                maps(at, len, rights, flags, fd, from)
            });
            let still_there = call(SYS_WRITE, [OUT, FREE, 8]);
            let steps: Vec<_> = opens
                .into_iter()
                .chain(calls)
                .chain([still_there])
                .collect();
            let payload = program(&steps, &texts.0);
            let (out, answers) = runs_in(&mut host, image(), job as u32 + 1, &payload);
            assert_eq!(answers[..5], [3, 4, 5, 0, there], "what it opens");
            for (one, answer) in some.iter().zip(&answers[5..]) {
                assert_eq!(*answer, no(one.6), "{one:?}")
            }
            assert_eq!(words(&out), [512], "what was there stays")
        }
        // None of these is a mistake.
        let good = [
            (PRIVATE, READ | WRITE, 0),
            (SHARED, READ, 0),
            (SHARED | PRIVATE, READ, 0),
            (PRIVATE, 0, 0),
            // Far behind the end.
            (PRIVATE, READ, 0x7fff),
            (PRIVATE | 0x800, READ, 0),
            // Without a file nobody looks at the offset.
            (PRIVATE | ANONYMOUS, READ, -1),
        ];
        let calls =
            good.map(|(flags, rights, from)| maps(FREE, P, rights, flags | FIXED, FILE, from));
        let steps = [&opens[..], &calls].concat();
        let payload = program(&steps, &texts.0);
        let (_, answers) = runs_in(&mut host, image(), 9, &payload);
        assert_eq!(answers[5..], [there; 7], "{good:?}");
        stop(host)
    })
}

/// A process has as many addresses as it may have. It still hears first what is wrong with a file, or with large pages, and of the limit
/// only if nothing is.
/// Whatever was at a fixed place stays.
#[test]
fn a_limit_comes_after_a_files_mistakes() {
    const RLIMIT_AS: u32 = 9;
    const FOLDER: u32 = 4;
    alone(
        "memory::tests::a_limit_comes_after_a_files_mistakes",
        || {
            let mut texts = Texts::default();
            let (file, folder) = (texts.at("/numbers"), texts.at("/folder"));
            texts.0.resize(64, 0);
            let one_page = DATA + 64;
            texts.0.extend([PAGE as u64; 2].iter().flat_map(bytes_of));
            let steps = [
                call(SYS_OPEN, [file, 0]),
                call(SYS_OPEN, [folder, 0]),
                maps(FREE, P, READ, PRIVATE | FIXED, FILE, 1),
                call(SYS_PRLIMIT64, [0, RLIMIT_AS, one_page, 0]),
            ];
            let all = [
                (WRITE, SHARED, FILE, 0, Errno::EACCES),
                (WRITE, SHARED, FOLDER, 0, Errno::EACCES),
                (READ, PRIVATE, FOLDER, 0, Errno::ENODEV),
                (READ, PRIVATE, NULL, 0, Errno::ENODEV),
                (READ, SHARED, NULL_TO_WRITE, 0, Errno::EACCES),
                (READ, 0, FILE, 0, Errno::EINVAL),
                (READ, PRIVATE | GROWSDOWN, FILE, 0, Errno::EINVAL),
                (READ, VALIDATE | UNKNOWN, FILE, 0, Errno::EOPNOTSUPP),
                (READ, PRIVATE, FILE, -2, Errno::EOVERFLOW),
                (READ, LARGE, NULL, -1, Errno::EOVERFLOW),
                (READ, LARGE | GROWSDOWN, NULL, 0, Errno::EINVAL),
                (READ, LARGE, NULL, 1, Errno::ENOMEM),
                (READ, PRIVATE, FILE, 0, Errno::ENOMEM),
                (READ, SHARED, FILE, 0, Errno::ENOMEM),
            ];
            let calls = all.iter().flat_map(|&(rights, flags, fd, from, _)| {
                [(0, flags), (FREE, flags | FIXED)]
                    .map(|(at, flags)| maps(at, P, rights, flags, fd, from))
            });
            let still_there = call(SYS_WRITE, [OUT, FREE, 8]);
            let steps: Vec<_> = steps
                .into_iter()
                .chain(calls)
                .chain([still_there])
                .collect();
            let mut host = boot_on(1);
            let payload = program(&steps, &texts.0);
            let (out, answers) = runs_in(&mut host, numbers(1280), 1, &payload);
            assert_eq!(answers[..4], [3, 4, i64::from(FREE), 0], "before the calls");
            for (one, both) in all.iter().zip(answers[4..].chunks(2)) {
                assert_eq!(both, [no(one.4); 2], "anywhere, and at a place: {one:?}")
            }
            assert_eq!(words(&out), [512], "what was there stays");
            stop(host)
        },
    )
}
/// A process says that it gets no new code. A file can still be code, but nobody may write to that, and a page that wasn't code never
/// becomes it. What a file has against any mapping comes first: the null device and a pipe have no pages. Linux 7.0 says EPERM about
/// the pipe.
#[test]
fn a_file_brings_no_new_code() {
    const RUN: u32 = 4;
    const ALL: u32 = READ | WRITE | RUN;
    alone("memory::tests::a_file_brings_no_new_code", || {
        let mut texts = Texts::default();
        let path = texts.at("/numbers");
        let its = |at, rights, flags, fd| maps(at, P, rights, flags | FIXED, fd, 0);
        let there = |page: u32| i64::from(FREE + page * P);
        let refused = no(Errno::EACCES);
        let steps = [
            (call(SYS_PRCTL, [65, 1]), 0),
            (call(SYS_OPEN, [path, 0]), FILE.into()),
            (call(SYS_PIPE2, [DATA + 1024, 0]), 0),
            (its(FREE, READ, PRIVATE, FILE), there(0)),
            (its(FREE + P, READ | RUN, PRIVATE, FILE), there(1)),
            (its(FREE + 2 * P, READ | RUN, SHARED, FILE), there(2)),
            (its(FREE + 3 * P, ALL, PRIVATE, FILE), refused),
            (its(FREE + 3 * P, ALL, PRIVATE, NULL), no(Errno::ENODEV)),
            (its(FREE + 3 * P, ALL, PRIVATE, 4), no(Errno::ENODEV)),
            (its(FREE + 3 * P, ALL, 0, FILE), no(Errno::EINVAL)),
            (call(SYS_MPROTECT, [FREE, P, READ | RUN]), refused),
            (call(SYS_MPROTECT, [FREE + P, P, READ | RUN]), 0),
            (call(SYS_MPROTECT, [FREE + P, P, ALL]), refused),
        ];
        let mut host = boot_on(1);
        let payload = program(&steps.map(|(step, _)| step), &texts.0);
        let (_, answers) = runs_in(&mut host, numbers(1280), 1, &payload);
        for (n, ((step, want), was)) in steps.iter().zip(&answers).enumerate() {
            assert_eq!(was, want, "step {n}: {step:?}")
        }
        stop(host)
    })
}

/// The kernel copies to and from a file's pages for the program. It goes the same way as the program itself: a page is copied
/// before anybody writes there, and nothing is behind the last one. The file stays as it is, and it stays when it's closed.
#[test]
fn a_call_uses_a_files_pages() {
    /// Private, four pages of a file that has two and a half.
    const OWN: u32 = FREE;
    /// The same ones, shared.
    const ALL: u32 = FREE + 4 * P;
    alone("memory::tests::a_call_uses_a_files_pages", || {
        let mut texts = Texts::default();
        let path = texts.at("/numbers");
        let two = DATA + 1024;
        let shows = |at: u32, words: u32| call(SYS_WRITE, [OUT, at, 8 * words]);
        let fault = no(Errno::EFAULT);
        let steps = [
            (call(SYS_OPEN, [path, 0]), FILE.into()),
            (
                maps(OWN, 4 * P, READ | WRITE, PRIVATE | FIXED, FILE, 0),
                OWN.into(),
            ),
            (maps(ALL, 4 * P, READ, SHARED | FIXED, FILE, 0), ALL.into()),
            (shows(OWN + P, 2), 16),
            // The last word of the file, and what is behind it.
            (shows(OWN + 2 * P + 2040, 2), 16),
            (shows(OWN + 3 * P, 1), fault),
            (shows(ALL + 3 * P, 1), fault),
            // A read into a page that somebody has read, one that nobody has touched, one behind the last, and a shared one.
            (call(SYS_PREAD64, [FILE, OWN + P, 8, 80]), 8),
            (call(SYS_PREAD64, [FILE, OWN + 8, 8, 88]), 8),
            (call(SYS_PREAD64, [FILE, OWN + 3 * P, 8, 0]), fault),
            (call(SYS_PREAD64, [FILE, ALL, 8, 80]), fault),
            // As far as there are pages.
            (call(SYS_PREAD64, [FILE, OWN + 3 * P - 8, 16, 96]), 8),
            (shows(OWN + P, 2), 16),
            (shows(OWN, 3), 24),
            (shows(OWN + 3 * P - 8, 1), 8),
            (shows(ALL + P, 2), 16),
            (shows(ALL, 3), 24),
            (shows(ALL + 3 * P - 8, 1), 8),
            // A path, two numbers and a pipe's bytes.
            (call(SYS_OPEN, [OWN + 3 * P, 0]), fault),
            (call(SYS_PIPE2, [OWN + 3 * P, 0]), fault),
            (call(SYS_PIPE2, [two, 0]), 0),
            (call(SYS_WRITE, [5, ALL + 3 * P, 8]), fault),
            (call(SYS_WRITE, [5, ALL + 2 * P, 8]), 8),
            (call(SYS_READ, [4, ALL, 8]), fault),
            (call(SYS_READ, [4, OWN + 2 * P, 8]), 8),
            // Nobody may write to the shared ones, now or later. What came before them has its new rights.
            (
                call(SYS_MPROTECT, [ALL, P, READ | WRITE]),
                no(Errno::EACCES),
            ),
            (call(SYS_MPROTECT, [OWN, 4 * P, READ]), 0),
            (
                call(SYS_MPROTECT, [OWN, 8 * P, READ | WRITE]),
                no(Errno::EACCES),
            ),
            (call(SYS_PREAD64, [FILE, OWN + 16, 8, 0]), 8),
            (call(SYS_MUNMAP, [OWN + 3 * P, P]), 0),
            (
                call(SYS_MPROTECT, [OWN, 8 * P, READ | WRITE]),
                no(Errno::ENOMEM),
            ),
            (call(SYS_CLOSE, [FILE]), 0),
            (shows(OWN, 3), 24),
            (shows(ALL + 2 * P, 1), 8),
            (call(SYS_FCNTL, [FILE, F_SETFL, 0]), no(Errno::EBADF)),
        ];
        let mut host = boot_on(1);
        let image = numbers(1280);
        let payload = program(&steps.map(|(step, _)| step), &texts.0);
        let (out, answers) = runs_in(&mut host, image, 1, &payload);
        for (n, ((step, want), was)) in steps.iter().zip(&answers).enumerate() {
            assert_eq!(was, want, "step {n}: {step:?}")
        }
        let want = [
            &[512, 513, 1279, 0][..],
            &[10, 513, 0, 11, 2, 12],
            &[512, 513, 0, 1, 2, 0],
            &[0, 11, 0, 1024],
        ];
        assert_eq!(words(&out), want.concat(), "what is in the pages");
        stop(host)
    })
}

/// How a program ends that uses a page of a file. `rights` are what it asks `mprotect` for after it has mapped it.
#[test]
fn behind_the_end_is_sigbus() {
    const SIGBUS: u32 = 7;
    const SIGSEGV: u32 = 11;
    alone("memory::tests::behind_the_end_is_sigbus", || {
        let mut texts = Texts::default();
        let path = texts.at("/numbers");
        let mut host = boot_on(1);
        let image = || numbers(1280);
        let last = u64::from(FREE + 3 * P - 8);
        let behind = u64::from(FREE + 3 * P);
        let hole = u64::from(FREE + 4 * P);
        let faults = |code| End {
            how: How::Faulted,
            code,
        };
        let well = End {
            how: How::Exited,
            code: 0,
        };
        let cases = [
            (PRIVATE, READ, Step::Load(last), well),
            (PRIVATE, READ, Step::Load(behind), faults(SIGBUS)),
            (SHARED, READ, Step::Load(behind), faults(SIGBUS)),
            (PRIVATE, READ | WRITE, Step::Store(last, 1), well),
            (
                PRIVATE,
                READ | WRITE,
                Step::Store(behind, 1),
                faults(SIGBUS),
            ),
            // Its own mistakes are still SIGSEGV.
            (PRIVATE, READ, Step::Store(behind, 1), faults(SIGSEGV)),
            (PRIVATE, READ, Step::Store(last, 1), faults(SIGSEGV)),
            (PRIVATE, 0, Step::Load(behind), faults(SIGSEGV)),
            (PRIVATE, READ, Step::Load(hole), faults(SIGSEGV)),
        ];
        for (job, (kind, rights, touch, end)) in cases.into_iter().enumerate() {
            let job = job as u32 + 1;
            let steps = [
                call(SYS_OPEN, [path, 0]),
                maps(FREE, 4 * P, READ, kind | FIXED, FILE, 0),
                call(SYS_MPROTECT, [FREE, 4 * P, rights]),
                touch,
            ];
            let mut slow = Slow::new(ROOM);
            let payload = program(&steps, &texts.0);
            launch_linux_in(&mut host, image(), job, [0, 0, 0], &payload);
            slow.serve(&mut host, |_, _| ());
            let was = slow.news.last();
            assert_eq!(
                was,
                Some(&(job, News::Ended(end))),
                "{kind} {rights} {touch:?}"
            )
        }
        stop(host)
    })
}

/// Two mappings, each with three quarters of the machine's memory, become one. If somebody may write there, that is too much for
/// a fork. Zeros are forgotten when nobody may any more, and a file isn't.
#[test]
fn a_files_promise_stays() {
    const MUCH: u32 = 48 << 20;
    alone("memory::tests::a_files_promise_stays", || {
        let mut texts = Texts::default();
        let path = texts.at("/numbers");
        let mut host = boot_on(1);
        let image = || numbers(8);
        let too_much = no(Errno::ENOMEM);
        let both = READ | WRITE;
        let opens = call(SYS_MPROTECT, [FREE, 2 * MUCH, both]);
        // A fork writes down its child's answer first, and here there is no child.
        let no_fork = (call(SYS_FORK, []), &[0, too_much][..]);
        let cases = [
            (PRIVATE, &[no_fork, (opens, &[0])][..]),
            (PRIVATE | ANONYMOUS, &[(opens, &[too_much])]),
        ];
        for (job, (flags, then)) in cases.into_iter().enumerate() {
            let next = (MUCH / P) as i16;
            let opened = [FILE, FREE, FREE + MUCH].map(i64::from);
            let first = [
                (call(SYS_OPEN, [path, 0]), &opened[..1]),
                (
                    maps(FREE, MUCH, both, flags | FIXED, FILE, 0),
                    &opened[1..2],
                ),
                (
                    maps(FREE + MUCH, MUCH, both, flags | FIXED, FILE, next),
                    &opened[2..],
                ),
                no_fork,
                (call(SYS_MPROTECT, [FREE, 2 * MUCH, READ]), &[0]),
            ];
            let (steps, want): (Vec<_>, Vec<_>) = [&first, then].concat().into_iter().unzip();
            let payload = program(&steps, &texts.0);
            let (_, answers) = runs_in(&mut host, image(), job as u32 + 1, &payload);
            assert_eq!(answers, want.concat(), "{flags:#x}")
        }
        stop(host)
    })
}

/// What a program does, and what the kernel answers, if it's a call.
type Asks = (Step, Option<i64>);
/// What `mmap` answers for memory that programs share, asked on Linux 6.12. It takes no descriptor and no offset. There has to
/// be memory for all of it at once, whatever its rights are, and what was at its place doesn't count for it. If there isn't
/// enough, that is gone all the same.
#[test]
fn a_mistake_with_shared_memory_is_linuxs() {
    const NOWHERE: u32 = 99;
    const NO_RESERVE: u32 = 0x4000;
    /// More than the machine has.
    const TOO_MUCH: u32 = 96 << 20;
    /// Not on its own, but with as much again.
    const MUCH: u32 = 48 << 20;
    const BOTH: u32 = READ | WRITE;
    const FRESH: u32 = SHARED | ANONYMOUS;
    alone(
        "memory::tests::a_mistake_with_shared_memory_is_linuxs",
        || {
            let mut host = boot_on(1);
            let (there, too_much) = (i64::from(FREE), no(Errno::ENOMEM));
            let shows = call(SYS_WRITE, [OUT, FREE, 8]);
            let own = maps(FREE, P, BOTH, PRIVATE | FIXED | ANONYMOUS, 0, 0);
            let mark = Step::Store(FREE.into(), 7);
            let shared = |len, rights, flags| maps(FREE, len, rights, FRESH | flags, NOWHERE, 0);
            let large = |at, flags, from| {
                let flags = FRESH | HUGETLB | flags;
                maps(at, TOO_MUCH, BOTH, flags, NOWHERE, from)
            };
            let cases: [(&str, &[Asks]); 7] = [
                (
                    "any descriptor and any offset",
                    &[
                        (maps(FREE, P, BOTH, FRESH | FIXED, NOWHERE, 5), Some(there)),
                        (mark, None),
                        (shows, Some(8)),
                        (
                            maps(FREE, P, BOTH, FRESH | IF_FREE, 0, 0),
                            Some(no(Errno::EEXIST)),
                        ),
                        (maps(0, 0, BOTH, FRESH, 0, 0), Some(no(Errno::EINVAL))),
                    ],
                ),
                (
                    "too much, whatever its rights are",
                    &[
                        (shared(TOO_MUCH, 0, 0), Some(too_much)),
                        (shared(TOO_MUCH, READ, 0), Some(too_much)),
                        (shared(TOO_MUCH, BOTH, 0), Some(too_much)),
                        (shared(TOO_MUCH, BOTH, NO_RESERVE | FIXED), Some(there)),
                        (call(SYS_MPROTECT, [FREE, TOO_MUCH, READ]), Some(0)),
                        (call(SYS_MPROTECT, [FREE, TOO_MUCH, BOTH]), Some(0)),
                    ],
                ),
                (
                    "what was there is gone",
                    &[
                        (own, Some(there)),
                        (mark, None),
                        (shared(TOO_MUCH, BOTH, FIXED), Some(too_much)),
                        (shows, Some(no(Errno::EFAULT))),
                    ],
                ),
                (
                    "too much of large pages, from inside one",
                    &[
                        (own, Some(there)),
                        (mark, None),
                        (large(FREE, FIXED, 1), Some(no(Errno::EINVAL))),
                        (shows, Some(no(Errno::EFAULT))),
                        (large(0, 0, 511), Some(no(Errno::EINVAL))),
                        (large(0, 0, 512), Some(too_much)),
                    ],
                ),
                (
                    "of its own, what was there stays",
                    &[
                        (own, Some(there)),
                        (mark, None),
                        (
                            maps(FREE, TOO_MUCH, BOTH, PRIVATE | FIXED | ANONYMOUS, 0, 0),
                            Some(too_much),
                        ),
                        (shows, Some(8)),
                    ],
                ),
                (
                    "over what was promised already",
                    &[
                        (
                            maps(FREE, MUCH, BOTH, PRIVATE | FIXED | ANONYMOUS, 0, 0),
                            Some(there),
                        ),
                        (
                            maps(FREE + MUCH, MUCH, BOTH, PRIVATE | FIXED | ANONYMOUS, 1, 0),
                            Some(there + i64::from(MUCH)),
                        ),
                        (shared(2 * MUCH, BOTH, FIXED), Some(too_much)),
                    ],
                ),
                (
                    "a fork promises nothing more",
                    &[
                        (shared(MUCH, BOTH, FIXED), Some(there)),
                        (
                            maps(FREE + MUCH, MUCH, BOTH, FRESH | FIXED, 0, 0),
                            Some(there + i64::from(MUCH)),
                        ),
                        (call(SYS_MPROTECT, [FREE, 2 * MUCH, READ]), Some(0)),
                        (call(SYS_MPROTECT, [FREE, 2 * MUCH, BOTH]), Some(0)),
                    ],
                ),
            ];
            for (job, (what, steps)) in cases.into_iter().enumerate() {
                let (steps, want): (Vec<_>, Vec<_>) = steps.iter().copied().unzip();
                let payload = program(&steps, &[]);
                let (_, answers) = runs(&mut host, job as u32 + 1, &payload);
                let want: Vec<_> = want.into_iter().flatten().collect();
                assert_eq!(answers, want, "{what}")
            }
            stop(host)
        },
    )
}
/// Nobody has touched some pages of shared memory when a program forks. What the child writes there, its parent sees, and what
/// it writes into a page that the parent had touched. A private page stays each one's own.
#[test]
fn a_childs_write_reaches_its_parent() {
    const SHARES: u32 = FREE;
    const OWN: u32 = FREE + 2 * P;
    const BOTH: u32 = READ | WRITE;
    alone("memory::tests::a_childs_write_reaches_its_parent", || {
        let mut host = boot_on(1);
        let at = |page: u32, word: u32| u64::from(SHARES + page * P + 8 * word);
        let shows = |page: u32| call(SYS_WRITE, [OUT, SHARES + page * P, 16]);
        let first = [
            maps(SHARES, 2 * P, BOTH, SHARED | ANONYMOUS | FIXED, 0, 0),
            maps(OWN, P, BOTH, PRIVATE | ANONYMOUS | FIXED, 0, 0),
            Step::Store(at(0, 0), 1),
            Step::Store(at(2, 0), 1),
        ];
        let child = [0, 1, 2].map(|page| Step::Store(at(page, 1), 2));
        // The parent waits until its child has ended.
        let waits = call(SYS_WAIT4, [u32::MAX, 0, 0, 0]);
        let parent = [waits, shows(0), shows(1), shows(2)];
        let steps = [&first[..], &forks(&child, &parent)].concat();
        let (out, _) = runs(&mut host, 1, &program(&steps, &[]));
        let want = [1, 2, 0, 2, 1, 0];
        assert_eq!(
            words(&out),
            want,
            "the parent's three pages, after its child"
        );
        stop(host)
    })
}
