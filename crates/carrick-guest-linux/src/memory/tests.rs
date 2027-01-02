//! Whole programs on the fake CPU that map a file of an image. What each call answers was asked on Linux 6.12 (x86-64), with a
//! file, a folder, a pipe and the null device.
extern crate std;

use crate::{
    calls::{
        DATA, F_SETFL, PAGE, Texts, boot_on, call, ends_with, forks, maps, no, program, runs,
        runs_in,
    },
    read::tests::{numbers, words},
};
use carrick_arch::OwnerCount;
use carrick_ladder::{
    alone::alone,
    fake_cpu::{FakeCpu, Step},
    hosted::{ROOM, Slow, launch_linux_in, stop},
};
use carrick_linux::Packer;
use carrick_linux_abi::{Errno, x86_64::*};
use carrick_wire::{End, How, News, bytes_of};
use std::{vec, vec::Vec};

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

/// Two pages of one file lie side by side. They are one mapping if both come from one open file, also through two descriptors, and two if the file
/// was opened twice. `mremap` makes only one mapping longer *(record: `opened_twice`)*.
#[test]
fn a_mapping_keeps_its_open_file() {
    const COPY: u32 = FILE + 1;
    const TWICE: u32 = FILE + 2;
    alone("memory::tests::a_mapping_keeps_its_open_file", || {
        let mut texts = Texts::default();
        let path = texts.at("/numbers");
        let page = |at: u32, nr: i16, kind: u32, fd: u32| {
            let at = at + u32::from(nr.cast_unsigned()) * P;
            (maps(at, P, READ, kind | FIXED, fd, nr), at.into())
        };
        let longer = |at: u32| call(SYS_MREMAP, [at, 2 * P, 3 * P, 0]);
        let fault = no(Errno::EFAULT);
        let mut steps = vec![
            (call(SYS_OPEN, [path, 0]), FILE.into()),
            (call(SYS_DUP, [FILE]), COPY.into()),
            (call(SYS_OPEN, [path, 0]), TWICE.into()),
        ];
        let three = FREE + 32 * P;
        for (kind, one) in [(PRIVATE, FREE), (SHARED, FREE + 16 * P)] {
            let two = one + 8 * P;
            steps.extend([
                page(one, 0, kind, FILE),
                page(one, 1, kind, COPY),
                (longer(one), one.into()),
                page(two, 0, kind, FILE),
                page(two, 1, kind, TWICE),
                (longer(two), fault),
                // It comes in between, and then it goes on with the same open file.
                page(two, 1, kind, FILE),
                (longer(two), two.into()),
                page(three, 0, kind, TWICE),
            ])
        }
        // Its number is given again, and that is another open file.
        steps.extend([
            (call(SYS_CLOSE, [TWICE]), 0),
            (call(SYS_OPEN, [path, 0]), TWICE.into()),
            page(three, 1, SHARED, TWICE),
            (longer(three), fault),
        ]);
        let mut host = boot_on(1);
        let calls: Vec<_> = steps.iter().map(|(step, _)| *step).collect();
        let payload = program(&calls, &texts.0);
        let (_, answers) = runs_in(&mut host, numbers(1280), 1, &payload);
        for (n, ((step, want), was)) in steps.iter().zip(&answers).enumerate() {
            assert_eq!(was, want, "step {n}: {step:?}")
        }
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

/// For the tests of a page's owners: the page's first place, and many others for it, also in other blocks of 2 MiB.
const PLACE: u32 = FREE;
/// Bare: in bytes, how far one block is from the next.
const BLOCK: u32 = 0x20_0000;
/// Shared memory of one page, with a 7 in it. The object has the page, and so has its first place.
fn one_shared_page() -> [Step; 2] {
    let page = maps(PLACE, P, READ | WRITE, SHARED | ANONYMOUS | FIXED, 0, 0);
    [page, Step::Store(PLACE.into(), 7)]
}
/// The same page is at this place too, once somebody touches it there (mremap(2), with an old length of 0).
fn one_more_place(to: u32) -> Step {
    moves(PLACE, 0, P, to)
}
fn moves(from: u32, old: u32, new: u32, to: u32) -> Step {
    const MAY_MOVE_TO: u32 = 1 | 2;
    let Step::Call([number, one, two]) = call(SYS_MREMAP, [from, old, new, MAY_MOVE_TO]) else {
        unreachable!("a call is one")
    };
    Step::Call([number | u64::from(to) << 32, one, two])
}
/// The page's word goes to the output. If the page isn't there yet, this touches it.
fn shows(place: u32) -> Step {
    call(SYS_WRITE, [OUT, place, 8])
}
/// Waits for a child, and shows how it ended.
fn hears() -> [Step; 2] {
    [call(SYS_WAIT4, [u32::MAX, DATA + 8, 0, 0]), shows(DATA + 8)]
}
/// A program that finds no memory for a page ends as after a SIGKILL.
const NO_MEMORY: u64 = 9;

/// The same answers as Linux's, but for the addresses *(record: `shared_writes`)*.
#[test]
fn a_sync_says_whether_there_is_a_hole() {
    alone("memory::tests::a_sync_says_whether_there_is_a_hole", || {
        const SYNC: u32 = 4;
        let syncs = |at, len, flags| call(SYS_MSYNC, [at, len, flags]);
        let steps = [
            (
                maps(PLACE, 4 * P, READ, PRIVATE | ANONYMOUS | FIXED, 0, 0),
                PLACE.into(),
            ),
            (syncs(PLACE, 4 * P, SYNC), 0),
            (syncs(PLACE + 1, P, SYNC), no(Errno::EINVAL)),
            (syncs(PLACE, 4 * P, SYNC | 1), no(Errno::EINVAL)),
            (call(SYS_MPROTECT, [PLACE + P, P, 0]), 0),
            (syncs(PLACE, 4 * P, 0), 0),
            (call(SYS_MUNMAP, [PLACE + 2 * P, P]), 0),
            (syncs(PLACE, 2 * P, SYNC), 0),
            (syncs(PLACE, 4 * P, SYNC), no(Errno::ENOMEM)),
            (syncs(PLACE, 3 * P, 1), no(Errno::ENOMEM)),
            // It begins in the middle of what is mapped.
            (syncs(PLACE + P, 2 * P, SYNC), no(Errno::ENOMEM)),
            (syncs(PLACE + 2 * P, P, SYNC), no(Errno::ENOMEM)),
            (syncs(PLACE + 2 * P, 0, SYNC), 0),
        ];
        let mut host = boot_on(1);
        let (_, answers) = runs(&mut host, 1, &program(&steps.map(|(step, _)| step), &[]));
        stop(host);
        assert_eq!(answers, steps.map(|(_, want)| want), "what `msync` says")
    })
}
/// A page counts its owners up to a limit. One more is refused, as if there were no memory, and the count stays exact: once one owner
/// goes, there is room for one, and not for two.
#[test]
fn a_page_has_only_so_many_owners() {
    alone("memory::tests::a_page_has_only_so_many_owners", || {
        let mut host = boot_on(1);
        FakeCpu::has_few_owners(OwnerCount(8));
        // With the object and the first place that is all of them.
        let near = |n: u32| PLACE + n * P;
        let far = |n: u32| PLACE + BLOCK + n * P;
        let mut steps = one_shared_page().to_vec();
        for place in (1..7).map(near) {
            steps.extend([one_more_place(place), shows(place)])
        }
        steps.extend((0..2).map(|n| one_more_place(far(n))));
        // Each child ends as it touches one more place, and says nothing.
        let ends_there = |place: u32| forks(&[shows(place), shows(DATA)], &hears());
        steps.extend(ends_there(far(0)));
        steps.push(call(SYS_MUNMAP, [near(3), P]));
        steps.push(shows(far(0)));
        steps.extend(ends_there(far(1)));
        let (out, _) = runs(&mut host, 1, &program(&steps, &[]));
        let want = [&[7; 6][..], &[NO_MEMORY, 7, NO_MEMORY]].concat();
        assert_eq!(words(&out), want, "who finds the page");

        // The same without a child: it ends there itself.
        let mut steps = one_shared_page().to_vec();
        for place in (1..8).map(near) {
            steps.extend([one_more_place(place), shows(place)])
        }
        let what = program(&steps, &[]);
        let (out, _, end) = ends_with(&mut host, 2, |host| {
            launch_linux_in(host, Packer::new(), 2, [0, 1, 0], &what)
        });
        let out_of_memory = News::Ended(End {
            how: How::OutOfMemory,
            code: 0,
        });
        assert_eq!((words(&out), end), (vec![7; 6], out_of_memory));
        // All frames have to be back when it stops.
        stop(host)
    })
}

/// After a fork both programs have one list of pages. Whoever changes it gets a list of its own, and that is one more owner for each page
/// in there. If a page has no room for those, that is as if there were no memory: a write ends its program, and a call says so.
/// Nothing has changed then, and what the new list had counted already is counted no more.
#[test]
fn a_list_of_ones_own_needs_room_for_its_owners() {
    const OWN: u32 = PLACE + 100 * P;
    /// Pages of the program's own, right before the block with the shared page.
    const BEFORE: u32 = PLACE - BLOCK;
    const ELSEWHERE: u32 = PLACE + 4 * BLOCK;
    const BOTH: u32 = READ | WRITE;
    const DONTNEED: u32 = 4;
    alone(
        "memory::tests::a_list_of_ones_own_needs_room_for_its_owners",
        || {
            let mut host = boot_on(1);
            FakeCpu::has_few_owners(OwnerCount(8));
            let near = |n: u32| PLACE + n * P;
            let far = |n: u32| PLACE + BLOCK + n * P;
            let own = |at: u32| maps(at, P, BOTH, PRIVATE | ANONYMOUS | FIXED, 0, 0);
            // The object has the page, and so have four places in one block: five owners. A second list with those would make nine.
            let mut first = one_shared_page().to_vec();
            for place in (1..4).map(near) {
                first.extend([one_more_place(place), shows(place)])
            }
            for at in [OWN, BEFORE] {
                first.extend([own(at), Step::Store(at.into(), 5)])
            }
            first.extend((0..4).map(|n| one_more_place(far(n))));
            first.push(one_more_place(near(4)));

            // A write needs a list, and so does one more place for the page in the same block. Then there is room for three more owners, and
            // not for four.
            let writes = forks(&[Step::Store(OWN.into(), 6), shows(OWN)], &hears());
            let touches = forks(&[shows(near(4)), shows(DATA)], &hears());
            let three_more = [0, 1, 2].map(|n| shows(far(n)));
            let one_more = forks(&[shows(far(3)), shows(DATA)], &hears());
            let steps = [
                &first[..],
                &writes,
                &touches,
                &three_more,
                &one_more,
                &[shows(OWN)],
            ]
            .concat();
            let (out, _) = runs(&mut host, 1, &program(&steps, &[]));
            let want = [7, 7, 7, NO_MEMORY, NO_MEMORY, 7, 7, 7, NO_MEMORY, 5];
            assert_eq!(words(&out), want, "a write into a list that both have");

            // The first of these also takes all of the block before, in pieces that come first.
            let calls = [
                maps(BEFORE, BLOCK + P, BOTH, PRIVATE | ANONYMOUS | FIXED, 0, 0),
                moves(near(1), P, P, ELSEWHERE),
                call(SYS_MADVISE, [near(2), P, DONTNEED]),
                // A program that gives memory back never hears that there is none (brk(2)).
                call(SYS_MUNMAP, [near(3), P]),
            ];
            let still_there = [BEFORE, near(0), near(1), near(2), OWN].map(shows);
            let child = [&calls[..], &still_there].concat();
            let last = [&hears()[..], &three_more, &one_more, &[shows(near(3))]].concat();
            let steps = [&first[..], &forks(&child, &last)].concat();
            let (out, answers) = runs(&mut host, 2, &program(&steps, &[]));
            let want = [
                &[7, 7, 7][..],
                &[5, 7, 7, 7, 5],
                &[0, 7, 7, 7, NO_MEMORY, 7],
            ];
            assert_eq!(words(&out), want.concat(), "after calls that are refused");
            let refused = [Errno::ENOMEM, Errno::ENOMEM, Errno::EAGAIN].map(no);
            let refused = [&refused[..], &[0]].concat();
            let has_them = answers.windows(refused.len()).any(|some| some == refused);
            assert!(has_them, "what the calls answer: {answers:?}");
            stop(host)
        },
    )
}

/// A list counts the programs that have it, up to the same limit. A fork that needs one more is refused, and works once one of them has
/// gone. So it is also for a child that has unmapped a page without a list of its own.
#[test]
fn a_list_has_only_so_many_owners() {
    alone("memory::tests::a_list_has_only_so_many_owners", || {
        let mut host = boot_on(1);
        FakeCpu::has_few_owners(OwnerCount(3));
        let (from, to) = (FILE, FILE + 1);
        let waits = call(SYS_READ, [from, DATA + 64, 1]);
        let lets_one_go = call(SYS_WRITE, [to, DATA, 1]);
        let wait = call(SYS_WAIT4, [u32::MAX, 0, 0, 0]);
        let nobody = call(SYS_FORK, []);
        let mut steps = one_shared_page().to_vec();
        // The page has all its owners now.
        steps.extend([one_more_place(PLACE + P), shows(PLACE + P)]);
        steps.push(call(SYS_PIPE2, [DATA + 128, 0]));
        // The first child stays, so with the second one there are three. That one can't have a child. It writes to its data first, so that
        // it has a list of its own there. What it unmaps is in a list that all three have.
        let second = [
            Step::Store((DATA + 200).into(), 1),
            call(SYS_MUNMAP, [PLACE + P, P]),
            nobody,
        ];
        let then = [wait];
        // Two stay, and the parent can't have a third.
        let again = forks(&[waits], &[nobody, lets_one_go, wait]);
        let last = forks(&[], &[wait, lets_one_go, wait, wait]);
        let parent = [&forks(&second, &then)[..], &again, &last].concat();
        steps.extend(forks(&[waits], &parent));
        let (out, answers) = runs(&mut host, 1, &program(&steps, &[]));
        assert_eq!(words(&out), [7]);
        let refused = answers.iter().filter(|its| **its == no(Errno::ENOMEM));
        assert_eq!(refused.count(), 2, "forks that are refused: {answers:?}");
        let none = answers.iter().filter(|its| **its == no(Errno::ECHILD));
        assert_eq!(none.count(), 1, "nobody is left at the end: {answers:?}");
        let others = answers.iter().filter(|its| **its < 0).count();
        assert_eq!(others, 3, "{answers:?}");
        stop(host)
    })
}

/// Two concurrent `mremap`s (`A -> B` then `B -> C`) on a shared address space whose arm64
/// sigreturn page (`way_back`) starts at `A`: `mremap` must update `way_back` inside
/// `Space::change` before releasing `ChangeL`, so `B -> C` sees `Some(B)` and moves it to
/// `Some(C)` instead of leaving `way_back` stuck at unmapped `B`.
#[test]
fn way_back_moves_inside_space_change() {
    use super::{MremapArgs, mremap_in};
    use crate::{
        Arg, Arguments,
        about::{About, ItsProgram, OfTheMemory},
    };
    use carrick_arch::{Pages, Rights, UserVa, VaRange};
    use carrick_kernel::{
        AllIdle, Cx, Exiting, Finding, Launch, Named, Personality, Real, Roles, ThreadRole, run,
    };
    use carrick_ladder::{
        fake_cpu::{FakeCpu, Host, stops_at},
        hosted::{EXITED, boot_with, code, launch_as},
        toy::{Toy, map_pages},
    };
    use carrick_linux_abi::X86_64;
    use carrick_mem::{AccessError, Bytes, Pool, Pooled, Ref, Transfer, UserRange, as_dyn};
    use carrick_sync::{
        Alerts, At, Drain, FamilyL, Gate, Killed, Law, Level, Locked, ObjectL, State, Top, Until,
    };
    use carrick_wire::{PersonalityName, Racy, StartError};
    use core::sync::atomic::{AtomicU64, Ordering::SeqCst};
    use std::vec;

    type Fakes = Real<FakeCpu>;

    const WAY_BACK: PersonalityName = PersonalityName::of(b"wayback");
    const CODE_VA: u64 = 0x1_0000;
    const DATA_VA: u64 = 0x2_0000;
    const FIRST: u64 = DATA_VA + 0x100;
    const SECOND: u64 = DATA_VA + 0x108;
    const HOLD_SPACE: u64 = Host::A_TESTS_OWN + 10;
    const AFTER_HOLD: u64 = Host::A_TESTS_OWN + 11;

    const PAGE_A: u64 = 0x1000_0000;
    const PAGE_B: u64 = 0x1001_0000;
    const PAGE_C: u64 = 0x1002_0000;
    const MREMAP_MAYMOVE_FIXED: u64 = 1 | 2;

    const CALL_MAP_PAGE: u64 = 1;
    const CALL_SPAWN: u64 = 2;
    const CALL_HOLD_CHANGE: u64 = 3;
    const CALL_REMAP_AB: u64 = 4;
    const CALL_REMAP_BC: u64 = 5;
    const CALL_WAIT_BC: u64 = 6;
    const CALL_WAIT_AB: u64 = 7;
    const CALL_RECORD_FINAL: u64 = 8;
    const CALL_EXIT_THREAD: u64 = 9;
    const CALL_EXIT_PROCESS: u64 = 10;

    static SEEN_AFTER_BC: AtomicU64 = AtomicU64::new(0);
    static FINAL_WAY_BACK: AtomicU64 = AtomicU64::new(0);

    struct NoLaw;
    impl Law for NoLaw {
        fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
    }

    struct Flag(bool);
    impl State for Flag {
        type Shared = ();
        type Want = ();
        type Got = ();
        const NAME: &'static str = "way_back test flag";
        fn ready(&self, _: &(), _: &()) -> bool {
            self.0
        }
        fn take(&mut self, _: &(), _: &()) {}
    }

    struct WayBackHost {
        toy: Toy<Fakes>,
        of_memory: Pool<OfTheMemory<Fakes>>,
        abouts: Pool<About<Fakes>>,
        threads: Pool<WayBackThread>,
        commit_lock: Locked<NoLaw, FamilyL, Fakes>,
        done_bc: Gate<Flag, ObjectL, Fakes>,
        done_ab: Gate<Flag, ObjectL, Fakes>,
    }

    struct WayBackThread {
        host: &'static WayBackHost,
        about: Ref<About<Fakes>>,
    }
    impl Pooled for WayBackThread {
        fn last(&mut self, _: &mut At<'_, Drain>) {}
    }

    impl Named for WayBackHost {
        const NAME: PersonalityName = WAY_BACK;
    }
    impl Personality<Fakes> for WayBackHost {
        fn admit(
            &'static self,
            at: &mut At<'_, Top>,
            what: &Launch<Fakes>,
        ) -> Result<Roles<Fakes>, StartError> {
            let process = self.toy.admit(at, what)?.process;
            let mem = OfTheMemory::new(
                at,
                &self.of_memory,
                UserVa::new(PAGE_A),
                ItsProgram::default(),
            )?;
            let about = Ref::new(at, &self.abouts, About::first(mem))?;
            let thread = Ref::new(at, &self.threads, WayBackThread { host: self, about })?;
            Ok(Roles {
                process,
                thread: as_dyn!(thread, dyn ThreadRole<Fakes>),
            })
        }
        fn audit(&self, _: &mut AllIdle<'_, Fakes>) -> Result<(), Finding> {
            Ok(())
        }
    }

    impl ThreadRole<Fakes> for WayBackThread {
        fn load(&self, cx: &mut Cx<'_, Fakes>, payload: &Bytes<Fakes>) -> Result<(), StartError> {
            let rw = Rights {
                write: true,
                execute: false,
            };
            let rx = Rights {
                write: false,
                execute: true,
            };
            let code_range = VaRange {
                start: UserVa::new(CODE_VA).unwrap(),
                pages: Pages(1),
            };
            let data_range = VaRange {
                start: UserVa::new(DATA_VA).unwrap(),
                pages: Pages(1),
            };
            map_pages(&cx.space, &mut cx.at, &cx.me, code_range, rw)?;
            map_pages(&cx.space, &mut cx.at, &cx.me, data_range, rw)?;
            let mut copy = vec![0u8; PAGE];
            copy[..payload.len()].copy_from_slice(payload);
            #[expect(
                clippy::disallowed_methods,
                reason = "test loader, not a Linux syscall"
            )]
            let to = UserRange::new(CODE_VA, copy.len()).ok_or(StartError::BadProgram)?;
            Transfer::new(&cx.space, to)
                .put(&mut cx.at, &cx.me, &Racy::of(&mut copy))
                .map_err(|e| match e {
                    AccessError::Killed(_) => StartError::Killed,
                    AccessError::NoMemory => StartError::NoMemory,
                    AccessError::Fault { .. } => StartError::BadProgram,
                })?;
            cx.space
                .change(&mut cx.at, &cx.me, |all, at| {
                    all.protect(at, &cx.me, code_range, |_| {
                        Some(carrick_mem::Allowed {
                            rights: Some(rx),
                            mark: carrick_mem::Mark(0),
                        })
                    })
                })
                .map_err(StartError::from)?;
            cx.regs().pc = CODE_VA;
            cx.regs().sp = DATA_VA + PAGE as u64;
            Ok(())
        }
        fn syscall(&self, cx: &mut Cx<'_, Fakes>, _: u16) {
            let [n, one, two] = cx.regs().call;
            match n {
                CALL_MAP_PAGE => {
                    let range = VaRange {
                        start: UserVa::new(one).unwrap(),
                        pages: Pages(1),
                    };
                    let rx = Rights {
                        write: false,
                        execute: true,
                    };
                    map_pages(&cx.space, &mut cx.at, &cx.me, range, rx).unwrap();
                }
                CALL_SPAWN => {
                    let role = Ref::new(
                        &mut cx.at,
                        &self.host.threads,
                        WayBackThread {
                            host: self.host,
                            about: self.about.clone(),
                        },
                    )
                    .unwrap();
                    let role = as_dyn!(role, dyn ThreadRole<Fakes>);
                    let ready = cx
                        .sibling(role, |regs, _| {
                            regs.pc = one;
                        })
                        .unwrap();
                    self.host
                        .commit_lock
                        .with(&mut cx.at, |_, at| {
                            ready.commit(at, |_| Ok::<_, Killed>(()))
                        })
                        .unwrap();
                }
                CALL_HOLD_CHANGE => {
                    cx.space
                        .change(&mut cx.at, &cx.me, |_, _| {
                            stops_at(HOLD_SPACE);
                            Ok::<_, Killed>(())
                        })
                        .unwrap();
                    stops_at(AFTER_HOLD);
                }
                CALL_REMAP_AB => {
                    let args = MremapArgs::<X86_64>::of(
                        [one, PAGE as u64, PAGE as u64, MREMAP_MAYMOVE_FIXED, two, 0].map(Arg::new),
                    );
                    let got = mremap_in(&cx.space, &mut cx.at, &cx.me, &self.about, args)
                        .ok()
                        .expect("mremap A -> B succeeded");
                    assert_eq!(got.get(), two);
                    self.host.done_ab.with(&mut cx.at, |flag, _| flag.0 = true);
                }
                CALL_REMAP_BC => {
                    let args = MremapArgs::<X86_64>::of(
                        [one, PAGE as u64, PAGE as u64, MREMAP_MAYMOVE_FIXED, two, 0].map(Arg::new),
                    );
                    let got = mremap_in(&cx.space, &mut cx.at, &cx.me, &self.about, args)
                        .ok()
                        .expect("mremap B -> C succeeded");
                    assert_eq!(got.get(), two);
                    let seen = self.about.way_back(&mut cx.at).map_or(0, |va| va.get());
                    SEEN_AFTER_BC.store(seen, SeqCst);
                    self.host.done_bc.with(&mut cx.at, |flag, _| flag.0 = true);
                }
                CALL_WAIT_BC => {
                    self.host
                        .done_bc
                        .wait(&mut cx.at, &cx.me, (), Until::default())
                        .unwrap();
                }
                CALL_WAIT_AB => {
                    self.host
                        .done_ab
                        .wait(&mut cx.at, &cx.me, (), Until::default())
                        .unwrap();
                }
                CALL_RECORD_FINAL => {
                    let seen = self.about.way_back(&mut cx.at).map_or(0, |va| va.get());
                    FINAL_WAY_BACK.store(seen, SeqCst);
                }
                CALL_EXIT_THREAD => {
                    cx.end_thread(End {
                        how: How::Exited,
                        code: 0,
                    });
                }
                CALL_EXIT_PROCESS => {
                    cx.end_process(End {
                        how: How::Exited,
                        code: 0,
                    });
                }
                other => panic!("unexpected test call {other}"),
            }
        }
        fn trouble(&self, _: &mut Cx<'_, Fakes>, trouble: carrick_kernel::Trouble) {
            panic!("unexpected trouble: {trouble:?}")
        }
        fn attention(&self, _: &mut Cx<'_, Fakes>, _: Alerts) {}
        fn ending(&self, _: &mut Exiting<'_, Fakes>) {}
    }

    alone("memory::tests::way_back_moves_inside_space_change", || {
        SEEN_AFTER_BC.store(0, SeqCst);
        FINAL_WAY_BACK.store(0, SeqCst);

        // Layout: main (steps 0..8), worker_ab (steps 8..11), worker_bc (steps 11..14).
        let worker_ab_pc = CODE_VA + 8 * Step::LEN;
        let worker_bc_pc = CODE_VA + 11 * Step::LEN;
        let steps = [
            // main (0..8)
            Step::Call([CALL_MAP_PAGE, PAGE_A, 0]),
            Step::Call([CALL_SPAWN, worker_ab_pc, 0]),
            Step::Call([CALL_SPAWN, worker_bc_pc, 0]),
            Step::Call([CALL_HOLD_CHANGE, 0, 0]),
            Step::Call([CALL_WAIT_BC, 0, 0]),
            Step::Call([CALL_WAIT_AB, 0, 0]),
            Step::Call([CALL_RECORD_FINAL, 0, 0]),
            Step::Call([CALL_EXIT_PROCESS, 0, 0]),
            // worker_ab (8..11)
            Step::Load(FIRST),
            Step::Call([CALL_REMAP_AB, PAGE_A, PAGE_B]),
            Step::Call([CALL_EXIT_THREAD, 0, 0]),
            // worker_bc (11..14)
            Step::Load(SECOND),
            Step::Call([CALL_REMAP_BC, PAGE_B, PAGE_C]),
            Step::Call([CALL_EXIT_THREAD, 0, 0]),
        ];
        let bytes = code(&steps);
        let mut host = boot_with(3, 16 << 20, |record, cpu| {
            run::<FakeCpu>(record, cpu, |kinds, at| {
                kinds.add(
                    at,
                    WayBackHost {
                        toy: Toy::new(|| ()),
                        of_memory: Pool::new::<Fakes>(),
                        abouts: Pool::new::<Fakes>(),
                        threads: Pool::new::<Fakes>(),
                        commit_lock: Locked::new(NoLaw),
                        done_bc: Gate::new(Flag(false)),
                        done_ab: Gate::new(Flag(false)),
                    },
                )
            })
        });
        let mut slow = Slow::new(ROOM);
        for place in [HOLD_SPACE, FIRST, SECOND, AFTER_HOLD] {
            host.hold(place);
        }
        launch_as(&mut host, WAY_BACK, 1, [0; 3], &bytes);
        slow.serve(&mut host, |_, _| ());
        let held = host.held();
        let cpu_of = |place| {
            held.iter()
                .find(|(_, at)| *at == place)
                .map(|(cpu, _)| *cpu)
        };
        let c_main = cpu_of(HOLD_SPACE).expect("main thread holding ChangeL");
        let c_ab = cpu_of(FIRST).expect("worker_ab held at FIRST");
        let c_bc = cpu_of(SECOND).expect("worker_bc held at SECOND");

        // Queue worker_ab first, then worker_bc second, on ChangeL's FIFO mutex.
        host.let_go(FIRST);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(
            host.held().len(),
            2,
            "worker_ab should be sleeping on ChangeL"
        );

        host.let_go(SECOND);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(
            host.held(),
            vec![(c_main, HOLD_SPACE)],
            "both workers should be sleeping on ChangeL"
        );

        // Hold whichever idle CPU wakes up for worker_ab right when worker_ab unlocks ChangeL
        // and calls wake() for worker_bc.
        host.hold_waker(c_ab);
        host.hold_waker(c_bc);
        host.let_go(HOLD_SPACE);
        slow.serve(&mut host, |_, _| ());
        let held = host.held();
        assert!(
            held.iter()
                .any(|&(cpu, at)| cpu == c_main && at == AFTER_HOLD),
            "main thread should reach AFTER_HOLD: {held:x?}"
        );
        let waker = held
            .iter()
            .find(|&&(cpu, _)| cpu == c_ab || cpu == c_bc)
            .copied()
            .expect("worker_ab should stop at wake() right after releasing ChangeL");
        assert_eq!(
            SEEN_AFTER_BC.load(SeqCst),
            0,
            "worker_bc must not have run before AFTER_HOLD is released"
        );

        // Disarm hold_waker on the still-idle CPU so only worker_ab's CPU stays frozen at wake().
        let other = if waker.0 == c_ab { c_bc } else { c_ab };
        host.let_go_waker(other);

        // Release main thread: it sleeps on done_bc, freeing c_main to pick up worker_bc from
        // the shared run queue and run B -> C to completion while worker_ab is frozen at wake().
        host.let_go(AFTER_HOLD);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(
            host.held(),
            vec![waker],
            "only worker_ab should remain held after worker_bc completes"
        );
        assert_ne!(
            SEEN_AFTER_BC.load(SeqCst),
            0,
            "worker_bc should have finished while worker_ab was frozen after Space::change"
        );

        // Now let worker_ab finish after Space::change.
        host.let_go_waker(waker.0);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news.last(), Some(&(1, EXITED)), "{:?}", slow.news);
        stop(host);

        let seen_after_bc = SEEN_AFTER_BC.load(SeqCst);
        let final_way_back = FINAL_WAY_BACK.load(SeqCst);
        assert_eq!(
            (seen_after_bc, final_way_back),
            (PAGE_C, PAGE_C),
            "way_back moved outside Space::change"
        );
    })
}

/// A sibling moves `way_back` from `PAGE_A` to `PAGE_B` via `mremap` while another thread forks.
/// The child must get a consistent snapshot: if the child has `PAGE_B` mapped, its `way_back`
/// must also be `PAGE_B`, never stale `PAGE_A`.
#[test]
fn fork_copies_way_back_with_memory() {
    use crate::{
        Linux,
        family::{FoundAbout, Member},
    };
    use carrick_arch::UserVa;
    use carrick_elf::SegmentFlags;
    use carrick_kernel::{
        AllIdle, Cx, Exiting, Finding, Launch, Named, Personality, Real, Roles, ThreadRole,
        Trouble, run,
    };
    use carrick_ladder::{
        fake_cpu::{FakeCpu, Host, Step, stops_at},
        hosted::{EXITED, Part, ROOM, Slow, boot_with, code, launch_linux, linux_program},
    };
    use carrick_linux_abi::{Features, LINUX, Pid, Tid};
    use carrick_mem::{Bytes, Pool, Pooled, Ref, as_dyn};
    use carrick_sync::{Alerts, At, Drain, Killed, Top};
    use carrick_wire::{PersonalityName, StartError};
    use core::sync::atomic::{AtomicU64, Ordering::SeqCst};
    use std::vec;

    type Fakes = Real<FakeCpu>;

    const HOLD_CHANGE: u64 = 1_000;
    const SET_WAY_BACK: u64 = 1_001;
    const RECORD_CHILD_WAY_BACK: u64 = 1_002;
    const HOLD_SPACE: u64 = Host::A_TESTS_OWN + 20;

    const MMAP: u64 = 9;
    const MREMAP: u64 = 25;
    const CLONE: u64 = 56;
    const EXIT: u64 = 60;
    const WAIT4: u64 = 61;
    const FUTEX: u64 = 202;
    const EXIT_GROUP: u64 = 231;

    const A_THREAD: u32 = 0x1_0f00;
    const TELLS_PARENT: u32 = 0x10_0000;
    const CLEARS: u32 = 0x20_0000;
    const SIGCHLD: u64 = 17;
    const PRIVATE_FIXED_ANON: u32 = 0x02 | 0x10 | 0x20;
    const MREMAP_MAYMOVE_FIXED: u32 = 1 | 2;
    const READ_EXEC: u32 = 1 | 4;
    const READ_WRITE: u32 = 1 | 2;

    const DATA_VA: u32 = 0x2000_0000;
    const FIRST: u64 = DATA_VA as u64 + 0x100;
    const SECOND: u64 = DATA_VA as u64 + 0x108;
    const CHILD_HOLD: u64 = DATA_VA as u64 + 0x110;
    const AFTER_RECORD: u64 = DATA_VA as u64 + 0x118;
    const TID_FORK: u32 = DATA_VA + 0x120;
    const TID_MOVE: u32 = DATA_VA + 0x128;
    const PAGE_A: u32 = 0x1000_0000;
    const PAGE_B: u32 = 0x1001_0000;

    static CHILD_WAY_BACK: AtomicU64 = AtomicU64::new(0);

    struct HoldLinux {
        linux: Linux<Fakes>,
        threads: Pool<HoldLinuxThread>,
    }
    struct HoldLinuxThread {
        inner: Ref<dyn ThreadRole<Fakes>>,
        root: Ref<Member<Fakes>>,
    }
    impl Pooled for HoldLinuxThread {
        fn last(&mut self, _: &mut At<'_, Drain>) {}
    }
    impl Named for HoldLinux {
        const NAME: PersonalityName = LINUX;
    }
    impl Personality<Fakes> for HoldLinux {
        fn admit(
            &'static self,
            at: &mut At<'_, Top>,
            what: &Launch<Fakes>,
        ) -> Result<Roles<Fakes>, StartError> {
            let (Roles { process, thread }, root) = self.linux.admit_with_member(at, what)?;
            let wrapped = Ref::new(
                at,
                &self.threads,
                HoldLinuxThread {
                    inner: thread,
                    root,
                },
            )?;
            Ok(Roles {
                process,
                thread: as_dyn!(wrapped, dyn ThreadRole<Fakes>),
            })
        }
        fn audit(&self, idle: &mut AllIdle<'_, Fakes>) -> Result<(), Finding> {
            self.linux.audit(idle)
        }
    }
    impl ThreadRole<Fakes> for HoldLinuxThread {
        fn load(&self, cx: &mut Cx<'_, Fakes>, payload: &Bytes<Fakes>) -> Result<(), StartError> {
            self.inner.load(cx, payload)
        }
        fn syscall(&self, cx: &mut Cx<'_, Fakes>, imm: u16) {
            match cx.regs().call[0] {
                HOLD_CHANGE => {
                    cx.space
                        .change(&mut cx.at, &cx.me, |_, _| {
                            stops_at(HOLD_SPACE);
                            Ok::<_, Killed>(())
                        })
                        .expect("nobody kills thread 1");
                    cx.regs().call[0] = 0;
                    return;
                }
                SET_WAY_BACK => {
                    let va = UserVa::new(cx.regs().call[1]);
                    self.root.about.comes_back_to(&mut cx.at, va);
                    cx.regs().call[0] = 0;
                    return;
                }
                RECORD_CHILD_WAY_BACK => {
                    // A thread of this process says that it has ended a little before its number has gone. So that number may still be
                    // there, and what it leads to is this process and not its child.
                    let wb = (2..16u32)
                        .find_map(|pid| {
                            let pid = Pid::new(pid)?;
                            match self.root.finds(&mut cx.at, Some(Tid::first_of(pid)))? {
                                FoundAbout::Another(about) => Some(about),
                                FoundAbout::Mine(_) => None,
                            }
                        })
                        .expect("child process exists")
                        .way_back(&mut cx.at)
                        .map_or(0, |va| va.get());
                    CHILD_WAY_BACK.store(wb, SeqCst);
                    cx.regs().call[0] = 0;
                    return;
                }
                _ => {}
            }
            self.inner.syscall(cx, imm)
        }
        fn trouble(&self, cx: &mut Cx<'_, Fakes>, trouble: Trouble) {
            self.inner.trouble(cx, trouble)
        }
        fn attention(&self, cx: &mut Cx<'_, Fakes>, alerts: Alerts) {
            self.inner.attention(cx, alerts)
        }
        fn ending(&self, exiting: &mut Exiting<'_, Fakes>) {
            self.inner.ending(exiting)
        }
    }

    alone("memory::tests::fork_copies_way_back_with_memory", || {
        CHILD_WAY_BACK.store(0, SeqCst);
        let pair = |lo: u32, hi: u32| u64::from(lo) | (u64::from(hi) << 32);
        let spawn = |word: u32| {
            [
                CLONE,
                pair(A_THREAD | TELLS_PARENT | CLEARS, 0),
                pair(word, word),
            ]
        };
        let futex_wait = |word: u32, val: u32| [FUTEX, pair(word, 0), pair(val, 0)];

        let mut steps = vec![];
        // parent_exit (0..1): worker_fork exits its thread after fork returns non-zero.
        let parent_exit = steps.len();
        steps.push(Step::Call([EXIT, 0, 0]));

        // worker_fork (1..7): wait at SECOND, fork(); parent (!= 0) jumps to parent_exit,
        // child (== 0) falls through, touches PAGE_B (must be mapped!), waits at CHILD_HOLD so
        // main inspects its way_back before it exits, then exits its process.
        let worker_fork_start = steps.len();
        steps.push(Step::Load(SECOND));
        steps.push(Step::Call([CLONE, SIGCHLD, 0]));
        let after_clone = steps.len();
        steps.push(Step::Until {
            back: (after_clone - parent_exit) as u64,
            n: 0,
        });
        steps.push(Step::Load(PAGE_B as u64));
        steps.push(Step::Load(CHILD_HOLD));
        steps.push(Step::Call([EXIT_GROUP, 0, 0]));

        // worker_move (7..10): wait at FIRST, mremap(PAGE_A -> PAGE_B), exit thread.
        let worker_move_start = steps.len();
        steps.push(Step::Load(FIRST));
        steps.push(Step::Call([
            pair(MREMAP as u32, PAGE_B),
            pair(PAGE_A, PAGE as u32),
            pair(PAGE as u32, MREMAP_MAYMOVE_FIXED),
        ]));
        steps.push(Step::Call([EXIT, 0, 0]));

        // main (10..): map DATA_VA + PAGE_A, set way_back = PAGE_A, spawn both workers, hold Space::change,
        // join both, record child's way_back while child is held at CHILD_HOLD, stop at AFTER_RECORD, then reap child.
        let main_start = steps.len();
        steps.push(Step::Call([
            MMAP,
            pair(DATA_VA, PAGE as u32),
            pair(READ_WRITE, PRIVATE_FIXED_ANON),
        ]));
        steps.push(Step::Call([
            MMAP,
            pair(PAGE_A, PAGE as u32),
            pair(READ_EXEC, PRIVATE_FIXED_ANON),
        ]));
        steps.push(Step::Call([SET_WAY_BACK, PAGE_A as u64, 0]));
        steps.push(Step::Call(spawn(TID_MOVE)));
        let at_move = steps.len();
        steps.push(Step::Until {
            back: (at_move - worker_move_start) as u64,
            n: 2,
        });
        steps.push(Step::Call(spawn(TID_FORK)));
        let at_fork = steps.len();
        steps.push(Step::Until {
            back: (at_fork - worker_fork_start) as u64,
            n: 3,
        });
        steps.push(Step::Call([HOLD_CHANGE, 0, 0]));
        steps.push(Step::Call(futex_wait(TID_MOVE, 2)));
        steps.push(Step::Call(futex_wait(TID_FORK, 3)));
        steps.push(Step::Call([RECORD_CHILD_WAY_BACK, 0, 0]));
        steps.push(Step::Load(AFTER_RECORD));
        steps.push(Step::Call([WAIT4, u64::from(u32::MAX), 0]));
        steps.push(Step::Call([EXIT_GROUP, 0, 0]));

        let bytes = code(&steps);
        const CODE_AT: u64 = 0x10_0000;
        let payload = linux_program(
            Features::EVERYTHING,
            &[Part {
                at: CODE_AT,
                may: SegmentFlags(SegmentFlags::READ.0 | SegmentFlags::EXECUTE.0),
                bytes: &bytes,
                len: bytes.len(),
            }],
            CODE_AT + main_start as u64 * Step::LEN,
        );

        let mut host = boot_with(3, 16 << 20, |record, cpu| {
            run::<FakeCpu>(record, cpu, |kinds, at| {
                let linux = Linux::new(kinds, at)?;
                kinds.add(
                    at,
                    HoldLinux {
                        linux,
                        threads: Pool::new::<Fakes>(),
                    },
                )
            })
        });
        let mut slow = Slow::new(ROOM);
        for place in [HOLD_SPACE, FIRST, SECOND, CHILD_HOLD, AFTER_RECORD] {
            host.hold(place);
        }
        launch_linux(&mut host, 1, [0; 3], &payload);
        slow.serve(&mut host, |_, _| ());
        let mut places: Vec<_> = host.held().into_iter().map(|(_, at)| at).collect();
        places.sort();
        let mut want = vec![HOLD_SPACE, FIRST, SECOND];
        want.sort();
        assert_eq!(places, want, "initial holds");

        // Queue worker_move (mremap A -> B) FIRST on ChangeL.
        host.let_go(FIRST);
        slow.serve(&mut host, |_, _| ());
        let mut places: Vec<_> = host.held().into_iter().map(|(_, at)| at).collect();
        places.sort();
        let mut want = vec![HOLD_SPACE, SECOND];
        want.sort();
        assert_eq!(places, want, "worker_move queued on ChangeL");

        // Queue worker_fork (fork) SECOND on ChangeL.
        host.let_go(SECOND);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(
            host.held()
                .into_iter()
                .map(|(_, at)| at)
                .collect::<Vec<_>>(),
            vec![HOLD_SPACE],
            "worker_fork queued behind worker_move on ChangeL"
        );

        // Release Space::change: worker_move runs A -> B first, then worker_fork copies memory.
        // The child stops at CHILD_HOLD after touching PAGE_B so main records its way_back while it is alive.
        host.let_go(HOLD_SPACE);
        slow.serve(&mut host, |_, _| ());
        let mut places: Vec<_> = host.held().into_iter().map(|(_, at)| at).collect();
        places.sort();
        let mut want = vec![CHILD_HOLD, AFTER_RECORD];
        want.sort();
        assert_eq!(
            places, want,
            "child held alive while main recorded way_back"
        );

        host.let_go(CHILD_HOLD);
        host.let_go(AFTER_RECORD);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news.last(), Some(&(1, EXITED)), "{:?}", slow.news);
        stop(host);

        assert_eq!(
            CHILD_WAY_BACK.load(SeqCst),
            PAGE_B as u64,
            "fork copied old way_back beside mremap"
        );
    })
}
