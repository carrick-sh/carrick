//! How a program gets out of its file, on the fake CPU: what it finds in its parts, what that costs, and what isn't a program.
extern crate std;

use crate::calls::{
    CODE, DATA, ENDED, PAGE, Texts, answers_of, boot_on, call, file, file_of, no, program, runs_in,
    segment,
};
use carrick_elf::{FileHeader, FileKind, Segment, SegmentKind};
use carrick_ladder::{
    alone::alone,
    fake_cpu::Host,
    hosted::{
        File, LinuxLaunch, Slow, code, launch_in, launch_linux_in, linux_files, linux_path, stop,
    },
};
use carrick_linux::{About, Contents, Gid, Mode, Packer, Special, TreePath, Uid, WallTime};
use carrick_linux_abi::{Device, Errno, Features, LINUX, x86_64::*};
use carrick_wire::{Count, Cursor, News, StartError, Writer};
use std::{ffi::CString, vec::Vec};

const R: u32 = 4;
const RX: u32 = 5;
const RW: u32 = 6;

/// Around a part's bytes its pages show what the file has there. Only where the program may write, and wants more than the file
/// has, are there zeros up to the end of the last of them.
///
/// Real Linux says the same to these rows: `what_is_around_a_parts_bytes` in `carrick-linux-abi` asks it.
#[test]
fn a_part_shows_its_file() {
    const HALF: usize = PAGE / 16;
    alone("load::tests::a_part_shows_its_file", || {
        let mut host = boot_on(1);
        for (job, (name, may, in_memory, at, there)) in (1..).zip([
            ("its own bytes", RW, HALF, 2 * HALF - 1, b'x'),
            ("before it", RW, HALF, HALF - 1, b'x'),
            ("before it, only read", R, HALF, HALF - 1, b'x'),
            ("behind it", RW, HALF, 2 * HALF, b'x'),
            ("behind it, only read", R, HALF, 2 * HALF, b'x'),
            ("one zero is wanted", RW, HALF + 1, 2 * HALF, 0),
            ("and the rest of the page", RW, HALF + 1, PAGE - 1, 0),
            ("before those zeros", RW, HALF + 1, HALF - 1, b'x'),
            ("zeros are wanted, only read", R, HALF + 1, 2 * HALF, b'x'),
            ("two pages of zeros", RW, 2 * PAGE, 2 * HALF, 0),
            ("the second of them", RW, 2 * PAGE, PAGE + 2 * HALF, 0),
            ("the second, only read", R, 2 * PAGE, PAGE + 2 * HALF, 0),
        ]) {
            // Miri needs most of a minute for each. The sixth is the first that copies a page.
            if cfg!(miri) && job > 6 {
                break;
            }
            let mut pages = code(&[
                call(SYS_WRITE, [1, DATA + at as u32, 1]),
                call(SYS_EXIT_GROUP, [0]),
            ]);
            let first = segment(CODE, RX, PAGE, pages.len(), PAGE);
            pages.resize(PAGE, 0);
            pages.resize(2 * PAGE, b'x');
            // The part begins in the middle of a page, and so do its bytes in the file.
            let part = segment(DATA + HALF as u32, may, 2 * PAGE + HALF, HALF, in_memory);
            let file = file_of(&[first, part], &pages);
            let program = linux_files(Features::default(), &[File::unnamed(&file)]);
            let (said, _) = runs_in(&mut host, Packer::new(), job, &program);
            assert_eq!(said, [there], "{name}");
        }
        stop(host)
    })
}

/// Its text stays where it is, so ten times as much costs nothing more. It's all the same who loads it, a launch or an `execve`.
///
/// An `execve` asks the host for nothing. It copies one page, which the program may write to and only a part of which is the
/// file's. The new space takes a frame, and that page and the stack's take five each: for itself, for its block, and for three
/// tables. The new program has one fault, at the first page of its code. That is the image's own.
#[test]
fn a_long_program_costs_what_a_short_one_does() {
    /// So many pages of code, only the first of which it runs, and as many of data that it only reads. It may want whatever is
    /// at [`LD`].
    fn with_text(pages: usize, wants_one: bool) -> Vec<u8> {
        let end = code(&[call(SYS_EXIT_GROUP, [0])]);
        let data = CODE + 0x10_0000;
        let mut all = end;
        all.resize(2 * pages * PAGE, 7);
        // And a page that it may write to, of which the file has a part.
        all.extend(LD);
        all.resize(all.len() + 100 - LD.len(), 7);
        let last = (1 + 2 * pages) * PAGE;
        let kind = if wants_one {
            SegmentKind::INTERPRETER
        } else {
            SegmentKind::NOTE
        };
        let parts = [
            Segment {
                kind,
                ..segment(0, R, last, LD.len(), LD.len())
            },
            segment(CODE, RX, PAGE, pages * PAGE, pages * PAGE),
            segment(data, R, (1 + pages) * PAGE, pages * PAGE, pages * PAGE),
            segment(data + 0x10_0000, RW, last, 100, PAGE),
        ];
        file_of(&parts, &all)
    }
    const LD: &[u8] = b"/ld\0";
    const COUNTS: [Count; 5] = [
        Count::Request,
        Count::Flush,
        Count::FrameOut,
        Count::PageCopied,
        Count::Fault,
    ];
    alone(
        "load::tests::a_long_program_costs_what_a_short_one_does",
        || {
            let (short, long) = (with_text(20, false), with_text(200, false));
            let becomes = |new: &[u8]| {
                let old = file(&[call(SYS_EXECVE, [DATA, 0, 0])], b"/new\0");
                let new = File {
                    path: c"/new",
                    ..File::unnamed(new)
                };
                linux_files(Features::default(), &[File::unnamed(&old), new])
            };
            let is = |new: &[u8]| linux_files(Features::default(), &[File::unnamed(new)]);
            let mut host = boot_on(1);
            let mut cost = |job, what: &LinuxLaunch| {
                let before = host.counts();
                runs_in(&mut host, Packer::new(), job, what);
                let after = host.counts();
                COUNTS.map(|count| after[count as usize] - before[count as usize])
            };
            // The first one of each kind may find less in the pools.
            for (job, what) in (1..).zip([&is(&short), &becomes(&short)]) {
                cost(job, what);
            }
            let launched = cost(3, &is(&short));
            assert_eq!(cost(4, &is(&long)), launched, "a launch: {COUNTS:?}");
            let became = cost(5, &becomes(&short));
            assert_eq!(cost(6, &becomes(&long)), became, "an execve: {COUNTS:?}");
            let mut execve = became;
            for (all, launch) in execve.iter_mut().zip(launched) {
                *all -= launch
            }
            assert_eq!(execve, [0, 0, 11, 1, 1], "the execve alone: {COUNTS:?}");

            // An interpreter costs what it needs itself, whatever the program is, and however long its own text is. It has a
            // page that it may write to, like the program, and it alone runs. So there is that page, and a block and a table for
            // each 2 MiB that anybody touches: two more for the interpreter, and one less for the program's own code.
            let interprets = |pages| {
                let ld = with_text(pages, false);
                // Beside the program, which is where its file says.
                let mut parts = ld.clone();
                let header = FileHeader {
                    kind: FileKind::MOVABLE,
                    ..Cursor::new(&ld).take().expect("a header")
                };
                Writer::new(&mut parts).put(&header).expect("room");
                parts
            };
            let mut job = 6;
            let mut with = |program: &[u8], ld: &[u8]| {
                let ld = File {
                    path: c"/ld",
                    ..File::unnamed(ld)
                };
                job += 1;
                let what = linux_files(Features::default(), &[File::unnamed(program), ld]);
                cost(job, &what)
            };
            let (short, long) = (with_text(20, true), with_text(200, true));
            let (its_short, its_long) = (interprets(20), interprets(200));
            let first = with(&short, &its_short);
            let mut more = first;
            for (all, launch) in more.iter_mut().zip(launched) {
                *all -= launch
            }
            assert_eq!(with(&long, &its_short), first, "a long program: {COUNTS:?}");
            assert_eq!(
                with(&short, &its_long),
                first,
                "a long interpreter: {COUNTS:?}"
            );
            assert_eq!(more, [0, 0, 3, 1, 0], "an interpreter: {COUNTS:?}");
            stop(host)
        },
    )
}

/// A tree with whatever can't be run.
fn image() -> Packer<'static> {
    let about = |mode| About {
        user: Uid(0),
        group: Gid(0),
        mode: Mode(mode),
        modified: WallTime(0),
    };
    let at = |path: &str| TreePath::new(path).expect("a path");
    let good = file(&[], &[]);
    let shares = [
        segment(CODE, RX, PAGE, 16, 16),
        segment(CODE + 32, RX, PAGE + 32, 16, 16),
    ];
    let mut packer = Packer::new();
    let mut file = |path: &str, mode, bytes: &[u8]| {
        let file = packer.file(&at(path), about(mode), Contents::Here(bytes.to_vec()));
        file.expect("it's new")
    };
    file("/nobody_may", 0o644, &good);
    file("/good", 0o755, &good);
    file("/empty", 0o755, &[]);
    file("/text", 0o755, b"no program at all");
    file("/cut", 0o755, &good[..100]);
    file("/its_parts_are_gone", 0o755, &good[..PAGE]);
    file("/shares", 0o755, &file_of(&shares, &[0; PAGE]));
    let null = Special::Characters(Device::NULL);
    for done in [
        packer.folder(&at("/folder"), about(0o755)),
        packer.device(&at("/null"), about(0o755), null),
        packer.device(&at("/pipe"), about(0o755), Special::Pipe),
        packer.link(&at("/to_good"), about(0o777), b"good"),
        packer.link(&at("/to_nothing"), about(0o777), b"nothing"),
        packer.link(&at("/circle"), about(0o777), b"circle"),
    ] {
        done.expect("it's new")
    }
    packer
}
/// What `execve` says to each, and the program that asks goes on as if nothing had been. The numbers are execve(2)'s and
/// path_resolution(7)'s. A launch refuses the same ones.
///
/// Whether something may be run comes before its list of arguments: Linux 6.12 (x86-64) said EACCES to a folder, a device and a
/// file without the right, each with a list at address 8.
#[test]
fn whoever_asks_for_no_program_goes_on() {
    const NO: StartError = StartError::BadProgram;
    const NOT_FOUND: StartError = StartError::NotFound;
    let rows = [
        ("/nothing", Errno::ENOENT, NOT_FOUND),
        ("/to_nothing", Errno::ENOENT, NOT_FOUND),
        ("/good/file", Errno::ENOTDIR, NOT_FOUND),
        ("/good/", Errno::ENOTDIR, NOT_FOUND),
        ("/circle", Errno::ELOOP, NO),
        ("/folder", Errno::EACCES, NO),
        ("/", Errno::EACCES, NO),
        ("/null", Errno::EACCES, NO),
        ("/pipe", Errno::EACCES, NO),
        ("/nobody_may", Errno::EACCES, NO),
        ("/empty", Errno::ENOEXEC, NO),
        ("/text", Errno::ENOEXEC, NO),
        ("/cut", Errno::ENOEXEC, NO),
        ("/its_parts_are_gone", Errno::ENOEXEC, NO),
        ("/shares", Errno::ENOEXEC, StartError::SharedPage),
    ];
    alone(
        "load::tests::whoever_asks_for_no_program_goes_on",
        move || {
            let mut texts = Texts::default();
            let asks = rows.map(|(path, ..)| call(SYS_EXECVE, [texts.at(path), 0, 0]));
            let with_a_bad_list = ["/folder", "/null", "/nobody_may"];
            let two_mistakes = with_a_bad_list.map(|path| call(SYS_EXECVE, [texts.at(path), 8, 0]));
            let good = call(SYS_EXECVE, [texts.at("/to_good"), 0, 0]);
            let len = texts.0.len() as u32;
            let says = call(SYS_WRITE, [1, DATA, len]);
            let steps = [&asks[..], &two_mistakes, &[says, good]].concat();
            let mut host = boot_on(1);
            let (said, answers) = runs_in(&mut host, image(), 1, &program(&steps, &texts.0));
            let mut want: Vec<_> = rows.iter().map(|(_, errno, _)| no(*errno)).collect();
            want.extend(with_a_bad_list.map(|_| no(Errno::EACCES)));
            // The good one is another program. It finds a 0, and ends.
            want.extend([len.into(), 0]);
            for ((path, ..), (answer, want)) in rows.iter().zip(answers.iter().zip(&want)) {
                assert_eq!(answer, want, "{path}")
            }
            assert_eq!(answers, want, "with a bad list, or at the end");
            assert_eq!(said, texts.0, "its own memory");

            for (job, (path, _, why)) in (2..).zip(rows) {
                let path = CString::new(path).expect("no zeros");
                assert_eq!(
                    refused(&mut host, job, |host| {
                        launch_linux_in(host, image(), job, [0; 3], &linux_path(&path))
                    }),
                    why,
                    "{path:?}"
                )
            }
            stop(host)
        },
    )
}
/// All that a program has is in its image, and it's a file of that itself.
#[test]
fn without_an_image_nothing_starts() {
    alone("load::tests::without_an_image_nothing_starts", || {
        let mut host = boot_on(1);
        let what = program(&[], &[]);
        let why = refused(&mut host, 1, |host| {
            launch_in(host, LINUX, None, 1, [0; 3], &what.payload)
        });
        assert_eq!(why, StartError::BadProgram);
        // The kernel is as good as before.
        answers_of(&mut host, 2, |host| {
            launch_linux_in(host, Packer::new(), 2, [0, 1, 0], &what)
        });
        stop(host)
    })
}
/// Why this job has never started.
pub(crate) fn refused(host: &mut Host, job: u32, starts: impl FnOnce(&mut Host)) -> StartError {
    let mut slow = Slow::new(PAGE);
    starts(host);
    slow.serve(host, |_, _| ());
    match slow.news[..] {
        [(its, News::NotStarted(why))] if its == job => why,
        ref other => {
            panic!("it should not have started: {other:?}, and {ENDED:?} is the end of a good one")
        }
    }
}
