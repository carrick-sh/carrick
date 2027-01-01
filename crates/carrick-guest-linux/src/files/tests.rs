//! ioctl(2) and posix_fadvise(2), asked by whole programs on the fake CPU. Linux 6.12.115 (x86-64) gave each of these answers, but
//! for those that say otherwise.
extern crate std;

use crate::{
    calls::{DATA, PAGE, Texts, advise, boot_on, call, no, program, runs_in},
    read::tests::numbers,
};
use carrick_ladder::{alone::alone, fake_cpu::Step, hosted::stop};
use carrick_linux_abi::{ControlNumber, Errno, x86_64::*};
use carrick_wire::Cursor;
use core::iter;
use std::vec::Vec;

const F_GETFD: u32 = 1;
const F_GETFL: u32 = 3;
const F_SETFL: u32 = 4;
const O_APPEND: u32 = 0o2000;
const O_NONBLOCK: u32 = 0o4000;
const O_LARGEFILE: i64 = 0o100_000;
const PATH_ONLY: u32 = 0o10_000_000;
const SET: u32 = 0;
/// The descriptors that each of these programs has.
const NULL: u32 = 0;
const OUTPUT: u32 = 1;
const FILE: u32 = 3;
const FOLDER: u32 = 4;
const PLACE: u32 = 5;
const READING: u32 = 6;
const WRITING: u32 = 7;
const NOT_OPEN: u32 = 99;

/// How long the file is.
const SIZE: u32 = 4096;
/// Where a 1 is, where the answers go, and the page behind the program's data.
const ONE: u32 = DATA + 1024;
const TO: u32 = DATA + 2048;
const HOLE: u32 = DATA + PAGE as u32;

type Row = (&'static str, Step, i64);
/// Makes these calls, and returns what it has written.
fn asks(rows: &[Row]) -> Vec<u8> {
    let mut texts = Texts::default();
    let (file, folder) = (texts.at("/numbers"), texts.at("/folder"));
    texts.0.resize((ONE - DATA) as usize, 0);
    texts.0.push(1);
    let open = [
        ("a file", call(SYS_OPEN, [file, 0]), FILE.into()),
        ("a folder", call(SYS_OPEN, [folder, 0]), FOLDER.into()),
        ("a place", call(SYS_OPEN, [file, PATH_ONLY]), PLACE.into()),
        ("a pipe", call(SYS_PIPE, [TO]), 0),
    ];
    let all: Vec<_> = open.iter().chain(rows).collect();
    let steps: Vec<_> = all.iter().map(|(_, step, _)| *step).collect();
    let mut host = boot_on(1);
    let image = numbers(SIZE as usize / 8);
    let (out, answers) = runs_in(&mut host, image, 1, &program(&steps, &texts.0));
    for ((what, _, want), said) in all.iter().zip(&answers) {
        assert_eq!(said, want, "{what}")
    }
    assert_eq!(answers.len(), all.len());
    stop(host);
    out
}

#[test]
fn ioctl_says_what_linux_said() {
    alone("files::tests::ioctl_says_what_linux_said", || {
        const READY: u32 = 0x541b;
        const NONBLOCKING: u32 = 0x5421;
        const CLOSES: u32 = 0x5451;
        const STAYS: u32 = 0x5450;
        const IS_A_TERMINAL: u32 = 0x5401;
        const NOBODY_KNOWS: u32 = 0x1234;
        const BLOCK_SIZE: u32 = 2;
        const FILE_SYSTEM: u32 = 0x8011_1500;
        const KEEP_BLOCKS: u32 = 0x4030_5828;
        let ask = |fd, what, with| call(SYS_IOCTL, [fd, what, with]);
        let said = call(SYS_WRITE, [OUTPUT, TO, 4]);
        let [bad, fault, no_terminal, unwritten] =
            [Errno::EBADF, Errno::EFAULT, Errno::ENOTTY, Errno::ENOSYS].map(no);
        let flags = |fd| call(SYS_FCNTL, [fd, F_GETFL, 0]);
        let marks = call(SYS_FCNTL, [FILE, F_GETFD, 0]);
        let seek = |to| call(SYS_LSEEK, [FILE, to, SET]);
        let out = asks(&[
            ("not open", ask(NOT_OPEN, NOBODY_KNOWS, HOLE), bad),
            ("only a place", ask(PLACE, CLOSES, 0), bad),
            ("the null device", ask(NULL, IS_A_TERMINAL, TO), no_terminal),
            ("a file", ask(FILE, IS_A_TERMINAL, HOLE), no_terminal),
            ("a folder", ask(FOLDER, IS_A_TERMINAL, TO), no_terminal),
            ("a pipe", ask(READING, IS_A_TERMINAL, TO), no_terminal),
            ("an output", ask(OUTPUT, IS_A_TERMINAL, TO), no_terminal),
            ("nobody knows", ask(FILE, NOBODY_KNOWS, HOLE), no_terminal),
            // How much there is to read.
            ("of a file", ask(FILE, READY, TO), 0),
            ("all of it", said, 4),
            ("seek", seek(SIZE - 10), (SIZE - 10).into()),
            ("near its end", ask(FILE, READY, TO), 0),
            ("10", said, 4),
            ("seek", seek(SIZE + 7), (SIZE + 7).into()),
            ("behind it", ask(FILE, READY, TO), 0),
            ("less than nothing", said, 4),
            ("no place", ask(FILE, READY, HOLE), fault),
            ("of an empty pipe", ask(READING, READY, TO), 0),
            ("nothing", said, 4),
            ("write", call(SYS_WRITE, [WRITING, DATA, 5]), 5),
            ("of the end that reads", ask(READING, READY, TO), 0),
            ("5", said, 4),
            ("of the end that writes", ask(WRITING, READY, TO), 0),
            ("the same", said, 4),
            // It doesn't fit behind those 5, so it goes into a page of its own.
            ("write", call(SYS_WRITE, [WRITING, DATA, SIZE]), SIZE.into()),
            ("of two pages", ask(READING, READY, TO), 0),
            ("all of both", said, 4),
            ("of the null device", ask(NULL, READY, TO), no_terminal),
            ("of a folder", ask(FOLDER, READY, TO), no_terminal),
            // `F_SETFD` and `F_SETFL` by another name.
            ("closes", ask(FILE, CLOSES, HOLE), 0),
            ("on exec", marks, 1),
            ("and stays", ask(FILE, STAYS, HOLE), 0),
            ("open", marks, 0),
            ("waits no more", ask(READING, NONBLOCKING, ONE), 0),
            ("is a flag", flags(READING), O_NONBLOCK.into()),
            ("waits again", ask(READING, NONBLOCKING, ONE + 8), 0),
            ("is none", flags(READING), 0),
            ("nobody says", ask(READING, NONBLOCKING, HOLE), fault),
            ("appends", call(SYS_FCNTL, [WRITING, F_SETFL, O_APPEND]), 0),
            ("it waits no more", ask(WRITING, NONBLOCKING, ONE), 0),
            (
                "waits no more, and still appends",
                flags(WRITING),
                (1 | O_APPEND | O_NONBLOCK).into(),
            ),
            ("a file has it too", ask(FILE, NONBLOCKING, ONE), 0),
            (
                "and says so",
                flags(FILE),
                O_LARGEFILE | i64::from(O_NONBLOCK),
            ),
            // Linux has an answer to these: docs/linux.md.
            (
                "how much nobody has taken",
                ask(OUTPUT, READY, TO),
                unwritten,
            ),
            ("how large a block is", ask(FILE, BLOCK_SIZE, TO), unwritten),
            ("which file system", ask(FOLDER, FILE_SYSTEM, TO), unwritten),
            ("blocks for later", ask(FILE, KEEP_BLOCKS, TO), unwritten),
        ]);
        assert_eq!(out.len() % 4, 0, "whole numbers");
        let mut out = Cursor::new(&out);
        let counts: Vec<ControlNumber> = iter::from_fn(|| out.take()).collect();
        let want = [SIZE.into(), 10, -7, 0, 5, 5, 5 + i64::from(SIZE)].map(ControlNumber::new);
        assert_eq!(counts, want, "how much there is to read");
    })
}

/// There is nothing to do for any advice, but wrong ones have their errors.
#[test]
fn advice_is_taken_or_refused() {
    alone("files::tests::advice_is_taken_or_refused", || {
        const DONT_NEED: u32 = 4;
        const NO_ADVICE: u32 = 6;
        const NEGATIVE: u32 = 1 << 31;
        let [bad, no_places, invalid] = [Errno::EBADF, Errno::ESPIPE, Errno::EINVAL].map(no);
        let ask = |fd, advice| advise(fd, 0, advice);
        asks(&[
            ("a file", ask(FILE, DONT_NEED), 0),
            ("a folder", ask(FOLDER, DONT_NEED), 0),
            ("the null device", ask(NULL, DONT_NEED), 0),
            ("no advice", ask(FILE, NO_ADVICE), invalid),
            ("for the null device", ask(NULL, NO_ADVICE), invalid),
            ("nor that", ask(FILE, NEGATIVE), invalid),
            ("less than nothing", advise(FILE, -1, DONT_NEED), invalid),
            ("of a folder", advise(FOLDER, i64::MIN, DONT_NEED), invalid),
            ("of the null device", advise(NULL, -1, DONT_NEED), invalid),
            ("all there can be", advise(FILE, i64::MAX, DONT_NEED), 0),
            ("a pipe", ask(READING, NO_ADVICE), no_places),
            ("less of a pipe", advise(READING, -1, DONT_NEED), no_places),
            ("an output", ask(OUTPUT, DONT_NEED), no_places),
            ("only a place", ask(PLACE, NO_ADVICE), bad),
            ("not open", ask(NOT_OPEN, NO_ADVICE), bad),
        ]);
    })
}

mod one_lookup {
    use super::super::{
        Arg, FcntlOne, Files, IoctlOne, Numbers, OpenFile, What, fcntl_one, ioctl_one,
    };
    use super::std::{collections::BTreeMap, sync::LazyLock, thread::yield_now};
    use crate::devices::MemDevice;
    use crate::linux::Early;
    use crate::paths::tests::root_of;
    use carrick_ladder::{
        alone::alone,
        barrier::Barrier,
        fake_cpu::{Fake, Setup},
        one_each::{Place, own_errands},
    };
    use carrick_linux_abi::{Access, CloseOnExec, Control, Errno, Fd, FileCommand, Limit};
    use carrick_mem::{Pool, Ref};
    use carrick_sync::{At, Top};
    use carrick_wire::Count;

    fn pool() -> &'static Pool<OpenFile<Fake>> {
        static POOL: LazyLock<Pool<OpenFile<Fake>>> = LazyLock::new(Pool::new::<Fake>);
        &POOL
    }
    fn fd(n: u32) -> Fd {
        Fd::new(n.into()).unwrap()
    }
    fn pieces() -> u64 {
        let counts = Fake::counts();
        counts[Count::PieceOut as usize] - counts[Count::PieceBack as usize]
    }
    fn drain(at: &mut At<'_, Top>) {
        own_errands(&mut at.lend())
    }
    fn come(meeting: &Barrier) {
        assert!(meeting.come(2, || {
            yield_now();
            true
        }))
    }
    fn on_two(test: impl Fn(u32, &mut At<'_, Top>) + Sync) {
        let setup = Setup {
            cpus: 2,
            ram: 8 << 20,
            drain: own_errands,
        };
        Fake::run(setup, |cpu, at, _| test(cpu.0, at));
        assert_eq!((pool().live(), pieces()), (0, 0), "something stayed behind");
    }

    /// `ioctl(FIOCLEX)` checks that the descriptor is not `O_PATH` and marks it in the same lock hold. If a sibling
    /// closes the file and opens an `O_PATH` descriptor at the same number in between, `O_PATH` must never be marked.
    #[test]
    fn ioctl_cloexec_does_not_mark_replaced_opath() {
        alone(
            "files::tests::one_lookup::ioctl_cloexec_does_not_mark_replaced_opath",
            || {
                let (shared, meeting) = (LazyLock::new(Files::<Fake>::new), Barrier::new());
                on_two(|cpu, at| {
                    let any = Numbers {
                        from: fd(0),
                        below: Limit(16),
                    };
                    if cpu == 0 {
                        let null = Ref::new(
                            at,
                            pool(),
                            OpenFile::new(What::Device(MemDevice::Null, None), Access::Both),
                        )
                        .unwrap();
                        assert_eq!(shared.open(at, null, any, CloseOnExec(false)), Ok(fd(0)));
                        let mut met = false;
                        let meet = || {
                            come(&meeting);
                            come(&meeting);
                            met = true;
                            true
                        };
                        let res = Fake::during_if(Place::Opens, meet, || {
                            ioctl_one(
                                at,
                                &shared,
                                fd(0),
                                Ok(Control::CloseOnExec(CloseOnExec(true))),
                            )
                        });
                        assert!(met, "nobody met");
                        assert!(matches!(res, Ok(IoctlOne::Done)), "ioctl failed");
                        assert_eq!(
                            shared.closes_on_exec(at, fd(0)),
                            Ok(CloseOnExec(false)),
                            "O_PATH descriptor marked close-on-exec by ioctl"
                        );
                        drop(shared.close_all(at));
                        drain(at);
                    } else {
                        let place = Ref::new(
                            at,
                            pool(),
                            OpenFile::new(
                                What::Place(root_of(&BTreeMap::new(), |_| 0o755).root()),
                                Access::Neither,
                            ),
                        )
                        .unwrap();
                        come(&meeting);
                        assert_eq!(shared.close(at, fd(0)), Ok(()));
                        assert_eq!(shared.open(at, place, any, CloseOnExec(false)), Ok(fd(0)));
                        drain(at);
                        come(&meeting);
                    }
                })
            },
        )
    }

    /// `fcntl(F_GETFD)` reads close-on-exec in one lock hold without cloning a `Ref<OpenFile>` across an unlocked gap.
    /// If it took two holds, closing `fd` in between would leave the file alive while `F_GETFD` returned `EBADF`.
    #[test]
    fn fcntl_getfd_looks_up_once() {
        alone(
            "files::tests::one_lookup::fcntl_getfd_looks_up_once",
            || {
                let (shared, meeting) = (LazyLock::new(Files::<Fake>::new), Barrier::new());
                on_two(|cpu, at| {
                    let any = Numbers {
                        from: fd(0),
                        below: Limit(16),
                    };
                    if cpu == 0 {
                        let null = Ref::new(
                            at,
                            pool(),
                            OpenFile::new(What::Device(MemDevice::Null, None), Access::Both),
                        )
                        .unwrap();
                        assert_eq!(shared.open(at, null, any, CloseOnExec(true)), Ok(fd(0)));
                        let mut met = false;
                        let meet = || {
                            come(&meeting);
                            come(&meeting);
                            met = true;
                            true
                        };
                        let res = Fake::during_if(Place::Opens, meet, || {
                            fcntl_one(
                                at,
                                &shared,
                                fd(0),
                                Ok(FileCommand::CloseOnExec),
                                Arg::new(0),
                                |_| Limit(16),
                            )
                        });
                        assert!(met, "nobody met");
                        assert!(
                            matches!(res, Ok(FcntlOne::Done(ans)) if ans == CloseOnExec(true).into()),
                            "F_GETFD looked up fd twice"
                        );
                        drop(shared.close_all(at));
                        drain(at);
                    } else {
                        come(&meeting);
                        assert_eq!(shared.close(at, fd(0)), Ok(()));
                        drain(at);
                        assert_eq!(
                            pool().live(),
                            0,
                            "fcntl(F_GETFD) held file open after close"
                        );
                        come(&meeting);
                    }
                })
            },
        )
    }

    /// `fcntl(F_SETFD)` marks close-on-exec in one lock hold without cloning a `Ref<OpenFile>` across an unlocked gap.
    #[test]
    fn fcntl_setfd_looks_up_once() {
        alone(
            "files::tests::one_lookup::fcntl_setfd_looks_up_once",
            || {
                let (shared, meeting) = (LazyLock::new(Files::<Fake>::new), Barrier::new());
                on_two(|cpu, at| {
                    let any = Numbers {
                        from: fd(0),
                        below: Limit(16),
                    };
                    if cpu == 0 {
                        let null = Ref::new(
                            at,
                            pool(),
                            OpenFile::new(What::Device(MemDevice::Null, None), Access::Both),
                        )
                        .unwrap();
                        assert_eq!(shared.open(at, null, any, CloseOnExec(false)), Ok(fd(0)));
                        let mut met = false;
                        let meet = || {
                            come(&meeting);
                            come(&meeting);
                            met = true;
                            true
                        };
                        let res = Fake::during_if(Place::Opens, meet, || {
                            fcntl_one(
                                at,
                                &shared,
                                fd(0),
                                Ok(FileCommand::SetCloseOnExec),
                                Arg::new(1),
                                |_| Limit(16),
                            )
                        });
                        assert!(met, "nobody met");
                        assert!(
                            matches!(res, Ok(FcntlOne::Done(_))),
                            "F_SETFD looked up fd twice"
                        );
                        drop(shared.close_all(at));
                        drain(at);
                    } else {
                        come(&meeting);
                        assert_eq!(shared.close(at, fd(0)), Ok(()));
                        drain(at);
                        assert_eq!(
                            pool().live(),
                            0,
                            "fcntl(F_SETFD) held file open after close"
                        );
                        come(&meeting);
                    }
                })
            },
        )
    }

    /// `fcntl(F_DUPFD_CLOEXEC)` looks up the source and inserts the new descriptor in one lock hold.
    /// If a sibling closes `fd(0)` and then takes the only free number `fd(2)`, no valid linearization can answer `EMFILE`.
    #[test]
    fn fcntl_dupfd_looks_up_once() {
        alone(
            "files::tests::one_lookup::fcntl_dupfd_looks_up_once",
            || {
                let shared: [LazyLock<Files<Fake>>; 2] = [
                    LazyLock::new(Files::<Fake>::new),
                    LazyLock::new(Files::<Fake>::new),
                ];
                let meetings = [Barrier::new(), Barrier::new()];
                let between = Barrier::new();
                on_two(|cpu, at| {
                    for (round, pre_closed) in [false, true].into_iter().enumerate() {
                        let shared = &shared[round];
                        let meeting = &meetings[round];
                        let any = Numbers {
                            from: fd(0),
                            below: Limit(3),
                        };
                        if cpu == 0 {
                            let a = Ref::new(
                                at,
                                pool(),
                                OpenFile::new(What::Device(MemDevice::Null, None), Access::Both),
                            )
                            .unwrap();
                            let b = Ref::new(
                                at,
                                pool(),
                                OpenFile::new(What::Device(MemDevice::Null, None), Access::Both),
                            )
                            .unwrap();
                            assert_eq!(shared.open(at, a, any, CloseOnExec(false)), Ok(fd(0)));
                            assert_eq!(shared.open(at, b, any, CloseOnExec(false)), Ok(fd(1)));
                            if pre_closed {
                                let c = Ref::new(
                                    at,
                                    pool(),
                                    OpenFile::new(
                                        What::Device(MemDevice::Null, None),
                                        Access::Both,
                                    ),
                                )
                                .unwrap();
                                assert_eq!(shared.open(at, c, any, CloseOnExec(false)), Ok(fd(2)));
                                assert_eq!(shared.close(at, fd(2)), Ok(()));
                            }
                            let mut met = false;
                            let meet = || {
                                come(meeting);
                                come(meeting);
                                met = true;
                                true
                            };
                            let res = Fake::during_if(Place::Opens, meet, || {
                                fcntl_one(
                                    at,
                                    shared,
                                    fd(0),
                                    Ok(FileCommand::Dup(CloseOnExec(true))),
                                    Arg::new(2),
                                    |_| Limit(3),
                                )
                            });
                            assert!(met, "nobody met (pre_closed={pre_closed})");
                            assert!(
                                !matches!(res, Err(Early::Refused(Errno::EMFILE))),
                                "F_DUPFD returned EMFILE after fd was closed (pre_closed={pre_closed})"
                            );
                            drop(shared.close_all(at));
                            drain(at);
                        } else {
                            come(meeting);
                            assert_eq!(shared.close(at, fd(0)), Ok(()));
                            let from_two = Numbers {
                                from: fd(2),
                                below: Limit(3),
                            };
                            let _ = shared.dup(at, fd(1), from_two, CloseOnExec(false));
                            drain(at);
                            come(meeting);
                        }
                        come(&between);
                    }
                })
            },
        )
    }
}
