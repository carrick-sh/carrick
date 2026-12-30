//! `execve` on the fake CPU, where any one request for memory can find none.
extern crate std;

use crate::{
    Linux,
    calls::{ANSWERS, CODE, DATA, PAGE, call, file, file_as, file_of, file_with, no, segment},
};
use carrick_arch::{CpuId, Pages, Rights, UserVa, VaRange};
use carrick_elf::{FileKind, Segment, SegmentKind};
use carrick_kernel::*;
use carrick_ladder::{
    alone::alone,
    fake_cpu::{FakeCpu, FakeRegs, Host, Step},
    hosted::{
        File, LinuxLaunch, ROOM, Slow, boot_with, boot_without_pockets, code, kill, launch_linux,
        launch_linux_in, linux_files, linux_told, only_one_is_at, stop,
    },
    toy::map_pages,
};
use carrick_linux::Packer;
use carrick_linux_abi::{Errno, Features, LINUX, x86_64::*};
use carrick_mem::{Array, Bytes, Counted, Pool, Pooled, Ref, Space, Sys, as_dyn};
use carrick_sync::{Alerts, At, Drain, Gate, ObjectL, State, Top, Until};
use carrick_wire::{BootRecord, End, How, News, PersonalityName, StartError, bytes_of};
use core::mem;
use std::{
    ffi::CString,
    string::String,
    sync::{Mutex, OnceLock},
    vec,
    vec::Vec,
};

type Fakes = Real<FakeCpu>;
/// So many frames are free while the next `execve` runs, and nobody else needs any then.
static LEFT: Mutex<Option<usize>> = Mutex::new(None);

/// Calls that only programs here have. One gives its space to whoever wants it, and sleeps until somebody does. A thread of the
/// same process has it anyway, once there are any.
const LENDS_ITS_SPACE: u32 = 1_000;
const WANTS_IT: u32 = 1_004;
/// Another program takes the page at [`FAR`] away in that space.
const TAKES_THE_PAGE: u32 = 1_001;
/// It puts a new one there, which nobody has touched, and takes all memory that is free.
const PUTS_A_NEW_ONE: u32 = 1_002;
const GIVES_MEMORY_BACK: u32 = 1_003;
static LENT: Mutex<Option<Ref<Space<Fakes>>>> = Mutex::new(None);
/// Whether somebody wants it.
struct Wanted(bool);
impl State for Wanted {
    type Shared = ();
    type Want = ();
    type Got = ();
    const NAME: &'static str = "somebody who wants a space";
    fn ready(&self, _: &(), _: &()) -> bool {
        self.0
    }
    fn take(&mut self, _: &(), _: &()) {
        self.0 = false
    }
}
fn wanted() -> &'static Gate<Wanted, ObjectL, Fakes> {
    static WANTED: OnceLock<Gate<Wanted, ObjectL, Fakes>> = OnceLock::new();
    WANTED.get_or_init(|| Gate::new(Wanted(false)))
}
static TAKEN: Mutex<Option<Frames>> = Mutex::new(None);
type Frames = Array<Counted<Fakes>, Fakes>;
/// All that are free but for so many.
fn takes_all_but(cx: &mut Cx<'_, Fakes>, left: usize) -> Frames {
    // Otherwise the page that has just been replaced would be free again afterwards, and that is all a touch needs.
    drain_here::<Fakes>(&mut cx.at.lend());
    let mut hoard = Frames::new();
    hoard.reserve(&mut cx.at, RAM / PAGE).expect("room");
    let frames = &Fakes::memory().frames;
    // It doesn't ask for more than there are, or it would wait for what another CPU has on its drain list. That one may be held.
    while frames.free(&mut cx.at.lend()).0 > 0 {
        let frame = frames.take(&mut cx.at).expect("one is free");
        hoard.push(frame).ok().expect("there aren't that many")
    }
    (0..left).for_each(|_| drop(hoard.pop()));
    drain_here::<Fakes>(&mut cx.at.lend());
    hoard
}
fn changes_the_page(cx: &mut Cx<'_, Fakes>, new: bool) {
    let theirs = LENT.lock().unwrap().take().expect("somebody has lent it");
    let page = VaRange {
        start: UserVa::new(FAR.into()).unwrap(),
        pages: Pages(1),
    };
    let rights = Rights {
        write: true,
        execute: false,
    };
    let done = if new {
        map_pages(&theirs, &mut cx.at, &cx.me, page, rights)
    } else {
        theirs.change(&mut cx.at, &cx.me, |all, at| all.unmap(at, &cx.me, page))
    };
    done.expect("there is memory enough for that")
}

/// Linux, whose next `execve` finds only so much memory.
struct Short {
    linux: Linux<Fakes>,
    threads: Pool<ShortThread>,
}
impl Named for Short {
    const NAME: PersonalityName = LINUX;
}
impl Personality<Fakes> for Short {
    fn admit(
        &'static self,
        at: &mut At<'_, Top>,
        what: &Launch<Fakes>,
    ) -> Result<Roles<Fakes>, StartError> {
        let Roles { process, thread } = self.linux.admit(at, what)?;
        let thread = Ref::new(at, &self.threads, ShortThread(thread))?;
        let thread = as_dyn!(thread, dyn ThreadRole<Fakes>);
        Ok(Roles { process, thread })
    }
    fn audit(&self, idle: &mut AllIdle<'_, Fakes>) -> Result<(), Finding> {
        self.linux.audit(idle)
    }
}
struct ShortThread(Ref<dyn ThreadRole<Fakes>>);
impl Pooled for ShortThread {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl ThreadRole<Fakes> for ShortThread {
    fn load(&self, cx: &mut Cx<'_, Fakes>, payload: &Bytes<Fakes>) -> Result<(), StartError> {
        self.0.load(cx, payload)
    }
    fn syscall(&self, cx: &mut Cx<'_, Fakes>, imm: u16) {
        let [n, ..] = cx.regs().call;
        let left = match n as u32 {
            SYS_EXECVE => LEFT.lock().unwrap().take(),
            LENDS_ITS_SPACE => {
                *LENT.lock().unwrap() = Some(cx.space.share());
                let got = wanted().wait(&mut cx.at, &cx.me, (), Until::default());
                return got.expect("nobody kills it");
            }
            WANTS_IT => return wanted().with(&mut cx.at, |wanted, _| wanted.0 = true),
            TAKES_THE_PAGE => return changes_the_page(cx, false),
            PUTS_A_NEW_ONE => {
                changes_the_page(cx, true);
                return *TAKEN.lock().unwrap() = Some(takes_all_but(cx, 0));
            }
            GIVES_MEMORY_BACK => return drop(TAKEN.lock().unwrap().take()),
            _ => None,
        };
        let Some(left) = left else {
            return self.0.syscall(cx, imm);
        };
        let hoard = takes_all_but(cx, left);
        let all = |cx: &mut Cx<'_, Fakes>| {
            let mut extra = 0;
            cx.extra(|now| extra = now.0);
            let FakeRegs { pc, sp, .. } = *cx.regs();
            (pc, sp, extra, &raw const *cx.space)
        };
        let before = all(cx);
        self.0.syscall(cx, imm);
        drop(hoard);
        let [answer, ..] = cx.regs().call;
        if answer.cast_signed() < 0 {
            assert_eq!(all(cx), before, "what a refused `execve` has changed")
        }
    }
    fn trouble(&self, cx: &mut Cx<'_, Fakes>, trouble: Trouble) {
        self.0.trouble(cx, trouble)
    }
    fn attention(&self, cx: &mut Cx<'_, Fakes>, alerts: Alerts) {
        self.0.attention(cx, alerts)
    }
    fn ending(&self, exiting: &mut Exiting<'_, Fakes>) {
        self.0.ending(exiting)
    }
}
const RAM: usize = 16 << 20;
/// What a CPU does from its start.
type Main = fn(&'static BootRecord, CpuId) -> !;
fn boot() -> Host {
    boot_as(boot_with, 1)
}
/// `boots` is [`boot_with`], or [`boot_without_pockets`] if a CPU is held while there is no memory.
fn boot_as(boots: fn(u32, u64, Main) -> Host, cpus: u32) -> Host {
    boots(cpus, RAM as u64, |record, cpu| {
        run::<FakeCpu>(record, cpu, |kinds, at| {
            let (linux, threads) = (Linux::new(kinds, at)?, Pool::new::<Fakes>());
            kinds.add(at, Short { linux, threads })
        })
    })
}

/// Where the first program has what it gives to the second, on its page of data.
const PATH: u32 = DATA;
const ARGS: u32 = DATA + 0x100;
const ENV: u32 = DATA + 0x200;
const TEXTS: u32 = DATA + 0x300;
/// Nobody has touched this one. It is 2 MiB further on, so the CPU's tables have nothing for it either.
const FAR: u32 = DATA + 0x20_0000;
const FD: u32 = 5;
/// The path, two arguments and one string of environment. The second argument is at `there`.
fn data(there: u32) -> Vec<u8> {
    let mut data = vec![0; PAGE];
    let mut put = |at: u32, bytes: &[u8]| {
        data[(at - DATA) as usize..][..bytes.len()].copy_from_slice(bytes);
    };
    put(PATH, b"/other\0");
    let words = |words: &[u32]| -> Vec<u8> {
        let words = words.iter().map(|word| u64::from(*word));
        words.flat_map(|word| bytes_of(&word).to_vec()).collect()
    };
    put(ARGS, &words(&[TEXTS, there, 0]));
    put(ENV, &words(&[TEXTS + 0x20, 0]));
    put(TEXTS, b"other\0");
    put(TEXTS + 0x10, b"one\0");
    put(TEXTS + 0x20, b"A=1\0");
    put(TEXTS + 0x30, b"old");
    data
}
/// The first program opens a descriptor that the second one doesn't get. It asks for that one twice, and says something in
/// between. The second one tries that descriptor, and says something too.
fn both(there: u32) -> LinuxLaunch {
    let second = [
        call(SYS_WRITE, [FD, DATA, 3]),
        call(SYS_WRITE, [1, DATA, 3]),
    ];
    let second = file(&second, b"new");
    let other = File {
        path: c"/other",
        ..File::unnamed(&second)
    };
    becomes_other(there, &[other])
}
/// The same with a script. A program runs it that wants an interpreter, and that one does what the second program did.
fn both_with_a_script(there: u32) -> LinuxLaunch {
    let steps = code(&[
        call(SYS_WRITE, [FD, DATA, 3]),
        call(SYS_WRITE, [1, DATA, 3]),
        call(SYS_EXIT_GROUP, [0]),
    ]);
    let its_code = segment(0, 5, PAGE, steps.len(), PAGE);
    let interpreter = file_as(FileKind::MOVABLE, 0, &[its_code], &steps);
    let mut pages = code(&[call(SYS_EXIT_GROUP, [1])]);
    let len = pages.len();
    pages.resize(PAGE, 0);
    pages.extend(b"new/ld\0");
    let named = Segment {
        kind: SegmentKind::INTERPRETER,
        ..segment(0, 4, 2 * PAGE + 3, 4, 4)
    };
    let parts = [
        segment(CODE, 5, PAGE, len, PAGE),
        segment(DATA, 6, 2 * PAGE, 3, PAGE),
        named,
    ];
    let program = file_of(&parts, &pages);
    let one = |path, bytes| File {
        path,
        ..File::unnamed(bytes)
    };
    let files = [
        one(c"/other", b"#!/program with an argument\n"),
        one(c"/program", &program),
        one(c"/ld", &interpreter),
    ];
    becomes_other(there, &files)
}
/// The first program, and these files.
fn becomes_other(there: u32, others: &[File<'_>]) -> LinuxLaunch {
    const F_DUPFD_CLOEXEC: u32 = 1030;
    let execve = call(SYS_EXECVE, [PATH, ARGS, ENV]);
    let first = [
        call(SYS_FCNTL, [1, F_DUPFD_CLOEXEC, FD]),
        Step::Keep(77),
        execve,
        call(SYS_WRITE, [FD, TEXTS + 0x30, 3]),
        execve,
    ];
    let first = file_with(&first, &data(there), (FAR - DATA) as usize + PAGE);
    let files = [&[File::unnamed(&first)], others].concat();
    linux_files(Features::default(), &files)
}
/// How it ended, all answers, and what it wrote, if there are so many frames for the first `execve`.
fn runs(host: &mut Host, job: u32, payload: &LinuxLaunch, left: usize) -> (End, Vec<i64>, String) {
    *LEFT.lock().unwrap() = Some(left);
    let mut slow = Slow::new(ROOM);
    launch_linux(host, job, [0, 1, 0], payload);
    slow.serve(host, |_, _| ());
    let Some(&(_, News::Ended(end))) = slow.news.last() else {
        panic!("it hasn't ended: {:?}", slow.news)
    };
    let answers = mem::take(&mut *ANSWERS.lock().unwrap());
    let said = String::from_utf8(slow.closed.remove(0)).unwrap();
    (end, answers, said)
}
const WELL: End = End {
    how: How::Exited,
    code: 0,
};

/// It has one frame more each time, from none on, until that is enough. Each time before, the program hears of it, and is as
/// it was. Its registers are the same, and so are its space, its data and its descriptors, also the one that an `execve`
/// closes. The next `execve` works. And nothing of it all is left when the machine stops.
#[test]
fn an_exec_that_fails_changes_nothing() {
    alone("exec::tests::an_exec_that_fails_changes_nothing", || {
        let mut host = boot();
        let last = [0, no(Errno::EBADF), 3];
        let fd = i64::from(FD);
        let mut job = 0;
        for (what, payload, least) in [
            ("a program", both(TEXTS + 0x10), 5),
            ("a script", both_with_a_script(TEXTS + 0x10), 9),
        ] {
            let mut enough = None;
            for left in 0..100 {
                job += 1;
                let (end, answers, said) = runs(&mut host, job, &payload, left);
                assert_eq!(end, WELL, "{what}, with {left} frames");
                if answers.len() == 4 {
                    assert_eq!(answers, [&[fd][..], &last].concat(), "{what}");
                    assert_eq!(said, "new", "{what}");
                    enough = Some(left);
                    break;
                }
                let first = [fd, no(Errno::ENOMEM), 3];
                assert_eq!(
                    answers,
                    [first, last].concat(),
                    "{what}, with {left} frames"
                );
                assert_eq!(said, "oldnew", "{what}, with {left} frames");
            }
            std::println!("{what}: {enough:?} frames are enough");
            assert!(enough > Some(least), "{what}: {enough:?} frames are enough");
        }
        stop(host)
    })
}
/// One of the arguments is on a page of the old program that nobody has touched. While there is no memory for that page, the
/// old program ends, as in any other call. With a little more, only the new one has none, and the old one hears ENOMEM.
#[test]
fn whose_page_it_is_decides() {
    alone("exec::tests::whose_page_it_is_decides", || {
        let mut host = boot();
        let payload = both(FAR);
        let last = [0, no(Errno::EBADF), 3];
        let fd = i64::from(FD);
        let (mut ends, mut goes_on) = (0, 0);
        for left in 0..100 {
            let (end, answers, _) = runs(&mut host, left as u32 + 1, &payload, left);
            if end.how == How::OutOfMemory {
                assert_eq!(goes_on, 0, "it ends with {left} frames, and not with fewer");
                assert_eq!(answers, [fd], "nobody hears an answer");
                ends += 1;
                continue;
            }
            assert_eq!(end, WELL, "with {left} frames");
            if answers.len() == 4 {
                assert_eq!(answers, [&[fd][..], &last].concat());
                break;
            }
            let first = [fd, no(Errno::ENOMEM), 3];
            assert_eq!(answers, [first, last].concat(), "with {left} frames");
            // Before anybody looks at an argument, the kernel needs memory of its own for the path. With no frame at all it
            // may have some left or not.
            if left > 0 {
                goes_on += 1
            }
        }
        assert!(ends > 0, "it never ends");
        assert!(goes_on > 0, "it goes on as it was: {goes_on} times");
        stop(host)
    })
}
/// One CPU at each, the lower one first.
pub(crate) fn both_are_at(host: &Host, places: [u32; 2]) {
    let mut held: Vec<_> = host.held().into_iter().map(|(_, at)| at).collect();
    held.sort();
    assert_eq!(held, places.map(u64::from))
}
/// Another CPU changes the old program's memory after its strings have been measured, and before one of them is copied. Before
/// slice 4 no program can do that, because it needs a second thread. So another program of this test does it.
///
/// If the string's page is gone, that is EFAULT, and the old program goes on. If a new page is there that has no memory, the old
/// program ends. It would be wrong to say ENOMEM: that is for a new program without memory.
#[test]
fn an_argument_goes_while_it_is_copied() {
    /// The other program stops here before it does anything, and here again when it has.
    const BEFORE: u32 = DATA + 0x800;
    const AFTER: u32 = BEFORE + 8;
    const OUT_OF_MEMORY: End = End {
        how: How::OutOfMemory,
        code: 0,
    };
    let in_memory = (FAR - DATA) as usize + PAGE;
    let first = [
        call(LENDS_ITS_SPACE, []),
        call(SYS_EXECVE, [PATH, ARGS, ENV]),
    ];
    let first = file_with(&first, &data(FAR), in_memory);
    let nothing = file(&[], &[]);
    let other = File {
        path: c"/other",
        ..File::unnamed(&nothing)
    };
    let first = linux_files(Features::default(), &[File::unnamed(&first), other]);
    let beside = |does: u32| {
        let steps = [
            call(WANTS_IT, []),
            Step::Load(BEFORE.into()),
            call(does, []),
            Step::Load(AFTER.into()),
            call(GIVES_MEMORY_BACK, []),
        ];
        linux_files(Features::default(), &[File::unnamed(&file(&steps, &[]))])
    };
    alone(
        "exec::tests::an_argument_goes_while_it_is_copied",
        move || {
            // One CPU is held while the other one finds no memory.
            let mut host = boot_as(boot_without_pockets, 2);
            for (job, (what, does, end, answers)) in (1..).step_by(2).zip([
                (
                    "its page is gone",
                    TAKES_THE_PAGE,
                    WELL,
                    &[no(Errno::EFAULT)][..],
                ),
                (
                    "its page is there again, and has no memory",
                    PUTS_A_NEW_ONE,
                    OUT_OF_MEMORY,
                    &[],
                ),
            ]) {
                // Miri needs minutes for each.
                if cfg!(miri) && job > 1 {
                    break;
                }
                let mut slow = Slow::new(ROOM);
                launch_linux(&mut host, job, [0; 3], &first);
                slow.serve(&mut host, |_, _| ());
                // A CPU that is held doesn't hear what the host says. So the host starts nobody any more once one is.
                [TEXTS, BEFORE, AFTER]
                    .into_iter()
                    .for_each(|at| host.hold(at.into()));
                launch_linux(&mut host, job + 1, [0; 3], &beside(does));
                slow.serve(&mut host, |_, _| ());
                both_are_at(&host, [TEXTS, BEFORE]);
                // The last string that is measured is the first one that is copied, and the next one is on that page.
                host.hold(FAR.into());
                host.let_go(TEXTS.into());
                slow.serve(&mut host, |_, _| ());
                both_are_at(&host, [BEFORE, FAR]);
                host.let_go(BEFORE.into());
                slow.serve(&mut host, |_, _| ());
                both_are_at(&host, [AFTER, FAR]);
                host.let_go(FAR.into());
                slow.serve(&mut host, |_, _| ());
                assert_eq!(slow.news.last(), Some(&(job, News::Ended(end))), "{what}");
                assert_eq!(mem::take(&mut *ANSWERS.lock().unwrap()), answers, "{what}");
                host.let_go(AFTER.into());
                slow.serve(&mut host, |_, _| ());
                assert_eq!(slow.news.last(), Some(&(job + 1, News::Ended(WELL))));
            }
            stop(host)
        },
    )
}

/// Launches it and kills it at the last of these places. It comes to each of them in turn. Then it goes on, and must not come
/// as far as `soon`.
pub(crate) fn killed_at<P: Into<u64> + Copy>(
    host: &mut Host,
    image: Packer<'_>,
    job: u32,
    program: &LinuxLaunch,
    places: &[P],
    soon: P,
    what: &str,
) -> Vec<News> {
    let mut slow = Slow::new(ROOM);
    let (mut held, mut image) = (None, Some(image));
    for &place in places {
        host.hold(place.into());
        match held.replace(place) {
            None => {
                let image = image.take().expect("the first place");
                launch_linux_in(host, image, job, [0, 1, 0], program)
            }
            Some(before) => host.let_go(before.into()),
        }
        slow.serve(host, |_, _| ());
        only_one_is_at(host, place.into());
    }
    host.hold(soon.into());
    kill(host, job);
    host.let_go(held.expect("a place").into());
    slow.serve(host, |_, _| ());
    assert_eq!(host.held(), [], "{what}: it goes on and on");
    host.let_go(soon.into());
    slow.news.into_iter().map(|(_, news)| news).collect()
}
pub(crate) const KILLED: End = End {
    how: How::Killed,
    code: 0,
};
/// More than anybody may do in one stretch: 128 steps.
const SOON: usize = 150;
/// The `n`-th page of the first program's data.
const fn page(n: usize) -> u32 {
    DATA + (n * PAGE) as u32
}
/// A program gives 6,000 strings to a new one, and is killed in the middle: while they are counted, while they are measured
/// from the last to the first, and while they are copied from the first to the last. There is one CPU, so nobody even hears
/// of the kill unless the call gives way. It has to do so soon, and not only when it's done with all of them.
#[test]
fn a_kill_ends_a_long_exec() {
    const N: usize = 6_000;
    /// The list has 12 pages, and nothing else is on them. A step looks at 16 pointers.
    const LIST: usize = 1;
    const LIST_SOON: usize = LIST + SOON * 16 * 8 / PAGE + 1;
    /// These strings have a page each, and all the others are one and the same.
    const ALONE: [usize; 5] = [0, 1, SOON, N - SOON, N - 1];
    const OTHERS: usize = LIST + (N * 8).div_ceil(PAGE);
    /// The program comes here before its `execve`. Its load has been at all the other places too.
    const LOADED: usize = OTHERS + ALONE.len() + 1;
    let its_page = |n: usize| {
        let alone = ALONE.iter().position(|one| *one == n);
        page(OTHERS + alone.map_or(0, |nth| 1 + nth))
    };
    let mut data = b"/other\0".to_vec();
    data.resize(LIST * PAGE, 0);
    for n in 0..N {
        data.extend(bytes_of(&u64::from(its_page(n))))
    }
    let steps = [
        Step::Load(page(LOADED).into()),
        call(SYS_EXECVE, [DATA, page(LIST)]),
    ];
    let first = file_with(&steps, &data, (LOADED + 1) * PAGE);
    let second = file(&[], b"new");
    let other = File {
        path: c"/other",
        ..File::unnamed(&second)
    };
    let program = linux_files(Features::default(), &[File::unnamed(&first), other]);
    // A script of the same program: its own strings come first, and then all but one of these.
    let [script, runs_it] = [
        File {
            path: c"/other",
            ..File::unnamed(b"#!/new\n")
        },
        File {
            path: c"/new",
            ..File::unnamed(&second)
        },
    ];
    let of_a_script = linux_files(
        Features::default(),
        &[File::unnamed(&first), script, runs_it],
    );
    alone("exec::tests::a_kill_ends_a_long_exec", || {
        let mut host = boot();
        for (job, (what, places, soon)) in (1..).zip([
            ("counting", vec![page(LIST)], page(LIST_SOON)),
            ("measuring", vec![its_page(N - 1)], its_page(N - SOON)),
            // At the first one all have been measured, so whoever comes to the second one copies it.
            ("copying", vec![its_page(0), its_page(1)], its_page(SOON)),
        ]) {
            let places = [vec![page(LOADED)], places].concat();
            let news = killed_at(&mut host, Packer::new(), job, &program, &places, soon, what);
            assert_eq!(news, [News::Loaded, News::Ended(KILLED)], "{what}");
        }
        let places = [page(LOADED), its_page(0), its_page(1)];
        let what = "copying for a script";
        let news = killed_at(
            &mut host,
            Packer::new(),
            9,
            &of_a_script,
            &places,
            its_page(SOON),
            what,
        );
        assert_eq!(news, [News::Loaded, News::Ended(KILLED)], "{what}");
        stop(host)
    })
}
/// The same for a launch with a long environment. A step copies 512 bytes. A large program is no work: its pages stay in its
/// file.
#[test]
fn a_kill_ends_a_long_load() {
    const PAGES: usize = 100;
    /// Behind the strings there are the program's path, `/tmp/it`, and 8 bytes that are zero.
    const BEHIND: usize = 8 + 8;
    let its_page = |n: usize| UserVa::END - ((PAGES - n) * PAGE) as u64;
    let code = file(&[], &[]);
    // With `it` they begin at the start of a page.
    let long = vec![b'x'; PAGES * PAGE - BEHIND - c"it".count_bytes() - 2];
    let env = CString::new(long).expect("no zeros");
    let program = linux_told(Features::default(), &[File::unnamed(&code)], &[&env]);
    alone("exec::tests::a_kill_ends_a_long_load", || {
        let mut host = boot();
        let (at, soon) = (its_page(1), its_page(1 + SOON * 512 / PAGE));
        let news = killed_at(
            &mut host,
            Packer::new(),
            1,
            &program,
            &[at],
            soon,
            "loading",
        );
        assert_eq!(news, [News::NotStarted(StartError::Killed)]);
        // Without the kill it comes there.
        host.hold(soon);
        launch_linux(&mut host, 2, [0; 3], &program);
        let mut slow = Slow::new(ROOM);
        slow.serve(&mut host, |_, _| ());
        only_one_is_at(&host, soon);
        host.let_go(soon);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news, [(2, News::Loaded), (2, News::Ended(WELL))]);
        stop(host)
    })
}
/// The same for a program of 70 parts, and for an interpreter of so many. Where a part wants zeros behind its bytes, somebody comes
/// there and copies that page. An `execve` does it with the same code, in a space that no CPU is in yet, so nobody can be held there.
#[test]
fn a_kill_ends_a_program_of_many_parts() {
    const PARTS: usize = 70;
    /// To map a part takes eight steps, and to copy its page as many.
    const MAPPED: usize = 2 + SOON / 8;
    const COPIED: usize = 2 + SOON / 16;
    const FIRST: usize = 0x1000_0000;
    /// A part that wants zeros has so many bytes in the file.
    const BYTES: usize = 100;
    // Nothing is between two of them, so each stays a mapping of its own.
    let part = |n: usize| FIRST + 2 * n * PAGE;
    let zeros = |n: usize| (part(n) + BYTES) as u32;
    let steps = code(&[call(SYS_EXIT_GROUP, [0])]);
    let mut pages = steps.clone();
    pages.resize(2 * PAGE, 0);
    // The first part wants zeros, and so do all from that one on.
    let many = |from: usize| {
        let its_code = segment(FIRST as u32, 5, PAGE, steps.len(), PAGE);
        let its_data = (1..=PARTS).map(|n| {
            let len = if n == 1 || n >= from { BYTES } else { PAGE };
            segment(part(n) as u32, 6, 2 * PAGE, len, PAGE)
        });
        let parts: Vec<_> = [its_code].into_iter().chain(its_data).collect();
        file_as(FileKind::FIXED, FIRST as u32, &parts, &pages)
    };
    let mut wants = code(&[call(SYS_EXIT_GROUP, [1])]);
    let len = wants.len();
    wants.resize(PAGE, 0);
    wants.extend(b"/many\0");
    let named = Segment {
        kind: SegmentKind::INTERPRETER,
        ..segment(0, 4, 2 * PAGE, 6, 6)
    };
    let wants = file_of(&[segment(CODE, 5, PAGE, len, PAGE), named], &wants);
    let beside = |first: &[u8], many: &[u8]| {
        let many = File {
            path: c"/many",
            ..File::unnamed(many)
        };
        linux_files(Features::default(), &[File::unnamed(first), many])
    };
    let (mapped, copied) = (many(1 + MAPPED), many(1));
    let all = [
        ("mapping", beside(&mapped, &[]), 1 + MAPPED),
        ("copying pages", beside(&copied, &[]), 1 + COPIED),
        ("an interpreter", beside(&wants, &copied), 1 + COPIED),
    ];
    alone(
        "exec::tests::a_kill_ends_a_program_of_many_parts",
        move || {
            let mut host = boot();
            for (job, (what, program, soon)) in (1..).zip(&all) {
                let soon = zeros(*soon);
                let image = Packer::new();
                let news = killed_at(&mut host, image, job, program, &[zeros(1)], soon, what);
                assert_eq!(news, [News::NotStarted(StartError::Killed)], "{what}");
                // Without the kill it comes there.
                host.hold(soon.into());
                launch_linux(&mut host, job + 10, [0; 3], program);
                let mut slow = Slow::new(ROOM);
                slow.serve(&mut host, |_, _| ());
                only_one_is_at(&host, soon.into());
                host.let_go(soon.into());
                slow.serve(&mut host, |_, _| ());
                assert_eq!(slow.news.last(), Some(&(job + 10, News::Ended(WELL))));
            }
            stop(host)
        },
    )
}
