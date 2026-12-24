//! `execve` on the fake CPU, where any one request for memory can find none.
extern crate std;

use crate::{
    Linux,
    calls::{ANSWERS, DATA, PAGE, call, file, file_with, no, payload},
};
use carrick_kernel::*;
use carrick_ladder::{
    alone::alone,
    fake_cpu::{FakeCpu, FakeRegs, Host, Step},
    hosted::{ROOM, Slow, boot_with, kill, launch_as, only_one_is_at, stop},
};
use carrick_linux_abi::{Errno, Features, File, LINUX, x86_64::*};
use carrick_mem::{Array, Counted, Pool, Pooled, Ref, Sys, as_dyn};
use carrick_sync::{Alerts, At, Drain, Top};
use carrick_wire::{End, How, News, PersonalityName, StartError, bytes_of};
use core::mem;
use std::{string::String, sync::Mutex, vec, vec::Vec};

type Fakes = Real<FakeCpu>;
/// So many frames are free while the next `execve` runs, and nobody else needs any then.
static LEFT: Mutex<Option<usize>> = Mutex::new(None);

/// Linux, whose next `execve` finds only so much memory.
struct Short {
    linux: Linux<Fakes>,
    threads: Pool<ShortThread>,
}
impl Personality<Fakes> for Short {
    fn name(&self) -> PersonalityName {
        LINUX
    }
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
    fn load(&self, cx: &mut Cx<'_, Fakes>, what: &Launch<Fakes>) -> Result<(), StartError> {
        self.linux.load(cx, what)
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
    fn syscall(&self, cx: &mut Cx<'_, Fakes>, imm: u16) {
        let left = match cx.regs().call {
            [n, ..] if n == u64::from(SYS_EXECVE) => LEFT.lock().unwrap().take(),
            _ => None,
        };
        let Some(left) = left else {
            return self.0.syscall(cx, imm);
        };
        let mut hoard = Array::<Counted<Fakes>, Fakes>::new();
        hoard.reserve(&mut cx.at, RAM / PAGE).expect("room");
        while let Ok(frame) = Fakes::memory().frames.take(&mut cx.at) {
            hoard.push(frame).ok().expect("there aren't that many")
        }
        (0..left).for_each(|_| drop(hoard.pop()));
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
fn boot() -> Host {
    boot_with(1, RAM as u64, |record, cpu| {
        run::<FakeCpu>(record, cpu, |kinds, at| {
            let (linux, threads) = (Linux::default(), Pool::new::<Fakes>());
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
fn both(there: u32) -> Vec<u8> {
    const F_DUPFD_CLOEXEC: u32 = 1030;
    let execve = call(SYS_EXECVE, [PATH, ARGS, ENV]);
    let first = [
        call(SYS_FCNTL, [1, F_DUPFD_CLOEXEC, FD]),
        Step::Keep(77),
        execve,
        call(SYS_WRITE, [FD, TEXTS + 0x30, 3]),
        execve,
    ];
    let second = [
        call(SYS_WRITE, [FD, DATA, 3]),
        call(SYS_WRITE, [1, DATA, 3]),
    ];
    let first = file_with(&first, &data(there), (FAR - DATA) as usize + PAGE);
    let second = file(&second, b"new");
    let other = File {
        path: c"/other",
        ..File::unnamed(&second)
    };
    payload(Features::default(), &[File::unnamed(&first), other])
}
/// How it ended, all answers, and what it wrote, if there are so many frames for the first `execve`.
fn runs(host: &mut Host, job: u32, payload: &[u8], left: usize) -> (End, Vec<i64>, String) {
    *LEFT.lock().unwrap() = Some(left);
    let mut slow = Slow::new(ROOM);
    launch_as(host, LINUX, job, [0, 1, 0], payload);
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
        let payload = both(TEXTS + 0x10);
        let last = [0, no(Errno::EBADF), 3];
        let fd = i64::from(FD);
        let mut enough = None;
        for left in 0..100 {
            let (end, answers, said) = runs(&mut host, left as u32 + 1, &payload, left);
            assert_eq!(end, WELL, "with {left} frames");
            if answers.len() == 4 {
                assert_eq!(answers, [&[fd][..], &last].concat());
                assert_eq!(said, "new");
                enough = Some(left);
                break;
            }
            let first = [fd, no(Errno::ENOMEM), 3];
            assert_eq!(answers, [first, last].concat(), "with {left} frames");
            assert_eq!(said, "oldnew", "with {left} frames");
        }
        std::println!("{enough:?} frames are enough");
        assert!(enough > Some(5), "{enough:?} frames are enough");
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

/// Launches it and kills it at the last of these places. It comes to each of them in turn. Then it goes on, and must not come
/// to the `end`.
fn killed_at(
    host: &mut Host,
    job: u32,
    program: &[u8],
    places: &[u32],
    end: u32,
    what: &str,
) -> Vec<News> {
    let mut slow = Slow::new(ROOM);
    let mut held = None;
    for &place in places {
        host.hold(place.into());
        match held.replace(place) {
            None => launch_as(host, LINUX, job, [0, 1, 0], program),
            Some(before) => host.let_go(before.into()),
        }
        slow.serve(host, |_, _| ());
        only_one_is_at(host, place.into());
    }
    host.hold(end.into());
    kill(host, job);
    host.let_go(held.expect("a place").into());
    slow.serve(host, |_, _| ());
    assert_eq!(host.held(), [], "{what}: it went on to the end");
    host.let_go(end.into());
    slow.news.into_iter().map(|(_, news)| news).collect()
}
const KILLED: End = End {
    how: How::Killed,
    code: 0,
};
/// A program gives 2,000 strings to a new one, and is killed in the middle: while they are counted, while they are measured
/// from the last to the first, and while they are copied from the first to the last. There is one CPU, so nobody even hears
/// of the kill unless the call gives way. It never comes to the end of what it was doing.
#[test]
fn a_kill_ends_a_long_exec() {
    const N: usize = 2_000;
    /// Where the list is, and where its last page begins. Nothing else is on its pages.
    const LIST: u32 = DATA + PAGE as u32;
    const LIST_END: u32 = LIST + (N * 8 / PAGE * PAGE) as u32;
    /// The first two strings and the last one have a page each, and all the others are one and the same.
    const FIRST: u32 = LIST_END + PAGE as u32;
    const SECOND: u32 = FIRST + PAGE as u32;
    const OTHERS: u32 = SECOND + PAGE as u32;
    const LAST: u32 = OTHERS + PAGE as u32;
    /// The program comes here before its `execve`. Its load has been at all the other places too.
    const LOADED: u32 = LAST + PAGE as u32;
    let mut data = b"/other\0".to_vec();
    data.resize(PAGE, 0);
    for n in 0..N {
        let place = match n {
            0 => FIRST,
            1 => SECOND,
            _ if n == N - 1 => LAST,
            _ => OTHERS,
        };
        data.extend(bytes_of(&u64::from(place)))
    }
    let steps = [Step::Load(LOADED.into()), call(SYS_EXECVE, [DATA, LIST])];
    let first = file_with(&steps, &data, (LOADED - DATA) as usize + PAGE);
    let second = file(&[], b"new");
    let other = File {
        path: c"/other",
        ..File::unnamed(&second)
    };
    let program = payload(Features::default(), &[File::unnamed(&first), other]);
    alone("exec::tests::a_kill_ends_a_long_exec", || {
        let mut host = boot();
        for (job, (what, places, end)) in (1..).zip([
            ("counting", &[LOADED, LIST][..], LIST_END),
            ("measuring", &[LOADED, LAST], FIRST),
            // At the first one all have been measured, so whoever comes to the second one copies it.
            ("copying", &[LOADED, FIRST, SECOND], LAST),
        ]) {
            let news = killed_at(&mut host, job, &program, places, end, what);
            assert_eq!(news, [News::Loaded, News::Ended(KILLED)], "{what}");
        }
        stop(host)
    })
}
/// The same for the launch of a large program.
#[test]
fn a_kill_ends_a_long_load() {
    const PAGES: usize = 100;
    const SECOND: u32 = DATA + PAGE as u32;
    const LAST: u32 = DATA + ((PAGES - 1) * PAGE) as u32;
    let large = file(&[], &vec![1; PAGES * PAGE]);
    let program = payload(Features::default(), &[File::unnamed(&large)]);
    alone("exec::tests::a_kill_ends_a_long_load", || {
        let mut host = boot();
        let news = killed_at(&mut host, 1, &program, &[SECOND], LAST, "loading");
        assert_eq!(news, [News::NotStarted(StartError::Killed)]);
        stop(host)
    })
}
