//! What a stop, a continue and a signal with a handler do to a call that waits: signal(7) says which calls go on then, and
//! not what happens to the time.
//!
//! `stopmatrix waits` asks every kind of wait the same nine questions, and needs no clock for it: a thread that sleeps
//! says so in `/proc/<pid>/task/<tid>/stat`. After a stop it is woken in any case. Then it either comes back, or it sleeps
//! again. `stopmatrix clocks` asks what became of the time, with two seconds for each question, or more if the machine is
//! slow. `stopmatrix edges` has the lines that show how Linux does it: a stop makes a call leave the kernel and come back. No
//! manual page says any of them.
//!
//! Process 1 of a container can't be stopped from inside it. So for each line one process stops another. They run side by
//! side, and the first process prints what they found in the order of the questions.

use conformance_probes::{errno, must};
use core::ptr::null_mut;
use core::sync::atomic::{AtomicI64, AtomicU32, Ordering::SeqCst};
use std::fmt::Write;

/// What a child and the one who stops it both see.
#[repr(C)]
struct Shared {
    /// The child waits next.
    ready: AtomicU32,
    /// The wait has come back. The child says so before it makes any other call: that one could sleep too, if `refuses` listens.
    back: AtomicU32,
    /// The wait is over, and `answer` says how: what the call gave, or an error below zero.
    over: AtomicU32,
    answer: AtomicI64,
    /// How often each signal came to its handler, and which came last.
    signals: [AtomicU32; 32],
    last: AtomicU32,
    /// What a futex waits at.
    word: AtomicU32,
    /// When the child began, and what was left when a sleep ended before its time.
    began: AtomicI64,
    rest: [AtomicI64; 2],
    more: [AtomicI64; 2],
    /// By the wall clock: when a wait until such a time has to end, and when the child came back.
    wall: [AtomicI64; 2],
}

/// Where the handlers find it.
static SHARED: AtomicI64 = AtomicI64::new(0);
fn shared() -> &'static Shared {
    // SAFETY: `new_shared` has put it there, and nobody unmaps it.
    unsafe { &*(SHARED.load(SeqCst) as *const Shared) }
}
unsafe fn new_shared() {
    let map = libc::mmap(
        null_mut(),
        size_of::<Shared>(),
        libc::PROT_READ | libc::PROT_WRITE,
        libc::MAP_SHARED | libc::MAP_ANONYMOUS,
        -1,
        0,
    );
    must(map as isize);
    SHARED.store(map as i64, SeqCst);
}

extern "C" fn count(signal: i32) {
    shared().signals[signal as usize].fetch_add(1, SeqCst);
    shared().last.store(signal as u32, SeqCst);
}
unsafe fn handle(signal: i32, flags: i32) {
    let mut action: libc::sigaction = core::mem::zeroed();
    action.sa_sigaction = count as *const () as usize;
    action.sa_flags = flags;
    must(libc::sigaction(signal, &action, null_mut()));
}
fn came(signal: i32) -> u32 {
    shared().signals[signal as usize].load(SeqCst)
}
/// How long such a set is.
const SET: usize = 8;
/// These signals, as the kernel takes them.
fn set(signals: &[i32]) -> u64 {
    signals
        .iter()
        .fold(0, |all, signal| all | 1 << (signal - 1))
}
unsafe fn block_only(signals: &[i32]) {
    let set = set(signals);
    must(libc::syscall(
        libc::SYS_rt_sigprocmask,
        libc::SIG_SETMASK,
        &set,
        0,
        SET,
    ));
}
unsafe fn blocked() -> u64 {
    let mut now = 0u64;
    must(libc::syscall(
        libc::SYS_rt_sigprocmask,
        libc::SIG_SETMASK,
        0,
        &mut now,
        SET,
    ));
    now
}

const SECOND: i64 = 1_000_000_000;
const MINUTE: i64 = 60 * SECOND;
unsafe fn now(clock: i32) -> i64 {
    let mut now = core::mem::zeroed();
    must(libc::clock_gettime(clock, &mut now));
    nanoseconds(&now)
}
fn time(ns: i64) -> libc::timespec {
    libc::timespec {
        tv_sec: ns / SECOND,
        tv_nsec: ns % SECOND,
    }
}
fn nanoseconds(time: &libc::timespec) -> i64 {
    time.tv_sec * SECOND + time.tv_nsec
}
/// Until this time has come. Only for a stop that has to last, never so that something else goes first.
unsafe fn sleep_until(when: i64) {
    let when = time(when);
    while libc::clock_nanosleep(
        libc::CLOCK_MONOTONIC,
        libc::TIMER_ABSTIME,
        &when,
        null_mut(),
    ) != 0
    {
        assert!(now(libc::CLOCK_MONOTONIC) < nanoseconds(&when), "no sleep");
    }
}

/// Sleeps until somebody ends it. If it ended itself, nobody would hear any more that it had gone on.
unsafe fn stay() -> ! {
    loop {
        libc::poll(null_mut(), 0, -1);
    }
}

/// What a child waits with.
#[derive(Clone, Copy, PartialEq)]
enum Wait {
    Read,
    Write,
    Futex,
    FutexFor,
    FutexUntil,
    FutexUntilWall,
    Nanosleep,
    ClockNanosleep,
    ClockNanosleepUntil,
    ClockNanosleepUntilWall,
    Poll,
    Ppoll,
    Select,
    Pselect,
    EpollWait,
    EpollPwait,
    Pause,
    Sigsuspend,
    Sigtimedwait,
    Wait4,
    Waitid,
}
use Wait::*;
const ALL: [(Wait, &str); 21] = [
    (Read, "read"),
    (Write, "write"),
    (Futex, "futex"),
    (FutexFor, "futex, for a time"),
    (FutexUntil, "futex, until a time"),
    (FutexUntilWall, "futex, until a time of the wall clock"),
    (Nanosleep, "nanosleep"),
    (ClockNanosleep, "clock_nanosleep"),
    (ClockNanosleepUntil, "clock_nanosleep, until a time"),
    (
        ClockNanosleepUntilWall,
        "clock_nanosleep, until a time of the wall clock",
    ),
    (Poll, "poll"),
    (Ppoll, "ppoll"),
    (Select, "select"),
    (Pselect, "pselect6"),
    (EpollWait, "epoll_wait"),
    (EpollPwait, "epoll_pwait"),
    (Pause, "pause"),
    (Sigsuspend, "sigsuspend"),
    (Sigtimedwait, "sigtimedwait"),
    (Wait4, "wait4"),
    (Waitid, "waitid"),
];

/// How the child ends that `wait4` and `waitid` wait for.
const ENDS_WITH: i32 = 7;

/// How much this pipe holds. pipe(7): that is less than usual if the user has very many of them.
unsafe fn room(ends: [i32; 2]) -> usize {
    must(libc::fcntl(ends[1], libc::F_GETPIPE_SZ)) as usize
}

/// One wait, and all that it needs.
struct Ask {
    wait: Wait,
    /// How long, for those that have a time.
    time: i64,
    /// The pipe: its reading end, and its writing end.
    ends: [i32; 2],
    /// For those that take a mask.
    mask: u64,
    /// Whether what is left of a sleep goes to an address that isn't there.
    rest_nowhere: bool,
}
impl Ask {
    unsafe fn new(wait: Wait, time: i64) -> Ask {
        let mut ends = [0; 2];
        must(libc::pipe(ends.as_mut_ptr()));
        if wait == Write {
            let full = vec![b'-'; room(ends)];
            let len = libc::write(ends[1], full.as_ptr().cast(), full.len());
            assert_eq!(len, full.len() as isize);
        }
        let (mask, rest_nowhere) = (0, false);
        Ask {
            wait,
            time,
            ends,
            mask,
            rest_nowhere,
        }
    }
    /// What the call gives. A system call and not the C library's function, where the library would ask again or otherwise.
    /// `other` is the epoll, or the child that it waits for.
    unsafe fn call(&self, other: i32) -> i64 {
        let mut byte = 0u8;
        let word = &shared().word;
        let wall = now(libc::CLOCK_REALTIME) + self.time;
        shared().wall[0].store(wall, SeqCst);
        let (how_long, monotonic, wall) = (
            time(self.time),
            time(now(libc::CLOCK_MONOTONIC) + self.time),
            time(wall),
        );
        let ms = (self.time / 1_000_000) as i32;
        let mut look = libc::pollfd {
            fd: self.ends[0],
            events: libc::POLLIN,
            revents: 0,
        };
        // One bit for each descriptor. `libc::FD_SET` can panic, and so brings a path of whoever builds this.
        let mut readers = [0u64; libc::FD_SETSIZE / 64];
        readers[self.ends[0] as usize / 64] = 1 << (self.ends[0] % 64);
        let mut event = libc::epoll_event { events: 0, u64: 0 };
        let rest = if self.rest_nowhere {
            8 as *const AtomicI64
        } else {
            shared().rest.as_ptr()
        };
        let mask = [&raw const self.mask as usize, SET];
        let usr2 = set(&[libc::SIGUSR2]);
        shared().ready.store(1, SeqCst);
        let answer = match self.wait {
            Read => libc::read(self.ends[0], (&raw mut byte).cast(), 1) as i64,
            Write => libc::write(self.ends[1], [b'W'].as_ptr().cast(), 1) as i64,
            Futex => libc::syscall(libc::SYS_futex, word, libc::FUTEX_WAIT, 0, 0),
            FutexFor => libc::syscall(libc::SYS_futex, word, libc::FUTEX_WAIT, 0, &how_long),
            FutexUntil => libc::syscall(
                libc::SYS_futex,
                word,
                libc::FUTEX_WAIT_BITSET,
                0,
                &monotonic,
                0,
                -1,
            ),
            FutexUntilWall => libc::syscall(
                libc::SYS_futex,
                word,
                libc::FUTEX_WAIT_BITSET | libc::FUTEX_CLOCK_REALTIME,
                0,
                &wall,
                0,
                -1,
            ),
            Nanosleep => libc::syscall(libc::SYS_nanosleep, &how_long, rest),
            ClockNanosleep => libc::syscall(
                libc::SYS_clock_nanosleep,
                libc::CLOCK_MONOTONIC,
                0,
                &how_long,
                rest,
            ),
            ClockNanosleepUntil => libc::syscall(
                libc::SYS_clock_nanosleep,
                libc::CLOCK_MONOTONIC,
                libc::TIMER_ABSTIME,
                &monotonic,
                rest,
            ),
            ClockNanosleepUntilWall => libc::syscall(
                libc::SYS_clock_nanosleep,
                libc::CLOCK_REALTIME,
                libc::TIMER_ABSTIME,
                &wall,
                rest,
            ),
            // arm64 has neither of `poll`, `select`, `epoll_wait` and `pause`. The C library asks with the younger one then.
            Poll => libc::poll(&mut look, 1, ms).into(),
            Ppoll => {
                let mut how_long = how_long;
                libc::syscall(
                    libc::SYS_ppoll,
                    &mut look,
                    1,
                    &mut how_long,
                    &self.mask,
                    SET,
                )
            }
            Select => {
                let mut how_long = libc::timeval {
                    tv_sec: self.time / SECOND,
                    tv_usec: 0,
                };
                let most = self.ends[0] + 1;
                libc::select(
                    most,
                    readers.as_mut_ptr().cast(),
                    null_mut(),
                    null_mut(),
                    &mut how_long,
                )
                .into()
            }
            Pselect => {
                let mut how_long = how_long;
                libc::syscall(
                    libc::SYS_pselect6,
                    self.ends[0] + 1,
                    readers.as_mut_ptr(),
                    0,
                    0,
                    &mut how_long,
                    &mask,
                )
            }
            EpollWait => libc::epoll_wait(other, &mut event, 1, ms).into(),
            EpollPwait => libc::syscall(
                libc::SYS_epoll_pwait,
                other,
                &mut event,
                1,
                ms,
                &self.mask,
                SET,
            ),
            Pause => libc::pause().into(),
            Sigsuspend => libc::syscall(libc::SYS_rt_sigsuspend, &self.mask, SET),
            Sigtimedwait => libc::syscall(libc::SYS_rt_sigtimedwait, &usr2, 0, &how_long, SET),
            // These two give the child that has ended, and for that the answer is 0.
            Wait4 => {
                let mut status = 0;
                let pid = libc::syscall(libc::SYS_wait4, -1, &mut status, 0, 0);
                if pid != -1 {
                    assert_eq!((pid, status), (other.into(), ENDS_WITH << 8));
                }
                pid.min(0)
            }
            Waitid => {
                let mut info: libc::siginfo_t = core::mem::zeroed();
                let (all, how) = (libc::P_ALL, libc::WEXITED);
                let answer = libc::syscall(libc::SYS_waitid, all, 0, &mut info, how, 0);
                if answer != -1 {
                    assert_eq!((info.si_pid(), info.si_status()), (other, ENDS_WITH));
                }
                answer
            }
        };
        if answer == -1 {
            -i64::from(errno())
        } else {
            answer
        }
    }
    /// A child that waits, once `prepare` has run in it.
    unsafe fn child(&self, prepare: impl FnOnce()) -> Child {
        self.child_if_it_waits(prepare)
            .expect("it came back at once")
    }
    /// The same, if its wait can be over before anybody has seen it sleep. Then there is none.
    unsafe fn child_if_it_waits(&self, prepare: impl FnOnce()) -> Option<Child> {
        let pid = must(libc::fork());
        if pid == 0 {
            // SIGTSTP stops nobody whose group has no parent outside of it in the same session. In a group of its own the
            // child has one.
            must(libc::setpgid(0, 0));
            let mut other = -1;
            if [EpollWait, EpollPwait].contains(&self.wait) {
                other = must(libc::epoll_create1(0));
                let mut event = libc::epoll_event {
                    events: libc::EPOLLIN as u32,
                    u64: 0,
                };
                let add = libc::EPOLL_CTL_ADD;
                must(libc::epoll_ctl(other, add, self.ends[0], &mut event));
            }
            if [Wait4, Waitid].contains(&self.wait) {
                other = must(libc::fork());
                if other == 0 {
                    let mut byte = 0u8;
                    let read = libc::read(self.ends[0], (&raw mut byte).cast(), 1);
                    libc::_exit(if read == 1 { ENDS_WITH } else { 1 })
                }
            }
            match self.wait {
                Pause | Sigsuspend => handle(libc::SIGUSR2, 0),
                Sigtimedwait => block_only(&[libc::SIGUSR2]),
                _ => {}
            }
            prepare();
            shared().began.store(now(libc::CLOCK_MONOTONIC), SeqCst);
            let answer = self.call(other);
            shared().back.store(1, SeqCst);
            shared().more[0].store(now(libc::CLOCK_MONOTONIC), SeqCst);
            shared().wall[1].store(now(libc::CLOCK_REALTIME), SeqCst);
            shared().more[1].store(blocked() as i64, SeqCst);
            shared().answer.store(answer, SeqCst);
            shared().over.store(1, SeqCst);
            stay()
        }
        let child = Child(pid);
        while shared().ready.load(SeqCst) == 0 {
            child.lives(pid);
        }
        child.sleeps().then_some(child)
    }
    /// What the wait is for comes.
    unsafe fn wake(&self, child: &Child) {
        match self.wait {
            // The child that `wait4` waits for reads this byte, and ends.
            Read | Poll | Ppoll | Select | Pselect | EpollWait | EpollPwait | Wait4 | Waitid => {
                assert_eq!(libc::write(self.ends[1], [b'R'].as_ptr().cast(), 1), 1)
            }
            Write => {
                let mut all = vec![0u8; room(self.ends)];
                let len = libc::read(self.ends[0], all.as_mut_ptr().cast(), all.len());
                assert_eq!(len, all.len() as isize)
            }
            Futex | FutexFor | FutexUntil | FutexUntilWall => wake_one(|| {
                child.lives(child.0);
                assert_eq!(shared().back.load(SeqCst), 0, "it came back by itself");
            }),
            Pause | Sigsuspend | Sigtimedwait => child.gets(libc::SIGUSR2),
            Nanosleep | ClockNanosleep | ClockNanosleepUntil | ClockNanosleepUntilWall => {
                unreachable!("nothing ends a sleep but time")
            }
        }
    }
    fn is_a_sleep(&self) -> bool {
        [
            Nanosleep,
            ClockNanosleep,
            ClockNanosleepUntil,
            ClockNanosleepUntilWall,
        ]
        .contains(&self.wait)
    }
}

/// Wakes whoever waits at the word. It may still be on its way there, if `refuses` listens or a stop has just ended. So this
/// asks again until it finds somebody, and `first` looks each time whether anybody can still come.
unsafe fn wake_one(first: impl Fn()) {
    loop {
        first();
        let word = &shared().word;
        if must(libc::syscall(libc::SYS_futex, word, libc::FUTEX_WAKE, 1)) == 1 {
            return;
        }
        std::thread::yield_now();
    }
}

/// A process that this one stops.
struct Child(i32);
impl Child {
    /// How this thread of it is, as `/proc` writes it. It has to be there.
    fn lives(&self, thread: i32) -> char {
        let path = format!("/proc/{}/task/{thread}/stat", self.0);
        let stat = std::fs::read_to_string(&path).expect("a child that waits");
        let (_, behind) = stat.rsplit_once(") ").expect("the name is in brackets");
        let state = behind.chars().next().expect("its state");
        assert!(!"ZX".contains(state), "it has ended");
        state
    }
    /// Once it neither runs nor stands still: whether it still waits. Otherwise the wait is over.
    ///
    /// If `refuses` listens, a thread sleeps at the beginning of each call until that has heard it. The return from a handler
    /// is a call too. So this looks twice. `refuses` hears one call after the other, and to look is a call of ours, which
    /// comes after the one that the child slept in first. The second sleep is another one then.
    fn sleeps(&self) -> bool {
        loop {
            let twice = [self.lives(self.0), self.lives(self.0)];
            if shared().back.load(SeqCst) == 1 {
                return false;
            }
            if twice == ['S', 'S'] {
                return true;
            }
            std::thread::yield_now();
        }
    }
    unsafe fn gets(&self, signal: i32) {
        must(libc::kill(self.0, signal));
    }
    unsafe fn heard(&self, of: i32) -> i32 {
        let mut status = 0;
        assert_eq!(must(libc::waitpid(self.0, &mut status, of)), self.0);
        status
    }
    unsafe fn stops(&self, by: i32) {
        self.gets(by);
        let status = self.heard(libc::WUNTRACED);
        assert!(libc::WIFSTOPPED(status) && libc::WSTOPSIG(status) == by);
    }
    unsafe fn goes_on(&self) {
        self.gets(libc::SIGCONT);
        assert!(libc::WIFCONTINUED(self.heard(libc::WCONTINUED)));
    }
    /// What the wait gave, once it is over.
    fn answer(&self) -> i64 {
        while shared().over.load(SeqCst) == 0 {
            self.lives(self.0);
            std::thread::yield_now();
        }
        shared().answer.load(SeqCst)
    }
}

fn in_words(answer: i64) -> String {
    match -answer as i32 {
        libc::EINTR => "EINTR".into(),
        libc::ETIMEDOUT => "ETIMEDOUT".into(),
        libc::EFAULT => "EFAULT".into(),
        _ => format!("{answer}"),
    }
}

/// What happens to a child while it waits.
const HAPPENS: [&str; 9] = [
    "a stop",
    "a stop by SIGTSTP",
    "a stop, and SIGCONT has a handler",
    "a stop, and SIGCONT has a handler with SA_RESTART",
    "a stop, and meanwhile a signal with a handler",
    "a stop, and meanwhile a signal with a handler with SA_RESTART",
    "SIGCONT without a stop",
    "a signal with a handler",
    "a signal with a handler with SA_RESTART",
];
unsafe fn one_wait(wait: Wait, happens: usize) -> String {
    let ask = Ask::new(wait, MINUTE);
    let child = ask.child(|| match happens {
        2 => handle(libc::SIGCONT, 0),
        3 => handle(libc::SIGCONT, libc::SA_RESTART),
        4 | 7 => handle(libc::SIGUSR1, 0),
        5 | 8 => handle(libc::SIGUSR1, libc::SA_RESTART),
        _ => {}
    });
    match happens {
        0 | 2 | 3 => child.stops(libc::SIGSTOP),
        1 => child.stops(libc::SIGTSTP),
        4 | 5 => {
            child.stops(libc::SIGSTOP);
            child.gets(libc::SIGUSR1);
            // Only SIGCONT lets it go on.
            let now = (child.lives(child.0), came(libc::SIGUSR1));
            assert_eq!(now, ('T', 0), "it still stands")
        }
        _ => {}
    }
    if happens >= 7 {
        child.gets(libc::SIGUSR1);
        while came(libc::SIGUSR1) == 0 {
            child.lives(child.0);
            std::thread::yield_now();
        }
    } else if happens == 6 {
        child.gets(libc::SIGCONT);
        // Nobody can wait for it: it hasn't gone on.
        let mut status = 0;
        let options = libc::WCONTINUED | libc::WNOHANG;
        assert_eq!(must(libc::waitpid(child.0, &mut status, options)), 0);
    } else {
        child.goes_on();
    }
    let waits = child.sleeps();
    let mut said = if waits { "waits on" } else { "comes back" }.to_owned();
    if waits && !ask.is_a_sleep() {
        ask.wake(&child);
        said += ", and then gives ";
    } else if !waits {
        said += " with ";
    }
    if !waits || !ask.is_a_sleep() {
        said += &in_words(child.answer());
    }
    let handled = came(libc::SIGCONT) + came(libc::SIGUSR1);
    if handled != 0 {
        write!(said, "; handlers ran: {handled}").expect("a string takes all");
    }
    said
}

/// How long the waits last whose time is asked about: two seconds. If the machine was too slow to tell, twice as long, and then once more.
///
/// A process that has no CPU comes back late, whatever the kernel did with its time. So a late one says only "at least so long". What is said
/// here is what the clock proves, however slow the machine is, and otherwise nothing (#5768).
unsafe fn asks(question: impl Fn(i64) -> Option<String>) -> String {
    let times = [2, 4, 8];
    times
        .iter()
        .find_map(|seconds| {
            // The child before this one still has its own.
            new_shared();
            question(seconds * SECOND)
        })
        .unwrap_or_else(|| "no answer, however long it lasts".into())
}
/// Does the time of this one stand still in a stop? arm64 has no `poll`, and the C library asks with `ppoll` then.
fn stands_still(wait: Wait) -> bool {
    [Ppoll, Select, Pselect].contains(&wait) || wait == Poll && cfg!(target_arch = "aarch64")
}
/// The stop lasts until the time of the wait is over. If that stands still, the stop comes late, as on a slow machine: less than half is left.
unsafe fn longer_than_the_wait(wait: Wait, time: i64) -> Option<String> {
    let ask = Ask::new(wait, time);
    let child = ask.child_if_it_waits(|| {})?;
    let began = shared().began.load(SeqCst);
    if stands_still(wait) {
        sleep_until(began + time * 3 / 5);
    }
    child.stops(libc::SIGSTOP);
    let stopped = now(libc::CLOCK_MONOTONIC);
    sleep_until(began + time + SECOND / 4);
    // If its time has stood still, at least this much is left. It can't be over before that by itself.
    let over = now(libc::CLOCK_MONOTONIC) + time - (stopped - began);
    child.goes_on();
    // One whose time is up may sleep for a moment on its way out, and not for so long.
    let sleeps_on = child.sleeps() && {
        sleep_until(now(libc::CLOCK_MONOTONIC) + HOLD);
        child.sleeps()
    };
    if !sleeps_on {
        let answer = in_words(child.answer());
        let ended = shared().more[0].load(SeqCst);
        // If it was over before the stop, that says nothing.
        let proves = (stopped..over).contains(&ended);
        return proves.then(|| format!("the time is up at once: {answer}"));
    }
    if !ask.is_a_sleep() {
        ask.wake(&child);
        if now(libc::CLOCK_MONOTONIC) >= over {
            return None;
        }
    }
    Some(format!("some time is left: {}", in_words(child.answer())))
}
/// The stop ends before the wait does. It begins in the middle, or what is left would be as long as the whole time.
unsafe fn shorter_than_the_wait(wait: Wait, time: i64) -> Option<String> {
    let child = Ask::new(wait, time).child_if_it_waits(|| {})?;
    let began = shared().began.load(SeqCst);
    sleep_until(began + time / 2);
    child.stops(libc::SIGSTOP);
    let stopped = now(libc::CLOCK_MONOTONIC);
    sleep_until(began + time * 3 / 4);
    let goes_on = now(libc::CLOCK_MONOTONIC);
    child.goes_on();
    let answer = in_words(child.answer());
    let ended = shared().more[0].load(SeqCst);
    if ended < stopped || ended >= goes_on + time {
        // It was over before the stop, or it came back so late that it may have waited for the whole time anew.
        return None;
    }
    // Each wait goes by its own clock. The wall clock may be corrected meanwhile, and then the two don't agree on how long it was: #5744.
    let too_early = if [FutexUntilWall, ClockNanosleepUntilWall].contains(&wait) {
        let [asked, came] = &shared().wall;
        came.load(SeqCst) < asked.load(SeqCst)
    } else if stands_still(wait) {
        ended < goes_on + time - (stopped - began)
    } else {
        ended < began + time
    };
    Some(format!("{answer}, too early: {too_early}, not anew"))
}
fn rest() -> i64 {
    let [seconds, ns] = &shared().rest;
    seconds.load(SeqCst) * SECOND + ns.load(SeqCst)
}
const HOLD: i64 = SECOND / 5;
/// Whether what is left was counted before the stop, and not when it was over: then it's more by all of the stop.
fn without_the_stop(began: i64, goes_on: i64) -> bool {
    rest() > MINUTE - (goes_on - began) + HOLD / 2
}
/// What a sleep says is left of it, after one stop and after another. It goes on, and yet it has written it.
unsafe fn what_is_left(wait: Wait) -> String {
    shared().rest[0].store(-1, SeqCst);
    let child = Ask::new(wait, MINUTE).child(|| {});
    let began = shared().began.load(SeqCst);
    let mut said = Vec::new();
    let mut before = None;
    for stop in ["first", "second"] {
        child.stops(libc::SIGSTOP);
        let stopped = now(libc::CLOCK_MONOTONIC);
        sleep_until(stopped + HOLD);
        let goes_on = now(libc::CLOCK_MONOTONIC);
        child.goes_on();
        assert!(child.sleeps(), "it came back");
        if shared().rest[0].load(SeqCst) == -1 {
            said.push(format!("after the {stop} stop nothing is written"))
        } else if let Some(before) = before {
            let less = before - rest() >= HOLD;
            said.push(format!(
                "after the {stop} the time of the first is gone: {less}"
            ))
        } else {
            // A sleep may last a bit longer than it was asked to.
            let sane = rest() <= MINUTE + SECOND / 1000;
            let of_the_stop = without_the_stop(began, goes_on);
            before = Some(rest());
            said.push(format!(
                "after the {stop} stop no more than before: {sane}, and the stop itself doesn't count: {of_the_stop}"
            ))
        }
    }
    said.join("; ")
}
/// The same, but a signal with a handler ends the sleep.
unsafe fn what_is_left_at_the_end(wait: Wait, stops: usize) -> String {
    shared().rest[0].store(-1, SeqCst);
    let child = Ask::new(wait, MINUTE).child(|| handle(libc::SIGUSR1, libc::SA_RESTART));
    let began = shared().began.load(SeqCst);
    let mut goes_on = began;
    for stop in 1..=stops {
        child.stops(libc::SIGSTOP);
        sleep_until(now(libc::CLOCK_MONOTONIC) + HOLD);
        if stop == stops {
            child.gets(libc::SIGUSR1);
        }
        goes_on = now(libc::CLOCK_MONOTONIC);
        child.goes_on();
        assert_eq!(child.sleeps(), stop < stops);
    }
    let answer = in_words(child.answer());
    if shared().rest[0].load(SeqCst) == -1 {
        return format!("{answer}, and nothing is written");
    }
    let of_the_stop = without_the_stop(began, goes_on);
    format!("{answer}, and the last stop itself doesn't count: {of_the_stop}")
}
unsafe fn the_rest_goes_nowhere() -> String {
    let ask = Ask {
        rest_nowhere: true,
        ..Ask::new(Nanosleep, MINUTE)
    };
    let child = ask.child(|| {});
    child.stops(libc::SIGSTOP);
    child.goes_on();
    in_words(child.answer())
}

/// A signal comes during the stop, and the mask of the wait blocks it.
unsafe fn a_mask(wait: Wait) -> String {
    let ask = Ask {
        mask: set(&[libc::SIGUSR1]),
        ..Ask::new(wait, MINUTE)
    };
    let child = ask.child(|| handle(libc::SIGUSR1, 0));
    child.stops(libc::SIGSTOP);
    child.gets(libc::SIGUSR1);
    child.goes_on();
    let waits = child.sleeps();
    let early = came(libc::SIGUSR1);
    if waits {
        ask.wake(&child);
    }
    let answer = in_words(child.answer());
    let mask = shared().more[1].load(SeqCst);
    format!(
        "waits on: {waits}, handled by then: {early}, gives {answer}, handled at the end: {}, the last was {}, the mask is {mask}",
        came(libc::SIGUSR1),
        shared().last.load(SeqCst),
    )
}
/// The process blocks a signal, and the mask of `sigsuspend` doesn't.
unsafe fn a_mask_lets_it_in() -> String {
    let child = Ask::new(Sigsuspend, 0).child(|| {
        handle(libc::SIGUSR1, 0);
        block_only(&[libc::SIGUSR1]);
    });
    child.stops(libc::SIGSTOP);
    child.gets(libc::SIGUSR1);
    child.goes_on();
    let answer = in_words(child.answer());
    let again = shared().more[1].load(SeqCst) as u64 == set(&[libc::SIGUSR1]);
    format!(
        "gives {answer}, handled: {}, blocked again: {again}",
        came(libc::SIGUSR1)
    )
}

/// More than a pipe holds. The writer sleeps with a part of it written.
unsafe fn a_long_write() -> String {
    let ask = Ask::new(Read, 0);
    let room = room(ask.ends);
    let bytes: Vec<u8> = (0..room + 4096).map(|n| (n * 37 % 251) as u8).collect();
    let pid = must(libc::fork());
    if pid == 0 {
        shared().ready.store(1, SeqCst);
        let answer = libc::write(ask.ends[1], bytes.as_ptr().cast(), bytes.len()) as i64;
        shared().back.store(1, SeqCst);
        shared().answer.store(answer, SeqCst);
        shared().over.store(1, SeqCst);
        stay()
    }
    let child = Child(pid);
    while shared().ready.load(SeqCst) == 0 {
        child.lives(pid);
    }
    assert!(child.sleeps(), "it all went in");
    child.stops(libc::SIGSTOP);
    child.goes_on();
    let waits = child.sleeps();
    let mut there = 0;
    must(libc::ioctl(ask.ends[0], libc::FIONREAD, &mut there));
    let mut read = vec![0; bytes.len()];
    let len = must(libc::read(
        ask.ends[0],
        read.as_mut_ptr().cast(),
        read.len(),
    )) as usize;
    let gives = child.answer();
    format!(
        "waits on: {waits}, gives as much as went in: {}, that is all the room: {}, as written: {}",
        gives == there.into(),
        there as usize == room,
        read[..len] == bytes[..len]
    )
}

/// A process with three threads, and each waits for something else.
unsafe fn three_threads() -> String {
    let ask = Ask::new(Read, 0);
    let threads = &shared().more;
    let pid = must(libc::fork());
    if pid == 0 {
        let futex = std::thread::spawn(|| {
            shared().more[0].store(must(libc::syscall(libc::SYS_gettid)), SeqCst);
            let word = &shared().word;
            must(libc::syscall(libc::SYS_futex, word, libc::FUTEX_WAIT, 0, 0))
        });
        std::thread::spawn(|| {
            shared().more[1].store(must(libc::syscall(libc::SYS_gettid)), SeqCst);
            libc::syscall(libc::SYS_nanosleep, &time(MINUTE), 0);
            // Nobody ends this sleep.
            libc::_exit(3)
        });
        let mut byte = 0u8;
        let read = libc::read(ask.ends[0], (&raw mut byte).cast(), 1);
        libc::_exit((read == 1 && futex.join().is_ok_and(|answer| answer == 0)).into())
    }
    let child = Child(pid);
    let all = || threads.iter().map(|thread| thread.load(SeqCst) as i32);
    while all().any(|thread| thread == 0) {
        child.lives(pid);
    }
    let everybody = |state: char| {
        all()
            .chain([pid])
            .all(|thread| child.lives(thread) == state)
    };
    while !everybody('S') {
        std::thread::yield_now();
    }
    child.stops(libc::SIGSTOP);
    let stopped = everybody('T');
    let mut status = 0;
    let options = libc::WUNTRACED | libc::WCONTINUED | libc::WNOHANG;
    let more = must(libc::waitpid(pid, &mut status, options));
    child.goes_on();
    while !everybody('S') {
        std::thread::yield_now();
    }
    let still_more = must(libc::waitpid(pid, &mut status, options));
    wake_one(|| _ = child.lives(pid));
    ask.wake(&child);
    let status = child.heard(0);
    format!(
        "all three stop: {stopped}, one stop is told: {}, one continue: {}, all wait on, and the first two get what they wait for: {}",
        more == 0,
        still_more == 0,
        libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 1
    )
}

/// What SIGCHLD tells the parent of a stop, of a continue and of the end. The parent blocks it, and takes what is pending.
unsafe fn the_parent_hears(flags: i32) -> String {
    handle(libc::SIGCHLD, flags);
    block_only(&[libc::SIGCHLD]);
    let child = Ask::new(Read, 0).child(|| {});
    let hears = |most: i64| {
        let (sigchld, most) = (set(&[libc::SIGCHLD]), time(most));
        let mut info: libc::siginfo_t = core::mem::zeroed();
        let call = libc::SYS_rt_sigtimedwait;
        let heard = libc::syscall(call, &sigchld, &mut info, &most, SET);
        match info.si_code {
            _ if heard == -1 && errno() == libc::EAGAIN => "nothing",
            libc::CLD_STOPPED => "CLD_STOPPED",
            libc::CLD_CONTINUED => "CLD_CONTINUED",
            libc::CLD_KILLED => "CLD_KILLED",
            _ => "something else",
        }
    };
    // waitpid(2) can know it a moment before the signal comes.
    let most = if flags == 0 { MINUTE } else { 0 };
    child.stops(libc::SIGSTOP);
    let stop = hears(most);
    child.goes_on();
    // Whoever sleeps again has told its parent before.
    assert!(child.sleeps(), "it came back");
    let goes_on = hears(most);
    child.gets(libc::SIGKILL);
    let end = hears(MINUTE);
    format!("a stop: {stop}, a continue: {goes_on}, the end: {end}")
}

const MASKED: &str = "a stop, and meanwhile a signal that its mask blocks";

type Line = (String, Box<dyn Fn() -> String>);
fn line(what: String, answer: impl Fn() -> String + 'static) -> Line {
    (what, Box::new(answer))
}
fn waits() -> Vec<Line> {
    let mut lines = Vec::new();
    for (wait, name) in ALL {
        for (happens, what) in HAPPENS.iter().enumerate() {
            let what = format!("{name}: {what}");
            lines.push(line(what, move || unsafe { one_wait(wait, happens) }));
        }
    }
    for (wait, name) in ALL {
        if wait == EpollPwait {
            let what = format!("{name}: {MASKED}");
            lines.push(line(what, move || unsafe { a_mask(wait) }));
        }
    }
    let what = "sigsuspend: a stop, and meanwhile a signal that only the process blocks";
    lines.push(line(what.into(), || unsafe { a_mask_lets_it_in() }));
    let what = "a write of more than the pipe holds: a stop";
    lines.push(line(what.into(), || unsafe { a_long_write() }));
    let what = "read, futex and nanosleep in three threads: a stop";
    lines.push(line(what.into(), || unsafe { three_threads() }));
    lines.push(line("SIGCHLD".into(), || unsafe { the_parent_hears(0) }));
    lines.push(line("SIGCHLD with SA_NOCLDSTOP".into(), || unsafe {
        the_parent_hears(libc::SA_NOCLDSTOP)
    }));
    lines
}
/// What only shows because Linux leaves the call at a stop, and then begins it again with what is left.
fn edges() -> Vec<Line> {
    let mut lines = Vec::new();
    for (wait, name) in ALL {
        if [Ppoll, Pselect, Sigsuspend].contains(&wait) {
            let what = format!("{name}: {MASKED}");
            lines.push(line(what, move || unsafe { a_mask(wait) }));
        }
        if [Nanosleep, ClockNanosleep].contains(&wait) {
            let what = format!("{name}: what is left");
            lines.push(line(what, move || unsafe { what_is_left(wait) }));
        }
    }
    let what = "nanosleep, what is left goes nowhere: a stop";
    lines.push(line(what.into(), || unsafe { the_rest_goes_nowhere() }));
    lines
}
fn clocks() -> Vec<Line> {
    let mut lines = Vec::new();
    for (wait, name) in ALL {
        let has_a_time = ![Read, Write, Futex, Pause, Sigsuspend, Wait4, Waitid].contains(&wait);
        // These two don't survive a stop at all.
        if !has_a_time || [EpollWait, EpollPwait, Sigtimedwait].contains(&wait) {
            continue;
        }
        let what = format!("{name}: two seconds, and a longer stop");
        lines.push(line(what, move || unsafe {
            asks(|time| longer_than_the_wait(wait, time))
        }));
        let what = format!("{name}: two seconds, and a shorter stop");
        lines.push(line(what, move || unsafe {
            asks(|time| shorter_than_the_wait(wait, time))
        }));
        if name.contains("sleep") {
            if ![Nanosleep, ClockNanosleep].contains(&wait) {
                let what = format!("{name}: what is left");
                lines.push(line(what, move || unsafe { what_is_left(wait) }));
            }
            for stops in [1, 2] {
                let what = format!("{name}: what is left, and stop {stops} brings a signal");
                lines.push(line(what, move || unsafe {
                    what_is_left_at_the_end(wait, stops)
                }));
            }
        }
    }
    lines
}

/// So many lines at a time.
const SIDE_BY_SIDE: usize = 16;

fn main() {
    let lines = match std::env::args().nth(1).as_deref() {
        Some("waits") => waits(),
        Some("clocks") => clocks(),
        Some("edges") => edges(),
        other => panic!("waits, clocks or edges, and not {other:?}"),
    };
    unsafe {
        for some in lines.chunks(SIDE_BY_SIDE) {
            let run = some.iter().map(|(_, answer)| {
                let mut ends = [0; 2];
                must(libc::pipe2(ends.as_mut_ptr(), libc::O_NONBLOCK));
                let pid = must(libc::fork());
                if pid == 0 {
                    new_shared();
                    let said = answer();
                    let len = said.len() as isize;
                    assert_eq!(libc::write(ends[1], said.as_ptr().cast(), said.len()), len);
                    libc::_exit(0)
                }
                (pid, ends)
            });
            let run: Vec<_> = run.collect();
            for ((what, _), (pid, ends)) in some.iter().zip(run) {
                let status = Child(pid).heard(0);
                assert_eq!(status, 0, "{what}");
                let mut said = [0u8; 1000];
                let len = must(libc::read(ends[0], said.as_mut_ptr().cast(), said.len()));
                println!("{what}: {}", String::from_utf8_lossy(&said[..len as usize]));
                must(libc::close(ends[0]));
                must(libc::close(ends[1]));
            }
        }
    }
}
