//! Linux programs on the fake CPU, where a test says who comes first, and when the memory runs out.
use carrick_arch::{Arch, CpuId, KernelStack, Pages, Ticks, UserVa};
use carrick_elf::SegmentFlags;
use carrick_guest_linux::Linux;
use carrick_kernel::{
    AllIdle, Cx, Exiting, Finding, Kinds, Launch, Named, Personality, Real, Roles, ThreadRole,
    Trouble, drain_here, run,
};
use carrick_ladder::{
    alone::alone,
    fake_cpu::{Asked, FakeCpu, Host, Step, stops_at, total},
    hoard::{ENOUGH, Free, Hoard, SIZES},
    hosted::{
        DONE, Dice, EXITED, File, HERE, HOUR, KILLED, LEAVE, LinuxLaunch, PAGE, Part, ROOM,
        SLEEPER, Sleeper, Slow, THERE, boot_linux, boot_with, boot_without_pockets, code, kill,
        launch, launch_as, launch_linux, linux_file, linux_files, linux_first, linux_program,
        only_one_is_at, refused, stop, with_a_far_third, with_a_fifth, with_a_fourth, with_a_third,
        with_far_args,
    },
    toy::{TOY, Toy, ToyRegs, load_code},
};
use carrick_linux_abi::{
    Access, Answer, ByteCount, CloseOnExec, Errno, Fd, Features, First, FromAnyArg, LINUX,
    MoreRights, MountList, NewCode, OpenFlag, OpenFlags, Pid, Resource, RootIs, Seconds, Signal,
    Umask, X86_64,
};
use carrick_mem::{Bytes, PocketSize, Pool, Pooled, Ref, Sys, Walk, as_dyn};
use carrick_sync::{Alerts, At, Drain, Top};
use carrick_wire::{
    BootRecord, Count, Cursor, End, HostError, How, News, PersonalityName, Request, StartError,
    WallTime, bytes_of,
};
#[cfg(carrick_planted)]
use carrick_wire::{Doing, Spots, Stumble, Turns};
#[path = "fake_linux/alarms.rs"]
mod alarms;
#[path = "fake_linux/clocks.rs"]
mod clocks;
#[path = "fake_linux/clone3.rs"]
mod clone3;
#[path = "fake_linux/cuts.rs"]
mod cuts;
#[path = "fake_linux/debts.rs"]
mod debts;
#[path = "fake_linux/ends.rs"]
mod ends;
#[path = "fake_linux/epolls.rs"]
mod epolls;
#[path = "fake_linux/eventfds.rs"]
mod eventfds;
#[path = "fake_linux/execs.rs"]
mod execs;
#[path = "fake_linux/futexes.rs"]
mod futexes;
#[path = "fake_linux/handlers.rs"]
mod handlers;
#[path = "fake_linux/holds.rs"]
mod holds;
#[path = "fake_linux/in_line.rs"]
mod in_line;
#[path = "fake_linux/meetings.rs"]
mod meetings;
#[path = "fake_linux/pidfds.rs"]
mod pidfds;
#[path = "fake_linux/poll_lists.rs"]
mod poll_lists;
#[path = "fake_linux/polls.rs"]
mod polls;
#[path = "fake_linux/rights.rs"]
mod rights;
#[path = "fake_linux/robust.rs"]
mod robust;
#[path = "fake_linux/selects.rs"]
mod selects;
#[path = "fake_linux/shared.rs"]
mod shared;
#[path = "fake_linux/signal_waits.rs"]
mod signal_waits;
#[path = "fake_linux/signalfds.rs"]
mod signalfds;
#[path = "fake_linux/sleeping.rs"]
mod sleeping;
#[path = "fake_linux/tgkills.rs"]
mod tgkills;
#[path = "fake_linux/threads.rs"]
mod threads;
#[path = "fake_linux/timerfds.rs"]
mod timerfds;
#[path = "fake_linux/turns.rs"]
mod turns;
#[path = "fake_linux/uses.rs"]
mod uses;
#[path = "fake_linux/vfork.rs"]
mod vfork;
#[path = "fake_linux/work.rs"]
mod work;

#[cfg(carrick_planted)]
use std::collections::BTreeSet;
use std::{
    hint::spin_loop,
    mem,
    ops::Range,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::{Duration, Instant},
};
#[cfg(target_os = "linux")]
use std::{
    io::{Read as _, Write as _},
    os::fd::AsRawFd as _,
};

/// A program whose calls take all the memory that is free but for so many frames, and give it back. It's launched as the toy.
struct Thief<S: Sys> {
    toy: Toy<S>,
    threads: Pool<Thread<S>>,
    has: Has<S>,
}
/// What the thief has taken. It stays there when the program ends, and the next one can give it back.
type Has<S> = Arc<Mutex<Option<Hoard<S>>>>;
struct Thread<S: Sys>(Has<S>);
/// Its second argument is a count of bytes: no piece of the heap for so many stays. 0 is for nobody.
const TAKE: u64 = 1;
const GIVE: u64 = 2;
/// Takes it, and ends.
const TAKE_AWAY: u64 = 3;
/// It leaves this many frames and no piece of this size. Then it drops one, and stops at [`HAS_DROPPED`] before that has come back.
const DROP_ONE: u64 = 4;
const HAS_DROPPED: u64 = Host::A_TESTS_OWN;
const RAM: u64 = 64 << 20;

/// Which piece of the heap holds so many bytes, counted from those of 64.
fn size_of_piece(len: usize) -> usize {
    (len.next_power_of_two().max(64) / 64).ilog2() as usize
}

impl<S: Sys> Pooled for Thread<S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl<S: Sys> Named for Thief<S> {
    const NAME: PersonalityName = TOY;
}
impl<S: Sys> Personality<S> for Thief<S>
where
    <S::A as Arch>::Regs: ToyRegs,
{
    fn admit(
        &'static self,
        at: &mut At<'_, Top>,
        what: &Launch<S>,
    ) -> Result<Roles<S>, StartError> {
        let process = self.toy.admit(at, what)?.process;
        let thread = Ref::new(at, &self.threads, Thread(self.has.clone()))?;
        let thread = as_dyn!(thread, dyn ThreadRole<S>);
        Ok(Roles { process, thread })
    }
    fn audit(&self, _: &mut AllIdle<'_, S>) -> Result<(), Finding> {
        Ok(())
    }
}
impl<S: Sys> ThreadRole<S> for Thread<S>
where
    <S::A as Arch>::Regs: ToyRegs,
{
    fn load(&self, cx: &mut Cx<'_, S>, payload: &Bytes<S>) -> Result<(), StartError> {
        load_code(cx, payload)
    }
    fn syscall(&self, cx: &mut Cx<'_, S>, _: u16) {
        let end = |cx: &mut Cx<'_, S>| {
            let (how, code) = (How::Exited, 0);
            cx.end_process(End { how, code })
        };
        let mut hoard = self.0.lock().expect("a panic ends the process");
        match cx.regs().call() {
            [call @ (TAKE | TAKE_AWAY), frames, none_of] => {
                let mut all = Hoard::new(&mut cx.at, RAM);
                // Side by side, because a launch wants several at once.
                let short = (none_of > 0).then(|| (size_of_piece(none_of as usize), 0));
                all.leave(&mut cx.at, Free::SideBySide(frames as usize), None, short);
                *hoard = Some(all);
                if call == TAKE_AWAY {
                    end(cx)
                }
            }
            [DROP_ONE, frames, size] => {
                let size = size as usize;
                let piece = Bytes::<S>::new(&mut cx.at, &[0; PAGE][..64 << size]);
                let mut all = Hoard::new(&mut cx.at, RAM);
                all.leave(
                    &mut cx.at,
                    Free::SideBySide(frames as usize),
                    None,
                    Some((size, 0)),
                );
                *hoard = Some(all);
                drop(piece.expect("room"));
                stops_at(HAS_DROPPED)
            }
            [GIVE, ..] => {
                let all = hoard.take().expect("it has taken it");
                all.give_back(&mut cx.at);
                end(cx)
            }
            call => unreachable!("{call:?}"),
        }
    }
    fn trouble(&self, _: &mut Cx<'_, S>, trouble: Trouble) {
        unreachable!("{trouble:?}")
    }
    fn attention(&self, _: &mut Cx<'_, S>, _: Alerts) {
        unreachable!("nobody posts any")
    }
    fn ending(&self, _: &mut Exiting<'_, S>) {}
}

/// Where a Linux program has its code, a page of its own, and another one so far away that no page table has both.
const AT: u64 = 0x40_0000;
const OWN: u64 = AT + PAGE as u64;
const FAR: u64 = 0x8000_0000;
/// The largest pipe. The far one has this and a page more.
const MOST: usize = 1 << 20;
/// Where the test holds a child, first at one and then at the other. The file has nothing for that page, so the loader
/// never comes there.
const FIRST: u64 = OWN + PAGE as u64 / 2;
const SECOND: u64 = FIRST + 8;

/// It begins at this step.
fn program(steps: &[Step], begins: u64) -> LinuxLaunch {
    program_with(&[7; PAGE], steps, begins)
}
/// With these bytes at the far place.
fn program_with(far: &[u8], steps: &[Step], begins: u64) -> LinuxLaunch {
    let file = file(far, steps, begins);
    linux_files(Features::default(), &[File::unnamed(&file)])
}
/// The same as a file.
fn file(far: &[u8], steps: &[Step], begins: u64) -> Vec<u8> {
    let code = code(steps);
    let part = |at, may, bytes| {
        let len = PAGE;
        Part {
            at,
            may,
            bytes,
            len,
        }
    };
    let own = [
        part(AT, SegmentFlags::EXECUTE, &code[..]),
        part(OWN, SegmentFlags::WRITE, &[]),
        Part {
            len: MOST + PAGE,
            ..part(FAR, SegmentFlags::WRITE, far)
        },
    ];
    linux_file(&own, AT + begins * Step::LEN)
}
const READ: u64 = 0;
const WRITE: u64 = 1;
const CLOSE: u64 = 3;
const MMAP: u64 = 9;
const OPENAT: u64 = 257;
/// `AT_FDCWD`, as half a register.
const FROM_HERE: u32 = -100_i32 as u32;
const SHARED: u32 = 1;
const PRIVATE: u32 = 2;
const FIXED: u32 = 0x10;
const ANONYMOUS: u32 = 0x20;
const MPROTECT: u64 = 10;
const MADVISE: u64 = 28;
const MINCORE: u64 = 27;
const MUNMAP: u64 = 11;
const MREMAP: u64 = 25;
const BRK: u64 = 12;
const RT_SIGACTION: u64 = 13;
const RT_SIGPROCMASK: u64 = 14;
const RT_SIGRETURN: u64 = 15;
const SA_RESTORER: u64 = 0x0400_0000;
const SA_ONSTACK: u64 = 0x0800_0000;
const SA_RESTART: u64 = 0x1000_0000;
const HANDLED: u64 = OWN + 0x500;
const READV: u64 = 19;
const WRITEV: u64 = 20;
const PIPE: u64 = 22;
const SCHED_YIELD: u64 = 24;
const RT_SIGPENDING: u64 = 127;
const DUP: u64 = 32;
const GETPID: u64 = 39;
const CLONE: u64 = 56;
const VFORK: [u64; 3] = [58, 0, 0];
/// The child is in its parent's memory.
const CLONE_VM: u64 = 0x100;
const EXECVE: u64 = 59;
const WAIT4: u64 = 61;
const GETRANDOM: u64 = 318;
const KILL: u64 = 62;
const FCNTL: u64 = 72;
const UMASK: u64 = 95;
const SETPGID: u64 = 109;
const GETPPID: u64 = 110;
const SIGALTSTACK: u64 = 131;
const EXIT_GROUP: u64 = 231;
const PPOLL: u64 = 271;
const SET_ROBUST_LIST: u64 = 273;
const GET_ROBUST_LIST: u64 = 274;
const DUP3: u64 = 292;
const PIPE2: u64 = 293;
const PRLIMIT64: u64 = 302;
const PRCTL: u64 = 157;
const CLOSE_RANGE: u64 = 436;
const SIGCHLD: u64 = 17;
const WAITID: u64 = 247;
const SCHED_SETAFFINITY: u64 = 203;
const SCHED_GETAFFINITY: u64 = 204;
const SYSINFO: u64 = 99;
const SETUID: u64 = 105;
const SETGID: u64 = 106;
const CLOCK_GETTIME: u64 = 228;
const CLOCK_GETRES: u64 = 229;
const GETTIMEOFDAY: u64 = 96;
const TIME: u64 = 201;
/// The first two may write a core file, so they count when a thread takes them.
const SIGQUIT: u64 = 3;
const SIGKILL: u64 = 9;
const SIGTERM: u64 = 15;

/// A child writes from a page that it has with its parent, and there is no memory for its page tables. That is nobody's
/// mistake, so it can't be EFAULT: the child is killed, and its parent hears of it.
///
/// Any program can come to this at the first touch of a page. A child can even at a page that has its bytes, because its page
/// tables are still empty.
#[test]
fn no_memory_for_a_childs_write() {
    alone("no_memory_for_a_childs_write", || {
        a_child_without_memory([WRITE, with_a_third(1, 8), FAR])
    })
}
/// The same for a record that a call takes from there: the time that `ppoll` would wait.
#[test]
fn no_memory_for_a_childs_record() {
    alone("no_memory_for_a_childs_record", || {
        let time = u32::try_from(FAR).expect("half a register");
        a_child_without_memory([PPOLL, with_a_third(0, time), 0])
    })
}
/// The same for the path of a program that it wants to become. The new program isn't there yet, so this isn't ENOMEM either:
/// only the old one could hear that, and it's the old one's page that has no memory.
#[test]
fn no_memory_for_a_childs_exec() {
    alone("no_memory_for_a_childs_exec", || {
        a_child_without_memory([EXECVE, FAR, 0])
    })
}
/// So many CPUs with Linux, and the thief as the toy.
///
/// The places where these tests stop a program are in its code, and a CPU that is stopped there hears nothing. So no CPU keeps any memory.
fn with_a_thief(cpus: u32) -> Host {
    boot_without_pockets(cpus, RAM, |record, cpu| {
        run::<FakeCpu>(record, cpu, |kinds, at| {
            type S = Real<FakeCpu>;
            let (toy, threads) = (Toy::new(|| ()), Pool::new::<S>());
            let has = Has::default();
            kinds.add(at, Thief { toy, threads, has })?;
            kinds.link::<Linux<_>>(at)
        })
    })
}
/// It takes all the memory between [`HERE`] and [`THERE`], and gives it back after that.
///
/// A CPU that is held takes no answer from the host. If the thief's has sent the report that the thief has loaded, nobody hears of
/// any other job until it goes on: there is one slot for all reports. So it stops at the first place, and takes the answer after that.
const THIEF: [Step; 4] = [
    Step::Load(HERE),
    Step::Call([TAKE, 0, 0]),
    Step::Load(THERE),
    Step::Call([GIVE, 0, 0]),
];
/// The program is held at [`FIRST`]. While it goes on to the `last` place, a thief takes all the memory. The thief is held at [`THERE`] then,
/// and gives it back after that.
fn a_thief_comes(host: &mut Host, slow: &mut Slow, last: u64) {
    launch(host, 2, [0; 3], &code(&THIEF));
    // Only one CPU hears of that. If it's the other one, the thief is there after this.
    slow.serve(host, |_, _| ());
    // If it's the program's, it hears of it now, and before the program's next step.
    host.let_go(FIRST);
    slow.serve(host, |_, _| ());
    are_held(host, &[HERE, last]);
    host.let_go(HERE);
    slow.serve(host, |_, _| ());
    // All the memory is gone, and it goes on.
    are_held(host, &[THERE, last])
}
/// Somebody is at each of these places, and nobody anywhere else.
#[track_caller]
fn are_held(host: &Host, places: &[u64]) {
    let mut held: Vec<_> = host.held().into_iter().map(|(_, at)| at).collect();
    let mut places = places.to_vec();
    held.sort();
    places.sort();
    assert_eq!(held, places, "who is held, and where")
}
/// It makes this call, which needs something that is on the far page.
fn a_child_without_memory(call: [u64; 3]) {
    let mut all = Family::new();
    // The page with both places is a new one, and takes memory. The child has to have that before the thief comes, or it would be killed
    // there, and never make its call. If it lives on, it ends with 3.
    let child = all.here();
    all.0.push(Step::Load(OWN));
    all.has_the_most();
    all.comes_to(FIRST);
    all.comes_to(SECOND);
    all.0.push(Step::Call(call));
    all.0.push(Step::Call([EXIT_GROUP, 3, 0]));
    let begins = all.here();
    all.forks(child, 2);
    all.waits_for_one_that(2, SIGKILL);
    all.ends();
    // The child has its page at the first place.
    without_memory_from(SECOND, &program(&all.0, begins.0))
}
/// One of the processes of this program [has the most](Family::has_the_most), and comes to [`FIRST`]. Once it or another one is at the `last` place, all the memory is gone, and
/// only then does it go on. The first process has to end well.
fn without_memory_from(last: u64, program: &LinuxLaunch) {
    let (mut host, mut slow) = (with_a_thief(2), Slow::new(PAGE));
    host.stop_the_clock();
    [FIRST, last, HERE, THERE]
        .into_iter()
        .for_each(|at| host.hold(at));
    launch_linux(&mut host, 1, [0, 1, 0], program);
    slow.serve(&mut host, |_, _| ());
    only_one_is_at(&host, FIRST);

    a_thief_comes(&mut host, &mut slow, last);
    host.let_go(last);
    slow.serve(&mut host, |_, _| ());
    assert!(
        slow.news.contains(&(1, EXITED)),
        "a child without memory is killed, and the first one hears so: {:?}",
        slow.news
    );
    host.let_go(THERE);
    slow.serve(&mut host, |_, _| ());
    assert!(slow.news.contains(&(2, EXITED)));
    stop(host)
}

/// A program with children, each of which has code of its own. If something isn't as the program wants it, it ends with 3.
///
/// Everybody's code lies before that of whoever makes them. So a child, to which `clone` answers 0, goes back to its own,
/// and its parent goes on with the child's number.
struct Family(Vec<Step>);
/// Where a child's code begins, as a number of steps.
#[derive(Clone, Copy)]
struct Begin(u64);
const WRONG: Begin = Begin(0);
/// Where [`Family::polls`] has its question, and a time that is over at once.
const LIST: u64 = OWN + 0x300;
const AT_ONCE: u64 = OWN + 0x400;
/// The flags of poll(2), those for normal data included.
const IN: u64 = 0x41;
const OUT: u64 = 0x104;
const ERR: u64 = 0x8;
const HUP: u64 = 0x10;
/// `wait4` for any child, as its first argument.
const ANY: u32 = u32::MAX;
/// Where whoever has the most memory has it, and how much. All else of a program here is less than half of that.
const LARGEST: u32 = 0x7000_0000;
const ITS_PAGES: u32 = 40;
fn touches_the_most() -> impl Iterator<Item = Step> {
    (0..ITS_PAGES).map(|n| Step::Store(u64::from(LARGEST + n * PAGE as u32), 1))
}
impl Family {
    fn new() -> Family {
        Family(vec![Step::Call([EXIT_GROUP, 3, 0])])
    }
    fn here(&self) -> Begin {
        Begin(self.0.len() as u64)
    }
    fn back(&mut self, to: Begin, unless: u32) {
        let (back, n) = (self.here().0 - to.0, unless.into());
        self.0.push(Step::Until { back, n })
    }
    fn forks(&mut self, child: Begin, number: u32) {
        self.0.push(Step::Call([CLONE, SIGCHLD, 0]));
        self.back(child, number)
    }
    /// It lends its memory to this child, and goes on here once the child, which has this number, has let go of the memory.
    fn lends(&mut self, call: [u64; 3], child: Begin, number: u32) {
        self.0.push(Step::Call(call));
        self.back(child, number)
    }
    /// It waits for this one, or for [`ANY`], and has to get that number.
    fn waits(&mut self, whom: u32, number: u32) {
        self.0.push(Step::Call([WAIT4, whom.into(), 0]));
        self.back(WRONG, number)
    }
    /// It makes this call, and has to get that answer.
    fn asks(&mut self, call: [u64; 3], answer: Answer) {
        self.0.push(Step::Call(call));
        let (back, n) = (self.here().0 - WRONG.0, answer.register());
        self.0.push(Step::Until { back, n })
    }
    /// It waits for this child, and that has to have ended well.
    fn waits_for_a_good_one(&mut self, number: u32) {
        self.waits_for_one_that(number, 0)
    }
    /// It waits for this child, and hears this status: wait(2). A signal is in its lowest bits.
    fn waits_for_one_that(&mut self, number: u32, status: u64) {
        self.waits_so(number, 0, status)
    }
    /// It waits for this child to stop, or to end, and hears this status.
    fn waits_for_a_stop(&mut self, number: u32, status: u64) {
        const WUNTRACED: u32 = 2;
        self.waits_so(number, WUNTRACED, status)
    }
    fn waits_so(&mut self, number: u32, how: u32, status: u64) {
        self.0.push(Step::Store(OWN, u64::MAX << 32));
        let call = [WAIT4, with_a_third(number, how), OWN];
        self.0.push(Step::Call(call));
        self.back(WRONG, number);
        self.0.push(Step::Load(OWN));
        let back = self.here().0 - WRONG.0;
        let n = u64::MAX << 32 | status;
        self.0.push(Step::Until { back, n })
    }
    /// Code for a handler that stores `mark` at `at` and returns through `rt_sigreturn`.
    fn handler_marks(&mut self, at: u64, mark: u64) -> Begin {
        let h = self.here();
        self.0.push(Step::Store(at, mark));
        self.0.push(Step::Call([RT_SIGRETURN, 0, 0]));
        h
    }
    /// Installs `handler` for `signal` with `SA_RESTORER | flags` and `mask`.
    fn catches(&mut self, signal: Signal, handler: Begin, flags: u64, mask: u64) {
        let entry = AT + handler.0 * Step::LEN;
        self.puts(&[entry, SA_RESTORER | flags, entry, mask]);
        self.does(action(signal, TAKES, 0));
    }
    /// It makes this call, and has to get this number.
    fn is_told(&mut self, call: u64, number: u32) {
        self.0.push(Step::Call([call, 0, 0]));
        self.back(WRONG, number)
    }
    /// This word has to be there.
    fn finds_at(&mut self, at: u64, word: u64) {
        self.0.push(Step::Load(at));
        let back = self.here().0 - WRONG.0;
        self.0.push(Step::Until { back, n: word })
    }
    /// `ppoll` for one descriptor, which doesn't wait. It is asked for this, and has to find that.
    fn polls(&mut self, fd: u64, asked: u64, found: u64) {
        let half = |at: u64| u32::try_from(at).expect("half a register");
        // A `struct pollfd` is one word: the descriptor, what is asked, and what is found.
        let word = fd | asked << 32;
        self.0.push(Step::Store(LIST, word));
        let ready = u32::from(found != 0);
        let call = [PPOLL, with_a_third(half(LIST), half(AT_ONCE)), 1];
        self.0.push(Step::Call(call));
        self.back(WRONG, ready);
        self.finds_at(LIST, word | found << 48);
    }
    /// Its input gets all these numbers too. They have to be free, and the first ones that are.
    fn fills(&mut self, first: u32, last: u32) {
        let next = self.here();
        self.duplicates(0, first);
        self.back(next, last)
    }
    /// Another number for this one, from `from` up.
    fn duplicates(&mut self, fd: u32, from: u32) {
        const F_DUPFD: u64 = 0;
        self.0
            .push(Step::Call([FCNTL, with_a_third(fd, from), F_DUPFD]))
    }
    /// A pipe, whose two numbers go there and have to be these.
    fn pipes(&mut self, at: u64, flags: u64, [out, into]: [u32; 2]) {
        self.asks([PIPE2, at, flags], ().into());
        self.finds_at(at, with_a_third(out, into))
    }
    /// `F_SETPIPE_SZ`
    fn changes_size(&mut self, fd: u32, size: u32, answer: Answer) {
        self.asks([FCNTL, with_a_third(fd, size), SET_SIZE.into()], answer)
    }
    /// Puts a list for `readv` or `writev` there: where each piece is, and how long.
    fn lists(&mut self, at: u64, pieces: &[(u64, u64)]) {
        for (n, &(piece, len)) in (0..).zip(pieces) {
            self.0.push(Step::Store(at + 16 * n, piece));
            self.0.push(Step::Store(at + 16 * n + 8, len));
        }
    }
    /// It moves so many bytes between the pipe and this place.
    fn moves(&mut self, call: u64, [fd, len]: [u32; 2], at: u64, answer: Answer) {
        self.asks([call, with_a_third(fd, len), at], answer)
    }
    /// New pages at this place, and with these flags beside the usual ones.
    fn maps(&mut self, [at, len]: [u32; 2], may: u32, flags: u32, works: bool) {
        let len = with_a_fourth(len, PRIVATE | FIXED | ANONYMOUS | flags);
        let there = UserVa::new(at.into()).expect("a user address").into();
        let answer = if works { there } else { Errno::ENOMEM.into() };
        self.asks([MMAP, with_a_third(at, may), len], answer)
    }
    /// It has more memory than anybody else from here on. So if there is none left, this one ends.
    fn has_the_most(&mut self) {
        self.maps([LARGEST, ITS_PAGES * PAGE as u32], 3, 0, true);
        self.0.extend(touches_the_most())
    }
    /// It has other rights there from now on.
    fn allows(&mut self, [at, len]: [u32; 2], may: u32, works: bool) {
        let answer = if works {
            ().into()
        } else {
            Errno::ENOMEM.into()
        };
        self.asks([MPROTECT, with_a_third(at, may), len.into()], answer)
    }
    /// madvise(2), for all of it.
    fn advises(&mut self, [at, len]: [u32; 2], advice: u32) {
        self.asks([MADVISE, with_a_third(at, advice), len.into()], ().into())
    }
    /// What is in the first place gets that length, or is in the second one then, however `flags` say it.
    fn moves_it(&mut self, [from, to]: [[u32; 2]; 2], flags: u32, answer: Result<u32, Errno>) {
        let there = |at: u32| UserVa::new(at.into()).expect("a user address");
        let answer = answer.map_or_else(Answer::from, |at| there(at).into());
        let call = with_a_fifth(MREMAP, to[0]);
        let args = [with_a_third(from[0], to[1]), with_a_fourth(from[1], flags)];
        self.asks([call, args[0], args[1]], answer)
    }
    /// It waits, and has nobody to wait for.
    fn waits_for_nobody(&mut self) {
        self.asks([WAIT4, ANY.into(), 0], Errno::ECHILD.into())
    }
    /// A test can hold it there.
    fn comes_to(&mut self, place: u64) {
        self.0.push(Step::Load(place))
    }
    fn ends(&mut self) {
        self.0.push(Step::Call([EXIT_GROUP, 0, 0]))
    }
}
/// Four CPUs with nothing but Linux.
fn linux() -> Host {
    linux_with(4)
}
fn linux_with(cpus: u32) -> Host {
    boot_with(cpus, RAM, |record, cpu| {
        run::<FakeCpu>(record, cpu, Kinds::link::<Linux<_>>)
    })
}
/// A wait takes the children in the order in which they came, or the first process doesn't end well.
fn in_this_order(family: Family, begins: Begin, places: &[u64]) {
    let _uncounted = in_this_order_on(linux(), family, begins, places);
}
/// The same on this machine. Says what was counted as unwritten.
fn in_this_order_on(host: Host, family: Family, begins: Begin, places: &[u64]) -> Gaps {
    let (news, gaps) = goes_through_on(host, family, begins, places);
    let well = news.contains(&(1, EXITED));
    assert!(
        well,
        "a wait takes them in the order in which they came: {news:?}"
    );
    gaps
}
/// This process and its children are the whole container. Lets go of these places one after the other, each time after all
/// that can happen has happened. Says what the host has heard of the first process.
fn goes_through(family: Family, begins: Begin, places: &[u64]) -> Vec<(u32, News)> {
    goes_through_on(linux(), family, begins, places).0
}
/// The same on this machine. Also says what was counted as unwritten.
fn goes_through_on(
    host: Host,
    family: Family,
    begins: Begin,
    places: &[u64],
) -> (Vec<(u32, News)>, Gaps) {
    let mut one = OneByOne::on(host);
    let (last, gaps) = one.goes_through(&family, begins, places);
    // With a program that never ends the machine wouldn't stop. Whoever gets the news says what is wrong.
    if let News::Ended(_) = last {
        stop(one.host)
    }
    (one.slow.news, gaps)
}
/// Two children have ended before their parent waits for any. It gets the one that it made first, though that one ended last:
/// #4694, fact 1, on real Linux.
///
/// With a C library a program can do the same on Linux, but only with a pipe or `WNOWAIT`: without them it can't know that two
/// children have ended before it waits.
#[test]
fn a_wait_takes_whoever_came_first() {
    let mut all = Family::new();
    let ends_late = all.here();
    all.comes_to(FIRST);
    all.ends();
    let ends_early = all.here();
    all.ends();
    let begins = all.here();
    all.forks(ends_late, 2);
    all.forks(ends_early, 3);
    all.comes_to(SECOND);
    all.waits(ANY, 2);
    all.waits(ANY, 3);
    all.waits_for_nobody();
    all.ends();
    alone("a_wait_takes_whoever_came_first", || {
        in_this_order(all, begins, &[FIRST, SECOND])
    })
}
/// The first process gets orphans that were there before its own last child, and have lower numbers. They come after it all the
/// same, and keep their order: #4694, fact 2, on real Linux. There are more of them than change their parent in one hold.
#[test]
fn orphans_come_after_the_others() {
    const THIRD: u64 = SECOND + 8;
    let orphans = 3..23;
    let mut all = Family::new();
    let child = all.here();
    all.ends();
    let parent = all.here();
    orphans.clone().for_each(|n| all.forks(child, n));
    all.comes_to(SECOND);
    all.ends();
    let begins = all.here();
    all.forks(parent, 2);
    all.comes_to(FIRST);
    all.forks(child, orphans.end);
    all.comes_to(THIRD);
    all.waits(2, 2);
    all.waits(ANY, orphans.end);
    orphans.for_each(|n| all.waits(ANY, n));
    all.waits_for_nobody();
    all.ends();
    alone("orphans_come_after_the_others", || {
        in_this_order(all, begins, &[FIRST, SECOND, THIRD])
    })
}
/// The first process sleeps until any child has ended. Then one ends whose own children have ended before, more of them than
/// change their parent in one hold. The first process gets that one first, and its children after it. On real Linux all of them
/// come to it in one step, and it got the parent first in 4,200 rounds of 4,200 (6.12, x86-64).
#[test]
fn a_sleeper_gets_the_parent_before_its_orphans() {
    let orphans = 3..23;
    let mut all = Family::new();
    let child = all.here();
    all.ends();
    let parent = all.here();
    orphans.clone().for_each(|n| all.forks(child, n));
    all.comes_to(FIRST);
    all.ends();
    let begins = all.here();
    all.forks(parent, 2);
    all.waits(ANY, 2);
    orphans.for_each(|n| all.waits(ANY, n));
    all.waits_for_nobody();
    all.ends();
    alone("a_sleeper_gets_the_parent_before_its_orphans", || {
        in_this_order(all, begins, &[FIRST])
    })
}
/// A child gets a copy of its parent's descriptors. Each of the two has its own marks and its own numbers from then on, so what
/// one of them closes stays open in the other. What is open is the same for both: if one of them sets `O_NONBLOCK`, the other
/// finds it. All of that is in fork(2).
#[test]
fn a_child_has_its_own_descriptors() {
    const GET_MARK: u64 = 1;
    const CLOSES_ON_EXEC: u32 = 0o2_000_000;
    const GET_FLAGS: u64 = 3;
    const SET_FLAGS: u64 = 4;
    const NONBLOCK: u32 = 0o4_000;
    let mark = |fd: u32| [FCNTL, fd.into(), GET_MARK];
    let (closes, stays) = (CloseOnExec(true), CloseOnExec(false));
    let new = Fd::new(3).expect("a descriptor");
    let mut all = Family::new();
    let child = all.here();
    all.asks(mark(0), stays.into());
    all.asks(mark(3), closes.into());
    all.asks([CLOSE, 3, 0], ().into());
    all.asks(mark(3), Errno::EBADF.into());
    all.asks([FCNTL, with_a_third(0, NONBLOCK), SET_FLAGS], ().into());
    all.ends();
    let begins = all.here();
    all.asks([DUP3, with_a_third(0, CLOSES_ON_EXEC), 3], new.into());
    all.forks(child, 2);
    all.waits_for_a_good_one(2);
    all.asks(mark(3), closes.into());
    let flags = OpenFlags::<X86_64>::new(Access::Read).with(OpenFlag::NONBLOCK);
    let flags = flags.with(OpenFlag::LARGEFILE);
    all.asks([FCNTL, 0, GET_FLAGS], flags.into());
    all.ends();
    alone("a_child_has_its_own_descriptors", || {
        let (mut host, mut slow) = (linux(), Slow::new(PAGE));
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news.last(), Some(&(1, EXITED)), "how the parent ended");
        stop(host)
    })
}
/// A page of its own, for the records that calls take and give, and three places there.
const TAKES: u32 = (OWN + 0x100) as u32;
const GIVES: u32 = (OWN + 0x200) as u32;
/// How long a set of signals is.
const SET: u32 = 8;
const NOFILE: u32 = 7;
const CORE: u32 = 4;
impl Family {
    /// A record for the next call.
    fn puts(&mut self, words: &[u64]) {
        let each = words.iter().zip((TAKES.into()..).step_by(8));
        self.0.extend(each.map(|(word, at)| Step::Store(at, *word)))
    }
    /// The last call has to have given it this one.
    fn finds(&mut self, words: &[u64]) {
        for (&n, at) in words.iter().zip((GIVES.into()..).step_by(8)) {
            self.finds_at(at, n)
        }
    }
    fn does(&mut self, call: [u64; 3]) {
        self.asks(call, ().into())
    }
}
/// `prlimit64`, for its own process.
fn limit(what: u32, new: u32, old: u32) -> [u64; 3] {
    [PRLIMIT64, with_a_third(0, new), with_a_fourth(what, old)]
}
fn action(signal: Signal, new: u32, old: u32) -> [u64; 3] {
    let (signal, new) = (
        with_a_third(signal.get().into(), old),
        with_a_fourth(new, SET),
    );
    [RT_SIGACTION, signal, new]
}
/// Adds to those that are held back.
fn hold_back(new: u32, old: u32) -> [u64; 3] {
    let (how, new) = (with_a_third(0, old), with_a_fourth(new, SET));
    [RT_SIGPROCMASK, how, new]
}
/// Holds these back no longer.
fn let_through(these: u32) -> [u64; 3] {
    [RT_SIGPROCMASK, 1, with_a_fourth(these, SET)]
}
/// What a program says before `main`, its child has too, but for the robust list: fork(2), umask(2), sigaltstack(2),
/// getrlimit(2). Each has a copy: whatever the child says then, its parent keeps its own. How many descriptors a process may have
/// goes by its own limit. `a_child_begins_as_its_parent_is` asks real Linux.
#[test]
fn a_child_has_a_copy_of_what_its_parent_said() {
    const ROBUST: u64 = 0x1234;
    let own_list = [GET_ROBUST_LIST, with_a_third(0, GIVES + 8), GIVES.into()];
    let its_action = [0x1111, 0x0400_0000, 0x2222, 1 << 1];
    let held_back = [1 << 9];
    let stack = [0x7000_0000, 0, 1 << 16];
    let (core, files) = ([5, 6], [3, 9]);
    let usual = Umask::USUAL;
    let mask = Umask::from_any_arg(0o77);
    let (none, one) = (Errno::EMFILE.into(), Fd::new(3).expect("a descriptor"));
    let remembers = |all: &mut Family, robust| {
        all.does(action(Signal::SIGTERM, 0, GIVES));
        all.finds(&its_action);
        all.does(hold_back(0, GIVES));
        all.finds(&held_back);
        all.does([SIGALTSTACK, 0, GIVES.into()]);
        all.finds(&stack);
        for (what, holds) in [(CORE, core), (NOFILE, files)] {
            all.does(limit(what, 0, GIVES));
            all.finds(&holds)
        }
        all.does(own_list);
        all.finds(&[robust, 24]);
        all.asks([UMASK, 0o77, 0], mask.into());
        all.asks([DUP, 0, 0], none)
    };
    let mut all = Family::new();
    let child = all.here();
    remembers(&mut all, 0);
    // It says something else, each time.
    all.puts(&[0; 4]);
    all.does(action(Signal::SIGTERM, TAKES, 0));
    all.puts(&[1 << 10]);
    all.does(hold_back(TAKES, 0));
    all.puts(&[0, 2, 0]);
    all.does([SIGALTSTACK, TAKES.into(), 0]);
    all.puts(&[0, 0]);
    all.does(limit(CORE, TAKES, 0));
    all.puts(&[4, 4]);
    all.does(limit(NOFILE, TAKES, 0));
    all.asks([DUP, 0, 0], one.into());
    all.asks([DUP, 0, 0], none);
    all.does([SET_ROBUST_LIST, 0x5678, 24]);
    all.asks([UMASK, 0, 0], mask.into());
    all.ends();
    let begins = all.here();
    all.puts(&its_action);
    all.does(action(Signal::SIGTERM, TAKES, 0));
    all.puts(&held_back);
    all.does(hold_back(TAKES, 0));
    all.puts(&stack);
    all.does([SIGALTSTACK, TAKES.into(), 0]);
    all.puts(&core);
    all.does(limit(CORE, TAKES, 0));
    all.puts(&files);
    all.does(limit(NOFILE, TAKES, 0));
    all.does([SET_ROBUST_LIST, ROBUST, 24]);
    all.asks([UMASK, 0o77, 0], usual.into());
    all.forks(child, 2);
    all.waits_for_a_good_one(2);
    remembers(&mut all, ROBUST);
    all.ends();
    alone("a_child_has_a_copy_of_what_its_parent_said", || {
        assert_eq!(
            gaps_of(&all, begins),
            Gaps::NONE,
            "nothing here is unwritten"
        )
    })
}
/// A program can say what it wants done with each signal, up to the last one, and its child wants the same: fork(2).
/// `a_child_begins_as_its_parent_is` asks real Linux.
#[test]
fn a_child_has_every_action_of_its_parent() {
    let signals = [1, 31, 32, 64].map(|n| Signal::new(n).expect("a signal"));
    let its_action = |signal: Signal| [0x1111, 0, 0, 1 << (signal.get() % 8)];
    let mut all = Family::new();
    let child = all.here();
    for signal in signals {
        all.does(action(signal, 0, GIVES));
        all.finds(&its_action(signal))
    }
    all.ends();
    let begins = all.here();
    for signal in signals {
        all.puts(&its_action(signal));
        all.does(action(signal, TAKES, 0))
    }
    all.forks(child, 2);
    all.waits_for_a_good_one(2);
    all.ends();
    alone("a_child_has_every_action_of_its_parent", || {
        assert_eq!(
            gaps_of(&all, begins),
            Gaps::NONE,
            "nothing here is unwritten"
        )
    })
}
/// A child has each of its parent's limits, getrlimit(2). `a_child_begins_as_its_parent_is` asks real Linux.
#[test]
fn a_child_has_every_limit_of_its_parent() {
    let new = |what: u32| match what {
        // So much CPU time nobody ever has. Less isn't written.
        0 => [1 << 32, 1 << 33],
        // The two about priorities are 0 already, and nobody can raise them.
        13 | 14 => [0, 0],
        _ => [0, what.into()],
    };
    let mut all = Family::new();
    let child = all.here();
    for what in 0..16 {
        all.does(limit(what, 0, GIVES));
        all.finds(&new(what))
    }
    all.ends();
    let begins = all.here();
    for what in 0..16 {
        all.puts(&new(what));
        all.does(limit(what, TAKES, 0))
    }
    all.forks(child, 2);
    all.waits_for_a_good_one(2);
    all.ends();
    alone("a_child_has_every_limit_of_its_parent", || {
        assert_eq!(
            gaps_of(&all, begins),
            Gaps::NONE,
            "nothing here is unwritten"
        )
    })
}
/// Runs it as a container of its own, and it has to end well. Returns what was counted.
fn gaps_of(all: &Family, begins: Begin) -> Gaps {
    let mut one = OneByOne::new();
    let gaps = one.gaps_of(all, begins);
    stop(one.host);
    gaps
}
/// What nobody has written, and a program would have needed it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Gaps {
    unwritten: u64,
}
impl Gaps {
    const NONE: Gaps = Gaps { unwritten: 0 };
    fn unwritten(unwritten: u64) -> Self {
        Gaps { unwritten }
    }
}
/// A machine that runs such containers one after the other.
struct OneByOne {
    host: Host,
    slow: Slow,
    ran: u32,
}
impl OneByOne {
    fn new() -> Self {
        Self::on(linux())
    }
    fn on(host: Host) -> Self {
        let slow = Slow::new(PAGE);
        OneByOne { host, slow, ran: 0 }
    }
    fn gaps_of(&mut self, all: &Family, begins: Begin) -> Gaps {
        let (end, gaps) = self.goes_through(all, begins, &[]);
        assert_eq!(end, EXITED, "how the parent ended");
        gaps
    }
    /// Lets go of these places one after the other, each time after all that can happen has happened. Says the last that the host
    /// has heard of the first process, and what was counted.
    fn goes_through(&mut self, all: &Family, begins: Begin, places: &[u64]) -> (News, Gaps) {
        let places: Vec<_> = places.iter().map(|&at| (at, Ticks(0))).collect();
        self.goes_through_in_time(all, begins, &places)
    }
    /// The same, and so much time passes before it lets go of each place. The clock stands still then.
    fn goes_through_in_time(
        &mut self,
        all: &Family,
        begins: Begin,
        places: &[(u64, Ticks)],
    ) -> (News, Gaps) {
        self.goes_through_and_looks(all, begins, places, |_, _, _| ())
    }
    /// The same. `looks` hears of each place just before it lets go of it, and of all where somebody is held then.
    fn goes_through_and_looks(
        &mut self,
        all: &Family,
        begins: Begin,
        places: &[(u64, Ticks)],
        looks: impl Fn(&Host, u64, &[u64]),
    ) -> (News, Gaps) {
        let counted = |host: &Host| host.counts()[Count::UnknownCall as usize];
        let before = counted(&self.host);
        places.iter().for_each(|&(at, _)| self.host.hold(at));
        self.ran += 1;
        let program = program(&all.0, begins.0);
        launch_linux(&mut self.host, self.ran, [0; 3], &program);
        self.slow.serve(&mut self.host, |_, _| ());
        for (n, &(at, passes)) in places.iter().enumerate() {
            let mut held: Vec<_> = self.host.held().into_iter().map(|(_, at)| at).collect();
            held.sort();
            assert!(
                held.contains(&at),
                "nobody has come to place {n}: {held:x?}"
            );
            looks(&self.host, at, &held);
            if passes != Ticks(0) {
                self.host.time_passes(passes)
            }
            self.host.let_go(at);
            self.slow.serve(&mut self.host, |_, _| ())
        }
        let &(whose, news) = self.slow.news.last().expect("the launch");
        assert_eq!(whose, self.ran, "news of another one");
        let after = counted(&self.host);
        let gaps = Gaps {
            unwritten: after - before,
        };
        (news, gaps)
    }
}
/// sched_getaffinity(2): one bit for each CPU of this machine, and never those of the host. `sched_getaffinity.rs` can't know how many
/// there are, so it asks only what holds on every machine. A program with more room finds nothing behind the first word.
fn hears_of(cpus: u32) {
    const LEN: u64 = 8;
    let mut all = Family::new();
    let begins = all.here();
    let answer = Answer::from(ByteCount::capped(LEN as usize));
    for room in [LEN, 2 * LEN] {
        let words = (GIVES.into()..).step_by(8).take(2);
        all.0.extend(words.map(|at| Step::Store(at, u64::MAX)));
        all.asks([SCHED_GETAFFINITY, with_a_third(0, GIVES), room], answer);
        all.finds(&[(1 << cpus) - 1, u64::MAX])
    }
    all.ends();
    let mut one = OneByOne::on(linux_with(cpus));
    let gaps = one.gaps_of(&all, begins);
    assert_eq!(gaps, Gaps::NONE, "nothing here is unwritten");
    stop(one.host)
}
#[test]
fn a_program_hears_of_the_only_cpu() {
    alone("a_program_hears_of_the_only_cpu", || hears_of(1))
}
#[test]
fn a_program_hears_of_each_cpu() {
    alone("a_program_hears_of_each_cpu", || hears_of(5))
}
/// sysinfo(2). `sysinfo.rs` runs on real Linux too, where nobody knows what the machine has. So it only compares the numbers with
/// each other, and these are from the kernel's own lists.
#[test]
fn a_program_hears_what_its_machine_has() {
    // What a CPU keeps for itself counts as used, and that changes with each call. So the exact numbers need a machine without that.
    alone("a_program_hears_what_its_machine_has", || {
        hears_what_there_is(boot_without_pockets, Pages(0))
    })
}
/// The same with what each CPU keeps for itself: `free` may be wrong by that much, and that is less than a thirtieth of the memory
/// (`docs/linux.md`).
#[test]
fn a_program_hears_what_there_is_beside_pockets() {
    alone("a_program_hears_what_there_is_beside_pockets", || {
        let all = Pages(RAM as usize / PAGE);
        let Pages(each) = PocketSize::of(all, 2).pages;
        let kept = Pages(2 * each);
        assert!(each > 0 && kept.0 * 30 < all.0, "{kept:?} of {all:?}");
        hears_what_there_is(boot_with, kept)
    })
}
/// What a CPU does from its start.
type Main = fn(&'static BootRecord, CpuId) -> !;
/// `kept`: so many pages may count as used at one time and not at another.
fn hears_what_there_is(boots: fn(u32, u64, Main) -> Host, kept: Pages) {
    /// [`THEN`] is 41 ns later than a second, and the one that has begun counts.
    const UP: u64 = 100_001;
    const WORDS: usize = 14;
    const LEN: u32 = 8 * WORDS as u32;
    /// Nothing else is there.
    const NEW: u32 = 0x5000_0000;
    const TOUCHED: u32 = 64;
    let asks = |all: &mut Family| {
        all.empties(WORDS);
        all.does([SYSINFO, GIVES.into(), 0]);
        all.moves(
            WRITE,
            [1, LEN],
            GIVES.into(),
            ByteCount::capped(LEN as usize).into(),
        )
    };
    let mut all = Family::new();
    let child = all.here();
    all.comes_to(FIRST);
    all.ends();
    let begins = all.here();
    asks(&mut all);
    // More pages, which it uses.
    all.maps([NEW, TOUCHED * PAGE as u32], 3, 0, true);
    let pages = (0..TOUCHED).map(|page| NEW + page * PAGE as u32);
    let pages = pages.map(|page| Step::Store(page.into(), 1));
    all.0.extend(pages);
    asks(&mut all);
    // A child that runs. And then it has ended, and nobody has waited for it: Linux would still count it (`docs/linux.md`).
    all.forks(child, 2);
    asks(&mut all);
    all.comes_to(SECOND);
    asks(&mut all);
    all.waits_for_a_good_one(2);
    all.ends();
    // Only a CPU of the machine can look at its memory.
    static HAS: AtomicU64 = AtomicU64::new(0);
    let host = boots(2, RAM, |record, cpu| {
        run::<FakeCpu>(record, cpu, |kinds, at| {
            HAS.store(Real::<FakeCpu>::memory().frames.all().bytes(), Relaxed);
            kinds.link::<Linux<_>>(at)
        })
    });
    let (mut host, mut slow) = (at_that_time(host), Slow::new(PAGE));
    // Whoever has ended is gone once every CPU has let go of it. So the other one is idle before the program goes on.
    [FIRST, SECOND].into_iter().for_each(|at| host.hold(at));
    launch_linux(&mut host, 1, [0, 1, 0], &program(&all.0, begins.0));
    slow.serve(&mut host, |_, _| ());
    for (at, held) in [(FIRST, 2), (SECOND, 1)] {
        assert_eq!(host.held().len(), held, "whoever has come so far");
        host.let_go(at);
        slow.serve(&mut host, |_, _| ())
    }
    assert_eq!(slow.news.last(), Some(&(1, EXITED)), "how it ended");
    assert_eq!(host.counts()[Count::UnknownCall as usize], 0);
    let has = HAS.load(Relaxed);
    let said = slow.closed.concat();
    let mut said = Cursor::new(&said);
    let heard: [[u64; WORDS]; 4] = std::array::from_fn(|_| said.take().expect("four times"));
    for [up, loads @ .., _, _, _, _, _, _, _, _, _, _] in heard {
        assert_eq!(up, UP, "how long it's up");
        assert_eq!(loads, [0; 3], "nobody counts it");
    }
    let rest = heard.map(|[_, _, _, _, all, free, rest @ ..]| {
        assert_eq!(all, has, "how much memory it has");
        assert!(free < all, "what is free: {free} of {all}");
        (free, rest)
    });
    // Beside the pages there are tables for them.
    let used = rest[0].0 - rest[1].0;
    let may =
        Pages(TOUCHED as usize - kept.0).bytes()..=Pages(TOUCHED as usize + 3 + kept.0).bytes();
    assert!(
        may.contains(&used),
        "what is free: {used} less, and not {may:?}"
    );
    for ((_, rest), processes) in rest.into_iter().zip([1, 1, 2, 1]) {
        let [
            shared,
            buffers,
            swap,
            free_swap,
            count,
            high,
            free_high,
            unit,
        ] = rest;
        assert_eq!(count, processes, "how many processes");
        assert_eq!([shared, buffers, swap, free_swap, high, free_high], [0; 6]);
        assert_eq!(unit, 1, "it counts bytes");
    }
    stop(host)
}
/// sysinfo(2) `procs` counts live user threads across the machine (not only processes, row N19).
#[test]
fn sysinfo_counts_threads_not_processes() {
    const WORDS: usize = 14;
    const LEN: u32 = 8 * WORDS as u32;
    const STACK_A: u32 = (FAR as u32) + 0x400;
    const STACK_B: u32 = (FAR as u32) + 0x800;
    const THIRD: u64 = threads::THIRD;
    const TID_A: u32 = (OWN + 0x300) as u32;
    const TID_B: u32 = (OWN + 0x308) as u32;
    const HOLD_THREE: u64 = THIRD + 0x10;
    const HOLD_TWO: u64 = THIRD + 0x20;
    const HOLD_ONE: u64 = THIRD + 0x30;
    const HOLD_TWO_PROCS: u64 = THIRD + 0x40;
    const HOLD_ONE_AGAIN: u64 = THIRD + 0x50;

    let asks = |all: &mut Family| {
        all.empties(WORDS);
        all.does([SYSINFO, GIVES.into(), 0]);
        all.moves(
            WRITE,
            [1, LEN],
            GIVES.into(),
            ByteCount::capped(LEN as usize).into(),
        )
    };
    let mut all = Family::new();
    let worker_a = all.here();
    all.comes_to(FIRST);
    all.leaves();
    let worker_b = all.here();
    all.comes_to(SECOND);
    all.leaves();
    let child = all.here();
    all.comes_to(THIRD);
    all.ends();

    let begins = all.here();
    all.0.push(Step::Store(FAR, 0));
    // 1: only main thread
    asks(&mut all);
    // Spawn two sibling threads (held at FIRST and SECOND).
    all.adds_on_stack(worker_a, 2, TID_A, STACK_A);
    all.adds_on_stack(worker_b, 3, TID_B, STACK_B);
    // 2: main + worker_a + worker_b = 3 threads
    all.comes_to(HOLD_THREE);
    asks(&mut all);
    all.joins(2, TID_A);
    // Wait until worker_a's Ref<Thread> has dropped on its CPU before reading sysinfo.
    all.comes_to(HOLD_TWO);
    // 3: main + worker_b = 2 threads
    asks(&mut all);
    all.joins(3, TID_B);
    // Wait until worker_b's Ref<Thread> has dropped.
    all.comes_to(HOLD_ONE);
    // 4: main = 1 thread
    asks(&mut all);
    // 5: main + child process = 2 threads
    all.forks(child, 4);
    all.comes_to(HOLD_TWO_PROCS);
    asks(&mut all);
    all.waits_for_a_good_one(4);
    // Wait until child's Ref<Thread> has dropped.
    all.comes_to(HOLD_ONE_AGAIN);
    // 6: main = 1 thread
    asks(&mut all);
    all.ends();

    alone("sysinfo_counts_threads_not_processes", || {
        let (mut host, mut slow) = (linux_with(4), Slow::new(PAGE));
        let all_holds = [
            FIRST,
            SECOND,
            THIRD,
            HOLD_THREE,
            HOLD_TWO,
            HOLD_ONE,
            HOLD_TWO_PROCS,
            HOLD_ONE_AGAIN,
        ];
        for place in all_holds {
            host.hold(place);
        }
        let sorted = |h: &Host| {
            let mut v: Vec<_> = h.held().into_iter().map(|(_, at)| at).collect();
            v.sort();
            v
        };
        launch_linux(&mut host, 1, [0, 1, 0], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        assert_eq!(sorted(&host), [FIRST, SECOND, HOLD_THREE]);
        host.let_go(HOLD_THREE);
        slow.serve(&mut host, |_, _| ());
        host.let_go(FIRST);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(sorted(&host), [SECOND, HOLD_TWO]);
        host.let_go(HOLD_TWO);
        slow.serve(&mut host, |_, _| ());
        host.let_go(SECOND);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(sorted(&host), [HOLD_ONE]);
        host.let_go(HOLD_ONE);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(sorted(&host), [THIRD, HOLD_TWO_PROCS]);
        host.let_go(HOLD_TWO_PROCS);
        slow.serve(&mut host, |_, _| ());
        host.let_go(THIRD);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(sorted(&host), [HOLD_ONE_AGAIN]);
        host.let_go(HOLD_ONE_AGAIN);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news.last(), Some(&(1, EXITED)), "how it ended");
        let said = slow.closed.concat();
        let mut said = Cursor::new(&said);
        let heard: [[u64; WORDS]; 6] = std::array::from_fn(|_| said.take().expect("six times"));
        let counts: Vec<u64> = heard.into_iter().map(|row| row[10]).collect();
        assert_eq!(
            counts,
            [1, 3, 2, 1, 2, 1],
            "sysinfo.procs must count live user threads, not only processes"
        );
        stop(host)
    })
}
/// PR_SET_NO_NEW_PRIVS(2const): a container's first program may get new rights until it says otherwise. So it is under Docker unless
/// somebody asks for `no-new-privileges`. `no_new_privs.rs` can't ask that, because whoever starts it may have said so before.
#[test]
fn a_program_may_get_new_rights_at_first() {
    const SET: u64 = 38;
    const GET: u64 = 39;
    let mut all = Family::new();
    let begins = all.here();
    all.does([PRCTL, GET, 0]);
    all.does([PRCTL, SET, 1]);
    all.asks([PRCTL, GET, 0], Answer::from(MoreRights::Never));
    all.ends();
    alone("a_program_may_get_new_rights_at_first", || {
        assert_eq!(
            gaps_of(&all, begins),
            Gaps::NONE,
            "nothing here is unwritten"
        )
    })
}
/// Every process is root's. One that wants to be somebody else has to hear that nobody has written that, and so do we: a server that
/// believed it had given its rights away would go on with all of them.
#[test]
fn nobody_becomes_somebody_else() {
    const NOBODY: u64 = 65_534;
    let others = [1, NOBODY, u64::from(u32::MAX) - 1];
    let mut all = Family::new();
    let begins = all.here();
    for call in [SETUID, SETGID] {
        for other in others {
            all.asks([call, other, 0], Errno::ENOSYS.into())
        }
        // These are no gaps.
        all.asks([call, u32::MAX.into(), 0], Errno::EINVAL.into());
        all.does([call, 0, 0])
    }
    all.ends();
    alone("nobody_becomes_somebody_else", || {
        let each = 2 * others.len() as u64;
        assert_eq!(
            gaps_of(&all, begins),
            Gaps::unwritten(each),
            "calls that nobody has written"
        )
    })
}
/// A child has its parent's handler, and makes a mistake. The handler runs, and ends the child with a number of its own. A child that holds the
/// signal back, or has no handler any more, ends by the signal. With `SA_RESETHAND` the handler is gone when it begins *(record:
/// `faults-order`)*.
#[test]
fn a_childs_mistake_runs_its_handler() {
    const RESETHAND: u64 = 0x8000_0000;
    const NOWHERE: u64 = 8;
    const ITS_END: u64 = 5;
    let segv = Signal::SIGSEGV;
    let mut all = Family::new();
    let handler = all.here();
    all.0.push(Step::Call([EXIT_GROUP, ITS_END, 0]));
    // It asks who hears the signal from now on. If that is still this one, it ends with another number.
    let handler_for_once = all.here();
    all.does(action(segv, 0, GIVES));
    all.finds_at(GIVES.into(), 0);
    all.0.push(Step::Call([EXIT_GROUP, ITS_END, 0]));
    let with_a_handler = all.here();
    all.0.push(Step::Load(NOWHERE));
    let once = all.here();
    all.catches(segv, handler_for_once, RESETHAND, 0);
    all.0.push(Step::Load(NOWHERE));
    let holds_it_back = all.here();
    all.puts(&[1 << (segv.get() - 1)]);
    all.does(hold_back(TAKES, 0));
    all.0.push(Step::Load(NOWHERE));
    let without = all.here();
    all.puts(&[0; 4]);
    all.does(action(segv, TAKES, 0));
    all.0.push(Step::Load(NOWHERE));
    let begins = all.here();
    all.catches(segv, handler, 0, 0);
    for (child, number, status) in [
        (with_a_handler, 2, ITS_END << 8),
        (holds_it_back, 3, segv.get().into()),
        (without, 4, segv.get().into()),
        (once, 5, ITS_END << 8),
    ] {
        all.forks(child, number);
        all.waits_for_one_that(number, status)
    }
    all.ends();
    alone("a_childs_mistake_runs_its_handler", || {
        assert_eq!(gaps_of(&all, begins), Gaps::NONE)
    })
}
/// A program with a handler for SIGCHLD hears of its child's end, and not before it lets the signal through. If it ignores the signal, or has
/// `SA_NOCLDWAIT`, the child leaves nothing behind, and a wait for it finds nobody: wait(2). With both a handler and `SA_NOCLDWAIT` the
/// handler runs all the same. `waits_say_what_linux_says` asks real Linux.
#[test]
fn a_handler_hears_of_a_childs_end() {
    const NOCLDSTOP: u64 = 1;
    const NOCLDWAIT: u64 = 2;
    const HANDLER: u64 = 0x1111;
    const IGNORED: u64 = 1;
    /// Its handler and its flags. Does the child stay until somebody waits for it? And how often does the handler run?
    struct Row(&'static str, [u64; 2], bool, u64);
    let rows = [
        Row("the default", [0, NOCLDSTOP], true, 0),
        Row("nobody hears it", [IGNORED, 0], false, 0),
        Row("no child stays", [0, NOCLDWAIT], false, 0),
        Row("a handler for SIGCHLD", [HANDLER, 0], true, 1),
        Row("both", [HANDLER, NOCLDWAIT], false, 1),
    ];
    alone("a_handler_hears_of_a_childs_end", || {
        let mut one = OneByOne::new();
        for Row(name, new, stays, runs) in rows {
            let mut goes = |holds_it_back, lets_it_through, runs, when| {
                let mut all = Family::new();
                let handler = all.handler_marks(HANDLED, 1);
                let child = all.here();
                all.ends();
                let begins = all.here();
                all.0.push(Step::Store(HANDLED, 0));
                if new[0] == HANDLER {
                    all.catches(Signal::SIGCHLD, handler, new[1], 0)
                } else {
                    all.puts(&[new[0], new[1], 0, 0]);
                    all.does(action(Signal::SIGCHLD, TAKES, 0))
                }
                all.puts(&[1 << (Signal::SIGCHLD.get() - 1)]);
                if holds_it_back {
                    all.does(hold_back(TAKES, 0))
                }
                all.forks(child, 2);
                if stays {
                    all.waits_for_a_good_one(2)
                }
                all.waits_for_nobody();
                if lets_it_through {
                    all.puts(&[1 << (Signal::SIGCHLD.get() - 1)]);
                    all.does(let_through(TAKES))
                }
                all.finds_at(HANDLED, runs);
                all.ends();
                let (end, gaps) = one.goes_through(&all, begins, &[]);
                assert_eq!(end, EXITED, "{name}{when}: how the parent ended");
                assert_eq!(gaps, Gaps::NONE, "{name}{when}")
            };
            goes(false, false, runs, "");
            goes(true, true, runs, ", once it's let through");
            goes(true, false, 0, ", and it's held back");
        }
        stop(one.host)
    })
}
/// A program has a handler for a signal that somebody sends. It runs on the way out when the signal isn't held back,
/// returns via `rt_sigreturn`.
#[test]
fn a_handler_for_a_sent_signal_runs() {
    const CHILD: u32 = 2;
    let rows = [Signal::SIGTERM, Signal::SIGQUIT, Signal::SIGWINCH];
    alone("a_handler_for_a_sent_signal_runs", || {
        let mut one = OneByOne::new();
        for signal in rows {
            let mut gaps = |holds_it_back, lets_it_through| {
                let mut all = Family::new();
                let handler = all.handler_marks(HANDLED, 1);
                let child = all.here();
                all.0.push(Step::Store(HANDLED, 0));
                all.catches(signal, handler, 0, 0);
                all.puts(&[1 << (signal.get() - 1)]);
                if holds_it_back {
                    all.does(hold_back(TAKES, 0))
                }
                all.asks([KILL, CHILD.into(), signal.get().into()], ().into());
                if holds_it_back {
                    all.finds_at(HANDLED, 0);
                }
                if lets_it_through {
                    all.does(let_through(TAKES))
                }
                let ran = u64::from(!holds_it_back || lets_it_through);
                all.finds_at(HANDLED, ran);
                all.ends();
                let begins = all.here();
                all.forks(child, CHILD);
                all.waits_for_a_good_one(CHILD);
                all.ends();
                one.gaps_of(&all, begins)
            };
            assert_eq!(gaps(false, false), Gaps::NONE, "{signal:?}, and it's sent");
            assert_eq!(
                gaps(true, true),
                Gaps::NONE,
                "{signal:?}, once it's let through"
            );
            assert_eq!(
                gaps(true, false),
                Gaps::NONE,
                "{signal:?}, and it's held back"
            );
        }
        stop(one.host)
    })
}
/// What a wait says of a child that this signal has stopped: wait(2).
fn stopped_by(signal: Signal) -> u64 {
    u64::from(signal.get()) << 8 | 0x7f
}
/// A process stops itself, first with a signal and then as it lets one through that it has held back. Its parent hears of both, and SIGCONT
/// makes it go on. A signal with a handler that comes while it stands is handled as soon as it goes on. One that is ignored stops nobody, and nothing from its own container stops process 1.
#[test]
fn a_process_stops_and_goes_on() {
    const IGNORE: u64 = 1;
    let (stop_it, tstp) = (Signal::SIGSTOP, Signal::SIGTSTP);
    let sends = |whom, signal: Signal| [KILL, whom, signal.get().into()];
    const MARKED: u64 = 1;
    let mut all = Family::new();
    let handler = all.handler_marks(HANDLED, MARKED);
    let child = all.here();
    // SIGTSTP stops only somebody whose group has a tie to the session: its parent is in another one.
    all.does([SETPGID, 0, 0]);
    all.catches(Signal::SIGUSR1, handler, 0, 0);
    all.does(sends(1, stop_it));
    all.does(sends(2, stop_it));
    all.finds_at(HANDLED, MARKED);
    all.0.push(Step::Store(HANDLED, 0));
    all.puts(&[1 << (tstp.get() - 1)]);
    all.does(hold_back(TAKES, 0));
    all.does(sends(2, tstp));
    all.does(let_through(TAKES));
    all.finds_at(HANDLED, MARKED);
    all.puts(&[IGNORE, 0, 0, 0]);
    all.does(action(tstp, TAKES, 0));
    all.does(sends(2, tstp));
    all.ends();
    let begins = all.here();
    all.does(sends(1, stop_it));
    all.does(sends(1, tstp));
    all.forks(child, 2);
    for by in [stop_it, tstp] {
        all.waits_for_a_stop(2, stopped_by(by));
        all.does(sends(2, Signal::SIGUSR1));
        all.does(sends(2, Signal::SIGCONT))
    }
    all.waits_for_a_good_one(2);
    all.ends();
    alone("a_process_stops_and_goes_on", || {
        assert_eq!(gaps_of(&all, begins), Gaps::NONE, "all of it is written")
    })
}
/// SIGTERM comes to a process that stands, and waits there. Then SIGKILL ends it, and so its parent hears of that one: signal(7) has no other
/// that a process hears of while it stands, but for SIGCONT. `stop_short` asks real Linux.
#[test]
fn only_a_kill_ends_a_process_that_stands() {
    let sends = |signal: Signal| [KILL, 2, signal.get().into()];
    let mut all = Family::new();
    let child = all.here();
    all.does(sends(Signal::SIGSTOP));
    all.ends();
    let begins = all.here();
    all.forks(child, 2);
    all.waits_for_a_stop(2, stopped_by(Signal::SIGSTOP));
    all.does(sends(Signal::SIGTERM));
    all.does(sends(Signal::SIGKILL));
    all.waits_for_one_that(2, SIGKILL);
    all.ends();
    alone("only_a_kill_ends_a_process_that_stands", || {
        assert_eq!(gaps_of(&all, begins), Gaps::NONE, "all of it is written")
    })
}
/// Linux writes as much of the set as `rt_sigpending` is asked for: it's an unwritten case, and nothing is written. A set that is too
/// long is a mistake on Linux too: sigpending(2), and `random_signals_do_what_linux_says` has a whole one.
#[test]
fn half_a_set_is_unwritten() {
    let waits = |len| [RT_SIGPENDING, GIVES.into(), len];
    let mut all = Family::new();
    let begins = all.here();
    all.0.push(Step::Store(GIVES.into(), 7));
    for len in [0, 4, 7] {
        all.asks(waits(len), Errno::ENOSYS.into());
        all.finds(&[7])
    }
    all.asks(waits(9), Errno::EINVAL.into());
    all.finds(&[7]);
    all.does(waits(SET.into()));
    all.finds(&[0]);
    all.ends();
    alone("half_a_set_is_unwritten", || {
        assert_eq!(
            gaps_of(&all, begins),
            Gaps::unwritten(3),
            "short sets were counted"
        )
    })
}
/// `P_PID`, `WEXITED`, `WNOWAIT` and `__WALL`: it sleeps until this child has ended, whatever that one sends, and leaves it there.
fn looks_at(child: u32) -> [u64; 3] {
    const PID: u32 = 1;
    const HOW: u32 = 4 | 0x0100_0000 | 0x4000_0000;
    [WAITID, with_a_third(PID, 0), with_a_fourth(child, HOW)]
}
impl Family {
    /// A child that sends this signal when it ends: clone(2).
    fn clones(&mut self, child: Begin, signal: u64, number: u32) {
        self.0.push(Step::Call([CLONE, signal, 0]));
        self.back(child, number)
    }
    /// It waits for this child, whatever that one sends.
    fn waits_for_any_sort(&mut self, number: u32) {
        const WALL: u32 = 0x4000_0000;
        let child = Pid::new(number);
        self.asks([WAIT4, with_a_third(number, WALL), 0], child.into())
    }
}
/// A child sends another signal than SIGCHLD when it ends, and its parent sleeps in a wait for it. The signal does what it would if
/// `kill` had sent it. One that stops the parent is news for process 1, which makes it go on.
///
/// The parent only looks, so its child stays there. If the signal ends the parent, process 1 gets the child.
#[test]
fn a_childs_last_signal_does_what_a_kill_does() {
    let ends = [SIGQUIT, SIGKILL, SIGTERM, 64].map(|signal| (signal, signal));
    let does_nothing = [Signal::SIGCONT, Signal::SIGURG, Signal::SIGWINCH];
    let does_nothing = does_nothing.map(|signal| (signal.get().into(), 0));
    let stop_it = u64::from(Signal::SIGSTOP.get());
    let stops = [(stop_it, 0)];
    let rows = [&ends[..], &does_nothing, &stops].concat();
    alone("a_childs_last_signal_does_what_a_kill_does", || {
        let mut one = OneByOne::new();
        for (signal, status) in rows {
            let mut all = Family::new();
            let child = all.here();
            all.ends();
            let parent = all.here();
            all.clones(child, signal, 3);
            // Nobody reads the answer if the signal ends it.
            all.0.push(Step::Call(looks_at(3)));
            all.waits_for_any_sort(3);
            all.ends();
            let begins = all.here();
            all.forks(parent, 2);
            if signal == stop_it {
                all.waits_for_a_stop(2, stopped_by(Signal::SIGSTOP));
                all.does([KILL, 2, Signal::SIGCONT.get().into()])
            }
            all.waits_for_one_that(2, status);
            if status != 0 {
                all.waits_for_a_good_one(3)
            }
            all.waits_for_nobody();
            // It ends nobody that is process 1, not even SIGKILL.
            all.clones(child, signal, 4);
            all.waits_for_any_sort(4);
            all.ends();
            let gaps = one.gaps_of(&all, begins);
            assert_eq!(gaps, Gaps::NONE, "with signal {signal}")
        }
        stop(one.host)
    })
}
/// `clone` with 0, or with a number that no signal has: the child sends nothing, and a plain wait doesn't see it. Linux 6.12 and 7.0
/// make such a child, and 7.3 refuses the two numbers above 64. So no program asks for them: its record would depend on the version.
#[test]
fn a_child_with_no_signals_number_sends_nothing() {
    let mut all = Family::new();
    let child = all.here();
    all.ends();
    let begins = all.here();
    all.puts(&[u64::MAX]);
    all.does(hold_back(TAKES, 0));
    for (number, signal) in [(2, 0), (3, 65), (4, 255)] {
        all.clones(child, signal, number);
        all.does(looks_at(number));
        all.does([RT_SIGPENDING, GIVES.into(), SET.into()]);
        all.finds(&[0]);
        all.waits_for_nobody();
        all.waits_for_any_sort(number)
    }
    all.ends();
    alone("a_child_with_no_signals_number_sends_nothing", || {
        assert_eq!(
            gaps_of(&all, begins),
            Gaps::NONE,
            "nothing here is unwritten"
        )
    })
}
/// A process holds back what its child sends at its end. It waits then, also if the process ignores it: only SIGCHLD isn't sent at
/// all to somebody who ignores that. The child has left process 1 an orphan that had ended, so that one gets SIGCHLD as well.
#[test]
fn a_last_signal_waits_beside_the_orphans() {
    const USR1: Signal = Signal::SIGUSR1;
    let bit = |signal: Signal| 1 << (signal.get() - 1);
    let waiting = |all: &mut Family, these: u64| {
        all.does([RT_SIGPENDING, GIVES.into(), SET.into()]);
        all.finds(&[these])
    };
    let mut all = Family::new();
    let orphan = all.here();
    all.ends();
    let child = all.here();
    all.forks(orphan, 3);
    all.does(looks_at(3));
    all.ends();
    let begins = all.here();
    all.puts(&[bit(USR1) | bit(Signal::SIGCHLD)]);
    all.does(hold_back(TAKES, 0));
    all.clones(child, USR1.get().into(), 2);
    all.does(looks_at(2));
    waiting(&mut all, bit(USR1) | bit(Signal::SIGCHLD));
    all.waits_for_any_sort(2);
    all.waits_for_a_good_one(3);
    // Whoever ignores a signal has none waiting, until the next one comes.
    all.puts(&[1, 0, 0, 0]);
    all.does(action(USR1, TAKES, 0));
    all.does(action(Signal::SIGCHLD, TAKES, 0));
    waiting(&mut all, 0);
    all.clones(orphan, USR1.get().into(), 4);
    all.waits_for_any_sort(4);
    all.forks(orphan, 5);
    all.waits_for_nobody();
    waiting(&mut all, bit(USR1));
    all.ends();
    alone("a_last_signal_waits_beside_the_orphans", || {
        assert_eq!(
            gaps_of(&all, begins),
            Gaps::NONE,
            "nothing here is unwritten"
        )
    })
}
/// What glibc's `fork` asks of `clone`, and that the parent is told the child's number as well: clone(2).
const CLEARS: u32 = 0x20_0000;
const TELLS_CHILD: u32 = 0x100_0000;
const TELLS_PARENT: u32 = 0x10_0000;
impl Family {
    /// Its first two arguments and its last two.
    fn forks_like_glibc(&mut self, child: Begin, number: u32, places: [u32; 2]) {
        self.asks_for_the_number(SIGCHLD as u32 | CLEARS | TELLS_CHILD, child, number, places)
    }
    /// A child with these flags. Its parent wants its number too, if it has a place for that.
    fn asks_for_the_number(
        &mut self,
        mut flags: u32,
        child: Begin,
        number: u32,
        [parents, childs]: [u32; 2],
    ) {
        if parents != 0 {
            flags |= TELLS_PARENT
        }
        let (flags, childs) = (with_a_third(flags, parents), with_a_fourth(0, childs));
        self.0.push(Step::Call([CLONE, flags, childs]));
        self.back(child, number)
    }
}
/// glibc's `fork`: the child's very first instruction reads the word where its number is to be, and finds it. It may run on another CPU
/// while its parent is still in `clone`. The parent has a word of its own at the same place, and that stays as it was. If it asks
/// for the number too, it has it once `clone` is back.
#[test]
fn the_child_knows_its_number_first() {
    alone("the_child_knows_its_number_first", || {
        children_know_their_numbers(2)
    })
}
/// There the child may have to wait until its parent waits for it.
#[test]
fn a_child_with_no_cpu_of_its_own_knows_its_number() {
    alone("a_child_with_no_cpu_of_its_own_knows_its_number", || {
        children_know_their_numbers(1)
    })
}
fn children_know_their_numbers(cpus: u32) {
    // More steps don't fit into the program's one page.
    const CHILDREN: u32 = if cfg!(miri) { 3 } else { 8 };
    const ROUNDS: u32 = if cfg!(miri) { 1 } else { 6 };
    const WAS: u64 = 7 << 32 | 7;
    let (childs, parents) = (GIVES, GIVES + 8);
    let of = |number: u32| u64::from(number) | 7 << 32;
    let mut all = Family::new();
    let numbers = 2..2 + CHILDREN;
    let children: Vec<_> = numbers
        .clone()
        .map(|number| {
            let child = all.here();
            all.finds_at(childs.into(), of(number));
            all.is_told(GETPID, number);
            all.ends();
            child
        })
        .collect();
    let begins = all.here();
    for (number, child) in numbers.zip(children) {
        all.0.push(Step::Store(childs.into(), WAS));
        all.0.push(Step::Store(parents.into(), WAS));
        all.forks_like_glibc(child, number, [parents, childs]);
        all.finds_at(parents.into(), of(number));
        all.finds_at(childs.into(), WAS);
        all.waits_for_a_good_one(number);
    }
    all.waits_for_nobody();
    all.ends();
    let mut one = OneByOne::on(linux_with(cpus));
    for _ in 0..ROUNDS {
        assert_eq!(
            one.gaps_of(&all, begins),
            Gaps::NONE,
            "nothing here is unwritten"
        )
    }
    stop(one.host)
}
/// The number has no place: at a null pointer, where nothing is, half behind the last page, and where one may only read. The child is
/// there all the same, for both of them, and nobody hears of it: `forks_like_glibc` asks real Linux.
#[test]
fn a_bad_place_is_no_error() {
    const HALF: u32 = (OWN + PAGE as u64 - 2) as u32;
    let mut all = Family::new();
    // Whoever hears another answer than it wants comes here too, and that is no child.
    let child = all.here();
    all.back(WRONG, 0);
    all.ends();
    let begins = all.here();
    let mut number = 2;
    for bad in [0, 8, HALF, AT as u32] {
        for places in [[GIVES, bad], [bad, GIVES], [bad, bad]] {
            all.forks_like_glibc(child, number, places);
            all.waits_for_a_good_one(number);
            number += 1
        }
    }
    all.waits_for_nobody();
    all.ends();
    alone("a_bad_place_is_no_error", || {
        assert_eq!(
            gaps_of(&all, begins),
            Gaps::NONE,
            "nothing here is unwritten"
        )
    })
}
/// A child is killed before it has written its number: it stands at the place when its parent sends the kill, and goes on only once
/// that waits for its end. It ends as any other, and never comes to its program. The place goes with it: the machine finds that nothing
/// is left.
#[test]
fn a_child_is_killed_before_it_knows_its_number() {
    let mut all = Family::new();
    let begins = all.here();
    all.forks_like_glibc(WRONG, 2, [0, GIVES]);
    all.comes_to(SECOND);
    all.asks([KILL, 2, SIGKILL], ().into());
    all.waits_for_one_that(2, SIGKILL);
    all.waits_for_nobody();
    all.ends();
    alone("a_child_is_killed_before_it_knows_its_number", || {
        let mut one = OneByOne::on(linux_with(2));
        let (end, unwritten) = one.goes_through(&all, begins, &[SECOND, GIVES.into()]);
        assert_eq!(end, EXITED, "how the parent ended");
        assert_eq!(unwritten, Gaps::NONE, "nothing here is unwritten");
        stop(one.host)
    })
}
/// There is no memory for the page where a child is to find its number. The largest process ends for that, and the child finds its number
/// there as it begins.
#[test]
fn a_largest_process_ends_for_a_childs_number() {
    let mut all = Family::new();
    let child = all.here();
    all.is_told(GETPID, 3);
    all.finds_at(GIVES.into(), 3);
    all.ends();
    let largest = all.here();
    all.has_the_most();
    all.moves(WRITE, [4, 1], OWN, bytes(1));
    // Nobody ever writes there.
    all.0.push(Step::Call([READ, with_a_third(5, 1), OWN]));
    all.0.push(Step::Call([EXIT_GROUP, 3, 0]));
    let begins = all.here();
    all.pipes(OWN + 0x100, 0, [3, 4]);
    all.pipes(OWN + 0x100, 0, [5, 6]);
    all.forks(largest, 2);
    all.moves(READ, [3, 1], OWN, bytes(1));
    all.comes_to(FIRST);
    all.forks_like_glibc(child, 3, [0, GIVES]);
    all.waits_for_a_good_one(3);
    all.waits_for_one_that(2, SIGKILL);
    all.waits_for_nobody();
    all.ends();
    alone("a_largest_process_ends_for_a_childs_number", || {
        without_memory_from(GIVES.into(), &program(&all.0, begins.0))
    })
}
/// The number is in the parent's memory before the child runs. The parent is held on its way to that word, and nobody comes to the
/// child's first place, though a CPU is free. So a child in the same memory finds it at its first look.
#[test]
fn a_parent_has_the_number_before_its_child_runs() {
    const PLACE: u64 = GIVES as u64;
    let mut all = Family::new();
    let child = all.here();
    all.comes_to(FIRST);
    all.ends();
    let begins = all.here();
    all.forks_like_glibc(child, 2, [GIVES, 0]);
    all.waits_for_a_good_one(2);
    all.ends();
    alone("a_parent_has_the_number_before_its_child_runs", || {
        let (mut host, mut slow) = (linux_with(2), Slow::new(PAGE));
        host.hold(PLACE);
        host.hold(FIRST);
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        let held: Vec<_> = host.held().into_iter().map(|(_, at)| at).collect();
        assert_eq!(held, [PLACE], "the child runs before its number is there");
        host.let_go(PLACE);
        slow.serve(&mut host, |_, _| ());
        only_one_is_at(&host, FIRST);
        host.let_go(FIRST);
        slow.serve_until(&mut host, 1, EXITED);
        stop(host)
    })
}
/// Process 1 gets an orphan that ended before its parent did, and hears of it by a SIGCHLD of its own (#4694, fact 13). The parent
/// sends none here, so that one can't be mistaken for it. `a_signal_reaches_whom_it_means` asks real Linux.
#[test]
fn an_orphan_that_had_ended_is_heard() {
    const PID: u64 = 1;
    const WEXITED_WNOWAIT: u64 = 4 | 0x0100_0000;
    const WCLONE: u64 = 0x8000_0000;
    let mut all = Family::new();
    let orphan = all.here();
    all.ends();
    let parent = all.here();
    all.forks(orphan, 3);
    // It looks, and leaves it.
    all.does([
        WAITID,
        with_a_third(PID as u32, 0),
        with_a_fourth(3, WEXITED_WNOWAIT as u32),
    ]);
    all.ends();
    let begins = all.here();
    all.puts(&[1 << (SIGCHLD - 1)]);
    all.does(hold_back(TAKES, 0));
    all.0.push(Step::Call([CLONE, 0, 0]));
    all.back(parent, 2);
    all.asks(
        [WAIT4, with_a_third(2, WCLONE as u32), 0],
        Pid::new(2).into(),
    );
    all.does([RT_SIGPENDING, GIVES.into(), SET.into()]);
    all.finds(&[1 << (SIGCHLD - 1)]);
    all.waits_for_a_good_one(3);
    all.waits_for_nobody();
    all.ends();
    alone("an_orphan_that_had_ended_is_heard", || {
        assert_eq!(
            gaps_of(&all, begins),
            Gaps::NONE,
            "nothing here is unwritten"
        )
    })
}
/// SIGQUIT ends a process, and it may leave a core file: `RLIMIT_CORE`. Linux writes one and says so in the status, core(5), and
/// we do neither. So that is counted. Nobody counts a process that may not leave one, by its limit or because it said so, or a
/// signal that never does.
#[test]
fn a_core_that_nobody_writes_is_counted() {
    const NOWHERE: u64 = 8;
    const CHILD: u32 = 2;
    let sends = |signal| (Step::Call([KILL, CHILD.into(), signal]), signal);
    let segv = Signal::SIGSEGV.get().into();
    alone("a_core_that_nobody_writes_is_counted", || {
        let mut one = OneByOne::new();
        let got = [(0, 1), (u64::MAX, 1), (u64::MAX, 0)].map(|(longest, may)| {
            let fault = (Step::Load(NOWHERE), segv);
            [sends(SIGQUIT), sends(SIGTERM), fault].map(|(ends, status)| {
                let mut all = Family::new();
                let child = all.here();
                all.asks([PRCTL, 4, may], ().into());
                all.0.push(ends);
                all.ends();
                let begins = all.here();
                all.puts(&[longest, u64::MAX]);
                all.does(limit(CORE, TAKES, 0));
                all.forks(child, CHILD);
                all.waits_for_one_that(CHILD, status);
                all.ends();
                one.gaps_of(&all, begins)
            })
        });
        let counted = [[0, 0, 0], [1, 0, 1], [0, 0, 0]].map(|row| row.map(Gaps::unwritten));
        assert_eq!(got, counted, "cores were counted");
        stop(one.host)
    })
}
/// `prlimit64` and `get_robust_list` find the caller by its number, its parent, and its child. A child that has ended still has its
/// limits, and they can still be changed, until its parent has waited for it. Its robust list has gone, though it had set one.
///
/// The programs `prlimit64` and `robust_list` ask real Linux the same, but each part by itself.
#[test]
fn a_call_about_a_relative_finds_it() {
    let who = |who, new| {
        [
            PRLIMIT64,
            with_a_third(who, new),
            with_a_fourth(CORE, GIVES),
        ]
    };
    let list = |who| [GET_ROBUST_LIST, with_a_third(who, GIVES + 8), GIVES.into()];
    let sets = |all: &mut Family, one: u32, old: [u64; 2], new: [u64; 2]| {
        all.puts(&new);
        all.does(who(one, TAKES));
        all.finds(&old);
        all.does(who(one, 0));
        all.finds(&new)
    };
    let has_list = |all: &mut Family, one: u32, at: u64| {
        all.does(list(one));
        all.finds(&[at, 24])
    };
    let mut all = Family::new();
    let child = all.here();
    // What it has of its parent. A change of its parent's is none of its own.
    sets(&mut all, 1, [3, 9], [2, 8]);
    sets(&mut all, 2, [3, 9], [4, 7]);
    has_list(&mut all, 1, 0x1234);
    has_list(&mut all, 2, 0);
    all.does([SET_ROBUST_LIST, 0x5678, 24]);
    has_list(&mut all, 2, 0x5678);
    has_list(&mut all, 1, 0x1234);
    all.ends();
    let begins = all.here();
    sets(&mut all, 1, [0, u64::MAX], [3, 9]);
    all.does([SET_ROBUST_LIST, 0x1234, 24]);
    all.forks(child, 2);
    // It has ended, and nobody has waited for it.
    all.does(looks_at(2));
    sets(&mut all, 2, [4, 7], [0, 6]);
    has_list(&mut all, 2, 0);
    all.does(who(0, 0));
    all.finds(&[2, 8]);
    has_list(&mut all, 0, 0x1234);
    all.waits_for_a_good_one(2);
    all.puts(&[1, 1]);
    for call in [who(2, TAKES), who(2, 0), list(2)] {
        all.asks(call, Errno::ESRCH.into())
    }
    all.does(who(0, 0));
    all.finds(&[2, 8]);
    all.ends();
    alone("a_call_about_a_relative_finds_it", || {
        assert_eq!(
            gaps_of(&all, begins),
            Gaps::NONE,
            "nothing here is unwritten"
        )
    })
}
/// A child is the last one that has an output, and it ends while its parent sleeps in a wait. The host hears that the output is
/// closed, and only then does the parent wake. If it were the other way round, the parent could tell the host something first.
///
/// On real Linux (6.12, x86-64), a parent that had waited for its child found the end of that one's pipe each time, in 60,000
/// rounds. There is no pipe here yet, so no program can ask both.
#[test]
fn a_childs_output_closes_beside_its_parent() {
    closes_beside_its_parent("a_childs_output_closes_beside_its_parent", None)
}
/// The same for a child with so many descriptors that its end closes them in several stretches. The output has the lowest number but
/// one, so it's among the last.
#[test]
fn the_last_of_many_closes_beside_the_parent() {
    closes_beside_its_parent("the_last_of_many_closes_beside_the_parent", Some(304))
}
/// Beside the output, its input has all numbers up to this one.
fn closes_beside_its_parent(name: &str, last: Option<u32>) {
    let mut all = Family::new();
    let child = all.here();
    all.comes_to(FIRST);
    all.ends();
    let begins = all.here();
    if let Some(last) = last {
        all.fills(3, last)
    }
    all.forks(child, 2);
    all.asks([CLOSE, 1, 0], ().into());
    all.waits_for_a_good_one(2);
    all.ends();
    alone(name, || {
        let (mut host, mut slow) = (linux(), Slow::new(PAGE));
        host.hold(FIRST);
        launch_linux(&mut host, 1, [0, 1, 0], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        let childs = only_one_is_at(&host, FIRST);
        assert_eq!(slow.open.len(), 1, "the child still has the output");
        host.hold_waker(childs);
        host.let_go(FIRST);
        // Either the host hears something, or nobody can go on.
        let next = host.next_request();
        let next =
            next.expect("the parent wakes, and the child's output is still open for the host");
        slow.take(&mut host, next);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.closed, [[0; 0]], "the output is closed");
        let held = host.held();
        assert_eq!(
            held.len(),
            1,
            "somebody is about to wake the parent: {held:x?}"
        );
        host.let_go_waker(childs);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news.last(), Some(&(1, EXITED)), "how the parent ended");
        stop(host)
    })
}
/// The highest number goes first when a process ends. So whoever has heard the end of one pipe finds that of another one too, if a
/// higher number led there. The child has both, and its parent sleeps at the low one. Its end wakes the parent, and just then the
/// child's CPU stops. Meanwhile a brother ends, so the parent has that one's CPU, and looks at the high one without a wait.
#[test]
fn whoever_hears_of_a_low_end_finds_the_high_one() {
    let mut all = Family::new();
    let child = all.here();
    all.comes_to(FIRST);
    all.ends();
    let brother = all.here();
    all.comes_to(SECOND);
    all.ends();
    let begins = all.here();
    // It has no pipe, because there is none yet.
    all.forks(brother, 2);
    all.pipes(OWN, 0, THERE_AND_BACK[0]);
    all.pipes(OWN, NONBLOCK.into(), THERE_AND_BACK[1]);
    all.forks(child, 3);
    let [low, high] = THERE_AND_BACK;
    all.asks([CLOSE, low[1].into(), 0], ().into());
    all.asks([CLOSE, high[1].into(), 0], ().into());
    all.moves(READ, [low[0], 8], OWN, bytes(0));
    all.moves(READ, [high[0], 8], OWN, bytes(0));
    all.waits_for_a_good_one(2);
    all.waits_for_a_good_one(3);
    all.ends();
    alone("whoever_hears_of_a_low_end_finds_the_high_one", || {
        let (mut host, mut slow) = (linux(), Slow::new(PAGE));
        [FIRST, SECOND].into_iter().for_each(|at| host.hold(at));
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        let held = host.held();
        let at = |place| {
            held.iter()
                .find(|(_, at)| *at == place)
                .map(|(cpu, _)| *cpu)
        };
        let (childs, _) = (
            at(FIRST).expect("the child"),
            at(SECOND).expect("its brother"),
        );
        host.hold_waker(childs);
        host.let_go(FIRST);
        slow.serve(&mut host, |_, _| ());
        let wakes = host
            .held()
            .iter()
            .any(|(cpu, at)| *cpu == childs && *at != SECOND);
        assert!(wakes, "the child is about to wake its parent");
        host.let_go(SECOND);
        slow.serve(&mut host, |_, _| ());
        host.let_go_waker(childs);
        slow.serve(&mut host, |_, _| ());
        let well = slow.news.last() == Some(&(1, EXITED));
        assert!(
            well,
            "the high end has gone before the low one: {:?}",
            slow.news
        );
        stop(host)
    })
}
/// The same on real Linux, each time in a process of its own. There a file goes by the highest number that it has: so if one has the
/// highest and the lowest, it goes before all that lie in between. Here its lowest one counts, see `docs/linux.md`.
///
/// Asked by hand too, on 6.12 (x86-64), with 3,000 files between each two numbers: the one with the higher number ended first in
/// 132 of 150 rounds, and in 18 the two were found together. With the highest and the lowest it was 122 and 28.
#[test]
#[cfg(target_os = "linux")]
fn linux_ends_the_highest_number_first() {
    const NUMBERS: [libc::c_int; 3] = [100, 400, 700];
    let [low, middle, high] = NUMBERS;
    // Where the two are, and the first one ends first.
    let rounds = [(&[high][..], &[low][..]), (&[low, high], &[middle])];
    alone("linux_ends_the_highest_number_first", || {
        for round in 0..400 {
            let (first, second) = rounds[round % 2];
            let [(hears_first, first_end), (mut hears_second, second_end)] =
                [(); 2].map(|()| std::io::pipe().expect("a pipe"));
            let (hears_go, mut go) = std::io::pipe().expect("a pipe");
            let ends = [
                (first_end.as_raw_fd(), first),
                (second_end.as_raw_fd(), second),
            ];
            // SAFETY: the child only makes calls that are safe after a fork.
            let child = unsafe {
                let child = libc::fork();
                if child == 0 {
                    let made = (low..=high).all(|to| {
                        if let Some((end, _)) = ends.iter().find(|(_, all)| all.contains(&to)) {
                            return libc::dup2(*end, to) == to;
                        }
                        // Each of the others is a file of its own.
                        let null = libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY);
                        libc::dup2(null, to) == to && libc::close(null) == 0
                    });
                    let gone = ends.iter().all(|(end, _)| libc::close(*end) == 0);
                    // Its parent has let go of both by then. If it did that while we end, it could be the last one that has the
                    // second, and close it before we come to the first.
                    let mut word = 0_u8;
                    let goes = libc::read(hears_go.as_raw_fd(), (&raw mut word).cast(), 1) == 1;
                    libc::_exit((!made || !gone || !goes).into())
                }
                child
            };
            assert!(child > 0, "a child");
            drop((first_end, second_end));
            go.write_all(b"x").expect("the child waits for it");
            let mut all = Vec::new();
            hears_second.read_to_end(&mut all).expect("its end");
            let mut there = libc::pollfd {
                fd: hears_first.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: one record, and it's ours.
            let found = unsafe { libc::poll(&mut there, 1, 0) };
            assert_eq!(
                (found, there.revents),
                (1, libc::POLLHUP),
                "{first:?} went before {second:?}"
            );
            let mut status = 0;
            // SAFETY: our own child, and a place for its status.
            let waited = unsafe { libc::waitpid(child, &mut status, 0) };
            assert_eq!((waited, status), (child, 0), "the child had all numbers");
        }
    })
}
/// clock_gettime(2) has their names.
const MONOTONIC: [u64; 4] = [1, 4, 7, 9];
const REALTIME: [u64; 3] = [0, 8, 11];
const MONOTONIC_COARSE: u64 = 6;
const REALTIME_COARSE: u64 = 5;
/// When the clock stands still: after a day and some hours, and a tick.
const THEN: Ticks = Ticks(100_000 * FakeCpu::HZ + 1);
/// The same as seconds and nanoseconds. The tick is 41 2/3 ns, and nobody has reached the 42nd yet.
const SINCE_ZERO: [u64; 2] = [100_000, 41];
/// The same since 1970: `FakeCpu::WALL` is 1,600,000,000 s and 123,456,789 ns.
const SINCE_1970: [u64; 2] = [1_600_100_000, 123_456_830];
/// What the wall clock shows at zero, in whole seconds, and what is behind them.
const SECONDS_AT_ZERO: u64 = SINCE_1970[0] - SINCE_ZERO[0];
const NANOS_AT_ZERO: u64 = SINCE_1970[1] - SINCE_ZERO[1];
impl Family {
    /// This clock has to show that.
    fn sees(&mut self, clock: u64, time: [u64; 2]) {
        self.does([CLOCK_GETTIME, clock, GIVES.into()]);
        self.finds(&time)
    }
    /// So many words get [`NOT_YET`], where a call will write its record.
    fn empties(&mut self, words: usize) {
        let places = (GIVES.into()..).step_by(8).take(words);
        self.0.extend(places.map(|at| Step::Store(at, NOT_YET)))
    }
}
/// No clock shows this.
const NOT_YET: u64 = u64::MAX;
/// On this machine the clock stands at [`THEN`].
fn linux_then(cpus: u32) -> Host {
    at_that_time(linux_with(cpus))
}
fn at_that_time(mut host: Host) -> Host {
    let Ticks(now) = host.stop_the_clock();
    host.time_passes(Ticks(THEN.0 - now));
    host
}
/// Runs it on such a machine. Returns what was counted.
fn gaps_then(all: &Family, begins: Begin) -> Gaps {
    let mut one = OneByOne::on(linux_then(2));
    let gaps = one.gaps_of(all, begins);
    stop(one.host);
    gaps
}
/// There are two clocks, and all others but the coarse ones are one of them. `clocks` compares them with each other on real Linux too, but it can't
/// know what time it is.
#[test]
fn each_clock_shows_its_time() {
    let mut all = Family::new();
    let begins = all.here();
    MONOTONIC
        .iter()
        .for_each(|&clock| all.sees(clock, SINCE_ZERO));
    REALTIME
        .iter()
        .for_each(|&clock| all.sees(clock, SINCE_1970));
    all.ends();
    alone("each_clock_shows_its_time", || {
        assert_eq!(
            gaps_then(&all, begins),
            Gaps::NONE,
            "nothing here is unwritten"
        )
    })
}
/// The two coarse clocks go on only every 4 ms, and both at the same moment. Until then they show what the fine ones showed at that moment,
/// so they are never ahead. `clocks` asks real Linux whether one is ahead, and it can't know when they go on.
#[test]
fn a_coarse_clock_stands_still_between_two_steps() {
    const STEP: u64 = FakeCpu::HZ / 250;
    /// Since the counter was 0, in seconds and nanoseconds.
    type Sees = [u64; 2];
    let all: [(&str, u64, Sees, Sees); 5] = [
        ("a tick behind a step", 0, SINCE_ZERO, [100_000, 0]),
        (
            "a tick before the next",
            STEP - 2,
            [100_000, 3_999_958],
            [100_000, 0],
        ),
        ("at the next", 1, [100_000, 4_000_000], [100_000, 4_000_000]),
        (
            "in the last of a second",
            250 * STEP - STEP - 1,
            [100_000, 999_999_958],
            [100_000, 996_000_000],
        ),
        ("in the next second", 1, [100_001, 0], [100_001, 0]),
    ];
    alone("a_coarse_clock_stands_still_between_two_steps", || {
        let mut one = OneByOne::on(linux_then(2));
        for (name, passes, fine, coarse) in all {
            one.host.time_passes(Ticks(passes));
            let on_the_wall = |[its, rest]: Sees| {
                let nanos = NANOS_AT_ZERO + rest;
                let (whole, rest) = (nanos / 1_000_000_000, nanos % 1_000_000_000);
                [SECONDS_AT_ZERO + its + whole, rest]
            };
            let mut all = Family::new();
            let begins = all.here();
            all.sees(MONOTONIC[0], fine);
            all.sees(MONOTONIC_COARSE, coarse);
            all.sees(REALTIME_COARSE, on_the_wall(coarse));
            all.ends();
            let (end, gaps) = one.goes_through(&all, begins, &[]);
            assert_eq!(end, EXITED, "{name}: how the parent ended");
            assert_eq!(gaps, Gaps::NONE, "{name}")
        }
        stop(one.host)
    })
}
/// A program can go on at another CPU at any time. So all of them show the same time, and here it stands still: a parent on one CPU
/// and its child on the other one see the same.
#[test]
fn a_clock_never_goes_back() {
    let look = |all: &mut Family| {
        all.sees(MONOTONIC[0], SINCE_ZERO);
        all.sees(REALTIME[0], SINCE_1970)
    };
    let mut all = Family::new();
    let child = all.here();
    all.comes_to(SECOND);
    look(&mut all);
    all.ends();
    let begins = all.here();
    all.forks(child, 2);
    all.comes_to(FIRST);
    look(&mut all);
    all.waits_for_a_good_one(2);
    all.ends();
    alone("a_clock_never_goes_back", || {
        let mut host = linux_then(2);
        let mut slow = Slow::new(PAGE);
        [FIRST, SECOND].into_iter().for_each(|at| host.hold(at));
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        let held = host.held();
        let [(one, _), (other, _)] = held[..] else {
            panic!("both are there: {held:?}")
        };
        assert_ne!(one, other, "each has a CPU of its own");
        for at in [FIRST, SECOND] {
            host.let_go(at);
            slow.serve(&mut host, |_, _| ())
        }
        assert_eq!(slow.news.last(), Some(&(1, EXITED)), "how the parent ended");
        stop(host)
    })
}
/// clock_getres(2). For the coarse ones it says what Debian's kernel says.
#[test]
fn a_clock_says_how_fine_it_is() {
    let mut all = Family::new();
    let begins = all.here();
    let coarse = [MONOTONIC_COARSE, REALTIME_COARSE];
    for clock in MONOTONIC.into_iter().chain(REALTIME).chain(coarse) {
        let step = if coarse.contains(&clock) {
            4_000_000
        } else {
            1
        };
        all.does([CLOCK_GETRES, clock, GIVES.into()]);
        all.finds(&[0, step])
    }
    all.ends();
    alone("a_clock_says_how_fine_it_is", || {
        assert_eq!(
            gaps_then(&all, begins),
            Gaps::NONE,
            "nothing here is unwritten"
        )
    })
}
/// EINVAL for the clock, and EFAULT for the place only if there is such a clock. `clock_getres` needs no place.
#[test]
fn a_bad_clock_comes_before_a_bad_place() {
    /// A user address, and nothing is there.
    const NOWHERE: u64 = 0x1000;
    let mut all = Family::new();
    let begins = all.here();
    for (call, without) in [
        (CLOCK_GETTIME, Errno::EFAULT.into()),
        (CLOCK_GETRES, ().into()),
    ] {
        for clock in [10, 12, 15, 1000] {
            for at in [0, NOWHERE, GIVES.into()] {
                all.asks([call, clock, at], Errno::EINVAL.into())
            }
        }
        all.asks([call, MONOTONIC[0], NOWHERE], Errno::EFAULT.into());
        all.asks([call, MONOTONIC[0], 0], without)
    }
    all.ends();
    alone("a_bad_clock_comes_before_a_bad_place", || {
        assert_eq!(
            gaps_then(&all, begins),
            Gaps::NONE,
            "nothing here is unwritten"
        )
    })
}
/// gettimeofday(2) and time(2) round down what the wall clock shows, and leave alone what is behind their records. Nobody is in any
/// time zone here.
#[test]
fn the_older_calls_show_the_wall_clock() {
    const ZONE: u64 = GIVES as u64 + 16;
    let [seconds, nanoseconds] = SINCE_1970;
    let answer = Seconds::from(WallTime(0).saturating_add(Duration::from_secs(seconds)));
    let mut all = Family::new();
    let begins = all.here();
    all.empties(4);
    all.does([GETTIMEOFDAY, GIVES.into(), ZONE]);
    all.finds(&[seconds, nanoseconds / 1_000, 0, NOT_YET]);
    all.empties(2);
    all.asks([TIME, GIVES.into(), 0], answer.into());
    all.finds(&[seconds, NOT_YET]);
    // Without a place too.
    all.asks([TIME, 0, 0], answer.into());
    all.does([GETTIMEOFDAY, 0, 0]);
    all.ends();
    alone("the_older_calls_show_the_wall_clock", || {
        assert_eq!(
            gaps_then(&all, begins),
            Gaps::NONE,
            "nothing here is unwritten"
        )
    })
}
/// The time comes first. So a program has it even if the zone finds no place, and has no zone if the time finds none.
#[test]
fn a_bad_place_for_the_zone_keeps_the_time() {
    /// A user address, and nothing is there.
    const NOWHERE: u64 = 0x1000;
    let [seconds, nanoseconds] = SINCE_1970;
    let mut all = Family::new();
    let begins = all.here();
    all.empties(2);
    all.asks([GETTIMEOFDAY, GIVES.into(), NOWHERE], Errno::EFAULT.into());
    all.finds(&[seconds, nanoseconds / 1_000]);
    all.empties(2);
    all.asks([GETTIMEOFDAY, NOWHERE, GIVES.into()], Errno::EFAULT.into());
    all.finds(&[NOT_YET]);
    all.asks([GETTIMEOFDAY, 0, NOWHERE], Errno::EFAULT.into());
    all.asks([TIME, NOWHERE, 0], Errno::EFAULT.into());
    all.ends();
    alone("a_bad_place_for_the_zone_keeps_the_time", || {
        assert_eq!(
            gaps_then(&all, begins),
            Gaps::NONE,
            "nothing here is unwritten"
        )
    })
}
/// How long the process has had a CPU, and how long the thread.
pub(crate) const CPU_TIMES: [u64; 2] = [2, 3];
/// The clock of process 1, as `clocks` in this crate works it out.
const OF_PROCESS_1: u64 = (-6i32 - 8).cast_unsigned() as u64;
impl Family {
    /// It has worked for so many seconds, and so has its only thread.
    fn has_worked(&mut self, seconds: u64) {
        for clock in CPU_TIMES {
            self.sees(clock, [seconds, 0])
        }
    }
}
/// There is one CPU. A parent has it for a second, and its child waits for it. Then its slice is over. The child has the CPU for another
/// second, and now the parent waits. The clock moves only then, so each of them has worked for exactly one, and the
/// child sees that on its parent's clock too. `worked` asks real Linux, where
/// nobody can hold them like this.
#[test]
fn only_a_cpu_makes_time() {
    let mut all = Family::new();
    let child = all.here();
    all.has_worked(0);
    all.comes_to(SECOND);
    all.has_worked(1);
    all.sees(OF_PROCESS_1, [1, 0]);
    all.ends();
    let begins = all.here();
    all.has_worked(0);
    all.forks(child, 2);
    all.comes_to(FIRST);
    all.has_worked(1);
    all.waits_for_a_good_one(2);
    all.ends();
    alone("only_a_cpu_makes_time", || {
        let mut host = linux_then(1);
        let mut slow = Slow::new(PAGE);
        [FIRST, SECOND].into_iter().for_each(|at| host.hold(at));
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        for at in [FIRST, SECOND] {
            only_one_is_at(&host, at);
            host.time_passes(Ticks(FakeCpu::HZ));
            host.let_go(at);
            slow.serve(&mut host, |_, _| ())
        }
        assert_eq!(slow.news.last(), Some(&(1, EXITED)), "how the parent ended");
        stop(host)
    })
}
/// A child works for a second and ends. It has said what it has used, and is still on its CPU for two more. Its parent looks at the child's
/// clock then, and again once the child has left.
#[test]
fn a_clock_never_goes_back_at_the_end() {
    /// clock_getcpuclockid(3).
    const OF_PROCESS_2: u64 = (!2u32 << 3 | 2) as u64;
    const THIRD: u64 = SECOND + 8;
    let mut all = Family::new();
    let child = all.here();
    all.comes_to(SECOND);
    all.ends();
    let begins = all.here();
    all.forks(child, 2);
    all.comes_to(FIRST);
    all.sees(OF_PROCESS_2, [1, 0]);
    all.comes_to(THIRD);
    all.sees(OF_PROCESS_2, [1, 0]);
    all.waits_for_a_good_one(2);
    all.ends();
    alone("a_clock_never_goes_back_at_the_end", || {
        let (mut host, mut slow) = (linux_then(2), Slow::new(PAGE));
        for at in [FIRST, SECOND, THIRD, Host::AFTER_THE_LAST_COUNT] {
            host.hold(at)
        }
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        let both_at = |host: &Host, want: [u64; 2]| {
            let mut held: Vec<_> = host.held().iter().map(|&(_, at)| at).collect();
            held.sort_unstable();
            let mut want = Vec::from(want);
            want.sort_unstable();
            assert_eq!(held, want, "where the two are")
        };
        both_at(&host, [FIRST, SECOND]);
        host.time_passes(Ticks(FakeCpu::HZ));
        host.let_go(SECOND);
        slow.serve(&mut host, |_, _| ());
        both_at(&host, [FIRST, Host::AFTER_THE_LAST_COUNT]);
        host.time_passes(Ticks(2 * FakeCpu::HZ));
        host.let_go(FIRST);
        slow.serve(&mut host, |_, _| ());
        both_at(&host, [THIRD, Host::AFTER_THE_LAST_COUNT]);
        host.let_go(Host::AFTER_THE_LAST_COUNT);
        slow.serve(&mut host, |_, _| ());
        only_one_is_at(&host, THIRD);
        host.let_go(THIRD);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news.last(), Some(&(1, EXITED)), "how the parent ended");
        stop(host)
    })
}
/// A parent sleeps until its child has worked for a second, on another CPU.
#[test]
fn a_sleep_makes_no_time() {
    let mut all = Family::new();
    let child = all.here();
    all.comes_to(FIRST);
    all.has_worked(1);
    all.ends();
    let begins = all.here();
    all.forks(child, 2);
    all.waits_for_a_good_one(2);
    all.has_worked(0);
    all.ends();
    alone("a_sleep_makes_no_time", || {
        let mut host = linux_then(2);
        let mut slow = Slow::new(PAGE);
        host.hold(FIRST);
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        // Then the parent sleeps, and the child is there.
        slow.serve(&mut host, |_, _| ());
        only_one_is_at(&host, FIRST);
        host.time_passes(Ticks(FakeCpu::HZ));
        host.let_go(FIRST);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news.last(), Some(&(1, EXITED)), "how the parent ended");
        stop(host)
    })
}
/// Where a process is about to end, which has something in the page there. So nothing takes it into the kernel in between, where it
/// might look at the clock too.
const ENDS: u64 = SECOND + 8;
/// One CPU, and no alarm rings. A sleeper's time has come when process 2 comes to [`ENDS`] and ends. That takes a while, and the end
/// looks at the clock in the middle of it. So the sleeper is ready first, and its program loads before that one's parent comes to
/// [`SECOND`]. If the end looked only once it's over, the parent would come first.
fn a_sleeper_comes_before_the_parent(name: &str, all: &Family, begins: Begin) {
    alone(name, || {
        let mut host = boot_with(1, RAM, |record, cpu| {
            run::<FakeCpu>(record, cpu, |kinds, at| {
                kinds.link::<Linux<_>>(at)?;
                kinds.add(at, Sleeper::default())
            })
        });
        let mut slow = Slow::new(PAGE);
        // Kept stopped under short-slices.sh / CARRICK_FAKE_CLOCK=run.
        host.stop_the_clock();
        launch_as(&mut host, SLEEPER, 1, [0; 3], &code(&[LEAVE]));
        host.hold(FIRST);
        launch_linux(&mut host, 2, [0; 3], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        only_one_is_at(&host, FIRST);
        host.hold(ENDS);
        host.let_go(FIRST);
        slow.serve(&mut host, |_, _| ());
        only_one_is_at(&host, ENDS);
        assert_eq!(slow.news, [(2, News::Loaded)], "the sleeper sleeps");
        host.time_passes(HOUR);
        host.hold(SECOND);
        host.let_go(ENDS);
        slow.serve(&mut host, |_, _| ());
        only_one_is_at(&host, SECOND);
        // Not how far it has come since. The host's answer to this very report may send it behind the parent.
        let goes_first = slow.news.contains(&(1, News::Loaded));
        assert!(goes_first, "the parent goes on before the sleeper");
        host.let_go(SECOND);
        slow.serve(&mut host, |_, _| ());
        for job in [(1, EXITED), (2, EXITED)] {
            assert!(slow.news.contains(&job), "it didn't end well: {job:?}")
        }
        stop(host)
    })
}
/// The child has 304 descriptors. One of the lowest is a pipe's, and its parent waits for that. The end closes them in several
/// stretches, the highest first.
#[test]
fn an_end_with_many_files_looks_at_the_clock() {
    let [reads, writes] = [3, 4];
    let mut all = Family::new();
    let child = all.here();
    all.comes_to(FIRST);
    all.comes_to(ENDS);
    all.ends();
    let begins = all.here();
    all.pipes(OWN + 16, 0, [reads, writes]);
    all.fills(5, 304);
    // If it were interrupted before it sleeps at the pipe, it would stand in the queue before the sleeper.
    alone_with_its_cpu(&mut all);
    all.forks(child, 2);
    all.asks([CLOSE, writes.into(), 0], ().into());
    all.moves(READ, [reads, 100], OWN + 32, bytes(0));
    all.comes_to(SECOND);
    all.waits_for_a_good_one(2);
    all.ends();
    a_sleeper_comes_before_the_parent("an_end_with_many_files_looks_at_the_clock", &all, begins)
}
/// The child has children of its own, more than change their parent in one hold. All of them have ended. Its parent waits for its end,
/// and hears of that in the last hold.
#[test]
fn an_end_with_many_children_looks_at_the_clock() {
    let [reads, writes] = [3, 4];
    let mut all = Family::new();
    let grandchild = all.here();
    all.ends();
    let child = all.here();
    all.pipes(OWN + 16, 0, [reads, writes]);
    (3..3 + 20).for_each(|number| all.forks(grandchild, number));
    // The pipe ends with the last of them.
    all.asks([CLOSE, writes.into(), 0], ().into());
    all.moves(READ, [reads, 100], OWN + 32, bytes(0));
    all.comes_to(FIRST);
    all.comes_to(ENDS);
    all.ends();
    let begins = all.here();
    alone_with_its_cpu(&mut all);
    all.forks(child, 2);
    all.waits_for_a_good_one(2);
    all.comes_to(SECOND);
    all.ends();
    a_sleeper_comes_before_the_parent("an_end_with_many_children_looks_at_the_clock", &all, begins)
}
/// A child becomes another program while its parent sleeps in a wait for it. It stays the same process: it has its number, its
/// parent and its own child, which the new program waits for. So its parent goes on sleeping until the new program ends:
/// execve(2).
///
/// It's the last one that has an output, and that has close-on-exec. The host hears that it's closed before the new program does
/// anything.
#[test]
fn a_child_becomes_another_beside_its_parent() {
    const CLOSES_ON_EXEC: u32 = 0o2_000_000;
    const GET_MARK: u64 = 1;
    const THIRD: u64 = SECOND + 8;
    let new = Fd::new(3).expect("a descriptor");
    let mut other = Family::new();
    let begins = other.here();
    other.comes_to(SECOND);
    other.asks([FCNTL, 3, GET_MARK], Errno::EBADF.into());
    other.asks([FCNTL, 0, GET_MARK], CloseOnExec(false).into());
    other.is_told(GETPID, 2);
    other.is_told(GETPPID, 1);
    other.waits_for_a_good_one(3);
    other.waits_for_nobody();
    other.ends();
    let other = file(&[], &other.0, begins.0);

    let mut all = Family::new();
    let grandchild = all.here();
    all.ends();
    let child = all.here();
    all.forks(grandchild, 3);
    all.comes_to(FIRST);
    all.asks([EXECVE, FAR, 0], ().into());
    let begins = all.here();
    all.asks([DUP3, with_a_third(1, CLOSES_ON_EXEC), 3], new.into());
    all.asks([CLOSE, 1, 0], ().into());
    all.forks(child, 2);
    all.asks([CLOSE, 3, 0], ().into());
    all.waits_for_a_good_one(2);
    all.comes_to(THIRD);
    all.waits_for_nobody();
    all.ends();
    let first = file(b"/other\0", &all.0, begins.0);

    let files = [
        File::unnamed(&first),
        File {
            path: c"/other",
            ..File::unnamed(&other)
        },
    ];
    let payload = linux_files(Features::default(), &files);
    alone("a_child_becomes_another_beside_its_parent", || {
        let (mut host, mut slow) = (linux(), Slow::new(PAGE));
        [FIRST, SECOND, THIRD]
            .into_iter()
            .for_each(|at| host.hold(at));
        launch_linux(&mut host, 1, [0, 1, 0], &payload);
        slow.serve(&mut host, |_, _| ());
        only_one_is_at(&host, FIRST);
        assert_eq!(slow.open.len(), 1, "the child still has the output");
        host.let_go(FIRST);
        slow.serve(&mut host, |_, _| ());
        only_one_is_at(&host, SECOND);
        assert_eq!(
            slow.closed,
            [[0; 0]],
            "the new program can't have the output"
        );
        host.let_go(SECOND);
        slow.serve(&mut host, |_, _| ());
        only_one_is_at(&host, THIRD);
        host.let_go(THIRD);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news.last(), Some(&(1, EXITED)), "how the parent ended");
        stop(host)
    })
}
fn bytes(n: usize) -> Answer {
    ByteCount::capped(n).into()
}
const THERE_AND_BACK: [[u32; 2]; 2] = [[3, 4], [5, 6]];
/// Two pipes, and a child that has all four ends as well. Each of the two closes what it doesn't need. The parent writes, the
/// child reads and ends, and the parent finds the end of the other pipe: pipe(7), and what a shell does all day.
///
/// The child sleeps before there is a byte, and the parent sleeps until the child has gone.
#[test]
fn a_child_reads_what_its_parent_writes() {
    const WORD: u64 = 0x1234_5678_9abc_def0;
    const LEN: u32 = 8;
    let [there, back] = THERE_AND_BACK;
    let (place, buffer) = (OWN + 16, OWN + 24);
    let mut all = Family::new();
    let child = all.here();
    all.asks([CLOSE, there[1].into(), 0], ().into());
    all.asks([CLOSE, back[0].into(), 0], ().into());
    all.moves(READ, [there[0], LEN], place, bytes(8));
    all.finds_at(place, WORD);
    all.comes_to(FIRST);
    all.ends();
    let begins = all.here();
    all.pipes(OWN, 0, there);
    all.pipes(OWN + 8, 0, back);
    all.forks(child, 2);
    all.asks([CLOSE, there[0].into(), 0], ().into());
    all.asks([CLOSE, back[1].into(), 0], ().into());
    all.comes_to(SECOND);
    all.0.push(Step::Store(place, WORD));
    all.moves(WRITE, [there[1], LEN], place, bytes(8));
    all.moves(READ, [back[0], LEN], buffer, bytes(0));
    all.waits_for_a_good_one(2);
    all.ends();
    alone("a_child_reads_what_its_parent_writes", || {
        in_this_order(all, begins, &[SECOND, FIRST])
    })
}
/// How a parent hears whether its child has become another program: a pipe, and the child's end has close-on-exec. If `execve`
/// fails, the child still has it and says why. If not, that end goes with the old program, and the parent finds the end of the
/// pipe while the new program is still there. Many libraries that start programs do it like that.
#[test]
fn a_pipe_says_that_a_child_is_another_program() {
    const CLOSES_ON_EXEC: u64 = 0o2_000_000;
    const GET_MARK: u64 = 1;
    const THIRD: u64 = SECOND + 8;
    const BAD: &[u8] = b"/bad\0";
    let word = OWN + 16;
    let mut other = Family::new();
    let begins = other.here();
    other.comes_to(SECOND);
    other.asks([FCNTL, 4, GET_MARK], Errno::EBADF.into());
    other.ends();
    let other = file(&[], &other.0, begins.0);

    let mut all = Family::new();
    let child = all.here();
    all.asks([CLOSE, 3, 0], ().into());
    all.asks([EXECVE, FAR, 0], Errno::ENOEXEC.into());
    all.0.push(Step::Store(word, 8));
    all.moves(WRITE, [4, 8], word, bytes(8));
    all.comes_to(FIRST);
    all.asks([EXECVE, FAR + BAD.len() as u64, 0], ().into());
    let begins = all.here();
    all.pipes(OWN, CLOSES_ON_EXEC, [3, 4]);
    all.forks(child, 2);
    all.asks([CLOSE, 4, 0], ().into());
    all.moves(READ, [3, 100], word, bytes(8));
    all.finds_at(word, 8);
    all.moves(READ, [3, 100], word, bytes(0));
    all.comes_to(THIRD);
    all.waits_for_a_good_one(2);
    all.ends();
    let first = file(&[BAD, b"/other\0"].concat(), &all.0, begins.0);

    let named = |path, bytes| File {
        path,
        ..File::unnamed(bytes)
    };
    let files = [
        File::unnamed(&first),
        named(c"/bad", b"no program"),
        named(c"/other", &other),
    ];
    let payload = linux_files(Features::default(), &files);
    alone("a_pipe_says_that_a_child_is_another_program", || {
        let (mut host, mut slow) = (linux(), Slow::new(PAGE));
        [FIRST, SECOND, THIRD]
            .into_iter()
            .for_each(|at| host.hold(at));
        launch_linux(&mut host, 1, [0; 3], &payload);
        slow.serve(&mut host, |_, _| ());
        // The parent has read that the first one failed, and sleeps in the pipe again.
        only_one_is_at(&host, FIRST);
        host.let_go(FIRST);
        slow.serve(&mut host, |_, _| ());
        let mut held: Vec<_> = host.held().into_iter().map(|(_, at)| at).collect();
        held.sort();
        assert_eq!(held, [SECOND, THIRD], "the new program and its parent");
        host.let_go(THIRD);
        host.let_go(SECOND);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news.last(), Some(&(1, EXITED)), "how the parent ended");
        stop(host)
    })
}
/// A program sleeps, and its CPU has nothing else to do. Then the program goes on at another one, and ends there. The first CPU still
/// sleeps, and if it had kept the program's space, that memory would never come back.
///
/// Whoever wakes the program wants to wake its old CPU, and stops just before that. A brother ends meanwhile, and so another CPU
/// takes the program. The brother has its CPU before the program is there, or it could take the one where the program slept.
///
/// It counts while the parent is still held there. Afterwards somebody else may come to that CPU, the parent or a thread of the kernel's
/// own, and then the space goes.
#[test]
fn an_idle_cpu_keeps_no_space() {
    const THIRD: u64 = SECOND + 8;
    /// So many pages the program has for itself, there.
    const PAGES: u32 = 16;
    const PLACE: u32 = 0x1000_0000;
    const LEN: u32 = PAGE as u32;
    let (word, there) = (OWN + 16, [3, 4]);
    let mut all = Family::new();
    let sleeper = all.here();
    let steps = (0..PAGES).map(|n| Step::Store(u64::from(PLACE + n * LEN), 1));
    all.0.extend(steps);
    all.moves(READ, [there[0], 8], word, bytes(8));
    all.ends();
    let brother = all.here();
    all.comes_to(SECOND);
    all.ends();
    let begins = all.here();
    all.pipes(OWN, 0, there);
    all.maps([PLACE, PAGES * LEN], 3, 0, true);
    all.forks(brother, 2);
    all.comes_to(THIRD);
    all.forks(sleeper, 3);
    all.comes_to(FIRST);
    all.asks([KILL, 3, SIGKILL], ().into());
    all.waits_for_a_good_one(2);
    all.waits_for_one_that(3, SIGKILL);
    all.ends();
    let program = file(&[], &all.0, begins.0);
    let payload = linux_files(Features::default(), &[File::unnamed(&program)]);
    alone("an_idle_cpu_keeps_no_space", || {
        let (mut host, mut slow) = (linux_with(3), Slow::new(PAGE));
        let holds = [FIRST, SECOND, THIRD];
        holds.into_iter().for_each(|at| host.hold(at));
        launch_linux(&mut host, 1, [0; 3], &payload);
        slow.serve(&mut host, |_, _| ());
        let held = host.held();
        let has_its_cpu = held.iter().any(|(_, at)| *at == SECOND);
        assert!(has_its_cpu, "the brother is on a CPU: {held:x?}");
        host.let_go(THIRD);
        slow.serve(&mut host, |_, _| ());
        let held = host.held();
        let wakes = held.iter().find(|(_, at)| *at == FIRST);
        let (wakes, _) = *wakes.expect("the parent is about to kill it");
        assert_eq!(held.len(), 2, "only the program sleeps: {held:x?}");
        let had = host.out().frames;
        host.hold_waker(wakes);
        host.let_go(FIRST);
        slow.serve(&mut host, |_, _| ());
        let held = host.held();
        let waits = held.iter().any(|(cpu, at)| *cpu == wakes && *at != FIRST);
        assert!(waits, "it's about to wake the program's CPU: {held:x?}");
        host.let_go(SECOND);
        slow.serve(&mut host, |_, _| ());
        let has = host.out().frames;
        assert!(
            has + u64::from(PAGES) <= had,
            "an idle CPU keeps a program's space: {had} frames, and then {has}"
        );
        host.let_go_waker(wakes);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news.last(), Some(&(1, EXITED)), "how it ended");
        stop(host)
    })
}
/// A program has given its CPU away, and that one stops before it has let go of the program's space. The program goes on at another
/// CPU, fills memory, is refused a page, and ends there. Its pages are back before anybody hears of that. Only its page tables wait for the first
/// CPU, which may still walk them. So whoever wants no more than the pages needn't wait, and whoever needs the tables too has to, and isn't refused.
///
/// The program gives way because a brother waits for a CPU that has been woken and doesn't come yet. Then its own CPU wakes one more
/// for it, and stops just before that. Once the brother's CPU comes, it has both to run, one after the other.
fn wants_pages_beside_a_cpu_that_has_the_space(test: &str, some: u32, waits: bool) {
    const YIELDS: u64 = SECOND;
    const WANTS: u64 = SECOND + 8;
    const WORD: u64 = WANTS + 8;
    /// So many frames there are for everything, and so many pages a program may touch. Those of one are too many.
    const FRAMES: u64 = 46;
    const MANY: u32 = 40;
    const PLACE: u32 = 0x1000_0000;
    const LEN: u32 = PAGE as u32;
    let touches = |all: &mut Family, pages: Range<u32>| {
        let steps = pages.map(|n| Step::Store(u64::from(PLACE + n * LEN), 1));
        all.0.extend(steps)
    };
    let mut all = Family::new();
    let brother = all.here();
    all.moves(READ, [3, 8], WORD, bytes(8));
    all.ends();
    let child = all.here();
    all.comes_to(FIRST);
    all.moves(WRITE, [4, 8], WORD, bytes(8));
    all.comes_to(YIELDS);
    all.asks([SCHED_YIELD, 0, 0], ().into());
    touches(&mut all, 0..MANY);
    all.ends();
    let begins = all.here();
    all.maps([PLACE, MANY * LEN], 3, 0, true);
    all.pipes(OWN, 0, [3, 4]);
    all.forks(brother, 2);
    all.forks(child, 3);
    // From here on that page is its own, and a wait needs no memory for it.
    all.0.push(Step::Store(WORD, 0));
    all.comes_to(WANTS);
    touches(&mut all, 0..some);
    all.waits_for_a_good_one(2);
    all.waits_for_one_that(3, SIGKILL);
    all.ends();
    let program = program(&all.0, begins.0);
    alone(test, || {
        const CPUS: u32 = 4;
        let (mut host, mut slow) = (with_a_thief(CPUS), Slow::new(PAGE));
        let takes = [Step::Call([TAKE_AWAY, FRAMES, 0])];
        launch(&mut host, 1, [0; 3], &code(&takes));
        slow.serve(&mut host, |_, _| ());
        let holds = [FIRST, YIELDS, WANTS];
        holds.into_iter().for_each(|at| host.hold(at));
        launch_linux(&mut host, 2, [0; 3], &program);
        slow.serve(&mut host, |_, _| ());
        let held = host.held();
        let others = (0..CPUS).map(CpuId);
        let others: Vec<_> = others
            .filter(|cpu| held.iter().all(|(one, _)| one != cpu))
            .collect();
        assert_eq!(others.len(), 2, "the parent and its child: {held:x?}");
        others.iter().for_each(|cpu| host.hold_woken(*cpu));
        host.let_go(FIRST);
        slow.serve(&mut host, |_, _| ());
        let held = host.held();
        let its = held.iter().find(|(_, at)| *at == YIELDS);
        let (its, _) = *its.expect("the child is about to give way");
        assert_eq!(held.len(), 3, "its brother's CPU doesn't come: {held:x?}");
        host.hold_waker(its);
        host.let_go(YIELDS);
        slow.serve(&mut host, |_, _| ());
        let held = host.held();
        let stops = held.iter().any(|(cpu, at)| *cpu == its && *at != YIELDS);
        assert!(stops, "the child has given way: {held:x?}");
        let stacks = host.out().stacks;
        others.iter().for_each(|cpu| host.let_go_woken(*cpu));
        slow.serve(&mut host, |_, _| ());
        assert_eq!(host.held().len(), 2, "that CPU, and the parent");
        assert_eq!(host.out().stacks + 2, stacks, "both children have ended");
        host.let_go(WANTS);
        slow.serve(&mut host, |_, _| ());
        let ended = matches!(slow.news.last(), Some((2, News::Ended(_))));
        assert_eq!(
            !ended, waits,
            "whether the parent waits for a CPU that has its child's space"
        );
        host.let_go_waker(its);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news.last(), Some(&(2, EXITED)), "how the parent ended");
        launch(&mut host, 3, [0; 3], &code_of_a_gift());
        slow.serve(&mut host, |_, _| ());
        stop(host)
    })
}
#[test]
fn an_end_gives_its_pages_beside_a_cpu_that_has_the_space() {
    let test = "an_end_gives_its_pages_beside_a_cpu_that_has_the_space";
    wants_pages_beside_a_cpu_that_has_the_space(test, 10, false)
}
/// From 15 to 19 pages it takes the child's tables too. With more, the parent would be refused one at last.
#[test]
fn an_end_waits_for_a_cpu_that_has_the_space() {
    let test = "an_end_waits_for_a_cpu_that_has_the_space";
    wants_pages_beside_a_cpu_that_has_the_space(test, 17, true)
}
/// What the child's brother does once the child has woken it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Brother {
    /// It ends on the CPU that was woken for it.
    EndsThere,
    /// It loses that CPU at the end of its slice, and ends on another one, before the first has left its space.
    LosesItsCpu,
}
/// What the child of the next tests may become. The name of a file of theirs comes after it.
const NEXT: &[u8] = b"/next\0";
/// How it goes on with the child whose CPU keeps its space.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Last {
    Ends,
    /// It becomes another program there, and that one ends.
    BecomesAnother,
    /// It ends, and has made a file and mapped it to write. As long as the mapping is there, the file counts as open to write.
    MapsAFile,
}
/// A child has given its first CPU away, and that one stops before it has let go of the child's space, as it may if the host gives its CPU
/// to somebody else. The child goes on at another CPU, and leaves its space there: it ends, or first becomes another program. Its parent
/// hears of that, and writes to pages that both had. They are its own alone by then, so none is copied. Only the child's page tables have stayed, and the
/// kernel counts that. They are back once that CPU goes on (#5457, #6087).
///
/// How the CPU is stopped is said at [`an_end_waits_for_a_cpu_that_has_the_space`].
///
/// If the child's brother [ends there](Brother::EndsThere), only one CPU goes on. So all others run there one after the other, and nobody
/// can leave a space at another one, whether a slice ends or not (#5484).
fn leaves_its_space_elsewhere(test: &str, childs: Last, brothers: Brother) {
    const YIELDS: u64 = SECOND;
    const WRITES: u64 = SECOND + 8;
    const HELD: u64 = WRITES + 8;
    const WORD: u64 = HELD + 8;
    const PAGES: u32 = 6;
    const PLACE: u32 = 0x1000_0000;
    const LEN: u32 = PAGE as u32;
    const MAPPED: u32 = PLACE + 2 * PAGES * LEN;
    let held = FAR + NEXT.len() as u64;
    let touches = |all: &mut Family| {
        let steps = (0..PAGES).map(|n| Step::Store(u64::from(PLACE + n * LEN), 1));
        all.0.extend(steps)
    };
    let mut all = Family::new();
    let brother = all.here();
    all.moves(READ, [3, 8], WORD, bytes(8));
    all.comes_to(HELD);
    all.ends();
    let child = all.here();
    if childs == Last::MapsAFile {
        const MAKES: u32 = 0o102;
        let path = u32::try_from(held).expect("half a register");
        let open = [
            OPENAT,
            with_a_third(FROM_HERE, MAKES),
            with_a_fourth(path, 0o700),
        ];
        all.asks(open, Fd::new(5).expect("a small one").into());
        let len = with_a_fourth(LEN, FIXED | SHARED);
        let there = UserVa::new(MAPPED.into()).expect("a user address");
        all.asks(
            [with_a_fifth(MMAP, 5), with_a_third(MAPPED, 3), len],
            there.into(),
        )
    }
    all.comes_to(FIRST);
    all.moves(WRITE, [4, 8], WORD, bytes(8));
    all.comes_to(YIELDS);
    all.asks([SCHED_YIELD, 0, 0], ().into());
    if childs == Last::BecomesAnother {
        all.asks([EXECVE, FAR, 0], ().into())
    }
    all.ends();
    let begins = all.here();
    all.maps([PLACE, PAGES * LEN], 3, 0, true);
    touches(&mut all);
    all.pipes(OWN, 0, [3, 4]);
    all.forks(brother, 2);
    all.forks(child, 3);
    all.waits_for_a_good_one(2);
    all.waits_for_a_good_one(3);
    all.comes_to(WRITES);
    touches(&mut all);
    if childs == Last::MapsAFile {
        // It's empty, so that's no program. As long as somebody has it open to write, execve(2) says ETXTBSY.
        all.asks([EXECVE, held, 0], Errno::ENOEXEC.into())
    }
    all.ends();
    let mut next = Family::new();
    let next_begins = next.here();
    next.ends();
    let first = file(&[NEXT, b"/held\0"].concat(), &all.0, begins.0);
    let next = file(&[], &next.0, next_begins.0);
    let next = File {
        path: c"/next",
        ..File::unnamed(&next)
    };
    let files = [File::unnamed(&first), next];
    let first = First {
        path: files[0].path,
        folder: c"/",
        features: Features::default(),
        root: RootIs::Writable,
        mounts: MountList::default(),
    };
    let program = linux_first(&first, &[c"it"], &[], &files);
    alone(test, || {
        const CPUS: u32 = 4;
        let stays = |counts: [u64; Count::ALL]| counts[Count::SpaceStays as usize];
        let (mut host, mut slow) = (linux_with(CPUS), Slow::new(PAGE));
        let holds = [FIRST, YIELDS, WRITES];
        holds.into_iter().for_each(|at| host.hold(at));
        launch_linux(&mut host, 1, [0; 3], &program);
        slow.serve(&mut host, |_, _| ());
        let held = host.held();
        let others = (0..CPUS).map(CpuId);
        let others: Vec<_> = others
            .filter(|cpu| held.iter().all(|(one, _)| one != cpu))
            .collect();
        assert_eq!(held.len(), 1, "only the child is on its CPU: {held:x?}");
        others.iter().for_each(|cpu| host.hold_woken(*cpu));
        host.let_go(FIRST);
        slow.serve(&mut host, |_, _| ());
        let held = host.held();
        let its = held.iter().find(|(_, at)| *at == YIELDS);
        let (its, _) = *its.expect("the child is about to give way");
        let woken = held.iter().filter(|(cpu, _)| *cpu != its);
        let woken: Vec<_> = woken.map(|(cpu, _)| *cpu).collect();
        let &[brothers_cpu] = &woken[..] else {
            panic!("one CPU was woken for its brother: {held:x?}")
        };
        host.hold_waker(its);
        host.let_go(YIELDS);
        slow.serve(&mut host, |_, _| ());
        let held = host.held();
        let stops = held.iter().any(|(cpu, at)| *cpu == its && *at != YIELDS);
        assert!(stops, "the child has given way: {held:x?}");
        let stayed = match brothers {
            Brother::EndsThere => 1,
            Brother::LosesItsCpu => {
                host.stop_the_clock();
                host.hold(HELD);
                host.let_go_woken(brothers_cpu);
                slow.serve(&mut host, |_, _| ());
                let held = host.held();
                assert!(held.contains(&(brothers_cpu, HELD)), "{held:x?}");
                // That CPU stops before its next space, and still has the brother's.
                host.hold_activates(brothers_cpu);
                host.time_passes(Ticks(3 * FakeCpu::HZ / 1000));
                let ended = |host: &Host| host.counts()[Count::SliceEnd as usize];
                let before = ended(&host);
                // A CPU that sleeps may have an old alarm, and that one rings too.
                host.ring_due();
                host.let_go(HELD);
                slow.serve(&mut host, |_, _| ());
                assert_eq!(ended(&host), before + 1, "the brother's slice is over");
                others.iter().for_each(|cpu| host.let_go_woken(*cpu));
                slow.serve(&mut host, |_, _| ());
                assert_eq!(stays(host.counts()), 1, "the brother's space has stayed");
                host.let_go_activates(brothers_cpu);
                2
            }
        };
        host.let_go_woken(brothers_cpu);
        slow.serve(&mut host, |_, _| ());
        let held = host.held();
        let hears = held.iter().any(|(_, at)| *at == WRITES);
        assert!(hears, "the parent has heard of both: {held:x?}");
        let before = host.counts();
        host.let_go(WRITES);
        slow.serve(&mut host, |_, _| ());
        let after = host.counts();
        assert_eq!(stays(before), stayed, "spaces that have stayed");
        let did = [Count::PageCopied, Count::RightBack];
        let did = did.map(|what| after[what as usize] - before[what as usize]);
        assert_eq!(slow.news.last(), Some(&(1, EXITED)), "how the parent ended");
        let had = host.out().frames;
        host.let_go_waker(its);
        slow.serve(&mut host, |_, _| ());
        let has = host.out().frames;
        assert_eq!(
            did,
            [0, u64::from(PAGES)],
            "copies, and rights that came back, while a CPU still has the child's space"
        );
        assert!(
            has < had,
            "the child's tables aren't back: {had} frames, and then {has}"
        );
        assert_eq!(
            stays(host.counts()),
            stayed,
            "spaces that have stayed, in all"
        );
        // Only now, so that nobody could end anywhere else.
        others.iter().for_each(|cpu| host.let_go_woken(*cpu));
        stop(host)
    })
}
#[test]
fn a_space_stays_until_its_cpu_goes_on() {
    let test = "a_space_stays_until_its_cpu_goes_on";
    leaves_its_space_elsewhere(test, Last::Ends, Brother::EndsThere)
}
/// As above, and the child's brother leaves its space at a CPU too, because its slice ends there. So two stay, each counted once (#5484).
#[test]
fn a_space_stays_where_a_slice_has_ended() {
    let test = "a_space_stays_where_a_slice_has_ended";
    leaves_its_space_elsewhere(test, Last::Ends, Brother::LosesItsCpu)
}
/// As above, and the child becomes another program there. What it had before is what stays.
#[test]
fn an_old_space_stays_until_its_cpu_goes_on() {
    let test = "an_old_space_stays_until_its_cpu_goes_on";
    leaves_its_space_elsewhere(test, Last::BecomesAnother, Brother::EndsThere)
}
/// As above, and the child has a file mapped to write. Whoever hears of its end may run that file at once (#6087).
#[test]
fn whoever_hears_of_an_end_may_run_its_file() {
    let test = "whoever_hears_of_an_end_may_run_its_file";
    leaves_its_space_elsewhere(test, Last::MapsAFile, Brother::EndsThere)
}
/// The kernel keeps up to 15 stacks that nobody uses. A program is refused a page and ends, and with its stack there is one more than
/// that, so the frames of eight go back. Its memory is back a moment before. Whoever is next in line gets that, needs more, and has to
/// wait for the frames of the stacks.
///
/// The program's CPU stops in between: it has told the parent of the end, and is about to wake that one's CPU.
#[test]
fn an_end_waits_for_the_stack_too() {
    const HAVE_STACKS: u64 = SECOND;
    const WANTS: u64 = SECOND + 8;
    const BEGINS: u64 = WANTS + 8;
    const WORD: u64 = BEGINS + 8;
    /// So many programs have a stack each, and are all there at once. The thief is the last of the 15.
    const STACKS: u32 = 14;
    /// So many frames there are for everything, once those have ended. One program touches too many pages. The other one needs more than
    /// this, and fewer than there are with eight stacks.
    const FRAMES: u32 = 20;
    const TOO_MANY: u32 = 50;
    const MORE: u32 = FRAMES + 16;
    const PLACE: u32 = 0x1000_0000;
    const LEN: u32 = PAGE as u32;
    const OTHER: u32 = 2;
    const FIRST_OF_THEM: u32 = 3;
    const CHILD: u32 = FIRST_OF_THEM + STACKS;
    let touches = |all: &mut Family, many: u32| {
        let steps = (0..many).map(|n| Step::Store(u64::from(PLACE + n * LEN), 1));
        all.0.extend(steps)
    };
    let mut all = Family::new();
    let other = all.here();
    all.comes_to(WANTS);
    touches(&mut all, MORE);
    all.ends();
    let child = all.here();
    all.comes_to(FIRST);
    touches(&mut all, TOO_MANY);
    all.ends();
    // One in the memory of the other, and each sleeps until the next one has ended.
    let ends = all.here();
    all.ends();
    let have_stacks = all.here();
    all.0.push(Step::Call(VFORK));
    all.back(ends, 0);
    let times = (STACKS - 2).into();
    all.0.push(Step::Repeat { back: 2, times });
    all.moves(WRITE, [4, 8], WORD, bytes(8));
    all.comes_to(HAVE_STACKS);
    all.ends();
    let begins = all.here();
    // It may be its CPU that hears of the thief, and only once it goes on.
    all.comes_to(BEGINS);
    all.maps([PLACE, TOO_MANY * LEN], 3, 0, true);
    all.pipes(OWN, 0, [3, 4]);
    all.forks(other, OTHER);
    all.forks(have_stacks, FIRST_OF_THEM);
    // Then those are all there, and the next number is the child's.
    all.moves(READ, [3, 8], WORD, bytes(8));
    all.forks(child, CHILD);
    // From here on that page is its own, and a wait needs no memory for it.
    all.0.push(Step::Store(WORD, 0));
    all.waits_for_one_that(CHILD, SIGKILL);
    all.waits_for_a_good_one(OTHER);
    // Until nobody is left.
    all.0.push(Step::Call([WAIT4, ANY.into(), 0]));
    let n = Answer::from(Errno::ECHILD).register();
    all.0.push(Step::Until { back: 1, n });
    all.ends();
    let program = program(&all.0, begins.0);
    alone("an_end_waits_for_the_stack_too", || {
        let (mut host, mut slow) = (with_a_thief(5), Slow::new(PAGE));
        let holds = [BEGINS, FIRST, HAVE_STACKS, WANTS, HERE];
        holds.into_iter().for_each(|at| host.hold(at));
        launch_linux(&mut host, 1, [0; 3], &program);
        slow.serve(&mut host, |_, _| ());
        only_one_is_at(&host, BEGINS);
        let takes = [Step::Load(HERE), Step::Call([TAKE_AWAY, FRAMES.into(), 0])];
        launch(&mut host, 2, [0; 3], &code(&takes));
        slow.serve(&mut host, |_, _| ());
        host.let_go(BEGINS);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(host.held().len(), 4, "all are there: {:x?}", host.held());
        host.let_go(HAVE_STACKS);
        slow.serve(&mut host, |_, _| ());
        host.let_go(HERE);
        slow.serve(&mut host, |_, _| ());
        let held = host.held();
        assert_eq!(held.len(), 2, "memory is taken: {held:x?}");
        let its = held.iter().find(|(_, at)| *at == FIRST);
        let (its, _) = *its.expect("the child is about to fill memory");
        host.hold_waker(its);
        host.let_go(FIRST);
        slow.serve(&mut host, |_, _| ());
        let held = host.held();
        let stops = held.iter().any(|(cpu, at)| *cpu == its && *at != FIRST);
        assert!(stops, "it is about to wake its parent: {held:x?}");
        host.let_go(WANTS);
        slow.serve(&mut host, |_, _| ());
        host.let_go_waker(its);
        slow.serve(&mut host, |_, _| ());
        let end = slow.news.last();
        assert_eq!(end, Some(&(1, EXITED)), "a stack was on its way back");
        launch(&mut host, 3, [0; 3], &code_of_a_gift());
        slow.serve(&mut host, |_, _| ());
        stop(host)
    })
}
/// What the parent does once its child has been refused a page and hasn't heard it yet.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Then {
    /// It wants some pages, fewer than the child has.
    Wants,
    /// It kills the child, and then wants some pages.
    Kills,
    /// It ends, and so its container does.
    Ends,
    /// It wants more than there is, and so does its last child, which is in line before it.
    WantsAll,
}
/// Memory is full, and a child wants one page more. Only the parent's CPU has something on its way, so the child waits for that. The
/// parent goes on, and its CPU finds nothing for the child. So the child is refused, and ends of it. But it needs a CPU to end, and there
/// is none: its own has been woken, and doesn't come, as if a program there computed for ever. Meanwhile the parent goes on.
///
/// The parent stops in the middle of a wait for its first child, when that one's remains are gone. No frame comes back with those.
fn beside_a_refused_child(name: &str, then: Then) {
    /// The parent is in the middle of its wait, and the child is about to fill memory.
    const IN_THE_MIDDLE: u64 = FIRST;
    const FILLS: u64 = SECOND;
    /// Its first child ends while the parent is held here, and the host's last answer comes. A CPU that has heard anything lets
    /// others go first, so that mustn't be in the middle of the wait.
    const BEGINS: u64 = SECOND + 8;
    const WORD: u64 = BEGINS + 8;
    /// So many frames there are for everything, and so many pages a program may touch. Those of one are too many.
    const FRAMES: u64 = 46;
    const MANY: u32 = 40;
    const SOME: u32 = 10;
    const PLACE: u32 = 0x1000_0000;
    const LEN: u32 = PAGE as u32;
    let touches = |all: &mut Family, pages: Range<u32>| {
        let steps = pages.map(|n| Step::Store(u64::from(PLACE + n * LEN), 1));
        all.0.extend(steps)
    };
    let mut all = Family::new();
    let first = all.here();
    all.ends();
    let child = all.here();
    all.comes_to(FILLS);
    let last = all.here();
    touches(&mut all, 0..MANY);
    all.ends();
    let begins = all.here();
    all.maps([PLACE, MANY * LEN], 3, 0, true);
    all.forks(first, 2);
    all.comes_to(BEGINS);
    all.forks(child, 3);
    if then == Then::WantsAll {
        all.forks(last, 4)
    }
    // From here on that page is its own, and the wait needs no memory for it.
    all.0.push(Step::Store(WORD, 0));
    all.asks([WAIT4, 2, IN_THE_MIDDLE], Pid::new(2).into());
    if then == Then::Kills {
        all.asks([KILL, 3, SIGKILL], ().into())
    }
    if then != Then::Ends {
        touches(&mut all, 0..SOME);
        all.waits_for_one_that(3, SIGKILL)
    }
    if then == Then::WantsAll {
        all.waits_for_one_that(4, SIGKILL);
        touches(&mut all, SOME..MANY)
    }
    all.ends();
    let program = program(&all.0, begins.0);
    alone(name, || {
        let (mut host, mut slow) = (with_a_thief(2), Slow::new(PAGE));
        // Nobody's slice ends: another order on the CPUs has other frames in use when they are counted.
        host.stop_the_clock();
        let takes = [Step::Call([TAKE_AWAY, FRAMES, 0])];
        launch(&mut host, 1, [0; 3], &code(&takes));
        slow.serve(&mut host, |_, _| ());
        let before = host.out();
        let holds = [BEGINS, IN_THE_MIDDLE, FILLS];
        holds.into_iter().for_each(|at| host.hold(at));
        launch_linux(&mut host, 2, [0; 3], &program);
        slow.serve(&mut host, |_, _| ());
        host.let_go(BEGINS);
        slow.serve(&mut host, |_, _| ());
        let held = host.held();
        let own = held.iter().find(|(_, at)| *at == FILLS);
        let (own, _) = *own.expect("the child is about to fill memory");
        assert_eq!(held.len(), 2, "and the parent is there too: {held:x?}");
        let had = host.out().frames;
        host.let_go(FILLS);
        slow.serve(&mut host, |_, _| ());
        only_one_is_at(&host, IN_THE_MIDDLE);
        let has = host.out().frames;
        assert!(
            has >= had + u64::from(SOME),
            "the child has it all, and waits: {had} frames, and then {has}"
        );
        host.hold_woken(own);
        host.let_go(IN_THE_MIDDLE);
        slow.serve(&mut host, |_, _| ());
        let held = host.held();
        assert!(
            matches!(held[..], [(cpu, _)] if cpu == own),
            "the child's CPU doesn't come: {held:x?}"
        );
        let end = if then == Then::WantsAll {
            let (how, code) = (How::OutOfMemory, 0);
            News::Ended(End { how, code })
        } else {
            EXITED
        };
        assert_eq!(slow.news.last(), Some(&(2, end)), "how the parent ended");
        host.let_go_woken(own);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(host.out(), before, "all of its memory is back");
        launch(&mut host, 3, [0; 3], &code_of_a_gift());
        slow.serve(&mut host, |_, _| ());
        stop(host)
    })
}
fn code_of_a_gift() -> Vec<u8> {
    code(&[Step::Call([GIVE, 0, 0])])
}
/// Two programs want a page, and there is none. One of them ends of it, and that's enough for the other.
#[test]
fn one_program_ends_where_one_is_enough() {
    beside_a_refused_child("one_program_ends_where_one_is_enough", Then::Wants)
}
/// Page faults that need this, one program after the other. Each time so many frames are free, and no piece of the heap of one size, but
/// one is on its way back. Whoever needs that is refused a frame to cut one from, and goes on with the piece that has come back. It ends
/// only if there is something else that it doesn't get. Which sizes it needs, and when, is the kernel's own business, so this tries all
/// of them, with ever more frames until there are enough each time.
fn all_pieces(name: &str, program: &LinuxLaunch) {
    alone(name, || {
        let (mut host, mut slow) = (with_a_thief(2), Slow::new(PAGE));
        let mut jobs = (1..).step_by(2);
        let mut ended = Vec::new();
        while ended.last() != Some(&0) {
            let frames = ended.len() as u64;
            assert!(frames < 16, "no fault needs so many: {ended:?}");
            let mut refused = 0;
            for size in 0..SIZES as u64 {
                let job = jobs.next().expect("there are enough numbers");
                [FIRST, SECOND, HAS_DROPPED, THERE]
                    .into_iter()
                    .for_each(|at| host.hold(at));
                launch_linux(&mut host, job, [0; 3], program);
                slow.serve(&mut host, |_, _| ());
                only_one_is_at(&host, FIRST);
                let steps = [
                    Step::Load(THERE + 8),
                    Step::Call([DROP_ONE, frames, size]),
                    Step::Load(THERE),
                    Step::Call([GIVE, 0, 0]),
                ];
                launch(&mut host, job + 1, [0; 3], &code(&steps));
                slow.serve(&mut host, |_, _| ());
                // Only one CPU hears of that. If it's the program's, it hears of it now, and before the program's next step.
                host.let_go(FIRST);
                slow.serve(&mut host, |_, _| ());
                let mut places: Vec<_> = host.held().into_iter().map(|(_, at)| at).collect();
                places.sort();
                assert_eq!(places, [SECOND, HAS_DROPPED], "a piece is on its way");
                for at in [SECOND, HAS_DROPPED, THERE] {
                    host.let_go(at);
                    slow.serve(&mut host, |_, _| ())
                }
                let mut news = slow.news.drain(..).filter(|(of, _)| *of == job);
                refused += match news.next_back() {
                    Some((_, EXITED)) => 0,
                    // Or its child has, and it says so.
                    Some((_, News::Ended(_))) => 1,
                    other => panic!("with {frames} frames and no piece of size {size}: {other:?}"),
                }
            }
            ended.push(refused)
        }
        assert_eq!(
            ended.first(),
            Some(&SIZES),
            "without any frame all end: {ended:?}"
        );
        stop(host)
    })
}
/// The first write to a new page. It needs the page, a place for its block, the block's list, and page tables.
#[test]
fn a_refused_program_finds_a_piece() {
    const PLACE: u32 = 0x1000_0000;
    let mut all = Family::new();
    let begins = all.here();
    all.maps([PLACE, PAGE as u32], 3, 0, true);
    all.0.push(Step::Load(OWN));
    all.comes_to(FIRST);
    all.comes_to(SECOND);
    all.0.push(Step::Store(PLACE.into(), 1));
    all.ends();
    let program = program(&all.0, begins.0);
    all_pieces("a_refused_program_finds_a_piece", &program)
}
/// A child reads a page that its parent has written to. The page and its list are there, and only page tables are missing.
#[test]
fn a_refused_child_finds_a_piece() {
    const PLACE: u32 = 0x1000_0000;
    let mut all = Family::new();
    let child = all.here();
    all.0.push(Step::Load(OWN));
    all.comes_to(FIRST);
    all.comes_to(SECOND);
    all.0.push(Step::Load(PLACE.into()));
    all.ends();
    let begins = all.here();
    all.maps([PLACE, PAGE as u32], 3, 0, true);
    all.0.push(Step::Store(PLACE.into(), 1));
    all.forks(child, 2);
    all.waits_for_a_good_one(2);
    all.ends();
    let program = program(&all.0, begins.0);
    all_pieces("a_refused_child_finds_a_piece", &program)
}
/// With a single CPU, whoever is refused never leaves it before its end. So its memory comes back also if everybody after it computes for
/// ever, as another child does here.
#[test]
fn one_cpu_is_enough_for_an_end() {
    const FRAMES: u64 = 54;
    const MANY: u32 = 40;
    const PLACE: u32 = 0x1000_0000;
    const LEN: u32 = PAGE as u32;
    let mut all = Family::new();
    let computes = all.here();
    all.comes_to(FIRST);
    all.ends();
    let child = all.here();
    let steps = (0..MANY).map(|n| Step::Store(u64::from(PLACE + n * LEN), 1));
    all.0.extend(steps);
    all.ends();
    let begins = all.here();
    all.maps([PLACE, MANY * LEN], 3, 0, true);
    all.comes_to(SECOND);
    all.forks(child, 2);
    all.forks(computes, 3);
    all.waits_for_one_that(2, SIGKILL);
    all.waits_for_a_good_one(3);
    all.ends();
    let program = program(&all.0, begins.0);
    alone("one_cpu_is_enough_for_an_end", || {
        let (mut host, mut slow) = (at_that_time(with_a_thief(1)), Slow::new(PAGE));
        let takes = [Step::Call([TAKE_AWAY, FRAMES, 0])];
        launch(&mut host, 1, [0; 3], &code(&takes));
        slow.serve(&mut host, |_, _| ());
        let before = host.out();
        [FIRST, SECOND].into_iter().for_each(|at| host.hold(at));
        launch_linux(&mut host, 2, [0; 3], &program);
        slow.serve(&mut host, |_, _| ());
        only_one_is_at(&host, SECOND);
        let had = host.out().frames;
        host.let_go(SECOND);
        slow.serve(&mut host, |_, _| ());
        only_one_is_at(&host, FIRST);
        let has = host.out().frames;
        assert!(
            has < had + u64::from(MANY) / 2,
            "the refused one's memory isn't back: {had} frames, and then {has}"
        );
        host.let_go(FIRST);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news.last(), Some(&(2, EXITED)), "how the parent ended");
        assert_eq!(host.out(), before, "all of its memory is back");
        launch(&mut host, 3, [0; 3], &code_of_a_gift());
        slow.serve(&mut host, |_, _| ());
        stop(host)
    })
}
/// Somebody kills the one that was refused, before it has heard of that.
#[test]
fn a_refused_program_is_killed_too() {
    beside_a_refused_child("a_refused_program_is_killed_too", Then::Kills)
}
/// Its container ends then, and nobody waits for the memory.
#[test]
fn a_container_ends_beside_a_refused_program() {
    beside_a_refused_child("a_container_ends_beside_a_refused_program", Then::Ends)
}
/// What one leaves isn't enough for the next, so that one ends too, and so on. Each has what the one before it had.
#[test]
fn one_ends_after_the_other() {
    beside_a_refused_child("one_ends_after_the_other", Then::WantsAll)
}
/// A pipeline in a machine that is nearly full. The first program has much memory of its own, and becomes another one. That closes
/// its end of the pipe, so the second one goes on, and needs memory itself. The first one's old pages are still on its CPU's list
/// then, because its old space goes before its files do. So there is none for the second program, and it waits for them.
///
/// The first one's CPU stops as it wakes the second one. A brother ends meanwhile, and so the second one has a CPU.
#[test]
fn a_pipeline_waits_for_the_memory_of_an_old_program() {
    const CLOSES_ON_EXEC: u64 = 0o2_000_000;
    /// So much does each of the two want, and there.
    const MUCH: u32 = 4 << 20;
    const PLACE: u32 = 0x1000_0000;
    /// So many frames there are for everything. It's more than one of them wants, and less than both want.
    const FRAMES: u64 = MUCH as u64 / PAGE as u64 + 500;
    let fills = |all: &mut Family| {
        all.maps([PLACE, MUCH], 3, 0, true);
        let answer = bytes(MUCH as usize);
        all.asks([GETRANDOM, PLACE.into(), MUCH.into()], answer)
    };
    let mut other = Family::new();
    let begins = other.here();
    other.ends();
    let other = file(&[], &other.0, begins.0);

    let mut all = Family::new();
    let writer = all.here();
    fills(&mut all);
    all.comes_to(FIRST);
    all.asks([EXECVE, FAR, 0], ().into());
    let brother = all.here();
    all.comes_to(SECOND);
    all.ends();
    let begins = all.here();
    all.forks(brother, 2);
    all.pipes(OWN, CLOSES_ON_EXEC, [3, 4]);
    all.forks(writer, 3);
    all.asks([CLOSE, 4, 0], ().into());
    all.moves(READ, [3, 8], OWN, bytes(0));
    fills(&mut all);
    all.waits_for_a_good_one(2);
    all.waits_for_a_good_one(3);
    all.ends();
    let first = file(b"/other\0", &all.0, begins.0);
    let files = [
        File::unnamed(&first),
        File {
            path: c"/other",
            ..File::unnamed(&other)
        },
    ];
    let payload = linux_files(Features::default(), &files);
    alone("a_pipeline_waits_for_the_memory_of_an_old_program", || {
        let (mut host, mut slow) = (with_a_thief(4), Slow::new(PAGE));
        let takes = [Step::Call([TAKE_AWAY, FRAMES, 0])];
        launch(&mut host, 1, [0; 3], &code(&takes));
        slow.serve(&mut host, |_, _| ());
        [FIRST, SECOND].into_iter().for_each(|at| host.hold(at));
        launch_linux(&mut host, 2, [0; 3], &payload);
        slow.serve(&mut host, |_, _| ());
        let held = host.held();
        let at = |place| {
            held.iter()
                .find(|(_, at)| *at == place)
                .map(|(cpu, _)| *cpu)
        };
        let writers =
            at(FIRST).unwrap_or_else(|| panic!("the first program: {held:x?}, {:?}", slow.news));
        host.hold_waker(writers);
        host.let_go(FIRST);
        slow.serve(&mut host, |_, _| ());
        let held = host.held();
        let wakes = held.iter().any(|(cpu, at)| *cpu == writers && *at != FIRST);
        assert!(wakes, "it's about to wake the second program: {held:x?}");
        host.let_go(SECOND);
        slow.serve(&mut host, |_, _| ());
        // The second one is process 1. If it's killed, the host hears that only once the first one has gone too.
        host.let_go_waker(writers);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(
            slow.news.last(),
            Some(&(2, EXITED)),
            "the second program is killed, and the first one's memory was on its way back"
        );
        launch(&mut host, 3, [0; 3], &code(&[Step::Call([GIVE, 0, 0])]));
        slow.serve(&mut host, |_, _| ());
        stop(host)
    })
}
/// A process may have half a million descriptors, and `execve` and `close_range` can close them all. On the only CPU, everybody
/// else has a turn in between, and a kill is heard. Here a child closes 304 of them. The first is one pipe's writing end, and
/// that wakes its parent. The last is another's, and it's still open then.
#[test]
fn whoever_closes_many_gives_way() {
    let ways = [[EXECVE, FAR, 0], [CLOSE_RANGE, 4, u32::MAX.into()]].map(closes_many);
    alone("whoever_closes_many_gives_way", || {
        let mut host = linux_then(1);
        let each = ways.iter().flat_map(|way| [(way, false), (way, true)]);
        for (job, (way, is_killed)) in (1..).zip(each) {
            const SLICE: Ticks = Ticks(3 * FakeCpu::HZ / 1000);
            const THIRD: u64 = SECOND + 16;
            let mut slow = Slow::new(PAGE);
            for at in [FIRST, SECOND, THIRD, BEFORE_CLOSING] {
                host.hold(at)
            }
            launch_linux(&mut host, job, [0, 1, 2], way);
            slow.serve(&mut host, |_, _| ());
            only_one_is_at(&host, THIRD);
            host.let_go(THIRD);
            slow.serve(&mut host, |_, _| ());
            only_one_is_at(&host, SECOND);
            // The host has answered all by now. The child takes that interrupt on its way to the next place. If it came later, the child
            // could lose its CPU for it, and begin to close with a new slice.
            host.let_go(SECOND);
            slow.serve(&mut host, |_, _| ());
            only_one_is_at(&host, BEFORE_CLOSING);
            // Advance the stopped clock by one slice so closing gives way at its first breath.
            host.time_passes(SLICE);
            host.let_go(BEFORE_CLOSING);
            slow.serve(&mut host, |_, _| ());
            only_one_is_at(&host, FIRST);
            if is_killed {
                kill(&mut host, job)
            }
            host.let_go(FIRST);
            slow.serve(&mut host, |_, _| ());
            let end = if is_killed { KILLED } else { EXITED };
            assert_eq!(slow.news.last(), Some(&(job, end)), "how the parent ended");
            if is_killed {
                // Killed in `in_stretches` after stretch 1: stopping immediately lets `close_all`
                // close from highest fd down (fd 307 before fd 140), whereas going on in
                // `in_stretches` would close from lowest fd up (fd 140 before fd 307).
                assert_eq!(
                    slow.closed,
                    [b"/o".to_vec(), b"/".to_vec()],
                    "the order in which files close after a kill"
                )
            }
        }
        stop(host)
    })
}
/// The child of [`closes_many`] is here when it has nothing more to do than to close.
const BEFORE_CLOSING: u64 = SECOND + 24;
/// The launch of a parent whose child makes this call, and has all of them. The parent comes to [`FIRST`] in the middle.
/// Afterwards the child, or its new program, has none of them.
fn closes_many(closes: [u64; 3]) -> LinuxLaunch {
    const CLOSES_ON_EXEC: u64 = 0o2_000_000;
    const NEVER_WAITS: u64 = 0o4000;
    const DUP_AND_MARK: u64 = 1030;
    const GET_MARK: u64 = 1;
    const LAST: u32 = 304;
    let [reads, writes] = [LAST + 1, LAST + 2];
    let (one, other, buffer) = (OWN + 16, OWN + 24, OWN + 32);
    let has_none = |all: &mut Family| {
        for fd in [4, LAST, writes] {
            all.asks([FCNTL, fd.into(), GET_MARK], Errno::EBADF.into())
        }
        all.ends()
    };
    let mut second = Family::new();
    let new = second.here();
    has_none(&mut second);
    let second = file(&[], &second.0, new.0);

    let mut all = Family::new();
    let child = all.here();
    // Place stream 1 at fd 140 (stretch 2) and stream 2 at fd 307 (stretch 3), both CLOEXEC,
    // so `close_all` (highest down) and `in_stretches` (lowest up) close them in opposite orders.
    all.asks([CLOSE, 140, 0], ().into());
    all.asks(
        [FCNTL, with_a_third(1, 140), DUP_AND_MARK],
        Fd::new(140).expect("fd 140").into(),
    );
    all.asks(
        [FCNTL, with_a_third(2, writes + 1), DUP_AND_MARK],
        Fd::new((writes + 1).into()).expect("fd 307").into(),
    );
    all.asks([CLOSE, 1, 0], ().into());
    all.asks([CLOSE, 2, 0], ().into());
    // Fault SECOND's page in `child` before stopping at SECOND so resuming does not page-fault before `closes`.
    all.0.push(Step::Load(SECOND + 8));
    all.comes_to(SECOND);
    all.waits_for_nobody();
    all.comes_to(BEFORE_CLOSING);
    all.asks(closes, ().into());
    has_none(&mut all);
    // It wants the CPU again and again until its parent has collected the child, so somebody is always there for whom the child's slice ends.
    let helper = all.here();
    all.0.push(Step::Call([SCHED_YIELD, 0, 0]));
    all.0.push(Step::Call([KILL, 2, 0]));
    let gone = Answer::from(Errno::ESRCH).register();
    all.0.push(Step::Until { back: 2, n: gone });
    all.ends();
    let begins = all.here();
    all.moves(WRITE, [1, 1], FAR, bytes(1));
    all.moves(WRITE, [2, 2], FAR, bytes(2));
    all.pipes(one, CLOSES_ON_EXEC, [3, 4]);
    let next = all.here();
    let up = [FCNTL, with_a_third(0, 5), DUP_AND_MARK];
    all.0.push(Step::Call(up));
    all.back(next, LAST);
    all.pipes(other, CLOSES_ON_EXEC | NEVER_WAITS, [reads, writes]);
    // Fault the page holding SECOND and FAR's first page before fork so `child` never traps before closing.
    all.0.push(Step::Store(SECOND + 8, 0));
    all.0.push(Step::Load(FAR));
    // Hold so the host answers `Report(Loaded)` and `waits_for_nobody` drains its interrupt before forking.
    all.comes_to(SECOND + 16);
    all.waits_for_nobody();
    all.forks(child, 2);
    all.asks([CLOSE, 1, 0], ().into());
    all.asks([CLOSE, 2, 0], ().into());
    all.asks([CLOSE, 4, 0], ().into());
    all.asks([CLOSE, writes.into(), 0], ().into());
    // Keep a runnable sibling in the queue when `child` enters `closes` so its slice is armed;
    // it has neither pipe's writing end, so closing fd 4 in `child` wakes the parent immediately.
    all.forks(helper, 3);
    all.moves(READ, [3, 100], buffer, bytes(0));
    all.moves(READ, [reads, 100], buffer, Errno::EAGAIN.into());
    all.comes_to(FIRST);
    all.waits_for_a_good_one(2);
    all.waits_for_a_good_one(3);
    all.moves(READ, [reads, 100], buffer, bytes(0));
    all.ends();
    let first = file(b"/other\0", &all.0, begins.0);
    let second = File {
        path: c"/other",
        ..File::unnamed(&second)
    };
    linux_files(Features::default(), &[File::unnamed(&first), second])
}
/// The end comes when nobody has a writing end any more, and a fork makes one more owner. The parent has closed its own, and
/// reads what its child has left. Then it sleeps, because another child has that end too, and does nothing with it.
#[test]
fn the_last_of_two_children_ends_a_pipe() {
    let mut all = Family::new();
    let writes = all.here();
    all.0.push(Step::Store(OWN, 7));
    all.moves(WRITE, [4, 8], OWN, bytes(8));
    all.ends();
    let only_has_it = all.here();
    all.comes_to(FIRST);
    all.ends();
    let begins = all.here();
    all.pipes(OWN, 0, [3, 4]);
    all.forks(only_has_it, 2);
    all.forks(writes, 3);
    all.asks([CLOSE, 4, 0], ().into());
    all.waits_for_a_good_one(3);
    all.moves(READ, [3, 100], OWN + 16, bytes(8));
    all.finds_at(OWN + 16, 7);
    all.moves(READ, [3, 100], OWN + 16, bytes(0));
    all.waits_for_a_good_one(2);
    all.ends();
    alone("the_last_of_two_children_ends_a_pipe", || {
        in_this_order(all, begins, &[FIRST])
    })
}
/// One page more than a pipe holds: the same page again and again.
const TOO_MANY: usize = 17;
const FULL: usize = 16 * PAGE;
const PAGES: u64 = OWN + 0x100;
/// A child has filled the pipe and sleeps, and then its only reader closes it. The child hears how much went in, and only its
/// next write is refused: write(2). SIGPIPE comes with both. By default the first one ends the child, so that never hears a count.
/// `pipes` asks real Linux.
#[test]
fn a_writer_hears_how_much_went_in() {
    const IT: u64 = 1 << 12;
    const IGNORE: u64 = 1;
    let its_end = u64::from(Signal::SIGPIPE.get());
    let rows = [
        ("it ignores SIGPIPE", [IGNORE, 0], 0),
        ("it holds SIGPIPE back", [0, IT], 0),
        ("by default", [0, 0], its_end),
    ];
    alone("a_writer_hears_how_much_went_in", || {
        let mut one = OneByOne::new();
        for (name, [handler, held_back], ended) in rows {
            let mut all = Family::new();
            let wants = |all: &mut Family, handler| {
                all.puts(&[handler, 0, 0, 0]);
                all.does(action(Signal::SIGPIPE, TAKES, 0))
            };
            let waits = |all: &mut Family, set| {
                all.does([RT_SIGPENDING, GIVES.into(), SET.into()]);
                all.finds(&[set])
            };
            let child = all.here();
            all.asks([CLOSE, 3, 0], ().into());
            wants(&mut all, handler);
            all.puts(&[held_back]);
            all.does(hold_back(TAKES, 0));
            all.lists(PAGES, &[(OWN, PAGE as u64); TOO_MANY]);
            all.moves(WRITEV, [4, TOO_MANY as u32], PAGES, bytes(FULL));
            waits(&mut all, held_back);
            // That takes the first one away.
            wants(&mut all, IGNORE);
            waits(&mut all, 0);
            wants(&mut all, handler);
            all.moves(WRITE, [4, 1], OWN, Errno::EPIPE.into());
            waits(&mut all, held_back);
            all.ends();
            let begins = all.here();
            all.pipes(OWN, 0, [3, 4]);
            all.forks(child, 2);
            all.asks([CLOSE, 4, 0], ().into());
            all.comes_to(FIRST);
            all.asks([CLOSE, 3, 0], ().into());
            all.waits_for_one_that(2, ended);
            all.ends();
            let (end, gaps) = one.goes_through(&all, begins, &[FIRST]);
            assert_eq!((end, gaps), (EXITED, Gaps::NONE), "{name}");
        }
        stop(one.host)
    })
}
/// A process sleeps at a pipe, and a signal ends it there: in a read, in the middle of a write, and in the line behind another
/// writer. It never hears how much went in. Whoever sends SIGTERM or SIGKILL ends it from outside. SIGQUIT may leave a core, so the
/// sleeper has to wake and take it.
#[test]
fn a_signal_ends_a_pipes_wait() {
    let reads = |all: &mut Family| all.moves(READ, [3, 1], FAR, bytes(1));
    let writes = |all: &mut Family| {
        let len = FULL + PAGE;
        all.moves(WRITE, [4, len as u32], FAR, bytes(len))
    };
    type Sleeps<'a> = &'a dyn Fn(&mut Family);
    let rows: [(_, &[Sleeps]); 3] = [
        ("in a read", &[&reads]),
        ("in the middle of a write", &[&writes]),
        ("in the line", &[&writes, &writes]),
    ];
    let signals = [Signal::SIGTERM, Signal::SIGKILL, Signal::SIGQUIT];
    alone("a_signal_ends_a_pipes_wait", || {
        let mut one = OneByOne::new();
        for (signal, (name, sleepers)) in signals.iter().flat_map(|it| rows.map(|row| (it, row))) {
            let number = u64::from(signal.get());
            let mut all = Family::new();
            let children: Vec<_> = sleepers
                .iter()
                .map(|sleeps| {
                    let child = all.here();
                    sleeps(&mut all);
                    all.ends();
                    child
                })
                .collect();
            let begins = all.here();
            all.pipes(OWN, 0, [3, 4]);
            let mut places = Vec::new();
            for (n, child) in children.iter().enumerate() {
                all.forks(*child, 2 + n as u32);
                places.push(FIRST + 8 * n as u64);
                all.comes_to(FIRST + 8 * n as u64)
            }
            // The last one first, so whoever is in front still sleeps.
            for n in (0..children.len() as u32).rev() {
                all.asks([KILL, (2 + n).into(), number], ().into());
                all.waits_for_one_that(2 + n, number)
            }
            all.ends();
            let (end, gaps) = one.goes_through(&all, begins, &places);
            assert_eq!((end, gaps), (EXITED, Gaps::NONE), "{name}, signal {number}");
        }
        stop(one.host)
    })
}
/// A child sleeps in a call, and a signal comes that does nothing by itself, but the program has a handler with `SA_RESTART`. The handler
/// runs and returns through `rt_sigreturn`. If nothing has come of the call so far, it is made again. If a write has a part done, that
/// is its answer: pipe(7) and signal(7). `cuts::a_handler_decides_what_a_call_answers` has a handler without that flag too.
#[test]
fn a_handler_cuts_a_wait_short() {
    let number = u64::from(Signal::SIGWINCH.get());
    // What the child does, and how its parent helps it afterwards.
    type Does<'a> = &'a dyn Fn(&mut Family);
    let reads = |all: &mut Family| all.moves(READ, [3, 1], FAR, bytes(1));
    let gives = |all: &mut Family| all.moves(WRITE, [4, 1], FAR, bytes(1));
    let fills = |all: &mut Family| all.moves(WRITE, [4, FULL as u32], FAR, bytes(FULL));
    let writes = |all: &mut Family| {
        all.moves(WRITE, [4, PAGE as u32], FAR, bytes(PAGE));
    };
    let writes_more = |all: &mut Family| {
        let len = (FULL + PAGE) as u32;
        all.moves(WRITE, [4, len], FAR, bytes(FULL))
    };
    let takes = |all: &mut Family| all.moves(READ, [3, PAGE as u32], FAR, bytes(PAGE));
    let nothing = |_: &mut Family| ();
    let rows: [(_, Does, Does, Does); 3] = [
        ("in a read", &nothing, &reads, &gives),
        ("in a write", &fills, &writes, &takes),
        ("in the middle of a write", &nothing, &writes_more, &nothing),
    ];
    alone("a_handler_cuts_a_wait_short", || {
        let mut one = OneByOne::new();
        let mut goes = |name, child: &dyn Fn(&mut Family) -> Begin, first: Does, helps: Does| {
            let mut all = Family::new();
            let handler = all.handler_marks(HANDLED, 1);
            let child = child(&mut all);
            let begins = all.here();
            all.0.push(Step::Store(HANDLED, 0));
            all.catches(Signal::SIGWINCH, handler, SA_RESTART, 0);
            all.pipes(OWN, 0, [3, 4]);
            first(&mut all);
            all.forks(child, 2);
            all.comes_to(FIRST);
            all.does([KILL, 2, number]);
            all.comes_to(SECOND);
            helps(&mut all);
            all.waits_for_a_good_one(2);
            all.ends();
            let (end, gaps) = one.goes_through(&all, begins, &[FIRST, SECOND]);
            assert_eq!(end, EXITED, "{name}: how the parent ended");
            assert_eq!(gaps, Gaps::NONE, "{name}: no missed handlers")
        };
        for (name, first, sleeps, helps) in rows {
            let child = |all: &mut Family| {
                let begins = all.here();
                sleeps(all);
                all.finds_at(HANDLED, 1);
                all.ends();
                begins
            };
            goes(name, &child, first, helps)
        }
        let waits = |all: &mut Family| {
            let grandchild = all.here();
            reads(all);
            all.ends();
            let begins = all.here();
            all.forks(grandchild, 3);
            all.waits_for_a_good_one(3);
            all.finds_at(HANDLED, 1);
            all.ends();
            begins
        };
        goes("in a wait for a child", &waits, &nothing, &gives);
        stop(one.host)
    })
}
/// The same in a read of the input: a handler cuts the wait short, runs and returns. With `SA_RESTART` the read is made again, and gets the
/// bytes once they arrive. Without it the read answers EINTR, and they are for the next one.
#[test]
fn a_handler_cuts_a_read_of_the_input_short() {
    let number = u64::from(Signal::SIGWINCH.get());
    alone("a_handler_cuts_a_read_of_the_input_short", || {
        let (mut host, mut slow) = (linux(), Slow::new(PAGE));
        for (job, flags) in [(1, SA_RESTART), (2, 0)] {
            let mut all = Family::new();
            let handler = all.handler_marks(HANDLED, 1);
            let child = all.here();
            if flags == 0 {
                all.moves(READ, [0, 100], OWN, Errno::EINTR.into());
                all.finds_at(HANDLED, 1)
            }
            all.moves(READ, [0, 100], OWN, bytes(4));
            all.finds_at(HANDLED, 1);
            all.ends();
            let begins = all.here();
            all.0.push(Step::Store(HANDLED, 0));
            all.catches(Signal::SIGWINCH, handler, flags, 0);
            all.moves(READ, [0, 1], OWN, bytes(1));
            all.forks(child, 2);
            all.comes_to(FIRST);
            all.does([KILL, 2, number]);
            all.comes_to(SECOND);
            all.waits_for_a_good_one(2);
            all.ends();
            host.hold(FIRST);
            host.hold(SECOND);
            let program = program(&all.0, begins.0);
            launch_linux(&mut host, job, [1, 0, 0], &program);
            let first = slow.keep_the_recv(&mut host);
            host.brings(first, b"1");
            let recv = slow.keep_the_recv(&mut host);
            only_one_is_at(&host, FIRST);
            let calls_before = host.counts()[Count::Call as usize];
            host.let_go(FIRST);
            slow.serve(&mut host, |_, _| ());
            only_one_is_at(&host, SECOND);
            // The parent called `kill`, the child's handler returned via `rt_sigreturn`, and its `read` was made again, by the kernel or by
            // the child itself.
            assert_eq!(
                host.counts()[Count::Call as usize] - calls_before,
                3,
                "the read was cut short, the handler returned, and the read was made again"
            );
            host.brings(recv, b"late");
            host.let_go(SECOND);
            slow.serve(&mut host, |_, _| ());
            assert_eq!(
                slow.news.last(),
                Some(&(job, EXITED)),
                "how the parent ended with flags {flags:#x}"
            )
        }
        stop(host)
    })
}
/// The same in a long write to the host, which takes nothing. As much as there is room for is on its way, and that is the answer, with
/// `SA_RESTART` too. The handler runs on the way out, the program writes the rest itself, and the host gets each byte once.
#[test]
fn a_handler_cuts_a_write_short() {
    const ROOM: usize = 16 * PAGE;
    let number = u64::from(Signal::SIGWINCH.get());
    let cut_by = |flags| {
        let mut all = Family::new();
        let handler = all.handler_marks(HANDLED, 1);
        let child = all.here();
        all.moves(WRITE, [1, (ROOM + PAGE) as u32], FAR, bytes(ROOM));
        all.finds_at(HANDLED, 1);
        all.moves(WRITE, [1, PAGE as u32], FAR + ROOM as u64, bytes(PAGE));
        all.ends();
        let begins = all.here();
        all.0.push(Step::Store(HANDLED, 0));
        all.catches(Signal::SIGWINCH, handler, flags, 0);
        all.forks(child, 2);
        all.comes_to(FIRST);
        all.does([KILL, 2, number]);
        all.waits_for_a_good_one(2);
        all.ends();
        program(&all.0, begins.0)
    };
    alone("a_handler_cuts_a_write_short", move || {
        let (mut host, mut slow) = (linux(), Slow::new(PAGE));
        let whole = [vec![7; PAGE], vec![0; ROOM]].concat();
        for (job, flags) in [(1, 0), (2, SA_RESTART)] {
            host.hold(FIRST);
            launch_linux(&mut host, job, [0, 1, 0], &cut_by(flags));
            let sends = |_: &Slow, request: &Request| matches!(request, Request::Send { .. });
            let mut sent = slow.keep(&mut host, sends);
            only_one_is_at(&host, FIRST);
            host.let_go(FIRST);
            sent.extend(slow.keep(&mut host, sends));
            for asked in sent {
                slow.take(&mut host, asked)
            }
            slow.serve(&mut host, |_, _| ());
            let got: Vec<_> = slow.closed.iter().chain(slow.open.values()).collect();
            let lens: Vec<_> = got.iter().map(|got| got.len()).collect();
            assert_eq!(
                lens,
                vec![whole.len(); job as usize],
                "what the host got with flags {flags:#x}"
            );
            let all_are_right = got.iter().all(|got| **got == whole);
            assert!(all_are_right, "what the host got is in another order");
            assert_eq!(
                slow.news.last(),
                Some(&(job, EXITED)),
                "how the parent ended"
            );
        }
        stop(host)
    })
}
/// A child sleeps until somebody brings its input, and a signal ends it there. What comes after that is for the next one who reads.
#[test]
fn a_signal_ends_a_read_of_the_input() {
    alone("a_signal_ends_a_read_of_the_input", || {
        let (mut host, mut slow) = (linux(), Slow::new(PAGE));
        let signals = [Signal::SIGTERM, Signal::SIGKILL, Signal::SIGQUIT];
        for (job, signal) in (1..).zip(signals) {
            let number = u64::from(signal.get());
            let mut all = Family::new();
            let child = all.here();
            all.moves(READ, [0, 100], OWN, bytes(100));
            all.ends();
            let begins = all.here();
            // A CPU that is held hears no answer, so the host's to the `Open` has to come before that.
            all.moves(READ, [0, 1], OWN, bytes(1));
            all.forks(child, 2);
            all.comes_to(FIRST);
            all.asks([KILL, 2, number], ().into());
            all.waits_for_one_that(2, number);
            all.comes_to(SECOND);
            all.moves(READ, [0, 100], OWN, bytes(4));
            all.ends();
            host.hold(FIRST);
            host.hold(SECOND);
            let program = program(&all.0, begins.0);
            launch_linux(&mut host, job, [job, 0, 0], &program);
            let first = slow.keep_the_recv(&mut host);
            host.brings(first, b"1");
            let recv = slow.keep_the_recv(&mut host);
            only_one_is_at(&host, FIRST);
            host.let_go(FIRST);
            slow.serve(&mut host, |_, _| ());
            only_one_is_at(&host, SECOND);
            host.brings(recv, b"late");
            host.let_go(SECOND);
            slow.serve(&mut host, |_, _| ());
            assert_eq!(slow.news.last(), Some(&(job, EXITED)), "signal {number}");
        }
        stop(host)
    })
}
/// A program is killed while the host looks for its bytes. Whoever hears of its end gives the next ones to somebody else, and this
/// `Recv` mustn't take them. So the end comes once the host has let go of the input.
#[test]
fn an_end_leaves_no_recv_out() {
    alone("an_end_leaves_no_recv_out", || {
        let (mut host, mut slow) = (linux(), Slow::new(PAGE));
        let mut all = Family::new();
        let begins = all.here();
        all.moves(READ, [0, 100], OWN, bytes(100));
        all.ends();
        let program = program(&all.0, begins.0);
        launch_linux(&mut host, 1, [1, 0, 0], &program);
        let recv = slow.keep_the_recv(&mut host);
        kill(&mut host, 1);
        let is_close = |_: &Slow, request: &Request| matches!(request, Request::Close { .. });
        let closes = slow.keep(&mut host, is_close);
        let [close] = <[Asked; 1]>::try_from(closes).expect("it closes its input");
        let loaded = (1, News::Loaded);
        assert_eq!(slow.news, [loaded], "it ends, and its `Recv` is still out");
        host.answer(recv, refused(HostError::Closed));
        host.answer(close, DONE);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news, [loaded, (1, KILLED)]);
        stop(host)
    })
}
/// There is one CPU. A child has filled the largest pipe and breathes, and meanwhile its brother has come to the front of the line
/// and sleeps there. So the child stands behind him, and there SIGQUIT finds it.
#[test]
fn a_signal_after_a_breath() {
    let mut all = Family::new();
    let writes = all.here();
    all.comes_to(SECOND);
    all.moves(WRITE, [4, (MOST + PAGE) as u32], FAR, bytes(MOST + PAGE));
    all.ends();
    let third = all.here();
    all.ends();
    let begins = all.here();
    all.pipes(OWN, 0, [3, 4]);
    all.changes_size(4, MOST as u32, bytes(MOST));
    // Fault SECOND's page and FAR's file-backed first page before fork so `writes` never traps or sleeps before breathing.
    all.0.push(Step::Store(SECOND + 8, 0));
    all.0.push(Step::Load(FAR));
    alone_with_its_cpu(&mut all);
    all.forks(writes, 2);
    all.forks(writes, 3);
    all.moves(READ, [3, PAGE as u32], FAR, bytes(PAGE));
    // Everybody else has a turn, and then sleeps.
    all.forks(third, 4);
    all.waits_for_a_good_one(4);
    for sleeper in [2, 3] {
        all.asks([KILL, sleeper.into(), SIGQUIT], ().into());
        all.waits_for_one_that(sleeper, SIGQUIT)
    }
    all.ends();
    alone("a_signal_after_a_breath", || {
        let news = breathes_after_slice(all, begins);
        assert!(
            news.contains(&(1, EXITED)),
            "how the parent ended: {news:?}"
        )
    })
}
const NONBLOCK: u32 = 0o4000;
/// `F_SETFL` with `O_NONBLOCK`, for whoever has that open file.
fn never_waits(all: &mut Family, fd: u32) {
    const SET_FLAGS: u64 = 4;
    all.asks([FCNTL, with_a_third(fd, NONBLOCK), SET_FLAGS], ().into())
}
/// A child sleeps in the middle of a write, and its parent sets `O_NONBLOCK`. That alone wakes nobody. But once a page has been
/// read, the child fills it, looks at its flag again, and says how much went in. Real Linux did the same, 60 times of 60 (7.0.14,
/// x86-64).
#[test]
fn a_sleeping_writer_hears_of_its_flag() {
    let mut all = Family::new();
    let child = all.here();
    all.moves(
        WRITE,
        [4, (FULL + 2 * PAGE) as u32],
        FAR,
        bytes(FULL + PAGE),
    );
    all.ends();
    let begins = all.here();
    all.pipes(OWN, 0, [3, 4]);
    all.forks(child, 2);
    all.comes_to(FIRST);
    never_waits(&mut all, 4);
    all.moves(READ, [3, PAGE as u32], FAR, bytes(PAGE));
    all.waits_for_a_good_one(2);
    all.ends();
    alone("a_sleeping_writer_hears_of_its_flag", || {
        in_this_order(all, begins, &[FIRST])
    })
}
/// The same for standard output, with both `write` and `writev`. `O_NONBLOCK` alone wakes nobody; once the host takes some bytes,
/// the child fills the room, looks at its flag again, and answers how much went in without waiting for more room.
#[test]
fn a_sleeping_output_writer_hears_of_its_flag() {
    const THIRD: u64 = SECOND + 8;
    alone("a_sleeping_output_writer_hears_of_its_flag", || {
        let mut host = linux_with(2);
        for (job, use_writev, want, take) in [
            (1, false, FULL + 2 * PAGE, PAGE),
            (2, true, FULL + 3 * PAGE, 2 * PAGE),
        ] {
            let mut all = Family::new();
            let child = all.here();
            if use_writev {
                all.lists(LIST, &[(FAR, FULL as u64), (FAR, (want - FULL) as u64)]);
                all.moves(WRITEV, [1, 2], LIST, bytes(FULL + take));
            } else {
                all.moves(WRITE, [1, want as u32], FAR, bytes(FULL + take));
            }
            all.ends();
            let begins = all.here();
            // Read one byte of stdin before forking so `Open` of stdout is already answered before `FIRST` freezes a CPU.
            all.moves(READ, [0, 1], FAR, bytes(1));
            all.forks(child, 2);
            all.comes_to(FIRST);
            never_waits(&mut all, 1);
            all.comes_to(SECOND);
            all.waits_for_a_good_one(2);
            all.comes_to(THIRD);
            all.ends();

            let mut slow = Slow::new(take);
            slow.input.push_back(vec![0]);
            for at in [FIRST, SECOND, THIRD] {
                host.hold(at);
            }
            launch_linux(&mut host, job, [1, 2, 0], &program(&all.0, begins.0));
            let is_send = |_: &Slow, request: &Request| matches!(request, Request::Send { .. });
            let sends = slow.keep(&mut host, is_send);
            let [send] = <[Asked; 1]>::try_from(sends).expect("one Send while the stream fills");
            only_one_is_at(&host, FIRST);
            host.let_go(FIRST);
            slow.serve(&mut host, |_, _| ());
            only_one_is_at(&host, SECOND);
            host.let_go(SECOND);
            slow.serve(&mut host, |_, _| ());
            assert_eq!(host.held(), [], "O_NONBLOCK alone woke the writer");
            // Take only `take` bytes, and hold the next `Send`: the writer must finish once it fills those `take` bytes.
            slow.take(&mut host, send);
            slow.take_bytes(&mut host);
            let more = slow.keep(&mut host, is_send);
            only_one_is_at(&host, THIRD);
            host.let_go(THIRD);
            for send in more {
                slow.take(&mut host, send);
            }
            slow.serve(&mut host, |_, _| ());
            assert_eq!(slow.news, [(job, News::Loaded), (job, EXITED)]);
            assert_eq!(
                slow.closed.concat().len(),
                FULL + take,
                "how many bytes went out"
            );
        }
        stop(host)
    })
}
/// Two children sleep in an empty pipe. `O_NONBLOCK` comes, and then one byte. The first child gets it, and the second one looks
/// and sleeps on, until the last writer has gone. The same on real Linux, 60 times of 60.
#[test]
fn a_sleeping_reader_doesnt_hear_of_its_flag() {
    let mut all = Family::new();
    let first = all.here();
    all.asks([CLOSE, 4, 0], ().into());
    all.moves(READ, [3, 8], FAR, bytes(1));
    all.ends();
    let second = all.here();
    all.asks([CLOSE, 4, 0], ().into());
    all.comes_to(SECOND);
    all.moves(READ, [3, 8], FAR, bytes(0));
    all.ends();
    let begins = all.here();
    all.pipes(OWN, 0, [3, 4]);
    all.forks(first, 2);
    all.forks(second, 3);
    all.comes_to(FIRST);
    never_waits(&mut all, 3);
    all.moves(WRITE, [4, 1], FAR, bytes(1));
    all.waits_for_a_good_one(2);
    all.comes_to(FIRST + 16);
    all.asks([CLOSE, 4, 0], ().into());
    all.waits_for_a_good_one(3);
    all.ends();
    alone("a_sleeping_reader_doesnt_hear_of_its_flag", || {
        in_this_order(all, begins, &[SECOND, FIRST, FIRST + 16])
    })
}
/// From here on nobody interrupts the only CPU, so the queue for it says who comes next. Meanwhile the host has answered all that it was
/// asked. That interrupt is still due, and the call takes it.
fn alone_with_its_cpu(all: &mut Family) {
    all.comes_to(FIRST);
    all.waits_for_nobody()
}
/// Runs a stopped-clock single-CPU test, letting go of `FIRST`, then advancing the clock by one
/// slice at `SECOND` (without ringing the alarm) so the next long-call breath gives way.
fn breathes_after_slice(all: Family, begins: Begin) -> Vec<(u32, News)> {
    const SLICE: Ticks = Ticks(3 * FakeCpu::HZ / 1000);
    let (mut host, mut slow) = (linux_then(1), Slow::new(PAGE));
    host.hold(FIRST);
    host.hold(SECOND);
    launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
    slow.serve(&mut host, |_, _| ());
    only_one_is_at(&host, FIRST);
    host.let_go(FIRST);
    slow.serve(&mut host, |_, _| ());
    only_one_is_at(&host, SECOND);
    host.time_passes(SLICE);
    host.let_go(SECOND);
    slow.serve(&mut host, |_, _| ());
    if let Some((_, News::Ended(_))) = slow.news.last() {
        stop(host)
    }
    slow.news
}
/// There is one CPU. A child fills the largest pipe, and has a page left. That wakes its parent, which takes only one byte. The
/// child breathes there, so it's in the queue for the CPU, and not asleep at the pipe. It is there before its brother, whom the
/// parent makes only now. So the brother finds the last page.
#[test]
fn a_long_write_breathes() {
    let mut all = Family::new();
    let writes = all.here();
    all.comes_to(SECOND);
    all.moves(WRITE, [4, (MOST + PAGE) as u32], FAR, bytes(MOST + PAGE));
    all.ends();
    let helper = all.here();
    all.ends();
    let brother = all.here();
    all.moves(READ, [3, PAGE as u32], FAR, bytes(PAGE));
    all.ends();
    let begins = all.here();
    all.pipes(OWN, 0, [3, 4]);
    all.changes_size(4, MOST as u32, bytes(MOST));
    // Fault SECOND's page and FAR's file-backed first page before fork so `writes` never traps or sleeps before breathing.
    all.0.push(Step::Store(SECOND + 8, 0));
    all.0.push(Step::Load(FAR));
    alone_with_its_cpu(&mut all);
    all.forks(writes, 2);
    // Keep a runnable sibling in the queue when `writes` begins so its slice is armed.
    all.forks(helper, 3);
    all.moves(READ, [3, 1], FAR, bytes(1));
    never_waits(&mut all, 3);
    all.forks(brother, 4);
    all.moves(READ, [3, MOST as u32], FAR, bytes(MOST - 1));
    all.waits_for_a_good_one(4);
    all.waits_for_a_good_one(2);
    all.waits_for_a_good_one(3);
    all.ends();
    alone("a_long_write_breathes", || {
        let news = breathes_after_slice(all, begins);
        assert_eq!(
            news,
            [(1, News::Loaded), (1, EXITED)],
            "a wait takes them in the order"
        );
    })
}
/// The same with a page that is all that the brother needs: he sleeps at the front of the line as the child breathes, and their
/// parent takes one page. The child stands behind him, although it's the first to run. If it took that page, the brother would
/// find the pipe full, and their parent would wait for him for ever.
#[test]
fn who_breathes_goes_behind_the_others() {
    let mut all = Family::new();
    let writes = all.here();
    all.comes_to(SECOND);
    all.moves(WRITE, [4, (MOST + PAGE) as u32], FAR, bytes(MOST + PAGE));
    all.ends();
    let brother = all.here();
    all.moves(WRITE, [4, PAGE as u32], FAR, bytes(PAGE));
    all.ends();
    let begins = all.here();
    all.pipes(OWN, 0, [3, 4]);
    all.changes_size(4, MOST as u32, bytes(MOST));
    // Fault SECOND's page and FAR's file-backed first page before fork so `writes` never traps or sleeps before breathing.
    all.0.push(Step::Store(SECOND + 8, 0));
    all.0.push(Step::Load(FAR));
    alone_with_its_cpu(&mut all);
    all.forks(writes, 2);
    all.forks(brother, 3);
    all.moves(READ, [3, PAGE as u32], FAR, bytes(PAGE));
    all.waits_for_a_good_one(3);
    all.moves(READ, [3, MOST as u32], FAR, bytes(MOST));
    all.waits_for_a_good_one(2);
    all.ends();
    alone("who_breathes_goes_behind_the_others", || {
        let news = breathes_after_slice(all, begins);
        assert_eq!(
            news,
            [(1, News::Loaded), (1, EXITED)],
            "a wait takes them in the order"
        );
    })
}
/// What a program has so much of that a fork takes more than one piece.
#[derive(Clone, Copy, Debug)]
enum Much {
    Files,
    Mappings,
    /// One in each 2 MiB. A fork goes over all places of such a block.
    Pages,
}
const EACH: [Much; 3] = [Much::Files, Much::Mappings, Much::Pages];
/// Where they are.
const MANY_PAGES: u32 = 0x9000_0000;
const BLOCK: u32 = 2 << 20;
const READ_AND_WRITE: u32 = 3;
impl Much {
    fn comes(self, all: &mut Family) {
        const AT: u32 = MANY_PAGES;
        match self {
            Much::Files => {
                all.0.push(Step::Call([DUP, 0, 0]));
                let last = Fd::new(100).expect("a descriptor");
                let n = Answer::from(last).register();
                all.0.push(Step::Until { back: 1, n })
            }
            // With a hole between any two, or they would be one.
            Much::Mappings => {
                let page = PAGE as u32;
                (0..66).for_each(|n| {
                    all.maps([AT + 2 * n * page, page], READ_AND_WRITE, 0, true);
                    // It would be too long with a look at each answer.
                    all.0.pop();
                });
                let last = u64::from(AT + 2 * 65 * page);
                all.0.push(Step::Store(last, 1))
            }
            Much::Pages => {
                all.maps([AT, 10 * BLOCK], READ_AND_WRITE, 0, true);
                self.is_used(all)
            }
        }
    }
    /// After a fork nobody may write to a page any more, and the next fork has nothing to do there. Then it can be over in one piece. So
    /// a program that is to fork for long writes to each block again.
    fn is_used(self, all: &mut Family) {
        if let Much::Pages = self {
            let each = (0..10).map(|n| Step::Store((MANY_PAGES + n * BLOCK).into(), 1));
            all.0.extend(each)
        }
    }
}
/// There is one CPU. A program with much of something has a child that waits for the CPU, and makes a call that takes long. The child
/// writes a byte into a pipe that nobody ever waits at, and then it comes to a place where a test can hold it. If the call gives way,
/// the byte is there right after it.
///
/// `uses` comes after the fork and before the clock moves. In the call itself the program is to be in the kernel only once.
fn a_long_call(
    comes: impl FnOnce(&mut Family),
    uses: impl FnOnce(&mut Family),
    child_check: impl FnOnce(&mut Family),
    calls: impl FnOnce(&mut Family, Begin),
) -> (Family, Begin) {
    let mut all = Family::new();
    let grandchild = all.here();
    all.ends();
    let child = all.here();
    child_check(&mut all);
    all.moves(WRITE, [4, 1], OWN, bytes(1));
    all.comes_to(SECOND);
    all.ends();
    let begins = all.here();
    all.pipes(OWN, NONBLOCK.into(), [3, 4]);
    comes(&mut all);
    alone_with_its_cpu(&mut all);
    all.forks(child, 2);
    uses(&mut all);
    // Hold after the fork so the child is queued (arming the slice) and the test can advance the clock.
    all.comes_to(BEFORE_LONG_CALL);
    calls(&mut all, grandchild);
    all.moves(READ, [3, 1], OWN, bytes(1));
    all.ends();
    (all, begins)
}
/// It forks once more, with so much of each. Child 2 checks that child 3 does not exist yet
/// (`getpgid(3) == ESRCH`), proving it got the CPU in the middle of the fork and not after `fork` returned.
fn long_forks() -> [(String, (Family, Begin)); 3] {
    const GETPGID: u64 = 121;
    EACH.map(|much| {
        let forks = a_long_call(
            |all| much.comes(all),
            |all| much.is_used(all),
            |all| all.asks([GETPGID, 3, 0], Errno::ESRCH.into()),
            |all, grandchild| all.forks(grandchild, 3),
        );
        (format!("a long fork gives way: {much:?}"), forks)
    })
}
/// What a program does with much memory, or with very many mappings.
#[derive(Clone, Copy, Debug)]
enum Changes {
    Unmaps,
    MapsOver,
    Closes,
    /// `mremap`, to a place where no page table fits as it is.
    Moves,
    /// `MADV_DONTNEED`.
    Empties,
    /// `MADV_DONTFORK`, for mappings with holes in between.
    Advises,
    /// `mincore`: it only looks at each page.
    Looks,
    /// The kernel goes over all mappings, to count what the program has: `RLIMIT_AS`.
    CountsAll,
}
impl Changes {
    fn comes(self, all: &mut Family) {
        match self {
            Changes::CountsAll => {}
            Changes::Advises => return Much::Mappings.comes(all),
            Changes::Unmaps
            | Changes::MapsOver
            | Changes::Closes
            | Changes::Moves
            | Changes::Looks
            | Changes::Empties => return Much::Pages.comes(all),
        }
        const LIMIT: u32 = OWN as u32 + 16;
        all.0.push(Step::Store(LIMIT.into(), 1 << 40));
        all.0.push(Step::Store(u64::from(LIMIT) + 8, u64::MAX));
        all.does(limit(Resource::AddressSpace.number(), LIMIT, 0));
        very_many_mappings(all, 200)
    }
    fn does(self, all: &mut Family) {
        const NOTHING: u32 = 0;
        const MAY_MOVE: u32 = 1;
        const TO: u32 = 2;
        const DONT_NEED: u32 = 4;
        const DONT_FORK: u32 = 10;
        let place = [MANY_PAGES, 10 * BLOCK];
        match self {
            Changes::Moves => {
                let to = 0x3000_0000 + 100 * PAGE as u32;
                all.moves_it([place, [to, place[1]]], MAY_MOVE | TO, Ok(to))
            }
            Changes::Empties => all.advises(place, DONT_NEED),
            // What it hears goes into the first of these pages.
            Changes::Looks => {
                let at = with_a_third(place[0], place[0]);
                all.asks([MINCORE, at, place[1].into()], ().into())
            }
            Changes::Advises => {
                let at = with_a_third(place[0], DONT_FORK);
                all.asks([MADVISE, at, place[1].into()], Errno::ENOMEM.into())
            }
            Changes::Unmaps => all.does([MUNMAP, place[0].into(), place[1].into()]),
            Changes::MapsOver => all.maps(place, READ_AND_WRITE, 0, true),
            Changes::Closes => all.allows(place, NOTHING, true),
            Changes::CountsAll => all.maps([MANY_PAGES, PAGE as u32], READ_AND_WRITE, 0, true),
        }
    }
}
/// It changes its memory.
fn long_changes(all: &[Changes]) -> Vec<(String, (Family, Begin))> {
    let each = all.iter().map(|how| {
        let changes = a_long_call(|all| how.comes(all), |_| (), |_| (), |all, _| how.does(all));
        (format!("a long change gives way: {how:?}"), changes)
    });
    each.collect()
}
/// Twice as many mappings, anywhere, and each with other rights than its neighbours, or they would be one.
fn very_many_mappings(all: &mut Family, pairs: u64) {
    for may in [1, 3] {
        const PRIVATE_ANONYMOUS: u32 = 0x22;
        let len = with_a_fourth(PAGE as u32, PRIVATE_ANONYMOUS);
        all.0.push(Step::Call([MMAP, with_a_third(0, may), len]))
    }
    let times = pairs - 1;
    all.0.push(Step::Repeat { back: 2, times })
}
/// Hold point right before the long call in [`a_long_call`] / [`long_calls`].
const BEFORE_LONG_CALL: u64 = SECOND + 16;
/// Runs each of them on a machine with one CPU. `in_the_middle` comes when the first child has got the CPU, if it's held there.
fn long_calls(
    host: &mut Host,
    each: impl IntoIterator<Item = (String, (Family, Begin))>,
    held: &[u64],
    end: News,
    mut in_the_middle: impl FnMut(&mut Host, &mut Slow, u32),
) {
    const SLICE: Ticks = Ticks(3 * FakeCpu::HZ / 1000);
    for (job, (what, (all, begins))) in (1..).zip(each) {
        let mut slow = Slow::new(PAGE);
        held.iter().for_each(|&at| host.hold(at));
        host.hold(BEFORE_LONG_CALL);
        launch_linux(host, job, [0; 3], &program(&all.0, begins.0));
        slow.serve(host, |_, _| ());
        only_one_is_at(host, FIRST);
        host.let_go(FIRST);
        slow.serve(host, |_, _| ());
        only_one_is_at(host, BEFORE_LONG_CALL);
        // Advance the stopped clock by one slice without ringing the alarm so the long call gives way at its first breath.
        host.time_passes(SLICE);
        host.let_go(BEFORE_LONG_CALL);
        slow.serve(host, |_, _| ());
        in_the_middle(host, &mut slow, job);
        let last = slow.news.last();
        assert_eq!(last, Some(&(job, end)), "{what}")
    }
}
#[test]
fn a_long_fork_gives_way() {
    alone("a_long_fork_gives_way", || {
        let mut host = linux_then(1);
        long_calls(&mut host, long_forks(), &[FIRST], EXITED, |_, _, _| ());
        stop(host)
    })
}
/// A change of much memory does so too, and so does a call that only looks at very many mappings.
#[test]
fn a_long_change_gives_way() {
    use Changes::*;
    let each = long_changes(&[
        Unmaps, MapsOver, Closes, Moves, Empties, Advises, Looks, CountsAll,
    ]);
    alone("a_long_change_gives_way", || {
        let mut host = linux_then(1);
        long_calls(&mut host, each, &[FIRST], EXITED, |_, _, _| ());
        stop(host)
    })
}
/// With one CPU nobody can kill a program that keeps it. Here somebody can, and what is left of the change isn't done any more. Each
/// piece has a flush of its own, and there are ten.
#[test]
fn a_kill_ends_a_long_change() {
    const MOST_AFTER: u64 = 2;
    use Changes::*;
    let each = long_changes(&[Unmaps, MapsOver, Moves, Empties]);
    alone("a_kill_ends_a_long_change", || {
        let mut host = linux_then(1);
        let flushes = |host: &Host| host.counts()[Count::Flush as usize];
        long_calls(
            &mut host,
            each,
            &[FIRST, SECOND],
            KILLED,
            |host, slow, job| {
                only_one_is_at(host, SECOND);
                kill(host, job);
                let before = flushes(host);
                host.let_go(SECOND);
                slow.serve(host, |_, _| ());
                let after = flushes(host) - before;
                println!("{after} flushes after the kill of job {job}");
                assert!(
                    after <= MOST_AFTER,
                    "a change goes on after a kill: {after} flushes"
                )
            },
        );
        stop(host)
    })
}
/// The first child has the CPU in the middle of a fork, as the test above shows. There all of them are killed. So the fork
/// breaks off, and nothing is left of its copy.
#[test]
fn a_kill_ends_a_long_fork() {
    alone("a_kill_ends_a_long_fork", || {
        let mut host = linux_then(1);
        long_calls(
            &mut host,
            long_forks(),
            &[FIRST, SECOND],
            KILLED,
            |host, slow, job| {
                only_one_is_at(host, SECOND);
                kill(host, job);
                host.let_go(SECOND);
                slow.serve(host, |_, _| ())
            },
        );
        stop(host)
    })
}
/// The same with very many mappings, and the count of what is still copied after the kill: hardly anything. If the fork went on
/// to its end, a program with 524,288 mappings couldn't be stopped for most of a second.
#[test]
fn a_kill_stops_a_fork_of_very_many_mappings() {
    const PAIRS: u64 = 2_000;
    const THIRD: u64 = SECOND + 8;
    /// A piece has 64 steps.
    const MOST_BEFORE: u64 = 200;
    /// What the kill itself may take.
    const MOST_AFTER: u64 = 20;
    let mut all = Family::new();
    let child = all.here();
    all.comes_to(SECOND);
    all.ends();
    let begins = all.here();
    very_many_mappings(&mut all, PAIRS);
    alone_with_its_cpu(&mut all);
    all.forks(child, 2);
    all.comes_to(THIRD);
    all.forks(child, 3);
    all.ends();
    alone("a_kill_stops_a_fork_of_very_many_mappings", || {
        let (mut host, mut slow) = (linux_then(1), Slow::new(PAGE));
        for at in [FIRST, SECOND, THIRD] {
            host.hold(at)
        }
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        let has = host.out().pieces;
        assert!(
            has > 2 * PAIRS,
            "so many mappings: {has} pieces of the heap"
        );
        host.let_go(FIRST);
        slow.serve(&mut host, |_, _| ());
        // The first child is there, and waits for the CPU that its parent has.
        only_one_is_at(&host, THIRD);
        let taken = |host: &Host| host.counts()[Count::PieceOut as usize];
        let before = taken(&host);
        host.time_passes(Ticks(3 * FakeCpu::HZ / 1000));
        host.let_go(THIRD);
        slow.serve(&mut host, |_, _| ());
        only_one_is_at(&host, SECOND);
        let in_the_middle = taken(&host);
        kill(&mut host, 1);
        host.let_go(SECOND);
        slow.serve(&mut host, |_, _| ());
        let copied = [in_the_middle - before, taken(&host) - in_the_middle];
        println!("{copied:?} pieces of the heap before the kill and after it, of {has}");
        assert!(copied[0] < MOST_BEFORE, "the child came late: {copied:?}");
        assert!(
            copied[1] < MOST_AFTER,
            "a fork goes on after a kill: {copied:?} pieces of the heap before it and after it"
        );
        assert_eq!(slow.news.last(), Some(&(1, KILLED)));
        stop(host)
    })
}
/// SIGQUIT may leave a core, so the process takes it itself. It comes from the first child, in the middle of a fork that copies
/// very many files. The fork breaks off, and there never is a second child.
#[test]
fn a_signal_ends_a_long_fork() {
    const THIRD: u64 = SECOND + 8;
    let mut all = Family::new();
    let first = all.here();
    all.asks([KILL, 2, SIGQUIT], ().into());
    all.ends();
    let second = all.here();
    all.comes_to(SECOND);
    all.ends();
    let forks = all.here();
    Much::Files.comes(&mut all);
    // If the host's last answer interrupted it, it would hear of the signal there, and not in its fork.
    alone_with_its_cpu(&mut all);
    all.forks(first, 3);
    all.comes_to(THIRD);
    all.forks(second, 4);
    all.ends();
    let begins = all.here();
    all.forks(forks, 2);
    all.waits_for_one_that(2, SIGQUIT);
    all.ends();
    alone("a_signal_ends_a_long_fork", || {
        let (mut host, mut slow) = (linux_then(1), Slow::new(PAGE));
        host.hold(FIRST);
        host.hold(SECOND);
        host.hold(THIRD);
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        only_one_is_at(&host, FIRST);
        host.let_go(FIRST);
        slow.serve(&mut host, |_, _| ());
        only_one_is_at(&host, THIRD);
        host.time_passes(Ticks(3 * FakeCpu::HZ / 1000));
        host.let_go(THIRD);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(host.held(), [], "it went on to the end");
        assert!(slow.news.contains(&(1, EXITED)), "{:?}", slow.news);
        stop(host)
    })
}
/// A child writes over 2 MiB, so it breathes twice, and both times in the middle of a piece. Its parent prints what it reads,
/// and that has to be each byte once and in its place.
#[test]
fn a_long_write_goes_on_where_it_was() {
    const LEN: usize = 2 * MOST + 3 * PAGE;
    /// A program's file has to fit into a command.
    const FAR_LEN: u64 = 48_000;
    const PIECE: usize = 45_001;
    let far: Vec<u8> = (0..FAR_LEN)
        .map(|n| (n.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect();
    // Each begins somewhere else.
    let pieces = (0..LEN.div_ceil(PIECE)).map(|n| (37 * n, PIECE.min(LEN - n * PIECE)));
    let list: Vec<_> = pieces
        .clone()
        .map(|(at, len)| (FAR + at as u64, len as u64))
        .collect();
    let mut all = Family::new();
    let child = all.here();
    all.lists(PAGES, &list);
    all.moves(WRITEV, [4, list.len() as u32], PAGES, bytes(LEN));
    all.ends();
    let begins = all.here();
    all.pipes(OWN, 0, [3, 4]);
    all.forks(child, 2);
    all.asks([CLOSE, 4, 0], ().into());
    all.moves(READ, [3, PAGE as u32], FAR, bytes(PAGE));
    let prints = all.here();
    all.moves(WRITE, [1, PAGE as u32], FAR, bytes(PAGE));
    all.0
        .push(Step::Call([READ, with_a_third(3, PAGE as u32), FAR]));
    all.back(prints, 0);
    all.waits_for_a_good_one(2);
    all.ends();
    alone("a_long_write_goes_on_where_it_was", || {
        let (mut host, mut slow) = (linux(), Slow::new(PAGE));
        let program = program_with(&far, &all.0, begins.0);
        launch_linux(&mut host, 1, [0, 1, 0], &program);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news.last(), Some(&(1, EXITED)), "how the parent ended");
        let want: Vec<_> = pieces.flat_map(|(at, len)| &far[at..at + len]).collect();
        let [got] = &slow.closed[..] else {
            panic!("one output")
        };
        assert_eq!(got.len(), want.len(), "bytes that came out");
        let wrong = got.iter().zip(want).position(|(got, want)| got != want);
        assert_eq!(wrong, None, "the first byte that isn't in its place");
        stop(host)
    })
}
/// `pipe` has no flags: its ends stay open in a program that `execve` starts, and they wait.
#[test]
fn pipe_makes_plain_ends() {
    const GET_MARK: u64 = 1;
    const GET_FLAGS: u64 = 3;
    const WRITE_ONLY: usize = 1;
    let mut all = Family::new();
    let begins = all.here();
    all.asks([PIPE, OWN, 0], ().into());
    all.finds_at(OWN, with_a_third(3, 4));
    for (end, access) in [(3, 0), (4, WRITE_ONLY)] {
        all.asks([FCNTL, end, GET_MARK], CloseOnExec(false).into());
        all.asks([FCNTL, end, GET_FLAGS], bytes(access));
    }
    all.moves(WRITE, [4, 8], FAR, bytes(8));
    all.moves(READ, [3, 9], OWN, bytes(8));
    all.finds_at(OWN, 0x0707_0707_0707_0707);
    all.asks([PIPE, 8, 0], Errno::EFAULT.into());
    all.ends();
    alone("pipe_makes_plain_ends", || {
        does(all, begins, "how a program with a plain pipe ended")
    })
}
/// `O_DIRECT` makes a pipe of packets. The writing end has it, and may give it away again: `pipe_packets`.
#[test]
fn a_pipe_of_packets() {
    const GET_FLAGS: u64 = 3;
    const SET_FLAGS: u64 = 4;
    const DIRECT: u32 = 0o40_000;
    let mut all = Family::new();
    let begins = all.here();
    all.pipes(OWN, (DIRECT | NONBLOCK).into(), [3, 4]);
    all.asks([FCNTL, 3, GET_FLAGS], bytes(NONBLOCK as usize));
    let writes = (1 | NONBLOCK | DIRECT) as usize;
    all.asks([FCNTL, 4, GET_FLAGS], bytes(writes));
    let short = |all: &mut Family| {
        for len in [3, 4] {
            all.moves(WRITE, [4, len], OWN, bytes(len as usize))
        }
    };
    let sets = |all: &mut Family, flags| {
        let call = [FCNTL, with_a_third(4, flags), SET_FLAGS];
        all.asks(call, ().into())
    };
    short(&mut all);
    all.moves(READ, [3, 100], FAR, bytes(3));
    all.moves(READ, [3, 2], FAR, bytes(2));
    all.moves(READ, [3, 100], FAR, Errno::EAGAIN.into());
    sets(&mut all, NONBLOCK);
    short(&mut all);
    all.moves(READ, [3, 100], FAR, bytes(7));
    sets(&mut all, NONBLOCK | DIRECT);
    short(&mut all);
    all.moves(READ, [3, 100], FAR, bytes(3));
    all.ends();
    alone("a_pipe_of_packets", || {
        does(all, begins, "how a program with a pipe of packets ended")
    })
}
const GET_SIZE: u64 = 1032;
const SET_SIZE: u32 = 1031;
/// A child sleeps in a full pipe, and its parent makes the pipe larger. Then there is room for the rest. Real Linux did the same,
/// 200 times of 200 (7.0.14, x86-64).
#[test]
fn a_pipe_grows_and_its_writer_goes_on() {
    let mut all = Family::new();
    let child = all.here();
    all.lists(PAGES, &[(OWN, PAGE as u64); TOO_MANY]);
    all.moves(WRITEV, [4, TOO_MANY as u32], PAGES, bytes(FULL + PAGE));
    all.ends();
    let begins = all.here();
    all.pipes(OWN, 0, [3, 4]);
    all.forks(child, 2);
    all.comes_to(FIRST);
    all.changes_size(3, 1 << 17, bytes(1 << 17));
    all.waits_for_a_good_one(2);
    all.ends();
    alone("a_pipe_grows_and_its_writer_goes_on", || {
        in_this_order(all, begins, &[FIRST])
    })
}
/// The rows of `pages` in `programs`, where real Linux says the same. What is in the pipe counts in whole pages, and keeps its
/// order wherever the first one was.
#[test]
fn a_pipe_has_the_size_that_it_is_given() {
    const PAGE_LEN: u32 = PAGE as u32;
    const TO: u64 = OWN + 0x100;
    let mut all = Family::new();
    let begins = all.here();
    all.pipes(OWN, NONBLOCK.into(), [3, 4]);
    for end in [3, 4] {
        all.asks([FCNTL, end, GET_SIZE], bytes(FULL));
    }
    all.asks([FCNTL, 0, GET_SIZE], Errno::EBADF.into());
    // Not a pipe, and that comes before the wrong size.
    all.changes_size(0, u32::MAX, Errno::EBADF.into());
    all.changes_size(4, u32::MAX, Errno::EINVAL.into());
    all.changes_size(4, (1 << 20) + 1, Errno::EPERM.into());
    all.changes_size(4, 3 * PAGE_LEN, bytes(4 * PAGE));
    // The first page of the ring is in its middle, and there are three in all.
    let writes = |all: &mut Family, word| {
        all.0.push(Step::Store(TO, word));
        all.moves(WRITE, [4, PAGE_LEN - 0x200], TO, bytes(PAGE - 0x200));
    };
    let reads = |all: &mut Family, word| {
        all.moves(READ, [3, PAGE_LEN - 0x200], TO, bytes(PAGE - 0x200));
        all.finds_at(TO, word);
    };
    (1..=4).for_each(|word| writes(&mut all, word));
    all.moves(WRITE, [4, PAGE_LEN], OWN, Errno::EAGAIN.into());
    reads(&mut all, 1);
    reads(&mut all, 2);
    writes(&mut all, 5);
    all.changes_size(4, 2 * PAGE_LEN, Errno::EBUSY.into());
    // Not a byte of the first page may be left.
    all.moves(READ, [3, 8], TO, bytes(8));
    all.finds_at(TO, 3);
    all.changes_size(4, 2 * PAGE_LEN, Errno::EBUSY.into());
    all.moves(READ, [3, PAGE_LEN - 0x208], TO, bytes(PAGE - 0x208));
    all.changes_size(4, 2 * PAGE_LEN, bytes(2 * PAGE));
    all.asks([FCNTL, 3, GET_SIZE], bytes(2 * PAGE));
    all.moves(WRITE, [4, PAGE_LEN], OWN, Errno::EAGAIN.into());
    reads(&mut all, 4);
    reads(&mut all, 5);
    all.changes_size(3, 0, bytes(PAGE));
    writes(&mut all, 6);
    all.moves(WRITE, [4, PAGE_LEN], OWN, Errno::EAGAIN.into());
    all.ends();
    alone("a_pipe_has_the_size_that_it_is_given", || {
        does(
            all,
            begins,
            "how a program that changes a pipe's size ended",
        )
    })
}
/// One child sleeps in an empty pipe and one in a full pipe, and their parent sleeps in a wait. Everybody has all four ends, so
/// nothing in the container can ever wake one of them. The host's kill does.
#[test]
fn a_kill_finds_who_sleeps_at_a_pipe() {
    let mut all = Family::new();
    let reads = all.here();
    all.0.push(Step::Call([READ, with_a_third(3, 1), OWN]));
    all.ends();
    let writes = all.here();
    all.lists(PAGES, &[(OWN, PAGE as u64); TOO_MANY]);
    all.0.push(Step::Call([
        WRITEV,
        with_a_third(6, TOO_MANY as u32),
        PAGES,
    ]));
    all.ends();
    let begins = all.here();
    all.pipes(OWN, 0, [3, 4]);
    all.pipes(OWN, 0, [5, 6]);
    all.forks(reads, 2);
    all.forks(writes, 3);
    all.0.push(Step::Call([WAIT4, ANY.into(), 0]));
    all.ends();
    alone("a_kill_finds_who_sleeps_at_a_pipe", || {
        let (mut host, mut slow) = (linux(), Slow::new(PAGE));
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news, [(1, News::Loaded)], "all three sleep");
        kill(&mut host, 1);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news.last(), Some(&(1, KILLED)));
        stop(host)
    })
}
/// Nobody takes any order into account here: one process does all of it, and has to end well.
fn does(family: Family, begins: Begin, what: &str) {
    let (mut host, mut slow) = (linux(), Slow::new(PAGE));
    launch_linux(&mut host, 1, [0; 3], &program(&family.0, begins.0));
    slow.serve(&mut host, |_, _| ());
    assert_eq!(slow.news.last(), Some(&(1, EXITED)), "{what}");
    stop(host)
}
/// `pages` in `programs` has real Linux's answers: the flags come first, then the numbers, and then the place. Whatever is
/// wrong, no number is taken in the end.
#[test]
fn a_pipe_that_fails_leaves_no_number() {
    const NOWHERE: u64 = 8;
    const HALF: u64 = OWN + PAGE as u64 - 4;
    const LAST: u32 = 1023;
    let fd = |n: u32| Fd::new(n.into()).expect("a descriptor");
    let mut all = Family::new();
    let begins = all.here();
    all.asks([PIPE2, NOWHERE, 1], Errno::EINVAL.into());
    all.asks([PIPE2, NOWHERE, 0], Errno::EFAULT.into());
    all.asks([PIPE2, HALF, 0], Errno::EFAULT.into());
    all.asks([DUP, 0, 0], fd(3).into());
    // All of them, and then one is free.
    all.0.push(Step::Call([DUP, 0, 0]));
    let none = Answer::from(Errno::EMFILE).register();
    all.0.push(Step::Until { back: 1, n: none });
    all.asks([CLOSE, LAST.into(), 0], ().into());
    all.asks([PIPE2, OWN, 0], Errno::EMFILE.into());
    all.asks([PIPE2, NOWHERE, 0], Errno::EMFILE.into());
    all.asks([DUP, 0, 0], fd(LAST).into());
    all.ends();
    alone("a_pipe_that_fails_leaves_no_number", || {
        does(all, begins, "nobody has a number")
    })
}
/// As many files are open as a program may have at first. It looks for a free number from different places on, and forks. The
/// kernel counts its steps in each hold of its one lock, and stops if there are too many. Every other CPU would wait meanwhile.
#[test]
fn a_full_table_holds_nobody_up() {
    const LAST: u32 = 1023;
    const FROM: u64 = 0;
    let fd = |n: u32| Fd::new(n.into()).expect("a descriptor");
    let mut all = Family::new();
    let child = all.here();
    all.ends();
    let begins = all.here();
    let above = |all: &mut Family, from: u32, answer: Answer| {
        all.asks([FCNTL, with_a_third(0, from), FROM], answer)
    };
    all.0.push(Step::Call([DUP, 0, 0]));
    let none = Answer::from(Errno::EMFILE).register();
    all.0.push(Step::Until { back: 1, n: none });
    all.asks([CLOSE, 4, 0], ().into());
    above(&mut all, 5, Errno::EMFILE.into());
    above(&mut all, 2, fd(4).into());
    all.asks([CLOSE, LAST.into(), 0], ().into());
    above(&mut all, 5, fd(LAST).into());
    all.forks(child, 2);
    all.waits_for_a_good_one(2);
    all.ends();
    alone("a_full_table_holds_nobody_up", || {
        does(all, begins, "nobody waits for long")
    })
}
/// A write into an empty pipe fails, because its buffer goes on where nothing is mapped. Then nothing is in the pipe, `poll` says
/// so, and a read says so too. Linux 7.0 answers the same. After such a write, `poll` on Linux 6.12 finds that the pipe can be
/// read, and the read then finds nothing (docs/linux.md). So this question is in no program that has a record.
#[test]
fn a_write_that_fails_leaves_an_empty_pipe() {
    const GOOD: u64 = OWN + PAGE as u64 - 50;
    let mut all = Family::new();
    let begins = all.here();
    all.pipes(OWN, NONBLOCK.into(), [3, 4]);
    all.polls(3, IN, 0);
    all.moves(WRITE, [4, 100], GOOD, Errno::EFAULT.into());
    all.polls(3, IN, 0);
    all.polls(4, OUT, OUT);
    all.moves(READ, [3, 8], OWN, Errno::EAGAIN.into());
    // The same question, once there is something.
    all.moves(WRITE, [4, 8], OWN, bytes(8));
    all.polls(3, IN, IN);
    all.ends();
    alone("a_write_that_fails_leaves_an_empty_pipe", || {
        does(all, begins, "how a program with a failed write ended")
    })
}
/// Standard input is what the host brings. `poll` finds bytes once they are there, and in the end that nobody writes any more. A
/// program that mustn't wait hears EAGAIN. In both cases the host hears that somebody wants bytes. A `read` with less than a page in
/// front of a hole has read nothing, and takes nothing away.
#[test]
fn a_program_reads_its_input() {
    const TO: u64 = OWN + 0x100;
    const HOLE: u64 = OWN + PAGE as u64;
    let mut all = Family::new();
    let begins = all.here();
    // While a CPU is held, it hears no answer. So the first read waits until the stream is open.
    all.moves(READ, [0, 100], TO, bytes(1));
    never_waits(&mut all, 0);
    all.polls(0, IN, 0);
    all.comes_to(FIRST);
    all.polls(0, IN, IN);
    all.moves(READ, [0, 100], HOLE - 3, Errno::EFAULT.into());
    all.lists(LIST, &[(TO, 4), (TO + 8, 100)]);
    all.moves(READV, [0, 2], LIST, bytes(8));
    all.finds_at(TO, 0x3322_1100);
    all.moves(READ, [0, 0], TO, bytes(0));
    all.moves(READ, [0, 100], TO, Errno::EAGAIN.into());
    all.comes_to(SECOND);
    all.polls(0, IN, HUP);
    all.moves(READ, [0, 100], TO, bytes(0));
    all.moves(READ, [0, 100], TO, bytes(0));
    all.moves(WRITE, [0, 1], TO, Errno::EBADF.into());
    all.ends();
    alone("a_program_reads_its_input", || {
        let (mut host, mut slow) = (linux(), Slow::new(PAGE));
        let program = program(&all.0, begins.0);
        launch_linux(&mut host, 1, [1, 0, 0], &program);
        let recv = slow.keep_the_recv(&mut host);
        host.hold(FIRST);
        host.hold(SECOND);
        host.brings(recv, b"1");
        for (at, some) in [(FIRST, &b"\x00\x11\x22\x33four"[..]), (SECOND, b"")] {
            let recv = slow.keep_the_recv(&mut host);
            only_one_is_at(&host, at);
            host.brings(recv, some);
            host.let_go(at)
        }
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news, [(1, News::Loaded), (1, EXITED)], "how it ended");
        stop(host)
    })
}
/// There is memory for the first page of a `read` or `readv` buffer, and none for the second. The reader ends as out of memory
/// instead of going on with a partial count. The bytes it had copied into its first page do not come a second time to another reader
/// of the same input, and the rest stay for that reader.
fn read_with_memory_for_one_page(name: &str, use_readv: bool) {
    const PAGES: usize = 2 * PAGE + 10;
    const THIRD: u64 = SECOND + 8;
    let out_of_memory = News::Ended(End {
        how: How::OutOfMemory,
        code: 0,
    });
    let input: Vec<u8> = (0..=250).cycle().take(1 + PAGES).collect();
    let prep_list = |all: &mut Family| {
        if use_readv {
            all.lists(
                LIST,
                &[(FAR, PAGE as u64), (FAR + PAGE as u64, (PAGE + 10) as u64)],
            );
        }
    };
    let read_two = |all: &mut Family| {
        if use_readv {
            all.0.push(Step::Call([READV, with_a_third(0, 2), LIST]));
        } else {
            all.0
                .push(Step::Call([READ, with_a_third(0, PAGES as u32), FAR]));
        }
    };

    // Process 1 alone: ends as out of memory.
    let mut one = Family::new();
    let begins_one = one.here();
    one.has_the_most();
    one.moves(READ, [0, 1], FAR, bytes(1));
    one.moves(WRITE, [1, 1], FAR, bytes(1));
    prep_list(&mut one);
    one.comes_to(FIRST);
    one.comes_to(SECOND);
    read_two(&mut one);
    // It must never reach this step.
    one.ends();

    // Parent and child share stdin: the child dies on page 2, its copied page does not come twice, and the rest stay for the parent.
    let mut pair = Family::new();
    let child = pair.here();
    pair.has_the_most();
    pair.moves(READ, [0, 1], FAR, bytes(1));
    pair.moves(WRITE, [1, 1], FAR, bytes(1));
    prep_list(&mut pair);
    pair.comes_to(FIRST);
    pair.comes_to(SECOND);
    read_two(&mut pair);
    // If the call returned a partial count, end with code 3 instead of SIGKILL.
    pair.0.push(Step::Call([EXIT_GROUP, 3, 0]));
    let begins_pair = pair.here();
    pair.forks(child, 2);
    pair.waits_for_one_that(2, SIGKILL);
    pair.comes_to(THIRD);
    pair.moves(READ, [0, PAGES as u32], FAR, bytes(PAGE + 10));
    pair.moves(WRITE, [1, (PAGE + 10) as u32], FAR, bytes(PAGE + 10));
    pair.moves(READ, [0, 1], FAR, bytes(0));
    pair.ends();

    alone(name, || {
        let mut host = with_a_thief(2);

        // First: process 1 alone ends with OutOfMemory.
        let mut slow = Slow::new(ROOM);
        for at in [FIRST, SECOND, HERE, THERE] {
            host.hold(at)
        }
        slow.input.push_back(input.clone());
        launch_linux(&mut host, 1, [1, 2, 0], &program(&one.0, begins_one.0));
        slow.serve(&mut host, |_, _| ());
        only_one_is_at(&host, FIRST);
        a_thief_comes(&mut host, &mut slow, SECOND);
        host.let_go(SECOND);
        slow.serve(&mut host, |_, _| ());
        host.let_go(THERE);
        slow.serve(&mut host, |_, _| ());
        assert!(
            slow.news.contains(&(1, out_of_memory)) && slow.news.contains(&(2, EXITED)),
            "how it ended: {:?}",
            slow.news
        );
        assert_eq!(slow.closed.concat(), &input[..1], "other bytes came");

        // Second: parent and child share stdin.
        let mut slow = Slow::new(ROOM);
        for at in [FIRST, SECOND, THIRD, HERE, THERE] {
            host.hold(at)
        }
        slow.input.push_back(input.clone());
        launch_linux(&mut host, 3, [3, 4, 0], &program(&pair.0, begins_pair.0));
        slow.serve(&mut host, |_, _| ());
        only_one_is_at(&host, FIRST);
        a_thief_comes(&mut host, &mut slow, SECOND);
        host.let_go(SECOND);
        slow.serve(&mut host, |_, _| ());
        host.let_go(THERE);
        slow.serve(&mut host, |_, _| ());
        host.let_go(THIRD);
        slow.serve(&mut host, |_, _| ());
        let ends = |job| slow.news.contains(&(job, EXITED));
        assert!(ends(3) && ends(2), "how it ended: {:?}", slow.news);
        let want = [&input[..1], &input[1 + PAGE..]].concat();
        assert!(slow.closed.concat() == want, "other bytes came");
        stop(host)
    })
}
#[test]
fn a_read_with_memory_for_one_page() {
    read_with_memory_for_one_page("a_read_with_memory_for_one_page", false)
}
#[test]
fn a_readv_with_memory_for_one_page() {
    read_with_memory_for_one_page("a_readv_with_memory_for_one_page", true)
}
const IOCTL: u64 = 16;
impl Family {
    /// `FIONREAD` in ioctl(2): so many bytes are there.
    fn counts(&mut self, fd: u32, there: u32) {
        const FIONREAD: u64 = 0x541b;
        const TO: u64 = OWN + 0x80;
        let to = u32::try_from(TO).expect("half a register");
        // The number is an `int`, and what is behind it stays.
        self.0.push(Step::Store(TO, u64::MAX));
        self.asks([IOCTL, with_a_third(fd, to), FIONREAD], ().into());
        self.finds_at(TO, u64::from(there) | u64::MAX << 32)
    }
}
/// A program asks how much of its input is there, before it makes a buffer for it. If there is nothing, the host hears that somebody
/// wants bytes, or whoever asks until there are some would do so for ever. To ask takes nothing away.
#[test]
fn a_program_counts_its_input() {
    const TO: u64 = OWN + 0x100;
    let mut all = Family::new();
    let begins = all.here();
    // While a CPU is held, it hears no answer. So the first read waits until the stream is open.
    all.moves(READ, [0, 100], TO, bytes(1));
    all.counts(0, 0);
    all.comes_to(FIRST);
    all.counts(0, 8);
    all.moves(READ, [0, 3], TO, bytes(3));
    all.counts(0, 5);
    all.asks([IOCTL, 0, 0x541b], Errno::EFAULT.into());
    all.moves(READ, [0, 100], TO, bytes(5));
    all.counts(0, 0);
    all.comes_to(SECOND);
    all.counts(0, 0);
    all.moves(READ, [0, 100], TO, bytes(0));
    all.ends();
    alone("a_program_counts_its_input", || {
        let (mut host, mut slow) = (linux(), Slow::new(PAGE));
        launch_linux(&mut host, 1, [1, 0, 0], &program(&all.0, begins.0));
        let recv = slow.keep_the_recv(&mut host);
        host.hold(FIRST);
        host.hold(SECOND);
        host.brings(recv, b"1");
        for (at, some) in [(FIRST, &b"12345678"[..]), (SECOND, b"")] {
            let recv = slow.keep_the_recv(&mut host);
            only_one_is_at(&host, at);
            host.brings(recv, some);
            host.let_go(at)
        }
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news, [(1, News::Loaded), (1, EXITED)], "how it ended");
        stop(host)
    })
}
/// A program asks how much is there until a whole message is, and reads nothing before that. The message comes in pieces. So each time
/// that it counts, the host hears that somebody wants more. A `poll` finds that something is there, and needs no more than that.
#[test]
fn the_count_goes_on_without_a_read() {
    const TO: u64 = OWN + 0x100;
    const THIRD: u64 = SECOND + 8;
    const FOURTH: u64 = THIRD + 8;
    let mut all = Family::new();
    let begins = all.here();
    // While a CPU is held, it hears no answer. So the first read waits until the stream is open.
    all.moves(READ, [0, 100], TO, bytes(1));
    all.counts(0, 0);
    all.comes_to(FIRST);
    all.polls(0, IN, IN);
    all.comes_to(SECOND);
    all.counts(0, 1);
    all.comes_to(THIRD);
    all.counts(0, 5);
    all.comes_to(FOURTH);
    all.counts(0, 5);
    all.moves(READ, [0, 100], TO, bytes(5));
    all.moves(READ, [0, 100], TO, bytes(0));
    all.ends();
    alone("the_count_goes_on_without_a_read", || {
        let (mut host, mut slow) = (linux(), Slow::new(PAGE));
        launch_linux(&mut host, 1, [1, 0, 0], &program(&all.0, begins.0));
        let recv = slow.keep_the_recv(&mut host);
        for at in [FIRST, SECOND, THIRD, FOURTH] {
            host.hold(at)
        }
        host.brings(recv, b"1");
        let recv = slow.keep_the_recv(&mut host);
        only_one_is_at(&host, FIRST);
        host.brings(recv, b"a");
        host.let_go(FIRST);
        let recvs = slow.keep(&mut host, |_, asked| matches!(asked, Request::Recv { .. }));
        assert_eq!(recvs.len(), 0, "a `poll` that found a byte asks for more");
        only_one_is_at(&host, SECOND);
        host.let_go(SECOND);
        for (at, some) in [(THIRD, &b"bcde"[..]), (FOURTH, b"")] {
            let recv = slow.keep_the_recv(&mut host);
            only_one_is_at(&host, at);
            host.brings(recv, some);
            host.let_go(at)
        }
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news, [(1, News::Loaded), (1, EXITED)], "how it ended");
        stop(host)
    })
}
/// The host doesn't open the input that it has offered. That is an error each time, and never the end. It isn't EPIPE either, which
/// comes with a signal.
#[test]
fn an_input_that_the_host_refuses() {
    let mut all = Family::new();
    let begins = all.here();
    for _ in 0..2 {
        all.moves(READ, [0, 100], OWN, Errno::EIO.into());
        all.polls(0, IN, ERR);
        all.counts(0, 0)
    }
    all.ends();
    alone("an_input_that_the_host_refuses", || {
        let (mut host, mut slow) = (linux(), Slow::new(PAGE));
        let program = program(&all.0, begins.0);
        launch_linux(&mut host, 1, [1, 0, 0], &program);
        let open = slow.keep_the_open(&mut host);
        host.answer(open, refused(HostError::Closed));
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news, [(1, News::Loaded), (1, EXITED)], "how it ended");
        stop(host)
    })
}
/// `writev` writes one piece behind the other, and `readv` fills one buffer after the other. The ends never wait, because
/// `pipe2` has said so for both, and each can only do one thing.
#[test]
fn one_read_fills_many_buffers() {
    const CLOSES_ON_EXEC: u32 = 0o2_000_000;
    const LIST: u64 = OWN + 0x100;
    const TO: u64 = OWN + 0x200;
    const GET_MARK: u64 = 1;
    let mut all = Family::new();
    let begins = all.here();
    all.pipes(OWN, (NONBLOCK | CLOSES_ON_EXEC).into(), [3, 4]);
    for end in [3, 4] {
        all.asks([FCNTL, end, GET_MARK], CloseOnExec(true).into())
    }
    all.moves(READ, [3, 8], TO, Errno::EAGAIN.into());
    // Buffers of a page each, and one more than the pipe holds.
    all.lists(LIST, &[(FAR, PAGE as u64); TOO_MANY]);
    all.moves(WRITEV, [4, TOO_MANY as u32], LIST, bytes(FULL));
    all.moves(WRITE, [4, 1], TO, Errno::EAGAIN.into());
    all.moves(READV, [3, TOO_MANY as u32], LIST, bytes(FULL));
    all.0.push(Step::Store(OWN + 16, 0x1111_1111_2222_2222));
    all.0.push(Step::Store(OWN + 32, 0x3333_3333_4444_4444));
    all.lists(LIST, &[(OWN + 16, 8), (0, 0), (OWN + 32, 8)]);
    all.moves(WRITEV, [4, 3], LIST, bytes(16));
    // The last one has more room than there are bytes.
    all.lists(LIST, &[(TO, 4), (TO + 8, 8), (TO + 24, 100)]);
    all.moves(READV, [3, 3], LIST, bytes(16));
    all.finds_at(TO, 0x2222_2222);
    all.finds_at(TO + 8, 0x4444_4444_1111_1111);
    all.finds_at(TO + 24, 0x3333_3333);
    all.moves(READV, [3, 3], LIST, Errno::EAGAIN.into());
    all.moves(READV, [4, 3], LIST, Errno::EBADF.into());
    all.moves(WRITEV, [3, 3], LIST, Errno::EBADF.into());
    all.moves(READV, [3, 1025], LIST, Errno::EINVAL.into());
    all.asks([CLOSE, 4, 0], ().into());
    all.moves(READV, [3, 3], LIST, bytes(0));
    all.ends();
    alone("one_read_fills_many_buffers", || {
        does(
            all,
            begins,
            "how one process with both ends of a pipe ended",
        )
    })
}
/// There is nothing at the place for the status, or only its first half is there. The wait answers EFAULT, and the child has been
/// waited for all the same. `waits` in `programs` asks real Linux.
#[test]
fn a_status_without_a_place() {
    const HALF: u64 = OWN + PAGE as u64 - 2;
    let mut all = Family::new();
    let child = all.here();
    all.ends();
    let begins = all.here();
    for (number, at) in [(2, 8), (3, HALF)] {
        all.forks(child, number);
        all.asks([WAIT4, number.into(), at], Errno::EFAULT.into());
        all.waits_for_nobody();
    }
    all.ends();
    alone("a_status_without_a_place", || {
        let (mut host, mut slow) = (linux(), Slow::new(PAGE));
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news.last(), Some(&(1, EXITED)), "how the parent ended");
        stop(host)
    })
}
/// Two signals come to a child before it takes another step, and either would end it. The first one does, also if the second one
/// is SIGKILL: #4698, fact 1, on real Linux.
#[test]
fn the_first_deadly_signal_counts() {
    let rows: [&[u64]; 4] = [
        &[SIGTERM],
        &[SIGKILL],
        &[SIGTERM, SIGKILL],
        &[SIGKILL, SIGTERM],
    ];
    // Where each child is held while its signals come, and before that its parent.
    let places = |row: u64| (FIRST + 16 * row, SECOND + 16 * row);
    let mut all = Family::new();
    let children = [0, 1, 2, 3].map(|row| {
        let child = all.here();
        all.comes_to(places(row).0);
        all.ends();
        child
    });
    let begins = all.here();
    let mut order = Vec::new();
    for (row, (signals, child)) in (0..).zip(rows.iter().zip(children)) {
        let (childs, parents) = places(row);
        let number = u32::try_from(row).expect("small") + 2;
        all.forks(child, number);
        all.comes_to(parents);
        for signal in *signals {
            all.asks([KILL, number.into(), *signal], ().into())
        }
        all.waits_for_one_that(number, signals[0]);
        all.waits_for_nobody();
        order.extend([parents, childs])
    }
    all.ends();
    alone("the_first_deadly_signal_counts", || {
        let news = goes_through(all, begins, &order);
        let well = news.contains(&(1, EXITED));
        assert!(well, "the first signal that ends it says how: {news:?}")
    })
}
/// A child sleeps until its own child ends, and nobody ends that one. Then SIGQUIT comes. That signal counts only when a thread
/// takes it, so the wait has to end at once.
#[test]
fn a_signal_ends_a_wait_for_a_child() {
    const LATER: u64 = SECOND + 8;
    let mut all = Family::new();
    let grandchild = all.here();
    all.comes_to(FIRST);
    all.ends();
    let child = all.here();
    all.forks(grandchild, 3);
    all.waits(ANY, 3);
    let begins = all.here();
    all.forks(child, 2);
    all.comes_to(SECOND);
    all.asks([KILL, 2, SIGQUIT], ().into());
    all.waits_for_one_that(2, SIGQUIT);
    all.comes_to(LATER);
    // The orphan is the first process's now.
    all.waits(ANY, 3);
    all.ends();
    alone("a_signal_ends_a_wait_for_a_child", || {
        // The first process comes to the third place while its grandchild is still held at the first one.
        let news = goes_through(all, begins, &[SECOND, LATER, FIRST]);
        assert!(news.contains(&(1, EXITED)), "{news:?}")
    })
}
/// A child's own child has ended, and that has ended its wait. It has no CPU yet, because on the only free one another process
/// computes, and then SIGQUIT comes to it. The wait has an answer, and whoever gives that may not swallow the signal.
///
/// The host's answer to the news of the launch interrupts the CPU that has sent it, and a program that is interrupted gives way. So
/// the first process waits for that alone. Otherwise the grandchild could have that CPU, and give way where it has to end.
#[test]
fn a_signal_comes_just_after_a_wait() {
    const LAUNCHED: u64 = SECOND + 24;
    const BEFORE: u64 = SECOND;
    const AFTER: u64 = SECOND + 8;
    const OTHERS: u64 = SECOND + 16;
    let mut all = Family::new();
    let grandchild = all.here();
    all.comes_to(FIRST);
    all.ends();
    let child = all.here();
    all.forks(grandchild, 3);
    all.waits(ANY, 3);
    all.ends();
    let other = all.here();
    all.comes_to(OTHERS);
    all.ends();
    let begins = all.here();
    all.comes_to(LAUNCHED);
    all.forks(child, 2);
    all.comes_to(BEFORE);
    all.forks(other, 4);
    all.comes_to(AFTER);
    all.asks([KILL, 2, SIGQUIT], ().into());
    all.waits_for_one_that(2, SIGQUIT);
    all.waits_for_a_good_one(4);
    all.waits_for_nobody();
    all.ends();
    alone("a_signal_comes_just_after_a_wait", || {
        let places = [LAUNCHED, BEFORE, FIRST, AFTER, OTHERS];
        let (news, _) = goes_through_on(at_that_time(boot_linux(2)), all, begins, &places);
        assert!(
            news.contains(&(1, EXITED)),
            "how the parent ended: {news:?}"
        )
    })
}
/// A child wants many random bytes, and SIGQUIT comes in the middle. The call doesn't wait for anybody, so it has to look.
#[test]
fn a_signal_ends_a_long_getrandom() {
    // Pages that no call fills in one go.
    const LONG: u64 = 16 * PAGE as u64;
    const WITHIN: u64 = FAR + PAGE as u64;
    const LAST: u64 = FAR + LONG - 1;
    let mut all = Family::new();
    let child = all.here();
    all.0.push(Step::Call([GETRANDOM, FAR, LONG]));
    all.ends();
    let begins = all.here();
    all.forks(child, 2);
    all.comes_to(SECOND);
    all.asks([KILL, 2, SIGQUIT], ().into());
    all.waits_for_one_that(2, SIGQUIT);
    all.ends();
    alone("a_signal_ends_a_long_getrandom", || {
        let (mut host, mut slow) = (linux(), Slow::new(PAGE));
        [WITHIN, SECOND, LAST]
            .into_iter()
            .for_each(|at| host.hold(at));
        let program = program(&all.0, begins.0);
        launch_linux(&mut host, 1, [0; 3], &program);
        for at in [SECOND, WITHIN] {
            slow.serve(&mut host, |_, _| ());
            host.let_go(at)
        }
        slow.serve(&mut host, |_, _| ());
        assert_eq!(host.held(), [], "it went on to the end");
        assert!(slow.news.contains(&(1, EXITED)), "{:?}", slow.news);
        stop(host)
    })
}
/// The host has closed the output that a child writes to. The child gets SIGPIPE, which ends it, and it never hears EPIPE.
#[test]
fn a_broken_pipe_ends_its_writer() {
    const SIGPIPE: u64 = 13;
    let mut all = Family::new();
    let child = all.here();
    all.comes_to(SECOND);
    all.asks(
        [WRITE, with_a_third(1, 8), FAR],
        ByteCount::capped(8).into(),
    );
    all.comes_to(FIRST);
    all.0.push(Step::Call([WRITE, with_a_third(1, 8), FAR]));
    all.ends();
    let begins = all.here();
    all.forks(child, 2);
    all.waits_for_one_that(2, SIGPIPE);
    all.ends();
    alone("a_broken_pipe_ends_its_writer", || {
        let (mut host, mut slow) = (linux(), Slow::new(PAGE));
        host.hold(FIRST);
        host.hold(SECOND);
        launch_linux(&mut host, 1, [0, 1, 0], &program(&all.0, begins.0));
        // The stream is open. Without that nobody would send yet, and the CPU that hears of it may be the one that is held.
        slow.serve(&mut host, |_, _| ());
        only_one_is_at(&host, SECOND);
        host.let_go(SECOND);
        let sends = |_: &Slow, request: &Request| matches!(request, Request::Send { .. });
        let sent = slow.keep(&mut host, sends);
        assert_eq!(sent.len(), 1, "the first write is on its way");
        for asked in sent {
            host.answer(asked, refused(HostError::Closed))
        }
        slow.serve(&mut host, |_, _| ());
        only_one_is_at(&host, FIRST);
        host.let_go(FIRST);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news.last(), Some(&(1, EXITED)), "how the parent ended");
        stop(host)
    })
}
/// A child is in the middle of a fork: it has all but the new one's kernel stack. Then process 1 sends SIGQUIT to everybody. The
/// signal counts only when a thread takes it, so whoever forks isn't dead yet. The new child would live on, because it wasn't there
/// when the signal came. So there is no child.
#[test]
fn a_signal_to_everybody_beside_a_fork() {
    const EVERYBODY: u64 = u32::MAX as u64;
    alone("a_signal_to_everybody_beside_a_fork", || {
        let none: [u64; 0] = [];
        assert_eq!(quits_beside_a_fork(EVERYBODY), none, "there is a new child")
    })
}
/// The same with process 1's own group, in which the new child would be too.
#[test]
fn a_signal_to_the_own_group_beside_a_fork() {
    alone("a_signal_to_the_own_group_beside_a_fork", || {
        let none: [u64; 0] = [];
        assert_eq!(quits_beside_a_fork(0), none, "there is a new child")
    })
}
/// The same with a group that the process has made which forks.
#[test]
fn a_signal_to_another_group_beside_a_fork() {
    alone("a_signal_to_another_group_beside_a_fork", || {
        let none: [u64; 0] = [];
        assert_eq!(quits_beside_a_fork(ITS_GROUP), none, "there is a new child")
    })
}
/// The same signal goes only to the one that forks. That doesn't disturb the fork, and the new child lives.
#[test]
fn a_signal_to_the_one_that_forks() {
    alone("a_signal_to_the_one_that_forks", || {
        assert_eq!(quits_beside_a_fork(2), [LATER], "there is no new child")
    })
}
/// The program has a handler for the signal to everybody. That would run now, and then the fork begins again, whatever the handler's
/// flags say: a fork never answers EINTR. So there is one new child, and it isn't the one that was begun first.
#[test]
fn a_handler_comes_before_a_fork() {
    alone("a_handler_comes_before_a_fork", || {
        let handled = Beside {
            signal: Signal::SIGWINCH.get().into(),
            ends_it: 0,
            new: 4,
            ..Beside::quits(u32::MAX.into())
        };
        assert_eq!(beside_a_fork(handled), [LATER], "there is no new child")
    })
}
const LATER: u64 = SECOND + 8;
/// `kill`'s -2, which is the group that process 2 has made.
const ITS_GROUP: u64 = -2i32 as u32 as u64;
fn quits_beside_a_fork(whom: u64) -> Vec<u64> {
    beside_a_fork(Beside::quits(whom))
}
/// Process 1 sends this signal, and process 2 is in the middle of a fork.
struct Beside {
    signal: u64,
    whom: u64,
    /// What process 1 hears of process 2 when that has ended: wait(2).
    ends_it: u64,
    /// The new child's number, if there is one.
    new: u32,
}
impl Beside {
    fn quits(whom: u64) -> Beside {
        Beside {
            signal: SIGQUIT,
            whom,
            ends_it: SIGQUIT,
            new: 3,
        }
    }
}
/// Where the new child is after that, if there is one. Process 1 doesn't end before that, or it would take the child along.
fn beside_a_fork(this: Beside) -> Vec<u64> {
    const LAST: u64 = LATER + 8;
    let mut all = Family::new();
    let handler = all.handler_marks(HANDLED, 1);
    let grandchild = all.here();
    all.is_told(GETPID, this.new);
    if this.ends_it == 0 {
        all.finds_at(HANDLED, 1);
    }
    all.comes_to(LATER);
    all.ends();
    let child = all.here();
    if this.whom == ITS_GROUP {
        all.asks([SETPGID, 0, 0], ().into())
    }
    all.comes_to(FIRST);
    all.forks(grandchild, this.new);
    if this.ends_it == 0 {
        all.finds_at(HANDLED, 1);
    }
    all.ends();
    let begins = all.here();
    if this.ends_it == 0 {
        all.0.push(Step::Store(HANDLED, 0));
        all.catches(Signal::SIGWINCH, handler, 0, 0);
    }
    all.forks(child, 2);
    all.comes_to(SECOND);
    all.asks([KILL, this.whom, this.signal], ().into());
    all.waits_for_one_that(2, this.ends_it);
    all.comes_to(LAST);
    all.ends();
    let (mut host, mut slow) = (linux(), Slow::new(PAGE));
    let held = |host: &Host| -> Vec<_> {
        let mut held: Vec<_> = host.held().into_iter().map(|(_, at)| at).collect();
        held.sort();
        held
    };
    for at in [FIRST, SECOND, LATER, LAST] {
        host.hold(at)
    }
    launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
    slow.serve(&mut host, |_, _| ());
    // Until now all stacks were new ones too.
    host.hold(Host::NEW_STACK);
    host.let_go(FIRST);
    slow.serve(&mut host, |_, _| ());
    assert_eq!(held(&host), [SECOND, Host::NEW_STACK], "one is in its fork");
    host.let_go(SECOND);
    slow.serve(&mut host, |_, _| ());
    assert_eq!(held(&host), [Host::NEW_STACK], "the signal has been sent");
    host.let_go(Host::NEW_STACK);
    slow.serve(&mut host, |_, _| ());
    let mut there = held(&host);
    assert_eq!(there.pop(), Some(LAST), "process 1 has heard of its child");
    host.let_go(LATER);
    host.let_go(LAST);
    slow.serve(&mut host, |_, _| ());
    assert_eq!(slow.news.last(), Some(&(1, EXITED)), "how the parent ended");
    stop(host);
    there
}
/// Somebody kills a process that is in the middle of a fork: it has all but its child's kernel stack. So its commit refuses, and
/// there never was a child.
///
/// Only the CPU that has asked for a command hears the kill, and while it is held it hears nothing. So the control thread is held
/// too at first, on its way to start another job. It has just asked, on the CPU where it is. Then the program is on the other one.
#[test]
fn a_kill_beside_a_fork() {
    /// Its load is stuck, so it keeps its kernel stack, and the fork needs a new one.
    const BESIDE: u32 = 2;
    let mut all = Family::new();
    all.comes_to(FIRST);
    all.comes_to(SECOND);
    all.forks(WRONG, 2);
    all.ends();
    alone("a_kill_beside_a_fork", || {
        let mut host = boot_with(2, RAM, |record, cpu| {
            run::<FakeCpu>(record, cpu, |kinds, at| {
                kinds.add(at, Toy::new(|| ()))?;
                kinds.link::<Linux<_>>(at)
            })
        });
        let mut slow = Slow::new(PAGE);
        host.hold(FIRST);
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, 1));
        slow.serve(&mut host, |_, _| ());
        only_one_is_at(&host, FIRST);
        host.hold(Host::NEW_STACK);
        host.hold(SECOND);
        launch(&mut host, BESIDE, [0; 3], &[]);
        host.let_go(FIRST);
        slow.serve(&mut host, |_, _| ());
        let mut places: Vec<_> = host.held().into_iter().map(|(_, at)| at).collect();
        places.sort();
        assert_eq!(places, [SECOND, Host::NEW_STACK], "one CPU at each");
        host.let_go(Host::NEW_STACK);
        slow.serve(&mut host, |_, _| ());
        only_one_is_at(&host, SECOND);
        // Now the fork.
        host.hold(Host::NEW_STACK);
        host.let_go(SECOND);
        slow.serve(&mut host, |_, _| ());
        only_one_is_at(&host, Host::NEW_STACK);
        kill(&mut host, 1);
        assert!(host.wants_command(), "the kernel has read the kill");
        slow.serve(&mut host, |_, _| ());
        only_one_is_at(&host, Host::NEW_STACK);
        host.let_go(Host::NEW_STACK);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news.last(), Some(&(1, KILLED)));
        kill(&mut host, BESIDE);
        slow.serve(&mut host, |_, _| ());
        stop(host)
    })
}
/// Everybody in a container forks, many end, and nobody waits for them. Meanwhile the host kills all of it, a little later each
/// time. So many leave at once, with children that have ended and with orphans that are on their way. Whatever of them stays
/// behind stops the kernel.
///
/// The model in `carrick-kernel/src/model/exits.rs` tries the orders in which two of them can leave. Here it is chance who meets whom.
#[test]
fn a_crowd_that_forks_is_killed() {
    const CONTAINERS: u32 = 300;
    // The first process forks for ever. Its child, to which `fork` answers 0, goes on, and so do that one's own.
    let fork = Step::Call([CLONE, SIGCHLD, 0]);
    let steps = [
        fork,
        Step::Until { back: 1, n: 0 },
        fork,
        fork,
        Step::Call([EXIT_GROUP, 0, 0]),
    ];
    alone("a_crowd_that_forks_is_killed", move || {
        let (mut host, mut slow) = (linux(), Slow::new(PAGE));
        let payload = program(&steps, 0);
        for job in 1..=CONTAINERS {
            launch_linux(&mut host, job, [0; 3], &payload);
            slow.serve_until(&mut host, job, News::Loaded);
            let until = Instant::now() + Duration::from_micros(u64::from(job % 50) * 20);
            while Instant::now() < until {
                spin_loop()
            }
            kill(&mut host, job);
            slow.serve_until(&mut host, job, KILLED);
        }
        slow.serve(&mut host, |_, _| ());
        stop(host)
    })
}

/// Linux, but somebody else has nearly all the memory while a program's first process forks, or before that, while it is
/// launched.
struct Short<const LAUNCHES: bool> {
    linux: Linux<Real<FakeCpu>>,
    threads: Pool<ShortThread>,
}
/// The first thread of such a program. Whatever its children do is just Linux.
struct ShortThread(Ref<dyn ThreadRole<Real<FakeCpu>>>);
/// So often does a fork of this program need memory: ten times for its family, what it wants done with its signals, who has sent
/// what waits for it and for its first thread, what others may ask about it, what is said of its memory and the signals' own piece
/// among them, five times for
/// its three descriptors, once for its folder and its umask, which `CLONE_FS` would have together with its parent's, twice for what Linux
/// knows of a process and its thread, and the rest for the kernel's half. That part grows
/// by one for each mapping, and by one for each 2 MiB in which the program has touched a page. One of its places is the count of who
/// has the child's memory, and a `vfork` makes none, because it joins its parent's. The list of those pages needs nothing, because the
/// child gets its parent's. It has touched its code, which is a page of the image, and its stack. With a page at [`FAR`] there would be
/// one more.
const PLACES: u32 = 36;
/// The first nineteen are the same for a `vfork`, but for the one that is about the memory: that is its parent's. The kernel's half
/// is six there: its registers with the vector state, the process, its place in the container, the thread, its place in the process, and its stack. Nobody
/// copies a mapping or a page table.
const PLACES_OF_A_VFORK: u32 = 24;
/// A bit for each of those where it goes on all the same. It wants 64 bytes there, and has given as many back earlier in the same
/// call, so they are on its own CPU's drain list, and it waits for them (#4964). `stumble` refuses it the memory at these too. What
/// Linux knows of a thread is larger, since the child's number may have a place to go to. So there it is refused. So is the count of
/// who has the child's memory: it's in the list that the picker goes through.
///
/// They are the child's places in its container and in its process.
const HAS_ITS_OWN: u64 = 0b11 << 30;
/// The same two.
const HAS_ITS_OWN_IN_A_VFORK: u64 = 0b11 << 21;

impl Pooled for ShortThread {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl<const LAUNCHES: bool> Named for Short<LAUNCHES> {
    const NAME: PersonalityName = LINUX;
}
impl<const LAUNCHES: bool> Personality<Real<FakeCpu>> for Short<LAUNCHES> {
    fn admit(
        &'static self,
        at: &mut At<'_, Top>,
        what: &Launch<Real<FakeCpu>>,
    ) -> Result<Roles<Real<FakeCpu>>, StartError> {
        if LAUNCHES {
            self.admits_without_memory(at, what)
        }
        let Roles { process, thread } = self.linux.admit(at, what)?;
        let thread = Ref::new(at, &self.threads, ShortThread(thread))?;
        let thread = as_dyn!(thread, dyn ThreadRole<Real<FakeCpu>>);
        Ok(Roles { process, thread })
    }
    fn audit(&self, idle: &mut AllIdle<'_, Real<FakeCpu>>) -> Result<(), Finding> {
        self.linux.audit(idle)
    }
}
/// So often does Linux need memory to admit the first process of a launch: three times for its family, six times for its three descriptors, five
/// times for its signals (actions, first thread, who has sent what waits for each of the two, and all the rest), once for what others may ask about
/// it, once for what is said of its memory, once for its folder and its umask, twice for its network and what all its sockets have together, and twice for what Linux knows of a
/// process and its thread. Its table
/// of mounts isn't there yet: its first thread makes that, and `stumble` refuses it the memory.
const ADMITS: u32 = 21;
impl<const LAUNCHES: bool> Short<LAUNCHES> {
    /// The kernel's own half of the launch hasn't begun by then.
    fn admits_without_memory(&'static self, at: &mut At<'_, Top>, what: &Launch<Real<FakeCpu>>) {
        let mut all = Hoard::<Real<FakeCpu>>::new(at, RAM);
        let places = each_place(|frames, _, short| {
            all.leave(at, Free::Apart(frames), None, short);
            let has = || total(Count::PieceOut) - total(Count::PieceBack);
            let (had, before) = (has(), total(Count::PieceOut));
            let admitted = self.linux.admit(at, what);
            let place = total(Count::PieceOut) - before;
            let why = admitted.err();
            drain_here::<Real<FakeCpu>>(&mut at.lend());
            assert_eq!(has(), had, "pieces that are out after place {place}");
            assert_eq!(why?, StartError::NoMemory);
            Some(place)
        });
        all.give_back(at);
        drain_here::<Real<FakeCpu>>(&mut at.lend());
        assert_eq!(
            places,
            (1 << ADMITS) - 1,
            "a launch finds no memory at these places: {places:b}"
        )
    }
}
/// Tries something with so many frames, so many spare stacks, and so many pieces of one size, again and again, and each time
/// something else is missing. It says how much it had got by then, or `None` if there was enough. So these are its places, a
/// bit for each.
fn each_place(
    mut fails_at: impl FnMut(usize, usize, Option<(usize, usize)>) -> Option<u64>,
) -> u64 {
    // First without frames. There are enough pieces of the heap, and no stack.
    let mut frames = 0;
    while fails_at(frames, 0, None).is_some() {
        frames += 1
    }
    // Then without pieces, of any size. One that is missing isn't missed if there is a frame to cut.
    let mut places = 0;
    for frames in 0..=frames {
        for size in 0..SIZES {
            for few in 0..ENOUGH {
                let Some(place) = fails_at(frames, 1, Some((size, few))) else {
                    break;
                };
                places |= 1 << place
            }
        }
    }
    places
}
impl ThreadRole<Real<FakeCpu>> for ShortThread {
    fn load(
        &self,
        cx: &mut Cx<'_, Real<FakeCpu>>,
        payload: &Bytes<Real<FakeCpu>>,
    ) -> Result<(), StartError> {
        self.0.load(cx, payload)
    }
    /// First comes the program's own fork, with memory enough, and only that one's answer is for the program. Of an `mmap`
    /// only the last one is the program's own. If it says `vfork`, its child has as many frames as the first argument says, until
    /// it's gone.
    fn syscall(&self, cx: &mut Cx<'_, Real<FakeCpu>>, imm: u16) {
        if cx.regs().call[0] == MMAP {
            self.shares_without_memory(cx, imm)
        }
        let before = cx.regs().clone();
        let mut all = None;
        if before.call[0] == VFORK[0] {
            // Linux doesn't look at the arguments of this one.
            let frames = Free::Apart(before.call[1] as usize);
            let all = all.insert(Hoard::<Real<FakeCpu>>::new(&mut cx.at, RAM));
            all.leave(&mut cx.at, frames, None, None)
        }
        self.0.syscall(cx, imm);
        if let Some(all) = all {
            all.give_back(&mut cx.at)
        }
        if before.call[0] == CLONE {
            let after = mem::replace(cx.regs(), before);
            self.forks_without_memory(cx, imm);
            *cx.regs() = after
        }
    }
    fn trouble(&self, cx: &mut Cx<'_, Real<FakeCpu>>, trouble: Trouble) {
        self.0.trouble(cx, trouble)
    }
    fn attention(&self, cx: &mut Cx<'_, Real<FakeCpu>>, alerts: Alerts) {
        self.0.attention(cx, alerts)
    }
    fn ending(&self, cx: &mut Exiting<'_, Real<FakeCpu>>) {
        self.0.ending(cx)
    }
}
/// So often does shared memory need some: once for its object, and once for the list of mappings.
const SHARES: u32 = 2;
impl ShortThread {
    /// The program asks for shared memory at a fixed place, and has a page of its own there each time. Without memory for the
    /// object that page is gone, as if there were too little for all that is to be shared. If only the list has no room, it's still
    /// there, as with new private memory. After a mistake like this one, POSIX lets both be.
    fn shares_without_memory(&self, cx: &mut Cx<'_, Real<FakeCpu>>, imm: u16) {
        let asked = cx.regs().clone();
        let [_, place, len] = asked.call;
        let answers = |cx: &mut Cx<'_, Real<FakeCpu>>, call| {
            cx.regs().call = call;
            self.0.syscall(cx, imm);
            let answer = cx.regs().call[0];
            *cx.regs() = asked.clone();
            answer
        };
        let mut all = Hoard::<Real<FakeCpu>>::new(&mut cx.at, RAM);
        let places = each_place(|frames, _, short| {
            all.leave(&mut cx.at, Free::Apart(ENOUGH), None, None);
            let own = [MMAP, place, len ^ with_a_fourth(0, SHARED ^ PRIVATE)];
            let there = place & u64::from(u32::MAX);
            assert_eq!(answers(cx, own), there, "a page of its own");

            all.leave(&mut cx.at, Free::Apart(frames), None, short);
            let before = total(Count::PieceOut) + total(Count::FrameOut);
            let answer = answers(cx, asked.call);
            let had = total(Count::PieceOut) + total(Count::FrameOut) - before;
            // Only where something is mapped can the rights change.
            let is_there = answers(cx, [MPROTECT, place, len & u64::from(u32::MAX)]) == 0;
            let is_refused = answer == Answer::from(Errno::ENOMEM).register();
            assert_eq!(
                (is_refused || answer == there, is_there),
                (true, !is_refused || had > 0),
                "what is there after place {had}, and `mmap` said {answer:#x}"
            );
            is_refused.then_some(had)
        });
        all.give_back(&mut cx.at);
        assert_eq!(
            places,
            (1 << SHARES) - 1,
            "shared memory finds none at these places: {places:b}"
        )
    }
    /// It goes on with [`TRIES`] until it ends itself. The child of such a call runs before the call is over, so it's as short of memory as
    /// its parent. If it needs a page, then its parent ends, because that has more.
    fn tries_on(&self, cx: &mut Cx<'_, Real<FakeCpu>>, imm: u16) {
        let mut all = Hoard::<Real<FakeCpu>>::new(&mut cx.at, RAM);
        all.stocks_up(&mut cx.at);
        while cx.me.word().alive().is_ok() {
            let now = TRIES.lock().unwrap().now;
            let (frames, stacks, short) = match now {
                Try::WithFrames(frames) => (frames, 0, None),
                Try::WithoutPieces { frames, size, few } => (frames, 1, Some((size, few))),
                Try::Over => break,
            };
            all.leave(&mut cx.at, Free::Apart(frames), Some(stacks), short);
            let place = self.fails_at(cx, imm, &mut all);
            TRIES.lock().unwrap().goes_on(place)
        }
        all.give_back(&mut cx.at)
    }
    fn forks_without_memory(&self, cx: &mut Cx<'_, Real<FakeCpu>>, imm: u16) {
        if cx.regs().call == vfork::VFORK_ALONE {
            return self.tries_on(cx, imm);
        }
        let mut all = Hoard::<Real<FakeCpu>>::new(&mut cx.at, RAM);
        let places = each_place(|frames, stacks, short| {
            all.leave(&mut cx.at, Free::Apart(frames), Some(stacks), short);
            self.fails_at(cx, imm, &mut all)
        });
        all.give_back(&mut cx.at);
        let shares_memory = cx.regs().call[1] & CLONE_VM != 0;
        let (want, own) = if threads::number_of(&cx.regs().call).is_some() {
            (threads::PLACES, threads::HAS_ITS_OWN)
        } else if shares_memory {
            (PLACES_OF_A_VFORK, HAS_ITS_OWN_IN_A_VFORK)
        } else {
            (PLACES, HAS_ITS_OWN)
        };
        assert_eq!(
            places,
            (1u64 << want) - 1 - own,
            "a fork finds no memory at these places: {places:b}"
        )
    }
    /// How much the fork had got when there was no more, and by now all of that has come back. `None` if there was enough. Then
    /// its child runs before the next try, with memory again: whoever is short of that would end its parent, which has more.
    fn fails_at(
        &self,
        cx: &mut Cx<'_, Real<FakeCpu>>,
        imm: u16,
        all: &mut Hoard<Real<FakeCpu>>,
    ) -> Option<u64> {
        let got = || total(Count::PieceOut) + total(Count::FrameOut);
        let has = || total(Count::PieceOut) - total(Count::PieceBack);
        let (before, had, asked) = (got(), has(), cx.regs().clone());
        self.0.syscall(cx, imm);
        let answer = cx.regs().call[0];
        let place = got() - before;
        let place = if answer == Answer::from(Errno::ENOMEM).register() {
            drain_here::<Real<FakeCpu>>(&mut cx.at.lend());
            assert_eq!(
                has(),
                had,
                "pieces of the heap that are out after a fork has failed at place {place}"
            );
            Some(place)
        } else if cx.me.word().alive().is_err() {
            // Its child had no memory, and it ends for that.
            assert_eq!(asked.call, vfork::VFORK_ALONE, "it has to go");
            None
        } else {
            let (call, says) = match threads::number_of(&asked.call) {
                Some(number) => (threads::sleeps_until_its_gone(number, answer), 0),
                None => ([WAIT4, answer, 0], answer),
            };
            all.leave(&mut cx.at, Free::Apart(ENOUGH), None, None);
            cx.regs().call = call;
            self.0.syscall(cx, imm);
            assert_eq!(cx.regs().call[0], says, "the child, once it has ended");
            None
        };
        *cx.regs() = asked;
        place
    }
}
/// Which try is the next one, if a program may end in one. They are those of [`each_place`].
#[derive(Clone, Copy, Debug)]
enum Try {
    WithFrames(usize),
    WithoutPieces {
        frames: usize,
        size: usize,
        few: usize,
    },
    Over,
}
struct Tries {
    now: Try,
    /// With so many frames there was enough.
    enough: usize,
    places: u64,
}
static TRIES: Mutex<Tries> = Mutex::new(Tries {
    now: Try::WithFrames(0),
    enough: 0,
    places: 0,
});
impl Tries {
    /// The last one found no memory at this place, or enough.
    fn goes_on(&mut self, place: Option<u64>) {
        self.now = match (self.now, place) {
            (Try::WithFrames(frames), Some(_)) => Try::WithFrames(frames + 1),
            (Try::WithFrames(frames), None) => {
                self.enough = frames;
                Try::WithoutPieces {
                    frames: 0,
                    size: 0,
                    few: 0,
                }
            }
            (Try::WithoutPieces { frames, size, few }, place) => {
                self.places |= place.map_or(0, |place| 1 << place);
                if place.is_some() && few + 1 < ENOUGH {
                    let few = few + 1;
                    Try::WithoutPieces { frames, size, few }
                } else if size + 1 < SIZES {
                    let (size, few) = (size + 1, 0);
                    Try::WithoutPieces { frames, size, few }
                } else if frames < self.enough {
                    let (frames, size, few) = (frames + 1, 0, 0);
                    Try::WithoutPieces { frames, size, few }
                } else {
                    Try::Over
                }
            }
            (Try::Over, _) => unreachable!("there was no try"),
        }
    }
}
/// Boots with one CPU, so nobody else takes or gives anything while something is missing.
fn short<const LAUNCHES: bool>() -> Host {
    boot_with(1, RAM, |record, cpu| {
        run::<FakeCpu>(record, cpu, |kinds, at| {
            let (linux, threads) = (Linux::new(kinds, at)?, Pool::new::<Real<FakeCpu>>());
            kinds.add(at, Short::<LAUNCHES> { linux, threads })
        })
    })
}
/// There is no memory for a program's first process, at each place where Linux needs some for it. The launch hears of that each
/// time, and the machine goes on: in the end there is enough, and the program runs (#4758).
#[test]
fn a_launch_without_memory_is_refused() {
    alone("a_launch_without_memory_is_refused", || {
        let mut host = short::<true>();
        let mut slow = Slow::new(PAGE);
        let ends = [Step::Call([EXIT_GROUP, 0, 0])];
        launch_linux(&mut host, 1, [0; 3], &program(&ends, 0));
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news.last(), Some(&(1, EXITED)), "how it ended");
        stop(host)
    })
}
/// There is no memory for the page where a parent wants its child's number. The child is there already, and the parent's memory is the largest.
/// So the parent ends, and the first process, which had lent it that memory, ends too. The child doesn't wait for its number any more.
///
/// The parent has borrowed the first process's memory, and as many frames as its fork needs, and hardly more. Nobody has to know that
/// count: with fewer it hears ENOMEM, and with many more nobody is killed. The number goes to a place far from all others. A page there
/// also needs its list and its page tables, and a fork never leaves that much over.
#[test]
fn a_parent_without_memory_for_the_number_ends_with_its_lender() {
    /// More than a fork and that page take here.
    const MOST: u32 = 16;
    /// Nothing else is in the same GiB.
    const PLACE: u32 = 0x6000_0000;
    let lends = |frames: u32| {
        let mut all = Family::new();
        let child = all.here();
        all.is_told(GETPID, 3);
        all.ends();
        // The first process comes here too if it couldn't lend.
        let parent = all.here();
        all.is_told(GETPID, 2);
        all.forks_like_glibc(child, 3, [PLACE, 0]);
        all.ends();
        let begins = all.here();
        all.lends([VFORK[0], frames.into(), 0], parent, 2);
        // It doesn't get so far if memory runs out.
        all.waits_for_a_good_one(2);
        all.waits(3, 3);
        all.waits_for_nobody();
        all.ends();
        let (code, len) = (code(&all.0), PAGE);
        let writes = |at| Part {
            at,
            may: SegmentFlags::WRITE,
            bytes: &[],
            len,
        };
        let parts = [
            Part {
                at: AT,
                may: SegmentFlags::EXECUTE,
                bytes: &code,
                len,
            },
            writes(OWN),
            writes(PLACE.into()),
        ];
        linux_program(Features::default(), &parts, AT + begins.0 * Step::LEN)
    };
    alone(
        "a_parent_without_memory_for_the_number_ends_with_its_lender",
        || {
            let (mut host, mut slow) = (short::<false>(), Slow::new(PAGE));
            // A fork here takes five frames, and one more for each page that the heap has to buy for it. Which pages the heap has kept depends on
            // whether the program before went on beside its child. So no slice may end, or the counts below aren't one run.
            host.stop_the_clock();
            let mut job = 0;
            let mut ends_the_parent = |frames: &u32| {
                job += 1;
                launch_linux(&mut host, job, [0; 3], &lends(*frames));
                slow.serve(&mut host, |_, _| ());
                match slow.news.last() {
                    Some(&(of, News::Ended(end))) if of == job => end.how == How::OutOfMemory,
                    _ => panic!("with {frames} frames a child waits for ever"),
                }
            };
            // Twice, because the heap keeps a page that it had to buy for the first.
            for round in 0..2 {
                let found: Vec<_> = (0..MOST).filter(&mut ends_the_parent).collect();
                let is_one_run = found.windows(2).all(|two| two[0] + 1 == two[1]);
                let is_inside =
                    !found.is_empty() && !found.contains(&0) && !found.contains(&(MOST - 1));
                assert!(
                    is_one_run && is_inside,
                    "round {round}, with so many frames: {found:?}"
                )
            }
            stop(host)
        },
    )
}
/// There is no memory for a child, at each place where a fork needs some. `fork` says ENOMEM each time, and the program goes on.
/// Nothing is left of the child that never was, its number included.
#[test]
fn a_fork_without_memory_is_refused() {
    let mut all = Family::new();
    let child = all.here();
    all.ends();
    let begins = all.here();
    all.forks(child, 2);
    all.waits(ANY, 2);
    all.waits_for_nobody();
    all.ends();
    alone("a_fork_without_memory_is_refused", || {
        let mut host = short::<false>();
        // There is one CPU, and nobody takes it from the parent in the middle of its fork.
        host.stop_the_clock();
        let mut slow = Slow::new(PAGE);
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news.last(), Some(&(1, EXITED)), "how the parent ended");
        stop(host)
    })
}

/// There is enough memory for all that is to be shared, but none for the kernel to know of it. `mmap` says ENOMEM, and what was at
/// its place is gone.
#[test]
fn shared_memory_without_its_object_is_refused() {
    let mut all = Family::new();
    let begins = all.here();
    let place = with_a_third(OWN as u32, 3);
    let len = with_a_fourth(PAGE as u32, SHARED | FIXED | ANONYMOUS);
    let there = UserVa::new(OWN).expect("a user address");
    all.asks([MMAP, place, len], there.into());
    all.finds_at(OWN, 0);
    all.ends();
    alone("shared_memory_without_its_object_is_refused", || {
        let mut host = short::<false>();
        let mut slow = Slow::new(PAGE);
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news.last(), Some(&(1, EXITED)), "how it ended");
        stop(host)
    })
}

/// A mapping that can be written may be as long as all memory, and no longer. That goes for each by itself, and neighbours that
/// are alike are one. It's looked at when somebody may write there for the first time, and once more for each child. Linux
/// 6.12 has said the same to a program that asked for three quarters of its memory each time. That depends on the machine,
/// so it's no record.
#[test]
fn a_promise_is_for_one_mapping() {
    const NOTHING: u32 = 0;
    const READ: u32 = 1;
    const WRITE: u32 = 3;
    const NORESERVE: u32 = 0x4000;
    /// Less than all memory. Two are more.
    const BIG: u32 = (RAM / 4 * 3) as u32;
    const PLACE: u32 = 1 << 28;
    /// Far from there.
    const FEW: u32 = 1 << 27;
    const FIXED: u32 = 2;
    /// How each child ends.
    const CHILD: u32 = 7;
    let (first, second) = ([PLACE, BIG], [PLACE + BIG, BIG]);
    let both = [PLACE, 2 * BIG];
    let mut all = Family::new();
    // If a fork fails, the program itself comes here.
    let child = all.here();
    all.0.push(Step::Call([EXIT_GROUP, CHILD.into(), 0]));
    let begins = all.here();
    let has_no_child = |all: &mut Family| all.asks([CLONE, SIGCHLD, 0], Errno::ENOMEM.into());
    let opens_each = |all: &mut Family| [first, second].map(|one| all.allows(one, WRITE, true));

    all.maps(first, READ, 0, true);
    all.maps(second, READ, 0, true);
    all.allows(both, WRITE, false);
    opens_each(&mut all);
    has_no_child(&mut all);
    // Nobody has written there, so the promise is forgotten.
    all.allows(both, READ, true);
    all.forks(child, 2);
    all.waits_for_one_that(2, (CHILD << 8).into());
    all.allows(both, WRITE, false);
    // One byte, and it stays.
    opens_each(&mut all);
    all.0.push(Step::Store((PLACE + BIG).into(), 1));
    all.allows(both, NOTHING, true);
    all.allows(both, WRITE, true);
    has_no_child(&mut all);
    // Reading is enough for that, as on a Linux that uses large pages by itself.
    all.asks([MUNMAP, both[0].into(), both[1].into()], ().into());
    all.maps(first, READ, 0, true);
    all.maps(second, READ, 0, true);
    opens_each(&mut all);
    all.finds_at(PLACE.into(), 0);
    all.allows(both, READ, true);
    has_no_child(&mut all);
    all.allows(both, WRITE, true);
    has_no_child(&mut all);
    // What a child doesn't get needs no promise for it. And whoever throws the pages away keeps their promise.
    let (dont_need, dont_fork, do_fork) = (4, 10, 11);
    all.advises(both, dont_fork);
    all.forks(child, 3);
    all.waits_for_one_that(3, (CHILD << 8).into());
    all.advises(both, do_fork);
    has_no_child(&mut all);
    all.advises(both, dont_need);
    all.allows(both, READ, true);
    has_no_child(&mut all);
    all.allows(both, WRITE, true);
    // A new one where that was needs no more than that had. Anywhere else it's too long, unless it wants no promise.
    all.maps(both, WRITE, 0, true);
    has_no_child(&mut all);
    all.asks([MUNMAP, both[0].into(), both[1].into()], ().into());
    all.maps(both, WRITE, 0, false);
    all.maps(both, WRITE, NORESERVE, true);
    all.forks(child, 4);
    all.waits_for_one_that(4, (CHILD << 8).into());
    all.allows(both, NOTHING, true);
    all.allows(both, WRITE, true);
    // When one gets longer, only what is new counts. When it's at two places, all of it does.
    let there = |len| [PLACE + 2 * BIG, len];
    let (stays, may, leaves_zeros) = (0, 1, 1 | 2 | 4);
    all.maps(both, NOTHING, 0, true);
    all.maps(first, WRITE, 0, true);
    all.asks([MUNMAP, second[0].into(), second[1].into()], ().into());
    all.moves_it([first, [PLACE, 3 * BIG]], stays, Err(Errno::ENOMEM));
    all.moves_it([first, [PLACE, 3 * BIG]], may, Err(Errno::ENOMEM));
    all.moves_it([first, both], stays, Ok(PLACE));
    all.moves_it([both, there(2 * BIG)], leaves_zeros, Err(Errno::ENOMEM));
    all.moves_it([first, there(BIG)], leaves_zeros, Ok(there(BIG)[0]));
    // Half of a mapping could be written to for a while. If somebody has touched it, it stays a mapping of its own, and `mremap` moves
    // no two. On Linux a read is no such touch unless it used a large page: docs/linux.md.
    let (half, few) = (4 * PAGE as u32, 8 * PAGE as u32);
    let (whole, second, longer) = ([FEW, few], [FEW + half, half], [FEW + few, 2 * few]);
    let not_in_one = Err(Errno::EFAULT);
    let reads = Step::Load(second[0].into());
    let writes = Step::Store(second[0].into(), 1);
    for (touch, answer) in [
        (None, Ok(longer[0])),
        (Some(reads), not_in_one),
        (Some(writes), not_in_one),
    ] {
        all.maps(whole, READ, 0, true);
        all.allows(second, WRITE, true);
        all.0.extend(touch);
        all.allows(second, READ, true);
        all.moves_it([whole, longer], may | FIXED, answer)
    }
    all.ends();
    alone("a_promise_is_for_one_mapping", || {
        does(all, begins, "how a program that asks for much memory ended")
    })
}

/// One of its parts is in the last page that a program can have, so nothing is behind that. Linux 6.12 says the same: `brk`
/// answers one number, whatever it's asked for.
#[test]
fn a_program_at_the_top_has_no_heap() {
    const LAST: u64 = UserVa::END - PAGE as u64;
    let end = UserVa::new(UserVa::END - 1).expect("the last address");
    let mut all = Family::new();
    let begins = all.here();
    for to in [
        0,
        end.get(),
        UserVa::END,
        UserVa::LOWEST.get() + PAGE as u64,
    ] {
        all.asks([BRK, to, 0], end.into())
    }
    all.ends();
    let code = code(&all.0);
    let part = |at, may, bytes| Part {
        at,
        may,
        bytes,
        len: PAGE,
    };
    let parts = [
        part(AT, SegmentFlags::EXECUTE, &code[..]),
        part(LAST, SegmentFlags::WRITE, &[]),
    ];
    let program = linux_program(Features::default(), &parts, AT + begins.0 * Step::LEN);
    alone("a_program_at_the_top_has_no_heap", || {
        let (mut host, mut slow) = (linux(), Slow::new(PAGE));
        launch_linux(&mut host, 1, [0; 3], &program);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(
            slow.news.last(),
            Some(&(1, EXITED)),
            "it has a heap somewhere else"
        );
        stop(host)
    })
}
/// The old program has a heap and has written to it. The new one's begins behind its own parts, and is empty: execve(2) and
/// brk(2).
#[test]
fn a_new_program_has_its_own_heap() {
    const PAGES: u64 = PAGE as u64;
    let heap = |at: u64| UserVa::new(at).expect("a user address");
    /// So the new one's heap is far from the old one's, and would be a hole there.
    const NEW: u64 = OWN + PAGES;
    const OLD: u64 = FAR + MOST as u64 + PAGES;
    let grows = |all: &mut Family, from: u64| {
        all.asks([BRK, 0, 0], heap(from).into());
        all.asks([BRK, from + 8, 0], heap(from + 8).into());
        all.finds_at(from, 0);
        all.0.push(Step::Store(from, u64::MAX));
        all.finds_at(from, u64::MAX)
    };
    let mut other = Family::new();
    let begins = other.here();
    grows(&mut other, NEW);
    other.ends();
    let code = code(&other.0);
    let part = |at, may, bytes| Part {
        at,
        may,
        bytes,
        len: PAGE,
    };
    let parts = [
        part(AT, SegmentFlags::EXECUTE, &code[..]),
        part(OWN, SegmentFlags::WRITE, &[]),
    ];
    let other = linux_file(&parts, AT + begins.0 * Step::LEN);

    let mut all = Family::new();
    let begins = all.here();
    grows(&mut all, OLD);
    all.asks([EXECVE, FAR, 0], ().into());
    let first = file(b"/other\0", &all.0, begins.0);
    let files = [
        File::unnamed(&first),
        File {
            path: c"/other",
            ..File::unnamed(&other)
        },
    ];
    let payload = linux_files(Features::default(), &files);
    alone("a_new_program_has_its_own_heap", || {
        let (mut host, mut slow) = (linux(), Slow::new(PAGE));
        launch_linux(&mut host, 1, [0; 3], &payload);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(
            slow.news.last(),
            Some(&(1, EXITED)),
            "how the new program ended"
        );
        stop(host)
    })
}
/// Of a new program count its code, what it may write to, and its stack: 33 pages if there is little on it, and all that is in use if its
/// arguments need more. If its process may not have that much, `execve` is ENOMEM, and the old program goes on. On Linux the old one has
/// gone by then, so SIGSEGV ends the process: docs/linux.md. What counts besides, `prlimit64 memory` asks.
#[test]
fn a_new_program_fits_into_its_limits() {
    const PAGES: u64 = PAGE as u64;
    /// `file` gives it these pages to write to, and one for its code.
    const DATA: u64 = 1 + (MOST as u64).div_ceil(PAGES) + 1;
    const NEW_ONE: u64 = OWN + 16;
    const ANYTHING: u64 = u64::MAX;
    /// Empty ones. Their zeros take 8 pages and the pointers 64. What else there is on a stack fits into one more.
    const MANY: usize = 32 << 10;
    /// The list of arguments comes behind it.
    const PATH: &[u8] = b"/other\0\0";
    const LIST: u64 = FAR + PATH.len() as u64;
    let calls = |arguments: usize, stack: u64| {
        let all_of_it = 1 + DATA + stack;
        // The new program has the old one's limits. So it knows that it didn't start before they were large enough.
        let mut other = Family::new();
        let begins = other.here();
        for (what, most) in [(Resource::AddressSpace, all_of_it), (Resource::Data, DATA)] {
            other.does(limit(what.number(), 0, GIVES));
            other.finds(&[most * PAGES, ANYTHING])
        }
        // What was counted from its file is what it has: there is no page left, and with one more there is just that one.
        let place = [1 << 28, PAGE as u32];
        let [read, write] = [1, 3];
        other.maps(place, read, 0, false);
        let one_more = |other: &mut Family, what: Resource, most: u64| {
            other.puts(&[(most + 1) * PAGES, ANYTHING]);
            other.does(limit(what.number(), TAKES, 0))
        };
        one_more(&mut other, Resource::AddressSpace, all_of_it);
        other.maps(place, write, 0, false);
        other.maps(place, read, 0, true);
        one_more(&mut other, Resource::Data, DATA);
        other.maps(place, write, 0, true);
        other.ends();
        let other = file(&[], &other.0, begins.0);

        let mut all = Family::new();
        let begins = all.here();
        all.0.push(Step::Store(NEW_ONE + 8, ANYTHING));
        let may_have = |all: &mut Family, addresses: u64, data: u64| {
            for (what, most) in [(Resource::AddressSpace, addresses), (Resource::Data, data)] {
                all.0.push(Step::Store(NEW_ONE, most));
                let new = u32::try_from(NEW_ONE).expect("half a register");
                all.does(limit(what.number(), new, 0))
            }
        };
        for (addresses, data) in [
            (all_of_it * PAGES - 1, ANYTHING),
            (ANYTHING, DATA * PAGES - 1),
        ] {
            may_have(&mut all, addresses, data);
            all.asks([EXECVE, FAR, LIST], Errno::ENOMEM.into())
        }
        may_have(&mut all, all_of_it * PAGES, DATA * PAGES);
        all.asks([EXECVE, FAR, LIST], ().into());
        // The path, and then a pointer to its zero for each argument.
        let zero = FAR + PATH.len() as u64 - 1;
        let far = [PATH, &bytes_of(&zero).repeat(arguments), bytes_of(&0_u64)].concat();
        let first = file(&far, &all.0, begins.0);
        let files = [
            File::unnamed(&first),
            File {
                path: c"/other",
                ..File::unnamed(&other)
            },
        ];
        linux_files(Features::default(), &files)
    };
    alone("a_new_program_fits_into_its_limits", || {
        let (mut host, mut slow) = (linux(), Slow::new(PAGE));
        for (ran, (arguments, stack)) in (1..).zip([(0, 33), (MANY, 73)]) {
            launch_linux(&mut host, ran, [0; 3], &calls(arguments, stack));
            slow.serve(&mut host, |_, _| ());
            let (last, well) = (slow.news.last(), Some(&(ran, EXITED)));
            assert_eq!(
                last, well,
                "how the new program ended, with {arguments} arguments"
            );
        }
        stop(host)
    })
}
/// What a program will have stands in its file. So one that its process may not have is never brought, and takes memory from nobody. Six
/// calls that are refused take no more frames than one: not a page, a page table or a list for the new program.
#[test]
fn a_program_that_is_too_large_takes_nothing() {
    const NEW_ONE: u64 = OWN + 16;
    let other = file(&[], &[], 0);
    let calls = |refused: usize, what: Resource| {
        let mut all = Family::new();
        let begins = all.here();
        all.0.push(Step::Store(NEW_ONE, PAGE as u64));
        all.0.push(Step::Store(NEW_ONE + 8, u64::MAX));
        let new = u32::try_from(NEW_ONE).expect("half a register");
        all.does(limit(what.number(), new, 0));
        for _ in 0..refused {
            all.asks([EXECVE, FAR, 0], Errno::ENOMEM.into())
        }
        all.ends();
        let first = file(b"/other\0", &all.0, begins.0);
        let files = [
            File::unnamed(&first),
            File {
                path: c"/other",
                ..File::unnamed(&other)
            },
        ];
        linux_files(Features::default(), &files)
    };
    alone("a_program_that_is_too_large_takes_nothing", || {
        // One CPU, so nobody else takes any.
        let (mut host, mut slow) = (linux_with(1), Slow::new(PAGE));
        let mut ran = 0;
        let mut frames = |refused, what| {
            ran += 1;
            let before = host.counts()[Count::FrameOut as usize];
            launch_linux(&mut host, ran, [0; 3], &calls(refused, what));
            slow.serve(&mut host, |_, _| ());
            let last = slow.news.last();
            assert_eq!(last, Some(&(ran, EXITED)), "how the old program ended");
            host.counts()[Count::FrameOut as usize] - before
        };
        for what in [Resource::AddressSpace, Resource::Data] {
            // The heap has what it needs after the first one.
            let [_, once, often] = [6, 1, 6].map(|refused| frames(refused, what));
            assert_eq!(often, once, "frames, however often {what:?} refuses it")
        }
        stop(host)
    })
}
/// A process has said that it gets no new code, and then `execve` finds a program with a part that can be written and run. That is EACCES,
/// and the old program goes on. On Linux the old one has gone by then, so SIGSEGV ends the process: docs/linux.md. It can still become
/// one whose code nobody can write to, and that one gets no new code either.
///
/// Its child has said so only for the memory that it had, and gets the bad one: that begins with new memory, as on Linux (6.12, x86-64).
#[test]
fn a_new_program_brings_no_new_code() {
    const SET_MDWE: u64 = 65;
    const GET_MDWE: u64 = 66;
    /// `PR_MDWE_REFUSE_EXEC_GAIN` and `PR_MDWE_NO_INHERIT`
    const ONLY_HERE: u64 = 3;
    let mut good = Family::new();
    let begins = good.here();
    good.asks([PRCTL, GET_MDWE, 0], NewCode::Never.into());
    good.ends();
    let good = file(&[], &good.0, begins.0);
    let both = Part {
        at: AT,
        may: SegmentFlags(SegmentFlags::WRITE.0 | SegmentFlags::EXECUTE.0),
        bytes: &code(&[Step::Call([EXIT_GROUP, 4, 0])]),
        len: PAGE,
    };
    let bad = linux_file(&[both], AT);

    let (good_path, bad_path) = (FAR, FAR + 8);
    let mut all = Family::new();
    let child = all.here();
    all.does([PRCTL, SET_MDWE, ONLY_HERE]);
    all.does([EXECVE, bad_path, 0]);
    let begins = all.here();
    all.forks(child, 2);
    all.waits_for_one_that(2, 4 << 8);
    all.does([PRCTL, SET_MDWE, 1]);
    all.asks([EXECVE, bad_path, 0], Errno::EACCES.into());
    all.does([EXECVE, good_path, 0]);
    let first = file(b"/good\0\0\0/bad\0", &all.0, begins.0);
    let named = |path, file| File {
        path,
        ..File::unnamed(file)
    };
    let files = [
        File::unnamed(&first),
        named(c"/good", &good[..]),
        named(c"/bad", &bad[..]),
    ];
    let payload = linux_files(Features::default(), &files);
    alone("a_new_program_brings_no_new_code", || {
        let (mut host, mut slow) = (linux(), Slow::new(PAGE));
        launch_linux(&mut host, 1, [0; 3], &payload);
        slow.serve(&mut host, |_, _| ());
        let last = slow.news.last();
        assert_eq!(last, Some(&(1, EXITED)), "how the new program ended");
        stop(host)
    })
}
/// What the limits let through here, and not on Linux: docs/linux.md. The stack still grows when the process has as many addresses as
/// it may. And a heap that is too long only together with the data in the program's file can shrink.
#[test]
fn a_limit_stops_no_stack_and_no_smaller_heap() {
    const PAGES: u64 = PAGE as u64;
    /// `file` gives the program these pages to write to.
    const DATA: u64 = 1 + (MOST as u64).div_ceil(PAGES) + 1;
    const HEAP: u64 = FAR + MOST as u64 + PAGES;
    const DEEP: u64 = UserVa::END - (1 << 20);
    let heap = |pages: u64| HEAP + pages * PAGES;
    let ends_at = |pages: u64| UserVa::new(heap(pages)).expect("a user address").into();
    let mut all = Family::new();
    let begins = all.here();
    all.asks([BRK, heap(100), 0], ends_at(100));
    all.puts(&[(DATA + 60) * PAGES, u64::MAX]);
    all.does(limit(Resource::Data.number(), TAKES, 0));
    all.asks([BRK, heap(101), 0], ends_at(100));
    all.asks([BRK, heap(90), 0], ends_at(90));
    // Nor is there a new page if it only grows within its last one.
    for less in [16, 8, 0] {
        let to = heap(90) - less;
        let end = UserVa::new(to).expect("a user address");
        all.asks([BRK, to, 0], end.into());
    }
    all.puts(&[PAGES, u64::MAX]);
    all.does(limit(Resource::AddressSpace.number(), TAKES, 0));
    all.asks([BRK, heap(91), 0], ends_at(90));
    all.finds_at(DEEP, 0);
    all.0.push(Step::Store(DEEP, u64::MAX));
    all.finds_at(DEEP, u64::MAX);
    all.ends();
    alone("a_limit_stops_no_stack_and_no_smaller_heap", || {
        assert_eq!(
            gaps_of(&all, begins),
            Gaps::NONE,
            "nothing here is unwritten"
        )
    })
}
/// Linux's rules for what may be promised to a program, as a plain list. Each entry is three eighths of all memory, so two of
/// them fit and three don't.
///
/// The same list in Python has gone beside Linux 6.12, with 40,000 programs like these that only write. In 858,000 calls no
/// answer was another one. Nor in 364,000 calls of 20,100 programs that also read, as long as Linux may use large pages by itself
/// (`docs/linux.md`). A program stopped there where the design says that we differ: when Linux leaves two alike neighbours apart.
/// The list in C, with `mremap` in it, has gone beside Linux 6.12.115 with 40,000 programs that write. It was so for 650,000 calls,
/// 195,000 of them `mremap`, and 608 programs stopped there.
#[derive(Default)]
struct Promises([Option<Promised>; 8]);
#[derive(Clone, Copy, Debug, PartialEq)]
struct Promised {
    may: u32,
    promise: Promise,
    /// Somebody has touched a page of the mapping that this is a part of.
    is_touched: bool,
}
#[derive(Clone, Copy, Debug, PartialEq)]
enum Promise {
    NotYet,
    Given,
    Waived,
}
impl Promises {
    const EACH: u32 = (RAM / 8 * 3) as u32;
    const PLACE: u32 = 1 << 28;
    const FIT: usize = 2;
    /// Where these are.
    fn place(first: usize, n: usize) -> [u32; 2] {
        [
            Self::PLACE + first as u32 * Self::EACH,
            n as u32 * Self::EACH,
        ]
    }
    /// The mapping that has this one: all neighbours that are alike.
    fn mapping(&self, of: usize) -> Range<usize> {
        let what = |n: usize| self.0.get(n)?.map(|one| (one.may, one.promise));
        let first = (0..of).rev().take_while(|&n| what(n) == what(of)).last();
        let behind = (of..8).find(|&n| what(n) != what(of));
        first.unwrap_or(of)..behind.unwrap_or(8)
    }
    /// Whoever is one now has been touched if any part of it has.
    fn join(&mut self) {
        for n in 0..8 {
            let is_touched = |one: &Promised| one.is_touched;
            let mapping = self.mapping(n);
            if self.0[mapping].iter().flatten().any(is_touched)
                && let Some(one) = &mut self.0[n]
            {
                one.is_touched = true
            }
        }
    }
    fn map(&mut self, first: usize, n: usize, may: u32, waived: bool) -> bool {
        let here = &mut self.0[first..][..n];
        let mut promise = if waived {
            Promise::Waived
        } else {
            Promise::NotYet
        };
        if may == MAY_WRITE && !waived {
            let had = here.iter().flatten();
            let had = had.filter(|one| one.promise == Promise::Given).count();
            if n - had > Self::FIT {
                return false;
            }
            promise = Promise::Given
        }
        here.fill(Some(Promised {
            may,
            promise,
            is_touched: false,
        }));
        self.join();
        true
    }
    /// Each mapping by itself, as it was before. It stops at the first that can't be opened, and at a hole.
    fn allow(&mut self, first: usize, n: usize, may: u32) -> bool {
        let before = Promises(self.0);
        let (mut at, end) = (first, first + n);
        while let Some(mut one) = self.0.get(at).copied().flatten().filter(|_| at < end) {
            let part = at..before.mapping(at).end.min(end);
            one.promise = match one.promise {
                Promise::NotYet if may == MAY_WRITE && part.len() > Self::FIT => break,
                Promise::NotYet if may == MAY_WRITE => Promise::Given,
                Promise::Given if may != MAY_WRITE && !one.is_touched => Promise::NotYet,
                as_before @ (Promise::NotYet | Promise::Given | Promise::Waived) => as_before,
            };
            at = part.end;
            self.0[part].fill(Some(Promised { may, ..one }))
        }
        self.join();
        at >= end
    }
    /// `mremap`, from so many to so many. Without a place the mapping stays where it is.
    fn relocate(
        &mut self,
        [first, n]: [usize; 2],
        [to, m]: [usize; 2],
        how: Moves,
    ) -> Result<(), Errno> {
        let its = self.0[first].ok_or(Errno::EFAULT)?;
        let place = to..to + m;
        if how != Moves::Stays && place.start < first + n && first < place.end {
            return Err(Errno::EINVAL);
        }
        let grows = m.saturating_sub(n);
        let mapping = self.mapping(first);
        // To cut something off, nobody has to know what it is.
        if (how != Moves::Stays || grows > 0) && mapping.end < first + n.min(m) {
            return Err(Errno::EFAULT);
        }
        let more = if how == Moves::LeavesZeros { m } else { grows };
        if its.promise == Promise::Given && more > Self::FIT {
            return Err(Errno::ENOMEM);
        }
        if how == Moves::Stays {
            let behind = self.0.get(first + n..first + m).unwrap_or_default();
            if grows > 0 && (mapping.end > first + n || behind.iter().any(Option::is_some)) {
                return Err(Errno::ENOMEM);
            }
            // Of what stays, nothing changes.
            self.0[first + n.min(m)..first + n].fill(None);
            self.0[first + n.min(m)..first + m].fill(Some(its));
            self.join();
            return Ok(());
        }
        let zeros = (how == Moves::LeavesZeros).then_some(Promised {
            is_touched: false,
            ..its
        });
        self.0[first..][..n].fill(zeros);
        self.0[place].fill(Some(its));
        self.join();
        Ok(())
    }
    fn touch(&mut self, n: usize) {
        let mapping = self.mapping(n);
        for one in self.0[mapping].iter_mut().flatten() {
            one.is_touched = true
        }
    }
    fn can_fork(&self) -> bool {
        (0..8).all(|n| {
            self.0[n].is_none_or(|one| one.promise != Promise::Given)
                || self.mapping(n).len() <= Self::FIT
        })
    }
}
/// Three ways to call `mremap`.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Moves {
    Stays,
    To,
    LeavesZeros,
}
impl Moves {
    fn flags(self) -> u32 {
        match self {
            Moves::Stays => 0,
            Moves::To => 1 | 2,
            Moves::LeavesZeros => 1 | 2 | 4,
        }
    }
}
const MAY_WRITE: u32 = 3;
/// Programs that map, move, unmap, protect, read and write at random, and fork now and then. Each answer has to be the list's.
#[test]
fn promises_are_kept_as_a_list_says() {
    const PROGRAMS: u32 = 400;
    const CHILD: u32 = 7;
    let mut dice = Dice(0x4710);
    let mut one = |reads_first: bool| {
        let (mut all, mut list) = (Family::new(), Promises::default());
        let (mut said, mut refused) = (Vec::new(), [0; 4]);
        let child = all.here();
        all.0.push(Step::Call([EXIT_GROUP, CHILD.into(), 0]));
        let (begins, mut number) = (all.here(), 1);
        if reads_first {
            let is_right = "by the list it works";
            for first in [0, 2] {
                assert!(list.map(first, 2, MAY_WRITE, false), "{is_right}");
                all.maps(Promises::place(first, 2), MAY_WRITE, 0, true)
            }
            list.touch(0);
            all.0.push(Step::Load(Promises::place(0, 1)[0].into()));
            for may in [1, MAY_WRITE] {
                assert!(list.allow(0, 4, may), "{is_right}");
                all.allows(Promises::place(0, 4), may, true)
            }
        }
        for _ in 0..24 {
            let first = dice.below(8);
            let n = 1 + dice.below(4.min(8 - first));
            let what = dice.below(24);
            // Other rights and moves are often for a whole mapping. By chance alone few are long enough, and nearly each move is a
            // mistake.
            let is_whole = matches!(what, 7..12 | 18..) && dice.below(2) == 0;
            let is_whole = is_whole && list.0[first].is_some();
            let its = if is_whole {
                list.mapping(first)
            } else {
                first..first + n
            };
            let (first, n) = (its.start, its.len());
            let may = [0, 1, MAY_WRITE][dice.below(3)];
            let here = Promises::place(first, n);
            match what {
                0..6 => {
                    let waived = dice.below(4) == 0;
                    let works = list.map(first, n, may, waived);
                    all.maps(here, may, if waived { 0x4000 } else { 0 }, works);
                    refused[0] += u32::from(!works);
                    said.push(format!("map {first} {n} {may} {waived}: {works}"))
                }
                6 => {
                    list.0[first..][..n].fill(None);
                    all.asks([MUNMAP, here[0].into(), here[1].into()], ().into());
                    said.push(format!("unmap {first} {n}"))
                }
                7..12 => {
                    let works = list.allow(first, n, may);
                    all.allows(here, may, works);
                    refused[1] += u32::from(!works);
                    said.push(format!("allow {first} {n} {may}: {works}"))
                }
                12 | 13 if list.0[first].is_some_and(|one| one.may == MAY_WRITE) => {
                    list.touch(first);
                    all.0.push(Step::Store(here[0].into(), 1));
                    said.push(format!("write {first}"))
                }
                16 | 17 if list.0[first].is_some_and(|one| one.may != 0) => {
                    list.touch(first);
                    all.0.push(Step::Load(here[0].into()));
                    said.push(format!("read {first}"))
                }
                14 | 15 if list.can_fork() => {
                    number += 1;
                    all.forks(child, number);
                    all.waits_for_one_that(number, (CHILD << 8).into());
                    said.push("fork".into())
                }
                14 | 15 => {
                    all.asks([CLONE, SIGCHLD, 0], Errno::ENOMEM.into());
                    refused[2] += 1;
                    // But there may be a child in this memory: nobody promises more for that.
                    number += 1;
                    all.lends(VFORK, child, number);
                    all.waits_for_one_that(number, (CHILD << 8).into());
                    said.push("no fork, but a vfork".into())
                }
                18.. => {
                    let how = [Moves::Stays, Moves::To, Moves::LeavesZeros][dice.below(3)];
                    let to = match how {
                        Moves::Stays => first,
                        Moves::To => dice.below(8),
                        Moves::LeavesZeros => dice.below(9 - n),
                    };
                    let m = match how {
                        Moves::Stays | Moves::To => 1 + dice.below(8 - to),
                        Moves::LeavesZeros => n,
                    };
                    let answer = list.relocate([first, n], [to, m], how);
                    let there = Promises::place(to, m);
                    all.moves_it([here, there], how.flags(), answer.map(|()| there[0]));
                    refused[3] += u32::from(answer == Err(Errno::ENOMEM));
                    said.push(format!("move {first} {n} to {to} {m} {how:?}: {answer:?}"))
                }
                _ => {}
            }
        }
        all.ends();
        (all, begins, said, refused)
    };
    // Reading a page is a touch too. That shows only in a mapping that is too long to be promised once more, and few programs come
    // to that by chance. So the first one begins with it.
    let programs: Vec<_> = (0..PROGRAMS).map(|n| one(n == 0)).collect();
    alone("promises_are_kept_as_a_list_says", || {
        let (mut host, mut slow) = (linux(), Slow::new(PAGE));
        let mut all = [0; 4];
        for (job, (family, begins, said, refused)) in (1..).zip(&programs) {
            launch_linux(&mut host, job, [0; 3], &program(&family.0, begins.0));
            slow.serve(&mut host, |_, _| ());
            let news = slow.news.last();
            assert_eq!(
                news,
                Some(&(job, EXITED)),
                "one of these has another answer: {said:#?}"
            );
            all.iter_mut()
                .zip(refused)
                .for_each(|(all, one)| *all += one)
        }
        println!("ENOMEM for a map, a change of rights, a fork and a move: {all:?}");
        assert!(all.iter().all(|n| *n > 0), "nothing asked for too much");
        stop(host)
    })
}

/// A signal comes while a child is in the middle of its `execve`: it's held where that reads its path. The new program never runs,
/// and the parent hears of the signal.
fn a_signal_during_an_execve(name: &'static str, signal: u64) {
    const THERE: u64 = SECOND + 8;
    let mut other = Family::new();
    let its = other.here();
    other.comes_to(THERE);
    other.ends();
    let other = file(&[], &other.0, its.0);

    let mut all = Family::new();
    let child = all.here();
    all.comes_to(FIRST);
    all.asks([EXECVE, FAR, 0], ().into());
    let begins = all.here();
    all.forks(child, 2);
    all.comes_to(SECOND);
    all.asks([KILL, 2, signal], ().into());
    all.waits_for_one_that(2, signal);
    all.ends();
    let first = file(b"/other\0", &all.0, begins.0);
    let files = [
        File::unnamed(&first),
        File {
            path: c"/other",
            ..File::unnamed(&other)
        },
    ];
    let payload = linux_files(Features::default(), &files);
    alone(name, || {
        let (mut host, mut slow) = (linux(), Slow::new(PAGE));
        [FIRST, SECOND, THERE]
            .into_iter()
            .for_each(|at| host.hold(at));
        launch_linux(&mut host, 1, [0; 3], &payload);
        slow.serve(&mut host, |_, _| ());
        // Not before, because the loader comes here too.
        host.hold(FAR);
        let at = |host: &Host| {
            let mut all: Vec<_> = host.held().into_iter().map(|(_, at)| at).collect();
            all.sort();
            all
        };
        for (goes_on, held, why) in [
            (FIRST, &[SECOND, FAR][..], "the child is in its `execve`"),
            (SECOND, &[FAR], "the signal has been sent"),
            (FAR, &[], "the new program runs"),
        ] {
            host.let_go(goes_on);
            slow.serve(&mut host, |_, _| ());
            assert_eq!(at(&host), held, "{why}")
        }
        assert_eq!(slow.news.last(), Some(&(1, EXITED)), "how the parent ended");
        stop(host)
    })
}
/// The child's own thread has to take this one: signal(7).
#[test]
fn sigquit_during_an_execve() {
    a_signal_during_an_execve("sigquit_during_an_execve", SIGQUIT)
}
/// And this one ends it as it's sent.
#[test]
fn sigterm_during_an_execve() {
    a_signal_during_an_execve("sigterm_during_an_execve", SIGTERM)
}
/// A child leads a group with its own child in it, and ends. The grandchild is process 1's now, and still in that group. So a signal
/// to the group finds it, and afterwards nobody is there any more: ESRCH.
#[test]
fn a_group_without_its_leader() {
    const GROUP_2: u64 = -2_i32 as u32 as u64;
    let mut all = Family::new();
    let grandchild = all.here();
    all.comes_to(FIRST);
    all.ends();
    let child = all.here();
    all.asks([SETPGID, 0, 0], ().into());
    all.forks(grandchild, 3);
    all.ends();
    let begins = all.here();
    all.forks(child, 2);
    all.waits_for_a_good_one(2);
    all.comes_to(SECOND);
    all.asks([KILL, GROUP_2, SIGTERM], ().into());
    all.waits_for_one_that(3, SIGTERM);
    all.asks([KILL, GROUP_2, SIGTERM], Errno::ESRCH.into());
    all.ends();
    alone("a_group_without_its_leader", || {
        in_this_order(all, begins, &[SECOND, FIRST])
    })
}
/// A call that writes one word across an unmapped first page and an untouched second page returns EFAULT even when no
/// memory is free, without allocating the second page or killing the process.
#[test]
fn a_whole_write_faults_on_its_first_page_without_memory() {
    let mut all = Family::new();
    let begins = all.here();
    all.comes_to(FIRST);
    all.comes_to(SECOND);
    all.asks([TIME, FAR - 4, 0], Errno::EFAULT.into());
    all.ends();
    alone(
        "a_whole_write_faults_on_its_first_page_without_memory",
        || without_memory_from(SECOND, &program(&all.0, begins.0)),
    )
}
/// `ppoll` with a time of `{0, 0}` never writes the time back, whether it finds a ready descriptor or fails with EINVAL or
/// EFAULT. So a forked child whose time lies on a copy-on-write page isn't killed when no memory is free.
#[test]
fn ppoll_with_zero_time_leaves_its_time_alone() {
    let far = u32::try_from(FAR).expect("half a register");
    let own = u32::try_from(OWN).expect("half a register");
    let warm_time = u32::try_from(OWN + 16).expect("half a register");
    let unmapped = u32::try_from(FAR - PAGE as u64).expect("half a register");
    let ready_fd = 1u64 | (4u64 << 32); // fd 1, POLLOUT

    let mut all = Family::new();
    let child = all.here();
    all.0.push(Step::Load(FAR));
    all.0.push(Step::Store(OWN, ready_fd));
    all.0.push(Step::Store(OWN + 16, 0));
    all.0.push(Step::Store(OWN + 24, 0));
    // Warm up the small slabs that `LongList` uses for one entry, so only a write to `FAR` would need a frame.
    all.asks([PPOLL, with_a_third(own, warm_time), 1], bytes(1));
    all.comes_to(SECOND);
    all.asks([PPOLL, with_a_third(own, far), 1], bytes(1));
    all.asks(
        [PPOLL, with_a_third(0, far), 1_000_000],
        Errno::EINVAL.into(),
    );
    all.asks(
        [PPOLL, with_a_third(unmapped, far), 1],
        Errno::EFAULT.into(),
    );
    all.ends();

    let begins = all.here();
    all.0.push(Step::Store(FAR, 0));
    all.0.push(Step::Store(FAR + 8, 0));
    all.comes_to(FIRST);
    all.forks(child, 2);
    all.waits_for_a_good_one(2);
    all.ends();
    alone("ppoll_with_zero_time_leaves_its_time_alone", || {
        without_memory_from(SECOND, &program(&all.0, begins.0))
    })
}
/// `ppoll` with a non-zero time writes it back after looking at the list — on a ready descriptor, on EINVAL (too many
/// descriptors), and on EFAULT (bad list), though not when the signal mask fails before the list is looked at. On a
/// copy-on-write page without free memory, the write-back kills the child with SIGKILL.
#[test]
fn ppoll_with_nonzero_time_writes_it_back() {
    let far = u32::try_from(FAR).expect("half a register");
    let own = u32::try_from(OWN).expect("half a register");
    let warm_time = u32::try_from(OWN + 16).expect("half a register");
    let unmapped = u32::try_from(FAR - PAGE as u64).expect("half a register");
    let ready_fd = 1u64 | (4u64 << 32); // fd 1, POLLOUT

    let cases: [(&str, [u64; 3], bool); 4] = [
        ("ready", [PPOLL, with_a_third(own, far), 1], true),
        (
            "too many descriptors",
            [PPOLL, with_a_third(0, far), 1_000_000],
            true,
        ),
        ("bad list", [PPOLL, with_a_third(unmapped, far), 1], true),
        (
            "bad mask length",
            [
                with_a_fifth(PPOLL, 7),
                with_a_third(0, far),
                with_a_fourth(0, own),
            ],
            false,
        ),
    ];
    alone("ppoll_with_nonzero_time_writes_it_back", || {
        let (mut host, mut slow) = (with_a_thief(2), Slow::new(PAGE));
        let thief = [
            Step::Load(HERE),
            Step::Call([TAKE, 0, 0]),
            Step::Load(THERE),
            Step::Call([GIVE, 0, 0]),
        ];
        for (round, (what, call, writes)) in cases.into_iter().enumerate() {
            let mut all = Family::new();
            let child = all.here();
            all.has_the_most();
            all.0.push(Step::Load(FAR));
            all.0.push(Step::Store(OWN, ready_fd));
            all.0.push(Step::Store(OWN + 16, 0));
            all.0.push(Step::Store(OWN + 24, 0));
            all.asks([PPOLL, with_a_third(own, warm_time), 1], bytes(1));
            all.comes_to(SECOND);
            if writes {
                all.0.push(Step::Call(call));
            } else {
                all.asks(call, Errno::EINVAL.into());
            }
            all.ends();

            let begins = all.here();
            all.0.push(Step::Store(FAR, 5));
            all.0.push(Step::Store(FAR + 8, 0));
            all.comes_to(FIRST);
            all.forks(child, 2);
            if writes {
                all.waits_for_one_that(2, SIGKILL);
            } else {
                all.waits_for_a_good_one(2);
            }
            all.ends();

            let (linux_job, thief_job) = (round as u32 * 2 + 1, round as u32 * 2 + 2);
            [FIRST, SECOND, HERE, THERE]
                .into_iter()
                .for_each(|at| host.hold(at));
            launch_linux(&mut host, linux_job, [0, 1, 0], &program(&all.0, begins.0));
            slow.serve(&mut host, |_, _| ());
            only_one_is_at(&host, FIRST);
            launch(&mut host, thief_job, [0; 3], &code(&thief));
            slow.serve(&mut host, |_, _| ());
            host.let_go(FIRST);
            slow.serve(&mut host, |_, _| ());
            host.let_go(HERE);
            slow.serve(&mut host, |_, _| ());
            host.let_go(SECOND);
            slow.serve(&mut host, |_, _| ());
            assert!(
                slow.news.contains(&(linux_job, EXITED)),
                "ppoll with 5s ({what}): {:?}",
                slow.news
            );
            host.let_go(THERE);
            slow.serve(&mut host, |_, _| ());
            assert!(slow.news.contains(&(thief_job, EXITED)));
            slow.news.clear();
        }
        stop(host)
    })
}

/// `gettimeofday` and `waitid` with a record that begins in the last page of the user half and reaches past `UserVa::END` (#5040).
///
/// On x86-64 Linux:
/// - `gettimeofday` (`TimeVal`, `Whole = u64`) writes the first 8 bytes when 8..=15 bytes fit, then answers EFAULT; nothing for 1..=7.
/// - `clock_getres` (`TimeSpec`, `Whole = u8`) and `gettimeofday`'s zone (`TimeZone`, `Whole = u8`) write nothing when crossing `UserVa::END`.
/// - `waitid` (`SigInfo`, 128 bytes; 6 `u32` fields within the first 28 bytes) writes the whole `u32`s that fit for 4..=27 then answers
///   EFAULT (child reaped), and answers 0 with all 6 fields written (leaving bytes 12..16 and 28.. untouched) for 28..=127.
#[test]
fn records_at_the_end_write_what_fits() {
    const LAST: u64 = UserVa::END - PAGE as u64;
    const FILL: u8 = 0xaa;
    const FILL_WORD: u64 = 0xaaaa_aaaa_aaaa_aaaa;
    const P_ALL: u32 = 0;
    const WEXITED: u32 = 4;
    const CHILD_CODE: u64 = 0x47;
    const CLD_EXITED: u32 = 1;

    let [seconds, _] = SINCE_1970;
    let mut all = Family::new();
    let child = all.here();
    all.0.push(Step::Call([EXIT_GROUP, CHILD_CODE, 0]));
    let begins = all.here();

    let fill_tail = |all: &mut Family, bytes: u64| {
        for off in (0..bytes).step_by(8) {
            all.0
                .push(Step::Store(UserVa::END - bytes + off, FILL_WORD));
        }
    };
    let check_tail = |all: &mut Family, expected: &[u8]| {
        let base = UserVa::END - expected.len() as u64;
        for (i, chunk) in expected.chunks_exact(8).enumerate() {
            let word: u64 = Cursor::new(chunk).take().expect("eight bytes");
            all.finds_at(base + (i * 8) as u64, word);
        }
    };

    // 1. gettimeofday(tv, NULL): 1..=15 bytes before UserVa::END.
    for there in 1..=15usize {
        fill_tail(&mut all, 16);
        all.asks(
            with_far_args(GETTIMEOFDAY, UserVa::END - there as u64, 0),
            Errno::EFAULT.into(),
        );
        let mut want = [FILL; 16];
        if there >= 8 {
            want[16 - there..16 - there + 8].copy_from_slice(bytes_of(&seconds));
        }
        check_tail(&mut all, &want);
    }

    // 2. Whole = u8 records (copy_to_user) write nothing when crossing UserVa::END.
    for there in [1usize, 8, 15] {
        fill_tail(&mut all, 16);
        all.asks(
            with_far_args(CLOCK_GETRES, MONOTONIC[0], UserVa::END - there as u64),
            Errno::EFAULT.into(),
        );
        check_tail(&mut all, &[FILL; 16]);
    }
    for there in [1usize, 4, 7] {
        fill_tail(&mut all, 8);
        all.asks(
            with_far_args(GETTIMEOFDAY, 0, UserVa::END - there as u64),
            Errno::EFAULT.into(),
        );
        check_tail(&mut all, &[FILL; 8]);
    }

    // 3. waitid with 1..=27 bytes before UserVa::END: whole u32 fields that fit, then EFAULT, child gone.
    let mut next_pid = 2u32;
    let waitid_fields = |pid: u32| -> [(usize, u32); 6] {
        [
            (0, SIGCHLD as u32),
            (4, 0),
            (8, CLD_EXITED),
            (16, pid),
            (20, 0),
            (24, CHILD_CODE as u32),
        ]
    };
    for there in 1..=27usize {
        let pid = next_pid;
        next_pid += 1;
        all.forks(child, pid);
        fill_tail(&mut all, 32);
        all.asks(
            with_a_far_third(WAITID, P_ALL, 0, UserVa::END - there as u64, WEXITED),
            Errno::EFAULT.into(),
        );
        all.waits_for_nobody();
        let mut want = [FILL; 32];
        let base = 32 - there;
        for (off, val) in waitid_fields(pid) {
            if off + 4 <= there {
                want[base + off..base + off + 4].copy_from_slice(bytes_of(&val));
            } else {
                break;
            }
        }
        check_tail(&mut all, &want);
    }

    // 4. waitid with 28..=127 bytes before UserVa::END: 0, child gone, 6 fields written, nothing behind byte 28.
    for there in [28usize, 29, 31, 32, 64, 127] {
        let pid = next_pid;
        next_pid += 1;
        all.forks(child, pid);
        fill_tail(&mut all, 128);
        all.asks(
            with_a_far_third(WAITID, P_ALL, 0, UserVa::END - there as u64, WEXITED),
            ().into(),
        );
        all.waits_for_nobody();
        let mut want = [FILL; 128];
        let base = 128 - there;
        for (off, val) in waitid_fields(pid) {
            want[base + off..base + off + 4].copy_from_slice(bytes_of(&val));
        }
        check_tail(&mut all, &want);
    }

    // 5. waitid with no children (ECHILD): zeros written at 4..27 then EFAULT; all 6 zeroed at 28 then ECHILD.
    fill_tail(&mut all, 32);
    all.asks(
        with_a_far_third(WAITID, P_ALL, 0, UserVa::END - 4, WEXITED),
        Errno::EFAULT.into(),
    );
    let mut want4 = [FILL; 32];
    want4[28..32].copy_from_slice(bytes_of(&0u32));
    check_tail(&mut all, &want4);

    fill_tail(&mut all, 32);
    all.asks(
        with_a_far_third(WAITID, P_ALL, 0, UserVa::END - 28, WEXITED),
        Errno::ECHILD.into(),
    );
    let mut want28 = [FILL; 32];
    for off in [0usize, 4, 8, 16, 20, 24] {
        want28[4 + off..4 + off + 4].copy_from_slice(bytes_of(&0u32));
    }
    check_tail(&mut all, &want28);

    all.ends();

    let code = code(&all.0);
    let parts = [
        Part {
            at: AT,
            may: SegmentFlags::EXECUTE,
            bytes: &code[..],
            len: code.len().next_multiple_of(PAGE),
        },
        Part {
            at: LAST,
            may: SegmentFlags::WRITE,
            bytes: &[],
            len: PAGE,
        },
    ];
    let program = linux_program(Features::default(), &parts, AT + begins.0 * Step::LEN);
    alone("records_at_the_end_write_what_fits", || {
        let (mut host, mut slow) = (linux_then(2), Slow::new(PAGE));
        launch_linux(&mut host, 1, [0; 3], &program);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(
            slow.news.last(),
            Some(&(1, EXITED)),
            "records at the end of the user half didn't match x86-64 Linux"
        );
        stop(host)
    })
}

/// 2,000 containers with `/proc` mounted leave no leaked objects behind.
#[test]
fn proc_containers_leave_nothing_behind() {
    const ROUNDS: u32 = 1_000;
    let code = code(&[Step::Call([EXIT_GROUP, 0, 0])]);
    let parts = [Part {
        at: AT,
        may: SegmentFlags::EXECUTE,
        bytes: &code[..],
        len: code.len().next_multiple_of(PAGE),
    }];
    let program = linux_program(Features::default(), &parts, AT);
    alone("proc_containers_leave_nothing_behind", || {
        let (mut host, mut slow) = (linux(), Slow::new(PAGE));
        let mut next = 1u32;
        let has = [(); 2].map(|()| {
            for _ in 0..ROUNDS {
                let id = next;
                next += 1;
                launch_linux(&mut host, id, [0; 3], &program);
                slow.serve(&mut host, |_, _| ());
                assert_eq!(slow.news.last(), Some(&(id, EXITED)));
            }
            host.out()
        });
        assert_eq!(
            has[0], has[1],
            "objects left after 1,000 and after 2,000 containers"
        );
        stop(host)
    })
}

/// No mistake: regression guard for image file work counts before and after #5439.
/// Measures `PieceOut`, `FrameOut`, `Copy`, `Request`, and `WantedSoon` for `open`, `stat`,
/// `read`, `getdents64`, and `execve` on a packed image, and on a root of the container's own over it.
#[test]
fn image_operations_work_counts() {
    use carrick_ladder::hosted::{launch_in, linux_file as elf_bytes};
    use carrick_linux::{
        About, Contents, Gid, Image, Mode, Packer, RootIs, TreePath, Uid, WallTime,
    };
    use carrick_wire::Gpa;

    const NEWFSTATAT: u64 = 262;
    const GETDENTS64: u64 = 217;
    const LSEEK: u64 = 8;
    const AT_FDCWD: u32 = -100i32 as u32;
    const O_DIRECTORY: u32 = 0o200000;

    // Strings and scratch buffers laid out in FAR (writable data page).
    const PATH_FILE: u32 = FAR as u32; // "/dir/file\0"
    const PATH_DIR: u32 = PATH_FILE + 16; // "/dir\0"
    const PATH_OTHER: u32 = PATH_DIR + 16; // "/other\0"
    const BUF: u32 = PATH_FILE + 64;

    let mut data_page = vec![0u8; PAGE];
    data_page[0..10].copy_from_slice(b"/dir/file\0");
    data_page[16..21].copy_from_slice(b"/dir\0");
    data_page[32..39].copy_from_slice(b"/other\0");

    let build_elf = |steps: &[Step], begins: u64| {
        let code = code(steps);
        let parts = [
            Part {
                at: AT,
                may: SegmentFlags::EXECUTE,
                bytes: &code[..],
                len: code.len().next_multiple_of(PAGE),
            },
            Part {
                at: FAR,
                may: SegmentFlags::WRITE,
                bytes: &data_page[..],
                len: PAGE,
            },
        ];
        elf_bytes(&parts, AT + begins * Step::LEN)
    };

    let mut exit_prog = Family::new();
    let exit_begins = exit_prog.here();
    exit_prog.ends();
    let other_elf = build_elf(&exit_prog.0, exit_begins.0);

    let counts_of = |c: &[u64]| {
        [
            c[Count::PieceOut as usize],
            c[Count::FrameOut as usize],
            c[Count::Copy as usize],
            c[Count::Request as usize],
            c[Count::WantedSoon as usize],
        ]
    };

    let fd3 = carrick_linux_abi::Fd::new(3).expect("fd 3");
    let bytes64 = carrick_linux_abi::ByteCount::capped(64);
    let pos0 = carrick_linux_abi::Position::START;

    let measure_launch = |host: &mut Host,
                          slow: &mut Slow,
                          (image, root): (&Range<Gpa>, RootIs),
                          job: u32,
                          path: &str| {
        let c = carrick_linux::Container {
            root,
            // Container only needs the command to build the launch payload bytes.
            ..carrick_linux::Container::new(Image::of(Packer::new()).expect("empty"))
        }
        .command([path]);
        let spec = c.launch().expect("launch spec");
        let before = counts_of(&host.counts());
        launch_in(host, LINUX, Some(image), job, [0; 3], &spec.payload);
        slow.serve(host, |_, _| ());
        assert_eq!(slow.news.last(), Some(&(job, EXITED)), "job {job} exited 0");
        let after = counts_of(&host.counts());
        std::array::from_fn::<u64, 5, _>(|i| after[i] - before[i])
    };

    let make_rounds = |setup: &dyn Fn(&mut Family), op: &dyn Fn(&mut Family), n: usize| {
        let mut s = Family::new();
        let begins = s.here();
        // Touch BUF once so demand-paging BUF doesn't vary between 1 and 2 rounds.
        s.0.push(Step::Store(u64::from(BUF), 0));
        setup(&mut s);
        for _ in 0..n {
            op(&mut s);
        }
        s.ends();
        build_elf(&s.0, begins.0)
    };

    alone("image_operations_work_counts", || {
        let mut host = linux_with(1);
        let mut slow = Slow::new(PAGE);

        // Build all tiny test binaries upfront so they all live in one packed image.
        let open_one = make_rounds(
            &|_| {},
            &|s| {
                s.asks(
                    [OPENAT, with_a_third(AT_FDCWD, 0), u64::from(PATH_FILE)],
                    fd3.into(),
                );
                s.asks([CLOSE, 3, 0], ().into());
            },
            1,
        );
        let open_two = make_rounds(
            &|_| {},
            &|s| {
                s.asks(
                    [OPENAT, with_a_third(AT_FDCWD, 0), u64::from(PATH_FILE)],
                    fd3.into(),
                );
                s.asks([CLOSE, 3, 0], ().into());
            },
            2,
        );
        let stat_one = make_rounds(
            &|_| {},
            &|s| {
                s.asks(
                    [
                        NEWFSTATAT,
                        with_a_third(AT_FDCWD, BUF),
                        u64::from(PATH_FILE),
                    ],
                    ().into(),
                );
            },
            1,
        );
        let stat_two = make_rounds(
            &|_| {},
            &|s| {
                s.asks(
                    [
                        NEWFSTATAT,
                        with_a_third(AT_FDCWD, BUF),
                        u64::from(PATH_FILE),
                    ],
                    ().into(),
                );
            },
            2,
        );
        let read_one = make_rounds(
            &|s| {
                s.asks(
                    [OPENAT, with_a_third(AT_FDCWD, 0), u64::from(PATH_FILE)],
                    fd3.into(),
                );
            },
            &|s| {
                s.asks([READ, with_a_third(3, 64), u64::from(BUF)], bytes64.into());
            },
            1,
        );
        let read_two = make_rounds(
            &|s| {
                s.asks(
                    [OPENAT, with_a_third(AT_FDCWD, 0), u64::from(PATH_FILE)],
                    fd3.into(),
                );
            },
            &|s| {
                s.asks([READ, with_a_third(3, 64), u64::from(BUF)], bytes64.into());
            },
            2,
        );
        let dir_one = make_rounds(
            &|s| {
                s.asks(
                    [
                        OPENAT,
                        with_a_third(AT_FDCWD, O_DIRECTORY),
                        u64::from(PATH_DIR),
                    ],
                    fd3.into(),
                );
            },
            &|s| {
                // 5 entries in /dir (".", "..", "a", "b", "file"): 5 * 24 = 120 bytes.
                let dents_len = carrick_linux_abi::ByteCount::capped(120);
                s.asks([LSEEK, with_a_third(3, 0), 0], pos0.into());
                s.asks(
                    [GETDENTS64, with_a_third(3, 512), u64::from(BUF)],
                    dents_len.into(),
                );
            },
            1,
        );
        let dir_two = make_rounds(
            &|s| {
                s.asks(
                    [
                        OPENAT,
                        with_a_third(AT_FDCWD, O_DIRECTORY),
                        u64::from(PATH_DIR),
                    ],
                    fd3.into(),
                );
            },
            &|s| {
                // 5 entries in /dir (".", "..", "a", "b", "file"): 5 * 24 = 120 bytes.
                let dents_len = carrick_linux_abi::ByteCount::capped(120);
                s.asks([LSEEK, with_a_third(3, 0), 0], pos0.into());
                s.asks(
                    [GETDENTS64, with_a_third(3, 512), u64::from(BUF)],
                    dents_len.into(),
                );
            },
            2,
        );
        let mut exec_s = Family::new();
        let exec_begins = exec_s.here();
        exec_s.asks([EXECVE, u64::from(PATH_OTHER), 0], ().into());
        exec_s.ends();
        let exec_elf = build_elf(&exec_s.0, exec_begins.0);

        let mut packer = Packer::new();
        let file_about = About {
            user: Uid(0),
            group: Gid(0),
            mode: Mode(0o644),
            modified: WallTime(0),
        };
        let exec_about = About {
            mode: Mode(0o755),
            ..file_about
        };
        packer
            .folder(&TreePath::new("/dir").unwrap(), exec_about)
            .unwrap();
        let payload = vec![b'a'; PAGE];
        packer
            .file(
                &TreePath::new("/dir/file").unwrap(),
                file_about,
                Contents::Here(payload),
            )
            .unwrap();
        packer
            .file(
                &TreePath::new("/dir/a").unwrap(),
                file_about,
                Contents::Here(b"hello".as_slice().into()),
            )
            .unwrap();
        packer
            .file(
                &TreePath::new("/dir/b").unwrap(),
                file_about,
                Contents::Here(b"world".as_slice().into()),
            )
            .unwrap();
        for (name, bytes) in [
            ("/other", &other_elf),
            ("/open1", &open_one),
            ("/open2", &open_two),
            ("/stat1", &stat_one),
            ("/stat2", &stat_two),
            ("/read1", &read_one),
            ("/read2", &read_two),
            ("/dir1", &dir_one),
            ("/dir2", &dir_two),
            ("/exec", &exec_elf),
        ] {
            packer
                .file(
                    &TreePath::new(name).unwrap(),
                    exec_about,
                    Contents::Here(bytes.clone()),
                )
                .unwrap();
        }
        let img = Image::of(packer).expect("pack image");
        let there = host.map_image(img.file());

        for (root, first) in [(RootIs::ReadOnly, 0), (RootIs::Writable, 20)] {
            // Warm up once.
            let _ = measure_launch(&mut host, &mut slow, (&there, root), first + 1, "/other");

            let c_open1 = measure_launch(&mut host, &mut slow, (&there, root), first + 2, "/open1");
            let c_open2 = measure_launch(&mut host, &mut slow, (&there, root), first + 3, "/open2");
            let open_delta: [u64; 5] = std::array::from_fn(|i| c_open2[i] - c_open1[i]);

            let c_stat1 = measure_launch(&mut host, &mut slow, (&there, root), first + 4, "/stat1");
            let c_stat2 = measure_launch(&mut host, &mut slow, (&there, root), first + 5, "/stat2");
            let stat_delta: [u64; 5] = std::array::from_fn(|i| c_stat2[i] - c_stat1[i]);

            let c_read1 = measure_launch(&mut host, &mut slow, (&there, root), first + 6, "/read1");
            let c_read2 = measure_launch(&mut host, &mut slow, (&there, root), first + 7, "/read2");
            let read_delta: [u64; 5] = std::array::from_fn(|i| c_read2[i] - c_read1[i]);

            let c_dir1 = measure_launch(&mut host, &mut slow, (&there, root), first + 8, "/dir1");
            let c_dir2 = measure_launch(&mut host, &mut slow, (&there, root), first + 9, "/dir2");
            let dir_delta: [u64; 5] = std::array::from_fn(|i| c_dir2[i] - c_dir1[i]);

            let c_base = measure_launch(&mut host, &mut slow, (&there, root), first + 10, "/other");
            let c_exec = measure_launch(&mut host, &mut slow, (&there, root), first + 11, "/exec");
            let exec_delta: [u64; 5] = std::array::from_fn(|i| c_exec[i] - c_base[i]);

            // [PieceOut, FrameOut, Copy, Request, WantedSoon]
            // Note: Copy counts user<->kernel copies (kernel-internal copies show only if they allocate).
            // execve compares /exec against /other, so it includes loading the second program, its page faults,
            // and the 3 PieceOut allocations that record `/proc/<pid>/exe` (last-step name, `way_to`, shared `Bytes`).
            // One more of the pieces is the count of who has the new memory.
            // In a root that can be written, a walk keeps each name that it finds, so that the file can't go before it's opened: two pieces for a name, its
            // keeper and room for the record of it. A list asks for the folder above, which is one more, and execve(2) finds one. Whoever opens a file already has it kept then.
            // execve(2) also makes two for who runs the file: the note at it, and what the program's memories have together.
            let (open, stat, dir, exec) = match root {
                RootIs::ReadOnly => (3, 2, 0, 20),
                RootIs::Writable => (7, 6, 2, 24),
            };
            assert_eq!(open_delta, [open, 0, 1, 0, 0], "open(+close), {root:?}");
            assert_eq!(stat_delta, [stat, 0, 2, 0, 0], "stat, {root:?}");
            assert_eq!(read_delta, [0, 0, 1, 0, 0], "read, {root:?}");
            assert_eq!(dir_delta, [dir, 0, 15, 0, 0], "getdents64, {root:?}");
            assert_eq!(exec_delta, [exec, 13, 11, 0, 0], "execve, {root:?}")
        }

        stop(host)
    })
}

/// `execve` through a symlink to a `#!` script must update `/proc/self/exe` to the interpreter's
/// canonical path (not keep the previous executable's path).
#[test]
fn execve_updates_proc_self_exe() {
    use carrick_ladder::hosted::{launch_in, linux_file as elf_bytes, with_a_fourth};
    use carrick_linux::{About, Contents, Gid, Image, Mode, Packer, TreePath, Uid, WallTime};

    const AT_FDCWD: u32 = (-100i32) as u32;
    const EXECVE: u64 = 59;
    const READLINKAT: u64 = 267;
    const WRITE: u64 = 1;

    const PATH_LINK: u32 = FAR as u32; // "/by_link\0"
    const PATH_EXE: u32 = PATH_LINK + 16; // "/proc/self/exe\0"
    const BUF: u32 = PATH_LINK + 64;

    let mut data_page = vec![0u8; PAGE];
    data_page[0..9].copy_from_slice(b"/by_link\0");
    data_page[16..31].copy_from_slice(b"/proc/self/exe\0");

    let build_elf = |steps: &[Step], begins: u64| {
        let code = code(steps);
        let parts = [
            Part {
                at: AT,
                may: SegmentFlags::EXECUTE,
                bytes: &code[..],
                len: code.len().next_multiple_of(PAGE),
            },
            Part {
                at: FAR,
                may: SegmentFlags::WRITE,
                bytes: &data_page[..],
                len: PAGE,
            },
        ];
        elf_bytes(&parts, AT + begins * Step::LEN)
    };

    // `/first`: execve("/by_link", NULL, NULL)
    let mut first_prog = Family::new();
    let first_begins = first_prog.here();
    first_prog.asks([EXECVE, u64::from(PATH_LINK), 0], ().into());
    first_prog.ends();
    let first_elf = build_elf(&first_prog.0, first_begins.0);

    // `/interp`: readlinkat(AT_FDCWD, "/proc/self/exe", BUF, 64), then write(1, BUF, 16)
    let mut interp_prog = Family::new();
    let interp_begins = interp_prog.here();
    interp_prog.0.push(Step::Call([
        READLINKAT,
        with_a_third(AT_FDCWD, BUF),
        with_a_fourth(PATH_EXE, 64),
    ]));
    interp_prog
        .0
        .push(Step::Call([WRITE, with_a_third(1, 16), u64::from(BUF)]));
    interp_prog.ends();
    let interp_elf = build_elf(&interp_prog.0, interp_begins.0);

    alone("execve_updates_proc_self_exe", || {
        let mut host = boot_linux(1);
        let mut slow = Slow::new(1);

        let mut packer = Packer::new();
        let exec_about = About {
            user: Uid(0),
            group: Gid(0),
            mode: Mode(0o755),
            modified: WallTime(0),
        };
        let link_about = About {
            mode: Mode(0o777),
            ..exec_about
        };
        packer
            .file(
                &TreePath::new("/first").unwrap(),
                exec_about,
                Contents::Here(first_elf),
            )
            .unwrap();
        packer
            .file(
                &TreePath::new("/interp").unwrap(),
                exec_about,
                Contents::Here(interp_elf),
            )
            .unwrap();
        packer
            .file(
                &TreePath::new("/script").unwrap(),
                exec_about,
                Contents::Here(b"#!/interp\n".to_vec()),
            )
            .unwrap();
        packer
            .link(&TreePath::new("/by_link").unwrap(), link_about, b"/script")
            .unwrap();

        let img = Image::of(packer).expect("pack image");
        let there = host.map_image(img.file());

        let c = carrick_linux::Container::new(Image::of(Packer::new()).expect("empty"))
            .command(["/first"]);
        let spec = c.launch().expect("launch spec");
        launch_in(&mut host, LINUX, Some(&there), 1, [0, 1, 0], &spec.payload);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news.last(), Some(&(1, EXITED)), "job 1 exited 0");
        let out = slow.closed.first().map(Vec::as_slice).unwrap_or(&[]);
        let nul = out.iter().position(|&b| b == 0).unwrap_or(out.len());
        assert_eq!(&out[..nul], b"/interp", "execve must update /proc/self/exe");

        stop(host)
    })
}
