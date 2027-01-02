//! How much memory a container uses goes up and down with what its programs do: pipes, threads, children, and another program.
//!
//! The programs run on one CPU and the clock stands. So whoever asks runs alone, and all others sleep or have gone.
use super::*;
use carrick_ladder::hosted::linux_first;
use carrick_linux_abi::{First, MountList, RootIs};

/// Linux, and one call more. A program asks with it how much its container uses, and hears nothing.
struct Uses {
    linux: Linux<Real<FakeCpu>>,
    threads: Pool<Asks>,
}
/// Each process's first thread. Threads and children that a program makes are Linux's own, so only the first process can ask.
struct Asks(Ref<dyn ThreadRole<Real<FakeCpu>>>);
/// No number of Linux's.
const USES: u64 = 0x7000;
static HEARD: Mutex<Vec<usize>> = Mutex::new(Vec::new());

impl Pooled for Asks {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl Named for Uses {
    const NAME: PersonalityName = LINUX;
}
impl Personality<Real<FakeCpu>> for Uses {
    fn admit(
        &'static self,
        at: &mut At<'_, Top>,
        what: &Launch<Real<FakeCpu>>,
    ) -> Result<Roles<Real<FakeCpu>>, StartError> {
        let Roles { process, thread } = self.linux.admit(at, what)?;
        let thread = Ref::new(at, &self.threads, Asks(thread))?;
        let thread = as_dyn!(thread, dyn ThreadRole<Real<FakeCpu>>);
        Ok(Roles { process, thread })
    }
    fn audit(&self, idle: &mut AllIdle<'_, Real<FakeCpu>>) -> Result<(), Finding> {
        self.linux.audit(idle)
    }
}
impl ThreadRole<Real<FakeCpu>> for Asks {
    fn load(
        &self,
        cx: &mut Cx<'_, Real<FakeCpu>>,
        payload: &Bytes<Real<FakeCpu>>,
    ) -> Result<(), StartError> {
        self.0.load(cx, payload)
    }
    fn syscall(&self, cx: &mut Cx<'_, Real<FakeCpu>>, imm: u16) {
        if cx.regs().call[0] != USES {
            return self.0.syscall(cx, imm);
        }
        let tally = cx.process().container().tally().clone();
        let Pages(uses) = Walk::over_all(&mut cx.at.lend()).found(&tally);
        let mut heard = HEARD.lock().unwrap();
        heard.push(uses);
        // Which one this was, from 1 on.
        cx.regs().call[0] = heard.len() as u64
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
/// What the first process hears, one after the other.
fn hears(what: &LinuxLaunch) -> Vec<usize> {
    let mut host = boot_with(1, RAM, |record, cpu| {
        run::<FakeCpu>(record, cpu, |kinds, at| {
            let (linux, threads) = (Linux::new(kinds, at)?, Pool::new::<Real<FakeCpu>>());
            kinds.add(at, Uses { linux, threads })
        })
    });
    host.stop_the_clock();
    let mut slow = Slow::new(PAGE);
    launch_linux(&mut host, 1, [0; 3], what);
    slow.serve(&mut host, |_, _| ());
    assert_eq!(slow.news.last(), Some(&(1, EXITED)), "how it ended");
    stop(host);
    mem::take(&mut HEARD.lock().unwrap())
}
const EXIT: u64 = 60;
const FUTEX: u64 = 202;
const SET_SIZE: u64 = 1031;
const STACK: usize = KernelStack::PAGES;
/// `/dev` is a tree in memory, and what is known of its files fits into one page. Each container has one.
const DEV: usize = 1;
/// A new pipe has these two, and the program has touched the page that they stand in.
const READS: u32 = 3;
const WRITES: u32 = 4;
impl Family {
    fn asks_what_is_used(&mut self) {
        self.0.push(Step::Call([USES, 0, 0]))
    }
    fn has_a_pipe(&mut self) {
        self.0.push(Step::Store(OWN, 1));
        self.asks([PIPE, OWN, 0], ().into())
    }
    fn hands_over(&mut self, call: u64, fd: u32, bytes: u32, place: u64) {
        self.asks(
            [call, with_a_third(fd, bytes), place],
            ByteCount::capped(bytes as usize).into(),
        )
    }
}
/// What is in a pipe counts for the container of whoever made it, also once the pipe has another size.
#[test]
fn a_pipe_counts_for_its_container() {
    alone("uses::a_pipe_counts_for_its_container", || {
        let page = PAGE as u32;
        let mut all = Family::new();
        let begins = all.here();
        all.has_a_pipe();
        all.asks_what_is_used();
        all.hands_over(WRITE, WRITES, 2 * page, AT);
        all.asks_what_is_used();
        all.0
            .push(Step::Call([FCNTL, with_a_third(WRITES, 1 << 20), SET_SIZE]));
        all.asks_what_is_used();
        all.hands_over(READ, READS, page, OWN);
        all.asks_what_is_used();
        for fd in [READS, WRITES] {
            all.asks([CLOSE, fd.into(), 0], ().into())
        }
        all.asks_what_is_used();
        all.ends();
        let heard = hears(&program(&all.0, begins.0));
        let [empty, two, larger, one, closed] = heard[..] else {
            panic!("it asks five times: {heard:?}")
        };
        assert_eq!(two, empty + 2, "two pages are in a pipe");
        assert_eq!(larger, two, "a larger pipe holds the same");
        assert_eq!(one, empty + 1, "somebody has read one of them");
        assert_eq!(closed, empty, "the pipe has gone")
    })
}
/// What is in a container's root beside its image counts for the container: what a program writes, and the copy of a file of the image that it opens to write.
/// A folder or a file without bytes takes a record, and no page for each.
#[test]
fn a_root_counts_for_its_container() {
    const OPEN: u64 = 2;
    const MAKES: u64 = 0o102;
    const BOTH: u64 = 2;
    const UNLINK: u64 = 87;
    const LONG: usize = 3 * PAGE;
    alone("uses::a_root_counts_for_its_container", || {
        let page = PAGE as u32;
        let [new, there] = [0, 8].map(|at| u32::try_from(FAR + at).expect("half a register"));
        let mut all = Family::new();
        let begins = all.here();
        let opens = |all: &mut Family, path, flags, fd| {
            let fd = Fd::new(fd).expect("a number");
            all.asks([OPEN, with_a_third(path, 0o644), flags], fd.into())
        };
        all.asks_what_is_used();
        opens(&mut all, new, MAKES, 3);
        all.hands_over(WRITE, 3, 2 * page, AT);
        all.asks_what_is_used();
        opens(&mut all, there, BOTH, 4);
        all.asks_what_is_used();
        for fd in [3, 4] {
            all.asks([CLOSE, fd, 0], ().into())
        }
        for path in [new, there] {
            all.asks([UNLINK, path.into(), 0], ().into())
        }
        all.asks_what_is_used();
        all.ends();
        let first = file(b"/new\0\0\0\0/there\0", &all.0, begins.0);
        let files = [
            File::unnamed(&first),
            File {
                path: c"/there",
                runs: false,
                bytes: &[7; LONG],
            },
        ];
        let first = First {
            path: files[0].path,
            folder: c"/",
            features: Features::default(),
            root: RootIs::Writable,
            mounts: MountList::default(),
        };
        let heard = hears(&linux_first(&first, &[c"it"], &[], &files));
        let [empty, written, copied, gone] = heard[..] else {
            panic!("it asks four times: {heard:?}")
        };
        println!("pages in use: {heard:?}");
        assert!(
            written >= empty + 2,
            "what is in a file of the root: {heard:?}"
        );
        assert!(
            copied >= written + 3,
            "a copy of a file of the image: {heard:?}"
        );
        assert!(gone < written, "both have gone: {heard:?}")
    })
}
/// Two children sleep in `poll`, one after the other. One of them has a thousand descriptors in its list. What the kernel keeps for it is in
/// the sum until it goes on. The rest of both is alike: each has asked for the whole list once before, without a time to wait.
#[test]
fn a_sleeper_with_a_long_list_uses_more() {
    const MANY: u64 = 1_000;
    const IN: u64 = 1 << 32;
    const POLL: u64 = 7;
    const SAYS: u32 = 4;
    const FROM: u32 = 5;
    const TO: u32 = 6;
    alone("uses::a_sleeper_with_a_long_list_uses_more", || {
        let far = u32::try_from(FAR).expect("half a register");
        let mut all = Family::new();
        let sleepers = [1, MANY].map(|lines| {
            let begins = all.here();
            all.asks([POLL, with_a_third(far, 0), MANY], bytes(0));
            all.hands_over(WRITE, SAYS, 1, AT);
            all.asks(
                [POLL, with_a_third(far, u32::MAX), lines],
                bytes(lines as usize),
            );
            all.ends();
            begins
        });
        let begins = all.here();
        all.pipes(OWN, 0, [3, SAYS]);
        all.pipes(OWN, 0, [FROM, TO]);
        for (child, sleeper) in (2..).zip(sleepers) {
            all.forks(sleeper, child);
            // The child says it just before it sleeps, and has the only CPU until then.
            all.hands_over(READ, 3, 1, OWN);
            all.asks_what_is_used();
            all.hands_over(WRITE, TO, 1, AT);
            all.waits_for_a_good_one(child);
            all.hands_over(READ, FROM, 1, OWN);
            all.asks_what_is_used()
        }
        all.ends();
        let list = [u64::from(FROM) | IN; MANY as usize];
        let heard = hears(&program_with(bytes_of(&list), &all.0, begins.0));
        let [one, after_one, many, after_many] = heard[..] else {
            panic!("it asks four times: {heard:?}")
        };
        println!("a list of 1,000 takes {} pages more", many - one);
        assert!(
            many >= one + 10,
            "a long list counts for the container: {heard:?}"
        );
        assert_eq!(after_many, after_one, "nothing of it is left")
    })
}
/// A thread has a stack in the kernel until it has gone, and a child all that a fork has given it.
#[test]
fn whoever_ends_uses_nothing_any_more() {
    alone("uses::whoever_ends_uses_nothing_any_more", || {
        const NUMBER: u32 = GIVES;
        let mut all = Family::new();
        // Both wait until they may go, and then they do.
        let thread = all.here();
        all.0
            .push(Step::Call([READ, with_a_third(READS, 1), OWN + 0x800]));
        all.0.push(Step::Call([EXIT, 0, 0]));
        let child = all.here();
        all.0
            .push(Step::Call([READ, with_a_third(READS, 1), OWN + 0x800]));
        all.ends();

        let begins = all.here();
        all.has_a_pipe();
        all.asks_what_is_used();
        let flags = 0x1_0f00 | TELLS_PARENT | CLEARS;
        all.0.push(Step::Call([
            with_a_fifth(CLONE, 0),
            with_a_third(flags, NUMBER),
            with_a_fourth(0, NUMBER),
        ]));
        all.back(thread, 2);
        all.asks_what_is_used();
        all.hands_over(WRITE, WRITES, 1, AT);
        all.0.push(Step::Call([
            FUTEX,
            with_a_third(NUMBER, 2),
            with_a_fourth(0, 0),
        ]));
        all.finds_at(NUMBER.into(), 0);
        all.0.push(Step::Call([SCHED_YIELD, 0, 0]));
        all.asks_what_is_used();

        all.forks(child, 3);
        // The child runs until it reads.
        all.0.push(Step::Call([SCHED_YIELD, 0, 0]));
        all.asks_what_is_used();
        all.hands_over(WRITE, WRITES, 1, AT);
        all.waits_for_a_good_one(3);
        all.asks_what_is_used();
        all.ends();
        let heard = hears(&program(&all.0, begins.0));
        let [alone, with_a_thread, thread_gone, with_a_child, child_gone] = heard[..] else {
            panic!("it asks five times: {heard:?}")
        };
        assert_eq!(with_a_thread, alone + STACK, "a second thread");
        assert_eq!(thread_gone, alone, "the thread has gone");
        assert!(
            with_a_child > alone + STACK + 1,
            "a child has pages too, beside its stack and its first page table: {heard:?}"
        );
        assert_eq!(child_gone, alone, "the child has gone")
    })
}
/// The memory of another program counts for the same container. And an image's page counts for nobody.
#[test]
fn an_exec_brings_a_memory_that_counts() {
    alone("uses::an_exec_brings_a_memory_that_counts", || {
        let mut other = Family::new();
        let begins = other.here();
        other.asks_what_is_used();
        other.0.push(Step::Load(FAR));
        other.asks_what_is_used();
        other.ends();
        let other = file(&[7; PAGE], &other.0, begins.0);

        let mut all = Family::new();
        let begins = all.here();
        all.asks_what_is_used();
        all.asks([EXECVE, FAR, 0], ().into());
        let first = file(b"/other\0", &all.0, begins.0);
        let files = [
            File::unnamed(&first),
            File {
                path: c"/other",
                runs: true,
                bytes: &other,
            },
        ];
        let heard = hears(&linux_files(Features::default(), &files));
        let [_, before, after] = heard[..] else {
            panic!("it asks three times: {heard:?}")
        };
        assert!(
            before > STACK + DEV,
            "the other program has a memory: {heard:?}"
        );
        assert_eq!(
            after,
            before + 3,
            "a list and two page tables, and no page of the image: {heard:?}"
        );
    })
}
/// A child of `vfork` has its parent's memory, which counts once all the while and for the same container. When the child becomes another
/// program, it gets a memory of its own. That counts beside the parent's, and as much whatever the parent has.
#[test]
fn a_lent_memory_counts_once() {
    alone("uses::a_lent_memory_counts_once", || {
        const MANY: u64 = 6;
        // It waits until it may go.
        let mut other = Family::new();
        let begins = other.here();
        other
            .0
            .push(Step::Call([READ, with_a_third(READS, 1), OWN + 0x800]));
        other.ends();
        let other = file(&[7; PAGE], &other.0, begins.0);

        let mut all = Family::new();
        let borrows = all.here();
        all.asks([EXECVE, FAR, 0], ().into());
        let begins = all.here();
        all.has_a_pipe();
        all.asks_what_is_used();
        for number in [2, 3] {
            all.lends(VFORK, borrows, number);
            // The other program runs until it reads.
            all.0.push(Step::Call([SCHED_YIELD, 0, 0]));
            all.asks_what_is_used();
            all.hands_over(WRITE, WRITES, 1, AT);
            all.waits_for_a_good_one(number);
            all.asks_what_is_used();
            if number == 2 {
                for page in 1..=MANY {
                    all.0.push(Step::Store(FAR + page * PAGE as u64, 1))
                }
                all.asks_what_is_used()
            }
        }
        all.ends();
        let first = file(b"/other\0", &all.0, begins.0);
        let files = [
            File::unnamed(&first),
            File {
                path: c"/other",
                runs: true,
                bytes: &other,
            },
        ];
        let heard = hears(&linux_files(Features::default(), &files));
        let [alone, with_another, again, larger, beside_more, at_the_end] = heard[..] else {
            panic!("it asks six times: {heard:?}")
        };
        assert!(
            with_another > alone + STACK,
            "the other program has a memory: {heard:?}"
        );
        assert_eq!(again, alone, "the other program has gone");
        assert!(
            larger >= alone + MANY as usize,
            "it has touched six pages: {heard:?}"
        );
        assert_eq!(
            beside_more - larger,
            with_another - alone,
            "the other program has as much beside a larger parent"
        );
        assert_eq!(at_the_end, larger, "both have gone")
    })
}
