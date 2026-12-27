//! Two or more threads sharing one descriptor table and one address space.
use super::*;

const EXIT: u64 = 60;
const FUTEX: u64 = 202;
/// What pthread_create(3) shares: memory, folders, descriptors, signal actions, and process.
const A_THREAD: u32 = 0x1_0f00;
const WAIT: u32 = 0;
/// Where sibling threads' TID words live.
const NUMBER: u32 = GIVES;

fn spawn_thread(number: u32) -> [u64; 3] {
    let flags = A_THREAD | TELLS_PARENT | CLEARS;
    [
        with_a_fifth(CLONE, 0),
        with_a_third(flags, number),
        with_a_fourth(0, number),
    ]
}

fn futex_wait(number: u32, value: u32) -> [u64; 3] {
    [FUTEX, with_a_third(number, value), with_a_fourth(WAIT, 0)]
}

/// Ten sibling threads (more than `MOST_COPIES` = 8) fork concurrently on a 70-descriptor table
/// while thread 1 mutates the table with `dup3` and `close`. Every fork completes cleanly and
/// every child exits 0.
#[test]
fn many_concurrent_forks_stay_within_hold_limit() {
    const WORKERS: u32 = 10;
    let mut all = Family::new();
    let done = all.here();
    all.0.push(Step::Call([EXIT, 0, 0]));
    let worker = all.here();
    all.comes_to(FIRST);
    all.0.push(Step::Call([CLONE, SIGCHLD, 0]));
    // Parent gets the child PID (non-zero) and leaves; child gets 0 and exits its process.
    all.back(done, 0);
    all.0.push(Step::Call([EXIT_GROUP, 0, 0]));

    let begins = all.here();
    // Open 70 descriptors (exceeding AT_ONCE = 64 so every fork takes multiple holds).
    all.0.push(Step::Call([DUP, 0, 0]));
    all.0.push(Step::Repeat { back: 1, times: 69 });
    // Spawn 10 sibling threads; each pauses at FIRST until all 10 are ready to fork together.
    for id in 2..(2 + WORKERS) {
        let word = NUMBER + 8 * id;
        all.0.push(Step::Call(spawn_thread(word)));
        all.back(worker, id);
    }
    all.comes_to(SECOND);
    // Mutate the shared descriptor table while the sibling forks contend for copy slots.
    all.0.push(Step::Call([DUP3, with_a_third(0, 0), 80]));
    all.0.push(Step::Call([CLOSE, 80, 0]));
    all.0.push(Step::Repeat { back: 2, times: 19 });
    // Wait for every sibling thread to finish and clear its TID word.
    for id in 2..(2 + WORKERS) {
        let word = NUMBER + 8 * id;
        all.0.push(Step::Call(futex_wait(word, id)));
        all.finds_at(word.into(), 0);
    }
    // Reap all 10 forked children and check that each exited 0.
    all.0.push(Step::Store(OWN, u64::MAX << 32 | 1));
    all.0.push(Step::Call([WAIT4, ANY.into(), OWN]));
    all.0.push(Step::Load(OWN));
    let back = all.here().0 - WRONG.0;
    all.0.push(Step::Until {
        back,
        n: u64::MAX << 32,
    });
    all.0.push(Step::Repeat {
        back: 4,
        times: u64::from(WORKERS - 1),
    });
    all.asks([WAIT4, ANY.into(), 0], Errno::ECHILD.into());
    all.ends();

    alone(
        "shared::many_concurrent_forks_stay_within_hold_limit",
        || {
            let (mut host, mut slow) = (linux_then(4), Slow::new(PAGE));
            host.hold(FIRST);
            host.hold(SECOND);
            launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
            // Wait until thread 1 reaches SECOND (meaning all 10 workers have been spawned).
            // Release FIRST and SECOND together so all 10 workers fork beside thread 1's dup3/close.
            slow.serve(&mut host, |_, _| ());
            assert!(
                host.held().iter().any(|(_, at)| *at == SECOND),
                "thread 1 did not reach SECOND: {:x?}",
                host.held()
            );
            host.let_go(FIRST);
            host.let_go(SECOND);
            slow.serve(&mut host, |_, _| ());
            let last = slow.news.last();
            assert_eq!(
                last,
                Some(&(1, EXITED)),
                "concurrent sibling forks failed: {:?}",
                slow.news
            );
            stop(host)
        },
    )
}

type Fakes = Real<FakeCpu>;

const HOLD_CHANGE: u64 = 1_000;
const HOLD_SPACE: u64 = Host::A_TESTS_OWN + 1;
const AFTER_HOLD: u64 = Host::A_TESTS_OWN + 2;
const THIRD: u64 = SECOND + 8;
const FREE: u32 = 0x1000_0000;
const READ_PROT: u32 = 1;
const WRITE_PROT: u32 = 2;
const EXEC_PROT: u32 = 4;
const LOCKED: u32 = 0x2000;
const SET_MDWE: u64 = 65;
const RLIMIT_DATA: u32 = 2;
const RLIMIT_MEMLOCK: u32 = 8;
const RLIMIT_AS: u32 = 9;

/// Wraps `Linux` so the initial thread can hold `Space::change` at `HOLD_SPACE`, forcing a
/// sibling's memory syscall to queue on `ChangeL` deterministically.
struct HoldChange {
    linux: Linux<Fakes>,
    threads: Pool<HoldChangeThread>,
}
struct HoldChangeThread(Ref<dyn ThreadRole<Fakes>>);

impl Pooled for HoldChangeThread {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl Personality<Fakes> for HoldChange {
    fn name(&self) -> PersonalityName {
        LINUX
    }
    fn admit(
        &'static self,
        at: &mut At<'_, Top>,
        what: &Launch<Fakes>,
    ) -> Result<Roles<Fakes>, StartError> {
        let Roles { process, thread } = self.linux.admit(at, what)?;
        let thread = Ref::new(at, &self.threads, HoldChangeThread(thread))?;
        Ok(Roles {
            process,
            thread: as_dyn!(thread, dyn ThreadRole<Fakes>),
        })
    }
    fn audit(&self, idle: &mut AllIdle<'_, Fakes>) -> Result<(), Finding> {
        self.linux.audit(idle)
    }
}
impl ThreadRole<Fakes> for HoldChangeThread {
    fn load(&self, cx: &mut Cx<'_, Fakes>, what: &Launch<Fakes>) -> Result<(), StartError> {
        self.0.load(cx, what)
    }
    fn syscall(&self, cx: &mut Cx<'_, Fakes>, imm: u16) {
        if cx.regs().call[0] == HOLD_CHANGE {
            cx.space
                .change(&mut cx.at, &cx.me, |_, _| {
                    stops_at(HOLD_SPACE);
                    Ok::<_, carrick_sync::Killed>(())
                })
                .expect("nobody kills thread 1");
            stops_at(AFTER_HOLD);
            cx.regs().call[0] = 0;
            return;
        }
        self.0.syscall(cx, imm)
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

fn hold_change_host(cpus: u32) -> Host {
    boot_with(cpus, RAM, |record, cpu| {
        run::<FakeCpu>(record, cpu, |kinds, at| {
            let linux = Linux::new(kinds, at)?;
            kinds.add(
                at,
                HoldChange {
                    linux,
                    threads: Pool::new::<Fakes>(),
                },
            )
        })
    })
}

/// Runs a 3-thread scenario where thread 1 holds `Space::change` at `HOLD_SPACE`.
/// When `policy_takes_change` is true (e.g. `PR_SET_MDWE`), thread 3 queues on `ChangeL` first
/// and thread 2 queues behind it; otherwise thread 2 queues on `ChangeL` and thread 3 updates
/// the limit to completion while `HOLD_SPACE` is still held.
fn run_while_change_held(
    host: &mut Host,
    job: u32,
    what: &str,
    policy_takes_change: bool,
    setup: impl FnOnce(&mut Family),
    queued: impl FnOnce(&mut Family),
    policy: impl FnOnce(&mut Family),
) {
    let mut all = Family::new();
    let worker = all.here();
    all.comes_to(FIRST);
    queued(&mut all);
    all.0.push(Step::Call([EXIT, 0, 0]));

    let setter = all.here();
    all.comes_to(SECOND);
    policy(&mut all);
    all.comes_to(THIRD);
    all.0.push(Step::Call([EXIT, 0, 0]));

    let begins = all.here();
    setup(&mut all);
    let w2 = NUMBER + 16;
    let w3 = NUMBER + 24;
    all.0.push(Step::Call(spawn_thread(w2)));
    all.back(worker, 2);
    all.0.push(Step::Call(spawn_thread(w3)));
    all.back(setter, 3);
    all.does([HOLD_CHANGE, 0, 0]);
    all.0.push(Step::Call(futex_wait(w2, 2)));
    all.finds_at(w2.into(), 0);
    all.0.push(Step::Call(futex_wait(w3, 3)));
    all.finds_at(w3.into(), 0);
    all.ends();

    let mut slow = Slow::new(PAGE);
    for place in [HOLD_SPACE, FIRST, SECOND, THIRD] {
        host.hold(place);
    }
    launch_linux(host, job, [0; 3], &program(&all.0, begins.0));
    slow.serve(host, |_, _| ());
    let mut places: Vec<_> = host.held().into_iter().map(|(_, at)| at).collect();
    places.sort();
    let mut want_initial = vec![HOLD_SPACE, FIRST, SECOND];
    want_initial.sort();
    assert_eq!(places, want_initial, "{what}: initial holds");

    if policy_takes_change {
        // Queue thread 3 (PR_SET_MDWE) FIRST on ChangeL, then thread 2 (mmap/mprotect) SECOND.
        host.let_go(SECOND);
        slow.serve(host, |_, _| ());
        host.let_go(FIRST);
        slow.serve(host, |_, _| ());
    } else {
        // Let thread 2 run until it sleeps on Space::change (held by thread 1 at HOLD_SPACE).
        host.let_go(FIRST);
        slow.serve(host, |_, _| ());
        let mut places: Vec<_> = host.held().into_iter().map(|(_, at)| at).collect();
        places.sort();
        let mut want_queued = vec![HOLD_SPACE, SECOND];
        want_queued.sort();
        assert_eq!(places, want_queued, "{what}: thread 2 queued on ChangeL");

        // Now let thread 3 update rlimit and return 0 while thread 2 is still queued.
        host.let_go(SECOND);
        slow.serve(host, |_, _| ());
        let mut places: Vec<_> = host.held().into_iter().map(|(_, at)| at).collect();
        places.sort();
        let mut want_set = vec![HOLD_SPACE, THIRD];
        want_set.sort();
        assert_eq!(places, want_set, "{what}: thread 3 finished policy update");
    }

    // Release Space::change and thread 3; thread 2 must observe the updated policy.
    host.let_go(HOLD_SPACE);
    host.let_go(THIRD);
    slow.serve(host, |_, _| ());
    assert_eq!(
        slow.news.last(),
        Some(&(job, EXITED)),
        "{what}: queued call used stale policy: {:?}",
        slow.news
    );
}

/// `PR_SET_MDWE` set by a sibling thread while another thread is queued on `Space::change`
/// must stop the queued `mmap(RWX)` or `mprotect(RW->RX)` with `EACCES`.
#[test]
fn mdwe_is_checked_inside_space_change() {
    alone("shared::mdwe_is_checked_inside_space_change", || {
        let mut host = hold_change_host(3);
        let len = with_a_fourth(PAGE as u32, PRIVATE | FIXED | ANONYMOUS);
        run_while_change_held(
            &mut host,
            1,
            "mmap RWX after PR_SET_MDWE",
            true,
            |_| {},
            |all| {
                all.asks(
                    [
                        MMAP,
                        with_a_third(FREE, READ_PROT | WRITE_PROT | EXEC_PROT),
                        len,
                    ],
                    Errno::EACCES.into(),
                );
            },
            |all| {
                all.asks([PRCTL, SET_MDWE, 1], ().into());
            },
        );
        run_while_change_held(
            &mut host,
            2,
            "mprotect RW->RX after PR_SET_MDWE",
            true,
            |all| {
                all.maps([FREE, PAGE as u32], READ_PROT | WRITE_PROT, 0, true);
            },
            |all| {
                all.asks(
                    [
                        MPROTECT,
                        with_a_third(FREE, READ_PROT | EXEC_PROT),
                        PAGE as u64,
                    ],
                    Errno::EACCES.into(),
                );
            },
            |all| {
                all.asks([PRCTL, SET_MDWE, 1], ().into());
            },
        );
        stop(host)
    })
}

/// `RLIMIT_MEMLOCK`, `RLIMIT_AS`, and `RLIMIT_DATA` lowered by a sibling thread while another
/// thread is queued on `Space::change` must hold for `mmap`, `mprotect`, `brk`, and `mremap`.
#[test]
fn memory_limits_are_checked_inside_space_change() {
    alone(
        "shared::memory_limits_are_checked_inside_space_change",
        || {
            let mut host = hold_change_host(3);
            let locked_len = with_a_fourth(PAGE as u32, PRIVATE | FIXED | ANONYMOUS | LOCKED);
            run_while_change_held(
                &mut host,
                1,
                "mmap MAP_LOCKED after RLIMIT_MEMLOCK=0",
                false,
                |all| {
                    all.puts(&[0, 0]);
                },
                |all| {
                    all.asks(
                        [MMAP, with_a_third(FREE, READ_PROT | WRITE_PROT), locked_len],
                        Errno::EPERM.into(),
                    );
                },
                |all| {
                    all.does(limit(RLIMIT_MEMLOCK, TAKES, 0));
                },
            );
            let plain_len = with_a_fourth(PAGE as u32, PRIVATE | FIXED | ANONYMOUS);
            run_while_change_held(
                &mut host,
                2,
                "mmap after RLIMIT_AS lowered",
                false,
                |all| {
                    all.puts(&[PAGE as u64, u64::MAX]);
                },
                |all| {
                    all.asks(
                        [MMAP, with_a_third(FREE, READ_PROT | WRITE_PROT), plain_len],
                        Errno::ENOMEM.into(),
                    );
                },
                |all| {
                    all.does(limit(RLIMIT_AS, TAKES, 0));
                },
            );
            run_while_change_held(
                &mut host,
                3,
                "mprotect R->RW after RLIMIT_DATA lowered",
                false,
                |all| {
                    all.maps([FREE, PAGE as u32], READ_PROT, 0, true);
                    all.puts(&[PAGE as u64, PAGE as u64]);
                },
                |all| {
                    all.allows([FREE, PAGE as u32], READ_PROT | WRITE_PROT, false);
                },
                |all| {
                    all.does(limit(RLIMIT_DATA, TAKES, 0));
                },
            );
            let heap_start = FAR + MOST as u64 + PAGE as u64;
            let heap_va = UserVa::new(heap_start).expect("heap address");
            run_while_change_held(
                &mut host,
                4,
                "brk after RLIMIT_DATA lowered",
                false,
                |all| {
                    all.asks([BRK, 0, 0], heap_va.into());
                    all.puts(&[1, 1]);
                },
                |all| {
                    all.asks([BRK, heap_start + PAGE as u64, 0], heap_va.into());
                },
                |all| {
                    all.does(limit(RLIMIT_DATA, TAKES, 0));
                },
            );
            run_while_change_held(
                &mut host,
                5,
                "mremap grow after RLIMIT_AS lowered",
                false,
                |all| {
                    all.maps([FREE, PAGE as u32], READ_PROT | WRITE_PROT, 0, true);
                    all.puts(&[PAGE as u64, u64::MAX]);
                },
                |all| {
                    all.moves_it(
                        [[FREE, PAGE as u32], [0, 2 * PAGE as u32]],
                        0,
                        Err(Errno::ENOMEM),
                    );
                },
                |all| {
                    all.does(limit(RLIMIT_AS, TAKES, 0));
                },
            );
            stop(host)
        },
    )
}

/// A sibling sets `PR_SET_MDWE` and writes a mark (Order A), or writes a word and then sets
/// `PR_SET_MDWE` (Order B), beside a `fork`. The child must observe one consistent moment:
/// never `(mark = 1, PR_GET_MDWE = 0)` and never `(word = 0, PR_GET_MDWE = 1)`.
#[test]
fn fork_copies_mdwe_with_memory() {
    const GET_MDWE: u64 = 66;
    const MARK_VA: u64 = FREE as u64;
    const MARK_VAL: u64 = 0x55aa;

    alone("shared::fork_copies_mdwe_with_memory", || {
        let mut host = hold_change_host(3);

        // Order A: thread 3 queues PR_SET_MDWE + Store(MARK_VA) FIRST on ChangeL, thread 2 queues
        // fork() SECOND on ChangeL. Hold thread 2's CPU at Host::WOKEN so thread 3 writes MARK_VA
        // before thread 2 enters Space::change. The child sees MARK_VAL and must see PR_GET_MDWE=1.
        {
            let mut all = Family::new();
            let parent_done = all.here();
            all.0.push(Step::Call([EXIT, 0, 0]));

            let child_has_mark = all.here();
            all.asks([PRCTL, GET_MDWE, 0], NewCode::Never.into());
            all.0.push(Step::Call([EXIT_GROUP, 0, 0]));

            let worker_fork = all.here();
            all.comes_to(FIRST);
            all.0.push(Step::Call([CLONE, SIGCHLD, 0]));
            all.back(parent_done, 0);
            all.0.push(Step::Load(MARK_VA));
            all.back(child_has_mark, 0);
            all.0.push(Step::Call([EXIT_GROUP, 0, 0]));

            let worker_mdwe = all.here();
            all.comes_to(SECOND);
            all.asks([PRCTL, SET_MDWE, 1], ().into());
            all.0.push(Step::Store(MARK_VA, MARK_VAL));
            all.comes_to(THIRD);
            all.0.push(Step::Call([EXIT, 0, 0]));

            let begins = all.here();
            all.maps([FREE, PAGE as u32], READ_PROT | WRITE_PROT, 0, true);
            all.0.push(Step::Store(MARK_VA, 0));
            let w2 = NUMBER + 16;
            let w3 = NUMBER + 24;
            all.0.push(Step::Call(spawn_thread(w2)));
            all.back(worker_fork, 2);
            all.0.push(Step::Call(spawn_thread(w3)));
            all.back(worker_mdwe, 3);
            all.does([HOLD_CHANGE, 0, 0]);
            all.0.push(Step::Call(futex_wait(w2, 2)));
            all.finds_at(w2.into(), 0);
            all.0.push(Step::Call(futex_wait(w3, 3)));
            all.finds_at(w3.into(), 0);
            all.0.push(Step::Store(OWN, u64::MAX << 32 | 1));
            all.0.push(Step::Call([WAIT4, ANY.into(), OWN]));
            all.0.push(Step::Load(OWN));
            let back = all.here().0 - WRONG.0;
            all.0.push(Step::Until {
                back,
                n: u64::MAX << 32,
            });
            all.ends();

            let mut slow = Slow::new(PAGE);
            for place in [HOLD_SPACE, FIRST, SECOND, THIRD] {
                host.hold(place);
            }
            launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
            slow.serve(&mut host, |_, _| ());
            let cpu_of = |place| {
                host.held()
                    .into_iter()
                    .find(|(_, at)| *at == place)
                    .map(|(cpu, _)| cpu)
            };
            let c_main = cpu_of(HOLD_SPACE).expect("main at HOLD_SPACE");
            let c_fork = cpu_of(FIRST).expect("worker_fork at FIRST");
            let c_mdwe = cpu_of(SECOND).expect("worker_mdwe at SECOND");

            // Queue worker_mdwe FIRST on ChangeL, then worker_fork SECOND on ChangeL.
            host.let_go(SECOND);
            slow.serve(&mut host, |_, _| ());
            host.let_go(FIRST);
            slow.serve(&mut host, |_, _| ());

            // Release HOLD_SPACE: worker_mdwe runs PR_SET_MDWE, then wakes worker_fork.
            // Hold worker_fork's wake target so worker_mdwe definitely writes MARK_VA first.
            let _ = (c_main, c_fork, c_mdwe);
            host.hold(AFTER_HOLD);
            host.hold_woken(c_fork);
            host.hold_woken(c_mdwe);
            host.let_go(HOLD_SPACE);
            slow.serve(&mut host, |_, _| ());
            // Let worker_mdwe wake (whichever of c_fork/c_mdwe was woken first is worker_mdwe).
            let woken: Vec<_> = host
                .held()
                .into_iter()
                .filter(|(_, at)| *at >= Host::WOKEN && *at < Host::A_TESTS_OWN)
                .map(|(cpu, _)| cpu)
                .collect();
            for cpu in &woken {
                host.let_go_woken(*cpu);
            }
            slow.serve(&mut host, |_, _| ());
            // Now worker_mdwe has written MARK_VA and reached THIRD, while worker_fork is held
            // at WOKEN (or hasn't entered Space::change yet). Release everything.
            host.let_go_woken(c_fork);
            host.let_go_woken(c_mdwe);
            host.let_go(AFTER_HOLD);
            host.let_go(THIRD);
            slow.serve(&mut host, |_, _| ());
            assert_eq!(
                slow.news.last(),
                Some(&(1, EXITED)),
                "fork copied mark without PR_SET_MDWE: {:?}",
                slow.news
            );
        }

        // Order B: while thread 1 holds Space::change (as fork does after copying pages and
        // before reading OfTheMemory), thread 3 writes MARK_VA = MARK_VAL and then calls
        // PR_SET_MDWE. PR_SET_MDWE must block on Space::change (never reaching THIRD while
        // HOLD_SPACE is held), so a concurrent fork cannot copy PR_SET_MDWE without the word.
        {
            let mut all = Family::new();
            let worker_writer = all.here();
            all.comes_to(SECOND);
            all.0.push(Step::Store(MARK_VA, MARK_VAL));
            all.asks([PRCTL, SET_MDWE, 1], ().into());
            all.comes_to(THIRD);
            all.0.push(Step::Call([EXIT, 0, 0]));

            let begins = all.here();
            all.maps([FREE, PAGE as u32], READ_PROT | WRITE_PROT, 0, true);
            all.0.push(Step::Store(MARK_VA, 0));
            let w3 = NUMBER + 24;
            all.0.push(Step::Call(spawn_thread(w3)));
            all.back(worker_writer, 2);
            all.does([HOLD_CHANGE, 0, 0]);
            all.0.push(Step::Call(futex_wait(w3, 2)));
            all.finds_at(w3.into(), 0);
            all.asks([PRCTL, GET_MDWE, 0], NewCode::Never.into());
            all.ends();

            let mut slow = Slow::new(PAGE);
            for place in [HOLD_SPACE, SECOND, THIRD] {
                host.hold(place);
            }
            launch_linux(&mut host, 2, [0; 3], &program(&all.0, begins.0));
            slow.serve(&mut host, |_, _| ());
            let mut places: Vec<_> = host.held().into_iter().map(|(_, at)| at).collect();
            places.sort();
            let mut want = vec![HOLD_SPACE, SECOND];
            want.sort();
            assert_eq!(places, want, "Order B: initial holds");

            // Let worker_writer write MARK_VA = MARK_VAL and call PR_SET_MDWE while thread 1 holds
            // Space::change. PR_SET_MDWE must sleep on ChangeL rather than completing to THIRD.
            host.let_go(SECOND);
            slow.serve(&mut host, |_, _| ());
            assert_eq!(
                host.held()
                    .into_iter()
                    .map(|(_, at)| at)
                    .collect::<Vec<_>>(),
                vec![HOLD_SPACE],
                "fork copied PR_SET_MDWE without word: PR_SET_MDWE did not wait for Space::change"
            );

            // Release Space::change: worker_writer now finishes PR_SET_MDWE and reaches THIRD.
            host.let_go(HOLD_SPACE);
            slow.serve(&mut host, |_, _| ());
            assert_eq!(
                host.held()
                    .into_iter()
                    .map(|(_, at)| at)
                    .collect::<Vec<_>>(),
                vec![THIRD],
                "Order B: worker_writer should finish PR_SET_MDWE after Space::change"
            );
            host.let_go(THIRD);
            slow.serve(&mut host, |_, _| ());
            assert_eq!(
                slow.news.last(),
                Some(&(2, EXITED)),
                "Order B failed: {:?}",
                slow.news
            );
        }

        stop(host)
    })
}

/// When a signal with a handler arrives right after a fork has copied the memory, the fork must
/// still commit its child rather than discarding the copy and starting over.
#[test]
fn signals_beside_a_fork() {
    const CHILD: u64 = FREE as u64 + 0x800;
    const SENDS: u64 = FREE as u64 + 0x400;
    let mut all = Family::new();
    let handler = all.here();
    all.comes_to(HANDLED);
    all.0.push(Step::Call([RT_SIGRETURN, 0, 0]));
    let grandchild = all.here();
    all.comes_to(CHILD);
    all.ends();
    let sender = all.here();
    all.comes_to(SENDS);
    all.asks([KILL, 1, Signal::SIGUSR1.get().into()], ().into());
    all.ends();
    let begins = all.here();
    all.maps([FREE, PAGE as u32], READ_PROT | WRITE_PROT, 0, true);
    all.catches(Signal::SIGUSR1, handler, 0, 0);
    all.forks(sender, 2);
    all.comes_to(SECOND);
    all.forks(grandchild, 3);
    all.waits_for_a_good_one(3);
    all.waits_for_a_good_one(2);
    all.ends();
    alone("shared::signals_beside_a_fork", || {
        let where_all_are = |host: &Host| {
            let mut held: Vec<_> = host.held().into_iter().map(|(_, at)| at).collect();
            held.sort();
            held
        };
        let (mut host, mut slow) = (linux_with(4), Slow::new(PAGE));
        for place in [SECOND, SENDS, CHILD, HANDLED] {
            host.hold(place);
        }
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        assert_eq!(where_all_are(&host), vec![SECOND, SENDS], "ready to fork");

        // Hold AFTER_COPY so the fork stops between copying the memory and the closure of
        // Space::change.
        host.hold(Host::AFTER_COPY);
        host.let_go(SECOND);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(
            where_all_are(&host),
            vec![SENDS, Host::AFTER_COPY],
            "stopped in fork"
        );

        // Deliver SIGUSR1 while the fork is past the memory copy, then let the fork finish.
        host.let_go(SENDS);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(
            where_all_are(&host),
            vec![Host::AFTER_COPY],
            "signal queued while in fork"
        );
        host.let_go(Host::AFTER_COPY);
        slow.serve(&mut host, |_, _| ());

        // Healthy fork commits the child (stops at CHILD) and delivers SIGUSR1 on the way out
        // (stops at HANDLED). A fork that checks signals after the copy aborts and enters the
        // handler without committing any child.
        let held = where_all_are(&host);
        assert!(
            held.contains(&CHILD),
            "how often the memory was copied for one fork: child not committed before handler ({held:x?})"
        );
        assert!(held.contains(&HANDLED), "handler should run ({held:x?})");

        host.let_go(CHILD);
        host.let_go(HANDLED);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news.last(), Some(&(1, EXITED)), "{:?}", slow.news);
        stop(host)
    })
}

/// A sibling writes a word and then installs a signal action, just after a fork has copied the memory.
/// The child must never see the new signal action without the word written before it.
#[test]
fn action_beside_a_fork() {
    const W: u64 = FREE as u64;
    const OLD: u32 = FREE + 0x100;
    const TORN: u64 = FREE as u64 + 0x800;
    let mut all = Family::new();
    let handler = all.handler_marks(HANDLED, 1);
    let done = all.here();
    all.0.push(Step::Call([EXIT, 0, 0]));
    let fine = all.here();
    all.ends();
    let torn = all.here();
    all.comes_to(TORN);
    all.ends();
    let forker = all.here();
    all.comes_to(FIRST);
    all.0.push(Step::Call([CLONE, SIGCHLD, 0]));
    all.back(done, 0);
    all.0.push(Step::Load(W));
    all.back(fine, 0);
    all.does(action(Signal::SIGUSR1, 0, OLD));
    all.0.push(Step::Load(OLD.into()));
    all.back(torn, 0);
    all.ends();
    let sets = all.here();
    all.comes_to(SECOND);
    all.0.push(Step::Store(W, 1));
    all.catches(Signal::SIGUSR1, handler, 0, 0);
    all.comes_to(THIRD);
    all.0.push(Step::Call([EXIT, 0, 0]));
    let begins = all.here();
    all.maps([FREE, PAGE as u32], READ_PROT | WRITE_PROT, 0, true);
    all.0.push(Step::Store(W, 0));
    let (a, b) = (NUMBER + 16, NUMBER + 24);
    all.0.push(Step::Call(spawn_thread(a)));
    all.back(forker, 2);
    all.0.push(Step::Call(spawn_thread(b)));
    all.back(sets, 3);
    all.0.push(Step::Call(futex_wait(a, 2)));
    all.0.push(Step::Call(futex_wait(b, 3)));
    all.0.push(Step::Call([WAIT4, ANY.into(), 0]));
    all.ends();
    alone("shared::action_beside_a_fork", || {
        let where_all_are = |host: &Host| {
            let mut held: Vec<_> = host.held().into_iter().map(|(_, at)| at).collect();
            held.sort();
            held
        };
        let (mut host, mut slow) = (linux_with(4), Slow::new(PAGE));
        for place in [FIRST, SECOND, THIRD, TORN] {
            host.hold(place)
        }
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        assert_eq!(
            where_all_are(&host),
            vec![FIRST, SECOND],
            "both threads ready"
        );

        host.hold(Host::AFTER_COPY);
        host.let_go(FIRST);
        slow.serve(&mut host, |_, _| ());
        assert!(
            where_all_are(&host).contains(&Host::AFTER_COPY),
            "in its fork"
        );

        host.let_go(SECOND);
        slow.serve(&mut host, |_, _| ());
        assert!(
            where_all_are(&host).contains(&THIRD),
            "it has written, and said so: {:x?}",
            where_all_are(&host)
        );

        host.let_go(Host::AFTER_COPY);
        slow.serve(&mut host, |_, _| ());
        assert!(
            !where_all_are(&host).contains(&TORN),
            "the child has the new action, and not the word before it"
        );

        host.let_go(THIRD);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news.last(), Some(&(1, EXITED)), "{:?}", slow.news);
        stop(host)
    })
}

/// `PR_SET_MDWE` with `PR_MDWE_NO_INHERIT` (3) must be cleared to 0 in a forked child and in a
/// second fork of that child; `PR_SET_MDWE` without `PR_MDWE_NO_INHERIT` (1) is inherited as 1.
#[test]
fn mdwe_no_inherit_is_cleared_on_fork() {
    const GET_MDWE: u64 = 66;
    const NO_INHERIT: u64 = 3;
    const INHERIT: u64 = 1;
    let mut all = Family::new();
    let grandchild = all.here();
    all.asks([PRCTL, GET_MDWE, 0], NewCode::May.into());
    all.ends();
    let child_no_inherit = all.here();
    all.asks([PRCTL, GET_MDWE, 0], NewCode::May.into());
    all.forks(grandchild, 4);
    all.waits_for_a_good_one(4);
    all.ends();
    let case_no_inherit = all.here();
    all.asks([PRCTL, SET_MDWE, NO_INHERIT], ().into());
    all.forks(child_no_inherit, 3);
    all.waits_for_a_good_one(3);
    all.ends();
    let child_inherit = all.here();
    all.asks([PRCTL, GET_MDWE, 0], NewCode::Never.into());
    all.ends();
    let begins = all.here();
    all.forks(case_no_inherit, 2);
    all.waits_for_a_good_one(2);
    all.asks([PRCTL, SET_MDWE, INHERIT], ().into());
    all.forks(child_inherit, 5);
    all.waits_for_a_good_one(5);
    all.ends();
    alone("shared::mdwe_no_inherit_is_cleared_on_fork", || {
        let (mut host, mut slow) = (linux_with(2), Slow::new(PAGE));
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        assert_eq!(
            slow.news.last(),
            Some(&(1, EXITED)),
            "PR_MDWE_NO_INHERIT leaked across fork: {:?}",
            slow.news
        );
        stop(host)
    })
}

/// Runs a sibling writing a word and then setting a memory-tied `prctl` flag while a fork stands
/// right after copying the memory (`Host::AFTER_COPY`). The child must never see the old word with
/// the new value, and the setter must block on `Space::change`.
fn fork_copies_memory_flag_with_memory(
    test_name: &str,
    what: &str,
    set_op: u64,
    set_val: u64,
    get_op: u64,
    old_val: u32,
) {
    const W: u64 = FREE as u64;
    const TORN: u64 = FREE as u64 + 0x800;

    let mut all = Family::new();
    let done = all.here();
    all.0.push(Step::Call([EXIT, 0, 0]));
    let fine = all.here();
    all.ends();
    let torn = all.here();
    all.comes_to(TORN);
    all.ends();
    let forker = all.here();
    all.comes_to(FIRST);
    all.0.push(Step::Call([CLONE, SIGCHLD, 0]));
    all.back(done, 0);
    all.0.push(Step::Load(W));
    all.back(fine, 0);
    all.0.push(Step::Call([PRCTL, get_op, 0]));
    all.back(torn, old_val);
    all.ends();
    let sets = all.here();
    all.comes_to(SECOND);
    all.0.push(Step::Store(W, 1));
    all.asks([PRCTL, set_op, set_val], ().into());
    all.comes_to(THIRD);
    all.0.push(Step::Call([EXIT, 0, 0]));
    let begins = all.here();
    all.maps([FREE, PAGE as u32], READ_PROT | WRITE_PROT, 0, true);
    all.0.push(Step::Store(W, 0));
    let (a, b) = (NUMBER + 16, NUMBER + 24);
    all.0.push(Step::Call(spawn_thread(a)));
    all.back(forker, 2);
    all.0.push(Step::Call(spawn_thread(b)));
    all.back(sets, 3);
    all.0.push(Step::Call(futex_wait(a, 2)));
    all.0.push(Step::Call(futex_wait(b, 3)));
    all.0.push(Step::Call([WAIT4, ANY.into(), 0]));
    all.ends();

    alone(test_name, || {
        let where_all_are = |host: &Host| {
            let mut held: Vec<_> = host.held().into_iter().map(|(_, at)| at).collect();
            held.sort();
            held
        };
        let (mut host, mut slow) = (linux_with(4), Slow::new(PAGE));
        for place in [FIRST, SECOND, THIRD, TORN] {
            host.hold(place);
        }
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        assert_eq!(
            where_all_are(&host),
            vec![FIRST, SECOND],
            "{what}: both threads ready"
        );

        host.hold(Host::AFTER_COPY);
        host.let_go(FIRST);
        slow.serve(&mut host, |_, _| ());
        assert!(
            where_all_are(&host).contains(&Host::AFTER_COPY),
            "{what}: fork stopped after memory copy"
        );

        host.let_go(SECOND);
        slow.serve(&mut host, |_, _| ());
        let setter_ran_ahead = where_all_are(&host).contains(&THIRD);

        host.let_go(Host::AFTER_COPY);
        slow.serve(&mut host, |_, _| ());
        assert!(
            !where_all_are(&host).contains(&TORN),
            "{what}: the child has the old word with the new value"
        );
        assert!(
            !setter_ran_ahead,
            "{what}: setter did not wait for Space::change"
        );

        host.let_go(THIRD);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(
            slow.news.last(),
            Some(&(1, EXITED)),
            "{what}: {:?}",
            slow.news
        );
        stop(host);
    });
}

/// A sibling writes a word and then calls `prctl(PR_SET_DUMPABLE, 0)` while a fork stands right
/// after copying the memory. The child must never see the old word with the new value.
#[test]
fn fork_copies_dumpable_with_memory() {
    const GET_DUMPABLE: u64 = 3;
    const SET_DUMPABLE: u64 = 4;
    fork_copies_memory_flag_with_memory(
        "shared::fork_copies_dumpable_with_memory",
        "PR_SET_DUMPABLE",
        SET_DUMPABLE,
        0,
        GET_DUMPABLE,
        1,
    );
}

/// A sibling writes a word and then calls `prctl(PR_SET_THP_DISABLE, 1)` while a fork stands right
/// after copying the memory. The child must never see the old word with the new value.
#[test]
fn fork_copies_thp_with_memory() {
    const SET_THP_DISABLE: u64 = 41;
    const GET_THP_DISABLE: u64 = 42;
    fork_copies_memory_flag_with_memory(
        "shared::fork_copies_thp_with_memory",
        "PR_SET_THP_DISABLE",
        SET_THP_DISABLE,
        1,
        GET_THP_DISABLE,
        0,
    );
}

/// With `Start::pockets` set to `false` (recorded as `BootRecord::no_pockets`), `Real::pocket_limit`
/// returns `Pages(0)` and touching pages never fills a pocket.
#[test]
fn pockets_disabled_by_boot_record_never_fills_a_pocket() {
    let mut all = Family::new();
    let begins = all.here();
    all.maps([FREE, (16 * PAGE) as u32], READ_PROT | WRITE_PROT, 0, true);
    for i in 0..16u64 {
        all.0
            .push(Step::Store(FREE as u64 + i * PAGE as u64, i + 1));
    }
    all.comes_to(FIRST);
    all.ends();
    alone(
        "shared::pockets_disabled_by_boot_record_never_fills_a_pocket",
        || {
            let setup = carrick_ladder::fake_cpu::Setup {
                cpus: 2,
                ram: RAM,
                drain: |_| unreachable!("this kernel has its own"),
            };
            let mut host = Host::boot_without_pockets(setup, |record, cpu| {
                assert_eq!(record.no_pockets, 1);
                assert!(!record.pockets_enabled());
                run::<FakeCpu>(record, cpu, Linux::add)
            });
            let mut slow = Slow::new(PAGE);
            host.hold(FIRST);
            launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
            slow.serve(&mut host, |_, _| ());
            assert!(
                host.pockets_checked() > 0,
                "hold check did not run: news={:?} held={:?}",
                slow.news,
                host.held()
            );
            host.let_go(FIRST);
            slow.serve(&mut host, |_, _| ());
            assert_eq!(slow.news.last(), Some(&(1, EXITED)), "{:?}", slow.news);
            stop(host);
        },
    );
}
