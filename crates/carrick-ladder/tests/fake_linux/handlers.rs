//! Signal handler delivery and `rt_sigreturn` on the fake CPU: delivery at every return path,
//! frame-setup OOM, termination during frame write, arbitrary stack pointers, single-copy
//! `rt_sigreturn` against concurrent shared-memory mutation, unmasked `SIGKILL` protection,
//! restarted syscall register preservation, and long non-waiting calls keeping their work.
use super::threads::{FOURTH, NUMBER, THIRD};
use super::*;

const SIGUSR1: u64 = 10;
const SIGSEGV: u64 = 11;
const SIGUSR2: u64 = 12;
/// Page-aligned base for two-page alternate stacks (`2 * PAGE = 8192` bytes).
const ALT_AT: u32 = 0x1000_0000;
pub(super) const ALT_LEN: u32 = 2 * PAGE as u32;
/// Nothing is there at first.
const NEW: u32 = 0x1400_0000;
/// Known x86-64 frame offsets inside an 8192-byte alternate stack starting at `ALT_AT`.
/// `fpstate = align_down(8192 - 836, 64) = 7296`, `bottom = 6840`, `ucontext = 6848`.
const UCONTEXT_AT: u64 = ALT_AT as u64 + 6848;
const UCONTEXT_STACK: u64 = UCONTEXT_AT + 16;
const UCONTEXT_RAX: u64 = UCONTEXT_AT + 144;
const UCONTEXT_RSP: u64 = UCONTEXT_AT + 160;
const UCONTEXT_RIP: u64 = UCONTEXT_AT + 168;
const UCONTEXT_MASK: u64 = UCONTEXT_AT + 296;
pub(super) const FPSTATE_AT: u64 = ALT_AT as u64 + 7296;

/// Maps `ALT_LEN` bytes at `ALT_AT` (`SHARED` or `PRIVATE`) and registers it as the alternate stack.
pub(super) fn install_altstack(all: &mut Family, map_flags: u32, size: u64) {
    let len = with_a_fourth(ALT_LEN, map_flags | FIXED | ANONYMOUS);
    let at = UserVa::new(ALT_AT.into()).expect("user address");
    all.asks([MMAP, with_a_third(ALT_AT, 3), len], at.into());
    all.puts(&[ALT_AT.into(), 0, size]);
    all.asks([SIGALTSTACK, TAKES.into(), 0], ().into());
}

/// Signal handlers run on all three return paths back to user mode: after a system call, after an
/// interrupt while executing purely in user space, and after a demand page fault. On entry, vector
/// state (`FakeExtra`) is reset to zero and restored to the pre-signal value on `rt_sigreturn`.
#[test]
fn a_handler_runs_at_every_way_out() {
    const SAVED_EXTRA: u64 = 0x1234;
    const DIRTY_EXTRA: u64 = 0x9999;
    const FAULT_PAGE: u32 = 0x1200_0000;
    const BAD_EXTRA: u64 = 7;
    const NOT_RAN: u64 = 8;

    fn add_checked_handler(all: &mut Family, bad_extra: Begin) -> Begin {
        let handler = all.here();
        all.0.push(Step::Kept);
        let back = all.here().0 - bad_extra.0;
        all.0.push(Step::Until { back, n: 0 });
        all.0.push(Step::Keep(DIRTY_EXTRA));
        all.0.push(Step::Store(HANDLED, 1));
        all.0.push(Step::Call([RT_SIGRETURN, 0, 0]));
        handler
    }

    fn check_end(name: &str, news: Option<&(u32, News)>, job: u32) {
        let bad_extra = News::Ended(End {
            how: How::Exited,
            code: BAD_EXTRA as u32,
        });
        let not_ran = News::Ended(End {
            how: How::Exited,
            code: NOT_RAN as u32,
        });
        assert_ne!(
            news,
            Some(&(job, bad_extra)),
            "{name}: handler extra was not reset"
        );
        assert_ne!(news, Some(&(job, not_ran)), "{name}: handler ran 0 times");
        assert_eq!(news, Some(&(job, EXITED)), "{name}: how the program ended");
    }

    alone("handlers::a_handler_runs_at_every_way_out", || {
        let (mut host, mut slow) = (linux(), Slow::new(PAGE));

        // 1. After a system call (runs first so planted mistakes fail immediately without looping).
        {
            let mut all = Family::new();
            let bad_extra = all.here();
            all.0.push(Step::Call([EXIT_GROUP, BAD_EXTRA, 0]));
            let not_ran = all.here();
            all.0.push(Step::Call([EXIT_GROUP, NOT_RAN, 0]));
            let handler = add_checked_handler(&mut all, bad_extra);
            let begins = all.here();
            all.0.push(Step::Store(HANDLED, 0));
            all.catches(Signal::SIGUSR1, handler, 0, 0);
            all.0.push(Step::Keep(SAVED_EXTRA));
            all.asks([KILL, 1, SIGUSR1], ().into());
            all.0.push(Step::Load(HANDLED));
            let back = all.here().0 - not_ran.0;
            all.0.push(Step::Until { back, n: 1 });
            all.0.push(Step::Kept);
            all.back(WRONG, SAVED_EXTRA as u32);
            all.ends();

            launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
            slow.serve(&mut host, |_, _| ());
            check_end("syscall", slow.news.last(), 1);
        }

        // 2. After an interrupt while computing in a pure user-space loop (no syscalls).
        {
            let mut all = Family::new();
            let bad_extra = all.here();
            all.0.push(Step::Call([EXIT_GROUP, BAD_EXTRA, 0]));
            let handler = add_checked_handler(&mut all, bad_extra);
            let child = all.here();
            all.0.push(Step::Keep(SAVED_EXTRA));
            all.comes_to(FIRST);
            // Spin purely in user mode until the interrupt delivers the handler.
            all.0.push(Step::Load(HANDLED));
            all.0.push(Step::Until { back: 1, n: 1 });
            all.0.push(Step::Kept);
            all.back(WRONG, SAVED_EXTRA as u32);
            all.ends();
            let begins = all.here();
            all.0.push(Step::Store(HANDLED, 0));
            all.catches(Signal::SIGUSR1, handler, 0, 0);
            all.forks(child, 2);
            all.comes_to(SECOND);
            all.asks([KILL, 2, SIGUSR1], ().into());
            all.waits_for_a_good_one(2);
            all.ends();

            host.hold(FIRST);
            host.hold(SECOND);
            launch_linux(&mut host, 2, [0; 3], &program(&all.0, begins.0));
            slow.serve(&mut host, |_, _| ());
            host.let_go(FIRST);
            host.let_go(SECOND);
            slow.serve(&mut host, |_, _| ());
            check_end("interrupt", slow.news.last(), 2);
        }

        // 3. After a demand page fault: signal arrives while the faulting store is held before
        //    translation, so the page fault resolves and delivers the handler before retrying.
        {
            let mut all = Family::new();
            let bad_extra = all.here();
            all.0.push(Step::Call([EXIT_GROUP, BAD_EXTRA, 0]));
            let not_ran = all.here();
            all.0.push(Step::Call([EXIT_GROUP, NOT_RAN, 0]));
            let handler = add_checked_handler(&mut all, bad_extra);
            let child = all.here();
            all.maps([FAULT_PAGE, PAGE as u32], 3, 0, true);
            all.0.push(Step::Keep(SAVED_EXTRA));
            all.0.push(Step::Store(FAULT_PAGE.into(), 42));
            all.finds_at(FAULT_PAGE.into(), 42);
            all.0.push(Step::Load(HANDLED));
            let back = all.here().0 - not_ran.0;
            all.0.push(Step::Until { back, n: 1 });
            all.0.push(Step::Kept);
            all.back(WRONG, SAVED_EXTRA as u32);
            all.ends();
            let begins = all.here();
            all.0.push(Step::Store(HANDLED, 0));
            all.catches(Signal::SIGUSR1, handler, 0, 0);
            all.forks(child, 2);
            all.comes_to(SECOND);
            all.asks([KILL, 2, SIGUSR1], ().into());
            all.waits_for_a_good_one(2);
            all.ends();

            host.hold(FAULT_PAGE.into());
            host.hold(SECOND);
            launch_linux(&mut host, 3, [0; 3], &program(&all.0, begins.0));
            slow.serve(&mut host, |_, _| ());
            let held = |host: &Host| {
                let mut at: Vec<_> = host.held().into_iter().map(|(_, at)| at).collect();
                at.sort();
                at
            };
            assert_eq!(held(&host), [SECOND, FAULT_PAGE.into()]);
            host.let_go(SECOND);
            slow.serve(&mut host, |_, _| ());
            assert_eq!(held(&host), [u64::from(FAULT_PAGE)]);
            host.let_go(FAULT_PAGE.into());
            slow.serve(&mut host, |_, _| ());
            check_end("page fault", slow.news.last(), 3);
        }
        stop(host);
    })
}

/// If there is no memory for a signal's frame, the largest process ends. Here that's the one that wants the frame, and it leaks
/// no kernel memory: tested both for lazy frame-buffer allocation and for faulting a new stack page.
#[test]
fn a_frame_runs_out_of_memory_anywhere() {
    /// The heap's piece that holds a frame on this CPU.
    const A_FRAMES_ROOM: u64 = 2_048;
    fn run_oom_case(host: &mut Host, slow: &mut Slow, job_base: u32, prog: &LinuxLaunch) {
        let thief_job = job_base + 1;
        for at in [FIRST, SECOND, HERE, THERE] {
            host.hold(at);
        }
        launch_linux(host, job_base, [0, 1, 0], prog);
        slow.serve(host, |_, _| ());
        only_one_is_at(host, FIRST);

        // If the heap had a spare piece for the room of a frame, nobody would have to ask for memory. So none stays.
        let thief = [
            Step::Load(HERE),
            Step::Call([TAKE, 0, A_FRAMES_ROOM]),
            Step::Load(THERE),
            Step::Call([GIVE, 0, 0]),
        ];
        launch(host, thief_job, [0; 3], &code(&thief));
        slow.serve(host, |_, _| ());
        host.let_go(FIRST);
        slow.serve(host, |_, _| ());
        let places = |host: &Host| {
            let mut places: Vec<_> = host.held().into_iter().map(|(_, at)| at).collect();
            places.sort();
            places
        };
        let mut want = [HERE, SECOND];
        want.sort();
        assert_eq!(places(host), want, "both are there");
        host.let_go(HERE);
        slow.serve(host, |_, _| ());
        let mut want = [THERE, SECOND];
        want.sort();
        assert_eq!(places(host), want, "all memory is gone");

        host.let_go(SECOND);
        slow.serve(host, |_, _| ());
        assert!(
            slow.news.contains(&(job_base, EXITED)),
            "a child without memory for a frame is killed: {:?}",
            slow.news
        );
        host.let_go(THERE);
        slow.serve(host, |_, _| ());
        assert!(slow.news.contains(&(thief_job, EXITED)));
    }

    alone("handlers::a_frame_runs_out_of_memory_anywhere", || {
        let (mut host, mut slow) = (with_a_thief(2), Slow::new(PAGE));

        // Case 1: OOM on first lazy allocation of the thread's frame buffer.
        {
            let mut all = Family::new();
            let handler = all.handler_marks(HANDLED, 1);
            let child = all.here();
            all.has_the_most();
            all.catches(Signal::SIGUSR1, handler, 0, 0);
            all.comes_to(FIRST);
            all.comes_to(SECOND);
            all.0.push(Step::Call([KILL, 2, SIGUSR1]));
            all.0.push(Step::Call([EXIT_GROUP, 3, 0]));
            let begins = all.here();
            all.forks(child, 2);
            all.waits_for_one_that(2, SIGKILL);
            all.ends();
            run_oom_case(&mut host, &mut slow, 1, &program(&all.0, begins.0));
        }

        // Case 2: frame buffer already allocated; OOM occurs faulting an untouched altstack page.
        {
            let mut all = Family::new();
            let handler = all.handler_marks(HANDLED, 1);
            let child = all.here();
            all.has_the_most();
            all.0.push(Step::Store(HANDLED, 0));
            all.catches(Signal::SIGUSR1, handler, 0, 0);
            all.asks([KILL, 2, SIGUSR1], ().into());
            all.finds_at(HANDLED, 1);
            install_altstack(&mut all, PRIVATE, ALT_LEN.into());
            all.catches(Signal::SIGUSR1, handler, SA_ONSTACK, 0);
            all.comes_to(FIRST);
            all.comes_to(SECOND);
            all.0.push(Step::Call([KILL, 2, SIGUSR1]));
            all.0.push(Step::Call([EXIT_GROUP, 3, 0]));
            let begins = all.here();
            all.forks(child, 2);
            all.waits_for_one_that(2, SIGKILL);
            all.ends();
            run_oom_case(&mut host, &mut slow, 3, &program(&all.0, begins.0));
        }

        stop(host);
    })
}

/// `SIGKILL` arrives while a signal frame is halfway written across a two-page alternate stack.
/// The process ends cleanly with `SIGKILL`, the handler never runs, and no memory leaks.
#[test]
fn a_kill_while_a_frame_is_written() {
    // Altstack size `PAGE + 1024 = 5120`: frame spans page 0 (`ALT_AT + 3768`) into page 1 (`ALT_AT + 4096`).
    const CROSS_SIZE: u64 = PAGE as u64 + 1024;
    const SECOND_PAGE: u64 = ALT_AT as u64 + PAGE as u64;

    let mut all = Family::new();
    let handler = all.here();
    all.0.push(Step::Store(HANDLED, 1));
    all.0.push(Step::Call([EXIT_GROUP, 9, 0]));
    let child = all.here();
    install_altstack(&mut all, PRIVATE, CROSS_SIZE);
    all.catches(Signal::SIGUSR1, handler, SA_ONSTACK, 0);
    all.0.push(Step::Call([KILL, 2, SIGUSR1]));
    all.0.push(Step::Call([EXIT_GROUP, 3, 0]));
    let begins = all.here();
    all.0.push(Step::Store(HANDLED, 0));
    all.forks(child, 2);
    all.comes_to(SECOND);
    all.asks([KILL, 2, SIGKILL], ().into());
    all.waits_for_one_that(2, SIGKILL);
    all.finds_at(HANDLED, 0);
    all.ends();

    alone("handlers::a_kill_while_a_frame_is_written", || {
        let (mut host, mut slow) = (linux(), Slow::new(PAGE));
        host.hold(SECOND_PAGE);
        host.hold(SECOND);
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        let held = |host: &Host| {
            let mut at: Vec<_> = host.held().into_iter().map(|(_, at)| at).collect();
            at.sort();
            at
        };
        assert_eq!(
            held(&host),
            [SECOND, SECOND_PAGE],
            "child stopped mid-frame write on second page"
        );
        host.let_go(SECOND);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(held(&host), [SECOND_PAGE], "parent sent SIGKILL");
        host.let_go(SECOND_PAGE);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news.last(), Some(&(1, EXITED)), "how the parent ended");
        stop(host);
    })
}

/// Arbitrary boundary and pseudo-random stack pointers never panic or stall the kernel when a
/// signal handler is delivered; unusable stack pointers terminate the child cleanly with `SIGSEGV`.
#[test]
fn the_stack_pointer_is_any_number() {
    let mut dice = Dice(0x4825);
    let mut stack_pointers = vec![
        (1u64, SIGSEGV),
        (7, SIGSEGV),
        (8, SIGSEGV),
        (15, SIGSEGV),
        (16, SIGSEGV),
        (128, SIGSEGV),
        (129, SIGSEGV),
        (256, SIGSEGV),
        (4095, SIGSEGV),
        (4096, SIGSEGV),
        (AT, SIGSEGV),
        (AT + 128, SIGSEGV),
        (UserVa::END - 1, 0),
        (UserVa::END, 0),
        (UserVa::END + PAGE as u64, SIGSEGV),
        (1 << 62, SIGSEGV),
        (0xffff_8000_0000_0000, SIGSEGV),
        (u64::MAX, SIGSEGV),
    ];
    while stack_pointers.len() < 50 {
        let lo = dice.below(u32::MAX as usize) as u64;
        let hi = dice.below(u32::MAX as usize) as u64;
        let sp = (hi << 32) | lo;
        // Skip 0 (keeps parent stack) and existing writable mappings so every random child faults cleanly.
        let in_own = (OWN..OWN + PAGE as u64 + 2048).contains(&sp);
        let in_far = (FAR..FAR + MOST as u64 + PAGE as u64 + 2048).contains(&sp);
        let near_stack = sp > UserVa::END.saturating_sub(1 << 24) && sp <= UserVa::END + 2048;
        if sp != 0 && !in_own && !in_far && !near_stack {
            stack_pointers.push((sp, SIGSEGV));
        }
    }

    alone("handlers::the_stack_pointer_is_any_number", || {
        const SIGUSR2: u64 = 12;
        let mut one = OneByOne::new();
        for (sp, want_status) in stack_pointers {
            let mut all = Family::new();
            // Handler 1 runs on the altstack and sets `ucontext.rsp` to the full 64-bit test `sp`.
            let set_sp = all.here();
            all.0.push(Step::Store(UCONTEXT_RSP, sp));
            all.0.push(Step::Call([RT_SIGRETURN, 0, 0]));
            // Handler 2 runs on the program's (arbitrary) main stack.
            let check_sp = all.handler_marks(HANDLED, 1);
            let child = all.here();
            install_altstack(&mut all, PRIVATE, ALT_LEN.into());
            all.catches(Signal::SIGUSR1, set_sp, SA_ONSTACK, 0);
            all.catches(Signal::SIGUSR2, check_sp, 0, 0);
            all.asks([KILL, 2, SIGUSR1], ().into());
            all.0.push(Step::Call([KILL, 2, SIGUSR2]));
            if want_status == 0 {
                all.finds_at(HANDLED, 1);
                all.ends();
            } else {
                all.0.push(Step::Call([EXIT_GROUP, 3, 0]));
            }
            let begins = all.here();
            all.0.push(Step::Store(HANDLED, 0));
            all.forks(child, 2);
            all.waits_for_one_that(2, want_status);
            all.ends();
            assert_eq!(
                one.gaps_of(&all, begins),
                Gaps::NONE,
                "stack pointer {sp:#x} ended cleanly"
            );
        }
        stop(one.host);
    })
}

/// Another process sharing the signal stack mutates `ucontext.rip` after `rt_sigreturn` has copied
/// and validated `ucontext` (while `rt_sigreturn` is paused before reading `fpstate`). Because
/// `rt_sigreturn` reads each region once and applies only its validated copy, the mutation is
/// never observed. Catches `TheFrameIsReadTwice`.
#[test]
fn a_shared_frame_changes_while_it_is_read() {
    const MUTATED_EXIT: u64 = 9;
    let mut all = Family::new();
    let bad_pc = all.here();
    all.0.push(Step::Call([EXIT_GROUP, MUTATED_EXIT, 0]));
    let handler = all.here();
    all.0.push(Step::Call([RT_SIGRETURN, 0, 0]));
    let child = all.here();
    all.comes_to(FIRST);
    all.0
        .push(Step::Store(UCONTEXT_RIP, AT + bad_pc.0 * Step::LEN));
    all.comes_to(SECOND);
    all.ends();
    let begins = all.here();
    install_altstack(&mut all, SHARED, ALT_LEN.into());
    all.catches(Signal::SIGUSR1, handler, SA_ONSTACK, 0);
    all.forks(child, 2);
    all.asks([KILL, 1, SIGUSR1], ().into());
    all.waits_for_a_good_one(2);
    all.ends();

    alone("handlers::a_shared_frame_changes_while_it_is_read", || {
        let (mut host, mut slow) = (linux(), Slow::new(PAGE));
        host.hold(FIRST);
        host.hold(SECOND);
        host.hold(FPSTATE_AT);
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        let held = |host: &Host| {
            let mut at: Vec<_> = host.held().into_iter().map(|(_, at)| at).collect();
            at.sort();
            at
        };
        assert_eq!(
            held(&host),
            [FIRST, FPSTATE_AT],
            "parent validated ucontext and paused at fpstate"
        );
        // Let the child overwrite `ucontext.rip` in the shared page before parent resumes.
        host.let_go(FIRST);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(
            held(&host),
            [SECOND, FPSTATE_AT],
            "child mutated ucontext.rip in shared memory"
        );
        host.let_go(FPSTATE_AT);
        host.let_go(SECOND);
        slow.serve(&mut host, |_, _| ());
        let bad = News::Ended(End {
            how: How::Exited,
            code: MUTATED_EXIT as u32,
        });
        assert_ne!(
            slow.news.last(),
            Some(&(1, bad)),
            "second read observed mutated ucontext.rip"
        );
        assert_eq!(slow.news.last(), Some(&(1, EXITED)), "how the parent ended");
        stop(host);
    })
}

/// A handler writes all 1 bits into `ucontext.mask` (including `SIGKILL` and `SIGSTOP`) before
/// calling `rt_sigreturn`. `SIGKILL` remains unblocked afterward and still terminates the child.
/// Catches `KillCanBeHeldBack`.
#[test]
fn a_handler_cannot_block_sigkill_on_return() {
    let mut all = Family::new();
    let bad = all.here();
    all.0.push(Step::Call([EXIT_GROUP, 9, 0]));
    let handler = all.here();
    all.0.push(Step::Store(UCONTEXT_MASK, u64::MAX));
    all.0.push(Step::Call([RT_SIGRETURN, 0, 0]));
    let child = all.here();
    install_altstack(&mut all, PRIVATE, ALT_LEN.into());
    all.catches(Signal::SIGUSR1, handler, SA_ONSTACK, 0);
    all.asks([KILL, 2, SIGUSR1], ().into());
    all.0.push(Step::Call([KILL, 2, SIGKILL]));
    all.0.push(Step::Call([EXIT_GROUP, 9, 0]));
    let begins = all.here();
    all.forks(child, 2);
    all.0.push(Step::Store(OWN, u64::MAX << 32));
    all.0.push(Step::Call([WAIT4, 2, OWN]));
    all.back(WRONG, 2);
    all.0.push(Step::Load(OWN));
    let back = all.here().0 - bad.0;
    all.0.push(Step::Until {
        back,
        n: u64::MAX << 32 | SIGKILL,
    });
    all.ends();

    alone("handlers::a_handler_cannot_block_sigkill_on_return", || {
        let (mut host, mut slow) = (linux(), Slow::new(PAGE));
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        assert_eq!(
            slow.news.last(),
            Some(&(1, EXITED)),
            "SIGKILL was held back after rt_sigreturn"
        );
        stop(host);
    })
}

/// The program does this, and ends well.
fn ends_well(name: &'static str, all: &Family, begins: Begin) {
    alone(name, || {
        let (mut host, mut slow) = (linux(), Slow::new(PAGE));
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        let end = slow.news.last();
        assert_eq!(end, Some(&(1, EXITED)), "{name}: how the program ended");
        stop(host);
    })
}
const SS_AUTODISARM: u64 = 1 << 31;
const SS_DISABLE: u64 = 2;
impl Family {
    /// What `sigaltstack` says: where the other stack is, and with which flags.
    fn has_the_other_stack(&mut self, at: u32, flags: u64) {
        self.asks([SIGALTSTACK, 0, GIVES.into()], ().into());
        self.finds_at(GIVES.into(), at.into());
        self.finds_at(u64::from(GIVES) + 8, flags);
    }
}

/// With `SS_AUTODISARM` there is no other stack while a handler runs on it, or a second handler would write over its frame. The way back
/// from the handler sets it again: sigaltstack(2). `sigaltstack-handler` has it from real Linux.
#[test]
fn the_other_stack_is_put_aside_and_comes_back() {
    let mut all = Family::new();
    let handler = all.here();
    all.has_the_other_stack(0, SS_DISABLE);
    all.0.push(Step::Store(HANDLED, 1));
    all.0.push(Step::Call([RT_SIGRETURN, 0, 0]));
    let begins = all.here();
    all.0.push(Step::Store(HANDLED, 0));
    install_altstack(&mut all, PRIVATE, ALT_LEN.into());
    all.puts(&[ALT_AT.into(), SS_AUTODISARM, ALT_LEN.into()]);
    all.asks([SIGALTSTACK, TAKES.into(), 0], ().into());
    all.catches(Signal::SIGUSR1, handler, SA_ONSTACK, 0);
    all.asks([KILL, 1, SIGUSR1], ().into());
    all.finds_at(HANDLED, 1);
    all.has_the_other_stack(ALT_AT, SS_AUTODISARM);
    all.ends();
    ends_well(
        "handlers::the_other_stack_is_put_aside_and_comes_back",
        &all,
        begins,
    )
}

/// A handler on the other stack writes a third one into its frame's `uc_stack`. x86-64 looks where the handler was when it came back, and
/// nobody changes the stack that a thread is on. `other_stack` has asked real Linux.
#[test]
fn a_handler_on_the_other_stack_cant_change_it() {
    let mut all = Family::new();
    let handler = all.here();
    all.finds_at(UCONTEXT_STACK, ALT_AT.into());
    let third = u64::from(ALT_AT) + PAGE as u64;
    all.0.push(Step::Store(UCONTEXT_STACK, third));
    all.0.push(Step::Store(HANDLED, 1));
    all.0.push(Step::Call([RT_SIGRETURN, 0, 0]));
    let begins = all.here();
    all.0.push(Step::Store(HANDLED, 0));
    install_altstack(&mut all, PRIVATE, ALT_LEN.into());
    all.catches(Signal::SIGUSR1, handler, SA_ONSTACK, 0);
    all.asks([KILL, 1, SIGUSR1], ().into());
    all.finds_at(HANDLED, 1);
    all.has_the_other_stack(ALT_AT, 0);
    all.ends();
    ends_well(
        "handlers::a_handler_on_the_other_stack_cant_change_it",
        &all,
        begins,
    )
}

/// Two handlers run on the other stack, one over the other. To the second one `sigaltstack` says that it's there. The frames of both have
/// only what the program has set. `other_stack` has asked real Linux.
#[test]
fn a_frame_says_how_the_other_stack_was_set() {
    const SS_ONSTACK: u64 = 1;
    /// The first handler begins with its stack pointer at `UCONTEXT_AT`. Below that are the red zone and the second frame:
    /// `fpstate = align_down(6848 - 128 - 836, 64) = 5824`, `bottom = 5368`, `ucontext = 5376`.
    const SECOND_STACK: u64 = ALT_AT as u64 + 5376 + 16;
    let mut all = Family::new();
    let second = all.here();
    all.has_the_other_stack(ALT_AT, SS_ONSTACK);
    all.finds_at(SECOND_STACK, ALT_AT.into());
    all.finds_at(SECOND_STACK + 8, 0);
    all.0.push(Step::Store(HANDLED, 2));
    all.0.push(Step::Call([RT_SIGRETURN, 0, 0]));
    let first = all.here();
    all.finds_at(UCONTEXT_STACK, ALT_AT.into());
    all.finds_at(UCONTEXT_STACK + 8, 0);
    all.asks([KILL, 1, SIGUSR2], ().into());
    all.0.push(Step::Call([RT_SIGRETURN, 0, 0]));
    let begins = all.here();
    all.0.push(Step::Store(HANDLED, 0));
    install_altstack(&mut all, PRIVATE, ALT_LEN.into());
    all.catches(Signal::SIGUSR1, first, SA_ONSTACK, 0);
    all.catches(Signal::SIGUSR2, second, SA_ONSTACK, 0);
    all.asks([KILL, 1, SIGUSR1], ().into());
    all.finds_at(HANDLED, 2);
    all.ends();
    ends_well(
        "handlers::a_frame_says_how_the_other_stack_was_set",
        &all,
        begins,
    )
}

/// A handler's `sa_mask` holds back a signal that comes while it runs. The way back lets that one through, and its handler runs at once,
/// before the program has made another call: sigaction(2).
#[test]
fn a_signal_that_a_handler_holds_back_comes_after_it() {
    let mut all = Family::new();
    let second = all.here();
    all.finds_at(HANDLED, 1);
    all.0.push(Step::Store(HANDLED, 2));
    all.0.push(Step::Call([RT_SIGRETURN, 0, 0]));
    let first = all.here();
    all.asks([KILL, 1, SIGUSR2], ().into());
    all.finds_at(HANDLED, 0);
    all.0.push(Step::Store(HANDLED, 1));
    all.0.push(Step::Call([RT_SIGRETURN, 0, 0]));
    let begins = all.here();
    all.0.push(Step::Store(HANDLED, 0));
    all.catches(Signal::SIGUSR2, second, 0, 0);
    all.catches(Signal::SIGUSR1, first, 0, 1 << (SIGUSR2 - 1));
    all.asks([KILL, 1, SIGUSR1], ().into());
    all.finds_at(HANDLED, 2);
    all.ends();
    ends_well(
        "handlers::a_signal_that_a_handler_holds_back_comes_after_it",
        &all,
        begins,
    )
}

/// When a signal interrupts a sleeping system call that is to be made again, the syscall number
/// register (`rax`) is preserved in the signal frame before backing up over the syscall instruction.
/// Catches `ACallIsMadeAgainAfterItsAnswer`.
#[test]
fn a_restarted_call_keeps_its_register() {
    let mut all = Family::new();
    let bad_rax = all.here();
    all.0.push(Step::Call([EXIT_GROUP, 9, 0]));
    let handler = all.here();
    all.0.push(Step::Load(UCONTEXT_RAX));
    let back = all.here().0 - bad_rax.0;
    all.0.push(Step::Until { back, n: WAIT4 });
    all.0.push(Step::Store(HANDLED, 1));
    all.0.push(Step::Call([RT_SIGRETURN, 0, 0]));
    let grandchild = all.here();
    all.moves(READ, [3, 1], FAR, bytes(1));
    all.ends();
    let child = all.here();
    install_altstack(&mut all, PRIVATE, ALT_LEN.into());
    all.catches(Signal::SIGUSR1, handler, SA_ONSTACK | SA_RESTART, 0);
    all.forks(grandchild, 3);
    all.waits_for_a_good_one(3);
    all.finds_at(HANDLED, 1);
    all.ends();
    let begins = all.here();
    all.0.push(Step::Store(HANDLED, 0));
    all.pipes(OWN, 0, [3, 4]);
    all.forks(child, 2);
    all.comes_to(FIRST);
    all.does([KILL, 2, SIGUSR1]);
    all.comes_to(SECOND);
    all.moves(WRITE, [4, 1], FAR, bytes(1));
    all.waits_for_a_good_one(2);
    all.ends();

    alone("handlers::a_restarted_call_keeps_its_register", || {
        let mut one = OneByOne::new();
        let (end, gaps) = one.goes_through(&all, begins, &[FIRST, SECOND]);
        assert_eq!(end, EXITED, "restarted rax was overwritten before again()");
        assert_eq!(gaps, Gaps::NONE);
        stop(one.host);
    })
}

/// A long non-waiting call (`getrandom`) breathes while a caught signal arrives. It finishes its
/// whole copy and answers the full byte count, leaving the caught signal for the way out.
/// Catches `ABreathTakesAHandlersSignal`.
#[test]
fn a_long_call_keeps_a_handlers_signal() {
    const LONG: u64 = 16 * PAGE as u64;
    const WITHIN: u64 = FAR + PAGE as u64;
    const LAST: u64 = FAR + LONG - 1;
    let mut all = Family::new();
    let bad_answer = all.here();
    all.0.push(Step::Call([EXIT_GROUP, 9, 0]));
    let handler = all.handler_marks(HANDLED, 1);
    let child = all.here();
    all.0.push(Step::Store(HANDLED, 0));
    all.catches(Signal::SIGUSR1, handler, 0, 0);
    all.0.push(Step::Call([GETRANDOM, FAR, LONG]));
    let back = all.here().0 - bad_answer.0;
    all.0.push(Step::Until { back, n: LONG });
    all.finds_at(HANDLED, 1);
    all.ends();
    let begins = all.here();
    all.forks(child, 2);
    all.comes_to(SECOND);
    all.asks([KILL, 2, SIGUSR1], ().into());
    all.waits_for_a_good_one(2);
    all.ends();

    alone("handlers::a_long_call_keeps_a_handlers_signal", || {
        let (mut host, mut slow) = (linux(), Slow::new(PAGE));
        for at in [WITHIN, SECOND, LAST] {
            host.hold(at);
        }
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        // Child is paused at WITHIN inside getrandom; let parent send SIGUSR1.
        host.let_go(SECOND);
        slow.serve(&mut host, |_, _| ());
        // Let child continue past WITHIN; it must reach LAST rather than returning EINTR.
        host.let_go(WITHIN);
        slow.serve(&mut host, |_, _| ());
        let held: Vec<_> = host.held().into_iter().map(|(_, at)| at).collect();
        assert_eq!(
            held,
            [LAST],
            "answer of getrandom was cut short before finishing"
        );
        host.let_go(LAST);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(
            slow.news.last(),
            Some(&(1, EXITED)),
            "answer of getrandom was cut short by a handler"
        );
        stop(host);
    })
}

/// Regardless of whether the host CPU advertises only AVX or also AVX-512, carrick's guest CPU
/// model reports the exact same `CPUID(0xD, 0)` `XSAVE` size (`832` bytes), and both the signal
/// frame size and `AT_MINSIGSTKSZ` derive from that guest CPUID leaf rather than the host.
#[test]
fn x86_cpuid_xsave_size_matches_frame_and_minsigstksz() {
    use carrick_cpu_model::{CpuModel, Regs};
    use carrick_linux_abi::{
        Cpu as _,
        frame::x86_64::{XSaveSize, frame_len_for_xsave, min_sigstack_for_xsave},
    };
    use std::num::NonZeroU32;

    let synthetic_host = |host_xcr0: u32, host_xsave_size: u32| {
        move |function: u32, index: u32| -> Option<Regs> {
            match (function, index) {
                (1, 0) => Some(Regs {
                    eax: 0,
                    ebx: 0,
                    ecx: u32::MAX,
                    edx: u32::MAX,
                }),
                (7, 0) => Some(Regs {
                    eax: 0,
                    ebx: u32::MAX,
                    ecx: u32::MAX,
                    edx: 0,
                }),
                (0xd, 0) => Some(Regs {
                    eax: host_xcr0,
                    ebx: host_xsave_size,
                    ecx: host_xsave_size,
                    edx: 0,
                }),
                (0xd, 2) => Some(Regs {
                    eax: 256,
                    ebx: 576,
                    ecx: 0,
                    edx: 0,
                }),
                (0x8000_0001, 0) => Some(Regs {
                    eax: 0,
                    ebx: 0,
                    ecx: u32::MAX,
                    edx: u32::MAX,
                }),
                (0x8000_0007, 0) => Some(Regs {
                    eax: 0,
                    ebx: 0,
                    ecx: 0,
                    edx: 1 << 8,
                }),
                (0x8000_0008, 0) => Some(Regs {
                    eax: (48 << 8) | 48,
                    ebx: 0,
                    ecx: 0,
                    edx: 0,
                }),
                _ => None,
            }
        }
    };

    let tsc = NonZeroU32::new(2_400_000).expect("nonzero");
    let avx_host = CpuModel::new(synthetic_host(0x7, 832), tsc).expect("AVX host");
    let avx512_amd_host = CpuModel::new(synthetic_host(0xe7, 2432), tsc).expect("AVX-512 AMD host");
    let avx512_intel_host =
        CpuModel::new(synthetic_host(0xe7, 2688), tsc).expect("AVX-512 Intel host");

    for (name, model) in [
        ("AVX host", avx_host),
        ("AVX-512 AMD host", avx512_amd_host),
        ("AVX-512 Intel host", avx512_intel_host),
    ] {
        let leaf = model
            .leaves(0)
            .into_iter()
            .find(|l| l.function == 0xd && l.index == Some(0))
            .expect("CPUID leaf 0xD subleaf 0");
        assert_eq!(leaf.regs.ebx, leaf.regs.ecx, "{name}: active == max XSAVE");
        let xsave = XSaveSize::from_cpuid(leaf.regs.ebx).expect("valid XSAVE size");
        assert_eq!(xsave, XSaveSize::AVX, "{name}: guest CPUID pins AVX XSAVE");
        assert_eq!(
            frame_len_for_xsave(xsave),
            X86_64::FRAME_ROOM,
            "{name}: frame size follows guest CPUID leaf 0xD"
        );
        assert_eq!(
            min_sigstack_for_xsave(xsave),
            X86_64::LONGEST_FRAME,
            "{name}: AT_MINSIGSTKSZ follows guest CPUID leaf 0xD"
        );
    }
}

/// The other stack of [`install_altstack`] ends so soon behind its first page that a frame is in both.
const IN_BOTH_PAGES: u64 = PAGE as u64 + 1024;
/// Here a test can hold whoever has written a frame's first part and not its second.
const IN_THE_FRAME: u64 = ALT_AT as u64 + PAGE as u64;

/// There is one CPU, and `mmap` over ten blocks takes so long that it gives way when its slice is over. Another thread wants to change the memory too
/// then, and has to wait, and a child sends a signal. The answer is still the whole new mapping, and then the handler starts on a stack that nobody has
/// touched. Go does all of this at once, and in the old carrick it died now and then (#5204, #3694).
#[test]
fn a_signal_in_the_middle_of_an_mmap() {
    const LEN: u32 = 10 * BLOCK;
    const LAST: u32 = MANY_PAGES + LEN - BLOCK;
    const SLICE: Ticks = Ticks(3 * FakeCpu::HZ / 1000);
    let mut all = Family::new();
    let handler = all.handler_marks(HANDLED, 1);
    let second = all.here();
    all.comes_to(SECOND);
    all.maps([NEW, 2 * PAGE as u32], READ_AND_WRITE, 0, true);
    all.0.push(Step::Store(NEW.into(), 1));
    all.allows([NEW, PAGE as u32], 0, true);
    all.leaves();
    let child = all.here();
    all.comes_to(THIRD);
    all.asks([KILL, 1, SIGUSR1], ().into());
    all.ends();
    let begins = all.here();
    all.0.push(Step::Store(HANDLED, 0));
    install_altstack(&mut all, PRIVATE, IN_BOTH_PAGES);
    all.catches(Signal::SIGUSR1, handler, SA_ONSTACK, 0);
    Much::Pages.comes(&mut all);
    alone_with_its_cpu(&mut all);
    all.forks(child, 2);
    all.adds(second, 3, NUMBER);
    all.comes_to(FOURTH);
    all.maps([MANY_PAGES, LEN], READ_AND_WRITE, 0, true);
    all.finds_at(HANDLED, 1);
    for at in [MANY_PAGES, LAST] {
        all.finds_at(at.into(), 0)
    }
    all.waits_for_a_good_one(2);
    all.ends();
    alone("handlers::a_signal_in_the_middle_of_an_mmap", || {
        let mut one = OneByOne::on(linux_then(1));
        // The slice is over just before the `mmap`, so that gives the CPU away where it first looks.
        let places = [
            (FIRST, Ticks(0)),
            (FOURTH, SLICE),
            (THIRD, Ticks(0)),
            (SECOND, Ticks(0)),
            (IN_THE_FRAME, Ticks(0)),
        ];
        let (end, gaps) = one.goes_through_in_time(&all, begins, &places);
        assert_eq!(end, EXITED, "a handler begins right after a long mmap");
        assert_eq!(gaps, Gaps::NONE);
        stop(one.host)
    })
}
/// A thread's frame is half written, and nobody has touched the page for the rest. Then another thread changes the memory.
#[test]
fn a_frame_is_written_beside_a_change() {
    #[derive(Clone, Copy, Debug)]
    enum Does {
        /// Somewhere else.
        Maps,
        /// So the half that is there belongs to two processes, and the child writes to it.
        Forks,
        /// And gives them back.
        TakesTheRights,
        TakesThemForGood,
        Unmaps,
    }
    const EACH: [Does; 5] = [
        Does::Maps,
        Does::Forks,
        Does::TakesTheRights,
        Does::TakesThemForGood,
        Does::Unmaps,
    ];
    const STACK: [u32; 2] = [ALT_AT, ALT_LEN];
    let family = |does| {
        let mut all = Family::new();
        let handler = all.handler_marks(HANDLED, 1);
        let child = all.here();
        for at in [IN_THE_FRAME - 8, IN_THE_FRAME] {
            all.0.push(Step::Store(at, u64::MAX))
        }
        all.ends();
        let second = all.here();
        all.comes_to(SECOND);
        match does {
            Does::Maps => {
                all.maps([NEW, PAGE as u32], READ_AND_WRITE, 0, true);
                all.0.push(Step::Store(NEW.into(), 1))
            }
            Does::Forks => {
                all.forks(child, 3);
                all.waits_for_a_good_one(3)
            }
            Does::TakesTheRights => {
                all.allows(STACK, 0, true);
                all.allows(STACK, READ_AND_WRITE, true)
            }
            Does::TakesThemForGood => all.allows(STACK, 0, true),
            Does::Unmaps => all.asks([MUNMAP, ALT_AT.into(), ALT_LEN.into()], ().into()),
        }
        all.leaves();
        let begins = all.here();
        all.0.push(Step::Store(HANDLED, 0));
        install_altstack(&mut all, PRIVATE, IN_BOTH_PAGES);
        all.catches(Signal::SIGUSR1, handler, SA_ONSTACK, 0);
        all.adds(second, 2, NUMBER);
        all.comes_to(FIRST);
        all.asks([KILL, 1, SIGUSR1], ().into());
        all.finds_at(HANDLED, 1);
        all.ends();
        (all, begins)
    };
    alone("handlers::a_frame_is_written_beside_a_change", || {
        let mut one = OneByOne::new();
        for does in EACH {
            let (all, begins) = family(does);
            let places = [FIRST, SECOND, IN_THE_FRAME].map(|at| (at, Ticks(0)));
            let looks = |_: &Host, at, held: &[u64]| {
                assert!(
                    at != SECOND || held.contains(&IN_THE_FRAME),
                    "the frame is half written before the change: {held:x?}"
                )
            };
            let (end, _) = one.goes_through_and_looks(&all, begins, &places, looks);
            let has_to = match does {
                Does::Maps | Does::Forks | Does::TakesTheRights => EXITED,
                Does::TakesThemForGood | Does::Unmaps => News::Ended(End {
                    how: How::Faulted,
                    code: SIGSEGV as u32,
                }),
            };
            assert_eq!(end, has_to, "a frame beside another thread: {does:?}")
        }
        stop(one.host)
    })
}
