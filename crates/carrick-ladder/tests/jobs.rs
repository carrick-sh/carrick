//! Many jobs at once, and killed ones. The kernel is the one that ships, on the fake CPU, and the host answers
//! when a test says so. The programs are the toy's.
//!
//! At the end of each machine the kernel looks itself whether every program, job, slot and stream is back. And
//! [`Host::wait_for_the_end`] wants every frame, piece of the heap and kernel stack.
#[path = "jobs/clock.rs"]
mod clock;

use carrick_arch::{Arch, KernelStack, Ticks};
use carrick_kernel::{
    AllIdle, Cx, Finding, Launch, Named, Personality, Real, Roles, ThreadRole, run,
};
use carrick_ladder::{
    alone::{alone, stops},
    barrier::Barrier,
    fake_cpu::{Asked, FakeCpu, Host, Step, stops_at},
    hoard::{ENOUGH, Free, Hoard, SIZES},
    hosted::{
        CODE, DONE, Dice, EXITED, HERE, HOUR, KILLED, LEAVE, Loads, PAGE, ROOM, SLEEPER, Sleeper,
        Slow, THERE, Thread, WAIT, are_whole, boot, boot_with, code, fill, in_pieces, kill,
        kill_without_interrupt, launch, launch_as, only_one_is_at, page, refused, short, sorted,
        stop, stop_beside, took, write, writers,
    },
    toy::{
        EXIT, FORK, KILL, MAX_CODE, PASS, Refusal, START, START_BESIDE, START_INSIDE, TOY, Toy,
        ToyRegs,
    },
};
use carrick_mem::{Bytes, Goes, Pool, Pooled, Ref, Space, Sys};
use carrick_sync::{
    At, Clock, Drain, Law, Level, Locked, Node, ObjectL, Owed, Platform, Timed, TimerL, Timers, Top,
};
use carrick_wire::{
    Command, Count, CpuId, Cursor, End, HostError, How, News, Offer, PersonalityName, Request,
    StartError, Verb, bytes_of,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    hint::spin_loop,
    mem::take,
    sync::atomic::{AtomicU32, Ordering::Relaxed},
};

const NEVER_RAN: News = News::NotStarted(StartError::Killed);
/// A program without code, whose load is stuck.
const STUCK: &[u8] = &[];
/// Has a child whose load is stuck, and goes on.
const STUCK_CHILD: Step = Step::Call([START_BESIDE, CODE, 0]);
/// The same, but it waits for the child.
const SLEEP: Step = Step::Call([START, CODE, 0]);
/// Kills the program that it has started last.
const KILL_IT: Step = Step::Call([KILL, 0, 0]);
/// Hands on the toy's token.
const PASS_ON: Step = Step::Call([PASS, 0, 0]);
/// It computes, and never calls the kernel. It comes to one place after the other, for ever.
const COMPUTE: [Step; 3] = [
    Step::Load(WAIT),
    Step::Load(HERE),
    Step::Until { back: 2, n: 1 },
];
fn is_ended(_: &Slow, request: &Request) -> bool {
    matches!(request, Request::Report { news: EXITED, .. })
}
/// Until the kernel sleeps.
fn serve(host: &mut Host, slow: &mut Slow) {
    slow.serve(host, |_, _| ())
}

/// The tests' [slow host](Slow) answers a report only when nothing else goes on. So a program has come to the place where a test
/// holds it before its CPU has that answer, as it may on a busy machine. A test that forgets this fails in every run.
///
/// The program computes on its way there, for long enough that a faster answer would find the CPU.
#[test]
fn a_report_is_answered_last() {
    alone("a_report_is_answered_last", || {
        let (mut host, mut slow) = (boot(1), Slow::new(PAGE));
        // Requests that the kernel has sent, and hasn't seen an answer to.
        let open = |host: &Host| {
            let counts = host.counts();
            counts[Count::Request as usize] - counts[Count::Reply as usize]
        };
        const COMPUTES: Step = Step::Repeat {
            back: 1,
            times: 100_000,
        };
        let steps = [Step::Load(WAIT), COMPUTES, Step::Load(HERE), LEAVE];
        host.hold(HERE);
        launch(&mut host, 1, [0; 3], &code(&steps));
        serve(&mut host, &mut slow);
        only_one_is_at(&host, HERE);
        assert_eq!(slow.news, [(1, News::Loaded)]);
        assert_eq!(open(&host), 2, "the report, and the question for a command");
        host.let_go(HERE);
        serve(&mut host, &mut slow);
        assert_eq!(slow.news, [(1, News::Loaded), (1, EXITED)]);
        assert_eq!(open(&host), 1, "the question for a command");
        stop(host)
    })
}
/// A load that waits for ever holds up nobody, and a kill reaches it. The toy says that its code is bad then, and
/// the host hears what really happened.
#[test]
fn a_stuck_load_can_be_killed() {
    alone("a_stuck_load_can_be_killed", || {
        let (mut host, mut slow) = (boot(2), Slow::new(PAGE));
        launch(&mut host, 1, [0, 1, 0], STUCK);
        serve(&mut host, &mut slow);
        assert_eq!(slow.news, [], "it loads for ever");
        launch(&mut host, 2, [0, 2, 0], &code(&[LEAVE]));
        serve(&mut host, &mut slow);
        assert_eq!(slow.news, [(2, News::Loaded), (2, EXITED)]);
        kill(&mut host, 1);
        serve(&mut host, &mut slow);
        assert_eq!(slow.news[2..], [(1, NEVER_RAN)]);
        stop(host)
    })
}
/// The host has taken nothing, and the program waits for room. It goes at once, and the host hears of that only
/// when it has all that the program wrote.
#[test]
fn a_kill_doesnt_wait_for_the_host() {
    alone("a_kill_doesnt_wait_for_the_host", || {
        let (mut host, mut slow) = (boot(2), Slow::new(1000));
        let code = code(&[&fill()[..], &[LEAVE]].concat());
        launch(&mut host, 1, [0, 1, 0], &code);
        let mut sends = slow.keep(&mut host, |_, asked| matches!(asked, Request::Send { .. }));
        let before = host.out();
        kill(&mut host, 1);
        assert!(host.next_request().is_none(), "the host hasn't the bytes");
        let after = host.out();
        let gone = after.frames < before.frames && after.pieces < before.pieces;
        assert!(
            gone && after.stacks + 1 == before.stacks,
            "the program is still there"
        );
        slow.take(&mut host, sends.pop().expect("it writes"));
        slow.serve(&mut host, |slow, request| {
            if let Request::Report { .. } = request {
                let has: usize = slow.open.values().chain(&slow.closed).map(Vec::len).sum();
                assert_eq!(has, ROOM, "the program is over, and its output isn't here")
            }
        });
        assert_eq!(slow.news, [(1, News::Loaded), (1, KILLED)]);
        let all = page(&code).repeat(ROOM / PAGE);
        assert!(slow.closed == [all], "the output is wrong");
        stop(host)
    })
}
/// A program is killed while it copies its line, and its child waits for the same stream. The child gets its turn,
/// and all that it writes comes.
#[test]
fn a_killed_writer_leaves_its_room() {
    alone("a_killed_writer_leaves_its_room", || {
        let child = code(&[Step::Load(WAIT), write(CODE, 100), LEAVE]);
        let start = [START_BESIDE, CODE + 6 * Step::LEN, child.len() as u64];
        let [first, second] = APART;
        let copies = [write(HERE, 50), Step::Load(THERE), LEAVE];
        let own = [&[first, second, Step::Call(start)][..], &copies].concat();
        let (mut host, mut slow) = apart(&[code(&own), child.clone()].concat());
        for at in [WAIT, HERE, THERE] {
            host.hold(at)
        }
        host.let_go(NEXT);
        serve(&mut host, &mut slow);
        assert_eq!(
            host.held().len(),
            2,
            "the program copies, and the child comes after it"
        );
        host.let_go(WAIT);
        serve(&mut host, &mut slow);
        only_one_is_at(&host, HERE);
        kill(&mut host, 1);
        kill(&mut host, BESIDE);
        serve(&mut host, &mut slow);
        let heard = [(1, News::Loaded), (BESIDE, NEVER_RAN)];
        assert_eq!(slow.news, heard, "the kills come while it copies");
        assert_eq!(slow.sent, 0, "the child waits until the program has copied");
        host.let_go(HERE);
        serve(&mut host, &mut slow);
        assert_eq!(host.held(), [], "a killed program goes on");
        assert_eq!(slow.news[2..], [(1, KILLED)]);
        let all = [&[0; 50][..], &page(&child)[..100]].concat();
        assert_eq!(slow.closed, [all], "the child never got its turn");
        stop(host)
    })
}
/// How a program begins that is to be [`apart`].
const APART: [Step; 2] = [Step::Load(WAIT), Step::Load(NEXT)];
const NEXT: u64 = WAIT + 8;
/// A job whose load is stuck.
const BESIDE: u32 = 9;
/// Two CPUs. Job 1 is held at `NEXT` on one of them, and the other one hears the next command. Only the CPU that
/// has asked for a command hears it, and while it is held it hears nothing.
///
/// So the control thread is held too, on its way to start another job. It has asked just before that, on the CPU
/// where it is. Then the program is on the other one.
fn apart(program: &[u8]) -> (Host, Slow) {
    apart_on(2, program)
}
/// The same, and nobody is on the other CPUs.
fn apart_on(cpus: u32, program: &[u8]) -> (Host, Slow) {
    let (mut host, mut slow) = (boot(cpus), Slow::new(PAGE));
    host.hold(WAIT);
    launch(&mut host, 1, [0, 1, 0], program);
    serve(&mut host, &mut slow);
    only_one_is_at(&host, WAIT);
    host.hold(Host::NEW_STACK);
    host.hold(NEXT);
    launch(&mut host, BESIDE, [0; 3], STUCK);
    host.let_go(WAIT);
    serve(&mut host, &mut slow);
    let places: BTreeSet<_> = host.held().into_iter().map(|(_, at)| at).collect();
    assert_eq!(places, [NEXT, Host::NEW_STACK].into(), "one CPU at each");
    host.let_go(Host::NEW_STACK);
    serve(&mut host, &mut slow);
    only_one_is_at(&host, NEXT);
    (host, slow)
}
/// One CPU, and programs that only compute. Each command is carried out all the same, for the program that runs,
/// for one that sleeps and for one that waits for the CPU. Nothing else is fair about it: whoever waits has to
/// wait until something interrupts the CPU.
///
/// So it is interrupted once for each command. The answer to the last report comes with the next command.
#[test]
fn a_command_gets_a_cpu() {
    alone("a_command_gets_a_cpu", || {
        let mut busy = Busy::new();
        launch(&mut busy.host, 1, [0; 3], STUCK);
        busy.host.hold(busy.at);
        assert_eq!(busy.news(), None, "it loads for ever");
        launch(&mut busy.host, 2, [0; 3], &code(&COMPUTE));
        assert_eq!(busy.news(), Some((2, News::Loaded)));

        // 2 goes behind the control thread, and before 3.
        launch(&mut busy.host, 3, [0; 3], &code(&COMPUTE));
        assert_eq!(busy.goes_on(), None, "3 waits for the CPU");
        // Now 3 gets its first turn, and 2 and 4 wait.
        launch(&mut busy.host, 4, [0; 3], &code(&COMPUTE));
        assert_eq!(busy.goes_on(), Some((3, News::Loaded)));
        const WAITS: &str = "a command waits for programs that compute";
        // It waits for the CPU, behind 2.
        kill(&mut busy.host, 4);
        assert_eq!(busy.goes_on(), Some((4, NEVER_RAN)), "{WAITS}");
        // It sleeps, and 3 waits for the CPU.
        kill(&mut busy.host, 1);
        assert_eq!(busy.goes_on(), Some((1, NEVER_RAN)), "{WAITS}");
        // It runs.
        kill(&mut busy.host, 3);
        assert_eq!(busy.goes_on(), Some((3, KILLED)), "{WAITS}");
        stop_beside(&mut busy.host);
        assert_eq!(busy.goes_on(), Some((2, KILLED)), "{WAITS}");
        assert_eq!(busy.host.held(), [], "a killed program goes on");
        assert_eq!(busy.news(), None);
        busy.host.wait_for_the_end()
    })
}
/// One CPU, and two programs that each keep a number in a register that no trap saves. An interrupt may come between
/// any two steps, and the other one goes on then.
#[test]
fn a_program_that_gives_way_keeps_its_registers() {
    alone("a_program_that_gives_way_keeps_its_registers", || {
        // It leaves if it finds another number there than its own.
        let program = |n: u64| {
            let look = [
                Step::Load(WAIT),
                Step::Load(HERE),
                Step::Kept,
                Step::Until {
                    back: 2_u64.wrapping_neg(),
                    n,
                },
                Step::Until { back: 4, n: 0 },
            ];
            code(&[&[Step::Keep(n)][..], &look, &[LEAVE]].concat())
        };
        let mut busy = Busy::new();
        launch(&mut busy.host, 1, [0; 3], &program(1));
        busy.host.hold(busy.at);
        assert_eq!(busy.news(), Some((1, News::Loaded)));
        launch(&mut busy.host, 2, [0; 3], &program(2));
        assert_eq!(busy.goes_on(), None, "2 waits for the CPU");
        // Nobody has such a job. But each command interrupts the program that runs.
        kill(&mut busy.host, 3);
        assert_eq!(busy.goes_on(), Some((2, News::Loaded)));
        for _ in 0..9 {
            kill(&mut busy.host, 3);
            assert_eq!(busy.goes_on(), None, "it has lost its number")
        }
        stop_beside(&mut busy.host);
        let first = busy.goes_on().expect("one is over");
        let mut both = [first, busy.news().expect("and the other one")];
        both.sort_by_key(|(job, _)| *job);
        assert_eq!(both, [(1, KILLED), (2, KILLED)]);
        assert_eq!(busy.news(), None);
        busy.host.wait_for_the_end()
    })
}
/// One CPU, and one of its programs computes for ever. Ten others end beside it, and the host hears at once that their
/// outputs are closed, and that they are over. Nothing else would ring for that.
///
/// The clock runs, because a program that never calls gets on with time alone (#5745). While it stands, nobody else would have a turn.
#[test]
fn an_end_is_heard_beside_a_program_that_computes() {
    alone("an_end_is_heard_beside_a_program_that_computes", || {
        let (mut host, mut slow) = (boot(1), Slow::new(PAGE));
        host.let_the_clock_run();
        launch(&mut host, 1, [0; 3], &code(&COMPUTE));
        slow.serve_until(&mut host, 1, News::Loaded);
        for job in 2..12 {
            launch(&mut host, job, [0, 1, 2], &code(&COMPUTE));
            slow.serve_until(&mut host, job, News::Loaded);
            kill(&mut host, job);
            slow.serve_until(&mut host, job, KILLED);
            while !slow.open.is_empty() {
                let asked = host.next_request().expect("one program goes on");
                slow.take(&mut host, asked)
            }
        }
        assert_eq!(slow.closed.len(), 20, "each had two outputs");
        assert!(!slow.news.contains(&(1, KILLED)), "it goes on");
        kill(&mut host, 1);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news.last(), Some(&(1, KILLED)));
        stop(host)
    })
}
/// One CPU, and a program that jumps to itself. None of its registers ever changes, so it may seem never to get on (#5745). Ten others begin
/// and end beside it all the same. Then it's stopped in the middle, and goes at once.
#[test]
fn a_program_that_jumps_to_itself_lets_others_in() {
    const JUMPS: [Step; 1] = [Step::Until {
        back: 0,
        n: 0xdead << 32,
    }];
    alone("a_program_that_jumps_to_itself_lets_others_in", || {
        let (mut host, mut slow) = (boot(1), Slow::new(PAGE));
        host.let_the_clock_run();
        launch(&mut host, 1, [0; 3], &code(&JUMPS));
        slow.serve_until(&mut host, 1, News::Loaded);
        for job in 2..12 {
            launch(&mut host, job, [0; 3], &code(&[LEAVE]));
            slow.serve_until(&mut host, job, EXITED)
        }
        // From here on nothing but the stop can end its turn.
        host.stop_the_clock();
        assert!(!slow.news.contains(&(1, KILLED)), "it goes on");
        kill(&mut host, 1);
        slow.serve_until(&mut host, 1, KILLED);
        stop(host)
    })
}
/// The one CPU of a machine whose programs all [compute](COMPUTE). It is held in one of them whenever the test
/// says something.
struct Busy {
    host: Host,
    slow: Slow,
    at: u64,
    last: Option<Asked>,
}
impl Busy {
    fn new() -> Busy {
        let mut host = boot(1);
        // Protect against short-slices.sh / CARRICK_FAKE_CLOCK=run preempting between busy steps.
        host.stop_the_clock();
        Busy {
            host,
            slow: Slow::new(PAGE),
            at: WAIT,
            last: None,
        }
    }
    /// Lets go of the CPU, until it's in some program again.
    fn goes_on(&mut self) -> Option<(u32, News)> {
        only_one_is_at(&self.host, self.at);
        self.answer();
        let was = self.at;
        self.at = if was == WAIT { HERE } else { WAIT };
        self.host.hold(self.at);
        self.host.let_go(was);
        self.news()
    }
    /// What the kernel has said since, if anything. It's at most one thing, until that is answered.
    fn news(&mut self) -> Option<(u32, News)> {
        self.answer();
        self.last = self.host.next_request();
        assert!(self.last.is_none() || self.host.next_request().is_none());
        let Request::Report { job, news } = self.last.as_ref()?.request else {
            panic!("they have no streams: {:?}", self.last)
        };
        Some((job.0, news))
    }
    fn answer(&mut self) {
        if let Some(asked) = self.last.take() {
            self.slow.take(&mut self.host, asked)
        }
    }
}
/// One CPU. It is in the kernel for the program when the command comes, and the program computes after that.
#[test]
fn a_command_comes_in_the_middle_of_a_call() {
    alone("a_command_comes_in_the_middle_of_a_call", || {
        let (mut host, mut slow) = (boot(1), Slow::new(PAGE));
        host.hold(HERE);
        let code = code(&[&[write(HERE, 50)][..], &COMPUTE].concat());
        launch(&mut host, 1, [0, 1, 0], &code);
        serve(&mut host, &mut slow);
        only_one_is_at(&host, HERE);
        host.hold(WAIT);
        kill(&mut host, 1);
        host.let_go(HERE);
        // An answer would be the next interrupt.
        let kept = slow.keep(&mut host, |_, _| true);
        assert_eq!(
            host.held(),
            [],
            "a command waits for a program that has called"
        );
        for asked in kept {
            slow.take(&mut host, asked)
        }
        serve(&mut host, &mut slow);
        assert_eq!(slow.news, [(1, News::Loaded), (1, KILLED)]);
        assert_eq!(slow.closed, [[0; 50]], "it was killed after its call");
        stop(host)
    })
}
/// Two CPUs, and a wait that ends before its program has left the CPU. So that one goes on at once, and nobody else
/// gets the CPU. A command has come meanwhile, and the program computes after its call.
#[test]
fn a_command_comes_as_a_wait_ends() {
    alone("a_command_comes_as_a_wait_ends", || {
        let other = [&APART[..], &[PASS_ON], &COMPUTE].concat();
        let (mut host, mut slow) = apart(&code(&other));
        let one = [&[PASS_ON, Step::Load(THERE), PASS_ON], &COMPUTE[..]].concat();
        host.hold(THERE);
        launch(&mut host, 2, [0; 3], &code(&one));
        serve(&mut host, &mut slow);
        host.hold(Host::LEAVES);
        host.let_go(THERE);
        serve(&mut host, &mut slow);
        // It waits for the other one now, which hands the token on, and computes too.
        host.hold(WAIT);
        host.let_go(NEXT);
        serve(&mut host, &mut slow);
        let places: Vec<_> = host.held().into_iter().map(|(_, at)| at).collect();
        assert!(
            places.contains(&Host::LEAVES) && places.contains(&WAIT),
            "one leaves its CPU, and one computes: {places:x?}"
        );
        kill(&mut host, 2);
        host.let_go(Host::LEAVES);
        serve(&mut host, &mut slow);
        assert_eq!(
            slow.news.pop(),
            Some((2, KILLED)),
            "a command waits for a program whose wait is over"
        );
        only_one_is_at(&host, WAIT);
        stop_beside(&mut host);
        host.let_go(WAIT);
        serve(&mut host, &mut slow);
        host.wait_for_the_end()
    })
}
/// One CPU. The program calls just as the command comes. The kernel takes that on its way out, so the host sends no
/// interrupt.
#[test]
fn a_command_without_an_interrupt() {
    alone("a_command_without_an_interrupt", || {
        let (mut host, mut slow) = (boot(1), Slow::new(PAGE));
        about_to_call(&mut host, &mut slow, 1);
        host.hold(WAIT);
        kill_without_interrupt(&mut host, 1);
        host.let_go(HERE);
        serve(&mut host, &mut slow);
        assert_eq!(host.held(), [], "a command waits, and no interrupt comes");
        assert_eq!(slow.news, [(1, News::Loaded), (1, KILLED)]);
        stop(host)
    })
}
/// The same with the answer that a program waits for. That one gets the CPU too.
#[test]
fn an_answer_without_an_interrupt() {
    alone("an_answer_without_an_interrupt", || {
        let (mut host, mut slow) = (boot(1), Slow::new(PAGE));
        // Protect against short-slices.sh / CARRICK_FAKE_CLOCK=run preempting the writer.
        host.stop_the_clock();
        // The stream is full, so the last byte waits until the host has taken the first page.
        let full = Step::Repeat {
            back: 1,
            times: (ROOM / PAGE - 1) as u64,
        };
        let writer = code(&[write(CODE, PAGE), full, write(CODE, 1), LEAVE]);
        launch(&mut host, 1, [0, 1, 0], &writer);
        let mut sends = slow.keep(&mut host, |_, asked| matches!(asked, Request::Send { .. }));
        about_to_call(&mut host, &mut slow, 2);
        let both = host.out().stacks;
        host.hold(WAIT);
        let send = sends.pop().expect("it writes");
        host.answer_without_interrupt(send, took(PAGE));
        host.let_go(HERE);
        // An answer to what the writer says next would be an interrupt.
        let kept = slow.keep(&mut host, |_, _| true);
        only_one_is_at(&host, WAIT);
        let one = host.out().stacks;
        assert_eq!(one, both - 1, "its answer is here, and no interrupt comes");
        for asked in kept {
            slow.take(&mut host, asked)
        }
        stop_beside(&mut host);
        host.let_go(WAIT);
        serve(&mut host, &mut slow);
        slow.news[2..].sort_by_key(|(job, _)| *job);
        assert_eq!(slow.news[2..], [(1, EXITED), (2, KILLED)]);
        host.wait_for_the_end()
    })
}
/// One CPU. A program kills its child, and then computes. The child gets the CPU all the same, whether it sleeps or
/// has yet to run for the first time. Nothing interrupts the CPU meanwhile: no command comes, and no answer.
#[test]
fn a_program_kills_another_one() {
    alone("a_program_kills_another_one", || {
        let (mut host, mut slow) = (boot(1), Slow::new(PAGE));
        // Kept stopped under short-slices.sh / CARRICK_FAKE_CLOCK=run.
        host.stop_the_clock();
        // The CPU sleeps before the launch, and is woken for it. From then on nobody may count on it as one that still comes.
        serve(&mut host, &mut slow);
        let first = [
            STUCK_CHILD,
            Step::Load(NEXT),
            Step::Load(THERE),
            KILL_IT,
            Step::Load(HERE),
        ];
        let second = [STUCK_CHILD, KILL_IT];
        let program = code(&[&first[..], &second, &COMPUTE].concat());
        host.hold(NEXT);
        launch(&mut host, 1, [0; 3], &program);
        serve(&mut host, &mut slow);
        // Nobody has such a job. But the command interrupts the CPU, and so the child gets it. Its load is stuck.
        kill(&mut host, 3);
        let with_child = goes_on(&mut host, &mut slow, NEXT, THERE);
        let what = "a killed program waits for the one that has killed it";
        let without = goes_on(&mut host, &mut slow, THERE, HERE);
        assert_eq!(without, with_child - 1, "{what}: it slept");
        let without = goes_on(&mut host, &mut slow, HERE, WAIT);
        assert_eq!(without, with_child - 1, "{what}: it is new");
        stop_beside(&mut host);
        host.let_go(WAIT);
        serve(&mut host, &mut slow);
        assert_eq!(slow.news, [(1, News::Loaded), (1, KILLED)]);
        host.wait_for_the_end()
    })
}
/// The same with a second CPU, which sleeps. That one is woken for the child, so the program keeps its own CPU.
#[test]
fn a_killer_keeps_its_cpu() {
    const TIMES: u64 = if cfg!(miri) { 2 } else { 100 };
    alone("a_killer_keeps_its_cpu", || {
        let (mut host, mut slow) = (boot(2), Slow::new(PAGE));
        // Kept stopped under short-slices.sh / CARRICK_FAKE_CLOCK=run.
        host.stop_the_clock();
        let again = Step::Repeat {
            back: 4,
            times: TIMES,
        };
        let turn = [STUCK_CHILD, Step::Load(NEXT), KILL_IT, Step::Load(THERE)];
        let program = code(&[&turn[..], &[again], &COMPUTE].concat());
        host.hold(NEXT);
        launch(&mut host, 1, [0; 3], &program);
        serve(&mut host, &mut slow);
        for n in 1..=TIMES {
            let cpu = only_one_is_at(&host, NEXT);
            let other = CpuId(1 - cpu.0);
            let before = host.counts()[Count::Switch as usize];
            // Hold the sleeping CPU before it leaves idle so it cannot pop the child before the
            // killer decides whether to give way; otherwise `EachWakerGivesWay` can slip through.
            host.hold_woken(other);
            host.hold(THERE);
            host.let_go(NEXT);
            serve(&mut host, &mut slow);
            let mut want = [(cpu, THERE), (other, Host::WOKEN + u64::from(other.0))];
            want.sort_by_key(|&(id, _)| id.0);
            let mut got = host.held();
            got.sort_by_key(|&(id, _)| id.0);
            assert_eq!(
                got, want,
                "killer at THERE and sleeping CPU held at WOKEN for kill {n}"
            );
            assert_eq!(
                host.counts()[Count::Switch as usize] - before,
                0,
                "only the child needs a CPU, kill {n}"
            );
            host.let_go_woken(other);
            serve(&mut host, &mut slow);
            let switches = host.counts()[Count::Switch as usize] - before;
            assert_eq!(switches, 1, "only the child needs a CPU, kill {n}");
            assert_eq!(only_one_is_at(&host, THERE), cpu, "the killer's CPU");
            goes_on(&mut host, &mut slow, THERE, NEXT);
        }
        stop_beside(&mut host);
        host.let_go(NEXT);
        serve(&mut host, &mut slow);
        assert_eq!(slow.news, [(1, News::Loaded), (1, KILLED)]);
        host.wait_for_the_end()
    })
}
/// Two CPUs, and each has a program that only computes. One of them starts a child, which finds no CPU, and kills it.
/// The child gets the killer's CPU at once, though nothing interrupts either.
#[test]
fn a_kill_while_every_cpu_computes() {
    alone("a_kill_while_every_cpu_computes", || {
        let killer = [STUCK_CHILD, KILL_IT, Step::Load(HERE), LEAVE];
        let (mut host, mut slow) = apart(&code(&[&APART[..], &killer].concat()));
        // Kept stopped under short-slices.sh / CARRICK_FAKE_CLOCK=run.
        host.stop_the_clock();
        host.hold(THERE);
        launch(&mut host, 2, [0; 3], &code(&[Step::Load(THERE), LEAVE]));
        serve(&mut host, &mut slow);
        assert_eq!(host.held().len(), 2, "each CPU has a program");
        let without = host.out().stacks;
        host.hold(HERE);
        host.let_go(NEXT);
        serve(&mut host, &mut slow);
        assert_eq!(host.held().len(), 2, "both compute again");
        let stacks = host.out().stacks;
        assert_eq!(
            stacks, without,
            "a killed program waits for programs that compute"
        );
        for at in [HERE, THERE] {
            host.let_go(at)
        }
        serve(&mut host, &mut slow);
        slow.news.sort_by_key(|(job, _)| *job);
        let both = [1, 2].map(|job| [(job, News::Loaded), (job, EXITED)]);
        assert_eq!(slow.news, both.concat());
        stop_beside(&mut host);
        serve(&mut host, &mut slow);
        assert_eq!(slow.news.pop(), Some((BESIDE, NEVER_RAN)));
        host.wait_for_the_end()
    })
}
/// The one program that is held goes on until it's held at the next place. Says how many kernel stacks are out then.
fn goes_on(host: &mut Host, slow: &mut Slow, from: u64, to: u64) -> u64 {
    host.hold(to);
    host.let_go(from);
    serve(host, slow);
    only_one_is_at(host, to);
    host.out().stacks
}
/// One CPU. A program is held there before some calls, and computes after them. The CPU has seen each answer of the
/// host, but for the question for a command.
fn about_to_call(host: &mut Host, slow: &mut Slow, job: u32) {
    // There is no such call. So it's only a way into the kernel and out again.
    let call = Step::Call([99, 0, 0]);
    let steps = [Step::Load(THERE), Step::Load(HERE), call, call, call];
    host.hold(THERE);
    launch(host, job, [0; 3], &code(&[&steps, &COMPUTE[..]].concat()));
    serve(host, slow);
    // On its way from one place to the other it hears the answer to its report.
    host.hold(HERE);
    host.let_go(THERE);
    serve(host, slow);
    only_one_is_at(host, HERE);
}
/// One CPU. A program sleeps until a time, and another one calls and then computes. The CPU looks at its clock before
/// the alarm has rung, because it has been interrupted for nothing. After that no alarm comes any more.
#[test]
fn a_time_comes_before_its_alarm() {
    alone("a_time_comes_before_its_alarm", || {
        let mut host = boot_with(1, 64 << 20, |record, cpu| {
            run::<FakeCpu>(record, cpu, |kinds, at| {
                kinds.add(at, Sleeper::default())?;
                kinds.add(at, Toy::new(|| ()))
            })
        });
        let mut slow = Slow::new(PAGE);
        // Stopped so the test can advance time with host.time_passes(HOUR) and hold off slice alarms.
        host.stop_the_clock();
        launch_as(&mut host, SLEEPER, 1, [0; 3], &code(&[LEAVE]));
        about_to_call(&mut host, &mut slow, 2);
        assert_eq!(slow.news, [(2, News::Loaded)], "it sleeps");
        host.time_passes(HOUR);
        host.hold(WAIT);
        host.let_go(HERE);
        serve(&mut host, &mut slow);
        only_one_is_at(&host, WAIT);
        // Then it may wait for the CPU again.
        assert_eq!(
            slow.news.get(1),
            Some(&(1, News::Loaded)),
            "it still sleeps, beside a program that computes"
        );
        stop_beside(&mut host);
        host.let_go(WAIT);
        serve(&mut host, &mut slow);
        host.wait_for_the_end()
    })
}
/// One CPU, clock moved by hand: a program alone never gets a slice alarm, and with two runnable
/// programs each 3 ms produces one slice alarm and one `Count::SliceEnd` (none before 3 ms).
#[test]
fn a_slice_ends_each_three_ms_and_never_alone() {
    const SLICE: Ticks = Ticks(3 * FakeCpu::HZ / 1000);
    // Loops through `THERE`, a no-op trap into the kernel, and `HERE`.
    let spin = [
        Step::Load(THERE),
        Step::Call([99, 0, 0]),
        Step::Load(HERE),
        Step::Until { back: 3, n: 1 },
    ];
    alone("a_slice_ends_each_three_ms_and_never_alone", || {
        let (mut host, mut slow) = (boot(1), Slow::new(PAGE));
        // Stopped so the test advances time by hand to measure the 3 ms slice alarm.
        host.stop_the_clock();
        host.hold(THERE);
        launch(&mut host, 1, [0; 3], &code(&spin));
        serve(&mut host, &mut slow);
        only_one_is_at(&host, THERE);

        // Alone on its CPU: 30 ms passes, no alarm is written or due, and no slice ends.
        host.time_passes(Ticks(10 * SLICE.0));
        assert_eq!(host.ring_due(), 0, "alone on its CPU arms no slice alarm");
        host.hold(HERE);
        host.let_go(THERE);
        serve(&mut host, &mut slow);
        only_one_is_at(&host, HERE);
        assert_eq!(
            host.counts()[Count::Alarm as usize],
            0,
            "alone on its CPU writes no alarm"
        );
        assert_eq!(
            host.counts()[Count::SliceEnd as usize],
            0,
            "alone on its CPU pays no slice end"
        );
        assert_eq!(
            host.counts()[Count::GaveWay as usize],
            0,
            "alone on its CPU never gives way"
        );

        // A second runnable program joins; while 1 runs, its slice is armed for 3 ms.
        launch(&mut host, 2, [0; 3], &code(&spin));
        host.hold(THERE);
        host.let_go(HERE);
        serve(&mut host, &mut slow);
        only_one_is_at(&host, THERE);

        // Before 3 ms: no alarm is due and no slice ends.
        host.time_passes(Ticks(SLICE.0 - 1));
        assert_eq!(host.ring_due(), 0, "no slice alarm before 3 ms");
        host.hold(HERE);
        host.let_go(THERE);
        serve(&mut host, &mut slow);
        only_one_is_at(&host, HERE);
        assert_eq!(
            host.counts()[Count::SliceEnd as usize],
            0,
            "no slice end before 3 ms"
        );

        // At 3 ms, 6 ms, 9 ms: one alarm rings and one slice ends each time.
        for round in 1..=3u64 {
            let delta = if round == 1 { Ticks(1) } else { SLICE };
            host.time_passes(delta);
            assert_eq!(host.ring_due(), 1, "one slice alarm at {} ms", round * 3);
            host.hold(THERE);
            host.let_go(HERE);
            serve(&mut host, &mut slow);
            host.hold(HERE);
            host.let_go(THERE);
            serve(&mut host, &mut slow);
            assert_eq!(
                host.counts()[Count::SliceEnd as usize],
                round,
                "slice ends after {} ms",
                round * 3
            );
        }

        let counts = host.counts();
        let reasons = counts[Count::GaveWay as usize]
            + counts[Count::Slept as usize]
            + counts[Count::SliceEnd as usize]
            + counts[Count::LeftCpu as usize]
            + counts[Count::Preempted as usize];
        // One thread is currently running on this CPU (held at THERE), so Switch == reasons + 1.
        assert_eq!(
            reasons + 1,
            counts[Count::Switch as usize],
            "the five switch reasons plus the running thread add up to Switch"
        );

        stop_beside(&mut host);
        host.let_go(HERE);
        host.let_go(THERE);
        serve(&mut host, &mut slow);
        host.wait_for_the_end()
    })
}
/// One CPU, clock moved by hand: one program computes, another one wants the CPU too, and then a slice passes. Wants to know how many
/// alarms rang, how many slices ended, and how often the CPU went to another thread.
///
/// Bare: three counts.
fn one_waits_for_a_whole_slice(name: &str, then: fn(), want: [u64; 3], why: &str) {
    const SLICE: Ticks = Ticks(3 * FakeCpu::HZ / 1000);
    let spin = [
        Step::Load(THERE),
        Step::Call([99, 0, 0]),
        Step::Load(HERE),
        Step::Repeat { back: 3, times: 9 },
    ];
    alone(name, || {
        let (mut host, mut slow) = (boot(1), Slow::new(PAGE));
        host.stop_the_clock();
        host.hold(THERE);
        launch(&mut host, 1, [0; 3], &code(&spin));
        serve(&mut host, &mut slow);
        host.hold(HERE);
        host.let_go(THERE);
        serve(&mut host, &mut slow);
        launch(&mut host, 2, [0; 3], &code(&spin));
        host.hold(THERE);
        host.let_go(HERE);
        serve(&mut host, &mut slow);
        only_one_is_at(&host, THERE);
        // The first program had to give its CPU to the kernel's own thread for this launch, and it doesn't after `then`.
        then();
        let now =
            |host: &Host| [Count::SliceEnd, Count::Switch].map(|what| host.counts()[what as usize]);
        let mut whole_slice = |at, next| {
            let before = now(&host);
            host.time_passes(SLICE);
            let rang = host.ring_due() as u64;
            host.hold(next);
            host.let_go(at);
            serve(&mut host, &mut slow);
            let after = now(&host);
            [rang, after[0] - before[0], after[1] - before[1]]
        };
        // One had begun before `then`, and its alarm was set. So it's the next one that counts.
        whole_slice(THERE, HERE);
        let what = whole_slice(HERE, THERE);
        assert_eq!(what, want, "{why}: alarms, slices that ended, switches");
        host.let_go(THERE);
        serve(&mut host, &mut slow);
        stop(host)
    })
}
/// The kernel and the test have a page together, and the test says there that no slice ends. So nobody takes the CPU from a thread that
/// computes, however long that takes.
#[test]
#[cfg(carrick_planted)]
fn no_slice_ends_if_a_test_says_so() {
    let says_so = || {
        let test = carrick_wire::stumbling().expect("the kernel runs in this process");
        test.no_slice_ends()
    };
    one_waits_for_a_whole_slice(
        "no_slice_ends_if_a_test_says_so",
        says_so,
        [0; 3],
        "a test has stopped the slices",
    )
}
/// Two programs are ready on one CPU, no slice ends, and the host interrupts the one that runs and brings nothing. That one keeps its CPU.
/// Otherwise the two would go on in another order, and a run would miss the place that a test wants (#5482).
///
/// The kernel that ships gives the CPU to the other one. So this counts that first, and knows that the interrupt has come.
#[test]
#[cfg(carrick_planted)]
fn an_interrupt_takes_no_cpu_if_no_slice_ends() {
    let spin = [
        Step::Load(THERE),
        Step::Call([99, 0, 0]),
        Step::Load(HERE),
        Step::Repeat { back: 3, times: 9 },
    ];
    alone("an_interrupt_takes_no_cpu_if_no_slice_ends", || {
        let (mut host, mut slow) = (boot(1), Slow::new(PAGE));
        host.stop_the_clock();
        host.hold(THERE);
        launch(&mut host, 1, [0; 3], &code(&spin));
        serve(&mut host, &mut slow);
        // The kernel's own thread gets the CPU for this, and then the first program waits for it.
        host.hold(HERE);
        launch(&mut host, 2, [0; 3], &code(&spin));
        host.let_go(THERE);
        serve(&mut host, &mut slow);
        let mut taken = |at, next| {
            let cpu = only_one_is_at(&host, at);
            let before = host.counts();
            host.interrupts_for_nothing(cpu);
            host.hold(next);
            host.let_go(at);
            serve(&mut host, &mut slow);
            only_one_is_at(&host, next);
            let after = host.counts();
            [Count::Preempted, Count::Switch]
                .map(|what| after[what as usize] - before[what as usize])
        };
        assert_eq!(
            taken(HERE, THERE),
            [1; 2],
            "slices may end: CPUs that an interrupt has taken away, and switches"
        );
        let test = carrick_wire::stumbling().expect("the kernel runs in this process");
        test.no_slice_ends();
        assert_eq!(
            taken(THERE, HERE),
            [0; 2],
            "no slice ends: CPUs that an interrupt has taken away, and switches"
        );
        host.let_go(HERE);
        serve(&mut host, &mut slow);
        stop(host)
    })
}
/// The same, and no test has said anything.
#[test]
fn a_slice_ends_if_no_test_says_otherwise() {
    one_waits_for_a_whole_slice(
        "a_slice_ends_if_no_test_says_otherwise",
        || (),
        [1; 3],
        "nobody has stopped them",
    )
}
/// A personality for [`a_machine_stops_before_an_old_alarm`]. Its first program starts three more, and each of the four leaves an
/// object that waits for an hour, on the clock of a CPU of its own. The fifth takes them all back. Then each is the toy's.
struct Leaver {
    toy: Toy<Machine>,
    threads: Pool<Thread<Machine>>,
    waits: &'static Pool<Waits>,
    left: Locked<Left, ObjectL, Machine>,
}
type Machine = Real<FakeCpu>;
const LEAVER: PersonalityName = PersonalityName::of(b"leaver");
/// One of them takes back what the others have left, and the stop wakes three at most. So two sleep on.
const CPUS: u32 = 6;
/// Where the last program is held, before it takes back what the others have left.
const TAKES_BACK: u64 = Host::A_TESTS_OWN;
struct Waits(Node<Clock, TimerL, Machine>);
impl Pooled for Waits {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl Timed for Waits {
    type P = Machine;
    type Ref = Ref<Waits>;
    fn owed(&self) -> Option<&Owed<Machine>> {
        None
    }
    fn time_is_over(_: &Ref<Waits>, _: &mut At<'_, Drain>, _: Ticks) {
        unreachable!("an hour is over")
    }
}
/// Whoever waits, and at which clock.
struct Left(Vec<(Ref<Waits>, &'static Timers<Machine>)>);
impl Law for Left {
    /// Nothing waits for it.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl Leaver {
    fn leave_one(&self, at: &mut At<'_, Top>) -> Result<(), StartError> {
        let (one, clock) = (Waits(Node::new()), Machine::clock());
        let one = Ref::new(at, self.waits, one)?;
        let later = Ticks(FakeCpu::now().0 + HOUR.0);
        clock.enrol_timer(at, &one, |one: &Waits| &one.0, later);
        self.left.with(at, |left, _| left.0.push((one, clock)));
        Ok(())
    }
}
impl Loads<Machine> for Leaver {
    fn loads(
        &self,
        cx: &mut Cx<'_, Machine>,
        payload: &Bytes<Machine>,
        toy: &dyn ThreadRole<Machine>,
    ) -> Result<(), StartError> {
        static COME: AtomicU32 = AtomicU32::new(0);
        static EACH_HAS_ONE: Barrier = Barrier::new();
        let n = COME.fetch_add(1, Relaxed);
        if n == 0 {
            for _ in 1..CPUS {
                let another = Launch {
                    payload: Bytes::new(&mut cx.at, payload)?.share(&mut cx.at)?,
                    stdio: [None, None, None],
                    image: None,
                    most_threads: None,
                };
                cx.kernel().launch(&mut cx.at, LEAVER, another)?;
            }
        }
        if n < CPUS {
            // Each keeps its CPU meanwhile, so there is one on each.
            let all = EACH_HAS_ONE.come(CPUS, || {
                spin_loop();
                true
            });
            assert!(all);
            self.leave_one(&mut cx.at)?
        } else {
            stops_at(TAKES_BACK);
            let all = self.left.with(&mut cx.at, |left, _| take(&mut left.0));
            assert_eq!(all.len(), CPUS as usize);
            for (one, clock) in all {
                assert!(clock.withdraw(&mut cx.at, &one.0).is_none())
            }
        }
        toy.load(cx, payload)
    }
}
impl Named for Leaver {
    const NAME: PersonalityName = LEAVER;
}
impl Personality<Machine> for Leaver {
    fn admit(
        &'static self,
        at: &mut At<'_, Top>,
        what: &Launch<Machine>,
    ) -> Result<Roles<Machine>, StartError> {
        let roles = self.toy.admit(at, what)?;
        Thread::of(at, &self.threads, roles, self)
    }
    fn audit(&self, idle: &mut AllIdle<'_, Machine>) -> Result<(), Finding> {
        let left = self.left.with(&mut idle.at(), |left, _| left.0.clone());
        for (one, clock) in left {
            idle.look(clock, &one.0)?
        }
        self.toy.audit(idle)
    }
}
/// An object waits on the clock of each CPU. All but one of them sleep, and a program on that one takes the objects back. Nobody tells
/// the sleepers. Then the host stops the machine, and that is over at once. It doesn't wait for alarms that no longer mean
/// anything.
///
/// The stop wakes one CPU for the host's answer, one for the control thread, and one for the thread that looks at the rests. A CPU that
/// wakes looks at its clock again, and then no old alarm is left there. So there are more sleepers than that, and the test makes sure of
/// it: with four CPUs the three were all that slept, now and then.
#[test]
fn a_machine_stops_before_an_old_alarm() {
    alone("a_machine_stops_before_an_old_alarm", || {
        let mut host = boot_with(CPUS, 64 << 20, |record, cpu| {
            run::<FakeCpu>(record, cpu, |kinds, at| {
                let waits = Machine::memory().keep(at, Pool::new::<Machine>())?;
                let leaver = Leaver {
                    toy: Toy::new(|| ()),
                    threads: Pool::new::<Machine>(),
                    waits,
                    left: Locked::new(Left(Vec::new())),
                };
                kinds.add(at, leaver)
            })
        });
        let mut slow = Slow::new(PAGE);
        // Protect against short-slices.sh / CARRICK_FAKE_CLOCK=run advancing time before the test asks.
        host.stop_the_clock();
        launch_as(&mut host, LEAVER, 1, [0; 3], &code(&[LEAVE]));
        serve(&mut host, &mut slow);
        host.hold(TAKES_BACK);
        launch_as(&mut host, LEAVER, 2, [0; 3], &code(&[LEAVE]));
        serve(&mut host, &mut slow);
        only_one_is_at(&host, TAKES_BACK);
        let mut old = host.naps();
        assert_eq!(old.len(), CPUS as usize - 1, "the others sleep: {old:?}");
        host.let_go(TAKES_BACK);
        serve(&mut host, &mut slow);
        let both = [1, 2].map(|job| [(job, News::Loaded), (job, EXITED)]);
        assert_eq!(slow.news, both.concat());
        let now = host.naps();
        old.retain(|nap| now.contains(nap));
        let wakes = |host: &Host| host.counts()[Count::Wake as usize];
        let before = wakes(&host);
        stop_beside(&mut host);
        host.waits_until_it_rests();
        // And the one that has the host's answer.
        let woken = wakes(&host) - before + 1;
        assert!(
            woken < old.len() as u64,
            "the stop wakes {woken} CPUs, and may have woken all that slept with an old alarm: {old:?}"
        );
        host.wait_for_the_end()
    })
}
/// An answer interrupts the program that computes, and wakes no thread. The program goes on, and its CPU never
/// goes to look for another one.
#[test]
fn an_interrupt_for_nobody_is_no_switch() {
    alone("an_interrupt_for_nobody_is_no_switch", || {
        let (mut host, mut slow) = (boot(1), Slow::new(PAGE));
        host.hold(WAIT);
        launch(&mut host, 1, [0; 3], &code(&COMPUTE));
        let mut reports = slow.keep(&mut host, |_, _| true);
        only_one_is_at(&host, WAIT);
        let before = host.counts();
        slow.take(&mut host, reports.pop().expect("it has loaded"));
        host.hold(HERE);
        host.let_go(WAIT);
        serve(&mut host, &mut slow);
        only_one_is_at(&host, HERE);
        let now = host.counts();
        let more = |what: Count| now[what as usize] - before[what as usize];
        assert_eq!(more(Count::Reply), 1, "answers that the kernel has seen");
        assert_eq!(more(Count::Switch), 0, "it gives way to nobody");
        stop_beside(&mut host);
        host.let_go(HERE);
        serve(&mut host, &mut slow);
        host.wait_for_the_end()
    })
}
/// One CPU, and two programs that pass a token with the clock stopped. Nothing interrupts them, so each count is exact:
/// whoever takes it wakes the other one, which has taken it too then. The first one takes it once more, and sleeps.
#[test]
fn a_switch_for_three_passes() {
    alone("a_switch_for_three_passes", || {
        let (mut host, mut slow) = (boot(1), Slow::new(PAGE));
        // Protect against short-slices.sh / CARRICK_FAKE_CLOCK=run adding slice-end switches to the count.
        host.stop_the_clock();
        // The control thread's first switch isn't one of theirs.
        serve(&mut host, &mut slow);
        let mut switches = |times: u64| {
            let again = Step::Repeat { back: 1, times };
            let child = [PASS_ON, again, LEAVE];
            let len = child.len() as u64 * Step::LEN;
            let start = Step::Call([START_BESIDE, CODE + Step::LEN, len]);
            let before = host.counts();
            let own = code(&[&[start][..], &child].concat());
            launch(&mut host, 1, [0; 3], &own);
            // The kernel sleeps then, so both have ended.
            let mut loaded = slow.keep(&mut host, |_, _| true);
            let now = host.counts();
            slow.take(&mut host, loaded.pop().expect("it has loaded"));
            serve(&mut host, &mut slow);
            assert_eq!(take(&mut slow.news), [(1, News::Loaded), (1, EXITED)]);
            now[Count::Switch as usize] - before[Count::Switch as usize]
        };
        let few = switches(99);
        let more = switches(99 + 9_999) - few;
        assert_eq!(more, 6_666, "switches for 2 * 9,999 passes");
        stop(host)
    })
}
/// The host takes no more output once the kernel has asked again, and a program that hears of that leaves by itself.
/// This one never does, because it has been killed before.
#[test]
fn a_kill_is_done_once_the_kernel_asks_again() {
    const JOBS: u32 = if cfg!(miri) { 2 } else { 100 };
    alone("a_kill_is_done_once_the_kernel_asks_again", || {
        let (mut host, mut slow) = (boot(2), Slow::new(PAGE));
        let until_it_fails = Step::Until {
            back: 1,
            n: Refusal::NoOutput as u64,
        };
        let code = code(&[write(CODE, 1000), until_it_fails, LEAVE]);
        for job in 1..=JOBS {
            launch(&mut host, job, [0, 1, 0], &code);
            let mut sends = slow.keep(&mut host, |_, asked| matches!(asked, Request::Send { .. }));
            kill(&mut host, job);
            assert!(host.wants_command(), "a kill waits for nobody");
            let send = sends.pop().expect("it writes");
            host.answer(send, refused(HostError::Closed));
            serve(&mut host, &mut slow);
            assert_eq!(
                slow.news.pop(),
                Some((job, KILLED)),
                "the kernel wants the next command, and hasn't killed it yet"
            );
        }
        stop(host)
    })
}
/// Once the program is over and the host hasn't all the bytes, once while the report is on its way, and once long
/// after that.
#[test]
fn a_kill_for_a_finished_job_is_no_mistake() {
    alone("a_kill_for_a_finished_job_is_no_mistake", || {
        let (mut host, mut slow) = (boot(2), Slow::new(PAGE));
        launch(&mut host, 1, [0, 1, 0], &code(&[write(CODE, 100), LEAVE]));
        let kill = |host: &mut Host| {
            kill(host, 1);
            assert!(host.next_request().is_none(), "there is nobody to kill")
        };
        let mut sends = slow.keep(&mut host, |_, asked| matches!(asked, Request::Send { .. }));
        kill(&mut host);
        slow.take(&mut host, sends.pop().expect("it writes"));
        let mut reports = slow.keep(&mut host, is_ended);
        kill(&mut host);
        slow.take(&mut host, reports.pop().expect("it has ended"));
        serve(&mut host, &mut slow);
        kill(&mut host);
        assert_eq!(slow.news, [(1, News::Loaded), (1, EXITED)]);
        stop(host)
    })
}
/// Only a broken host sends this.
fn senseless(command: &Command, payload: &[u8]) {
    let mut host = boot(1);
    let wanted = host.command(command, payload);
    assert!(wanted, "it has just begun");
    serve(&mut host, &mut Slow::new(PAGE))
}
const SENSELESS: &str = "the host sent a command that makes no sense";
/// It says that a byte more has come. Whatever is there is from an earlier command.
#[test]
fn a_command_of_another_length_stops_the_kernel() {
    let name = "a_command_of_another_length_stops_the_kernel";
    stops(name, SENSELESS, || {
        let code = code(&[LEAVE]);
        let command = Command {
            personality: TOY,
            payload: code.len() as u32 + 1,
            ..short(Verb::Launch, 1)
        };
        senseless(&command, &code)
    })
}
/// It names a job, and wants the whole machine to stop. Nobody knows which of the two it means.
#[test]
fn a_command_that_says_too_much_stops_the_kernel() {
    let name = "a_command_that_says_too_much_stops_the_kernel";
    stops(name, SENSELESS, || senseless(&short(Verb::Stop, 1), &[]))
}
/// Nobody uses this word yet, so it's 0, also in a launch.
#[test]
fn a_launch_with_a_spare_word_stops_the_kernel() {
    let name = "a_launch_with_a_spare_word_stops_the_kernel";
    stops(name, SENSELESS, || {
        let code = code(&[LEAVE]);
        let command = Command {
            personality: TOY,
            payload: code.len() as u32,
            _spare: 1,
            ..short(Verb::Launch, 1)
        };
        senseless(&command, &code)
    })
}
/// Two programs wait for the host at once, and then both end. There is one slot to say so, and the host doesn't
/// answer the first report until the kernel has nothing else to do.
#[test]
fn two_programs_that_end_at_once_are_both_reported() {
    alone("two_programs_that_end_at_once_are_both_reported", || {
        let (mut host, mut slow) = (boot(2), Slow::new(PAGE));
        let mut sends = Vec::new();
        for job in [1, 2] {
            let code = code(&[&fill()[..], &[LEAVE]].concat());
            launch(&mut host, job, [0, job, 0], &code);
            sends.extend(slow.keep(&mut host, |_, asked| matches!(asked, Request::Send { .. })));
        }
        let loaded = [1, 2].map(|job| (job, News::Loaded));
        assert_eq!(slow.news, loaded, "each waits for room");
        for send in sends {
            slow.take(&mut host, send)
        }
        for n in [1, 2] {
            let mut reports = slow.keep(&mut host, is_ended);
            assert_eq!(reports.len(), 1, "report {n} of two, one after the other");
            slow.take(&mut host, reports.remove(0))
        }
        slow.news[2..].sort_by_key(|(job, _)| *job);
        assert_eq!(slow.news[2..], [1, 2].map(|job| (job, EXITED)));
        stop(host)
    })
}
/// The program has standard output and error in one stream, so the host opens and closes it once.
#[test]
fn the_same_offer_twice_is_one_stream() {
    alone("the_same_offer_twice_is_one_stream", || {
        let (mut host, mut slow) = (boot(2), Slow::new(PAGE));
        launch(&mut host, 1, [0, 7, 7], &code(&[write(CODE, 10), LEAVE]));
        let mut offers = Vec::new();
        slow.serve(&mut host, |_, request| {
            if let Request::Open { offer, .. } = request {
                offers.push(*offer)
            }
        });
        assert_eq!(offers, [Offer(7)], "what it opens");
        assert_eq!(slow.closed.iter().map(Vec::len).collect::<Vec<_>>(), [10]);
        stop(host)
    })
}
/// The toy's `START` answers with the exit code of the child. This one has none, because it made a mistake.
#[test]
fn a_child_that_faults_is_no_success() {
    alone("a_child_that_faults_is_no_success", || {
        const CHILD: u64 = CODE + 4 * Step::LEN;
        const NOWHERE: u64 = 1 << 40;
        let own = [
            write(CODE, 10),
            Step::Call([START, CHILD, Step::LEN]),
            // As long as it takes that for a success, it writes one more line and starts another child.
            Step::Until {
                back: 2,
                n: Refusal::NoStart as u64,
            },
            LEAVE,
        ];
        let child = Step::Load(NOWHERE);
        let (mut host, mut slow) = (boot(1), Slow::new(PAGE));
        launch(
            &mut host,
            1,
            [0, 1, 0],
            &code(&[&own, &[child][..]].concat()),
        );
        // It is over, or it waits for room.
        let sends = slow.keep(&mut host, |_, asked| matches!(asked, Request::Send { .. }));
        kill(&mut host, 1);
        for send in sends {
            slow.take(&mut host, send)
        }
        serve(&mut host, &mut slow);
        let ended = [(1, News::Loaded), (1, EXITED)];
        assert_eq!(slow.news, ended, "it takes a child's fault for a success");
        stop(host)
    })
}
/// The toy's `START_INSIDE` answers with the exit code of the child, or refuses one that makes a mistake and one that is too long to load.
#[test]
fn a_child_in_the_same_container_says_how_it_ended() {
    alone("a_child_in_the_same_container_says_how_it_ended", || {
        const CHILD: u64 = CODE + 4 * Step::LEN;
        const NOWHERE: u64 = 1 << 40;
        let refuses = Refusal::NoStart as u64;
        let cases = [
            (Step::Call([EXIT, 7, 0]), Step::LEN, 7),
            (Step::Load(NOWHERE), Step::LEN, refuses),
            (Step::Call([EXIT, 7, 0]), MAX_CODE as u64 + 1, refuses),
        ];
        let (mut host, mut slow) = (boot(1), Slow::new(PAGE));
        for (job, (child, len, n)) in (1..).zip(cases) {
            let own = [
                write(CODE, 10),
                Step::Call([START_INSIDE, CHILD, len]),
                // As long as it gets another answer, it writes one more line and starts another child.
                Step::Until { back: 2, n },
                LEAVE,
            ];
            let both = [&own, &[child][..]].concat();
            launch(&mut host, job, [0, 1, 0], &code(&both));
            // It is over, or it waits for room.
            let sends = slow.keep(&mut host, |_, asked| matches!(asked, Request::Send { .. }));
            kill(&mut host, job);
            for send in sends {
                slow.take(&mut host, send)
            }
            serve(&mut host, &mut slow);
            let ended = [(job, News::Loaded), (job, EXITED)];
            assert_eq!(slow.news, ended, "it gets another answer than {n}");
            slow.news.clear()
        }
        stop(host)
    })
}
/// The host hears that the program is over when it has the program's bytes. Its child may still write more.
#[test]
fn a_child_that_keeps_stdout_doesnt_hold_the_report() {
    alone("a_child_that_keeps_stdout_doesnt_hold_the_report", || {
        let (mut host, mut slow) = (boot(2), Slow::new(PAGE));
        launch(
            &mut host,
            1,
            [0, 1, 0],
            &code(&[STUCK_CHILD, write(CODE, 10), LEAVE]),
        );
        serve(&mut host, &mut slow);
        assert_eq!(
            slow.news,
            [(1, News::Loaded), (1, EXITED)],
            "its child is still there"
        );
        assert_eq!(slow.closed.len(), 0, "the child has the stream");
        stop_beside(&mut host);
        serve(&mut host, &mut slow);
        assert_eq!(slow.closed.iter().map(Vec::len).collect::<Vec<_>>(), [10]);
        host.wait_for_the_end()
    })
}
/// The program leaves, and its copy is on another CPU, in the middle of its own steps. The host hears of the end once
/// that one has gone too.
#[test]
fn the_job_ends_with_its_last_process() {
    alone("the_job_ends_with_its_last_process", || {
        let (mut host, mut slow) = (boot(2), Slow::new(PAGE));
        // The copy goes back to the first step.
        let steps = [
            Step::Load(THERE),
            Step::Load(HERE),
            Step::Call([FORK, 0, 0]),
            Step::Until { back: 3, n: 1 },
            Step::Load(WAIT),
            LEAVE,
        ];
        host.hold(HERE);
        launch(&mut host, 1, [0, 1, 0], &code(&steps));
        serve(&mut host, &mut slow);
        only_one_is_at(&host, HERE);
        host.hold(THERE);
        host.hold(WAIT);
        host.let_go(HERE);
        serve(&mut host, &mut slow);
        assert_eq!(host.held().len(), 2, "both programs run");
        host.let_go(WAIT);
        serve(&mut host, &mut slow);
        only_one_is_at(&host, THERE);
        let loaded = (1, News::Loaded);
        assert_eq!(
            slow.news,
            [loaded],
            "a child still runs, and the job is over"
        );
        host.let_go(THERE);
        serve(&mut host, &mut slow);
        assert_eq!(slow.news, [loaded, (1, EXITED)]);
        stop(host)
    })
}
/// Nobody has the personality, and the host hasn't said yet whether it opens the streams. So it can't hear of the
/// failure. Meanwhile the control thread goes on.
#[test]
fn a_failed_launch_holds_up_nobody() {
    alone("a_failed_launch_holds_up_nobody", || {
        let (mut host, mut slow) = (boot(2), Slow::new(PAGE));
        launch_as(
            &mut host,
            PersonalityName::of(b"nobody"),
            1,
            [0, 1, 2],
            STUCK,
        );
        let opens = slow.keep(&mut host, |_, _| true);
        let is_open = |asked: &Request| matches!(asked, Request::Open { .. });
        assert!(
            opens.len() == 2 && opens.iter().all(|open| is_open(&open.request)),
            "{opens:?}"
        );
        launch(&mut host, 2, [0, 3, 0], &code(&[LEAVE]));
        serve(&mut host, &mut slow);
        assert_eq!(
            slow.news,
            [(2, News::Loaded), (2, EXITED)],
            "the first launch is stuck"
        );
        for open in opens {
            slow.take(&mut host, open)
        }
        serve(&mut host, &mut slow);
        let nobody = News::NotStarted(StartError::NoPersonality);
        assert_eq!(slow.news[2..], [(1, nobody)]);
        stop(host)
    })
}
/// One waits for its child, one for the host, one still loads, and one is over and has left a child.
#[test]
fn stop_ends_everything_and_halts() {
    alone("stop_ends_everything_and_halts", || {
        let (mut host, mut slow) = (boot(2), Slow::new(PAGE));
        let write = [&fill()[..], &[LEAVE]].concat();
        let programs = [
            code(&[SLEEP]),
            code(&write),
            STUCK.to_vec(),
            code(&[STUCK_CHILD, LEAVE]),
        ];
        for (job, code) in (1..).zip(programs) {
            launch(&mut host, job, [0, job, 0], &code);
        }
        let sends = slow.keep(&mut host, |_, asked| matches!(asked, Request::Send { .. }));
        slow.news.clear();
        stop_beside(&mut host);
        for send in sends {
            slow.take(&mut host, send)
        }
        serve(&mut host, &mut slow);
        slow.news.sort_by_key(|(job, _)| *job);
        assert_eq!(slow.news, [(1, KILLED), (2, KILLED), (3, NEVER_RAN)]);
        assert_eq!(slow.closed.len(), 4, "streams that the kernel has closed");
        host.wait_for_the_end()
    })
}
/// A program is about to start a child, and `Stop` comes first. When the child would come, nobody looks for
/// programs any more.
#[test]
fn a_stop_beside_a_launch() {
    alone("a_stop_beside_a_launch", || {
        const CHILD: u64 = CODE + 4 * Step::LEN;
        let start = Step::Call([START_BESIDE, CHILD, Step::LEN]);
        starts_beside_a_stop(&[start, LEAVE, SLEEP], CHILD)
    })
}
/// The child is there, and has no thread yet. `Stop` finds it, and has nobody to tell.
#[test]
fn a_stop_before_a_child_has_a_thread() {
    alone("a_stop_before_a_child_has_a_thread", || {
        starts_beside_a_stop(&[STUCK_CHILD, LEAVE], Host::NEW_STACK)
    })
}
/// Three CPUs. A program is about to start a child, as above, and goes on once `Stop` has ended the first of the
/// others. So the child comes while `Stop` still looks for programs, or just after that.
#[test]
fn a_child_comes_while_programs_are_ended() {
    alone("a_child_comes_while_programs_are_ended", || {
        const CHILD: u64 = CODE + 4 * Step::LEN;
        let start = Step::Call([START_BESIDE, CHILD, 2 * Step::LEN]);
        // The child sleeps for ever. Nobody else passes the token.
        let steps = [&APART[..], &[start, LEAVE, PASS_ON, PASS_ON]].concat();
        let (mut host, mut slow) = apart_on(3, &code(&steps));
        host.hold(CHILD);
        host.let_go(NEXT);
        serve(&mut host, &mut slow);
        only_one_is_at(&host, CHILD);
        stop_beside(&mut host);
        slow.serve_until(&mut host, BESIDE, NEVER_RAN);
        only_one_is_at(&host, CHILD);
        host.let_go(CHILD);
        serve(&mut host, &mut slow);
        assert_eq!(slow.news[2..], [(1, KILLED)]);
        host.wait_for_the_end()
    })
}
/// `there` is where the program is held while it starts its child. It comes there earlier too, before `WAIT`.
fn starts_beside_a_stop(steps: &[Step], there: u64) {
    let (mut host, mut slow) = apart(&code(&[&APART, steps].concat()));
    host.hold(there);
    host.let_go(NEXT);
    serve(&mut host, &mut slow);
    only_one_is_at(&host, there);
    stop_beside(&mut host);
    serve(&mut host, &mut slow);
    let heard = [(1, News::Loaded), (BESIDE, NEVER_RAN)];
    assert_eq!(slow.news, heard, "the stop comes while it starts its child");
    only_one_is_at(&host, there);
    host.let_go(there);
    serve(&mut host, &mut slow);
    assert_eq!(slow.news[2..], [(1, KILLED)]);
    host.wait_for_the_end()
}

/// What the host knows of a job in [`kills_at_any_time`].
struct Known {
    /// How many lines the program and its child write, if that is all that they do.
    lines: [u64; 2],
    killed: bool,
    over: bool,
}
struct Crowd {
    host: Host,
    dice: Dice,
    /// The first is number 1.
    jobs: Vec<Known>,
    /// Its streams' offers have the job's number.
    open: BTreeMap<u32, (u32, Vec<u8>)>,
    kept: Vec<Asked>,
}
impl Crowd {
    fn running(&self) -> usize {
        self.jobs.iter().filter(|known| !known.over).count()
    }
    fn launch(&mut self) {
        let mut lines = [0; 2];
        let compute = Step::Repeat {
            back: 1,
            times: 5_000,
        };
        let code = match self.dice.below(6) {
            0 => STUCK.to_vec(),
            // It hears that no child can start, if the machine is to stop just then.
            1 => code(&[SLEEP, LEAVE]),
            2 => code(&[Step::Load(WAIT), compute, LEAVE]),
            3 => code(&[STUCK_CHILD, LEAVE]),
            _ => {
                lines = [1 + self.dice.below(300), self.dice.below(3) * 100].map(|n| n as u64);
                writers(lines[0], lines[1])
            }
        };
        self.jobs.push(Known {
            lines,
            killed: false,
            over: false,
        });
        let job = self.jobs.len() as u32;
        launch(&mut self.host, job, [0, job, 0], &code)
    }
    /// Any of them, whether it's over or not.
    fn kill(&mut self) {
        let one = self.dice.below(self.jobs.len());
        self.jobs[one].killed = true;
        kill(&mut self.host, one as u32 + 1)
    }
    /// Takes a request, or answers one of those that it has. False if there is neither.
    fn step(&mut self) -> bool {
        if self.kept.is_empty() || self.dice.below(3) > 0 {
            if let Some(asked) = self.host.next_request() {
                self.kept.push(asked);
                return true;
            }
            if self.kept.is_empty() {
                return false;
            }
        }
        let asked = self.kept.swap_remove(self.dice.below(self.kept.len()));
        let mut reply = DONE;
        match asked.request {
            Request::Open { stream, offer } => {
                self.open.insert(stream.0, (offer.0, Vec::new()));
            }
            Request::Send { stream, .. } => {
                let mut taken = 0;
                // Often it looks again, and there may be more. Meanwhile, the program may be killed.
                loop {
                    let mut bytes = self.host.waiting(&asked, taken);
                    let least = usize::from(taken == 0);
                    bytes.truncate(least + self.dice.below(bytes.len() + 1 - least));
                    let (_, all) = self.open.get_mut(&stream.0).expect("a stream that is open");
                    all.extend(&bytes);
                    taken += bytes.len();
                    if self.dice.below(2) == 0 {
                        break;
                    }
                }
                reply = took(taken)
            }
            Request::Close { stream, .. } => {
                let (job, all) = self.open.remove(&stream.0).expect("a stream that is open");
                let known = &self.jobs[job as usize - 1];
                // Also those of a program that was killed.
                assert!(are_whole(&all), "a line is torn");
                let [(own, wanted), child] = sorted(&all, known.lines[0], known.lines[1]);
                assert!(wanted.starts_with(&own) && (known.killed || own == wanted));
                assert!(child.1.starts_with(&child.0), "a child's lines");
            }
            Request::Report { job, news } => {
                let known = &mut self.jobs[job.0 as usize - 1];
                known.over = news != News::Loaded;
                let right = match news {
                    News::Loaded | EXITED => true,
                    KILLED | NEVER_RAN => known.killed,
                    News::Ended(_) | News::NotStarted(_) => false,
                };
                assert!(right, "{job:?} is {news:?}");
                let its = self.open.values().find(|(its, _)| *its == job.0);
                if let Some((_, all)) = its
                    && news == EXITED
                {
                    let [(own, wanted), _] = sorted(all, known.lines[0], known.lines[1]);
                    assert!(
                        own == wanted,
                        "the program is over, and its output isn't here"
                    )
                }
            }
            Request::Recv { .. } | Request::NextCommand { .. } => unreachable!("nobody reads"),
        }
        self.host.answer(asked, reply);
        true
    }
}
/// Programs of all kinds on four CPUs, up to 20 of them side by side. The host kills any of them at any time, and
/// answers in any order. In the end it stops the machine while they run.
#[test]
fn kills_at_any_time() {
    const JOBS: usize = if cfg!(miri) { 4 } else { 400 };
    // Miri takes long to go through it all.
    const RAM: usize = if cfg!(miri) { 14 << 20 } else { 64 << 20 };
    alone("kills_at_any_time", || {
        let mut all = Crowd {
            // Each stream has one page. In a longer one no writer would wait for room, and be killed there.
            host: in_pieces::<RAM, 1>(4),
            dice: Dice(4544),
            jobs: Vec::new(),
            open: BTreeMap::new(),
            kept: Vec::new(),
        };
        while all.jobs.len() < JOBS {
            if all.running() < 20 && all.dice.below(4) == 0 {
                all.launch()
            }
            if !all.jobs.is_empty() && all.dice.below(8) == 0 {
                all.kill()
            }
            if !all.step() {
                // The kernel sleeps, and the host owes it nothing.
                let waits = all.jobs.iter().any(|known| known.killed && !known.over);
                assert!(!waits, "a killed program never ends")
            }
        }
        let (over, killed) = (
            JOBS - all.running(),
            all.jobs.iter().filter(|known| known.killed),
        );
        println!("{over} are over, and {} were killed", killed.count());
        for known in &mut all.jobs {
            known.killed = true
        }
        stop_beside(&mut all.host);
        while all.step() {}
        assert_eq!(all.running(), 0, "programs that `Stop` has forgotten");
        assert_eq!(all.open.len(), 0, "streams that nobody has closed");
        all.host.wait_for_the_end()
    })
}

/// A personality whose programs take all the memory there is, and then their load is stuck.
struct Hoarder<S: Sys>(Toy<S>, Pool<Thread<S>>);
const HOARDER: PersonalityName = PersonalityName::of(b"hoarder");
/// Enough for the kernel, and not much for the hoarder to take each time.
const LITTLE: u64 = 18 << 20;
impl<S: Sys> Loads<S> for Hoarder<S>
where
    <S::A as Arch>::Regs: ToyRegs,
{
    /// Its payload says what it leaves to others.
    fn loads(
        &self,
        cx: &mut Cx<'_, S>,
        payload: &Bytes<S>,
        toy: &dyn ThreadRole<S>,
    ) -> Result<(), StartError> {
        let numbers = Cursor::new(payload).take::<[u64; 4]>();
        let numbers = numbers.expect("four numbers");
        let [apart, side_by_side, size, few] = numbers.map(|n| n as usize);
        let frames = if side_by_side == 0 {
            Free::Apart(apart)
        } else {
            Free::SideBySide(side_by_side)
        };
        let stuck = Bytes::new(&mut cx.at, STUCK)?;
        let mut all = Hoard::<S>::new(&mut cx.at, LITTLE);
        all.leave(&mut cx.at, frames, None, Some((size, few)));
        toy.load(cx, &stuck)
    }
}
impl<S: Sys> Named for Hoarder<S> {
    const NAME: PersonalityName = HOARDER;
}
impl<S: Sys> Personality<S> for Hoarder<S>
where
    <S::A as Arch>::Regs: ToyRegs,
{
    fn admit(
        &'static self,
        at: &mut At<'_, Top>,
        what: &Launch<S>,
    ) -> Result<Roles<S>, StartError> {
        let roles = self.0.admit(at, what)?;
        Thread::of(at, &self.1, roles, self)
    }
    fn audit(&self, idle: &mut AllIdle<'_, S>) -> Result<(), Finding> {
        self.0.audit(idle)
    }
}
/// How a launch went beside a program that has all the memory but for a little.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Went {
    Ran,
    /// It wanted a page of its program's, which nobody goes on without. So the largest program ended, and it ran.
    EndedTheOther,
    HadNoMemory,
}
/// A machine on which each launch finds just so much memory.
///
/// One CPU, or the control thread would give memory back while the program loads, and nobody could say where that
/// fails.
struct Tight {
    host: Host,
    slow: Slow,
    job: u32,
}
impl Tight {
    fn boot() -> Tight {
        let mut host = boot_with(1, LITTLE, |record, cpu| {
            run::<FakeCpu>(record, cpu, |kinds, at| {
                kinds.add(at, Hoarder(Toy::new(|| ()), Pool::new::<Real<FakeCpu>>()))?;
                kinds.add(at, Toy::new(|| ()))
            })
        });
        let mut slow = Slow::new(PAGE);
        // Until the control thread is there.
        serve(&mut host, &mut slow);
        Tight { host, slow, job: 0 }
    }
    /// A program with two outputs. How much its launch got, whether it got a stack, and how it went.
    /// Then a kill frees all the memory again.
    fn launch_with(&mut self, frames: Free, size: usize, few: usize) -> (u64, bool, Went) {
        let Tight { host, slow, job } = self;
        let left = (frames, size, few);
        let [apart, side_by_side] = match frames {
            Free::Apart(frames) => [frames, 0],
            Free::SideBySide(frames) => [0, frames],
        };
        let before = host.out();
        *job += 2;
        let words = [apart, side_by_side, size, few].map(|n| n as u64);
        launch_as(host, HOARDER, *job, [0; 3], bytes_of(&words));
        serve(host, slow);
        let had = host.counts();
        launch(host, *job + 1, [0, *job, *job + 1], &code(&[LEAVE]));
        serve(host, slow);
        let has = host.counts();
        let got = |what: Count| has[what as usize] - had[what as usize];
        kill(host, *job);
        serve(host, slow);
        let news: Vec<_> = slow.news.drain(..).collect();
        let the_other = (*job, NEVER_RAN);
        let own = |news| (*job + 1, news);
        let went = if news == [own(News::Loaded), own(EXITED), the_other] {
            Went::Ran
        } else if news == [the_other, own(News::Loaded), own(EXITED)] {
            Went::EndedTheOther
        } else if news == [own(News::NotStarted(StartError::NoMemory)), the_other] {
            Went::HadNoMemory
        } else {
            panic!("with {left:?}: {news:?}")
        };
        let what = "frames, pieces of the heap and kernel stacks";
        assert_eq!(host.out(), before, "{what}, with {left:?}");
        let memory = got(Count::PieceOut) + got(Count::FrameOut);
        (memory, got(Count::StackOut) != 0, went)
    }
}
/// Everything that a launch allocates, one after the other, isn't there. The host hears that, and nothing is lost.
/// No two frames are side by side, so each of its streams has one page.
#[test]
fn no_memory_for_a_launch_is_reported() {
    alone("no_memory_for_a_launch_is_reported", || {
        let mut tight = Tight::boot();
        let mut launch_with = |frames, size, few| tight.launch_with(Free::Apart(frames), size, few);
        let mut places = BTreeSet::new();
        let mut note = |(got, _, went): (u64, bool, Went)| {
            if went == Went::HadNoMemory {
                places.insert(got);
            }
        };
        // Nobody has left a stack yet. So the first launch that gets that far makes one, or hasn't the frames for it.
        // All later ones take that one again.
        let mut makes_a_stack = 0;
        loop {
            let launch = launch_with(makes_a_stack, 0, ENOUGH);
            note(launch);
            if launch.1 {
                break;
            }
            makes_a_stack += 1
        }
        let mut takes_a_stack = None;
        // Pieces of the heap, of any size. One that is missing isn't missed if there is a frame to cut. So this goes
        // through all of them once for each frame that the launch takes on the way.
        let mut frames = 0;
        let all = loop {
            let enough = launch_with(frames, 0, ENOUGH);
            note(enough);
            let (got, has_stack, went) = enough;
            if has_stack && takes_a_stack.is_none() {
                takes_a_stack = Some(frames)
            }
            for size in 0..SIZES {
                for few in 0..ENOUGH {
                    let with_few = launch_with(frames, size, few);
                    note(with_few);
                    // As far as with enough of them.
                    if with_few == enough {
                        break;
                    }
                }
            }
            if went == Went::Ran {
                break got;
            }
            frames += 1
        };
        let for_a_stack = KernelStack::PAGES + 1;
        assert_eq!(
            takes_a_stack.map(|frames| frames + for_a_stack),
            Some(makes_a_stack),
            "the frames and the table of the first stack"
        );
        // Without room for its payload, a launch still gets its job, or nobody could say so. Without room for its job,
        // it has its payload. So each time it has got something.
        // But for the last place, where it wants 128 bytes for a mapping. It has given as many back earlier, so they are on its own
        // CPU's drain list, and it waits for them (#4964).
        let each = (1..all - 1).collect();
        assert_eq!(places, each, "how much it had got each time that it failed");
        stop(tight.host)
    })
}
/// A launch fails for want of memory, and never for want of neighbours. But its streams take theirs first, 16 frames
/// each if those are there and side by side, and leave nothing for the rest of the launch. So then it needs more.
#[test]
fn the_streams_of_a_launch_take_theirs_first() {
    alone("the_streams_of_a_launch_take_theirs_first", || {
        let mut tight = Tight::boot();
        let mut enough = |frames| tight.launch_with(frames, 0, ENOUGH).2 == Went::Ran;
        // Its stack stays for all others.
        assert!(enough(Free::SideBySide(100)));
        let apart = (0..100).find(|n| enough(Free::Apart(*n)));
        let side_by_side = (0..100).find(|n| enough(Free::SideBySide(*n)));
        // One after the other, each takes the longest run that is there.
        let left = |mut frames: usize| {
            for _ in 0..2 {
                let most = frames.min(ROOM / PAGE);
                frames -= most.checked_ilog2().map_or(0, |n| 1 << n)
            }
            frames
        };
        let rest = apart.expect("a hundred are enough") - 2;
        let want = (0..100).find(|n| left(*n) >= rest);
        assert_eq!(side_by_side, want, "{apart:?} apart");
        assert!(want > apart, "the streams leave as much as they can");
        stop(tight.host)
    })
}

/// A personality whose programs share all their pages with a space that nobody runs in. A program without code takes
/// that space and all the memory, and is stuck.
struct Sharer<S: Sys>(Toy<S>, Pool<Thread<S>>, Locked<Shared<S>, ObjectL, S>);
struct Shared<S: Sys>(Option<Ref<Space<S>>>);
impl<S: Sys> Law for Shared<S> {
    /// Nobody waits for it.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
const SHARER: PersonalityName = PersonalityName::of(b"sharer");
impl<S: Sys> Loads<S> for Sharer<S>
where
    <S::A as Arch>::Regs: ToyRegs,
{
    fn loads(
        &self,
        cx: &mut Cx<'_, S>,
        payload: &Bytes<S>,
        toy: &dyn ThreadRole<S>,
    ) -> Result<(), StartError> {
        if payload.is_empty() {
            let _shared = self.2.with(&mut cx.at, |shared, _| shared.0.take());
            let mut all = Hoard::<S>::new(&mut cx.at, LITTLE);
            all.leave(&mut cx.at, Free::Apart(0), None, None);
            return toy.load(cx, payload);
        }
        toy.load(cx, payload)?;
        let shared = cx.space.duplicate(&mut cx.at, &cx.me, |_| Goes::Too);
        let shared = shared.or(Err(StartError::NoMemory))?;
        let old = self.2.with(&mut cx.at, |known, _| known.0.replace(shared));
        assert!(old.is_none(), "one program shares its pages at a time");
        Ok(())
    }
}
impl<S: Sys> Named for Sharer<S> {
    const NAME: PersonalityName = SHARER;
}
impl<S: Sys> Personality<S> for Sharer<S>
where
    <S::A as Arch>::Regs: ToyRegs,
{
    fn admit(
        &'static self,
        at: &mut At<'_, Top>,
        what: &Launch<S>,
    ) -> Result<Roles<S>, StartError> {
        let roles = self.0.admit(at, what)?;
        Thread::of(at, &self.1, roles, self)
    }
    fn audit(&self, idle: &mut AllIdle<'_, S>) -> Result<(), Finding> {
        self.0.audit(idle)
    }
}
/// A program writes to a page that it shares, and there is no memory for a page of its own. It ends, and the host
/// hears why. Nothing is lost, and the next one that does the same goes on, because there is memory again.
///
/// One CPU, or the control thread would give memory back after the other program has taken it all. The program waits
/// in a call meanwhile: the stream is full, so its last byte has no room until the host has taken the first page.
#[test]
fn no_memory_for_a_page_ends_the_program() {
    alone("no_memory_for_a_page_ends_the_program", || {
        let mut host = boot_with(1, LITTLE, |record, cpu| {
            run::<FakeCpu>(record, cpu, |kinds, at| {
                kinds.add(
                    at,
                    Sharer(
                        Toy::new(|| ()),
                        Pool::new::<Real<FakeCpu>>(),
                        Locked::new(Shared(None)),
                    ),
                )
            })
        });
        let mut slow = Slow::new(PAGE);
        serve(&mut host, &mut slow);
        let its_stack = CODE + PAGE as u64;
        let stores = Step::Store(its_stack, 1);
        let full = Step::Repeat {
            back: 1,
            times: (ROOM / PAGE - 1) as u64,
        };
        let code = code(&[write(CODE, PAGE), full, write(CODE, 1), stores, LEAVE]);
        for (job, hoards_first, end) in [(1, true, How::OutOfMemory), (3, false, How::Exited)] {
            launch_as(&mut host, SHARER, job, [0, job, 0], &code);
            let mut sends = slow.keep(&mut host, |_, asked| matches!(asked, Request::Send { .. }));
            let hoard = |host: &mut Host, slow: &mut Slow| {
                launch_as(host, SHARER, job + 1, [0; 3], STUCK);
                serve(host, slow)
            };
            if hoards_first {
                hoard(&mut host, &mut slow)
            }
            slow.take(&mut host, sends.pop().expect("it writes"));
            serve(&mut host, &mut slow);
            if !hoards_first {
                hoard(&mut host, &mut slow)
            }
            let ended = News::Ended(End { how: end, code: 0 });
            assert_eq!(slow.news, [(job, News::Loaded), (job, ended)]);
            kill(&mut host, job + 1);
            serve(&mut host, &mut slow);
            assert_eq!(slow.news.pop(), Some((job + 1, NEVER_RAN)));
            slow.news.clear()
        }
        stop(host)
    })
}

/// Once a running clock has been stopped, its threads are gone and `let_the_clock_run` refuses to restart it.
#[test]
fn a_stopped_clock_cannot_run_again() {
    stops(
        "a_stopped_clock_cannot_run_again",
        "a clock that was stopped cannot run again",
        || {
            let mut host = boot(1);
            host.let_the_clock_run();
            host.stop_the_clock();
            host.let_the_clock_run();
        },
    )
}
