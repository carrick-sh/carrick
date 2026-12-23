//! Many jobs at once, and killed ones. The kernel is the one that ships, on the fake CPU, and the host answers
//! when a test says so. The programs are the toy's.
//!
//! At the end of each machine the kernel looks itself whether every program, job, slot and stream is back. And
//! [`Host::wait_for_the_end`] wants every frame, object and kernel stack.
use carrick_ladder::{
    alone::alone,
    fake_cpu::{Host, Step},
    hosted::{
        CODE, DONE, EXITED, HERE, LEAVE, PAGE, Slow, THERE, WAIT, boot, code, kill, launch,
        only_one_is_at, page, refused, stop, stop_beside, write,
    },
    toy::{Refusal, START, START_BESIDE},
};
use carrick_wire::{
    Command, End, HostError, How, JobId, News, Offer, PersonalityName, Request, StartError, Verb,
};

const KILLED: News = News::Ended(End {
    how: How::Killed,
    code: 0,
});
const NEVER_RAN: News = News::NotStarted(StartError::Killed);
/// A program without code, whose load is stuck.
const STUCK: &[u8] = &[];
/// It computes, and never calls the kernel.
const COMPUTE: [Step; 2] = [Step::Load(WAIT), Step::Until { back: 1, n: 1 }];
/// Waits for its child, whose load is stuck.
const SLEEP: Step = Step::Call([START, CODE, 0]);

/// A load that waits for ever holds up nobody, and a kill reaches it.
#[test]
fn a_stuck_load_can_be_killed() {
    alone("a_stuck_load_can_be_killed", || {
        let mut host = boot(2);
        let mut slow = Slow::new(PAGE);
        launch(&mut host, 1, [0, 1, 0], STUCK);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news, [], "it loads for ever");
        launch(&mut host, 2, [0, 2, 0], &code(&[LEAVE]));
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news, [(2, News::Loaded), (2, EXITED)]);
        kill(&mut host, 1);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news[2..], [(1, NEVER_RAN)]);
        stop(host)
    })
}
#[test]
fn a_program_that_computes_can_be_killed() {
    alone("a_program_that_computes_can_be_killed", || {
        let mut host = boot(2);
        let mut slow = Slow::new(PAGE);
        launch(&mut host, 1, [0, 1, 0], &code(&COMPUTE));
        slow.serve_until(&mut host, 1, News::Loaded);
        kill(&mut host, 1);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news, [(1, News::Loaded), (1, KILLED)]);
        stop(host)
    })
}
/// Each CPU has a program that computes. A command stops one of them at once, and the control thread runs there.
#[test]
fn a_command_gets_a_cpu() {
    alone("a_command_gets_a_cpu", || {
        let mut host = boot(1);
        let mut slow = Slow::new(PAGE);
        // It comes to one place after the other, for ever.
        let compute = [
            Step::Load(WAIT),
            Step::Load(HERE),
            Step::Until { back: 2, n: 1 },
        ];
        let mut says = |job: u32, command: fn(&mut Host)| {
            host.hold(WAIT);
            launch(&mut host, job, [0, 1, 0], &code(&compute));
            slow.serve(&mut host, |_, _| ());
            only_one_is_at(&host, WAIT);
            host.hold(HERE);
            command(&mut host);
            host.let_go(WAIT);
            slow.serve(&mut host, |_, _| ());
            assert_eq!(
                host.held(),
                [],
                "the program goes on, and nobody hears the host"
            );
            host.let_go(HERE);
            assert_eq!(slow.news, [(job, News::Loaded), (job, KILLED)]);
            slow.news.clear()
        };
        says(1, |host| kill(host, 1));
        says(2, stop_beside);
        host.wait_for_the_end()
    })
}

/// The host has taken nothing, and the program waits for room. It ends at once, and the host hears of that only
/// when it has all that the program wrote.
#[test]
fn a_kill_doesnt_wait_for_the_host() {
    alone("a_kill_doesnt_wait_for_the_host", || {
        let mut host = boot(2);
        let mut slow = Slow::new(1000);
        let again = Step::Repeat { back: 1, times: 9 };
        let code = code(&[write(CODE, PAGE), again, LEAVE]);
        let mut took_all = page(&code);
        launch(&mut host, 1, [0, 1, 0], &code);
        let mut send = None;
        while let Some(asked) = host.next_request() {
            if let Request::Send { .. } = asked.request {
                assert!(send.replace(asked).is_none(), "one at a time");
            } else {
                slow.take(&mut host, asked)
            }
        }
        // It has a thread, a process and a space, and all of that goes now.
        let before = host.out();
        kill(&mut host, 1);
        assert!(host.next_request().is_none(), "the host hasn't taken the bytes");
        let [frames, objects, stacks] = host.out();
        assert!(frames < before[0] && objects < before[1], "the program is still there");
        assert_eq!(stacks, before[2] - 1);
        slow.take(&mut host, send.expect("it writes"));
        slow.serve(&mut host, |slow, request| {
            if let Request::Report { .. } = request {
                let has: usize = slow.open.values().chain(&slow.closed).map(Vec::len).sum();
                assert_eq!(has, PAGE, "the program is over, and its output isn't here")
            }
        });
        assert_eq!(slow.news, [(1, News::Loaded), (1, KILLED)]);
        took_all.truncate(PAGE);
        assert!(slow.closed == [took_all], "the output is wrong");
        stop(host)
    })
}
/// A program is killed while it copies its line, and its child waits for the same stream. The child gets its turn,
/// and all that it writes comes.
#[test]
fn a_killed_writer_leaves_its_room() {
    alone("a_killed_writer_leaves_its_room", || {
        let child = code(&[write(CODE, 100), LEAVE]);
        let start = [START_BESIDE, CODE + 4 * Step::LEN, child.len() as u64];
        let own = [
            Step::Call(start),
            write(HERE, 50),
            Step::Load(THERE),
            LEAVE,
        ];
        let code = [code(&own), child.clone()].concat();
        let mut host = boot(2);
        let mut slow = Slow::new(PAGE);
        host.hold(HERE);
        host.hold(THERE);
        launch(&mut host, 1, [0, 1, 0], &code);
        slow.serve(&mut host, |_, _| ());
        only_one_is_at(&host, HERE);
        kill(&mut host, 1);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.sent, 0, "the child waits until the program has copied");
        host.let_go(HERE);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(host.held(), [], "a killed program goes on");
        assert_eq!(slow.news, [(1, News::Loaded), (1, KILLED)]);
        let all = [&[0; 50][..], &page(&child)[..100]].concat();
        assert_eq!(slow.closed, [all], "the child never got its turn");
        stop(host)
    })
}
/// Once its program is over and the host hasn't all the bytes, once while the report is on its way, and once long
/// after that.
#[test]
fn a_kill_for_a_finished_job_is_no_mistake() {
    alone("a_kill_for_a_finished_job_is_no_mistake", || {
        let mut host = boot(2);
        let mut slow = Slow::new(PAGE);
        launch(&mut host, 1, [0, 1, 0], &code(&[write(CODE, 100), LEAVE]));
        let mut kept = Vec::new();
        while let Some(asked) = host.next_request() {
            let ends = matches!(asked.request, Request::Report { news: EXITED, .. });
            if ends || matches!(asked.request, Request::Send { .. }) {
                kill(&mut host, 1);
                assert!(host.next_request().is_none(), "the program is over already");
                kept.push(asked);
            } else {
                slow.take(&mut host, asked)
            }
            if ends || host.next_request_waits() {
                // placeholder
            }
        }
        stop(host)
    })
}
