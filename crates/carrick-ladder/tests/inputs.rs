//! Standard input, with a host that brings bytes when a test says so, or never. The kernel is the one that ships, on the fake
//! CPU. The programs are the toy's.
use carrick_arch::{CpuId, PAGE, Pages, Rights, Ticks, UserVa, VaRange};
use carrick_kernel::{
    AllIdle, Ask, Cx, Exiting, Finding, Kill, LastOut, Launch, Maker, Named, Personality, Process,
    ProcessRole, Real, Roles, StallReport, Stream, StreamEnd, ThreadRole, run,
};
use carrick_ladder::{
    alone::alone,
    fake_cpu::{Asked, FakeCpu, Host, Step, stops_at},
    hoard::{Free, Hoard},
    hosted::{
        CODE, DONE, Dice, EXITED, HERE, KILLED, LEAVE, ROOM, Slow, THERE, WAIT, boot, boot_with,
        code, in_pieces, kill, launch, launch_as, only_one_is_at, refused, stop, write,
    },
    toy::{AWAIT, COPY, COPY_NOW, KILL, Refusal, START_BESIDE},
};
use carrick_mem::{
    Allowed, Bytes, Goes, Mapped, Mark, NewMapping, Pool, Pooled, Ref, Sys, TakeError, Transfer,
    UserRange, as_dyn,
};
use carrick_sync::{
    At, Drain, Ended, FamilyL, Gate, Killed, Law, Level, Locked, ObjectL, State, Top, Until,
};
use carrick_wire::{
    Count, Cursor, End, HostError, How, News, PersonalityName, Request, StartError, bytes_of,
};
use std::{collections::VecDeque, iter, sync::Mutex};

/// The toy's second page, and where that ends.
const BUFFER: u64 = CODE + 4096;
const END: u64 = BUFFER + 4096;
/// Where nobody but a reader that a test wants to hold has its buffer.
const HELD: u64 = BUFFER + 1024;
const LOADED: (u32, News) = (1, News::Loaded);

const fn copy(by: u64, len: usize) -> Step {
    Step::Call([COPY, by, len as u64])
}
const fn copy_now(by: u64, len: usize) -> Step {
    Step::Call([COPY_NOW, by, len as u64])
}
/// Reads a byte. Then its own steps, and beside them those of a program that it starts first. Both have the same streams.
///
/// While a CPU is held, it hears no answer. After that byte, nothing depends on any but the host's bytes.
fn beside(own: &[Step], child: &[Step]) -> Vec<u8> {
    let child = code(child);
    let at = CODE + (own.len() as u64 + 2) * Step::LEN;
    let start = Step::Call([START_BESIDE, at, child.len() as u64]);
    [code(&[copy(BUFFER, 1), start]), code(own), child].concat()
}
/// Launches those two, and the first one gets its byte.
fn launch_both(host: &mut Host, slow: &mut Slow, job: u32, program: &[u8]) {
    launch(host, job, [1, 2, 0], program);
    let recv = slow.keep_the_recv(host);
    host.brings(recv, b"1")
}
/// So many requests are out whose answers no CPU has seen, but for the question for a command.
fn unheard(host: &Host) -> u64 {
    let counts = host.counts();
    let [sent, seen] = [Count::Request, Count::Reply].map(|count| counts[count as usize]);
    sent - seen - 1
}
fn is_recv(_: &Slow, request: &Request) -> bool {
    matches!(request, Request::Recv { .. })
}

/// Two programs read from one input, each as much as it likes, and the host brings as much as it likes. Each byte comes once.
#[test]
fn every_byte_once() {
    const WORDS: u64 = if cfg!(miri) { 500 } else { 20_000 };
    const WORD: usize = 8;
    alone("every_byte_once", || {
        // A ring of one page. So it begins again often.
        let mut host = in_pieces::<{ 14 << 20 }, 1>(2);
        let until_the_end = Step::Until { back: 1, n: 0 };
        let program = beside(
            &[copy(BUFFER, 40 * WORD), until_the_end, LEAVE],
            &[copy(BUFFER, 13 * WORD), until_the_end, LEAVE],
        );
        let mut slow = Slow::new(4096);
        slow.input.push_back(b"1".to_vec());
        let mut left: Vec<u8> = (0..WORDS).flat_map(|n| bytes_of(&n).to_vec()).collect();
        let mut dice = Dice(1);
        while !left.is_empty() {
            let some = WORD * (1 + dice.below(700));
            let rest = left.split_off(some.min(left.len()));
            slow.input.push_back(left);
            left = rest
        }
        launch(&mut host, 1, [1, 2, 0], &program);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news, [LOADED, (1, EXITED)]);
        let all = slow.closed.concat();
        let mut left = Cursor::new(&all[1..]);
        let mut words: Vec<u64> = iter::from_fn(|| left.take()).collect();
        words.sort_unstable();
        assert!(
            words.into_iter().eq(0..WORDS),
            "a byte is lost, or came twice"
        );
        stop(host)
    })
}
/// The host never hears that a program might read one day. It could take bytes from somebody else that the program never
/// wants. And it hears nothing before it has opened the stream.
#[test]
fn nobody_asks_before_somebody_reads() {
    alone("nobody_asks_before_somebody_reads", || {
        let (mut host, mut slow) = (boot(1), Slow::new(ROOM));
        host.hold(WAIT);
        host.hold(HERE);
        let steps = [Step::Load(WAIT), copy(BUFFER, 100), Step::Load(HERE), LEAVE];
        launch(&mut host, 1, [1, 2, 0], &code(&steps));
        let is_open = |_: &Slow, request: &Request| matches!(request, Request::Open { .. });
        let opens = slow.keep(&mut host, is_open);
        only_one_is_at(&host, WAIT);
        host.let_go(WAIT);
        assert!(host.next_request().is_none(), "the stream isn't open yet");
        for open in opens {
            slow.take(&mut host, open)
        }
        let recv = slow.keep_the_recv(&mut host);
        host.brings(recv, b"five!");
        slow.serve(&mut host, |slow, request| {
            assert!(!is_recv(slow, request), "nobody has read since")
        });
        only_one_is_at(&host, HERE);
        host.let_go(HERE);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.closed.concat(), b"five!");
        stop(host)
    });
}
/// Somebody waits for bytes, and it's their turn. They are killed, and then the bytes come. The next one gets them, and the host
/// isn't asked again.
#[test]
fn a_reader_is_killed_and_the_next_gets_its_bytes() {
    alone("a_reader_is_killed_and_the_next_gets_its_bytes", || {
        let (mut host, mut slow) = (boot(2), Slow::new(ROOM));
        let program = beside(
            &[
                Step::Load(WAIT),
                Step::Call([KILL, 0, 0]),
                copy(BUFFER, 100),
                LEAVE,
            ],
            &[copy(BUFFER, 100), LEAVE],
        );
        host.hold(WAIT);
        launch_both(&mut host, &mut slow, 1, &program);
        let recv = slow.keep_the_recv(&mut host);
        only_one_is_at(&host, WAIT);
        host.let_go(WAIT);
        slow.serve(&mut host, |_, _| ());
        host.brings(recv, b"for the next one");
        slow.serve(&mut host, |_, _| ());
        assert_eq!(
            slow.closed.concat(),
            b"1for the next one",
            "it never got its turn"
        );
        assert_eq!(slow.news, [LOADED, (1, EXITED)]);
        stop(host)
    })
}
/// Who writes first of two programs that read from one input and write to one output. The other one comes meanwhile, and has to wait.
#[derive(Clone, Copy, Debug)]
enum FirstOut {
    /// The one that has also read first.
    TheReader,
    /// The one that waited for the reader. It writes its first byte once more before it reads.
    TheOther,
}
/// One copies out of the ring, and another one waits for its turn. What the first one has copied is gone for the second one. If the
/// first one is killed meanwhile, the second one still gets its turn.
///
/// Then both write what they have. The test forces each order there, as a kill shows something else in each (#5354). **Without
/// a kill no byte is lost.** Whoever is killed and has its turn still writes all it has. But if it has to wait for one, it never
/// writes, and what it had read is gone with it.
#[test]
fn only_one_copies_at_a_time() {
    use FirstOut::{TheOther, TheReader};
    let rounds: [(FirstOut, bool, &str); 4] = [
        (TheReader, false, "1firstsecond"),
        (TheReader, true, "1firstsecond"),
        (TheOther, false, "11firstsecond"),
        (TheOther, true, "11second"),
    ];
    alone("only_one_copies_at_a_time", || {
        let mut host = boot(2);
        for (job, (first_out, is_killed, wanted)) in (1..).zip(rounds) {
            let round =
                format!("{first_out:?} writes first, and the reader is killed: {is_killed}");
            let mut slow = Slow::new(ROOM);
            let nothing = Step::Load(WAIT + 8);
            let kill = if is_killed {
                Step::Call([KILL, 0, 0])
            } else {
                nothing
            };
            let writes = match first_out {
                TheReader => nothing,
                TheOther => write(BUFFER, 1),
            };
            let program = beside(
                &[Step::Load(WAIT), kill, writes, copy(BUFFER, 100), LEAVE],
                &[copy(HELD, 5), LEAVE],
            );
            host.hold(WAIT);
            launch_both(&mut host, &mut slow, job, &program);
            host.hold(HELD);
            let recv = slow.keep_the_recv(&mut host);
            host.brings(recv, b"firstsecond");
            slow.serve(&mut host, |_, _| ());
            assert_eq!(host.held().len(), 2, "one copies, and one is on its way");
            // From here on, the other one stops in the middle of its next copy, whichever way that goes.
            host.hold(BUFFER);
            host.let_go(WAIT);
            slow.serve(&mut host, |_, _| ());
            match first_out {
                TheReader => {
                    let one = host.held().len() == 1;
                    assert!(one, "both copy out of the ring at once: {round}");
                    // It has read, and stops again as it writes. The other one has its turn to read by then.
                    host.let_one_pass(HELD);
                    slow.serve(&mut host, |_, _| ());
                    let both = host.held().len() == 2;
                    assert!(both, "the second one never got its turn: {round}");
                    // It has read too, and waits at the output.
                    host.let_go(BUFFER);
                    slow.serve(&mut host, |_, _| ());
                    only_one_is_at(&host, HELD);
                    host.let_go(HELD);
                }
                TheOther => {
                    assert_eq!(host.held().len(), 2, "one reads, and one writes: {round}");
                    // It has read, and waits at the output, or is dead.
                    host.let_go(HELD);
                    slow.serve(&mut host, |_, _| ());
                    only_one_is_at(&host, BUFFER);
                    host.let_go(BUFFER);
                }
            }
            slow.serve(&mut host, |_, _| ());
            let news = [(job, News::Loaded), (job, EXITED)];
            let turn = "the second one never got its turn";
            assert_eq!(slow.news, news, "{turn}: {round}");
            let all = slow.closed.concat();
            let all = String::from_utf8_lossy(&all);
            assert_eq!(all, wanted, "other bytes came out: {round}");
        }
        stop(host)
    })
}
/// The host answers one request just as the CPU is about to ring for another one. By then the CPU has looked for answers, and it has to
/// look again. Nothing else ever comes: the second request has no answer. So if the CPU cleared its note only now, the first program would
/// wait for ever.
///
/// The second request is the report of a container that is over. After any other one a program runs, or the CPU leaves the last one's
/// space, and then it looks once more anyway.
#[test]
fn an_answer_as_its_cpu_rings_is_heard() {
    alone("an_answer_as_its_cpu_rings_is_heard", || {
        let (mut host, mut slow) = (boot(1), Slow::new(ROOM));
        // One answer at a time, and only once the kernel sleeps. So none meets a CPU that is still about to look, but for the one below.
        let mut only = |host: &mut Host, is_it: fn(&Request) -> bool| {
            let (mut asked, mut it) = (VecDeque::new(), None);
            loop {
                asked.extend(iter::from_fn(|| host.next_request()));
                if let Some(at) = asked.iter().position(|one| is_it(&one.request)) {
                    it = asked.remove(at)
                }
                match asked.pop_front() {
                    Some(another) => slow.take(host, another),
                    None => return it.expect("nobody has heard the answer"),
                }
            }
        };
        assert!(host.next_request().is_none(), "it wants only a command");
        launch(&mut host, 1, [1, 0, 0], &code(&[copy(BUFFER, 100), LEAVE]));
        let recv = only(&mut host, |one| matches!(one, Request::Recv { .. }));
        launch(&mut host, 2, [1, 0, 0], &code(&[LEAVE]));
        let close = only(&mut host, |one| matches!(one, Request::Close { .. }));
        host.hold_bell(CpuId(0));
        host.answer(close, DONE);
        assert!(
            host.next_request().is_none(),
            "the host mustn't hear of it yet"
        );
        assert!(host.is_about_to_ring(CpuId(0)), "it has nothing to say");
        host.brings(recv, b"1");
        host.let_go_bell(CpuId(0));
        // The report stays without an answer.
        let report = host.next_request().expect("the second one is over");
        let is_over =
            |one: &Request| matches!(one, Request::Report { job, news: EXITED } if job.0 == 2);
        assert!(is_over(&report.request), "{report:?}");
        let close = only(&mut host, |one| matches!(one, Request::Close { .. }));
        host.answer(close, DONE);
        host.answer(report, DONE);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news.last(), Some(&(1, EXITED)));
        stop(host)
    })
}
/// A container ends while the host looks for bytes, which may take for ever. The host hears of the `Close` all the same, and that
/// one `Recv` came before it. It answers that first.
#[test]
fn a_close_overtakes_a_recv() {
    alone("a_close_overtakes_a_recv", || {
        let (mut host, mut slow) = (boot(2), Slow::new(ROOM));
        launch(&mut host, 1, [1, 0, 0], &code(&[copy(BUFFER, 100), LEAVE]));
        let recv = slow.keep_the_recv(&mut host);
        kill(&mut host, 1);
        let is_close = |_: &Slow, request: &Request| matches!(request, Request::Close { .. });
        let closes = slow.keep(&mut host, is_close);
        let [close] = <[Asked; 1]>::try_from(closes).expect("it closes its input");
        assert_eq!(slow.news, [LOADED], "it says too early that it's over");
        host.answer(recv, refused(HostError::Closed));
        host.answer(close, DONE);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news, [LOADED, (1, KILLED)]);
        stop(host)
    })
}
/// One program asks for bytes, and its CPU stops before it rings for the host. Another program kills it and ends too, on the other
/// CPU. So the `Close` is there first, and says that a `Recv` is still to come. The job isn't over before both have their answers.
#[test]
fn a_close_comes_before_the_recv_that_it_counts() {
    alone("a_close_comes_before_the_recv_that_it_counts", || {
        let (mut host, mut slow) = (boot(2), Slow::new(ROOM));
        let program = beside(
            &[Step::Load(WAIT), Step::Call([KILL, 0, 0]), LEAVE],
            &[Step::Load(HERE), copy(BUFFER, 100), LEAVE],
        );
        host.hold(WAIT);
        host.hold(HERE);
        launch_both(&mut host, &mut slow, 1, &program);
        slow.serve(&mut host, |_, _| ());
        let held = host.held();
        let reads = held.iter().find(|(_, at)| *at == HERE);
        let (reads, _) = *reads.expect("the second program is about to read");
        assert_eq!(held.len(), 2, "each has a CPU of its own");
        host.hold_bell(reads);
        host.let_go(HERE);
        slow.serve(&mut host, |slow, request| {
            assert!(!is_recv(slow, request), "the host mustn't hear of it yet")
        });
        assert!(host.is_about_to_ring(reads), "it has asked for nothing");
        host.let_go(WAIT);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(host.early_closes(), 1, "the other one hasn't closed it");
        assert_eq!(slow.news, [LOADED], "it says too early that it's over");
        host.let_go_bell(reads);
        let mut late = 0;
        slow.serve(&mut host, |slow, request| {
            late += u32::from(is_recv(slow, request))
        });
        assert_eq!((late, host.early_closes()), (1, 0));
        assert_eq!(slow.closed.concat(), b"1", "a dead program got bytes");
        assert_eq!(slow.news, [LOADED, (1, EXITED)]);
        stop(host)
    })
}
/// The answers to a `Recv` and to the `Close` behind it go to two CPUs, and either may hear first. The job is over with the second
/// one, which can't come before the `Recv` has its answer. Whoever hears last gives back what the two have in common: the ring, the
/// stream's number and its slots. The next job may get them, and at the end the kernel misses none.
#[test]
fn either_cpu_hears_last_of_an_input() {
    alone("either_cpu_hears_last_of_an_input", || {
        let (mut host, mut slow) = (boot(2), Slow::new(ROOM));
        let program = beside(
            &[
                Step::Load(WAIT),
                Step::Call([KILL, 0, 0]),
                Step::Load(THERE),
                LEAVE,
            ],
            &[Step::Load(HERE), copy(BUFFER, 100), LEAVE],
        );
        for (job, close_first) in (1..).zip([true, false, true]) {
            for at in [WAIT, THERE, HERE] {
                host.hold(at)
            }
            slow.news.clear();
            launch_both(&mut host, &mut slow, job, &program);
            slow.serve(&mut host, |_, _| ());
            assert_eq!(host.held().len(), 2, "each has a CPU of its own");
            host.let_go(HERE);
            let recv = slow.keep_the_recv(&mut host);
            // The reader goes, and the other one still has the input. So that one's CPU closes it.
            host.let_go(WAIT);
            slow.serve(&mut host, |_, _| ());
            let ends = only_one_is_at(&host, THERE);
            host.let_go(THERE);
            let Request::Recv { stream: input, .. } = recv.request else {
                panic!("{recv:?}")
            };
            let is_close = |_: &Slow, request: &Request| matches!(request, Request::Close { stream, .. } if *stream == input);
            let closes = slow.keep(&mut host, is_close);
            let [close] = <[Asked; 1]>::try_from(closes).expect("it closes its input");
            assert_eq!(close.cpu, ends);
            assert_ne!(close.cpu, recv.cpu, "one CPU hears both");
            // The host answers the `Recv` first, as it has to.
            let late = host.answer_ahead(recv, refused(HostError::Closed));
            let late = late.expect("its CPU sleeps");
            let news = [(job, News::Loaded), (job, EXITED)];
            if close_first {
                host.answer(close, DONE);
                slow.serve(&mut host, |_, _| ());
                assert_eq!(slow.news, news);
                assert_eq!(unheard(&host), 1, "the `Recv` has been heard of too");
                host.interrupts(late)
            } else {
                host.interrupts(late);
                slow.serve(&mut host, |_, _| ());
                assert_eq!(slow.news, news[..1], "it says too early that it's over");
                assert_eq!(unheard(&host), 1, "nobody has heard of the `Recv`");
                host.answer(close, DONE)
            }
            slow.serve(&mut host, |_, _| ());
            assert_eq!(unheard(&host), 0);
            assert_eq!(slow.news, news)
        }
        stop(host)
    })
}
/// The bytes come before the end, and the end is still there when somebody asks again.
#[test]
fn the_end_stays() {
    alone("the_end_stays", || {
        let (mut host, mut slow) = (boot(1), Slow::new(ROOM));
        slow.input.push_back(b"all".to_vec());
        let until_the_end = Step::Until { back: 1, n: 0 };
        let program = [
            copy(BUFFER, 2),
            until_the_end,
            copy(BUFFER, 2),
            until_the_end,
            LEAVE,
        ];
        launch(&mut host, 1, [1, 2, 0], &code(&program));
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.closed.concat(), b"all");
        assert_eq!(slow.news, [LOADED, (1, EXITED)]);
        stop(host)
    })
}
/// The host brings some bytes, and says that it doesn't know what comes behind them. The program gets those, and then hears of it
/// each time. The same for an input that the host never opened.
#[test]
fn an_input_that_breaks() {
    alone("an_input_that_breaks", || {
        let hears_of_it = Step::Until {
            back: 1,
            n: Refusal::NoInput as u64,
        };
        let steps = [
            copy(BUFFER, 3),
            hears_of_it,
            copy(BUFFER, 3),
            hears_of_it,
            LEAVE,
        ];
        let program = code(&steps);
        let mut host = boot(1);

        let mut slow = Slow::new(ROOM);
        launch(&mut host, 1, [1, 2, 0], &program);
        let recv = slow.keep_the_recv(&mut host);
        host.brings_and_says(recv, b"some", Some(HostError::Unanswered));
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.closed.concat(), b"some");
        assert_eq!(slow.news, [LOADED, (1, EXITED)]);

        let mut slow = Slow::new(ROOM);
        launch(&mut host, 2, [1, 0, 0], &program);
        let open = slow.keep_the_open(&mut host);
        host.answer(open, refused(HostError::Denied));
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news, [(2, News::Loaded), (2, EXITED)]);
        stop(host)
    })
}
/// The program's buffer isn't there, or it ends too soon. What doesn't fit is there for the next read.
#[test]
fn a_read_that_faults() {
    alone("a_read_that_faults", || {
        let (mut host, mut slow) = (boot(1), Slow::new(ROOM));
        let input: Vec<u8> = (0..=250).cycle().take(1 + 4096 + 10).collect();
        slow.input.push_back(input.clone());
        let hears_of_it = Step::Until {
            back: 1,
            n: Refusal::BadAddress as u64,
        };
        let steps = [
            copy(BUFFER, 1),
            copy(END, 10),
            hears_of_it,
            copy(BUFFER, 2 * 4096),
            copy(BUFFER, 100),
            LEAVE,
        ];
        launch(&mut host, 1, [1, 2, 0], &code(&steps));
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.closed.concat(), input);
        assert_eq!(slow.news, [LOADED, (1, EXITED)]);
        stop(host)
    })
}
/// There is nothing yet, and the program doesn't wait. The host still hears that somebody wants bytes, and the next try finds them.
#[test]
fn a_read_that_mustnt_wait() {
    alone("a_read_that_mustnt_wait", || {
        let (mut host, mut slow) = (boot(1), Slow::new(ROOM));
        host.hold(HERE);
        // While a CPU is held, it hears no answer. So the first read waits until the stream is open.
        let steps = [
            copy(BUFFER, 10),
            copy_now(BUFFER, 10),
            Step::Load(HERE),
            copy_now(BUFFER, 10),
            LEAVE,
        ];
        launch(&mut host, 1, [1, 2, 0], &code(&steps));
        let recv = slow.keep_the_recv(&mut host);
        host.brings(recv, b"it's ");
        let recv = slow.keep_the_recv(&mut host);
        only_one_is_at(&host, HERE);
        host.brings(recv, b"here");
        host.let_go(HERE);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.closed.concat(), b"it's here");
        assert_eq!(slow.news, [LOADED, (1, EXITED)]);
        stop(host)
    })
}
/// Somebody else waits for bytes, for as long as the host likes. So it says at once that there is nothing.
#[test]
fn a_read_that_mustnt_wait_beside_one_that_waits() {
    alone("a_read_that_mustnt_wait_beside_one_that_waits", || {
        let (mut host, mut slow) = (boot(2), Slow::new(ROOM));
        host.hold(WAIT);
        host.hold(THERE);
        let program = beside(
            &[
                Step::Load(WAIT),
                copy_now(BUFFER, 10),
                Step::Load(THERE),
                LEAVE,
            ],
            &[copy(BUFFER, 10), LEAVE],
        );
        launch_both(&mut host, &mut slow, 1, &program);
        let recv = slow.keep_the_recv(&mut host);
        only_one_is_at(&host, WAIT);
        host.let_go(WAIT);
        slow.serve(&mut host, |_, _| ());
        only_one_is_at(&host, THERE);
        host.let_go(THERE);
        host.brings(recv, b"for whoever waits");
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.closed.concat(), b"1for whoeve");
        assert_eq!(slow.news, [LOADED, (1, EXITED)]);
        stop(host)
    })
}
/// Whoever waits for bytes and reads none asks the host itself. Somebody else may have read all that had come, and nobody has wanted any
/// since. The bytes are there for a read then, and the end stays.
#[test]
fn a_wait_for_bytes_asks_the_host() {
    alone("a_wait_for_bytes_asks_the_host", || {
        let (mut host, mut slow) = (boot(1), Slow::new(ROOM));
        let awaits = Step::Call([AWAIT, 0, 0]);
        let steps = [
            awaits,
            awaits,
            copy(BUFFER, 100),
            awaits,
            copy(BUFFER, 100),
            awaits,
            Step::Until { back: 1, n: 0 },
            awaits,
            copy(BUFFER, 100),
            LEAVE,
        ];
        launch(&mut host, 1, [1, 2, 0], &code(&steps));
        for bytes in [&b"one "[..], b"two", b""] {
            let recv = slow.keep_the_recv(&mut host);
            host.brings(recv, bytes)
        }
        slow.serve(&mut host, |slow, request| {
            assert!(!is_recv(slow, request), "nobody asks behind the end")
        });
        assert_eq!(slow.closed.concat(), b"one two");
        assert_eq!(slow.news, [LOADED, (1, EXITED)]);
        stop(host)
    })
}
/// The host is asked once for each time that the ring is empty, however little the program takes at a time.
#[test]
fn a_million_bytes_in_few_requests() {
    const BYTES: usize = if cfg!(miri) { 100_000 } else { 1_000_000 };
    alone("a_million_bytes_in_few_requests", || {
        let (mut host, mut slow) = (boot(1), Slow::new(ROOM));
        slow.input.push_back(vec![7; BYTES]);
        let until_the_end = Step::Until { back: 1, n: 0 };
        launch(
            &mut host,
            1,
            [1, 0, 0],
            &code(&[copy(BUFFER, 4000), until_the_end, LEAVE]),
        );
        let mut asked = 0;
        slow.serve(&mut host, |slow, request| {
            asked += usize::from(is_recv(slow, request))
        });
        assert_eq!(
            asked,
            BYTES.div_ceil(ROOM) + 1,
            "how often it asks for bytes"
        );
        assert_eq!(slow.news, [LOADED, (1, EXITED)]);
        stop(host)
    })
}

/// What a [`Stream::read`] or [`Stream::write`] returned when interrupted in the middle of copying two pages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MidOutcome {
    Ok(usize),
    Killed,
    NoMemory,
    Other,
}

const MID: PersonalityName = PersonalityName::of(b"mid");
const MID_RAM: u64 = 64 << 20;
const MID_MANY: u64 = 0x7000_0000;
const MID_FAR: u64 = 0xa000_0000;
const MID_BLOCK: u64 = 2 << 20;
const MID_BLOCKS: usize = 20;
const MID_PAIRS: usize = 22;
const MID_PAGES: usize = 2 * PAGE + 10;

const MID_SETUP: u64 = 1;
const MID_FORK: u64 = 2;
const MID_COPY: u64 = 3;
const MID_KILL_READER: u64 = 4;
const MID_DRAIN: u64 = 5;
const MID_EXIT: u64 = 6;
const MID_WRITE_AFTER: u64 = 7;
const MID_MIDDLE: u64 = 8;
const MID_KILL_MIDDLE: u64 = 10;
const MID_PREPARE_BIG: u64 = 11;
const MID_WAIT_READY: u64 = 12;
const MID_HOLD: u64 = Host::A_TESTS_OWN;

struct MidFamily;
impl Law for MidFamily {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
struct MidStdio<S: Sys>([Option<Ref<Stream<S>>>; 3]);
impl<S: Sys> Law for MidStdio<S> {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
struct MidSlots<S: Sys> {
    reader: Option<Ref<Process<S>>>,
    middle: Option<Ref<Process<S>>>,
}
impl<S: Sys> Law for MidSlots<S> {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
struct WakeFlag(bool);
impl State for WakeFlag {
    type Shared = ();
    type Want = ();
    type Got = ();
    const NAME: &'static str = "mid gate";
    fn ready(&self, _: &(), (): &()) -> bool {
        self.0
    }
    fn take(&mut self, _: &(), (): &()) {}
}
struct MidPersonality<S: Sys> {
    processes: Pool<MidProcess<S>>,
    threads: Pool<MidThread<S>>,
    slots: Locked<MidSlots<S>, ObjectL, S>,
    family: Locked<MidFamily, FamilyL, S>,
    reader_ready: Gate<WakeFlag, ObjectL, S>,
    reader_go: Gate<WakeFlag, ObjectL, S>,
    reader_done: Gate<WakeFlag, ObjectL, S>,
    killer_ready: Gate<WakeFlag, ObjectL, S>,
    killer_go: Gate<WakeFlag, ObjectL, S>,
    kill_middle: Gate<WakeFlag, ObjectL, S>,
}
struct MidProcess<S: Sys> {
    stdio: Locked<MidStdio<S>, ObjectL, S>,
}
impl<S: Sys> Pooled for MidProcess<S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl<S: Sys> ProcessRole<S> for MidProcess<S> {
    fn ending(&self, cx: &mut LastOut<'_, S>, _: End) {
        let _ = self
            .stdio
            .with(&mut cx.at(), |stdio, _| std::mem::take(&mut stdio.0));
    }
    fn ask(&self, _: &mut At<'_, Top>, _: Ask) {}
    fn oom_weight(&self) -> u8 {
        0
    }
    fn audit(&self, _: &mut AllIdle<'_, S>) -> Result<(), Finding> {
        Ok(())
    }
    fn describe(&self, _: &mut StallReport) {}
}
struct MidThread<S: Sys> {
    kind: &'static MidPersonality<S>,
    process: Ref<MidProcess<S>>,
}
impl<S: Sys> Pooled for MidThread<S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl<S: Sys> MidPersonality<S> {
    fn new() -> Self {
        MidPersonality {
            processes: Pool::new::<S>(),
            threads: Pool::new::<S>(),
            slots: Locked::new(MidSlots {
                reader: None,
                middle: None,
            }),
            family: Locked::new(MidFamily),
            reader_ready: Gate::new(WakeFlag(false)),
            reader_go: Gate::new(WakeFlag(false)),
            reader_done: Gate::new(WakeFlag(false)),
            killer_ready: Gate::new(WakeFlag(false)),
            killer_go: Gate::new(WakeFlag(false)),
            kill_middle: Gate::new(WakeFlag(false)),
        }
    }
    fn roles(
        &'static self,
        at: &mut At<'_, Top>,
        stdio: [Option<Ref<Stream<S>>>; 3],
    ) -> Result<Roles<S>, TakeError>
    where
        S: Sys<A = FakeCpu>,
    {
        let process = Ref::new(
            at,
            &self.processes,
            MidProcess {
                stdio: Locked::new(MidStdio(stdio)),
            },
        )?;
        let thread = Ref::new(
            at,
            &self.threads,
            MidThread {
                kind: self,
                process: process.clone(),
            },
        )?;
        Ok(Roles {
            process: as_dyn!(process, dyn ProcessRole<S>),
            thread: as_dyn!(thread, dyn ThreadRole<S>),
        })
    }
}

static LAST_OUTCOME: Mutex<Option<MidOutcome>> = Mutex::new(None);

fn record_outcome(result: Result<usize, StreamEnd>) {
    let got = match result {
        Ok(n) => MidOutcome::Ok(n),
        Err(StreamEnd::Ended(Ended::Killed(_))) => MidOutcome::Killed,
        Err(StreamEnd::NoMemory) => MidOutcome::NoMemory,
        Err(_) => MidOutcome::Other,
    };
    *LAST_OUTCOME.lock().expect("outcome lock") = Some(got);
}

#[expect(
    clippy::disallowed_methods,
    reason = "a test says itself where its bytes are"
)]
fn mid_range(at: u64, len: usize) -> UserRange {
    UserRange::new(at, len).expect("in the user half")
}

fn mid_map<S: Sys>(cx: &mut Cx<'_, S>, start: u64, pages: usize, write: bool) {
    let range = VaRange {
        start: UserVa::new(start).expect("user va"),
        pages: Pages(pages),
    };
    let rights = Some(Rights {
        write,
        execute: false,
    });
    let new = NewMapping {
        rights,
        mark: Mark(0),
        what: Mapped::Private(None),
    };
    cx.space
        .change(&mut cx.at, &cx.me, |all, at| {
            all.map(at, &cx.me, range, new)
        })
        .expect("map");
}

impl<S: Sys> Named for MidPersonality<S> {
    const NAME: PersonalityName = MID;
}
impl<S: Sys> Personality<S> for MidPersonality<S>
where
    S: Sys<A = FakeCpu>,
{
    fn admit(
        &'static self,
        at: &mut At<'_, Top>,
        what: &Launch<S>,
    ) -> Result<Roles<S>, StartError> {
        Ok(self.roles(at, what.stdio.clone())?)
    }
    fn audit(&self, _: &mut AllIdle<'_, S>) -> Result<(), Finding> {
        Ok(())
    }
}

impl<S: Sys> ThreadRole<S> for MidThread<S>
where
    S: Sys<A = FakeCpu>,
{
    fn load(&self, cx: &mut Cx<'_, S>, payload: &Bytes<S>) -> Result<(), StartError> {
        let range = VaRange {
            start: UserVa::new(CODE).expect("code va"),
            pages: Pages(1),
        };
        let new = NewMapping {
            rights: Some(Rights {
                write: true,
                execute: false,
            }),
            mark: Mark(0),
            what: Mapped::Private(None),
        };
        cx.space
            .change(&mut cx.at, &cx.me, |all, at| {
                all.map(at, &cx.me, range, new)
            })
            .expect("code map");
        let bytes = &**payload;
        let to = mid_range(CODE, bytes.len());
        let mut transfer = Transfer::new(&cx.space, to);
        transfer
            .put_bytes(&mut cx.at, &cx.me, bytes)
            .expect("write code");
        cx.space
            .change(&mut cx.at, &cx.me, |all, at| {
                all.protect(at, &cx.me, range, |_| {
                    Some(Allowed {
                        rights: Some(Rights {
                            write: false,
                            execute: true,
                        }),
                        mark: Mark(0),
                    })
                })
            })
            .expect("code exec");
        cx.regs().pc = CODE;
        Ok(())
    }
    fn syscall(&self, cx: &mut Cx<'_, S>, _: u16) {
        let [call, a, b] = cx.regs().call;
        let stdio = self
            .process
            .stdio
            .with(&mut cx.at, |stdio, _| stdio.0.clone());
        let fork_at = |cx: &mut Cx<'_, S>, pc: u64, with_stdio: bool| -> Ref<Process<S>> {
            let s = if with_stdio {
                stdio.clone()
            } else {
                [None, None, None]
            };
            let roles = self.kind.roles(&mut cx.at, s).expect("roles");
            let ready = cx
                .fork(roles, |_| Goes::Too, |regs| regs.pc = pc)
                .expect("fork");
            let forked = self
                .kind
                .family
                .with(&mut cx.at, |_, at| {
                    ready.commit(at, |_| Ok::<_, Killed>(()))
                })
                .expect("commit");
            forked.process
        };
        let lend_at = |cx: &mut Cx<'_, S>, pc: u64| -> Ref<Process<S>> {
            let roles = self.kind.roles(&mut cx.at, stdio.clone()).expect("roles");
            let ready = cx
                .lend(roles, Maker::Waits, |regs, _| regs.pc = pc)
                .expect("lend");
            let forked = self
                .kind
                .family
                .with(&mut cx.at, |_, at| {
                    ready.commit(at, |_| Ok::<_, Killed>(()))
                })
                .expect("commit");
            forked.process
        };
        match call {
            MID_SETUP => {
                // Map FAR (3 pages) and touch page 0 so page 0 is mapped writable while page 1 is untouched.
                mid_map(cx, MID_FAR, 3, true);
                let page0 = mid_range(MID_FAR, PAGE);
                Transfer::new(&cx.space, page0)
                    .put_bytes(&mut cx.at, &cx.me, &[b'z'; PAGE])
                    .expect("touch page0");
                if let Some(input) = &stdio[0] {
                    // Consume 1 byte so the host brings the full input into the stream's ring buffer before FORK.
                    let one = mid_range(MID_FAR, 1);
                    let mut to = Transfer::new(&cx.space, one);
                    let got = input.read(&mut cx.at, &cx.me, &mut to, Until::default());
                    assert_eq!(got.expect("first byte"), 1);
                }
                if a != 0 {
                    // Spawn reader-killer and middle-killer with tiny spaces before mapping the 20 blocks.
                    let _ = fork_at(cx, a, false);
                    let _ = fork_at(cx, b, false);
                }
            }
            MID_PREPARE_BIG => {
                // Map 20 touched blocks + 22 alternating pairs so `fork` takes two pieces and sets `layout.is_forking`.
                mid_map(cx, MID_MANY, MID_BLOCKS * (MID_BLOCK as usize / PAGE), true);
                for n in 0..MID_BLOCKS {
                    let at = MID_MANY + (n as u64) * MID_BLOCK;
                    let one = mid_range(at, 1);
                    Transfer::new(&cx.space, one)
                        .put_bytes(&mut cx.at, &cx.me, &[1])
                        .expect("touch block");
                }
                for n in 0..(2 * MID_PAIRS) {
                    let at =
                        MID_MANY + (MID_BLOCKS as u64 + 1) * MID_BLOCK + (n as u64) * (PAGE as u64);
                    mid_map(cx, at, 1, n % 2 == 1);
                }
                // Break COW on FAR page 0 (from the helper forks above) so page 0 is writable while page 1 is untouched.
                let page0 = mid_range(MID_FAR, PAGE);
                Transfer::new(&cx.space, page0)
                    .put_bytes(&mut cx.at, &cx.me, &[b'z'; PAGE])
                    .expect("own page0");
                // Lend our space to `middle`, and wait until `killer` kills `middle` (leaving us and `reader` in one space).
                let middle_pc = a;
                let middle = lend_at(cx, middle_pc);
                self.kind
                    .slots
                    .with(&mut cx.at, |slots, _| slots.middle = Some(middle));
                let _ = cx.has_it_back();
            }
            MID_MIDDLE => {
                let reader_pc = a;
                let reader = lend_at(cx, reader_pc);
                self.kind
                    .slots
                    .with(&mut cx.at, |slots, _| slots.reader = Some(reader));
                self.kind
                    .kill_middle
                    .with(&mut cx.at, |flag, _| flag.0 = true);
                let _ = cx.has_it_back();
            }
            MID_KILL_MIDDLE => {
                let _ = self
                    .kind
                    .kill_middle
                    .wait(&mut cx.at, &cx.me, (), Until::default());
                let middle = self
                    .kind
                    .slots
                    .with(&mut cx.at, |slots, _| slots.middle.take())
                    .expect("middle process");
                middle.end(&mut cx.at, Kill::Asked);
            }
            MID_WAIT_READY => {
                // Wait until both `reader` and `killer` are asleep on their gates, then return so `may_go_on`
                // clears any earlier `came` while we are alone on CPU 0.
                let _ = self
                    .kind
                    .killer_ready
                    .wait(&mut cx.at, &cx.me, (), Until::default());
                let _ = self
                    .kind
                    .reader_ready
                    .wait(&mut cx.at, &cx.me, (), Until::default());
            }
            MID_FORK => {
                // Wake `reader` and `killer` in strict FIFO order (`reader` before `killer`) so they enter
                // CPU 0's run queue and arm its slice alarm, then stop at `MID_HOLD` so the test advances the
                // stopped clock by one slice right before our multi-piece `fork` yields behind them on 1 CPU.
                let exit_pc = a;
                self.kind
                    .reader_go
                    .with(&mut cx.at, |flag, _| flag.0 = true);
                self.kind
                    .killer_go
                    .with(&mut cx.at, |flag, _| flag.0 = true);
                stops_at(MID_HOLD);
                let _ = fork_at(cx, exit_pc, false);
                let _ = self
                    .kind
                    .reader_done
                    .wait(&mut cx.at, &cx.me, (), Until::default());
            }
            MID_COPY => match a {
                0 => {
                    // Signal ready and wait until `MID_FORK` puts us first on the run queue behind piece 1 of `fork`.
                    self.kind
                        .reader_ready
                        .with(&mut cx.at, |flag, _| flag.0 = true);
                    let _ = self
                        .kind
                        .reader_go
                        .wait(&mut cx.at, &cx.me, (), Until::default());
                    let input = stdio[0].as_ref().expect("input");
                    let range = mid_range(MID_FAR, MID_PAGES);
                    let mut to = Transfer::new(&cx.space, range);
                    record_outcome(input.read(&mut cx.at, &cx.me, &mut to, Until::default()));
                    self.kind
                        .reader_done
                        .with(&mut cx.at, |flag, _| flag.0 = true);
                }
                1 => {
                    self.kind
                        .reader_ready
                        .with(&mut cx.at, |flag, _| flag.0 = true);
                    let _ = self
                        .kind
                        .reader_go
                        .wait(&mut cx.at, &cx.me, (), Until::default());
                    let out = stdio[1].as_ref().expect("output");
                    let range = mid_range(MID_FAR, 2 * PAGE);
                    let mut from = Transfer::new(&cx.space, range);
                    record_outcome(out.write(&mut cx.at, &cx.me, &mut from, Until::default()));
                    self.kind
                        .reader_done
                        .with(&mut cx.at, |flag, _| flag.0 = true);
                }
                2 => {
                    let out = stdio[1].as_ref().expect("output");
                    let mut hoard = Hoard::<S>::new(&mut cx.at, MID_RAM);
                    hoard.leave(&mut cx.at, Free::SideBySide(0), None, None);
                    let range = mid_range(MID_FAR, 2 * PAGE);
                    let mut from = Transfer::new(&cx.space, range);
                    record_outcome(out.write(&mut cx.at, &cx.me, &mut from, Until::default()));
                    hoard.give_back(&mut cx.at);
                }
                _ => unreachable!("mode"),
            },
            MID_KILL_READER => {
                self.kind
                    .killer_ready
                    .with(&mut cx.at, |flag, _| flag.0 = true);
                let _ = self
                    .kind
                    .killer_go
                    .wait(&mut cx.at, &cx.me, (), Until::default());
                let reader = self
                    .kind
                    .slots
                    .with(&mut cx.at, |slots, _| slots.reader.take())
                    .expect("reader process");
                reader.end(&mut cx.at, Kill::Asked);
            }
            MID_DRAIN => {
                let input = stdio[0].as_ref().expect("input");
                let out = stdio[1].as_ref().expect("output");
                loop {
                    let range = mid_range(MID_FAR, PAGE);
                    let mut to = Transfer::new(&cx.space, range);
                    let n = input
                        .read(&mut cx.at, &cx.me, &mut to, Until::default())
                        .expect("drain read");
                    if n == 0 {
                        break;
                    }
                    let slice = mid_range(MID_FAR, n);
                    let mut from = Transfer::new(&cx.space, slice);
                    let wrote = out
                        .write(&mut cx.at, &cx.me, &mut from, Until::default())
                        .expect("drain write");
                    assert_eq!(wrote, n);
                }
            }
            MID_WRITE_AFTER => {
                let out = stdio[1].as_ref().expect("output");
                let msg = b"after";
                let range = mid_range(MID_FAR, msg.len());
                Transfer::new(&cx.space, range)
                    .put_bytes(&mut cx.at, &cx.me, msg)
                    .expect("write msg");
                let mut from = Transfer::new(&cx.space, range);
                let wrote = out
                    .write(&mut cx.at, &cx.me, &mut from, Until::default())
                    .expect("write after");
                assert_eq!(wrote, msg.len());
            }
            MID_EXIT => cx.end_process(End {
                how: How::Exited,
                code: 0,
            }),
            _ => unreachable!("unknown mid call {call}"),
        }
    }
    fn trouble(&self, _: &mut Cx<'_, S>, t: carrick_kernel::Trouble) {
        panic!("unexpected trouble: {t:?}")
    }
    fn attention(&self, _: &mut Cx<'_, S>, _: carrick_sync::Alerts) {}
    fn ending(&self, _: &mut Exiting<'_, S>) {}
}

fn boot_mid(cpus: u32) -> Host {
    boot_with(cpus, MID_RAM, |record, cpu| {
        run::<FakeCpu>(record, cpu, |kinds, at| {
            type S = Real<FakeCpu>;
            kinds.add(at, MidPersonality::<S>::new())
        })
    })
}

/// A `Stream::read` (or `Stream::write`) that is killed after copying its first page must return `Ended(Killed)`, not a partial
/// count. For a read, the dead reader's copied page must not come a second time to another reader, and the rest must stay.
fn copy_killed_in_the_middle(name: &str, mode: u64) {
    const SLICE: Ticks = Ticks(3 * FakeCpu::HZ / 1000);
    let middle_pc = CODE + 6 * Step::LEN;
    let reader_pc = CODE + 8 * Step::LEN;
    let killer_pc = CODE + 10 * Step::LEN;
    let kill_middle_pc = CODE + 12 * Step::LEN;
    let exit_pc = CODE + 13 * Step::LEN;
    let steps = [
        // 0..6: holder / changer (process 1 — stays alive to drain remaining input / write after)
        Step::Call([MID_SETUP, killer_pc, kill_middle_pc]),
        Step::Call([MID_PREPARE_BIG, middle_pc, 0]),
        Step::Call([MID_WAIT_READY, 0, 0]),
        Step::Call([MID_FORK, exit_pc, 0]),
        Step::Call([
            if mode == 0 {
                MID_DRAIN
            } else {
                MID_WRITE_AFTER
            },
            0,
            0,
        ]),
        Step::Call([MID_EXIT, 0, 0]),
        // 6..8: middle (lends to reader, then killed by middle-killer)
        Step::Call([MID_MIDDLE, reader_pc, 0]),
        Step::Call([MID_EXIT, 0, 0]),
        // 8..10: reader
        Step::Call([MID_COPY, mode, 0]),
        Step::Call([MID_EXIT, 0, 0]),
        // 10..12: reader-killer
        Step::Call([MID_KILL_READER, 0, 0]),
        Step::Call([MID_EXIT, 0, 0]),
        // 12..14: middle-killer (falls through to shared exit at 13)
        Step::Call([MID_KILL_MIDDLE, 0, 0]),
        // 13: shared exit (middle-killer and fork_child)
        Step::Call([MID_EXIT, 0, 0]),
    ];
    alone(name, || {
        *LAST_OUTCOME.lock().expect("outcome lock") = None;
        let input: Vec<u8> = (0..=250).cycle().take(1 + MID_PAGES).collect();
        let (mut host, mut slow) = (boot_mid(1), Slow::new(ROOM));
        // Protect against short-slices.sh / CARRICK_FAKE_CLOCK=run preempting at MID_HOLD.
        host.stop_the_clock();
        host.hold(MID_HOLD);
        if mode == 0 {
            slow.input.push_back(input.clone());
        }
        let offers = if mode == 0 { [1, 2, 0] } else { [0, 1, 0] };
        launch_as(&mut host, MID, 1, offers, &code(&steps));
        slow.serve(&mut host, |_, _| ());
        only_one_is_at(&host, MID_HOLD);
        host.time_passes(SLICE);
        host.let_go(MID_HOLD);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(
            *LAST_OUTCOME.lock().expect("outcome lock"),
            Some(MidOutcome::Killed),
            "a killed copy returned a partial count"
        );
        assert_eq!(slow.news, [LOADED, (1, EXITED)]);
        if mode == 0 {
            assert_eq!(
                slow.closed.concat(),
                &input[1 + PAGE..],
                "dead reader's page came twice, or the rest was lost"
            );
        } else {
            let want = [&[b'z'; PAGE][..], b"after"].concat();
            assert_eq!(
                slow.closed.concat(),
                want,
                "first page did not go out before the kill, or a later writer never got its turn"
            );
        }
        stop(host)
    })
}

#[test]
fn a_read_killed_in_the_middle_of_a_copy() {
    copy_killed_in_the_middle("a_read_killed_in_the_middle_of_a_copy", 0)
}

#[test]
fn a_write_killed_in_the_middle_of_a_copy() {
    copy_killed_in_the_middle("a_write_killed_in_the_middle_of_a_copy", 1)
}

/// A `Stream::write` of more than `WHOLE` bytes whose second page has no memory. The writer's own memory ends for that, so it hears that it
/// was killed, and not a partial count. What came before that still goes out. That its turn is free again is `a_killed_writer_leaves_its_room`'s.
#[test]
fn a_write_with_memory_for_one_page() {
    let steps = [Step::Call([MID_SETUP, 0, 0]), Step::Call([MID_COPY, 2, 0])];
    alone("a_write_with_memory_for_one_page", || {
        *LAST_OUTCOME.lock().expect("outcome lock") = None;
        let (mut host, mut slow) = (boot_mid(1), Slow::new(ROOM));
        launch_as(&mut host, MID, 1, [0, 1, 0], &code(&steps));
        slow.serve(&mut host, |_, _| ());
        assert_eq!(
            *LAST_OUTCOME.lock().expect("outcome lock"),
            Some(MidOutcome::Killed),
            "no memory during a write returned a partial count"
        );
        let (how, code) = (How::OutOfMemory, 0);
        let ends = News::Ended(End { how, code });
        assert_eq!(slow.news, [LOADED, (1, ends)], "how it ended");
        assert_eq!(
            slow.closed.concat(),
            [b'z'; PAGE],
            "first page did not go out before no memory"
        );
        stop(host)
    })
}
