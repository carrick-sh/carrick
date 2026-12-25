//! Standard input, with a host that brings bytes when a test says so, or never. The kernel is the one that ships, on the fake
//! CPU. The programs are the toy's.
use carrick_ladder::{
    alone::alone,
    fake_cpu::{Asked, Host, Step},
    hosted::{
        CODE, DONE, Dice, EXITED, HERE, KILLED, LEAVE, ROOM, Slow, THERE, WAIT, boot, code,
        in_pieces, kill, launch, only_one_is_at, refused, stop,
    },
    toy::{COPY, COPY_NOW, KILL, Refusal, START_BESIDE},
};
use carrick_wire::{Count, Cursor, HostError, News, Request, bytes_of};
use std::iter;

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
/// One copies out of the ring, and another one waits for its turn. What the first one has copied is gone for the second one. If the
/// first one is killed meanwhile, the second one still gets its turn.
#[test]
fn only_one_copies_at_a_time() {
    alone("only_one_copies_at_a_time", || {
        let mut host = boot(2);
        for (job, is_killed) in [(1, false), (2, true)] {
            let mut slow = Slow::new(ROOM);
            let kill = if is_killed {
                Step::Call([KILL, 0, 0])
            } else {
                Step::Load(WAIT + 8)
            };
            let program = beside(
                &[Step::Load(WAIT), kill, copy(BUFFER, 100), LEAVE],
                &[copy(HELD, 5), LEAVE],
            );
            host.hold(WAIT);
            launch_both(&mut host, &mut slow, job, &program);
            host.hold(HELD);
            let recv = slow.keep_the_recv(&mut host);
            host.brings(recv, b"firstsecond");
            slow.serve(&mut host, |_, _| ());
            assert_eq!(host.held().len(), 2, "one copies, and one is on its way");
            host.let_go(WAIT);
            slow.serve(&mut host, |_, _| ());
            only_one_is_at(&host, HELD);
            host.let_go(HELD);
            slow.serve(&mut host, |_, _| ());
            let news = [(job, News::Loaded), (job, EXITED)];
            assert_eq!(slow.news, news, "the second one never got its turn");
            let mut all = slow.closed.concat();
            all.sort_unstable();
            let mut wanted = b"1firstsecond".to_vec();
            wanted.sort_unstable();
            assert_eq!(all, wanted, "one got the other's bytes");
        }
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
