//! Streams that are shared, refused and closed, with a host that is slow and breaks its rules. The kernel is
//! the one that ships, on the fake CPU. The programs are the toy's.
//!
//! The host answers when a test says so. So "the kernel doesn't do that yet" is a kernel that sleeps, and not
//! some time in which nothing came.
use carrick_arch::CpuId;
use carrick_ladder::{
    alone::{alone, stops},
    fake_cpu::{Asked, Host, Step},
    hosted::{
        CODE, DONE, Dice, EXITED, HERE, LEAVE, LINE, OWN_LINE, PAGE, ROOM, Slow, THERE, WAIT,
        are_whole, boot, code, in_pieces, kill, launch, launch_as, only_one_is_at, page, refused,
        right, sorted, stop, took, write, writers, writers_to,
    },
    toy::{
        AGAIN, HAS_ROOM, IS_BROKEN, LOOK, MAX_CODE, Refusal, START_BESIDE, TOY, WRITE_AGAIN,
        WRITE_ERROR, WRITE_LINE, WRITE_NOW,
    },
};
use carrick_wire::{
    Count, End, HostError, How, JobId, News, Offer, PersonalityName, Reply, Request, StartError,
    StreamId,
};
use std::collections::BTreeMap;

/// Whoever hears that a program is over has all of its output, down to the last byte, and from both its outputs.
/// Its standard input is a stream too, so a job that only looks after its first one also shows.
#[test]
fn the_exit_report_follows_the_output() {
    /// The host takes 1000 bytes at a time, and one output has 9001. So the last byte comes alone.
    const LAST: usize = 9001 - 2 * PAGE;
    const FEW: usize = 100;
    alone("the_exit_report_follows_the_output", || {
        let mut host = boot(2);
        // Once each output is the one that the host has to wait for.
        for (job, few, many) in [(1, WRITE_LINE, WRITE_ERROR), (2, WRITE_ERROR, WRITE_LINE)] {
            let write = |call: u64, len: usize| Step::Call([call, CODE, len as u64]);
            let code = code(&[
                write(few, FEW),
                write(many, PAGE),
                write(many, PAGE),
                write(many, LAST),
                LEAVE,
            ]);
            let page = page(&code);
            let all = [&*page, &page, &page[..LAST]].concat();
            launch(&mut host, job, [1, 2, 3], &code);
            let mut slow = Slow::new(1000);
            slow.serve(&mut host, |slow, request| {
                if let Request::Report { news: EXITED, .. } = request {
                    let has: usize = slow.open.values().chain(&slow.closed).map(Vec::len).sum();
                    assert_eq!(
                        has,
                        FEW + all.len(),
                        "the program is over, and its output isn't here"
                    );
                }
            });
            assert_eq!(slow.news, [(job, News::Loaded), (job, EXITED)]);
            slow.closed.sort_by_key(Vec::len);
            let wanted = [vec![], page[..FEW].to_vec(), all];
            assert!(slow.closed == wanted, "the output is wrong");
        }
        stop(host)
    })
}
fn is_open(_: &Slow, request: &Request) -> bool {
    matches!(request, Request::Open { .. })
}
/// The host forgets the offers of a job that is over. So it hears of that only once it has opened them, though
/// this program has written nothing that it could wait for.
#[test]
fn a_report_waits_for_the_open() {
    alone("a_report_waits_for_the_open", || {
        let (mut host, mut slow) = (boot(2), Slow::new(PAGE));
        host.hold(WAIT);
        launch(&mut host, 1, [0, 1, 0], &code(&[Step::Load(WAIT), LEAVE]));
        let mut opens = slow.keep(&mut host, is_open);
        only_one_is_at(&host, WAIT);
        host.let_go(WAIT);
        assert!(host.next_request().is_none(), "the stream isn't open yet");
        assert_eq!(slow.news, [(1, News::Loaded)]);
        slow.take(&mut host, opens.pop().expect("it has one stream"));
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news[1..], [(1, EXITED)]);
        stop(host)
    })
}
/// The same for a program that there never is. The host opens one of its streams, and takes its time over the
/// other.
#[test]
fn a_launch_that_fails_beside_a_slow_host() {
    alone("a_launch_that_fails_beside_a_slow_host", || {
        let (mut host, mut slow) = (boot(2), Slow::new(PAGE));
        launch_as(&mut host, NOBODY, 1, [0, 1, 2], &code(&[LEAVE]));
        let opens = slow.keep(&mut host, is_open);
        assert_eq!(opens.len(), 2, "it has two streams");
        for open in opens {
            assert_eq!(slow.news, [], "a stream isn't open yet");
            slow.take(&mut host, open);
            slow.serve(&mut host, |_, _| ())
        }
        assert_eq!(slow.news, [(1, NEVER_RAN)]);
        stop(host)
    })
}
/// It has an input, and no output. So the job waits for nothing that the program has written, but the host still has to know the
/// input before it hears that the job is over. Once nobody has this personality, and once the program's own thread finds that it
/// is too long.
#[test]
fn a_launch_that_fails_beside_a_slow_input() {
    alone("a_launch_that_fails_beside_a_slow_input", || {
        let mut host = boot(2);
        let too_long = vec![0; PAGE + 1];
        for (job, whose, code, why) in [
            (1, NOBODY, &code(&[LEAVE]), StartError::NoPersonality),
            (2, TOY, &too_long, StartError::BadProgram),
        ] {
            let mut slow = Slow::new(PAGE);
            launch_as(&mut host, whose, job, [job, 0, 0], code);
            let open = slow.keep_the_open(&mut host);
            slow.serve(&mut host, |_, _| ());
            assert_eq!(slow.news, [], "its input isn't open yet");
            slow.take(&mut host, open);
            slow.serve(&mut host, |_, _| ());
            assert_eq!(slow.news, [(job, News::NotStarted(why))]);
        }
        stop(host)
    })
}
/// On one CPU nothing depends on who is faster. The control thread asks for its next command and opens three
/// streams, and the host hears of all four at once.
#[test]
fn one_doorbell_for_a_batch() {
    alone("one_doorbell_for_a_batch", || {
        let mut host = boot(1);
        assert!(host.next_request().is_none(), "nobody runs yet");
        let before = host.bells();
        launch(&mut host, 1, [1, 2, 3], &code(&[LEAVE]));
        let mut asked = Vec::new();
        while let Some(one) = host.next_request() {
            asked.push(one)
        }
        let what: Vec<_> = asked.iter().map(|asked| asked.request).collect();
        let loaded = Request::Report {
            job: JobId(1),
            news: News::Loaded,
        };
        let open = |n| Request::Open {
            stream: StreamId(n),
            offer: Offer(n + 1),
        };
        assert_eq!(what, [open(0), open(1), open(2), loaded]);
        assert_eq!(host.bells() - before, 2, "how often it rang for them");
        for one in asked {
            host.answer(one, DONE)
        }
        while let Some(one) = host.next_request() {
            host.answer(one, DONE)
        }
        stop(host)
    })
}
/// The program writes ten times before the host has opened its stream. Then all of that goes at once.
#[test]
fn writes_share_a_send() {
    alone("writes_share_a_send", || {
        let mut host = boot(1);
        let again = Step::Repeat { back: 1, times: 9 };
        let code = code(&[write(CODE, 300), again, LEAVE]);
        launch(&mut host, 1, [0, 1, 0], &code);
        let mut slow = Slow::new(PAGE);
        let open = slow.keep_the_open(&mut host);
        slow.serve(&mut host, |_, request| {
            assert!(
                !matches!(request, Request::Send { .. }),
                "it isn't open yet"
            )
        });
        slow.take(&mut host, open);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.sent, 1, "how often ten writes went to the host");
        assert_eq!(slow.closed, [page(&code)[..300].repeat(10)]);
        stop(host)
    })
}
/// The host has the first line and hasn't answered yet, and the program writes another one. The host finds that one
/// too, so the kernel doesn't ask for it again.
#[test]
fn what_comes_meanwhile_needs_no_request() {
    alone("what_comes_meanwhile_needs_no_request", || {
        let (mut host, mut slow) = (boot(2), Slow::new(PAGE));
        let code = code(&[
            Step::Load(WAIT),
            write(CODE, 100),
            Step::Load(HERE),
            write(CODE, 50),
            Step::Load(THERE),
            LEAVE,
        ]);
        host.hold(WAIT);
        launch(&mut host, 1, [0, 1, 0], &code);
        slow.serve(&mut host, |_, _| ());
        // On its way to its first line, the program's CPU hears that the stream is open.
        host.hold(HERE);
        host.hold(THERE);
        host.let_go(WAIT);
        let is_send = |_: &Slow, asked: &Request| matches!(asked, Request::Send { .. });
        let mut sends = slow.keep(&mut host, is_send);
        let send = sends.pop().expect("the first line");
        only_one_is_at(&host, HERE);
        let mut all = host.waiting(&send, 0);
        assert!(
            host.waiting(&send, 100).is_empty(),
            "there is only one line yet"
        );
        host.let_go(HERE);
        assert!(host.next_request().is_none(), "one request at a time");
        only_one_is_at(&host, THERE);
        all.extend(host.waiting(&send, 100));
        let page = page(&code);
        let both = [&page[..100], &page[..50]].concat();
        assert!(all == both, "it doesn't find the second line");

        host.answer(send, took(150));
        host.let_go(THERE);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.sent, 0, "it asks for what the host has");
        assert_eq!(slow.news, [(1, News::Loaded), (1, EXITED)]);
        stop(host)
    })
}
/// A program is held in the middle of its line, and its child waits with its own for the same stream. Then both write, one
/// right after the other. Whoever is second says the higher number, and nobody may put a lower one there after that: the
/// host may have taken all of it already.
#[test]
fn the_count_never_goes_back() {
    alone("the_count_never_goes_back", || {
        let (mut host, mut slow) = (boot(2), Slow::new(PAGE));
        let child = code(&[Step::Load(THERE), write(CODE, 50), LEAVE]);
        let start = [START_BESIDE, CODE + 5 * Step::LEN, child.len() as u64];
        let own = code(&[
            Step::Load(WAIT),
            write(CODE, 10),
            Step::Call(start),
            write(HERE, 100),
            LEAVE,
        ]);
        host.hold(WAIT);
        launch(&mut host, 1, [0, 1, 0], &[&own[..], &child].concat());
        slow.serve(&mut host, |_, _| ());
        host.hold(HERE);
        host.hold(THERE);
        host.let_go(WAIT);
        let is_send = |_: &Slow, asked: &Request| matches!(asked, Request::Send { .. });
        let send = slow.keep(&mut host, is_send).pop();
        let send = send.expect("the first line");
        assert_eq!(host.held().len(), 2, "one copies, and one is on its way");
        host.let_go(THERE);
        assert!(host.next_request().is_none(), "one request at a time");
        only_one_is_at(&host, HERE);
        host.let_go(HERE);
        assert!(host.next_request().is_none(), "one request at a time");

        let all = host.waiting(&send, 0);
        assert_eq!(all.len(), 160, "somebody has put a lower number there");
        let lines = [&own[..10], &[0; 100], &child[..50]].concat();
        assert!(all == lines, "the lines are wrong");
        host.answer(send, took(160));
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news, [(1, News::Loaded), (1, EXITED)]);
        stop(host)
    })
}
/// Somebody copies, and there's room for both. That one is soon done, so the other one waits for it, and doesn't say that
/// the stream is full. A pipe of Linux does the same: four threads fill it to the last byte, and none hears EAGAIN.
#[test]
fn a_write_that_mustnt_wait_beside_a_copy() {
    alone("a_write_that_mustnt_wait_beside_a_copy", || {
        let (mut host, mut slow) = (boot(2), Slow::new(PAGE));
        // It tries only once.
        let now = Step::Call([WRITE_NOW, CODE, 50]);
        let child = code(&[Step::Load(THERE), now, LEAVE]);
        let start = [START_BESIDE, CODE + 3 * Step::LEN, child.len() as u64];
        let own = code(&[Step::Call(start), write(HERE, 100), LEAVE]);
        host.hold(HERE);
        host.hold(THERE);
        launch(&mut host, 1, [0, 1, 0], &[&own[..], &child].concat());
        slow.serve(&mut host, |_, _| ());
        assert_eq!(host.held().len(), 2, "one copies, and one is on its way");
        host.let_go(THERE);
        slow.serve(&mut host, |_, _| ());
        only_one_is_at(&host, HERE);
        host.let_go(HERE);
        slow.serve(&mut host, |_, _| ());
        let all = [&[0; 100], &child[..50]].concat();
        assert!(slow.closed == [all], "its line is lost");
        assert_eq!(slow.news, [(1, News::Loaded), (1, EXITED)]);
        stop(host)
    })
}
/// The other writer waits for room, and the host takes nothing. So nobody knows how long that will be, and the write says
/// at once that the stream is full.
#[test]
fn a_write_that_mustnt_wait_beside_one_that_waits() {
    const HALF: usize = PAGE / 2;
    alone("a_write_that_mustnt_wait_beside_one_that_waits", || {
        // The stream holds one page.
        let mut host = in_pieces::<{ 14 << 20 }, 1>(2);
        let mut slow = Slow::new(PAGE);
        let now = Step::Call([WRITE_NOW, CODE, 100]);
        let child = code(&[Step::Load(WAIT), now, Step::Load(WAIT + 8), LEAVE]);
        let start = [START_BESIDE, CODE + 5 * Step::LEN, child.len() as u64];
        let own = [
            write(CODE, HALF),
            write(CODE, HALF - 100),
            Step::Call(start),
            write(CODE, HALF),
            LEAVE,
        ];
        let program = [&code(&own), &child[..]].concat();
        host.hold(WAIT);
        host.hold(WAIT + 8);
        launch(&mut host, 1, [0, 1, 0], &program);
        let open = slow.keep_the_open(&mut host);
        slow.serve(&mut host, |_, _| ());
        only_one_is_at(&host, WAIT);
        host.let_go(WAIT);
        slow.serve(&mut host, |_, _| ());
        only_one_is_at(&host, WAIT + 8);
        host.let_go(WAIT + 8);
        slow.take(&mut host, open);
        slow.serve(&mut host, |_, _| ());
        let own = page(&program);
        let all = [&own[..HALF], &own[..HALF - 100], &own[..HALF]].concat();
        assert!(slow.closed == [all], "it writes before the one that waits");
        stop(host)
    })
}
/// The host takes nothing yet, and the program goes on until the stream is full. Then it waits, and all of that goes
/// in one piece.
#[test]
fn a_stream_holds_as_much_as_a_pipe() {
    alone("a_stream_holds_as_much_as_a_pipe", || {
        let (mut host, mut slow) = (boot(2), Slow::new(ROOM));
        host.hold(HERE);
        host.hold(THERE);
        // Not the bytes at `HERE`, or it would be held there as it writes them.
        let until_full = Step::Repeat { back: 1, times: 63 };
        let code = code(&[
            write(CODE, ROOM / 64),
            until_full,
            Step::Load(HERE),
            write(CODE, 1),
            Step::Load(THERE),
            LEAVE,
        ]);
        launch(&mut host, 1, [0, 1, 0], &code);
        let open = slow.keep_the_open(&mut host);
        slow.serve(&mut host, |_, _| ());
        only_one_is_at(&host, HERE);
        host.let_go(HERE);
        assert!(host.next_request().is_none(), "the stream isn't open yet");
        assert_eq!(host.held(), [], "there is no room for one byte more");
        slow.take(&mut host, open);
        slow.serve(&mut host, |_, _| ());
        only_one_is_at(&host, THERE);
        host.let_go(THERE);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.sent, 2, "a full stream, and one byte");
        let bytes = &page(&code)[..ROOM / 64];
        let [all] = &*slow.closed else {
            panic!("one stream, closed once: {}", slow.closed.len())
        };
        let right = all[..] == [&bytes.repeat(64)[..], &bytes[..1]].concat();
        assert!(right, "it wrote something else");
        stop(host)
    })
}
/// One call writes twice as much as the stream holds. The host looks only when the kernel sleeps, and takes a part. So
/// each time the program has filled the stream to the last byte and waits, and it goes on as soon as there is room.
/// Nothing here depends on who is faster.
#[test]
fn a_full_stream_makes_the_writer_wait() {
    /// Not a whole number of pages, so each line begins somewhere else in the ring. Neither does the host take one.
    const LINE: usize = 2 * PAGE - 15;
    const PART: usize = 10_000;
    alone("a_full_stream_makes_the_writer_wait", || {
        let (mut host, mut slow) = (boot(2), Slow::new(ROOM));
        let code = code(&[Step::Call([WRITE_AGAIN, CODE, LINE as u64]), LEAVE]);
        launch(&mut host, 1, [0, 1, 0], &code);
        let mut line = page(&code);
        line.resize(LINE, 0);
        let (all, mut got) = (line.repeat(AGAIN), Vec::new());
        let is_send = |_: &Slow, asked: &Request| matches!(asked, Request::Send { .. });
        while let Some(send) = slow.keep(&mut host, is_send).pop() {
            // Up to the ring's end, and then from its beginning.
            let mut bytes = host.waiting(&send, 0);
            bytes.extend(host.waiting(&send, bytes.len()));
            let wanted = ROOM.min(all.len() - got.len());
            assert_eq!(bytes.len(), wanted, "it waits, and the stream isn't full");
            let part = &bytes[..PART.min(wanted)];
            got.extend_from_slice(part);
            host.answer(send, took(part.len()))
        }
        assert!(got == all, "it wrote something else");
        assert_eq!(slow.news, [(1, News::Loaded), (1, EXITED)]);
        stop(host)
    })
}
/// Each program writes so much, and looks. The host has taken nothing by then. Like a pipe of Linux, a stream has room if
/// 4096 bytes would go in at once: `programs/pipes.rs` asked.
#[test]
fn a_look_at_a_stream() {
    alone("a_look_at_a_stream", || {
        let mut host = boot(2);
        let full = ROOM / PAGE;
        let cases = [
            (0, 0, HAS_ROOM),
            (full - 1, 0, HAS_ROOM),
            (full - 1, 1, 0),
            (full, 0, 0),
        ];
        for (job, (pages, more, wanted)) in (1..).zip(cases) {
            let mut steps = vec![];
            if let Some(times) = pages.checked_sub(1) {
                steps.push(write(CODE, PAGE));
                steps.push(Step::Repeat {
                    back: 1,
                    times: times as u64,
                });
            }
            if more > 0 {
                steps.push(write(CODE, more))
            }
            steps.push(Step::Call([LOOK, 0, 0]));
            let mut slow = Slow::new(ROOM);
            launch(&mut host, job, [0, 1, 0], &code(&steps));
            let open = slow.keep_the_open(&mut host);
            slow.serve(&mut host, |_, _| ());
            slow.take(&mut host, open);
            slow.serve(&mut host, |_, _| ());
            let found = slow.news[1];
            let free = ROOM - pages * PAGE - more;
            assert_eq!(found, (job, with(wanted)), "a look with {free} bytes free");
        }
        stop(host)
    })
}
/// The host has refused the stream. That isn't the same as one that is full.
#[test]
fn a_look_at_a_broken_stream() {
    alone("a_look_at_a_broken_stream", || {
        let (mut host, mut slow) = (boot(2), Slow::new(PAGE));
        let until_it_fails = Step::Until {
            back: 1,
            n: Refusal::NoOutput as u64,
        };
        let look = Step::Call([LOOK, 0, 0]);
        let code = code(&[write(CODE, PAGE), until_it_fails, look]);
        launch(&mut host, 1, [0, 1, 0], &code);
        let open = slow.keep_the_open(&mut host);
        host.answer(open, refused(HostError::Denied));
        slow.serve(&mut host, |_, _| ());
        let found = slow.news[1];
        assert_eq!(found, (1, with(HAS_ROOM + IS_BROKEN)), "a look at it");
        stop(host)
    })
}
fn with(code: u32) -> News {
    let how = How::Exited;
    News::Ended(End { how, code })
}
/// A machine that has run for long may have no two free frames side by side. Its programs start all the same, and
/// write as they always do.
#[test]
fn a_stream_in_memory_that_is_all_in_pieces() {
    alone("a_stream_in_memory_that_is_all_in_pieces", as_long_as::<1>)
}
/// Or it has four, and so has a stream: neither one nor all that it would like.
#[test]
fn a_stream_as_long_as_the_longest_run() {
    alone("a_stream_as_long_as_the_longest_run", as_long_as::<4>)
}
/// The longest run has so many frames.
fn as_long_as<const RUN: usize>() {
    // The control thread takes the only longer one, before it asks for a command.
    let mut host = in_pieces::<{ 14 << 20 }, RUN>(2);
    // More than the stream holds, and less than twice that. If the ring were longer than its buffer, they would end in
    // the frames behind it, which are nobody's.
    let lines = 8 * RUN;
    let times = lines as u64 - 1;
    let code = code(&[write(CODE, 1000), Step::Repeat { back: 1, times }, LEAVE]);
    for job in 1..=3 {
        let mut slow = Slow::new(ROOM);
        launch(&mut host, job, [0, 1, 0], &code);
        let open = slow.keep_the_open(&mut host);
        slow.serve(&mut host, |_, _| ());
        // The program sleeps, because the stream is full.
        slow.take(&mut host, open);
        slow.serve(&mut host, |_, request| {
            if let Request::Send { ring, .. } = request {
                let len = ring.len as usize;
                assert!(len <= RUN * PAGE, "more than its buffer: {ring:?}")
            }
        });
        let whole = RUN * PAGE / 1000 * 1000;
        assert_eq!(slow.longest, whole, "as many lines as fit into the stream");
        assert_eq!(slow.news, [(job, News::Loaded), (job, EXITED)]);
        assert_eq!(slow.closed, [page(&code)[..1000].repeat(lines)]);
    }
    stop(host)
}
/// A program and its child write into one stream, and the program ends first. Each one's lines are whole and in
/// order, though the host never takes a whole number of them, and the stream closes when the second one is over. The
/// child comes with its first line while the program copies its own.
#[test]
fn two_writers_keep_their_lines_whole() {
    // More than the one page that a stream holds here.
    const LINES: u64 = if cfg!(miri) { 60 } else { 400 };
    alone("two_writers_keep_their_lines_whole", || {
        let mut host = in_pieces::<{ 14 << 20 }, 1>(2);
        let mut slow = Slow::new(1000);
        host.hold(WAIT);
        launch(&mut host, 1, [0, 1, 0], &writers(LINES, 2 * LINES));
        slow.serve(&mut host, |_, _| ());
        only_one_is_at(&host, WAIT);
        // Not sooner, because its line is loaded with its code.
        host.hold(OWN_LINE);
        host.let_go(WAIT);
        slow.serve(&mut host, |_, _| ());
        // The other CPU sleeps, so the child has got as far as it can.
        only_one_is_at(&host, OWN_LINE);
        host.let_go(OWN_LINE);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news, [(1, News::Loaded), (1, EXITED)]);
        let [all] = &*slow.closed else {
            panic!("one stream, closed once: {}", slow.closed.len())
        };
        for (got, wanted) in sorted(all, LINES, 2 * LINES) {
            assert!(got == wanted, "two writers got in each other's way")
        }
        assert!(are_whole(all), "a line is torn");
        stop(host)
    })
}
/// A program has its turn and too little room for its line, and its child stands behind it with another line. The host
/// takes half a line at a time. The first line still comes whole, once from the start of the ring, and once over its end.
#[test]
fn a_line_waits_until_all_of_it_fits() {
    const LINE: usize = 100;
    // Not all of the page, or the program itself would be held at `WAIT`.
    const HALF: usize = PAGE / 2;
    alone("a_line_waits_until_all_of_it_fits", || {
        let mut host = in_pieces::<{ 14 << 20 }, 1>(2);
        let child = code(&[Step::Load(WAIT), write(CODE, LINE), LEAVE]);
        let start = [START_BESIDE, CODE + 5 * Step::LEN, child.len() as u64];
        for (job, more) in [(1, HALF), (2, HALF - LINE / 2)] {
            let own = [
                write(CODE, HALF),
                write(CODE, more),
                Step::Call(start),
                write(CODE, LINE),
                LEAVE,
            ];
            let program = [code(&own), child.clone()].concat();
            host.hold(WAIT);
            launch(&mut host, job, [0, 1, 0], &program);
            let mut slow = Slow::new(LINE / 2);
            let open = slow.keep_the_open(&mut host);
            slow.serve(&mut host, |_, _| ());
            only_one_is_at(&host, WAIT);
            host.let_go(WAIT);
            slow.serve(&mut host, |_, _| ());
            slow.take(&mut host, open);
            slow.serve(&mut host, |_, _| ());
            let [own, its] = [page(&program), page(&child)];
            let all = [&own[..HALF], &own[..more], &own[..LINE], &its[..LINE]].concat();
            assert!(slow.closed == [all], "a line is torn")
        }
        stop(host)
    })
}
/// A program writes a whole page, and its child writes short lines all the time. The stream holds one page, so the
/// program needs all of it. It gets that before the child goes on, though the child would find room far sooner.
#[test]
fn a_page_beside_a_flood_of_lines() {
    const SHORT: usize = 100;
    const LINES: usize = 200;
    alone("a_page_beside_a_flood_of_lines", || {
        let mut host = in_pieces::<{ 14 << 20 }, 1>(2);
        let times = LINES as u64 - 1;
        let child = code(&[write(CODE, SHORT), Step::Repeat { back: 1, times }, LEAVE]);
        let start = [START_BESIDE, CODE + 4 * Step::LEN, child.len() as u64];
        let own = [
            Step::Call(start),
            Step::Load(WAIT),
            write(CODE, PAGE),
            LEAVE,
        ];
        let program = [code(&own), child.clone()].concat();
        host.hold(WAIT);
        launch(&mut host, 1, [0, 1, 0], &program);
        // The child has filled the stream, and has its next turn. The program comes after it.
        let mut slow = Slow::new(SHORT);
        let open = slow.keep_the_open(&mut host);
        slow.serve(&mut host, |_, _| ());
        only_one_is_at(&host, WAIT);
        host.let_go(WAIT);
        slow.serve(&mut host, |_, _| ());
        slow.take(&mut host, open);
        slow.serve(&mut host, |_, _| ());
        let line = &page(&child)[..SHORT];
        let before = PAGE / SHORT + 1;
        let all = [
            line.repeat(before),
            page(&program),
            line.repeat(LINES - before),
        ]
        .concat();
        assert!(
            slow.closed == [all],
            "the page doesn't come right after the child's turn"
        );
        stop(host)
    })
}
/// A program has its turn and waits for room, and its child stands behind it. Once the program is killed there, and the
/// child goes on. Once the host closes its end, and both hear of it. It's one test, because Miri takes longest to boot.
#[test]
fn a_turn_that_ends_without_room() {
    // Not all of the page, or the program itself would be held at `WAIT`.
    const HALF: usize = PAGE / 2;
    /// Until both wait. Returns the stream's `Open`, which the host hasn't answered, and the program.
    fn both_wait(host: &mut Host, slow: &mut Slow, job: u32, child: &[u8]) -> (Asked, Vec<u8>) {
        let start = [START_BESIDE, CODE + 5 * Step::LEN, child.len() as u64];
        let own = [
            write(CODE, HALF),
            Step::Repeat { back: 1, times: 1 },
            Step::Call(start),
            write(CODE, HALF),
            LEAVE,
        ];
        let program = [&code(&own), child].concat();
        host.hold(WAIT);
        launch(host, job, [0, 1, 0], &program);
        // While a CPU is held, it hears no answer. So the stream opens only once both wait.
        let open = slow.keep_the_open(host);
        slow.serve(host, |_, _| ());
        only_one_is_at(host, WAIT);
        host.let_go(WAIT);
        slow.serve(host, |_, _| ());
        assert_eq!(host.held(), [], "both wait");
        (open, program)
    }
    alone("a_turn_that_ends_without_room", || {
        let mut host = in_pieces::<{ 14 << 20 }, 1>(2);

        let mut slow = Slow::new(PAGE);
        let child = code(&[Step::Load(WAIT), write(CODE, 100), LEAVE]);
        let (open, program) = both_wait(&mut host, &mut slow, 1, &child);
        kill(&mut host, 1);
        slow.serve(&mut host, |_, _| ());
        slow.take(&mut host, open);
        slow.serve(&mut host, |_, _| ());
        let all = [&page(&program)[..HALF].repeat(2), &page(&child)[..100]].concat();
        assert!(slow.closed == [all], "the child never got its turn");

        let mut slow = Slow::new(PAGE);
        let until_it_fails = Step::Until {
            back: 1,
            n: Refusal::NoOutput as u64,
        };
        let child = code(&[Step::Load(WAIT), write(CODE, 100), until_it_fails, LEAVE]);
        let (open, _) = both_wait(&mut host, &mut slow, 2, &child);
        slow.take(&mut host, open);
        let is_send = |_: &Slow, asked: &Request| matches!(asked, Request::Send { .. });
        let send = slow.keep(&mut host, is_send).pop().expect("a page");
        host.answer(send, refused(HostError::Closed));
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.sent, 0, "the host takes no more, and gets more");
        assert_eq!(slow.news, [(2, News::Loaded), (2, EXITED)]);
        assert_eq!(slow.closed, [b""], "one of the two still waits");
        stop(host)
    })
}
/// A program leaves, and its child still has the stream. That one writes more than the host takes at once, and
/// leaves too.
#[test]
fn the_last_end_closes_after_the_bytes() {
    alone("the_last_end_closes_after_the_bytes", || {
        let mut host = boot(2);
        let child = code(&[write(CODE, PAGE), write(CODE, 500), LEAVE]);
        let start = [START_BESIDE, CODE + 2 * Step::LEN, child.len() as u64];
        let code = [code(&[Step::Call(start), LEAVE]), child.clone()].concat();
        launch(&mut host, 1, [0, 1, 0], &code);
        let mut slow = Slow::new(1000);
        let mut over = false;
        slow.serve(&mut host, |slow, request| {
            over |= matches!(request, Request::Report { news: EXITED, .. });
            if let Request::Close { stream, .. } = request {
                let has = slow.open[&stream.0].len();
                assert_eq!(has, PAGE + 500, "the stream closed without its last bytes")
            }
        });
        assert!(over, "the program is over");
        let page = page(&child);
        assert_eq!(slow.closed, [[&page[..], &page[..500]].concat()]);
        stop(host)
    })
}
/// The program hears that nobody wants its output, and the host never hears of the stream again.
#[test]
fn an_open_that_the_host_refuses() {
    alone("an_open_that_the_host_refuses", || {
        let mut host = boot(2);
        let until_it_fails = Step::Until {
            back: 1,
            n: Refusal::NoOutput as u64,
        };
        let code = code(&[write(CODE, 1000), until_it_fails, LEAVE]);
        launch(&mut host, 1, [0, 1, 0], &code);
        let mut slow = Slow::new(PAGE);
        let open = slow.keep_the_open(&mut host);
        host.answer(open, refused(HostError::Denied));
        slow.serve(&mut host, |_, request| {
            let report = matches!(request, Request::Report { .. });
            assert!(report, "the host knows no such stream: {request:?}")
        });
        assert_eq!(slow.news, [(1, News::Loaded), (1, EXITED)]);
        stop(host)
    })
}

/// A program writes a long piece that runs into a hole. It hears how much has gone, as if it had asked for no more than
/// that.
#[test]
fn a_write_that_faults_halfway() {
    alone("a_write_that_faults_halfway", || {
        // More than what goes in as one.
        const GOOD: usize = PAGE + 1000;
        let mut host = boot(1);
        let until_it_hears = Step::Until {
            back: 1,
            n: GOOD as u64,
        };
        let from = END - GOOD as u64;
        let code = code(&[write(from, GOOD + 20), until_it_hears, LEAVE]);
        launch(&mut host, 1, [0, 1, 0], &code);
        let mut slow = Slow::new(2 * PAGE);
        slow.serve(&mut host, |slow, request| {
            let all: usize = slow.open.values().map(Vec::len).sum();
            let more = matches!(request, Request::Send { .. }) && all > 0;
            assert!(!more, "the program didn't hear that its bytes are gone")
        });
        assert_eq!(slow.news, [(1, News::Loaded), (1, EXITED)]);
        assert_eq!(slow.closed, [vec![0; GOOD]]);
        stop(host)
    })
}
/// Behind a toy program's own page and its stack's there is nothing.
const END: u64 = CODE + 2 * PAGE as u64;
/// The same with a short line. It goes in whole or not at all, as into a pipe of Linux. So the program hears that its
/// buffer is bad, and nobody ever sees half of that line. The next one is right behind the one before.
#[test]
fn a_line_that_faults_halfway() {
    alone("a_line_that_faults_halfway", || {
        let mut host = boot(1);
        let until_it_hears = Step::Until {
            back: 1,
            n: Refusal::BadAddress as u64,
        };
        let code = code(&[
            write(CODE, 50),
            write(END - 10, 30),
            until_it_hears,
            write(CODE, 20),
            LEAVE,
        ]);
        launch(&mut host, 1, [0, 1, 0], &code);
        let mut slow = Slow::new(PAGE);
        slow.serve(&mut host, |slow, _| {
            let all: usize = slow.open.values().map(Vec::len).sum();
            assert!(all <= 70, "half a line has gone")
        });
        assert_eq!(slow.news, [(1, News::Loaded), (1, EXITED)]);
        let page = page(&code);
        let all = [&page[..50], &page[..20]].concat();
        assert!(slow.closed == [all], "half a line has gone");
        stop(host)
    })
}
/// Nobody wants the output any more, so the host takes none of it. The library answers so to every program whose
/// output nobody keeps.
#[test]
fn a_host_that_takes_nothing() {
    alone("a_host_that_takes_nothing", || {
        let (mut host, mut slow) = (boot(2), Slow::new(PAGE));
        let until_it_fails = Step::Until {
            back: 1,
            n: Refusal::NoOutput as u64,
        };
        let code = code(&[write(CODE, 100), until_it_fails, LEAVE]);
        launch(&mut host, 1, [0, 1, 0], &code);
        let is_send = |_: &Slow, asked: &Request| matches!(asked, Request::Send { .. });
        for send in slow.keep(&mut host, is_send) {
            host.answer(send, refused(HostError::Closed))
        }
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.sent, 0, "the host takes no more, and gets more");
        assert_eq!(slow.news, [(1, News::Loaded), (1, EXITED)]);
        stop(host)
    })
}
/// A program copies its line into a stream, and the host closes its end just then. Those bytes will never go, and
/// nobody waits for them. Another program has the stream too, and the host answers what that one has sent.
#[test]
fn a_host_that_closes_beside_a_writer() {
    const JOBS: u32 = if cfg!(miri) { 3 } else { 100 };
    alone("a_host_that_closes_beside_a_writer", || {
        const LINE: usize = 100;
        let until_it_fails = Step::Until {
            back: 1,
            n: Refusal::NoOutput as u64,
        };
        let child = [write(THERE, LINE), until_it_fails, LEAVE];
        let start = [START_BESIDE, CODE + 6 * Step::LEN, 3 * Step::LEN];
        let own = [
            write(HERE, LINE),
            Step::Call(start),
            Step::Load(WAIT),
            write(HERE, LINE),
            until_it_fails,
            LEAVE,
        ];
        let code = code(&[&own[..], &child].concat());
        let mut host = boot(2);
        for job in 1..=JOBS {
            for at in [HERE, THERE, WAIT] {
                host.hold(at)
            }
            launch(&mut host, job, [0, 1, 0], &code);
            while let Some(asked) = host.next_request() {
                host.answer(asked, DONE)
            }
            // The stream is open, or will be before this CPU does anything else. So the line goes out from here.
            only_one_is_at(&host, HERE);
            host.let_go(HERE);
            let send = host.next_request().expect("the line goes to the host");
            assert!(matches!(send.request, Request::Send { .. }), "{send:?}");
            // The program has its CPU until the child has the other one.
            assert!(host.next_request().is_none(), "one request at a time");
            host.let_go(WAIT);
            assert!(host.next_request().is_none(), "one request at a time");
            let copies = only_one_is_at(&host, THERE);
            assert_ne!(copies, send.cpu, "nobody else hears what the host says");

            let mut closed = took(LINE);
            closed.error = Some(HostError::Closed);
            host.answer(send, closed);
            assert!(host.next_request().is_none(), "somebody still copies");
            host.let_go(THERE);
            let (mut closes, mut over) = (0, 0);
            while let Some(asked) = host.next_request() {
                match asked.request {
                    Request::Close { .. } => closes += 1,
                    Request::Report { news: EXITED, .. } => over += 1,
                    Request::Send { .. } => panic!("the host takes no more, and gets more"),
                    Request::Open { .. }
                    | Request::Report { .. }
                    | Request::Recv { .. }
                    | Request::NextCommand { .. } => unreachable!("one program, and it ends"),
                }
                host.answer(asked, DONE)
            }
            assert_eq!((closes, over), (1, 1));
        }
        stop(host)
    })
}

/// One line, with a host that answers this request wrongly.
fn lie(which: fn(&Request) -> bool, answer: Reply) {
    let mut host = boot(1);
    launch(&mut host, 1, [0, 1, 0], &code(&[write(CODE, 100), LEAVE]));
    while let Some(asked) = host.next_request() {
        let lies = which(&asked.request);
        let reply = if lies { answer } else { right(&host, &asked) };
        host.answer(asked, reply)
    }
}
#[test]
fn a_reply_that_claims_too_much_stops_the_kernel() {
    let why = "SLOT: the host took more bytes than there were";
    stops("a_reply_that_claims_too_much_stops_the_kernel", why, || {
        lie(|request| matches!(request, Request::Send { .. }), took(101))
    })
}
#[test]
fn a_reply_of_nothing_stops_the_kernel() {
    let why = "SLOT: the host took no bytes, and doesn't say why";
    stops("a_reply_of_nothing_stops_the_kernel", why, || {
        lie(|request| matches!(request, Request::Send { .. }), DONE)
    })
}
const FOR_NOTHING: &str = "SLOT: the host moved bytes that nobody asked for";
#[test]
fn an_open_that_moves_bytes_stops_the_kernel() {
    let name = "an_open_that_moves_bytes_stops_the_kernel";
    stops(name, FOR_NOTHING, || {
        lie(|request| matches!(request, Request::Open { .. }), took(1))
    })
}
#[test]
fn a_report_that_moves_bytes_stops_the_kernel() {
    let name = "a_report_that_moves_bytes_stops_the_kernel";
    stops(name, FOR_NOTHING, || {
        lie(|request| matches!(request, Request::Report { .. }), took(1))
    })
}
const CANT: &str = "SLOT: the host refused what it can't refuse";
#[test]
fn a_report_that_is_refused_stops_the_kernel() {
    stops("a_report_that_is_refused_stops_the_kernel", CANT, || {
        let failed = refused(HostError::Failed);
        lie(|request| matches!(request, Request::Report { .. }), failed)
    })
}
#[test]
fn a_close_that_is_refused_stops_the_kernel() {
    stops("a_close_that_is_refused_stops_the_kernel", CANT, || {
        let failed = refused(HostError::Failed);
        lie(|request| matches!(request, Request::Close { .. }), failed)
    })
}

#[test]
fn a_question_for_a_command_that_is_dropped_stops_the_kernel() {
    let why = "SLOT: the host dropped the question for a command";
    let name = "a_question_for_a_command_that_is_dropped_stops_the_kernel";
    stops(name, why, || {
        let mut host = boot(1);
        host.drop_the_question();
        while host.next_request().is_some() {}
    })
}

/// The host forgets no stream, so the kernel runs out of numbers. A launch hears of it, and the machine goes on.
#[test]
fn no_stream_left_is_no_memory() {
    /// As many as the slots will do for.
    const STREAMS: usize = (carrick_wire::SLOTS - 2) / 3;
    /// Two outputs. A program's end would wait for the `Close` of its input.
    const EACH: usize = 2;
    /// Each time that the kernel has nothing to do, it looks at every stream there is. With some programs side by side
    /// that comes less often. With many it looks at all of those, too.
    const AT_ONCE: usize = 10;
    alone("no_stream_left_is_no_memory", || {
        // Here nearly every stream has one page. With 64 KiB for each, the memory would come to an end first.
        let mut host = in_pieces::<{ 64 << 20 }, 1>(2);
        let code = code(&[LEAVE]);
        let mut closes = Vec::new();
        let run = |host: &mut Host, closes: &mut Vec<Asked>, programs: usize| {
            (1..=programs as u32).for_each(|job| launch(host, job, [0, 1, 2], &code));
            let mut last = BTreeMap::new();
            while let Some(asked) = host.next_request() {
                if let Request::Report { job, news, .. } = asked.request {
                    last.insert(job.0, news);
                }
                if let Request::Close { .. } = asked.request {
                    closes.push(asked)
                } else {
                    host.answer(asked, DONE)
                }
            }
            last.into_values().collect::<Vec<_>>()
        };
        const { assert!((STREAMS / EACH).is_multiple_of(AT_ONCE)) }
        for _ in 0..STREAMS / EACH / AT_ONCE {
            assert_eq!(run(&mut host, &mut closes, AT_ONCE), [EXITED; AT_ONCE]);
        }
        assert_eq!(closes.len(), STREAMS / EACH * EACH);
        let none = News::NotStarted(StartError::NoMemory);
        assert_eq!(
            run(&mut host, &mut closes, 1),
            [none],
            "without a stream left"
        );
        for close in closes.drain(..) {
            host.answer(close, DONE)
        }
        assert_eq!(run(&mut host, &mut closes, 1), [EXITED], "they are back");
        for close in closes.drain(..) {
            host.answer(close, DONE)
        }
        stop(host)
    })
}
/// Near the stream limit (room for only 2 streams left), a launch that fails closes and frees its streams before
/// `NotStarted`, so an embedder launching again at once (even before answering `Report`) succeeds (#5043).
#[test]
fn an_embedder_launches_again_at_once_at_the_stream_limit() {
    const STREAMS: usize = (carrick_wire::SLOTS - 2) / 3;
    const EACH: usize = 2;
    const HOLD_JOBS: usize = (STREAMS - 2) / EACH;
    alone(
        "an_embedder_launches_again_at_once_at_the_stream_limit",
        || {
            let ok_code = code(&[LEAVE]);
            let bad_code = vec![0; MAX_CODE + 1];
            let mut host = in_pieces::<{ 64 << 20 }, 1>(1);
            let mut held_closes = Vec::with_capacity(STREAMS - 2);
            // Fill STREAMS - 2 streams by holding Close replies of exited output-only jobs in large batches so the
            // idle audit only runs between batches rather than after every job.
            for batch in (0..HOLD_JOBS).collect::<Vec<_>>().chunks(50) {
                for &idx in batch {
                    launch(&mut host, (idx + 1) as u32, [0, 1, 2], &ok_code);
                }
                while let Some(asked) = host.next_request() {
                    if matches!(asked.request, Request::Close { .. }) {
                        held_closes.push(asked);
                    } else {
                        host.answer(asked, DONE);
                    }
                }
            }
            assert_eq!(held_closes.len(), STREAMS - 2, "only 2 streams left");

            let mut next_job = (HOLD_JOBS + 1) as u32;
            // Test: (1) load fails (BadProgram) with [in, out], (2) NoPersonality with [in, out],
            // (3) partial open OOM (3 streams requested, only 2 fit -> NotStarted(NoMemory)).
            for (case, who, stdio, payload, why) in [
                (
                    "bad_load",
                    TOY,
                    [1, 2, 0],
                    bad_code.as_slice(),
                    StartError::BadProgram,
                ),
                (
                    "no_personality",
                    NOBODY,
                    [1, 2, 0],
                    ok_code.as_slice(),
                    StartError::NoPersonality,
                ),
                (
                    "partial_open",
                    TOY,
                    [1, 2, 3],
                    ok_code.as_slice(),
                    StartError::NoMemory,
                ),
            ] {
                let fail_job = next_job;
                let retry_job = next_job + 1;
                next_job += 2;

                launch_as(&mut host, who, fail_job, stdio, payload);
                let mut saw_close = 0usize;
                let mut held_report = None;
                while let Some(asked) = host.next_request() {
                    match asked.request {
                        Request::Open { .. } => host.answer(asked, DONE),
                        Request::Close { .. } => {
                            saw_close += 1;
                            host.answer(asked, DONE);
                        }
                        Request::Report { job, news } if job == JobId(fail_job) => {
                            assert_eq!(news, News::NotStarted(why), "{case}");
                            assert_eq!(
                                saw_close, 2,
                                "{case}: both streams closed before NotStarted"
                            );
                            held_report = Some(asked);
                            break;
                        }
                        other @ (Request::Recv { .. }
                        | Request::Send { .. }
                        | Request::NextCommand { .. }
                        | Request::Report { .. }) => {
                            panic!("{case}: unexpected {other:?}")
                        }
                    }
                }
                let held_report = held_report.expect("NotStarted arrived");

                // Relaunch AT ONCE with 2 streams before answering the Report.
                launch(&mut host, retry_job, [1, 2, 0], &ok_code);
                host.answer(held_report, DONE);
                let mut retry_news = Vec::new();
                while let Some(asked) = host.next_request() {
                    if let Request::Report { job, news } = asked.request
                        && job == JobId(retry_job)
                    {
                        retry_news.push(news);
                    }
                    host.answer(asked, DONE);
                }
                assert_eq!(
                    retry_news,
                    [News::Loaded, EXITED],
                    "{case}: immediate relaunch must find both streams free"
                );
            }

            let mut wake = Vec::new();
            for close in held_closes {
                if let Some(late) = host.answer_ahead(close, DONE) {
                    wake.push(late);
                }
            }
            for late in wake {
                host.interrupts(late);
            }
            stop(host);
        },
    )
}

const NOBODY: PersonalityName = PersonalityName::of(b"nobody");
const NEVER_RAN: News = News::NotStarted(StartError::NoPersonality);

/// What the host knows of a program.
struct Known {
    end: News,
    stdio: [u32; 3],
    /// With which call each of the two writes, and how many lines.
    writers: [(u64, u64); 2],
}
impl Known {
    /// How many lines of each go into the stream with this offer.
    fn lines(&self, offer: Offer) -> [u64; 2] {
        self.writers.map(|(call, times)| {
            let its = if call == WRITE_LINE { 1 } else { 2 };
            if self.stdio[its] == offer.0 { times } else { 0 }
        })
    }
}
struct Out {
    job: u32,
    offer: Offer,
    bytes: Vec<u8>,
    closed: bool,
}
/// Many programs side by side, on four CPUs. They write to one output, to both, or to both with one stream for
/// them. Some have an input too, which they don't read, and some never start. The host answers in any order, takes nothing, a part or all but one byte, refuses
/// streams and closes them. What it does take is right, and it is there before it hears that the program is over.
///
/// A real host answers a report at once, and there is one slot for them. So while this one keeps a report back,
/// the next one waits in the kernel, and a job that is over too early doesn't show. It does so only now and then.
#[test]
fn a_host_that_answers_in_any_order() {
    alone("a_host_that_answers_in_any_order", || in_any_order(boot(4)))
}
/// The same in memory that is all in pieces. There a stream has one page, so the writers often wait for room.
#[test]
fn a_host_that_answers_in_any_order_with_short_streams() {
    let name = "a_host_that_answers_in_any_order_with_short_streams";
    alone(name, || in_any_order(in_pieces::<{ 128 << 20 }, 1>(4)))
}
fn in_any_order(mut host: Host) {
    const JOBS: u32 = if cfg!(miri) { 4 } else { 400 };
    const LINES: usize = if cfg!(miri) { 12 } else { 300 };
    let mut dice = Dice(4434);
    let mut kept: Vec<Asked> = Vec::new();
    let mut jobs = BTreeMap::new();
    let mut open = BTreeMap::<u32, Out>::new();
    let (mut over, mut next) = (0, 1);
    loop {
        let running = next - 1 - over;
        // After a launch that has failed, it wants no other one until the host has answered.
        let may = next <= JOBS && running < 20 && dice.below(4) == 0;
        if may && host.wants_command() {
            let times = 1 + dice.below(LINES) as u64;
            let child = (dice.below(3) * LINES / 3) as u64;
            let calls = [(); 2].map(|()| [WRITE_LINE, WRITE_ERROR][dice.below(2)]);
            let stdin = 3 * next;
            let stdout = stdin + 1;
            let stdio = [
                [0, stdin][dice.below(2)],
                stdout,
                [0, stdout, stdout + 1][dice.below(3)],
            ];
            let code = writers_to(calls, times, child);
            let known = if dice.below(8) > 0 {
                launch(&mut host, next, stdio, &code);
                Known {
                    end: EXITED,
                    stdio,
                    writers: [(calls[0], times), (calls[1], child)],
                }
            } else {
                launch_as(&mut host, NOBODY, next, stdio, &code);
                Known {
                    end: NEVER_RAN,
                    stdio,
                    writers: calls.map(|call| (call, 0)),
                }
            };
            jobs.insert(next, known);
            next += 1;
        }
        let more = if kept.is_empty() || dice.below(3) > 0 {
            host.next_request()
        } else {
            None
        };
        if let Some(asked) = more {
            let Request::Report { job, news } = asked.request else {
                kept.push(asked);
                continue;
            };
            if news != News::Loaded {
                let known = &jobs[&job.0];
                assert_eq!(news, known.end);
                for out in open.values().filter(|out| out.job == job.0 && !out.closed) {
                    let [times, child] = known.lines(out.offer);
                    let [(got, wanted), _] = sorted(&out.bytes, times, child);
                    assert!(
                        got == wanted,
                        "the program is over, and its output isn't here"
                    )
                }
                over += 1
            }
            if dice.below(8) == 0 {
                kept.push(asked)
            } else {
                host.answer(asked, DONE)
            }
            continue;
        }
        if kept.is_empty() {
            // The kernel sleeps, and the host owes it nothing.
            assert_eq!(next - 1, over, "a program never ends");
            if over == JOBS {
                break;
            }
            continue;
        }
        let asked = kept.swap_remove(dice.below(kept.len()));
        let mut reply = DONE;
        match asked.request {
            Request::Open { stream, offer } => {
                if dice.below(6) == 0 {
                    reply = refused(HostError::Denied)
                } else {
                    let new = Out {
                        job: offer.0 / 3,
                        offer,
                        bytes: Vec::new(),
                        closed: false,
                    };
                    open.insert(stream.0, new);
                }
            }
            Request::Send { stream, .. } => {
                let out = open.get_mut(&stream.0).expect("it's open");
                let mut taken = 0;
                // Often it looks again, and there may be more.
                loop {
                    let mut bytes = host.waiting(&asked, taken);
                    let all = bytes.len();
                    out.closed = dice.below(20) == 0;
                    let least = usize::from(!out.closed && taken == 0);
                    let some = least + dice.below(all + 1 - least);
                    let most = all.saturating_sub(1).max(least);
                    bytes.truncate([least, some, most, all][dice.below(4)]);
                    out.bytes.extend(&bytes);
                    taken += bytes.len();
                    if out.closed || dice.below(2) == 0 {
                        break;
                    }
                }
                reply = took(taken);
                reply.error = out.closed.then_some(HostError::Closed)
            }
            Request::Close { stream, .. } => {
                let out = open.remove(&stream.0).expect("it's open");
                let [times, child] = jobs[&out.job].lines(out.offer);
                // One that the host closed may end in the middle of a line.
                let lines = out.bytes.len() / LINE * LINE;
                let whole = out.closed || lines == out.bytes.len();
                assert!(whole && are_whole(&out.bytes[..lines]), "a line is torn");
                for (got, wanted) in sorted(&out.bytes, times, child) {
                    let right = if out.closed {
                        wanted.starts_with(&got)
                    } else {
                        got == wanted
                    };
                    assert!(right, "the stream closed with the wrong bytes")
                }
            }
            Request::Report { .. } => {}
            Request::Recv { .. } | Request::NextCommand { .. } => unreachable!("nobody reads"),
        }
        host.answer(asked, reply)
    }
    stop(host)
}

/// A reply that comes just before its CPU clears the note is found by the look after that.
#[test]
fn a_reply_comes_just_before_the_note_is_cleared() {
    alone("a_reply_comes_just_before_the_note_is_cleared", || {
        let mut host = boot(1);
        launch(&mut host, 1, [0, 1, 2], &code(&[LEAVE]));
        let mut closes = Vec::new();
        let mut others = Vec::new();
        loop {
            while let Some(asked) = host.next_request() {
                match asked.request {
                    Request::Close { .. } => closes.push(asked),
                    Request::Open { .. }
                    | Request::Recv { .. }
                    | Request::Send { .. }
                    | Request::NextCommand { .. }
                    | Request::Report { .. } => others.push(asked),
                }
            }
            // One at a time, and each to a kernel that sleeps.
            let Some(asked) = others.pop() else { break };
            host.answer(asked, DONE)
        }
        // If `LooksThenClears` already lost a reply during startup, the CPU sleeps before both
        // `Close` requests arrive.
        assert_eq!(closes.len(), 2, "a CPU sleeps, and a reply lies there");
        let [first, second] = <[Asked; 2]>::try_from(closes).expect("two outputs");
        let before = carrick_ladder::fake_cpu::total(Count::Reply);
        host.hold(Host::CLEARS);
        host.answer(first, DONE);
        assert!(host.next_request().is_none());
        assert_eq!(host.held(), [(CpuId(0), Host::CLEARS)]);
        host.answer(second, DONE);
        host.let_go(Host::CLEARS);
        assert!(host.next_request().is_none());
        let seen = carrick_ladder::fake_cpu::total(Count::Reply) - before;
        assert_eq!(seen, 2, "a CPU sleeps, and a reply lies there");
        stop(host)
    })
}
