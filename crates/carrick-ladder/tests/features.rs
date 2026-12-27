//! Linux's features, on and off: what the kernel makes of a call that belongs to one. The kernel is whole, on the fake CPU,
//! and its programs make x86-64's calls. `tests/linux.rs` has the same with real programs, and on arm64 too.
use carrick_ladder::{
    alone::alone,
    fake_cpu::{Host, Step},
    hosted::{
        EXITED, LinuxLaunch, PAGE, Slow, boot_linux, launch_linux, linux_payload, stop,
        with_a_third,
    },
    programs::WRITTEN,
};
use carrick_linux_abi::{Answer, Call, Errno, Feature, Features, x86_64};
use carrick_wire::{Count, End, How, News, StartError, Writer};

/// All that `fork` asks of `clone`: a signal when the child ends.
const SIGCHLD: u64 = 17;

fn payload(features: Features, steps: &[Step]) -> LinuxLaunch {
    linux_payload(features, steps, 0)
}
/// Makes each of these calls, and goes on once it has heard ENOSYS. Then it ends well. So whoever has written one of them may only ask for
/// it while its feature is off.
fn asks_for(calls: impl IntoIterator<Item = u32>) -> Vec<Step> {
    let n = Answer::from(Errno::ENOSYS).register();
    let calls = calls
        .into_iter()
        .flat_map(|call| [Step::Call([call.into(), 0, 0]), Step::Until { back: 1, n }]);
    let end = Step::Call([x86_64::SYS_EXIT_GROUP.into(), 0, 0]);
    calls.chain([end]).collect()
}
fn calls_of(feature: Feature) -> impl Iterator<Item = u32> {
    feature.entry().calls.iter().map(|call| call.x86_64)
}
fn all_calls() -> impl Iterator<Item = u32> {
    Feature::ALL.iter().flat_map(|one| calls_of(*one))
}
/// Those that nobody has written.
fn gaps() -> impl Iterator<Item = u32> {
    all_calls().filter(|number| !is_written(*number))
}
fn is_written(number: u32) -> bool {
    let its = |(one, call): &(u32, Call)| *one == number && WRITTEN.contains(call);
    x86_64::CALLS.iter().any(its)
}
fn without(off: &[Feature]) -> Features {
    Features::without(off.iter().copied()).expect("nothing that is on needs one of them")
}
/// How many of a program's calls were counted as missing in carrick.
fn missing(host: &mut Host, job: u32, features: Features, steps: &[Step]) -> u64 {
    missing_ending(host, job, features, steps, EXITED)
}
/// Same as [`missing`], when the call itself ends the program otherwise (such as `rt_sigreturn` without a frame).
fn missing_ending(host: &mut Host, job: u32, features: Features, steps: &[Step], end: News) -> u64 {
    let missing = |host: &Host| host.counts()[Count::UnknownCall as usize];
    let before = missing(host);
    let mut slow = Slow::new(PAGE);
    launch_linux(host, job, [0; 3], &payload(features, steps));
    slow.serve(host, |_, _| ());
    assert_eq!(slow.news, [(job, News::Loaded), (job, end)]);
    missing(host) - before
}
/// While its feature is on, a call that nobody has written is a gap in carrick. If it's off, that is how the program was meant to find it. The
/// program hears the same. And one that somebody has written is gone with its feature too.
#[test]
fn a_call_that_is_off_is_no_gap() {
    // Before anybody asks for it: were it on, the program below would wait for its ENOSYS for ever.
    assert!(
        !Features::default().has(Feature::Rseq),
        "`rseq` is off at first"
    );
    alone("a_call_that_is_off_is_no_gap", || {
        let mut host = boot_linux(2);
        let (all, open) = (asks_for(all_calls()), asks_for(gaps()));
        let every = gaps().count() as u64;
        let mut jobs = 1..;
        let mut count = |features, steps: &[Step]| {
            let job = jobs.next().expect("there are many");
            missing(&mut host, job, features, steps)
        };
        assert_eq!(count(Features::EVERYTHING, &open), every, "all of them on");
        assert_eq!(count(without(Feature::ALL), &open), 0, "all of them off");
        // If a written one weren't gone, its program would never end. So this comes second.
        assert_eq!(
            count(without(Feature::ALL), &all),
            0,
            "the written ones off"
        );
        let with_rseq = asks_for(gaps().chain(calls_of(Feature::Rseq)));
        let at_first = count(Features::default(), &with_rseq);
        assert_eq!(at_first, every, "gaps at first");
        for &feature in Feature::ALL {
            // The internet needs sockets, so it goes with them.
            let needs_it = |one: &&Feature| one.entry().needs.contains(&feature);
            let mut off = vec![feature];
            off.extend(Feature::ALL.iter().filter(needs_it));
            // `rseq` is off anyway.
            off.push(Feature::Rseq);
            let gone = |feature: &Feature| off.contains(feature);
            let own = Feature::ALL.iter().filter(|one| gone(one));
            let own: Vec<_> = own.flat_map(|one| calls_of(*one)).collect();
            let written = own.iter().copied().filter(|number| is_written(*number));
            let asks = asks_for(gaps().chain(written.clone()));
            let gone = (own.len() - written.count()) as u64;
            let left = count(without(&off), &asks);
            assert_eq!(left, every - gone, "gaps without {feature:?}");
        }
        // What nobody knows is still a gap.
        let nobodys = asks_for([0x7fff]);
        assert_eq!(count(without(Feature::ALL), &nobodys), 1, "nobody's call");
        stop(host)
    })
}
/// Whatever is on the list of calls that work does something. Without this, a name on that list and in `docs/linux.md`
/// would be enough. Most of them get a senseless first argument, and only find that out.
#[test]
fn a_call_that_works_is_no_gap() {
    alone("a_call_that_works_is_no_gap", || {
        let mut host = boot_linux(2);
        let end = Step::Call([x86_64::SYS_EXIT_GROUP.into(), 0, 0]);
        // `exit_group` is in every program anyway. And `pause` would sleep for ever, because no handler comes: that it works says
        // `cuts::only_a_handler_ends_a_sleep` in `fake_linux.rs`.
        let asked = |call: &&Call| ![Call::ExitGroup, Call::Pause].contains(*call);
        for (job, call) in (1..).zip(WRITTEN.iter().filter(asked)) {
            let (n, _) = x86_64::CALLS
                .iter()
                .find(|(_, one)| one == call)
                .expect("x86-64 has all of them");
            let first = if *call == Call::Exit {
                0
            } else if *call == Call::Clone {
                SIGCHLD
            } else if *call == Call::Prctl {
                // `PR_GET_DUMPABLE`. Nobody has written what it asks with a senseless one.
                3
            } else if *call == Call::Ppoll {
                // A bad place for the time, or it would have to wait, and nobody has written that.
                with_a_third(u32::MAX, 1)
            } else {
                u32::MAX.into()
            };
            let second = if *call == Call::RtSigpending {
                // Nobody has written it for less than a whole set of signals.
                8
            } else {
                0
            };
            let steps = [Step::Call([(*n).into(), first, second]), end];
            let wants = if *call == Call::RtSigreturn {
                News::Ended(End {
                    how: How::Faulted,
                    code: 11,
                })
            } else {
                EXITED
            };
            let gaps = missing_ending(&mut host, job, Features::default(), &steps, wants);
            assert_eq!(gaps, 0, "nobody has written {call:?}");
        }
        stop(host)
    })
}
/// Whatever isn't on that list is a gap. So whoever writes a call and forgets the list hears of it on any machine.
#[test]
fn a_call_that_isnt_on_the_list_is_a_gap() {
    alone("a_call_that_isnt_on_the_list_is_a_gap", || {
        let mut host = boot_linux(2);
        let end = Step::Call([x86_64::SYS_EXIT_GROUP.into(), 0, 0]);
        let others = x86_64::CALLS
            .iter()
            .filter(|(_, call)| !WRITTEN.contains(call));
        for (job, (n, call)) in (1..).zip(others) {
            let steps = [Step::Call([(*n).into(), u32::MAX.into(), 0]), end];
            let gaps = missing(&mut host, job, Features::EVERYTHING, &steps);
            assert_eq!(gaps, 1, "{call:?} works, and isn't in WRITTEN");
        }
        stop(host)
    })
}
/// It asks for the same calls as its parent, which waits for it. If it had a feature that its parent hasn't, its calls would
/// be gaps.
#[test]
fn a_child_has_its_parents_features() {
    alone("a_child_has_its_parents_features", || {
        let mut host = boot_linux(2);
        let both_ask = |mut steps: Vec<Step>| {
            let end = steps.pop().expect("the last one");
            let wait = Step::Call([x86_64::SYS_WAIT4.into(), u32::MAX.into(), 0]);
            [
                &[Step::Call([x86_64::SYS_CLONE.into(), SIGCHLD, 0])],
                &steps[..],
                &[wait, end],
            ]
            .concat()
        };
        let open = both_ask(asks_for(gaps()));
        let none = missing(&mut host, 1, without(Feature::ALL), &open);
        assert_eq!(none, 0, "a child's gaps, with all of them off");
        // If its child had a written one, it would never end. So this comes second.
        let all = both_ask(asks_for(all_calls()));
        let none = missing(&mut host, 2, without(Feature::ALL), &all);
        assert_eq!(none, 0, "a child's gaps, with the written ones off");
        let every = 2 * gaps().count() as u64;
        let both = missing(&mut host, 3, Features::EVERYTHING, &open);
        assert_eq!(both, every, "two processes' gaps, with all of them on");
        stop(host)
    })
}
/// No host of ours can write such a payload.
#[test]
fn a_senseless_set_starts_nothing() {
    alone("a_senseless_set_starts_nothing", || {
        let mut host = boot_linux(2);
        let never = News::NotStarted(StartError::BadProgram);
        let steps = asks_for([]);
        // The head begins with two counts, and then comes a word with a bit for each that is off.
        for (job, off, news) in [
            (1, 1u64 << 63, &[never][..]),
            (2, 1 << Feature::Sockets as u32, &[never]),
            (3, 1 << Feature::Epoll as u32, &[News::Loaded, EXITED]),
        ] {
            let mut program = payload(Features::default(), &steps);
            let mut head = Writer::new(&mut program.payload);
            head.put(&[1u32, 0])
                .expect("one argument, and no environment");
            head.put(&off).expect("room");
            let mut slow = Slow::new(PAGE);
            launch_linux(&mut host, job, [0; 3], &program);
            slow.serve(&mut host, |_, _| ());
            let news: Vec<_> = news.iter().map(|news| (job, *news)).collect();
            assert_eq!(slow.news, news, "{off:#x} is off");
        }
        stop(host)
    })
}
