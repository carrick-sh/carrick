//! Linux's features, on and off: what the kernel makes of a call that belongs to one. The kernel is whole, on the fake CPU,
//! and its programs make x86-64's calls. `tests/linux.rs` has the same with real programs, and on arm64 too.
use carrick_elf::SegmentFlags;
use carrick_guest_linux::Linux;
use carrick_kernel::run;
use carrick_ladder::{
    alone::alone,
    fake_cpu::{FakeCpu, Host, Step},
    hosted::{CODE, EXITED, PAGE, Part, Slow, boot_with, code, launch_as, linux_program, stop},
};
use carrick_linux_abi::{Answer, Errno, Feature, Features, LINUX, x86_64};
use carrick_wire::{Count, News, StartError, Writer};

/// A program of these steps, as Linux wants it.
fn payload(features: Features, steps: &[Step]) -> Vec<u8> {
    let code = code(steps);
    let part = Part {
        at: CODE,
        may: SegmentFlags::EXECUTE,
        bytes: &code,
        len: code.len(),
    };
    linux_program(features, &[part], CODE)
}
/// Makes each of these calls, and goes on once it has heard ENOSYS. Then it ends well.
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
fn without(off: &[Feature]) -> Features {
    Features::without(off.iter().copied()).expect("nothing that is on needs one of them")
}
/// How many of a program's calls were counted as missing in carrick.
fn missing(host: &mut Host, job: u32, features: Features, steps: &[Step]) -> u64 {
    let missing = |host: &Host| host.counts()[Count::UnknownCall as usize];
    let before = missing(host);
    let mut slow = Slow::new(PAGE);
    launch_as(host, LINUX, job, [0; 3], &payload(features, steps));
    slow.serve(host, |_, _| ());
    assert_eq!(slow.news, [(job, News::Loaded), (job, EXITED)]);
    missing(host) - before
}
fn linux() -> Host {
    boot_with(2, 64 << 20, |record, cpu| {
        run::<FakeCpu>(record, cpu, |kinds, at| kinds.add(at, Linux::default()))
    })
}

/// Nobody has written any of them. While its feature is on, such a call is a gap in carrick. If it's off, that is how the
/// program was meant to find it. The program hears the same.
#[test]
fn a_call_that_is_off_is_no_gap() {
    alone("a_call_that_is_off_is_no_gap", || {
        let mut host = linux();
        let all = asks_for(all_calls());
        let every = all_calls().count() as u64;
        let mut jobs = 1..;
        let mut count = |features, steps: &[Step]| {
            let job = jobs.next().expect("there are many");
            missing(&mut host, job, features, steps)
        };
        assert_eq!(count(Features::default(), &all), every, "all of them on");
        assert_eq!(count(without(Feature::ALL), &all), 0, "all of them off");
        for &feature in Feature::ALL {
            // The internet needs sockets, so it goes with them.
            let needs_it = |one: &&Feature| one.entry().needs.contains(&feature);
            let mut off = vec![feature];
            off.extend(Feature::ALL.iter().filter(needs_it));
            let own = calls_of(feature).count() as u64;
            let left = count(without(&off), &all);
            assert_eq!(left, every - own, "gaps without {feature:?}");
        }
        // What nobody knows is still a gap.
        let nobodys = asks_for([0x7fff]);
        assert_eq!(count(without(Feature::ALL), &nobodys), 1, "nobody's call");
        stop(host)
    })
}
/// It asks for the same calls as its parent, which waits for it. If it had a feature that its parent hasn't, its calls would
/// be gaps.
#[test]
fn a_child_has_its_parents_features() {
    /// All that `fork` asks of `clone`: a signal when the child ends.
    const SIGCHLD: u64 = 17;
    alone("a_child_has_its_parents_features", || {
        let mut host = linux();
        let mut steps = asks_for(all_calls());
        let end = steps.pop().expect("the last one");
        let wait = Step::Call([x86_64::SYS_WAIT4.into(), u32::MAX.into(), 0]);
        let all = [
            &[Step::Call([x86_64::SYS_CLONE.into(), SIGCHLD, 0])],
            &steps[..],
            &[wait, end],
        ]
        .concat();
        let none = missing(&mut host, 1, without(Feature::ALL), &all);
        assert_eq!(none, 0, "a child's gaps, with all of them off");
        let every = 2 * all_calls().count() as u64;
        let both = missing(&mut host, 2, Features::default(), &all);
        assert_eq!(both, every, "two processes' gaps, with all of them on");
        stop(host)
    })
}
/// No host of ours can write such a payload.
#[test]
fn a_senseless_set_starts_nothing() {
    alone("a_senseless_set_starts_nothing", || {
        let mut host = linux();
        let never = News::NotStarted(StartError::BadProgram);
        let steps = asks_for([]);
        // The head begins with two counts, and then comes a word with a bit for each that is off.
        for (job, off, news) in [
            (1, 1u64 << 63, &[never][..]),
            (2, 1 << Feature::Sockets as u32, &[never]),
            (3, 1 << Feature::Epoll as u32, &[News::Loaded, EXITED]),
        ] {
            let mut bytes = payload(Features::default(), &steps);
            let mut head = Writer::new(&mut bytes);
            head.put(&[1u32, 0])
                .expect("one argument, and no environment");
            head.put(&off).expect("room");
            let mut slow = Slow::new(PAGE);
            launch_as(&mut host, LINUX, job, [0; 3], &bytes);
            slow.serve(&mut host, |_, _| ());
            let news: Vec<_> = news.iter().map(|news| (job, *news)).collect();
            assert_eq!(slow.news, news, "{off:#x} is off");
        }
        stop(host)
    })
}
