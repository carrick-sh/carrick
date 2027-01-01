//! Who stands in a folder, and who leaves it: whole programs on the fake CPU. Each ends in a folder that nobody can find any more, so the last one that leaves
//! has to be a thread.
extern crate std;

use crate::{
    calls::{ANSWERS, DATA, PAGE, Texts, boot_on, call, forks, no, runs_in, with_handler},
    mounting::tests::{at, image, mounted},
};
use carrick_ladder::{
    alone::alone,
    fake_cpu::{Host, Step},
    hosted::{ROOM, Slow, launch_linux_in, stop},
};
use carrick_linux_abi::{Errno, x86_64::*};
use std::{mem, vec::Vec};

/// clone(2): the child is where its parent is, and goes where it goes.
const CLONE_FS: u32 = 0x200;
/// The parent gets a descriptor of its child, and its number is the last thing that is written before there is a child.
const CLONE_PIDFD: u32 = 0x1000;
const SIGCHLD: u32 = 17;
const SIGUSR1: u32 = 10;
/// Where a call puts its answer.
const TO: u32 = DATA + PAGE as u32;

/// A child with these flags that does this and ends. The parent goes on behind it, also if there is no child.
fn a_child(flags: u32, its_descriptor: u32, does: &[Step]) -> Vec<Step> {
    let over = does.len() as u64 + 2;
    let begins = [
        call(SYS_CLONE, [flags | SIGCHLD, 0, its_descriptor]),
        Step::Until {
            back: over.wrapping_neg(),
            n: 0,
        },
    ];
    [&begins, does, &[call(SYS_EXIT_GROUP, [0])]].concat()
}
/// wait4(2) for any child.
const WAITS: Step = Step::Call([SYS_WAIT4 as u64, u32::MAX as u64, 0]);
/// Two folders in `/folder`.
fn makes_two(texts: &mut Texts) -> [Step; 2] {
    ["/folder/a", "/folder/a/b"].map(|path| call(SYS_MKDIR, [texts.at(path), 0o755]))
}
/// It goes into the inner one and removes both, and then it ends there.
fn ends_there(texts: &mut Texts) -> [Step; 3] {
    let [a, b] = ["/folder/a", "/folder/a/b"].map(|path| texts.at(path));
    [
        call(SYS_CHDIR, [b]),
        call(SYS_RMDIR, [b]),
        call(SYS_RMDIR, [a]),
    ]
}

/// There is no child after all, because nobody can write its descriptor's number to address 0. By then it had its parent's folder already.
#[test]
fn a_refused_child_stands_nowhere() {
    alone(
        "paths::tests::stands::a_refused_child_stands_nowhere",
        || {
            let mut host = boot_on(1);
            let mut texts = Texts::default();
            let refused = call(SYS_CLONE, [CLONE_FS | CLONE_PIDFD | SIGCHLD, 0, 0]);
            let steps = [
                &makes_two(&mut texts)[..],
                &[refused],
                &ends_there(&mut texts),
            ]
            .concat();
            let what = mounted(&[at(c"/folder")], c"/folder", &steps, &texts);
            for job in 1..=3 {
                let (_, answers) = runs_in(&mut host, image(), job, &what);
                // A child's registers already have its 0 by then.
                let want = [0, 0, 0, no(Errno::EFAULT), 0, 0, 0];
                assert!(answers.ends_with(&want), "{answers:?}")
            }
            stop(host)
        },
    )
}

/// A child ends that had its parent's folder. The parent is still there.
#[test]
fn a_child_that_ends_takes_nobody_with_it() {
    alone(
        "paths::tests::stands::a_child_that_ends_takes_nobody_with_it",
        || {
            let mut host = boot_on(1);
            let mut texts = Texts::default();
            let steps = [
                &makes_two(&mut texts)[..],
                &a_child(CLONE_FS, 0, &[]),
                &[WAITS, call(SYS_GETCWD, [TO, PAGE as u32])],
                &ends_there(&mut texts),
            ]
            .concat();
            let what = mounted(&[at(c"/folder")], c"/folder", &steps, &texts);
            let (_, answers) = runs_in(&mut host, image(), 1, &what);
            let is_there = b"/folder\0".len() as i64;
            assert!(answers.ends_with(&[is_there, 0, 0, 0]), "{answers:?}");
            stop(host)
        },
    )
}

/// Somebody goes into a folder, makes a child, removes the folder and ends. The child is the last one there. It still stands in a folder, which has no name any
/// more, and lets go of it as it ends.
#[test]
fn a_child_stays_where_its_parent_was() {
    alone(
        "paths::tests::stands::a_child_stays_where_its_parent_was",
        || {
            // The child waits on one of them.
            let mut host = boot_on(2);
            for (job, flags) in [(1, CLONE_FS), (2, 0)] {
                let mut texts = Texts::default();
                let waits_for = DATA + 1032;
                let child = [
                    Step::Load(waits_for.into()),
                    call(SYS_GETCWD, [TO, PAGE as u32]),
                ];
                let steps = [&makes_two(&mut texts)[..], &{
                    let [goes, removes @ ..] = ends_there(&mut texts);
                    let parent = [&[goes][..], &a_child(flags, 0, &child), &removes].concat();
                    forks(&parent, &[WAITS, WAITS])
                }]
                .concat();
                let what = mounted(&[at(c"/folder")], c"/folder", &steps, &texts);
                host.hold(waits_for.into());
                let _ = mem::take(&mut *ANSWERS.lock().unwrap());
                let mut slow = Slow::new(ROOM);
                launch_linux_in(&mut host, image(), job, [0, 1, 0], &what);
                slow.serve(&mut host, |_, _| ());
                // Two CPUs write down their answers, in any order.
                let mut before = mem::take(&mut *ANSWERS.lock().unwrap());
                before.sort();
                host.let_go(waits_for.into());
                slow.serve(&mut host, |_, _| ());
                let answers = mem::take(&mut *ANSWERS.lock().unwrap());
                assert_eq!(
                    before,
                    [0, 0, 0, 0, 0, 0, 0, 2, 2, 3],
                    "both folders go, and then its parent"
                );
                assert_eq!(answers, [no(Errno::ENOENT), 3], "its folder has no name");
            }
            stop(host)
        },
    )
}

/// A signal comes to the whole group while one of them forks. So there is no child yet: the handler runs first, and then the fork begins again.
#[test]
fn a_fork_that_begins_again_counts_one_child() {
    alone(
        "paths::tests::stands::a_fork_that_begins_again_counts_one_child",
        || {
            let mut host = boot_on(2);
            let mut texts = Texts::default();
            let (action_at, handled_at) = (DATA + 512, DATA + 600);
            let (kills, descriptor) = (DATA + 1032, TO);
            let killer = [Step::Load(kills.into()), call(SYS_KILL, [0, SIGUSR1])];
            let parent = [
                &a_child(CLONE_FS | CLONE_PIDFD, descriptor, &[])[..],
                &[WAITS, WAITS],
                &ends_there(&mut texts),
            ]
            .concat();
            let body = [&makes_two(&mut texts)[..], &forks(&killer, &parent)].concat();
            let steps = with_handler(SIGUSR1, action_at, handled_at, &body);
            let what = mounted(&[at(c"/folder")], c"/folder", &steps, &texts);
            for place in [kills, descriptor] {
                host.hold(place.into())
            }
            let _ = mem::take(&mut *ANSWERS.lock().unwrap());
            let mut slow = Slow::new(ROOM);
            launch_linux_in(&mut host, image(), 1, [0, 1, 0], &what);
            let at = |host: &Host| {
                let mut held: Vec<_> = host.held().into_iter().map(|(_, at)| at).collect();
                held.sort();
                held
            };
            slow.serve(&mut host, |_, _| ());
            assert_eq!(at(&host), [kills, descriptor].map(u64::from));
            host.let_go(kills.into());
            slow.serve(&mut host, |_, _| ());
            assert_eq!(at(&host), [u64::from(descriptor)], "still in its fork");
            host.let_go(descriptor.into());
            slow.serve(&mut host, |_, _| ());
            let answers = mem::take(&mut *ANSWERS.lock().unwrap());
            assert!(answers.ends_with(&[0, 0, 0]), "{answers:?}");
            stop(host)
        },
    )
}
