//! A page that only gets its right to write back: `Tables::adds_write` of `carrick-mem`. No other CPU hears of it, so each of these has one
//! that still knows the old entry. The rows of `kernel/shared_tests.rs` have the rest.
use super::*;
use crate::shared_tests::{dares, fork, read};
use carrick_arch::{Entry, Rights, UserOp};
use carrick_ladder::fake_cpu::{entry_becomes, may_run};

const HERE: u64 = 1 << 21;
/// A page that its program has alone, but may not write to: it has forked, and the child has gone.
fn after_a_fork(cx: &mut Cx, space: &Space) {
    map(cx, space, Some(va(HERE)), 32, WRITE).expect("room");
    write(cx, space, va(HERE), 1).expect("it may be written");
    drop(fork(cx, space));
    cx.drain()
}
fn flushes() -> u64 {
    OneEach::counts()[Count::Flush as usize]
}

/// Both CPUs may still run the page, and its mapping says that one may only write there. The kernel never lets go of the list like that.
/// If it ever did, taking a right away has to go the long way, though another one comes with it.
#[test]
fn a_right_that_goes_flushes() {
    alone("rights::a_right_that_goes_flushes", || {
        on(2, SMALL, 0, |cx| {
            let space = Active::shared(cx);
            let at = va(HERE);
            if cx.cpu.0 == 0 {
                after_a_fork(cx, &space);
                let was = entry_becomes(at, |was| match was {
                    Entry::Page(frame, rights) => Entry::Page(
                        frame,
                        Rights {
                            execute: true,
                            ..rights
                        },
                    ),
                    Entry::Absent | Entry::Table(_) => panic!("the page is there"),
                });
                assert!(matches!(was, Entry::Page(_, READ)), "{was:?}")
            }
            cx.meet();
            assert!(may_run(at), "CPU {} never knew that it may", cx.cpu.0);
            cx.meet();
            if cx.cpu.0 == 0 {
                let before = flushes();
                write(cx, &space, at, 2).expect("it may be written");
                assert_eq!(flushes() - before, 1, "a CPU may still run the page")
            }
            cx.meet();
            assert!(!may_run(at), "CPU {} runs what it may not", cx.cpu.0);
            cx.meet();
        })
    })
}
/// The entry names another page than the place in the space's list does. Whoever writes there may not get at that page, so the kernel stops.
#[test]
fn a_right_is_for_the_page_in_its_place() {
    let name = "rights::a_right_is_for_the_page_in_its_place";
    let why = "PAGE: an entry names another page than the mapping";
    stops(name, why, || {
        once(SMALL, |cx| {
            let space = Active::own(cx);
            after_a_fork(cx, &space);
            let other = memory().frames.take(&mut cx.at).expect("room for one");
            let frame = other.frame();
            entry_becomes(va(HERE), |_| Entry::Page(frame, READ));
            drop(write(cx, &space, va(HERE), 2));
            panic!("the kernel went past an entry for another page")
        })
    })
}
/// There is no memory, so the kernel takes back what nobody has used, in the same block as a page that one CPU knows only by its old entry.
/// That page stays, and so does what is in it.
#[test]
fn a_look_for_memory_leaves_a_new_right() {
    alone("rights::a_look_for_memory_leaves_a_new_right", || {
        on(2, SMALL, 0, |cx| {
            let space = Active::shared(cx);
            let (at, behind) = (va(HERE), va(HERE + 16 * PAGE as u64));
            if cx.cpu.0 == 0 {
                after_a_fork(cx, &space)
            }
            cx.meet();
            assert_eq!(read(cx, &space, at).expect("it may be read").0, 1);
            cx.meet();
            if cx.cpu.0 == 0 {
                write(cx, &space, at, 2).expect("it may be written");
                // In order, so that more come along than it asks for.
                for page in 0..9 {
                    let at = va(behind.get() + page * PAGE as u64);
                    write(cx, &space, at, 3).expect("it may be written");
                }
                let before = flushes();
                let all: Vec<_> = iter::from_fn(|| memory().frames.take(&mut cx.at).ok()).collect();
                assert!(
                    flushes() > before,
                    "nothing had come along, or nobody looked"
                );
                drop(all)
            }
            cx.meet();
            if cx.cpu.0 == 1 {
                assert_eq!(read(cx, &space, at).expect("it may be read"), (2, 0));
                let faults = write(cx, &space, at, 4).expect("it may be written");
                assert_eq!(faults, 1, "it had its old entry")
            }
            cx.meet();
            assert_eq!(read(cx, &space, at).expect("it may be read").0, 4);
            cx.meet();
        })
    })
}
/// A refusal has to come from the old entry, or the rows about it show nothing: a word that is there may be read, and not changed.
#[test]
fn an_old_entry_still_reads() {
    alone("rights::an_old_entry_still_reads", || {
        on(2, SMALL, 0, |cx| {
            let space = Active::shared(cx);
            let at = va(HERE);
            if cx.cpu.0 == 0 {
                after_a_fork(cx, &space)
            }
            cx.meet();
            assert!(!dares(at, 9), "CPU {}", cx.cpu.0);
            assert_eq!(FakeCpu::user_u32(at, UserOp::Load), Ok(1));
            cx.meet();
            if cx.cpu.0 == 0 {
                write(cx, &space, at, 2).expect("it may be written");
            }
            cx.meet();
            if cx.cpu.0 == 1 {
                assert_eq!(FakeCpu::user_u32(at, UserOp::Load), Ok(2));
                assert!(!dares(at, 9), "nobody told it, and it knows");
                assert!(dares(at, 3), "it has looked again")
            }
            cx.meet();
        })
    })
}
