#![no_std]
#![no_main]

//! getpid(2), which is the page of `getppid` too. A process has its parent's number, and that is the number `fork` knows its parent
//! by. If the parent ends, the child gets another one: init, or a process that has asked for that. Both calls always succeed.
//!
//! What the page says beside that is elsewhere:
//! - The first process of a container has the parent 0. Whoever runs this program decides where it runs, so
//!   `a_process_knows_who_it_is` in `tests/linux.rs` has it.
//! - Who asks for orphans is in `prctl`. That call comes in slice 3.
//! - All threads of a process have one number. They come in slice 4.

mod shared;
use shared::*;

fn getpid() -> u64 {
    must(call(GETPID, []))
}
fn getppid() -> i64 {
    call(GETPPID, [])
}

fn of_itself() {
    let (me, parent) = (getpid(), getppid());
    say(b"getpid gives 0 ", (me == 0).into());
    say(b"  another number the next time ", (getpid() != me).into());
    say(b"getppid fails ", parent.min(0));
    say(
        b"  another number the next time ",
        (getppid() != parent).into(),
    );
    say(b"a process is its own parent ", is(parent, me));
    // Neither has an argument. What is in the registers is nobody's business.
    let anything = [u64::MAX, 8, 1 << 63, u64::MAX, 8, 1 << 63];
    title(b"with anything in the registers");
    say(b"  getpid gives the same ", is(call(GETPID, anything), me));
    say(
        b"  getppid gives the same ",
        (call(GETPPID, anything) == parent).into(),
    );
}
/// `fork` tells the parent its child's number, and `getppid` tells the child its parent's.
fn a_child_and_its_child() {
    let numbers = Pipe::new();
    let me = getpid();
    let child = fork();
    if child == 0 {
        let child = getpid();
        let numbers = numbers.writer();
        numbers.give(child as i64);
        numbers.close();
        say(b"a child's parent is who made it ", is(getppid(), me));
        say(b"  its number is its parent's ", (child == me).into());
        let grandchild = fork();
        if grandchild == 0 {
            say(
                b"the child's child has the child for a parent ",
                is(getppid(), child),
            );
            say(b"  or that one's parent ", is(getppid(), me));
            exit(4)
        }
        ended(grandchild, 4);
        say(b"the child's parent is still the same ", is(getppid(), me));
        exit(3)
    }
    let numbers = numbers.reader();
    let its = numbers.take();
    numbers.close();
    // It says something too, so this process waits until it has ended.
    ended(child, 3);
    say(b"fork gave the number that the child has ", is(its, child));
    say(
        b"and the parent's number is as before ",
        (getpid() == me).into(),
    );
}
/// A child ends, and leaves two of its own behind. They say who their parent is while it lives, and then once it has gone.
fn orphans() {
    // Each of them has two pipes of its own. So if one ends too early, this process hears of it, and doesn't wait for ever.
    let pipes = [(); 2].map(|()| (Pipe::new(), Pipe::new()));
    let (me, mine) = (getpid(), getppid());
    let child = fork();
    if child == 0 {
        let child = getpid();
        for which in 0..2 {
            let before = Pipe::new();
            if fork() == 0 {
                let [its, others] = [pipes[which], pipes[1 - which]];
                others.0.close();
                others.1.close();
                let (go, before, after) = (its.0.reader(), before.writer(), its.1.writer());
                before.give(getppid());
                before.close();
                go.wait();
                after.give(getppid());
                exit(0)
            }
            // The next one begins when this one has said it.
            say(
                b"a child's child has the child for a parent ",
                is(before.reader().take(), child),
            );
        }
        exit(5)
    }
    let pipes = pipes.map(|(go, after)| (go.writer(), after.reader()));
    ended(child, 5);
    title(b"the child has ended, and its two children live");
    let parents = pipes.map(|(go, after)| {
        go.give(0);
        after.take()
    });
    for parent in parents {
        say(b"  one still has it for a parent ", is(parent, child));
        say(b"  one has none ", is(parent, 0));
    }
    say(b"  both have the same ", (parents[0] == parents[1]).into());
    // Whoever runs this program may have a process of its own for orphans. If this is the first one of a container, nobody else can
    // be it.
    let is_first = me == 1;
    say(
        b"  it is this program, if that is the first process, or else another one ",
        ((parents[0] == me as i64) == is_first).into(),
    );
    say(
        b"this program's own parent is as before ",
        (getppid() == mine).into(),
    );
}

fn main(_: Start) {
    of_itself();
    a_child_and_its_child();
    orphans();
}
