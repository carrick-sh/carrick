#![no_std]
#![no_main]

//! prctl(2): orphans that come to whoever wants them, and what they hear of it. PR_SET_CHILD_SUBREAPER(2const) and
//! PR_SET_PDEATHSIG(2const) say who gets them and that there is a signal. They leave open in which order a wait finds them when they
//! have been handed on twice, whether everybody has the signal by the time that anybody knows of the end, and whose child somebody is that
//! has ended because of it. Real Linux has answered that.
//!
//! `prctl family` asks the rest, with one orphan at a time. `heirs thousands` has no record: `tests/children.rs` runs it.
//!
//! Each process closes the ends of pipes that it has no use for before it waits for anybody. So if one of them can't go on, the others
//! hear of that.

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const SET_PDEATHSIG: u64 = 1;
const SET_CHILD_SUBREAPER: u64 = 36;
/// More than carrick moves in one step.
const MANY: usize = 20;

/// What isn't given is 0.
#[track_caller]
fn prctl<const N: usize>(args: [u64; N]) {
    must(call(PRCTL, args));
}
/// A child that does this, and ends with 0.
#[track_caller]
fn child(does: impl FnOnce()) -> u64 {
    let child = fork();
    if child == 0 {
        does();
        exit(0)
    }
    child
}
/// Whom a wait for anybody takes. 0 if nobody is there.
fn anybody() -> u64 {
    const ECHILD: i64 = -10;
    match call(WAIT4, [u64::MAX]) {
        ECHILD => 0,
        pid => must(pid),
    }
}

/// One wants orphans, and has two children of its own. Between those it gets twenty from another one that ends. Then it ends too, and
/// all of them come to this process. Each has ended before anybody waits.
fn the_order() {
    title(b"handed on twice");
    prctl([SET_CHILD_SUBREAPER, 1]);
    let numbers = Pipe::new();
    let nearest = child(|| {
        prctl([SET_CHILD_SUBREAPER, 1]);
        let numbers = numbers.writer();
        let one = || numbers.give(child(|| ()) as i64);
        one();
        let parent = child(|| (0..MANY).for_each(|_| one()));
        has_ended(parent);
        numbers.give(parent as i64);
        one();
    });
    let numbers = numbers.reader();
    // As they were made, with the parent of the twenty behind these, and the last one at the end.
    let row: [u64; MANY + 3] = core::array::from_fn(|_| numbers.take() as u64);
    numbers.close();
    has_ended(nearest);
    row.iter().for_each(|one| has_ended(*one));
    say(
        b"  first comes whoever had them ",
        (anybody() == nearest).into(),
    );
    for _ in &row {
        let pid = anybody();
        let which = row.iter().position(|one| *one == pid);
        say(b"    and then number ", which.map_or(-1, |n| n as i64))
    }
    say(b"  and nobody after that ", (anybody() == 0).into());
}

/// Twenty want a signal when their parent ends, and hold it back. Each looks once this process can wait for that parent.
fn many_hear_of_it() {
    title(b"many want a signal");
    let (numbers, go, has) = (Pipe::new(), Pipe::new(), Pipe::new());
    let parent = child(|| {
        let numbers = numbers.writer();
        let ready = Pipe::new();
        for n in 0..MANY as u64 {
            let one = child(|| {
                Writer(numbers.0).close();
                block_only(only(SIGUSR1) | only(SIGUSR2));
                // Some want another one, and some none.
                prctl([SET_PDEATHSIG, [SIGUSR1, SIGUSR2, 0][n as usize % 3]]);
                let ready = ready.writer();
                ready.give(0);
                ready.close();
                go.reader().take();
                has.writer().give(waiting() as i64);
            });
            numbers.give(one as i64)
        }
        let ready = ready.reader();
        for _ in 0..MANY {
            ready.take();
        }
    });
    let numbers = numbers.reader();
    let all: [u64; MANY] = core::array::from_fn(|_| numbers.take() as u64);
    has_ended(parent);
    let (go, has) = (go.writer(), has.reader());
    all.iter().for_each(|_| go.give(0));
    let mut with = [0; 3];
    for _ in &all {
        let has = has.take() as u64;
        with[0] += i64::from(has == only(SIGUSR1));
        with[1] += i64::from(has == only(SIGUSR2));
        with[2] += i64::from(has == 0)
    }
    say(b"  have the first signal ", with[0]);
    say(b"  have the second one ", with[1]);
    say(b"  have none ", with[2]);
    ended(parent, 0);
    all.iter().for_each(|one| ended(*one, 0));
}

/// Whether nobody has the other end of the pipe any more. poll(2): POLLHUP comes without being asked for.
#[track_caller]
fn is_closed(pipe: &Reader) -> bool {
    // `struct pollfd`: the descriptor, and then what is asked for and what has come.
    let mut asks = [pipe.0 as u32, 0];
    let at_once = [0u64; 2];
    let asks = asks.as_mut_ptr() as u64;
    must(call(PPOLL, [asks, 1, at_once.as_ptr() as u64])) > 0
}
/// The parent of many ignores SIGCHLD, and ends. All of them die of that, or one that hears of it kills all others. On Linux an end is over
/// before the next one begins. So all are this process's children when they die, and it can wait for each.
fn many_end_because_of_it() {
    const ROUNDS: usize = 10;
    let killed = |children: fn(Pipe, &Reader)| {
        let mut killed = 0;
        for _ in 0..ROUNDS {
            let over = Pipe::new();
            let parent = child(|| {
                Action::plain(IGNORE).set(SIGCHLD);
                children(Pipe::new(), &over.reader())
            });
            let over = over.writer();
            ended(parent, 0);
            // By now everybody has the signal. If somebody hasn't, it goes on, and isn't counted.
            over.close();
            let mut status = 0u32;
            while call(WAIT4, [u64::MAX, &raw mut status as u64]) > 0 {
                killed += i64::from(status == SIGKILL as u32)
            }
        }
        killed
    };
    title(b"many end because their parent has, and that one ignores SIGCHLD");
    let all_die = |ready: Pipe, over: &Reader| {
        for _ in 0..MANY {
            child(|| {
                prctl([SET_PDEATHSIG, SIGKILL]);
                let ready = ready.writer();
                ready.give(0);
                ready.close();
                over.wait()
            });
        }
        let ready = ready.reader();
        for _ in 0..MANY {
            ready.take();
        }
    };
    say(b"  each dies of it, ten times twenty ", killed(all_die));
    // If that one can't, it ends, and the others hear that nobody has the other end of their pipe any more.
    let one_kills = |ready: Pipe, over: &Reader| {
        let is_there = Pipe::new();
        let others: [u64; MANY] = core::array::from_fn(|_| {
            child(|| {
                ready.close();
                is_there.reader().wait()
            })
        });
        child(|| {
            block_only(only(SIGUSR1));
            prctl([SET_PDEATHSIG, SIGUSR1]);
            ready.writer().give(0);
            let has_it = || waiting() == only(SIGUSR1);
            until(|| has_it() || is_closed(over));
            for one in others.iter().filter(|_| has_it()) {
                must(call(KILL, [*one, SIGKILL]));
            }
        });
        ready.reader().take();
    };
    say(b"  one of them kills all others ", killed(one_kills))
}

/// So many that no kernel should go through all of them while every other CPU waits.
const THOUSANDS: usize = 3000;
/// Their parent ends, and at the same moment two thirds of them change their mind: one third has wanted the signal all the time, one begins
/// to want it, and one doesn't want it any more. Whoever begins looks whether its parent is still there, as a program does that wants to be
/// sure, and if so, its signal is still to come. Whoever wants none any more has it by then or never gets it.
///
/// All that sleep hear of it once this process has waited for their parent. By then each signal has come.
fn thousands_hear_of_it() {
    const IS_LATE: u32 = 1;
    const WANTS_NONE: u32 = 2;
    title(b"thousands want a signal");
    prctl([SET_CHILD_SUBREAPER, 1]);
    let (go, over) = (Pipe::new(), Pipe::new());
    let parent = child(|| {
        let (me, ready) = (must(call(GETPID, [])), Pipe::new());
        for n in 0..THOUSANDS {
            child(|| {
                let which = n % 3;
                if which == 2 {
                    block_only(only(SIGTERM))
                }
                if which != 1 {
                    prctl([SET_PDEATHSIG, SIGTERM])
                }
                let ready = ready.writer();
                ready.give(0);
                ready.close();
                go.reader().wait();
                let over = over.reader();
                match which {
                    0 => over.wait(),
                    1 => {
                        prctl([SET_PDEATHSIG, SIGTERM]);
                        if must(call(GETPPID, [])) != me {
                            exit(IS_LATE.into())
                        }
                        over.wait()
                    }
                    _ => {
                        prctl([SET_PDEATHSIG, 0]);
                        let has = waiting();
                        over.wait();
                        if waiting() == has {
                            exit(WANTS_NONE.into())
                        }
                    }
                }
                exit(3)
            });
        }
        let ready = ready.reader();
        for _ in 0..THOUSANDS {
            ready.take();
        }
        go.reader().wait();
    });
    go.close();
    ended(parent, 0);
    over.close();
    let [mut heard, mut want_none, mut others] = [0; 3];
    for _ in 0..THOUSANDS {
        let mut status = 0u32;
        must(call(WAIT4, [u64::MAX, &raw mut status as u64]));
        // wait(2): a signal is in the lowest bits, and an exit code is above them.
        const KILLED: u32 = SIGTERM as u32;
        const LATE: u32 = IS_LATE << 8;
        const NONE: u32 = WANTS_NONE << 8;
        match status {
            KILLED | LATE => heard += 1,
            NONE => want_none += 1,
            _ => others += 1,
        }
    }
    say(b"  died of it, or asked too late ", heard);
    say(b"  wanted none any more ", want_none);
    say(b"  all others ", others)
}

/// It still wants the signal when it has another parent. The first one it ignores, and by the second one it dies.
fn again_and_again() {
    title(b"two parents end, one after the other");
    let (number, go, ready) = (Pipe::new(), Pipe::new(), Pipe::new());
    let nearest = child(|| {
        prctl([SET_CHILD_SUBREAPER, 1]);
        let first = child(|| {
            let one = child(|| {
                number.close();
                Action::plain(IGNORE).set(SIGTERM);
                prctl([SET_PDEATHSIG, SIGTERM]);
                let ready = ready.writer();
                ready.give(0);
                let go = go.reader();
                go.take();
                Action::plain(DEFAULT).set(SIGTERM);
                ready.give(0);
                go.wait();
            });
            let ready = ready.reader();
            number.writer().give(one as i64);
            ready.take();
        });
        number.close();
        let ready = ready.reader();
        ended(first, 0);
        go.writer().give(0);
        ready.take();
    });
    ready.close();
    let one = number.reader().take() as u64;
    ended(nearest, 0);
    // It has its signal by now, so it never sees that it may go on.
    go.close();
    say(b"  its status ", end_of(one).into());
}

/// It has said that it wants orphans, and takes that back. So they go to the next one above it.
fn takes_it_back() {
    title(b"one that wants no orphans any more");
    let (whose, go) = (Pipe::new(), Pipe::new());
    let nearest = child(|| {
        prctl([SET_CHILD_SUBREAPER, 1]);
        prctl([SET_CHILD_SUBREAPER, 0]);
        let parent = child(|| {
            child(|| {
                go.reader().take();
                whose.writer().give(call(GETPPID, []));
            });
        });
        ended(parent, 0);
        go.writer().give(0);
        say(b"  is without children ", (anybody() == 0).into());
    });
    let me = must(call(GETPID, []));
    ended(nearest, 0);
    let whose = whose.reader().take() as u64;
    go.close();
    say(b"  they are the next one's ", (whose == me).into());
    say(b"    which can wait for them ", (anybody() != 0).into())
}

/// Nobody waits for the children of one that ignores SIGCHLD. That is so for orphans too, also for one that had ended before. If that one
/// stayed, it would come to this process.
fn whoever_ignores_them() {
    title(b"one that wants orphans, and ignores SIGCHLD");
    let ignores = child(|| {
        prctl([SET_CHILD_SUBREAPER, 1]);
        Action::plain(IGNORE).set(SIGCHLD);
        let parent = child(|| {
            Action::plain(DEFAULT).set(SIGCHLD);
            has_ended(child(|| ()))
        });
        has_ended(parent);
        say(b"  a wait finds nobody ", (anybody() == 0).into());
    });
    ended(ignores, 0);
    let is_nobody = anybody() == 0;
    say(b"  nor does the next one above it ", is_nobody.into())
}

fn main(start: Start) {
    match start.part {
        b"" => {
            the_order();
            many_hear_of_it();
            many_end_because_of_it();
            again_and_again();
            takes_it_back();
            whoever_ignores_them();
        }
        b"thousands" => thousands_hear_of_it(),
        _ => no_such_part(),
    }
}
