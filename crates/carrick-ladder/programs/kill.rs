#![no_std]
#![no_main]

//! kill(2): a signal for a process, or for a group of them. The page doesn't say what wins if both the signal and the process are wrong.
//! Real Linux has answered that.
//!
//! - `kill` asks about the call itself.
//! - `kill groups` asks who gets a signal that is for a group.
//! - `kill default` asks what each signal does to a process that hasn't said anything about it.
//! - `kill stopped` asks what a process hears that has been stopped.
//!
//! EPERM is about processes of others, so it depends on who runs this. A pid of -1 means every process that there is, and nobody
//! knows here who that is. Process 1 hears only what it has a handler for, and who that is depends on the container.

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const SIGINT: u64 = 2;
const SIGTSTP: u64 = 20;
const WUNTRACED: u64 = 2;
const WCONTINUED: u64 = 8;
const WNOHANG: u64 = 1;
const SETSID: u64 = if cfg!(target_arch = "x86_64") {
    112
} else {
    157
};

fn kill(pid: u64, signal: u64) -> i64 {
    call(KILL, [pid, signal])
}
fn me() -> u64 {
    must(call(GETPID, []))
}
/// The group of this process, or the process with this number, but negative.
fn group(leader: u64) -> u64 {
    leader.wrapping_neg()
}
/// The status of a child, or an error, or 0 if there is nothing to say of it.
fn wait(child: u64, options: u64) -> i64 {
    let mut status = 0u32;
    let answer = call(WAIT4, [child, &raw mut status as u64, options]);
    if answer < 0 { answer } else { status.into() }
}
/// Sleeps until somebody ends it.
fn sleep_forever() -> ! {
    let mut number = 0;
    loop {
        Pipe::silent().read_to(&mut number);
    }
}
/// A child that sleeps until a signal ends it.
fn sleeper() -> u64 {
    let child = fork();
    if child == 0 {
        sleep_forever()
    }
    child
}
/// Nobody knows what whoever has started this program has said about signals.
fn everything_by_default() {
    block_only(NONE_AT_ALL);
    for signal in (1..=LAST_SIGNAL).filter(|signal| ![SIGKILL, SIGSTOP].contains(signal)) {
        Action::plain(DEFAULT).set(signal);
    }
}

fn who_and_what() {
    let me = me();
    let wrong = 65;
    title(b"nothing is sent, only asked");
    say(b"  this process ", kill(me, 0));
    say(b"  its group ", kill(0, 0));
    let child = sleeper();
    say(b"  a child ", kill(child, 0));
    say(
        b"  a group that the child doesn't lead ",
        kill(group(child), 0),
    );
    say(b"  nobody ", kill(NOBODY, 0));
    say(b"  nobody's group ", kill(group(NOBODY), 0));
    say(b"  the smallest number ", kill(i32::MIN as u64, 0));
    title(b"a signal that there isn't");
    for (words, signal) in [
        (&b"  65 "[..], wrong),
        (b"  -1 ", -1i64 as u64),
        (b"  2^31 ", 1 << 31),
    ] {
        say(words, kill(me, signal));
        say(b"    to nobody ", kill(NOBODY, signal));
        say(b"    to nobody's group ", kill(group(NOBODY), signal));
        say(b"    to a child ", kill(child, signal));
    }
    title(b"both are ints");
    say(b"  signal 2^32 ", kill(me, HIGH));
    say(b"  pid 2^32 and this process ", kill(HIGH | me, 0));
    say_must(b"a child gets SIGTERM ", kill(child, SIGTERM));
    // It has gone when this comes back, but its parent hasn't waited for it.
    must(call(WAITID, [1, child, 0, WEXITED | WNOWAIT]));
    title(b"  it has ended, and nobody has waited for it");
    say(b"    nothing is sent ", kill(child, 0));
    say(b"    SIGTERM ", kill(child, SIGTERM));
    say(b"    SIGKILL ", kill(child, SIGKILL));
    say(b"    a signal that there isn't ", kill(child, wrong));
    say(b"  its end ", end_of(child).into());
    say(
        b"  somebody has waited for it, and nothing is sent ",
        kill(child, 0),
    );
    say(b"    SIGTERM ", kill(child, SIGTERM));
    title(b"SIGKILL, and a child that ignores and blocks all it can");
    let pipe = Pipe::new();
    let child = fork();
    if child == 0 {
        Action::plain(IGNORE).set(SIGTERM);
        block_only(EVERY_ONE);
        pipe.writer().give(1);
        sleep_forever()
    }
    pipe.reader().take();
    say(b"  SIGTERM ", kill(child, SIGTERM));
    say(b"  SIGINT ", kill(child, SIGINT));
    say_must(b"  SIGKILL ", kill(child, SIGKILL));
    say(b"  its end ", end_of(child).into());
}
const WEXITED: u64 = 4;
const WNOWAIT: u64 = 0x100_0000;

/// A child that leads a group, and a child of its own in there. Each says through the pipe that it's there.
struct Family {
    leader: u64,
    /// Whoever is left in the group has the other end of this open.
    alive: Reader,
}
impl Family {
    /// Each of the two does this first.
    fn new(first: fn()) -> Family {
        let (ready, alive) = (Pipe::new(), Pipe::new());
        let leader = fork();
        if leader == 0 {
            must(call(SETPGID, [0, 0]));
            // Once for the leader and once for its child.
            fork();
            first();
            let _alive = alive.writer();
            ready.writer().give(1);
            sleep_forever()
        }
        let ready = ready.reader();
        ready.take();
        ready.take();
        Family {
            leader,
            alive: alive.reader(),
        }
    }
    /// Comes back when nobody is left.
    fn all_gone(&self) {
        self.alive.wait()
    }
}
fn groups() {
    everything_by_default();
    title(b"a child leads a group, and has a child there");
    let family = Family::new(|| ());
    let to = group(family.leader);
    say(b"  nothing is sent ", kill(to, 0));
    say(b"  a signal that there isn't ", kill(to, 65));
    say_must(b"  SIGTERM to the group ", kill(to, SIGTERM));
    family.all_gone();
    title(b"    both have gone");
    say(b"    the leader's end ", end_of(family.leader).into());
    title(b"its leader has gone, and somebody has waited for it");
    let family = Family::new(|| ());
    let to = group(family.leader);
    say_must(b"  SIGTERM to the leader ", kill(family.leader, SIGTERM));
    say(b"    its end ", end_of(family.leader).into());
    say(b"  the group is still there ", kill(to, 0));
    say(b"  the process isn't ", kill(family.leader, 0));
    say_must(b"  SIGKILL to the group ", kill(to, SIGKILL));
    family.all_gone();
    title(b"    its last one has gone");
    title(b"nobody in it is alive, and nobody has waited for one");
    let child = fork();
    if child == 0 {
        must(call(SETPGID, [0, 0]));
        exit(0)
    }
    must(call(WAITID, [1, child, 0, WEXITED | WNOWAIT]));
    say(b"  nothing is sent ", kill(group(child), 0));
    say(b"  SIGTERM ", kill(group(child), SIGTERM));
    say(b"  its end ", end_of(child).into());
    say(b"  and then ", kill(group(child), 0));
    title(b"pid 0 is the group of whoever asks");
    // All of them have a handler, so that nobody ends. Each hears it once.
    let (ready, told) = (Pipe::new(), Pipe::new());
    let leader = fork();
    if leader == 0 {
        must(call(SETPGID, [0, 0]));
        Action::heard(0).set(SIGUSR1);
        block_only(only(SIGUSR1));
        let child = fork();
        if child == 0 {
            ready.writer().give(1);
            told.reader().take();
            block_only(NONE_AT_ALL);
            say_heard(b"  its child has heard ");
            exit(0)
        }
        ready.reader().take();
        say_must(b"  SIGUSR1 ", kill(0, SIGUSR1));
        told.writer().give(1);
        ended(child, 0);
        block_only(NONE_AT_ALL);
        say_heard(b"  the one that has sent it has heard ");
        exit(0)
    }
    ready.close();
    told.close();
    ended(leader, 0);
}

/// Each child sends itself one signal. It ends with 0 if that hasn't done anything.
fn default() {
    const RLIMIT_CORE: u64 = 4;
    everything_by_default();
    // Nobody wants their memory in a file.
    let mut limits = [0u64; 2];
    let at = limits.as_mut_ptr() as u64;
    must(call(PRLIMIT64, [0, RLIMIT_CORE, 0, at]));
    limits[0] = 0;
    must(call(PRLIMIT64, [0, RLIMIT_CORE, at]));
    title(b"what becomes of a child, as `wait4` says it");
    for signal in 1..=LAST_SIGNAL {
        // The first one would be alone in a group that nobody looks after, if it stayed in its parent's.
        say(b"  signal ", signal as i64);
        say(b"    ", sends_itself(signal, SETPGID));
    }
    title(b"a child has a session of its own, so nobody could let it go on");
    for signal in [SIGSTOP, SIGTSTP, 21, 22] {
        say(b"  signal ", signal as i64);
        say(b"    ", sends_itself(signal, SETSID));
    }
}
/// The status of a child that has done so, in a group of its own.
fn sends_itself(signal: u64, first: u64) -> i64 {
    let child = fork();
    if child == 0 {
        must(call(first, [0, 0]));
        must(kill(me(), signal));
        exit(0)
    }
    let status = wait(child, WUNTRACED);
    if status & 0xff == 0x7f {
        must(kill(child, SIGKILL));
        end_of(child);
        return status;
    }
    // Whether there is a core dump is for the machine to say. That is the bit 128.
    status & !128
}

/// The child speaks as soon as it goes on, so its parent speaks before.
#[track_caller]
fn goes_on(child: u64) {
    title(b"  gets SIGCONT");
    must(kill(child, SIGCONT));
}
/// SIGCONT lets a process go on, also if it blocks or ignores it.
fn stopped() {
    everything_by_default();
    title(b"a child stops itself");
    let pipe = Pipe::new();
    let child = fork();
    if child == 0 {
        Action::heard(0).set(SIGUSR1);
        Action::heard(0).set(SIGCONT);
        let writer = pipe.writer();
        must(kill(me(), SIGSTOP));
        say_heard(b"  it goes on, and has heard ");
        Action::plain(IGNORE).set(SIGCONT);
        must(kill(me(), SIGSTOP));
        say_heard(b"  it goes on, and has heard ");
        block_only(only(SIGCONT));
        must(kill(me(), SIGSTOP));
        say_heard(b"  it goes on, and has heard ");
        writer.give(1);
        exit(0)
    }
    say_must(b"  its parent waits ", wait(child, WUNTRACED));
    say(b"  gets SIGUSR1, twice ", kill(child, SIGUSR1));
    must(kill(child, SIGUSR1));
    say(
        b"    its parent waits, and nothing has happened ",
        wait(child, WUNTRACED | WCONTINUED | WNOHANG),
    );
    goes_on(child);
    say(
        b"  it stops, and SIGCONT is ignored ",
        wait(child, WUNTRACED),
    );
    goes_on(child);
    say(
        b"  it stops, and SIGCONT is blocked ",
        wait(child, WUNTRACED),
    );
    goes_on(child);
    pipe.reader().take();
    say(b"  its end ", end_of(child).into());
    for (words, signal) in [(&b"SIGTERM"[..], SIGTERM), (b"SIGKILL", SIGKILL)] {
        title(b"a stopped child gets");
        title(words);
        let child = fork();
        if child == 0 {
            must(kill(me(), SIGSTOP));
            sleep_forever()
        }
        say_must(b"  its parent waits ", wait(child, WUNTRACED));
        say_must(b"  sends it ", kill(child, signal));
        if signal != SIGKILL {
            say(
                b"    waits, and nothing has happened ",
                wait(child, WNOHANG),
            );
            say_must(b"  sends SIGCONT ", kill(child, SIGCONT));
        }
        say(b"  its end ", end_of(child).into());
    }
    title(b"signals that undo each other, for a child that blocks them");
    for (words, first, second) in [
        (&b"  SIGTSTP, and then SIGCONT"[..], SIGTSTP, SIGCONT),
        (b"  SIGCONT, and then SIGTSTP", SIGCONT, SIGTSTP),
    ] {
        title(words);
        let child = fork();
        if child == 0 {
            Action::heard(0).set(SIGTSTP);
            Action::heard(0).set(SIGCONT);
            block_only(EVERY_ONE);
            must(kill(me(), first));
            must(kill(me(), second));
            block_only(NONE_AT_ALL);
            say_heard(b"    it has heard ");
            exit(0)
        }
        ended(child, 0);
    }
}

fn main(start: Start) {
    match start.part {
        b"" => who_and_what(),
        b"groups" => groups(),
        b"default" => {
            no_core_dumps();
            default()
        }
        b"stopped" => stopped(),
        _ => no_such_part(),
    }
}
