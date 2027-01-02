#![no_std]
#![no_main]

//! A call waits at a socket, something ends that, and before the call runs again the socket connects to somebody else. What does the call hear: what came of
//! its own connection, or of the next one? No page says it.
//!
//! **The meeting is certain.** The one that waits has one CPU, and gets it only when nobody else wants it (`SCHED_IDLE` of sched(7)). A third process does
//! nothing but want it. `/proc` counts how often the first one has had its CPU, so a round in which it has run too early is thrown away and made again, and
//! says nothing. Who ends the connection may sleep meanwhile: it has another CPU.
//!
//! Beside that: an error that `SO_ERROR` can't write down, a port that a program has named and whose connect came to nothing, and a socket that connects to
//! itself.

mod shared;
mod shared_caught;
mod shared_cpus;
mod shared_proc;
mod shared_signals;
mod shared_tcp;
use shared::*;
use shared_caught::*;
use shared_cpus::takes_cpu;
use shared_signals::KILL;
use shared_tcp::*;

const SCHED_SETSCHEDULER: u64 = number(144, 119);
const SCHED_IDLE: u64 = 5;

fn only_if_nobody_else_wants_it() {
    takes_cpu(0);
    let parameter = 0u32;
    must(call(
        SCHED_SETSCHEDULER,
        [0, SCHED_IDLE, &raw const parameter as u64],
    ));
}
/// Wants the CPU of the one that waits, for as long as it's there.
struct Busy(u64);
impl Busy {
    #[track_caller]
    fn new() -> Busy {
        const PRCTL: u64 = number(157, 167);
        const PR_SET_PDEATHSIG: u64 = 1;
        let runs = Pipe::new();
        let id = fork();
        if id == 0 {
            // It makes no calls later, so nobody else could tell it that it's alone.
            must(call(PRCTL, [PR_SET_PDEATHSIG, 9]));
            takes_cpu(0);
            runs.writer().give(1);
            loop {
                core::hint::spin_loop()
            }
        }
        let reader = runs.reader();
        reader.take();
        reader.close();
        Busy(id)
    }
    #[track_caller]
    fn ends(self) {
        must(call(KILL, [self.0, 9]));
        must(call(WAIT4, [self.0, 0, 0]));
    }
}
/// How often this child has got a CPU: the last of three numbers in `/proc/PID/schedstat`. How often it has given one back, as in proc_pid_status(5), is too
/// little: it may be running just now.
#[track_caller]
fn has_run(child: u64) -> u64 {
    let mut path = [0u8; 40];
    let mut from = path.len() - 1;
    let mut before = |words: &[u8]| {
        from -= words.len();
        path[from..][..words.len()].copy_from_slice(words)
    };
    before(b"/schedstat");
    let mut rest = child;
    while rest != 0 {
        before(&[b'0' + (rest % 10) as u8]);
        rest /= 10;
    }
    before(b"/proc/");
    let file = must(call(OPENAT, [0, path[from..].as_ptr() as u64, 0]));
    let mut text = [0u8; 128];
    let len = must(call(READ, [file, text.as_mut_ptr() as u64, 128])) as usize;
    must(call(CLOSE, [file]));
    let last = text[..len].split(|byte| *byte == b' ').next_back();
    let digits = last
        .unwrap_or_default()
        .iter()
        .filter(|byte| byte.is_ascii_digit());
    let times = digits.fold(0, |number, digit| number * 10 + u64::from(digit - b'0'));
    if times == 0 {
        stop(b"  nobody counts how often a process has a CPU ", 0)
    }
    times
}
/// Whether the socket shows one of these soon. If the child has run too early, and taken what was to be seen, this is in vain.
fn comes(it: &Tcp, signs: i16) -> bool {
    const SECONDS: u64 = 5;
    let end = seconds() + SECONDS;
    while seconds() < end {
        if it.signs() & i64::from(signs) != 0 {
            return true;
        }
    }
    false
}
fn seconds() -> u64 {
    const CLOCK_GETTIME: u64 = number(228, 113);
    const CLOCK_MONOTONIC: u64 = 1;
    let mut time = [0u64; 2];
    must(call(CLOCK_GETTIME, [CLOCK_MONOTONIC, &raw mut time as u64]));
    time[0]
}
/// It sleeps in this call, `then` comes, and it runs only after that. If it has run before, or `then` hasn't come about, the whole round counts for nothing.
#[track_caller]
fn meets<T>(
    ready: impl Fn() -> T,
    which: u64,
    makes: impl Fn(&T) -> i64,
    then: impl Fn(&T) -> bool,
    says: impl Fn(&T, i64),
) {
    for _ in 0..200 {
        let all = ready();
        let one = Caught::new(which, only_if_nobody_else_wants_it, || makes(&all));
        let busy = Busy::new();
        let before = has_run(one.id);
        let is_certain = then(&all) && has_run(one.id) == before;
        busy.ends();
        if !is_certain {
            // Whatever it still waits for never comes, maybe.
            one.hears(9);
            must(call(WAIT4, [one.id, 0, 0]));
            for number in 3..40 {
                call(CLOSE, [number]);
            }
            continue;
        }
        let answer = if one.sleeps() {
            title(b"  it sleeps on");
            one.hears(9);
            must(call(WAIT4, [one.id, 0, 0]));
            -1000
        } else {
            one.answer()
        };
        says(&all, answer);
        for number in 3..40 {
            call(CLOSE, [number]);
        }
        return;
    }
    stop(b"  it always runs too early ", 0)
}

/// A full queue, somebody in it, and who wants to connect next.
struct Door {
    listener: Tcp,
    it: Tcp,
}
#[track_caller]
fn door() -> Door {
    let listener = Tcp::listens(0);
    Tcp::gets_in(listener.address());
    let it = Tcp::new(0);
    Door { listener, it }
}
fn connects(door: &Door) -> i64 {
    door.it.connect(door.listener.address())
}
fn in_connect() {
    title(b"one sleeps in connect, another one calls it off:");
    let calls_off = |door: &Door| {
        must(call(SHUTDOWN, [door.it.0, SHUT_WR]));
        true
    };
    meets(door, CONNECT, connects, calls_off, |door, answer| {
        say(b"  it hears ", answer);
        say(b"  poll ", door.it.signs());
        say(b"  its error ", door.it.error())
    });
    title(b"and it connects anew, which comes about:");
    let and_anew = |door: &Door| {
        calls_off(door);
        must(call(FCNTL, [door.it.0, SET_FLAGS, NONBLOCKING]));
        let other = Tcp::listens(1);
        let answer = door.it.connect(other.address());
        if answer != 0 && answer != IN_PROGRESS {
            stop(b"  the next connect says ", answer)
        }
        comes(&door.it, OUT)
    };
    meets(door, CONNECT, connects, and_anew, |door, answer| {
        say(b"  the first one hears ", answer);
        say(b"  poll ", door.it.signs());
        say(b"  connect ", connects(door));
        say(b"  and again ", connects(door))
    });
    title(b"it comes about, and breaks before it has come back:");
    let breaks = |door: &Door| {
        door.listener.accept().close();
        if !comes(&door.it, OUT) {
            return false;
        }
        let there = door.listener.accept();
        there.breaks_off();
        there.close();
        comes(&door.it, ERR)
    };
    meets(door, CONNECT, connects, breaks, |door, answer| {
        say(b"  it hears ", answer);
        say(b"  poll ", door.it.signs());
        say(b"  its error ", door.it.error());
        say(b"  read ", door.it.takes())
    })
}

static INTO: Memory<PAGE> = Memory([0; PAGE]);
/// One that has connected without waiting, and nobody has asked yet how that went. From now on it waits. The other one is who listens: nobody has accepted
/// it, or the child would have a copy of that end, and a close would break nothing.
#[track_caller]
fn unasked() -> [Tcp; 2] {
    let listener = Tcp::listens(1);
    let it = Tcp::begins(listener.address());
    it.waits_for(OUT);
    must(call(FCNTL, [it.0, SET_FLAGS, 0]));
    [it, listener]
}
fn reads(ends: &[Tcp; 2]) -> i64 {
    call(RECVFROM, [ends[0].0, &raw const INTO as u64, 8, 0])
}
fn in_receive() {
    title(b"one sleeps in recv, and the other end breaks off:");
    let breaks = |[it, listener]: &[Tcp; 2]| {
        let there = listener.accept();
        there.breaks_off();
        there.close();
        comes(it, ERR)
    };
    meets(unasked, RECVFROM, reads, breaks, |[it, _], answer| {
        say(b"  it hears ", answer);
        say(b"  its error ", it.error());
    });
    for (words, with_a_byte) in [
        (&b"another one connects it anew:"[..], false),
        (b"and a byte comes there:", true),
    ] {
        title(words);
        let anew = |ends: &[Tcp; 2]| {
            if !breaks(ends) {
                return false;
            }
            let [it, _] = ends;
            must(call(FCNTL, [it.0, SET_FLAGS, NONBLOCKING]));
            let other = Tcp::listens(1);
            // The first ones may say what has become of the old connection.
            let begins = |_| it.connect(other.address()) == IN_PROGRESS;
            if !(0..3).any(begins) {
                return false;
            }
            let there = other.accept();
            if with_a_byte {
                must(there.sends(b"a"));
            }
            comes(it, if with_a_byte { IN } else { OUT })
        };
        meets(unasked, RECVFROM, reads, anew, |[it, _], answer| {
            say(b"  the first one hears ", answer);
            say(b"  its error ", it.error());
            say(b"  poll ", it.signs());
            say(b"  read ", it.takes())
        })
    }
}
#[track_caller]
fn say_if_other(answer: i64, wanted: i64) {
    if answer != wanted {
        stop(b"  a connect says ", answer)
    }
}

/// The address of somebody who listened there until now.
#[track_caller]
fn nobody() -> Address {
    let listener = Tcp::listens(1);
    let at = listener.address();
    listener.close();
    at
}
fn an_error_without_a_place() {
    title(b"SO_ERROR, and its answer can't be written:");
    let it = Tcp::begins(nobody());
    it.waits_for(ERR);
    let (error, len) = (0i32, 4u32);
    let asks = |to: u64, len: u64| call(GETSOCKOPT, [it.0, SOL_SOCKET, SO_ERROR, to, len]);
    say(
        b"  there is no length ",
        asks(&raw const error as u64, NOWHERE),
    );
    say(b"  poll ", it.signs());
    say(
        b"  there is no place ",
        asks(NOWHERE, &raw const len as u64),
    );
    say(b"  poll ", it.signs());
    say(b"  its error ", it.error());
    it.close()
}
fn a_port_of_its_own() {
    title(b"a program has named its port, and the connect breaks:");
    let listener = Tcp::listens(1);
    let it = Tcp::new(NONBLOCKING);
    must(it.bind(Address::new(LOOPBACK, 0)));
    let named = nobody();
    let other = Tcp::new(NONBLOCKING);
    must(other.bind(named));
    say_if_other(other.connect(listener.address()), IN_PROGRESS);
    let there = listener.accept();
    there.breaks_off();
    there.close();
    other.waits_for(ERR);
    say(b"  connect ", other.connect(listener.address()));
    let has = |other: Tcp| is(other.address().port().into(), named.port().into());
    say(b"  it still says that port ", has(other));
    let next = Tcp::new(0);
    say(b"  somebody else binds there ", next.bind(named));
    say(b"  a bind of its own ", other.bind(named));
    for one in [listener, it, other, next] {
        one.close()
    }
}
fn to_itself() {
    title(b"a socket connects to itself:");
    let it = Tcp::new(0);
    must(it.bind(Address::new(LOOPBACK, 0)));
    say(b"  connect ", it.connect(it.address()));
    say(b"  poll ", it.signs());
    say(b"  send ", it.sends(b"abc"));
    it.has_come(3);
    say(b"  read ", it.takes());
    say(b"  shutdown ", call(SHUTDOWN, [it.0, SHUT_WR]));
    it.waits_for(RDHUP);
    say(b"  poll ", it.signs());
    say(b"  read ", it.takes());
    it.close()
}

pub fn main(_: Start) {
    takes_cpu(1);
    in_connect();
    in_receive();
    an_error_without_a_place();
    a_port_of_its_own();
    to_itself()
}
