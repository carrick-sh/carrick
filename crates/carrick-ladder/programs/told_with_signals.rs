#![no_std]
#![no_main]

//! rt_sigqueueinfo(2) and rt_tgsigqueueinfo(2): how much of what is told arrives, who may tell it, and what becomes of it if no more signals
//! may wait. The pages say that a sender can't pretend to be the kernel, and that EAGAIN means too many. The rest real Linux has answered.
//!
//! - `told_with_signals` asks about the bytes, and about several threads.
//! - `told_with_signals codes` asks which codes the kernel knows, for each signal.
//! - `told_with_signals full` asks what comes if RLIMIT_SIGPENDING is 0. With another limit, all that the same user does elsewhere would
//!   count too.

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const RT_TGSIGQUEUEINFO: u64 = number(297, 240);
const REAL_TIME: u64 = 40;
const ANOTHER: u64 = 41;
/// `siginfo_t`, and where its code is.
type Bytes = [u8; 128];
const CODE: usize = 8;

/// Each byte is another one, but for the code.
fn told(code: i32) -> Bytes {
    let mut bytes = core::array::from_fn(|at| at as u8 + 1);
    bytes[CODE..][..4].copy_from_slice(&code.to_ne_bytes());
    bytes
}
fn to_process(process: u64, signal: u64, told: &Bytes) -> i64 {
    call(RT_SIGQUEUEINFO, [process, signal, told.as_ptr() as u64])
}
fn to_thread(process: u64, thread: u64, signal: u64, told: &Bytes) -> i64 {
    let args = [process, thread, signal, told.as_ptr() as u64];
    call(RT_TGSIGQUEUEINFO, args)
}
fn take(set: u64, told: &mut Bytes) -> i64 {
    let at_once = [0i64; 2];
    call(
        RT_SIGTIMEDWAIT,
        [
            &raw const set as u64,
            told.as_mut_ptr() as u64,
            at_once.as_ptr() as u64,
            SET_LEN,
        ],
    )
}
/// Says each signal that waits, with what it brings along. `me` is who has sent them.
fn say_waiting(me: u64) {
    loop {
        let mut info = Info::EMPTY;
        let (set, at_once) = (EVERY_ONE, [0i64; 2]);
        let args = [
            &raw const set as u64,
            &raw mut info as u64,
            at_once.as_ptr() as u64,
            SET_LEN,
        ];
        if call(RT_SIGTIMEDWAIT, args) < 0 {
            return;
        }
        say(b"      it comes: ", info.signal.into());
        say(b"        code ", info.code.into());
        say(
            b"        tells who has sent it ",
            (info.pid as u64 == me).into(),
        );
        say(b"        with ", info.value as i64);
    }
}

/// One line for each stretch of codes with the same answer.
fn which_bytes() {
    let me = must(call(GETPID, []));
    let mut found = [0; 128];
    title(b"the first 48 bytes are told, and the others are 0");
    let mut some = told(-1);
    some[48..].fill(0);
    say(b"  the call ", to_process(me, REAL_TIME, &some));
    must(take(only(REAL_TIME), &mut found));
    say(b"  bytes that have come otherwise ", others(&some, &found));
    title(b"all 128 bytes are told");
    let mut last = None;
    for code in -70..=200 {
        let all = told(code);
        let answer = to_process(me, REAL_TIME, &all);
        let mut same = 0;
        found.fill(0);
        if answer == 0 {
            must(take(only(REAL_TIME), &mut found));
            // The signal's own number is the kernel's.
            let is_same = |at: &usize| all[*at] == found[*at];
            same = 4 + (4..128).take_while(is_same).count()
        }
        if last != Some((answer, same)) {
            say(b"  from the code on ", code.into());
            say(b"    the call says ", answer);
            say(b"    so many bytes come ", same as i64);
            last = Some((answer, same))
        }
    }
    for code in [i32::MIN, -1000, 1000, i32::MAX] {
        say(b"  the code ", code.into());
        say(
            b"    the call says ",
            to_process(me, REAL_TIME, &told(code)),
        );
        take(only(REAL_TIME), &mut found);
    }
    title(b"  one byte more than that");
    let mut one = told(1000);
    one[48..].fill(0);
    say(
        b"    code 1000, and 48 bytes ",
        to_process(me, REAL_TIME, &one),
    );
    one[48] = 1;
    say(b"    and 49 ", to_process(me, REAL_TIME, &one));
    take(only(REAL_TIME), &mut found);
}
/// A code that Linux knows may come with all 128 bytes set, and any other one is E2BIG. Which those are goes by the signal. It says one
/// line for each stretch of codes that it knows, for all signals in a row that have the same ones.
fn codes() {
    let me = must(call(GETPID, []));
    let codes = -70..=140;
    let mut last = [0u8; 211];
    for signal in 1..=LAST_SIGNAL {
        if signal == SIGKILL || signal == SIGSTOP {
            continue;
        }
        let known = core::array::from_fn(|at| {
            let knows = to_process(me, signal, &told(codes.start() + at as i32)) == 0;
            if knows {
                must(take(only(signal), &mut [0; 128]));
            }
            knows.into()
        });
        if known == last {
            continue;
        }
        last = known;
        say(b"from the signal on ", signal as i64);
        let is_known = |at: usize| known.get(at) == Some(&1);
        for (at, code) in codes.clone().enumerate() {
            if is_known(at) && (at == 0 || !is_known(at - 1)) {
                say(b"  it knows the codes from ", code.into())
            }
            if is_known(at) && !is_known(at + 1) {
                say(b"    to ", code.into())
            }
        }
    }
}
/// So many bytes behind the signal's number are others.
fn others(some: &Bytes, found: &Bytes) -> i64 {
    let both = some.iter().zip(found).skip(4);
    both.filter(|(one, other)| one != other).count() as i64
}

/// What a second thread may say, and to which number.
extern "C" fn second(first: u64) {
    let its = must(call(GETTID, []));
    for (words, code) in [
        (&b"  code 0"[..], 0),
        (b"  code -6", -6),
        (b"  code -1", -1),
    ] {
        title(words);
        let mut info = told(code);
        info[48..].fill(0);
        say(b"    to its process ", to_process(first, SIGUSR1, &info));
        say(b"    to its own number ", to_process(its, SIGUSR1, &info));
        say(
            b"    to the first thread ",
            to_thread(first, first, SIGUSR1, &info),
        );
        say(
            b"    to itself in its process ",
            to_thread(first, its, SIGUSR1, &info),
        );
    }
    title(b"  40 to its own number, with rt_sigqueueinfo");
    let mut info = told(-1);
    info[48..].fill(0);
    must(to_process(its, REAL_TIME, &info));
    say_set(b"    waiting for this thread or its process ", waiting());
}
fn threads() {
    let me = must(call(GETPID, []));
    title(b"a second thread tells something");
    Thread::new(second, me).join();
    say_set(b"  waiting for the first one or its process ", waiting());
    say_waiting(me);
}
/// They wait through an `execve`, in their order.
fn and_then_another_program() -> ! {
    title(b"three of 40 wait, one for the thread alone, and SIGUSR1");
    let me = must(call(GETPID, []));
    for value in [1, 2, 3] {
        must(queue(me, REAL_TIME, value));
    }
    must(call(TKILL, [me, ANOTHER]));
    must(queue(me, SIGUSR1, 4));
    title(b"  execve");
    again(c"/proc/self/exe", c"after")
}

/// No signal may wait that has something told with it.
fn full() {
    let me = must(call(GETPID, []));
    limit(RLIMIT_SIGPENDING, 0);
    for code in [0, 1, 128, 1000, -1, -2, -6, -1000] {
        say(b"to itself, with the code ", code.into());
        let mut info = told(code);
        info[48..].fill(0);
        info[16..20].copy_from_slice(&(me as u32).to_ne_bytes());
        info[24..32].copy_from_slice(&7u64.to_ne_bytes());
        say(b"    40 ", to_process(me, REAL_TIME, &info));
        say_waiting(me);
        say(b"    SIGUSR1 ", to_process(me, SIGUSR1, &info));
        say_waiting(me);
    }
    let thread = must(call(GETTID, []));
    for (words, number, args) in [
        (&b"kill"[..], KILL, [me, 0, 0]),
        (b"tkill", TKILL, [thread, 0, 0]),
    ] {
        title(words);
        for signal in [REAL_TIME, SIGUSR1] {
            let [whom, ..] = args;
            say(b"  signal ", signal as i64);
            for _ in 0..3 {
                say(b"    ", call(number, [whom, signal]));
            }
            say_waiting(me);
        }
    }
    title(b"a child ends");
    for (words, signal) in [(&b"  with SIGCHLD"[..], SIGCHLD), (b"  with 40", REAL_TIME)] {
        let child = must(call(CLONE, [signal, 0, 0, 0, 0]));
        if child == 0 {
            exit(6)
        }
        // It's still there, and its signal has come by now.
        const __WALL: u64 = 0x4000_0000;
        const P_PID: u64 = 1;
        const WEXITED: u64 = 4;
        const WNOWAIT: u64 = 1 << 24;
        let mut place = [0u64; 16];
        let place = place.as_mut_ptr() as u64;
        must(call(
            WAITID,
            [P_PID, child, place, WEXITED | WNOWAIT | __WALL],
        ));
        title(words);
        say_waiting(child);
        let mut status = 0u32;
        must(call(WAIT4, [child, &raw mut status as u64, __WALL]));
        if status != 6 << 8 {
            stop(b"  a child has ended with the status ", status.into())
        }
    }
    title(b"whose limit it is");
    for (words, sender_has_room) in [
        (&b"  the sender has room, and the receiver none "[..], true),
        (b"  the receiver has room, and the sender none ", false),
    ] {
        if !sender_has_room {
            has_room()
        }
        let child = fork();
        if child == 0 {
            if sender_has_room {
                has_room()
            } else {
                limit(RLIMIT_SIGPENDING, 0)
            }
            say(words, queue(must(call(GETPPID, [])), REAL_TIME, 8));
            exit(0)
        }
        ended(child, 0);
        say_waiting(child);
    }
}
/// The limit is as high as this process may have it.
fn has_room() {
    let mut both = [0u64; 2];
    must(call(
        PRLIMIT64,
        [0, RLIMIT_SIGPENDING, 0, &raw mut both as u64],
    ));
    limit(RLIMIT_SIGPENDING, both[1])
}

fn main(start: Start) {
    match start.part {
        b"" => {
            block_only(EVERY_ONE);
            which_bytes();
            threads();
            and_then_another_program()
        }
        b"after" => say_waiting(must(call(GETPID, []))),
        b"codes" => {
            block_only(EVERY_ONE);
            codes()
        }
        b"full" => {
            block_only(EVERY_ONE);
            full()
        }
        _ => no_such_part(),
    }
}
