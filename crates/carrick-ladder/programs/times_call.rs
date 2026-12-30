#![no_std]
#![no_main]

//! Asks real Linux about times(2): a NULL pointer, bad pointers (unmapped and read-only),
//! and a child that nobody has waited for yet versus after `wait4`.

mod shared;
mod shared_proc;
use shared::*;

const TIMES: u64 = number(100, 153);
const CLONE: u64 = number(56, 220);
const WAIT4: u64 = number(61, 260);
const SCHED_YIELD: u64 = number(24, 124);
const SIGCHLD: u64 = 17;

static READ_ONLY: [u64; 4] = [0; 4];

#[repr(C)]
struct Tms {
    utime: i64,
    stime: i64,
    cutime: i64,
    cstime: i64,
}

fn times(buf: u64) -> i64 {
    call(TIMES, [buf])
}

fn main(_: Start) {
    let t_null = times(0);
    say(b"null_nonneg=", i64::from(t_null >= 0));
    say(b"bad_unmapped=", times(1));
    say(b"bad_readonly=", times(READ_ONLY.as_ptr() as u64));

    let mut before = Tms {
        utime: -1,
        stime: -1,
        cutime: -1,
        cstime: -1,
    };
    let t_before = times((&mut before as *mut Tms) as u64);
    say(b"before_ok=", i64::from(t_before >= 0));
    say(b"before_cutime=", before.cutime);
    say(b"before_cstime=", before.cstime);

    let child = call(CLONE, [SIGCHLD, 0, 0, 0, 0]);
    if child < 0 {
        exit(1);
    }
    if child == 0 {
        // Burn user CPU until our own `tms_utime` advances past 0 (capped so a broken kernel ends).
        let mut own = Tms {
            utime: 0,
            stime: 0,
            cutime: 0,
            cstime: 0,
        };
        let mut acc: u64 = 1;
        let mut rounds: u32 = 0;
        while own.utime == 0 && rounds < 2000 {
            let mut i: u32 = 0;
            while i < 100_000 {
                acc = core::hint::black_box(acc.wrapping_mul(1664525).wrapping_add(1013904223));
                i += 1;
            }
            if times((&mut own as *mut Tms) as u64) < 0 {
                exit(2);
            }
            rounds += 1;
        }
        let _ = acc;
        exit(0);
    }

    // Wait until the child is a zombie ('Z') without reaping it.
    let pid = child as u64;
    loop {
        match shared_proc::state_of(pid, pid) {
            Ok(b'Z') => break,
            Ok(_) => {
                call(SCHED_YIELD, []);
            }
            Err(_) => exit(3),
        }
    }

    let mut unwaited = Tms {
        utime: -1,
        stime: -1,
        cutime: -1,
        cstime: -1,
    };
    let t_unwaited = times((&mut unwaited as *mut Tms) as u64);
    say(b"unwaited_ok=", i64::from(t_unwaited >= t_before));
    say(b"unwaited_cutime=", unwaited.cutime);
    say(b"unwaited_cstime=", unwaited.cstime);

    let mut status: i32 = 0;
    let reaped = call(WAIT4, [pid, (&mut status as *mut i32) as u64, 0, 0]);
    say(b"reaped=", i64::from(reaped == child && status == 0));

    let mut waited = Tms {
        utime: -1,
        stime: -1,
        cutime: -1,
        cstime: -1,
    };
    let t_waited = times((&mut waited as *mut Tms) as u64);
    say(b"waited_monotonic=", i64::from(t_waited >= t_unwaited));
    say(b"waited_cutime_pos=", i64::from(waited.cutime > 0));
}
