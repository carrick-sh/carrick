//! Root fixture for the #3668 witness: readiness waits with a timeout over a
//! pipe the caller itself holds both ends of. It asks `pselect6` and `ppoll`
//! (the only two AArch64 has) about the read end, and about a descriptor
//! that is not open. Every line is `row.call result ...`, a failure printed
//! as `-errno` (EBADF is -9). The native run of the same ELF is the oracle.
//!
//! The descriptors are `dup3`'d to fixed numbers so the oracle and a run
//! name the same ones. The first row is CPython's own
//! `select.select([r], [], [], 0.01)`: all three sets present, 10 ms.

#[cfg(target_arch = "aarch64")]
mod nr {
    pub const DUP3: i64 = 24;
    pub const CLOSE: i64 = 57;
    pub const PIPE2: i64 = 59;
    pub const READ: i64 = 63;
    pub const WRITE: i64 = 64;
    pub const PSELECT6: i64 = 72;
    pub const PPOLL: i64 = 73;
}
#[cfg(target_arch = "x86_64")]
mod nr {
    pub const DUP3: i64 = 292;
    pub const CLOSE: i64 = 3;
    pub const PIPE2: i64 = 293;
    pub const READ: i64 = 0;
    pub const WRITE: i64 = 1;
    pub const PSELECT6: i64 = 270;
    pub const PPOLL: i64 = 271;
}

unsafe extern "C" {
    /// The statically linked musl wrapper: -1 with `errno` set on failure.
    fn syscall(number: i64, ...) -> i64;
}

const RD: i32 = 20;
const WR: i32 = 21;
const CLOSED: i32 = 23;
const HIGH_CLOSED: i32 = 40;
const POLLIN: i16 = 1;

/// A raw call's result as the kernel returned it: `-errno` on failure.
fn call(ret: i64) -> i64 {
    if ret < 0 {
        -i64::from(std::io::Error::last_os_error().raw_os_error().unwrap_or(0))
    } else {
        ret
    }
}

#[repr(C)]
struct Timespec {
    seconds: i64,
    nanoseconds: i64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

fn bits(set: u64) -> String {
    (0..64)
        .filter(|fd| set >> fd & 1 == 1)
        .map(|fd| format!("{fd},"))
        .collect()
}

/// `pselect6(nfds, &read, &write, &except, &{ms}, NULL)`, every set present.
fn pselect(row: &str, nfds: i32, reads: &[i32], writes: &[i32], ms: i64) {
    let mut read = reads.iter().fold(0u64, |set, fd| set | 1 << fd);
    let mut write = writes.iter().fold(0u64, |set, fd| set | 1 << fd);
    let mut except = 0u64;
    let mut timeout = Timespec {
        seconds: ms / 1000,
        nanoseconds: ms % 1000 * 1_000_000,
    };
    // SAFETY: every pointer names a live local of the size pselect6 reads
    // for `nfds <= 64`; the sixth argument is NULL.
    let ret = call(unsafe {
        syscall(
            nr::PSELECT6,
            nfds,
            &mut read,
            &mut write,
            &mut except,
            &mut timeout,
            0usize,
        )
    });
    if ret < 0 {
        println!("{row}.pselect6 {ret} r= w=");
    } else {
        println!("{row}.pselect6 {ret} r={} w={}", bits(read), bits(write));
    }
}

/// `ppoll(fds, n, &{ms}, NULL, 8)` asking each descriptor for `POLLIN`.
fn ppoll(row: &str, watch: &[i32], ms: i64) {
    let mut fds: Vec<PollFd> = watch
        .iter()
        .map(|&fd| PollFd {
            fd,
            events: POLLIN,
            revents: 0,
        })
        .collect();
    let mut timeout = Timespec {
        seconds: ms / 1000,
        nanoseconds: ms % 1000 * 1_000_000,
    };
    // SAFETY: `fds` holds `fds.len()` entries; the mask is NULL.
    let ret = call(unsafe {
        syscall(
            nr::PPOLL,
            fds.as_mut_ptr(),
            fds.len(),
            &mut timeout,
            0usize,
            8usize,
        )
    });
    let entries: String = fds
        .iter()
        .map(|entry| format!(" {}:{:#x}", entry.fd, entry.revents))
        .collect();
    println!("{row}.ppoll {ret}{entries}");
}

fn both(row: &str, ms: i64) {
    pselect(row, RD + 1, &[RD], &[], ms);
    ppoll(row, &[RD], ms);
}

fn main() {
    let mut fds = [0i32; 2];
    let mut byte = b'x';
    // SAFETY: each call passes live locals of the size the call reads or
    // writes, and descriptors this program opened.
    unsafe {
        println!("pipe {}", call(syscall(nr::PIPE2, fds.as_mut_ptr(), 0)));
        syscall(nr::CLOSE, HIGH_CLOSED);
    }
    // Fresh pipe at fds 3 and 4 (compact table capacity 8) beside closed fd 40
    // with nfds = 41: pselect6 must return EBADF, both with zero timeout and
    // with a 10 ms timeout (never drop bits between backing_capacity and 64).
    pselect("freshbad", HIGH_CLOSED + 1, &[fds[0], HIGH_CLOSED], &[], 0);
    pselect(
        "freshbadtmo",
        HIGH_CLOSED + 1,
        &[fds[0], HIGH_CLOSED],
        &[],
        10,
    );
    // SAFETY: each call passes descriptors this program opened or closes an
    // unused slot before testing it.
    unsafe {
        println!("dup.rd {}", call(syscall(nr::DUP3, fds[0], RD, 0)));
        println!("dup.wr {}", call(syscall(nr::DUP3, fds[1], WR, 0)));
        syscall(nr::CLOSE, fds[0]);
        syscall(nr::CLOSE, fds[1]);
        syscall(nr::CLOSE, CLOSED);
    }

    // Nothing written: the timeout expires with every set clear.
    both("empty", 10);
    both("zero", 0);
    // The write end alone: an empty pipe is writable.
    pselect("writable", WR + 1, &[], &[WR], 10);

    // SAFETY: as above.
    println!(
        "write {}",
        call(unsafe { syscall(nr::WRITE, WR, &byte, 1usize) })
    );
    both("ready", 10);
    // SAFETY: as above.
    println!(
        "read {}",
        call(unsafe { syscall(nr::READ, RD, &mut byte, 1usize) })
    );
    both("drained", 10);

    // A descriptor that is not open: pselect6 refuses the whole call with
    // EBADF, ppoll marks the entry POLLNVAL. Alone, and beside the pipe.
    pselect("bad", CLOSED + 1, &[CLOSED], &[], 10);
    ppoll("bad", &[CLOSED], 10);
    pselect("badbeside", CLOSED + 1, &[RD, CLOSED], &[], 10);
    ppoll("badbeside", &[RD, CLOSED], 10);
    // Closed fd 40 above the 32-slot post-dup table capacity, beside RD.
    pselect("badhigh", HIGH_CLOSED + 1, &[RD, HIGH_CLOSED], &[], 10);
    ppoll("badhigh", &[RD, HIGH_CLOSED], 10);
    // The pipe is still usable after the refused calls.
    both("after", 0);

    // SAFETY: as above.
    println!("close.wr {}", call(unsafe { syscall(nr::CLOSE, WR) }));
    both("hup", 10);
    // The closed write end is now itself a bad descriptor.
    pselect("closedend", WR + 1, &[], &[WR], 0);
}
