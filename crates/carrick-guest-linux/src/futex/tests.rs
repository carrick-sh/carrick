//! What futex(2) doesn't do yet. `programs/futex_wake.rs` in the ladder has the rest, beside real Linux.
extern crate std;

use crate::calls::{DATA, ENDED, boot_on, call, ends, no, program};
use carrick_ladder::{
    alone::alone,
    hosted::{launch_linux, stop},
};
use carrick_linux_abi::{Errno, x86_64::*};
use carrick_wire::{Count, bytes_of};
use core::iter;
use std::{vec, vec::Vec};

const WAKE: u32 = 1;
const PRIVATE: u32 = 128;
const CLOCK_REALTIME: u32 = 256;
/// Two newer calls that wait for such a number. Nobody has written them, so they have no name yet.
const FUTEX_WAITV: u32 = 449;
const FUTEX_WAIT: u32 = 455;

/// **As long as this holds, nobody can wait, and FUTEX_WAKE may say 0 without looking.** The number is the one that each expects, so on
/// Linux those that wait would do so *(also the two newer calls, on 6.12.115)*. All are counted.
#[test]
fn nobody_can_wait_yet() {
    alone("futex::tests::nobody_can_wait_yet", || {
        const EXPECTED: u32 = 7;
        /// FUTEX_LOCK_PI2 is the last one.
        const LAST: u32 = 13;
        /// The number has 32 bits, for the newer calls.
        const SIZE: u32 = 2;
        const SAYS: &str =
            "if one of these waits now, FUTEX_WAKE has to look for whoever waits: `futex.rs`";
        let mut host = boot_on(1);
        let all: Vec<u32> = (0..=LAST + 1)
            .flat_map(|one| {
                [0, PRIVATE, CLOCK_REALTIME, PRIVATE | CLOCK_REALTIME].map(|and| one | and)
            })
            .filter(|one| ![WAKE, WAKE | PRIVATE].contains(one))
            .chain([u32::MAX])
            .collect();
        let steps: Vec<_> = all
            .iter()
            .map(|one| call(SYS_FUTEX, [DATA, *one, EXPECTED]))
            .chain([
                call(FUTEX_WAITV, [DATA + 8, 1, 0, 0]),
                call(FUTEX_WAIT, [DATA, EXPECTED, u32::MAX, SIZE]),
            ])
            .chain([WAKE, WAKE | PRIVATE].map(|one| call(SYS_FUTEX, [DATA, one, EXPECTED])))
            .collect();
        // The number, and for `futex_waitv` what it expects, where, and its size.
        let data = [EXPECTED, 0, EXPECTED, 0, DATA, 0, SIZE, 0];
        let program = program(&steps, bytes_of(&data));
        let ended = ends(&mut host, 1, |host| {
            launch_linux(host, 1, [0, 1, 0], &program)
        });
        let unwritten = all.len() + 2;
        let refused = iter::repeat_n(no(Errno::ENOSYS), unwritten);
        let want: Vec<_> = refused.chain([0, 0]).collect();
        assert_eq!(ended, Ok((vec![], want, ENDED)), "{SAYS}");
        let counted = host.counts()[Count::UnknownCall as usize];
        assert_eq!(counted, unwritten as u64, "{SAYS}");
        stop(host)
    })
}
