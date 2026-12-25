//! What futex(2) doesn't do yet. `programs/futex_wake.rs` in the ladder has the rest, beside real Linux.
extern crate std;

use crate::calls::{DATA, boot_on, call, no, program, runs};
use carrick_ladder::{alone::alone, hosted::stop};
use carrick_linux_abi::{Errno, x86_64::*};
use carrick_wire::{Count, bytes_of};
use std::{vec, vec::Vec};

const WAKE: u32 = 1;
const PRIVATE: u32 = 128;
const CLOCK_REALTIME: u32 = 256;

/// **As long as this holds, nobody can wait, and FUTEX_WAKE may say 0 without looking.** The number is the one that each expects, so on
/// Linux those that wait would do so. All are counted.
#[test]
fn nobody_can_wait_yet() {
    alone("futex::tests::nobody_can_wait_yet", || {
        const EXPECTED: u32 = 7;
        /// FUTEX_LOCK_PI2 is the last one.
        const LAST: u32 = 13;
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
            .chain([WAKE, WAKE | PRIVATE].map(|one| call(SYS_FUTEX, [DATA, one, EXPECTED])))
            .collect();
        let (_, answers) = runs(&mut host, 1, &program(&steps, bytes_of(&EXPECTED)));
        let mut want = vec![no(Errno::ENOSYS); all.len()];
        want.extend([0, 0]);
        let counted = host.counts()[Count::UnknownCall as usize];
        assert_eq!(
            (answers, counted),
            (want, all.len() as u64),
            "if one of these waits now, FUTEX_WAKE has to look for whoever waits: `futex.rs`"
        );
        stop(host)
    })
}
