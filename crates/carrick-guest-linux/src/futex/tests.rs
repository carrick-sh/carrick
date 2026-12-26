//! What futex(2) doesn't do yet, and what nobody can ask real Linux about. The programs in the ladder have the rest: `futex`, `futex_wake`
//! and `futex_requeue`.
extern crate std;

use super::*;
use crate::calls::{DATA, ENDED, boot_on, call, ends, no, program};
use carrick_ladder::{
    alone::alone,
    hosted::{launch_linux, stop},
};
use carrick_linux_abi::{FromArg, x86_64::*};
use carrick_wire::{Count, bytes_of};
use core::iter;
use std::{vec, vec::Vec};

/// Somebody else adds 1 just between the look and the change. Then nobody has changed anything here, and the second try finds the new number.
#[test]
fn no_change_is_lost() {
    /// `FUTEX_OP_ADD`, and 16.
    const ADD: u64 = 1 << 28 | 16 << 12;
    let change = FutexChange::from_arg(ADD).expect("Linux has it");
    let (mut number, mut others) = (5, 1);
    let mut cpu = |op| {
        let was = number;
        match op {
            UserOp::Load => {
                number += others;
                others = 0
            }
            UserOp::CompareAndSwap { old, new } if old == number => number = new,
            UserOp::CompareAndSwap { .. } => {}
        }
        Ok(was)
    };
    let first = in_one_step(change, &mut cpu);
    assert_eq!(first, Ok(None), "somebody else was faster");
    assert_eq!(in_one_step(change, &mut cpu), Ok(Some(FutexNumber(6))));
    assert_eq!(number, 5 + 1 + 16);
}

/// The operations for a lock that knows its owner, and two newer calls that wait for a number too. Nobody has written those, so a program
/// hears ENOSYS, and each one is counted.
/// No mistake: checks that each unwritten futex operation and newer futex syscall answers ENOSYS and is counted.
#[test]
fn what_nobody_has_written_is_counted() {
    alone("futex::tests::what_nobody_has_written_is_counted", || {
        const NUMBER: u32 = 7;
        /// The number has 32 bits, for the newer calls.
        const SIZE: u32 = 2;
        const FUTEX_WAITV: u32 = 449;
        const FUTEX_WAIT: u32 = 455;
        let mut host = boot_on(1);
        let owners = [6, 7, 8, 11, 12, 13];
        // Each also with `FUTEX_PRIVATE_FLAG`, and with `FUTEX_CLOCK_REALTIME`.
        let owners = owners.map(|one| [one, 128 | one, 256 | one]);
        let steps: Vec<_> = (owners.iter().flatten())
            .map(|one| call(SYS_FUTEX, [DATA, *one, NUMBER]))
            .chain([
                call(FUTEX_WAITV, [DATA + 8, 1, 0, 0]),
                call(FUTEX_WAIT, [DATA, NUMBER, u32::MAX, SIZE]),
            ])
            .collect();
        // The number, and for `futex_waitv` what it expects, where, and its size.
        let data = [NUMBER, 0, NUMBER, 0, DATA, 0, SIZE, 0];
        let program = program(&steps, bytes_of(&data));
        let ended = ends(&mut host, 1, |host| {
            launch_linux(host, 1, [0, 1, 0], &program)
        });
        let refused = iter::repeat_n(no(Errno::ENOSYS), steps.len());
        assert_eq!(ended, Ok((vec![], refused.collect(), ENDED)));
        let counted = host.counts()[Count::UnknownCall as usize];
        assert_eq!(counted, steps.len() as u64, "each one is counted");
        stop(host)
    })
}
