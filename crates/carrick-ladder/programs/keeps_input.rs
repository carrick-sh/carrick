#![no_std]
#![no_main]

//! `keeps_input /PROGRAM [ARGUMENT]...` becomes that program, on real Linux, with its standard input as number 3 too. `start` and `refuses`
//! open `/dev/null` as number 0. So a program that they start would never hear what somebody gives it.

mod shared;
mod shared_files;
use shared::*;

const DUP3: u64 = number(292, 24);
const EXECVE: u64 = number(59, 221);

fn main(start: Start) {
    must(call(DUP3, [0, 3, 0]));
    let Some(program) = start.arguments().nth(1) else {
        no_such_part()
    };
    // SAFETY: the number of the arguments is there, then this program's path, and then the other one's.
    let strings = unsafe { stack().add(2) };
    must(call(EXECVE, [program.as_ptr() as u64, strings as u64, 0]));
}
