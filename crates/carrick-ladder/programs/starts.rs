#![no_std]
#![no_main]

//! `starts COUNT /PROGRAM` starts that program so many times, one after the other: fork(2), execve(2), wait(2). It says how many of them
//! have ended with 0. That is for timing: whatever a start costs, this costs it so many times and hardly anything else.

mod shared;
mod shared_files;
use shared::*;

const EXECVE: u64 = number(59, 221);

fn main(start: Start) {
    let mut arguments = start.arguments().skip(1);
    let (Some(count), Some(program)) = (arguments.next(), arguments.next()) else {
        no_such_part()
    };
    let digits = count.to_bytes().iter();
    let count = digits.fold(0u64, |sum, digit| sum * 10 + u64::from(digit - b'0'));
    let path = program.as_ptr() as u64;
    let (strings, nothing) = ([path, 0], [0u64]);
    let mut well = 0;
    for _ in 0..count {
        let child = fork();
        if child == 0 {
            must(call(
                EXECVE,
                [path, strings.as_ptr() as u64, nothing.as_ptr() as u64],
            ));
        }
        well += i64::from(end_of(child) == 0);
    }
    say(b"so many have ended with 0: ", well);
}
