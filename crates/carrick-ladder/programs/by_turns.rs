#![no_std]
#![no_main]

//! `by_turns COUNT` and another program take turns, so many times. This one starts `by_turns_too` in a child, and gives it one number
//! after the other. Each answers for itself, by a rule of its own, and this one looks whether both answers are right.
//!
//! Both programs are linked for the same address, and what is there is different code from another file. So a CPU that still runs what
//! the other one had there gives a wrong answer, or none.

mod shared;
use shared::*;

const DUP3: u64 = number(292, 24);
const EXECVE: u64 = number(59, 221);
/// Where `by_turns_too` finds its two ends.
const ITS_NUMBERS: u64 = 10;
const ITS_ANSWERS: u64 = 11;

/// Its own copy of this rule is what nobody may run in its place: `by_turns_too` has another one.
#[inline(never)]
fn rule(number: i64) -> i64 {
    core::hint::black_box(number) * 5 + 1
}
/// What `by_turns_too` has to answer.
fn its_rule(number: i64) -> i64 {
    number * 7 + 3
}

fn main(start: Start) {
    let digits = start.part.iter();
    let count = digits.fold(0, |sum, digit| sum * 10 + i64::from(digit - b'0'));
    if count == 0 {
        no_such_part()
    }
    let (numbers, answers) = (Pipe::new(), Pipe::new());
    let child = fork();
    if child == 0 {
        // Its ends are far from those that it closes.
        must(call(DUP3, [numbers.reader().0, ITS_NUMBERS]));
        must(call(DUP3, [answers.writer().0, ITS_ANSWERS]));
        let path = c"/by_turns_too".as_ptr() as u64;
        let (strings, nothing) = ([path, 0], [0u64]);
        must(call(
            EXECVE,
            [path, strings.as_ptr() as u64, nothing.as_ptr() as u64],
        ));
    }
    let (numbers, answers) = (numbers.writer(), answers.reader());
    let (mut mine, mut its) = (0, 0);
    for number in 0..count {
        numbers.give(number);
        its += i64::from(answers.take() == its_rule(number));
        mine += i64::from(rule(number) == number * 5 + 1);
    }
    numbers.close();
    ended(child, 0);
    say(b"right answers of this program: ", mine);
    say(b"right answers of the other one: ", its);
}
