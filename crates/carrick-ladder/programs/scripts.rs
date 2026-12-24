#![no_std]
#![no_main]

//! execve(2) of what is no program itself: a script, whose first line names an interpreter, and a program that names one as elf(5)
//! says. Each of them is in `/first_lines` or `/wants`, and wants `/interprets`, which says how it was started. Before that comes what
//! `execve` refuses.
//!
//! The page says that a line may have 255 bytes, and that a script's interpreter may be a script up to four times. It doesn't say what
//! happens to a longer line, which mistake a wrong interpreter is, nor whether a script's name or its interpreter's is told.
//!
//! `scripts programs` asks about programs that name an interpreter.

mod shared;
use core::ffi::CStr;
use shared::*;

const EXECVE: u64 = number(59, 221);

/// A child becomes this file. It gets `caller` as its first argument, which nobody should see again if it is a script, and then
/// `more`.
#[track_caller]
fn start(path: &CStr) {
    say_name(path);
    let child = fork();
    if child == 0 {
        let arguments = [c"caller".as_ptr(), c"more".as_ptr(), core::ptr::null()];
        let environment = [c"ONE=1".as_ptr(), core::ptr::null()];
        let args = [
            path.as_ptr() as u64,
            arguments.as_ptr() as u64,
            environment.as_ptr() as u64,
        ];
        say(b"  no: ", call(EXECVE, args));
        exit(0)
    }
    let status = end_of(child);
    if status != 0 {
        say(b"  ended with ", (status >> 8).into());
    }
    if status & 0x7f != 0 {
        say(b"  by signal ", (status & 0x7f).into());
    }
}
fn say_name(path: &CStr) {
    let path = path.to_bytes();
    let mut line = [0; 80];
    line[..3].copy_from_slice(b"== ");
    let len = path.len().min(line.len() - 3);
    line[3..][..len].copy_from_slice(&path[..len]);
    title(&line[..3 + len]);
}
fn chdir(path: &CStr) {
    must(call(CHDIR, [path.as_ptr() as u64]));
}

fn refusals() {
    title(b"what nobody can start");
    for path in [
        c"",
        c"/there is nothing",
        c"/there is/nothing",
        c"/greeting/x",
        c"/links/itself",
        c"/links/chain/41",
        c"/first_lines",
        c"/first_lines/",
        c"/first_lines/plain/",
        c"/greeting",
        c"/first_lines/not_to_run",
        c"/private",
    ] {
        start(path);
    }
    title(b"two mistakes at once");
    let nowhere = [NOWHERE, NOWHERE];
    for (words, path) in [
        (
            &b"  no such file, and no arguments "[..],
            c"/there is nothing",
        ),
        (b"  nobody may run it, and no arguments ", c"/greeting"),
        (b"  text, and no arguments ", c"/first_lines/text"),
        (
            b"  its interpreter isn't there, and no arguments ",
            c"/first_lines/to_nothing",
        ),
        (b"  a script, and no arguments ", c"/first_lines/plain"),
    ] {
        let [arguments, environment] = nowhere;
        say(
            words,
            call(EXECVE, [path.as_ptr() as u64, arguments, environment]),
        );
    }
    say(
        b"  no path, and no arguments ",
        call(EXECVE, [NOWHERE, NOWHERE, NOWHERE]),
    );
}
fn lines() {
    title(b"the first line");
    for path in [
        c"/first_lines/plain",
        c"/first_lines/more_lines",
        c"/first_lines/no_newline",
        c"/first_lines/blanks",
        c"/first_lines/argument",
        c"/first_lines/zero",
        c"/first_lines/by_link",
        c"/first_lines/interpreter_by_link",
        c"/first_lines/only_the_marks",
        c"/first_lines/nothing",
        c"/first_lines/only_blanks",
        c"/first_lines/one_mark",
        c"/first_lines/text",
        c"/first_lines/empty",
        c"/first_lines/name_ends_at_255",
        c"/first_lines/name_ends_at_256",
        c"/first_lines/name_ends_at_257",
        c"/first_lines/name_ends_at_258",
        c"/first_lines/long_argument",
    ] {
        start(path);
    }
}
fn interpreters() {
    title(b"a wrong interpreter");
    for path in [
        c"/first_lines/to_nothing",
        c"/first_lines/carriage_return",
        c"/first_lines/to_a_folder",
        c"/first_lines/to_no_program",
        c"/first_lines/to_nobodys",
        c"/first_lines/to_text",
        c"/first_lines/to_itself",
    ] {
        start(path);
    }
    title(b"scripts of scripts");
    for path in [
        c"/first_lines/nested/2",
        c"/first_lines/nested/3",
        c"/first_lines/nested/4",
        c"/first_lines/nested/5",
        c"/first_lines/nested/6",
        c"/first_lines/nested/7",
    ] {
        start(path);
    }
    title(b"from another folder");
    start(c"first_lines/relative");
    chdir(c"/first_lines");
    start(c"./plain");
    start(c"relative");
    chdir(c"/");
}
fn programs() {
    for path in [
        c"/wants/well",
        c"/wants/by_link",
        c"/wants/relative",
        c"/wants/movable",
        c"/wants/twice",
        c"/wants/rest_to_read",
        c"/wants/rest_to_write",
        c"/wants/not_there",
        c"/wants/a_folder",
        c"/wants/nobody_may_run_it",
        c"/wants/a_script",
        c"/wants/too_short",
        c"/wants/empty",
        c"/wants/long_but_no_program",
        c"/wants/no_zero",
        c"/wants/no_path",
        c"/wants/zeros",
    ] {
        start(path);
    }
    title(b"from another folder");
    chdir(c"/wants");
    start(c"relative");
}

fn main(start: Start) {
    match start.part {
        b"" => {
            refusals();
            lines();
            interpreters();
        }
        b"programs" => programs(),
        _ => no_such_part(),
    }
}
