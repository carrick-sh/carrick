#![no_std]
#![no_main]

//! PR_SET_MDWE(2const): a process says that it gets no new code. From then on nothing that it can write to can be run, and nothing
//! becomes code that wasn't. The page names EACCES. It doesn't say what wins if something else is wrong too, nor whether a refused
//! mapping leaves what was in its place, nor what the next program finds, also if the old one has asked for no new code only in its own
//! memory (`PR_MDWE_NO_INHERIT`). And both pages, this one and PR_SET_THP_DISABLE(2const), say it of the process, and nothing of a child
//! that has its parent's own memory: vfork(2). Real Linux has answered that.
//!
//! `prctl memory` asks which numbers the operation takes, and what a child has.

mod shared;
mod shared_signals;
use core::ffi::CStr;
use shared::*;
use shared_signals::*;

const SET_MDWE: u64 = 65;
const GET_MDWE: u64 = 66;
const SET_THP_DISABLE: u64 = 41;
const GET_THP_DISABLE: u64 = 42;
/// What `vfork` is, with a stack of its own for the child.
const LIKE_VFORK: u64 = CLONE_VM | CLONE_VFORK | SIGCHLD;

/// `PR_MDWE_REFUSE_EXEC_GAIN` and `PR_MDWE_NO_INHERIT`
const ONLY_HERE: u64 = 3;

const READ: u64 = 1;
const WRITE: u64 = 2;
const EXEC: u64 = 4;
const ALL: u64 = READ | WRITE | EXEC;
const PROT_GROWSDOWN: u64 = 1 << 24;
const PROT_GROWSUP: u64 = 1 << 25;

const SHARED: u64 = 0x1;
const PRIVATE: u64 = 0x2;
const FIXED: u64 = 0x10;
const ANONYMOUS: u64 = 0x20;
const LOCKED: u64 = 0x2000;
const HUGETLB: u64 = 0x4_0000;
const FIXED_NOREPLACE: u64 = 0x10_0000;
/// Memory of its own.
const OWN: u64 = PRIVATE | ANONYMOUS;

const ONE: u64 = PAGE as u64;
const RLIMIT_DATA: u64 = 2;
const RLIMIT_MEMLOCK: u64 = 8;
const RLIMIT_AS: u64 = 9;

/// What isn't given is 0.
fn prctl<const N: usize>(args: [u64; N]) -> i64 {
    call(PRCTL, args)
}
/// Where it is depends on the machine, so this is only 0, or the error.
fn map(at: u64, len: u64, rights: u64, flags: u64) -> i64 {
    mapped([at, len, rights, flags, u64::MAX, 0])
}
fn mapped(args: [u64; 6]) -> i64 {
    call(MMAP, args).min(0)
}
/// So many pages with these rights.
#[track_caller]
fn pages(count: u64, rights: u64) -> u64 {
    must(call(MMAP, [0, count * ONE, rights, OWN, u64::MAX, 0]))
}
fn protect(at: u64, count: u64, rights: u64) -> i64 {
    call(MPROTECT, [at, count * ONE, rights])
}
#[track_caller]
fn in_a_child(what: impl FnOnce()) {
    let child = fork();
    if child == 0 {
        what();
        exit(0)
    }
    ended(child, 0);
}

fn the_arguments() {
    title(b"what is behind the operation has to be 0");
    for (words, operation) in [
        (&b"  to say it, with a number in place "[..], SET_MDWE),
        (b"  to ask, with a number in place ", GET_MDWE),
    ] {
        title(words);
        for place in 2 + u64::from(operation == SET_MDWE)..=5 {
            for number in [1, HIGH] {
                let mut args = [operation, 0, 0, 0, 0];
                args[place as usize - 1] = number;
                say(b"    ", prctl(args));
            }
        }
    }
    say(
        b"  1, and more above the low half ",
        prctl([SET_MDWE, HIGH | 1]),
    );
    say(b"  now ", prctl([GET_MDWE]));
}

/// The page has this only for a child.
fn only_here(path: &CStr) {
    title(b"a child that gets no new code in its own memory");
    in_a_child(|| {
        say(b"  says so ", prctl([SET_MDWE, ONLY_HERE]));
        say(b"  new memory for all three ", map(0, ONE, ALL, OWN));
        title(b"  the next program");
        again(path, c"free")
    })
}
extern "C" fn says_both(_: u64) {
    must(prctl([SET_THP_DISABLE, 1]));
    must(prctl([SET_MDWE, ONLY_HERE]));
    exit(0)
}
fn what_it_has() {
    say(b"    no new code ", prctl([GET_MDWE]));
    say(b"    no huge pages ", prctl([GET_THP_DISABLE]));
    say(b"    new memory for all three ", map(0, ONE, ALL, OWN));
}
/// `path` is the program's own.
extern "C" fn has_both(path: u64) {
    title(b"  another child has");
    what_it_has();
    title(b"  the next program of that child");
    // SAFETY: nobody changes it, and it's as long as the program.
    again(unsafe { CStr::from_ptr(path as *const _) }, c"free")
}
/// The parent sleeps until its child has ended, or has become another program.
fn one_memory(path: &CStr) {
    title(b"two who have one memory");
    in_a_child(|| {
        ended(must(clone_does(LIKE_VFORK, [0; 3], says_both, 0)), 0);
        title(b"  a child has said both, and its parent has");
        what_it_has();
        let child = clone_does(LIKE_VFORK, [0; 3], has_both, path.as_ptr() as u64);
        ended(must(child), 0);
        title(b"  after that the parent has");
        what_it_has()
    })
}
fn new_mappings() {
    title(b"new memory");
    for (words, rights) in [
        (&b"  to read "[..], READ),
        (b"  to write ", WRITE),
        (b"  to run ", EXEC),
        (b"  to read and write ", READ | WRITE),
        (b"  to read and run ", READ | EXEC),
        (b"  to write and run ", WRITE | EXEC),
        (b"  for all three ", ALL),
        (
            b"  for all three, and a right that nobody knows ",
            ALL | 0x40,
        ),
    ] {
        say(words, map(0, ONE, rights, OWN))
    }
    title(b"  for all three, and");
    say(b"    no length ", map(0, 0, ALL, OWN));
    say(b"    too long ", map(0, 1 << 49, ALL, OWN));
    say(b"    more than there is ", map(0, 1 << 45, ALL, OWN));
    say(
        b"    neither private nor shared ",
        map(0, ONE, ALL, ANONYMOUS),
    );
    say(b"    no such descriptor ", map(0, ONE, ALL, PRIVATE));
    say(
        b"    an offset inside a page ",
        mapped([0, ONE, ALL, OWN, u64::MAX, 1]),
    );
    say(b"    a place inside a page ", map(1, ONE, ALL, OWN | FIXED));
    say(b"    a large page ", map(0, 2 << 20, ALL, OWN | HUGETLB));
    say(b"    shared ", map(0, ONE, ALL, SHARED | ANONYMOUS));
    in_a_child(|| {
        limit(RLIMIT_MEMLOCK, ONE);
        say(
            b"    more locked than it may have ",
            map(0, 2 * ONE, ALL, OWN | LOCKED),
        );
        limit(RLIMIT_AS, 1);
        say(b"    more than it may have ", map(0, ONE, ALL, OWN))
    });
    title(b"  where something is already");
    let there = pages(1, READ | WRITE);
    // SAFETY: the page is there, and only this program has it.
    unsafe { (there as *mut u8).write_volatile(b'x') };
    let and_only_if_free = map(there, ONE, ALL, OWN | FIXED_NOREPLACE);
    say(b"    only if nothing is there ", and_only_if_free);
    say(b"    in its place ", map(there, ONE, ALL, OWN | FIXED));
    see(b"    it is still there: ", there, 1);
}
fn other_rights(code: u64, data: u64, both: u64) {
    title(b"other rights for code that was there before");
    for (words, rights) in [
        (&b"  to read and run "[..], READ | EXEC),
        (b"  to run ", EXEC),
        (b"  for all three ", ALL),
        (b"  to read ", READ),
        (b"  to read and run again ", READ | EXEC),
    ] {
        say(words, protect(code, 1, rights))
    }
    title(b"for a page that could be written and run");
    for (words, rights) in [
        (&b"  the same again "[..], ALL),
        (b"  to run ", EXEC),
        (b"  to read and write ", READ | WRITE),
        (b"  to run again ", EXEC),
    ] {
        say(words, protect(both, 1, rights))
    }
    title(b"for data");
    for (words, rights) in [
        (&b"  to run "[..], EXEC),
        (b"  for all three ", ALL),
        (b"  to run, and a right that nobody knows ", EXEC | 0x40),
        (
            b"  to run, from the bottom of the stack ",
            EXEC | PROT_GROWSDOWN,
        ),
        (b"  to run, up to the top ", EXEC | PROT_GROWSUP),
        (b"  nothing ", 0),
        (b"  and then to run ", EXEC),
    ] {
        say(words, protect(data, 1, rights))
    }
    say(b"  to run, for no page ", call(MPROTECT, [data, 0, EXEC]));
    say(
        b"  to run, from inside a page ",
        call(MPROTECT, [data + 1, ONE, EXEC]),
    );
    let on_the_stack = (&raw const data as u64) & !(ONE - 1);
    say(
        b"a part of the stack for all three, and all below it ",
        protect(on_the_stack, 1, ALL | PROT_GROWSDOWN),
    );
}
/// Two pages, and the second one is a hole, or the first one.
fn holes(code: u64, data: u64) {
    title(b"beside a hole");
    for (words, at) in [(&b"  code "[..], code), (b"  data ", data)] {
        must(call(MUNMAP, [at + 2 * ONE, ONE]));
        title(words);
        for (words, page, rights) in [
            (&b"    before the hole, to run "[..], 1, EXEC),
            (b"    before the hole, for all three ", 1, ALL),
            (b"    behind the hole, to run ", 2, EXEC),
            (b"    behind the hole, for all three ", 2, ALL),
        ] {
            say(words, protect(at + page * ONE, 2, rights))
        }
    }
}
/// Both are wrong: it may have no data at all, and it gets no new code.
fn no_data() {
    title(b"without any data");
    let there = pages(1, READ);
    in_a_child(|| {
        limit(RLIMIT_DATA, 1);
        say(b"  new memory for all three ", map(0, ONE, ALL, OWN));
        say(b"  other rights, for all three ", protect(there, 1, ALL));
        say(b"  to read and write ", protect(there, 1, READ | WRITE));
    });
}

fn main(start: Start) {
    match start.part {
        b"" => {
            the_arguments();
            only_here(start.path);
            one_memory(start.path);
            let [code, data, both] = [READ | EXEC, READ | WRITE, ALL].map(|may| pages(4, may));
            say(b"no new code from now on ", prctl([SET_MDWE, 1]));
            new_mappings();
            other_rights(code, data, both);
            holes(code, data);
            no_data();
            title(b"the next program");
            again(start.path, c"again")
        }
        b"again" => {
            say(b"  gets no new code either ", prctl([GET_MDWE]));
            say(b"  new memory for all three ", map(0, ONE, ALL, OWN));
            let data = pages(1, READ | WRITE);
            say(b"  data becomes code ", protect(data, 1, READ | EXEC));
        }
        b"free" => {
            say(b"  gets new code ", prctl([GET_MDWE]));
            say(b"    new memory for all three ", map(0, ONE, ALL, OWN));
            for (words, mask) in [
                (&b"    says 0 "[..], 0),
                (b"    says 1 ", 1),
                (b"    says 3 ", ONLY_HERE),
            ] {
                say(words, prctl([SET_MDWE, mask]))
            }
            say(b"    now ", prctl([GET_MDWE]));
        }
        _ => no_such_part(),
    }
}
