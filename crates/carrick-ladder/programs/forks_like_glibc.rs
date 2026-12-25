#![no_std]
#![no_main]

//! clone(2) with the flags that glibc's `fork` gives it: `CLONE_CHILD_SETTID` and `CLONE_CHILD_CLEARTID`, beside `SIGCHLD`. The child
//! finds its number in its own memory, and the parent doesn't. What glibc's child does before `main` goes on rests on that word.
//!
//! The page leaves open what a bad address does, whether the child sees what `CLONE_PARENT_SETTID` tells its parent, and whether the
//! word is cleared if nobody else has the memory. Real Linux has answered that. With `shared` it asks what is left in memory that both
//! have.

mod shared;
use shared::*;

const CHILD_CLEARTID: u64 = 0x20_0000;
const PARENT_SETTID: u64 = 0x10_0000;
const CHILD_SETTID: u64 = 0x100_0000;
const LIKE_GLIBC: u64 = CHILD_SETTID | CHILD_CLEARTID;
/// What a word is before anybody writes to it. No process has this number.
const BEFORE: u32 = 0x5a5a_5a5a;

/// The last two arguments are the other way round on arm64: clone(2).
#[track_caller]
fn clone(flags: u64, parents: u64, childs: u64) -> u64 {
    let args = if cfg!(target_arch = "x86_64") {
        [flags | SIGCHLD, 0, parents, childs, 0]
    } else {
        [flags | SIGCHLD, 0, parents, 0, childs]
    };
    must(call(CLONE, args))
}
/// A page that can be read and written, for this process alone or for its children too.
#[track_caller]
fn page(shared: bool) -> *mut u32 {
    const READ_WRITE: u64 = 3;
    const ANONYMOUS: u64 = 0x20;
    let whose = if shared { 1 } else { 2 };
    let args = [0, PAGE as u64, READ_WRITE, ANONYMOUS | whose, u64::MAX];
    must(call(MMAP, args)) as *mut u32
}
fn read(word: *const u32) -> u32 {
    // SAFETY: each caller gives it a word of its own, and another process may change it only while this one waits.
    unsafe { word.read_volatile() }
}
fn write(word: *mut u32, what: u32) {
    // SAFETY: as above.
    unsafe { word.write_volatile(what) }
}
/// 1 if the word is this process's own number, 2 if it is as before, 3 if it is 0, and 4 if it is anything else.
fn what_is(word: u32) -> u64 {
    what_it_is_to(must(call(GETPID, [])), word)
}
/// The same for the number of another process.
fn what_it_is_to(process: u64, word: u32) -> u64 {
    if u64::from(word) == process {
        1
    } else {
        match word {
            BEFORE => 2,
            0 => 3,
            _ => 4,
        }
    }
}
/// The code that a child has ended with.
#[track_caller]
fn code_of(child: u64) -> i64 {
    let status = end_of(child);
    if status & 0xff != 0 {
        say(b"  a signal has ended it ", (status & 0x7f).into());
    }
    (status >> 8).into()
}

fn as_glibc_does() {
    title(b"below, 1 is one's own number, 2 is as before, 3 is 0, and 4 is something else");
    let mut word = BEFORE;
    let at = &raw mut word;
    let child = clone(LIKE_GLIBC, 0, at as u64);
    if child == 0 {
        exit(what_is(read(at)))
    }
    say(b"like glibc: the child finds ", code_of(child));
    say(b"  and its parent ", what_is(read(at)) as i64);

    let fresh = page(false);
    let child = clone(LIKE_GLIBC, 0, fresh as u64);
    if child == 0 {
        exit(what_is(read(fresh)))
    }
    say(b"in a page that nobody has touched ", code_of(child));
    say(b"  and its parent ", what_is(read(fresh)) as i64);

    // Each of them has a word of its own at the same address, all at the same time.
    const CHILDREN: usize = 10;
    let pipe = Pipe::new();
    let mut children = [0; CHILDREN];
    for each in &mut children {
        *each = clone(LIKE_GLIBC, 0, at as u64);
        if *each == 0 {
            pipe.reader().wait();
            exit(what_is(read(at)))
        }
    }
    pipe.writer().close();
    let right = children.map(|child| i64::from(code_of(child) == 1));
    say(b"ten children at once, and right are ", right.iter().sum());

    let child = clone(LIKE_GLIBC, 0, at as u64);
    if child == 0 {
        let own = read(at);
        let grandchild = clone(LIKE_GLIBC, 0, at as u64);
        if grandchild == 0 {
            exit(what_is(read(at)))
        }
        say(b"a child of a child finds ", code_of(grandchild));
        exit((read(at) == own).into())
    }
    say(b"  and the child's own word has stayed ", code_of(child));
}
fn each_flag() {
    for (words, flags) in [
        (&b"no flag at all "[..], 0),
        (b"only to be told ", CHILD_SETTID),
        (b"only to be cleared ", CHILD_CLEARTID),
    ] {
        let mut word = BEFORE;
        let at = &raw mut word;
        let child = clone(flags, 0, at as u64);
        if child == 0 {
            exit(what_is(read(at)))
        }
        say(words, code_of(child));
    }
}
fn shared() {
    // In memory that both have, the parent sees what the child has been told, and what is left once it has gone.
    for (words, flags) in [
        (&b"shared, only to be told "[..], CHILD_SETTID),
        (b"shared, like glibc ", LIKE_GLIBC),
        (b"shared, only to be cleared ", CHILD_CLEARTID),
    ] {
        let at = page(true);
        let one_child = || {
            write(at, BEFORE);
            let child = clone(flags, 0, at as u64);
            if child == 0 {
                exit(what_is(read(at)))
            }
            (code_of(child), what_it_is_to(child, read(at)) as i64)
        };
        // Linux clears the word if anybody else has the child's memory as it ends. Somebody who looks into `/proc` has it for a moment, and
        // then a word is 0 that was left alone otherwise. That doesn't happen to 20 children in a row.
        const CHILDREN: usize = 20;
        let (code, mut left) = one_child();
        for _ in 1..CHILDREN {
            if left != 3 {
                break;
            }
            left = one_child().1;
        }
        say(words, code);
        say(b"  and once it has gone, its parent ", left);
    }
}
fn its_parent_is_told() {
    let mut words = [BEFORE; 2];
    let [parents, childs] = [0, 1].map(|which| (&raw mut words).cast::<u32>().wrapping_add(which));
    let child = clone(LIKE_GLIBC | PARENT_SETTID, parents as u64, childs as u64);
    if child == 0 {
        exit(what_is(read(parents)) << 4 | what_is(read(childs)))
    }
    let code = code_of(child);
    say(b"the parent is told too: the child finds there ", code >> 4);
    say(b"  and in its own word ", code & 15);
    say(
        b"  the parent finds the child's number ",
        (u64::from(read(parents)) == child).into(),
    );
    say(b"  and in the child's word ", what_is(read(childs)) as i64);
}
fn bad_addresses() {
    let child_of = |flags, parents, childs| {
        let child = clone(flags, parents, childs);
        if child == 0 {
            // Its copy, which its parent can't see.
            exit(if changed_where_one_may_only_read() == 0 {
                7
            } else {
                8
            })
        }
        code_of(child)
    };
    title(b"the child ends with 7, or with 8 if somebody has written where one may only read, and its word is at");
    say(b"  0 ", child_of(LIKE_GLIBC, 0, 0));
    say(b"  nowhere ", child_of(LIKE_GLIBC, 0, NOWHERE));
    say(b"  the kernel's half ", child_of(LIKE_GLIBC, 0, KERNELS));
    let only_read = READ_ONLY.as_ptr() as u64;
    say(
        b"  one may only read there ",
        child_of(LIKE_GLIBC, 0, only_read),
    );
    title(b"and its parent's word is at");
    say(b"  0 ", child_of(PARENT_SETTID, 0, 0));
    say(b"  nowhere ", child_of(PARENT_SETTID, NOWHERE, 0));
    say(b"  the kernel's half ", child_of(PARENT_SETTID, KERNELS, 0));
    say(
        b"  one may only read there ",
        child_of(PARENT_SETTID, only_read, 0),
    );
    say(b"    written there ", changed_where_one_may_only_read());
}

fn main(start: Start) {
    match start.part {
        b"" => {
            as_glibc_does();
            each_flag();
            its_parent_is_told();
            bad_addresses();
        }
        b"shared" => shared(),
        _ => no_such_part(),
    }
}
