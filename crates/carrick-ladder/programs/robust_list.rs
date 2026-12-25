#![no_std]
#![no_main]

//! get_robust_list(2) and set_robust_list(2): where a thread keeps the locks that somebody has to be told about if it dies. Here the
//! kernel only remembers that place and tells it again. What it does with the list needs a lock, and that is futex(2).
//!
//! The page doesn't say what a program hears that has never set a list, whether the kernel looks at the place that it's given, nor
//! which of two mistakes wins. Real Linux has answered that.
//!
//! Without an argument, each process only asks about itself. With `others`, a parent and its child ask about each other. One of them says
//! for a while that it leaves no core dump, and then the other one hears EPERM. Whoever has CAP_SYS_PTRACE wouldn't, so nobody may have
//! that here.

mod shared;
use shared::*;

/// `struct robust_list_head`: the first lock, how far a lock is from its place in the list, and one that is just being taken.
#[repr(C)]
struct Head {
    first: u64,
    offset: i64,
    pending: u64,
}
impl Head {
    /// Nobody goes through a list here, so there is nothing in it. Whoever sets one takes it back before this ends.
    fn empty() -> Head {
        Head {
            first: 0,
            offset: 0,
            pending: 0,
        }
    }
    fn at(&self) -> u64 {
        &raw const self.first as u64
    }
}
const LEN: u64 = size_of::<Head>() as u64;
/// What is in a place before the kernel writes to it.
const OLD: u64 = 0x5a5a_5a5a;
static READ_ONLY: u64 = OLD;

/// Two places, one for the list's address and one for its length.
struct Places {
    head: u64,
    len: u64,
}
fn get(of: u64) -> (i64, Places) {
    let mut places = Places {
        head: OLD,
        len: OLD,
    };
    let at = [&raw mut places.head as u64, &raw mut places.len as u64];
    let answer = call(GET_ROBUST_LIST, [of, at[0], at[1]]);
    (answer, places)
}
fn set(head: u64, len: u64) -> i64 {
    call(SET_ROBUST_LIST, [head, len])
}
/// Its answer, and what it has written.
fn say_get(words: &[u8], of: u64) {
    let (answer, places) = get(of);
    say(words, answer);
    say(b"    the list ", places.head as i64);
    say(b"    its length ", places.len as i64);
}

fn a_new_process_has_none() {
    say_get(b"nobody has set a list, get_robust_list ", 0);
}
fn a_list_comes_back() {
    let me = must(call(GETTID, []));
    let (one, other) = (Head::empty(), Head::empty());
    say(b"set_robust_list ", set(one.at(), LEN));
    let is = |words: &[u8], of: u64, head: &Head| {
        let (answer, places) = get(of);
        say(words, answer);
        say(b"    it is this one ", (places.head == head.at()).into());
        say(b"    its length ", places.len as i64);
    };
    is(b"  get_robust_list of thread 0 ", 0, &one);
    is(b"  of the caller by its number ", me, &one);
    is(b"  by the low half of its number ", HIGH | me, &one);
    is(b"  of thread 0, by its low half ", HIGH, &one);
    say(b"another list ", set(other.at(), LEN));
    is(b"  takes its place ", 0, &other);
    title(b"wrong lengths, for the first list");
    for (words, len) in [
        (&b"  0 "[..], 0),
        (b"  1 ", 1),
        (b"  one less ", LEN - 1),
        (b"  one more ", LEN + 1),
        (b"  twice as much ", 2 * LEN),
        (b"  right in its low half ", HIGH | LEN),
        (b"  the largest number ", u64::MAX),
    ] {
        say(words, set(one.at(), len));
    }
    say(b"  a wrong length, and no list ", set(0, LEN - 1));
    is(b"  the second list is still there ", 0, &other);
    must(set(0, LEN));
}
/// The page doesn't say what a new process has. On Linux it begins without a list, whatever its parent has.
fn a_child_has_none() {
    let list = Head::empty();
    must(set(list.at(), LEN));
    let child = fork();
    if child == 0 {
        say_get(b"a child of one that has a list ", 0);
        exit(0)
    }
    ended(child, 0);
    say(
        b"  its parent still has it ",
        (get(0).1.head == list.at()).into(),
    );
    must(set(0, LEN));
}
/// The kernel only remembers the number.
fn any_address_will_do() {
    for (words, head) in [
        (&b"a list at address 0 "[..], 0),
        (b"a list where nothing is ", NOWHERE),
        (b"a list at an odd address ", 0x1001),
        (b"a list in the kernel's memory ", KERNELS),
        (
            b"a list where one may only read ",
            &raw const READ_ONLY as u64,
        ),
    ] {
        say(words, set(head, LEN));
        let (answer, places) = get(0);
        say(b"  get_robust_list ", answer);
        say(
            b"  the same address comes back ",
            (places.head == head).into(),
        );
    }
    must(set(0, LEN));
}
/// The list's address goes to the first place, and its length to the second.
fn wrong_places() {
    let list = Head::empty();
    must(set(list.at(), LEN));
    let (mut good, me) = (OLD, 0);
    let read_only = &raw const READ_ONLY as u64;
    for (words, bad) in [
        (&b"a place at address 0"[..], 0),
        (b"a place where nothing is", NOWHERE),
        (b"a place in the kernel's memory", KERNELS),
        (b"a place where one may only read", read_only),
    ] {
        title(words);
        let at = &raw mut good as u64;
        say(b"  for the list ", call(GET_ROBUST_LIST, [me, bad, at]));
        say(b"    the length is there ", (good == LEN).into());
        good = OLD;
        let at = &raw mut good as u64;
        say(b"  for the length ", call(GET_ROBUST_LIST, [me, at, bad]));
        say(b"    the list is there ", (good == list.at()).into());
        good = OLD;
        say(b"  for both ", call(GET_ROBUST_LIST, [me, bad, bad]));
    }
    // SAFETY: it is always there.
    let there = unsafe { (&raw const READ_ONLY).read_volatile() };
    say(b"changed where one may only read ", (there != OLD).into());
    must(set(0, LEN));
}
fn nobody_there() {
    for (words, of) in [
        (&b"a thread that isn't there "[..], NOBODY),
        (b"the largest number for a thread ", i32::MAX as u64),
        (b"a negative number ", u64::MAX),
        (b"the lowest number ", 1 << 31),
    ] {
        say_get(words, of);
    }
    let bad = [NOBODY, NOWHERE, NOWHERE];
    say(b"  and no place to write to ", call(GET_ROBUST_LIST, bad));
}
/// They have the same user, so each may ask about the other: ptrace(2), PTRACE_MODE_READ_REALCREDS.
fn a_child_and_its_parent() {
    let list = Head::empty();
    must(set(list.at(), LEN));
    let (ready, go) = (Pipe::new(), Pipe::new());
    let me = must(call(GETPID, []));
    let child = fork();
    if child == 0 {
        let (ready, go) = (ready.writer(), go.reader());
        let (answer, places) = get(me);
        say(b"a new child, about its parent ", answer);
        say(
            b"  it is the parent's list ",
            (places.head == list.at()).into(),
        );
        say(b"  its length ", places.len as i64);
        // The same address, but this one's own.
        say(b"it sets one ", set(list.at() + LEN, LEN));
        ready.give(0);
        go.wait();
        // It still has it when it ends. Nobody goes through it: it's in nobody's memory any more.
        exit(0)
    }
    let (ready, go) = (ready.reader(), go.writer());
    ready.take();
    let (answer, places) = get(child);
    say(b"the parent, about its child ", answer);
    say(
        b"  it is the child's list ",
        (places.head == list.at() + LEN).into(),
    );
    say(b"  its length ", places.len as i64);
    let (answer, places) = get(me);
    say(b"  about itself ", answer);
    say(
        b"  its own list is as before ",
        (places.head == list.at()).into(),
    );
    go.give(0);
    has_ended(child);
    say_get(b"  about its child, which has ended ", child);
    ended(child, 0);
    say_get(b"  about its child, which is gone ", child);
    must(set(0, LEN));
}
/// Whoever leaves no core dump is nobody's to look at, not even for its own user: PR_SET_DUMPABLE(2const), ptrace(2).
fn one_that_leaves_no_core_dump() {
    let (ready, go) = (Pipe::new(), Pipe::new());
    let parent = must(call(GETPID, []));
    let child = fork();
    if child == 0 {
        let (ready, go) = (ready.writer(), go.reader());
        no_core_dumps();
        say_get(b"a child leaves no core dump, and asks about itself ", 0);
        say_get(b"  by its number ", must(call(GETPID, [])));
        say_get(b"  about its parent, which leaves one ", parent);
        ready.give(0);
        go.take();
        must(call(PRCTL, [PR_SET_DUMPABLE, 1]));
        ready.give(0);
        go.take();
        no_core_dumps();
        exit(0)
    }
    let (ready, go) = (ready.reader(), go.writer());
    ready.take();
    say_get(b"  its parent, about the child ", child);
    let nowhere = [child, NOWHERE, NOWHERE];
    say(
        b"    and no place to write to ",
        call(GET_ROBUST_LIST, nowhere),
    );
    go.give(0);
    ready.take();
    say_get(b"  when the child leaves one ", child);
    go.give(0);
    has_ended(child);
    say_get(b"  when it leaves none, and has ended ", child);
    ended(child, 0);
}
fn main(start: Start) {
    match start.part {
        b"" => {
            a_new_process_has_none();
            a_list_comes_back();
            a_child_has_none();
            any_address_will_do();
            wrong_places();
        }
        b"others" => {
            a_child_and_its_parent();
            one_that_leaves_no_core_dump();
            nobody_there();
        }
        _ => no_such_part(),
    }
}
