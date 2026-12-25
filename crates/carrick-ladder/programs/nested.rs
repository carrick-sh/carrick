#![no_std]
#![no_main]

//! PR_SET_CHILD_SUBREAPER(2const): how far up an orphan goes. Forty processes stand one below the other. The last but one ends, and the last
//! one looks whose child it is then. The page says that the nearest one above gets it that wants orphans. Real Linux has answered whether it
//! counts when that one has said so, or has taken it back, after all of them were born.
//!
//! `nested deep` asks the same with a thousand of them, and has no record: `tests/children.rs` runs it.

mod shared;
use shared::*;

const SET_CHILD_SUBREAPER: u64 = 36;
const MOST: usize = 1000;

fn wants_orphans(wants: bool) {
    must(call(PRCTL, [SET_CHILD_SUBREAPER, wants.into()]));
}
/// This process is above them all, and wants orphans. The first below it is number 1. `begins` is what each does before it has a child, and
/// `then` is what number 1 does once all are there.
fn asks(words: &[u8], how_many: usize, begins: impl Fn(usize), then: impl Fn()) {
    let (is_born, go, has_ended) = (Pipe::new(), Pipe::new(), Pipe::new());
    // Each has the numbers of all above it.
    let mut all = [0u64; MOST + 1];
    let mut which = 0;
    let child = loop {
        all[which] = must(call(GETPID, []));
        if which > 0 {
            begins(which)
        }
        if which == how_many {
            is_born.writer().give(0);
            go.close();
            has_ended.reader().take();
            let parent = must(call(GETPPID, []));
            let parent = all.iter().position(|one| *one == parent);
            say(words, parent.map_or(-1, |which| which as i64));
            exit(0)
        }
        let child = fork();
        if child != 0 {
            break child;
        }
        which += 1
    };
    if which == how_many - 1 {
        is_born.close();
        has_ended.close();
        go.reader().take();
        exit(0)
    }
    if which == 1 {
        is_born.reader().take();
        then();
        go.writer().give(0)
    } else {
        is_born.close();
        go.close()
    }
    if which == how_many - 2 {
        ended(child, 0);
        has_ended.writer().give(0)
    } else {
        has_ended.close()
    }
    // All that are left, and perhaps the orphan is among them.
    while call(WAIT4, [u64::MAX]) > 0 {}
    if which > 0 {
        exit(0)
    }
}
fn nobody(_: usize) {}

fn main(start: Start) {
    let how_many = match start.part {
        b"" => 40,
        b"deep" => MOST,
        _ => no_such_part(),
    };
    title(b"whose child an orphan is, 0 for the one above them all");
    wants_orphans(true);
    asks(b"  nobody wants it ", how_many, nobody, || ());
    let first = |which| wants_orphans(which == 1);
    asks(b"  number 1 does ", how_many, first, || ());
    let half = how_many / 2;
    let two = |which| wants_orphans(which == 1 || which == half);
    asks(
        b"  number 1 does, and one half the way up ",
        how_many,
        two,
        || (),
    );
    let late = || wants_orphans(true);
    asks(
        b"  number 1 says so once all are there ",
        how_many,
        nobody,
        late,
    );
    let no_more = || wants_orphans(false);
    asks(b"  and takes it back then ", how_many, first, no_more);
}
