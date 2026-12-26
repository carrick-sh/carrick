#![no_std]
#![no_main]

//! getgroups(2): which groups a process is in beside its own. In a container that is root's group alone, unless its image says more of
//! root.

mod shared;
use shared::*;

const GETGROUPS: u64 = number(115, 158);
/// More than a process may be in: getgroups(2), `NGROUPS_MAX`.
const FAR_TOO_MANY: u64 = 1 << 20;

fn getgroups(room: u64, to: u64) -> i64 {
    call(GETGROUPS, [room, to])
}
fn asks() {
    let mut groups = [u32::MAX; 8];
    let to = groups.as_mut_ptr() as u64;
    let count = getgroups(0, to);
    say(b"  how many ", count);
    say(b"  with room for more ", getgroups(8, to));
    for group in groups.iter().take(must(count) as usize) {
        say(b"    ", (*group).into());
    }
    let rest = &groups[must(count) as usize..];
    say(
        b"  nothing behind them ",
        rest.iter().all(|n| *n == u32::MAX).into(),
    );
}
fn mistakes() {
    let mut groups = [u32::MAX; 8];
    let to = groups.as_mut_ptr() as u64;
    let count = must(getgroups(0, 0));
    title(b"more or less room");
    say(b"  none, and no place ", getgroups(0, NOWHERE));
    say(
        b"  one too few ",
        if count > 1 {
            getgroups(count - 1, to)
        } else {
            -22
        },
    );
    say(b"  exactly enough ", getgroups(count, to));
    say(b"  far too much ", getgroups(FAR_TOO_MANY, to));
    say(
        b"  the largest number that isn't negative ",
        getgroups(i32::MAX as u64, to),
    );
    say(b"  less than none ", getgroups(u32::MAX.into(), to));
    say(b"  the smallest number ", getgroups(1 << 31, to));
    say(b"  none, and an upper half ", getgroups(HIGH, to));
    title(b"no place");
    say(b"  nothing is there ", getgroups(8, NOWHERE));
    say(b"  the kernel's ", getgroups(8, KERNELS));
    say(
        b"  one may only read there ",
        getgroups(8, READ_ONLY.as_ptr() as u64),
    );
    say(
        b"  has anybody written there ",
        changed_where_one_may_only_read(),
    );
    say(
        b"  less than none, and no place ",
        getgroups(u32::MAX.into(), NOWHERE),
    );
}

fn main(_: Start) {
    title(b"the groups of a program");
    asks();
    mistakes();
    title(b"a child");
    let child = fork();
    if child == 0 {
        asks();
        exit(0)
    }
    ended(child, 0);
}
