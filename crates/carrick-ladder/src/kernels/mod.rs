//! What can be asked of each of the ladder's own kernel files, in `kernel/`. Each file of rows has its own list
//! beside this one.
use carrick_bare::{CountRule, TestRule, TestSpec};

pub mod code;
mod exec;
mod family;
mod idle_check;
pub mod load;
mod members;
mod memory;
mod moves;
mod operations;
mod programs;
mod shared;
mod space;
mod threads;
mod times;

/// `carrick-kernel` on a real CPU: `kernel/rows.rs`, started by `tests/kernel.rs` and `tests/kernel_*.rs`.
pub const ROWS: &[TestSpec] = &joined::<{ all_of(OF_ROWS) }>(OF_ROWS);
const OF_ROWS: &[&[TestSpec]] = &[
    threads::ROWS,
    programs::ROWS,
    idle_check::ROWS,
    family::ROWS,
    times::ROWS,
    exec::ROWS,
    members::ROWS,
    operations::ROWS,
];
/// `carrick-mem` on a real CPU: `kernel/memory.rs`, started by `tests/{memory,space,shared,moves,code,load}.rs`.
pub const MEMORY: &[TestSpec] = &joined::<{ all_of(OF_MEMORY) }>(OF_MEMORY);
const OF_MEMORY: &[&[TestSpec]] = &[
    memory::ROWS,
    space::ROWS,
    shared::ROWS,
    moves::ROWS,
    code::ROWS,
    load::ROWS,
];

const fn all_of(lists: &[&[TestSpec]]) -> usize {
    let (mut all, mut list) = (0, 0);
    while list < lists.len() {
        all += lists[list].len();
        list += 1
    }
    all
}
/// One list, because a guest is told its row by a number.
const fn joined<const N: usize>(lists: &[&[TestSpec]]) -> [TestSpec; N] {
    let mut all = [lists[0][0]; N];
    let (mut list, mut row, mut n) = (0, 0, 0);
    while list < lists.len() {
        while row < lists[list].len() {
            all[n] = lists[list][row];
            row += 1;
            n += 1
        }
        row = 0;
        list += 1
    }
    all
}

const fn in_all(name: &'static str) -> TestSpec {
    TestSpec {
        name,
        rule: TestRule::Done(CountRule::TotalInOut0),
    }
}
const fn fatal(name: &'static str) -> TestSpec {
    TestSpec {
        name,
        rule: TestRule::Fatal,
    }
}
const fn each_cpu(name: &'static str) -> TestSpec {
    TestSpec {
        name,
        rule: TestRule::Done(CountRule::EachCpu),
    }
}
