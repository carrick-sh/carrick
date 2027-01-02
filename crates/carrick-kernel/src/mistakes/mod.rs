//! What can go wrong in this crate, and who notices. There is a list for each file that has a hook, with its name.
mod audit;
mod bells;
mod board;
mod boot;
mod clock_page;
mod container;
mod control;
mod cuts;
mod drain;
mod emptied;
mod fork;
mod halt;
mod hidden;
mod host;
mod job;
mod lookout;
mod operations;
mod picks;
mod pipe;
mod process;
mod random;
mod sched;
mod shown;
mod sleepers;
mod stream;
mod thread;
mod time;
mod trace;
mod turn;
mod worked;
carrick_wire::mistakes_of!(
    audit, bells, board, boot, clock_page, container, control, cuts, drain, emptied, fork, halt,
    hidden, host, job, lookout, operations, picks, pipe, process, random, sched, shown, sleepers,
    stream, thread, time, trace, turn, worked
);
