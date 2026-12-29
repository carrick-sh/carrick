//! What can go wrong in this crate, and who notices. There is a list for each file that has a hook, with its name.
mod audit;
mod boot;
mod container;
mod control;
mod drain;
mod fork;
mod halt;
mod host;
mod job;
mod picks;
mod process;
mod random;
mod sched;
mod stream;
mod thread;
mod time;
mod trace;
mod worked;
carrick_wire::mistakes_of!(
    audit, boot, container, control, drain, fork, halt, host, job, picks, process, random, sched,
    stream, thread, time, trace, worked
);
