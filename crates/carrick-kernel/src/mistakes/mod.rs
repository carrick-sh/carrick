//! What can go wrong in this crate, and who notices. There is a list for each file that has a hook, with its name.
mod boot;
mod container;
mod control;
mod drain;
mod host;
mod job;
mod process;
mod random;
mod sched;
mod stream;
mod thread;
mod trace;
carrick_wire::mistakes_of!(
    boot, container, control, drain, host, job, process, random, sched, stream, thread, trace
);
