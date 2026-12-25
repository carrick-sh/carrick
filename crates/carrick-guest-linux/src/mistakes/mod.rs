//! What can go wrong in this crate, and who notices. There is a list for each file that has a hook, with its name.
mod about;
mod args;
mod descriptors;
mod door;
mod exec;
mod family;
mod files;
mod linux;
mod load;
mod memory;
mod pipe;
mod process;
mod regs;
mod signal;
mod start;
mod write;
carrick_wire::mistakes_of!(
    about,
    args,
    descriptors,
    door,
    exec,
    family,
    files,
    linux,
    load,
    memory,
    pipe,
    process,
    regs,
    signal,
    start,
    write
);
