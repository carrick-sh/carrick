//! What can go wrong in this crate, and who notices. There is a list for each file that has a hook, with its name.
mod about;
mod args;
mod attributes;
mod clock;
mod descriptors;
mod door;
mod exec;
mod family;
mod files;
mod folders;
mod linux;
mod load;
mod machine;
mod memory;
mod open;
mod paths;
mod pipe;
mod prctl;
mod process;
mod read;
mod regs;
mod signal;
mod start;
mod users;
mod write;
carrick_wire::mistakes_of!(
    about,
    args,
    attributes,
    clock,
    descriptors,
    door,
    exec,
    family,
    files,
    folders,
    linux,
    load,
    machine,
    memory,
    open,
    paths,
    pipe,
    prctl,
    process,
    read,
    regs,
    signal,
    start,
    users,
    write
);
