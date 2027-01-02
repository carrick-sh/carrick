//! What can go wrong in this crate, and who notices. There is a list for each file that has a hook, with its name.
mod about;
mod args;
mod at_file;
mod attributes;
mod bell;
mod chain;
mod change;
mod clock;
mod counter;
mod descriptors;
mod devices;
mod door;
mod epoll;
mod eventfd;
mod exec;
mod family;
mod farewell;
mod fifo;
mod file_locks;
mod file_systems;
mod files;
mod folders;
mod futex;
mod launch;
mod links;
mod linux;
mod listed;
mod load;
mod machine;
mod memfd;
mod memory;
mod mounting;
mod moves;
mod names;
mod node;
mod open;
mod paths;
mod pidfd;
mod pipe;
mod prctl;
mod proc;
mod process;
mod read;
mod regs;
mod room;
mod rseq;
mod signal;
mod signalfd;
mod sleep;
mod sockets;
mod start;
mod streams;
mod timers;
mod told;
mod turns;
mod usage;
mod users;
mod write;
mod write_file;
carrick_wire::mistakes_of!(
    about,
    args,
    at_file,
    attributes,
    bell,
    chain,
    change,
    clock,
    counter,
    descriptors,
    devices,
    door,
    epoll,
    eventfd,
    exec,
    family,
    farewell,
    fifo,
    file_locks,
    file_systems,
    files,
    folders,
    futex,
    launch,
    links,
    linux,
    listed,
    load,
    machine,
    memfd,
    room,
    memory,
    mounting,
    moves,
    names,
    node,
    open,
    paths,
    pidfd,
    pipe,
    prctl,
    proc,
    process,
    read,
    regs,
    rseq,
    signal,
    signalfd,
    sleep,
    sockets,
    start,
    streams,
    timers,
    told,
    turns,
    usage,
    users,
    write,
    write_file
);
