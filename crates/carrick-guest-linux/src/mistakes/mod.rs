//! What can go wrong in this crate, and who notices. There is a list for each file that has a hook, with its name.
mod args;
mod descriptors;
mod door;
mod linux;
mod load;
mod signal;
mod start;
mod write;
carrick_wire::mistakes_of!(args, descriptors, door, linux, load, signal, start, write);
