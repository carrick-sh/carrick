//! What can go wrong in this crate, and who notices. There is a list for each file that has a hook, with its name.
mod args;
mod descriptors;
mod door;
mod family;
mod linux;
mod load;
mod process;
mod write;
carrick_wire::mistakes_of!(args, descriptors, door, family, linux, load, process, write);
