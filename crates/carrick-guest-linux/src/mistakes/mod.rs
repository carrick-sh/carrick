//! What can go wrong in this crate, and who notices. There is a list for each file that has a hook, with its name.
mod door;
mod linux;
mod load;
mod write;
carrick_wire::mistakes_of!(door, linux, load, write);
