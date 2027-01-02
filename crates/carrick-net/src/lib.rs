//! The network inside the machine (`docs/design/NETWORK.md`): programs that talk to each other over loopback, and the host is never asked. What every
//! kind of program shares.
//!
//! What a call is called, which number an error has, and who may share an address are each kind's own. This says what has happened.
//!
//! So far it has addresses, the table of one network's ports, connections with their bytes, listeners, and datagrams.
#![no_std]
#![forbid(unsafe_code)]

mod address;
mod datagram;
mod ends;
mod face;
mod listener;
#[cfg(carrick_planted)]
pub mod mistakes;
mod places;
mod ports;
mod way;

use carrick_wire::wrong;

pub use address::*;
pub use datagram::*;
pub use ends::*;
pub use face::*;
pub use listener::*;
pub use places::*;
pub use ports::*;
pub use way::*;
