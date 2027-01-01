//! The network inside the machine (`docs/design/NETWORK.md`): programs that talk to each other over loopback, and the host is never asked. What every
//! kind of program shares.
//!
//! What a call is called, which number an error has, and who may share an address are each kind's own. This says what has happened.
//!
//! So far it has addresses, and the table of one network's ports. Listeners, connections and their bytes come next.
#![no_std]
#![forbid(unsafe_code)]

mod address;
#[cfg(carrick_planted)]
pub mod mistakes;
mod ports;

use carrick_wire::wrong;

pub use address::*;
pub use ports::*;
