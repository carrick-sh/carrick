//! The network inside the machine (`docs/design/NETWORK.md`): programs that talk to each other over loopback, and the host is never asked. What every
//! kind of program shares.
//!
//! What a call is called, which number an error has, and who may share an address are each kind's own. This says what has happened.
//!
//! So far it has addresses. The table of ports, listeners, connections and their bytes come next.
#![no_std]
#![forbid(unsafe_code)]

mod address;

pub use address::*;
