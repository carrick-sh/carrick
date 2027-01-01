//! The rules of the network that only a few orders break. Each scenario takes all orders of what it lets meet, or those with a few forced switches: its
//! line says which. The CPUs and the scheduler are those of the core's models: [`carrick_kernel::model`].
//!
//! | Meeting | Where |
//! |---|---|
//! | ports: two binds, a search, a listen, a close, and a connect that still looks (`NETWORK.md`, section 10) | `who_has_the_port.rs` |
//! | clients, the queue and the door, accepts, and whoever watches from before (sections 6 and 10, piece N4), before their code | `a_queue_and_a_door.rs`, and the sketch in `listeners.rs` |
//! | a listener's end beside all of them, and the port after it | `a_listener_goes.rs`, and the same sketch |
//! | a socket that stops listening and begins again | `a_listener_begins_again.rs`, and the same sketch |
//! | a connection: closes, ends, breaks, kills, and calls that sleep (`NETWORK.md`, sections 3, 4 and 6) | `way_sketch.rs`, and with the code itself `ways.rs` |
//!
//! **It runs the library's own code:** `ports.rs` and `way.rs` are compiled in here by their paths. `listeners.rs` and the files called `_sketch` come
//! before their code, and have only the protocol.
//!
//! `src/mistakes.rs` says what each scenario must notice.

mod instead {
    /// As in `carrick_wire`, but the mistakes are in the library's own list.
    macro_rules! wrong {
        ($name:ident) => {
            carrick_wire::planted()
                == carrick_wire::mistake_number(concat!("carrick_net::", stringify!($name)))
        };
    }
    pub(crate) use wrong;
}
use instead::wrong;

mod a_listener_begins_again;
mod a_listener_goes;
mod a_queue_and_a_door;
mod listeners;
#[path = "../../src/ports.rs"]
#[expect(dead_code, reason = "no scenario needs all of it")]
mod ports;
mod server;
#[path = "../../src/way.rs"]
#[expect(dead_code, reason = "no scenario needs all of it")]
mod way;
mod way_sketch;
mod ways;
mod who_has_the_port;
// What that file takes from its crate.
use carrick_net::{End, Family, Host, Ours, Port, PortRange};
