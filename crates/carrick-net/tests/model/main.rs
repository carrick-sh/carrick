//! The rules of the network that only a few orders break. Each scenario takes all orders of what it lets meet, or those with a few forced switches: its
//! line says which. The CPUs and the scheduler are those of the core's models: [`carrick_kernel::model`].
//!
//! | Meeting | Where |
//! |---|---|
//! | ports: two binds, a search, a listen, a close, and a connect that still looks (`NETWORK.md`, section 10) | `who_has_the_port.rs` |
//! | a connection: closes, ends, breaks, kills, and calls that sleep (`NETWORK.md`, sections 3, 4 and 6) | `way_sketch.rs`, and with the code itself `ways.rs` |
//! | clients, the queue and the door, accepts, and whoever watches from before (sections 6 and 10), with the code itself | `a_queue_and_a_door.rs` |
//! | a listener's end beside all of them, and the port after it | `a_listener_goes.rs` |
//! | datagrams: sends, reads and peeks beside a connect, a bind and a close (`DATAGRAMS.md`, section 1) | `inbox_sketch.rs`, and with the code itself `a_message_comes.rs` |
//! | readers that sleep, a full inbox, an error beside a message, and ends of each kind (the same section) | `somebody_reads.rs` |
//! | a socket that stops listening, and listens again or connects (section 6, 11) | `a_listener_begins_again.rs` |
//! | a receive, a send, an accept and a connect that go on after their calls, beside news, a cancel, the last handle and the end of their program (section 11, N7), with the code itself | `operations.rs` |
//! | files on their way through a pair of Unix sockets: sends, reads, ends that go, and rings (section 13) | `files_sketch.rs` |
//!
//! **It runs the library's own code:** `datagram.rs`, `ends.rs`, `face.rs`, `listener.rs`, `places.rs`, `ports.rs` and `way.rs` are compiled in here by their paths. A file called `_sketch` comes before its code, and has
//! only the protocol.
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
use face::{
    Already, BrokenBy, Change, CountsFrom, Direction, Face, Faces, Gone, MailSays, OneLife, Phase,
    Question, QueueSays, Reading, Shows, Unheard, Waits, Wish,
};
use instead::wrong;
use listener::{Accepted, Its, ItsClaim, Listening, Net, No, Stands, Who};
use places::{Mail, MailClaim, MailRoom, Spot, Talks};
use ports::{Claim, Lets, Network, NoPort, Room, Wants};
use way::{BeforeABreak, By, Connected, Moved, Why};

mod a_listener_begins_again;
mod a_listener_goes;
mod a_message_comes;
mod a_queue_and_a_door;
#[path = "../../src/datagram.rs"]
#[expect(dead_code, reason = "no scenario needs all of it")]
mod datagram;
#[path = "../../src/ends.rs"]
mod ends;
#[path = "../../src/face.rs"]
mod face;
mod files_sketch;
mod inbox_sketch;
#[path = "../../src/listener.rs"]
#[expect(dead_code, reason = "no scenario needs all of it")]
mod listener;
mod operations;
#[path = "../../src/places.rs"]
mod places;
#[path = "../../src/ports.rs"]
#[expect(dead_code, reason = "no scenario needs all of it")]
mod ports;
mod post;
mod server;
mod somebody_reads;
#[path = "../../src/way.rs"]
#[expect(dead_code, reason = "no scenario needs all of it")]
mod way;
mod way_sketch;
mod ways;
mod who_has_the_port;
// What that file takes from its crate.
use carrick_net::{End, Family, Host, Ours, Port, PortRange};
