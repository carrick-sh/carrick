use crate::facts::*;

pub const CALL: Works = Works {
    call: Call::Fallocate,
    without_memory: &[Came::Refused, Came::Part],
    why: "fallocate(2) has ENOSPC if there is no room. If memory runs out on the way, carrick says that too, and the room that it has by then stays (docs/linux.md)",
};
