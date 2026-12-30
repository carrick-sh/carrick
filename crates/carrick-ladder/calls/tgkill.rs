use crate::facts::*;

pub const CALL: Works = Works {
    call: Call::Tgkill,
    without_memory: &[Came::Refused, Came::Nothing],
    why: "a real-time signal needs a place to wait in. If there is none, the answer is EAGAIN, as if too many waited. Whoever ignores it needs no place",
};
