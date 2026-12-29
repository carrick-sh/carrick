use crate::facts::*;

pub const CALL: Works = Works {
    call: Call::RtSigqueueinfo,
    without_memory: &[Came::Refused, Came::Part],
    why: "a value needs a place to wait in. If there is none, the answer is EAGAIN, as if too many waited. A standard signal comes all the same, and says nothing of who sent it",
};
