use crate::facts::*;

pub const CALL: Works = Works {
    call: Call::RtTgsigqueueinfo,
    without_memory: &[Came::Refused, Came::Part],
    why: "as `rt_sigqueueinfo`",
};
