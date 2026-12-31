use crate::facts::*;

pub const CALL: Works = Works {
    call: Call::PidfdSendSignal,
    without_memory: &[Came::Refused, Came::Part],
    why: "as `rt_sigqueueinfo`: a value needs a place to wait in. A standard signal comes without one too, and says nothing of who sent it",
};
