use crate::facts::*;

pub const CALL: Works = Works {
    call: Call::Sendmsg,
    without_memory: &[Came::Refused, Came::Part, Came::Nothing],
    why: "as sendto. A long list of pieces and the files that go with a message take memory too, before any byte goes",
};
