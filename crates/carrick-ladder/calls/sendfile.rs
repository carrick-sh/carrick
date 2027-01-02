use crate::facts::*;

pub const CALL: Works = Works {
    call: Call::Sendfile,
    without_memory: &[Came::Refused, Came::Part],
    why: "ENOMEM is in sendfile(2). It wants pages for the bytes. If some have gone already, the answer is how many",
};
