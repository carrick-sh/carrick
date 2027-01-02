use crate::facts::*;

pub const CALL: Works = Works {
    call: Call::Sendto,
    without_memory: &[Came::Refused, Came::Part],
    why: "ENOMEM is in send(2). The pages that the bytes go into come after the program's own mistakes. If some are on their way already, the answer is how many",
};
