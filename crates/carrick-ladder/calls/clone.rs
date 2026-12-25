use crate::facts::*;

pub const CALL: Works = Works {
    call: Call::Clone,
    without_memory: &[Came::Refused],
    why: "ENOMEM is in clone(2) and fork(2)",
};
