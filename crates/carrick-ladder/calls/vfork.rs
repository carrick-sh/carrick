use crate::facts::*;

pub const CALL: Works = Works {
    call: Call::Vfork,
    without_memory: &[Came::Refused],
    why: "ENOMEM is in clone(2), and `vfork` is a `clone`",
};
