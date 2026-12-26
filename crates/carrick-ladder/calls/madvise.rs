use crate::facts::*;

pub const CALL: Works = Works {
    call: Call::Madvise,
    without_memory: &[Came::Refused],
    why: "madvise(2) says EAGAIN for it",
};
