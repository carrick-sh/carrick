use crate::facts::*;

pub const CALL: Works = Works {
    call: Call::Brk,
    without_memory: &[Came::Part],
    why: "brk(2): Linux always answers where the heap ends. Without memory that's where it ended before",
};
