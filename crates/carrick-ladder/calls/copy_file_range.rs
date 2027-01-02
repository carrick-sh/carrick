use crate::facts::*;

pub const CALL: Works = Works {
    call: Call::CopyFileRange,
    without_memory: &[Came::Refused, Came::Part],
    why: "ENOMEM is in copy_file_range(2). It wants pages for the bytes. If some have gone already, the answer is how many",
};
