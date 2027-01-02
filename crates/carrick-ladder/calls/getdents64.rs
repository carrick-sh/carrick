use crate::facts::*;

pub const CALL: Works = Works {
    call: Call::Getdents64,
    without_memory: &[Came::Refused],
    why: "`..` in a container's root: whoever asks for the folder above keeps it meanwhile, and that takes a record. getdents64(2) has no ENOMEM, and nothing of the list has gone then",
};
