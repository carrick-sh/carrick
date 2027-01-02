use crate::facts::*;

pub const CALL: Works = Works {
    call: Call::Preadv,
    without_memory: &[Came::Refused],
    why: "preadv(2) leaves it open what else can go wrong. A long list of pieces or a made-up file needs room before copying, so it has read nothing",
};
