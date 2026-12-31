use crate::facts::*;

pub const CALL: Works = Works {
    call: Call::Setitimer,
    without_memory: &[Came::Refused],
    why: "a process gets memory for its timers by CPU time with the first of them that it sets, and few ever do. `ITIMER_REAL` wants none",
};
