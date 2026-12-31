//! What can go wrong in `pidfd.rs` and with its descriptors elsewhere, and who notices.
carrick_wire::mistakes! {
    /// A container has no `pidfds`, and `clone` and `waitid` still know them.
    PidfdsStayReachable => ["carrick-guest-linux calls::pidfds_go_with_their_feature" says "without pidfds"];
    /// Nothing is left of a process, and a `poll` says only that it has ended.
    NobodyHearsAHangUp => ["carrick-ladder pidfds::a_poll_for_nothing_hears_that_nothing_is_left" says "it hangs up"];
    /// A `poll` that asks for nothing sleeps for ever, though a hang-up needs no asking.
    OnlyAnEndEndsAPoll => ["carrick-ladder pidfds::a_poll_for_nothing_hears_that_nothing_is_left" says "it hangs up"];
    /// A `poll` asks only for `POLLRDNORM`, and sleeps on though the process has ended.
    ARarerWordForAnEndIsForgotten => ["carrick-ladder pidfds::a_poll_hears_of_an_end_by_either_word" says "asked for 0x40"];
    /// `PIDFD_NONBLOCK` was asked for, and `F_GETFL` doesn't have it.
    APidfdForgetsItsFlag => ["carrick-ladder pidfds::a_descriptor_that_never_waits" says "nobody has come to place 0"];
    /// A new program has a descriptor that nobody has told it of.
    APidfdStaysAtAnExec => ["carrick-ladder cases_that_run_already_n_z" says "pidfd_open: not as on Linux"];
    /// `clone` can't write where the descriptor goes, and makes the child all the same.
    ABadPlaceForAPidfdWillDo => ["carrick-ladder cases_that_run_already_a_m" says "clone-pidfd: not as on Linux"];
    /// There is no number for the descriptor, so there is no child. But its own number is never free again.
    NoRoomForAPidfdKeepsTheNumber => ["carrick-ladder cases_that_run_already_a_m" says "clone-pidfd: "];
    /// What is told with a signal names another signal.
    ItMayNameAnotherSignal => ["carrick-ladder cases_that_run_already_n_z" says "pidfd_open-signals: not as on Linux"];
    /// A `waitid` for a child that lives sleeps, though its descriptor says that it never waits.
    AWaitMindsNoPidfdsFlag => ["carrick-ladder pidfds::a_descriptor_that_never_waits" says "nobody has come to place 0"];
}
