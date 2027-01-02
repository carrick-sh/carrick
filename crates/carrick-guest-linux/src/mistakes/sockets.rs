//! What can go wrong in `sockets.rs`, and who notices.
carrick_wire::mistakes! {
    /// `socket` hears of a type that there isn't, and speaks of the family. On Linux that is EINVAL.
    AnyTypeIsOne => ["carrick-ladder programs_from_the_manuals" says "no_sockets: not as on Linux"];
    /// A container without the feature `internet` gets a socket of IPv4 all the same.
    TheInternetStaysReachable => ["carrick-guest-linux calls::the_internet_goes_with_its_feature" says "with the internet, and without it"];
    /// A socket is made with `SOCK_NONBLOCK`, and its calls wait.
    ASocketForgetsItsFlag => ["carrick-guest-linux calls::a_socket_keeps_its_flag" says "the flags of two sockets"];
    /// `getpeername` says of a descriptor that is only a place in the tree that it's no socket. Linux says that it isn't open.
    APlaceIsNoSocketEither => ["carrick-ladder programs_from_the_manuals" says "no_sockets: not as on Linux"];
    /// A server that never waits accepts a client, and the new socket doesn't wait either. Its program never asked for that.
    AnAcceptedOneHasTheListenersFlags => ["carrick-ladder cases_that_run_already_t_z" says "tcp_echo: not as on Linux"];
    /// A program asks for an option that Linux has and nobody here has written, and nobody hears that it's missing.
    AnUnwrittenOptionIsNoGap => ["carrick-guest-linux calls::an_option_that_nobody_has_written_is_counted" says "gaps in carrick"];
    /// A program's two numbers have no place, and it hears instead what is wrong with the rest.
    NobodyHearsThatAPairHasNoPlace => ["carrick-ladder cases_that_run_already_t_z" says "unix_pair_told: not as on Linux"];
    /// A message takes more files than any on Linux.
    AMessageTakesAnyCountOfFiles => ["carrick-ladder cases_that_run_already_t_z" says "unix_rights: not as on Linux"];
}
