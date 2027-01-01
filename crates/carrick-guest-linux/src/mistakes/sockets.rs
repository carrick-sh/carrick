//! What can go wrong in `sockets.rs`, and who notices.
carrick_wire::mistakes! {
    /// `socket` hears of a type that there isn't, and speaks of the family. On Linux that is EINVAL.
    AnyTypeIsOne => ["carrick-ladder programs_from_the_manuals" says "no_sockets: not as on Linux"];
    /// A container without the feature `internet` gets a socket of IPv4 all the same.
    TheInternetStaysReachable => ["carrick-guest-linux calls::the_internet_goes_with_its_feature" says "with the internet, and without it"];
    /// A socket is made with `SOCK_NONBLOCK`, and its calls wait.
    ASocketForgetsItsFlag => ["carrick-ladder cases_that_run_already_s_z" says "tcp_arguments: it hasn't ended"];
    /// `getpeername` says of a descriptor that is only a place in the tree that it's no socket. Linux says that it isn't open.
    APlaceIsNoSocketEither => ["carrick-ladder programs_from_the_manuals" says "no_sockets: not as on Linux"];
}
