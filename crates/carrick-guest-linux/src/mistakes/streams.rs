//! What can go wrong in `streams.rs`, and who notices.
carrick_wire::mistakes! {
    /// A program says with `SO_REUSEADDR` that it shares its address, and so does another one. The second one hears that it's taken.
    NobodySharesAnAddress => ["carrick-ladder cases_that_run_already_s_z" says "tcp_binds: not as on Linux"];
    /// A socket that has a port binds another one. It hears that this has worked, and keeps the first.
    ASecondBindIsTaken => ["carrick-ladder cases_that_run_already_s_z" says "tcp_refused: not as on Linux"];
    /// Nobody listened where a socket wanted to go. It keeps its port, and no other program gets that.
    ARefusedOneKeepsItsPort => ["carrick-ladder cases_that_run_already_s_z" says "tcp_refused: not as on Linux"];
    /// A server makes its queue longer. Whoever waits at the full one waits on.
    ALongerQueueIsForgotten => ["carrick-ladder cases_that_run_already_s_z" says "tcp_cut_short: not as on Linux"];
    /// A server listens, and has the option to share its address. Another program gets the same one.
    AListenerSharesItsAddress => ["carrick-ladder cases_that_run_already_s_z" says "tcp_binds: not as on Linux"];
    /// A server that shares its address accepts a client. The new socket doesn't know of that, and a next server hears that the port is taken.
    AnAcceptedOneForgetsTheOption => ["carrick-ladder cases_that_run_already_s_z" says "tcp_binds: not as on Linux"];
    /// An accept takes the port before there is memory for its socket. If there is none, nobody ever gives the port back.
    AnAcceptedOneHasItsPortFirst => ["carrick-ladder memory_may_run_out_anywhere_since_slice_5"
        says "tcp_binds at Accept4: a network has gone, and somebody has a port there"];
    /// A program binds a port and then says that it shares it. Nobody else gets in.
    TheOptionCountsOnlyBeforeTheBind => ["carrick-ladder cases_that_run_already_s_z" says "tcp_meets: not as on Linux"];
    /// A stream goes to 127.255.255.255, which is everybody, and somebody listens there.
    SomebodyListensForEverybody => ["carrick-ladder cases_that_run_already_s_z" says "tcp_meets: not as on Linux"];
    /// A server sleeps in `poll` until a client comes, and one comes. It sleeps on.
    ASleeperHearsOfNobodyWhoComes => ["carrick-guest-linux calls::a_process_sleeps_in_poll_until_a_client_comes" says "it waits, after"];
    /// A client sleeps in `poll` until it's connected, and somebody lets it in. It sleeps on.
    ASleeperHearsOfNoRoom => ["carrick-guest-linux calls::a_process_sleeps_in_poll_until_it_is_connected" says "it waits, after"];
}
