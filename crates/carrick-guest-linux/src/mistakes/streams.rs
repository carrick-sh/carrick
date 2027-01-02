//! What can go wrong in `streams.rs`, and who notices.
carrick_wire::mistakes! {
    /// A program says with `SO_REUSEADDR` that it shares its address, and so does another one. The second one hears that it's taken.
    NobodySharesAnAddress => ["carrick-ladder cases_that_run_already_t_z" says "tcp_binds: not as on Linux"];
    /// A socket that has a port binds another one. It hears that this has worked, and keeps the first.
    ASecondBindIsTaken => ["carrick-ladder cases_that_run_already_t_z" says "tcp_refused: not as on Linux"];
    /// Nobody listened where a socket wanted to go. It keeps its port, and no other program gets that.
    ARefusedOneKeepsItsPort => ["carrick-ladder cases_that_run_already_t_z" says "tcp_refused: not as on Linux"];
    /// A server makes its queue longer. Whoever waits at the full one waits on.
    ALongerQueueIsForgotten => ["carrick-ladder cases_that_run_already_t_z" says "tcp_cut_short: not as on Linux"];
    /// A server listens, and has the option to share its address. Another program gets the same one.
    AListenerSharesItsAddress => ["carrick-ladder cases_that_run_already_t_z" says "tcp_binds: not as on Linux"];
    /// A server that shares its address accepts a client. The new socket doesn't know of that, and a next server hears that the port is taken.
    AnAcceptedOneForgetsTheOption => ["carrick-ladder cases_that_run_already_t_z" says "tcp_binds: not as on Linux"];
    /// An accept takes the port before there is memory for its socket. If there is none, nobody ever gives the port back.
    AnAcceptedOneHasItsPortFirst => ["carrick-ladder memory_may_run_out_anywhere_since_slice_5"
        says "tcp_binds at Accept4: a network has gone, and somebody has a port there"];
    /// A program binds a port and then says that it shares it. Nobody else gets in.
    TheOptionCountsOnlyBeforeTheBind => ["carrick-ladder cases_that_run_already_t_z" says "tcp_meets: not as on Linux"];
    /// A stream goes to 127.255.255.255, which is everybody, and somebody listens there.
    SomebodyListensForEverybody => ["carrick-ladder cases_that_run_already_t_z" says "tcp_meets: not as on Linux"];
    /// A server has let Linux choose its port, and stops. The port stays taken, and nobody listens there.
    AStoppedOneKeepsAnyPort => ["carrick-ladder cases_that_run_already_a_e" says "a_port_after_a_stop: not as on Linux"];
    /// A connection is over, and `getpeername` still names the other end.
    WhoeverHasGoneHasAName => ["carrick-ladder cases_that_run_already_t_z" says "tcp_told: not as on Linux"];
    /// A program has asked with `SO_ERROR` why its connect was refused. The next connect says it once more.
    AConnectTellsItAgain => ["carrick-ladder cases_that_run_already_t_z" says "tcp_told: not as on Linux"];
    /// A connect doesn't wait, and the other end breaks off before the program asks how it went. It hears that it's connected.
    ABrokenConnectHasWorked => ["carrick-ladder cases_that_run_already_t_z" says "tcp_before_it_hears: not as on Linux"];
    /// Two threads wait in `connect` for one socket, and it's refused. One of them hears that, and the other one that it's connected.
    ASecondSleeperIsIn => ["carrick-ladder cases_that_run_already_t_z" says "tcp_at_once: not as on Linux"];
    /// A program asks for the error of a socket, and `poll` still says that there is one.
    AnErrorShowsForEver => ["carrick-ladder cases_that_run_already_t_z" says "tcp_breaks: not as on Linux"];
    /// A program sets `SO_LINGER` with no seconds and closes. The other end hears a clean end, and not a break.
    ALingerOfNoTimeIsForgotten => ["carrick-ladder cases_that_run_already_t_z" says "tcp_breaks: not as on Linux"];
    /// `recv` with `MSG_ERRQUEUE` wants errors, and takes the bytes.
    BytesAreErrorsToo => ["carrick-ladder cases_that_run_already_t_z" says "tcp_messages: not as on Linux"];
    /// A thread reads as its connection breaks, and another one connects the socket anew. That breaks too, and the read from before tells it. So nobody
    /// hears of it who should.
    ACallHearsTheNextConnectsError => ["carrick-guest-linux calls::a_read_from_before_hears_no_later_error" says "that error is for others"];
    /// A thread sleeps in a connect, which another thread calls off, and connects anew. The first one asks only then which connect is its own. So it takes what
    /// comes of the next one, and who asks for that hears nothing.
    AConnectAsksTooLateWhoseItIs => ["carrick-guest-linux calls::a_connect_from_before_hears_nothing_of_the_next_one" says "its own connect was called off"];
    /// A thread reads, its connection breaks, and the socket has a new one before the thread runs again. It hears the end, as if the other side had said all.
    AnOldReadComesToAnEnd => ["carrick-guest-linux calls::a_read_from_before_ends_beside_the_next_connection" says "its own connection is over"];
    /// A program names a port and connects, and the connection breaks before it has asked how that went. Anybody gets the port by that.
    ABreakIsARefusal => ["carrick-ladder cases_that_run_already_t_z" says "tcp_after_a_break: not as on Linux"];
    /// `recv` with `MSG_PEEK` and `MSG_TRUNC` asks how much there is, and by that it's gone.
    ACountTakesThem => ["carrick-guest-linux calls::a_count_leaves_the_bytes" says "asked twice"];
    /// A program says with `SO_RCVTIMEO` how long a read may wait. Nothing comes, and it sleeps for ever.
    ALimitIsForgotten => ["carrick-guest-linux calls::a_call_with_a_limit_comes_back" says "it waits, after"];
    /// The limit of a write counts for a read.
    BothWaysHaveOneLimit => ["carrick-ladder cases_that_run_already_t_z" says "tcp_time_limits: not as on Linux"];
    /// A byte comes now and then, and each gives the call its whole time again.
    EachByteGivesTimeAgain => ["carrick-ladder cases_that_run_already_t_z" says "tcp_time_limits: not as on Linux"];
    /// A handler asks with `SA_RESTART` to go on, and the call begins once more with all of its time.
    ACallWithALimitIsMadeAgain => ["carrick-ladder cases_that_run_already_t_z" says "tcp_time_limits: not as on Linux"];
    /// A process stops and goes on, and a call with a limit sleeps on.
    AStopLeavesALimitAlone => ["carrick-ladder cases_that_run_already_t_z" says "tcp_time_limits: not as on Linux"];
    /// A connect takes too long, and its program hears that it should try again. But it goes on, and `poll` says how.
    AConnectTriesAgainLater => ["carrick-guest-linux calls::a_call_with_a_limit_comes_back" says "left: [3, 0, 0, 0, -11, 4, 0, 0, -11, 5, 0, -11, -11]"];
    /// `recv` with `MSG_WAITALL` comes back with the first bytes that are there.
    SomeOfItIsAll => ["carrick-guest-linux calls::a_read_that_wants_all_waits_for_the_rest" says "three are there, and five come later"];
    /// A program writes where nobody reads any more, and doesn't get SIGPIPE. A pipeline never ends.
    AStreamBreaksWithoutASignal => ["carrick-ladder cases_that_run_already_t_z" says "tcp_breaks: not as on Linux"];
    /// `recv` with `MSG_DONTWAIT` finds nothing, and sleeps.
    AFlagOfOneCallIsForgotten => ["carrick-guest-linux calls::a_call_that_mustnt_wait_says_so" says "it waits, after"];
    /// A program says `MSG_NOSIGNAL`, and ends by SIGPIPE all the same.
    NobodyCanRefuseTheSignal => ["carrick-guest-linux calls::whoever_wants_no_signal_goes_on" says "it has heard EPIPE, and goes on"];
    /// A server ends its sending, which means nothing for one that listens. It stops listening.
    AListenerStopsWhenItSendsNoMore => ["carrick-ladder cases_that_run_already_t_z" says "tcp_halves: not as on Linux"];
    /// A server sleeps in `poll` until a client comes, and a client until it's connected. Nobody tells them.
    ASleeperIsntToldWhatItAsksFor => [
        "carrick-guest-linux calls::a_process_sleeps_in_poll_until_a_client_comes" says "it waits, after",
        "carrick-guest-linux calls::a_process_sleeps_in_poll_until_it_is_connected" says "it waits, after"];
    /// A Unix socket has room, and says so with one sign. Linux has two.
    APairSaysOnlyOneSign => ["carrick-ladder cases_that_run_already_t_z" says "unix_pair_told: not as on Linux"];
    /// `recv` wants no bytes of a pair. There are none, and it goes on without waiting for one.
    ATakeOfNothingNeverWaits => ["carrick-ladder cases_that_run_already_t_z" says "unix_pair_told: not as on Linux"];
    /// `MSG_TRUNC` throws the bytes of a pair away, as on TCP. The program gets a count, and no bytes.
    APairThrowsBytesAway => ["carrick-ladder cases_that_run_already_t_z" says "unix_pair_told: not as on Linux"];
    /// The other end of a pair closes with something unread. A write hears of it, and the next read doesn't.
    AWriteToAPairTellsTheError => ["carrick-ladder cases_that_run_already_t_z" says "unix_pair_told: not as on Linux"];
    /// The second `shutdown` of a pair is ENOTCONN, as on TCP.
    APairEndsOnlyOnce => ["carrick-ladder cases_that_run_already_t_z" says "unix_pair_told: not as on Linux"];
    /// An end goes through its own pair. Once both are closed, each keeps the other one open.
    ARingIsLetIn => ["carrick-guest-linux calls::no_ring_of_ends_comes_about" says "an end through its own pair"];
    /// A message is refused because of its second end. The first one still says that it's on its way, and nobody can ever send it.
    ARefusedSendKeepsItsMarks => ["carrick-guest-linux calls::no_ring_of_ends_comes_about" says "an end through its own pair"];
    /// A message waits for room, or gives up, and its ends say meanwhile that they are on their way.
    NoRoomKeepsItsMarks => ["carrick-guest-linux calls::no_ring_of_ends_comes_about" says "there is no room for a message"];
    /// The end of a pair goes with a message in it. An end in there says for ever that it's on its way.
    AnEndThatGoesForgetsTheMarks => ["carrick-guest-linux calls::no_ring_of_ends_comes_about" says "the reader's end goes with a message in it"];
    /// Files that come after the reader's end has gone stay in its list until the sender's goes too.
    AListForgetsThatItIsOver => ["carrick-guest-linux calls::files_for_an_end_that_has_gone_are_closed" says "the pipe has nobody who writes"];
    /// A read takes the bytes of two messages, and the files of the first one seem to belong to both.
    AReadGoesPastItsFiles => ["carrick-guest-linux calls::files_through_a_pair_leave_nothing_behind" says "three messages"];
    /// A read takes a message with files, and then there is no memory for their numbers. They are lost, and the program could have tried again.
    FilesComeBeforeTheirMemory => ["carrick-ladder memory_may_run_out_anywhere_since_slice_5"
        says "unix_rights at Recvmsg: not as on Linux"];
    /// A program says that gigabytes stand beside its message, and all of that is read.
    AnyLengthIsBesideAMessage => ["carrick-ladder cases_that_run_already_t_z" says "unix_beside: not as on Linux"];
    /// Many headers stand beside a message, and nobody else gets the CPU until the last one is read.
    NobodyBreathesBesideAMessage => ["carrick-ladder messages::many_headers_give_way" says "many headers give way"];
    /// A message has many ends of pairs in it, and each of these has files in a message of its own. All of them are closed in one go.
    EndsInAnEndGoAtOnce => ["carrick-ladder messages::ends_in_an_end_go_in_parts" says "all of them go at once"];
    /// A program sends files and never reads them. They are as many as there is memory for.
    AnyCountIsOnItsWay => ["carrick-guest-linux calls::a_container_has_only_so_many_files_on_their_way" says "left: [1, 1, 1, 1,"];
    /// Files have arrived, and count for ever. At some point nobody in the container can send any.
    FilesAreOnTheirWayForEver => ["carrick-guest-linux calls::a_container_has_only_so_many_files_on_their_way" says "left: [1, 1, 1, -109, -109, 1, -109,"];
    /// SIGIO comes to whoever has just ended the writing of its own end.
    AnOwnerHearsOfItsOwnEnd => ["carrick-ladder cases_that_run_already_t_z" says "unix_pair_owner: not as on Linux"];
    /// The first news brings SIGIO, and none after it does.
    AnOwnerHearsOnlyOnce => ["carrick-ladder cases_that_run_already_t_z" says "unix_pair_signs: not as on Linux"];
    /// A socket goes, and whatever tells its owner stays at its face. Each keeps the other one for ever.
    AnEndStaysWithItsOwner => [
        "carrick-guest-linux tells::many::two_kinds_of_news" says "what is out",
        "carrick-guest-linux tells::ships::two_kinds_of_news" says "what is out"];
    /// A program switches its signals off and on again. It hears of what had come before that.
    OldNewsIsNews => [
        "carrick-guest-linux tells::many::news_beside_an_off_and_on" says "it had seen that",
        "carrick-guest-linux tells::ships::news_beside_an_off_and_on" says "it had seen that"];
    /// Something comes just before an owner waits again. Nobody tells it.
    WhatComesMeanwhileIsSeen => [
        "carrick-guest-linux tells::many::two_kinds_of_news" says "how often it was told",
        "carrick-guest-linux tells::ships::two_kinds_of_news" says "how often it was told"];
    /// Somebody has switched their signals off, and the word that was on its way comes all the same. Nobody looks once more. If they have no handler any more,
    /// it ends them.
    ALateWordIsTaken => [
        "carrick-guest-linux tells::many::news_beside_an_off" says "what comes after the switch",
        "carrick-guest-linux tells::ships::news_beside_an_off" says "what comes after the switch"];
    /// The same, because the switch is back while somebody is still about to take the word. With one lock for the whole kernel nobody can be in between.
    NobodyWaitsForALateWord => ["carrick-guest-linux tells::many::news_beside_an_off" says "what comes after the switch"];
    /// Off and on again, and then the word comes that was on its way before.
    AnOldWordIsForTheNextTime => [
        "carrick-guest-linux tells::many::news_before_an_off_and_on" says "a word from before it was off",
        "carrick-guest-linux tells::ships::news_before_an_off_and_on" says "a word from before it was off"];
    /// A socket goes while a grant from its face is on its way. That finds an owner, and waits there again. Nobody takes it away any more.
    AGrantFindsAnOwnerThatHasGone => [
        "carrick-guest-linux tells::many::news_beside_the_end" says "what comes after the end",
        "carrick-guest-linux tells::ships::news_beside_the_end" says "what comes after the end"];
}
