//! What can go wrong in `signalfd.rs` and `news.rs`, and who notices.
carrick_wire::mistakes! {
    /// A signal begins to wait, and nobody says so where somebody sleeps at a signalfd.
    ASignalComesUnshown => [
        "carrick-ladder signalfds::whoever_sleeps_at_a_signalfd_goes_on" says "a read",
        "carrick-ladder signalfds::a_handler_ends_a_read_of_a_signalfd" says "with SA_RESTART",
        "carrick-guest-linux signalfds::many::a_signal_beside_a_reader" says "a thread sleeps for ever",
        "carrick-guest-linux signalfds::ships::a_signal_beside_a_reader" says "a thread sleeps for ever"];
    /// A signalfd gets another set, and whoever sleeps there doesn't look again.
    ANewSetTellsNobody => [
        "carrick-guest-linux signalfds::many::another_set_beside_a_reader" says "a thread sleeps for ever",
        "carrick-guest-linux signalfds::ships::another_set_beside_a_reader" says "a thread sleeps for ever"];
    /// A read looks at the set, and takes a signal in a later hold. In between a thread sets another set and then sends a signal that isn't in it, and the
    /// read takes that.
    TheSetIsReadBeforeTheHold => [
        "carrick-guest-linux signalfds::many::a_signal_behind_another_set" says "what has come into the new set",
        "carrick-guest-linux signalfds::ships::a_signal_behind_another_set" says "what has come into the new set"];
    /// It looks for signals, and then reads how much has come. One in between is counted, and nobody has seen it. The same with a new set.
    TheCountIsReadBehindTheLook => [
        "carrick-guest-linux signalfds::many::another_set_beside_a_reader" says "a thread sleeps for ever",
        "carrick-guest-linux signalfds::ships::another_set_beside_a_reader" says "a thread sleeps for ever",
        "carrick-guest-linux signalfds::many::a_signal_beside_a_reader" says "a thread sleeps for ever",
        "carrick-guest-linux signalfds::ships::a_signal_beside_a_reader" says "a thread sleeps for ever"];
    /// A signal is read, and still waits. The next read has it again.
    ASignalIsReadAndStays => [
        "carrick-guest-linux signalfds::many::somebody_else_takes_it" says "each is read once",
        "carrick-guest-linux signalfds::ships::somebody_else_takes_it" says "each is read once",
        "carrick-ladder cases_that_run_already_n_z" says "signalfd4-read: the kernel gives up: a signal waits, and nobody has sent it"];
    /// Two signals wait, and there is room for both. A read brings only the first one.
    AReadGetsOneSignal => ["carrick-ladder cases_that_run_already_n_z" says "signalfd4-read: not as on Linux"];
    /// A descriptor that is only a place in the tree gets EINVAL for another set, like a pipe. Linux says that it isn't open.
    APlaceIsNoSignalfd => ["carrick-ladder cases_that_run_already_n_z" says "signalfd_of: not as on Linux"];
}
