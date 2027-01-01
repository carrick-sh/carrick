//! What can go wrong in `devices.rs`, and who notices.
carrick_wire::mistakes! {
    /// A long `getrandom` gives the same bytes again and again.
    EveryPieceIsTheSame => [
        "carrick-ladder on_carrick::a_buffer_full_of_random_bytes" says "the same 16 bytes twice",
        "carrick-ladder programs_from_the_manuals" says "getrandom: not as on Linux"];
    /// `getrandom` runs into a hole and says EFAULT, although the program has got the bytes before it.
    AHoleLosesTheCount => [
        "carrick-ladder random_bytes_stop_at_a_hole" says "carrick's answers to",
        "carrick-ladder programs_from_the_manuals" says "getrandom: not as on Linux"];
    /// A long `getrandom` keeps its CPU to the end. So others wait, and it hears of a kill only then.
    RandomNeverBreathes => ["carrick-ladder a_kill_ends_a_long_getrandom" says "it went on to the end"];
    /// A program that isn't root's can't use `/dev/null`.
    OnlyRootHasDevices => ["carrick-guest-linux devices::tests::each_is_in_dev" says "what /dev/null is"];
    /// `/dev/full` takes all that is written, and a program that tests what it does without room learns nothing.
    ThereIsAlwaysRoom => ["carrick-guest-linux devices::tests::each_answers_as_on_linux" says "/dev/full: it takes"];
    /// A write to `/dev/urandom` from nowhere succeeds.
    RandomTakesFromNowhere => ["carrick-guest-linux devices::tests::each_answers_as_on_linux"
        says "/dev/random: a write from nowhere"];
    /// `/dev/random` says that it is no terminal, and on Linux it knows no such question.
    EveryDeviceIsNoTerminal => ["carrick-guest-linux devices::tests::each_answers_as_on_linux"
        says "/dev/random: it's a terminal"];
    /// Only its numbers say what a device is, and a block device with those of the null device opens as that one.
    ABlockDeviceIsTheNullDevice => ["carrick-guest-linux devices::tests::what_doesnt_open" says "a block device"];
    /// `poll` says that there is room in `/dev/random`.
    RandomIsPolledAsAnyFile => ["carrick-guest-linux devices::tests::each_answers_as_on_linux"
        says "/dev/random: what poll finds"];
}
