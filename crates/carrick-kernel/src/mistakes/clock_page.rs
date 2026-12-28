//! What can go wrong in `clock_page.rs`, and who notices.
carrick_wire::mistakes! {
    /// The page isn't a step old, and nobody asks whether somebody has heard of a later moment.
    ThePageForgetsWhatItOwes => [
        "carrick-kernel model::clock_page::one::a_sleep_ends_at_a_cpu_that_is_behind"
            says "the page is older than the end of a sleep"];
    /// The CPU's counter is behind the one by which a sleep has ended, and the page gets what this one says.
    TheDoorWritesItsOwnCounter => [
        "carrick-kernel model::clock_page::one::a_sleep_ends_at_a_cpu_that_is_behind"
            says "the page is older than the end of a sleep"];
    /// Somebody writes the page, with a time from before the sleep's end. The one who has slept goes on without waiting for its turn.
    WhoIsOwedDoesntWait => [
        "carrick-kernel model::clock_page::one::a_sleep_ends_beside_a_door"
            says "the page is older than the end of a sleep"];
    /// Whoever finds the page fresh reads it before the times are there.
    DoneBeforeTheTimes => [
        "carrick-kernel model::clock_page::one::a_sleep_ends_and_its_cpu_writes_first"
            says "the page is older than the end of a sleep"];
    DoneIsSaidRelaxed => [
        "carrick-kernel model::clock_page::one::a_sleep_ends_and_its_cpu_writes_first"
            says "the page is older than the end of a sleep"];
    DoneIsReadRelaxed => [
        "carrick-kernel model::clock_page::one::a_sleep_ends_and_its_cpu_writes_first"
            says "the page is older than the end of a sleep"];
    TwoWriteThePageAtOnce => [
        "carrick-kernel model::clock_page::one::two_doors_beside_a_reader" says "the page goes back"];
    /// A call answers by its CPU's counter alone.
    TheCallForgetsThePage => [
        "carrick-kernel model::clock_page::one::a_call_beside_a_door"
            says "a call answers less than the page has shown"];
    /// The CPU takes the kernel's look at the page before the program's own.
    TheCallLooksTooEarly => [
        "carrick-kernel model::clock_page::one::a_call_beside_a_door"
            says "a call answers less than the page has shown"];
    /// Another CPU sees the new times, and then the old tick.
    TheTimesComeBeforeBegun => [
        "carrick-kernel model::clock_page::one::a_call_beside_a_door"
            says "a call answers less than the page has shown"];
    /// The host has set its clock, and the page isn't a step old.
    ANewSettingWaits => [
        "carrick-kernel model::clock_page::one::the_wall_is_set_between_two_doors"
            says "the page shows the wall's time by an old setting"];
    /// The counter has only just begun, so a page that nobody has written doesn't look old.
    ANewPageIsWritten => [
        "carrick-kernel clock_page::tests::the_first_program_finds_the_time"
            says "a program finds a page that nobody has written"];
}
