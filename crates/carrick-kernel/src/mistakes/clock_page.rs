//! What can go wrong in `clock_page.rs`, and who notices.
carrick_wire::mistakes! {
    /// The page isn't a step old, and nobody asks whether somebody has heard of a later moment.
    ThePageForgetsWhatItOwes => [
        "carrick-kernel model::clock_page::ships::a_sleep_ends_at_a_cpu_that_is_behind"
            says "the page is older than the end of a sleep",
        "carrick-ladder clock::a_sleep_is_over_in_the_page"
            says "the sleep is shorter by the page",
        "carrick-ladder clock::another_program_has_the_page_too"
            says "the sleep is shorter by the page",
        "carrick-ladder programs_read_the_time_from_their_memory"
            says "the time was wrong for [(\"clock_sleeps\", 1)"];
    /// The whole machine has one latest moment, and each container's page follows it.
    OneMomentForAll => [
        "carrick-ladder clock::a_moment_in_one_container_is_none_in_another"
            says "another container's moment"];
    /// The CPU's counter is behind the one by which a sleep has ended, and the page gets what this one says.
    TheDoorWritesItsOwnCounter => [
        "carrick-kernel model::clock_page::ships::a_sleep_ends_at_a_cpu_that_is_behind"
            says "the page is older than the end of a sleep",
        "carrick-ladder clock::a_sleep_is_over_in_the_page"
            says "the sleep is shorter by the page"];
    /// Somebody writes the page, with a time from before the sleep's end. The one who has slept goes on without waiting for its turn.
    WhoIsOwedDoesntWait => [
        "carrick-kernel model::clock_page::ships::a_sleep_ends_beside_a_door"
            says "the page is older than the end of a sleep"];
    /// Whoever finds the page fresh reads it before the times are there.
    DoneBeforeTheTimes => [
        "carrick-kernel model::clock_page::ships::a_sleep_ends_and_its_cpu_writes_first"
            says "the page is older than the end of a sleep"];
    DoneIsSaidRelaxed => [
        "carrick-kernel model::clock_page::ships::a_sleep_ends_and_its_cpu_writes_first"
            says "the page is older than the end of a sleep"];
    DoneIsReadRelaxed => [
        "carrick-kernel model::clock_page::ships::a_sleep_ends_and_its_cpu_writes_first"
            says "the page is older than the end of a sleep"];
    TwoWriteThePageAtOnce => [
        "carrick-kernel model::clock_page::ships::two_doors_beside_a_reader" says "the page goes back",
        "carrick-ladder clock::whoever_comes_by_a_writer_goes_on"
            says "two write the page at once"];
    /// A call answers by its CPU's counter alone.
    TheCallForgetsThePage => [
        "carrick-kernel model::clock_page::ships::a_call_beside_a_door"
            says "a call answers less than the page has shown",
        "carrick-ladder clock::a_call_is_never_behind_the_page"
            says "a call is behind the page"];
    /// The CPU takes the kernel's look at the page before the program's own.
    TheCallLooksTooEarly => [
        "carrick-kernel model::clock_page::ships::a_call_beside_a_door"
            says "a call answers less than the page has shown"];
    /// Another CPU sees the new times, and then the old tick.
    TheTimesComeBeforeBegun => [
        "carrick-kernel model::clock_page::ships::a_call_beside_a_door"
            says "a call answers less than the page has shown"];
    /// The host has set its clock, and the page isn't a step old.
    ANewSettingWaits => [
        "carrick-kernel model::clock_page::ships::the_wall_is_set_between_two_doors"
            says "the page shows the wall's time by an old setting",
        "carrick-ladder clock::a_new_setting_is_in_the_page_at_once"
            says "the page shows the wall's time by an old setting"];
    /// The counter has only just begun, so a page that nobody has written doesn't look old.
    ANewPageIsWritten => [
        "carrick-kernel clock_page::tests::the_first_program_finds_the_time"
            says "a program finds a page that nobody has written"];
    /// Whoever reads the new number's high half first may still find the old copy behind it, and then the low half is another number's.
    TheThirdHalfComesLast => [
        "carrick-kernel model::clock_page::ships::three_halves_beside_a_reader" says "halves of two numbers"];
    TheThirdHalfComesWhenItLikes => [
        "carrick-kernel model::clock_page::ships::three_halves_beside_a_reader" says "halves of two numbers"];
    /// The door sets no alarm. So a program that waits in a loop for a later time waits for ever.
    NoAlarmForAReader => [
        "carrick-ladder clock::time_goes_on_while_a_program_computes"
            says "alarms for a program that reads the time and computes"];
    /// Every program that computes comes out for a page that it doesn't have.
    EveryProgramComesOutForThePage => [
        "carrick-ladder clock::only_a_reader_comes_out_for_the_page"
            says "what a lone program pays that has no page",
        "carrick-ladder a_loop_waits_for_the_time_in_its_memory"
            says "what a program without the page pays"];
    /// The alarm writes the page itself, and sets the next one.
    AnIdleMachineWritesItsPage => [
        "carrick-ladder clock::an_idle_machine_writes_no_page" says "an idle machine writes the page"];
    /// The copy of a process has the page in its memory, and its doors leave it as it is.
    ACopyHasNoPage => [
        "carrick-ladder clock::a_child_has_the_page_too" says "the sleep is shorter by the page"];
    /// They can't at first. But the mapping may have the right to write later, and any program can ask for that.
    ProgramsMayAskToWriteTheClock => [
        "carrick-ladder clock::no_program_can_ask_to_write_the_page"
            says "the page can be made writable"];
    ProgramsWriteTheClock => [
        "carrick-ladder clock::no_program_writes_the_page"
            says "the kernel writes the page for a program"];
}
