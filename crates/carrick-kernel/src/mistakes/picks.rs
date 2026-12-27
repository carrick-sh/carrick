//! What can go wrong in `model/picks.rs`, a sketch of the one place that picks who ends when memory runs out, and who notices.
carrick_wire::mistakes! {
    /// The picker waits for a killed program whose partner goes on in the same memory. That one stands in line, and has what the killed one
    /// needs.
    ThePickerWaitsForAnyEnd => [
        "carrick-kernel model::picks::many::whoever_is_first_in_line_ends" says "a thread sleeps for ever",
        "carrick-kernel model::picks::one::whoever_is_first_in_line_ends" says "a thread sleeps for ever"];
    /// A memory ends, and whoever stands in line for it stays there.
    AnEndLeavesThemInLine => [
        "carrick-kernel model::picks::many::whoever_changes_the_memory_ends" says "a thread sleeps for ever",
        "carrick-kernel model::picks::one::whoever_changes_the_memory_ends" says "a thread sleeps for ever"];
    /// Nobody marks a memory before all of its programs are killed. A child that has joined after the last kill never hears of one.
    TheMarkComesAfterTheKills => [
        "carrick-kernel model::picks::many::a_child_joins_a_memory_that_ends" says "a thread sleeps for ever",
        "carrick-kernel model::picks::one::a_child_joins_a_memory_that_ends" says "a thread sleeps for ever"];
    /// A memory is marked, and a child joins it all the same.
    AChildJoinsWhatEnds => [
        "carrick-kernel model::picks::many::a_child_joins_a_memory_that_ends" says "a thread sleeps for ever",
        "carrick-kernel model::picks::one::a_child_joins_a_memory_that_ends" says "a thread sleeps for ever"];
    /// The picker kills one of the programs that have the memory, and waits for all of them.
    OnlyOneOfThemIsKilled => [
        "carrick-kernel model::picks::many::a_child_joins_a_memory_that_ends" says "a thread sleeps for ever",
        "carrick-kernel model::picks::one::a_child_joins_a_memory_that_ends" says "a thread sleeps for ever"];
    /// Only the thread that closes a process says that its CPU gives something. Nobody waits for the stack of another one.
    OnlyTheLastOneSaysThatItGives => [
        "carrick-kernel model::picks::many::a_stack_after_the_close" says "no memory, and a stack was on its way back",
        "carrick-kernel model::picks::one::a_stack_after_the_close" says "no memory, and a stack was on its way back"];
    /// A CPU empties its list between the end of a thread and the end of its stack. Then nothing says that the stack is on its way.
    ADrainBeforeTheStack => [
        "carrick-kernel model::picks::many::a_stack_after_the_close" says "no memory, and a stack was on its way back",
        "carrick-kernel model::picks::one::a_stack_after_the_close" says "no memory, and a stack was on its way back"];
}
