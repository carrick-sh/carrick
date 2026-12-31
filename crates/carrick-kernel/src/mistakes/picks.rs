//! What can go wrong in `model/picks.rs`, a sketch of the one place that picks who ends when memory runs out, and who notices.
carrick_wire::mistakes! {
    /// The picker waits for a killed program whose partner goes on in the same memory. That one stands in line, and has what the killed one
    /// needs.
    ThePickerWaitsForAnyEnd => [
        "carrick-kernel model::picks::many::whoever_is_first_in_line_ends" says "a thread sleeps for ever",
        "carrick-kernel model::picks::ships::whoever_is_first_in_line_ends" says "a thread sleeps for ever"];
    /// A memory ends, and whoever stands in line for it stays there.
    AnEndLeavesThemInLine => [
        "carrick-kernel model::picks::many::whoever_changes_the_memory_ends" says "a thread sleeps for ever",
        "carrick-kernel model::picks::ships::whoever_changes_the_memory_ends" says "a thread sleeps for ever"];
    /// Nobody marks a memory before all of its programs are killed. A child that has joined after the last kill never hears of one.
    TheMarkComesAfterTheKills => [
        "carrick-kernel model::picks::many::a_child_joins_a_memory_that_ends" says "a thread sleeps for ever",
        "carrick-kernel model::picks::ships::a_child_joins_a_memory_that_ends" says "a thread sleeps for ever"];
    /// A memory is marked, and a child joins it all the same.
    AChildJoinsWhatEnds => [
        "carrick-kernel model::picks::many::a_child_joins_a_memory_that_ends" says "a thread sleeps for ever",
        "carrick-kernel model::picks::ships::a_child_joins_a_memory_that_ends" says "a thread sleeps for ever"];
    /// The picker kills one of the programs that have the memory, and waits for all of them.
    OnlyOneOfThemIsKilled => [
        "carrick-kernel model::picks::many::a_child_joins_a_memory_that_ends" says "a thread sleeps for ever",
        "carrick-kernel model::picks::ships::a_child_joins_a_memory_that_ends" says "a thread sleeps for ever"];
    /// A memory closes, and nobody says that its frames are on their way. The first in line stood there before, and the picker takes the next one.
    ACloseForgetsWhatComes => [
        "carrick-kernel model::picks::many::whoever_is_first_in_line_ends" says "somebody else ends too",
        "carrick-kernel model::picks::ships::whoever_is_first_in_line_ends" says "somebody else ends too"];
    /// A killed thread leaves the line without a page for its last word, and its partner sleeps on that.
    ALastWordIsLost => [
        "carrick-kernel model::picks::many::whoever_changes_the_memory_ends" says "its last word is lost, and its partner goes on",
        "carrick-kernel model::picks::ships::whoever_changes_the_memory_ends" says "its last word is lost, and its partner goes on"];
    /// A killed thread stays in line for a page that nobody needs any more.
    WhoeverNeedsNoPageStays => [
        "carrick-kernel model::picks::many::whoever_needs_no_page_leaves" says "somebody ends for a page that nobody needs",
        "carrick-kernel model::picks::ships::whoever_needs_no_page_leaves" says "somebody ends for a page that nobody needs"];
    /// The line is first come, first served also for those who only want to leave it.
    OnlyTheFirstMayLeave => [
        "carrick-kernel model::picks::many::whoever_is_first_in_line_ends" says "a thread sleeps for ever",
        "carrick-kernel model::picks::ships::whoever_is_first_in_line_ends" says "a thread sleeps for ever"];
    /// The picker picks although a memory is ending that it hasn't chosen.
    ThePickerKnowsOnlyItsOwn => [
        "carrick-kernel model::picks::many::another_memory_ends_meanwhile" says "it picks although a memory is ending",
        "carrick-kernel model::picks::ships::another_memory_ends_meanwhile" says "it picks although a memory is ending"];
    /// The kernel itself wants a frame when no program is left, and nobody tells it that there won't be any.
    TheKernelWaitsForNobody => [
        "carrick-kernel model::picks::many::nobody_is_left_to_pick" says "a thread sleeps for ever",
        "carrick-kernel model::picks::ships::nobody_is_left_to_pick" says "a thread sleeps for ever"];
    /// Somebody kills a thread that stands in line, and doesn't tell the line.
    AKillForgetsTheLine => [
        "carrick-kernel model::picks::many::whoever_is_killed_in_line_leaves" says "the line hears nothing of the kill",
        "carrick-kernel model::picks::ships::whoever_is_killed_in_line_leaves" says "the line hears nothing of the kill",
        "carrick-kernel model::picks::many::whoever_is_killed_behind_another_leaves" says "the line hears nothing of the kill",
        "carrick-kernel model::picks::ships::whoever_is_killed_behind_another_leaves" says "the line hears nothing of the kill"];
    /// Only the thread that closes a process says that its CPU gives something. Nobody waits for the stack of another one.
    OnlyTheLastOneSaysThatItGives => [
        "carrick-kernel model::picks::many::a_stack_after_the_close" says "no memory, and a stack was on its way back",
        "carrick-kernel model::picks::ships::a_stack_after_the_close" says "no memory, and a stack was on its way back"];
    /// A CPU empties its list between the end of a thread and the end of its stack. Then nothing says that the stack is on its way.
    ADrainBeforeTheStack => [
        "carrick-kernel model::picks::many::a_stack_after_the_close" says "no memory, and a stack was on its way back",
        "carrick-kernel model::picks::ships::a_stack_after_the_close" says "no memory, and a stack was on its way back"];
    /// The last kill of all programs of a memory marks that. Whoever ends it that way tells nobody, so a thread that was killed before stays
    /// behind another in line for its last word, and the picker waits for its memory.
    TheLastKillMarksToo => [
        "carrick-kernel model::picks::many::a_memory_whose_programs_were_all_killed" says "a thread sleeps for ever",
        "carrick-kernel model::picks::ships::a_memory_whose_programs_were_all_killed" says "a thread sleeps for ever"];
    /// All programs of a memory were killed, and the picker takes the largest one all the same.
    ThePickerPassesOverWhoGoesAnyway => [
        "carrick-kernel model::picks::many::a_memory_whose_programs_were_all_killed" says "B ends, and another memory goes anyway",
        "carrick-kernel model::picks::ships::a_memory_whose_programs_were_all_killed" says "B ends, and another memory goes anyway"];
}
