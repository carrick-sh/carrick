//! What can go wrong in `load.rs`, and who notices.
carrick_wire::mistakes! {
    /// A program starts though it has more zeros than the machine has memory.
    StartsWhatNeverFits => ["carrick-ladder a_program_too_big_for_memory_is_not_started"
        says "more than there is"];
    /// The same goes for a part that nobody can write to, though it never needs memory of its own.
    RefusesWhatIsOnlyRead => ["carrick-ladder a_program_too_big_for_memory_is_not_started"
        says "that can only be read"];
    /// A program's parts leave no room for a stack, and the kernel counts on some.
    AStackAlwaysFits => ["carrick-ladder a_program_too_big_for_memory_is_not_started"
        says "there is always room for a stack"];
    /// A program can run its own data, although its file doesn't say so.
    EveryPartRuns => ["carrick-ladder a_stack_ends_at_a_hole" says "run?"];
    /// A part without any rights stays as it was while it was filled, so the program can read and write it.
    NoRightsIsForgotten => ["carrick-ladder a_stack_ends_at_a_hole" says "be read?"];
    /// A program can run what is on its stack, whether or not its file asks for that.
    StackAlwaysRuns => ["carrick-ladder a_stack_ends_at_a_hole" says "run?"];
    /// A program can't run what is on its stack, although its file asks for that.
    StackNeverRuns => ["carrick-ladder a_stack_ends_at_a_hole" says "run?"];
    /// A program gets 128 KiB for its stack, as it did when all of that had to be there from the start.
    StackHas128KiB => ["carrick-ladder a_stack_ends_at_a_hole" says "how far below its end a stack goes"];
    /// A machine with less memory than a stack can have starts no program.
    AStackIsPromisedWhole => ["carrick-ladder nothing_is_left_after_two_thousand_programs"
        says "NotStarted(NoMemory)"];
    /// A place is large enough for the stack, but one of the program's own parts lies close below it.
    NoHoleBelow => ["carrick-ladder a_stack_ends_at_a_hole"
        says "there is a place for its stack: BadProgram"];
    /// A stack that grows too long goes on in the first thing that the program has mapped.
    NoGuardBelow => ["carrick-ladder a_stack_ends_at_a_hole" says "how close a new mapping comes to the stack"];
    /// Nothing can be behind a program that has the last page, so its heap begins at the lowest address and grows there.
    NoRoomForAHeapIsNoMatter => ["carrick-ladder a_program_at_the_top_has_no_heap"
        says "it has a heap somewhere else"];
    /// `AT_HWCAP` says that the CPU can do nothing, and CPUID says what it can.
    TheCpuCanDoNothing => ["carrick-ladder the_first_stack_is_linuxs"
        says "what carrick says that the CPU can do"] only_on "x86_64";
}
