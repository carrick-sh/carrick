//! What can go wrong in `load.rs`, and who notices.
carrick_wire::mistakes! {
    /// Half of a program's 16 random bytes are always zero.
    HalfOfThemAreZero => ["carrick-ladder on_carrick::every_program_gets_random_bytes_of_its_own"
        says "in every program"];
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
    /// A program is loaded, and nobody says where its heap begins.
    ANewProgramHasNoHeap => ["carrick-ladder a_new_program_has_its_own_heap" says "a program's heap begins when the program is loaded"];
    /// Nothing can be behind a program that has the last page, so its heap begins at the lowest address and grows there.
    NoRoomForAHeapIsNoMatter => ["carrick-ladder a_program_at_the_top_has_no_heap"
        says "it has a heap somewhere else"];
    /// Whoever does a long piece of work gives way at last, but only when it's nearly done.
    AStretchIsTooLong => [
        "carrick-guest-linux exec::tests::a_kill_ends_a_long_exec" says "counting: it goes on and on",
        "carrick-guest-linux exec::tests::a_kill_ends_a_long_load" says "loading: it goes on and on"];
    /// However many strings there are, all of them are copied before anybody else gets a turn or a kill is heard.
    StringsAreOneStretch => [
        "carrick-guest-linux exec::tests::a_kill_ends_a_long_exec" says "copying: it goes on and on",
        "carrick-guest-linux exec::tests::a_kill_ends_a_long_load" says "loading: it goes on and on"];
    /// However many parts a program has, all of them are there before anybody else gets a turn or a kill is heard.
    AProgramIsOneStretch => ["carrick-guest-linux exec::tests::a_kill_ends_a_program_of_many_parts" says "mapping: it goes on and on"];
    /// Each page of a program is copied when it's loaded, whether or not anybody ever writes to it.
    TextIsCopied => ["carrick-guest-linux load::tests::a_long_program_costs_what_a_short_one_does" says "a launch"];
    /// A program may write behind the bytes that its file has for a part, and wants zeros there. It finds what is next in the file.
    TheRestOfAPageStays => ["carrick-guest-linux load::tests::a_part_shows_its_file" says "one zero is wanted"];
    /// `AT_HWCAP` says that the CPU can do nothing, and the CPU itself says what it can.
    TheCpuCanDoNothing => ["carrick-ladder the_first_stack_is_linuxs"
        says "what carrick says that the CPU can do"];
    /// An interpreter isn't told where it is, so it can't mend its own addresses.
    BaseIsForgotten => ["carrick-guest-linux chain::tests::an_interpreter_gets_its_base" says "one that goes anywhere: 0x0"];
    /// An interpreter starts so far behind its parts that this is outside the user half, and its caller hears that there's no memory.
    AnOddFileIsNoMemory => ["carrick-guest-linux chain::tests::a_mistake_on_the_way_leaves_the_old_program" says "/wants_one_far_off, which is"];
    /// A program's heap begins behind its interpreter, which is close below the stack. So it can hardly grow.
    TheHeapIsBehindTheInterpreter => ["carrick-guest-linux chain::tests::an_interpreter_gets_its_base" says ": its heap"];
}
