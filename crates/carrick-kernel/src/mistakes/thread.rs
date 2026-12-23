//! What can go wrong in `thread.rs`, and who notices.
carrick_wire::mistakes! {
    /// What a thread's role has dropped is still there when its process's role ends.
    ThreadsErrandsWait => ["carrick-ladder a_process_ends_in_order" says "left: 1324"];
    /// The CPU that a process has left still has its space.
    CpuKeepsADeadSpace => ["carrick-ladder a_process_ends_in_order" says "left: 12394"];
    /// A new program can read what the last one on its CPU has computed.
    NewProgramSeesOldVectors => ["carrick-ladder a_program_keeps_its_registers"
        says "left: End { how: Exited, code: 3 }"];
    /// Nobody hears of a program's fault, and it's back at the same instruction for ever.
    FaultEndsNobody => ["carrick-ladder a_fault_ends_only_its_program"
        says "a program computes that should have ended"] only_waits 1;
    /// A thread waits for a time, and a program has taken its CPU. The alarm rings, and nobody looks why.
    ProgramHidesTheClock => [
        "carrick-ladder a_deadline_passes_while_a_program_runs"
            says "whoever is to end it still sleeps",
        "carrick-ladder a_call_sets_a_time"
            says "nobody has heard it: 1"] only_waits 1;
    /// A call has let an object go, and the program runs on before the object has heard it.
    CallsErrandsWait => ["carrick-ladder a_call_sets_a_time" says "nobody has heard it: 0"];
    /// A thread looks whether it has been killed, and only then does what its call has left to do.
    LooksBeforeItDrains => ["carrick-ladder a_call_ends_its_own_program"
        says "a killed program goes on"];
    /// A thread sees to an alert, and is killed meanwhile. Then it goes back to its program.
    EntersWithoutLookingAgain => ["carrick-ladder an_alert_reaches_a_program"
        says "a killed program goes on"];
    /// A program's file is never given back. The machine is a small one, so there is soon no memory left.
    APayloadIsKept => ["carrick-ladder nothing_is_left_after_two_thousand_programs" says "NoMemory"];
    /// A command comes in the middle of a call. The kernel sees it on the way out, and the program goes on.
    CallsTakeTheInterrupt => ["carrick-ladder a_command_comes_in_the_middle_of_a_call"
        says "a command waits for a program that has called"];
    /// An interrupt was only for the CPU itself, as for a flush. The program leaves the CPU all the same.
    GivesWayForNothing => ["carrick-ladder a_switch_for_three_passes" says "switches for 2 * 9,999 passes"];
    /// The control thread goes behind all the programs that are ready.
    CommandsWaitTheirTurn => ["carrick-ladder a_command_gets_a_cpu"
        says "the kernel sleeps, and wants no command"];
    /// The same, for a program that slept when it was killed.
    KilledSleeperWaitsItsTurn => ["carrick-ladder a_command_gets_a_cpu"
        says "a command waits for programs that compute"];
}
