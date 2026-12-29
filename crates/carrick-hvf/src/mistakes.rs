//! What can go wrong in this crate, and who notices.
carrick_wire::mistakes! {
    /// The hypervisor refuses to say when a CPU's counter begins. So there is no CPU, and whoever wanted one hears why.
    TheMacRefusesTheBeginning => ["carrick-hvf adapter::a_counter_begins_with_its_machine"
        says "the hypervisor can't say when a CPU's counter begins"] only_on "aarch64";
    /// It refuses, and the CPU is made all the same, with the host's counter.
    ARefusingMacIsFine => ["carrick-hvf adapter::a_counter_begins_with_its_machine"
        says "the guest's counter says"] only_on "aarch64";
    /// The counters of all other CPUs begin with the host's.
    OnlyTheFirstMacCpuBegins => ["carrick-hvf adapter::two_cpus_never_see_time_go_back"
        says "time went back"] only_on "aarch64";
    /// A cancelled run was for a look, so nobody can have kicked the CPU.
    ALookTakesTheKick => ["carrick-hvf adapter::look::a_look_takes_no_kick"
        says "a look took a kick"] only_on "aarch64";
    /// Only a cancelled run has a look at who asks. An exit that comes just as the CPU rings may be used up by the ring.
    OnlyACancelledRunAnswers => ["carrick-hvf adapter::look::a_question_waits_for_no_exit"
        says "the CPU went back in first"] only_on "aarch64";
    /// The stack pointer is the one for level 0, whichever the CPU uses.
    ALookTakesTheProgramsStack => ["carrick-hvf adapter::look::a_look_says_where_each_cpu_is"
        says "register 31"] only_on "aarch64";
    /// It's always the one of level 1. But our kernel's threads use the other one, and only a trap uses this.
    ALookTakesTheTrapsStack => ["carrick-hvf adapter::look::a_look_takes_the_stack_that_is_used"
        says "the stack that it uses"] only_on "aarch64";
}
