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
}
