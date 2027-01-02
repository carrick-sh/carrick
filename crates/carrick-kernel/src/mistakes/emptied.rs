//! What can go wrong in `model/emptied.rs`, a sketch of who lets go of a space, and who notices.
carrick_wire::mistakes! {
    /// The contents go with the last count on the space, as the tables do.
    TheContentsStayWithTheSpace => [
        "carrick-kernel model::emptied::many::a_program_ends_and_a_cpu_still_has_its_space" says "its parent has heard of the end, and something of it is still there",
        "carrick-kernel model::emptied::ships::a_program_ends_and_a_cpu_still_has_its_space" says "its parent has heard of the end, and something of it is still there",
        "carrick-kernel model::emptied::many::an_execve_and_a_cpu_still_has_the_old_space" says "its maker goes on, and something of the old memory is still there",
        "carrick-kernel model::emptied::ships::an_execve_and_a_cpu_still_has_the_old_space" says "its maker goes on, and something of the old memory is still there"];
    /// Whoever takes the contents gives the tables back with them.
    TheTablesGoWithTheContents => [
        "carrick-kernel model::emptied::many::a_program_ends_and_a_cpu_still_has_its_space" says "a CPU walks a table that has gone",
        "carrick-kernel model::emptied::ships::a_program_ends_and_a_cpu_still_has_its_space" says "a CPU walks a table that has gone"];
    /// A CPU goes to another space, and still knows an entry of the one before.
    ACpuRemembersASpaceThatItHasLeft => [
        "carrick-kernel model::emptied::many::a_program_ends_and_a_cpu_still_has_its_space" says "a program finds a page that isn't its own",
        "carrick-kernel model::emptied::ships::a_program_ends_and_a_cpu_still_has_its_space" says "a program finds a page that isn't its own"];
    /// An end is told, and then the contents go.
    AParentHearsBeforeTheContentsGo => [
        "carrick-kernel model::emptied::many::a_program_ends_and_a_cpu_still_has_its_space" says "its parent has heard of the end, and something of it is still there",
        "carrick-kernel model::emptied::ships::a_program_ends_and_a_cpu_still_has_its_space" says "its parent has heard of the end, and something of it is still there"];
    /// An `execve` lets its maker go on, and then the old contents go.
    AMakerGoesOnBeforeTheContentsGo => [
        "carrick-kernel model::emptied::many::an_execve_and_a_cpu_still_has_the_old_space" says "its maker goes on, and something of the old memory is still there",
        "carrick-kernel model::emptied::ships::an_execve_and_a_cpu_still_has_the_old_space" says "its maker goes on, and something of the old memory is still there"];
    /// A program looks whether it's the last one, and then it lets go. Two that do it together both find the other one.
    ItLooksAndThenLetsGo => [
        "carrick-kernel model::emptied::many::the_last_two_programs_go_at_once" says "both have gone, and nobody took what they had",
        "carrick-kernel model::emptied::ships::the_last_two_programs_go_at_once" says "both have gone, and nobody took what they had"];
    /// The first program that goes takes what another one still uses.
    TheFirstWhoGoesTakesAll => [
        "carrick-kernel model::emptied::many::one_of_two_programs_goes" says "a program's page has gone",
        "carrick-kernel model::emptied::ships::one_of_two_programs_goes" says "a program's page has gone"];
    /// A space closes as its contents go, and a CPU still has its tables. Whoever stands in line for memory would hear that nothing comes any more.
    ASpaceClosesBeforeItsTables => [
        "carrick-kernel model::emptied::many::a_program_ends_and_a_cpu_still_has_its_space" says "nobody waits any more, and page tables are still to come",
        "carrick-kernel model::emptied::ships::a_program_ends_and_a_cpu_still_has_its_space" says "nobody waits any more, and page tables are still to come"];
    /// A cut relies on a mapping that it has found in an earlier hold.
    ACutLooksOnlyOnce => [
        "carrick-kernel model::emptied::many::a_cut_beside_an_end" says "a cut finds no mapping",
        "carrick-kernel model::emptied::ships::a_cut_beside_an_end" says "a cut finds no mapping"];
    /// A look for unused pages relies on one that it has found in an earlier hold.
    ALookTrustsWhatItSaw => [
        "carrick-kernel model::emptied::many::a_look_for_unused_pages_beside_an_end" says "a look finds no page",
        "carrick-kernel model::emptied::ships::a_look_for_unused_pages_beside_an_end" says "a look finds no page"];
}
