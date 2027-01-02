//! What can go wrong in `gets_on`, and who notices.
carrick_wire::mistakes! {
    /// A machine is stuck if a program takes long, whatever it does meanwhile. On a busy host some take very long.
    ASlowMachineIsStuck => ["carrick-ladder gets_on::tests::a_slow_machine_isnt_stuck" says "it gets on",
        "carrick-ladder whoever_gets_on_has_its_time" says "it gets on"];
    /// A program makes calls again and again, and a test waits for it for ever.
    ItMayCallForEver => ["carrick-ladder gets_on::tests::nobody_waits_for_ever"
        says "it calls again and again"];
    /// A test has found what is wrong, and goes on waiting for a program that never ends.
    OneMistakeIsntEnough => ["carrick-ladder gets_on::tests::nobody_waits_in_vain" says "it is wrong anyway"];
}
