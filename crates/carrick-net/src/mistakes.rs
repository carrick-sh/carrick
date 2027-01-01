//! What can go wrong in this crate, and who notices.
carrick_wire::mistakes! {
    /// A program that lets everything pass gets the port of one that lets nothing pass. The other way round it's refused.
    OnlyWhoComesIsAsked => [
        "carrick-ladder every_pair_gets_the_same_answer_in_both_orders" says "who comes first makes a difference"];
    /// Two programs have one address and listen there. Connections go to the one that came last, and nobody tells the other.
    ListenAsksNobody => [
        "carrick-ladder two_claims_and_one_listener" says "two listen at one address",
        "carrick-net who_has_the_port::many::two_listen" says "two listen at one address",
        "carrick-net who_has_the_port::ships::two_listen" says "two listen at one address"];
    /// A program closes its listener while somebody connects. The next one that wants the port is refused now and then.
    TheLastLookKeepsThePort => [
        "carrick-net who_has_the_port::many::a_connect_still_looks" says "the port isn't free after its close",
        "carrick-net who_has_the_port::ships::a_connect_still_looks" says "the port isn't free after its close"];
    /// Two searches find one port, and both take it.
    WhatASearchFindsIsTakenLater => [
        "carrick-net who_has_the_port::many::two_search" says "two have one port",
        "carrick-net who_has_the_port::ships::two_search" says "two have one port"];
    /// A search goes to the end of its range and not on from the beginning. A program hears that there is no port, and there are thousands.
    ASearchStopsAtTheLastPort => ["carrick-ladder the_last_free_port_is_found" says "one port is free, and nobody finds it"];
    /// A server at one address gets no connections, because another one is there for all addresses.
    TheOneForAllComesFirst => ["carrick-ladder the_very_address_comes_first" says "who gets a connection to"];
    /// A server ends, and its connections go on. Another program gets the port, and a client can't tell the two apart.
    AnAcceptedOneIsForgotten => ["carrick-ladder a_connection_has_its_port" says "a living connection has lost its port"];
    /// A port that had somebody once is never found again.
    APortStaysInTheTable => ["carrick-ladder nothing_is_left_behind" says "a port that nobody has is taken"];
    /// A server listens and wants the port for itself from now on, and others still get it, as before it listened.
    AListenerKeepsItsOldRules => ["carrick-ladder a_listener_has_rules_of_its_own" says "a claim beside a listener"];
    /// Nearly all ports are taken. Everybody in the network waits while somebody looks for a free one.
    ASearchNeverPauses => ["carrick-ladder each_hold_is_short" says "too many steps in one hold: a search finds nothing"];
    /// A program has all ports, and its container seems to use no memory for that.
    AClaimCountsForNobody => ["carrick-ladder each_claim_counts_for_its_container" says "claims count"];
}
