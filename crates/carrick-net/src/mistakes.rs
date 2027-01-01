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
    /// A program has all ports, and its container seems to use no memory for that.
    AClaimCountsForNobody => ["carrick-ladder each_claim_counts_for_its_container" says "claims count"];
    /// A program closes its end, and something is unread there. The other one hears a clean end, and never that its bytes are lost.
    ACloseDoesntLook => ["carrick-ladder each_way_to_end_says_the_right_word" says "then the break",
        "carrick-net ways::many::a_close_beside_a_write" says "a byte that nobody can read",
        "carrick-net ways::ships::a_close_beside_a_write" says "a byte that nobody can read"];
    /// A program writes, and the other end has gone. It can go on with that until the connection is full, and then sleeps for ever.
    AWriterDoesntSeeThatTheReaderHasGone => [
        "carrick-ladder each_way_to_end_says_the_right_word" says "nobody can read it",
        "carrick-net ways::many::a_close_beside_a_write" says "a byte that nobody can read",
        "carrick-net ways::ships::a_close_beside_a_write" says "a byte that nobody can read"];
    /// A connection breaks. Whoever reads hears of it, and whoever writes doesn't.
    ABreakReachesOneDirection => ["carrick-ladder each_way_to_end_says_the_right_word" says "nobody can read it",
        "carrick-net ways::many::a_writer_sleeps_beside_a_close" says "a thread sleeps for ever",
        "carrick-net ways::ships::a_writer_sleeps_beside_a_close" says "a thread sleeps for ever"];
    /// The other end has sent all, and then breaks off. Whoever has read the end already hears "broken" from the next read.
    ABreakTakesThePlaceOfAnEnd => ["carrick-ladder each_way_to_end_says_the_right_word" says "nobody can read it"];
    /// The other end has sent some bytes and then closed. Whoever reads hears of the end, and never gets them.
    TheEndHidesTheBytes => ["carrick-ladder each_way_to_end_says_the_right_word" says "before the break",
        "carrick-net ways::many::a_reader_beside_the_last_byte" says "the end came before the last byte",
        "carrick-net ways::ships::a_reader_beside_the_last_byte" says "the end came before the last byte"];
    /// Bytes come, and more watch than one hold looks at. The others never hear of them.
    OnlyTheFirstReadersHear => ["carrick-net ways::many::two_watch_for_bytes" says "a thread sleeps for ever",
        "carrick-net ways::ships::two_watch_for_bytes" says "a thread sleeps for ever"];
    /// A full connection has room again, and only the first of those who watch for that hear of it.
    OnlyTheFirstWritersHear => ["carrick-net ways::many::two_watch_for_room" says "a thread sleeps for ever",
        "carrick-net ways::ships::two_watch_for_room" says "a thread sleeps for ever"];
    /// A thread sleeps in a read, and another one ends the reading there. Nobody tells the first one.
    AnEndedReadingLeavesItsSleepers => ["carrick-net ways::many::an_ended_reading_beside_a_reader" says "a thread sleeps for ever",
        "carrick-net ways::ships::an_ended_reading_beside_a_reader" says "a thread sleeps for ever"];
    /// The number of a socket closes, on a system where that ends the waits. A thread that waits for room there sleeps on.
    AClosedNumberLeavesItsWriters => ["carrick-net ways::many::a_close_that_ends_a_full_write" says "a thread sleeps for ever",
        "carrick-net ways::ships::a_close_that_ends_a_full_write" says "a thread sleeps for ever"];
    /// A program writes a lot, and somebody reads as fast. Its thread never comes back from that call, also if it should end.
    AWriterNeverPauses => ["carrick-ladder a_long_write_pauses_if_it_may_wait" says "it may wait, so it pauses"];
    /// A program writes a lot and mustn't wait. It hears that it would have to, although there is room.
    WhoeverMustntWaitPausesToo => ["carrick-ladder a_long_write_pauses_if_it_may_wait" says "there is room for all of it"];
    /// One thread ends the sending as another one writes. The other end hears of the end, and then bytes come.
    AnEndTakesNoTurn => ["carrick-net ways::many::a_write_beside_an_end" says "a byte comes after the end",
        "carrick-net ways::ships::a_write_beside_an_end" says "a byte comes after the end"];
    /// A program ends its sending, and the other end hears of it first and breaks off. A writer here hears "broken", and its own end had come before that.
    TheOtherEndHearsFirst => ["carrick-net ways::many::a_break_beside_an_end" says "its own end came first",
        "carrick-net ways::ships::a_break_beside_an_end" says "its own end came first"];
    /// A close ends the waits, and somebody waited. The other end hears a clean end, as if nothing had been under way.
    WhoeverIsSentAwayLeavesInSilence => [
        "carrick-ladder each_way_to_end_says_the_right_word" says "somebody waited as it closed",
        "carrick-net ways::many::a_close_that_ends_the_waits" says "somebody was sent away",
        "carrick-net ways::ships::a_close_that_ends_the_waits" says "somebody was sent away"];
    /// The number of a socket closes, on a system where that ends the waits. A thread that reads there sleeps on.
    AClosedNumberLeavesItsSleepers => [
        "carrick-net ways::many::a_close_that_ends_the_waits" says "a thread sleeps for ever",
        "carrick-net ways::ships::a_close_that_ends_the_waits" says "a thread sleeps for ever"];
}
