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
    /// A program changes what it lets pass beside its port, and the table goes by what it said at first.
    NewRulesCountForTheNextClaim => ["carrick-ladder a_claim_gets_other_rules" says "it lets everything pass now"];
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
    /// A program sends to one that has gone, and that looks like a break of the other end. On Windows it then reads bytes that are lost there.
    ALostSendIsLikeAnyBreak => ["carrick-ladder a_lost_send_isnt_any_break" says "a lost send"];
    /// The other end closes with unread bytes, and a write finds that before the close has said it. The program is told that a send of its own was lost.
    UnreadBytesAreALostSend => [
        "carrick-net ways::many::an_empty_write_beside_a_close" says "the close broke it, and no write",
        "carrick-net ways::ships::an_empty_write_beside_a_close" says "the close broke it, and no write"];
    /// The same, but only if that write has sent a byte too. The first one was there before the other end closed.
    AByteMoreIsALostSend => [
        "carrick-net ways::many::a_byte_beside_a_close_with_a_byte" says "the close broke it, and no write",
        "carrick-net ways::ships::a_byte_beside_a_close_with_a_byte" says "the close broke it, and no write"];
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
    /// A connection breaks, and two threads ask why. Both are told, and a program closes the same connection twice.
    TwoHearOfOneError => [
        "carrick-net ways::many::two_ask_what_went_wrong" says "one error, and two ask",
        "carrick-net ways::ships::two_ask_what_went_wrong" says "one error, and two ask"];
    /// A thread waits in poll(2) for an error of a connect, and another one calls it off. Nobody keeps that, and the first one sleeps on.
    WhoeverWatchesACalledOffConnectSleepsOn => [
        "carrick-net a_queue_and_a_door::many::a_connect_is_called_off_beside_a_watcher" says "a thread sleeps for ever",
        "carrick-net a_queue_and_a_door::ships::a_connect_is_called_off_beside_a_watcher" says "a thread sleeps for ever"];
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
    /// A server accepts, and a client that waited for room goes on waiting.
    AnAcceptLetsNobodyIn => [
        "carrick-net a_queue_and_a_door::many::two_connects_and_an_accept" says "somebody stands at the door, and there is room",
        "carrick-net a_queue_and_a_door::ships::two_connects_and_an_accept" says "somebody stands at the door, and there is room"];
    /// A server accepts a client before that one has gone on, and sends. The client has bytes, and isn't connected.
    AnAcceptDoesntTellItsClient => [
        "carrick-net a_queue_and_a_door::many::an_accept_is_faster_than_the_connect" says "a client gets bytes before it is connected",
        "carrick-net a_queue_and_a_door::ships::an_accept_is_faster_than_the_connect" says "a client gets bytes before it is connected"];
    /// A client gets to a listener that has just ended. Nobody ever accepts it, and it hears of a clean end.
    AListenerTakesOneMore => [
        "carrick-net a_listener_goes::many::a_connect_beside_the_end" says "it hears that somebody took it, and nobody did",
        "carrick-net a_listener_goes::ships::a_connect_beside_the_end" says "it hears that somebody took it, and nobody did"];
    /// A client has given up, and its server still gets it later, as if it waited.
    WhoGaveUpStaysAtTheDoor => [
        "carrick-net a_queue_and_a_door::many::a_client_gives_up_beside_an_accept" says "somebody is let in who has given up",
        "carrick-net a_queue_and_a_door::ships::a_client_gives_up_beside_an_accept" says "somebody is let in who has given up"];
    /// A listener with many clients ends, and only the first ones hear of it.
    TheRestIsForgotten => [
        "carrick-net a_listener_goes::many::an_accept_beside_the_end" says "nobody has told a client of the end",
        "carrick-net a_listener_goes::ships::an_accept_beside_the_end" says "nobody has told a client of the end"];
    /// A queue is full, and a program that wanted to wait is refused.
    NobodyMayWaitAtTheDoor => [
        "carrick-net a_queue_and_a_door::many::a_full_queue" says "whoever wanted to wait hears that the queue is full",
        "carrick-net a_queue_and_a_door::ships::a_full_queue" says "whoever wanted to wait hears that the queue is full"];
    /// A server makes its queue much longer. Until it has let in all who wait, others go past them.
    AllTheRoomComesAtOnce => [
        "carrick-net a_queue_and_a_door::many::a_longer_queue" says "somebody stands at the door, and there is room",
        "carrick-net a_queue_and_a_door::ships::a_longer_queue" says "somebody stands at the door, and there is room"];
    /// Two change a queue, and the older one tells the face last. A server sleeps, and somebody is there.
    AnOlderQueueIsShown => [
        "carrick-net a_queue_and_a_door::many::two_tell_of_one_queue" says "a listener's face says something else than its queue",
        "carrick-net a_queue_and_a_door::ships::two_tell_of_one_queue" says "a listener's face says something else than its queue"];
    /// An accept says what it has left in the queue, and not that somebody came meanwhile. The word of that one is late, and dropped. So whoever waits for
    /// news never hears of it.
    AnAcceptDoesntSayWhoCame => [
        "carrick-net a_queue_and_a_door::many::two_tell_of_one_queue" says "a listener's face says something else than its queue",
        "carrick-net a_queue_and_a_door::ships::two_tell_of_one_queue" says "a listener's face says something else than its queue"];
    /// An accept has found nobody, and waits for whoever comes after its next look at the face. One came in between.
    AnAcceptWaitsFromNowOn => [
        "carrick-net a_queue_and_a_door::many::an_accept_sleeps" says "a thread sleeps for ever",
        "carrick-net a_queue_and_a_door::ships::an_accept_sleeps" says "a thread sleeps for ever"];
    /// A connection breaks before its client has gone on, and then it looks whole.
    ALateWordMakesItWhole => [
        "carrick-net a_listener_goes::many::a_connect_beside_the_end" says "nobody has told a client of the end",
        "carrick-net a_listener_goes::ships::a_connect_beside_the_end" says "nobody has told a client of the end"];
    /// A client waited at a full queue as the server went. It hears of a connection that broke, and there was none.
    TheDoorHearsABreak => [
        "carrick-net a_listener_goes::many::an_accept_beside_the_end" says "what each client hears",
        "carrick-net a_listener_goes::ships::an_accept_beside_the_end" says "what each client hears"];
    /// A listener at one address ends, and one for all addresses is there. A client is refused all the same.
    AConnectLooksOnlyOnce => [
        "carrick-net a_listener_goes::many::one_address_beside_all" says "somebody listens all the time, and a client hears that nobody does",
        "carrick-net a_listener_goes::ships::one_address_beside_all" says "somebody listens all the time, and a client hears that nobody does"];
    /// On Windows a socket is closed while a thread sleeps in an accept. Nobody tells the thread.
    ACloseLeavesThemAsleep => [
        "carrick-net a_listener_goes::many::a_close_ends_two_accepts" says "a thread sleeps for ever",
        "carrick-net a_listener_goes::ships::a_close_ends_two_accepts" says "a thread sleeps for ever"];
    /// On Linux a server closes its socket, and a thread is still in an accept. Once that has gone, nobody gets the port again.
    OnlyACloseEndsIt => [
        "carrick-net a_listener_goes::many::a_close_lets_an_accept_wait" says "the port isn't free after its listener",
        "carrick-net a_listener_goes::ships::a_close_lets_an_accept_wait" says "the port isn't free after its listener"];
    /// A signal comes while a client waits at a full queue, and its connect ends with the call.
    ASignalTakesItAway => [
        "carrick-net a_queue_and_a_door::many::a_signal_at_the_door" says "its connect goes on without the call",
        "carrick-net a_queue_and_a_door::ships::a_signal_at_the_door" says "its connect goes on without the call"];
    /// A program waits for a socket with `epoll`, and its connect is through. It never hears that.
    ToBeConnectedIsNoNews => [
        "carrick-net a_queue_and_a_door::many::a_watcher_from_before" says "a thread sleeps for ever",
        "carrick-net a_queue_and_a_door::ships::a_watcher_from_before" says "a thread sleeps for ever"];
    /// A program has given a socket to `epoll` before its `listen`. It never hears of a client.
    AListenerHasAFaceOfItsOwn => [
        "carrick-net a_queue_and_a_door::many::a_watcher_from_before_the_listen" says "a thread sleeps for ever",
        "carrick-net a_queue_and_a_door::ships::a_watcher_from_before_the_listen" says "a thread sleeps for ever"];
    /// A server makes its queue longer as another thread closes the listener. Somebody from the door is let in although it's over, past others.
    ALongerQueueOutlivesItsListener => [
        "carrick-net a_listener_goes::many::a_longer_queue_beside_the_end" says "somebody is let in after the end",
        "carrick-net a_listener_goes::ships::a_longer_queue_beside_the_end" says "somebody is let in after the end"];
    /// A server stops listening and begins again. Its new queue counts from the beginning, so its face takes each word for an old one, and nobody hears of a
    /// client.
    ANewQueueCountsFromTheBeginning => [
        "carrick-net a_listener_begins_again::many::a_client_beside_a_stop_and_a_listen" says "a listener's face says something else than its queue",
        "carrick-net a_listener_begins_again::ships::a_client_beside_a_stop_and_a_listen" says "a listener's face says something else than its queue"];
    /// A socket's connect was refused, and then it listens. Its queue counts clients from the beginning, so the first one is no news.
    ANewQueueForgetsOlderNews => [
        "carrick-net a_listener_begins_again::many::a_listener_after_a_refused_connect" says "a thread sleeps for ever",
        "carrick-net a_listener_begins_again::ships::a_listener_after_a_refused_connect" says "a thread sleeps for ever"];
    /// A socket begins to listen, and clients find it before its queue knows from where to count. One that comes at that very moment is no news.
    AListenerIsFoundTooEarly => [
        "carrick-net a_listener_begins_again::many::a_client_beside_the_first_listen" says "a listener's face says something else than its queue",
        "carrick-net a_listener_begins_again::ships::a_client_beside_the_first_listen" says "a listener's face says something else than its queue"];
    /// A server stops listening. Whoever was in its queue is never told.
    AStopForgetsItsQueue => [
        "carrick-net a_listener_begins_again::many::a_client_beside_a_stop_and_a_listen" says "it has stopped, and nobody is told",
        "carrick-net a_listener_begins_again::ships::a_client_beside_a_stop_and_a_listen" says "it has stopped, and nobody is told"];
    /// A server stops as a client is in its queue. The client hears of the end, and the socket says for ever that somebody is there.
    AStoppedOneStillHasClients => [
        "carrick-net a_listener_begins_again::many::a_client_beside_a_stop_and_a_listen" says "it has stopped, and says that somebody is there",
        "carrick-net a_listener_begins_again::ships::a_client_beside_a_stop_and_a_listen" says "it has stopped, and says that somebody is there"];
    /// A thread is in an accept as its socket stops and begins again. It goes to sleep only now, and until somebody connects nobody tells it that its listener is
    /// over.
    AnAcceptWaitsAtTheNextListener => [
        "carrick-net a_listener_begins_again::many::an_accept_beside_a_stop_and_a_listen" says "a thread sleeps for ever",
        "carrick-net a_listener_begins_again::ships::an_accept_beside_a_stop_and_a_listen" says "a thread sleeps for ever"];
    /// Somebody else listens at the address. The `listen` says so, and its socket can never connect after that.
    ATakenPortLeavesItListening => [
        "carrick-net a_listener_begins_again::many::somebody_else_listens_there" says "its port is taken, and it is as new",
        "carrick-net a_listener_begins_again::ships::somebody_else_listens_there" says "its port is taken, and it is as new"];
    /// Two threads connect one socket, and both get in. A server accepts the same client twice.
    ASocketBeginsTwice => [
        "carrick-net a_queue_and_a_door::many::two_connect_one_socket" says "connects of one socket that got in",
        "carrick-net a_queue_and_a_door::ships::two_connect_one_socket" says "connects of one socket that got in",
        "carrick-net a_queue_and_a_door::many::a_connect_beside_a_listen" says "a socket listens and connects",
        "carrick-net a_queue_and_a_door::ships::a_connect_beside_a_listen" says "a socket listens and connects"];
    /// A listener ends, and `epoll` doesn't say so.
    TheEndIsNoNews => [
        "carrick-net a_listener_goes::many::two_watch_the_listener" says "a thread sleeps for ever",
        "carrick-net a_listener_goes::ships::two_watch_the_listener" says "a thread sleeps for ever"];
    /// A listener ends. A client at its door that waits with `epoll` never hears that its connect is refused.
    ARefusalIsNoNews => [
        "carrick-net a_listener_goes::many::a_watcher_at_the_door" says "a refusal is no news for whoever reads",
        "carrick-net a_listener_goes::ships::a_watcher_at_the_door" says "a refusal is no news for whoever reads"];
    /// The same for one that waits until it can send.
    WhoeverWantsToSendHearsOfNoRefusal => [
        "carrick-net a_listener_goes::many::a_watcher_at_the_door" says "a refusal is no news for whoever sends",
        "carrick-net a_listener_goes::ships::a_watcher_at_the_door" says "a refusal is no news for whoever sends"];
    /// A listener ends. A client in its queue that waits with `epoll` never hears of the break.
    ABreakIsNoNews => [
        "carrick-net a_listener_goes::many::two_wait_at_one_face" says "a break is no news for whoever reads",
        "carrick-net a_listener_goes::ships::two_wait_at_one_face" says "a break is no news for whoever reads"];
    /// A thread sleeps in `poll` until its client has ended its sending, or until the connection breaks. It's woken, and its wait doesn't look.
    AWatcherNeverFindsAnything => [
        "carrick-net ways::many::one_watches_for_an_end_alone" says "a thread sleeps for ever",
        "carrick-net ways::ships::one_watches_for_an_end_alone" says "a thread sleeps for ever",
        "carrick-net ways::many::one_watches_for_nothing_beside_a_break" says "a thread sleeps for ever",
        "carrick-net ways::ships::one_watches_for_nothing_beside_a_break" says "a thread sleeps for ever"];
    /// A connect is refused, and another thread hears of that. The socket is as good as new, and a `poll` that was about to sleep there sleeps for ever.
    ANewOneKeepsItsWatcher => [
        "carrick-net a_listener_begins_again::many::a_watcher_beside_a_refused_connect" says "a thread sleeps for ever",
        "carrick-net a_listener_begins_again::ships::a_watcher_beside_a_refused_connect" says "a thread sleeps for ever"];
    /// A longer queue lets somebody in, and whoever waits for clients with `epoll` doesn't hear of it.
    ALongerQueueIsNoNews => [
        "carrick-net a_queue_and_a_door::many::a_longer_queue" says "a listener's face says something else than its queue",
        "carrick-net a_queue_and_a_door::ships::a_longer_queue" says "a listener's face says something else than its queue"];
    /// A client is let in, and the listener ends before anybody has told it so. Its connect goes on for ever, on a connection that is broken.
    ABreakDoesntSayItWasIn => [
        "carrick-net a_listener_goes::many::a_connect_beside_the_end" says "a connection is over, and its socket still connects",
        "carrick-net a_listener_goes::ships::a_connect_beside_the_end" says "a connection is over, and its socket still connects"];
    /// Somebody reads, and the connection breaks. By the time the reader looks, its socket connects anew, and it takes what it sees for its own.
    AnOldCallLooksAtTheNextLife => [
        "carrick-net ways::many::a_reader_beside_the_next_connect" says "an old end looks at the next connect",
        "carrick-net ways::ships::a_writer_beside_the_next_connect" says "an old end looks at the next connect"];
    /// A connect is called off, and its socket connects anew. A thread that waited for the first one goes to sleep only now, and waits for the next one.
    AConnectWaitsForTheNextOne => [
        "carrick-net a_queue_and_a_door::many::a_sleeper_beside_the_next_connect" says "a thread sleeps for ever",
        "carrick-net a_queue_and_a_door::ships::a_sleeper_beside_the_next_connect" says "a thread sleeps for ever",
        "carrick-net operations::many::refused_and_connected_anew" says "a thread sleeps for ever",
        "carrick-net operations::ships::refused_and_connected_anew" says "a thread sleeps for ever"];
    /// Somebody reads, and its connection breaks. It has looked before its socket connects anew. It goes to sleep only now, and until something comes of the next connect nobody wakes it.
    AnOldCallSleepsInTheNextLife => [
        "carrick-net ways::many::a_reader_beside_the_next_connect" says "a thread sleeps for ever",
        "carrick-net ways::ships::a_writer_beside_the_next_connect" says "a thread sleeps for ever",
        "carrick-net operations::many::a_receive_beside_the_next_connect" says "a thread sleeps for ever",
        "carrick-net operations::ships::a_receive_beside_the_next_connect" says "a thread sleeps for ever"];
    /// The same, and who goes to sleep asks the face whose connection this is, instead of saying for which one it came.
    ASleepAsksForWhateverLifeIsThere => [
        "carrick-net ways::many::a_reader_beside_the_next_connect" says "a thread sleeps for ever",
        "carrick-net ways::ships::a_writer_beside_the_next_connect" says "a thread sleeps for ever"];
    /// All that nobody has read goes in one go with a connection, however much that is.
    AConnectionEndsInOnePart => ["carrick-ladder a_connection_ends_in_parts" says "the end goes in parts, and not"];
    /// A connect comes to nothing, and its socket connects anew. The end of the first try goes only now, and says that nobody has the socket any more. So the
    /// new connection breaks at its first byte.
    AnOldEndSpeaksInTheNextLife => [
        "carrick-ladder listeners::the_ends_of_an_older_connect_are_silent" says "an older connect speaks at the face of this one",
        "carrick-ladder listeners::a_connect_that_found_no_memory_is_silent" says "an older connect has ended this one",
        "carrick-net a_listener_goes::many::an_old_end_beside_the_next_connect" says "an old end speaks at the face of the next connect",
        "carrick-net a_listener_goes::ships::an_old_end_beside_the_next_connect" says "an old end speaks at the face of the next connect"];
    /// A listener refuses a client at its door, and drops the server's end of that. That one tells the client of a clean end, as if it had been in.
    TheServersEndSpeaksAtTheDoor => [
        "carrick-net a_listener_goes::many::an_accept_beside_the_end" says "nobody has told a client of the end",
        "carrick-net a_listener_goes::ships::an_accept_beside_the_end" says "nobody has told a client of the end"];
    /// A server stops or closes before its `listen` has returned. Nobody does it, and it listens for ever, or a thread sleeps in an accept there.
    NobodyHearsOfAnEarlyEnd => [
        "carrick-net a_listener_begins_again::many::a_stop_beside_the_first_listen" says "a stop came early, and it listens on",
        "carrick-net a_listener_begins_again::ships::a_stop_beside_the_first_listen" says "a stop came early, and it listens on",
        "carrick-net a_listener_begins_again::many::a_close_beside_the_first_listen" says "a thread sleeps for ever",
        "carrick-net a_listener_begins_again::ships::a_close_beside_the_first_listen" says "a thread sleeps for ever"];
    /// A client is the first one in the queue, and the `listen` hasn't returned yet. Whoever hears of it accepts, and hears that the socket doesn't listen.
    OnlyTheListenOpensTheQueue => [
        "carrick-net a_listener_begins_again::many::a_watcher_beside_the_first_listen" says "somebody is there, and an accept hears",
        "carrick-net a_listener_begins_again::ships::a_watcher_beside_the_first_listen" says "somebody is there, and an accept hears"];
    /// A server stops and then closes, both before its `listen` has returned. That one only stops it, and the port stays taken.
    AStopHidesALaterClose => ["carrick-ladder listeners::a_close_after_a_stop_before_the_listen" says "somebody has closed it, and it only stops"];
    /// The other way round: a close, and then a stop. The `listen` only stops it, and the port stays taken.
    AStopTakesACloseBack => ["carrick-ladder listeners::a_stop_after_a_close_before_the_listen" says "somebody has closed it, and it only stops"];
    /// An accept takes the only one in the queue and lets in the next one from the door. The face says that nobody is there, and a `poll` sleeps beside a
    /// client.
    WhoeverIsLetInIsNoNews => ["carrick-ladder listeners::whoever_is_let_in_shows" says "the one from the door is there now"];
    /// An accept has just taken one and let in the next one, and the server stops. The accept tells the face last, and the socket says for ever that somebody
    /// is there.
    TheEndOfAQueueIsNoChange => [
        "carrick-net a_listener_begins_again::many::an_accept_lets_one_in_beside_a_stop" says "it has stopped, and an accept says that somebody is there",
        "carrick-net a_listener_begins_again::ships::an_accept_lets_one_in_beside_a_stop" says "it has stopped, and an accept says that somebody is there"];
    /// A server stops before its `listen` has returned. That one looks whether anybody is there, and then leaves the table. Nobody tells a client that came
    /// in between.
    AnEarlyStopForgetsWhoComesNow => [
        "carrick-net a_listener_begins_again::many::a_client_and_a_stop_beside_the_first_listen" says "nobody has told a client of the end",
        "carrick-net a_listener_begins_again::ships::a_client_and_a_stop_beside_the_first_listen" says "nobody has told a client of the end"];
    /// A thread accepts in the middle of a `listen`. It looks again and again, and sleeps only once that has gone on.
    AnAcceptWaitsBeforeTheListen => [
        "carrick-net a_listener_begins_again::many::a_close_beside_the_first_listen" says "Model exceeded maximum number of branches",
        "carrick-net a_listener_begins_again::ships::a_close_beside_the_first_listen" says "Model exceeded maximum number of branches"];
    /// A listener that is over listens again. Each client finds it, sees that it's over, and looks again, for ever.
    AListenerBeginsAfterItsEnd => ["carrick-ladder listeners::a_listener_that_is_over_listens_no_more" says "and should stop with"];
    /// A program makes many listeners, and its container seems to use no memory for that.
    AListenerCountsForNobody => ["carrick-ladder listeners::a_listener_and_a_place_count_for_their_containers" says "a listener counts"];
    /// The same for the clients in a queue.
    APlaceCountsForNobody => ["carrick-ladder listeners::a_listener_and_a_place_count_for_their_containers" says "a place counts"];
    /// A listener with thousands of clients ends. Its CPU does nothing else until all of them have heard of it.
    AListenerEndsInOneGo => [
        "carrick-ladder listeners::a_listener_with_many_clients_ends_in_portions" says "what it does at once, with few and with many"];
    /// A connect is refused, and its socket connects anew. The first one takes what the face says of the second for its own.
    AnOldConnectGetsTheNextAnswer => [
        "carrick-net operations::many::refused_and_then_in" says "how it ended",
        "carrick-net operations::ships::refused_and_then_in" says "how it ended"];
    /// Somebody lets a client in as its program cancels the connect. The program hears "cancelled", and its socket says for ever that it's connected.
    ASocketShowsAConnectionThatNobodyHas => [
        "carrick-net operations::many::a_cancel_beside_whoever_lets_it_in" says "a connection that nobody has",
        "carrick-net operations::ships::a_cancel_beside_whoever_lets_it_in" says "a connection that nobody has"];
    /// An accept finds nobody, and a client comes before it waits. It waits for the next one.
    AnAcceptOperationWaitsFromNowOn => [
        "carrick-net operations::many::a_client_beside_an_accept" says "a thread sleeps for ever",
        "carrick-net operations::ships::a_client_beside_an_accept" says "a thread sleeps for ever"];
    /// A receive is done, and its program doesn't hear of that yet. The last handle goes, and the other end hears nothing until then.
    AnOverOneKeepsItsConnection => [
        "carrick-net operations::many::one_is_over_and_nobody_is_told" says "nobody has told the other end",
        "carrick-net operations::ships::one_is_over_and_nobody_is_told" says "nobody has told the other end"];
    /// The last handle goes as a receive waits. The other end hears of a clean end, and not that somebody was cut off.
    NobodySaysThatOneWasCutOff => [
        "carrick-net operations::many::the_last_handle_cuts_off_a_receive" says "a receive was cut off",
        "carrick-net operations::ships::the_last_handle_cuts_off_a_receive" says "a receive was cut off"];
    /// The same for a send of which a part is in. The other end takes that part for all of it.
    ASendIsCutOffInSilence => [
        "carrick-net operations::many::the_last_handle_cuts_off_a_send" says "a send was cut off",
        "carrick-net operations::ships::the_last_handle_cuts_off_a_send" says "a send was cut off"];
    /// A receive of 0 bytes waits for news, and the connection breaks. It says that the other end has ended well.
    ALookTakesABreakForTheEnd => ["carrick-ladder operations::a_receive_of_nothing_has_five_answers" says "broken, and nothing is left"];
    /// The same, and bytes had come before. The program wants none of them after a break, and hears that there are some.
    ALookFindsLostBytes => ["carrick-ladder operations::a_receive_of_nothing_has_five_answers" says "broken, and what had come is lost"];
    /// An accept has let a client in, and its program goes before it hears so. The port of that connection is taken for ever.
    AConnectionIsLostWithItsAccept => [
        "carrick-net operations::many::an_accept_goes_with_its_program" says "nobody has ever had it",
        "carrick-net operations::ships::an_accept_goes_with_its_program" says "nobody has ever had it"];
    /// A connect stands at the door as its program goes, and it stands there still. Later somebody lets in a client that nobody has.
    AConnectIsLostAtTheDoor => [
        "carrick-net operations::many::a_connect_goes_with_its_program" says "its program has gone",
        "carrick-net operations::ships::a_connect_goes_with_its_program" says "its program has gone"];
    /// A program makes many accepts and connects that go on after their calls, and its container seems to use no memory for what they get.
    AnOperationsPlaceCountsForNobody => ["carrick-ladder operations::a_place_for_an_accept_and_one_for_a_connect_count" says "a place counts"];
    /// Two accept, and one has come. The face still says so as the second one looks, and nobody remembers that it has found nobody. It tries again and again.
    AnAcceptForgetsThatNobodyCame => [
        "carrick-net operations::many::two_accepts_and_one_client" says "it tries again and again",
        "carrick-net operations::ships::two_accepts_and_one_client" says "it tries again and again"];
    /// Several have one address, and the one that came first gets all messages. A program that took the address over waits for ever.
    TheOldestGetsIt => ["carrick-ladder datagrams::the_newest_gets_it" says "the newest gets it"];
    /// A server at one address gets no messages, because another one is there for all addresses.
    AllAddressesGetItFirst => ["carrick-ladder datagrams::the_very_address_gets_it_first" says "who gets a message to"];
    /// A connect leaves its old place and takes the new one a moment later. A message in between finds nobody, and its sender hears that.
    AConnectIsTwoHolds => [
        "carrick-net a_message_comes::many::a_send_beside_a_connect" says "somebody was there all the time",
        "carrick-net a_message_comes::ships::a_send_beside_a_connect" says "somebody was there all the time"];
    /// A connect says first whose messages it wants. Until the table knows that too, others' messages are lost, and another socket was there for them.
    AConnectTellsItsInboxFirst => [
        "carrick-net a_message_comes::many::a_stranger_beside_a_connect" says "another socket was there for it",
        "carrick-net a_message_comes::ships::a_stranger_beside_a_connect" says "another socket was there for it"];
    /// A program has connected, and after that gets a message from somebody else, who had looked in the table before.
    AStrangersMessageGetsIn => [
        "carrick-net a_message_comes::many::a_stranger_beside_a_connect" says "a stranger's message after the connect",
        "carrick-net a_message_comes::ships::a_stranger_beside_a_connect" says "a stranger's message after the connect"];
    /// A socket closes while a message is on its way to it, and another one is there for that address. The message is lost.
    ASendLooksOnce => [
        "carrick-net a_message_comes::many::a_stranger_beside_a_connect" says "another socket was there for it",
        "carrick-net a_message_comes::ships::a_stranger_beside_a_connect" says "another socket was there for it"];
    /// The sockets at an address change twice under a send. Its program hears that nobody is there, and somebody was there all the time.
    AnInboxSaysThatNobodyIsThere => [
        "carrick-net a_message_comes::many::a_stranger_beside_two_connects" says "somebody was there all the time",
        "carrick-net a_message_comes::ships::a_stranger_beside_two_connects" says "somebody was there all the time"];
    /// A full inbox takes one more, and so a program gets one that Linux has lost.
    OneTooManyFitsIn => ["carrick-ladder datagrams::a_full_inbox_loses_the_newest" says "how many fit in"];
    /// A program sends and nobody reads. Its container seems to use no memory for that, and no limit ever stops it.
    AMessageCountsForNobody => ["carrick-ladder datagrams::a_message_counts_until_nobody_has_it" says "a message counts"];
    /// A program makes sockets, and they seem to take no memory.
    ASocketForMailCountsForNobody => ["carrick-ladder datagrams::a_socket_and_a_message_count_their_records" says "a socket counts all that it takes"];
    /// The same for what shows whether something has come.
    AFaceCountsForNobody => ["carrick-ladder datagrams::a_socket_and_a_message_count_their_records" says "a socket counts all that it takes"];
    /// The bytes of a message count, and what the kernel keeps about it doesn't.
    ARecordOfAMessageCountsForNobody => ["carrick-ladder datagrams::a_socket_and_a_message_count_their_records" says "a message counts all that it takes"];
    /// A socket closes just before a message goes in. The message stays there, and nobody ever gets it.
    AnInboxTakesOneMoreAfterItsEnd => [
        "carrick-net a_message_comes::many::a_send_beside_a_close" says "a message lies in an inbox that is over",
        "carrick-net a_message_comes::ships::a_send_beside_a_close" says "a message lies in an inbox that is over"];
    /// A socket is over before it has left the table. A message finds it twice and is lost, where nobody was there.
    AnInboxIsOverBeforeItLeaves => [
        "carrick-net a_message_comes::many::a_send_beside_a_close_and_a_bind" says "only one has left, and a message is lost",
        "carrick-net a_message_comes::ships::a_send_beside_a_close_and_a_bind" says "only one has left, and a message is lost"];
    /// A thread sleeps in a read, and a message comes. Nobody tells it.
    AMessageIsNoNews => [
        "carrick-net somebody_reads::many::two_messages_and_two_readers" says "a thread sleeps for ever",
        "carrick-net somebody_reads::ships::two_messages_and_two_readers" says "a thread sleeps for ever"];
    /// Two messages come at once, and the word of the first one comes last. The face says for ever what isn't so any more.
    AnOlderInboxIsShown => [
        "carrick-net somebody_reads::many::two_messages_and_two_readers" says "a face says something else than its inbox",
        "carrick-net somebody_reads::ships::two_messages_and_two_readers" says "a face says something else than its inbox"];
    /// A thread sleeps in a read, and another one sends by the same socket to nobody. The first one never hears of it.
    AnErrorWakesNoReader => [
        "carrick-net somebody_reads::many::an_error_beside_a_message" says "a thread sleeps for ever",
        "carrick-net somebody_reads::ships::an_error_beside_a_message" says "a thread sleeps for ever"];
    /// A connected socket gives its port back and binds again. It still wants its old peer's messages only, and all others are lost.
    APortGivenBackLeavesItsPeer => ["carrick-ladder datagrams::a_port_given_back_ends_the_connection" says "a stranger's message after the new bind"];
    /// Nobody was there for one message, and a program hears that twice. Node closes its socket for the second one.
    AnErrorOfMailIsToldTwice => ["carrick-ladder datagrams::nobody_is_there_is_told_once" says "it has been told"];
    /// A thread sleeps in a read, and another one ends the reading. The first one never hears of it.
    AShutInboxLeavesItsReaders => [
        "carrick-net somebody_reads::many::a_reader_beside_the_end_of_reading" says "a thread sleeps for ever",
        "carrick-net somebody_reads::ships::a_reader_beside_the_end_of_reading" says "a thread sleeps for ever"];
    /// A socket closes in the middle of its bind. Nobody gives the port back.
    ABindForgetsAnEarlyEnd => [
        "carrick-net somebody_reads::many::a_bind_beside_the_end" says "the port isn't free after the end",
        "carrick-net somebody_reads::ships::a_bind_beside_the_end" says "the port isn't free after the end"];
    /// A socket with many messages ends. Its CPU does nothing else until all of them have gone.
    AnInboxEndsInOneGo => ["carrick-ladder datagrams::a_full_inbox_ends_in_portions" says "what it does at once, with few and with many"];
}
