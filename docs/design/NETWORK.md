# The network inside the machine

**The plan for #5840.** Programs in one machine talk to each other over loopback: ports, listeners, and streams with two directions. All of it is in the guest kernel, and the host is never asked. The rules for every piece are in `SLICES.md`.

Nothing here is built. No signature on this page has been compiled.

**How far to trust a statement:**

| Mark | What it means |
|---|---|
| *(code)* | Read in the code of `main` at `f306d0e04f` (1 January 2027) |
| *(`tcp_…`)* | The record of this program says so: real Linux 7.0, on both CPUs |
| *(asked once)* | Asked by hand in Docker without a network, on Linux 6.12 on x86-64. **No record, and nobody has asked arm64.** Section 9 says what is left |
| *(Windows)* | From the answer of the Windows side on #5840 |
| *(census)* | Counted in the traces of `census.txt` |
| *(inferred)* | Concluded, and nobody has tried it |

## 1. What will work

A server and its clients run in one container. They find each other at `127.0.0.1` or `::1`, send and receive, close or break off, and wait with `poll` or `epoll`. Node's and Go's tests that connect to themselves are the measure, and a web server with a client beside it is the demonstration. A Linux and a Windows program in one network reach each other too.

**Not here:** anything that crosses to the host, names, datagrams, urgent data, and Unix sockets, but for one pair. Datagrams have [a page of their own](DATAGRAMS.md). Unix sockets come with slice 7, and use the streams and the queue of this page without its ports (section 3). The pair that nginx needs comes straight after N5, as N5b (owner, 2027-01-01).

## 2. Four rules that carry the rest

1. **A socket shows everything at one gate, from its birth to its end.** What can be read, whether there is room, whether it's connected, and how each direction has ended: one record under one short lock. So nobody can hear of a break in one direction and miss it in the other, and whoever watches a socket before it connects goes on watching the same thing.
2. **Bytes that nobody can read any more break the connection.** It doesn't matter whether they came before the close or after it. This one rule gives what both systems do: a close with something unread breaks at once, and the first send after a clean close still goes well and the next one fails.
3. **A connection is made by whoever connects, whole, before the listener hears of it.** The accept only takes it. So an accept can be late, and a client that came, sent and went is still accepted.
4. **The core says what has happened. The personality says what that is called,** and what to do if there is a choice.

## 3. Who owns what

```
  open file (personality) ──► Socket ──► Face       shows everything, and points at nobody
                                │  └───► Way        the connection: two halves, and both faces
                                └──────► Listener   queue and door, with its own face
  Network ──► ports ──► Listener                    only as long as it listens
```

| Thing | What it owns | Who has it, and until when |
|---|---|---|
| **`Network`** | the table of ports of one network namespace, and the next port to try | each process in it, and each socket. It goes with the last of them |
| **`Socket`** | its face, its claim on a port, and what it has become | the personality's open file, or nobody but the accept that has just made it. **Each call that sleeps there has it too** (see below) |
| **`Face`** | one gate with what the socket shows | the socket, its way, and whoever watches. A face has no reference to anything, so there is no circle |
| **`Way`** | two halves. Each has a turn, pages, a line of readers and a line of writers | both sockets, or the listener as long as nobody has accepted |
| **`Listener`** | the queue of connections, and the door: those who came when the queue was full | its socket, the table, and a connect that is looking at it just now |

**A way knows no address and no port.** Those belong to the sockets. So a Unix socket, which has a name instead, can use ways and listeners as they are.

**What a program has between `socket` and `connect` is a socket with a face** and nothing else. It becomes one of three things: bound, listening, or connected. Once connected it never becomes anything else. A listener can stop listening and begin again *(`tcp_halves`)*, and a socket whose connect was refused can try elsewhere *(`tcp_connects`)*. A connected socket that is told to forget its peer (`AF_UNSPEC`) breaks the connection off on Linux, and can connect anew *(`tcp_connects`)*. Here it is refused, a difference for `docs/linux.md`.

**A close ends no wait by itself.** Linux lets a thread go on that sleeps in `accept`, `recv`, `send` or `connect` while another one closes the number: a client still gets in, bytes still come, and all that the sender had is still sent *(`tcp_sleepers`)*. So a call has the open file for as long as it runs, sleeping or not. The socket goes with the last of them, and that is a number or a call. Until then a listener listens and keeps its port. If a call is the last one, its end is the close, also if the end is a kill. So step 3 of section 6 mustn't sleep there either. The close of the number only takes the number away, and no call has to know whether others are in there. `way_sketch.rs` tries it *(`a_call_has_the_socket_too`)*.

**On Windows a close does end what waits** *(Windows)*. So the core has both: a socket can be told to end its waits, and then each of them comes back with "ended", once. The NT personality says so when the last handle of a socket goes, and Linux never does. A second handle keeps the socket as it is. **What waits at that moment makes it a break:** each call that is sent away says so at its face before it leaves, and the last one ends the connection in the same way *(Windows)*. If a program cancels its calls first, the close is clean. **A program that ends with a socket open breaks it off as well,** also if nothing waits and everything is read *(Windows)*. On Linux that is a close like any other. So whoever lets the last handle go says `breaks_off_when_it_goes` first. Nobody sees that word before the last one has gone, so it needs no hold together with the going.

**An accept makes the socket,** from memory that it took before it looked. Windows wants the end for an accept to be there before the connection *(Windows)*. That is its own object, with an empty place for a `Socket`. The accept fills that place, and if the object is closed before, the accept ends. So the core needs no second kind of accept.

### What of a pipe is used again

| Of `pipe.rs` | For a stream |
|---|---|
| The turn: one reader or writer at a time looks and copies, and never waits for the other side in it | the same, one for each half. So a read and a write at one end never wait for each other |
| The line: only the first one sleeps, and it owns nothing by that. Whoever comes to the front looks before it sleeps | the same |
| The ring of pages, counted by `Held` | the same, but for two things: it fills each page to its end, and it grows |
| The rest of a wake, in portions, after the turn | the same |
| `Seen`, one gate for each side | **not.** A stream has one gate for each end (rule 1) |
| Short writes go in whole | **not.** A stream makes no such promise |
| Who has the other end: `others_gone`, yes or no | **not.** There are three answers: open, ended, broken |

So the first piece takes the turn and the lines out of `Pipe`, and lets a small trait say where a turn shows what it leaves behind. A pipe says "two gates", a way says "two faces". **Nobody writes a second copy of that code,** and the pipes' mistakes go on guarding it.

### Where it lives

`carrick-net`, above the kernel, as the list of crates in `DESIGN.md` has it. It is `no_std`, and names neither Linux nor NT. What moves out of `Pipe` stays in `carrick-kernel`. The operations that end later (`operations.rs`) know a trait for an end, `OpEnd`, because the kernel may not name `carrick-net`.

## 4. What a face shows

```rust
pub struct Shows {
    phase: Phase,          // New, Listens, Connecting, Connected, Refused
    bytes: There,          // something to read, or a connection to accept
    room: There,           // at least a third of the most is free
    comes: Direction,      // Open, Ended, Broken: what the other side did
    goes: Direction,       // the same for what we send
    unheard: Unheard,      // what went wrong, as long as nobody has been told
    has_gone: bool,        // nobody has this socket any more, by a number or in a call
    ends_waits: bool,      // whoever waits here goes (Windows)
    breaks_off: bool,      // its end is a break, whoever is the last one (`SO_LINGER` with 0 seconds)
    bytes_came: Times, room_came: Times,  // news, for whoever waits for the next one
}
```

- **A direction changes once, and the first one stays.** If the other side has ended cleanly and the connection breaks later, reading still says "the end", and only sending says "broken" *(`tcp_breaks`)*. So a break reaches each direction that is still open. If both have ended, nobody hears of it.
- **Bytes that had come before a break stay there.** Linux gives them out first and then says ECONNRESET *(`tcp_breaks`)*. On Windows they are lost *(Windows)*. So whoever reads says which of the two it wants, and the core does both.
- **Whoever ends its own reading** hears the end as soon as nothing is there. Bytes may still come, and can be read *(`tcp_halves`)*. So "no byte after the end" holds for a sender's end, not for this one.
- **"Broken" is a state, and never used up. What went wrong is told once** *(`unheard`)*. On Linux a read says ECONNRESET, and the next one says the end *(`tcp_breaks`)*. That is in the face too, set in the hold that breaks it and taken out in the hold that tells it. So two threads that ask at once don't both get it. It says more than the state does: whether the other end had ended before, that nobody has listened, or that this end has called its connect off. A system that tells errors by the state alone never takes it out.
- **Whoever looks and whoever waits ask the same function.** `poll` gives the face what was asked and its own look, and the wait goes by that. When the two were apart, a look found something in a new socket and the wait didn't, and a thread slept for ever beside a refused connect.
- **Room shows once a third is free,** as on Linux, where `poll` was silent until 0.9 of 2.6 MB had been read *(asked once)*. Whoever writes and doesn't sleep uses any free page. Nobody can sleep for ever by this: a reader that has taken all has freed all.
- **What is news** *(`tcp_signs`)*: each piece that comes, also if nobody has read the one before, and each connection that gets into the queue. Who watches for both directions then hears of the room as well, because an edge tells all that is so. It's no news that the other side has read something, unless there was no room before. An end or a break is news once, and telling the error makes none.

## 5. The locks

| Level | What for |
|---|---|
| `PositionL`, sleeps | the line of readers, of writers, of those who accept |
| `NameL`, sleeps | "what this socket becomes": one `bind`, `listen` or `connect` at a time. Its holder waits only for memory |
| `StreamL`, sleeps | the turn of one half. Its holder copies, and waits only for memory |
| `ObjectL`, short | a face, a listener, a socket's claim, the table of ports |

**No new level is needed.** Whoever has one of the short locks takes no other. That is already the rule for `ObjectL`, and the compiler holds it. So everything that touches two of them happens in two holds, and section 6 says in which order and why that is enough.

- Nobody holds `NameL` while it waits for a queue to have room.
- A turn of a half is never held together with the other half's.
- No memory is asked for under a short lock. A connect takes the way, the other face, its places in the queue and at the door, and its port's place before it looks at the listener.

## 6. Each wait, and who wakes it

| Who waits | Where | Who wakes it |
|---|---|---|
| A reader, for bytes | the other end's turn shows `bytes` at its face | each turn that puts bytes in; an end; a break; its own `shutdown` |
| A writer, for room | at its own face | the turn of a reader that frees enough; a break; its own `shutdown` |
| An accept | at the listener's face, first in its line | a connect that gets into the queue; the end of the listening |
| A connect that found the queue full | at its own face, until it isn't `Connecting` any more | whoever lets it in from the door; the listener's end |
| `poll`, `epoll`, a port of completions | the same gates, as watchers. They take nothing and are in no line | the same turns, 64 in one hold and the rest after the turn, as for pipes |
| A signal, a kill, a time limit | any of them | as for every wait today |

**Nobody waits at a listener for room.** A connect that finds the queue full stands at the door as an object, not as a thread. An accept that takes one out of the queue lets the first from the door in, in the same hold. So a connect that mustn't wait, one that sleeps and one that is watched by `epoll` are the same thing, and nobody has to pass a wake on.

### The orders that matter

1. **Connect.** All that it needs is there. **One hold of the socket's face decides what the socket becomes.** Only one that is new, whose connect was refused, or that has stopped listening begins to connect or to listen. All else in the face begins anew then, but for the counts. The face says so in that hold, and everybody else hears "already" *(Linux: EALREADY while it connects, EISCONN after that and for a listener, `a_port_after_a_stop`, #5904)*. A `listen` that hears it gives the new claim on its port back. Then, in one hold of the listener: if it is over, look in the table of ports once more, because another one may be there for all addresses; if there is room, into the queue; if not, the caller's choice, "full" (Windows) or the door (Linux). If the table has nobody, "nobody listens". After the hold the face says `Connected`. **A `listen` that makes the queue longer** makes it longer bit by bit, and lets in as many in the same hold, as an accept does. So there is never room while somebody stands at the door. After the listener's end it lets in nobody.
2. **Whoever takes a connection out of the queue has told its client first.** The client's face may still say `Connecting` when the accept is faster. So the accept says `Connected` there too, before it gives its socket away. It has a free descriptor before it takes the connection, so none is lost for lack of one. Saying it twice changes nothing. Otherwise a client could get bytes on a connection that it doesn't have yet.
3. **Close.** It can't sleep, so it can't take a turn. In one hold of its own face it looks whether bytes are there, and says with `has_gone` that nobody is here any more. Then, in one hold of the other face, it says what follows. If nothing was unread, that is `comes: Ended`. If something was, or if the socket says that it breaks off, each direction that is still open is `Broken`.
4. **A write into a half whose reader has gone.** At the end of each turn the writer shows `bytes` at the reader's face. If it finds `has_gone` there, and its bytes, it says at its own face **that each direction that is still open is broken.** That write still counts as done. Since 3 and 4 hold the same face, whoever comes second sees what the first one left. If the writer is faster than the closer's second hold, it reads a break and not the end. That's right: a write beside a close may as well have come before it. So nobody has to know how the other end has closed. It says so of both directions. If it spoke only of its own sending, a program that mustn't wait could hear "broken" from a write and then "nothing yet" from a read, until the closer comes to its second hold.
5. **`shutdown` for sending takes the turn of its half,** and shows the end at its own face and then at the other one. The other way round, whoever hears of the end could close and break the direction first, and a writer here would hear of that. So no byte can come after the end, whatever another thread is writing just then. Writers of its own that sleep wake up.
6. **A listener that stops** leaves the table of ports first, and is over after that, in one hold of its own. Nobody comes in any more then. Both happen before the call returns, so its port is free by then. The other way round, a client could find that it's over, find it in the table again, and be refused although another one listens for all addresses. Whoever takes the listener out of its socket ends it, and there is only one: a stop, or the last who has the socket, and each call counts there. Then, in portions, **those in the queue hear a break, and those at the door hear "nobody listens"** *(`tcp_backlog`: ECONNRESET and ECONNREFUSED)*. A client at the door was never connected, so its face goes from `Connecting` to `Refused`, and with it both its directions are over. The queue and the door are two lists, and each has its own word. **The portions belong to the thread that ends it,** as with a pipe's end (`NextPart`): a close can't pause, so the thread does them before its next long sleep or the end of its call, and nobody is woken for it. **The server's end of somebody at the door goes in silence:** it would tell the client of a clean end, and there never was a connection. So whoever refuses a client says that first at the server's face, which nobody else ever gets, and that end looks there as it goes. **An end can come before the `listen` has returned,** because clients can. It leaves word that it was there, and the `listen` ends the listener itself before it returns, and has the port again if it was a stop. **Except in the middle of a first `listen`:** a stop that comes then only leaves word, and the `listen` does it before it returns. Until that, somebody may still get in, and hears a break. So a personality lets a `listen` and a stop of one socket take turns, and N5 does that with the socket's turn.
7. **A client that gives up at the door** takes itself out, in a hold of the listener. If it isn't there any more, it has been let in, and this is an ordinary close.
8. **A `shutdown` on a socket that connects** ends the connect, whichever direction it names, as step 7 does. Whoever sleeps in the connect hears a break, and the socket is as good as new *(`tcp_sleepers`: ECONNRESET, and `poll` says what it says of a new one)*.
9. **What a listener's face shows comes after the hold of its queue.** So two words may come in the wrong order. The queue counts its changes and who came, and the face drops what is older. An accept that has found nobody waits for something newer than the change that it saw. **The last word is that nobody is there,** whatever the queue still has: those clients hear of the end, and nobody will accept them. Otherwise `poll` would say of a stopped socket for ever that somebody waits. And whoever breaks a connection in the queue says too that it was connected, because its client may not have heard that yet.
10. **An accept that can't say who has come** closes the connection that it has taken. Linux says EFAULT, the client reads a clean end, and the next accept gets the next one *(`tcp_echo`)*. That is the personality's part: the core has given the socket away by then, and the personality drops it.
11. **A listener that begins again** is a new one, with the same face *(`tcp_halves`)*. Nobody from before is in there. Its queue goes on counting from what the face has, its changes and who came, also after a connect that was refused. Otherwise the face takes each word for an old one, or a client is no news. Once a listener is over its queue never changes again, so no late word of it reaches the next one. **An accept of the old one may go to sleep only now,** when the face says again that the socket listens and nobody is there. So the face says since which change it has been what it is, and whoever has looked before that is told. Whether the port stays with the socket meanwhile is the personality's to say: Linux keeps one that the program has named, also for a connect after that, and lets go of one that it chose itself. `poll` says of a stopped one what it says of a new one *(`a_port_after_a_stop`, #5904)*.
12. **Whoever speaks at a face does so for one of its lives:** for what the socket has become since one change, such as one connect. A socket whose connect was refused may connect anew, and an end of the first try may still be somewhere, about to say "nobody is here any more" or that it breaks. So an end keeps the change that began its connect, and each word of it is compared with that in the same hold that says it. If the socket has gone on to something else, nothing is said. Looking first and speaking in a later hold isn't enough: the next connect fits in between.

13. **Whoever finds a listener in the table of ports makes it listen.** The table alone decides whether a socket listens. The first client may come while the `listen` is still on its way, and whoever watched the socket before hears of that one, once. So the client opens the queue in the hold in which it lines up, and an accept hears "it doesn't listen" only while nobody has ever come. If only the `listen` opened it, a watcher could be told of a client and then be refused, and the client would stay there until another one comes.
14. **A call from before, and a socket that connects anew.** Its connection has broken, and another thread has heard that. So each question at a face says for which life it asks, and the hold that looks at everything else, and puts the sleeper into the line, compares that first. A life that is over counts as a broken connection, and its error has been told. Whoever waits is woken by the break, and by the next `begins` too: a break wakes in portions, and its last ones may come after that.

**What stays in a half after a break** goes with the next turn there, or with the way. It counts until then.

## 7. Ports

**One table for each network namespace,** whoever's programs are in it. Who asks for a port says an address, a port or 0, and what it lets pass:

- the same address and port a second time,
- an address beside the one for all addresses,
- the same port in the other family.

These are data and no callback, because the table looks at them under its lock. **A claim is good if both sides let it pass,** the one that is there and the one that comes. So each personality gets its own rule, and neither knows the other's. `listen` asks again, but only those that listen already, because Linux lets two sockets share an address with `SO_REUSEADDR` until one of them listens *(asked once)*. Two that listen never have the very same address, whatever both let pass. A claim for `::` also says whether it takes IPv4: only then does it meet claims of the other family.

- **The table has numbers, not lists:** for each port, and for each address there, how many claims let what pass, and the one that listens. So a hold takes the same few steps with one claim and with ten thousand.
- **Who counts at a port:** whoever is bound there, whoever listens, and each accepted connection until its socket closes. Linux refuses a second `bind` while such a connection lives, unless `SO_REUSEADDR` is set *(asked once)*.
- **A claim is given back by the close itself, and never by a reference that goes.** Otherwise a connect on another CPU, which still looks at the listener, would keep the port for a moment, and the next `bind` would fail now and then.
- **A closed port is free at once.** Linux blocks it for a while if the server closed first *(asked once)*, against packets that come late. Here none can. Windows asks for the same. A difference for `docs/linux.md`.
- **Each connection has a port of its own at the side that connects.** So a network has about 28,000 at a time with Linux's range. Linux gives one port to two connections if they go to different places. A difference for `docs/linux.md`, until somebody needs more.
- **Port 0** and a connect without a port get the next free one of the personality's range. The table knows its rows of taken ports. So the search is two looks at most, from behind the last port found to the end of the range and then from its beginning, and both are in one hold with the claim. "No port left" is true at that moment.
- **A connect looks for the very address first,** and then for the listener for all addresses.

**Addresses.** One type with two kinds, IPv4 and IPv6, from the first day. All of `127.0.0.0/8` is ours, and `::1`. A connect to `0.0.0.0` goes to `127.0.0.1` *(asked once)*. Everything else is "not an address of ours". Linux says EADDRNOTAVAIL for `bind`, and ENETUNREACH for `connect` in a container without a network *(asked once)*. Slice 8 changes that.

## 8. Ends, and what counts

### What ends when

| What goes | What happens |
|---|---|
| A thread in a call | Its wait ends. Bytes that have moved stay moved. It has no turn and no place in a line afterwards. A connect at the door goes on without it after a signal *(`tcp_connects`: EINTR, then EALREADY. With SA_RESTART it sleeps on)* |
| A program | Its files close, in any order. So it's the same as a close: with something unread the other side hears a break, otherwise the end *(`tcp_breaks`, both)* |
| A program between two steps of a connect or an accept | The connection is there or it isn't, by the one hold of the listener. A connection that an accept has taken and not given away yet is closed by whoever has it |
| A socket that several programs have | Nothing, until the last handle goes, and the last call that is in it *(`tcp_sleepers`)*. Operations belong to the socket *(Windows)* |
| A container | Its programs go, in portions, and with them their sockets. There is no second way |
| A network namespace | Nothing is left to do. Its table is empty, because each socket has kept it. It checks that |

### What counts for a container, and every limit

| What | Counts for | Limit |
|---|---|---|
| Bytes on their way | the container of the program that wrote them, page by page (`Held`) | for each half, 2.5 MiB to begin with. Linux took 2.6 MB from a writer that nobody read *(asked once)*. `SO_SNDBUF` makes it smaller |
| The list of a half's pages | the same | it begins with 16 places, as a pipe does, and doubles as long as a writer finds it full |
| A socket, a way, a listener | the container of the program that made it. They are small, so they share a `Purse` | the files that a program may have open |
| A connection that nobody has accepted | whoever connected | the queue: as `listen` says, at most 4,096. Linux takes one more than it says *(`tcp_backlog`)*, and that one is Linux's to add |
| Those at the door | whoever connected | each is an open socket of its own program |
| Files on their way between Unix sockets (N5b) | the container of the program that sent them: each of them, and its place in the list | once more are on their way in the container than the sender may have open (`RLIMIT_NOFILE`), the next message is `ETOOMANYREFS` |
| Ports | nobody | 65,535 for an address, and for port 0 the range: 32768 to 60999 on Linux *(asked once)*, 49152 to 65535 on Windows *(Windows)* |

No hold takes more than 6,000 steps: 64 watchers, 16 of a queue that ends, or 64 ports of a search in one.

A connect that finds no memory fails before anybody has heard of it. A write that finds none ends with an error if nothing of it is in, and otherwise with what is in. It never sleeps for that, because no reader may ever make room. A half whose list can't grow goes on with the room that it has.

## 9. What is the core's, and what is Linux's

| The core | Linux's part |
|---|---|
| new, bind, listen, connect, accept, read, write, look at bytes and leave them, end a direction, close, break off, both addresses | the calls with their relatives: `accept4`, `sendto`, `recvmsg`, `sendmsg`, `read`, `writev`, `shutdown` and so on |
| six words: **the end, a break, nobody listens, full, the address is taken, not an address of ours** | which `Errno` each is, which call tells it, that an error is told once, and SIGPIPE |
| what each side lets pass at a port | `SO_REUSEADDR`, `IPV6_V6ONLY`, and the range of free ports |
| one most for each half | `SO_SNDBUF`, `SO_RCVBUF`, and what they say afterwards |
| break off | `SO_LINGER` with 0 seconds |
| what a face shows | what `poll` and `epoll` call it |
| – | options that only have to be remembered: `TCP_NODELAY`, `SO_KEEPALIVE` with its three times |
| – | `sockaddr`, `fstat` of a socket, `/proc/sys/net/core/somaxconn`, `/etc/hosts` |

The switches `sockets` and `internet` are there already. `carrick-net` is the first crate that can be left out of a build (section 7 of `DESIGN.md`), and the last piece does that.

**Who gives a process its network?** Both personalities need the same one, and the container of the core can't name `carrick-net`. So whoever launches makes it and hands it to the first process's role. A fork passes it on, and a program that joins the container gets it from the same place as its mounts.

### What Linux has to be asked first

**These have records from both CPUs.** All of them talk over loopback only, so they say the same with a network and without one.

| Program | What it asks |
|---|---|
| `tcp_echo` | both addresses, pieces, the end in both directions, who inherits what at an accept (`O_NONBLOCK` isn't) |
| `tcp_breaks` | each way to break, in each order of read, write and `SO_ERROR`; bytes before a break; a killed program |
| `tcp_halves` | `shutdown` of each direction. Reading after `SHUT_RD` still gives bytes that come later |
| `tcp_backlog` | how many fit, a full queue, a listener that goes with some in the queue and at the door |
| `tcp_binds` | every pair of two addresses, with and without `SO_REUSEADDR`, listening or not, with a living connection |
| `tcp_connects` | refused, in progress, again, already, a signal in the middle, `SO_SNDTIMEO` |
| `tcp_sleepers` | what a thread hears that sleeps in `accept`, `recv`, `send` or `connect` when another one closes the socket or ends a direction, or the other end goes |
| `tcp_signs` | what `poll` says in each state, and what an edge of `epoll` is |

**Not in a record yet:**

- IPv4 into a listener at `::`, its addresses, and the pairs of binds between the families. Before N8.
- How much room there is, and when `poll` says so again; the range of free ports; what Linux says for an address outside. These depend on the machine and its settings. The room of ours is a choice, and a test holds it.
- A port after the server has closed first. Here it's a difference on purpose (section 7).
- When a connect at a full queue gives up by itself. tcp(7) has a time for that, about two minutes. We wait for ever, or until the program's own limit: a difference for `docs/linux.md`, until something needs it.

### What five real servers ask for

Traced in Docker with official images pinned by digest (`nginx:1.27`, `redis:7.4`, `python:3.13`, `golang:1.24`, `node:22`), client and server on one machine over `127.0.0.1` and `::1` only (`strace -f -c` and `-s 256` on Linux 6.12 x86-64; script and full output in [#5840](https://github.com/carrick-sh/carrick/issues/5840#issuecomment-8272952402)). Each "tried" refusal below was verified in Docker with `--security-opt seccomp=...` (or an empty `tmpfs` over `/proc/sys/net/core`). Calls and files that none of the five asked for (such as `/proc/net/*`, `AF_NETLINK`, legacy `accept`, `sendmmsg`, `recvmmsg`, `sendfile`) are left out.

| Call, option or file | Flags / values | Family | Cases | Piece |
|---|---|---|---|---|
| `socket` | `SOCK_STREAM`, optional `SOCK_CLOEXEC\|SOCK_NONBLOCK`, `IPPROTO_IP`/`IPPROTO_TCP` | `AF_INET` / `AF_INET6` | all 5 | **N5** / **N8** |
| `socket` | `SOCK_STREAM\|SOCK_CLOEXEC\|SOCK_NONBLOCK`, `IPPROTO_MPTCP` | `AF_INET`, `AF_INET6` | go | **says no** (`EPROTONOSUPPORT`; Go probes once at startup and falls back to TCP; tried) |
| `socket` + `connect` | `SOCK_STREAM\|SOCK_CLOEXEC\|SOCK_NONBLOCK`, `/var/run/nscd/socket` | `AF_UNIX` | nginx+curl, python | **says no** (`EAFNOSUPPORT`; glibc falls back to `/etc/nsswitch.conf` and `/etc/hosts`; tried) |
| `socketpair`, `sendmsg`, `recvmsg`, `ioctl(FIOASYNC)`, `fcntl(F_SETOWN)` | `SOCK_STREAM`, `0` (nginx master/worker channel) | `AF_UNIX` | nginx+curl | **N5b** (owner, 2027-01-01: nginx needs it as it comes; `socketpair` refused with `EAFNOSUPPORT`: `master_process on` serves nothing, `master_process off` serves 200; tried) |
| `bind` | `127.0.0.1` / `::1`, fixed port or `0` | `AF_INET` / `AF_INET6` | all 5 | **N5** / **N8** |
| `listen` | backlog `5`, `511`, `4096` | `AF_INET` / `AF_INET6` | all 5 | **N5** / **N8** |
| `accept4` | `SOCK_NONBLOCK`, `SOCK_CLOEXEC`, both; addr or `NULL` | `AF_INET` / `AF_INET6` | all 5 | **N5** / **N8** |
| `connect` | `0`, `EINPROGRESS`, `ECONNREFUSED` | `AF_INET` / `AF_INET6` | all 5 | **N5** / **N8** |
| `getsockname`, `getpeername` | – | `AF_INET` / `AF_INET6` | nginx+curl, python, go, node (`getpeername`: nginx+curl, go) | **N5** / **N8** |
| `getsockopt` | `SOL_SOCKET`, `SO_ERROR` | `AF_INET`, `AF_INET6` | nginx+curl, redis, go, node | **N5** |
| `setsockopt` | `SOL_SOCKET`, `SO_REUSEADDR` (`[1]`) | `AF_INET`, `AF_INET6` | all 5 | **N5** |
| `setsockopt` | `SOL_TCP`, `TCP_NODELAY` (`[1]`) | `AF_INET`, `AF_INET6` | all 5 | **N6** |
| `setsockopt` | `SOL_SOCKET`, `SO_KEEPALIVE` (`[1]`), `TCP_KEEPIDLE`, `TCP_KEEPINTVL`, `TCP_KEEPCNT` | `AF_INET`, `AF_INET6` | nginx+curl, redis, go, node (`TCP_KEEPCNT`: redis, go, node) | **N6** |
| `setsockopt` | `SOL_IPV6`, `IPV6_V6ONLY` (`[1]` and `[0]`) | `AF_INET6` | nginx+curl, redis, go, node | **N8** |
| `sendto`, `recvfrom` | `0` or `MSG_NOSIGNAL`, `addr=NULL` | `AF_INET`, `AF_INET6` | nginx+curl, redis, python (`MSG_NOSIGNAL`: nginx+curl) | **N5** |
| `read`, `write`, `writev` | stream I/O directly (`go` and `node` use no `sendto`/`recvfrom`) | `AF_INET`, `AF_INET6` | all 5 (`writev`: nginx, node) | **N5** |
| `shutdown` | `SHUT_WR` | `AF_INET`, `AF_INET6` | python | **N5** |
| `ioctl` | `FIONBIO`, `FIOCLEX` | `AF_INET`, `AF_INET6` | nginx+curl, node (`FIONBIO`); python (`FIOCLEX`) | **N5** |
| `fcntl` | `F_GETFD`, `F_SETFD FD_CLOEXEC`, `F_GETFL`, `F_SETFL O_NONBLOCK`, `F_DUPFD` | `AF_INET`, `AF_INET6` | all 5 | **N5** |
| `poll`, `epoll_*` | `POLLIN`/`OUT`/`ERR`/`HUP`; `EPOLLIN`/`OUT`/`RDHUP`/`ET` | `AF_INET`, `AF_INET6` | all 5 (Go and Node use `epoll` and never `poll`) | **N6** |
| `/proc/sys/net/core/somaxconn` | default listen backlog (`4096`) | – | redis, go | **N5** (if missing: both Go and Redis still serve cleanly; tried) |
| `/etc/hosts`, `/etc/nsswitch.conf`, `/etc/resolv.conf`, `/etc/host.conf` | local name resolution | – | nginx+curl, python, node | container image (Go skips them for numeric `127.0.0.1`/`::1`) |

## 10. The models, before any code

Each is a sketch that loom runs in every order, first without the kernel's types, as `pipe/model.rs` is. Once the code is there, it runs the file itself. The sketch of a connection is `crates/carrick-net/tests/model/way_sketch.rs`. It takes a hold as one step and goes through every state by itself, without loom, so it can try each pair of calls.

| Model | Who meets | What must hold |
|---|---|---|
| `a_close_beside_bytes` | a close, a writer in its turn, a reader at the writer's end | a byte that nobody has read breaks the connection, exactly once. No break without one. After a clean close reading says the end, whatever the order. Nobody sleeps on |
| `the_end_of_a_direction` | `shutdown`, a writer in its turn, a writer that sleeps, a reader | nothing comes after the end, and both writers hear it |
| `one_gate_for_both` | a break beside a thread that reads and then writes | it never hears "broken" from one direction and "go on" from the other |
| `a_queue_and_a_door` | two connects, an accept, room for one | each is connected once. Nobody stays at the door while there is room. No client has bytes before it is connected |
| `a_queue_and_a_door`, `a_listener_goes` | a connect, an accept, the listener's end, a client that gives up, a queue that gets longer | each connection is accepted or hears a break, whoever stands at the door hears "nobody listens", and nobody hears two things or none |
| `a_listener_begins_again` | a stop and a `listen` of one socket, a connect, an accept, a queue that gets longer, the last close | nobody from before is in the new queue, each client is news, and the port is free after the last one |
| `a_close_beside_a_sleeper` | a close, a reader that sleeps, bytes from the other end | the reader gets them, and only then the connection ends. If the close is to end the waits, the reader comes back once, and no byte is lost in silence |
| `who_has_the_port` | two binds, a listen, a close, a connect that still looks | at most one gets it. After the close the next bind gets it, always |
| `a_watcher_from_before` | `epoll` on a new socket; then a connect that is let in, and bytes, or a `listen`, and whoever comes | it hears of each change, or sees it when it looks |
| `operations` | a receive, a send, a byte, a break, a cancel, the last handle | each operation ends once and says how much it has moved, no byte is lost or comes twice, and the other end hears a break only if somebody was cut off |
| `operations` | an accept or a connect, a client, a cancel, the end of the program or of the listener | whoever was let in is told to the program or hears a break, and a socket whose connect was cancelled shows no connection |

## 11. The pieces

Each is a pull request or two, with its models first. Each is right by itself.

| Piece | What | Needs |
|---|---|---|
| **N0** | The records of section 9 | – |
| **N1** | The turn and the lines come out of `Pipe`. Nothing else changes | – |
| **N2** | `carrick-net` with faces and ways: two ends that are connected from birth | N1 |
| **N3** | Addresses and the table of ports | – |
| **N4** | Listeners: queue, door, connect, accept | N2, N3 |
| **N5** | Linux's calls over IPv4, sleeping or not, with `SO_REUSEADDR`, `SO_ERROR` and `SO_LINGER` | N4, N0 |
| **N5b** | `socketpair(AF_UNIX, SOCK_STREAM)`, with what nginx's master and workers do with it. nginx itself serves once N6 is there | N5 |
| **N6** | `poll` and `epoll`, the other options, peeking, `sendmsg` and `recvmsg` | N5 |
| **N7** | A stream as the second user of operations that end later | N4 |
| **N8** | IPv6: `::1`, and `::` for both families | N5 |
| **N9** | The demonstration, the stress, the counts, Docker, and a build without it | N6, N8 |

**The longest chain** is N1, N2, N4, N5, N6, N9. N0 and N3 go beside N1 and N2, and N7 and N8 beside N6. N8 isn't for later: Go and Node listen at `::` if they can *(inferred; the trace says it)*.

**N1. Done when** all tests, models and planted mistakes of the pipes pass unchanged, and the exact counts of a pipe are what they were. *Planted:* nothing new. A mistake that is no longer noticed means that the piece is wrong.

**N2. Done when** two toy programs send both ways at once, more than fits; each way to end or break says the right word at each side; 2,000 rounds leave as much as 1,000; and memory may be missing at each place. *Planted:* a close that doesn't look for unread bytes; a write that doesn't see that the reader has gone; a break that reaches one direction only; a `shutdown` without the turn; an end that hides the bytes before it; a break that takes the place of an end; a page that isn't counted; a close that ends the connection under somebody who sleeps there; room that shows too late for a writer that sleeps.

**N3. Done when** every pair of claims gives the same answer in both orders; the last free port is found, and one more says so; and the hold is at most 6,000 steps with every port taken. *Planted:* only one side is asked; the last look keeps the port; the search stops at the last port of the range; the listener for all addresses comes before the very one.

**N4. Done when** the toy programs meet, also with a queue for one and many at the door; a listener with a full queue ends in portions; and a kill at every step leaves nothing behind. *Planted:* an accept that lets nobody in; a client that hears of its connection too late; a listener that takes one more after its end; a client that gave up and is still accepted as if it waited; a client at the door that hears a break; the rest of a queue is forgotten; a full queue that refuses whoever wanted to wait.

**N5. Done when** `tcp_echo`, `tcp_breaks`, `tcp_halves`, `tcp_backlog`, `tcp_binds`, `tcp_connects` and `tcp_sleepers` agree with their records on both CPUs, and a round trip asks nothing of the host. *Planted:* an error that is told twice; bytes lost before a break; no SIGPIPE; an accepted socket that inherits `O_NONBLOCK`.

**N5b. Done when,** in two steps. After N5: `unix_pair_told`, `unix_rights`, `unix_rights_full` and `unix_pair_signs` agree with their records on both CPUs, and 2,000 pairs with a descriptor on its way leave as much as 1,000. `sendmsg` and `recvmsg` come with it, for these pairs, and N6 gives them to TCP. After N6, which has `epoll` and `TCP_NODELAY`: `unix_pair` agrees too, and nginx as it comes, with its master and with one worker and three, serves, loads its settings again and stops, as in Docker. *Planted:* a descriptor that is lost when its reader takes only bytes; one that stays open when both ends have closed; a ring that is let in; a read that goes on past a message with a descriptor; a descriptor that stays there after its message found no room; SIGIO for whoever reads. Section 13 has the page.

**N6. Done when** `tcp_signs` and `epoll_edges` agree with their records. A byte to a process that waits at an `epoll` set, and back, costs the counts that a pipe has in the table of section 7 of `DESIGN.md`, or the difference is explained. *Planted:* room that is never news; a listener that shows nothing; a watcher from before the connect, or from before the `listen`, that hears nothing.

**N7. Done when** the echo runs with operations only, in the model and with the toy personality, and a cancelled send says how much is in. From the Windows side:

- A receive of 0 bytes takes nothing, and ends when bytes, an end or a break are there. Several may end on the same byte. Pipes have this already, and the trait keeps it.
- An operation says when it is made whether it wants the bytes before a break, because the break may come long after.
- The close of a socket ends each operation that waits there, once. An accept that waits ends without a connection when its listener closes. That close is a break for the other side if an operation still waited, if bytes are unread, or if the personality breaks off.

**How it is built** (`crates/carrick-net/src/ends.rs`):

- **A side has the socket's face, and no connection.** Each operation has a count of its own on the connection or the listener, and lets go of it as it leaves its row (`OpEnd::is_left_by`). So a program that hears of its end late keeps nothing open.
- **What an accept or a connect gets belongs to the operation** until whoever hears of its end takes it. If nobody does, because the program has gone, it goes too: the client hears a break, and its port is free. A connect at the door is called off.
- **The rows of `operations.rs` stay as they are.** Who is next, who is cancelled and who is told is the same for a pipe and a socket.
- **Nobody new wakes anybody.** All news comes at the face.

*Planted:* a receive that is over and keeps its connection; a break that nobody tells the other end; a program that goes and cuts off what another one still has; an accept that waits for the next client beside one who has come; a connection that is lost with its accept; a connect that stays at the door without its program, or that takes the next connect's answer for its own; a cancelled connect whose socket says "connected"; an accept that forgets that it has found nobody.

**N8. Done when** the programs of N5 pass over `::1`, and IPv4 reaches a listener at `::` unless it says `IPV6_V6ONLY`. *Planted:* `IPV6_V6ONLY` that is only remembered.

**N9. Done when**

- a web server and its client give the same output as in Docker, on KVM and on a Mac, with no `UnknownCall`,
- a Linux and a Windows program have talked to each other in one machine, as soon as the Windows side can,
- the stress has scenarios with connects, accepts, breaks and kills,
- a round trip and a long stream are compared with Docker. Whatever takes more than four times as long has an issue with its number,
- the smallest kernel is built without `carrick-net`, and runs.

## 12. Where I'm least sure

1. **One gate with two kinds of news.** An `epoll` entry that waits for bytes and for room stands there once. What counts as news for it must be right in both directions. `tcp_signs` has what Linux says, and the last model tries it.
2. **How much room.** 2.5 MiB copies one answer of Linux, where it also depends on the size of the writes. Many connections that nobody reads can hold a lot of their own container's memory. N9 measures whether a smaller most is as fast.
3. **Two copies for each byte,** from the writer into a page and from there to the reader, as in a pipe. One copy straight across would need both programs' memories in one hold. Nothing is done before a trace asks for it.
4. **The table's lock** is one for the whole network. A client that connects anew for each request takes it twice or three times. N9 looks at it in a trace.
5. **`AF_UNSPEC`, a socket that connects to itself, and the end of a wait at the door** may be used by a test of Go or Node. The trace will say.

**Stop and decide first** if a short lock has to be held together with a second one; if a close needs to sleep; if a connect needs a timer to be right; or if the operations need a rule that pipes don't have.

## 13. A pair of Unix sockets for nginx (N5b)

The owner decided on 1 January 2027 that it comes straight after N5, and not in slice 7. **It is only this:** `socketpair(AF_UNIX, SOCK_STREAM)`, `read`, `write`, `sendmsg`, `recvmsg`, `close`, `FIONBIO`, `FIOASYNC`, `F_SETOWN` and `epoll`. A name, `listen`, `connect`, datagrams, and who the other side is stay in slice 7. There `socket(AF_UNIX)` begins to work too. Until then it says no, as now.

### What nginx does

Traced with `bpftrace` in Docker, with `nginx:1.27` on Linux 6.12 on x86-64: start, load the settings again (SIGHUP), and stop (SIGQUIT).

- **Yes, it passes descriptors through the pair,** with one worker as well. Each time a worker starts, the master sends every older one a message of 32 bytes with one descriptor: the master's end of the new worker's pair. With three workers that was 15 times in one run, and 15 messages had none.
- The master makes both ends `O_NONBLOCK`, and its own end `FIOASYNC` with itself as the owner. It gets SIGIO when a worker's end closes.
- Workers wait with `epoll`, for `EPOLLIN | EPOLLRDHUP`. Each of them also makes one pair at its start, only to find out whether `EPOLLRDHUP` works.

### What Linux says *(asked once)*

| Question | Answer |
|---|---|
| A descriptor is on its way, and its sender closes | The reader still gets it |
| It's on its way, and the reader's end closes | It closes then. A pipe whose only writer it was says so at once |
| The end of a pair is on its way through its own pair, and both are closed | It isn't left behind: the same pipe says so a moment later |
| A `read`, or a `recvmsg` without room for it | The bytes come, and the descriptor is closed. `recvmsg` says `MSG_CTRUNC` |
| `aa` with one, then `bb` without | Two reads. A read ends after a message with a descriptor |
| `aa` without, then `bb` with one | One read: `aabb` and the descriptor |
| Half of a message is read | The descriptor comes with the first half |
| No bytes, only a descriptor | 0, and nothing arrives |
| 253 in one message, and 254 | Yes, and EINVAL. One that isn't open: EBADF, and nothing is sent |
| An end closes with something unread | The other one reads ECONNRESET once, and then the end |
| SIGIO at an end | For each write of the other side, for its `shutdown` and for its close. Not for what its owner reads or writes. For what the other side reads only if somebody here had found no room before |
| A message of 1,000,000 bytes with a descriptor, which goes in over several turns | The first read brings the descriptor and ends after the part that came with it. The next ones have none |
| Room for one of three descriptors | That one comes, the others are closed, and `MSG_CTRUNC` says so |
| `MSG_PEEK` | Gives a descriptor too, and the next read gives it again |

### What we do with a descriptor on its way

**The file belongs to the bytes that it came with.** It stands in a short list beside that half of the way, with its place in the stream, and keeps the open file as a table would. The list has a short lock of its own. The turn of the half can't guard it, because an end that goes can't sleep, and so can't take a turn.

1. **Somebody sends:** in their turn they put bytes in first, and then the files into the list. A reader needs the turn too, so it finds both or nothing. If not one byte found room, or could be read from the program's memory, nothing was sent, and no file was ever in the list.
2. **Somebody reads:** in their turn they take out what belongs to the bytes that they read. It goes into their table before the call ends. If the table is full or there is no room, it closes, and the bytes stay taken.
3. **The reader's end goes:** in one hold of the list it says that this is over, and takes the first files out. Then it takes out the others, a few at a time. The thread that runs finishes that, as for a listener's clients. Whoever sends after the first hold finds the list over, and keeps its files.
4. **The writer's end goes:** nothing changes for what is on its way.

The list alone says whether it's over, so it doesn't matter when the face hears of that. Files are taken out in a hold, and closed after it.

**A ring is never let in.** An end that lies in its own pair, or two that lie in each other's, would keep each other for ever. Linux looks for such rings and clears them away. We don't build that for nginx. Two rules keep every ring out:

- An end that has other ends on their way to it can't be sent.
- Nobody can send an end to one that is on its way itself. So nobody can send an end to itself.

So ends never lie more than one deep, and a ring would need two. Every other kind of file holds no files, and may always be sent. A test holds that for each kind, above all for an `epoll` set: it may watch an end, and never keeps it open.

**One number at each end is enough for both rules.** An end is free, or so many are on their way to it, or it is on its way itself, so many times. It is never two of these at once. Whoever sends first says at the receiving end "one more is on its way to you", and then at each end in the message "you are on your way". Each is a short hold of that end alone. If one of them can't, those before it take back what they said. So no lock sees two pairs. Of two sends at once that would make a ring at most one gets through, and sometimes none.

All of this is in the turn, and nobody sleeps with a mark: whoever finds no room takes its marks back before it waits. So a send that could make a ring is refused also if there is no room, and for a moment a send without room can make another one fail. The marks come before the files go into the list, because a reader's end may go at any moment, and it takes back the marks of what it finds there. Whoever takes files out of a list takes back their marks, and nobody else does. If no byte went in, or the list was over, the sender takes them back itself.

Whoever breaks a rule hears `ETOOMANYREFS`, which Linux has for too many on their way. Linux lets all of it in *(record: `unix_ring`)*. nginx never does: what it passes on is the master's end, and no worker ever sends an end to that one. This is a difference on purpose, and it stands in `docs/linux.md`. Browsers and systemd do send such ends. Slice 7 decides whether it clears rings away, before it builds names.

### How an owner hears of its end

**The end's face is the only one that says something has happened.** It counts whatever is news to a reader or a writer: bytes, room, and an end. SIGIO comes for just that. So each end has one small object for its owner. It waits at the face without a thread, as `epoll` does, and at each news it sends the signal and waits again.

- **Who owns what.** The object alone knows the owner, whether signals are wanted, what it has seen, and whether it waits at the face. One short lock has all of it. The face only knows that somebody waits.
- **Who wakes whom.** Whoever changes the face wakes the object, and by then everything can be seen that the signal is about. The object sends at the next drain point, with no lock of its own held, as an alarm does.
- **Nothing comes once the call is back that has switched it off** *(record: `unix_pair_off`)*. A program may take its handler away then, and a late SIGIO would end it. So whoever brings the signal asks the object once more, in the very hold in which the process gets it: has somebody switched it off since, given it to another one or closed the end? And whoever does one of these goes through that hold once before its call is over. What was on its way has come by then, or it finds that it's too late. That is so too if it's on again at once. News that was on its way to the last owner doesn't go to the next one: whoever takes over looks for themselves what there is.
- **Nobody leaves the face but at the socket's end.** Whoever wants no more signals is left there, and the next news finds that out. Otherwise an old wake could still be on its way while a new wait has begun.
- **Switching on takes what the face shows then as seen,** in the same hold, also if the object has waited there since an earlier time. So a wake that is still on its way tells nobody of what had come before.
- **The object keeps the face and the face keeps the object,** as long as it waits there. So the socket's end takes it away, before anything else goes.
- **The owner is a process and never only its number.** Once it has ended, nobody hears anything, whoever has the number then.

A process that gets many signals at once hears one, as on Linux. Two kinds of news are none to the owner: that it has ended its own writing, and that the other side reads no more.

### What is the core's, and what is Linux's

The core's half of a way learns one thing: something may stand beside its bytes, and a read ends after it. It doesn't know what it is. Files, messages, SIGIO and the two rules are Linux's. Only Linux uses it for now, and a pipe never pays for it.

### To settle before the code

1. **The model comes first.** It's there: `files_sketch.rs` in the models of `carrick-net` has two sends that would make a ring together, a send beside a reader's end that goes, a send that finds no room, and a read beside all of them. It tries every order, and finds each of the wrong shapes in it.
2. **Who waits if a file's close has to ask the host?** Nobody in here. The last user of an open file lets go of it at a drain point, where nobody can wait, and it's the same if that user is a list.
3. **Records from real Linux 7.0 on both CPUs** for the whole table, and for how many may be on their way at once. The last rows of the table come from a second reader's questions, on the same Linux 6.12.
