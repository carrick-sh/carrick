# Datagrams

**Of this D1 is built** (section 6): `places.rs` and `datagram.rs` in `carrick-net`. The rest is a plan. It goes on from `NETWORK.md`, with its words and marks. *(asked once)*: by hand, in Docker without a network, Linux 6.12, x86-64. Those of Unix sockets come with slice 7.

1. **A message is one thing:** bytes and sender. It goes into a queue and out of it whole, in one hold each. So there is no turn, and nobody sees half of one.
2. **Nobody waits for a reader.** Without room the message is lost, and its sender hears that it went. So does Linux on loopback: of 20,000 empty ones all went, and 238 arrived *(asked once)*.
3. **Whoever sends finds out by itself that nobody is there,** as the answer of its send. No socket tells another one of an error.

## 1. Who owns what

| Thing | What it owns | Who has it |
|---|---|---|
| **Table of ports** | who may have which port, and who gets what comes there. One for TCP and one for UDP, and a process has both. Both may have the same number *(asked once)* | as in `NETWORK.md` |
| **`Inbox`** | the messages, whom it takes them from (all, or one peer), whether it's over, and an error that nobody has heard. One short lock, so one hold decides what a reader hears | its socket, and a send that is in it |
| **`Message`** | sender, bytes, its share of the limit. It never changes | the queue, or whoever took it or peeks |
| **`Face`** | a copy of what the inbox has (something to read, an error), and room | the socket, and whoever watches |

- **The table has two things for each socket.** Its **claim** says who else may bind there. Its **place** says who gets a message: by the address, or once it's connected by the address and its peer. Several may have the same one, and the newest is in front.
- **A `connect` changes the place and never the claim,** in one hold. So no message in between finds nobody, and whoever couldn't bind beside the socket still can't.
- **A send takes the first of** the address with this peer, the address, all addresses. Linux chose the same *(asked once)*. A hold takes the same steps with one socket and with ten thousand, also when the newest goes. The memory for a place comes before, as a `Room`.
- **The rule for a shared address is a type** and no flag: `OneListener` for streams, `TheNewest` of several here. The rest of `ports.rs` serves both.
- **A `Mailbox` is the socket:** its inbox and its claim. A bind or a connect takes the claim out and puts it back. If the socket ends meanwhile, that call closes it, as a `listen` does.
- **One waker, the face.** It hears after the hold of the queue, as a listener's does. Readers stand in one line, as those who accept do, and `poll`, `epoll` and ports of completions watch. No new lock level.
- **As an operation** a receive is like an accept: what it gets goes along with it, here the sender and the full length. A send in the machine is done at once. `operations.rs` learns no rule.

**The orders that matter**

1. **Send:** make the message. If memory has to be waited for, that is here, in the call and before anything has begun. Then one look at the table, one hold of the inbox. If that is over by now, or takes only somebody else's, look at the table once more. If the next inbox is no good either, the message is **lost**, so a send always ends. **Only the table says "nobody is there"**, by a look that finds nobody.
2. **Receive:** one hold takes the message out, and then it's copied. If the program's memory is bad, the message is gone *(asked once)*. A peek takes a reference and leaves it.
3. **Connect:** first the table, then the inbox. What was there before stays, whoever sent it *(asked once)*. One `bind`, `connect`, or first send that claims a port at a time (`NameL`).
4. **Close:** out of the table, then the inbox is over, then its messages go (`Portions`). No sender hears of it.

## 2. Limits, from the first version

| What | Limit | Beyond it |
|---|---|---|
| A message | 65,507 bytes over IPv4 | EMSGSIZE *(asked once)* |
| A socket | 212,992 bytes, and each message counts 896 more than it has: one more goes in as long as what is there **before** it isn't over the limit. That makes 238 empty ones, as on Linux. `SO_RCVBUF` changes it, up to 425,984 *(asked once)* | the newest is lost |
| **A container** | 16 MiB, counted the same way, for all that its programs have sent and nobody has read. A guess. A `Purse` of its own, so that nothing else uses its limit up, and its memory is in the `Tally`. It's asked before anybody takes memory: a `Stamp`. **The sender's container counts, as for a stream, and that is meant** | the newest is lost |
| No memory | The sender waits for it, as every request does. The bytes lie in single pages | If that is refused: ENOBUFS |

**The core says "went", "lost" or "nobody is there".** Linux's side makes one answer of the first two. For the third, a connected sender hears ECONNREFUSED at its next call, whatever that is: once, before any message, and also after another `connect`. A reader that sleeps wakes for it. An unconnected one hears nothing *(asked once)*, but with `IP_RECVERR`. On Windows it hears 10054, until `SIO_UDP_CONNRESET` is off. So each socket says whether it wants to hear, and the error goes into its inbox. There is no queue of errors at first: `MSG_ERRQUEUE` says EAGAIN, a difference for `docs/linux.md`.

## 3. What programs do *(Linux: asked once)*

- **A short buffer:** the rest is gone, and the core says how long it was: `MSG_TRUNC`, WSAEMSGSIZE. **0 bytes** are a message like any other. A receive into 0 bytes takes one too.
- **A send without a `bind`** claims a port for all addresses. **`connect` to nothing** keeps a port that the program has named, and lets go of one that it didn't.
- **`SO_REUSEADDR` on both:** both have the address, and the newest gets all. **`SO_REUSEPORT`:** not at first, ENOPROTOOPT. Linux gives all of one sender's messages to one socket.
- **Broadcast:** 127.255.255.255 is EACCES without `SO_BROADCAST`, and reaches one that has all addresses. 255.255.255.255 is ENETUNREACH.
- **Multicast: no.** To join is ENODEV, to send is ENETUNREACH, as on Linux without a network. Linux can do it over `lo` if a program names that: a difference for `docs/linux.md`. TTL and loop are only remembered. It gets a piece when a program needs it.
- **`shutdown`** wakes those who read, also when it says ENOTCONN. **`poll`** always says there is room, but on the way outside.
- **IPv6** has the same types from the first day, and `::` takes IPv4 unless `IPV6_V6ONLY` is set.

## 4. Out of the machine, and names (slice 8)

**What a lookup does** *(traced, Debian 13)*: connect to port 53, `IP_RECVERR`, two questions in one `sendmmsg`, then `poll`, `FIONREAD`, `recvfrom`. Then it **connects to each address that it found, sends nothing,** and asks `getsockname` which address of its own it would use. So such a connect asks nobody, and the container needs an address of its own to answer with.

- **The host's device carries whole messages,** each behind one typed record with address and length, over two rings like a stream's. What comes in is one of two kinds: **a message, or "nobody is there, at this address"**. So a lookup needn't wait for its time limit. A socket opens its channel with its first message outside. So the host has one socket for each of ours, and **an answer finds its socket by the channel.**
- **Only here may a sender wait,** or hear EAGAIN: if its ring is full. What comes stays in the other ring until it's read, and shows at the same face. A reader takes from inbox and ring by turns.
- **The embedder's `Net` decides** what may leave, and to whom. It gives an end that sends to an address and receives from one. Neither it nor the kernel knows what a name is.
- **Who is asked:** `/etc/resolv.conf` has a made-up address. The CLI's `Net` puts the host's own server of that moment in its place, and the made-up one back into the answer, because programs compare it. Long answers come over TCP and need the same exchange.
- **A channel outlives its socket** until the host has taken all that was sent: many programs send one message and end. The request on its way owns it (`Close`, which says what comes before it), and until then it counts.
- **Limit:** 256 channels for a container, a guess; then ENOBUFS.

## 5. What to ask first

**Linux, both CPUs:** `udp_echo` (sizes, 0 bytes, cut, peek, bad memory, `FIONREAD`), `udp_refused`, `udp_binds` (each pair, also after a `connect`, and who gets it), `udp_connects` (again, to nothing, port 0, what was there before), `udp_full` (who is lost, and no number of the machine), `udp_sleepers` (also `SO_RCVTIMEO`, a signal, `MSG_DONTWAIT`), `udp_signs` (`poll`, and what an edge is), `udp_many` (`sendmmsg`, `recvmmsg`, an error in the middle), `udp_to_all` (broadcast, multicast), `udp_six`.

**Windows,** four programs: short buffers, 0 bytes and peeks, as a call and as an operation; nobody is there, and the switch for it; connects again, and shared ports; a full queue, and a close or cancel under a receive. How libuv calls Windows is that side's business.

## 6. The pieces

| Piece | What, and done when | Planted | Needs |
|---|---|---|---|
| **D0** | Linux's records | – | – |
| **D1** | Table, inboxes, limits, with toy programs. Claims answer alike in both orders, memory may be missing anywhere, 2,000 rounds leave as much as 1,000 | the oldest gets it; one too many in a full queue; a message that counts for nobody; a `connect` in two holds; an inbox that says "nobody is there" | N5 |
| **D2** | Linux's calls, sleeping or not, with the time limits that streams have. All records agree but those of D3 and D5 | an error told twice; a stranger's message after a connect; the rest of a cut message comes next | D0, D1 |
| **D3** | `poll`, `epoll`, options, what `MSG_ERRQUEUE` says, `sendmmsg`, `recvmmsg`: `udp_signs`, `udp_many`, `udp_to_all` | an empty message that is no news; an error that wakes nobody | D2, N6 |
| **D4** | Receives as operations. The Windows side can begin here | a lost sender; a cancel that loses a message | D1, N7 |
| **D5** | IPv6: `udp_six` | `IPV6_V6ONLY` only remembered | D2, N8 |
| **D6** | Outside: `apt-get update` | an answer from the real server's address; a last message that goes with its socket | D3, slice 8 |

**Who builds:** D1 and D4 the Windows side; D0, D2 and D3 whoever builds Linux's calls for streams.

**Loom first, with D1:**

- a send beside a close and a new `bind`: read, lost, or "nobody is there", and nothing stays counted;
- two senders beside a `connect`, with a second socket for all addresses behind it: nothing that a stranger sent after the `connect` had returned, and nobody hears "nobody is there";
- a `connect` beside a `bind` of the same address that is refused without the `connect`: it always is;
- two messages and two sleeping readers (nobody sleeps beside one), a peek beside a receive (both have all of it, and it counts until both let go), an error beside a message (told once, and the message stays).

**Not in the sketch:** a reader that sleeps while its socket is shut down, or while its last handle is closed. D1's code wakes every reader of an inbox that is over, with a loom scenario for it. What the program hears then is part of D2 on Linux (`shutdown`) and of D4 on Windows (`closesocket` with a read under way).

**Least sure:** 16 MiB and 256; turns between inbox and ring. **Stop and decide first** if a send in the machine has to wait for a reader, or if somebody needs two short locks at once.
