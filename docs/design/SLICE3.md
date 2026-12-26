# Building slice 3: programs from an image

**The plan for slice 3. Nothing in it waits for the owner.** A thin version of signal handlers is built beside this slice, as a piece of its own. The owner has decided that, and also that slice 3's demonstration doesn't wait for it (3.13). The rules for every piece are in `SLICES.md`, under "Rules for every piece". Read those first. "D4.5" is section 4.5 of `DESIGN.md`. Where I write "my choice", that is what we build, until a piece shows that it is wrong.

**What I looked at.** `main` at `a04301f3d5`, and slice 2's ten pull requests, all merged together for a trial. The first of them, #4769, has landed since. "After slice 2" means that merged tree. It builds, and nobody has run a program in it. #4710 has changed a lot since then. What stands here about its interface and about the first stack is from `c0c55db659`.

**How far to trust a statement.**

| Mark | What it means |
|---|---|
| *(code)* | I read it in the code. A file with a line means `main` at `a04301f3d5`, unless a pull request or "after slice 2" stands beside it |
| *(traced)* | I ran the programs on real Linux with `strace`. x86-64, Linux 7.0.14 |
| *(asked)* | I asked the same Linux with a small program of my own |
| *(inferred)* | I concluded it, and nobody has tried it |
| *(record: NAME)* | 3.0 has asked. The answer is in the record with this name, in `native/recorded-only`, and the record says which Linux it was: 7.0 for arm64, and 6.12 or 7.0 for x86-64. A test asks GitHub's Linux, which is 7.0, again in every run, but not about the official images |

Everything that was traced or asked comes from **7.0.14 on x86-64 only**. Carrick answers like 6.12 where they differ, and I couldn't ask 6.12, nor any arm64 machine. So 3.0 has asked both again, and its records decide. The programs about files said the same on 6.12 on x86-64 at that time. Since then they ask more, and their records are from 7.0. **I built nothing, so no signature here has been compiled.** That is what 3.1 is for.

## 1. What will work

**`sh -c 'seq 1000 | sort -rn | head -3'`, from an ordinary Debian image, prints `1000`, `999`, `998`,** on KVM on x86-64 and on a Mac, with two CPUs. The same line works from an Alpine image. Two containers can run on one image at the same time.

That means: images are unpacked and mapped, programs find files by their paths and read them, ordinary dynamically linked programs start, `#!` scripts run, and a program can read what the embedder gives it as standard input.

**What won't work yet,** and `docs/linux.md` says so:

- Nothing can be written. The root is read-only until slice 6.
- Everybody is root until slice 7. An image that names another user in its settings isn't started (3.8).
- `/dev/null` is the only device, and `/proc` and `/sys` are empty folders.
- A program with threads (slice 4).
- A signal's handler, until the thin version of handlers has landed. **A shell's pipelines and its `$(...)` don't need one, but `command & wait` does.** 3.13 has both cases.

### 1.1 What I found, and what it changes

1. **Reading an image needs no request to the host, so no page of an image is ever missing.** The design has decided that (`DESIGN.md`, section 1, "Container images are memory", and the counts of section 7). The host packs the image into one file, maps it into the VM, and the kernel reads it in place. Where a wait for the host could come one day, in slice 9, this slice only keeps the way open and tests it by injection (3.12).
2. **Dynamic linking belongs to this slice.** All four programs of the demonstration want an interpreter and `libc.so.6` *(traced)*. In Alpine too, `/bin/sh` is a dynamically linked program *(traced)*. So `PT_INTERP`, and `mmap` of a file, are needed here. What slice 4 adds are threads. The third trace in `DESIGN.md`, section 5, and `program.rs:8` say the same, though section 7 of the design shows "a dynamically linked `sort --parallel=4`" as slice 4's own.
3. **Every shell that I traced has a handler for SIGCHLD,** and returns from it with `rt_sigreturn`, which comes with handlers and not with this slice: dash, and busybox as Alpine and Debian build it. I ran the demonstration on real Linux with a filter that swallows `rt_sigaction`, so that no handler was ever there. It still prints the right lines, in dash, bash and Alpine's shell *(asked)*. But in dash and in Alpine's shell `seq 3 & wait` never came back, and I stopped it after 5 seconds. With handlers it ends at once. In bash it ends without them too.
4. **What an `execve` costs by F5's way grows with the size of the files.** It copies every byte of every part. Nearly all of that is never written: a start of `true` touches 142 pages of its files and its memory, and writes to 21 of them *(asked)*. So the budget comes from mapping instead of copying, and then from the number of page faults (3.6).
5. **`execpipe` isn't this slice's.** `DESIGN.md` lists it here, under "Must pass", but it calls `nanosleep`, and its table of the programs that come later than their row puts it in slice 4 for that reason. The second is right.
6. **Nobody has written glibc's `fork` yet.** glibc calls `clone` with `CLONE_CHILD_SETTID` and `CLONE_CHILD_CLEARTID` *(traced)*. After slice 2, `clone` still answers ENOSYS for both, and `docs/linux.md` says so *(code: `process.rs:60–62`, `:86–91` after slice 2)*. The comments there call it a part of 2.4, but none of the ten pull requests has it. Debian's shell can't start a single program without it. So it gets a builder before 3.1. 3.11 describes it.
7. **Standard input is the first request that waits for somebody outside as long as they like.** Sockets need the same thing in slices 7 and 8. So 3.10 builds what both need, once. While folding that in I found a case where a correct kernel would stop the machine: a `Close` that overtakes a `Recv` (3.10).

## 2. A thin version first

**The program.** `first_file` is one Rust file without a library. It opens `/greeting`, reads it, writes it to its output, and ends with 0. It lies in a folder beside `greeting`. `Image::pack(folder)` makes an image of the two.

**The path.** The host writes the packed file, maps it and starts the machine's first program with the image's address in its launch. The kernel checks the file's head, walks to `/first_file`, and maps its parts over the image's pages. Its first instruction faults, and the page that comes is the image's own. It opens `/greeting`: a walk of one step. `read` copies from the image's page into the program's. No request leaves the VM between the launch and the output.

**Then the second step:** Debian's own `/bin/true`, from a real image. It needs links in the middle of a path, an interpreter, `mmap` of a file at a fixed place, `pread64` and `newfstatat`. This is the first program on carrick that comes from a distribution, and it runs somebody else's loader. So it should come early, on both CPUs.

**What widens it afterwards:** layers from a registry; the stat family and folder lists; scripts; the working folder; standard input; clocks; `mremap` and `madvise`; "not yet" and "no memory" at each place; and the exact counts.

**Every step is the real crate.** What a first cut leaves out either doesn't build, or stops the ladder's kernel with a `todo!` that names its piece.

## 3. The pieces

**In this section only pieces have numbers,** 3.0 to 3.13. What concerns all of them comes first, without a number.

### If you have one piece

You need the rules in `SLICES.md`, everything from here to the beginning of 3.0, your piece, 3.1's signatures, and your rows of section 5. The rest is for others.

- **Start from `main`,** when what the table says has landed. Before that you can write against 3.1's stubs, in a draft.
- **`todo!("3.4")`** stands where piece 3.4 will go. The crates deny `todo!` elsewhere, so each of these has `#[expect(clippy::todo, reason = "3.4")]`. When a piece lands, none is left with its number.
- **Tests come in three kinds:** in an ordinary process; on the fake CPU, which runs the real kernel's code without a hypervisor; and on KVM and a Mac. Each piece says which. A name in `code letters` under *Tests* is a test to write, and under *Planted* a mistake to plant with `wrong!`. A program such as `paths` is one of 3.0's.
- **The answers of real Linux** are in 3.0's records. The record decides, and not the text here. If a record and the text disagree, follow the record and correct the text in the same pull request.
- **A wait that a program is in** uses `signal::until_a_signal()`, never `Until::default()`. The second hears a kill and nothing else, so a process that sleeps there misses each signal that leaves a core. **A loop that a program can make long** calls `signal::breathe(cx, me)`, and not `cx.breathe()`. Both come with 2.7 *(code: `signal.rs:76`, `:416` after slice 2)*. Crates that aren't Linux's get an `Until` from their caller.
- **A line in a list that others edit too.** These need no agreement: `Cargo.toml`, `layers.rs`, a crate's `mistakes.rs`, and

| List | What goes in | Who notices if you forget |
|---|---|---|
| `NOT_YET` in `soft_arm64.rs` | a new test file that can't run on the soft arm64 CPU yet, with the reason | its own test |
| `docs/linux.md` | an entry for each call, and one for whatever differs from Linux on purpose. Put it beside what it's about, never at the end: two at the same place are a conflict | a test for the call, the reviewer for the rest |
| the program's record, part `refused` | what your program says without each of its calls | `a_program_without_its_calls_says_so` |

**A call and a program have a file each, and no list** (#4994). Both are in the ladder, and its `src/facts.rs` says how to write them:

- `calls/NAME.rs` for each call that does something now, with what it may say without memory. `tests/linux.rs` asks for all the others, and 3.12 notices a wrong one.
- `programs/facts/NAME.rs` for each program, with each way to run it and whatever is special about that, and why.

### The table

| Piece | What | Needs landed first |
|---|---|---|
| **3.0** | The yardstick: the slice's programs, and what real Linux says on both CPUs | – |
| **before 3.1** | glibc's `fork`. 3.11 describes it | #4775 |
| **before 3.1** | A first stack of 8 MiB. #4710 has it | – |
| **before 3.1** | #4711: an arm64 program may read the CPU's ID registers, and gets `AT_HWCAP` | – |
| **3.1** | The signatures that several pieces share | slice 2's pull requests up to #4759 |
| **3.2** | The packed file: its format, who writes it, and how it gets into the machine | 3.1 |
| **3.3** | `carrick-files`: names, nodes and reading | 3.1 |
| **3.4** | Pages that come from an object | 3.1, 2.2 |
| **3.5** | Paths: the walk, `open`, `read`, the working folder, `readlink` | 3.3 |
| **3.6** | `execve` from the image: interpreter, scripts, and the cost budget | 3.3, 3.4, the walk of 3.5, and F5 |
| **3.7** | What a file is: the stat family, `access`, `getdents64`, `/dev/null` | 3.5 |
| **3.8** | Layers: from a pulled image to a packed file, and from its settings to a program | the reading of layers: nothing. The rest: 3.2 |
| **3.9** | `mremap` and `madvise` | `mremap`: nothing. `madvise`: 3.4, 3.5 |
| **3.10** | Standard input, and the receiving half of every stream | 3.1, 2.7, #4769 |
| **3.11** | Clocks, users, and the small calls | 3.1 |
| **3.12** | "Not yet" and "no memory" at each place of this slice | 3.5, 3.6, 3.7, 2.8 |
| **3.13** | The demonstration, the exact counts, two containers, the comparison with Docker | all of them |

**Three things get builders before 3.1,** because programs from an image can't do without them. "What gets a builder before 3.1", below, says how each of them stands.

**Who could do what.** A step is only an order.

| Step | **A**, host side | **B**, memory | **C**, keeper of the interface | **D**, Linux |
|---|---|---|---|---|
| **before 3.1** | 3.0, and 3.8's reading of layers. They have no file in common, so two builders can have one each | the stack of 8 MiB, with #4710 | #4711 | glibc's `fork` |
| **1** | 3.0 goes on | reviews 3.1 | 3.1 | 3.11 |
| **2** | 3.2 | 3.4 | 3.3 | 3.5, as a draft on 3.1's stubs |
| **3** | **The first cuts of 3.2 to 3.6 meet: `first_file` runs** | 3.4 goes on | 3.6: static programs, then the interpreter | 3.5 |
| **4** | 3.8 | 3.9 | **3.6: Debian's `true` runs** | 3.7 |
| **5** | 3.13's programs | 3.10 | 3.6: scripts, budget | 3.7 goes on |
| **6** | 3.13 | reviews | 3.12 | reviews |

**The longest chain** is 3.1, 3.3, 3.5's walk, 3.6, 3.13. **What can start before slice 2 closes:** 3.0 and 3.8's reading of layers at once. The second needs only `carrick-oci`. #4711 at once too, and glibc's `fork` as soon as #4775 has landed. 3.10's `Inbox`, because it is a file of its own that nothing else needs.

**What a first cut is.** At step 3, five pieces meet in `first_file`. For that each needs only this:

| Piece | Its first cut | Not yet |
|---|---|---|
| 3.2 | `Packer` with folders and files, `Image::pack`, the image in the launch | links, devices, what carrick puts over each image, `carrick-oci` |
| 3.3 | `of_image`, `root`, `lookup`, `attr`, `read`, `look_at`, `object` | `target`, `list`, `called`, `parent` |
| 3.4 | A page of a private mapping over an image: read, and copied at a write | neighbours, shared mappings, SIGBUS, `mmap` of a descriptor |
| 3.5 | An absolute path without links and dots; `openat` and `open` for reading; `read` and `close` of a file | all the rest |
| 3.6 | A static program: its parts are mappings of the file | interpreter, `#!`, `execve` itself |

**Files.** No two pieces that can be in progress together edit the same file:

| Crate | A | B | C | D |
|---|---|---|---|---|
| `carrick-wire` | `image.rs` | | `boot.rs`, `command.rs`, `slot.rs`, `record.rs`, `end.rs`, in 3.1 only | |
| `carrick-oci`, `carrick-linux` | all | | | |
| `carrick` | `backend.rs`, the table of images, `api.rs` in 3.2 | `jobs.rs`, `reactor.rs`, `stdio.rs`, `link.rs`, and `api.rs` in 3.10 | | |
| `carrick-files` | | | all | |
| `carrick-mem` | | all | | |
| `carrick-kernel` | | `stream.rs`, *`stream/inbox.rs`*, `job.rs` | `control.rs`, `role.rs`, in 3.1 only | |
| `carrick-guest-linux` | | `memory.rs` | `exec.rs`, `load.rs`; `linux.rs`, `door.rs` and `signal.rs` in 3.1 only | *`paths.rs`, `attributes.rs`, `folders.rs`, `clock.rs`,* `descriptors.rs`, `files.rs`, `start.rs`, `process.rs` |
| `carrick-linux-abi` | *`owner.rs`* | | `program.rs`, `stack.rs` | the new calls' numbers and records |

*Names in italics are new files.* In `door.rs` and `call.rs`, 3.1 gives every call of this slice its number and its arm, and nobody edits them afterwards. The exceptions are the lists above; two arms that B changes in 3.10, both for `What::Stream`: in `take` (`files.rs:143`), and in `found`, for `poll` (`descriptors.rs`); and one line in `linux.rs` for glibc's `fork`, which lands before 3.1. `api.rs` has two owners, one after the other: 3.2 is at step 2, and 3.10 at step 5.

**The thin version of handlers isn't in this table.** It is built at the same time, and edits `signal.rs`, `linux.rs`, `door.rs` and `process.rs`. 3.1 and glibc's `fork` edit some of these too. The three land one after another, and whoever comes later takes the change in.

**Everything is written once for both CPUs,** but for call numbers, `struct stat`, a few flags of `open` such as `O_DIRECTORY` and `O_NOFOLLOW` (`call.rs:251`), and `publish_code`.

**The soft CPUs** need `Backend::map_image`. The one for arm64 has it once #4772 has landed, and looks into the images with `Images::bytes` *(code: `carrick-soft-arm64/src/machine.rs:91` after slice 2)*. No program has run from an image there yet, so `first_file` is its first test too. For x86-64 I found no soft backend in the library, only in the ladder. Its images come with #4601, which makes it one. The fake CPU maps the file as a real machine does (3.1). Miri can't map one, so there the image is a copy in memory (`in_miri` in `carrick-machine/src/ram.rs`), and `files.rs` and `images.rs` run on it with fewer rounds.

**Every write of the host into the guest's memory** goes through `GuestRam::write`, or ends with `GuestRam::wrote` before anybody hears of it (#4769). Otherwise a soft CPU may run what was there before. In this slice that concerns only 3.10. An image is mapped before the kernel knows its place, and never changes.

### What this rests on, and isn't on `main` yet

**Slice 2's ten pull requests, in the order in which they land.** What counts is: #4769 before #4772; F5, families and signals in this order; #4759 after every new call; #4735 last.

| | Pull request | What this slice takes from it | Who needs it |
|---|---|---|---|
| 1 | #4769, the host says where it has written. **Landed** | `GuestRam::write` and `wrote`, `Images::bytes` | 3.10; the soft CPU |
| 2 | #4772, the soft arm64 CPU | Pull requests can try arm64 without a Mac. Its `map_image`, and its list `NOT_YET` | each new test file |
| 3 | #4761, the comparison with Docker | How two programs are timed in turns | 3.13 |
| 4 | #4771, the storm | nothing | |
| 5 | #4743, F5, `execve` | `new_program_for`, then `narrow`, `commit_space`, `begin_again`, `reopen`; `Loader` and `Steps`, which hear a kill in a long load; `place`; `Launch::payload` as a `Ref<Bytes>`; `Case::brings` as a list | 3.1, 3.6 |
| 6 | #4775, families | `Member::begins_again`: a parent can't move a child into another group after its `execve`, and the end of the new program sends SIGCHLD | 3.6, 3.11 |
| 7 | #4756, signals | `until_a_signal`, `breathe`, SIGPIPE, and what an `execve` makes of handlers | 3.5, 3.6, 3.10, 3.13 |
| 8 | #4710, memory calls | One set of pages for each space, by address, in blocks of 512; `Space::change`, which lends out `Mappings`: whoever has them looks, chooses a place and maps, and nobody else changes anything meanwhile; `NewMapping`, with a `Mark` that only Linux's side understands; `Promise` and `begin_heap`, which are Linux's and in its `memory.rs`; `with_page`, which looks, lets go, takes what is missing, and looks again; the first stack of 8 MiB | 3.4, 3.6, 3.9 |
| 9 | #4759, missing memory | `Stumble::{NoMemory, WaitOnce}`, and the list that names every call | 3.1, 3.12 |
| 10 | #4735, slice 4's programs | From then on each program's record says what it does without each of its calls | 3.0 |

**3.1 starts after number 9,** because `Launch`, `place`, `NewMapping` and the list of all calls change until then. 3.0 needs none of them. If #4735 lands while 3.0 is at work, 3.0's records get the part `refused` before it, and nobody records twice.

**What gets a builder before 3.1.** This slice can't close without these three:

| What | Where it stands | Who needs it |
|---|---|---|
| glibc's `fork`: `clone` with `CLONE_CHILD_SETTID` and `CLONE_CHILD_CLEARTID` | None of the ten pull requests has it. `clone` answers ENOSYS, and the code calls it a part of 2.4. 3.11 says how it's built. It starts once #4775 has landed | 3.13, and every glibc program that forks |
| A first stack of 8 MiB | On `main` it has 128 KiB beside what is on it at the start (`ROOM` in `load.rs`). #4710 has the 8 MiB *(code: `STACK` in `load.rs` at `c0c55db659`)*: all of it is mapped from the start, each page comes with its first touch, and 1 MiB below it stays free. So it only has to land | programs from an image, which count on it |
| #4711: an arm64 program may read the CPU's ID registers, and gets `AT_HWCAP` | An open issue | Debian's `true` on arm64, so 3.6's second step: C libraries choose their code by these |

**And one thing that 3.5 needs:** no fork comes between two files of one call (#4653). `Files::open_new` reserves numbers for that *(code: `descriptors.rs`)*, and 3.5 only uses it. The test for the rest is #4780, a draft.

### The rule for what isn't written yet

As in slice 2: an unwritten *case* of a call returns `Early::Unwritten`. The door then answers ENOSYS and counts an `UnknownCall`. No program on the slice's list may cause one when the slice closes. The runner checks that of the cases that must pass, and of those that run already, the official images' too. So six calls that Debian's programs only ask by the way came with this slice: `statfs`, `fstatfs`, `mincore`, `getgroups`, `socket` and `getpeername` (3.11). **What changes nothing isn't unwritten.** So `O_CREAT` on a read-only root is written, because Linux says EROFS there too.

### What must already fit the later slices

`DESIGN.md`, end of 4.10, lists six things that slices 1 to 8 mustn't rule out for slice 9. This is how the plan keeps them, and what slices 6 to 8 want, without building anything for them:

| What comes | What this slice does for it |
|---|---|
| **Slice 9:** a lookup, an attribute or a read waits for the host | Each such function takes `At<H: MayWaitForever>`, `Current` and `Until`, and can answer `FileEnd::Ended`. Nobody calls one under a spinlock, because that doesn't build |
| **Slice 9:** nobody else may keep a size or a name | `carrick-files` gives out a `Node`, and an `Attr` that the caller uses up. No descriptor, no mapping and no walk keeps one. That's also why there is **no cache of names,** for images either |
| **Slice 9:** a mapped page isn't there yet | The wait goes where `with_page` has already let go of everything to take memory |
| **Slice 9:** a pipe's turn needs its pages first | Not changed here. `SLICE2.md` 2.5 has the note |
| **Slice 6:** a file that can be written, over one that can't | `Node` is opaque, and gets a second kind inside. A mapping holds a `Ref<MemObject>`, never an image's address |
| **Slice 6:** what a whiteout removes | The pack has none: they are gone once the layers are merged. Scratch gets its own, and doesn't need the format to change |
| **Slice 6:** creating a file | The walk returns the folder and the last name, also if nothing has that name |
| **Slice 7:** users | The permission check takes who asks. In this slice that is always root |
| **Slices 7 and 8:** sockets | 3.10 builds the receiving half of a stream so that a connection can take it over: `Inbox` without a lock or a request in it, one gate for both directions, and a `Close` that may overtake what is out |

**What a kill does while a read waits.** Today nothing here waits, but the order is fixed now: a `read` holds the file's position while it waits, a kill ends the wait with `Ended::Killed`, the position hasn't moved, the lock is given back, and the call returns `Early::Dying`. A second process that waits for the same position is killed the same way, because `Mutex::with` returns `Ended` (`crates/carrick-sync/src/lock.rs:176`). 3.12 tries both by injection.

---

### 3.0 The yardstick (A)

*Files:* `carrick-ladder/programs/`, `native/`, `src/{programs,native}.rs`.

**22 programs already have records from real Linux,** and wait in `native/recorded-only`: `accessx`, `closedstdio`, `devnullseek`, `dirfdnotdir`, `etchostnamefile`, `execfatalstatus`, `execvenonutf8`, `forkserial`, `hugepage`, `linuxsysinfo`, `mapfixed`, `mapfixedfork`, `mmaptrimprotect`, `mmapv8align`, `mremapgrow`, `openempty`, `prctldumpable`, `recursionguard`, `rlimitasdata`, `rlimitnofile`, `rosharedbus`, `selfhostnameresolve`. #4778 replaces three of them (`dirfdnotdir`, `prctldumpable`, `linuxsysinfo`) with new ones. `a_slice_whose_calls_are_here_isnt_early` then says when each has to move out.

**What they miss** gets a program of our own, each one Rust file without a library:

| Program | What it does | For |
|---|---|---|
| `first_file` | section 2 | 3.2, 3.3 |
| `paths` | every mistake that a path can have, and which comes first; 40 and 41 links; `..` at the root; trailing slashes; each flag of `openat` | 3.5 |
| `escape` | tries to leave its root, in each way of 3.5 | 3.5 |
| `readfile` | `lseek`, `read`, `pread64` and `readv` of a file: its end, holes in the buffer, who shares a position, and what isn't a file | 3.5 |
| `readonly` | what a read-only root says to `open`, `access`, and to each flag that writes | 3.5 |
| `whatfiles` | `statx`, the stat family, `getdents64` with small buffers, seeks in a folder, a link's target | 3.7 |
| `mapfile` | private and shared mappings of a file, its last page, the page behind it, `mprotect`, a fork, a `read` into a mapping. And three things that glibc's loader does: a mapping far longer than the file, with others put over it by `MAP_FIXED`; a reserved hole without rights, whose ends are unmapped; a writable mapping of which a part becomes read-only after some of its pages were written | 3.4 |
| `scripts` | `#!` in each form of 3.6, and interpreters that aren't there, aren't programs or are scripts themselves | 3.6 |
| `moves`, `advice` | #4701's questions for `mremap` and `madvise` | 3.9 |
| `clocks` | which clocks there are, that they don't go back, and which mistake comes first | 3.11 |
| `hears_letters` | standard input: bytes, its end, two processes that share it, `O_NONBLOCK`, a kill | 3.10 |
| `lists` | goes through a whole image, and prints what `statx`, `getdents64` and `readlink` say, and a digest of each file | 3.7, 3.8 |
| `forks_like_glibc` | `clone` with glibc's flags: the child finds its number in its own memory, and the parent doesn't | 3.11 |
| `starts` | starts one program from the image again and again. The timed row | 3.6, 3.13 |

**Three lines for a shell** need handlers, and they are recorded now all the same: `waits_behind`, which is `seq 3 & wait`, `waits_for_it`, which is `false & wait $!; echo $?`, and `traps`, which is `trap 'echo hi' INT; kill -INT $$`. With the thin version of handlers (#4825) both images say what these records say, and `programs_of_an_official_image` holds them to it.

**Each record has a part `refused`:** what the program says if one of its calls, each in turn, answers ENOSYS. #4735 wants that of every program of the ladder, from the day that it lands. For the pipelines from an image it's enough to do that once, for the whole line.

**And one image of our own,** `yardstick`, that a test builds from a folder and from layers (`src/yardstick.rs`). It has links in chains and circles, hard links, an unreadable file, scripts, a folder with several thousand names, names of 255 bytes, and names that aren't UTF-8. In its folder form everybody's owner is whoever built it, and it can read everything, or it couldn't be packed. A Mac's file system can't hold all of these names in a folder, so there the test builds it with `Packer` alone.

**The demonstration's images** are Debian 13's and Alpine's official ones. 3.0 picks them, and writes the digest for each CPU into `native/images.json`, which every test reads. `carrick-oci` pulls them, and each test machine keeps them in its store (`src/images.rs`). `lists` has a record of everything in both. *Nothing of an image goes into the repository.* They contain programs whose licences ask for more than a copy, and somebody else's server mustn't be asked in each run. If an image can't be had, the lane says that it couldn't start, and not that carrick is wrong. `scripts/official-images.sh` runs all tests that need these images, and no other command does. The night runs it. **On arm64 only a Mac runs their programs on carrick,** and only by hand: 3.13 says what has run there. The records for arm64 are real Linux's. GitHub's arm64 machines have no virtual machines. The tests put an image's layers together with `carrick-oci`, as carrick does for whoever runs an image, so a Mac needs only the registry, and no Docker. Whether Docker puts them together the same way is a question of its own: `crates/carrick-oci/tests/oci/docker.rs` compares the two on Linux.

**Before 3.8 could pack layers,** 3.0 kept each image as one archive, from `docker export`, and the tests packed that. Nothing does this any more: 3.8's own way has taken its place.

**arm64 is traced too,** in both images, on 7.0 *(traced, <https://github.com/carrick-sh/carrick/issues/4805#issuecomment-8038138377>)*. In the place of `access`, `stat`, `dup2`, `pipe` and `fork` it has `faccessat`, `newfstatat`, `dup3`, `pipe2` and `clone`. Three things differ otherwise:

- **glibc's loader calls `uname`,** once at each start. It gets along without the answer.
- **It has no `pread64` and no `arch_prctl`,** because the loader reads the head of libc once, with `read`.
- **It reserves libc's place first:** `mmap` without rights and without a file, then the file over it with `MAP_FIXED`, then `munmap` of both ends, and `mprotect` for the gap. `mapfile` asks for that.

**What the demonstration calls** *(traced, Debian 13, x86-64)*. In brackets is the slice whose table has the call, if it isn't slice 1, 2 or 3:

| Who | Calls |
|---|---|
| each program's start | `execve` `brk` `mmap` `access` `openat` `fstat` `close` `read` `pread64` `arch_prctl` `set_tid_address` `set_robust_list` `rseq` (4) `mprotect` `prlimit64` `munmap` `getrandom` |
| `sh`, which is dash | `getuid` `getgid` `geteuid` `getegid` `getpid` `getppid` `rt_sigaction` `rt_sigprocmask` `rt_sigreturn` (5) `getcwd` `newfstatat` `pipe2` `clone` `close` `wait4` `exit_group` |
| each child before its `execve` | `set_robust_list` `rt_sigprocmask` `close` `dup2` |
| `seq` | `fstat` `write` `close` `exit_group` |
| `sort` | `rt_sigaction` `sched_getaffinity` (4) `sysinfo` `prlimit64` `fadvise64` `fstat` `mmap` `munmap` `read` `write` `lseek` `close` `exit_group` |
| `head` | `fstat` `read` `lseek` `write` `close` `exit_group` |

**Alpine adds** `stat`, `fork`, `pipe`, `writev` and `ioctl`. `stat` isn't in any slice's table. The first traces also had `uname`, `setuid` and `setgid` there. Alpine 3.25.1, which 3.0 has picked, calls none of them, on neither CPU *(traced)*.

**What the demonstration can do without** is in the records `debian-demonstration` and `alpine-demonstration`, under `unnoticed`: without each of these calls the line still comes out right. The others decide:

| | It needs, beside `execve`, `mmap`, `read`, `close` and `wait4` |
|---|---|
| Debian, x86-64 | `arch_prctl` `openat` `fstat` `pread64` `mprotect` `newfstatat` `getcwd` `pipe2` `clone` `dup2` `write` |
| Debian, arm64 | `openat` `fstat` `mprotect` `newfstatat` `getcwd` `pipe2` `clone` `dup3` `write` |
| Alpine, x86-64 | `arch_prctl` `stat` `pipe` `fork` `dup2` `writev` |
| Alpine, arm64 | `newfstatat` `pipe2` `clone` `dup3` `writev` |

- **`getcwd` decides whether dash's line is *clean*.** Without it the three lines are right, and dash complains on its error output. It asks because nobody has told it `PWD`.
- **Debian's line does without all the others at once** *(asked on arm64)*, also without `uname`, `rseq`, `sched_getaffinity`, `sysinfo`, `fadvise64`, `set_robust_list`, `prlimit64` and `getrandom`. Alpine's does without each of them, but not without all: then `sh` dies of SIGSEGV on arm64. Nobody knows yet which two it is.
- **`waits_behind` and `waits_for_it` also need `rt_sigaction` and `rt_sigsuspend`,** and `traps` needs `rt_sigaction`, `kill` and `getpid`, in both images.

*Tests:* those of slice 2's 2.0, for more programs. *Planted:* `ARecordFromTheWrongCpu`.

*Leaves out:* running any of them on carrick. Each piece does that for its own.

*Done when* every program has a record from both CPUs with the part `refused`, on 6.12 where we have it, the traces of arm64 are in, and every *(record)* in this plan has an answer.

---

### 3.1 The signatures that several pieces share (C)

**It comes in two parts.** The first brings an image into the machine, and `Container` with it (#4838). The second is on top of that and has the rest: `Recv`, `Close`, `wall`, `NotFound`, `Source` and the calls (#4862).

*Files:* the new crate `carrick-files`; in `carrick-mem` the types of 3.4; `carrick-wire/src/{boot,command,slot,record,end}.rs`; `carrick-kernel/src/{control,role}.rs`; in `carrick-guest-linux` `linux.rs`, `door.rs`, `signal.rs`, and stubs for the new files; `carrick-linux-abi/src/{call,payload}.rs`; the ladder's `tests/interface/`, `tests/stumble.rs`; and the lines elsewhere that name `Recv` or `Close` and wouldn't build otherwise (`stream.rs`, `jobs.rs`, the tests' hosts).

**This piece writes types and stubs, and nothing that does something,** but for the four things at its end. What stands here as a signature is what I expect to compile, and I haven't compiled it. If one doesn't, change it here, and say so in the pull request.

**What an image is to the kernel.** The launch says where one is. That is neutral, so it's in the command and not in the payload that only Linux reads:

```rust
// carrick-wire
record! { pub struct Command {
    pub verb: u32, pub job: JobId, pub personality: PersonalityName, pub stdio: [Offer; 3], pub payload: u32,
    /// Where the job's image is in the guest's memory, and how long. Both are 0 if it has none.
    pub image: u64, pub image_len: u64,
} }
record! { pub struct BootRecord { /* as it is, and: */
    /// What the wall clock said when the counter was 0. It may be before 1970.
    pub wall: WallTime,
} }

pub enum Request {   // slot.rs. The others stay as they are
    /// The bytes from number `first` on go into this ring, at most `room` of them, and `room` is never 0. Answered when there
    /// are some, and `count` is how many came. A `count` of 0 without an error is the end of the stream.
    Recv { stream: StreamId, ring: Span, first: u64, room: u32 },
    /// The host forgets the id. So many requests about this stream went out before this one, its `Open` among them. The host
    /// waits until it has seen them all, because one may still lie in another CPU's outbox. It answers a `Recv` of which
    /// nothing has come with `Closed`, and this one last. The number may wrap.
    Close { stream: StreamId, after: u32 },
}
pub enum StartError { /* as it is, and: */
    /// There is no such program, or no such working folder, in the image.
    NotFound = 6 }
```

3.10 says why `Recv` and `Close` change. `PROTOCOL` goes up once for all of this. The size of `BootRecord` is checked there too.

```rust
// carrick-kernel
pub struct Launch<S: Sys> { /* as it is, and: */ pub image: Option<ImageBytes> }

// carrick-mem: the bytes of one mapped image. Nobody writes there as long as the machine lives.
#[derive(Clone, Copy)] pub struct ImageBytes { /* private: a place and a length */ }
impl ImageBytes {
    /// `None` if it isn't whole blocks of 2 MiB inside the area that the boot record keeps for images. Whoever calls it
    /// promises that the host has mapped an image there.
    pub unsafe fn new<S: Sys>(at: Gpa, len: u64) -> Option<ImageBytes>;
    /// `None` if any of it is behind the end of this image. A `Piece` doesn't say which image it's from.
    pub fn piece(&self, what: Piece) -> Option<&'static [u8]>;
    /// The page with this number of a file. `None` behind the file's last page.
    pub fn frame(&self, file: FileBytes, page: PageNr) -> Option<Frame>;
}
```

A `Piece` is a place that has been checked, and only `carrick_wire::image` makes one (3.2). The first is `Piece::HEAD`, for the head. `Tables` gives all others. So no number from the file gets to `ImageBytes` unchecked. `frame` takes only a `FileBytes`, which is a file's own `Piece`, so it can't give out a page of the tables or of another file.

The safety argument for `piece` is `ImageFile`'s contract (`crates/carrick-machine/src/ram.rs`): nobody writes to or shortens the file while it's mapped.

- **Inside the VM nobody can.** Two things keep them from it, and each has a test of its own: the host maps the file for reading only, and the backend gives the guest no right to write there.
- **On the host, whoever may write to the file can,** and no backend can stop them. That is the embedder's to prevent, and `Image::open` says so. What happens then:
  - *Other bytes:* each program of the image may see them, at any moment. The kernel copies a record before it looks at it, so it never decides by one value and uses another. What makes no sense is `Damaged`.
  - *A shorter file:* under KVM the machine breaks with an error, and the embedder's process goes on. Where a software CPU reads the file in that process, Linux ends it with SIGBUS. So does any read by the host itself. **A Mac differs:** macOS 27.0.1 goes on giving that process the old bytes, also of pages that weren't in its memory. Nobody promises that. The tests in `carrick-machine/tests/ram.rs` say what may happen on each. Nobody has asked yet what a guest sees under Hypervisor.framework.
- *Not chosen:* a copy of the image in the VM's memory. It would stop all this, and give up what makes images cheap.

Only `carrick-files` calls `piece`. A line in `clippy.toml` forbids it everywhere else, so that `exec` can't use an image's address by accident.

**`carrick-files`,** which comes whole with 3.3. It was written before anybody needed its signatures alone, so 3.1 has no stubs of it, and no user of them in `tests/interface/`:

```rust
/// The packer and the reader of layers use the same types (3.2).
pub use carrick_wire::{WallTime, image::{BadImage, BadName, Name, OwnerBytes}};

/// One file, folder, link or device. A small value, cheap to clone, and usable for as long as somebody has it.
pub struct Node<S: Sys> { /* private: in this slice, an image and a number */ }

pub struct FileId { pub tree: TreeId, pub nr: u64 }
pub enum Kind { File, Folder, Link, Special }
pub struct Attr {
    pub id: FileId,
    /// This one counts, also if the owner's bytes say something else.
    pub kind: Kind,
    pub size: u64, pub links: u32, pub modified: WallTime,
    /// May anybody run it? For a kind of program that has no other rights.
    pub runnable: bool,
    /// What only the kind that wrote it understands.
    pub owner: OwnerBytes,
}
/// Another one for each image, and the same for all containers of one image: 1 to 8,192, by its place in the area for images
/// (`ImageBytes::number`). Trees of other kinds count from there.
pub struct TreeId(/* private */);
/// Where a list goes on: behind one name, whatever has been added or removed since. 0 is the beginning. That it's a number,
/// and which one, says nothing.
pub struct Mark(pub u64);
pub struct Listed<'a> { pub name: Name<'a>, pub nr: u64, pub kind: Kind, pub mark: Mark }
pub struct Called<S: Sys> { pub above: Node<S>, pub name: Bytes<S> }
/// Why something with a file came to nothing. `OtherKind`: it isn't of the kind that can do this.
pub enum FileEnd { Ended(Ended), NoMemory, Damaged, OtherKind }
pub enum ReadEnd { File(FileEnd), Memory(AccessError) }

impl<S: Sys> Node<S> {
    /// Looks at the head of the packed file, and whether node 1 is a folder. A bad one is a refused launch, with
    /// `StartError::BadProgram`.
    pub fn root_of(image: ImageBytes) -> Result<Node<S>, BadImage>;
    pub fn id(&self) -> FileId;
    pub fn attr<H: MayWaitForever>(&self, at: &mut At<'_, H>, me: &Current<'_, S>, until: Until) -> Result<Attr, FileEnd>;
    /// What has this name in a folder. It never follows a link.
    pub fn lookup<H: MayWaitForever>(&self, at: &mut At<'_, H>, me: &Current<'_, S>, name: Name<'_>, until: Until)
        -> Result<Option<Node<S>>, FileEnd>;
    /// The folder that a folder is in. The root's is the root.
    pub fn parent<H: MayWaitForever>(&self, at: &mut At<'_, H>, me: &Current<'_, S>, until: Until) -> Result<Node<S>, FileEnd>;
    /// The same, and its name there. `None` for the root.
    pub fn called<H: MayWaitForever>(&self, at: &mut At<'_, H>, me: &Current<'_, S>, until: Until)
        -> Result<Option<Called<S>>, FileEnd>;
    /// The names in a folder behind `after`, until `each` breaks off. In the order of their bytes, without `.` and `..`.
    pub fn list<H: MayWaitForever, B>(&self, at: &mut At<'_, H>, me: &Current<'_, S>, after: Mark, until: Until,
        each: impl FnMut(&mut At<'_, H>, Listed<'_>) -> ControlFlow<B>) -> Result<ControlFlow<B>, FileEnd>;
    /// To a program: as many bytes as `to` has left. It gives fewer only at the end of the file.
    pub fn read<H: MayWaitForever, L: Iterator<Item = UserRange>>(&self, at: &mut At<'_, H>, me: &Current<'_, S>,
        from: u64, to: &mut Transfer<'_, S, L>, until: Until) -> Result<usize, ReadEnd>;
    /// For the kernel's own eyes: the head of a program, and the first line of a script.
    pub fn look_at<H: MayWaitForever>(&self, at: &mut At<'_, H>, me: &Current<'_, S>, from: u64, to: &mut [u8], until: Until)
        -> Result<usize, FileEnd>;
    /// Where a link leads. All of it: 1 to 4095 bytes without a zero.
    pub fn target<H: MayWaitForever>(&self, at: &mut At<'_, H>, me: &Current<'_, S>, until: Until) -> Result<Bytes<S>, FileEnd>;
    /// For a mapping. Whoever maps the file twice gets pages that agree. **3.4 adds this one.**
    pub fn object<H: MayWaitForever>(&self, at: &mut At<'_, H>) -> Result<Ref<MemObject<S>>, FileEnd>;
}
```

#4845 has the reasons for each, and what Linux answers in the cases that lead here.

**To a program, from bytes that nobody changes.** `Transfer::put` wants memory that somebody may write to, and an image's isn't. So 3.2 brings `Transfer::put_bytes(at, me, from: &[u8])`, and `Node::read` uses that.

**`carrick-mem`,** which 3.4 fills in. `Mapped::Private` and `Mapped::Shared` exist with an unnamed pair *(code)*. The pair becomes a struct, because the mapping needs one more fact:

```rust
pub enum Mapped<S: Sys> { Reserved, Private(Option<Source<S>>), Shared(Source<S>) }
pub struct Source<S: Sys> {
    pub object: Ref<MemObject<S>>,
    pub first: PageNr,          // #4616's type for an offset in pages
    /// `protect` can't give more than this. A shared mapping of a file that is only open for reading has no `write`.
    pub most: Rights,
}
```

**Where Linux keeps them.** `LinuxProcess` gets a part `place: paths::OfProcess<S>` with the root and the working folder. A child gets a copy, and an `execve` changes nothing in it. Like every part it has to appear in `LinuxThread::copy` and `begin_again` (`linux.rs`), or they don't build. 3.5 brings it.

```rust
// carrick-linux-abi
impl<'a> Payload<'a> { /* its arguments and its environment, as now, and: */ pub fn first(&self) -> First<'a>; }
pub struct First<'a> {
    /// The first program, as `execve` would get it. Without a slash it's looked for in the environment's `PATH` (3.6).
    pub path: &'a CStr,
    /// An absolute path. The program starts there.
    pub folder: &'a CStr,
    pub features: Features,
}
```

**The files that come with a launch go away:** `Payload::program` and `files`, `carrick_linux::Program` whole, and `exec::OfProcess`. 3.2 brings `Container` in its place, and packs the ladder's programs into one image. So that nothing stops working in between, 3.1 only adds `path` and `folder`, and leaves the old fields in. **3.6's first cut removes them,** and the ladder's programs come from an image from then on.

**Every call of this slice gets its number and an arm in `door.rs`,** which answers `Early::Unwritten`. The list is row 3 of the calls in `DESIGN.md`, section 7, and:

- `stat` and `lstat`, which x86-64 programs with musl call *(traced)*, `faccessat`, which arm64's call in place of `access` *(traced)*, and `clock_getres`;
- `sched_getaffinity`, from slice 4: GNU `sort` calls it *(traced)*;
- `uname`, which glibc's loader calls on arm64 *(traced)*, and `getcwd`, without which dash complains (3.0);
- `setuid` and `setgid`, from slice 7, for the one case that changes nothing (3.11).

**Four things that this piece does,** because they touch files that nobody opens afterwards:

1. **It puts each new call into the last arm of `without_memory`** (`tests/stumble.rs`). A new call doesn't build otherwise. Since #4994 there is no such list: a call gets its file in `calls` when somebody writes it.
2. **A handler that should have run gets a count of its own,** `Count::HandlerMissed`. After slice 2 it counts as an `UnknownCall`, in two places of `signal.rs` (`a_handler_would_run`, `:128`, and `by_mistake`, `:433`), and nobody can tell it from a call that isn't written. A stop (`:227`) and a core file (`:394`) go on counting as `UnknownCall`. With this, `UnknownCall` can be 0 for a shell too. Slice 2's tests that expect the old count change with it. Built with the second part (#4862).
3. **The host answers the new `Close` and `Recv`** as it answers the old ones: `Recv` with `Unsupported`, until 3.10. The kernel already counts what `after` says, and the host only checks that it has seen exactly as many. Until 3.10 it always has, and a kernel that says fewer or more is broken.
4. **The host fills in `wall`.** And it maps the image: 3.1 has brought that already, because everybody who builds on it needs a file in the kernel. `ladder`'s `tests/images.rs` takes one from the host's file into a toy's memory.

*Tests:* `images.rs` and `line.rs` in the ladder take a launch with an image all the way to a program. 3.3 has a toy that opens a flat name, and 3.4 to 3.6 have the others: a Linux walk, and an `mmap` of a node.

*Planted:* for what the types say nothing, and for the image's way into the machine: a guest that may write there, a place that nobody has checked, a file that is mapped twice, a command that goes before its image. Slice 2's `AHandlerIsForgotten` has to be noticed by the new count.

*Leaves out:* every body. *Done when* it compiles for every target, each stub names its piece, and nothing that worked has stopped.

---

### 3.2 The packed file (A)

*Files:* `carrick-wire/src/image.rs` (new); `carrick-linux/src/{pack,image}.rs` (new), and later `container.rs`; `carrick-linux-abi/src/owner.rs` (new); `carrick/src/{api,backend}.rs`; the ladder's fake CPU and its `programs.rs`.

**The format.** One head, then tables, then the files' bytes. Everything is little-endian, made of `record!`s, and each table is an array of one record. The version is in the head, and in the name of the file.

| Part | What is in it |
|---|---|
| head | a magic, the version, where each part begins and how much is in it, the length of the whole |
| nodes | one for each file, folder, link, device and named pipe: kind, size, where its bytes begin, how many names it has, when it was changed, whether anybody may run it, 24 bytes for the owner. For a folder: where its names begin, how many, its parent, and which name is its own |
| names in folders | for each: where the name's bytes are, how many, which node. **Sorted by the bytes, within each folder** |
| text | the bytes of the names, and the targets of the links |
| data | each file's bytes, **from the beginning of a page.** What is behind a file's end in its last page is zero |

The whole is filled up to 2 MiB, because `ImageFile::open` wants whole blocks (`ram.rs:279`).

- **Each part begins where the one before it ends.** The zeros that fill the text up to a page, and the data up to 2 MiB, count as part of them. So every word of the head follows from the others and from the file's length, and a head with one wrong word is refused, without a checksum.
- **The records' fields are private.** `Tables` compares each number with the tables, and gives back a `Piece`, which is inside the file. `ImageBytes` (3.1) takes nothing else. So 3.3 can't use a number from a damaged file unchecked.
- **`Tables::what(nr, node)` also asks whether the node can be there.** Node 1 is a folder in itself, without a name. Any other folder has a name, and a larger number than the one that it's in. So whoever climbs gets to the root. A link's target has 1 to 4,095 bytes.
- **`Name` and `BadName` are the one place that says what a name may be:** 1 to 255 bytes, without `/` and without a zero, and neither `.` nor `..`. They are in `carrick_wire::image`, because the packer, the reader of layers and the kernel need them.
- **The version goes up whenever the same files give other bytes,** and not only with the layout. 3.8 names a stored file by it. If only a rule for layers changed, or one of carrick's own files, old packs would be used for ever otherwise. `carrick-linux` keeps the digest of a small image for each version, and `carrick-oci` keeps that of a few small layers.
- **A node's number is its place in the table plus 1,** and the root is 1. They go folder by folder, by name: the root, what is in it, what is in the first of its folders, and so on. Who was added first doesn't matter. Only where a file's bytes lie depends on the order of the files, because they are written as they come and nobody knows before how many there will be. 3.8 always has the order of the layers. This is what programs see as the inode's number. So it's the same in each container and each run, and it's never 0, which readdir's users take for a deleted entry *(inferred)*.
- **The zeros behind the end of a file are part of the format.** A program that maps the file sees them. Linux promises the same (mmap(2)), and showed it *(asked)*.
- **Each file begins at a page,** because any file can be mapped. The price is small: all 39,651 files under `/usr` of one Debian machine need 2.7% more room in whole pages, and Alpine's small image 3.1% *(asked)*.
- **What it leaves out:** extended attributes. No call of this slice reads one, and slice 6 has `listxattr`. The version changes then, and images are packed again. `docs/linux.md` says it.

**The owner's 24 bytes** are a record in `carrick-linux-abi`, because only Linux reads them. All four types are there *(code: `records.rs`)*:

```rust
record! { pub struct Owner { pub is: Device, pub user: Uid, pub group: Gid, pub mode: Mode, pub spare: u32 } }   // 8, 4, 4, 4, and 4 that are 0
```

**Who writes it.** The writer is in `carrick-linux`, because `Owner` is Linux's, and an embedder who packs a folder shouldn't need a crate with TLS in it:

```rust
/// Builds a tree in memory, and then writes it into one file. It never touches a host path that comes from an image.
pub struct Packer<'a> { /* private */ }
impl<'a> Packer<'a> {
    pub fn new() -> Packer<'a>;
    pub fn folder(&mut self, at: &TreePath, about: About) -> Result<(), PackError>;
    pub fn file(&mut self, at: &TreePath, about: About, bytes: Contents) -> Result<(), PackError>;
    pub fn link(&mut self, at: &TreePath, about: About, target: &[u8]) -> Result<(), PackError>;
    pub fn same_file(&mut self, at: &TreePath, as_: &TreePath) -> Result<(), PackError>;   // a hard link
    pub fn device(&mut self, at: &TreePath, about: About, which: Special) -> Result<(), PackError>;
    pub fn write(self, into: &mut File) -> Result<(), PackError>;
}
/// Where the bytes will come from when they are written. They are asked for in the order in which the files were added, so
/// 3.8 can unpack each layer once.
pub enum Contents<'a> { Here(Vec<u8>), HostFile(PathBuf), From(Box<dyn FnOnce(&mut dyn io::Write) -> io::Result<()> + 'a>) }
/// A device's number alone doesn't say which of the two it is. The node says "special" for all three, and the mode says which.
pub enum Special { Characters(Device), Blocks(Device), Pipe }
/// An absolute path in the tree: names with a `/` before each. No `.`, no `..`, no empty name, none longer than 255 bytes.
/// It's bytes, and need not be UTF-8. The folders above it have to be there already.
pub struct TreePath(Vec<u8>);
/// What the tables say of a file, but for its bytes and its names. The packer adds the kind of the file to the mode.
pub struct About { pub user: Uid, pub group: Gid, pub mode: Mode, pub modified: WallTime }
/// Each says which path was meant.
pub enum PackError { BadPath(..), NoFolder(..), AlreadyThere(..), NotAFile(..), BadLink(..), TooLarge(..), Contents { .. }, Unfit(..), Host { .. }, Write(..), BadImage(..) }

#[derive(Clone)] pub struct Image { /* the open packed file, in an `Arc`, and the settings that came with it, if any did */ }
impl Image {
    /// Packs a folder of the host. All of it belongs to root. Links stay links, and none is followed.
    pub fn pack(folder: impl AsRef<Path>) -> Result<Image, PackError>;
    pub fn of(packer: Packer<'_>) -> Result<Image, PackError>;
    /// One that has been packed already. Its head has to be right. The kernel checks the rest as it reads.
    pub fn open(file: File) -> Result<Image, PackError>;
    pub fn file(&self) -> &File;
}
/// What to run in an image. It takes the place of `Program`.
/// All texts are bytes, so that `launch` can say which one has a zero in it.
#[derive(Clone)] pub struct Container { pub image: Image, pub entry_point: Vec<Vec<u8>>, pub args: Vec<Vec<u8>>, pub env: Vec<Vec<u8>>, pub folder: Vec<u8>, pub user: Vec<u8>, pub features: Features }
impl Container {   // used as in D4.9: `Container::new(image).command(["/bin/echo", "hello"]).launch()?`
    /// What the image's settings say (3.8). Without any: no command, `PATH` as Docker sets it, the folder `/`, all features.
    pub fn new(image: Image) -> Container;
    pub fn command(self, args: impl IntoIterator<Item = impl Into<Vec<u8>>>) -> Container;
    /// Root is fine, whoever the image names (3.8).
    pub fn as_root(self) -> Container;
    /// No command, a zero in a text, a folder that isn't absolute, or a user that isn't root is a `BadContainer`.
    pub fn launch(self) -> Result<LaunchSpec, BadContainer>;
}
```

- **The first argument is the program,** as with Docker. A container without a command is refused when it's launched. So `AT_EXECFN` is that too, or what the search in `PATH` found.
- **Standard input and outputs** are `LaunchSpec`'s, as now, and not `Container`'s.

- **`Image::pack` writes into a file without a name,** which the system deletes with the last descriptor.
- **It never follows a link of the host.** It reads the link's text. A socket, a pipe or a device in the folder is an error that names it, because what the embedder means by it isn't clear. Everything belongs to root in the pack, so set-user-ID and set-group-ID bits are dropped, as Linux drops them when a file changes hands.
- **It refuses more than the machine could map,** and says which file was too much. An image comes from somebody else, so the packer counts what comes out of a compressed layer while it comes.

**What carrick puts over each image,** where Docker mounts something: `/dev/null` (1:3, everybody may read and write it), `/etc/hostname`, `/etc/hosts` and an empty `/etc/resolv.conf` (slice 8 fills it), and empty folders `/dev`, `/proc`, `/sys` and `/tmp` if they aren't there. The packer does that last, so each image has them once. If `/etc` or `/dev` is a link or a file, packing fails and names it. Docker 26.1.5 puts an empty folder in place of an `/etc` that is a link *(asked)*, and then a program silently misses what the image has there.

- *Why there:* it needs no mounts and nothing for each container. It's right as long as every container has the same name, and today `uname` always says `carrick`. `etchostnamefile` and `selfhostnameresolve` want the file and `uname` to agree, and the name in `/etc/hosts` *(their records)*.
- *Slice 6 changes it.* Then a container can have its own name, and these files go into its writable layer.

**How it gets into the machine.** `carrick` keeps a table of the images that it has mapped, by the host file's own identity, so one that is launched twice is mapped once:

```rust
impl Machine { fn image_at(&self, file: &File) -> Result<Place, Error>; }   // private. Maps it if it's new
pub struct LaunchSpec { /* as it is, and: */ pub image: Option<Arc<File>> }   // 3.10 adds `stdin`
```

**`map_image` returns before the command is sent.** Whoever sends one with an image needs a `Place`, and only the mapping makes one. So the kernel never hears of a place where nothing is yet. **An image stays mapped until the machine ends,** and all images of one machine have 16 GiB together. Both are limits in `docs/linux.md`. Taking one out needs proof that no page of it is in any space, and nobody needs that yet.

**The ladder** packs all its programs into one image for each CPU, once for each run of a test binary. Each lies in `/bin` under its name, so a `Case` that `brings` others only names them. Its helper `launch` hides the change from the tests. That change goes in together with 3.6's first cut, because only then can a program start from an image.

*Tests:* `packing_twice_gives_the_same_bytes`, with one tree made in two orders; `who_was_added_first_shows_nowhere`; `long_texts_have_room`; `a_name_needs_no_text`; `whoever_may_run_it_counts`; `other_bytes_have_another_version`; `a_folder_comes_back_as_it_was`, which compares every byte and name, through a reader on the host; `names_are_sorted_by_bytes`; `a_link_out_of_the_folder_isnt_followed`; `a_damaged_head_is_refused`, with each word of the head changed; `no_part_lies_over_another`, with heads whose sums wrap around; `whatever_is_damaged_has_an_answer`, with each word of the tables changed; `a_tree_that_isnt_one_is_refused`; `bytes_that_nobody_may_change`, for `put_bytes`; `one_image_is_mapped_once`; `an_embedder_starts_children_while_an_image_is_mapped`: 1,000, as slice 1 did without one. *Planted:* `NamesAreNotSorted`, `TheLastPageHasMore` (not zeros), `AHardLinkIsACopy`, `AnImageIsMappedTwice`, `TheCommandGoesFirst`.

*Leaves out:* layers (3.8), extended attributes, sockets in an image.

*Done when* `first_file` runs on KVM and on a Mac, and the kernel counts as many requests as for a program that only writes the same line. *(Together with 3.3, and first cuts of 3.4, 3.5 and 3.6.)*

---

### 3.3 Names, nodes and reading (C)

*Files:* `crates/carrick-files/src/{lib,image,node}.rs`, its `mistakes.rs`.

**`Node` is a value: which tree, and which number.** There's no object for each open file, no table of nodes, no count and no lock. A walk allocates nothing for a step. *Why:* the packed file already is what a cache of names would be, sorted and in memory. A second copy would need a lock and an owner, and slice 9 forbids one for host folders anyway. So the answer to "who owns the dentry cache" is: **there is none, and the packed file is the directory.**

This differs from the fifth trace in `DESIGN.md`, section 5, where a lookup returns "the same `Ref<Node>`", and a node has one `MemObject`. Nothing here changes a file, so two objects over the same pages can't disagree. **Slice 6 adds a second kind of node,** with a `Ref` to something that has a lock, a size and one object. `Node`'s users don't see which kind they have.

- **A lookup is a binary search** in the folder's part of the names, by bytes. It's exact: `Makefile` isn't `makefile`.
- **Whatever is read from the packed file is checked,** each time: numbers against the tables, places against the length. What is wrong is `FileEnd::Damaged`, and a program hears EIO. *Why each time:* the file lies on the host's disk, which can be damaged, and checking all of it at the launch would touch every page of the tables. The kernel never stops for it, because an image comes from outside. This crate can't contain `unsafe` code (`core.md:967`).
- **A name can lead to a folder that is somewhere else, or above.** Each record is right by itself then, so only whoever goes from one to the next can see it. A lookup that arrives at a folder compares its `parent()` and `own_name()` with the way that it came, and anything else is `Damaged`. So does `list`. So no folder is below itself, and whoever has a folder can go up from it without another look. `list` also finds names that are out of order, also if the list was broken off between the two. A search by halves among such names ends as always, and may not find one.
- **`read` copies from the image's page straight into the program's,** with `Transfer::put_bytes`. That is one copy (BYTES).
- **It copies as much as it's asked for, however long that is.** A program can ask for 2 GiB at once, and somebody has to breathe in between. This crate can't, because signals are Linux's. 3.5 cuts a long read into stretches. In the same way, whoever lists a large folder breaks off after some hundred names, breathes, and goes on from the mark.
- **`list` gives names in the order of their bytes.** On Linux the order is arbitrary *(asked, on tmpfs)*, so nobody can count on another one. `Listed::mark` is *behind* that name, so a later call that gets it as `after` goes on with the next. In an image it's the name's place. A folder that can change (slice 6) may take other numbers. `getdents64` adds `.` and `..`, which are Linux's.

*Tests* (`carrick-ladder/tests/files.rs`), over packed images on the fake CPU: `every_name_is_found_and_no_other`; `a_lookup_never_leaves_its_folder`; `each_word_changed`: one number after another in a small packed file is changed, and every operation ends with an answer; `two_wrong_numbers_are_damage` and `any_numbers_get_an_answer`: the same with several at once; `a_folder_says_the_way_to_it`; `the_roots_parent_is_the_root`; `list_goes_on_where_it_was`; `names_out_of_order_are_noticed`; `a_read_ends_with_the_file`; `another_kind_is_an_answer`; `a_zero_in_a_link_is_damage`; `a_tree_has_its_images_number`; `attr_says_what_was_packed`; `without_memory_nothing_is_damaged`. *Planted:* `ASearchMissesTheLastName`, `ASearchGoesNextDoor`, `ANumberIsTrusted`, `AnyWayIsRight`, `TheRootHasNoParent`, `AMarkIsTheNameItself`, `AnyOrderWillDo`, `ACallForgetsTheOrder`, `ReadGoesPastTheEnd`, `AFolderReadsAsAnEmptyFile`, `AZeroIsALetter`, `ALinkHasNoSize`, `EachFileHasOneName`, `AnythingRuns`, `NoMemoryIsDamage`, `AllImagesAreOne`.

*Leaves out:* writing, scratch, host folders.

*Who calls it:* 3.5 to 3.7, and the toy personality in the ladder, which has a flat list of names and no paths.

*Stop if* this crate needs anything that only Linux wants (`DESIGN.md`, section 7, slice 3, "Stop if"). `..`, links and permissions aren't in it. `runnable` and `parent` are, because every kind of program wants them.

*Done when* the toy personality opens a flat name in an image, and reads its bytes (`toy_image`, and `each_program_reads_its_own_image` on the fake CPU).

---

### 3.4 Pages that come from an object (B)

*Files:* `carrick-mem/src/{space,object,frames,tables}.rs`; `carrick-guest-linux/src/memory.rs`; the fake CPU.

**What `mmap` of a file becomes.** A mapping keeps its `Source`. A page's place in the space's set stays empty until somebody touches it. Then:

| The place is empty, and | Private | Shared |
|---|---|---|
| somebody reads, over an image | The place gets `PageRef::Image`, and the entry goes to the image's own page, without `write`. **No frame** | the same |
| somebody writes, over an image | A frame, with a copy of the image's page | can't happen: `carrick-mem` never gives `write` there, whatever `most` says |
| somebody reads or writes, over zeros | as today: a frame of its own | The object's page, which all have. It's made at the first touch |
| the page is behind the end of the object | the program did something wrong: SIGBUS | the same |

- **The code is ready for the first two rows.** `PageSlot` can already hold an image's page, which is never counted or freed, and `is_shared` says that it's everybody's (`crates/carrick-mem/src/frames.rs`, #4710). So a later write finds `Found::Shared` and copies, a fork shares it for nothing, and `munmap` takes it out like any other *(code)*.
- **Cutting and joining.** 2.2 joins two neighbours that are alike in rights, mark and kind (`is_like` in `space.rs`, #4710). Two mappings of a file are alike only if they are of the same object, and the second goes on in it where the first ends. A part that is cut off begins further on in the object, so its `first` moves with it.
- **What is new is that "shared" no longer always means "copy at a write".** In a shared mapping, all have the same frame, and all may write. A fork must not take `write` away there. `mapfixedfork` needs that.
- **The place of a page says so, and not its mapping.** This plan wanted `repair` and `rights_now` to ask the mapping. Now there is a third kind of `PageRef` beside `Ram` and `Image`: `Everybodys`. The place is what a fork copies and what an entry is made from, so whoever has it needs nothing else, and no caller can forget to ask. That holds for a fork too: since #4915 it goes over blocks and not over mappings, and one block can have both kinds of pages. **They also share one list of places then.** So whoever asks if a page is only its own asks first if it's everybody's, and only then who else has the list.
- **An empty file has a place, but maybe no page.** `/etc/resolv.conf` is empty and always the last. If the data fills its last block exactly, its place is the end of the image, and `ImageBytes::frame` finds nothing there. That isn't damage. Its object has no pages, and nobody asks for a frame.
- **Nobody gets a private mapping of shared memory.** No program can ask for one yet, because that takes a file in memory: `memfd_create`, or `/dev/shm`. `map` refuses it until then, and whoever brings such a file also brings the copy at a write.
- **The object of zeros** has its own pages in lists of the same kind as a space's, and never shares them. Whoever finds a page missing lets go, takes a frame, and looks again, exactly as `with_page` does already. Two CPUs that both bring one: the second finds the first's, and gives its own back (`Count::FrameUnused`). So a parent and a child have the same page, also if nobody had touched it before the fork. Linux does the same *(asked)*.
- **Its lock is a `Locked` at `PagesL`, and no `Gate` yet.** Nobody waits for a page of zeros: whoever needs one brings it. Slice 9 has the first page that somebody else brings, and makes a `Gate` of it.
- **Where slice 9's wait fits:** `NotYet::Lacks(needs)` gets a second reason beside missing memory, "the object hasn't got this page". `has.take` is where it waits, with nothing held. 3.12 tries it.
- **`most`** answers `mprotect`. A shared mapping of a file that is open for reading can't be made writable: EACCES from `mmap`, and from `mprotect` later *(asked)*. A private one can, because it copies.
- **SIGBUS.** `Trouble` gets a second case, `PastTheEnd`. `rosharedbus` wants the signal. When the kernel itself copies there, it's EFAULT as before (mmap(2), and read(2) for the call). So `AccessError` stays as it is, and what a touch can end with is a type of its own, `TouchError`.
- **The rest of a file's last page.** The packed file promises zeros there. If a damaged one has something else, the page isn't shown: the program gets a copy with the file's own bytes, and zeros behind them.

**Neighbours.** `resolve` may enter pages around the one that was touched, if they belong to the same mapping, come from an image, and their places are empty. It needs no more memory for that, if it stays within one page table: the table, and the block of places, are there for the first page anyway. Nobody flushes, because an absent entry isn't kept. **How many is decided by a count** (section 4, item 1). It is one number in one place, `Sys::pages_at_once`, and 1 means none. *Only a read brings them.* The first write to a page that is there already costs a flush, and to one that isn't it costs none. So a program that writes to its data gets only the page that it writes to. *A damaged last page doesn't come along* either: it's copied when somebody touches it.

**How far a touch may go is said in one place,** `Layout::nearby` in `space/nearby.rs`: as far as the mapping, the 2 MiB, and whatever a move is taking away just now. Only it makes a `Nearby`, and whoever puts an entry beside the touched page needs one. That goes for a file's neighbours, for new memory, and for a new child that reads what its parent has.

**New memory comes in groups** (#4821). A program that uses 100 MiB took a fault for each of its 25,600 pages, and on a Mac that alone took 7 to 9 times as long as in Docker. Now the first touch of a page of zeros brings as many pages as already lie right before it, 64 at most (`NEW_AT_ONCE` in `space.rs`, and 1 means off). So whoever goes through new memory in order takes 14 faults for each 2 MiB, and whoever touches a page here and there gets just that one.

- **What counts is one mapping, and so one kind of rights.** A page before it that belongs to another mapping doesn't count, nor does one that a move takes away. Each 2 MiB begins anew, because the next block's list and table are taken only when somebody gets there.
- **Whoever goes down gets one page for each fault,** as a stack does.
- **Only the touched page is needed, and all others are a wish.** Free neighbours come from one look at the free frames, as one run. If there's no run that long, a shorter one will do, down to one frame. After a wish, a sixteenth of all memory stays free for those who need theirs.
- **What isn't used is back before the thread goes on.** Another thread may have changed the mapping meanwhile. Then only those pages come that still fit, and the frames of the others are free again at once. So nobody is refused memory because of a wish that is over. While a wish is cleared, though, its frames are out: if others use up the last sixteenth in just that time, the next one is refused up to 63 frames too early.
- **Memory that may be run comes page by page,** because each page has to be published as code.
- **The kernel writes to the first of 2 MiB that nobody has had,** as soon as somebody takes it. The first one there may be a page table, and that is read before anybody writes to it. If a guest reads first, Linux as a host shows all 2 MiB as one page of zeros that everybody shares, and splits that at the first write. Then they come as 512 small pages, with two faults for each. With 512 MiB in use this happened once, and took 40 ms of 150.
- **A page that came along costs memory even if nobody ever touches it,** and it counts as one that lies before the next. So whoever touches only the pages 0, 1, 2, 4, 8, 16, 32 and 64 of 2 MiB has 128 of them. That is the worst case: 64 pages for a fault. It has its own count, and `munmap` can take it alone.
- **Nobody is refused because of them** (`space/unused.rs`). Whoever finds no memory looks through all spaces first, for pages that came along and that nobody has used. A page is used if a byte of it isn't 0. No CPU has to say so: a guest of a Mac's hypervisor can't hear which pages were touched. The entry of such a page goes, every CPU flushes, and only then a second look says whether it's still zeros. A write in between is either there or waits for the space's list. The program can't tell: its next touch brings zeros again. It goes 64 pages at a time, each in one hold, and gives way after 512. A kill ends it, and 512 pages are enough for one try.
- **How somebody finds them.** Each list of 512 places notes which 64 of them have such pages, and the free frames count how often such pages have come to a place, with a touch or with a move (`CameAlong`). The count goes up in the hold that puts them there. So if a look goes past them just before, the count is another one afterwards. It never goes down, and a look that finds none left notes the count at which it began. A thread that has looked carries its count into the line. If it's another one by the time that it would be refused, it looks again. So whoever is refused has seen every such page that was at a place by then and could go back. A page that a touch has in its hands isn't at a place yet: see above.
- **A page with the note never has two owners.** A fork looks at them before it shares them. Whatever is still zeros goes back, whatever somebody has used loses its note, and then the page is one like any other. So nobody has to ask whether a second owner keeps a page from going back, or wait until that one lets go of it. A type holds this: `List::share` and `List::names` take only a `Settled` list, and that borrows the block, so nobody can keep it beyond the hold in which it was asked for.
- **A fork settles each 2 MiB in turns, just before its child gets that list.** It goes on with the same turns of 64 pages as a look, with a flush for each turn in which something goes back. A kill ends it between two of them. The other threads of the program wait with their touches until the fork is over, so no new page comes to a list that is settled. If a fork is refused or killed halfway, some unused pages have gone and others have lost their note. The parent can't tell, and still writes to all of them.
- **The price is at the first fork after new memory.** It reads each page that came along once, and each only once in its life. Where a program has written to a page, the first or the last word usually says so. In Python, bash, Perl and `rustc` that settled 79 to 98 of 100 used pages, and most of the others were settled within 512 bytes *(measured on Linux as a host, from the memory of running programs)*. So it reads those two, and then all from the front.
- **Whoever has a space's list doesn't ask for memory,** and the compiler says so (`MayAllocate`). A look goes through all lists, so whoever had one couldn't look, and was refused beside pages that nobody had used. That goes for a fork, `mmap`, `munmap`, `mprotect`, `mremap` and `madvise`. They only ask whether there is a frame at once. If not, they let go of the list, take that one thing the ordinary way, and go round with it. So each round has one thing more, and there are at most as many rounds as things. The space still says that a change is going on, so whoever wants another one waits.
- **A look comes to an end beside a program that forks and forks.** It goes from the newest space to the oldest, so it never meets one that was made after it began.
- **A look beside a change of rights flushes for itself.**

*Measured on KVM, x86-64, one CPU, millions of cycles, the same program with the kernel of `main` and with this one, by turns: the medians of 9 rounds, twice.* It maps 64 MiB, touches it in order, and forks twice. Rows two to four write one word to each page. The last one has the worst case for a fork: 128 pages in each 2 MiB, of which nobody has used 120.

| | touch | first fork | second fork |
|---|---|---|---|
| each page is full | 86 to 89 → 25 to 28 | 0.9 → 3.2 to 3.6 | 0.05 → 0.05 to 0.07 |
| only the first word | 89 to 100 → 19 to 20 | 0.9 to 1.1 → 3.3 | 0.05 to 0.06 → 0.05 to 0.06 |
| only the last word | 85 to 89 → 18 | 0.9 to 1.0 → 3.6 to 3.7 | 0.05 → 0.05 |
| only a word in the middle | 93 to 96 → 18 to 23 | 1.0 → 23 to 40 | 0.05 to 0.06 → 0.08 to 0.09 |
| 8 pages in each 2 MiB | 1.1 to 1.3 → 2.9 to 4.0 | 0.2 → 6.0 to 6.7 | 0.05 → 0.05 |

With 1 GiB the second fork takes 0.5 to 0.8 either way.

*Tests,* on real CPUs and on the fake one: `new_pages_in_order_come_together`, `new_pages_here_and_there_come_alone`, `new_pages_stay_in_their_place`, `new_code_comes_page_by_page`, `new_pages_go_back_one_by_one`, `a_child_has_new_pages_of_its_own`, `somebody_is_there_before_new_pages`, `new_pages_stay_out_of_a_move`, `whoever_needs_memory_gets_what_came_along`, `somebody_writes_as_a_page_goes`, `a_change_gets_what_came_along`, `somebody_writes_as_a_fork_settles`, and `first_touch_makes_no_exit` with a program's exact count. *Only on the fake CPU:* `new_pages_without_memory_change_nothing`, `new_pages_come_alone_without_neighbours`, `new_pages_leave_the_last_memory_alone`, `what_a_wish_took_is_there_for_others`, `whoever_waits_for_a_right_has_no_frames`, `new_memory_is_written_first`, and all in `fake_memory/unused.rs`. *With a program:* `last_memory`, whose child needs nearly all memory while its parent lives, with what real Linux says to it. *In every order:* the scenario `a_touch_beside_a_fork` in `carrick-kernel/src/model/memory.rs`. *Planted:* `ATouchBringsOnlyItself`, `ATouchAlwaysBringsMany`, `ATouchGoesPastItsMapping`, `ATouchGoesBeforeItsMapping`, `ATouchBringsWhatMoves`, `NewPagesCoverAnother`, `NewCodeComesInMany`, `NewPagesAreNeeded`, `NobodyLooksHowMuchIsLeft`, `ARunIsCountedOnce`, `NobodyLooksAgain`, `UnusedPagesTakeTheirTime`, `UnusedIsntCounted`, `ASleeperKeepsItsFrames`, `NewMemoryIsReadFirst`, `NobodyMarksWhatCameAlong`, `NobodyLooksForUnusedPages`, `OnlyTheFirstSpaceGivesBack`, `TheKilledLookOn`, `ALookKeepsItsCpu`, `ALookGoesOverAllBlocks`, `NobodyFlushesForUnusedPages`, `OnlyTheFirstLookCounts`, `OneLookIsEnough`, `AForkIsRefusedAtOnce`, `AForkThatLooksSaysNothing`, `PagesCountBeforeTheyAreThere`, `NobodyHearsOfAMove`, `TheCountBeginsAnew`, `ALookBesideAChangeDoesntFlush`, `ALookMeetsWhatCameLater`, `NobodyWaitsForWhoLooks`, `WhoHasLookedGivesNothing`, `EachRefusalLooksAgain`, `AChangeIsRefusedAtOnce`, `AWishInLineIsOneRun`, `ATouchKeepsWhatItMayNotNeed`, `AForkSharesUnusedPages`, `AForkSettlesTooEarly`, `ABlockForgetsWhatCameAlong`, `AForkSettlesInOneHold`, `TheEndsOfAPageAreEnough`, `AMoveForgetsWhatCameAlong`, `ALookKeepsTheSpaceBefore`.

**It goes in blocks of 2 MiB** (#4821). An unmapped page cost 770 cycles, and Linux in the same VM needs 65. Each page went alone: a place in the shootdown, an errand written into the page, the lock on free memory, and a merge with its neighbour. And there was a flush for each 64 of them.

- **2 MiB go as one if nothing else is mapped there,** whether another space has them too or not. Their entries go in one hold of the space's list, with one flush. The list of pages goes too, as it is, and nobody looks at a page until all locks are open.
- **The frames of a list come back as neighbours.** The last one who lets go of a list counts down each page. Those that nobody else has are written into the list's own frame, with one word for as many as lie side by side. So this never needs memory. One errand gives them all back, and doesn't touch them, but for the first one, where the errand is.
- **The CPU says that it gives memory before the first page is counted down** (#4964), and the pages are on its list only after the last. After an unmap, and at the end of a space, it has said so long before. But a list also goes when a space copies it and its other owner ends just then.
- **Others get the lock on free memory in between,** after 64 such words. If the pages lie here and there, that's 64 pages.
- **If something stays in the same 2 MiB,** the pages go as before, up to 64 with one flush.

*Measured on KVM, x86-64, medians of 9 to 21 pairs, by turns:* `munmap` of 400 MiB takes 228 cycles a page (768 before). `forks 0 512`, which uses 512 MiB and ends, takes 112 ms (130), and 55 ms (68) if the frames have been used before. To map, touch and unmap 512 pages takes 644,000 cycles (810,000), 33 pages 85,000 (89,000), and one page 16,900 (16,300).

*Tests:* `a_block_goes_in_one` counts the flushes and how often the lock is taken, on real CPUs and on the fake one. `more_than_64_pages_go_in_turns` and `a_kill_ends_a_change_within_a_turn` have both ways, and `what_is_gone_costs_nothing` has blocks that become empty beside something that nobody has touched. On the fake one, `a_touch_waits_for_a_list_that_goes_at_a_copy` has the copy. *Planted:* `AListTellsNobody`, `OnlyASharedBlockGoesWhole`, `EachFrameGoesByItself`, `AllGoInOneHold`, `NeighboursLoseTheirRest`, `WhatOthersHaveGoesToo`, `AListGoesBeforeItsPages`.

**Code on arm64.** `publish_code` has to run before a page is first mapped executable (`crates/carrick-arch/src/lib.rs:90`). For an image's page, that is before its first use by any program of the machine. The page never changes afterwards, so once is enough. *The first cut does it each time that an entry with `execute` is made,* like today. Section 4, item 2 decides whether a bit for each page of the image is worth it.

**Linux's `mmap` of a descriptor,** in `memory.rs`. It gets the file with `Files::get`, asks its `Node` for `object`, both before any lock. Then it maps the object inside `Space::change`, as it does for memory without a file. A private mapping has its `Promise` as such memory has: `NotYet`, and what `opens` says once somebody may write there. A shared one is `Waived`. The order of mistakes for anonymous memory is in `SLICE2.md` 2.0. For files *(asked)*:

| What | Answer |
|---|---|
| folder, pipe, `/dev/null` | ENODEV, but if it's to be shared and written, EACCES |
| a descriptor that isn't open, or was opened with `O_PATH` | EBADF |
| a descriptor that isn't open for reading, whatever it leads to | EACCES |
| `MAP_SHARED` with `PROT_WRITE`, and the file is open for reading | EACCES |
| offset not a multiple of a page | EINVAL |
| offset and length together are too large: more than 2⁶³ − 1 for a file, or 2⁶⁴ for anything else | EOVERFLOW |
| offset behind the end of the file | works, and each touch is SIGBUS |
| `MAP_PRIVATE` with `PROT_WRITE`, open for reading | works |
| any of these mistakes, and too much memory as well | the mistake |

The record of `mmap-descriptors` has all of them but `/dev/null`, for both CPUs. **The limits on memory come next, and then the promise** that shared memory needs *(records: `mmap-limits`, `mmap`)*: if a limit says no, what was at a fixed place stays, and if there is no promise to be had, it's gone. So `may_map` stands between `Wanted::source` and `shared`. Shared memory counts for `RLIMIT_AS` and never for `RLIMIT_DATA`. A page of a file that is the program's own counts for both, once it may be written.

`MAP_DENYWRITE` is ignored, as mmap(2) says. The loader of glibc sets it *(traced)*. `/dev/null` with ENODEV is what I saw, but not every device is like that.

*Tests,* on the fake CPU: `a_page_that_is_only_read_takes_no_frame`; `a_write_copies_and_the_image_stays`, which compares the whole image afterwards; `a_child_shares_what_it_should`; `both_find_the_same_new_page`; `two_bring_one_page_at_once` (two CPUs, one object); `a_fork_leaves_shared_memory_open`; `the_last_one_frees_it`; `the_rest_of_the_last_page_is_zero`; `behind_the_end_is_sigbus`; `protect_cant_give_more`; `nobody_shares_an_image_to_write`; `a_page_brings_its_neighbours`; `neighbours_stop_at_the_mapping`, `…_at_the_end_of_the_file`, `…_at_a_page_of_its_own`; `a_files_pages_stay_out_of_a_move`, on real CPUs too; `one_list_has_both`, for a program, its child and that one's child in every order, with the exact cost of each step; `shared_memory_comes_only_where_it_has_a_place`; `nobody_gets_a_copy_of_shared_memory`; and `random_programs`, up to four of one family against a plain model of what each should see. On KVM and a Mac: `different_code_at_one_address`, with more than 100,000 turns (section 5, row 2). And `a_cut_shows_the_same_bytes`, `strangers_stay_apart`, `two_images_stay_apart`, `limits_stay_apart`. *Planted:* `ACutBeginsAnew`, `StrangersAreJoined`, `TwoImagesAreOne`, `LimitsArentCompared`, `AnImagePageIsWritable`, `AnImagePageIsCounted`, `ASharedPageIsCopied`, `AForkTakesWriteAway`, `ATouchGoesPastItsMapping`, `ATouchBringsWhatMoves`, `NeighboursCoverAnOwnPage`, `ImageCodeNotPublished`, `PastTheEndIsZeros`, `AProgramsPagesAreGlobal`, `AForkTakesSharedMemoryApart`, `OnlyAPageOfItsOwnChangesTheList`, `SharedMemoryOpensItsBlock`, `APrivateWriteIsEverybodys`, `ItComesWithoutAPlace`.

*What `different_code_at_one_address` can't show:* that `publish_code` is needed for a page of an image. Such a page never changes, so no cache has older bytes of it. The fake CPU runs what a page had when somebody last published it, and that is how `an_images_code_runs` notices `ImageCodeNotPublished`. On real CPUs the test shows that each program runs its own code, also while the other CPU enters the same page in a new space.

*Leaves out:* shared mappings of a file that somebody writes (slice 6); System V shared memory; the list of who maps an object, which `DESIGN.md` 6.1 wants, because only a file that gets shorter needs it.

*Done when* `mapfile`, `rosharedbus`, `mapfixed`, `mapfixedfork`, `mmap`, `mmap limits` and `mmap descriptors` pass. `mapfile` opens a file of our own image, and `cases_that_run_already` in `tests/slice3.rs` holds it to that. `rosharedbus` and `mmap descriptors` open one too, and the ladder gives them an image with the files that any Linux has. `mmaptrimprotect`, `mmapv8align` and `hugepage` were on this list too, but each of them calls `madvise`, so they belong to 3.9.

---

### 3.5 Paths (D)

*Files:* `carrick-guest-linux/src/{paths,open,read,descriptors,files}.rs` and `carrick-linux-abi/src/open.rs`. `paths.rs`, `read.rs` and both `open.rs` are new. #4846 has the reasons for each, and what Linux answers.

**The walk is Linux's own,** as `core.md:887` wants it: `carrick-files` knows single names, and links, `..`, slashes and rights are here.

```rust
/// The first argument of `openat`. The third one is a number that is no descriptor. Only a relative path asks for it.
pub enum RelativeTo { WorkingFolder, Descriptor(Fd), Nothing }          // carrick-linux-abi
/// What `open`'s flags mean together. `None` is EINVAL.
pub enum How { Place { .. }, File { .. }, Nameless { .. } }             // carrick-linux-abi

/// What becomes of the last name. `Make` is for `O_CREAT`.
pub(crate) enum Last { Follow, Itself, Make { follow: bool } }
pub(crate) struct There<S: Sys> { pub node: Node<S>, pub attr: Attr }
/// Slice 6 needs the folder and the last name too, to make something new.
pub(crate) struct Found<S: Sys> { pub there: Option<There<S>>, pub slash: bool }
impl<S: Sys> Found<S> { /** ENOENT, or ENOTDIR behind a slash. */ pub fn there(self) -> Result<There<S>, Errno>; }

/// The path that a program gave: at most 4095 bytes. `None` if it's empty, because not every call says ENOENT then.
pub(crate) fn path_of<S: Sys>(cx: &mut Cx<'_, S>, from: Text) -> Result<Option<Path<S>>, Early>;
/// For a call of a program.
pub(crate) fn find<S: Sys>(cx: &mut Cx<'_, S>, me: &LinuxThread<S>, to: RelativeTo, path: Path<S>, last: Last) -> Result<Found<S>, Early>;
/// The same for whoever has no thread yet: 3.6 finds a container's first program so.
pub(crate) fn walk<S: Sys>(by: &mut impl Loader<S>, from: Place<S>, path: Path<S>, last: Last) -> Result<Found<S>, WalkEnd>;
/// May they do this with it? In this slice they are always root.
pub(crate) fn may(who: Who, file: &Attr, want: Wanted) -> Result<(), Errno>;
pub(crate) enum Who { Root }
/// Any of the three, as in `access`. To go through a folder is `run`.
pub(crate) struct Wanted { pub read: bool, pub write: bool, pub run: bool }

/// A root, and a folder to begin in.
pub(crate) struct Place<S: Sys> { pub root: Node<S>, pub folder: Node<S> }
/// The process's own `Place`, under one lock. `None` without an image, and then nothing is at any path (ENOENT).
pub(crate) struct OfProcess<S: Sys>(Option<Locked<Place<S>, ObjectL, S>>);
```

**How it goes.** A loop, and never a recursion (STACK). It has the node where it stands, and what is left of the path. For a link it takes the target, and puts what was left behind it on a list in the kernel's heap. So a path without links needs two allocations, for its text and for that list, and each link needs one more. After 128 names it breathes, and a link counts as 8.

- **Each folder on the way** is asked about with `may(.., run)`. Root may go through any folder. For a *file*, `run` needs at least one `x` in its mode, also for root. Something in the middle that isn't a folder is ENOTDIR.
- **What `FileEnd` becomes:** `Ended` goes through `signal::ended`, `NoMemory` is ENOMEM, and `Damaged` EIO.
- **At most 40 links in one walk.** The 41st is ELOOP *(asked; path_resolution(7) says 40)*.
- **`..` at the process's root stays there.** It compares `FileId`s. An absolute link begins at the process's root, never at the image's.
- **A slash at the end of a link's own text** counts as one behind the path, if that is the last link.
- **A slash at the end** means: it must be a folder, and if it's a link, follow it, also if the call said not to. So `lstat("link/")` describes the folder *(asked)*.
- **`..` after a link goes to the parent of where the link led,** and not back along the text. The old carrick got that wrong (#2490).
- **Nothing is kept from one walk to the next.**

**A program can't leave its root,** because no step can:

| Way | Why it fails | Test in `escape` |
|---|---|---|
| `/../../x`, and `..` in a link's target | The root is its own parent in the walk | yes |
| An absolute link | It begins at the process's root. The host never follows a link: the old carrick let the host do it, and a link led out (#2503) | yes |
| A descriptor of a folder | It's a node in the same tree. There is no other tree in this slice | yes |
| A name with a slash or a zero in the image | `Name` can't be made from it, and the packer refuses it | host test |
| A layer that writes through a link out of the image | The packer never writes to a path of the host. It builds a tree in memory | host test, 3.8 |
| `/proc/self/root`, `/proc/self/fd` | Not there until slice 7. **They will be ways out if somebody forgets,** so slice 7 has to add them to `escape` | no |

**`open`, `openat`.** The order *(asked, and of 6.12.115 too)*: flags that contradict each other, then the path's text, then a reserved number (EMFILE; that's `Files::open_new` for one file, whose `make` does all that follows), then where the path begins, then each name, and at last what is there. That is 6.12's order. Linux 7.0.14 looks for the number before the text, and carrick does as 6.12 for now. The ladder's program `openat` asks for it, and knows what each version says. `at_the_end` in `open.rs` is that last step. An empty path, one of 4096 bytes and a bad address are mistakes of the text. A name of 256 bytes and a bad descriptor are the walk's *(record: `paths`)*. Linux was asked for all 1,024 sets of eight flags and an access, for 16 paths on a read-only root, and the answers are in `open_says_what_linux_said`. `paths` and `readonly` have some of them too:

| Case | Answer |
|---|---|
| empty path | ENOENT. Also with a descriptor that isn't open |
| a name of 256 bytes; a path of 4096 | ENAMETOOLONG. After `nothere/` it's ENOENT, and after `file/` ENOTDIR |
| relative, and the descriptor isn't open; is a file | EBADF; ENOTDIR. With an absolute path nobody looks at the descriptor |
| `file/`, `file/.`, `file/..` | ENOTDIR |
| `O_DIRECTORY` on a file | ENOTDIR |
| `O_NOFOLLOW` on a link | ELOOP, but ENOTDIR if `O_DIRECTORY` is there too, and with `O_PATH` it opens the link itself |
| a folder, for writing or with `O_CREAT`; `new/` with `O_CREAT` | EISDIR |
| `O_CREAT` with `O_DIRECTORY` | EINVAL |
| `O_CREAT` with `O_EXCL`, and something has the name, also a link that leads nowhere | EEXIST |
| **read-only root:** `O_WRONLY`, `O_RDWR`, `O_TRUNC`; a new file; `O_TMPFILE` | EROFS |
| `O_CREAT` for a file that is there, only for reading | works |
| `O_CREAT` in a folder that isn't there | ENOENT |
| access mode 3 | opens, and can neither read nor write |
| a flag that nobody knows | ignored |

**What an open file is.** `What` gets three more kinds, and `fstat` of them is 3.7's:

```rust
pub(crate) enum What<S: Sys> { Null, Stream(..), Reading(..), Writing(..),
    File(Node<S>, Locked<Next, ObjectL, S>),
    Folder(Node<S>, Locked<Next, ObjectL, S>),
    /// Only a place in the tree: `O_PATH`.
    Place(Node<S>),
}
/// Where the next read begins: 0 to 2^63 - 1.
pub(crate) struct Next(pub Position);
```

- **The position is in the open file.** `fork` and `dup` share it, so a parent and its child read a file once between them. `pread64` doesn't touch it.
- **A `read` claims its stretch first.** In one short hold it asks how much there is from the position on, and moves the position behind that. Then it copies, in stretches of 1 MiB, and breathes between two of them. There it ends if its container does, or if a signal ends its process. It holds nothing meanwhile. So two readers never get the same bytes, every read is whole, and nobody waits for another one's copy. That is what Linux does for its programs too, with a lock that it keeps for the whole copy *(asked: 3 MiB at a time, by two processes)*. *Why not such a lock:* nobody may breathe while others wait for something that he holds, because whoever runs next may compute for ever (`Cx::breathe`'s own comment, *(code)*).
- **If the program's memory has a hole,** the position goes back to it, but only if it's still where this read has put it. If somebody else has read or seeked meanwhile, their place stays, and nobody gets the bytes behind the hole. A seek to the very place that this read has put it to can't be told from none. `docs/linux.md` says so.
- **The size is asked for each time,** and never kept.
- **What `F_GETFL` shows** beside the access: `O_LARGEFILE`, the four flags that `F_SETFL` can change, and `O_DIRECTORY`, `O_NOFOLLOW`, `O_DSYNC`, `O_SYNC` and `O_ASYNC` as they were given. After `O_PATH` only that, `O_DIRECTORY` and `O_NOFOLLOW` *(asked)*.
- **`/dev/null` in the image** becomes `What::Null`. Any other device, and a named pipe, is refused with ENXIO, "no such device" in open(2). *Docker has the usual ones in `/dev`, so this is a gap and not an answer:* it also counts as unwritten.
- **`lseek`** *(asked)*: ESPIPE for a pipe, but EINVAL first if `whence` is wrong; EINVAL for a place below 0 or too large; behind the end is fine. `SEEK_DATA` and `SEEK_HOLE` treat a file as data to its end, and say ENXIO there. On `/dev/null` it's always 0.
- **`read`** of a folder is EISDIR, also of 0 bytes, and with `O_PATH` EBADF. But it's EINVAL first, as with a file, if the position and the length together are more than 2^63 - 1. `readv` of 0 bytes is 0, whatever it would read from *(asked)*. `pread64` with a negative place is EINVAL, also on a pipe, and otherwise ESPIPE there.
- **`chdir`, `fchdir`, `getcwd`.** The working folder is a node. `fchdir` takes the one that a descriptor has, also after `O_PATH`. Whatever is no folder is ENOTDIR, a pipe too *(record: `fchdir`)*. It was meant for slice 6, but Debian's `find -exec` finds nothing if it's refused *(asked, #4941)*. `getcwd` goes up by `parent` and `called` to the process's root, and puts the names together from the last to the first. It returns the length with the zero. Too small a buffer is ERANGE, and that comes before a bad address. It gives up with ENAMETOOLONG above 4096 bytes, before both *(asked)*.
- **`readlink`, `readlinkat`** cut without a word. A size of 0 is EINVAL, before anybody looks at the path.

*Tests:* `every_path_leads_where_it_should`: the walk against a second, simple one over a map, for all paths of up to five parts from nine names, on the host. It has links to files, folders, nothing, itself and the root. `a_slash_wants_a_folder`, `forty_links`, `a_long_walk_breathes`, `a_long_walk_is_killed`, `no_memory_on_the_way`, `the_way_to_a_folder`, `getcwd_stops_climbing`, `root_may`; `open_says_what_linux_said`, `the_first_mistake_wins`, `an_open_file_knows_its_flags`, `a_descriptor_knows_whether_it_closes`; `a_program_goes_into_a_folder_and_reads_a_link`, `an_open_folder_is_a_place_to_go`, `a_child_and_a_new_program_have_the_folder`, `without_an_image_no_path_leads_anywhere`; `the_child_reads_on`, `two_processes_share_a_position` with reads of 3 MiB, `a_hole_sets_the_position_back`, `a_hole_behind_the_first_stretch`, `a_long_read_is_killed`, `a_signal_ends_a_long_read`, `a_seek_says_where_it_goes`, `a_read_never_goes_behind_the_last_place`. Then real Linux with the same tree, by `paths`. *Planted:* `DotsLeaveTheRoot`, `AnAbsoluteLinkLeaves`, `DotsGoBackInTheText`, `ASlashIsForgotten`, `ALinksSlashIsForgotten`, `TheNameComesBeforeTheSlash`, `FortyOneLinks`, `AWalkNeverBreathes`, `AnEmptyPathIsTheFolder`, `TheDescriptorIsAlwaysAsked`, `OnlyAPlaceIsAFolder`, `GetcwdLooksAtTheEnd`, `RootNeedsNoX`, `AFolderCanBeWritten`, `OpenForgetsItsFlags`, `OpenatForgetsCloexec`, `ALinkToNothingIsNew`, `NoFollowFollows`, `AProcessCanBeInAFile`, `APlaceIsNoFolderToGoTo`, `ReadersHaveTheirOwnPosition`, `AReaderCopiesFirst`, `AHoleIsPassedOver`, `ALaterHoleTakesItsStretch`, `ThePositionGoesBackAnyway`, `ALongReadNeverBreathes`, `ALongReadIsDeafToSignals`, `PreadMovesThePosition`, `AFolderHasNoFarPlaces`, `NoBytesOfAFolder`. *Noticed by our programs too:* `O_CLOEXEC` that nobody keeps (`paths`), and zeros behind the bytes of a short read (`readfile`). Somebody changed these answers of real Linux on their way to the program, and it said something else than its record.

*Leaves out:* `openat2`, `chroot`, mounts, `/proc`. A file's `readv` and `mmap` work as `read` does, and `mmap` is 3.4's.

*Done when* `readfile`, `openempty`, `rlimitnofile`, `devnullseek` and `selfhostnameresolve` pass, and with 3.4 also `readonly`, which maps two files. **The other programs that ask about paths are on 3.7's list,** because each also makes a call that 3.7 brings *(their records)*. `readonly running` waits for slice 6: Linux says ETXTBSY there, and we say EROFS (`docs/linux.md`).

---

### 3.6 `execve` from the image (C)

*Files:* `carrick-guest-linux/src/{exec,load}.rs`; `carrick-linux-abi/src/{program,stack}.rs`.

**What it costs now** *(code, #4743)*. `place` goes over the program's parts, and `put_part` maps each as new memory, copies all of its bytes in pieces of 512, and then sets its rights. So text that nobody will ever write is copied, and has a frame for each page. That was right for one small static program. It's wrong here: glibc's `libc.so.6` alone has 1,995,216 bytes.

**What it will cost.** I took all pages of a program away, and counted what each start touches again *(asked: real Linux, Debian's programs, without their stacks)*:

| Program | Pages touched | Written | Faults, if each brings one page | … 8 pages around | … 16 | … 32 |
|---|---|---|---|---|---|---|
| `true` | 142 | 21 | 148 | 57 | 48 | 39 |
| `seq 1000` | 180 | 22 | 186 | 69 | 53 | 42 |
| `head -3` | 190 | 23 | 196 | 72 | 54 | 41 |
| `dash -c :` | 194 | 25 | 206 | 76 | 58 | 46 |
| `sort -rn` | 224 | 38 | 233 | 87 | 70 | 58 |
| `perl -e 1` | 567 | 100 | 590 | 225 | 178 | 150 |

"Around" means the aligned group of that many pages, in the same mapping, and only those that nobody may write. So **frames are no longer the cost: about 20 for a small program. Page faults are.** 2.2 measured a touch of a new page at 4,638 ticks with one busy CPU, and at 16,087 with four, on KVM (`SLICE2.md` in #4710, 2.2). A page of an image needs no frame and no zeros, so it should be cheaper *(inferred)*, but there are 150 to 200 of them.

**The budget,** as exact counts in 3.13. For one `execve` of the same program with the same strings:

| Count | Must be |
|---|---|
| `Request` | 0 |
| `Flush` | a fixed number for the `execve` itself, whatever the program's size. While the program runs, one more for each page that it reads first and writes later. Those were 2 for each small program that I counted, and 4 for `perl` |
| `FrameOut` | the pages that it writes, its page tables, blocks and stack. The test has the number for one program, and a second program with ten times the text has the same |
| `PageCopied` | only pages that it writes |
| `Fault` | the number for each of the programs above, after section 4, item 1 |

**Where the budget is held.** `a_start_costs_exactly_this` has all five for a start of our own `costs`, on one CPU and on two, and every pull request runs it. `what_a_start_costs` has them for programs of Debian, and runs at night, because those come from a registry.

**What has to be cached to stay under Docker's time? Nothing new.** The image's pages are already in the machine's memory, and each start maps the same ones. *What I'd not build without a measurement:* a parsed form of the program's head (reading it is one look at a page that is there), and page tables that several programs share.

**How a program is loaded.** `Program::parse` wants the whole file in one slice (`crates/carrick-linux-abi/src/program.rs`). Now it gets the head, and says what it wants mapped:

```rust
impl Program {
    /// `head` is the beginning of the file, as much as `HEAD`. The program headers may be elsewhere, and then `More` says where.
    pub fn parse(head: &[u8], size: u64, machine: Machine) -> Result<Parsed, BadProgram>;
}
pub enum Parsed { Program(Program), More { from: u64, len: usize } }
/// Bytes of a file: where they begin, and how many. Whoever makes one has looked whether it lies in the file.
pub struct FileRange { pub from: u64, pub len: u64 }
pub struct Part { pub at: UserVa, pub pages: Pages, pub rights: Option<Rights>,
    /// Which pages of the file, and how many bytes of the last one. The rest of the part is zeros.
    pub from: Option<FileRange> }
impl Program {
    /// Where the path of the interpreter is, `PT_INTERP`.
    pub fn interpreter(&self) -> Option<FileRange>;
}
/// As much of a file as `execve` looks at first. A `#!` line may use 256 bytes of it.
pub const HEAD: usize = 4096;
```

- **A part becomes one or two mappings:** private over the file's object, and private zeros behind it. If the part may be written and its file's bytes end inside a page, the rest of that page is made zero *there and then*. That's one copied page. If it may not be written, the page stays the image's, and what the file has behind the part can be read there, as on Linux *(record: `scripts-programs`)*. Whole pages behind it are zeros in both cases.
- **`place` keeps its form, and `put_part` changes.** After slice 2, `place` ends with `begin_heap(space, at, me, behind(&program))`, and no way through it may leave that out. Without it the first `brk` stops the kernel *(code: `move_heap` in `memory.rs`, #4710)*. With an interpreter, the heap still begins behind the *program*.
- **It never uses an image's address:** `look_at` for the head, `object` for the parts (D4.10, item 3).
- **The interpreter** is a second program, put at a place of its own. The program counter begins in it. `AT_BASE` says where it is, and `AT_ENTRY`, `AT_PHDR` and `AT_EXECFN` stay the program's *(asked)*. If it isn't one that can move, it goes where it says, and `AT_BASE` is 0. It may be a link, or a relative path, which begins at the working folder. If it wants an interpreter itself, nobody looks at that *(asked)*.
- **What can be wrong with it** *(asked)*: not there ENOENT; a folder, or nobody may run it, EACCES; too short to be a program, a script, or empty, EIO; long enough but no ELF file, ELIBBAD; a path without a zero at its end, ENOEXEC. All of that comes before the old program is gone.
- **`#!`** *(asked)*. Linux looks at the first 256 bytes. Blanks around the interpreter's name are skipped. All of the rest of the line is one argument, without the blanks at its end. The new arguments are the interpreter, that argument if there is one, the script's path as the caller gave it, and the caller's arguments without the first.

| `#!` | Answer |
|---|---|
| nothing but blanks behind it | ENOEXEC |
| the file is only `#!` | EACCES |
| the name doesn't end within the 256 bytes | ENOEXEC |
| a long argument | cut |
| the interpreter isn't there, also because the line ends with `\r` | ENOENT |
| it's a folder, or nobody may run it | EACCES |
| a script whose interpreter is a script, and so on | five work, and the sixth is ELOOP, once its interpreter has been found *(asked, and record: `scripts`)*. execve(2) says four |
| text without `#!`, or an empty file | ENOEXEC. The shell then runs it by itself |

- **`AT_EXECFN` stays the script's path.** The thread's name is the script's too, and a link's or a program's in the same way: the last part of the path that somebody has run, up to 15 bytes of it *(asked)*. `execve` and a launch both take it from `Chain`, and `PR_SET_NAME` and `PR_GET_NAME` come with it. *Tests:* `a_program_is_called_by_its_path` and `a_name_is_cut_as_on_linux` ask Linux; `a_new_program_has_a_name_of_its_own` and `a_name_ends_at_its_zero` on the fake CPU; and `prctl` in the ladder, against its record. *Planted:* `AScriptIsCalledAsWhoRunsIt`, `TheFirstProgramHasNoName`, `ANewProgramKeepsTheOldName`, `AChildHasNoName`, `ANameWithoutItsZero`, `ANameGoesOnBehindItsZero`.
- **What happens to the old program doesn't change.** `begin_again` closes descriptors, resets handlers (an ignored signal stays ignored), and tells the family. The working folder and the root stay.
- **The first program of a container** goes the same way, in `load`: the walk, then `place`. If its path has no slash, `load` tries each folder of `PATH` in its environment, in their order, and takes the first where the file is there and may be run. That is what Docker does: `src/first.rs` has the list, and a test asks Docker. No such program is `StartError::NotFound`. Anything that `execve` would call ENOEXEC, EACCES, EIO or ELIBBAD is `BadProgram`.
  - **If there is no `PATH`,** Docker sets `/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`. An empty `PATH` finds nothing.
  - **A folder, a file that nobody may run and a dead link are passed over.** With a slash in the path they are the mistake itself.
  - **A folder of `PATH` that doesn't begin with a slash** isn't one to look in. Docker refuses a program that it finds there.
  - **The program hears the name as somebody wrote it,** and `AT_EXECFN` is the path that was found.
  - **If the working folder isn't there, Docker makes it,** even on a read-only root. We can't until slice 6. Until then it's `StartError::NotFound`. For `docs/linux.md`.
- **The first stack.** Its 8 MiB come with #4710. #4520 has the entries that are missing. For glibc and musl on x86-64, I saw none that they can't do without *(inferred: `rseq` and the vDSO are optional, and the loader finds its own place)*. On arm64 they need #4711, which gets its builder before 3.1.
- **`execve` from a path** uses 3.5's walk. The error of the walk comes before those of the strings, as in F5. `execfatalstatus` and `execvenonutf8` are its yardstick, and `forkserial` with 2.4.
- **STACK.** F5's deepest path takes about 9,430 bytes on x86-64 and 8,610 on arm64, of the 12 KiB that are allowed (#4743). The walk ends before the loading begins, so the two don't add up. The head and the interpreter's path go into the heap, not on the stack. An `execve` with an interpreter, and a launch with a script, take between 7 and 8 KiB on x86-64 *(measured on KVM, with `MOST` in `stacks.rs` at 7,168 and at 8,192)*. On arm64 nobody has measured it yet.

**The first cut** has a static program, from the image, for a launch and for `execve`. Its tests, in `carrick-guest-linux/src/load/tests.rs`, are `a_part_shows_its_file` (the same rows as `what_is_around_a_parts_bytes`, which asks Linux), `a_long_program_costs_what_a_short_one_does` and `whoever_asks_for_no_program_goes_on`; and `the_first_child` in the ladder has a whole start in numbers. *Planted:* `TextIsCopied`, `TheRestOfAPageStays`, `AFolderIsRun`.

**The second cut** has the interpreter, `#!`, `PATH`, a folder to begin in and `StartError::NotFound`. `chain.rs` goes from the file that somebody names to the one that runs, for a launch and for `execve`, and `launch.rs` has what only a launch does. Its rules were asked of Linux 6.12 on x86-64, and `carrick-linux-abi/tests/stack.rs` asks again in each run: `an_interpreter_is_named_as_on_linux`, `what_an_interpreter_may_be`, `an_interpreter_hears_of_the_program`, `scripts_can_run_each_other`, `a_relative_interpreter_is_where_the_caller_is`, `a_scripts_strings_count_too`, and `a_first_line_is_read_as_on_linux` with some thousands of random lines. On the fake CPU, in `carrick-guest-linux/src/chain/tests.rs`: `a_script_is_run_by_another_file`, `a_mistake_on_the_way_leaves_the_old_program`, `a_relative_interpreter_is_where_the_caller_is`, `an_interpreter_gets_its_base`, `a_scripts_strings_count_too`, `a_container_begins_where_it_says`, `a_damaged_file_leaves_the_old_program`. `an_exec_that_fails_changes_nothing` and `a_kill_ends_a_long_exec` go through a script and its interpreter too, and `a_kill_ends_a_program_of_many_parts` kills a load between two parts. A program may start where it has no code, because its interpreter starts in its place: `a_program_runs_here_if_it_runs_on_linux` asks Linux, and `nothing_is_left_of_two_thousand_old_programs` in the ladder has such a one. *Planted:* `ItStartsInItsCode`, `AnyInterpreterWillDo`, `AScriptsStringsAreFree`, `SixScripts`, `NobodyLooksBehindTheSixth`, `AnInterpreterIsFromTheRoot`, `AProgramIsOneStretch`, `AScriptKeepsItsFirstArgument`, `ALineIsReadToItsEnd`, `TheLastInterpreterCounts`, `BaseIsForgotten`, `TheHeapIsBehindTheInterpreter`, `ItBeginsInTheRoot`, `PathIsSearchedBackwards`.

*Files that go* with the first cut: `exec::OfProcess`, `look_up`, and `Payload`'s files (3.1).

*Leaves out:* a vDSO (D7: until slice 4 has measured clocks); `execveat`; exec beside other threads (slice 4); programs of other users (slice 7).

*Done when* Debian's `true` and Alpine's run on both CPUs, 3.0's program `scripts` passes, and the budget's counts are exact. That program and its records come to `main` with #4833. Until then the tests in `chain/tests.rs` and in `tests/stack.rs` ask the same.

---

### 3.7 What a file is (D)

*Files:* `carrick-guest-linux/src/{attributes,folders}.rs` (new); `carrick-linux-abi/src/records.rs`.

One function makes a `FileInfo` from an `Attr`, and `stat`, `lstat`, `fstat`, `newfstatat` and `statx` all use it. The type is in `carrick-linux-abi`'s `records.rs`, and `OpenFile::info` in `descriptors.rs` has it for what isn't in an image.

| What | What we say | Why |
|---|---|---|
| device | one number for each image | On Docker a container's root has one too, also for files from different layers *(asked, with a merged folder of my own)* |
| inode | the node's number | It's the same for each hard link. `getdents64` says the same, as Linux does *(asked)* |
| links | a file: how many names it has. A folder: 2, and 1 for each folder in it | **Differs from Docker,** where a folder that comes from several layers has 1 *(asked)*. Ours is what a folder of one layer has. For `docs/linux.md` |
| size | a file's bytes; a link's target; a folder 4096 | A folder's size has no meaning, and 4096 is usual |
| blocks | the size in whole pages, in units of 512 bytes | |
| times | all three are the time in the image | **Differs from Docker,** where two of them say when the image was unpacked. For `docs/linux.md` |
| mode, user, group | from the image | |

- **`statx`** fills what `STATX_BASIC_STATS` names, and leaves out when the file was made. Its mask says so, which statx(2) allows. The mistakes *(asked)*: the reserved bit of the mask, and both sync flags together, are EINVAL.
- **`newfstatat`** *(asked)*: an unknown flag is EINVAL before the path. So says 6.12, and we do as it does. 7.0 doesn't look at one if the path is empty or null, `AT_EMPTY_PATH` is set and there is a descriptor (#4936). An empty path is ENOENT without `AT_EMPTY_PATH`, and with it the descriptor itself. A null pointer with `AT_EMPTY_PATH` is an empty path too. 6.12 says so for a descriptor and EFAULT for the working folder, 7.0 says so for both *(asked)*, and we do as 7.0. So no record can have it. For `statx` both work, on 6.12 and on 7.0 *(record: `whatfiles`)*. The three flags about servers and mounts change nothing, and only `statx` refuses both sync flags together.
- **`access`, `faccessat`, `faccessat2`** *(asked)*: `W_OK` on a read-only root is EROFS. Root may read anything, but `X_OK` wants at least one `x`, or it's EACCES, and that comes before EROFS if both are asked. A device and a named pipe can be written there all the same, because what is behind them isn't on that root.
- **`getdents64`** *(asked)*: `.` and `..` come first, and `..` of the root is the root. Each record is a multiple of 8 bytes. If not even one fits, it's EINVAL. A file is ENOTDIR, and a bad buffer EFAULT. `lseek` to 0 begins again, and to an earlier `d_off` goes on from there.
- **`getdents64` writes one record at a time,** straight from where the name lies. If the program's buffer has a hole after the first record, it answers how much went in, and the next call goes on with the second *(record: `whatfiles-lists`)*. At the end of a folder it answers 0, also without room or a place *(record)*.
- **Whoever lists has the folder's place to himself until his names are copied.** Only the copy tells how many names the program has room for. So the place is behind a lock at `PositionL` that others sleep on: a list looks where the folder is, copies up to 256 names from there, and moves the place behind the last one, all in one turn. Two processes with one descriptor get each name once. A seek waits for that turn, as it does on Linux, and so does a `read`, which only hears EISDIR. Whoever waits hears a signal that ends its process. Between two such turns a list breathes, and holds nothing. *Not like a `read` of a file, which claims first:* how much a file has is known before the copy.
- **If somebody seeks between two stretches, the list ends there,** with the names that it has. One answer of Linux never has a name twice, and leaves none out in the middle, so a list can't go on from another place. A short list is always allowed, and the next one begins where the position is by then.
- **Its length is an `int`** *(asked, 6.12 and 7.0)*: 2^31 and more is EINVAL, as if there were no room.
- **A device or a named pipe has its kind in a list too.** `carrick-files` only knows that it's something special, and gives the owner's bytes along with the name. If those name no such kind, or have more than the 16 bits of a mode, the image is damaged: EIO for whoever asks about the file, and a list ends in front of it.
- **An open `/dev/null` keeps its node,** so `fstat` says the same as `stat` of the path. `What::Null` has it, or `None` for an input or output that never had a path.
- **`ioctl`** *(asked)*: `TCGETS` and `TIOCGWINSZ` are ENOTTY on all that we have. `FIOCLEX`, `FIONCLEX`, `FIONBIO` and `FIONREAD` work, the last for files and pipes. For the program's input, `FIONREAD` tells the host each time that somebody wants more, also if some bytes are there: a program may ask until a whole message is, and read nothing before that. `poll` doesn't, because one byte is enough for it. *Tests:* `the_count_goes_on_without_a_read`, `whoever_counts_gets_more`, and the program `counts_input`, which real Linux has answered. Behind a file's end `FIONREAD` is less than 0 *(asked)*. Unknown ones are ENOTTY too, and aren't counted, because that is Linux's answer. Some twenty that Linux knows for a file or a folder are ENOSYS, and are counted. They are all that Linux 6.12 knows for a file, a folder, a pipe or the null device on Docker's file system, but for those that work and one that needs a real disk: 69 million numbers were tried on each, every type and number with sizes up to 263 *(asked)*.
- **`fadvise64`** *(asked)*: ESPIPE for a pipe, before the advice is looked at. An unknown advice is EINVAL, and so is a negative length. Otherwise 0, and it does nothing.

*Tests:* `linux_said_it_of_each_file` asks about each kind of file in nine ways and compares every byte; `an_open_device_is_the_file_that_was_there`, `each_image_is_a_device`, `linux_said_who_may_what`, `which_mistake_comes_first`. `a_list_with_each_size_of_buffer` finds each name once; `an_entry_says_what_the_file_is`, also behind each place that a list has given; `two_processes_list_one_folder`, `a_long_list_is_one_answer`, `a_seek_in_the_middle_waits_for_the_copy`, `whoever_waits_for_a_folder_hears_a_signal`, `a_seek_in_the_pause_ends_a_list`, `a_long_list_is_killed`, `a_signal_ends_a_long_list`, `linux_said_it_of_each_mistake`, `a_device_of_no_kind_is_damage`. `linux_reads_the_room_for_names_as_we_do` asks the host's Linux too. `ioctl_says_what_linux_said`, `advice_is_taken_or_refused`. In `carrick-linux-abi`, each flag, mode, mask and record beside the `libc` crate and the Linux of the host. *Planted:* `LstatFollows`, `ALinkIsItsTarget`, `ADeviceIsOnTheRoot`, `RootNeedsNoX`, `AnOpenNullIsAnotherFile`, `AListForgetsWhereItWas`, `WhatHasNoRoomIsLost`, `TwoGetTheSameNames`, `AFolderIsWaitedForDeafly`, `AListNeverBreathes`, `ALongListIsDeafToSignals`, `ASeekInThePauseIsMissed`, `AnyLengthWillDo`, `OnlyTheLastStretchCounts`, `EachStretchIsWrittenOverTheLast`, `AListGoesOnElsewhere`, `RoomForLessThanNothing`, `ADeviceMayBeAFolder`, `AModeHasMoreBits`, `AMaskPromisesMore`, `TimesBefore1970AreMirrored`, `AnyAdviceIsGood`, `AnEmptyPathTakesAnyFlag`, `AllImagesAreOneDevice`, `OnlyTheFirstPageIsReady`, `FionbioForgetsTheRest`. That two names of one file have one number is held where the image is packed (`AHardLinkIsACopy`). *Noticed by our programs too, in the same way as in 3.5:* a `statx` that answers about another file for a descriptor (`whatfiles`), one that doesn't look at its flags (`whatfiles`), a link that is a file in its folder's list (`whatfiles-lists`), a zero behind a link's target (`whatfiles-others`), and a `faccessat` that looks at a fourth argument (`readonly-access`).

*Leaves out:* extended attributes (slice 6); times that change when somebody reads. `statfs` came with 3.11's small calls.

*Done when* `whatfiles` passes, and so do the programs that 3.5 couldn't finish: `paths`, `escape` and `newfstatat` need `newfstatat`, `accessx` and `readonly access` need `faccessat`, `closedstdio` needs `ioctl`, and `etchostnamefile` asks `fstat` about a file. And `lists` prints the same for the whole Debian image as in Docker, but for what the table names, and with the names of each folder sorted first. (Not `ls -l`: it asks for extended attributes and looks for a name service, and both come later.) *Where they run:* each needs an image to start from, and so 3.6. They come with Debian's programs, right after 3.6. There `tests/slice3.rs` runs each of them beside its record.

---

### 3.8 Layers (A)

*Files:* `carrick-oci/src/{unpack,tar,tree,packed}.rs` (new), `store.rs`; `carrick-linux/src/{container,lib}.rs`, and its `build.rs` (new).

```rust
// carrick-oci
impl Image {
    /// The packed file. Makes it if it isn't there. `watch` can stop that, as it can stop `tree`.
    pub fn packed(&self, limits: &TreeLimits, watch: Watch<'_>) -> Result<carrick_linux::Image, Error>;
}
```

`carrick-oci` gets a dependency on `carrick-linux`, as the crates' table in `DESIGN.md`, section 2, has it, and `miniz_oxide`, which unpacks gzip. Zstd comes later, because the crate for it has unsafe code (#4817). Until then such a layer is refused by name. An `Image` already gives its layers from the lowest to the highest, checked, with their kinds of packing *(code)*.

**Merging.** The rules are the OCI image specification's (`layer.md`):

1. The layers are applied from the lowest to the highest, to one tree in memory.
2. A name `.wh.NAME` removes `NAME`, as it came from *lower* layers. What the same layer brings stays, whichever comes first.
3. `.wh..wh..opq` in a folder removes everything in it that came from lower layers.
4. A folder over a folder changes only its attributes. Anything else over something takes its place, with all that was under it.
5. A hard link names a file that is already in the tree, also from a lower layer.

So **each layer is first read into a tree of its own, and that is laid over what is below.** Then a mark can't touch what its own layer brings, whichever comes first. Docker does it the same way. The old carrick kept a removed name from being used again (#3584), which can't happen here, because a whiteout is an act and not a thing.

- **Two passes.** The first reads only the heads of the archives, and builds the tree. Each file remembers its layer and its place there. The second copies the bytes of those that are still there. So nothing of a removed file is in the pack.
- **Some contents are never asked for.** Where carrick puts its own file, the image's file has lost its name, and the packer passes over it. Debian 13 and Alpine 3.22 have two such files each *(asked)*. The reader of layers gives one file after the other. So a closure that takes "the next one" gets the bytes of the wrong file. It has to go on until its own number comes.
- **Names from outside.** A leading `/` or `./` is dropped. A name with `..` in it is refused, with the layer's digest and the name. A parent that is a link counts only if the *same layer* brings the link. Then it's followed inside the tree, and never leaves it. A link from a lower layer isn't followed: a layer that says `lib/x` has a folder `lib`, and that takes the place of the link, with nothing in it but `x`. Its owner and its mode are those of the folder that the link led to. Docker does both with containerd's store, its default *(recorded: `in-its-own-link`, `in-a-lower-link` and `in-a-lower-link-to-a-private-folder` in `carrick-oci/tests/oci/rules.rs`)*. With overlay2 some machines follow the link (#4843).
- **What a hostile image can do is fill the disk.** So the packer stops at the size that a machine can map, counts bytes as they come out of the unpacker, and limits what all names together take: memory, and the work with them.
- **Nothing is written to the host but the one file.** So there are no links to follow there, no names that differ only by case, no owners, and no need to be root.

**Where it lies.** In the store, in a folder of its own beside the layers, `packed`. `packed()` opens it with `Image::open`, and adds the image's settings. Its name is the manifest's digest and `carrick_wire::image::VERSION`. A test here keeps the digest of what a few small layers give, beside the version, as `carrick-linux` does for a small tree.

- **It has its name only when it's whole.** Until then it's in `partial`, as every blob is. It's on the disk before it's renamed, and nobody may write to it any more. If whoever packs dies, the half stays where nobody opens it. It has a name that only packers of this image and version use, so the next one deletes it and begins again.
- **Each image has a lock of its own,** beside its packed file. Two processes that want the same one pack it once: the second waits, looks again, and finds it done. Two that want different ones don't wait for each other. Whoever packs also shares the store's lock for blobs, because it has the image open.
- **`clean_up` has that lock alone.** So nobody is packing, and it deletes every packed file whose image has no name any more, those of other versions, the halves and the locks. A machine that has the file open keeps it until it ends.
- **The digests are checked before it gets its name.** The digest of a layer is only right or wrong at the layer's end, and the packer may have all it wants before that. So the rest is read too.
- **The limits are for the work and the size while somebody packs.** If the file is there, that work is done, whoever has done it and with whatever limits. Only its size is still held against the limit, so nobody maps more than they allow.
- **A packed file whose head is damaged is made again.** Everything else in it is checked by the kernel as it reads.
- **Paths have a limit of their own.** The tree has each name once. The packer gets whole paths, and a link can put a short name very deep. So the bytes of all paths count against the same number as the names, once more, and whoever waits is asked in between.

**From the image's settings to a program.** `Image` carries them, and `Container::new(image)` uses them: the entry point and then the command. `command` puts its own words behind the entry point instead, as `docker run` does. So `Container` has a field for each of the two. The environment and the working folder come from there too, and the embedder can change each field afterwards. `launch()` makes a `LaunchSpec` of it, or says as a `BadContainer` why it can't.

- **The environment has one rule for every container,** whether its image was pulled or packed from a folder: `PATH` as Docker sets it, `HOSTNAME`, all that `env` has, and `HOME=/root` if nobody has said another. If a name is there twice, the last one counts, in the place of the first. So what the embedder adds wins over all else. A name without a `=` takes the variable away. An empty `HOME=` counts as none, as in runc. Docker puts them in the same order: the records of Debian 13 and Alpine 3.22 have `PATH`, `HOSTNAME`, `HOME` *(asked)*, and by the code of Docker 28.0.4 the image's other variables come between the last two.
- **An image that names a user other than root isn't started,** and the error says why. Running it as root without a word would give it more rights than somebody meant. The embedder can say that root is fine, with `as_root()`. Once programs can run as others, that will mean the same as now.
- **What nobody looks at yet:** the signal that ends the program, volumes and ports. A working folder that isn't in the image makes the start fail with `NotFound` (3.6). Docker makes one, as its documentation of `WORKDIR` says.

**The kernel file comes with the crate,** as `carrick_linux::linux() -> System`. The design has that in slice 3, because now somebody other than a test runs containers. Today a caller reads the file from disk (`System::from_kernel_file`, which stays). A build script in `carrick-linux` builds `carrick-kernel-linux` in its `release` profile for the bare target of the same CPU, and `include_bytes!` takes it in. `build_kernel_as` in `carrick-bare/src/host.rs` shows the call. It has folders of its own under `OUT_DIR`, because a Cargo inside a Cargo waits for ever for the same one *(tried)*. If Rust's bare target isn't installed, the build stops with the command that installs it. Flags and profile of whoever builds the crate stay out: `-C overflow-checks=off` would give a kernel that doesn't stop when a number wraps, and nobody would hear of it *(tried)*. A Cargo config file in any folder above can say the same, so the script says each key of our own profile again, in a config file on the command line, which counts most. It uses `cargo install`, because `cargo build` first looks for every crate that our tests use, and asks the internet for them. The kernel needs none. Under Miri no machine can start, so there is no `linux()`. *Built on its own, before the layers.*

*Tests:* small layers made by the test, each rule above alone and in pairs: with a list of what Docker shows for the same layers, recorded once. `a_name_with_dots_is_refused`, `a_bomb_is_stopped`, `two_processes_pack_once`, `a_pack_that_was_interrupted_isnt_used`, `whoever_packs_next_deletes_the_half`, `a_clean_up_waits_for_whoever_packs`, `a_clean_up_takes_what_nobody_can_name`, `a_packed_file_has_what_the_tree_has`; and `somebody_elses_crate`, a crate in a folder of its own that depends only on `carrick` and `carrick-linux`, and starts a program. *Planted:* `AWhiteoutHidesItsOwnLayer`, `OpaqueHidesItsOwnLayer`, `ARemovedNameStaysRemoved`, `AHardLinkToALowerLayerIsLost`, `HalfAPackHasAName`, `HalvesPileUp`, `TwoPackAtOnce`, `TheNextFileWillDo`.

*Leaves out:* sharing layers between packed files. Each image is flattened into one file (`DESIGN.md` 6.2), so two images on one base have that base twice.

*Done when* every file of the Debian and Alpine images is what Docker shows, by name, kind, mode, owner, size and digest, for both CPUs. `lists` compares it from inside, and a host test from outside.

---

### 3.9 `mremap` and `madvise` (B)

*Files:* `carrick-mem/src/{space,list}.rs`, `carrick-guest-linux/src/memory.rs`, `carrick-linux-abi`'s flags and advice.

*This plan is from 25 December 2026, and this text says what was built: `mremap`, and `madvise` on top of 3.4. Only a program's own data still waits for 3.5.* Where it says *(asked)*, real Linux 6.12.115 on x86-64 has answered. Those questions are the programs `remaps` and `advice`, with records.

**Who calls them** *(traced on Debian 13)*. `mremap` comes from glibc's `realloc`, always with `MREMAP_MAYMOVE` alone: 98 times in `bash -c 'x=$(seq 100000)'`, two or three times in dash, 57 times in a small Python program. Of all advice I saw only `MADV_DONTNEED` and `MADV_FREE`: in `sort` with a large file, `curl`, Python and `rustc`. `gcc`, `git`, `tar`, `xz` and `openssl` gave none.

**So it comes in two parts.** `mremap` needs nothing of 3.4, and `madvise` does. One thing waited for the loader that maps a program from its image (3.6): `MADV_DONTNEED` over a program's own data brings back what is in its file *(asked)*. `advice data` holds it to that.

**We follow the newest stable Linux** (#4936). What may be different there is marked *(version)*. Real Linux 7.0 and 7.3 have been asked one of these questions, and 6.12 all of them.

#### The memory side of `mremap`

`Mappings` has two new methods, and their comments say what they promise:

- **`extend`** is `map` with what the mapping below is like. The two become one by themselves (`join`), and with an alike one behind them too, as on Linux *(asked)*. A caller doesn't see which object a mapping has (3.4), so it can't do that itself.
- **`relocate`** takes a part of one mapping to another place, which may be longer. At the old place it `Leaves` nothing or zeros. The second one is `MREMAP_DONTUNMAP`.

**A move is one step for everybody else.** While it goes on, the space says so in `Layout::moves`. Whoever touches a page of either place then waits for `change`, which the mover has, and looks again. So nobody finds a hole or zeros where a page is only on its way, and no new page comes in between. The list of mappings changes once, at the end.

1. *All that can fail comes first.* Whatever was at the new place goes. Then come the places for the list of mappings, a list of its own for each block that a child has too, and each new block. If any memory is missing, it's ENOMEM, and the old place is as it was. The new place may be empty then, as on Linux. A kill is heard here, and ends the same way.
2. *The pages move, a block at a time.* In one hold of the layout: the old entries go, **one flush**, the pages change their lists, and the new entries come. Then the layout is let go. Nothing can fail here, and no kill is heard.
3. *The mappings change.*

- **At the same place in 2 MiB, a whole block moves as it is:** its list gets another number. That takes no memory, looks at no page's count, and works for a list that a child has too. Only the blocks at both ends go page by page.
- **Otherwise each page moves by itself.** An earlier plan had two spare lists for that. They aren't enough if the pages lie unevenly, so every list is there before the first page moves.
- **The new entries come at once, where the old place had some.** Without them each page would cost a fault. If there's no memory for a page table, the move goes on, and the first touch makes the entry, as after a fork.
- **No page is copied, and none is counted.** A page that a child has too stays shared, without the right to write.
- **Several mappings in one call** *(version)* would be a loop of `relocate` inside one `change`. Nothing here rules it out.

**How long a move takes, and a kill waits.** No hold of a spinlock is longer than 6,000 steps (`STEPS_IN_ONE_HOLD`). `no_hold_is_too_long` checks that with a move and an `madvise` over 13 blocks: each page and each entry of a page table that a hold goes over is a step, as each entry of a map is. But a kill waits for all of step 2. Others don't: it gives way after each 2 MiB, as every long change does (#4965), unless its program has been killed. A program on one CPU of a Ryzen 7950X3D (4.2 GHz, KVM) has measured moves like these, the best of five:

| What moves | Linux 6.12, same place in 2 MiB | Linux, elsewhere | Here, same place | Here, elsewhere | Here with #4946, same place | and elsewhere |
|---|---|---|---|---|---|---|
| 256 MiB, all touched | 0.07 ms | 1.9 ms | 14 ms | 14 ms | 2.1 ms | 2.8 ms |
| 1 GiB, all touched | 0.02 ms | 8.4 ms | 64 ms | 67 ms | 8.5 ms | 11.5 ms |
| 32 GiB, one page in each 2 MiB touched | 0.02 ms | 66 ms | 1,400 ms | 1,390 ms | 180 ms | 275 ms |

So nearly all of the time went into looking for one page after another, and #4946 mends that. After it, a kill waits about 12 ms for each GiB of touched memory. The worst case is one touched page in each 2 MiB. Then a GiB of the machine's memory is enough for about 65,000 blocks, and the kill waits for about a second. Linux moves whole page tables if the place in 2 MiB is the same, and we don't. No program that we know of asks for more: `realloc` has touched all that it moves, and touching it took far longer.

*Not built:* a place in the same 2 MiB whenever the program leaves the choice to us. With and without #4946 that saves at most a third, and nobody has asked for it.

#### Linux's side of `mremap`

In this order. Nothing has changed after any of these answers. On Linux something may have: see docs/linux.md.

| What | Answer |
|---|---|
| An unknown flag; `MREMAP_FIXED` or `MREMAP_DONTUNMAP` without `MREMAP_MAYMOVE`; `MREMAP_DONTUNMAP` with another length; an address inside a page; a new length of 0, also because the last page is more than an address can say | EINVAL |
| Nothing is at the old address. What we keep free below the stack is nothing too: `is_reserved` | EFAULT, also if the new place is wrong *(version)* |
| With one of these two flags: the new place is inside a page, reaches outside, or meets the old one, and be it only what is cut off | EINVAL |
| An old length of 0 | EINVAL for private memory. Shared memory gets a second place, with 3.4: ENOMEM without `MREMAP_MAYMOVE`. EFAULT if that place begins where the first one does, and Linux has emptied it by then |
| As long as before, and no flag names a place | The old address, whatever lies behind the first page, and however long that is |
| Shorter, and no flag names a place | `unmap` of the end, which may have holes. EINVAL if it goes on behind the user half |
| What moves or gets longer isn't all in one mapping | EFAULT *(version: 7.0 and 7.3 move several with `MREMAP_FIXED` and the same length)* |
| More pages than `RLIMIT_AS` or `RLIMIT_DATA` lets it have | ENOMEM |
| A new place that is too low | EPERM. With `MREMAP_DONTUNMAP` alone the place is a hint: 0 is none, any other that is too low is EPERM too, and where something is, it goes elsewhere |
| More is promised than there is | ENOMEM *(version: the numbers)* |
| Longer, it's the end of the mapping, and there is room behind it | `extend` |
| Longer, and there isn't | `relocate` with `MREMAP_MAYMOVE`, and ENOMEM without it |

- **How much is promised:** only the pages that are new count, and only by themselves. 60% of all memory can become 120%. With `MREMAP_DONTUNMAP` all of it counts once more. The list in `promises_are_kept_as_a_list_says` has that, and a copy of it in C has gone beside Linux: 40,000 programs with 195,000 calls of `mremap`, and no answer was another one unless Linux had kept alike neighbours apart.
- **The mark goes along,** also that of the first stack. Of the stack the limits count only what Linux's would have by now (`SLICE2.md`, 2.2). A page that has moved out of it counts like one in any other mapping, but never as data: it still grows down. `FirstStack` tells them apart by where they are, because no stack here is longer than 8 MiB. *One error is left:* if a program puts such a page by name right below its stack, where we keep 1 MiB free, or has so many strings that this isn't enough room, all of the stack may count. Then it hears ENOMEM up to 8 MiB too early.
- **`RLIMIT_AS` and `RLIMIT_DATA`** *(record: `remaps limits`)*. `may_have_more` asks before anything changes, for the pages that are new, and with `MREMAP_DONTUNMAP` for all of them. If none is new, nobody asks. So a program that has more than it may can still move and cut what it has. Unlike `mmap`, Linux makes room at a named place first. So what was there makes room for data only if it was data. A new place that is too low is EPERM only after that.
- **With 3.4** a mapping also knows which object it shows, and from which page on. So a part that moves, and what a mapping gets behind it, have to go on in the object where they are, or a program sees other pages of its file, and nothing says so. `remaps shared` asks that, and what a second place for shared memory is like. Whoever lands second brings it. *I have tried the two together:* the random test for cuts in files then moves and extends them too, and notices the mistake.
- **The heap** knows its two ends as numbers. So a page may move out of it, or a mapping may grow behind it, and `brk` answers as on Linux without a line of code. `remaps` asks that.

#### `madvise`

```rust
/// The pages in `range` go, and what is mapped stays, as touched as it was. The next touch finds what the mapping begins with. Holes
/// don't matter. Without memory nothing has changed.
pub fn forget(&mut self, at: &mut At<'_, ChangeL>, me: &Current<'_, S>, range: VaRange) -> Result<(), MapError>;
/// As before, but `goes` says of each mapping whether the copy has it too, or that there may not be memory for it once more.
pub fn duplicate(&self, at: &mut At<'_, Top>, me: &Current<'_, S>, goes: impl FnMut(&Part) -> Goes) -> Result<Ref<Space<S>>, NoFork>;
/// Goes from mapping to mapping, as far as each lies in `range`, until `does` says that it's enough. It may change the one that it hears
/// of. The others have a turn in between, and a kill ends it.
pub fn each_in(&mut self, at: &mut At<'_, ChangeL>, me: &Current<'_, S>, range: VaRange, does: impl FnMut(&mut Self, &mut At<'_, ChangeL>, &Part) -> Result<ControlFlow<()>, MapError>) -> Result<(), MapError>;
```

**`forget` is `unmap` without the mappings.** It takes the lists that it needs before anything changes, as `Becomes::Empty` does, which `mremap` uses for its new place. A forgotten page has to go in any case, because the mapping still reaches it, while `unmap` may leave it in a list that a child has too. So without memory for a list it's EAGAIN. No mapping is cut, so the list of mappings needs no memory. The pieces, the flushes and the time to hear a kill are those of `unmap`.

- **It clears the places, and asks nobody what was there.** With 3.4 an empty place shows what the mapping has below: zeros, the image's page, or everybody's page. So a private page of a file that was written to shows the file again, and shared memory keeps its content, both without a line for it.
- **The mapping still counts as touched.** After `MADV_DONTNEED`, `mprotect` to only reading keeps the promise of memory *(asked)*. A move takes that along too *(asked)*.
- **Several mappings are one call.** Linux's side has the change lock all the time, so it looks first and forgets afterwards. `carrick-mem` hears neither of holes nor of refusals.

**`DONTFORK` is a bit in Linux's `Mark`.** So neighbours with and without it stay apart, a moved or longer mapping has it too, and `DOFORK` joins them again, all as on Linux *(asked)*. `madvise` sets it with `protect`, giving the rights that are there. So no entry changes, and nobody flushes *(code)*. `duplicate` asks `goes` about each mapping, so the neutral side doesn't learn what the bit means. What else follows:

- *A block that no mapping of the child reaches doesn't come along,* or the child would keep its memory in use. In a block that has both kinds, the parent's page stays in the list. No mapping of the child reaches it, and whatever comes there later begins empty. `map` and `extend` see to that already, because a heap that has shrunk can leave such pages too.
- *Such a mapping promises nothing for the child.* `goes_to_a_child` answers for each mapping, in the one round that the fork makes anyway: it goes along (`Goes::Too`), it stays (`Goes::StaysHere`), or more would be promised than there is (`Goes::NoMemory`).
- *The parent copies such a page at its next write, if it's in a block that the child has.* Linux doesn't. No program sees it unless a device writes to that memory, and there is none.

**The order** *(records and asked)*:

| What | Answer |
|---|---|
| An unknown advice, whatever else is wrong. Only the low half of the number counts | EINVAL |
| An address inside a page, also for a length of 0; a length that goes round | EINVAL |
| A length of 0, wherever that is | 0 |
| A mapping that refuses the advice | EINVAL. What is before it is done, and nothing behind it. It wins over a hole |
| A hole, what we keep free below the stack, or the end of the user half | ENOMEM, and the work is done on both sides |
| No memory | EAGAIN. A `forget` has changed nothing then |

| Advice | What we do |
|---|---|
| `DONTNEED`, `DONTNEED_LOCKED` | `forget`. There is no `mlock` yet, so nobody refuses |
| `FREE` | `forget` too, at once: madvise(2) allows it at any time. Anything but private zeros refuses it, also a page of a file that was written to *(asked)*. `Part::shows` says which it is |
| `DONTFORK`, `DOFORK` | The bit. Every mapping takes them, also shared memory and a file *(asked)* |
| `KEEPONFORK` | Nothing, and 0. It undoes what nobody can have asked for |
| `NORMAL`, `RANDOM`, `SEQUENTIAL`, `WILLNEED`, `COLD`, `PAGEOUT`, `MERGEABLE`, `UNMERGEABLE`, `HUGEPAGE`, `NOHUGEPAGE`, `DONTDUMP`, `DODUMP` | Nothing, and 0. Debian's 6.12 says 0 for each, over every kind of memory that I tried *(asked, version)* |
| `WIPEONFORK`, `REMOVE`, `POPULATE_READ`, `POPULATE_WRITE`, `COLLAPSE` | Unwritten, ENOSYS, and counted. "Accept and do nothing" would be a wrong answer |
| 102 and 103, guard pages | They came with 6.13 *(version)*. 6.12 says EINVAL *(asked)*. A newer Linux has them, so whoever writes this has to ask one first |
| `HWPOISON`, `SOFT_OFFLINE` | EINVAL, as a Linux without `CONFIG_MEMORY_FAILURE` |

**Two differences that a program can see.** They are in docs/linux.md:

- *Advice that does nothing here doesn't cut a mapping either.* On Linux 6.12 `RANDOM`, `SEQUENTIAL`, `MERGEABLE`, `HUGEPAGE`, `NOHUGEPAGE` and `DONTDUMP` for a part of a mapping do, and one `mremap` over all of it is EFAULT then. The other advice in that row doesn't *(asked)*. Here `mremap` works. `advice cuts` has what Linux says to three of them, and stays on the list of unfinished cases.
- *After `FREE` the content is gone at once.* Linux may keep it for a while, and a write to the page saves the rest of it *(asked)*. No program can count on that.

#### Decided on 25 December

1. **An `mremap` that can't work changes nothing.** Linux may have emptied the new place and cut the end off by then. docs/linux.md says so.
2. **A move that has begun goes on to its end,** also after a kill. A child of `vfork` has its parent's memory (#4923), and half a move would help neither. It lets go of its locks between two blocks. `munmap` in such a child has the same question, and #4923's builder knows. `forget` is like `munmap`: a kill stops it between two pieces.
3. **The piece is split,** with `mremap` first and `madvise` after 3.4. The program's own data comes with 3.5.
4. **`MADV_DONTNEED` without memory for a list is EAGAIN,** and nothing has changed.
5. **`WIPEONFORK` stays unwritten,** ENOSYS and counted. This was also decided for `DONTFORK`, but `mmapv8align` and `mmaptrimprotect` pass only if the answer is 0, and 3.4 leaves both to 3.9. They do what a trace of `node` showed, when it takes memory at its start. 0 without doing it would be a wrong answer, and doing it is a small thing. So it gets built, with `DOFORK`. `advice stays` asks for `DONTFORK` alone. `advice children` asks for both, and stays on the list of unfinished cases.

#### Tests

*Real Linux:* `remaps` has to pass, and does. So do `remaps limits` and `moves`. With 3.4, `mremap`, `mremapgrow`, `recursionguard`, `remaps shared` and `rlimitasdata` have to pass as well. With `madvise`, `advice`, `advice stays`, `mmapv8align`, `mmaptrimprotect` and `hugepage` pass too, and with 3.6 `advice data`.

| What must hold | Test | Planted |
|---|---|---|
| Any `map`, `unmap`, `protect`, `relocate` and `extend`, with forks in between, leave what a table from pages to bytes says, for parent and child | `random_moves_keep_every_byte` | `AMoveLosesTheLastPage` |
| Nobody writes to the old place once the call is back, whatever a CPU still remembers | `a_moved_page_is_gone_everywhere` | `AMoveForgetsTheFlush` |
| What was at the new place, or behind a mapping, never comes back | `nothing_old_is_seen_again` | `AMoveMeetsWhatWasThere`, `AGrownPartIsOld` |
| A touch at any moment of a move finds the page, never zeros or a hole, and one of another page waits for one block at most | `a_touch_at_any_look_of_a_move`, `a_touch_beside_a_move` | `ATouchMeetsAMove`, `AMoveKeepsTheList` |
| A touch beside a move brings no page that moves, at any step of it: the old place is empty afterwards | `new_pages_stay_out_of_a_move`, `a_files_pages_stay_out_of_a_move` | `ATouchBringsWhatMoves` |
| A child keeps what it had, and a write at either side stays there | `a_child_keeps_what_its_parent_moves` | `ASharedListIsChanged` (was there already) |
| Without memory the old place is as it was, at each place where some is asked for | `a_move_without_memory`, `memory_may_run_out_anywhere` with `again` | `AMoveBeginsTooEarly` |
| No hold of a spinlock takes more than 6,000 steps, however long a move or an `madvise` is | `no_hold_is_too_long` | `AMoveKeepsTheLock`, `AForgetKeepsTheLock` |
| A block goes with its last mapping, also if a page is still there that no mapping reached | `a_block_that_nobody_reaches_goes` | `AMoveLeavesItsBlocks` |
| A move that gives up gives back the blocks that it has brought to the new place | `a_move_that_gives_up_leaves_no_block` | `GivingUpLeavesItsBlocks` |
| A kill leaves all or nothing, and is heard before the first page moves | `a_kill_leaves_no_half_moved_mapping` | `AKillHalvesAMove`, `AMoveIsDeaf` |
| A move takes no frame for pages, no copy, and one flush for each 2 MiB. After it nobody faults | `a_move_costs_exactly_this` | `AnEvenMoveGoesPageByPage`, `AMoveDropsTheEntries` |
| The new place is right beside the old one, in the same block | `a_move_to_the_next_pages` | `ABlockGoesBeforeItsPagesCome`, `ABlockGoesWithTheOldMapping` |
| A program with a limit gets no page too many, and still moves what it has | `programs_that_only_need_children` with `remaps limits` and `moves` | `AMoveHasNoLimit`, `AMoveOfAsManyIsMore`, `AMoveMakesRoomAsMmapDoes`, `PagesThatHaveLeftAreTheStack` |
| Code runs at its new place, and other code at the old one | `moved_code_runs` | none: `publish_code` goes by the frame |
| What is promised | `a_promise_is_for_one_mapping`, `promises_are_kept_as_a_list_says` | `AGrownPartIsFree`, `BothPlacesShareAPromise` and three more |
| **`madvise`:** any `forget` in between leaves what the table says, for parent and child, also over a file or shared memory. A copy may leave mappings out | `random_moves_keep_every_byte`, `random_programs` | the next three rows have them |
| Whoever forgets finds zeros, and its parent or child keeps the page. Without memory for a list nothing is forgotten | `a_relative_keeps_what_another_forgets` | `WhatIsForgottenMayStay` |
| Whoever goes through such pages in order finds zeros, also in those that a touch before them has brought | `what_comes_in_order_after_a_forget_is_new` | none yet: a touch brings one new page until #4821 |
| All memory of the pages goes back, with the list and the page table of an empty block | `what_is_forgotten_goes_back` | `ForgottenBlocksStay` |
| Once the call is back, no CPU reads what was there | `a_forgotten_page_is_gone_everywhere` | `AForgetDoesntFlush` |
| It flushes as often as an `unmap`, and not at all if nobody has touched the pages | `a_forget_flushes_as_an_unmap_does` | none: the pieces are those of `unmap` |
| A copy that doesn't get a mapping finds nothing old at its place, and holds on to no block that has nothing for it | `a_copy_has_what_goes_along` | `ACopyHasEveryMapping`, `ACopyHasEveryBlock` |
| Which advice there is, and that only the low half of the number counts | `what_the_advice_of_madvise_says` | `AnyAdviceWillDo`, `AdviceHasTwoHalves` |
| The work is done on both sides of a hole, and not behind a mapping that refuses. What we keep free below the stack is a hole. `FREE` is for private zeros only | `programs_from_the_manuals` with `advice` | `AHoleTakesAdvice`, `AHoleStopsTheAdvice`, `ARefusalIsAHole`, `WhatIsKeptFreeTakesAdvice`, `AnythingMayBeFreed` |
| What is behind the last page of a program's addresses is a hole too | `programs_from_the_manuals` with `advice` | `NobodyHearsOfTheEnd` |
| A kill between two mappings ends `madvise`, and those behind it stay as they were. It gives way after 64 of them. `Mappings::each_in` does both for whoever changes one mapping after another, and the test kills it in such a pause | `a_kill_in_a_pause_ends_a_long_change`, `a_long_change_gives_way_after_each_two_mib`, `a_kill_ends_a_long_change`, `a_long_change_gives_way` | `AWalkIsDeaf`, `AWalkKeepsItsCpu` |
| A move gives way after 2 MiB, while it gets its lists, while the pages move, and while it gives up. A kill in the first of these leaves everything where it was, and in the second it goes on to its end | the same four, `a_kill_in_a_pause_doesnt_halve_a_move`, `a_long_move_that_gives_up_gives_way` | `AMoveGetsReadyInOneGo`, `AMoveKeepsItsCpu`, `GivingUpKeepsItsCpu` |
| A child hasn't got what `DONTFORK` was said to, also after a move, and `DOFORK` takes it back | `programs_from_the_manuals` with `advice stays` | `AChildGetsWhatStays` |
| No memory is promised for it either. `DONTNEED` keeps a promise | `a_promise_is_for_one_mapping` | `WhatStaysIsPromisedToo` |

*On KVM:* one row for a `realloc` that grows to 256 MiB, beside Docker, at the end of the slice.

*Leaves out:* `msync` (slice 6), `mlock`, huge pages. `mincore` came with 3.11's small calls.

*Done when* `remaps`, `remaps limits`, `moves`, `mremapgrow` and `recursionguard` pass for the first part, and `mremap`, `remaps shared` and `rlimitasdata` with 3.4. For the second: `advice`, `advice stays`, `mmapv8align`, `mmaptrimprotect` and `hugepage`, and `advice data` with 3.6.

---

### 3.10 Standard input (B)

*Files:* `carrick-kernel/src/stream.rs`, `stream/inbox.rs` (new), `job.rs`; `carrick/src/{jobs,reactor,stdio,link,api}.rs`; one arm each in `carrick-guest-linux/src/{files,descriptors}.rs`.

**This is the first request that waits for somebody outside, as long as they like.** A socket does the same in slices 7 and 8. So this piece builds what both need, once, and its end says what stays for them.

**What is there** *(code)*: the request `Recv`; the guest's half as types, with `todo!` in five places of `stream.rs`; and a host that answers every `Recv` with `Unsupported` (`jobs.rs:687`).

**What an input knows** is a file of its own, without a lock, memory, a request or an errno. So a test can try it in an ordinary process, and slice 7's sockets take it as it is:

```rust
// carrick-kernel/src/stream/inbox.rs
/// Which bytes have come and which are read, what may be asked for, and how it ended.
pub struct Inbox { /* the ring's size, two positions in the stream, whether somebody wants bytes, how many were asked for, the end */ }
impl Inbox {
    pub fn new(size: u32) -> Inbox;
    /// Somebody wants bytes, and there are none. Nobody asks the host before that.
    pub fn want(&mut self);
    /// What to ask for now, if anything: the number of the first byte, and for how many there is room. Whoever calls it has the
    /// stream's slot in its hand. That is the proof that nothing is out.
    pub fn ask(&mut self) -> Option<(u64, u32)>;
    /// The host's answer. More than was asked for stops the kernel, as with a `Send`.
    pub fn hear(&mut self, reply: Reply);
    /// Bytes come before the end, and before an error. An end, or an error, is there for ever: the first one stays.
    pub fn found(&self) -> Found;
    /// So many have been copied out.
    pub fn took(&mut self, bytes: u32);
}
pub enum Found { Bytes { first: u64, count: u32 }, Nothing, Over, Broken(HostError) }
```

**When it asks:** somebody wants bytes, nothing is out, there is no end yet, and the ring is empty *or half of it is free.* In this slice only a reader who finds nothing wants bytes, so it's always empty then. The second half of the rule is for sockets. Whoever asks whenever there is any room needs 65 requests for 1,000,000 bytes *(counted in a small model, not in carrick)*. This way it's 17 *(inferred)*: 16 times 64 KiB at most, and the end.

- **An input that nobody reads costs no `Recv`,** and carrick takes nothing from the embedder's terminal that no program has asked for. Only the ring is there from the start, 64 KiB as for an output.

**One gate for a stream, and not two.** Today `Channel` has `out` and `incoming` *(code: `stream.rs`)*. But two things concern both directions: whether the host has opened the stream, because no `Recv` may go out before that, and whether any program still has it, because none may go out after that. With two gates, each would be two holds in an order that matters. With one it's one hold. A connection needs that too: its pending error belongs to both directions. So:

```rust
pub(crate) struct Channel<S: Sys> {
    id: StreamId, requests: &'static Requests<S>,
    pub(crate) gate: Gate<Flow<S>, ObjectL, S>,
    /// Waits until there is something to ask the host: to take bytes, to bring some, or to close.
    asking: Node<Flow<S>, ObjectL, S>,
}
pub(crate) struct Flow<S: Sys> {
    /// For both directions. `asked` is how many requests have gone out, for `Close`.
    host: HostEnd, hung_up: bool, over: bool, asked: u32,
    control: Option<OwnedSlot>, send: Option<OwnedSlot>, receive: Option<OwnedSlot>,
    /// A program's input or output has one of them, and a connection will have both.
    out: Option<Outgoing<S>>, incoming: Option<Incoming<S>>,
}
struct Incoming<S: Sys> { ring: Buffer<S>, inbox: Inbox, turn: Turn }
/// The channel itself, a writer or a job, and a reader.
pub(crate) enum FlowWant { ToAsk, Out(OutWant), In(InWant) }
/// As in `OutWant`.
pub(crate) enum InWant { Turn, Now, Bytes }
impl<S: Sys> Stream<S> {
    pub(crate) fn open(at: &mut At<'_, Top>, kernel: &'static Kernel<S>, offer: Offer, way: Way) -> Result<Ref<Stream<S>>, NoMemory>;
    /// 0 is the end.
    pub fn read<H: MayWaitForever>(&self, at: &mut At<'_, H>, me: &Current<'_, S>,
        to: &mut Transfer<'_, S, impl Iterator<Item = UserRange>>, until: Until) -> Result<usize, StreamEnd>;
    /// The same, but it doesn't wait for the host: `None`.
    pub fn read_at_once<H: MayWaitForever>(&self, /* without `until` */) -> Result<Option<usize>, StreamEnd>;
}
/// `control.rs` says `In` for the first of a launch's three offers, and `Out` for the others.
pub enum Way { In, Out }
```

*This is the first commit of the piece:* the output moves behind the one gate, nothing else changes, and all tests of slice 1's output pass as they are.

*One node for both directions, and not two* (2026-12-24). Whatever the channel may ask for, it does the same with the answer, so one wait is enough. It also keeps a stream small. With a second node a channel had 584 bytes and took a piece of 1,024 from the heap, twice as much as before. `no_stream_left_is_no_memory` noticed: the memory came to an end before the numbers did.

**A read** goes as a write does today:

1. It waits for its turn. One reader has it at a time, and the others queue for it. So two processes never mix their bytes, and nobody has to count who waits.
2. If there is nothing, it says `want`, keeps the turn and waits for `Bytes`. The channel's own node hears that something may be asked for, and starts the `Recv`.
3. It copies out of the ring without the lock, up to two pieces, and then says `took`. That gives the turn back.
4. If its wait ends early, or its thread is killed while it copies, it gives the turn back with `took(0)`, and the next one gets the bytes. A bad address after some good bytes answers with the whole pages of them, and with EFAULT if that is none: `reads_input` asks real Linux *(asked)*.

- **The `Recv` belongs to the stream, and not to the thread.** If a reader is killed, it stays out, and its bytes wait for the next one. So a late answer harms nobody.
- **`O_NONBLOCK`:** `OpenFile::waits` is `None` then *(code)*, and it's `read_at_once`: EAGAIN if there is nothing. It says `want` all the same, or the program would never get anything. So does `poll`. It finds POLLIN if there are bytes, and at the end what `pipe.rs` says for a pipe without writers. A `poll` for this input alone, for its bytes and without a time limit, sleeps at the same gate until there are some, or the end, or a mistake (`Stream::wait_for_bytes`). It says `want`, and takes no turn. Any other `poll` that would have to wait gets ENOSYS until its slice.
- **The end stays the end,** and each later `read` says 0 again. For a terminal that isn't so on Linux, but there are none until slice 7.
- **A broken input is EIO,** each time, after the bytes that had come. It's never 0, because then half a file looks like a whole one. `write.rs`'s `early` makes EPIPE of `Closed`, so a read needs a line of its own.

**Why `Recv` names a ring.** Until now it had one piece of memory (`into`). If the free part of the ring lies partly at its end and partly at its beginning, one piece could be a single byte. So it says ring, first byte and room, as `Send` says ring and first byte. The host fills one or two pieces with one call.

**Why `Close` has a number.** This is the first time that two requests of a stream are out together: a `Recv` that nobody answers, and the `Close` that ends it. A stream's requests may start on different CPUs, and each CPU has an outbox of its own:

```text
CPU 0: the gate grants the Recv, and takes the slot              CPU 1: the last program closes. The Close starts, and the doorbell rings
CPU 0: puts it into its outbox, and rings a moment later         the host has seen no Recv, answers the Close, and forgets the stream
       the host finds a Recv for a stream that isn't open, and stops the machine
```

`slot.rs` warns of this ("If something is still in another CPU's outbox"), and an output can't get there, because its `Close` waits until the `Send` is back. An input's can't wait for that: the answer may never come. So the host has to know that something is still to come.

- **A yes or no isn't enough.** The kernel only knows that the slot is away. Perhaps the host hasn't seen that `Recv` yet, and perhaps it has answered it, and the answer is still on its way. In the second case it would wait for ever for one that never comes.
- **So both count.** `asked` in the gate goes up in the hold that gives a slot out, and the host counts what it sees of each stream. `Close` carries the kernel's number. If the host has seen fewer, it keeps the `Close`, with its `ReplyTo`, until the rest is there. It answers a `Recv` that is still open with `Closed`, and then the `Close`. More than one missing can't be, because an input has one `Recv` out at a time. A kernel that says so is broken, and the machine stops, as with every request that makes no sense. **If the host has seen more,** the kernel has forgotten to count one, and the machine stops too. So does it if a `Recv` comes after the last one that the `Close` counted.
- **The host checks that there is only one `Recv`** (2026-12-25). A second one for the same input, before the first has its answer, stops the machine too.
- **Slice 8 needs no more than this** for a `Connect` or a `Send` beside a `Close`.
- **It mustn't block CPU 1's thread for that,** as `Board::close` does for a short copy *(code: `jobs.rs`)*. CPU 0 may be waiting for CPU 1 at that moment, for a flush, and would never get to its doorbell.

- **The ring goes back when both answers are here.** Each request in flight has a `Ref` to the channel, so the last of them frees it, whichever comes first. They come back on different CPUs.

**On the host:**

```rust
/// Where a program's input comes from.
#[derive(Default)] pub enum Stdin { #[default] Null, Bytes(Vec<u8>), Piped, Inherit }
pub struct LaunchSpec { /* as it is, and: */ pub stdin: Stdin }
impl Running { pub fn take_stdin(&mut self) -> Option<PipeWriter>; }   // std's own. Dropping it is the end of the input
// link.rs, the brother of `Batch`: the ring, and the right to say once how much has come
pub(crate) struct Room { /* one or two pieces of the ring, and a `ReplyTo` */ }
impl Room {
    pub fn fill(self, bytes: &[u8]) -> usize;                           // `GuestRam::write`, then the answer
    pub fn read_from(&mut self, file: &impl AsRawFd) -> io::Result<usize>;   // one `readv` into the ring, then `GuestRam::wrote`
    pub fn answer(self, reply: Reply);
}
```

| Input | Who answers a `Recv` | How |
|---|---|---|
| `Null` | nobody | There is no stream. Descriptor 0 is the null device, as now |
| `Bytes` | the CPU's own thread, at once | from the vector, and at its end 0 |
| `Piped` | the reactor's thread | It has the reading end of our pipe, which never blocks. **First the call, then `poll`,** in the order that `reactor.rs` has at its top. `poll` would lose nothing the other way round either, so no test can notice that. It would only be one call more each time. Slice 8's `epoll` and `kqueue` need this order |
| `Inherit` | a thread of its own (`tap.rs`), as for the two outputs | The descriptor is somebody else's too, so carrick doesn't change it, and a `read` may hang. The thread waits in `poll` for the descriptor *and* for a wake. Then it reads **into its own memory**, at most `room` bytes, and copies them into the ring only if nobody has cut the request meanwhile |

- **Nobody holds a lock of the host while bytes go into the guest,** neither the board's nor the stream's. A soft CPU's listener waits then until every other CPU has left what it runs, and that CPU may want the lock *(code: `GuestRam::wrote`)*. On the CPU's own thread it's allowed, because a CPU that rings the doorbell counts as out.
- **A hanging read holds nothing of the machine.** That's why the last row copies once more. If a `Close` comes while the thread waits, it's woken, takes nothing, and the `Recv` is answered `Closed`.
- **Bytes that were read for a request that has been cut** stay with the thread, and the next program that inherits the same input gets them first. When the machine ends, they are lost. The thread keeps them for one input only: after the same at another one, the first one's are lost too, and an end is never kept. `Stdin::Inherit` says so. All of that takes a second reader of the same terminal or pipe, because `poll` had just said that there is something.
- **A program that waits for an input which nobody writes** waits for ever, as on Linux. `wait` and `wait_with_output` first drop a `PipeWriter` that nobody has taken, as `std::process::Child` does. `wait` has only `&self`, so `Running` keeps it in a `Mutex<Option<PipeWriter>>`.
- **`Running::kill`** needs nothing new: the program's last descriptor goes, and that is the `Close`.
- **A program's end is reported once the host has answered that `Close`** (2026-12-24). At first it wasn't, and then a dead program's `Recv` could still be out when `wait` returned. A line that somebody typed at that moment went into the dead program's ring, and the next one never got it. The job waits for it as it does for the bytes of an output, and never for whoever writes the input. If a program outside of the job still has the input, there's nothing to wait for. For the kernel a process that has ended looks the same as long as its object has the input, so a personality lets go of its streams in `ProcessRole::ending`. `an_end_leaves_no_recv_out` holds that, with `TheEndLeavesARecvOut` as its planted mistake.
- **At that end the host closes what the program was lent** (2026-12-25), and doesn't wait for the kernel's `Close`: it answers what still waits, and every later `Recv`, with `Closed`. So a program outside of the job that has the same input gets nothing more either. Only the toy starts one so far. `the_end_of_a_program_closes_what_it_was_lent` holds it.
- **A launch that fails waits for the `Open` of its input too** (2026-12-25), as it does for an output's. The host forgets what a job was offered once that is over, and an `Open` that came later would stop the machine. `a_launch_that_fails_beside_a_slow_input` holds it.

*Tests in an ordinary process:* `Inbox` against a queue, with random reads and answers of every length; `an_error_never_looks_like_the_end`; each of `Stdin`'s kinds with `link::fake::Kernel`. *On the fake CPU:* in the ladder's `tests/inputs.rs`, beside the output's `tests/streams.rs`. The host there is played by the test and gives each answer in each order; rows 14 to 16 and 19 to 21 of section 5, each arranged and counted; `every_byte_once` with two processes at one stream; `a_reader_is_killed_and_the_next_gets_its_bytes`, at each point; `nobody_asks_before_somebody_reads`; `a_close_overtakes_a_recv`, and `a_close_comes_before_the_recv_that_it_counts`, for which a CPU is held before it rings, so that the `Close` really is there first; the exact count of requests for 1,000,000 bytes. *On KVM and a Mac:* `reads_input`; `an_input_comes_through_a_pipe`; `an_input_that_never_comes` and `a_terminal_where_nobody_types` (a kill and a shutdown while the program waits). A read that hangs needs somebody who was faster, so only the unit tests of `tap.rs` have one.

*There's no loom model of a stream* *(code)*. An output has done without one, because its tests hold a CPU at each point that matters. I'd do the same here, and build a model only if a meeting turns up that no test can arrange.

*Planted:* `AsksBeforeItIsOpen`, `AsksBeforeAnybodyReads`, `AsksForAByteOfRoom`, `AKilledReaderKeepsItsTurn`, `AKilledCopyKeepsTheTurn`, `TheEndComesOnce`, `TheEndBeforeTheBytes`, `AnErrorLooksLikeTheEnd`, `WantsMoreThanItsAnswer` (a wish while the host already looks counts as another), `ACloseForgetsTheRecv` (its number leaves out what is still out), `ACloseWaitsForAnAnswerOnItsWay` (the host waits although it has seen all), `TheCloseIsAnsweredFirst`, `AReadTellsNobody` (no `wrote`: a listener notices, as a soft CPU has one), `EmptyPipeStopsEverybody`, `DryForEver`, `AnInputNeverSleeps`, `TheInputStaysOpen`, `NobodyEndsTheInput`, and for the lent input `AHangingReadHoldsTheMachine`, `AHangingReadInSilence`, `AKillTakesTheInput`, `TheRestIsLost`, `TakesWhatNobodyWants`, `TheCloseOvertakesTheBytes`, `ACloseSeesOnlyTheFirst` (the kernel has asked again before the thread is done with its last bytes), `ACloseCutsOne`, `TheEndLeavesItLent`, `ALateRecvIsServed` and `TheEndForgetsTheClose` (a job's end cuts a `Recv`, and the `Close` is answered before that). For what makes no sense: `TwoRecvsAtOnce`, `ARecvAfterTheLast`, `ACloseMayForgetSome` and `ARecvDoesntCount`. And `FailsBeforeTheInputIsOpen`, for a launch that fails.

**What stays for later,** and what it finds here:

| Slice | What it adds | What it doesn't build again |
|---|---|---|
| **7**, Unix sockets | `End`: a state for both directions, whose other side is in the guest | `Inbox`, the turn, one gate for both directions |
| **8**, connections | `Channel` becomes the `Outside` of an `End`. `Connect`, `Finish`, `Set`, `Listen`, `Accept`, `Datagrams`, and `Close` that says gently or with a reset. A connection wants bytes all the time, so half a ring's room is enough to ask. An idle one has a smaller ring | `Recv`, `Close` beside something that is out, who frees the ring |
| **8**, the host | `epoll` and `kqueue` in place of `poll`, because there may be thousands. **The host keeps a stream's first error for every later answer.** Here nobody could see that: an input has one kind of request, and the kernel never asks again after an end | "first the call, then the registration", `Room`, `Closed` for what is cut |
| **8** | peeking, time limits, half-closed streams, copies in one size (#4421) | |

*Done when* `reads_input` passes, and the count of requests is exact. `sort` from the image moved to 3.13 (2026-12-25), because it needs files from an image.

---

### 3.11 glibc's `fork`, `vfork`, clocks, users and small calls (D)

*Files:* `carrick-guest-linux/src/{process.rs,args.rs,start.rs}` and one line in `linux.rs` for the `fork`; `clock.rs`, `users.rs` and `machine.rs` (all new) and `start.rs` for the rest; `carrick-linux-abi`'s flags of `clone`.

**glibc's `fork` comes first,** as a pull request of its own that lands before 3.1 (#4910). glibc calls `clone` with SIGCHLD, `CLONE_CHILD_SETTID`, `CLONE_CHILD_CLEARTID`, no stack and a place *(traced)*. What clone(2) wants of the two flags:

- **`CLONE_CHILD_SETTID`:** the child has its own number at that place in *its* memory before its program goes on. The parent's memory doesn't change. A bad place is no error: the child is there, and nobody hears of it. `PlaceInTheChild` in `args.rs` is made for this, and has nobody who writes there yet *(code)*.
- **How.** The parent puts the place into the child's `process::OfThread`. In the hold in which the family's `commit` makes the child known, it posts the child an alert of its own, `BEGINS`, beside 2.7's `SIGNAL`. A thread looks at its alerts before its program's first instruction (`may_go_on` in `thread.rs`), and `LinuxThread::attention` then takes the place out and writes there. So the child does it itself, on its own page, with its own copy at the first write. The core needs nothing new. `ThreadRole::begins` won't do, because only the first thread of a launch gets it *(code: `role.rs`)*.
- **`CLONE_CHILD_CLEARTID`:** when the thread ends, the word becomes 0, but only if somebody else has the same memory (set_tid_address(2)). That means the whole of it: with only a shared mapping the word stays, as `forks_like_glibc-shared` has asked. Before slice 4 only `vfork` makes two programs with one memory. So it's accepted, and nothing is kept, as `set_tid_address` does today *(code: `start.rs`)*.
- **`CLONE_PARENT_SETTID`:** the same number in the parent's memory, once the child is known and before its first instruction. So a child in the same memory, as threads will be in slice 4, finds it at its first look. Real Linux had it there 5,000 times of 5,000, and clone(2) only promises it before the call is back. And whoever else has the parent's memory never finds a number of nobody, though the parent is killed on the way: real Linux left 1,455 numbers after 3,300 kills, each with a child. So the child waits at a gate of its own (`begins` in `family.rs`), with the same alert, and the parent opens it once the number is there, or can't be. glibc's `fork` doesn't ask for it, but its yardstick does. A bad place is no error here either.
- Every other flag stays unwritten, but for `vfork`'s, which come next.

*Tests:* `forks_like_glibc`; `the_child_knows_its_number_first`, where the child's first instruction reads that word; `a_bad_place_is_no_error`; `a_child_is_killed_before_it_knows_its_number`; `a_child_without_memory_for_its_number_is_killed` and `a_parent_without_memory_for_the_number_is_killed`; `a_parent_has_the_number_before_its_child_runs`. What is left in memory that both have is a case of its own, `forks_like_glibc-shared`, which `programs_that_only_need_children` runs since 3.4 is there. *Planted:* `TheParentGetsTheNumber`, `TheChildWritesTooLate`, `ABadPlaceEndsTheChild`, `ABadPlaceRefusesTheFork`, `TheParentHearsNoNumber`, `TheParentHearsTooLate`, `ABadPlaceKeepsTheChild`. The row of `clone` in `docs/linux.md` changes.

**`vfork` comes second,** as a pull request of its own, on top of the first. Without it no shell of Debian's runs `cat file`: dash asks for `vfork` for each simple command in the foreground *(traced)*. It was slice 4's.

- **Which calls.** `vfork` (58) on x86-64, and `clone` with `CLONE_VM`, `CLONE_VFORK` and a last signal on both CPUs, with a stack or without. arm64 has only the second. glibc's `posix_spawn`, `system` and `popen` ask for `clone3` first, and at ENOSYS for the same flags with a stack *(traced)*.
- **The form.** The child gets a count on the same `Space`. Nothing is copied, so each sees what the other writes, maps and does to the heap. Descriptors, what is said about signals, the umask and the limits are copies, as with `fork`. Whether there may be a core file (`PR_SET_DUMPABLE`) belongs to the memory on Linux, so the two have it together *(record)*. The core knows nothing of core files, so the space can't keep it. A small counted object does (`OfTheMemory` in `about.rs`), and what others may ask about a process holds one. `vfork` counts it once more, `fork` makes a new one with the same value, and `execve` makes one before its point of no return. No memory for it is ENOMEM. A process that has ended has the value of its end, also if its parent changes that later *(record)*. The child's process keeps a `Loan` beside its space. There are two ways to let go of a space, `execve`'s commit and the last thread's end, and both give the loan back afterwards.
- **Who sleeps.** The thread that made the call, at a gate of its own, and no process. So slice 4 keeps all of this: one thread sleeps and its siblings run, and each may lend the space to a child of its own.
- **What ends the sleep.** The child is through, or the parent is killed. A signal that would end the parent is such a kill. One that the parent would take itself waits until the child is through, as on Linux *(asked)*.
- **Nothing can fail once the child is known.** The loan is made in the hold that puts the child into its container, after the look for a kill. Before that a failure leaves no child, and the space as it was.
- **Two programs in one memory at once.** If A lends to B, B lends to C, and somebody kills B, then A goes on while C is still there *(asked)*. So a `Space` must hold whatever two programs do to it on two CPUs, long before there are threads. Only their own bytes may be a mess. `onememory` and a test on the fake CPU try each pair of: a touch, a copy by the kernel, `mmap` over it, `munmap`, `mprotect`, `brk`, `fork` and `vfork`.
- **On arm64 no flush asks who is in the space.** All spaces have one id, and a CPU drops that id's translations when it goes to another space. A flush (`vae1is`, or `aside1is` for many pages) goes to every CPU of the inner shareable domain, and `dsb ish` waits for them before a page or a table is given back *(code: `start_flush`, `finish_flush`)*. So a second program in the space is nothing new to it. On a Mac that rests on Hypervisor.framework, which passes the flushes on to the hardware or does the same itself. We can't read that, so `onememory` and `tests/space.rs`, with several CPUs in one space, ask it.
- **A child that is refused a page** ends alone, and the parent goes on in the memory as the child left it. Whoever is next in line for memory waits for what comes back with the child, and not for the memory of the two: SLICE2.md, 2.1, "Who is refused, and ends of it" (#4985).
- **What `vfork` doesn't promise.** There is only one memory, so it isn't refused for how much two of them could need, as `fork` is.
- **Left out,** both in `docs/linux.md`: the word of `set_tid_address` and `CLONE_CHILD_CLEARTID`, which Linux clears if a process ends while another one has the same memory; and a stop while the parent sleeps, which is slice 5's.

*Tests:* `vforks` and `onememory` against real Linux on both CPUs. On the fake CPU `fake_linux/vfork.rs`: a kill and "no memory" at each place, an end of the container in the middle, and nothing left behind. `a_long_fork_in_a_lent_memory_gives_way` has three programs in one memory: one sleeps in `vfork`, its child is in the middle of a fork, and the third writes. In `a_number_is_of_somebody_who_is_there` the child is killed in the middle of a fork, and its parent finds the number. A loom model, `model/lends.rs`: the child leaves or becomes another program beside a kill of its parent. *Planted:* `ALentSpaceIsACopy`, `AnExitKeepsTheLoan`, `AnExecKeepsTheLoan`, `TheLenderGoesOn`, `AVforkPromisesTwice`, `ALentMemoryHasItsOwnWord`, `ACopyHasItsParentsWord`, `AnExecveSpeaksForTheOldMemory`, `TheDeadFollowTheirMemory`, `NoMemoryForItsWordEndsTheOld`, `ANumberOfNobody`.

**Then the small calls:**

| Call | What we say |
|---|---|
| `clock_gettime`, `clock_getres` | The monotonic clocks (1, 4, 6, 7, 9) from the CPU's counter, and `counter_hz` from the boot record. The real ones (0, 5, 8, 11) with the boot record's `wall` added. **The CPU time of a process or thread (2, 3) isn't written:** it needs a count at each switch, and slice 4 brings that with `getrusage`. An unknown clock is EINVAL, before a bad address is EFAULT *(asked)* |
| `gettimeofday`, `time` | The wall clock in microseconds and in seconds, rounded down. As long as there is no vDSO, programs of Debian really make these calls: without them `find` aborts, and Perl's `time` prints a wrong number (#4939). The time zone is always UTC. A bad place for it is EFAULT, and the time is written all the same *(asked)*. Only x86-64 has `time` |
| `getuid` `geteuid` `getgid` `getegid` | 0 |
| `setuid` `setgid` | To 0: works, because it changes nothing. -1 is nobody, and EINVAL *(asked)*. Any other: unwritten. An older Alpine's shell and small programs called both, and those of 3.25.1 don't *(traced)* |
| `sched_getaffinity` | As many bits as the machine has CPUs, and 8 as the answer. A length that isn't a multiple of 8 is EINVAL, and so is one with fewer bits than CPUs. Linux counts these bits in 32 bits, so 2^29 bytes are none. Then nobody by that number is ESRCH, and last comes the place *(asked)* |
| `sysinfo` | What the machine has and what is free, in units of 1 byte, and how many processes there are, whichever container asks. How long it's up is `CLOCK_BOOTTIME`, and the second that has begun counts *(asked)*. Linux counts each thread, and also what has ended until its parent has waited for it *(asked)*. We count what runs: what is left of an ended process is one line in its container's list, and nobody counts those. The load, the shared memory, the buffers and the swap are 0 |
| `prctl` | `PR_SET_NAME` and `PR_GET_NAME`: what the thread is called, at most 15 bytes. `PR_SET_DUMPABLE`: 0 and 1, and 2 is EINVAL. `PR_SET_NO_NEW_PRIVS`: only 1, only with zeros in the arguments behind it, and there is no way back. The capabilities: Docker's 14, none ambient. What a process may say about itself, and which of it a child and the next program have: `docs/linux.md` has the list, and `itself` asks real Linux. Orphans come to the nearest process above that wants them, in the order in which they stood, and whoever wants a signal at its parent's end has it before anybody can wait for that one: `heirs` *(asked)*. An unknown one is EINVAL. The rest that Linux knows is unwritten, and counted |
| `futex` | `FUTEX_WAKE`, with `FUTEX_PRIVATE_FLAG` or without, since 3.6. It answers 0, because nobody can wait yet. The rest is slice 4's, and unwritten. glibc ends a program that hears ENOSYS there: `apt --version` didn't print a line *(tried)* |
| `rseq` | ENOSYS, and not counted (below) |
| `getgroups` | Root's group, and no other. A program that has no room hears how many there are, whatever its place is. A negative room, or one that is too small, is EINVAL before the place is looked at *(asked)* |
| `statfs` `fstatfs` | Which kind of file system, how large it is, and that nothing is free. A path's mistakes come before a bad place. `fstatfs` also takes a descriptor from `O_PATH` *(asked)*. An image has a kind of its own, because none of Linux's is like it: `docs/linux.md`. The device numbers are those that `stat` says |
| `socket` | EAFNOSUPPORT for every family. An unknown flag beside the type is EINVAL before that. So is a type that there isn't, for a number that Linux could give a family *(asked)* |
| `getpeername` | ENOTSOCK for whatever is open, and EBADF for the rest and for `O_PATH` *(asked)* |
| `mincore` | One byte for each page. It looks at 64 pages in one hold of the list, writes what it has seen, and gives way after 2 MiB. So a hole is ENOMEM, and the program has what is before it *(asked)*. Before anything is written, a range that isn't all in the user half is ENOMEM, and then a place that isn't all in there is EFAULT, even for no page *(asked)*. No page comes by it, and it says nothing of others: a page of an image is always there, and one of shared memory is there for everybody |

- **The wall clock is as right as it was at the start.** If the host's clock is set later, or a laptop sleeps, the guest doesn't notice. The page that corrects it is slice 4's (`SLICES.md`, "No wall clock page"). For `docs/linux.md`.
- **The two coarse clocks** answer like the fine ones. For them `clock_getres` says 4 ms, as Debian's kernel does. That depends on how a Linux is built: it was 1 ms on another machine *(asked)*. `clocks` takes anything from 2 ns to 10 ms, but not the 1 ns of the fine ones.
- **`rseq` would be counted in each start of a glibc program,** and the rule says that no program of the list may cause a count. glibc goes on without it *(asked)*. *My choice:* its feature is off by default until slice 4. The feature exists (`Feature::Rseq`), the door answers ENOSYS for one that is off, and doesn't count that *(code: `door.rs`)*. `docs/linux.md` says so.

- **One clock for all kinds of programs** is in the core (`core.md` 10.3, #4939): `Kernel::now` says how long ago the counter was 0, and what the wall clock shows. The sum over the counter is `Ticks::since_zero`, and the loader makes `wall` with the same one. So the two agree to the nanosecond, however long the host has been running (#4921).
- **How the loader finds `wall`:** it reads the counter, the host's wall clock and the counter again, eight times, and takes the look in which the counter went on least. No limit says what is close enough, and nobody waits for a quiet host.
- **A machine's clocks begin at its start.** Its counter is 0 when the backend makes it: `Counter` in `carrick-machine`. Each backend tells every CPU the same beginning before any of them runs, so they agree, and `wall` is found with the same counter. KVM has an offset for the TSC of each CPU, a Mac's hypervisor one for the virtual timer, and the soft CPU for arm64 takes it off by itself. If a host can't set it, the machine doesn't start, and says why (`a_host_that_refuses_the_beginning_gets_no_cpu` on KVM; planted `ARefusedBeginningIsFine`, and `ARefusingMacIsFine` on a Mac, which hasn't run yet).
- **The host's own CPUs may differ, and then a machine's do too.** On some of GitHub's machines with KVM the counter of one CPU is up to about 75 ticks ahead of its neighbour's, by the same each time, and the machine shows the same difference (#5028). Two processes that took turns with `rdtsc` saw the counter go back by up to 17 ticks, on the host as in carrick. With `clock_gettime` as a system call they never did: at its quickest, a turn took 190 ns. **A vDSO would lose that margin.** It reads the counter in the program, and a turn can be shorter than the difference. So whoever builds one has to measure this first, or keep the latest time that anybody has seen. That isn't free: in a trial outside of the kernel, a reading went from about 16 ns to 22 with one CPU, and to between 175 and 375 with eight that read all the time.
- **A record whose end has no place**, or is in a page that one may only read, is EFAULT, and the program may have its first bytes: Linux on x86-64 copies most records byte by byte, and so do we on both CPUs. On arm64 some of those bytes are missing, which is in `docs/linux.md`. Others it writes number by number, each whole or not at all, on both *(asked)*. `Gives` in `carrick-linux-abi` says which, and no call can write a record without it. *Test:* `half_there`. *Planted:* `HalfANumberIsThere`.
- **A process's CPU time by its number** is a clock too: a negative number (clock_getcpuclockid(3)). It's unwritten for now, as 2 and 3 are, and a number that nobody can have is EINVAL.

*Tests:* `a_clock_never_goes_back`: the clock stands still, and two CPUs show the same. `each_clock_shows_its_time`, to the nanosecond. `the_wall_clock_is_the_hosts`, within what the host can say. It also compares how fast the monotonic clock goes. `clocks` compares the guest's clocks with each other, so it can't notice if all of them are equally slow. For the older calls `the_older_calls_show_the_wall_clock`, `a_bad_place_for_the_zone_keeps_the_time`, and `clocks older` on real Linux too. For the beginning `a_counter_begins_with_its_machine` in each backend, `two_cpus_never_see_time_go_back` on a Mac and on the soft CPU for arm64, `every_cpu_begins_at_the_same_tick` and `two_cpus_differ_as_the_hosts_do` on KVM, and `a_machines_clock_begins_with_it` with a program. For the loader `the_closest_look_counts`, and for the sum `a_year_is_right_to_the_nanosecond`. `users`, `sched_getaffinity` and `no_new_privs` ask real Linux about the calls that they are named after. How many CPUs there are, only the fake CPU's machine can say: `a_program_hears_of_each_cpu`. So it is with the memory and the processes of `sysinfo`: `a_program_hears_what_its_machine_has`. `linuxs_uptime_is_a_clock_too` and `a_machines_uptime_is_a_clock_too` compare its first number with the clock. *Planted:* `EachCpuHasItsOwnTime`, `WallIsForgotten`, `EveryClockIsSlow`, `ABadClockIsABadAddress`, `AnyTimeIsCpuTime`, `MicrosecondsAreNanoseconds`, `TheZoneComesFirst`, `TheTimeIsOnlyAnswered`, `TheFirstLookCounts`, `ATickIsWholeNanoseconds`, `ItBeganWithTheHost`, `TheWallGoesByTheHosts`, `OnlyTheFirstCpuBegins`, `TheOtherCpusAreAhead`. For the other calls: `ADifferentUserIsFine`, `TheFirstCpuIsForgotten`, `ThereIsAWayBack`, `RseqIsOnAtFirst`, `ASecondCountsOnceItIsOver`, `AllMemoryIsFree`, `OnlyWhoeverAsksCounts`, and others beside them.

*Tests of the six calls that Debian's programs ask for by the way:* `getgroups`, `statfs`, `no_sockets` and `mincore` ask real Linux, `statfs-links` asks it about links, and `half_there` about the record of `statfs`. `records_at_the_end` asks what happens where the end of a record is no longer in the user half. What an image calls itself can't be a record, so `a_file_system_says_what_it_is` has it. `statfs_agrees_with_stat` compares its device with the one of `stat`, and `whatever_is_in_a_tree_knows_how_much_there_is` counts its files. `a_long_change_gives_way` has a `mincore` that takes long, and `mincore` one that takes four looks and says the right thing of each page. That a program which runs already makes no unknown call, is a rule of the official images' runner, and `whatever_runs_makes_no_unknown_call` holds it in each pull request. *Planted:* `NoRoomIsTooLittle`, `LessThanNoRoomIsRoom`, `StatfsStopsAtALink`, `TheNullDeviceIsAPipe`, `AnImageCanBeWritten`, `BlocksAreBytes`, `NobodyCountsTheRoot`, `ASocketTakesAnyFlag`, `APlaceIsNoSocketEither`, `APageMayBeginAnywhere`, `NoPageIsAnywhere`, `AHoleHidesWhatIsBefore`, `EachLookWritesOverTheLast`, `OnlyTheFirstLookSees`, `OnlyItsBeginningIsInTheHalf`, `AnyTypeIsOne`, `AnImageIsOnAnotherDevice`, `AnImageHasNoFiles`, `AnUnknownCallIsFine`, `ALookAtPagesNeverBreathes`, `OnlyItsOwnPagesAreThere`, `AnImagesPagesArentThere`.

*Leaves out:* what the table says. *Done when* `forks_like_glibc`, `clocks`, `linuxsysinfo` and `prctldumpable` pass.

---

### 3.12 "Not yet" and "no memory" (C)

*Files:* `carrick-files/src/later.rs` (new, only in a planted build); the ladder's `tests/stumble.rs`.

Slice 9's waits don't exist yet, so nothing would notice if somebody made them impossible. D4.10 wants every lookup, attribute and page to say "not yet" once.

- **What 2.8 already has** (#4759, `tests/stumble.rs`): a run counts the places where a program could wait or ask for memory, and then one run for each place lets it stumble there, `Stumble::WaitOnce` or `Stumble::NoMemory`. This piece gives it new places, and new programs.
- **A gate that is always open,** in `carrick-files`. In a planted build each of `lookup`, `parent`, `attr`, `read`, `look_at`, `target` and `list` waits there before it answers. 2.8's `Stumble::WaitOnce` makes the waiter queue, although it could go on. So 2.8's machinery finds the places by itself, and tries one after another. In every other build the gate isn't there.
- **The same for a page of an object,** where 3.4 says that slice 9's wait goes.
- **What must hold at each place:** the program's output is the same; a kill at that moment ends it; nothing is left behind (CLEAN); and nobody held a spinlock, the layout or a pipe's turn.
- **What a call may say then** is in `without_memory`. By now no written call of this slice may still be in its last arm.
- **`Stumble::NoMemory`** needs nothing new. The new places are the path, each link, the reserved number, the open file, the object, and each part of an `execve`. A call says ENOMEM, and `open` leaves no number behind.

*The runs:* `first_file`, `paths`, Debian's `true`, and the demonstration. The last has many places, so it takes a sample, chosen by 2.8's kinds. *Planted:* `AWaitUnderThePosition` that a kill doesn't end, `AStatusIsKept` (a size from before the wait), `AnOpenKeepsItsNumber`.

*What is there since 3.6:* the runs, in `tests/stumble.rs`, for the places that 2.8 finds by itself: memory, and the waits that are there already. `first_file` and Debian's `true` stumble at each of theirs, and so does Alpine's `true`. `paths` has about 1,900 without memory. A pull request tries some of them, and the night 20 times as many. The demonstration runs in Alpine's image and in Debian's. The images' programs stumble only where somebody asks for that, because it may take a registry on the internet. *What is missing:* the gate in `carrick-files` and the one for a page of an object, and with them every wait for a file. `AWaitUnderThePosition` and `AStatusIsKept` need those.

*Done when* every place of the first three has been tried, both ways, and each kind of the fourth.

---

### 3.13 The demonstration, the counts and Docker (A)

*Files:* the ladder: a new `tests/images.rs`, and `programs.rs`.

- **The demonstration,** in the Debian and the Alpine image, on KVM and on a Mac, with two CPUs, 1,000 times, and on a busy machine. Each time the right three lines and status 0. It's `sh -c 'seq 1000 | sort -rn | head -3'`, with each image's own `sh`.
- **The lines with one pipeline of row 25,** and row 8 without its threads (`DESIGN.md`, section 7, slice 3, "Must pass").
- **What a shell session needs beside pipelines,** in Debian's image: `id`, `find`, `find -exec`, and one program after another. They are cases already: `debian-id`, `debian-find`, `debian-find_exec` and `debian-one_by_one`, and `alpine-one_by_one`. They need 3.11's clocks, users, `vfork` and glibc's `fork`, and `find -exec` also needs `fchdir`. Each of them does what its record says now *(tried on x86-64, #4941)*.
- **Standard input:** `sort` from the image sorts a megabyte that the embedder gives it, in each of the three ways of 3.10: as bytes, through a pipe, and as this process's own input.
- **Two containers on one image:** one is killed while the other runs. The other's output is the same, and the image's bytes too.
- **Different code at one address,** 100,000 times: two programs take turns, with other text at the same address and other pages of the image behind it. 3.4 has it as a test of the memory alone. Here they are Linux programs.
- **CLEAN** after 2,000 starts from the image.
- **The exact counts** of `DESIGN.md`, section 7, "Speed", and 3.6: no request to open and read a file; for an `execve`, the budget.
- **Timed against Docker,** on the same host, taking turns, never at the same moment, with what #4761 built: `starts`, a short pipeline again and again, and Debian's `true` again and again. Each takes at most twice as long.

**Handlers: the demonstration is the same with them and without.** A thin version of them, a handler in a process with one thread, was built beside this slice as a piece of its own (#4825), and landed before this piece. So every program of the slice has 0 for `UnknownCall`, but for Debian's seven above, and 0 for `HandlerMissed`. `waits_behind`, `waits_for_it` and `traps` (3.0) say what their records say.

- **`ppoll` that waits is called after all:** by `read` in Alpine's shell, before each byte *(traced)*. An ENOSYS is the end of its input for that shell, so a loop behind a pipeline lost what came later, without a word (#5169). So `poll` and `ppoll` wait for one descriptor without a time limit, if it's an end of a pipe or the program's input. **What still gets ENOSYS** if it would have to wait: several descriptors or none (slice 5), a time limit (slice 4, with its clocks), and what never says anything here, as [linux.md](../linux.md) has it. `read -t` has a time limit, so there Alpine's shell still finds the end where Linux waits.
- **Why it isn't wrong without them:** with `rt_sigaction` swallowed on real Linux, pipelines, `$(...)`, loops, `(exit 3)` and `trap … EXIT` came out right in dash and in bash, and pipelines and `$(...)` in Alpine's shell *(asked)*. SIGCHLD does nothing if nobody catches it.
- **What the thin version needs for a shell** *(traced)*: a frame on the program's stack, `rt_sigreturn`, and for dash's `wait` also `rt_sigsuspend`, which section 7 of the design has in no row. This slice builds none of it.

**Where each of these is tested.** The images come from a registry the first time, and no check may depend on somebody else's server. So whatever needs one is ignored in an ordinary run: `cargo test -p carrick-ladder --test images --test slice3 -- --include-ignored` runs it.

"Both" means that all of it has passed on x86-64 with KVM and on an M4 with macOS 27. On the M4 that was `--test images` with all that is ignored, at `f883953088`: 17 passed, in 18 seconds, with nothing beside it.

| What | Test | Has run on |
|---|---|---|
| The demonstration, 1,000 times, on a quiet host and beside 16 busy threads | `debians_line_a_thousand_times` and three more in `tests/images/closing.rs` | both |
| Pipelines, `$(...)`, loops, `(exit 3)`, `trap … EXIT`, each byte that goes through a pipe, and standard error | the cases `debian-lines` and `alpine-lines`, in `tests/slice3.rs` | x86-64 only |
| What needs a handler: `command & wait`, `command & wait $!`, `trap '…' INT` | `lines_that_need_a_handler` | both |
| `... \| while read x`, behind `seq \| tail`, `sort` and `find`, again and again | `a_loop_reads_all_of_a_pipeline` | x86-64 only |
| The same loop, and an embedder that writes each line only once the shell has asked for it | `a_loop_waits_for_the_embedder` | x86-64 only |
| A megabyte for `sort`, in three ways | `a_megabyte_is_sorted` | both |
| Two containers on one image | `a_neighbour_is_killed` | both |
| Other code at one address | `two_programs_with_other_code_take_turns`, with our own `by_turns` | both |
| 2,000 starts | `nothing_is_left_of_two_thousand_starts` | both |
| The counts | `a_start_costs_exactly_this`, for a program of ours, in every run. `what_a_start_costs`, for Debian's: how many pages an ordinary program touches depends on which `memcpy` glibc chooses for the CPU, so the test tells it to take the plainest | both; the first one on x86-64 with KVM and on our own arm64 CPU |
| The times | `against-docker starts debian-true debian-pipeline alpine-pipeline` | an M4, below |

**The times on an M4,** as how many times as long carrick took as Docker, at `1fdce3f0c3`. Two runs, each the median of ten turns on each side. x86-64 on a real machine isn't measured yet:

| Row | M4 |
|---|---|
| `starts` | 0.55 and 0.55 |
| `debian-true` | 1.06 and 1.06 |
| `debian-pipeline` | 1.40 and 1.38 |
| `alpine-pipeline` | 1.08, in one run |

*For orientation only:* on one busy x86-64 machine without a container, the best of many rounds of fork, `execve`, exit and wait took 226 µs for an empty static program, 340 for an empty dynamic one, 349 for `true`, 399 for `dash -c :` and 531 for `seq` *(asked)*.

*Tests:* all of this is tests. *Planted:* `ChildrenEndUnheard`, which `lines_that_need_a_handler` notices; `AnExecTakesASpare`, which `a_start_costs_exactly_this` notices; and the runner gets a record with a wrong line, and must say so. Slice 2's `AHandlerIsForgotten` was meant here too. But it's only about handlers for faults, and none of these lines has one.

*Leaves out:* row 25's lines with a file or `&`; threads.

*Done when* all of it holds on both hosts, `sort` with each kind of input too.

## 4. What must be decided or measured first

| | Question | How it's decided | Until then |
|---|---|---|---|
| **1** | How many pages does one fault bring from an image? | The counts of 3.6's table on carrick itself, then `starts` with 1, 8, 16 and 32, interleaved, on KVM and on a Mac. The smallest number that is within the noise of the best | 1. The code takes the number as a constant from the start |
| **2** | arm64: `publish_code` for each entry, or once for each page of an image? | `starts` on a Mac with and without the step. Without it, only as a measurement. If it costs more than the noise, a bit for each page, made at the launch | for each entry |
| **3** | Does the first container of a machine start too slowly? On KVM the first use of each 4 KiB of a mapped image costs about 2 µs, once (#4400) | Time from the launch to the first output, first and second container | nothing. If it matters, the host reads ahead |
| **4** | How much of a shell's `fork` is copied for nothing? A shell has touched about 170 pages of files, and its child needs few before its `execve` | The count of places that a fork copies, and its time | a fork copies all places. The cheap change would be to leave out the image's, because the mapping finds them again |
| **5** | How deep is the stack of an `execve` with an interpreter, inside a walk of 40 links? | The idle check's marks | the limit of 12 KiB holds |
| **6** | Does `poll` on macOS tell the truth about a terminal and about a file, as 3.10's thread for `Inherit` needs? | A small program on a Mac, before that part of 3.10 | that it does. If not, `select` is asked next, and only that thread changes |

**Decided here, and why:**

| Decision | Why |
|---|---|
| Image files need no request, and no page of one is ever missing | The design has decided it. The rest follows |
| No cache of names or attributes | The packed file is sorted and in memory. Slice 9 forbids one for folders |
| Files that differ for each container wait for slice 6 | Until something can be written, each container has the same |
| Debian's dash is the demonstration, and Alpine's shell the second image | dash calls the least that slices 1 to 3 don't have. Alpine tests the other C library, and links to one program with many names. *The static busybox isn't a test:* it runs its parts in the forked child, without any `execve` *(traced)* |
| **Accepted:** the interpreter comes in this slice | 1.1, item 2 |
| **Accepted:** `sched_getaffinity`, `stat`, `lstat`, and one case each of `setuid` and `setgid` come here | The two images call them, or older ones do, and each is small |
| The demonstration doesn't depend on handlers | The owner has decided it. A thin version of them is a piece of its own, beside this slice (3.13) |
| A stream has one gate, and `Recv` and `Close` say more than now | 3.10. Slice 8 needs the same, and a change of the requests later would touch both sides again |
| **Where Docker contradicts the OCI specification about layers, we follow the specification** | The director has decided it. Docker doesn't even agree with itself: its answers depend on the machine's kernel. Where the specification is silent about a parent that is a link in an older layer, a real folder takes its place, as where Docker unpacks each layer alone, and nobody follows it. So no name in a layer leads anywhere but where it says. That is to be decided once more, with facts, before the second half of 3.8 relies on it |
| Nothing reads ahead on standard input | A program that doesn't read mustn't take what the embedder's terminal has for somebody else |
| `poll` waits for one descriptor without a time limit, and for no more | `read` in Alpine's shell asks `ppoll` at a pipe that is still empty, and `... \| while read x` is in every other script. Several descriptors at once need the sets of slice 5 |
| An image with another user isn't started | 3.8 |

**What this changes in `DESIGN.md`** goes in there with a documentation pull request, once slice 2 has closed. Until then, where the two differ, this plan is the newer one. **There is no question for the owner.**

## 5. Where two CPUs meet

| | They meet | What must hold | Test |
|---|---|---|---|
| **1** | Two programs touch the same page of an image for the first time | Nothing is shared but the page, and nobody counts or changes it. So there's no lock | `two_containers_one_image` |
| **2** | arm64: one CPU publishes an image's page as code, another already runs it | The cache step ends before *this* CPU's entry is there. If a bit says "done", it's set after the step, so whoever doesn't see it does the step again | `different_code_at_one_address` |
| **3** | Two processes touch the same new page of shared memory | Both bring a frame. `PagesL` lets one in, and the other takes that one and gives its own back | `two_bring_one_page_at_once` |
| **4** | One process unmaps shared memory while another writes there | Each has its own count of the frame. It goes with the last one, after that space's flush | `a_writer_of_shared_memory_goes_on`, `the_last_one_frees_it` |
| **5** | A fork, beside another process that writes to the same shared page | The page stays writable for all three, and nobody gets a copy | `a_writer_of_shared_memory_goes_on` |
| **6** | Neighbours are entered while another thread of the space changes the list (from slice 4 on) | Both have the list alone (`LayoutL`), one after the other. Neighbours are chosen after it was taken | `neighbours_are_what_is_mapped_by_then`, on the fake CPU |
| **7** | A parent and its child read one open file | The position's lock (rank 8) is held from the look at the position until it has moved. Between two stretches of a long `read` it's free, and the reader goes on only if nobody has moved the position. Each byte is read once | `two_processes_share_a_position` |
| **8** | One reads while the other seeks | The same lock. The seek comes before or after a stretch, and never inside one | `a_seek_beside_a_read` |
| **9** | A process waits for the position and is killed | `Mutex::with` ends, and the one that reads doesn't notice | 3.12 |
| **10** | One closes a file while another reads it | Each has a `Ref` to the open file. It goes with the last | `a_close_beside_a_read` |
| **11** | The host maps an image while the CPUs run | The command with its address leaves only after `map_image` has returned | `an_image_comes_while_programs_run` |
| **12** | Two threads of the embedder launch the same image | The table's lock on the host is held while it's mapped. The second finds the first's | `one_image_is_mapped_once` |
| **13** | Two processes of the host pack the same image, or one cleans up meanwhile | The store's lock. A name appears only when the file is whole. A deleted file stays as long as it's mapped | `two_processes_pack_once`, `clean_up_beside_a_launch` |
| **14** | The host answers a `Recv` while its reader is killed | The bytes belong to the stream, not to the reader. The turn goes to the next one, in the same hold | `a_reader_is_killed_and_the_next_gets_its_bytes` |
| **15** | The host answers a `Recv` while the last reader closes | The host has seen as many requests as the `Close` says, so it waits for none. It answers the `Close` at once, though the kernel hasn't heard of the `Recv`'s answer yet | `a_container_ends_while_a_recv_is_out` |
| **16** | Two processes read one input | One has the turn, and the other queues. One `Recv` at most, because there is one slot | `every_byte_once` |
| **17** | `mremap` moves a page that another CPU still has in its TLB (from slice 4 on) | Old entries out, flush, new entries in, with the list held alone | `AMoveForgetsTheFlush`, on the fake CPU |
| **18** | A kill, and a long `execve` | F5's `step` hears it between pieces. The new space goes, and the old one was never changed | `an_exec_is_killed_in_the_middle` |
| **19** | A `Close` from one CPU reaches the host before the `Recv` in another CPU's outbox | The `Close` says how many requests went out before it. The host has seen one fewer, and keeps the `Close`, without blocking that CPU's thread, until the `Recv` has come | `a_close_comes_before_the_recv_that_it_counts` for the kernel, `a_close_waits_for_a_recv_that_is_still_to_come` for the host |
| **20** | The answers to a `Recv` and to the `Close` behind it come back on two CPUs, in either order | Each request in flight has a `Ref` to the channel. The ring, the number and the three slots go back with the last | `either_cpu_hears_last_of_an_input` |
| **21** | The last program closes while the answer to `Open` is on its way | No `Recv` before that answer, and none after the last one has gone. The gate has both facts in one hold | `nobody_asks_before_it_is_open` |
| **22** | A child of glibc's `fork` starts on another CPU while its parent is still in `clone` | The place and the alert are there before the family's lock opens, and the child runs only after that | `the_child_knows_its_number_first` |
| **23** | Two processes list one folder with one descriptor | Each copies some names first. Whoever then finds the position where its names began moves it, in the same hold. The other one begins again from there | `two_processes_list_one_folder` |

As in slice 2, a test arranges each meeting and counts it (`carrick_bare::Meeting`).

### 5.1 Which locks are held together

| Who | Locks, in their order |
|---|---|
| `read` of a file | position (8), then in the copy the layout (20) and the tables (80) |
| `getdents64` | the folder's position, for a look and again to move it. In between it copies, with the layout (20) and the tables (80), and holds nothing else |
| `lseek` | position (8) |
| a walk | none while it looks. The root and the working folder are copied out under `ObjectL` (60) first |
| a touch of a page over an image | layout (20), tables (80) |
| a touch of shared memory | layout (20), the object's pages (75), tables (80) |
| `mmap` of a file | the object is made before any lock, and then the change lock (15) and the layout (20) |
| `mremap`, `madvise` | the change lock (15), layout (20), tables (80) |
| a read of standard input | the stream's gate (60), and never while it copies. The turn is a word in that gate, and whoever has it waits for nobody but the host. It neither breathes nor gives way |
| `open` | the number is reserved under the table's lock, and the walk has none |

**A program can point `read` at a mapping of the same file.** The position is held, and the copy faults and takes the layout. Nobody takes the position with the layout held, so that can't lock up.

## 6. Where I'm least sure

1. **That glibc's loader needs nothing that I didn't see.** `strace` shows calls, but not what the loader does with `CPUID`, the auxiliary vector or the ID registers on arm64. That's why Debian's `true` comes second, right after `first_file`.
2. **The number of faults.** I counted on real Linux what programs touch. What a fault on an image's page costs on carrick, nobody has measured, least of all on a Mac with several CPUs. If 16 pages at a time still aren't enough, the next step is to map all pages of a small part at once. That's the same code with another number.
3. **All of arm64.** I have no trace from there. I expect other calls, but no other mechanism.
4. **Where "shared" in `carrick-mem` silently means "copy at a write".** I found `repair` and `rights_now`. A fork, `protect` and `relocate` need the same look. Whoever builds 3.4 should search for each use of `is_shared` first.
5. **That the packed file fits all images.** Extended attributes are dropped, and `security.capability` is one of them. A program that relies on it is one for slice 7. I haven't looked at how many images have any.
6. **What Docker does with odd layers:** a parent that is a link, a hard link to a name that a whiteout removes in the same layer. The specification leaves room. *Answered (#4806):* Docker was asked about 125 small images, in all three of its ways to unpack them (#4843). `docs/linux.md` has every one where carrick does something else, and why.
7. **Whether slice 6's overlay fits `Node` as it is.** I think so: a node of scratch remembers which node of the image it covers. `critique.md`'s M20 asks what a mapping of a file sees after somebody writes to that file for the first time. On Linux's overlay it goes on seeing the old one, and I'd do the same. That's slice 6's to decide, and nothing here depends on it.
8. **The wall clock on a Mac that sleeps.** Not looked at.
9. **That a stream with one gate does all that it does with two.** I read `stream.rs` and its tests, and built nothing. That's why the output moves first, alone, with its tests unchanged (3.10).
10. **Whether slice 2's ten pull requests work together.** They build together, and nobody has run a program in that tree. If one of them changes a name before it lands, as #4710 has done, 3.1 has the new one.

**What I haven't looked at:** how the soft arm64 CPU reads from an image, beyond that it can; how HVF behaves when an image is mapped *while* its CPUs run (its test maps two images, and I read only that); programs in other images than these two; `carrick-oci`'s download, beyond its interface.

## 7. The end of the slice

It closes when

- the demonstration runs 1,000 times on both hosts, with two CPUs, in both images,
- every program on the list says what its record says, with an `UnknownCall` count of 0, the three that need handlers too (3.13),
- the exact counts hold, and each timed program takes at most twice Docker's time,
- `escape` finds no way out, and no changed byte of a packed file stops the kernel,
- "not yet" and "no memory" have been tried at each place of 3.12,
- each planted mistake is found by the test that it names,
- an embedder needs nothing but the crates: the kernel file comes with them (3.8),
- `DESIGN.md` has what this plan changes there,
- and `docs/linux.md` says what an image can do, what differs from Docker (links of folders, times, order of names), and the limits: 16 GiB for all images of a machine, read-only, root, and no handlers if they aren't there yet.

**What it leaves for the next ones:** slice 4 gets threads in dynamically linked programs, `rseq`, CPU time and the page with the clock. Slice 6 gets `Node`'s second kind, files for each container, and extended attributes. Slices 7 and 8 get the receiving half of a stream (the table at the end of 3.10). Slice 7 also gets users, and must add `/proc/self/root` and `/proc/self/fd` to `escape`. Slice 9 gets the places where a wait fits, tried since 3.12.
