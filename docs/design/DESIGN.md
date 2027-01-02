# Carrick next: the design

For #4395. **Approved by the owner on 2026-12-22;** section 10 records what was decided. The speed target and three more rules followed the same day. Section 12 answers `critique.md` point by point. Builders start with `SLICES.md`. `core.md`, `machine.md`, `host.md`, `reuse.md` and `lessons.md` stay beside it as appendices. **Where they differ from this file, this file wins. What it doesn't mention stands as they have it,** such as the scheduler (`core.md` 9).

The signatures of 4.1 to 4.8 compile, in `crates/`. Slices 1 to 3 are built. A mark such as *slice 1* below says which slice brought a line. Sizes, where they appear, are rough estimates for planning. They are not targets or limits. Measurements are from #4397, #4398, #4400 and #4403, and from a census of what the proof's programs call on Debian 13 x86-64 (`census.txt`, `census2.txt`).

## 1. The idea in one page

**What it is.** A library that runs a small virtual machine inside your process. The VM runs carrick's own kernel, and that kernel runs unmodified Linux programs in as many containers as you like. NT programs can join them later. The VM uses KVM on x86-64, HVF on a Mac, and a soft CPU on arm64 with Linux. One for x86-64 hosts without KVM is still to come.

| | Owns |
|---|---|
| **The guest kernel** | Every process, thread, address space, page, signal, pipe, descriptor, name, mount, socket and wait |
| **The host side** | One block of RAM, one host thread per CPU, open sockets and streams. It moves bytes and says what happened |
| **A personality** (Linux, later NT) | What its programs see: numbers, paths, permissions, signals, error codes. It belongs to a process, never to the machine |

**Container images are memory.** The host packs an image into one file and maps it read-only into the VM. The kernel reads it in place, so opening and reading an image never leaves the VM. Streams cross to the host, and later folders, through a table of requests that the host answers exactly once each. No thread owns a request: the stream or the file does.

**What makes the old bugs impossible.** `lessons.md` found a cause for 367 kernel defects.

| Old bug | Count | What stops it now |
|---|---:|---|
| Two owners, or a second path | 99 | One kernel, one way in for every call. The interface to the host has no word for a thread, a signal or a wait |
| "Not ready yet" became an error or a dead run | 70 | "Not ready" isn't a value. The code sleeps until there is an answer |
| Exit, exec and fork crossing each other | 48 | One list says who is in a process. A thread is on it until its very last act |
| Lost wake-ups | 38 | No code sends wake-ups. Whoever changes a state hands the result to the waiter, under the same lock |
| A page written or reused too early | 27 | A page can't be reused until every CPU has let go of it |

**What it doesn't fix.** Plain mistakes about Linux (32 of the 367), which only real Linux can show us. The breadth of Linux, which is most of the work. Slow soft CPUs. Isolation between containers: they share one kernel and trust each other (owner, 2026-12-29). Whoever must keep programs apart gives each its own machine. Don't run untrusted code, not in a machine of its own either: nobody has shown yet that this is safe.

## 2. The architecture

```
HOST PROCESS                                 THE VM
embedder, or carrick-cli                     programs: Linux, later NT too
  | images, Net, stdio, clock                  | system calls, faults
carrick          API, streams, reactor       carrick-guest-linux   a personality
  ^ | requests and replies                   carrick-files, -net   neutral objects
  | v (slot table in RAM)                    carrick-kernel        threads, processes, requests
carrick-machine  CPU threads, RAM, images    carrick-mem           pages, address spaces
  |                                          carrick-sync, -arch   waiting, the CPU trait
carrick-kvm | -hvf | -soft-*  <==========>   carrick-cpu-x86 | -arm64
              doorbell, halt ->    <- interrupt, kick
              carrick-wire: the only code that both sides compile
```

| Crate | Holds | May depend on |
|---|---|---|
| `carrick-wire` | boot record, slots, `End`, `Record`, `Racy`, image format, crash and trace records, the clock's unit, the kernel's one way to stop | nothing |
| `carrick-elf` | reads ELF files, and has no opinion about them *(slice 1)* | wire |
| `carrick-sync` | lock order, `Gate`, observers, the thread's word | wire *(slice 1; for `Ticks` and `check`)* |
| `carrick-arch` | the guest CPU trait | wire |
| `carrick-mem` | `Ref`, frames, page maps, spaces, kernel stacks, copies, collections that can fail | sync, arch, wire |
| `carrick-kernel` | threads, scheduler, processes, containers, requests, `Stream` | the four above |
| `carrick-cpu-x86`, `-arm64` | registers, entry, switch, page-table entries, interrupts, flushes (leaves) | arch, wire |
| `carrick-files` | names, image reader, scratch files, overlay, mounts, made-up files | kernel and below |
| `carrick-toy` | a small personality for tests of the core. A kernel file with it alone has nothing of Linux's | files, kernel and below, the CPU leaves |
| `carrick-net` | sockets, ports, loopback | kernel and below |
| `carrick-linux-abi` | numbers, structures, signal frames per CPU (leaf) | wire, elf, arch, the CPU leaves |
| `carrick-guest-linux` | the Linux personality | everything above |
| `carrick-machine` | backend trait, RAM, CPU threads, loader | wire, elf |
| `carrick-inspect` | reads a kernel's memory from outside, of a machine that runs or of a file: address spaces, stacks, names. For the tracer and the debugger *(#5429)* | machine, elf, wire; from outside, `gimli`, `addr2line`, `rustc-demangle` and `sha2` |
| `carrick-look` | where the CPUs and threads of a running machine are, and who waits for a lock: the tracer's looks *(#5429)* | inspect, machine, wire |
| `carrick-kvm`, `-hvf` | hypervisor adapters (leaves) | machine, cpu-model, wire |
| `carrick` | embedding API, streams, reactor | machine, backends, wire; from outside, `libc` |
| `carrick-pack` | host side: packs a tree of files into one, for every kind of program. Whose a file is are bytes that only a personality understands *(#5425)* | wire |
| `carrick-linux` | host side: Linux container builder, and what Linux says of the files in an image. Its build script builds `carrick-kernel-linux` and takes the file in, which Cargo and `layers.rs` can't see | carrick, pack, linux-abi, wire |
| `carrick-oci` | image pull and store *(#4693)*, unpack *(#4806)*, pack: its files have the types of `carrick-linux` | carrick-linux, wire; from outside, an HTTP client with TLS, `serde`, `sha2` and `miniz_oxide`, which unpacks gzip |
| `carrick-cli` | command line | oci, carrick-linux |
| `carrick-ladder` | test runner, fake CPU, the test kernels, the runner of planted mistakes | anything |
| `carrick-model` | tests only: runs a protocol under loom with planted mistakes | loom |
| `carrick-soft`, `-soft-x86`, `-soft-arm64` | soft TLB, code arena, the two engines, mostly imported (leaves) | wire, machine, cpu-model; from outside, `libc` and `iced-x86` |

Other imports: the x86 CPUID table (`carrick-cpu-model`), image pull and store, and the old model checker's explorer. Nothing comes from the old HVF crate: #4400 sets up Apple's interrupt controller in a dozen lines.

**Dependency rules, checked from `cargo metadata`.** The test `layers` holds this table, and names the crates from outside that each row may use. Tests may use anything, so dev-dependencies aren't checked. The feature `model` of `carrick-kernel` is for tests too: it gives a personality's own models the machine that the core's run on. No kernel file is built with it, and the test `no_kernel_file_has_the_model` asks cargo. The feature only adds the models, and nothing else in the core hangs on it, because cargo switches it on for all that it builds together. What is different for a model, its machine says, such as `Sys::TOLD_AT_ONCE`. The test `a_feature_changes_no_kernel` holds that. **But for one thing:** no file of the core names a crate of Linux's, in its tests too, so each personality can be built, tested and left out on its own. The test `the_core_names_no_linux` holds that. The runner uses Linux, so only a list of mistakes may name it. What is left is on a list in `src/apart.rs` of `carrick-ladder` (#5337). It shows that the core names no Linux, and not that every mistake of the core is noticed without a Linux program. Only leaves name an instruction set, a hypervisor or a host OS. Only `*-linux*` crates name Linux. `files`, `net` and `guest-linux` forbid `unsafe`, and lints forbid them the standard `alloc` containers. Only the CPU leaves and the boot binary have writable statics.

**Words.** *Space*: an address space. *Flush*: a TLB flush; for requests we *ring*. *Image*: a container image; the file we boot is the *kernel file*. *Scratch*: a container's writable layer, in RAM. *Stream*: the guest end of a host byte stream.

## 3. The rules

Cite them by name in review. *Type* means it doesn't compile. *Check* means the kernel stops. *Test* means we find out in CI. Rust can't forbid dropping a value, so those rules are checks.

| Name | The rule | Held by |
|---|---|---|
| **OWNER** | Every fact has one home, in the guest. The host knows a program it started only by a job number | Type: `carrick-wire` has no thread, wait, signal or address space |
| **DOOR** | Every call from every thread enters through `ThreadRole::syscall`. An unwritten call answers ENOSYS and is counted | Type. Test: each program runs as first process, forked child, child of a second thread, and exec'd child |
| **GATE** | One way to wait, for threads and objects. Whoever changes the state grants the waiter, in the same lock hold. Where everybody only looks, it grants 64 in each hold and goes on until it has looked at all | Type: there's no wake function that safe code can call. Test: loom; whenever all CPUs are idle, every waiter is re-checked |
| **NOT-YET** | "Not ready" is never a value. An operation starts again only after a wait that finished, and each restart is counted | Type: `Ended` doesn't convert to an error code. Test: say "not yet" at the *n*th place, for every *n*, including `try_now` and every allocation |
| **LEAVE** | A thread is a member of its process until its last act. The end status travels with the event | Type: `Members`, `Sole`, `Closed(End)`. Test: exec beside a sibling at each stage of leaving |
| **PAGE** | An entry is added only under the lock that keeps its page there. A page leaves only inside a `Shootdown`, which owns it until every CPU has flushed. Nobody lets go of the list of mappings before that, unless the list says that a longer change isn't over. **One change needs no `Shootdown`:** a page that is still the same one, and may only be written now. A CPU with its old entry reads the right page, and looks again after it has refused a write. **The end of the last program in a space needs none either:** nobody uses an address there any more, and the tables stay until the last CPU has left (#6087) | Type: `Tables` is private. Only whoever heard that it was the last program has a `NobodyHasIt`, and `Space::empties` takes that. What a CPU has is an `Active`, which shows nothing of the space. Check: a dropped `Shootdown`, and `LayoutLock` each time that somebody lets go of the list. `Tables::adds_write` looks, decides and writes in one place. Test: freed frames are poisoned |
| **RANK** | Locks have one order, and no sleep happens under a spinlock. **Releasing takes the token too:** nothing that owns a place in a gate is released by `Drop` | Type: the wrong order doesn't build, and nor does a spinlock at a level that may sleep. Check: a forgotten release |
| **ALLOC** | Any allocation can fail, and it happens only where sleeping is allowed and nobody has a space's list. If there is no memory, somebody looks through all those lists for pages that nobody has used. Such a page never has two owners, so it can always go back | Type: constructors take `&mut At<H: MayAllocate>`, and name the machine whose memory they use. With a list, a thread hears only whether there is some at once: `NotAtOnce` can't become `NoMemory`. Only a `Settled` list gets a second owner. Check: `audit` |
| **SLOT** | A request belongs to an object with its own reserved slot, and is answered exactly once | Type: `InFlight` by value, and a `ReplyTo` that answers when dropped |
| **LEAF** | Only leaves name an instruction set, a hypervisor, a host OS or a personality. `carrick-wire` may hold one file of numbers per CPU, because both sides of the VM need them | Test: `cargo metadata`, and the kernel file's symbols |
| **NUMBER** | Every id, error code and address has a type of its own, and so has every size that isn't in bytes. What a program or the host sends becomes one at the door, and never travels on as a bare integer. Each type is defined once. In what an embedder builds, each sum says what happens when it doesn't fit | Type: the door's raw argument has no way to read its number, and `Errno` can't be made from one. A Linux call declares its arguments with `arguments!`, and two of them that change places don't build. Lint: `arithmetic_side_effects`, and `bare.rs` for signatures and fields |
| **BYTES** | Nobody slices or indexes into bytes by hand, or reads a number at an offset they worked out. Each record, header and message has one type that knows its layout, and everything else is a cursor that takes typed pieces from the front | Type: `Record` and `Cursor` in `carrick-wire`. A record with a gap doesn't build. Lint: turning bytes into numbers, or back, anywhere else, and `bare.rs`. Test: how many copies there are between a program and the kernel is a count |
| **STACK** | No kernel stack uses more than 12 of its 16 KiB. No recursion, and no page-sized locals | Test: the idle check reads how deep every stack has ever been. And in an ordinary build, which never looks, a thread that goes over the end stops at the page below. Lint: no function's own frame is over 1.5 KiB |
| **CLEAN** | Nothing is left behind. After 2N rounds of a workload the kernel has as many frames, pieces of the heap, stacks and slots out as after N | Test: exact, on every workload of the ladder. It counts when the last CPU goes idle: no thread runs then, and every drain list is empty |

**How a release works.** Locks and turns are closures, so `?` can't skip the release. The few values that must be spent (`Shootdown`, `Loan`, `OldSpace`) have a method that takes `at`. Dropping one stops a checked build: one with debug assertions, which hosted tests have, and the ladder's own kernel. In the product a dropped `Shootdown` finishes on the spot, because a flush and a last count need no token. The others carry an errand of their own, which goes on the drain list.

**When the kernel contradicts itself, the machine stops.** There's no judging how far the damage went. It stops through one function, `carrick_wire::stop`, which `check` and `must` call, and **only because a law of its own is broken**. A program can't cause that, whatever it passes. Nor can memory that has run out, or a host that says no. An answer from the host that makes no sense can.

**Each stop says why no program gets there** *(#5574)*. Its place gives the reason if the lines above hold it. If another part of the kernel does, the place names a law. That one is written once, beside the code that keeps it, and names the planted mistake or the test that shows it. `carrick_wire::reason` has both, and only the sentence of a stop goes into the kernel file. A test reads the sources, and then looks into the built kernel for stops that it has missed. It only lists sums that may run over and divisions, and its own text says what it can't see. This holds for each crate that says `gives_reasons = true` in its `Cargo.toml`. The others follow one by one.

**How STACK is measured.** `Stacks` fills a new stack with a pattern before its first use, and never again. The deepest use wipes the pattern, so the mark lasts as long as the stack is mapped. Before one goes away, `Stacks` notes how deep it was used, and keeps the deepest of all. The idle check looks at that and at every stack that is mapped, including those in use: a leaf knows where each place is by a sum. Each CPU leaf answers for its own start and trap stacks. No thread pays for this when it ends. `tests/stacks.rs` has the toy go down its stack on purpose, step by step and with one frame that is larger than the stack and the gap below it.

**How CLEAN is counted.** Each CPU counts what it takes and what it gives back (4.1). The difference, summed when every CPU is idle, is what's out. Of the kernel's heap, each piece that somebody has is counted: an object is one, and so is an entry of a map. What the kernel keeps for later isn't out either, but there is a limit to it: 4 pages for each of the heap's 7 sizes of which nobody has a piece, and 15 stacks that no thread has. Those two numbers are a choice, and nobody has measured them (#4811). All the others are free frames again, so memory comes back after a program has ended. A page table for 64 stacks stays, once there is one. The idle check has a law for each: of every size, used plus spare equals made, and no page stays that should have gone; and the stacks that are mapped are those that are out and those few. **It can't see a piece or a frame that everybody has forgotten,** because that still counts as used. Only the counts show it (#4539). A stack that nobody has is found: as many must be out as threads have one. What is made with `keep` lives as long as the machine, and isn't counted.

**How BYTES works.** `Record` is a trait of ours beside `Atomics`: numbers in a fixed order, with no gaps, where any bytes are a value. The macro `record!` defines one, and the compiler makes one out of its fields. That proves that it has no others, and that each begins where the one before it ends.

- **Reading always copies.** `Cursor::take` gives back a value, and so does `Racy::read` for memory that somebody else may be writing. So whatever is checked can't change any more. What both sides use in place, such as a ring, is `Atomics`, and nothing else is.
- **A cursor can't go back or past the end.** What doesn't fit is `None`, and then it hasn't moved. `Writer` is the other way round.
- **At most one copy between a program and the kernel.** A record goes from a program's memory straight into its own place (`received`), and back from there (`sent`). `Place::get` in `carrick-guest-linux` does that once and uses the place up, so what was checked is what is used. Never a reference into a program's memory, because another of its threads may be writing there. Much data goes straight between the program's pages and where it belongs, with no buffer in between. `Count::Copy` counts these, and `copies.rs` in the ladder says how many a record and a `write` over several pages make.
- **A buffer in between is only half seen.** The count doesn't see a copy inside the kernel. For what goes into a stream the types do: `Stream::write` takes a `Transfer`, which is always the program's own memory, so bytes in a buffer have no way on. Anywhere else, such as a record that goes through a buffer into its place, or a new `read` that fills a buffer first, **the reviewer has to look for it.**
- **Plain data stays plain.** A buffer that nobody interprets, such as a file's contents or a program's output, is `&[u8]`, and moves whole or in pieces that a cursor gave.
- **Why not the `zerocopy` crate?** It would do. Its licence is fine and it needs no `std`. But it would be the first outside crate in the guest's kernel, with a hundred times the code, for one trait and three small types. *It would change my mind* if we needed records of varying length, or ones that aren't little-endian all through.

### 3.1 Habits that Rust lets through

A lint is here only if it finds real mistakes and little else. **A rule that people learn to silence is worse than none.** `scripts/lint.sh` runs them all, here and in CI. `SLICES.md` 1.0c has the exact text.

| Habit | Who catches it |
|---|---|
| **Numbers that wrap unnoticed** | In what *we* build, which is the kernel file and our tests, overflow checks stay on, so a wrap stops with its line. Code that means to wrap says so with `wrapping_add`. **An embedder's build has his profile and not ours,** and in release that has no such checks. So the crates that he builds get `arithmetic_side_effects`: `machine`, `kvm`, `hvf`, `elf`, `cpu-model`, `wire` and `carrick`. A sum that can fail returns an error there. That's better than a stop anyway, because it's his process |
| **Casts that lose bits or the sign** | `cast_possible_truncation`, `cast_sign_loss`, `cast_possible_wrap`. `carrick_wire::index` turns 64 bits into an index, because both sides are 64-bit and an assertion says so |
| **A stop nobody meant** | Everywhere: `unwrap_used`. In guest code also `expect_used`, `panic`, `unreachable` and `unimplemented`, and `disallowed_macros` for `assert`, `assert_eq` and `assert_ne`, so `stop` is the only way. What the compiler can check uses `builds_if` or `laid_out`, in a `const`. `debug_assert` has an `assert` in it, so write `if cfg!(debug_assertions) { check(..) }` |
| **Bytes read by hand** | `disallowed_methods` for `from_le_bytes`, `to_le_bytes` and their like, `from_raw_parts`, `align_to`, `transmute`, an IP address's `octets` and `to_bits`, and whatever reads or copies through a pointer: `read`, `read_volatile`, `read_unaligned`, `copy_to` and the rest. In `carrick-wire` only `bytes.rs` expects it. Elsewhere it's for whoever moves a value, or reads what nobody else has a type for, such as why Apple's hypervisor stopped. `little_endian_bytes` and its two sisters are on as well: they know types that our list doesn't have, such as `f32`, but they don't see a number behind a reference, nor a function that is handed on by name. `indexing_slicing`, which only `racy.rs` expects. Both let the assembler's own tables and programs through, each with an `#[expect]`. The CPU leaves may index, because their tables are the CPU's. The soft engines may too. What came with them from `main` is exempt from more until 1.7c, before a kernel runs on them |
| **A program's number that stops the kernel** | `arithmetic_side_effects`, in the crates that take what a program or the guest sent: `linux-abi`, `guest-linux`, `files`, `net`, and `carrick`. And `indexing_slicing`, above |
| **A match that swallows a new case** | `wildcard_enum_match_arm` |
| **Results thrown away** | `let_underscore_must_use`, `unused_result_ok`. The compiler already warns about the rest, and CI refuses a warning |
| **Unsafe code without a reason** | `undocumented_unsafe_blocks`. The 2024 edition already wants a block inside an `unsafe fn` |
| **Forgetting what must be spent** | `mem_forget` |
| **Clever atomics** | `disallowed_types`, in `mem`, `kernel`, `files`, `net` and `guest-linux`: state goes behind a lock or a gate. A file that can't do without says so once, at its top, and names the partner. Four do so far: `ref_` and `frames` for their counts, `sched` for the word that says the kernel is there, `host` for who owns a slot |
| **Big locals** | `large-frames` in `carrick-frames`: it builds the kernel that ships, for both CPUs, and reads there how much of the stack each function takes for itself. `MOST` in `crates/carrick-frames/src/lib.rs` is the limit, with its reason. The tests' own kernel with the planted mistakes, which has larger frames, is looked at too, for both CPUs, and has a limit of its own. It also adds up all frames on the deepest way through a fork and through any call (`ways.rs`), because small frames on one way can be too much together (#6012). On arm64 it follows calls through a pointer too, such as those to a tree of files and to a closure (`pointers.rs`). And clippy's `large_stack_frames` at 2 KiB, in all guest code. That one counts before the optimizer runs, and knows only one function at a time, without what is put into it |
| **A bare number or bare bytes in a signature or a field** | `carrick-ladder/tests/bare.rs`, for the kernel, the memory and the Linux crates. No clippy lint can say "not in a signature", so this one reads what rustdoc knows of each function and field: private ones, what a macro makes, and behind an alias. Another crate's alias, such as `c_int`, is found too, and what an implementation chooses itself, such as `From<Fd> for u32`. It leaves alone the one field that a type is made of, a field that begins with `_`, atomics, and what a trait dictates. The file's header lists what it doesn't see. Any other exception says at its place what the number is: `/// Bare: a count of pages.` On a type it names its fields, so one that comes later is found. `/// Bare until #1:` is for a number that ought to have a type and names the issue. The test has the exact count of those, and it only falls. rustdoc's JSON may change with a new compiler, and then the test says so |
| **Bools that change places** | `fn_params_excessive_bools`, with none allowed. Use an enum |
| **Hiding a finding** | `allow_attributes`, `allow_attributes_without_reason`. An `#[expect]` complains when its reason has gone. An `#[allow]` stays for ever |
| **A token made from nothing** | `disallowed_methods` for `At::enter`. No type sees who else has a token, so each place that makes one says that a stack begins there |
| **Tests that sleep, change the process, write a program to run it, or don't run** | `disallowed_methods` for `thread::sleep`, `set_var`, `set_current_dir`, and what makes a file a program; `ignore_without_reason` |
| **A library that talks or quits** | `print_stdout`, `print_stderr` and `exit`, in `carrick` |
| **A public name that nobody explains** | `missing_docs`, in what an embedder uses: `carrick` and `carrick-linux`. Each denies it itself, and `habits.rs` looks for that |

**Left out, because they would mostly be noise:** `as_conversions` (an enum's number and a pointer have no other way), `cast_ptr_alignment` (every look through the kernel's window), `multiple_unsafe_ops_per_block` (one reason often covers a pair of steps that are only safe together), `large_types_passed_by_value` (it sees only `Copy` types), `map_err_ignore`, `must_use_candidate`. `unreachable_pub` was half of all findings on today's guest crates, and not one was a mistake. Outside the crates that take a program's numbers, `arithmetic_side_effects` is out too: there an overflow stops loudly already.

**For the reviewer, because no tool sees them:**

1. A type with a `release` is `#[must_use]`, and its test drops one.
2. No reference to bytes that another CPU, a program or the host may write. Use `Racy`, or a type that is `Atomics`.
3. In `sync`, `wire`, the leaves and the host crates, an ordering weaker than `SeqCst` names its partner.
4. An error says what happened. `Option` is for "there is none", never for "it failed".
5. A `clone` of a `Ref` on the path of a system call, a fault or a switch is a finding.
6. `Deref` only on something that holds one other thing. A macro only where a function can't do it.
7. No recursion.
8. A constant index into a fixed array of bytes, such as `vectors[24]`. It can't panic, so no lint sees it, and it breaks BYTES all the same. The same goes for a pointer that is cast and then followed with `*` or `as_ref`, or written through; a union; `let [a, b, c, d] = bytes`; a range such as `get(4..8)`; an address turned into a number with `from`; and a number that is put together from bytes, or taken apart, with shifts.
9. In a crate that an embedder builds: `<<` by a variable, `sum`, `product`, `pow`, `abs`, `next_multiple_of` and `next_power_of_two`. They wrap silently there, and `arithmetic_side_effects` doesn't see them. Use `checked_shl`, `checked_next_multiple_of` or a `try_fold`, or say why it fits.
10. A call that starts something on another CPU or on the host says what the other side then sees (4.3). A model's platform gives exactly what the contract says, and nothing for free.

## 4. The interfaces

The signatures leave out one thing. Above `carrick-arch`, types carry one parameter, `S: Sys`, which names the CPU (`S::A`) and the platform under `carrick-sync`: atomics, the lock, and the stack switch. That lets loom and the kernel run the same source. Where 4.6 to 4.8 say `A: Arch`, the code says `S: Sys`. **Where this section and `crates/` differ, the code wins.**

### 4.1 Shared bytes (`carrick-wire`)

```rust
/// Bytes that somebody else may be changing. No method returns a reference to plain bytes.
/// Copies are atomic or in assembly, because an ordinary or volatile copy would still be a data race in Rust.
pub struct Racy<'a> { at: NonNull<u8>, len: usize, life: PhantomData<&'a Cell<u8>> }
impl Racy<'_> {
    pub fn copy_to(&self, out: &mut [u8]);  pub fn copy_from(&self, src: &[u8]);
    pub fn move_to(&self, to: &Racy<'_>);  pub fn view<T: Atomics>(&self, at: usize) -> Option<&T>;
    pub fn read<T: Record>(&self, at: usize) -> Option<T>;  pub fn write<T: Record>(&self, at: usize, r: &T) -> Option<()>;  // slice 1
    pub const fn as_ptr(&self) -> NonNull<u8>;  // slice 1, for the CPU's own copy to and from a program
}
pub unsafe trait Atomics: Sync {}  // every byte belongs to an atomic: `AtomicU32`, the slot table, the records

// bytes.rs, slice 1. Only this file turns bytes into numbers, or back
pub unsafe trait Record: Copy + 'static {}  // `record!` defines them. No gaps, and any bytes are a value
pub fn bytes_of<T: Record>(record: &T) -> &[u8];
impl<'a> Cursor<'a> {
    pub const fn new(all: &'a [u8]) -> Cursor<'a>;               pub fn starting(all: &'a [u8], at: usize) -> Option<Cursor<'a>>;
    pub fn take<T: Record>(&mut self) -> Option<T>;              pub fn bytes(&mut self, n: usize) -> Option<&'a [u8]>;
    pub fn text(&mut self) -> Option<&'a CStr>;                  pub fn align(&mut self, n: usize) -> Option<()>;
    pub fn is_empty(&self) -> bool;                              pub fn rest(self) -> &'a [u8];
}
impl<'a> Writer<'a> { /* new, put, bytes, text, len */ }
pub struct End { pub how: How, pub code: u32 }  // `code` is in the dying process's own terms
pub enum How { Exited, Faulted, Killed, OutOfMemory }

// record.rs: one of each per CPU, at the boot record's `trace` and `crash`
#[repr(C)] pub struct Entry { time: AtomicU64, event: AtomicU32, thread: AtomicU32, a: AtomicU64, b: AtomicU64 }
#[repr(C, align(128))] pub struct TraceRing { next: AtomicU64, counts: [AtomicU64; Count::ALL], _room: [AtomicU64; 47 - Count::ALL], entries: [Entry; 2048] }
pub enum Count { Call, UnknownCall, Fault, Switch, Wake, Request, Doorbell, Reply, Flush, PageCopied, FrameOut, FrameBack, PieceOut, PieceBack, StackOut, StackBack, Copy, FrameUnused, ListCopied, WantedSoon, RightBack, LostTooMuch, StaleRefusal, SpaceStays, ClockPageWritten, FlushAsked }
#[repr(C, align(512))] pub struct CrashRecord {
    text_len: AtomicU32, _pad: AtomicU32, thread: AtomicU64,
    site: [AtomicU64; 5],  // pc, sp, frame, cause, address; all zero for a panic
    text: [AtomicU8; 456],
}

// command.rs: what the embedder asks for, and what became of it (4.8)
#[repr(C)] pub struct Command { verb: u32, job: JobId, personality: PersonalityName, stdio: [Offer; 3], payload: u32, image: u64, image_len: u64 }  // slice 3: where the job's image is. Both are 0 if it has none
pub enum Verb { Launch, Kill, Stop }  pub enum News { Loaded, NotStarted(StartError), Ended(End) }

// stop.rs and num.rs, slice 1
pub const fn stop(law: &'static str) -> !;  pub const fn check(ok: bool, law: &'static str);  pub const fn laid_out(ok: bool);  pub fn must<T>(there: Option<T>, law: &'static str) -> T;
pub struct Ticks(pub u64);  // the machine's one counter, which is 0 when it begins. `carrick-sync` had its own `Instant` for the same thing
pub const fn index(n: u64) -> usize;  pub const fn low_half(n: u64) -> u32;  pub const fn low_byte(n: u64) -> u8;
```

`next` is written after its entry, and `text_len` last, so a reader can tell what is whole. Interrupt handlers don't trace, so each ring has one writer. The kernel writes `thread` at every switch, so that the leaf, which knows no threads, can still name one. The leaf writes the rest for a fault in the kernel and for a boot record that can't be, and the panic handler for a panic. The host reads the other registers with `Cpu::registers`.

**Where the shared records go.** The loader puts them behind the kernel, each on a page of its own: the boot record, one crash record for each CPU, the slot table, one trace ring for each CPU, the seed. Then comes a place for whoever starts the machine, such as a test's own page, and `free_base` is the page after that. The table is 10 MiB of addresses, and the host finds memory only for what is touched. `load` takes what the kernel file can't know, and returns the record as the guest will read it. So nobody fills in a zero for somebody else to replace, or works the places out again.

**Each CPU counts its own work,** in its trace ring, where the host can read it at any time. `Sys::count` is the one way in. An exact count in a test is how we notice an operation that has become more expensive. A checked build also notes there when a CPU finds the kernel's lock taken, and by whom: so a test can know that two CPUs were at it together (SLICE2.md, 2.10).

### 4.2 The backend (`carrick-machine`)

```rust
pub trait Backend: Sized + Send + Sync + 'static {
    type Cpu: Cpu;  type Options;  const MACHINE: carrick_elf::Machine;
    fn create(cfg: &VmConfig, own: Self::Options, bell: Arc<dyn Bell>) -> Result<(Self, HostFacts), CreateError>;
    fn ram(&self) -> &Arc<GuestRam>;  // one mapping, never moved, and not inherited if the embedder forks. `mapping()` is for the hypervisor
    fn map_image(&self, image: ImageFile) -> Result<Gpa, MapError>;  // read-only, until the machine ends
    fn bind(self: &Arc<Self>, seat: Seat, entry: &EntryState) -> Result<Self::Cpu, CpuError>;
    fn interrupt(&self, cpu: CpuId);  // wakes it if idle; several may merge
    fn kick(&self, cpu: CpuId);  // if pending at entry, `run` returns before any guest instruction
    fn entry_refusals(&self) -> u64;  // how often the host refused to enter, and we entered again (#4436)
    fn entry_moves(&self) -> u64;     // how often a CPU's thread went to another host CPU because of that
    fn exits(&self) -> u64;  // how often a CPU came back from the guest, also when the backend saw to that by itself
}
pub trait Cpu {
    fn seat(&self) -> &Seated;  // which can't leave its thread, so neither can the CPU
    fn run(&mut self, all: &Sealed) -> Stop;  // doorbells and idle are handled inside
    fn registers(&mut self) -> Result<RegisterFile, CpuError>;
}
pub enum Stop { Kicked, Halted(HaltCode), Broken(BackendFault) }
pub trait Bell: Send + Sync { fn ring(&self, cpu: CpuId); }  // on that CPU's thread; never does I/O
pub struct HostFacts { pub counter_hz: NonZeroU64, pub max_ram: u64, pub platform: [u64; 4] }
```

`bind` turns a `Seat` into a `Seated`, and `Sealed` proves that every CPU exists. On a Mac, CPU threads stay on the default scheduling policy (ruling on #4419): on a busy M4 with ten other threads keeping all ten cores busy (#4400 run `697140df47`), always-on time-constraint threads made another program's 1 ms sleep end 3.66–3.70 ms late at the median (20.8–22.1 ms p99), while default threads ended 0.5 ms late. `platform` carries the interrupt controller's addresses to the CPU leaf.

**What `create` can say:** `Absent`, `Denied`, `Lacks` and `Host`, and *(slice 1)* `OnePerProcess`, `SignalInUse(i32)` and `TooMuch { most }`. `Busy` means only that the host has no more machines to give.

**One machine for each process on a Mac.** That is Apple's rule. `create` says `OnePerProcess`, and `carrick` says `OneMachinePerProcess`. Once `shutdown` has returned, the next machine starts. The ladder starts every machine in a child process, on both hosts, so nothing in it depends on this.

**KVM's kick needs a signal, and nobody else in the process may use it.** Each CPU's thread blocks it and `KVM_RUN` lets it through, so no handler ever runs for a kick. Sharing one goes wrong the other way round: a CPU's thread can take a signal that somebody sent to the whole process, and the embedder never sees it. So:

- The default is `SIGSTKFLT`, which signal(7) lists as unused. `Builder::kick_signal` changes it. On a Mac a kick needs no signal, so there it changes nothing.
- `create` refuses a signal that has a handler. It only looks. An embedder that installs a handler later isn't caught, nor is one that waits with `signalfd` or `sigwait`, and the documentation says so.
- A signal that is ignored is fine, by its setting or by default (`SIGCHLD`, `SIGCONT`, `SIGURG`, `SIGWINCH`). Of 480,000 kicks with such signals, none was lost (#4537). But that has to be settled before `create`. Whoever begins to ignore the signal while the machine runs throws away one that is pending, so a kick can be lost, and the documentation says so.

**A host may refuse to enter the guest for a while.** On 2 of 9 hosted machines at AWS, KVM did so with reason 7, "VM entry with invalid control field(s)", always on one host CPU and for whichever guest ran there. We don't know whose fault it is (#4436). No instruction of the guest has run then, so nothing is lost by entering again:

- Only for this reason. Any other breaks the CPU at once.
- After a few refusals the thread leaves that host CPU. `sched_yield` isn't enough: the thread waits for its turn on the same one. So the adapter takes the CPU out of the thread's mask with `sched_setaffinity`, and puts the old mask back at once. The mask is the embedder's, so ours is only ever smaller. Linux can't compare a mask and set it in one step, so a new one that comes in these microseconds may be lost: an embedder sets it before the CPU runs. If it has only this one CPU, the thread stays and yields. A kick between two tries counts.
- A CPU that can't enter for one second is broken, and says how often it was refused, on which host CPUs, and how often its thread went to another one. This is the only place where a clock decides that a machine is dead.
- `entry_refusals` counts them for each machine, and `entry_moves` how often a thread left. `run` doesn't return for one, and `exits` leaves it out, so the exact counts of exits stay exact. Every test prints the number if it isn't 0.

**The guest sees 512 GiB.** Both CPU leaves map that much. So RAM and images together end below `carrick_wire::REACH`, and `create` refuses more, whatever the hardware could do.

**A soft CPU has to hear of every change to its memory,** because it may have translated what was there. So the soft engine names a listener with `GuestRam::listen`, once, from its `create`. `GuestRam::write` copies the host's bytes and then calls it, on the thread that wrote. For bytes that come in another way, as with `read`, `GuestRam::wrote` calls it. On hardware nobody listens. *(1.7b)*

- **Once the listener is back,** a guest that does what its architecture asks for new code runs the new bytes. On x86-64 nobody announces new code. So there no CPU finds an old translation any more, and each that was running one has left it. arm64 asks for `IC IVAU`, `DSB` and `ISB`, and until then a CPU may go on with old instructions, as a real one may. Our kernel does that for each page before a program may run it. So the listener needs to know which pages hold code, and for x86-64 also what each CPU is doing.
- **It doesn't hold the memory,** because the memory holds the listener. So a function is enough. This was to be a trait, with a weak reference to the whole engine.
- **A CPU that rings the doorbell counts as out** until `Bell::ring` is back. That runs on the CPU's own thread. If somebody wrote there, and the listener waited for this CPU, it would wait for ever.
- **Nobody calls `write` or `wrote` while holding a lock** that a CPU's thread may want, because the listener waits for the CPUs.
- **The slot table and the rings do without it.** No code is ever there.

A soft CPU also looks into the images by itself, with `Images::bytes`.

**A write to an image stops the machine.** The kernel never maps one writable, so it's a kernel bug. KVM reports it as a write to a device and would carry on past the instruction, so the adapter must return `Stop::Broken` or the write vanishes silently.

### 4.3 The guest CPU (`carrick-arch`)

```rust
pub unsafe trait Arch: Sized + 'static {  // the kernel's memory depends on its answers
    type Regs: UserRegs;  type Extra: Default + Send;  type Pte: PteFormat;
    type Root: Send + Sync;  // the root table, and whatever tag the leaf wants
    type Flush: Flush;  // must be waited for
    fn enter_user(regs: &mut Self::Regs) -> Trap;  // an ordinary call that returns
    fn save_extra(out: &mut Self::Extra);  fn load_extra(from: &Self::Extra);
    unsafe fn switch(from: *mut SavedSp, to: SavedSp);  // another CPU reads `from` before this returns
    fn prepare_stack(s: &mut KernelStack, entry: extern "C" fn(usize) -> !, arg: usize) -> SavedSp;
    const STACKS: usize;  // how many kernel stacks there is room to map
    unsafe fn map_stack(place: usize, pages: [Frame; KernelStack::PAGES], table: Frame) -> (KernelStack, Option<Frame>);
    unsafe fn unmap_stack(place: usize) -> [Frame; KernelStack::PAGES];  fn flush_stacks(places: &[usize]) -> Self::Flush;
    fn stack_at(place: usize) -> NonNull<u8>;  fn own_stack_use(cpu: CpuId) -> StackUse;  // slice 1, for STACK
    unsafe fn new_root(table: Frame) -> Self::Root;  // `table` is zeroed; fills in the kernel's part
    unsafe fn activate(root: &Self::Root);  fn activate_kernel();  // only `Space::activate` and `deactivate` call these
    fn flush(root: &Self::Root, range: VaRange) -> Self::Flush;  fn may_write_now(root: &Self::Root, page: UserVa) -> Told;
    fn publish_code(frame: Frame);  fn window(frame: Frame) -> NonNull<u8>;  // where the kernel sees it
    unsafe fn clear(first: Frame, pages: Pages);  // so many neighbours become zeros (#4821)
    fn publish_entries();  // slice 1: after writing page-table entries that were absent
    unsafe fn read_user(to: *mut u8, from: UserVa, len: usize) -> usize;  // slice 1: which side is the program's is a type
    unsafe fn write_user(to: UserVa, from: *const u8, len: usize) -> usize;  // both: bytes not copied; never sleeps
    unsafe fn write_user_bytes(to: UserVa, from: &[u8]) -> usize;  // from bytes that nobody changes, such as an image's
    fn user_u32(at: UserVa, op: UserOp) -> Result<u32, Refused>;  // load, or compare and swap
    fn cpu() -> &'static CpuHead;  // id, the `pending` word (ALARM | WAKE | HOST | EARLIER), and what the kernel and `mem` keep there
    fn now() -> Ticks;  fn alarm(at: Option<Ticks>);  fn idle();  // returns once `pending` is non-zero
    fn wake(cpu: CpuId);  fn doorbell();  fn halt(code: HaltCode) -> !;
    fn wanted_soon(_: Soon) -> Hears;  // slice 4: some pages of these 256 KiB of an image will be used soon
}
pub enum Trap { Syscall { imm: u16 }, PageFault { va: UserVa, access: Access }, Fault(UserFault), Pending }
```

`VaRange` counts in `Pages`, a type of its own *(slice 1)*. The user half ends one page below 2⁴⁷ on both CPUs, because some AMD CPUs go wrong when code runs right up to that boundary (#4422).

Interrupts stay on in the kernel, and a handler only sets a bit in `pending`. **What #4400 taught us belongs to the leaves:**

- **Flushes.** arm64 broadcasts. x86 sends one interrupt to the whole set. Both take 1.7 µs for 7 busy CPUs. Interrupts stay on in the kernel because a flush waits out any stretch without them: 35 µs on x86 with 50 µs stretches.
- **x86 waits only for CPUs that can answer.** An idle one drops its user mappings first, so a program's flush leaves it out. Only a flush of kernel stacks asks it too, and it answers and sleeps again. One that the host has parked is flushed by KVM before it runs again, if asked through KVM's steal-time record: one register write at boot and one word for each CPU. #4400 proved it on bare metal: 0 late in 13,000 unmaps when asked, and plenty when not. With 16 CPUs on 4 real ones, a flush that waits for all takes 9 to 17 ms at the median, and one that skips parked CPUs takes 0.78 µs. Where the CPU doesn't offer the record, as on the soft CPU, the leaf waits.
- **Interrupts must be on before the page-fault path takes any lock.** The prototype deadlocked without that, so it's a day-one test.
- **Address-space ids.** The M4 has 16-bit ids. An M1 may have only 8, and macOS 15 runs on it. So the arm64 leaf reads the width at boot and rolls over. With ids capped at 255, 800,000 switches on 8 CPUs left nothing stale.
- **Instruction caches.** The M4's is physically indexed, so `publish_code` clears by the address it wrote: nothing stale in 16,000 runs. If the CPU reports any other kind, as M1 boot logs do, it clears the whole cache.
- **Clearing and copying** *(#4821)*. The kernel leaves arm64's vector registers to programs. Without them the compiler's own `memset` and `memcpy` go 8 bytes for each turn of a loop, and an M4 needed 491 ns to clear 16 KiB. That was most of the first touch of memory that the machine had used before, and twice what Docker needs for all of it. So the arm64 leaf brings its own, 64 bytes a turn (222 ns). Whole frames it clears with `DC ZVA` (137 ns), by the block size that `DCZID_EL0` gives on this CPU. Copies from and to a program go eight words a turn, because no instruction with the program's own rights moves two. Each word still has its own way out, so a refused one says exactly how many bytes are left. x86-64 has `rep stos` and `rep movs` for all of this.
- **What a program sees of its CPU** *(slice 3, #4711)*. Programs and their libraries choose their code by it. So it's the same on every host, and nothing shows whose state the kernel doesn't keep. A host that lacks something of it starts no machine, and the error names it. **On x86-64** `CPUID` answers, from the one table in `carrick-cpu-model`. **On arm64** the ID registers belong to the kernel: a program that reads one traps, and Linux answers. `carrick_wire::arm64::SHOWN` lists the features, `carrick-linux-abi` makes both `AT_HWCAP` and the registers from it, and each backend holds its host against the same list. So no two of them can differ, and an answer never has the host's own value in it. On hardware this needs FEAT_IDST, which every CPU has from Armv8.4 on: without it, the exception doesn't say which register it was.
  - *Shown:* floating point, vectors, CRC32, LSE, AES with PMULL, SHA-1 and SHA-256. The first two belong to the ABI. The soft CPU had CRC32 already, and with LSE a lock is one instruction instead of a loop. The others are for TLS and for checksums, on x86-64 a program sees AES too, and every Mac has them.
  - *Hidden, because the kernel keeps nothing for them:* SVE and SME have registers of their own, pointer authentication has keys, MTE has tags for each piece of memory, and BTI needs a mark in the page tables.
  - *Hidden, because the kernel doesn't do its part:* the event stream, which wakes a program out of `WFE` at a steady rate.
  - *Hidden, because nobody has needed them:* everything else that is only more instructions, such as half-precision numbers, dot products, SHA-3 and `LDAPR`. The soft CPU has none of them. Each can go on the list once a measurement asks for it.
- **Kernel stacks.** `map_stack` maps one with nothing below it, so an overflow faults. `table` is a zeroed frame that comes back if it wasn't needed. `unmap_stack` takes the stack away again, and `flush_stacks` drops it from every CPU, also from one that is idle. Those are the only kernel addresses that anybody ever flushes. Only after that the frames and the place are free. `carrick-mem`'s `Stacks` owns the stacks and reuses them. It keeps a few that nobody has, and gives back 8 at once, because every flush interrupts all CPUs. A `KernelStack` is private inside, because `prepare_stack` writes to whatever it's given.

**What the other side sees.** A call that reaches another CPU or the host makes one promise: *whatever the caller did before is visible to whoever it reaches.* The contract has to say so, and from which moment. `nudge` didn't, and the loom model gave it for free, so nobody noticed (#4444). *(slice 1: these lines go into the traits' own documentation)*

| Call | The promise |
|---|---|
| `Arch::wake` | Visible to that CPU once the interrupt has come, and once it has taken WAKE out of `pending`, also if a bit was set already and no second interrupt was sent. It takes all bits with one `swap`, and only then looks at what they are for. arm64 keeps it with `dsb sy; isb` before the send, and x86-64 with `mfence; lfence`, in the one function that sends |
| `Platform::nudge` | The same, for the CPU that the thread is on. If the thread has just come to another CPU, it sees the alert there before it goes back to its program |
| `Platform::queue` | Visible to the thread when its `switch_away` returns |
| `RawLock::hold` | Whoever takes the lock sees what everybody before them did inside it |
| `Arch::enter_user` | With a bit in `pending` it returns `Pending`, and the program runs no instruction |
| `Arch::publish_entries` | Every CPU's next look at a page table finds the entries that this CPU wrote before. A flush does this too. **An Arm CPU without FEAT_ETS2 may have looked already:** it can still refuse the page, until it next enters or leaves the kernel. Nothing in slice 1 notices: the writer has its own `isb`, and a program with one thread reaches another CPU only through the kernel. Slice 2 has the answer |
| `Arch::flush` | It covers the entries that had changed before the call, and every table on the way to one of its pages. A CPU may look at one again at once, so one that changes between `flush` and `wait` may stay the old one there |
| `Arch::may_write_now` | A CPU that refuses a write to this page after it has returned finds the new entry the next time, or the one after that if it had just looked ahead. Whoever reads finds the right page all the while |
| `Flush::wait` | When it returns, no CPU reaches an old page, and everything that was written through an old entry is visible to the caller. Fork copies pages right after it |
| `Arch::publish_code` | When it returns, every CPU that runs this frame runs the bytes that were there at the call, if the frame becomes executable only afterwards |
| `Arch::store_halves` | One instruction stores both halves. All CPUs see one step if the first half lies at a multiple of 8. Elsewhere a reader has to be ready for one new half beside an old one |
| `Arch::map_stack` | When it returns, every CPU can use the stack |
| `Arch::doorbell`, and `Bell::ring` | `ring` sees everything that this CPU did before |
| `Arch::halt`, and `Stop::Halted` | The same, for this CPU only. Another CPU may still be writing. So a reader of crash records loads `text_len` first, with acquire, and takes a record only if it isn't 0. The counts are exact once every CPU's thread has ended |
| `Backend::interrupt` | As for `wake`. One that merges with an earlier one counts for both. Otherwise the guest could find its ring empty and go to sleep |
| `Backend::kick` | Visible to whoever gets `Stop::Kicked`, for every kick that merged into it |
| `Ring::push` and `pop` | Whoever takes a number sees its slot, and the bytes that the slot speaks of, as the sender left them. In both directions |
| `GuestRam::write` and `wrote` | Called before the answer goes out. They return when the soft engine's listener does. By then no soft x86-64 CPU still runs what was there before. A soft arm64 one may, until the guest announces new code, as our kernel does before a program may run a page |

### 4.4 Waiting (`carrick-sync`)

```rust
pub trait State: Send + 'static {
    type Want: Copy + Debug + Send;  type Got: Send;  const NAME: &'static str;  const FIFO: bool = false;
    fn ready(&self, want: &Self::Want) -> bool;  // may look only at `self` and `want`
    fn take(&mut self, want: &Self::Want) -> Self::Got;
    fn is_over(&self) -> bool { false }  // nobody who still waits can be `ready` any more, so nobody looks at the rest
}
impl<T: State, L: Spin> Gate<T, L> {  // `Spin`: a spinlock's own level, after `Drain`
    pub fn with<H: Level, R>(&self, at: &mut At<H>, f: impl FnOnce(&mut T, &mut At<L>) -> R) -> R;  // then grants
    pub fn try_now<H: Level>(&self, at: &mut At<H>, want: &T::Want) -> Option<T::Got>;  // for non-blocking calls only
    pub fn wait<H: MayWaitForever>(&self, at: &mut At<H>, me: &Current, want: T::Want, until: Until) -> Result<T::Got, Ended>;
    pub fn wait_prompt<H: MaySleep>(&self, at: &mut At<H>, me: &Current, want: T::Want) -> T::Got where T: Prompt;
    pub fn enrol<O: Observer<T>, H: Level>(&self, at: &mut At<H>, owner: &O::Ref, node: fn(&O) -> &Node<T>, want: T::Want);
    pub fn withdraw<H: Level>(&self, at: &mut At<H>, node: &Node<T>) -> Option<T::Got>;
    pub fn check<H: Level>(&self, at: &mut At<H>, node: &Node<T>, out: &mut dyn fmt::Write) -> Waits;  // for the idle check
}  // also wait_unless (futex), pulse, hold_two (one hold of two gates, and a walk along their queues that looks at a few: FUTEX_WAKE and FUTEX_CMP_REQUEUE), wait_any, and wait_or_any (this gate and a set, SLICE5.md 5.W)
pub trait Observer<T: State>: Send + Sync { type Ref: Keep<Self>; fn granted(this: &Self::Ref, at: &mut At<Drain>, got: T::Got); }  // `Ref` is ours, which sync can't name
pub enum Ended { Killed(Killed), Attention(Attention), TimedOut }
pub enum Waits { No, Rightly, Overlooked }  // from Gate::check, and from Word::check, which is unsafe: every CPU must be idle
impl Timers { pub fn tick<H: Level>(&self, at: &mut At<H>, now: Ticks) -> Option<Ticks>; }  // the next deadline, for the alarm
```

What could wake a thread, or put it to sleep, behind a gate's back is an `unsafe fn` of `Platform`. Only `carrick-sync` and whoever implements `Platform` call those.

**One mechanism, two kinds of waiter.** A sending stream, an exit report, an `epoll` item and an interval timer wait too, but have no thread. They use the same queue, `ready`, `take` and grant:

| | A thread | An object |
|---|---|---|
| Joins by | `wait` | `enrol`. While enrolled, the node keeps its owner alive |
| When granted | goes on a run queue | goes on this CPU's drain list, linked through its own node |
| Then runs | on its own stack | in `granted`, holding no lock. It may take any spinlock, in order. It can't sleep, wait or allocate |
| Ends early by | timeout, alert or kill | `withdraw`, under the gate's lock. It gets the result if `granted` hasn't |
| The idle check asks | not ready, no alert waiting | not ready, and no drain list holds one |

**Operations that go on after their call** (`operations.rs` in `carrick-kernel`) are such objects too, and a hidden thread of their program goes on with them. What they are at has a trait, `OpEnd`. It says what is there, makes one try, hears that an operation is over, and closes. Pipes have it (`PipeEnd`), and so have a connection, a listener and a connect (`NetEnd` in `carrick-net`, `NETWORK.md`, N7). An operation has memory and a count. What else it brings along or gets, such as the connection of an accept, is in `OpEnd::Asks`, and goes to whoever hears of its end. A personality has one type for all that its programs have operations at, because an entry has its node for that inside.

**What a grant says may be over.** `granted` holds no lock. If the gate's `take` only looked, whoever goes by the answer takes its own lock first, and looks again. If `take` handed something over, such as a slot of a channel, that belongs to the object and needs no second look.

**`withdraw` can meet a node that is already on another CPU's drain list,** which it can't touch. It takes the result and leaves the entry linked. The entry keeps its own count on the owner until it runs and finds nothing. A new grant before then must not link it twice.

**An object's gate may go away once the grant is made.** The node has a small lock of its own, last in the order, which decides whether `granted` or `withdraw` gets the result. Nothing follows a node back to its gate. The owner names the gate each time, as it does to withdraw, and a gate that was moved with a node in it is noticed there.

**The idle check asks each waiter, not each gate.** A thread's word records what it waits on. Whoever keeps an object shows its node to `AllIdle::look`, which calls `Gate::check` and counts it: the kernel its own, a process those that are its alone, and a personality all others, which two processes may share. Each CPU counts the objects enrolled on it, less those granted or withdrawn there. If the sum isn't the number of nodes that were checked, that is a finding too. So one that nobody shows is missed silently only if another one is shown twice.

**Drain points:** before user mode, before every switch away, when idle, in `breathe()` and in long changes of memory (`Sys::pauses`), and in the long loops at the end of a process (`LastOut::pauses`). Each handles host replies, granted objects, dead objects and the doorbell, until all are empty. Destructors run here too, so they never sleep. A long one does 512 pages and queues itself again.

**What #4403 settled.** Its 25 scenarios for threads and 0.8's for objects hold, and all planted mistakes are caught. **The published loom skipped orders (#4444),** so 1.0g corrected a copy and ran them all again. They hold in every order that the copy tries. A scenario with too many has a limit on forced switches beside it, from 2 to 5, and every mistake is caught within the limit. What the copy leaves out is in `third_party/loom/WHAT_WE_CHANGED.md`. The rules that came out of it:

- *Each CPU's clock is a gate too.* A timer claims its thread under the clock's lock (`TimerL`, 85). Taking it off the queue first and claiming later makes a later wait time out.
- *A futex requeue checks, wakes and moves in one hold of both gates,* and locks once when both words share a gate.
- *`wait_any` looks at its gates before it looks at alerts,* because Linux's `ppoll` reports a ready descriptor even with a signal waiting.
- *Results are handed over inside the lock, but woken threads are queued after it opens.* Waking 100 threads took 4.5 to 5 times as long as `std` the other way, and 1.3 times this way. With one kernel lock, "after it opens" means the outermost one, so an inner `with` passes its threads outwards.
- *A thread tries briefly for a busy sleeping lock before it joins the queue.* Without that, contended locks were 3 to 93 times slower than `std`. It tries only while nothing else is ready on its CPU, and takes the lock only if nobody is queued, so first come, first served still holds.
- *Parking must release, and claiming and posting must acquire.* A thread's saved registers reach the next CPU through its word, not through the run queue's lock.

**One kernel lock, and one for each object.** Each object has a spinlock of its own (`ObjectL`), and so has each node that waits (`NodeL`). All other spinlocks are one lock underneath. Only `carrick-sync` and the kernel's scheduler know. The kernel's lock comes first, then an object's, then a node's. So whoever has a later one never waits for an earlier one, and nobody can wait in a circle. Two objects at once, as in a futex's requeue, go by address. More of the one lock may be split, so nothing new may rest on there being only one. [SLICE4.md](SLICE4.md), 3.5, has the two places that do. **Whoever has waited longest goes first. If they don't take an open lock within 50 looks, it's anybody's, once,** because the host may have stopped them. `core.md` 5.2 says what follows from that, and what doesn't. Each of the one lock's three words has a cache line for itself (`Apart`), or those who wait would disturb each other and whoever opens it. An object's lock has its words together, because there are many *(#5401)*. No page loses its last count while an object is locked: a checked build stops then. The CPU says only after that count that a page is on its way, so nothing may make that moment long.

`At<H>` means "the latest lock I hold is H", and it can be lent as a later level, never an earlier one. Nor can it be lent from "no spinlock" to a spinlock's level: that level may say that the kernel's lock is held already. And a token of an object's lock can't be lent as one of the kernel's, or lead to it, for the same reason (`is_apart`).

**Waiting until *all* of several objects are ready** isn't there yet, and Windows programs can ask for it: `WaitForMultipleObjects` takes all of them in one step, or none. With one lock, one hold would have done. Now it takes the locks of all these objects by address, as a requeue does with two, and only then looks and takes. It has no other lock of an object meanwhile. The number of objects has a limit there (64), so the hold has one too.

### 4.5 Memory and user copies (`carrick-mem`)

This block is written as the code has it, but for lifetimes: `At<H>` is `At<'_, H>`, and `Current<S>` is `Current<'_, S>`.

```rust
pub trait Sys: Platform { type A: Arch; fn memory() -> &'static Memory<Self>; fn count(what: Count); fn may_allocate() -> bool; }  // the last two: slice 1. `may_allocate` is true. In a hosted test it can say no, and then it's as if no frame were free
pub struct Memory<S: Sys> { pub frames: Frames<S>, pub stacks: Stacks<S>, /* private: the heap, and the pools of `Space` and `MemObject` */ }
impl<S: Sys> Memory<S> {  // slice 1: `new` had the boot record; the last two are new
    pub unsafe fn new(free: Range<Gpa>) -> Memory<S>;  // unused frames, still zero. Takes the first ones for its own table
    pub fn keep<T: Send + Sync + 'static, H: MayAllocate>(&'static self, at: &mut At<H>, v: T) -> Result<&'static T, NoMemory>;  // for ever
    pub fn keep_zeroed<T: carrick_wire::Atomics + 'static, H: MayAllocate>(&'static self, at: &mut At<H>, n: usize) -> Result<&'static [T], NoMemory>;
    pub unsafe fn check(&self, at: &mut At<Drain>) -> Result<(), &'static str>;  // for the idle check: all other CPUs are idle
}
impl<S: Sys> Frames<S> { pub fn take<H: MayAllocate>(&self, at: &mut At<H>) -> Result<Counted<S>, NoMemory>; }  // zeroed
impl<S: Sys> Stacks<S> {
    pub fn take<H: MayAllocate>(&self, at: &mut At<H>) -> Result<KernelStack, NoMemory>;
    pub fn give(&self, at: &mut At<Drain>, stack: KernelStack);
}
pub trait Pooled: Send + Sync + 'static { fn last(&mut self, at: &mut At<Drain>); }  // its last `Ref` has gone
impl<T: Pooled> Ref<T> { pub fn new<H: MayWaitForever>(at: &mut At<H>, pool: &'static Pool<T>, v: T) -> Result<Ref<T>, NoMemory>; }
impl<T: Pooled> Pool<T> {
    pub const fn new<S: Sys>() -> Pool<T>;  pub fn live(&self) -> usize;
    /// With a list of the live ones, for whoever has to look at each: two pointers more for an object, and a short lock.
    pub fn listed<S: Sys, H: MayAllocate>(at: &mut At<H>) -> Result<Pool<T>, NoMemory>;
    pub fn after(&self, at: &mut At<Drain>, last: Option<&Ref<T>>) -> Option<Ref<T>>;  // others may come and go meanwhile
}

pub struct Space<S: Sys> { change: Mutex<Notes, ChangeL, S>, root: <S::A as Arch>::Root, layout: RwMutex<Layout<S>, LayoutL, S> }  // the page tables are in `Layout`
pub struct MemObject<S: Sys> { back: Back<S> }
enum Back<S: Sys> { Image { image: ImageBytes, file: FileBytes }, Zeros { len: Pages, touched: Locked<Touched<S>, PagesL, S> } }  // slice 9 adds a live file
/// `Everybodys` is an object's own page: all who have it may write there. An image's is never written, counted or freed.
pub enum PageRef<S: Sys> { Ram(Counted<S>), Everybodys(Counted<S>), Image(Frame) }
pub enum Mapped<S: Sys> { Reserved, Private(Option<Source<S>>), Shared(Source<S>) }
pub struct Source<S: Sys> { pub object: Ref<MemObject<S>>, pub first: PageNr, pub most: Rights }  // `most`: nobody ever gets more there
impl<S: Sys> Space<S> {
    pub fn new(at: &mut At<Top>) -> Result<Ref<Space<S>>, NoMemory>;
    pub unsafe fn activate(&self);  pub fn deactivate();  // on this CPU, which notes what is active
    /// The personality looks and changes, and nobody else changes anything meanwhile. Only a kill ends the wait for it.
    pub fn change<H: MayWaitForever, R, E: From<Killed>>(&self, at: &mut At<H>, me: &Current<S>, f: impl FnOnce(&mut Mappings<S>, &mut At<ChangeL>) -> Result<R, E>) -> Result<R, E>;
    pub fn duplicate(&self, at: &mut At<Top>, me: &Current<S>, goes: impl FnMut(&Part) -> Goes) -> Result<Ref<Space<S>>, NoFork>;  // child tables empty. It has the mappings that `goes` says: `Too`, `StaysHere`, or `NoMemory` for no copy at all. If it fails, no program sees a difference
    pub fn resolve<H: MayWaitForever>(&self, at: &mut At<H>, me: &Current<S>, va: UserVa, k: Access) -> Result<(), AccessError>;
}
/// What `change` lends. Which rules a call has is the personality's business: whether a place may be replaced, how much it may promise.
pub struct Mappings<'a, S: Sys> { space: &'a Space<S>, pub notes: &'a mut Notes }  // Notes = Option<[UserVa; 2]>. Linux keeps the heap's ends there
impl<S: Sys> Mappings<'_, S> {
    pub fn first_in(&self, at: &mut At<ChangeL>, me: &Current<S>, range: VaRange) -> Option<Part>;
    pub fn find(&self, at: &mut At<ChangeL>, me: &Current<S>, like: impl FnMut(&Part) -> bool) -> Option<Part>;
    pub fn gap(&self, at: &mut At<ChangeL>, me: &Current<S>, pages: Pages) -> Option<VaRange>;  // the highest
    pub fn map(&mut self, at: &mut At<ChangeL>, me: &Current<S>, range: VaRange, new: NewMapping<S>) -> Result<(), MapError>;
    pub fn unmap(&mut self, at: &mut At<ChangeL>, me: &Current<S>, range: VaRange) -> Result<(), MapError>;
    pub fn protect(&mut self, at: &mut At<ChangeL>, me: &Current<S>, range: VaRange, says: impl FnMut(&Part) -> Option<Allowed>) -> Result<(), MapError>;
}
/// The only way kernel code touches user memory.
pub struct Transfer<'s, S: Sys> { space: &'s Space<S>, left: UserRange, done: usize }
impl<S: Sys> Transfer<'_, S> {
    pub fn put<H: MayWaitForever>(&mut self, at: &mut At<H>, me: &Current<S>, from: &Racy<'_>) -> Result<(), AccessError>;
    pub fn get<H: MayWaitForever>(&mut self, at: &mut At<H>, me: &Current<S>, to: &Racy<'_>) -> Result<(), AccessError>;
}
pub enum AccessError { Killed(Killed), NoMemory, Fault { done: usize } }  // slice 2: `NoMemory`. A page of the program itself has none

// private to the crate, slice 1
struct Heap<S: Sys> { sizes: [Locked<OneSize, HeapL, S>; 7] }  // 64 to 4,096 bytes. Every pool takes from here
struct Run<S: Sys> { first: Frame, n: u8, .. }  // 2ⁿ neighbours with one owner, n up to 9
impl<S: Sys> Frames<S> { fn take_run<H: MayAllocate>(&self, at: &mut At<H>, n: u8) -> Result<Run<S>, NoMemory>; }
struct PageSlot<S: Sys> { word: u64, .. }  // an `Option<PageRef>` in 8 bytes: 0, or twice the frame's number, plus 1 for an image's
pub struct Shootdown<'s, S: Sys> { space: &'s Space<S>, range: Option<VaRange>, pages: [PageSlot<S>; 64], used: usize }
impl<S: Sys> Shootdown<'_, S> { pub fn release<H: MaySleep>(&mut self, at: &mut At<H>); }  // doesn't build while a spinlock is held. Empty after it
```

- **All memory comes from `Sys::memory()`,** and every type that allocates names its `Sys`. There's no global allocator, so one place can count everything, and refuse any of it. A pool lives as long as the machine, because its objects go back to it. What must never be freed, such as a personality, comes from `Memory::keep`.
- **A pool is a counter and a way to the heap.** Taking and giving back both have a token, so the heap's lists sit under ordinary locks, and nothing here is lock-free. A `Ref` reaches its pool without knowing `S`, through function pointers that the pool was made with.
- **A dead thing carries its own errand.** `Drop` has no token, so it only puts the thing on this CPU's drain list, and the memory goes back at the next drain point. An object has room for that in front of it. A frame or a run uses its own first bytes: nobody else can reach them, because its last count has gone.
- **Each CPU keeps a few free pages and pieces for itself** *(#5401)*. A dead piece of the heap goes into the CPU's own pocket, and the next one of that size comes from there. So does a single page. Neither takes the kernel's lock. If a pocket has no page, one hold brings as many as it has room for, side by side or not, and fewer only if memory is short. Pages that somebody has had come first, because the host has yet to find memory for new ones. If it's full, one hold gives half of its pages back. A pocket has at most 32 pages, and 16 pieces of each size, and all pockets together have at most a quarter of the memory. A machine without half a mebibyte for each CPU has none. Whoever finds no memory asks every CPU that has a pocket, also one that sleeps, and nobody is refused before all of them have given it back. While less than a sixteenth of the memory is free no new pocket begins, so then each page and each piece takes the lock again. Whoever wants a long run may find none although much is free. Each such wish asks every CPU that has let go of something since the last one. **A CPU with a pocket doesn't say that something is on its way there.** Whoever finds no memory waits for that CPU's answer, and it answers only when its list is empty too. So the end of its list needs no lock, but for two things that nobody else could tell: a list of pages that has only one owner now, and the end of a program that was refused a page.
- **Who counts a frame:** a table at the start of free memory, 4 bytes for each frame, which is 0.1% of RAM. It also says which frames are free. A frame's own bytes can't say that, because a program may have written them.
- **A `Shootdown` needs no memory.** It holds up to 64 pages itself, and whoever removes more goes round again. One flush for 64 pages costs little beside freeing them. It borrows its space, so the space can't go first.
- **It is released where a thread may sleep,** although nothing sleeps there. Waiting for a flush gives up no CPU: it takes microseconds, and interrupts stay on, so two CPUs that wait for each other both answer. Under a spinlock it doesn't build, because everybody else would wait too. At a drain point it doesn't build either, and nobody needs it there.
- **An object ends in `Pooled::last`,** at a drain point, with a token. Rust's `Drop` gets none, so it couldn't tell a pipe's readers that the last writer has gone.
- **A long array needs frames that lie side by side,** because the kernel sees RAM at one fixed distance. The allocator hands out runs of 1, 2, 4 and so on up to 512 frames. If none is free, that's `NoMemory`, like any other.
- **A copy tries the CPU's own copy instruction once,** if its space is the active one. If the page is refused, `resolve` makes it present and copies in that same hold, so a fork can't get in between. The bytes in that hold go through the kernel's own window, so it doesn't matter what this CPU still knows of the page, nor whose space it is. What can't be repaired is the program's mistake. A space that isn't active gets each page this way, and the CPU's own copy never.
- **Every change to an entry that was there needs a flush,** also one that only adds a right, but for the one in the next point. A CPU may still have the old entry and refuse what is allowed now. Intel's manual and Arm's guide both say so (`SLICES.md` T3b). The flush comes before the layout lock is let go. Otherwise a thread on such a CPU takes the same fault again and again, and each time the entry says that all is well. Only a change of rights in several pieces lets go of the lock before its flush, and then such a thread waits until the change is over.
- **A page that gets back its right to write is told to nobody** (#5214). After a fork, the last one that has a page keeps it, and only writes there again. A CPU with the old entry has the same page, and may do less. It refuses the next write, forgets the entry with that, and finds the new one: one more fault at most, or two if it looks ahead at the wrong moment. The second one finds an entry that is right already, and `Count::StaleRefusal` counts it. So an exact test takes just those off, and no more of them than rights came back (#5362). Intel allows this (SDM Vol. 3A, 5.10.4.3 and 5.10.4.1), and AMD (APM Vol. 2, 5.5.3). On arm64 a refusal doesn't make a CPU forget, and two entries that differ may be a TLB conflict (DDI 0487 N.a, D8.17.2, R_FVQCK). So `Arch::may_write_now` still tells every CPU there, without taking the entry out first (R_WHZWS). `mprotect` flushes on both, because one flush does for all of its pages.
- **Who may write to a page is decided where its entry is written,** and nowhere else: never while anybody else has the page, whatever rights the mapping has. Others have it if they have the list that names it, or if another list names it too. **The list is asked first.** Asked the other way round, a page could look unshared because its other owner hasn't copied the list yet, and the list a moment later because that one has. A mapping's rights and a page's owners change at different times, so `map`, `protect`, `duplicate` and a repair all go through `Tables::fill` and `Tables::change`, which ask. For shared memory nobody asks: a write there is meant for all who have it. (In the old carrick a child's `mprotect` opened its parent's page, #3121.)
- **A write to a shared page copies it.** With the layout lock held alone: take the memory, make a list of one's own if the list is shared, copy the page, take the old entry out, flush, fill in the new page. If it's the last one that has the page, it keeps it, and there is nothing to copy. Whoever looks how many have a page acquires what they released, so the last one also sees all that they did there. A program that has ended counts no more once anybody has heard of that.
- **The last program that has a space takes out all that is mapped there, and ends it before it tells anybody that it has gone** (#6087). So does the last one that becomes another program. Nobody flushes for that. A CPU that a thread of it has left may still have the space, but no instruction uses an address there, and it forgets every entry before it runs another program. It may still walk the page tables and write into them that it was there. So the tables stay until the last CPU has left, at its next look for a thread. `Count::SpaceStays` counts such spaces (#5457).
- **Page tables are a cache** of the page maps. An entry never goes from one page straight to another, nor from one table to another. A table goes when no mapping reaches into what it is for, and its frame is free once every CPU has flushed.
- **Every frame is zeroed before it's handed out,** because it may hold somebody else's data. Frames are handed out densely, so that the host can back them with 2 MiB pages.
- **A space has one set of private pages, by address.** `munmap` or `mprotect` in the middle makes two mappings and moves no page. The set is a list of 512 places for each 2 MiB in which somebody has touched a page. The pages that `munmap` takes out are freed at once, unless another space has them too, and so are the lists that no mapping reaches into any more.
- **A fork shares these lists, and copies none** (#4800). A page belongs to the lists that name it, and a list to the spaces that have it, so each has a count. Nobody changes a list that another space has too. Whoever wants to makes one of its own first. That counts every page once more before the old list goes, also the page that is about to be replaced, because a CPU may still read it. So letting go of a list never has to wait for a flush. Page tables are never shared: each space has its own, and a child begins without any.
- **Shared memory stands in the same lists, and each page of it says so.** 2 MiB can have both kinds side by side, so a fork can't tell by the mapping. It shares the whole list, takes the right to write from the private pages only, and doesn't go over 2 MiB in which somebody has written to nothing but shared memory. A write to a page of shared memory that is there needs no list of one's own, however many have that list. **A first look at a page does,** even if the page is an image's or everybody's and takes no memory itself: it puts something in the list.
- **Each space notes for which 2 MiB an entry may allow a write to a private page.** A fork goes over those and leaves out the rest. It takes the note back only when it has gone over all of them, so after a kill in the middle the next fork looks again.
- **The list of mappings finds a gap on one way down.** Each entry knows where everything below it begins and ends, and its widest gap. `Map` keeps that up to date for any `About`, and is an ordinary map without one.
- **Whoever changes the list takes its memory first.** What is taken out leaves its entry's memory for the part that stays, so `munmap` needs some only to cut a hole into one mapping. That's why it can fail there and nowhere else. Pages that another space has too need none either. If a whole list goes, it goes as it is, after the flush. Where something else is still mapped in the same 2 MiB, the space makes a list of its own, and if there is no memory for that, the pages stay in the shared list, where nobody sees them. Whoever maps something there next takes them out first. (`brk` can't say that there is no memory, so a heap must always be able to shrink.)
- **What a page costs after a fork:** nothing, until one of the two writes to it. Then it's the new frame, and for the first write in each 2 MiB another frame for a list of 512 slots, 8 bytes each. So a child of a 64 MiB process begins with a few frames, whatever its parent has touched. If it writes everywhere, it pays 128 KiB for lists, from ordinary frames, freed when it execs or exits. Running out fails the write, and leaves the other one as it was. (The old carrier kept a 128-byte row for every page written, in a heap that couldn't grow: a 64 MiB process couldn't fork twice, #4394.)

### 4.6 The process and its end (`carrick-kernel`)

```rust
pub enum Phase { Open, Narrowing(ThreadId), Ending(End), Closed(End) }  // in Gate<Members, MembersL>
pub enum Kill { Asked, OutOfMemory }  // only its own program can say that it has exited, or made a mistake
impl<A: Arch> Process<A> {
    pub fn end<H: Level>(&self, at: &mut At<H>, why: Kill);  // anyone who holds a Ref; code is 0
    pub fn closed(&self, at: &mut At<Top>, me: &Current, until: Until) -> Result<End, Ended>;
    pub fn container(&self) -> &Ref<Container<A>>;  // the one that it's in for life
}
pub struct Container<A: Arch> { census: Gate<Census<A>, ContainerL> }  // slice 2: all that one launch has started
impl<A: Arch> Container<A> {
    pub fn end(&self, at: &mut At<Top>, why: Kill);  // everybody in it, in portions, and so under no lock
    pub fn empty(&self, at: &mut At<Top>, me: &Current, until: Until) -> Result<End, Ended>;  // how the first one ended
}
impl<A: Arch> Cx<'_, A> {
    pub fn end_process(&mut self, end: End);  // only a process sets its own code
    pub fn thread(&self) -> &Ref<Thread<A>>;  // for a personality that wants to `post` to it later
    pub fn fork(&mut self, child: Roles<A>, goes: impl Fn(&Part) -> bool, change: impl FnOnce(&mut A::Regs)) -> Result<ForkReady<A>, NoFork>;  // nobody can see it yet. To give it up, drop it
    pub fn narrow(&mut self) -> Result<Sole, Killed>;  // exec, like the next two
    pub fn commit_space(&mut self, s: &Sole, new: Ref<Space<A>>) -> OldSpace<A>;
    pub fn reopen(&mut self, s: Sole);
}
impl<A: Arch> ForkReady<A> { pub fn commit<H: Spin, E: From<Killed>>(self, at: &mut At<H>, look: impl FnOnce(&mut At<H>) -> Result<(), E>) -> Result<Forked<A>, E>; }  // the child's process and thread, for its family
impl<A: Arch> Kernel<A> { pub fn launch(&'static self, at: &mut At<Top>, what: Launch) -> Result<Ref<Process<A>>, StartError>; }
```

- **A thread keeps one count on its space for its whole life,** in the field `cx.space`, which only `commit_space` changes. Counting at each call would make every thread of a process fight over one number. So objects that copy, such as `Stream::read` and `write`, take `at`, `me` and an `Until`, and never the whole `Cx`. A list of a folder needs that anyway, because it copies while the folder's position is locked.
- **The control thread has no program.** A `Thread` holds its process and role in `program: Option<Program>`, and only a thread that has one can make a `Cx`. So no code for programs can run on the control thread by mistake. *(slice 1)*
- **A command from the host is carried out, however busy the programs are.** A program that computes keeps its CPU for a whole slice, and the control thread shouldn't have to wait for that. So a command interrupts a CPU. On its way back to a program, that CPU looks whether another thread is ready. If so, `give_way` puts the program at the end of the run queue. The control thread goes to the front of it, and so does a thread that was killed, because both are done with the CPU soon and by themselves, and never wait for their turn twice. So does a thread that has waited for memory on its way back, for that one time: it may have a turn that others wait for (#4964). Nobody else does. Everything else is first come, first served. *(slice 1)*
  - **Whoever has got a CPU gets on in each turn,** however slow the CPU is and whatever arrives (#5745). A turn could be over before the program had begun. Now an arrival has to wait until the program has got somewhere: `SLICE4.md` 4.7.
  - **This isn't fairness.** Only an interrupt or a kill makes a program give way, so a new program may wait for as long as the others compute. Slice 2's `sched_yield` and slice 4's time slices leave the CPU by the same `give_way`.
  - **The CPU itself remembers that something has come,** in `ThisCpu::came`, until it has looked for a thread. An interrupt, an answer of the host and a time all count. Going by interrupts alone isn't enough. The host sends none if a call has just taken the answer. A time may be over before its alarm has rung. And if a thread's wait ends as it leaves its CPU, it goes on there first, and may be long in the kernel.
  - **A thread that goes to the front counts too, whoever has put it there.** A program may kill another one from a call, and then nothing comes to its CPU at all. So the CPU where that happens looks as well, or the killed one would keep its memory for as long as its killer computes. But if another CPU has been woken and hasn't got a thread yet, that one takes it, and the killer keeps its own.
  - It happens only where a thread would go back to user mode, so nobody who waits for a lock or an answer waits for a program. A kill for the program itself comes first.
  - If nobody waits, an interrupt costs the look and no switch. Nor does anybody give way for an interrupt that was only for the CPU itself, such as a flush.
- **Loading is an event of the process too.** `Members` keeps how the load went, and whoever started the program waits for that at the same gate as for its end. *(slice 1)*
- **The kernel's own place is at `free_base`.** Every CPU computes the same address there, and finds a word that is 0 until CPU 0 has built the kernel. That needs no writable static. Free memory starts behind it. *(slice 1)*
- **There is ground before there is a kernel.** An allocation finds memory and the lock through this CPU's own record. So those two, and the table of requests, are made first, without allocating: `Ground { memory, lock, requests, rings }`. `rings` is where the trace rings are, for the counts. Then CPU 0's record, then the personalities, then the `Kernel`. Each needs the one before it. *(slice 1)*
- **`ThisCpu::here(at)` lends this CPU's data** together with an `At<Drain>`. That token can't sleep, so the thread can't move to another CPU while it has the data.
- **How a thread goes:** `ThreadRole::ending`, which may touch user memory; drop its references; `retire`. If this thread is the first of a `vfork` child, it gives its parent's space back now, though others of the child may still be there. The last one out lets go of the space together with its CPU, then gives a loan back if it has one itself, which frees a vfork parent, then runs `ProcessRole::ending`, which closes files and makes the zombie last. `leave` ends it.
- **Nobody gives back the stack that they stand on.** Each thread holds one count on itself. When it leaves for good, it switches to the CPU's own stack. There the scheduler drops that count, and stack, thread and process go back. So `closed` can return a moment before the last stack is back. *(slice 1)*
- **An exiting thread always clears its thread-id word.** It may use a small reserve of frames that nothing else can, so it never gives up and never waits for memory that only its own exit would free.
- **Fork commits** unless the caller is being killed, its container is ending, or a signal was sent to its whole group meanwhile. `commit` looks for the kill. A container that ends is marked first, and `commit` kills the caller if it finds the mark, so that is the same look. The personality looks for the signal itself, because the core doesn't know what an alert means. `commit` takes that look as a closure and runs it first, in the same hold, so nobody can forget it or look too late. A group sender marks each member under `FamilyL`. Other signals wait for the fork, as on Linux since 4.20.
- **The child runs once the commit's caller has opened its last spinlock,** like a thread that was woken. So its family knows it before it does anything, and nobody can commit a child and forget to start it.
- **A container ends with its first process,** and a job waits until it is empty. Nobody can fork out of one that ends: the child is in it by then, or the parent has been killed. Its members are killed in portions, because every other CPU may be waiting for the lock.

### 4.7 Personalities (`carrick-kernel`)

```rust
pub trait ThreadRole<A: Arch>: Send + Sync {
    fn load(&self, cx: &mut Cx<A>, payload: &Bytes) -> Result<(), StartError>;  // only on a process's first thread, if it began empty
    fn syscall(&self, cx: &mut Cx<A>, imm: u16);
    fn trouble(&self, cx: &mut Cx<A>, t: Trouble);  // a fault the core couldn't resolve
    fn attention(&self, cx: &mut Cx<A>, bits: Alerts);
    fn ending(&self, cx: &mut Exiting<A>);  // has no `wait`
}
pub trait ProcessRole<A: Arch>: Send + Sync {
    fn ending(&self, cx: &mut LastOut<A>, end: End);  // no `wait`, and no user memory
    fn ask(&self, at: &mut At<Top>, what: Ask);  // Interrupt or Finish
    fn oom_weight(&self) -> u8;  fn audit(&self, idle: &mut AllIdle<A>) -> Result<(), Finding>;
    fn describe(&self, out: &mut StallReport);
}
pub trait Personality<A: Arch>: Send + Sync {
    // Its name is `Named::NAME`. `kernel!` puts it into the note, and `Kinds::add` keeps it beside the personality.
    fn admit(&'static self, at: &mut At<Top>, what: &Launch) -> Result<Roles<A>, StartError>;  // it lives as long as the machine
    fn audit(&self, idle: &mut AllIdle<A>) -> Result<(), Finding>;  // for what two processes may share
}
pub struct Launch { pub personality: PersonalityName, pub payload: Ref<Bytes>, pub stdio: [Option<Ref<Stream>>; 3], pub image: Option<ImageBytes> }
```

| | Linux | NT, on paper |
|---|---|---|
| `syscall` | table per CPU; `imm` ignored | table per CPU; `imm` is the service number on arm64 |
| `trouble` | builds a signal frame | builds an exception record |
| `attention` | "you have a signal to look at" | an APC, or suspend, which every NT wait must accept |
| Fork, exec | `duplicate`, `narrow`, `commit_space` | none. It creates an empty process, then adds a thread |
| Killed by the other kind | parent sees SIGKILL | its own choice |

**How neutral is it?** The core has no Linux names or numbers, but it is shaped by fork and exec, which NT doesn't use. A toy personality in the tests shows that a second kind links and shares files. It doesn't prove that NT fits. The core will change when NT arrives, and that's allowed. A trial with one real Windows program right after slice 2 shows where (#4699). One thing is there already: each mapping has a `Mark`, a byte that the space compares and never reads, and if NT wants a number of its own for each reservation, so that two that touch stay apart, only `Mark` has to become wider.

### 4.8 Host requests (`carrick-wire`, `carrick-kernel::host`, `carrick`)

```rust
/// Each says only what it needs, so a slot that says more is malformed. Slice 8 adds addresses, `Accept` and options.
pub enum Request {
    Open { stream: StreamId, offer: Offer },          Close { stream: StreamId, after: u32 },
    Recv { stream: StreamId, ring: Span, first: u64, room: u32 },
    Send { stream: StreamId, ring: Span, first: u64 },
    NextCommand { into: Span },                       Report { job: JobId, news: News },
}
pub struct Reply { pub count: u64, pub error: Option<HostError> }  // how much happened, and why it stopped
impl Slot {
    pub fn ask(&self, r: &Request);                       pub fn asked(&self) -> Result<Request, BadSlot>;  // copied once
    pub fn answer(&self, r: Reply);                       pub fn answered(&self) -> Result<Reply, BadSlot>;
}
impl Ring { pub fn push(&self, slot: SlotId) -> bool;  pub fn pop(&self) -> Result<Option<SlotId>, BadSlot>; }

// the guest's side
pub struct Stream<A: Arch> { channel: Ref<Channel<A>> }  // a program's end. When the last one goes, the channel closes
pub enum InFlight<A: Arch> { Channel { channel: Ref<Channel<A>>, half: Half }, Command, Report }
pub struct Requests<A: Arch> { /* the slot table, who owns each slot, the free ids, and the pools of `Stream` and `Channel` */ }
impl<A: Arch> HostPort<A> {  // one per CPU; no interrupt handler touches it
    pub fn start(&self, slot: OwnedSlot, request: Request, owner: InFlight<A>);
    pub fn ring(&self);  // one doorbell for everything started since the last
}
// the host's side
pub(crate) struct ReplyTo { /* slot, CPU, link */ }  // dropped unanswered, it answers with an error
```

*(`Channel` is slice 1. The code has a `Stream` that waits at its own gate. Such an object never ends by itself, so its owner has to be told that the last user has gone.)*

**Slots have fixed owners.** The control thread has slots 0 and 1. Stream *n* has 2+3n, 3+3n and 4+3n, for receiving, sending and control. So nothing ever waits for a slot, nobody hands them out, and a machine can have 5,460 streams. Slice 9 takes its slots from the top, 64 for each folder, so that one dead folder can't stop another.

**A stream holds 64 KiB,** as a pipe of Linux does (pipe(7)). With one page, a program that writes short lines is asleep far more often than it need be (#4570). The bytes lie in neighbouring frames, so one `Send` can carry all of them. If the memory is in pieces, the stream gets the longest run there is, down to one page, and its size is the length of that run. So a launch never fails for want of neighbours. **But its streams take their frames first,** 128 KiB for two outputs if that is there, and leave nothing for the rest of the launch. A small program starts with 13 free frames if they lie apart, and may need up to 43 if they lie side by side. So shortly before the memory runs out, a launch is refused that would work with shorter streams.

**The host looks again before it answers what goes into a pipe.** An answer costs the kernel an interrupt, and then a trip to ask for what the program has written meanwhile. On bare metal and on an M4 there nearly always was something (#4570). So a `Send` names the stream's whole ring and the number of its first byte, and one word of the slot says how many bytes the stream has had in all. The kernel raises that word as the program writes, and the host reads it again after each write.

- **It answers as soon as nothing more is there.** So a single line is answered as early as before.
- **It never waits for a reader while the kernel hasn't heard of what has gone.** That may have been a program's last line. If something else fills the pipe behind it, for example a child, the program's end would never be reported. So the host answers when a pipe is full, and only a request of which nothing has gone waits.
- **It looks no further once half a ring has gone.** Whoever waits for room gets that only with an answer, so this one comes earlier. The last piece may still be nearly a whole ring. A correct kernel gets no room before the answer, so its turn never has more than one ring. For a kernel that lies, this is the limit.
- **It answers after 1,024 looks too.** Or a program that writes one byte at a time, just as fast as the host takes them, would get 32,768 writes before anybody else has a turn. On an M4 a turn had about 160 on average, so there this hardly ever ends one.
- **Only our own pipes are looked at again.** A write to what the embedder lent may hang, and nobody knows before. So that is one write for each answer.
- **The word is no authority.** If it says that more has come than the ring holds, or less than the host has taken, the machine ends, at the first look and at every later one. The kernel accepts an answer only for bytes that it has.
- **Nothing is lost between the last look and the answer.** Whatever comes then waits in the ring, and the kernel asks for it when it has the answer.
- **What it costs: the embedder reads more often, and less each time.** For 4 million short lines, that was 1.6 times as often on an M4 with 2 CPUs, 3 to 4 times on bare-metal x86-64 with 2 CPUs, and 20 times on a VM inside a VM. On the M4, the time fell from 1.45 to 0.53 s all the same, and the CPU time by half, the reader's included. To look again only from 4 KiB on kept the reads few, and showed no clear gain (#4570).

**The outbox is a ring in RAM,** and only `ring` decides whether an exit is needed. It rings by exiting, which is level with KVM's own doorbell and works the same on both machines.

**One protocol without a lock.** The sender writes the place, then the tail, then a full fence, then reads the head. The receiver writes the head, then the fence, then reads the tail again before it stops looking. So one of them always sees the other. Loom checks the code that ships, before a kernel depends on it, in the copy that `SLICES.md` 1.0g corrects. (Loom counts `SeqCst` loads and stores only as acquire and release. The full fence does what the C++ standard says, now that 1.0g has corrected it. So the protocol uses the fence.)

**What stops the machine, and what is only an error.** *If a correct kernel can't send it, the machine stops. If a correct kernel can, and the host won't or can't do it, the answer is a `HostError`.*

| It stops the machine | It's an error |
|---|---|
| A slot number past the table, a tail more than a table ahead, an operation nobody knows, a spare word that isn't 0 | The other end of a stream has closed, or has taken all that its caller allows: `Closed` |
| A slot that is already out | The host dropped the request: `Unanswered` |
| Bytes outside RAM, none at all, or more than 1 MiB for one request | The host's own call failed: `Failed` |
| A stream id in use when it opens, or unknown afterwards | Slice 8: the embedder's `Net` says no: `Denied` |
| An `Offer` that is 0, was never made, or was opened already | |

An offer lives until it is opened, or until its job is reported as over. The kernel reports a job only after that job's `Open`s have been answered, so no late `Open` can meet a forgotten offer. **The kernel holds the host to the same rule:** a reply that claims more bytes than were asked for, or an unknown error, stops it. So does one that took none and doesn't say why, because the kernel would ask again for ever. And so does an error for a `Report` or a `Close`, because then somebody would wait for ever.

**How the host stops on a bad slot.** `Bell::ring` returns nothing. The link notes the fault and kicks every CPU, its own too. A kick that is pending at entry runs no guest instruction, so nothing more happens in the guest.

**Commands.** The host answers `NextCommand` with a `Command` and its payload, in the buffer that came with the request: launch a job, kill it, or stop the machine. `Report` says what became of a job. A launch offers the host's streams by number, and the kernel names each one when it opens it. The same number twice in one launch is one stream, so stdout and stderr keep their order.

**Host bytes.** The host's own `read` and `write` calls move a stream's bytes straight to and from guest RAM. Rust code copies only commands and captured output. So two host threads can touch the same bytes in two sizes (#4421) only if a captured kernel arranges it. That is a recorded limit until slice 8, when strangers' bytes come in and the copies move to assembly. Every write into a program's or a stream's memory goes through `GuestRam::write`, or ends with `GuestRam::wrote`. The slot table needs no such call, because no code is ever there.

### 4.9 Embedding (`carrick`, `carrick-linux`)

```rust
let machine = Machine::new(linux(), Duration::from_secs(10))?;  // KVM or HVF, or the soft CPU on arm64 with Linux
let out = machine.run(Container::new(Image::pack("rootfs")?).command(["/bin/echo", "hello"]).launch()?)?.wait_with_output()?;

impl Machine {  // also builder: cpus, memory limit, backend, kick signal, clock, entropy
    pub fn new(system: System, within: Duration) -> Result<Machine, Error>;  // a kernel file; its note lists its personalities
    pub fn run(&self, what: impl Into<LaunchSpec>) -> Result<Running, Error>;  // returns before the program has loaded
    pub fn shutdown(self, grace: Duration, within: Duration) -> Result<(), ShutdownError>;  // joins every thread that leaves in time
    pub fn give_up(&self, within: Duration) -> Error;  // ends a machine that no longer answers
}
impl Running {  // also exec, signal, resize, stop, publish
    pub fn loaded(&self) -> Result<(), Error>;  pub fn wait(&self) -> Result<End, Error>;  pub fn kill(&self, within: Duration) -> Result<(), Error>;
}
pub trait Net: Send + Sync + 'static { fn connect(&self, to: SocketAddr) -> Result<HostSocket, HostError>; /* listen, datagram */ }
```

**What an embedder can count on.** Its handlers, signal masks, limits, working directory, environment and lent descriptors stay as they were, and nothing is printed. A descriptor we made is non-blocking and belongs to one reactor thread. A descriptor we were lent never changes, so it gets a thread of its own, which may block in it. If that thread can't finish, `shutdown` says which stream it is stuck on.

Its handlers run on its own threads. Those that we start hear no signals, nor does the one that Apple's library starts for a machine: it takes over what is blocked where the machine is made (seen on an M4, #4559).

*One thing differs on a Mac.* There `SIGPIPE` goes to the whole process and not to the thread that writes, and so does `SIGXFSZ`. Our own pipes have a flag against it. The flag belongs to the open file, so on a lent one everybody who shares it would have it too, and it would stay if our process were killed. So if nobody reads a lent stream any more, the embedder's process hears of it as after a write of its own, and `Stdio::Inherit` says so. Whoever doesn't want that ignores the signal, or takes a pipe.

**A program can be started without some of Linux** (charter, decision 14). `Container::features` in `carrick-linux` says what it has, and the default is everything. `without(["internet", "ptrace"])` makes such a set from names, and `Features::without` from the enum's own. A set in which something lacks what it needs can't be made: the error names both, before anything starts. A name that nobody knows is named too. The set goes along in the launch's payload, which only the Linux side reads. The shared kernel, `LaunchSpec` and the requests don't know of it.

**Every stop has an end** (#5573). `grace` is for the programs, and `within` is for the machine. No `within` has a default: whoever calls says how long, and `Duration::MAX` is no limit.

- `shutdown`: the programs have `grace`. Then the kernel has `grace` and `within` to kill them and halt, and what they wrote to a lent stream has `grace` to go out once it has killed them all. No write is cut before that, because a program that still runs would see it. If the kernel hasn't halted by then, the machine is ended without it, as `give_up` does. So that takes at most twice `grace` and twice `within`.
- `give_up`: every CPU is called back from the guest, and all threads have `within` to leave. That reaches a CPU wherever it is in the guest. It doesn't reach a thread in the host's kernel, such as one that waits for a page of an image on a disk that hangs. Then the machine is over without that CPU, and `Wreck::left_behind` names it. The threads of all CPUs stay until the host lets go of that one, and so do the guest's memory and the machine's place at the hypervisor. On a Mac no other machine starts in that process until then.
- Whoever else waits for something in that machine hears the same error, and it never changes. A CPU that comes back later runs nothing of the guest, and nobody takes a request from it.
- The embedder's own `wall_clock` may hang too. The machine has stopped then, and `ShutdownError::Stuck` names `WallClock`.
- `run`, `loaded` and `wait` have no limit of their own, because a program may take as long as it likes. Any of the calls above ends them.
- The drop of the last clone has nobody to tell, so it waits for every CPU, and for the embedder's `wall_clock` if that is being asked. `start` waits for that clock too if the kernel breaks down before it is up. After a `shutdown` or a `give_up` nothing is left for it to wait for.

`run` returns a handle at once, so a slow load can be killed. If the kernel hasn't done that `within` its time, the caller hears `NoAnswer`. The kill stays asked, and the machine goes on. Exit and "all output delivered" are two events, and `wait` needs both. For a pipe, delivered means that the bytes are in it, not that somebody has read them. So whoever waits before they read may wait for ever if the program says more than the pipe holds, as with any child process. After a `kill`, and once the machine is to stop, nobody waits for a reader any more: what doesn't fit is lost, and `Kept::cut` says so. The library installs no signal handler and keeps no global state.

`ask` tells a program to stop what it is doing or to end, and the program decides (#4825). For Linux that is SIGINT and SIGTERM to process 1 of its container. Without a handler for it that one goes on, as in Docker, so whoever wants an end asks, waits for a time of their own, and then kills. `ask` returns once the kernel has told the program.

### 4.10 Live folders (slice 9)

Every `read`, `stat` and `open` asks the host (charter decision 11). **One rule covers all of it: a host's answer may be used only by an operation that began before the question was sent.** Each folder has a counter. An operation notes its value when it begins. A question takes the value as it leaves, and adds one. So a question that left earlier always has a smaller number.

```rust
pub struct Began(u64);  pub struct Asked(u64);
impl Asked { pub fn serves(self, op: Began) -> bool { self.0 >= op.0 } }
```

| Operation | Began | Trips to the host |
|---|---|---|
| `open`, `stat`, `access`, `readlink` | at the call | 1 for the whole path, and 1 for each link crossed |
| `fstat`, seeking to the end | at the call | 1 |
| `read` | at the call | 1 for up to 1 MiB, including the one that finds the end |
| `write`, create, rename, remove | at the call | 1. It returns once the host has it |
| A fault in a mapped page | when `mmap` or `exec` was called | 1, or none if the page was asked for since then |
| `close` | | 0 |

So there is no name cache, no remembered size, and no read-ahead kept for a later call.

**What a trip costs.** #4400's medians, before the host's own call: 5 to 8 µs when requests come close together, and when they are 1 ms apart, 8 µs on the Mac and 11 to 21 µs on bare-metal x86. With both sides awake it's 0.1 to 0.35 µs. A small file takes four trips (`open`, `fstat`, `read`, and the `read` that finds the end), so 20 to 32 µs in a busy folder and up to 84 µs in a quiet one. Three things make a big compile bearable:

- **Most of it isn't in the folder.** The compiler, its libraries and the system headers are in the image, and `/tmp` is scratch.
- **The folder's worker stays awake** for about 50 µs after each request and watches the outbox, and a CPU with nothing else to run watches for the answer. In a busy folder few trips need an exit or a wake-up. The price is up to one host core for each busy folder.
- **Requests travel together.** One exit carries everything started since the last one, a big `read` goes out as several requests at once, and several workers serve a folder.

By my arithmetic, 5,000 compiles that each open 300 project headers make 6 million trips, close together: 30 to 48 CPU-seconds, under 1% of such a build at 2 CPU-seconds a compile. `git status` over 50,000 files is the hard case: 0.25 to 0.4 s. *Prototype before slice 9:* that `git status`, worker asleep and awake. *It fails if* it takes over twice as long as in Docker with the same folder shared into it, which is the owner's measure. **On Linux it probably will:** a native `lstat` took 1.5 µs on one of our Linux hosts, and a trip takes 5 to 8 before the host's own call. On a Mac, Docker crosses into a VM for these files too. *Then* a CPU makes the host call itself when the host can promise not to block, which Linux can and macOS can't. That still costs an exit for each call. If it isn't enough, the owner decides when slice 9 gets there.

**Mapped files.** A page a program has mapped may stay old, with these rules:

- `read` also refreshes the mapped pages it covers, so the two agree inside the guest. If a program has changed a mapped page, `read` shows the change.
- **Write-back sends only the bytes the program changed,** compared with a copy kept from when the page became writable. Sending the whole page would silently undo a host edit elsewhere in it.
- `MAP_SHARED` is exact between guest programs. The host sees changes at `msync`, `munmap`, exit, and when the cleaner runs. A host program and a guest program can't share live memory through a file, so a database open on both sides won't work.
- **`exec` is a mapping made at the call.** If the host replaces the program by writing a new file and renaming it, the running one keeps the old file. If the host rewrites it in place, the running program can see a mix of old and new pages.
- `inotify` reports only the guest's own changes, so the folder calls itself a network file system, which tells tools to poll.

**What slices 1 to 8 mustn't rule out:**

1. `Node::lookup`, `Node::attr` and `Node::read` can wait and can end early, although an image's never do.
2. Nobody outside `carrick-files` keeps a size, an attribute or a looked-up name.
3. `exec` reads through a `Node` and maps a `MemObject`. It never uses an image's address.
4. `resolve` can let go, wait for a page, and start again.
5. Another host thread can read the outbox without an exit.
6. A thread may one day ignore a kill for a while (charter decision 10), so exec, a container's end and `shutdown` all cope with one that stays.

Slice 3 tests 1 and 4 by injection: a lookup, an attribute or a page says "not yet" once (`SLICE3.md`, 3.12).

### 4.11 Trees (slice 6)

One interface for every tree of files (charter, point 17). Slice 6 builds the interface and the memory tree. The interface is there, with images and made-up trees behind it (`crates/carrick-files/src/tree.rs`). Its writing half has no tree yet but a small one in the tests. The plan for the rest is on #5439. What else is here are rules that slice 6 mustn't rule out.

**What is there today**

A `Node` of `carrick-files` is a tree and what that tree calls the file. `Mounts` goes from tree to tree, says whether a mount may be written, and keeps a word for each that only the personality reads (`mounts.rs`). No tree that ships can be written yet.

Nobody outside the crate can ask a node which kind of tree it is in. Until slice 6 four files of `carrick-guest-linux` did. Now they ask what the tree `Can`, or read the mount's word, and `nobody_asks_which_kind_a_tree_is` in `tests/layers.rs` holds that.

**The interface**

One trait, `Tree`, in `carrick-files`. The code decides the signatures.

| Half | What it has | Who implements it |
|---|---|---|
| Reading | `attr`, `alive`, `parent`, `above`, `find`, `ask` (a look, and the file is kept), `list`, `read`, `object` (to map it), `target` (of a link) | every tree |
| Texts | `text`, `write_limit`, `write_text` | a tree that makes its files as somebody asks |
| Writing | `make`, `make_nameless`, `remove`, `remove_now` (at a drain point), `rename`, `link`, `change` (attributes), `write`, `cut` (to a length), `sync` | a tree that can be written. For the others the trait itself answers "read-only", and a `sync` has nothing to do |
| About itself | `can`, `custody`, `id`, `lasts`, `space` | every tree |

- **Every operation can wait and can end early,** as `Node`'s do now (4.10, rule 1). An image and a memory tree never wait.
- **A tree says what a node keeps** (`Which`): a key, which is only a number, or a count on the tree's own record of the file. With a record, a file whose last name has gone lives until its last user goes. What a look-up finds may be only a number. `ask` gives it back kept, so whoever opens something asks.
- **A personality looks in the very hold that makes a change,** and may refuse. It sees what has the name now, what that is called as its folder has it, its attributes and those of the folder, whether there are names in it, and whether somebody has it mapped. A tree asks it once at most, and only when nothing else is in the way. Only for a folder with names in it does the look come first, because a personality may have more than one word for that. The look of `change` also gives the new attributes back, made from those that it sees. So a `chmod` beside a `chown` loses neither. The trait has the whole order of the answers. A look takes no memory and waits for nobody. A tree's lock is apart from the kernel's one lock, so behind it a look takes only an object's.
- **The look says which entry it is.** An entry is one name of one file. It keeps its number when it gets another name or goes to another folder, and nobody gets the number again while the tree lives. So a personality can mark one name of a file and not all of them. A file that is open knows by which entry that was, and `remove` can take that one away wherever it has gone since.
- **A file's record has a place for one note of each of two personalities.** It is set in a look and goes with the record, so nobody keeps a map that has to hear of a file's end.
- **The four kinds:**

| Tree | Where its files are | Written | Slice |
|---|---|---|---|
| Image | the packed image, mapped read-only | never | 3, there |
| Made-up | nowhere: text on demand | never, or by its own rules | 3, there |
| Memory | the machine's own frames | yes | **6** |
| Host | wherever the host says | if the host lets it | 9 |

- **A layer over another is a tree of two trees.** A container's root in slice 6 is a memory tree over its image. Neither half knows of the other, and either may be any tree. So a root over a tree on disk later needs no new code here.
  *Today* there is a layer over a tree that nobody changes (`layer.rs`, and `over.rs` for its names). It has a number of its own as a tree, and knows who keeps which file. Files and folders can be made, removed and listed in it. Files can be written, and rights, owners and times changed. What it finds it keeps in the same hold, so a name that goes meanwhile never comes between a walk and an open. A container's root is one, unless whoever starts it says that it can only be read. A file can have several names. Renames aren't there yet, and neither are attributes: a layer shows none and takes none. No program can ask for one so far.
- **A layer's upper half keeps its marks in memory.** The marks say what has changed against the tree below: this name is gone, this folder hides the one below, this file below is now that one above. They are the layer's own, in the machine's memory, and never a file, a name or an attribute in the tree above. That has four reasons. The upper tree stays any tree: it needs no names that are kept free for marks, and `Can` no line about them. A program that looks into the upper tree by another way finds only files. A mark and the change it belongs to are one hold, and with a tree on disk they would be two writes, with a crash in between. And marks that nobody else can read promise nobody a format. The price: **a layer lasts as long as its machine.** An upper half on disk holds its files after that, but not what was removed. Whoever wants a layer to outlive its machine needs marks that last, and that is a decision of its own.
- **`MadeUp` stays** as the short way to write a made-up tree. One adapter makes any of them a `Tree`.

**The memory tree**

- **Its pages are ordinary frames,** and they are the file: there is no cache in front of it, and nothing to write back. `fsync` has nothing to do. A file is one `MemObject` with a list of its own pages, as shared memory is already (`core.md` 6.2), so a `write` and a shared mapping agree exactly.
- **Whoever mounts one says its limit in bytes, or that there is none.** The call has no form that leaves it open. At the limit a write answers "no room", and `space` tells the truth. Its frames are in the container's `Tally`, with a limit or without.
- **A container's own writable layer has no limit unless somebody sets one,** like the container's memory (#4980). It counts all the same.
- **It lives as long as its mount.**
- **Which names are one name is the personality's to say.** Whoever makes a tree gives it that: names with the same bytes, as Linux has it, or a function that says what a letter has in common with others, such as `a` with `A`. The tree orders its names by that, so of two programs that make `a` and `A` at once, one makes it and the other finds it. Two names that are the same for a tree can't both stand in one folder of it. A name keeps the letters in which it was made. The function holds for everybody who uses that tree. No tree has two personalities in it yet. The first one that has may need a word at each call, and that can come then.
- **An embedder mounts one over a path** when it starts a container. **The builder has no `mount` today:** `Container` in `carrick-linux` has the calls `new`, `command`, `as_root` and `launch`, and public fields such as `env` and `folder`, but nothing for a mount. So this call is new in slice 6, and the launch's payload gets a list of mounts:

```rust
Container::new(image)
    .mount("/work", Memory::with_limit(Bytes::mib(64)))   // or Memory::without_limit()
```

- **Two names.** `host.md` plans a `MemFs`: a tree in the *host's* memory that the embedder fills and reads. That one is a host tree. This one, `Memory`, is in the guest, and the host never sees it.

**What a tree can do: `Can`**

One record, in neutral words. A tree says the same each time. Today it has only what somebody asks: whether a file's bytes are in place or one text, whether its files last as long as the tree, whether a personality can leave a note at one, what can be made in it, and whether `remove_now` works. The rest of this table comes with the first call that needs it.

| About | What it says |
|---|---|
| Names | exact, or folded and how; the longest name; which bytes a name may have |
| Links | several names for one file; links by name; devices, pipes and sockets as files |
| The owner's bytes | how many it keeps for a personality (`Attr::owner`), and named extras with their limit |
| Times | which it keeps, and how finely |
| Data | holes; making a hole; keeping room; two files that share their data; the largest file |
| Renaming | over an existing name in one step; only if the name is free; two names changing places |
| Lasting | whether a `sync` reaches a disk, and at which levels |
| Numbers | whether a file's number stays the same for as long as the tree does |

`custody` is beside it: **frozen** (nobody changes it), **shared** (anybody may, so the host is asked each time) or **owned** (only this machine does).

- **A personality turns `Can` into its own words,** and the core names none. For Linux that is what `statfs`, `copy_file_range`, `fallocate`, `renameat2`, `link` and the extended attributes answer. For NT it is a volume's flags.
- **Nothing is made up.** If the tree can't, the program gets what real Linux answers on a file system that can't. Each such answer is a record from real Linux on such a file system, as for everything else. Until there is a record, it is a claim.
- **A host tree asks its file system, and doesn't guess from its name.** Whether XFS shares data between files depends on how it was made, and whether APFS folds names is set for each volume. So the host's own `Tree::dir` tries what it can try, and takes the name only for what can't be tried.

**What slice 6 mustn't rule out**

These follow the six of 4.10.

7. **Writing can wait too.** Every operation of the writing half takes what a wait needs, and can end early, though a memory tree never does.
8. **Nobody outside `carrick-files` asks which kind a tree is.** They ask what it can do. Two nodes are the same file if they are in one tree and have the same number, which no two files share that somebody still has. A test holds this, as `the_core_names_no_linux` holds its rule: `nobody_asks_which_kind_a_tree_is`.
9. **An answer of Linux's that depends on the file system comes from `Can`,** and never from a kind.
10. **A layer takes any two trees.**
11. **Who may remember what is the custody's to say.** Frozen: for ever. Owned: yes, and written back later. Shared: nothing (charter, point 11). Code that keeps a name, an attribute or a page asks the custody first. Slice 6 has no such code for a memory tree, because that tree is the store.
12. **A `sync` has a level and can fail,** and the failure reaches whoever wrote (`host.md` 3.6).
13. **Every tree that takes the machine's memory is counted,** and can have a limit.

**What isn't built in slice 6**

- Owned trees, with names and data written back later.
- `Can` for a host's file systems. In slice 6 an image, a made-up tree, a memory tree and a layer answer.
- An embedder's own file system. The trait `Fs` that `host.md` 1.3 plans is that interface. It is a design, and no code yet.
- Snapshots and copies of a whole tree. Those are the embedder's own calls on its own file system. No program asks for one through the guest.

**How it is tested**

- Each planted mistake of slice 6 is noticed on the memory tree.
- The records for the memory tree come from real Linux on a tmpfs, and those for a container's root from Docker's root. The two differ: a folder that comes from the image can't be renamed there (`EXDEV`), and one on a tmpfs can.
- **One list of programs runs on every writable tree.** In slice 6 those are a memory tree and a container's root, which is a layer. From slice 9 on, the same list runs on a host tree, and the answers may differ only where `Can` does.
- The test for rule 8.

**To decide before slice 6 is built**

The plan on #5439 answers these. What is built already says so here.

1. *What `space` says without a limit.* Linux's tmpfs says 0 bytes free then, and `apt` refuses to download ("You don't have enough free space", asked on Linux 6.12). What the container can still get of the machine's memory would be true, and of use.
2. *What a write gets if there is no limit and the memory is full.* Ending a program frees none of the files, so the next one would be ended too. #4980 doesn't speak of files.
3. *Which file system `statfs` names.* It gives a number for the kind, and rules 8 and 9 forbid asking for that. *Answered:* whoever mounts a tree gives it a word that only the personality reads (`MountWord`).
4. *What the interface lacks for slice 6's own calls:* keeping room, copying between files, named extras, writing at the end in one step (`At::End` in `host.md`), and a place for what belongs to one open file, such as the text of an open `/proc` file. *Answered in part:* `write` takes a place or the end, and a text belongs to the open file. The first two and the extras come with their calls.
5. *How `cut` finds the programs that have a page mapped,* and who counts a page of a file that nobody has mapped. The `Tally` counts shared memory only where somebody has it mapped. If the tree counts too, a mapped page counts twice.
6. *The layer:* its `Can`, its custody, how it notes a name that is gone, and whether a file keeps its number when it's copied up.
7. *`/dev` and `/dev/shm`:* both are memory trees, so somebody says their limits. Docker gives `/dev/shm` 64 MiB.
8. *What a touch gets* that needs a page beyond the limit, and what becomes of an open or mapped file once its mount is gone.
9. *Names:* `Tree` is also a type for embedders in `host.md`, and `Memory` one in `carrick-mem`.

**Still open**

- *What `statfs` says a host tree is:* the name of the file system under it, or one of carrick's. A live folder calls itself a network file system (4.10), so that tools poll. Decided with slice 9. The memory tree says what Linux's tmpfs says.
- *Whether two containers may have the same memory tree.* Nothing forbids it, since containers in one machine trust each other. It's built when a program needs it.
- *Rights.* Every program is root until slice 7. A host tree that can be written comes after that.

## 5. Six traces, end to end

Each becomes a test in the slice shown. `→` is a call, `⇒` crosses the VM boundary.

**1. `write(1, "hi")`** (slice 1). `Arch::enter_user` returns `Trap::Syscall` → `ThreadRole::syscall`, where `self` is a `LinuxThread` → `sys_write` → descriptor table → `stream.out.wait(Turn)` → `Transfer::get` into the stream's buffer → `stream.out.with(commit)`, which grants the stream's own send node → at the drain point `Channel::granted` → `HostPort::start(send slot)` → `ring` → `Arch::doorbell` ⇒ `Bell::ring` copies the slot, parses it once, queues it, and the CPU goes back in. The reactor writes → `ReplyTo::send` → `Backend::interrupt` ⇒ `drain` → `stream.out.with(room is back)`. *One exit. Later writes, made while that `Send` is out, share the next.*

**2. `read(3, buf, 4096)` from an image, `buf` never touched** (slice 3). `read` asks for the file's size → claims its stretch in one short hold of the position → `Node::read` → the page is the image's first frame plus the offset, always present → `Transfer::put`: the CPU's copy is refused → `resolve` takes a zeroed spare, the layout lock, which has the mapping's private pages and the page tables, fills the entry and copies in that hold. *Ranks 8 and 20. No exit: if the host has to read its disk, its own kernel does that underneath.*

**3. A dynamically linked program: fork, exec, exit** (slices 2 and 3).
1. **Fork.** `Space::duplicate`: layout lock held alone → `Tables::change` → `Shootdown::release` → copy the page references. Under `FamilyL`: `ForkReady::commit`, which first asks the family whether a signal was sent to the whole group (4.6), and then looks for a kill → the family gets the child's process and thread. The child runs once that lock is open. Its tables are empty, so its first instruction faults and `resolve` fills the entry.
2. **Exec.** `Node::lookup` → build a new `Space`: the program and `ld.so` are private mappings over image pages, and the arguments come from the old space. All of that can fail harmlessly. Then `narrow` → `Sole` → `commit_space` → reset handlers, close `CLOEXEC` → `reopen` → `OldSpace::release(at)`, which frees a vfork parent.
3. **`ld.so` runs.** A code page faults → `resolve` → `publish_code` if it's new → fill. A write to a data page copies it.
4. **Exit.** `Cx::end_process(End { Exited, 0 })` → the order in 4.6 → the zombie goes into the parent's gate, which grants its `wait4` → `Closed` → it leaves its container. If it was the last one there, that grants the exit report's node.

**4. A kill reaches a thread waiting for input that never comes** (slice 5). T sleeps in `stream.in.wait(Bytes)`. `sys_kill` → under `FamilyL`, `Process::end(Kill::Asked)` → the `KILL` bit goes into T's word, and T is queued to run. `wait` returns `Err(Killed)`, `?` carries it up, and `leave_kernel` starts the exit. The `Recv` still belongs to the stream, so a late reply harms nobody. *In slice 9, a thread renaming a file on the host waits for the answer instead. If none ever comes, the embedder can call `Folder::abandon()`: every waiting program gets an I/O error, and nobody learns whether the change happened (charter decision 10).*

**5. Two Linux processes and one toy process share a file** (reading in slice 3, writing in 6). Linux walks a path, the toy uses a flat name, and both end in `carrick_files::Node::lookup`. A `Node` is a value that says which tree and which number, so both get the same one. All that is in an image comes from the same pages, whoever maps or reads it. A file that can be written needs one `MemObject` for everybody (slice 6): what B writes, A's shared mapping then shows at once, and the toy reads it through the same `Node::read`. The toy started a Linux child with `launch`. It calls `end(Kill::Asked)` and waits in `closed`; the code is 0, so no toy number looks like a Linux status.

**6. Boot** (slice 1). `Machine::new` → `Backend::create` → copy the kernel file, write the boot record → one thread per `Seat`: `bind`, `all_bound`, `run(&sealed)` ⇒ the CPU leaf sets up its interrupt controller and calls `carrick_kernel::run::<X86>`. CPU 0 builds the `Kernel` and starts one **control thread**, which starts `NextCommand`. When that arrives, `Machine::new` returns. `run` maps the image and answers with a launch. The control thread calls `admit`, makes the process and its first thread, and posts the next `NextCommand`. The new thread runs `load`, reports, and enters user mode.

## 6. Decisions

### 6.1 The conflicts between the five parts

| Conflict | Decision | What would flip it |
|---|---|---|
| **User copies:** repair and retry, or copy while the page is held | **The CPU's copy once, then held.** Held only would put every copy in the machine in one queue, behind the one lock. PR #4383 already works this way: 0 of 60 runs lost, against 7 of 60 | Slice 0 measures 1, 4 and 8 threads at 1 byte and 64 KiB. If held only is within 20% in every case, the first try goes |
| **x86 interrupt controller** | **x2APIC.** #4400's guest uses it. The soft engine has to learn it | Nothing I expect |
| **LSE atomics for arm64 programs** | **Required and advertised on every arm64 backend.** #4398 runs them correctly on two kinds of arm64 machine, at 1.3 and 1.6 times native. The soft CPU has had all of them since #4711 brought `CASP` | Nothing I expect |
| **When a host edit shows** | **At every `read`, `stat` and `open`** (the owner's decision, 4.10) | An owner decision |

**Also settled:** a kernel file lists its personalities. Nobody ran the embedder's commands, so there's a control thread. Nobody records who maps a page: slices 1 to 3 don't need it, so a `MemObject` has no list of its mappings. A socket had no slot left for `Close`, so streams have three. A `write` locks a file's position, then its size, so those have ranks 8 and 12, with names at 10. Stdout and stderr could swap order, so when both lead to one place they are one stream. The clock was refreshed on exits that rarely happen, so a host thread does it.

### 6.2 What we took from the critique's simpler design

**One kernel lock: yes, from slice 1, behind the same gates.** Programs still run on every CPU. While everything else is new, there are no two locks to take in the wrong order, and moves and waits across several gates have fewer interleavings to prove. Splitting is cheap only because the ranks are in the signatures from the first day. #4403 already checks the gates with separate locks.

*Split when,* on 8 CPUs, the stress spends over 10% of its CPU time waiting for the lock, or eight processes passing a byte through pipes get under 3 times the rate of one. What goes first is measured: whatever the counts by level say. The free frames had a lock of their own for a trial, and nothing got faster ([SLICE4.md](SLICE4.md), 4.14).

*Measured on 2026-12-27: the second rule says split.* Eight processes that each pass bytes through a pipe of their own get 0.2 to 0.3 times the rate of one, not 3 times, and take 24 times as long as in Docker (two quiet turns of ten runs each). The first rule can't be asked yet, because the stress comes with slice 5. The limit for closing a slice is four times. The owner made an exception for this one test, and confirmed it with that number (2026-12-27, #5146): slice 4 may close with it, on the condition that making it fast is the first speed work of slice 5, with this test as the yardstick. It's done when the test gets 3 times the rate of one and takes less than twice Docker's time. The limit itself stays.

**Images as memory: yes.** Neither worry spoils it. *Page lifetime:* an image page is never written, counted or freed, so it has no lifetime. *16K hosts:* only the whole file has to line up, and it's padded to 2 MiB. The guest maps 4 KiB pieces of it as usual. It also saves a second copy of every image page in RAM.

- *What it costs:* an image is packed before it runs, its layers flattened into one. The live-folder path stays unproven until slice 9. Whoever edits a packed file in carrick's store breaks the machines that use it, and `docs/linux.md` says how. Nobody inside a machine can.
- *Evidence:* #4400 ran code from all 16,384 pages of a mapped file on bare-metal KVM. The first use of each page costs about 2 µs, once for the machine. On an M4 HVF runs Debian's and Alpine's programs from a mapped file.
- *The kernel says what it will use* (slice 4, #5146). KVM brings each 4 KiB of an image by itself, and each costs a trip out of the machine. In a virtual machine on x86-64 that is about 40 µs, and a sort that reads 98 MB spent a third of its time there. So the first time that a program uses a page of one of an image's 256 KiB, that is a request, `Arch::wanted_soon`, and KVM brings all of it at once with `KVM_PRE_FAULT_MEMORY`. The bits that say what has been asked belong to the machine: a fork, another container and the next exec find them. It is asked at the top level, with no lock held. A host that can't do it says so once, or its boot record says so at once, as on a Mac and on a soft CPU. Then nobody asks. If the host can't read a page of them, the wish is dropped, and the embedder can see how often that was (`Machine::image_misses`). The machine ends only if a program uses such a page. A copy between the kernel and a mapped file doesn't ask, and neither does the kernel's own look at an image's tables: those pages come one by one. A stop waits until the host has brought all 64 pages. Bringing the whole image at once was tried, and it made `/bin/true` five times as slow.

**Soft CPUs taking turns: no.** Both engines have a host thread for each CPU and run in parallel from the start. The owner decided that they count only then (section 7).

### 6.3 Where the critique is wrong

- **M2, the futex check.** Its fix loses a wake. T1 takes a reference to page P. T2 stores a new value, which breaks copy-on-write and moves the address to page P2, then wakes the futex: nobody is queued. T1 locks the bucket, reads the old value in P, and sleeps for ever. *Instead:* one `user_u32` load under the bucket lock. If that's refused, take the layout lock (shared), then the bucket, and read the word through the page map, which always knows the current page. That's two tries at most.
- **S6, letting a running thread take a free lock.** Right about the cost, as #4403 measured. But as written, a release that finds only young waiters leaves the lock free and a waiter asleep, which is a lost wake. *Instead:* a thread tries briefly before it queues (4.4), and a release still hands the lock to the first in the queue. If slice 4 finds that queues still form convoys, the release can make an *offer*, which a running thread may take first and the waiter then looks again. That goes above the gate and changes nothing in it.
- **M20, moving pages on copy-up.** Image pages can't move. A program that mapped the old file keeps the old bytes, as in Docker on Linux.

## 7. The build plan

**A slice closes** when its programs pass on KVM x86-64 and HVF arm64 with at least two CPUs, the idle check has found nothing, its counts are exact, and its timed programs were compared with Docker. One that takes more than four times Docker's time has an issue with its number, and keeps no slice open (owner, 2026-12-31). Those that take more than twice as long are on a list (CHARTER.md, point 12). Reading files comes before signals, because a shell pipeline needs files but only a signal's default action.

| | Demonstration | The soft engines, beside it | Rough size, lines |
|---|---|---|---:|
| **0** | A bare guest takes interrupts, flushes, wakes and faults on two CPUs, on both machines | | 3,700–5,600 |
| **1** | A static `hello` and a toy program, side by side | x86-64 imported. Its harness passes in parallel | 5,500–7,800 |
| **2** | A C program forks a storm of children that exit as it forks | arm64 imported, the same way. x86-64 runs the ladder, in parallel | 6,600–9,700 |
| **3** | `sh -c 'seq 1000 \| sort -rn \| head -3'` from an image | arm64 runs the ladder, in parallel. x86-64 as before | 4,300–6,500 |
| **4** | A dynamically linked `sort --parallel=4` | arm64 as before. x86-64 returns stay in translated code | 3,100–4,700 |
| **5** | **The threaded process stress: first half of the proof** | The same, in parallel, on both | 4,400–6,800 |
| **6** | `find`, `sort`, `tar` and a build tree in a Debian image, on a writable layer | arm64 returns, and slow vector instructions | 7,300–11,200 |
| **7** | *A milestone:* a terminal with job control, and `apt` installing `tmux` and `nginx` from local files | The same | 4,600–7,500 |
| **8** | **`apt-get install git gcc` from the internet, then compile and run: the first proof** | The same | 5,500–8,900 |
| **9** | Your own folder, readable and writable | | 2,800–4,500 |

The sizes help us share out the work. No slice stops or closes because of one.

**What the census says.** The programs make 165 different calls and use 42 paths under `/proc`, `/sys` and `/dev`. Slices 1 to 7 need 2, 35, 26, 8, 18, 38 and 27 new ones. Slice 8 needs only the internet half of the socket calls. The last 11 can wait: System V shared memory (only PostgreSQL), `io_uring`, `inotify`, `seccomp`, `pkey_alloc`, `name_to_handle_at`.

- *Before we skip a call,* the program runs on real Linux with a `seccomp` filter that answers ENOSYS for it. An unsupported `ioctl`, such as the 8,783 `FS_IOC_FIEMAP` probes, gets Linux's own refusal instead.
- *arm64* lacks 18 of the 165, such as `open`, `rename` and `poll`. Its programs use newer ones instead, so it needs its own census.
- *It moves work:* package installs need Unix sockets with peer credentials, record locks that wait, and `flock`, so those come by slice 7. An install makes about a thousand execs, so exec gets a cost budget in slice 3. `fsync`, called thousands of times, has nothing to do on scratch.

**The new calls of each slice,** after slice 1's `write` and `exit_group`. #4438 sorts by this table:

| Slice | |
|---|---|
| **2** | `read` `close` `brk` `mmap` `munmap` `mprotect` `arch_prctl` `set_tid_address` `set_robust_list` `prlimit64` `getrandom` `uname` `fstat` `writev` `clone` `wait4` `waitid` `exit` `getpid` `getppid` `gettid` `pipe2` `dup` `dup2` `dup3` `fcntl` `rt_sigaction` `rt_sigprocmask` `kill` `sched_yield` `umask` `poll` `ppoll` `sigaltstack` `execve` |
| **3** | `vfork` `open` `openat` `newfstatat` `statx` `access` `faccessat2` `readlink` `readlinkat` `getcwd` `chdir` `fchdir` `lseek` `pread64` `getdents64` `ioctl` `prctl` `getuid` `geteuid` `getgid` `getegid` `close_range` `sysinfo` `clock_gettime` `fadvise64` `madvise` `mremap` |
| **4** | `futex` `rseq` `clone3` `nanosleep` `clock_nanosleep` `sched_getaffinity` `getrusage` `restart_syscall` |
| **5** | `tgkill` `rt_sigreturn` `setpgid` `getpgrp` `setsid` `alarm` `setitimer` `pselect6` `epoll_create1` `epoll_ctl` `epoll_pwait` `epoll_pwait2` `eventfd2` `signalfd4` `timerfd_create` `timerfd_settime` `pidfd_open` `pidfd_send_signal`, and for the programs of its list `rt_sigsuspend` `pause` `rt_sigtimedwait` `rt_sigqueueinfo` `rt_tgsigqueueinfo` `getitimer` `timerfd_gettime` `select` `times` |
| **6** | `pwrite64` `pwritev` `mkdir` `mkdirat` `rmdir` `unlink` `unlinkat` `rename` `renameat` `renameat2` `link` `symlink` `symlinkat` `mknodat` `chmod` `fchmod` `fchmodat` `chown` `fchown` `lchown` `fchownat` `utimensat` `ftruncate` `fallocate` `fsync` `fdatasync` `sync_file_range` `statfs` `fstatfs` `flock` `copy_file_range` `sendfile` `msync` `listxattr` `llistxattr` `flistxattr` `fsetxattr` |
| **7** | `getresuid` `getresgid` `setuid` `setgid` `setreuid` `setregid` `setresuid` `setresgid` `getgroups` `setgroups` `capget` `capset` `getpriority` `setpriority` `socket` `connect` `bind` `listen` `accept4` `getsockname` `getpeername` `getsockopt` `setsockopt` `sendto` `recvfrom` `sendmsg` `recvmsg` |
| **later** | `shmget` `shmat` `shmdt` `shmctl` `io_uring_setup` `io_uring_enter` `inotify_init1` `inotify_add_watch` `pkey_alloc` `name_to_handle_at` `seccomp` |

**`setpgid`, `getpgid`, `getpgrp`, `setsid` and `getsid` came earlier,** in slice 2, because a wait and a `kill` can mean a group (`SLICE2.md`, 2.6). #4438 still sorts by the table. The programs that use them are about job control, which is slice 5's. **`statfs`, `fstatfs`, `getgroups`, `socket`, `getpeername` and `mincore` came in slice 3,** because Debian's `ls`, `sed`, `grep`, `find`, `id` and `bash` ask for them (`SLICE3.md`, 3.11). `socket` only says that there is no family yet, so the socket calls of slice 7 stay there. **Others came early too,** in part: `sched_getaffinity`, `setuid` and `setgid` for user 0, and `FUTEX_WAKE` in slice 3, and `tgkill` and `rt_sigreturn` with what slices 2 and 3 have of signals.

**The files under `/proc`, `/sys` and `/dev`.** Each comes with the first slice whose job opens it. I traced those jobs on real Linux. The pipeline of slice 3 and the `sort` of slice 4 open none of them. `find`, `tar`, `cp`, `mv` and a build open three. `apt` with `tmux` and `nginx`, in a terminal, opens most of the others, and slice 7 also brings the rest of what the census saw. It never saw `/dev/fd/<n>`, `/dev/stdin`, `/dev/stdout` and `/dev/stderr`, but bash opens them for `<(...)` and `>/dev/stderr`. They are links into `/proc/self/fd`, so they come with it. `sort_probes` sorts #4438's programs by this table, and stops at a file that isn't in it.

| Slice | |
|---|---|
| **3** | `/dev/null` |
| **5** | `/proc/<pid>/stat` `/proc/<pid>/task` `/proc/<pid>/task/<tid>/stat` `/proc/<pid>/task/<tid>/syscall` |
| **6** | `/dev` `/dev/zero` `/dev/full` `/dev/random` `/dev/urandom` `/dev/shm` `/dev/shm/<name>` `/proc/filesystems` `/proc/mounts` `/sys/fs/selinux` |
| **7** | `/dev/ptmx` `/dev/pts/<n>` `/dev/tty` `/dev/log` `/dev/fd/<n>` `/dev/stdin` `/dev/stdout` `/dev/stderr` `/proc` `/proc/<pid>` `/proc/<pid>/cgroup` `/proc/<pid>/cmdline` `/proc/<pid>/comm` `/proc/<pid>/exe` `/proc/<pid>/fd` `/proc/<pid>/fd/<n>` `/proc/<pid>/loginuid` `/proc/<pid>/maps` `/proc/<pid>/mountinfo` `/proc/<pid>/root` `/proc/<pid>/status` `/proc/<pid>/task/<tid>/comm` `/proc/<pid>/task/<tid>/status` `/proc/cmdline` `/proc/meminfo` `/proc/sys/fs/nr_open` `/proc/sys/kernel/cap_last_cap` `/proc/sys/kernel/ngroups_max` `/proc/sys/kernel/random/boot_id` `/proc/sys/kernel/random/uuid` `/proc/sys/net/core/somaxconn` `/proc/sys/vm/overcommit_memory` `/proc/version_signature` `/sys/devices/system/cpu/online` `/sys/fs/smackfs` `/sys/kernel/mm/transparent_hugepage/enabled` `/sys/kernel/mm/transparent_hugepage/hpage_pmd_size` |
| **later** | `/dev/carrick/shm` `/dev/tty0` `/proc/<pid>/gid_map` `/proc/<pid>/mem` `/proc/<pid>/ns/<name>` `/proc/<pid>/oom_score_adj` `/proc/<pid>/pagemap` `/proc/<pid>/setgroups` `/proc/<pid>/statm` `/proc/<pid>/timerslack_ns` `/proc/<pid>/uid_map` `/proc/config.gz` `/proc/cpuinfo` `/proc/net/igmp6` `/proc/stat` `/proc/sys/fs/aio-max-nr` `/proc/sys/kernel/core_pattern` `/proc/sys/kernel/random/entropy_avail` `/proc/sysvipc/msg` `/proc/sysvipc/sem` `/proc/version` `/sys/fs/cgroup/<group>/cgroup.controllers` `/sys/fs/cgroup/<group>/cpu.max` `/sys/fs/cgroup/<group>/memory.high` `/sys/fs/cgroup/<group>/memory.max` |

`/proc/self` is `/proc/<pid>` here, and `/proc/thread-self` is `/proc/<pid>/task/<tid>`. A file under `/proc` or `/sys` is a row in a table of Linux's part. `/dev` is a writable tree, filled at the launch; only `/dev/pts` is made up. Some of these aren't there on an ordinary machine, such as `/sys/fs/selinux`, and then the answer is ENOENT. None of the jobs I traced opens a file under "later". The old carrick's programs do, and a language's runtime that no slice runs. So do `ps` and `top`, which no slice names. Each of these files comes when a program needs it.

Programs built with musl also call `fork`, `pipe` and `tkill` on x86-64, which the census never saw. They belong to slice 2, too. So does `readv`, which is `read` with a list. Any other call that isn't in the table gets its slice when the first program needs it. **A name alone isn't enough to sort by,** because some calls come in stages: `clone` makes threads from slice 4 on, a handler for a signal that somebody sends runs from slice 3 on and one for a fault from slice 5 on, `poll` waits for one descriptor from slice 3 on and for several from slice 5 on, and `fcntl` locks records from slice 7 on.

**The features** that can be switched off (charter, decision 14). `carrick-linux-abi/src/features.rs` is the only list, and a test compares this table with it. If a feature is off, its calls answer ENOSYS, and its files aren't there. A flag has the answer that is behind it. *Open* means that no man page tells, so whoever writes that call asks a real Linux first. **Everything is on** unless somebody says otherwise.

**One place in the door asks,** before it looks which call it is, so it holds for a call that nobody has written, too. What is off isn't counted as a gap. Flags and files have no such place: whoever writes a call or a file that the table names asks `Features::has` there. The same goes for `io_uring`: it opens a socket or changes an epoll set without a call that the door could see, so these operations are under the feature that they belong to. The set is in `LinuxProcess` from its first moment, and nothing changes it.

| Feature | What it is | Needs | Calls | In other calls | Files |
|---|---|---|---|---|---|
| `sockets` | Sockets, between programs and to other machines |  | `socket`, `connect`, `accept`, `sendto`, `recvfrom`, `sendmsg`, `recvmsg`, `shutdown`, `bind`, `listen`, `getsockname`, `getpeername`, `socketpair`, `setsockopt`, `getsockopt`, `accept4`, `recvmmsg`, `sendmmsg` | `IORING_OP_SOCKET`, `IORING_OP_BIND`, `IORING_OP_LISTEN`, `IORING_OP_ACCEPT`, `IORING_OP_CONNECT`, `IORING_OP_SHUTDOWN`, `IORING_OP_SEND`, `IORING_OP_SENDMSG`, `IORING_OP_SEND_ZC`, `IORING_OP_SENDMSG_ZC`, `IORING_OP_RECV`, `IORING_OP_RECVMSG`, `IORING_OP_RECV_ZC` in `io_uring_enter`: open | `/proc/sys/net/core/somaxconn` |
| `internet` | Sockets of the internet: TCP and UDP, over IPv4 and IPv6 | `sockets` |  | `AF_INET`, `AF_INET6` in `socket`: EAFNOSUPPORT; `AF_INET`, `AF_INET6` in `io_uring_enter`: EAFNOSUPPORT | `/proc/net/igmp6` |
| `terminals` | Terminals, and pairs of them that a program makes itself |  |  |  | `/dev/ptmx`, `/dev/pts`, `/dev/tty`, `/dev/tty0` |
| `epoll` | Waiting for many descriptors with epoll |  | `epoll_ctl`, `epoll_pwait`, `epoll_create1`, `epoll_pwait2`, `epoll_create`, `epoll_wait` | `IORING_OP_EPOLL_CTL`, `IORING_OP_EPOLL_WAIT` in `io_uring_enter`: open |  |
| `event-fds` | Counters, signals and timers that are descriptors |  | `timerfd_create`, `timerfd_settime`, `timerfd_gettime`, `signalfd4`, `eventfd2`, `signalfd`, `eventfd` |  |  |
| `pidfds` | Processes as descriptors |  | `pidfd_send_signal`, `pidfd_open`, `pidfd_getfd` | `CLONE_PIDFD` in `clone`: EINVAL; `CLONE_PIDFD` in `clone3`: EINVAL; `P_PIDFD` in `waitid`: EINVAL; `P_PIDFD` in `io_uring_enter`: open |  |
| `inotify` | News of changed files |  | `inotify_add_watch`, `inotify_rm_watch`, `inotify_init1`, `inotify_init` |  | `/proc/sys/fs/inotify` |
| `file-locks` | Locks on files, whole or in part |  | `flock` | `F_GETLK`, `F_SETLK`, `F_SETLKW`, `F_OFD_GETLK`, `F_OFD_SETLK`, `F_OFD_SETLKW` in `fcntl`: EINVAL | `/proc/locks` |
| `file-handles` | Files by a handle instead of a name |  | `name_to_handle_at`, `open_by_handle_at` |  |  |
| `ptrace` | Looking into another process and steering it, as a debugger does |  | `ptrace`, `process_vm_readv`, `process_vm_writev` | `CLONE_PTRACE` in `clone`: open; `CLONE_PTRACE` in `clone3`: open | `/proc/<pid>/mem` |
| `seccomp` | Filters for a program's own calls |  | `seccomp` | `PR_SET_SECCOMP` in `prctl`: EINVAL; `PR_GET_SECCOMP` in `prctl`: open | `/proc/sys/kernel/seccomp` |
| `io-uring` | Calls that go through a ring in shared memory |  | `io_uring_setup`, `io_uring_enter`, `io_uring_register` |  |  |
| `sysv-ipc` | Shared memory, semaphores and messages of System V |  | `shmget`, `shmat`, `shmctl`, `semget`, `semop`, `semctl`, `shmdt`, `msgget`, `msgsnd`, `msgrcv`, `msgctl`, `semtimedop` | `CLONE_NEWIPC` in `clone`: EINVAL; `CLONE_SYSVSEM` in `clone`: open; `CLONE_NEWIPC` in `clone3`: EINVAL; `CLONE_SYSVSEM` in `clone3`: open; `CLONE_NEWIPC` in `unshare`: EINVAL; `CLONE_SYSVSEM` in `unshare`: open | `/proc/sysvipc` |
| `cgroups` | Groups of processes with limits, and their files |  |  | `CLONE_NEWCGROUP` in `clone`: open; `CLONE_NEWCGROUP`, `CLONE_INTO_CGROUP` in `clone3`: open; `CLONE_NEWCGROUP` in `unshare`: open | `/proc/<pid>/cgroup`, `/proc/cgroups`, `/sys/fs/cgroup` |
| `rseq` | Short pieces of code that begin again if another thread gets the CPU |  | `rseq` |  |  |

**What can be left out of the build** is a feature with a crate of its own. There is none yet, so there is no switch for it either. The first will probably be the network. It brings all of this:

- one Cargo feature with the name from the list, on the dependency in `carrick-guest-linux`, and one `const` there that says what the build has. No other `cfg(feature)`;
- the default is then everything that the build has. So the payload also says which features somebody has asked for by name, and `Linux::admit` compares them with the build's. If one is missing, the start fails and names it;
- the smallest kernel, without any of them, built and run beside the full one.

**The old carrick's Linux test programs,** 564 in `conformance-probes/` on `old`, are sorted by slice in #4438. **From slice 2 on, a slice names its programs from that table before its code is written,** with fresh records from real Linux on both CPUs, and it closes only when all of them pass. A program is in a slice's list and must pass, or it isn't in the list. There is no list of known gaps.

- **The records are taken as carrick will run the program:** as process 1 of its own PID namespace, because eight programs answer differently there; with `/dev/null` as standard input; with files that root really owns, on a read-only root until slice 6; and with fixed limits.
- **No vDSO, until a timed program needs one.** Every C library falls back to the system call when there is none. Slice 4 brings the clocks and measures: if clock calls alone put one of its timed programs over twice Docker's time, it builds the vDSO, and says so. Until then the seven programs that look for one are under "later", in no slice's list.

**What such a program does before `main`,** traced on real Linux with today's Rust, built static with musl: `arch_prctl`, `set_tid_address`, `poll`, `rt_sigaction`, `sigaltstack`, `mmap`, `mprotect`, `rt_sigprocmask`, `brk`. So slice 2 has `poll` (`ppoll` on arm64) that looks and doesn't wait, and `sigaltstack` that remembers. Waiting in `poll` stays in slice 5. A handler uses that stack from slice 3 on.

Row, S and N numbers are from `lessons.md` sections 6 and 7.

**These programs of the ladder come later than their row,** because they make a call or open a file that the slice of their row doesn't have yet. `execpipe`, for example, calls `nanosleep`. So a slice below closes without them, and they are on the list of the slice in this table. A test compares it with #4438's.

| Slice | |
|---|---|
| **3** | `closedstdio` |
| **4** | `execpipe` |
| **5** | `blockingpipewrite` `futexforkrequeue` `pipelargewrite` `tlbibroadcast` `waitidspec` |
| **6** | `futexpingpong` |
| **7** | `mmapcluster` |

### Speed

**The target:** on KVM and on the Mac, a program takes at most twice as long as on native Linux in Docker. Two things hold it.

**Counts, on every change.** A test does an operation many times and compares the counters of 4.1 with exact numbers. That needs no quiet machine and finds the cause, not only the symptom. A number changes only in the pull request that means to change it, which says why.

**Times, when a slice closes.** Each program runs on carrick and in Docker on the same host, with the same number of CPUs. They take turns, ten times each, and never run at the same moment. A program must take at least a second in Docker, so that starting it doesn't count. The goal is a median ratio of 2.0 at most, for each program by itself. One between 2.0 and 4.0 goes on a list. One over 4.0 gets an issue with its number, and keeps no slice open (owner, 2026-12-31). If the turns differ so much that they don't settle that, the run is no measure. On the Mac, Docker's Linux runs in a VM as ours does. A shared host folder is compared with the same folder shared into Docker.

| Slice | Exact counts | Timed |
|---|---|---|
| **1** | A call that does nothing: no request, switch or flush. A `write` to an idle stream: 1 request, 1 doorbell. All of `hello`: 10 requests | `calls`: 25 million calls that do nothing. `lines`: short lines into a pipe that the host reads |
| **2** | A fork whose child waits for a byte and ends: 10 frames, 1 copied page, 1 copied list of pages, 3 faults, 2 flushes, 1 stack, no request. Each further page costs what SLICE2.md, 2.10 says. A byte through a pipe and back: 4 calls, 2 frames, no fault, flush or request. On one CPU 2 switches and no wake | Fork, exit and wait, also with 1, 64 and 512 MiB in use, and with a child that reads 64 MiB. A byte to and fro between two processes. #4394's 64 MiB program |
| **3** | Opening and reading an image's file: no request. An exec: a fixed number of flushes, and no frame for a page that is only read. On KVM, one trip to the host for each 256 KiB of an image that the machine uses for the first time, and none after that | A short pipeline, again and again. Starting a dynamically linked program |
| **4** | A lock nobody wants: no call. A futex wake: 1 wake. Unmapping what was never touched: no flush | `sort --parallel=4`. A contended lock. Go's allocator |
| **5** | A signal to a waiting thread: 1 wake. `poll` on something ready: no request. A byte to a process that waits at an `epoll` set, and back: 5 calls, 5 copies, 2 frames, no fault, flush or request, with 10 watched and with 1,000 | The stress: work done in a minute. A signal to and fro |
| **6** | `stat`, `open`, create and rename on scratch: no request | `find`, `tar`, a build tree |
| **7** | A round trip on a Unix socket: no request. A key press: 1 request each way | `apt` with local packages |
| **8** | A round trip on loopback: no request. A download: 1 request for each 64 KiB at most | A compile. A download. Loopback HTTP |
| **9** | The table in 4.10 | `git status` on 50,000 files. A compile in the folder |

The counts beyond slice 2 are my predictions. The builder who first measures one puts the true number here, and explains a difference. **Soft CPUs have no such target.** They must finish the first proof, the compile included, inside a limit. We propose that limit to the owner when slice 6 closes, because that is the first slice with a compile-like build on both engines.

**Slice 0. A bare machine.** Two or three people, growing #4400's guest, which already boots on both.
- *Built:* the interface of section 4, compiling with real users; the prototype's code as leaf crates and adapters; the wait primitive (#4403) with objects added. The ladder's missing native results are recorded.
- *Already settled by #4400:* no wake or kick was lost, in 4 million host interrupts on bare-metal x86 and 300,000 on the Mac. A KVM kick needs no signal handler. KVM runs code from a mapped file, and flushes a parked CPU when asked.
- *Still to measure:* copies, hardware-first against held, before slice 2 repairs its first page. On the Mac: code run from a mapped image, and the full million.
- *Stop if* objects need a second way to wake, or some release can't be written without `Drop`. *Everything else has a named fallback.* #4403's verdict on threads is in. Objects have passed too, in 0.8.

**Slice 1. Hello.** At most four builders at a time. `SLICES.md` has the pieces, their order and who comes first.
- *A thin version first:* the toy prints one line through the real kernel, on KVM and on the m4, with two CPUs. It is the first cut of the real crates: loader, memory, kernel, host library, output. What it leaves out stops with a name. Linux's `hello` is the next landing, and then each part is widened. The fake CPU comes beside it, because real KVM and a real Mac are at hand.
- *Built:* the wire's protocol with its model, the kernel lock, spaces, `Transfer`, threads, control thread, streams, trace ring, stall report, the library, the runner. Counters, stack marks and the lints.
- *Faked:* the program arrives as bytes in the launch, every page is mapped up front, there are no time slices, and nobody reads standard input.
- *Must pass:* row 1; a token passed between two CPUs a million times, aimed at the idle gap (S4, N4); exact counts; the embedder starting 1,000 child processes meanwhile; STACK and CLEAN after 2,000 programs; nothing read by hand (BYTES).
- *Stop if* the requests of a system call can't be made constant, or a waiter appears that is neither a thread nor an observer.

**Slice 2. Children.**
- *The plan* is `SLICE2.md`.
- *Built:* faults, copy-on-write, `duplicate`, fork's commit, `execve` of a program that came with the launch (`narrow`, `commit_space`, `reopen`), families, `wait4`, pipes, collections that can fail, address-space rollover, "not yet" injection.
- *A refusal can be out of date.* As soon as two threads share a space, one can touch a page that the other has just mapped, and an Arm CPU without FEAT_ETS2 (`ID_AA64MMFR1_EL1.ETS` below 2) may refuse it (D4.3). So if the mapping allows the access and the entry is there, `resolve` changes nothing and returns `Ok`, and the program tries again. The refusal took the CPU into the kernel, so its next look finds the entry. Sources: the Arm manual (DDI 0487N.a, D8.2.6.1, R_NNFPF) promises the order only with FEAT_ETS2; arXiv 2203.00642 and arXiv 2412.15140. **The kernel's own copy has no such entry between,** so it doesn't go back to the CPU for that page: it moves the bytes through the kernel's window (D4.5). Until 2.1 it asked the CPU again, and needed a barrier for that (#4530).
- *For ordinary static programs:* the x86-64 ones are position-independent (`static-pie`), so the loader picks their place. The first stack tells them where their program headers are (`AT_PHDR`, `AT_PHENT`, `AT_PHNUM`), or they crash before `main`. They have about 440 KB, so the control thread's buffer grew from 64 KiB to 1 MiB, which is as much as one request may name.
- *Descriptor 0* is there and open: the null device, which slice 3 then also finds at `/dev/null`. Without it, Rust's start-up calls `open`, which is slice 3's.
- *Process 1* is the program that was launched, in a container of its own, as with `docker run`. Orphans go to it. A signal from inside its container reaches it only if it has a handler, SIGKILL included, so in this slice none does (pid_namespaces(7)).
- *Faked:* the program still arrives in the launch, and a signal can only kill.
- *Must pass:* its programs from #4438; rows 2 to 6, the pipe programs of row 7, `exitfork` and `subshell`, S1, N6; 1,000 live processes on the Mac; memory running out at every allocation in turn; #4394's program, a 64 MiB process that forks and rewrites all of itself, six times.
- *Parallel:* `mem`; `kernel`; Linux processes; Linux pipes; CPU leaves.
- *Stop if* fork and then touching 64 MiB costs over twice native, even with the child's tables filled at its first read (#4821).

**Slice 3. Programs from an image.**
- *Built:* pack, map, read, names, exec of a file from the image (slice 2 has the rest of exec), two containers on one image. Programs read standard input. The kernel file is built into `carrick-linux`. Child processes of the embedder while an image is mapped. Beside it, a thin version of signal handlers: one thread, and signals that somebody sends (#4825).
- *Faked:* read-only, everyone is root, `/dev/null` is the only device. `/dev/zero`, `/dev/full` and `/dev/urandom` come with slice 6.
- *Must pass:* row 8 without threads, the one-pipeline lines of row 25; different code at a colliding address, 100,000 times.
- *Parallel:* the host side; `files`; Linux exec; Linux paths.
- *Stop if* `files` needs something that only Linux wants.

**Slice 4. Threads.** Closed on 28 December 2026: `SLICE4.md`, section 7.
- *Built:* `clone`, futexes, timers, time slices, stealing, `exit_group`, exec beside siblings, vfork from one of several threads.
- *Faked:* `kill` accepts only SIGKILL.
- *Must pass:* rows 10 to 13 and 18 to 20; S2, S5, S6, S7; S8 with a pipe; S9 without signals; N3, N5, N7, N8.
- *Measured:* contended locks on the real scheduler, with a Go allocation benchmark.
- *Parallel:* scheduler and lock; Linux threads; futexes and time.
- *Stop if* splitting the lock changes any caller outside `carrick-sync`.

**Slice 5. Signals.** Done on 1 January 2027 (#5400). `SLICE5.md` is its plan, as it was while it was built.
- *Built:* the rest of handlers and restart, handlers for a program's own mistakes, job control, interval timers, `poll`, `epoll`, the out-of-memory victim.
- *Processes as descriptors come in one piece:* `pidfd_open`, `waitid` with one, `pidfd_send_signal` and `CLONE_PIDFD` in `clone` and `clone3`. Go tries `pidfd_open` first, and then the others *(Go 1.24's source, in the review of 4.10 on #5146)*. If only some of them were there, it would find a gap. `clone pidfd` and `clone3 pidfd` ask for them.
- *Left over from slice 4* (#5247): `CLONE_FS` for a process, which `clone folder` asks for. `CLONE_PARENT`, `CLONE_FILES` and `CLONE_SIGHAND` come after it (#5694): `clone parent` and `clone shares` ask for them.
- *Faked:* `/proc` has only what row 22 reads. No terminal, no sockets.
- *Must pass:* rows 14 to 17, 21, 22; `killpgz`; S3, S9, S10; N1, N2, N9; a fork storm under a 1 ms profiling timer. Then row 24 without sockets, 30 minutes, twice as many threads as CPUs.
- *Parallel:* what several pieces share came first, in one change (5.F). Then side by side: a program's own mistakes, then signals and threads, then job control (5.2, 5.3, 5.5); `poll` and then `epoll` (5.6, 5.7); the wall clock's gate and then timers (5.W, 5.8); the files under `/proc` (5.10); who ends when memory runs out (5.11). The stress comes last (5.12).
- *Stop if* any stress failure has no explanation.

**Slices 6 to 8. Files, terminals and packages, network.** `SLICE6.md` is the plan of slice 6 (#5819). Scratch counts for its container. It has a byte limit if somebody sets one, answers ENOSPC there, and tells `statfs` the truth (4.11). Slice 8 needs about 2 GiB of guest RAM. The guest sees a made-up DNS server address, and the host side sends those queries to its real one. *Must pass:* 6: rows 9, 25, 27, trace 5. 7: rows 26 and 28, N10. 8: rows 23 and 29, S8, N11, N12. *Parallel:* the lanes of section 8. *Stop if* a family needs a second owner, a shim or a retry, or a mechanism this design doesn't have.

**The network inside the machine comes earlier than slice 8** (owner, 2026-12-30): right after a container's files can be written. It is loopback, ports, listeners and streams with two directions between programs in the machine, all in the guest kernel (`carrick-net`), and it never asks the host. `NETWORK.md` is the plan (#5840). Web servers with their client beside them need it, so do Go's network tests on Linux and Node's own tests on Windows. Slice 8 keeps what crosses to the host: connections to and from outside, published ports, DNS and downloads. Rows and stress tests that need only the inner part may close with it. The order of the first proof doesn't change otherwise.

### The soft engines

**They count only when their CPUs run in parallel** (charter decision 5). Each engine has a builder of its own: x86-64 from slice 1 on, arm64 as soon as 1.7a has landed. Section 8 says what they own.

1. **Import, with the fixes in the first commit that builds.** Copy only what an engine needs, and nothing that was the old kernel's. x86-64 brings #4397's seven, three of them as types: one way to store to guest memory, one "code is changing" state, one "stop every CPU" step. The engine then becomes a `Backend` like the others, and last it is cleaned to our own rules (`SLICES.md` 1.7a to c). arm64 brings #4398's native exclusives and its latest fix: a page's version is read before its code is fetched, not after. With three CPUs racing over a page that was becoming code, and a code change that didn't stop the others, the engine ran stale code 6,157 times in 20,000 rewrites without the fix and never with it. That's under emulation so far. Its slow stores also go through `memcpy`, like x86's bug 6, so they need the one way to store too.
2. **The harness comes with the engine,** and passes in parallel, idle and loaded, before any kernel runs on it. Each bug that we fixed is also a planted mistake, and its row must catch it.
3. **On every ladder program so far, in parallel.** The imported x86-64 engine has a host thread for each CPU, and 1.7b keeps that. So it runs in parallel from its first run with two CPUs. So does arm64's, which was to take turns on one host thread first: #4398 had already made it run in parallel. *What shows it:* in the row `sb_plain`, two CPUs each store and then load what the other stores, with no barrier. Now and then neither sees the other's store. If they took turns, however short, whoever loaded last would see it, so the row fails if that never happens. The planted mistake `CpusTakeTurns` tries it.
4. **Taking turns finds races, and proves nothing.** In an order set by a seed, a failure replays. Either engine may use that, and nothing waits for it.
5. **Fast enough for a compiler.** Calls and returns are about 100 times slower than KVM on x86-64 and 8 to 13 times slower than native on arm64, because each return leaves translated code. We aim for under 10 times on both. The x86-64 half is designed and not built. What counts in the end is the owner's limit for the whole proof (Speed, above).

**What a slice may close without:** any soft lane. A slice closes on KVM and HVF. *Tripwire:* if either engine falls two slices behind this table, the owner hears why.

**What must be true before we claim the first proof,** on all four of KVM x86-64, HVF arm64, soft x86-64 and soft arm64:

- The stress runs 30 minutes, with twice as many threads as CPUs, and no failure is unexplained.
- The shell session, `apt-get install git gcc` from the internet, and the compile all pass, on one commit.
- Each soft CPU has its own host thread, and row 10 shows two of them running programs at the same moment.
- Each engine's own harness passes in that commit, idle and loaded.

Pull requests install from a recorded copy of the package mirror, so that somebody else's server can't turn a lane red. The claim itself uses the real internet.

## 8. How we work on this branch

| Loop | What runs | Where | Target |
|---|---|---|---|
| **Save** | The lane's own tests on the fake CPU, and its loom models. For a soft engine, its harness | any laptop. An engine needs Linux on its own CPU | 1 min |
| **Push** | The lane's ladder programs, on real Linux and then on carrick | Linux: KVM. Mac: HVF | 3 min |
| **Pull request** | The quick set: every test but the slowest, the exact counts among them, and the planted mistakes that the change is about | hosted Linux, with KVM on x86-64, and on arm64 | 10 min |
| **Before a batch** | The full set, if the change touches more than `scripts/quick.list` has: Miri, the soft arm64 CPU, the kernel that ships, and each mistake that the change can reach | the same | an hour |
| **Landing** | All lanes together, with every planted mistake. One batch at a time. `AGENTS.md` names the one case without a batch | KVM, and the Macs | green |
| **Night** | The stress, 30 minutes on each kind of CPU, with new seeds. The ladder on the soft CPUs. The timings, which are only reported | the same | no unexplained failure |

**Not there yet.** A pull request doesn't go by lanes. In the full set it plants the mistakes that its changed files can reach, and all of them whenever that isn't clear (`SLICES.md` 1.0e, #5011). The job `miri` alone takes about 20, and L1 splits it.

- **A batch that fails is split.** Its parts run again by themselves. The healthy pieces land without the one that failed. That one goes back to its lane, and whatever needs it waits.
- **`main` is always green.** No baseline, no list of known failures. A required lane that didn't run is red. Each run includes one program that must fail, and a list of programs that must have run.
- **Linux first.** A program that has never run on real Linux can't be merged as a test.
- **A verdict never comes from a clock,** except the comparison with Docker when a slice closes. The idle check names a hang.
- **One script for the lints,** `scripts/lint.sh`, the same here and in CI (3.1). The tree has no findings.
- **The m4 answers with a status, `mac-m4`,** on every head of `main` and of a slice branch. It counts the tests that ran. No test ran is a failure.
- **One mechanism per pull request,** with the program it makes pass.
- **Planted mistakes stay in the tree.** Each is a hook in the code, and names the test that must catch it. They exist only in a build with `--cfg carrick_planted`, for hosted crates, loom models and bare guests alike. A pull request plants those in the files that it changes, and those that the tests in them must catch, because a test can lose what it caught when only the test changes. Every landing plants all of them.
- **Code checks its own invariants in test builds,** when it lets go of its lock. Then a test only has to cause trouble.
- **No speed-up without a count or a measurement that asks for it.** The plain version lands first.
- **A reviewer's fix is code like any other,** and gets a test and a second look. Where others wait for a piece, review starts at its first draft.
- **Review** is never by the author's own agent. If a second round finds new serious problems, stop and redesign.
- **The interface has one keeper,** the core lane's owner. It compiles against stubs, hosted and for both bare targets, before anyone builds on it. Reading it isn't enough: seven signatures of slice 1 looked right and couldn't be built.
- **Models:** loom runs the real `carrick-sync` and the real ring of 4.8, through one harness, `carrick-model`. It is a corrected copy, because loom 0.7.3 skips orders (#4444). A result says how many orders were tried, and up to which limit. The old explorer comes only for the x86 flush, which depends on what the CPU does and not on Rust's atomics.
- **A checker is checked with cases whose answer we know, before anything rests on it:** a model checker, a lint, a test runner, a script that counts.
- **An import is two commits,** copy then trim. Whoever writes the Linux part may look things up in the old `kernel/src/dispatch`, but its shape is no model (owner, 2026-12-23).

**What we refuse to have:** ledgers, receipts and baselines; checks that read source text; retries; tests that assert a gap; environment switches (`CARRICK_PLANTED` exists only in the build above, which nobody ships); reports in the repository; worker threads in the kernel beyond the control thread; a second way to wait or exit.

### Lanes

A lane is work that goes on beside the others for good, with its own files, tests and planted mistakes. **Until a lane splits off, its work belongs to the slices' own builders.** Names in *italics* don't exist yet.

| Lane | From | Owns | Not without the core lane | It does well if |
|---|---|---|---|---|
| **Core:** scheduling, waiting, memory, and the shared interfaces. Small | now | `carrick-wire`, `-arch`, `-sync`, `-mem`, `-kernel`, `-elf`, `-machine`, the CPU leaves, `-cpu-model`, `-kvm`, `-hvf`, `carrick`, `-kernel-linux`, `-bare`, `-model`, and `carrick-linux-abi`, where other lanes add files of their own. In `carrick-guest-linux`: `args`, `door`, `linux`, `regs`, `load`, `start`, `memory`, `family`, `signal`, `pipe`. In the ladder: the fake CPU, the toy, the runners, `layers.rs`. `scripts/`, `checks.yml` | – | The idle check finds nothing, CLEAN holds, and no trait changes three times after it was settled |
| **Soft CPUs,** one builder for each engine | x86-64: when 1.7b has landed. arm64: the import may start when 1.7a has | *`carrick-soft`, `-soft-x86`, `-soft-arm64`*, with their harnesses | `carrick-machine`'s traits and `GuestRam`; `carrick/src/backend.rs`, which picks the engine | Every row of `carrick-bare`, then every ladder program, in parallel. Never two slices behind the table in section 7 |
| **Files** | slice 3 | *`carrick-files`*, *`carrick-oci`*, `carrick-linux`. In `carrick-guest-linux`: `descriptors`, `files`, `write`, and new files for paths | How a page of an image gets into a space; exec; whatever waits, such as `poll` and pipes | Its programs do what the record of real Linux says. No request for opening or reading an image's file, nor for `stat` or create on scratch |
| **Other syscalls:** sockets, terminals, users and rights, `/proc` | after slice 5 | *`carrick-net`*, and a file for each family in `carrick-guest-linux` | A new kind of wait, signals, process groups | Its programs do what the record says. Its unwritten census calls get fewer in every slice |
| **Kernel speed** | counts: slice 2, by whoever builds 2.10. A lane: after slice 5 | *The ladder's timed programs, their exact counts, and `against-docker`* (1.6b). No kernel crate | Every change to the kernel. It lands them small, one cause each, with the count before and after, and that crate's lane reviews | Each timed program takes at most twice Docker's time, and no count goes up unexplained |

- **Why the others wait for slice 5:** until then each family still changes waiting, signals or threads. From slice 5 on `pipe`, `signal` and `family` can leave the core lane too.
- **NT is no lane yet.** One builder works on it in NT's own repository, and changes nothing in the core before slice 4 has closed (charter; it did on 2026-12-28). What it needs from the core after that goes through the core lane, and gets there without a word about NT.
- **The files lane works ahead.** Slices 4 and 5 have no work on files, so it goes on with slice 6's writable layer. What needs threads or signals there waits for slice 5.
- **Why speed isn't called hardware virtualization:** `carrick-kvm` and `carrick-hvf` are thin. The time goes into exits, flushes and wakes that the shared kernel causes. So this lane overlaps the others most.
- **Interfaces are settled before the work splits,** in a pull request of their own with signatures that compile, as F0 does for slice 2. The core lane's owner is their keeper.
- **Tests, rows and planted mistakes live with their lane,** each in the lane's own files. `SLICE2.md` L1 splits those that are shared today.
- **A new syscall family adds files and edits none,** once one small pull request has given it its place. `SLICE2.md` L1 lists what is in that.
- **`carrick-soft` belongs to the x86-64 builder until 1.7c has landed,** because 1.7b and 1.7c still change it. Until then the arm64 import stays in its own crate.

## 9. Risks and stops, and sizes for planning

The owner doesn't want line counts as targets or limits, and nothing here is one. We stop for broken principles, failed proofs and unexplained failures. These sizes only show where the work is.

The figures come from gVisor, which is Apache-licensed and runs the same kinds of program (code lines at `4641f62`, no tests), with the census beside it.

| Family | gVisor, lines | In the census | Ours, a rough guess |
|---|---:|---:|---:|
| Numbers, structures, signal frames | 5,100 | | 2,500–3,800 |
| Processes, groups, credentials, limits | 8,100 | 44 calls | 3,200–4,800 |
| Signals and job control | 1,900 | 6 calls | 2,000–3,000 |
| Futexes, clocks, timers, scheduling | 2,900 | 10 calls | 1,300–2,200 |
| Memory calls and program loading | 2,700 | 8 calls | 1,400–2,200 |
| Descriptors, pipes, file calls, paths, mounts, locks | 12,100 | 67 calls | 5,000–7,500 |
| `poll`, `epoll`, event descriptors | 1,500 | 11 calls | 1,000–1,600 |
| `/proc`, `/sys`, `/dev` | 8,200 | 42 paths | 1,300–2,400 |
| Terminals | 1,700 | 9 `ioctl`s | 1,500–2,200 |
| Sockets, with `carrick-net` | 7,600 | 13 calls | 4,800–8,000 |
| Scratch files, overlay, image reader | 8,500 | | 3,500–5,500 |
| **Linux side** | **60,300** | | **27,500–43,200** |

More than half of the new work is the Linux side. The census counts calls and not their corner cases, so expect the upper ends.

### The riskiest guesses, in order

| | Guess | Evidence so far | If it fails |
|---|---|---|---|
| 1 | The Linux side needs no mechanism that this design lacks | The census: 165 calls and 42 paths, all placed in a slice | Stop and design it. No shim |
| 2 | The one way to wait is right, for threads and for objects | #4403's and 0.8's scenarios hold in every order that our corrected loom tries, up to their limits (#4444). Miri, 1.4 billion waits on the m4, the storms and 168 million sequences of operations don't rest on loom | Fix it before anything uses it |
| 3 | One kernel lock lasts until slice 4, and contended sleeping locks are fast enough | On OS threads, trying briefly first came to 0.7 to 2 times `std` for a 1.7 µs hold, and 1.2 to 8 times for a very short one | Split the lock early, or add the offer (6.3) |
| 4 | HVF runs code from a mapped file | It does, on an M4, and KVM on bare metal | Read the image into RAM |
| 5 | Fork with empty child tables is cheap enough | None | Fill the tables at fork |
| 6 | The soft engines are correct in parallel inside a real kernel, and fast enough for `gcc` | With the fixes, x86 passes every row on one machine. arm64 passed on two, before its newest fix. Calls are far too slow | The proof waits for them. Slices don't |
| 7 | Guest sockets over host sockets act like Linux | None. A prototype runs before slice 8 | A packet stack |

### How this redesign could fail

| How | Tripwire |
|---|---|
| **Second-system syndrome** | A type, a rule or a kind of wait has no user in the current slice |
| **Linux's breadth swallows us** | A slice's list of unwritten census calls stops getting shorter |
| **The old split returns** "just this once" | A request that names a thread, signal or wait |
| **One lock becomes permanent** | Slice 5 closes with it still over the 10% mark |
| **Tests share the code's misunderstanding** | The stress fails in a way no ladder program shows. Add a program |
| **The interface keeper becomes the queue** | Three changes to one trait after slice 1 |

## 10. What was decided

The owner approved this design on 2026-12-22. The charter records each decision.

| | Decision | Compared with my recommendation |
|---|---|---|
| 1 | **Go.** Slice 0 starts now. Slice 1 waits if #4403 finds a flaw in the waiting mechanism | as proposed |
| 2 | **The first proof is the full one:** the thread stress, a real Debian shell, `apt-get` from the internet, then compile and run. Slice 7 is a milestone | stricter: I proposed ending at slice 7 |
| 3 | **Soft CPUs count only when they run in parallel.** Taking turns is a building stage. They don't hold up a slice | stricter: I proposed counting turns |
| 4 | **A host edit shows at every `read`, `stat` and `open`,** even in an open file. Only a mapped page may stay old | stricter: I proposed `open` and `stat` |
| 5 | **An embedder may abandon a hung folder,** by explicit choice, never by a timer | as proposed |
| 6 | **Network first, then host folders** | as proposed |
| 7 | **The m4 belongs to this branch first.** The old carrier's lane shares it | as proposed. We have no M1, so its paths are tested only by pretending |
| 8 | **An embedder limits memory** and doesn't supply it | as proposed |
| 9 | **Line counts are neither targets nor limits.** What matters is keeping to our principles | the design had used them as stop conditions |
| 10 | **At most twice Docker's time,** on KVM and the Mac. Counts block every change. Times are measured at the close of a slice and block nothing | I had only a few limits, for single programs |
| 11 | **Soft CPUs finish the proof inside a limit,** set from measurements | I proposed under 10 times native for calls |
| 12 | **NUMBER, BYTES, STACK and CLEAN** join the rules, and tools catch the habits of 3.1 | new |
| 13 | **Pull requests start from `main`,** but for one that needs another open one: that goes on top of it, as a stack (owner, 2026-12-27; `AGENTS.md`). At most four builders at a time | I had planned seven at once |
| 14 | **macOS 15 stays the promise,** though we have tested only macOS 27 on an M4 | I had asked whether to narrow it |
| 15 | **Slice 9 decides** how live folders and the speed target fit together | I had asked now |

## 11. Not now

- **Host side:** folders (slice 9), and events for host edits. Packet networking, ping, raw sockets. Giving memory back. On a Mac that works only by unmapping and mapping again, which leaves a hole in the guest's view for about 15 µs per 2 MiB, so the kernel must hold the memory back until the host answers. Core files, a live debugger. A second machine on a Mac. Strict caching of live files, which Linux's file leases might allow and macOS can't.
- **Kernel:** `unshare` and `setns`, though each container has its own namespaces from the start. POSIX timers, which nothing in the census uses. Limits beyond scratch, freezing, huge pages, swap, `ptrace`, kernel preemption.
- **How many processes there may be:** `RLIMIT_NPROC` isn't for root on Linux, and every program here is root. So a program can set it, and it holds nobody. Whoever brings users also has to count for it, threads too. A container's own limit, which Linux has as `pids.max`, is `Launch::most_threads`: whoever starts a container can limit its threads and processes, as with Docker's `--pids-limit`. The host says it with `LaunchSpec::most_threads`. Who counts is as on Linux (`task_limit`): also a child that has ended, until somebody has waited for it. If nobody sets a limit, the limits are the machine's memory, and 32,704 places for the stacks that running processes need in the kernel, for all containers together. So one container that forks without end can use up the memory of the others.
- **Programs aren't put at a random place.** Linux moves its stack, its mappings and any program that can go anywhere, so that nobody can guess an address. Here each is at the same place in every run. So a run that fails can be repeated exactly, and an attacker who finds a mistake in a program knows its addresses. Carrick promises no security today. Nothing may depend on these places.
- **Tested only on an M4 with macOS 27.** The charter promises macOS 15 and later, and the owner keeps that. An M1 has fewer address bits and perhaps 8-bit address-space ids, and nobody has run this there.
- **Machine:** KVM on arm64, since we have no machine to prove it on. Snapshots, `/dev/kvm` for guests, bhyve, Windows hosts.
- **Also:** changes for NT in the core before slice 4 closes (it did on 2026-12-28), but for the trial after slice 2 (#4699). One builder works on NT in its own repository until then, as the charter says. 32-bit NT programs would change the x86 leaf. The LTP and language test suites. A C interface.

## 12. Answers to the critique

| | Answer | Where, or why |
|---|---|---|
| F1 release from `Drop` | Adopted | RANK. Releases take `at`; turns are closures; the queue empties before every switch |
| F2 256 address-space ids | Changed: the number is wrong here | The M4 gives 16 bits, and 300 ids were told apart. An M1 may give 8, so the leaf rolls over anyway |
| F3 allocation can't fail safely | Adopted | ALLOC. Our own collections, plus injection |
| S1 fork starved by a timer | Adopted | 4.6. Only a kill or a group signal restarts it |
| S2 stale instructions on Apple | Changed: moot on the M4 | Its cache is physically indexed. The leaf checks at boot, for chips where it isn't |
| S3 observers have no contract | Adopted | 4.4. One mechanism with threads, seen by the idle check |
| S4 Linux undercounted | Adopted | Section 9, from gVisor and the census. Its own guess was too high |
| S5 one lock per space for copies | Adopted, and I changed sides | The CPU's copy goes first. Table pages live as long as the space. Slice 0 measures |
| S6 convoys on handed-over locks | Changed | 6.3. Try briefly, then queue. Never a free lock with a sleeper |
| S7 scratch has no limit | Adopted in part: it's counted, and whoever starts a container can set a limit (owner, 2026-12-29) | Slice 6 |
| S8 soft on the critical path | Changed by the owner | Soft never blocks a slice, but the proof needs it in parallel (section 7) |
| S9 exit gives up, or can't be killed | Changed | 4.6. A reserve of frames, since the thread waiting for memory may be the one that must exit to free it. Waits for the host come only in slice 9 |
| S10 an embedder that forks | Adopted | `Backend::ram`, tested in slice 1 |
| S11 DNS on loopback | Adopted | Slice 8 |
| M1 a droppable wake | Adopted | `post` wakes the CPU itself |
| M2 futex check retries | Problem adopted, fix refused | 6.3. It loses a wake |
| M3 `try_now` | Adopted | Injected; for non-blocking calls only |
| M4 tokens are run-time checks | Adopted | Section 3 now says *check*, not *type* |
| M5 backends can stop time | Changed | My claim was wrong and is gone. The time page works the same everywhere, so it stays. After a pause each alarm fires early once and is set again |
| M6 hole in the phase table | Adopted | Narrowing → Ending when the lone thread dies |
| M7 a wake as late as the host | Accepted | Late, never lost. The worst host wake in #4400's Mac run took 21 ms |
| M8 `ready` reading others' state | Adopted | The parent's record holds its own copy of a child's group. One test per such state |
| M9 no context when idle | Adopted | Drain points. Destructors never sleep |
| M10 three reaches of a failure | Adopted | The machine stops |
| M11 `Racy` still races | Adopted | 4.1 |
| M12 `kill`, `wait`, then read | Adopted | 4.9. Two events |
| M13 256 descriptors on a Mac | Adopted | The command line raises its own limit. Embedders are told |
| M14 owners on links | Moot for images | The packed file holds them. A link in a host folder gets the mount's default |
| M15 change time, not modify time | Moot | Nothing is trusted because of a time any more (4.10) |
| M16 `run` can't be cancelled | Adopted | 4.9 |
| M17 splitting private pages | Adopted | 4.5. Private futexes key on space and address |
| M18 exits inside the host kernel | Adopted | Counted from KVM's own statistics |
| M19 loom's limits | Adopted, and there was one more (#4444) | The ring uses the full fence, which our corrected copy handles as the C++ standard does. What that copy still leaves out is in its `WHAT_WE_CHANGED.md`. The explorer comes over for the x86 flush |
| M20 copy-up under a mapping | Refused | 6.3 |
| Simpler design | Taken, except dropping the ranks | 6.2 |
