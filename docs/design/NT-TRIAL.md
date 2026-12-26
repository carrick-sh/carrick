# The NT trial (#4699)

**The plan for one small Windows program beside a Linux one, right after slice 2.** It isn't about Windows. It is there to find where the neutral core is shaped like Linux by accident, while that is cheap to mend. "D4.7" is section 4.7 of `docs/design/DESIGN.md`. NT is the family of kernels that Windows runs on.

**What I looked at.** carrick's `main` at `759721042f`, and carrick-nt at `7c09679`. Slice 2 wasn't finished there. Line numbers are from those commits.

**How far to trust a statement.** *(code)*: I read it in the code. *(docs)*: a public page of Microsoft's says it, and section 9 has the pages. *(inferred)*: I concluded it, and nobody has tried it. *(ask)*: only real Windows can say, and section 7 has the question. **I built nothing and ran no test. No signature here has been compiled.**

**Clean room.** No source of Wine, ReactOS or Windows, no leaked, decompiled or disassembled code. Only Microsoft's public pages, and what our own programs did on real Windows. Nothing of Microsoft's goes into a repository. If a builder finds that a step needs a fact from anywhere else, the step stops and the question goes on the list in section 7.

## 1. What will work

**`hello_console.exe` prints `Hello, Carrick NT!` and ends with 0, on carrick's own kernel, on x86-64 with KVM. In the same machine, at the same time, Linux programs do exactly what they do without it.** An embedder starts both with the same call.

The second result matters more: **a list of what in the core had to change, what should change later, and what fitted as it was.** Section 3 is its first version, from reading. The trial finds out what reading missed.

## 2. What the program really needs

### 2.1 The program

It is ours: one freestanding Rust file in carrick-nt, `crates/carrick-conformance-nt/fixtures/hello_console/src/main.rs`. It has no C library. It imports three functions, all from `KERNEL32.dll` *(code; a census test checks it)*:

| Import | What it does with it |
|---|---|
| `GetStdHandle(STD_OUTPUT_HANDLE)` | asks for its output |
| `WriteFile(output, 20 bytes, &mut written, null)` | writes the line, and never looks at the result |
| `ExitProcess(0)` | ends |

It imports no API sets, reads no TEB, PEB or shared page itself, and has no thread-local data. All of that is the business of its libraries.

### 2.2 What our recordings say, and what they don't

`tests/oracle/receipts/hello_console.json` holds what real Windows did: Windows Server 2025, build 26100.33438, in a Nano Server container. **It has the standard output, the standard error (empty), the exit code (0), and the hashes of the source and of the program. It has no system calls**, no handle values, no registers and no memory. So nobody can read from our recordings which calls the real libraries make. We don't need to know, because of 2.3.

Two more things about it:

- **The program that was recorded isn't in the repository.** `.gitignore` leaves out every `*.exe` and `*.dll`. A new build may not have the recorded hash, and then the recording is of another file.
- Its output went into a pipe, not to a console window. The trial has a stream there too, so that fits.

### 2.3 Whose libraries run: ours

Somebody has to be `KERNEL32.dll` and `ntdll.dll`. **It has to be our own small ones, and carrick-nt has them.** Microsoft's are out for three reasons, and each is enough:

1. **Their license.** The terms of Windows Server 2025 say that you may not "use the software's files and components within another operating system or application running on another operating system", nor "publish, rent, lease, lend, or copy the software" *(docs)*. The container image may only be used on a licensed Windows, and nobody may "reverse engineer, decompile, or disassemble" it *(docs)*. So this isn't only about publishing. **Even a private run of their DLLs on carrick is against those terms, as I read them.** I'm not a lawyer.
2. **Their system call numbers aren't documented**, and I know no public page that has them. Finding them means looking into the DLL, which the clean room forbids.
3. **What they expect at their start isn't documented either**: large parts of the PEB, the TEB and the shared page, the API set table, and what the kernel calls first.

**This is the largest fact about NT on carrick, and it isn't about the kernel: every library function that a program uses would have to be written by us.** See question 1 for the owner.

With our own libraries the edge between program and kernel is ours too. The service numbers are ours (`NtServiceId` in `carrick-nt-abi`: 1, 2 and 3), and no program ever sees them, because programs call functions of DLLs.

### 2.4 What our libraries need from the kernel

| | From where | How well is it known |
|---|---|---|
| GS base points at the TEB | `GetStdHandle` reads `gs:[0x60]` | *(docs)*: `GS.base` is "fixed(TEB)", and the PEB's address is behind twelve pointers, so at 0x60 |
| The PEB has the address of the process parameters at 0x20 | the same | *(docs)* |
| The three standard handles in the parameters, at 0x20, 0x28 and 0x30 | the same | **Not on any public page that I found.** The page calls those bytes "reserved". They are private between our loader and our DLL, so any place would do |
| Arguments in RCX (moved to R10), RDX, R8, R9, then on the stack behind 32 spare bytes | the stubs of our `ntdll` | *(docs)* for the calling convention. That the first is in R10 is our own choice, forced by the CPU: `SYSCALL` overwrites RCX |
| `NtWriteFile` with nine arguments, and a status block of 16 bytes that it fills in | `WriteFile` | *(docs)* |
| `NtTerminateProcess(handle, status)` | `ExitProcess` | *(docs)* |
| x87 control word: all exceptions masked, **double precision**. MXCSR: all masked | nobody in this program | *(docs)*. The first makes the word 0x027F, and a Linux program starts with 0x037F |
| The stack pointer is a multiple of 16 before each `CALL`, with 32 spare bytes above | every function | *(docs)* |

**Not needed:** the shared user page, API sets, the loader's list of modules, thread-local storage, exceptions, a heap, a second thread, files, the registry.

## 3. The seam: what fits, and where the core assumes Linux

### 3.1 The findings, most important first

**S1. A thread pointer that `load` sets is wiped. It blocks the trial.** `Cx::load` calls the personality's `load` and *afterwards* resets the vector registers and the bases of FS and GS (`carrick-kernel/src/thread.rs:298` and `306-308`) *(code)*. A Linux program starts with both bases 0 and sets FS itself later, so nobody noticed. An NT program must find its TEB behind GS at its first instruction, and 0x027F in its x87 control word. *The change:* reset first, then call `load`. It is right for both, and better for Linux too: until now, a `load` that looked at `cx.extra` saw the last program's registers.
Is it safe if `load` sleeps? Yes *(inferred from the code)*: the thread's space is set before `load` runs (`thread.rs:167, 192`), and whoever has a space gets these registers saved and loaded around a sleep (`sched.rs`, `step_aside`).

**S2. A kernel file can only be built inside carrick's own `crates/`.** `build/kernel-file.rs` finds the linker script at `../<leaf>/kernel.ld` beside the package that asks *(code)*. NT's code lives in another repository, so its kernel file can't be linked. *The change:* the CPU leaf says where its script is (N1). It isn't Linux's shape. It is the shape of "there is only one repository".

**S3. A mapping has only Linux's two ways to say where.** `NewMapping::at` is `None`, "you choose", or `Some`, "here, and whatever was there is gone" (`carrick-mem/src/space.rs:1264`) *(code)*. That is `mmap` with and without `MAP_FIXED`. Missing are:
- *a multiple of 64 KiB*, for NT's placement. `Layout::gap` takes the lowest free page (`space.rs`, `fn gap`);
- *here, but only if it's free*. NT can't reserve what is reserved *(docs)*. **Linux needs it as well**, for `MAP_FIXED_NOREPLACE` in mmap(2);
- *which mappings came from one request*. NT gives a region back whole, by its first address *(docs)*, even after parts of it were changed. Our list splits a mapping there and forgets.

`core.md` 10.5 says that the core has "`Reserved`; an alignment argument; the mapping's tag". **Only the first is there.** The trial's program doesn't need the others, because it chooses its own places. N6 mends the first two if there is time.

**S4. Memory is promised, not counted.** A page comes with its first touch, and if there is none the program ends as `OutOfMemory`. Linux does that by default. NT charges memory when it is *committed* *(docs)*, so a program hears "no" from its call and never dies of a touch. The core has no such count. `core.md` 10.5 lists "commit limits" as left out. Not for the trial.

**S5. Somebody who ends another process can't say with which code.** `Process::end` always gives 0 (`process.rs:72`), and the host's side refuses any other code with `Killed` (`carrick-wire/src/command.rs`, `News::like`) *(code)*. On NT the killer chooses the code. A process's *own* 32 bits do arrive whole: nothing between the kernel and `Running::wait` cuts them. The limit of 8 bits is only in `carrick-linux-abi/src/status.rs`, where it belongs. *No change now:* slice 2's plan for signals (its piece 2.7) lets the victim end itself with a noted reason, and NT can do the same.

**S6. The typed door is Linux's.** `arguments!`, and the copies in and out that end a program when a page has no memory, are in `carrick-guest-linux/src/args.rs`, with `Errno` inside. `clippy.toml` forbids `UserRange::new` in guest code and points at them. The toy has a second, smaller version (`carrick-ladder/src/toy.rs:106`), and NT would write the third. The part that both share is small: copy a record, and tell "bad address" from "is dying". *No change before the trial.* The trial writes the third one, and its report says whether the three have enough in common to move down.

**S7. The CPU leaf forgets which interrupt a program asked for.** `int n` arrives as `GeneralProtection` without a number (`carrick-cpu-x86/src/trap.rs:26-28`, and its test) *(code)*. `core.md` promises the number as data. Programs for Windows end themselves with `int 0x29` when they find that they are broken *(docs)*, and the kernel has to know that number. Linux gives SIGSEGV for all of them, so nobody missed it. Later: carry the CPU's error code along.

**S8. Nobody compares a kernel file's list of personalities with what it adds.** The note names them, `kinds.add` adds them, and they are two lists *(code)*. If they differ, a launch fails with `NoPersonality`, or a kernel knows more than it says. Nor does `System` tell an embedder what is in the file. `Kinds::add` doesn't notice the same name twice. With one personality that hardly mattered. *For the trial:* a test in carrick-nt. A better home is a question for later.

**S9. Words.** `carrick/src/api.rs:278` explains `stdout` as "descriptor 1, if it is a Linux program". `StartError::SharedPage` says "Linux may run it". `carrick-wire/src/end.rs:20` says what the code means for a Linux program. No behaviour hangs on them. Mend them when somebody is there anyway.

### 3.2 Every place where a personality meets the core

| Meeting place | What NT needs from it | Fits? |
|---|---|---|
| `ThreadRole::syscall(cx, imm)` | the number in EAX, four arguments in registers, the rest from the stack | **Yes.** All registers are saved, R10 too. The stack is read with a `Transfer`, like any user memory |
| `cx.regs()`, `UserRegs::start(pc, sp)` | RIP, RSP, and RCX for one argument | Yes, every field is public |
| `cx.extra(..)` | GS base, x87 control word | **Only after S1.** The leaf saves, loads and switches GS base, and has a test for it (`carrick-bare/guest/x86_probes.rs`) |
| `ThreadRole::trouble(cx, t)` | the address and the kind of access, for an exception record. If it returns, the program runs the same instruction again, which a growing stack needs | Yes, but for S7 |
| `ThreadRole::attention`, alerts | later: APCs and suspension | Not used in the trial |
| `ThreadRole::ending`, `ProcessRole::ending` | close the handles | Yes |
| `ProcessRole::ask(Interrupt / Finish)` | Ctrl+C. NT starts *a new thread in the process* for it *(docs)* | Not in the trial: it can't be asked, only killed, like the toy. Later it needs threads that the kernel starts |
| `oom_weight`, `audit`, `describe` | a number, laws of its own, a line for a stall report | Yes |
| `Personality::admit` | makes process and thread together | Yes for a launch. NT creates a process *first* and threads later, and a process here always begins with its thread (`process.rs`, `Kernel::launch`). `Members` has one until slice 4 |
| `Personality::load` | runs on the new thread, fills the new space | Yes |
| `Launch::payload` | anything, up to 1 MiB with the command | Yes for this program. Real ones are larger, and so are Linux's: it is the same gap |
| `Launch::stdio` | three handles. `None` means "every write works" | Yes. It is what NT's `NUL` does |
| `cx.fork`, `narrow`, `commit_space`, `Loan` | nothing | They don't disturb. They are there for `fork` and `exec` only |
| `cx.end_process(End)` | 32 bits | Yes. `Faulted` takes the exception's code |
| `Process::end(Kill)` | the killer's code | S5 |
| `Container` | everything ends with the first process | Yes for a container. On NT the end of a process doesn't end its children *(docs)*, and here that is still so among all but the first |
| `Space::map`, `protect` | given places, rights, zeros | Yes for the trial. S3 and S4 later. Reserve is `Mapped::Reserved`; commit is a private mapping over a part of it; decommit is `Reserved` over that *(inferred)* |
| `Rights` | no "write only", and "every mapped page can be read" | Yes, x86-64 can't do more. `None` is NT's "no access". A guard page has no counterpart |
| `UserVa::LOWEST`, `END` | nothing below 64 KiB; the 47-bit half | Yes. The reason given for `LOWEST` is Linux's, and the value is right for both |
| `Stream::write` | all bytes, however many | Yes, in a loop, as the toy does. The errors have neutral names |
| `S::count(UnknownCall)` | the same count | Yes |
| `End`, `How`, `StartError` | see S5 | Yes |

**What this says about the design:** the roles, the streams and the ends hold. What leans towards Linux is the address space (S3, S4) and how a process comes into being. carrick-nt's design document asked the old kernel for four things. Three of them are there now: a thread pointer of any kind (after S1), arguments from the stack, and reserve and commit. The fourth is S2.

## 4. Two personalities in one machine

**Who chooses?** The embedder, for each program: `LaunchSpec` carries the personality's name. The kernel looks the name up once (`process.rs`, `Kernel::launch`), and from then on each thread carries its own role. Nobody asks again. A Linux program can't start an NT one: the design has `execve` of such a file answer ENOEXEC until NT is real work (`core.md` 10.4).

**How is the kernel built?** A kernel file is a small crate that names a CPU and its personalities. The one with both is a new crate in carrick-nt:

```rust
fn kernel_main(record: &'static BootRecord, cpu: CpuId) -> ! {
    RECORD.store(ptr::from_ref(record).cast_mut(), Relaxed);
    run::<X86>(record, cpu, |kinds, at| {
        kinds.add(at, Linux::default())?;
        kinds.add(at, Nt::default())
    })
}
static NOTE: ElfNote = note([LINUX, NT, NOBODY, NOBODY]);
```

carrick's own kernel file for Linux doesn't change, and there is nothing of NT in it, because carrick's workspace never depends on carrick-nt.

**What does an embedder write?**

```rust
let machine = Machine::new(System::from_kernel_file(both), within)?;
let linux = carrick_linux::Program { file: elf, args: vec![c"hello".into()], ..Default::default() };
let nt = carrick_nt::Program { file: exe, command_line: "hello_console.exe".into() };
let keep = Stdio::Captured { most: 4096 };
let one = machine.run(LaunchSpec { stdout: keep, ..linux.into() })?;
let two = machine.run(LaunchSpec { stdout: keep, ..nt.try_into()? })?;
assert_eq!(two.wait_with_output()?.stdout.bytes, b"Hello, Carrick NT!\r\n");
```

**What can a Linux program see of it? Nothing by name.** Each launch has a container of its own. Process numbers, families and signals are Linux's own tables, and an NT process is in none of them. It has another address space and other streams. What it can notice is what any neighbour does: its CPU is busy, and memory runs out sooner. N4 tests that.

## 5. A thin version first

**The path.** The embedder's crate reads the three PE files *on the host*, with the loader that carrick-nt has. It lays them out, resolves the imports, adds a stack, a TEB, a PEB and the parameters, and sends a finished picture of the program's memory: a list of parts, each with a place, rights and bytes. In the kernel, the NT personality maps the parts, points GS at the TEB and starts at our `ntdll`, which calls the program. The program calls `WriteFile`, our DLL makes system call 2, and the line goes into the stream. `ExitProcess` makes system call 1.

**Why is the file read on the host?** Because the trial is about the core, and reading a PE file never touches it. The loader needs an allocator and slices by hand, so our lints would refuse it in the kernel. *What it costs:* a Linux program's file is read in the guest, and this one in the embedder's own process. **That is fine for a program that we built ourselves, and not for anybody else's.** Before real work on NT, the reader has to move into the guest and do without an allocator. The list of parts stays, as what the reader hands to the mapper.

**The first step inside it** needs no PE file at all: a payload with a handful of our own instructions that reads `gs:[0x30]`, compares, and ends with a code. It shows S1 fail, and then pass.

**What widens it:** a crowd of Linux programs beside it; programs that look at their first registers, end with wide codes, return from their entry point, or fault; and then memory in NT's shape.

## 6. The pieces

One builder does them in this order. N0 is in carrick-nt and N1 in carrick, so they share no file. **N0 may be done before slice 2 ends, if a builder is idle** (the issue allows it). Nothing else may.

| Piece | What | Repository | Needs |
|---|---|---|---|
| **N0** | carrick-nt stands on its own feet: tests that run, and programs that are there | carrick-nt | nothing |
| **N1** | Two neutral changes in the core: S1 and S2 | carrick | the end of slice 2 |
| **N2** | The payload, and the crate that makes it | carrick-nt | N0 |
| **N3** | **The personality, and the kernel file with both: the first line** | carrick-nt | N1, N2 |
| **N4** | Beside Linux | carrick-nt | N3 |
| **N5** | Four more programs of our own, against real Windows | carrick-nt | N3, and recordings |
| **N6** | Memory in NT's shape, *if time is left*: S3 | carrick, then carrick-nt | N3 |
| **N7** | The list | the issue | always |

**Rules for the crates in carrick-nt that run in the kernel.** They follow carrick's rules although no tool there checks it: `no_std`, no allocator, no bare numbers in a signature without a reason, user memory only through `Transfer`. Copy `clippy.toml`, the workspace's lints, the profiles `release` and `checked`, and the toolchain's version. Say in each copy where it is from. An outside workspace can't inherit any of them.

### N0 carrick-nt stands on its own feet

**What is there** *(code; counted by reading)*:

| Crate | Use |
|---|---|
| `carrick-pe-loader` | **As it is, on the host.** Doesn't depend on carrick. `PeLoader::load` gives a plan, and `MappingPlan::apply_to_buffer` writes sections, relocations and imports into a flat image. `ProcessMemoryImage::build` makes TEB, PEB and parameters |
| `carrick-nt-abi` | **As it is.** Handles, status codes, service numbers, records. Its comments give Microsoft pages as the source of offsets that aren't on them (2.4). Mend that |
| `carrick-ntdll`, `carrick-kernel32` | **As they are.** More than the trial needs |
| `carrick-conformance-nt` | The recordings, the comparison, the census. As it is |
| `carrick-personality-nt` | **Not usable.** It is written for the old kernel's seam and gets seven crates from there. What it knows is in N3 |

**Do its tests run without a Windows build?** Without *Windows*, yes: every program is cross-built on Linux by Rust, with LLVM's `lld` and `llvm-dlltool`. Without *building* them, mostly no:

- 22 tests need such a program. Six build it themselves. **16 only look for the file, and fail if nobody has built it before.** 14 of those are the issue's 14, in `adversarial_tests.rs`.
- **Two pass without having seen anything:** `proptest_mutated_pe_fixture_never_panic` if the file is missing, and `test_llvm_readobj_cross_check` if the tool is.
- Even the loader's tests fetch the old carrick first, because the workspace includes the old personality.
- There is no CI in that repository. Nobody has said there when a test last ran.

**Steps.**

1. Remove `carrick-personality-nt`. Git keeps it.
2. Add a toolchain file, with carrick's version and the target `x86_64-pc-windows-msvc`.
3. Keep the built programs in the repository, as carrick's ladder does with its own: `programs/hello_console.exe`, `programs/ntdll.dll`, `programs/kernel32.dll`, with an exception in `.gitignore`. They are our own code. A command builds them (`xtask programs`), and a test builds them again and compares.
4. All 16 tests read the kept file. The two silent ones fail if they see nothing.
5. Compare the kept program's hash with `binary_hash_sha256` in the recording. If it differs, the director records again with the kept file. *Until then the judge has judged another program.*
6. Give the TEB, PEB and parameters honest comments: "from Microsoft's page", with the page, or "ours, between our loader and our DLLs".
7. In `ProcessMemoryConfig`, the default handles are -10, -11 and -12. Those are *arguments* of `GetStdHandle` and no handles. The trial passes real ones.

*Tests.* All that are there. `the_recorded_program_is_the_one_we_keep`. *Planted* (by hand here, as there is no runner yet): take the program away, and each test that reads it fails.

*Done when* `cargo test --workspace --locked` passes from a fresh clone, without the old carrick, and the report says how many tests ran.

### N1 Two neutral changes in the core

Two pull requests in carrick. Neither says a word about NT. Both stand on their own, whatever becomes of the trial.

**N1a. A thread pointer that `load` sets stays (S1).** *Files:* `carrick-kernel/src/thread.rs`, `carrick-kernel/src/mistakes/thread.rs`, the ladder's rows for families, `src/kernels/family.rs` and `tests/kernel_family.rs`.

```rust
fn load(&mut self, kind: &dyn Personality<S>, what: Launch<S>) -> bool {
    // Before the personality, because it may set a thread pointer or a rounding mode.
    if !wrong!(NewProgramSeesOldVectors) {
        S::A::load_extra(&Default::default())
    }
    let loaded = kind.load(self, &what);
    if wrong!(TheResetComesAfterTheLoad) {
        S::A::load_extra(&Default::default())
    }
    // as before
}
```

If slice 2's `execve` (`commit_space`, not written yet when I looked) resets these registers too, it has to follow the same order.

*Tests.* A new row, `a_load_sets_a_thread_pointer`, on both CPUs, 200 rounds like its neighbours: a personality of the rows sets a thread pointer and a vector register in `load`, sleeps once *in* `load` while another program uses the CPU, and its program finds both. The row has `thread_pointer(extra)` for both CPUs already.

*Planted.* `TheResetComesAfterTheLoad`: the new row notices. `NewProgramSeesOldVectors` is still noticed by `a_program_keeps_its_registers`.

*What a Linux program costs* doesn't change: one reset for each start, as before. The ladder's counts say so.

**N1b. A kernel file can be linked from outside (S2).** *Files:* a `build.rs` and one line in `Cargo.toml` for each CPU leaf, and `build/kernel-file.rs`.

```rust
// carrick-cpu-x86/build.rs, with `links = "carrick_cpu_x86"` in Cargo.toml
println!("cargo::metadata=script={}/kernel.ld", env::var("CARGO_MANIFEST_DIR").expect("Cargo sets it"));
// build/kernel-file.rs, and the build script of any kernel file elsewhere
let script = env::var("DEP_CARRICK_CPU_X86_SCRIPT");
```

Cargo's book says that it hands such a line to the build scripts of immediate dependents, and every kernel file depends directly on its leaf *(code)*. That it also does so for a dependency of one target only, as these are, is *(inferred)*. Try it first of all. *If it doesn't work:* carrick-nt's build script asks `cargo metadata` where the leaf is. That needs no change in carrick.

*Tests.* Every kernel in the ladder is built through it. A name that is missing stops the build with a sentence, and not with a linker's error.

*Done when* both are on `main`, with all of carrick's checks, on x86-64 and on arm64.

### N2 The payload, and the crate that makes it

*Files:* `crates/carrick-nt-payload` (`no_std`, both sides use it, depends on `carrick-wire` and `carrick-arch`), and `crates/carrick-nt` (the embedder's, depends on `carrick`, `carrick-pe-loader` and the payload).

```rust
/// A program that is ready to lie in memory. One definition for both sides.
#[derive(Clone, Copy, Debug)]
pub struct Image<'a> { pub start: Start, /* a cursor at the first part, and how many there are */ }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Start {
    pub pc: UserVa,
    pub sp: UserVa,
    /// What `pc` gets as its one argument: the program's entry point.
    pub entry: UserVa,
    /// The thread's block, which GS points to.
    pub thread: UserVa,
}
#[derive(Clone, Copy, Debug)]
pub struct Part<'a> {
    pub pages: VaRange,
    /// `None`: nobody may touch it.
    pub rights: Option<Rights>,
    /// They go to the front. The rest is zeros.
    pub bytes: &'a [u8],
}
impl<'a> Image<'a> {
    /// `None` if anything is missing, left over, or makes no sense.
    pub fn read(from: &'a [u8]) -> Option<Image<'a>>;
    pub fn parts(&self) -> impl Iterator<Item = Part<'a>> + use<'a>;
    pub fn len(parts: &[Part<'_>]) -> Option<usize>;
    pub fn write(start: Start, parts: &[Part<'_>], into: &mut [u8]) -> Option<usize>;
}

// carrick-nt
pub struct Program { pub file: Vec<u8>, pub command_line: String }
impl TryFrom<Program> for LaunchSpec { type Error = BadProgram; /* .. */ }
```

- `read` wants the parts in rising order without overlap, each in the user half from `UserVa::LOWEST` on, and no more bytes than pages. `carrick-linux-abi/src/payload.rs` is the model, down to `Cursor`, `Writer` and `record!`.
- **Places.** The program goes to the place that its file prefers. The two DLLs, the stack and the three blocks get fixed places on multiples of 64 KiB, far apart. A preferred place has to be such a multiple *(docs)*. No random placement: it would only make failures harder to repeat.
- **The stack** is one writable part without bytes, with a part that nobody may touch below it. Its pages come with the first touch, so it needs no guard page that grows it.
- **The first registers.** `pc` is `carrick_process_start` in our `ntdll`. It is entered as if by a `CALL`: `sp` is 8 below a multiple of 16, with 32 spare bytes above the return address, which is 0.
- The loader's flat image is cut into parts by `plan.regions`, so zeros aren't sent.
- An import that our DLLs don't have is an error with both names, on the host. The program never starts.

*Tests.* What was written is read back the same. Any cut, and any changed byte, gives `None` or a valid image, never a panic. `hello_console` resolves its three imports into our `kernel32`. Every part of it begins where its section does, and only code may run.

*Planted.* `PartsMayOverlap`, `LeftOverPasses`, `TheStackIsStraight` (`sp` is a multiple of 16; N5's program notices), `DataMayRun`.

### N3 The personality, and the first line

*Files:* `crates/carrick-guest-nt` (`nt.rs`, `load.rs`, `door.rs`, `write.rs`, `mistakes.rs`), `crates/carrick-kernel-both`.

```rust
pub const NT: PersonalityName = PersonalityName::of(b"nt");

pub struct Nt<S: Sys> { threads: Pool<NtThread<S>>, processes: Pool<NtProcess<S>> }
struct NtThread<S: Sys> { process: Ref<NtProcess<S>> }
struct NtProcess<S: Sys> { handles: Handles<S> }

/// The standard ones, made once. Nothing here opens or closes any, so there is no lock.
struct Handles<S: Sys> { out: Option<Ref<Stream<S>>>, error: Option<Ref<Stream<S>>> }
impl<S: Sys> Handles<S> {
    /// `Err` if there is no such handle. `Ok(None)` is an output that nobody wants.
    fn output(&self, handle: Handle) -> Result<Option<&Ref<Stream<S>>>, NtStatus>;
}

/// Where a call's number and arguments are. Each CPU's registers say.
pub trait NtRegs: UserRegs {
    type Extra;
    fn call(&self) -> Call;                     // number, four arguments, and where the others lie
    fn answer(&mut self, status: NtStatus);
    fn begin(&mut self, extra: &mut Self::Extra, start: Start);
}
impl<S: Sys> Personality<S> for Nt<S>
where <S::A as Arch>::Regs: NtRegs<Extra = <S::A as Arch>::Extra> { /* .. */ }
```

**`admit`** reads the payload once to see that it is one, and makes process and thread. **`load`** maps each part as Linux's `put_part` does (writable, copy in pieces of 512 bytes, then the real rights), then sets RIP, RSP and RCX, GS base, and the x87 control word. **`trouble`** ends the process as `Faulted`, with the code that Microsoft's list of status codes has for it: an access violation for memory, and the ones for division, a breakpoint and so on. No exceptions are delivered, and the report says so.

**The door** knows two calls:

- **`NtTerminateProcess`.** The current process is the handle -1. Its low 32 bits are the code: `cx.end_process(End { how: How::Exited, code })`. Any other handle is an unwritten case.
- **`NtWriteFile`.** In this order: read the five arguments that are on the stack, as one record, from `sp + 0x28`; look the handle up; write until all bytes are gone; fill in the status block; answer.
- **Everything else**, and every argument that the trial doesn't know (an event, an APC, an offset, a key): `S::count(Count::UnknownCall)`, and the status for "not implemented". Never a silent success.

**What the old personality knew and is still right:** where the arguments are, that a status goes back in EAX with the upper half zero, and the rights of a handle. **What it guessed:** the order of its checks, and whether the status block is written when a call fails. Nobody has compared that with Windows *(ask)*. No part of `hello_console` depends on it.

**Three traps for the builder.**

1. A 32-bit argument's upper half may hold anything: "the callee can ignore the upper bits" *(docs)*. So `Length`, and the exit code, are the low halves.
2. The x87 control word is only loaded if its bit in `xstate_bv` is set. Without it the CPU ignores the word and takes its reset state *(from memory of Intel's manual; the program in N5 proves it)*.
3. `Transfer` may find a page without memory. Then the process ends as `OutOfMemory`, and the call has no answer. Take `not_copied` in Linux's `args.rs` as the model (S6).

*Tests*, on KVM, with the kernel in the profile `checked`:

| Test | The mistake that it must notice |
|---|---|
| `a_payload_of_our_own_ends`: a few instructions compare `gs:[0x30]` with the TEB's place, and end with a code | `GsIsForgotten` |
| **`hello_console_does_what_windows_recorded`**: output, error output and exit code against the recording, and the program's hash against it too | `OnlyTheEndIsCompared` |
| `a_length_has_32_bits`: our own instructions leave rubbish in the upper half | `TheUpperHalfCounts` |
| `a_long_write_goes_out_whole`: more than a stream holds | `OnePieceIsEnough` |
| `a_bad_handle_and_a_bad_address_are_refused`: never a stop of the kernel, never a byte out | `EveryHandleIsTheOutput` |
| `an_unknown_call_is_counted` | `UnknownCallsPass` |
| `the_kernel_file_says_what_it_knows`: the note's names, and a launch of each (S8) | a name left out of the note |
| Each ends with nothing left: the counts of a stopped machine are `Out::NOTHING` | `AHandleIsKept` |

The macros `wrong!` and `mistakes!` are exported from `carrick-wire`, and the runner's `check` is a public function of `carrick-ladder`. So carrick-nt needs a list and a small program that hands it over, and no second runner *(inferred)*.

*Done when* the second test in the table passes 100 times in a row, with no retry anywhere.

### N4 Beside Linux

*Files:* tests only, in `crates/carrick-nt/tests`. If a test here needs a change in the core, that is a finding, and goes to N7 first.

| Test | What it shows |
|---|---|
| `both_at_once`: two CPUs. NT programs start and end all the time. Meanwhile **every Linux program of slice 2 runs and gives its record from real Linux**. The ladder has public functions for that (`run::on_carrick`, `run::on_linux`) | Linux programs notice nothing |
| `each_keeps_its_thread_pointer`: on *one* CPU, two NT programs with TEBs at different places, and a Linux program that uses FS. Each checks its own in a loop and is interrupted by the others | GS and FS are switched for both kinds |
| `one_dies_the_other_goes_on`: an NT program faults, is killed from outside, or runs out of memory, while a Linux program works. And the other way round | an end stays in its container |
| `a_linux_program_cant_reach_it`: it sends signal 0 to all numbers near its own, and to everybody | an NT process has no Linux number |
| `stopping_ends_both`: the machine stops with both running | nothing left, nobody waits |

*Planted.* Leave the save of GS base out of the leaf: the second test notices. That mistake belongs in carrick, and there only if the leaf's own rows don't have it already.

### N5 Four more programs, against real Windows

Each is a few lines, ours, freestanding, and built like `hello_console`. **First the recording, then our run.** The judge is the same as in N3.

| Program | It shows |
|---|---|
| `start_state` | prints, in hex: RSP modulo 16 at its entry point, the direction flag, the x87 control word, MXCSR, and whether `gs:[0x30]` is the GS base |
| `wide_exit` | ends with 0x12345678. No 8 bits anywhere |
| `returns` | returns 7 from its entry point |
| `faults` | reads address 0 |

`start_state` needs a function that prints a number. It is in the program itself, and needs no new import.

*Planted.* `TheProgramStartsLikeLinux` (x87 word 0x037F), `TheStackIsStraight`, `ACodeHas8Bits`, `AFaultHasNoCode`.

### N6 Memory in NT's shape, if time is left

It is the one known accident of Linux in the core (S3) that this trial can mend, and Linux needs half of it.

**In carrick first**, without a word about NT:

```rust
/// Where a new mapping goes.
pub enum Where {
    /// The lowest free place that is a multiple of this.
    Anywhere { multiple: Pages },
    /// Here, and whatever was there is gone.
    Replacing(UserVa),
    /// Here, if nothing is there: otherwise `MapError::Taken`.
    IfFree(UserVa),
}
pub struct NewMapping<S: Sys> { pub at: Where, pub pages: Pages, pub rights: Rights, pub what: Mapped<S> }
```

- Linux's `mmap` maps onto it exactly: no hint is `Anywhere` with one page, `MAP_FIXED` is `Replacing`, `MAP_FIXED_NOREPLACE` is `IfFree`. If Linux's memory calls (slice 2's 2.2) have found their own way to say this by then, use that and change nothing.
- **The search.** `gap` walks down the tree once and can't turn back. A gap may be large enough and still have no multiple in it. So look for `pages + multiple - 1` pages, and round up. What it finds is always right. It says "no room" only when every gap is almost exactly full, which in 47 bits doesn't matter.
- `IfFree` looks and inserts in one hold of the layout lock. Otherwise two threads can both find it free.

**Then in carrick-nt:** `NtAllocateVirtualMemory` and `NtFreeVirtualMemory` *(both on Microsoft's pages for drivers)*, reserve, commit and decommit only, and a fifth program `memory` that uses `VirtualAlloc`: reserve 1 MiB, see that it begins at a multiple of 64 KiB, commit one page in it, write there, decommit, commit again, and find zeros.

*Left out:* giving a whole region back. That needs "which mappings came from one request". The design's answer is a tag on each mapping. A second list in the personality would have to agree with the core's, so don't build that.

### N7 The list

The result of the trial, whether the program runs or not. In the issue, in three parts: **what changed in the core** (and the pull request), **what should change before NT is real work**, **what fitted**. Each entry says what NT needs, where the core assumes something else (file and line), and what the smallest change is that is right for both. Section 3 is the draft. Entries that turn out wrong are struck out, not deleted.

It also answers: how much of the new personality is a copy of Linux's or of the toy's? That is what should move down (S6).

## 7. What must be measured, and what to ask real Windows

**Measure:**

1. *The payload's size.* Command and payload together may have 1 MiB (`carrick-wire/src/slot.rs:30`). I haven't seen how large the three built files are. N2 leaves the zeros out already. If that isn't enough, make the DLLs smaller: they have functions that the trial doesn't need. Don't raise the limit for this.
2. *What Linux pays.* The counts of Linux's programs (switches, trips to the host, pages) in the kernel with both, and in the one without NT. They must be the same numbers. There's nothing to time.

**Ask real Windows** *(the director runs these; the programs are ours)*. The machine has an evaluation copy, which ends some day, so ask them all at once:

| | Question | Needed for |
|---|---|---|
| Q1 | The five values of `start_state` | N5. The documents say what they should be, but not how an entry point is entered |
| Q2 | Exit code of `wide_exit`, as the container reports it. All 32 bits, and with which sign? | N5, and the recording's format, which has a signed number |
| Q3 | Does `returns` end the process with 7? | N5. The documents say so for `main`, which has a C library around it |
| Q4 | Exit code and error output of `faults` | N5 |
| Q5 | Only if the program that we keep hasn't the recorded hash: `hello_console` once more | N0 |
| Q6 | `NtWriteFile`, called straight: a handle that doesn't exist; one that is only for reading; a buffer that isn't there; two of these at once. Which status, and is the status block written? | The order of checks in N3. Until then it's a guess |
| Q7 | The same when nobody reads the pipe any more. `WriteFile` says "broken pipe" *(docs)*, but which status is behind it? | N3 |
| Q8 | `WriteFile` with 0 bytes to a pipe | N3 |
| Q9 | What `GetStdHandle` gives with the output sent to `NUL`. Null, or a handle? | later |

## 8. Where two CPUs meet

NT adds little here, because it has one thread for each process and nothing that two programs share.

1. **GS while the kernel runs.** The kernel has its own GS base, and the program's waits in another register. Each way in and out swaps them. Until now no program in the tests had a GS base that mattered to it. An interrupt between two instructions of the way out must not leave the program with the kernel's. *Rule:* the leaf's own, unchanged. N4's second test is the first real load on it.
2. **A thread that goes to another CPU.** The old CPU saves GS base, x87 and vectors before anybody else may run the thread. *Rule:* `step_aside` saves before it lets go. Unchanged, and now also in the middle of `load` (N1a).
3. **`load` sleeps, and another program runs on this CPU.** Then the registers that `load` has set so far are saved and come back. *Rule:* the reset is before `load`, never after or in it.
4. **A kill while a program loads or writes.** The first end wins, under the process's own gate. A write that was cut short has no answer. *Rule:* the core's. The personality only passes "is dying" up and touches nothing more.
5. **Two launches at once,** one of each kind. They share the pools' memory and the list of containers. *Rule:* the core's locks. The personality has no lock and no counter of its own.
6. **The handles.** Written in `admit`, before anybody else knows the process, and only read after that. *Rule:* no lock, *because* nothing opens or closes a handle. Whoever adds `NtClose` has to add one, and the comment there says so.
7. **N6 only: "is it free" and "take it"** are one hold of the layout lock.

## 9. What is documented, and where

All on `learn.microsoft.com`, read in December 2026, unless it says otherwise.

| Fact | Page |
|---|---|
| Argument registers, spare bytes, alignment, x87 and MXCSR at the start, upper bits | "x64 calling convention", "x64 ABI conventions" |
| `GS.base` is the TEB | "Overview of ARM64EC ABI conventions", the table of registers |
| PEB at 0x60 in the TEB; parameters at 0x20 in the PEB; path and command line in the parameters | `winternl.h`: `TEB`, `PEB`, `RTL_USER_PROCESS_PARAMETERS`. Each says that it may change |
| `NtWriteFile`, `ZwTerminateProcess`, `WriteFile`, `GetStdHandle`, `ExitProcess`, handler routines | their own pages |
| 64 KiB, reserve, commit and its charge, giving back | `VirtualAlloc`, `VirtualFree` |
| A preferred base is a multiple of 64 KiB | "PE Format" |
| `int 0x29` | "__fastfail" |
| Status codes | the open specification [MS-ERREF], the table of NTSTATUS values |
| API sets are resolved by the loader, by a table on the device | "Windows API sets" |
| The license | the terms of Windows Server 2025, retail, on `microsoft.com`; "Microsoft software EULA for Windows containers" |

`KUSER_SHARED_DATA` has a page with its fields, and it doesn't say where a program finds it. We don't need it.

## 10. What is left out

Files, the registry, threads, waits, exceptions, a heap, a console window, input, arguments beyond the command line's bytes, API sets, thread-local storage, calls of `DllMain`, random placement, arm64, a Mac, 32-bit programs, and any program that isn't ours. carrick's CI doesn't run any of this: carrick-nt pins one commit of carrick, and a later change there can break NT without anybody hearing of it. That is right for a trial. After a yes it has to change on the first day.

## 11. What makes the trial a failure

**Stop, and write the list, as soon as one of these is true:**

1. The time is up. The owner sets it when N1 begins.
2. Something neutral would have to ask which personality it serves, or say a word or a number of NT's.
3. It would need a second way to do what the core does already: another launch, another list of mappings, another scheduler hook, or a layer that turns NT calls into Linux's.
4. A Linux program gives another result or another count beside NT than alone.
5. A test passes only with a retry, a longer limit, or a quiet machine.
6. A step needs a fact that only forbidden sources have, and real Windows can't answer it from outside.

**Points 2 to 4 are findings, and the most valuable ones.** The trial fails as a *trial* only if it ends without the list. And if the program prints its line while the list has nothing beyond section 3, be suspicious: then it went round the core, and not through it.

## 12. What a yes would mean later

After slice 5, with threads, files and the rest of Linux there, this would still be in the way:

1. **The libraries.** Ours, all of them (2.3). carrick-nt's census of 27 programs shows how long the lists are. It is by far the largest part, and none of it is kernel work.
2. **The PE reader in the guest,** without an allocator, and programs larger than a payload.
3. **Memory:** multiples of 64 KiB and "only if free" (N6), whole regions, commit that is charged, guard pages, and mapped images.
4. **A process first, threads later,** and threads that the kernel starts in it.
5. **Exceptions:** a record and a full set of registers for the program, the number behind `int n`, and unwinding in our own `ntdll`.
6. **Waiting:** for all of several objects, suspension, APCs, and I/O that finishes after its call has returned.
7. **Names:** UTF-16, without regard to case, and longer than the 255 bytes that `carrick-wire` allows. Files with sharing modes. The registry.
8. **The shared user page,** if a real program reads it: somebody has to keep its clock going.
9. **A killer's exit code,** nested jobs, and strict priorities, which the design doesn't keep on purpose.
10. **32-bit programs.** They change the x86 leaf itself.
11. **A judge:** recordings of far more than output and exit codes, on a Windows with a license that lasts.

## 13. Where I'm least sure

1. **Linking a kernel file from outside** (N1b). Cargo's book describes the way, and nobody has tried it with dependencies that exist for one target only.
2. **That a workspace elsewhere can use `carrick-ladder` and `carrick-bare` through git,** with their committed programs and their way to build a kernel. They look for files beside their own sources, and those are in Cargo's checkout. It should work.
3. **Whether slice 2 has changed the seam by then.** `execve` wasn't written, and Linux's memory calls weren't either. Read `thread.rs` and `space.rs` again before N1.
4. **The size of the built DLLs.**
5. **The stack at the entry point.** I took the rule for functions. Q1 tells.
6. **That S1 is the only thing that stops the first line.** I followed the path by reading, from the launch to the end, and found no other. Finding out is what the trial is for.

## 14. Questions for the owner

1. **Microsoft's terms forbid their DLLs on carrick, as I read them. So NT on carrick means writing our own Windows libraries. Is that still a goal?** *My recommendation:* do the trial anyway, because it pays for itself in the core. Decide this before any other work on NT, with a lawyer's reading of the terms. carrick-nt's rules say that such a review was put off.
2. **What is the time limit?** *My recommendation:* it starts with N1, and N0 doesn't count. Let it cover N1 to N4 and the list. N5 and N6 get what is left of it, and no extension.

**Decided here, so that nobody has to ask:** all of NT's code lives in carrick-nt, and carrick gets neutral changes only (charter, decision 7). Our own built programs may be in that repository, as in carrick's ladder: they are built from our source and `windows-sys`, which Microsoft publishes under MIT or Apache-2.0. The PE file is read on the host, for the trial only. The trial isn't part of carrick's CI.
