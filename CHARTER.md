# Carrick, from first principles

This branch started empty. It is a new carrick, designed from the ground up with
what the old one taught us. The owner set this scope on 2026-12-22. Changing it
takes an owner decision, recorded here.

## What it is

A small, embeddable machine that runs unmodified programs. A guest kernel owned
by carrick runs inside a virtual machine, on hardware virtualization where the
host offers it and on a soft CPU where it doesn't. The kernel's core is neutral.
Linux is the first personality. Windows NT is the second, as a separate module.
Programs of both can run side by side in one machine.

## Why start again

In the old design a thread, its memory and its syscalls could belong to the
guest kernel or to the host. Most of the hard bugs lived on that boundary: lost
wake-ups, and races in fork, exec, exit and signals. Many others came from
treating "not ready yet" as fatal. Moving the old code across one step at a time
kept both owners alive for months. This design has one owner from the first
commit.

## Decided

1. **One owner.** The guest kernel owns every process, thread, address space,
   signal, wait, pipe, namespace and descriptor table. The host never owns a
   guest thread or a guest wait.
2. **The host supplies devices, and carries out file and socket operations.**
   They cross one clean, typed, asynchronous interface. It has no Linux in it,
   and it is the same interface an embedder implements.
3. **Rust library first.** An embedder supplies files, network, terminal, clock
   and entropy through small traits, and limits the memory a machine may use. It
   gets back a machine that it can run, stop and inspect. The CLI is the first embedder.
4. **One VM, many containers.** PID, mount, network, IPC, user, UTS and cgroup
   namespaces are part of the object model from the start.
5. **x86-64 and arm64 are equals.** So are hardware virtualization (KVM, HVF)
   and the soft CPU. More than one CPU from the first day, on every backend. A
   soft machine may run its CPUs one at a time while it is being built, but it
   counts as proven only when they run in parallel.
6. **Personalities run side by side.** One machine and one guest kernel can hold
   Linux and NT containers at once. A personality belongs to a process, never to
   the machine. The core never asks which one it is serving.
7. **Neutral crates, `no_std`.** Only a leaf crate may name an instruction set,
   a hypervisor or a host OS. Only a personality crate may name Linux or NT.
8. **Clean room for personalities.** Never read GPL, LGPL or other copyleft
   source. Man pages, specifications, permissively licensed code and black-box
   tests against the real system are fine.
9. **Reuse only proven leaf parts, after review:** the soft CPU engines,
   page-table formats, hypervisor adapters, ABI constants, and test fixtures
   with their native results. Also the host code that pulls and stores images,
   the small model checker, and the scheme that keeps CPUs' memory maps in step.
   Everything else that decides process, thread, memory, signal or scheduling
   behaviour is written new.
10. **A host change in flight finishes first.** If a program is killed while the
    host is making a change for it, such as a rename, the program waits for the
    answer. Other programs keep running, and the machine can always be stopped.
    An embedder may give up on a folder that hangs for good: every program
    waiting on it gets an I/O error, and nobody learns whether the change
    happened. Only an explicit choice does this, never a timer. A stop that is out
    of time ends the machine, and says which changes were still on their way.
    (Last sentence: owner, 2026-12-29, #5573)
11. **Shared host folders are always correct.** Every read, stat and open asks
    the host, so an edit on the host shows at the next one, even in a file that
    is already open. A page that a program has mapped may stay old. Only
    container images are cached.
12. **At most twice as slow as Docker.** On KVM and on a Mac, a program takes at
    most twice as long as it does on native Linux in Docker, on the same host.
    Work counts, such as trips to the host for each call, are exact and block
    every change. The comparison with Docker runs at the end of each slice. Twice
    Docker's time stays the goal. A program that takes between two and four times
    as long goes on a list with its number. One that takes more than four times as
    long gets an issue with its number, and keeps no slice from closing (owner,
    2026-12-31). A shared host folder is compared
    with the same folder shared into Docker. On x86-64, carrick and Docker run in
    the same virtual machine, like for like. Nothing waits for a run on bare metal.
    (Owner, 2026-12-26)
13. **Soft CPUs have a time limit instead.** They must finish the first proof,
    the compile included, inside a limit that is set once there are
    measurements.
14. **Linux features are switches, from one short list.** About 10 to 15 of
    them, such as sockets or terminals, each on or off and nothing more. Whoever
    starts a container can switch one off, and a few big ones can also be left
    out of the build. A program then sees what a Linux built without it shows.
    What every program needs has no switch. (Owner, 2026-12-23, #4606)
15. **Each personality can be built, tested and left out on its own.** In the end
    there are four repositories: the core with the library for embedders, Linux,
    NT, and an outer one with the CLI, the kernel files that we ship and the
    tests with personalities side by side. Dependencies go one way, from the
    outer one to a personality to the core. The core names neither Linux nor NT,
    and neither of them names the other. Today the core's own tests still use
    Linux's crates. Personalities are linked in when a kernel file is built,
    never loaded later, and the kernel file that you get by default has only
    Linux in it. Nothing moves before slice 4 has closed, which it did on
    2026-12-28. Linux moves out last,
    once few changes touch both it and the core.
    (Owner, 2026-12-27, #5337)
16. **The core carries most of the technical foundations, and personalities express
    them in the correct ways.** (Owner, 2026-12-28)
    What follows from that: waiting, waking, memory, files, mounts and pipes are
    built once, in the neutral crates. A personality says what they look like to its
    programs: names, numbers, errors, rights and rules. For example, a file whose
    text is made up when somebody reads it is the core's work. That one of them is
    called `/proc/self/stat`, and what it says, is Linux's.
    *Where does a new mechanism go?* Into the core, if a second personality or an
    embedder could use it too. The core still names no personality (point 7).
    *When is it built?* Not before something uses it, as for everything here. (#5439)
17. **Every tree of files is behind one interface, and an embedder may bring its own
    file system.** An image, a made-up tree, a tree in the machine's memory and a tree
    that the host carries out are all the same thing to the core. A tree says what the
    file system under it can do, and a program sees what its own system shows on a file
    system that can or can't: nothing is made up. An embedder may write the host's side
    of a tree entirely itself, over OpenZFS for example. Blocks and pools never cross
    the interface.
    An embedder can mount a memory tree over any path. It always says the tree's limit,
    or that there is none. A container's own writable layer has no limit unless
    somebody sets one, and it counts for the container. (Owner, 2026-12-29)
    All files in memory together take at most 7/8 of the machine's memory, and a write
    past that hears that there is no space left. Ending a program frees none of its
    files, so the rest stays for programs. (Owner, 2026-12-31)

## How it is built

A type or a test holds each of these. `docs/design/DESIGN.md` section 3 has them
all.

- **Numbers have types.** Every id, error code and address has its own, and so
  has every size that isn't in bytes. Each type is defined once. What a program
  sends becomes one at the door, and never travels on as a bare number. No
  function takes a bare number or a byte array where a type could say what it
  is, and a lint refuses it. (Owner, 2026-12-23. The lint is being built, #4604)
- **Bytes have types too.** Nobody slices or indexes into a byte field or a byte
  array by hand, or reads a number at an offset they worked out themselves.
  Every record, file header, message and buffer has one typed interface that
  knows its layout, checks its bounds and gives back typed values.
- **Data is copied once at most.** Bulk data goes straight between a program's
  memory and where it belongs. A small record from a program is copied once and
  then checked, because the program could change it in between.
- **Kernel stacks are measured.** A test fails if any of them ever uses more
  than 12 of its 16 KiB.
- **Nothing is left behind.** After 2,000 rounds of a workload, such as a fork,
  the kernel has exactly as much in use as after 1,000.
- **Tracing shows where the time goes, not guessing.** Before anybody makes
  something faster, a trace of the running program says where it spends its time
  or waits: `bpftrace` on Linux, `dtrace` on a Mac. (Owner, 2026-12-26)
- **We build tools for ourselves that compound our understanding and accelerate
  us:** a tracer inspired by DTrace (#5429), and a debugger, `cdb`, for a running
  machine and for a dump (#5451). Both share one base, and nothing in it is built
  twice: types, addresses, stacks, names and the ring of events. The tracer is
  part of the kernel that we ship, switched off, and may cost up to about 1 %
  there. (Owner, 2026-12-28. Both are being built, and no test holds this yet.)
  What follows from that: a question that comes back becomes a script with a test.
- **Tools catch the bad habits that slip easily into Rust code:** numbers that
  wrap or lose bits, hidden panics, swallowed cases, ignored results, unsafe
  code without a reason. The tree has no findings, and a rule that mostly makes
  noise is dropped.

## Known limits

- A soft CPU runs programs built for its host's own instruction set, and it runs
  only on Linux for now. A Mac has no soft CPU.
- Macs need macOS 15 or later, and Apple allows one machine per process. We test
  on M4s with macOS 27 only.
- Containers in one machine trust each other. They share one kernel, which has no
  protection against speculative-execution attacks and no limits per container by
  default. Whoever must keep programs apart gives each its own machine.
  (Owner, 2026-12-29)

## First proof

Both of these, on x86-64 and arm64, on a hardware backend and a soft one:

- **Threaded process stress:** fork, exec, exit, threads, futexes, signals and
  pipes on several CPUs, matching native Linux under load. It includes every
  race the old design failed.
- **A real shell session:** an unmodified distribution image runs a shell with
  job control, pipelines and coreutils, installs packages from the internet, and
  compiles and runs a program.

The soft backends count only when their CPUs run in parallel. Host folders come
straight after the proof.

## Later, but not designed out

- The guest offering virtualization to its own programs (`/dev/kvm`).
- The NT personality. The neutral core is checked against its needs on paper
  before the core is built, including running beside Linux. One small trial
  comes right after slice 2: a Windows program that prints a line and ends, next
  to a Linux one (#4699). It is there to find where the core is shaped like Linux
  by accident. Real work on NT needn't wait for the end of slice 4. It has one
  builder. Until slice 4 has closed (it did on 2026-12-28) it stays in its own
  repository and changes nothing in the core. If it slows the Linux slices down,
  it gives way (owner, 2026-12-27). The trial and the real work both stand on
  Windows libraries of our own (owner, 2026-12-24). We write only what our kernel
  absolutely needs. Microsoft's runtime libraries for C and C++ come with the
  image, from whoever builds it, and we ship none (owner, 2026-12-29).
  After programs written in Go, the big goal is that Chrome for Windows runs
  unmodified. The first milestone on the way is Node's own test suite (owner,
  2026-12-28, carrick-sh/carrick-nt#56).
- A C interface.
- A small init process that whoever starts a container can ask for, like
  `docker run --init`. It comes after slice 5 (owner, 2026-12-28, #5376).

## Guarding against the second-system trap

- Anything not on this page is out of scope until the first proof passes. The only
  exceptions are the NT trial above (owner, 2026-12-23) and one builder's work on
  NT (owner, 2026-12-27).
- The first proof is built as thin slices that run real programs. No subsystem
  is finished before something uses it.
- Every rule we rely on is a type or a test, not a paragraph.
- If a slice needs a second owner, a shim or a retry, the design is wrong. Stop
  and fix the design.

The old carrick stays on the branch `old`. Work on it stopped on 2026-12-22, until the owner
says otherwise.
