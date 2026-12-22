# Carrick, from first principles

This branch starts empty. It is a new carrick, designed from the ground up with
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
3. **Rust library first.** An embedder supplies CPUs, memory, files, network,
   terminal, clock and entropy through small traits. It gets back a machine that
   it can run, stop and inspect. The CLI is the first embedder.
4. **One VM, many containers.** PID, mount, network, IPC, user, UTS and cgroup
   namespaces are part of the object model from the start.
5. **x86-64 and arm64 are equals.** So are hardware virtualization (KVM, HVF)
   and the soft CPU. More than one CPU from the first day, on every backend.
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
11. **Shared host folders are always correct.** An edit on the host shows in the
    guest at once. Only container images are cached. Caching more is decided
    later, and only from measurements.

## Known limits

- A soft CPU runs programs built for its host's own instruction set, and it runs
  only on Linux for now. A Mac has no soft CPU.
- Macs need macOS 15 or later, and Apple allows one machine per process.

## First proof

Both of these, on x86-64 and arm64, on a hardware backend and a soft one:

- **Threaded process stress:** fork, exec, exit, threads, futexes, signals and
  pipes on several CPUs, matching native Linux under load. It includes every
  race the old design failed.
- **A real shell session:** an unmodified distribution image runs a shell,
  pipelines, coreutils and a package install.

## Later, but not designed out

- The guest offering virtualization to its own programs (`/dev/kvm`).
- The NT personality. The neutral core is checked against its needs on paper
  before the core is built, including running beside Linux.
- A C interface.

## Guarding against the second-system trap

- Anything not on this page is out of scope until the first proof passes.
- The first proof is built as thin slices that run real programs. No subsystem
  is finished before something uses it.
- Every rule we rely on is a type or a test, not a paragraph.
- If a slice needs a second owner, a shim or a retry, the design is wrong. Stop
  and fix the design.

The old carrick stays on `main`, with one lane of work.
