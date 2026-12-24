# What a Linux program finds on carrick

This page is for you if you want to run a Linux program on carrick. It says which
parts of Linux are there, what you can switch off, where carrick differs from Linux
on purpose, and what is missing.

Carrick is an experiment. Most of Linux isn't there yet, and nobody has reviewed
its security. **Never run untrusted code in it.**

## Which programs start

A program starts if its file is

- a 64-bit ELF file for the CPU of the host, x86-64 or arm64,
- static, so that it needs no `ld.so`,
- linked for fixed addresses (many compilers make a "static PIE" unless you ask for
  something else, and carrick refuses that),
- and small enough for the limits below.

It gets its arguments, its environment and 16 random bytes, as on Linux. It runs as
root. All of its memory is there from the start, and its stack doesn't grow.

On x86-64, no program with a C library gets as far as `main`. musl needs `arch_prctl`
before that, and glibc asks for memory with `brk` and `mmap`. None of these calls is
written yet. On arm64 nobody has tried.

An x86-64 host must have a CPU of the level x86-64-v3, or no machine starts on it.

## Limits

| What | How much |
|---|---|
| File, arguments and environment together, less a few bytes | 64 KiB |
| Stack, beside what is on it at the start | 128 KiB |
| Segments in the program's file | 73 |
| Addresses | 47 bits |
| Lowest address that a program may have | 64 KiB |
| A `write` that nobody else's bytes can split, at most | 4 KiB |

If the first is too much, you get `Error::TooBig`.

## System calls

These work:

| Call | CPU | What works, and with which limits |
|---|---|---|
| `write` | both | To descriptor 1 and 2. Any other is EBADF. Both are like pipes, or like `/dev/null` if nobody wants the output |
| `exit_group` | both | All of it |

**Every other call answers ENOSYS.** For these there is a place in the kernel, but no
code yet:

- On both CPUs: `brk`, `clone`, `close`, `dup`, `dup3`, `exit`, `fcntl`, `fstat`, `get_robust_list`, `getpid`, `getppid`, `getrandom`, `gettid`, `kill`, `mmap`, `mprotect`, `munmap`, `pipe2`, `ppoll`, `prlimit64`, `read`, `rseq`, `rt_sigaction`, `rt_sigprocmask`, `sched_yield`, `set_robust_list`, `set_tid_address`, `sigaltstack`, `tkill`, `umask`, `uname`, `wait4`, `waitid`, `writev`
- Only on x86-64: `arch_prctl`, `dup2`, `fork`, `pipe`, `poll`

## Features that you can switch off

You can start a program without some of Linux. It then sees a Linux that was built
without that part: its calls answer ENOSYS, and nothing can switch it on again.
Everything is on unless you say otherwise:

```rust
let program = Program {
    file: std::fs::read("hello")?,
    features: carrick_linux::without(["internet", "ptrace"])?,
    ..Program::default()
};
```

A feature that is on isn't there for that reason alone. Which of its calls work is in
the table above.

| Feature | What it is | Needs | Its calls |
|---|---|---|---|
| `sockets` | Sockets, between programs and to other machines |  | `socket`, `connect`, `accept`, `sendto`, `recvfrom`, `sendmsg`, `recvmsg`, `shutdown`, `bind`, `listen`, `getsockname`, `getpeername`, `socketpair`, `setsockopt`, `getsockopt`, `accept4`, `recvmmsg`, `sendmmsg` |
| `internet` | Sockets of the internet: TCP and UDP, over IPv4 and IPv6 | `sockets` |  |
| `terminals` | Terminals, and pairs of them that a program makes itself |  |  |
| `epoll` | Waiting for many descriptors with epoll |  | `epoll_ctl`, `epoll_pwait`, `epoll_create1`, `epoll_pwait2`, `epoll_create`, `epoll_wait` |
| `event-fds` | Counters, signals and timers that are descriptors |  | `timerfd_create`, `timerfd_settime`, `timerfd_gettime`, `signalfd4`, `eventfd2`, `signalfd`, `eventfd` |
| `pidfds` | Processes as descriptors |  | `pidfd_send_signal`, `pidfd_open`, `pidfd_getfd` |
| `inotify` | News of changed files |  | `inotify_add_watch`, `inotify_rm_watch`, `inotify_init1`, `inotify_init` |
| `file-locks` | Locks on files, whole or in part |  | `flock` |
| `file-handles` | Files by a handle instead of a name |  | `name_to_handle_at`, `open_by_handle_at` |
| `ptrace` | Looking into another process and steering it, as a debugger does |  | `ptrace`, `process_vm_readv`, `process_vm_writev` |
| `seccomp` | Filters for a program's own calls |  | `seccomp` |
| `io-uring` | Calls that go through a ring in shared memory |  | `io_uring_setup`, `io_uring_enter`, `io_uring_register` |
| `sysv-ipc` | Shared memory, semaphores and messages of System V |  | `shmget`, `shmat`, `shmctl`, `semget`, `semop`, `semctl`, `shmdt`, `msgget`, `msgsnd`, `msgrcv`, `msgctl`, `semtimedop` |
| `cgroups` | Groups of processes with limits, and their files |  |  |
| `rseq` | Short pieces of code that begin again if another thread gets the CPU |  | `rseq` |

## Different on purpose

| Where | What a program notices | Why |
|---|---|---|
| **arm64 programs have shorter addresses** | Linux gives an arm64 program 48. One that is linked for a higher address doesn't start, and a call with such an address answers EFAULT | Programs have the same addresses on both CPUs |
| **The x86-64 CPU is always the same one** | `CPUID` describes an Intel CPU of the level x86-64-v3, on any host. AES, PCLMULQDQ, UMIP and a steady clock show if the host has them. Newer things are hidden, such as AVX-512 | Programs choose their code by it. So they choose the same on every host. And the kernel doesn't save the registers of AVX-512 |
| **Addresses are the same in each run** | A program always finds its stack at the same address. On Linux it's somewhere else each time, and that makes a mistake in a program harder to misuse. **That protection is missing here** ([#4714](https://github.com/carrick-sh/carrick/issues/4714)) | A run that fails can be repeated exactly, and that is worth more while carrick is an experiment |
| **Nothing at the lowest addresses** | A program with a part there doesn't start. On Linux the limit is a setting. Debian has the same number, and root may go below it | A null pointer must find nothing |
| **Few segments** | A program with more than the limit doesn't start. Linux 6.12 has the same limit, and newer ones take more | Each part is compared with all the others, so a file with very many could keep the kernel busy |
| **Zeros around the parts of a program** | A part may begin or end inside a page. The rest of that page is zero. Linux often shows what the file has there | A part is mapped as if it were alone. The specification leaves this open |
| **Whoever writes first is served first** | A `write` that waits for room holds up all later ones to the same output. Linux lets a shorter one go past if it fits into the pipe's last page | Otherwise short lines could go past a long one for ever |
| **A `write` that runs into a bad address** | It counts whole pages from where the buffer begins: with 5,000 good bytes it answers 4,096. Linux does so if the pipe is empty, and may answer something else if it isn't | On Linux it depends on how far the reader is, so no program can rely on it |
| **A pipe can be smaller than on Linux** | If the machine's free memory is in small pieces, a program waits for its reader sooner | A program shouldn't fail to start because of that |

## Different for now

Nobody has chosen these for good. Don't rely on them.

| Where | What a program notices |
|---|---|
| **No SIGPIPE** | If nobody reads its output any more, `write` answers EPIPE, and the program goes on. Linux also sends a signal, which ends most programs |
| **Memory that a program doesn't touch** | All of it is taken at the start. If the machine hasn't got so much, you get `StartError::NoMemory`. Linux gives memory only when it's touched, so a program with gigabytes of zeros runs there |
| **Two parts of a program in one page** | It doesn't start, with `StartError::SharedPage`. Linux runs it, and gives the page the rights of the last part |
| **Files that say something odd** | A program doesn't start if one of its parts goes on behind the end of the file, if it begins outside its own parts, or if its header doesn't say 64-bit and little-endian. You get `StartError::BadProgram`. Linux runs some of these |
| **A full disk** | With `Stdio::Inherit` into a file, a `write` succeeds before the bytes are on the disk. If that fails, a later `write` answers EIO, whatever the reason was. If there is no later one, the program never hears of it. On Linux the `write` itself answers ENOSPC |
| **Code that may only be executed** | A program can read it. On Linux that is a fault, if the CPU can tell the two apart |
| **Old ways into the kernel on x86-64** | `int 0x80`, a jump to 32-bit code, and a call into the vsyscall page each end the program with SIGSEGV. Linux takes all three |
| **More that `CPUID` hides** | RDRAND, RDTSCP, the CPU's name and the sizes of its caches, on every host ([#4715](https://github.com/carrick-sh/carrick/issues/4715)) |
| **The CPU's ID registers on arm64** | A program that reads one with `mrs` gets SIGILL, and Linux answers. This is read from the code, and nobody has seen it ([#4711](https://github.com/carrick-sh/carrick/issues/4711)) |
| **`sgdt`, `sidt`, `sldt`, `str` and `smsw` on x86-64** | If `CPUID` shows UMIP, they end the program with SIGSEGV. Linux gives made-up answers |
| **Alignment checks on x86-64** | A program can set the AC flag, and nothing happens. Linux then ends it with SIGBUS when it reads a number from an odd address |
| **What a program can ask about its start** | The auxiliary vector has no `AT_HWCAP` or `AT_HWCAP2`, no `AT_EXECFN`, no `AT_MINSIGSTKSZ`, nothing about `rseq`, and no vDSO |
| **One file for output and errors, opened twice** | With `Stdio::Inherit` and `>f 2>f`, all of both is in the file, in order. On Linux one overwrites the other |

## Missing, and often wanted

- **Input and files.** A program can't read or open anything. There is no `/proc`,
  `/dev` or `/tmp`.
- **More memory.** `brk` and `mmap` aren't there, so a program has what its file asks
  for.
- **Children and threads.** `fork`, `clone`, `execve` and `wait4` aren't there.
- **Signals.** A program can't catch or send any. A fault ends it, with the signal that
  Linux would use.
- **Time.** There is no call to ask for the time or to sleep. The CPU's own counter can be
  read.
- **The network, and terminals.**
- **Shared libraries.**
