# What a Linux program finds on carrick

This page is for you if you want to run a Linux program on carrick. It says which
parts of Linux are there, what you can switch off, where carrick differs from Linux
on purpose, and what is missing.

Carrick is an experiment. Most of Linux isn't there yet, and nobody has reviewed
its security. **Never run untrusted code in it.**

Containers in one machine share one kernel. Nothing keeps them apart against side
channels of the CPU, such as Meltdown and Spectre: a program might guess what is in
another container's memory, or in that of the process that runs the machine. **Use one
machine for each level of trust**, on a Mac one process. That is only a precaution:
nobody has tested whether it is enough.

## Which programs start

A program starts if its file is

- a 64-bit ELF file for the CPU of the host, x86-64 or arm64,
- static, so that it needs no `ld.so`,
- linked for fixed addresses, or able to go anywhere (a "static PIE"),
- and small enough for the limits below.

It gets its arguments, its environment and 16 random bytes, as on Linux. It runs as
root, as process 1 of a container of its own, as with `docker run`. If it ends, all
others in there are killed. Its stack doesn't grow.

It can run other programs with `execve`. There are no images yet, so you bring their files
with the launch, each with a path (`Program::brings`). They come under the same rules.

A page of its memory is there once the program touches it, so it may have more than the
machine. A program isn't started, with `StartError::NoMemory`, if

- a single writable part is larger than the whole machine,
- there is no memory for what its file brings along,
- or its parts leave no room for a stack.

Linux starts a program with too large a part, or without room for a stack, and then kills
it.

Descriptor 0 is empty, like `/dev/null`. 1 and 2 are its outputs.

How far a program with a C library gets depends on the library, because `mmap` and
`brk` aren't written yet:

- **C with musl:** nobody has run one on carrick. On real Linux, with only 15 of
  the calls below allowed, one that calls `printf` runs to its end.
- **C with glibc:** nobody has run one on carrick. On real Linux, with the same 15 calls,
  it gives up before `main`.
- **Rust's standard library with musl:** five were run on carrick on x86-64, and each
  ended with SIGSEGV.

An x86-64 host must have a CPU of the level x86-64-v3, or no machine starts on it.

## Limits

| What | How much |
|---|---|
| All files of a launch, its arguments and its environment together, less a few bytes | 1 MiB |
| Stack, beside what is on it at the start | 128 KiB |
| Open files of a program | 1024 |
| Open files, if it asks for more with `prlimit64` | 524288 |
| Segments in the program's file | 73 |
| Addresses | 47 bits |
| Lowest address that a program may have | 64 KiB |
| A `write` or `writev` that nobody else's bytes can split, at most | 4 KiB |

If the first is too much, you get `Error::TooBig`.

## System calls

These work:

| Call | CPU | What works, and with which limits |
|---|---|---|
| `read` | both | From a pipe, from a file of the image, and from descriptor 0, which is at its end at once. An output can't be read (EBADF) |
| `readv` | both | Like one `read` that fills one buffer after the other |
| `pipe` | x86-64 | All of it |
| `pipe2` | both | With `O_CLOEXEC` and `O_NONBLOCK`. ENOSYS for `O_DIRECT`, which makes a pipe of packets |
| `open` | x86-64 | Everything that a program's image has, if it comes with one. Nothing in it can be written, so that is EROFS, and so is a new file. `/dev/null` works. Any other device, and a named pipe, is ENXIO, and is counted like a call without code. Without an image every path is ENOENT |
| `openat` | both | The same |
| `lseek` | both | All of it. A file has no holes: `SEEK_DATA` stays where it is, and `SEEK_HOLE` goes to the end. For a folder, only `SEEK_SET` and `SEEK_CUR` |
| `pread64` | both | All of it |
| `chdir` | both | All of it |
| `getcwd` | both | All of it |
| `readlink` | x86-64 | All of it |
| `readlinkat` | both | All of it |
| `write` | both | To any descriptor that is open for writing. An output is like a pipe, or like `/dev/null` if nobody wants it. With `O_NONBLOCK`, a `write` that would wait answers EAGAIN, or how much went in |
| `writev` | both | Like one `write` of all its pieces |
| `close` | both | All of it |
| `close_range` | both | All of it |
| `dup` | both | All of it |
| `dup2` | x86-64 | All of it |
| `dup3` | both | All of it |
| `fcntl` | both | It duplicates, and reads and sets close-on-exec and the flags. `F_GETPIPE_SZ` and `F_SETPIPE_SZ` read and set the size of a pipe, from 4 KiB to 1 MiB. ENOSYS for the size of an output that is a pipe, for `O_NOATIME` on a pipe and on `/dev/null`, for `O_ASYNC` and `O_DIRECT` on any pipe, for locks, and for the other commands that Linux knows |
| `stat` | x86-64 | All of it. "Different on purpose" has the few things that an image doesn't say |
| `lstat` | x86-64 | The same |
| `fstat` | both | The same. An output is a pipe that belongs to root, or the null device if nobody wants it, and their times are 1970 |
| `newfstatat` | both | The same |
| `statx` | both | What `stat` says, whatever a program asks for. It never says when a file was made, which attributes it has, or on which mount it is, and its mask says so |
| `access` | x86-64 | All of it. Nothing in an image can be written, so that is EROFS |
| `faccessat` | both | The same |
| `faccessat2` | both | The same |
| `getdents64` | both | All of it |
| `ioctl` | both | `FIOCLEX`, `FIONCLEX`, `FIONBIO`, and `FIONREAD` of a file and of a pipe. There are no terminals, so whatever is for them is ENOTTY, as is what Linux doesn't know. ENOSYS for `FIONREAD` of an output, and for what Linux knows of some files and carrick doesn't: `FIGETBSZ`, `FIBMAP`, `FIOQSIZE`, `FIOASYNC`, the attributes, `FIEMAP`, copies that share their blocks, and freezing a file system |
| `fadvise64` | both | It takes any advice that Linux knows, and does nothing. All of an image is in memory |
| `poll` | x86-64 | Only a look: if nothing is ready and it would have to wait, it answers ENOSYS. As on Linux, a list may have as many entries as the limit for open files says, so 524,288 at most |
| `ppoll` | both | The same. The signal mask changes nothing yet |
| `getrandom` | both | All of it |
| `arch_prctl` | x86-64 | Sets and reads the bases of FS and GS. ENOSYS for switching `CPUID` off, for asking which states of the CPU a program may use, and for the shadow stack's status. Any other code is EINVAL |
| `rt_sigaction` | both | It remembers what the program wants done with a signal, and gives it back. No handler runs yet. For SIGCHLD only the default is taken: ENOSYS for a handler, for ignoring it, and for `SA_NOCLDWAIT` |
| `rt_sigprocmask` | both | It remembers the mask, and gives it back. No signal is sent yet that it could hold back |
| `sigaltstack` | both | It remembers the stack, and gives it back. No handler runs on it yet |
| `set_robust_list` | both | It remembers the list, and nobody looks at it. That needs threads |
| `get_robust_list` | both | About the caller only. ENOSYS for any other process |
| `prlimit64` | both | It reads all of the caller's own limits. A new limit for open files holds. Most others are taken and change nothing: one for the stack is for the next program, and the rest have nothing to count yet. ENOSYS for a change of the CPU time, the data, the address space or the number of processes, because nothing would hold it, and for any process but the caller. A hard limit never goes up (EPERM), not even for root |
| `umask` | both | It remembers the mask. Nobody can make a file yet that would need it |
| `uname` | both | All of it. See "Different on purpose" for what it says |
| `execve` | both | It finds the files that came with the launch, each by exactly its path. Any other path is ENOENT. ENOEXEC for a script with `#!`, for a program that wants an interpreter, and for a file that couldn't be started either. As many arguments fit as on Linux: a quarter of the stack limit, so 2 MiB if nobody has changed that. On Linux a child is an ordinary one for its parent from then on. Here it stays what `clone` has made it, so if that asked for no signal, a plain wait doesn't see it |
| `clone` | both | Only what `fork` does, also with another stack for the child. The flags are SIGCHLD, or 0 or a number that no signal has, and then the child sends nothing when it ends. ENOSYS for any other signal and for every other flag. So glibc's `fork()` fails, because it calls `clone` with more flags |
| `fork` | x86-64 | All of it. The child has a copy of the memory, the descriptors, the umask, the limits, and what its parent has said about signals |
| `wait4` | both | For one child, for a group, or for any, with every option. Nothing ever stops or goes on yet. ENOSYS if the usage is wanted |
| `waitid` | both | The same |
| `getpid` | both | All of it |
| `getppid` | both | All of it |
| `gettid` | both | All of it |
| `setpgid` | both | All of it but for one error: once a child has done an `execve`, its parent can't move it any more on Linux (EACCES), and here it still can |
| `getpgid` | both | All of it |
| `getpgrp` | x86-64 | All of it |
| `setsid` | both | All of it. There are no terminals yet that the new session could leave behind |
| `getsid` | both | All of it |
| `sched_yield` | both | All of it. There are no time slices yet, so a program that computes and never asks for this keeps its CPU for as long as nothing comes in from outside |
| `set_tid_address` | both | It answers, and doesn't keep the address. Nobody could see that without threads |
| `exit` | both | All of it. A process has only one thread |
| `exit_group` | both | All of it |

**Every other call answers ENOSYS.** For these there is a place in the kernel, but no
code yet:

- On both CPUs: `brk`, `kill`, `mmap`, `mprotect`, `munmap`, `rseq`, `tkill`

## Features that you can switch off

You can start a program without some of Linux. It then sees a Linux that was built
without that part: its calls answer ENOSYS, and nothing can switch it on again. Without
`file-locks`, the lock commands of `fcntl` answer EINVAL, as Linux does for any command
that it doesn't know. Everything is on unless you say otherwise:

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

## Files that carrick puts into each image

`carrick-linux` packs a folder of the host, or a tree that you build, into one file, which a machine
will map. **No program can start from one yet.** Docker mounts some files over each image, and carrick
has no mounts yet. So it puts these into the packed file, in place of what the image has there:

| Where | What is there | Under Docker |
|---|---|---|
| `/dev/null` | The null device. Nothing else is in `/dev`, unless the image has it | More devices, such as `/dev/zero` and `/dev/tty` |
| `/etc/hostname` | `carrick`, as `uname` says | The container's own name |
| `/etc/hosts` | `localhost`, and `carrick` with the address 127.0.1.1 | The container's name with its address in Docker's network |
| `/etc/resolv.conf` | Nothing | The host's name servers |
| `/dev`, `/etc`, `/proc`, `/sys`, `/tmp` | An empty folder, if the image has nothing there | File systems of their own at `/dev`, `/proc` and `/sys` |

An image whose `/etc` or `/dev` is a link or a file can't be packed. Docker 26.1.5 starts one whose `/etc`
is a link, and puts a folder in its place that has only these files. So a program doesn't find what the
image meant to have there, and nobody says so.

If you pack a folder of the host with `Image::pack`, everything in it belongs to root, and files lose the
bits that run them as their owner or its group. Pipes, sockets and devices in the folder are an error.

A packed image may have 16 GiB, and all images of a machine together have no more than that. A machine keeps
each one until it ends, also if no program uses it any more, and one that is launched twice counts once.

**Nobody may change a packed file while a machine uses it, or make it shorter.** Programs can't: for everything in
the machine it can only be read. But whoever may write to the file on the host could. If its bytes change, every
program of that image may find the new ones, at any moment. If it gets shorter, the machine breaks when somebody
reads what is gone, and on some hosts the process that runs the machine ends with SIGBUS, with all its other
machines. `Image::pack` and `Image::of` write a file that has no name, so nobody else can open it. For one that you
keep, see to it that only you can write to it. You may delete it at any time.

## Different on purpose

| Where | What a program notices | Why |
|---|---|---|
| **Addresses end at 47 bits, on every CPU** | Linux has 48 on arm64, and more on x86-64 too if the CPU has five levels of page tables. Here a program that is linked for a higher address doesn't start. A call with such an address answers EFAULT, and `arch_prctl` refuses it as a base with EPERM. The last page below 2^47 is refused too | Programs have the same addresses on both CPUs. And no code may run right beside the end of the lower half, where some CPUs make mistakes |
| **The x86-64 CPU is always the same one** | `CPUID` describes an Intel CPU of the level x86-64-v3, on any host. AES, PCLMULQDQ, UMIP and a steady clock show if the host has them. Newer things are hidden, such as AVX-512 | Programs choose their code by it. So they choose the same on every host. And the kernel doesn't save the registers of AVX-512 |
| **Addresses are the same in each run** | A program always finds its stack at the same address. One that can go anywhere is always 2^46 above the addresses in its file. On Linux it's somewhere else each time, and that makes a mistake in a program harder to misuse. **That protection is missing here** ([#4714](https://github.com/carrick-sh/carrick/issues/4714)) | A run that fails can be repeated exactly, and that is worth more while carrick is an experiment |
| **Nothing at the lowest addresses** | A program with a part there doesn't start. On Linux the limit is a setting. Debian has the same number, and root may go below it | A null pointer must find nothing |
| **Few segments** | A program with more than the limit doesn't start. Linux 6.12 has the same limit, and newer ones take more | Each part is compared with all the others, so a file with very many could keep the kernel busy |
| **Zeros around the parts of a program** | A part may begin or end inside a page. The rest of that page is zero. Linux often shows what the file has there | A part is mapped as if it were alone. The specification leaves this open |
| **`execve` looks at the whole file first** | If something in it is wrong, `execve` answers ENOEXEC and the old program goes on. For some mistakes Linux notices only when the old program is gone. Then it ends the process with SIGSEGV | Whoever asked hears what is wrong |
| **Whoever writes first is served first** | A `write` that waits for room holds up all later ones to the same output. Linux lets a shorter one go past if it fits into the pipe's last page | Otherwise short lines could go past a long one for ever |
| **A `write` that runs into a bad address** | It counts whole pages from where the buffer begins: with 5,000 good bytes it answers 4,096. Linux does so if the pipe is empty, and may answer something else if it isn't | On Linux it depends on how far the reader is, so no program can rely on it |
| **`poll` after a `write` that failed** | If the `write` into an empty pipe answered EFAULT, `poll` says that there is nothing to read. Linux 6.12 says that there is something, and a `read` then finds nothing. Linux 7.0 answers as carrick does, although `uname` says 6.12 here | A pipe that has nothing in it isn't readable |
| **A child gets both ends of a new pipe, or neither** | On Linux a child that is forked while another thread calls `pipe2` can get one end without the other. That is rare: 1 of 204,796 did on Linux 7.0. Here none does. No program can see it yet, because there are no threads | Both files get their numbers in one step. |
| **`uname` says that this is carrick** | Linux, release `6.12.0-carrick`, version `#1 SMP`, on the host `carrick` | Programs compare the numbers with what they need, so they are those of a real Linux. And everybody can see that this isn't one |
| **A robust list at one of the last 4,095 addresses** | `get_robust_list` gives it back. Linux 6.12 takes that number for an error of its own | No program can have a list there |
| **An output that somebody wants is a pipe** | `fstat` says so even if `Stdio::Inherit` leads to a file or a terminal. With `Stdio::Null` it's the null device | A container's output is one under Docker too |
| **How many names a folder has** | 2, and 1 for each folder in it, as on most file systems. In Docker, a folder that comes from more than one layer has 1 | Here nobody can tell how many layers there were |
| **When a file was read, and when it was changed** | Both are the time when it was written, as the image has it. In Docker they say when somebody unpacked the image | An image has only that one. So a program finds the same in each run |
| **How much room a file takes** | Its size in whole pages. A folder has 4,096 bytes. In Docker both depend on the host's file system | It's the same on every host |
| **Whoever is next at a pipe looks before it sleeps** | Some writes that wait at a full pipe go through where they would sleep on under Linux. And if somebody else has been faster, a waiting program stays the first in line. On Linux it usually goes to the back | Nobody has to pass a wake on to the next one, so none can be lost |
| **The pipe of an output can be smaller than on Linux** | If the machine's free memory is in small pieces, a program waits for its reader sooner | A program shouldn't fail to start because of that |

### The layers of an image

**Images aren't there yet.** When they are, carrick puts their layers together as the OCI
image specification says. Docker's store overlay2 has two ways of its own, and in a few odd
layers they differ from it and from each other. It unpacks each layer *alone*, or *over* the
older ones. The second is so if the machine's kernel lets overlays rename folders, as
Ubuntu's does on GitHub: `docker info` says "Native Overlay Diff: false" then. A test asks
whichever is there. Nobody has asked Docker's other store yet, the one of containerd.

A *mark* is the empty file `.wh.NAME`, with which a layer removes `NAME`, and `.wh..wh..opq`
is a mark for all that the older layers have in a folder.

| A layer | Docker, each layer alone | Docker, over the older ones | carrick |
|---|---|---|---|
| **brings a file, and then a mark for the same name** | Refuses the image | The new file is gone, and the old one too | The new file is there. A mark is only about older layers, wherever it stands |
| **brings a folder, and then a mark for the same name** | Refuses the image | Refuses the image | The new folder is there, for the same reason |
| **removes a folder, and brings one of that name** | What the older layers had in it is there again | Only what this layer brings is in it | As the second |
| **brings files in new folders, and then `.wh..wh..opq` beside them** | All of them are there | A folder that had the name of an older one is gone, with the new file in it | As the first |
| **brings a file, and doesn't name the older folder that it's in** | Makes the folder anew, with the rights 755. So a private one is open to everybody | The folder keeps its rights | As the second |
| **has a hard link to a file of an older layer** | Refuses the image. The specification allows that too | One more name for that file | As the second |
| **removes a file, and has a hard link to it** | The new name is missing, and nobody hears of it | Refuses the image | Refuses the image: there is no such file |
| **has a name with `..` in it** | Follows the dots, and drops them at the image's root | The same | Refuses the image. The specification doesn't say what such a name means |
| **brings a file under a name that is a file in an older layer** | A folder takes that file's place | Refuses the image | As the first |
| **brings or removes something under a name that is a link in an older layer** | A folder takes the link's place. What the link led to can't be reached by that name any more | Follows the link, inside the image | As the first. The specification doesn't say it |

## Different for now

Nobody has chosen these for good. Don't rely on them.

| Where | What a program notices |
|---|---|
| **No SIGPIPE** | If nobody reads its output or its pipe any more, `write` and `writev` answer EPIPE, and the program goes on. Linux also sends a signal, which ends most programs. Each one that is missing is counted, like a call without code |
| **How much all pipes hold together** | Only the machine's memory and the number of open files are a limit. A pipe takes memory for what is in it, up to 1 MiB. Linux has a limit for each user, and then makes pipes smaller. So one program can use up the memory of the others |
| **No time slices** | A program that only computes keeps its CPU until it waits, ends or is interrupted. So if as many programs compute as there are CPUs, others may wait for as long as they do. Linux gives each of them a turn |
| **No memory left** | The process that touches a new page then is ended. If it's the first one, you get `How::OutOfMemory`. If it's a child, its parent sees that SIGKILL ended it, and you hear nothing. A `fork` or an `execve` without memory answers ENOMEM. Linux chooses which process to end, and that may be another one |
| **A handler for a fault** | It doesn't run, and the program ends as if it had none. Linux runs it |
| **A child that ends** | Its parent gets no SIGCHLD |
| **A program that asks again and again** | With one CPU, a program that calls `wait4` with `WNOHANG` until its child has ended never stops: nobody takes the CPU from it, so the child never runs. The same goes for any loop that waits for another process and neither sleeps nor calls `sched_yield`. With more CPUs it ends, as long as one is free |
| **The limit for the stack** | `prlimit64` says 8 MiB, and the program gets what is in the table of limits above. Another limit changes only how many arguments `execve` takes |
| **How many processes there may be** | Only the machine's memory is a limit, and the 4,194,303 process numbers: `fork` answers EAGAIN when all are taken, also by children that nobody has waited for. So one program that forks without end can use up the memory of the others |
| **Two parts of a program in one page** | It doesn't start, with `StartError::SharedPage`, and `execve` answers ENOEXEC. Linux runs it, and gives the page the rights of the last part |
| **Files that say something odd** | A program doesn't start if one of its parts goes on behind the end of the file, if it begins outside its own parts, if its header doesn't say 64-bit and little-endian, or if it can go anywhere and has addresses above 46 bits all the same. You get `StartError::BadProgram`, and from `execve` ENOEXEC. Linux runs some of these. The other way round, Linux on x86-64 (6.12 and 7.0) kills a program that can go anywhere if its first part has nothing in the file, and carrick runs it |
| **A full disk** | With `Stdio::Inherit` into a file, a `write` succeeds before the bytes are on the disk. If that fails, a later `write` answers EIO, whatever the reason was. If there is no later one, the program never hears of it. On Linux the `write` itself answers ENOSPC |
| **Code that may only be executed** | A program can read it. On Linux that is a fault, if the CPU can tell the two apart |
| **Old ways into the kernel on x86-64** | `int 0x80`, a jump to 32-bit code, and a call into the vsyscall page each end the program with SIGSEGV. Linux takes all three |
| **More that `CPUID` hides** | RDRAND, RDTSCP, the CPU's name and the sizes of its caches, on every host ([#4715](https://github.com/carrick-sh/carrick/issues/4715)) |
| **The CPU's ID registers on arm64** | A program that reads one with `mrs` gets SIGILL, and Linux answers. This is read from the code, and nobody has seen it ([#4711](https://github.com/carrick-sh/carrick/issues/4711)) |
| **`sgdt`, `sidt`, `sldt`, `str` and `smsw` on x86-64** | If `CPUID` shows UMIP, they end the program with SIGSEGV. Linux gives made-up answers |
| **Alignment checks on x86-64** | A program can set the AC flag, and nothing happens. Linux then ends it with SIGBUS when it reads a number from an odd address |
| **What a program can ask about its start** | The auxiliary vector has no `AT_HWCAP` on arm64, and on both CPUs no `AT_HWCAP2`, no `AT_MINSIGSTKSZ`, nothing about `rseq`, and no vDSO |
| **`poll` on an output that nobody reads** | If it's full, `poll` says that it can be written. Linux doesn't. Both say `POLLERR`, and no `write` waits |
| **An answer that is half in a bad address** | `wait4` with its status, and `get_robust_list` with the length, answer EFAULT and may have written the first bytes. Linux leaves them alone ([#4721](https://github.com/carrick-sh/carrick/issues/4721)) |
| **`getrandom` into a bad address on arm64** | The program gets every byte before the bad address. Linux may stop a few bytes earlier |
| **All files are on one file system** | `stat` says the same device for each of them, and nothing can be written. In Docker `/dev`, `/proc`, `/sys`, `/etc/hosts` and a few more are mounts of their own, each with its own device, and a program may write in some of them also if the root is read-only |
| **Extended attributes** | An image loses them when it's packed. So files have none, and a file with capabilities of its own runs without them |
| **A link with several names** | `Image::pack` makes a link out of each name. So each has another inode, and says that it has one name. Files keep all their names |
| **Files from after April 2262, or before September 1677** | They have the last time, or the first one, that a packed image can hold |
| **A `read` that runs into a hole in its memory** | If another process reads through the same descriptor meanwhile, the bytes behind the hole are passed over, and neither gets them. On Linux the second one reads them. If the other one seeks meanwhile to just where this read would have ended, the next read still begins at the hole |
| **Links in a folder like `/tmp`** | Every link is followed. Many distributions set `fs.protected_symlinks`: if a folder is sticky and everybody may write there, Linux then follows a link in it only if it belongs to the caller or to the folder's owner. That is from proc_sys_fs(5), and nobody has asked Linux |
| **Writing to a program that runs** | Opening it for that is EROFS. Linux says ETXTBSY, also if nothing on that root can be written |
| **A damaged image** | Whatever leads into the damage answers EIO, also where Linux never does |
| **One file for output and errors, opened twice** | With `Stdio::Inherit` and `>f 2>f`, all of both is in the file, in order. On Linux one overwrites the other |

## Missing, and often wanted

- **Input and files.** A program's input is empty. It can read the files of an image, but no
  program can start with one yet, and it can't write any. There is no `/proc` or `/tmp`.
- **More memory.** `brk` and `mmap` aren't there, so a program has what its file asks
  for.
- **Threads.** A program can fork, but not with glibc's `fork()`, and it has only one
  thread.
- **Signals.** A program can say what it wants done with them, but it can't catch or send
  any. A fault ends it, with the signal that Linux would use.
- **Time.** There is no call to ask for the time or to sleep. The CPU's own counter can be
  read.
- **The network, and terminals.**
- **Shared libraries.**
