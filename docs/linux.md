# What a Linux program finds on carrick

This page is for you if you want to run a Linux program on carrick. It says which
parts of Linux are there, what you can switch off, where carrick differs from Linux
on purpose, and what is missing.

Carrick is an experiment. Most of Linux isn't there yet, and nobody has reviewed
its security. **Never run untrusted code in it.**

Containers in one machine share one kernel, and trust each other. Nothing limits yet
how much of the machine one of them uses. Nothing keeps them apart against side
channels of the CPU, such as Meltdown and Spectre: a program might guess what is in
another container's memory, or in that of the process that runs the machine. **Use one
machine for each level of trust**, on a Mac one process. That is only a precaution:
nobody has tested whether it is enough.

## Which programs start

A program starts if its file is

- a 64-bit ELF file for the CPU of the host, x86-64 or arm64,
- linked for fixed addresses, or able to go anywhere,
- and small enough for the limits below.

If it names an interpreter, such as `ld.so`, that is another file of the image, and the same
goes for it. It's loaded too, and begins first. A script with `#!` in its first line is run
by the program that it names.

It gets its arguments, its environment and 16 random bytes, as on Linux. It runs as
root, as process 1 of a container of its own, as with `docker run`. If it ends, all
others in there are killed. Its stack can grow to 8 MiB.

It is a file of an image, and so is all that it can see. It can run other programs of that
image with `execve`, and they come under the same rules.

A page of its memory is there once the program touches it, so it may have more than the
machine. A program isn't started, with `StartError::NoMemory`, if

- a single writable part is larger than the whole machine,
- there is no memory for what its file brings along,
- or its parts leave no room for a stack.

Linux starts a program with too large a part, or without room for a stack, and then kills
it.

Descriptor 0 is its input. Whoever starts it gives it some bytes, writes into a pipe, or
lends it their own standard input. If they give none, it's `/dev/null`. 1 and 2 are its
outputs.

How far a program with a C library gets depends on the library. The first two were seen only
on x86-64, and the others on both CPUs:

- **C with musl:** one small program prints, takes 10 MiB of memory, forks, and
  waits for its child, all as on Linux.

- **C with glibc 2.41:** the same.

- **Rust's standard library with musl:** those of our test programs that use it say the same
  as on real Linux.

- **Programs of Debian 13 and Alpine 3.25,** from their official images: `sh`, `bash`, perl, and
  small ones such as `seq`, `sort`, `head` and `grep` say the same as under Docker. So does a
  shell with pipelines, loops, `$(...)` and `read`. Some ask for something that is missing, and
  most of those go on without it.

An x86-64 host must have a CPU of the level x86-64-v3, or no machine starts on it. An
arm64 host must have floating point, vectors, AES with PMULL, SHA-1, SHA-256, CRC32 and
the atomic instructions of LSE, as every Mac with an M1 or newer has. The error names what
is missing.

## Limits

| What | How much |
|---|---|
| The arguments of a launch, its environment and the folder that it begins in, together, less a few bytes | 1 MiB |
| Stack, with what is on it at the start | 8 MiB |
| Open files of a program | 1024 |
| Open files, if it asks for more with `prlimit64` | 524288 |
| Segments in the program's file | 73 |
| Addresses | 47 bits |
| Lowest address that a program may have | 64 KiB |
| Entries in all `epoll` sets of a container together (`max_user_watches` in epoll(7)) | As many as fit into 4 % of the machine's memory |
| All files in memory together, with their names, records and attributes: behind that it's ENOSPC | 7/8 of the machine's memory |
| A `write` or `writev` that nobody else's bytes can split, at most | 4 KiB |

If the first is too much, you get `Error::TooBig`.

## System calls

These work, within the limits that are named, and on both CPUs unless it says otherwise:

- **`read`:** From a pipe, from the program's input, and from a file of the image. With `O_NONBLOCK`, a `read` that would wait answers EAGAIN. An output can't be read (EBADF).

- **`readv`:** Like one `read` that fills one buffer after the other.

- **`pipe`, only on x86-64:** All of it.

- **`pipe2`:** All of it. With `O_DIRECT` it's a pipe of packets, and only the writing end says so. A packet that goes in behind plain bytes, into their page, is part of them *(record: `pipe_packets`)*.

- **`open`, only on x86-64:** Everything that a program's image has, if it comes with one. `O_CREAT` and `O_TRUNC` work in the container's root and in a tree in memory, and `O_TMPFILE` is ENOSYS there. In a root that can only be read (`Container::read_only`, as with Docker's `--read-only`) a file can't be opened for writing, nor made: EROFS. A file that a program runs is ETXTBSY for whoever wants to write to it or empty it. The devices in `/dev` work, and so do those of an image that are one of them. Any other device is ENXIO, and is counted like a call without code, and so is a named pipe in a root that can only be read. Everywhere else a named pipe opens, and waits for its other end as in fifo(7). With `O_DIRECT` that is EINVAL at once, where Linux first waits for the other end or says ENXIO. What goes through it doesn't change the file's times, and on Linux each `write` does. Without an image every path is ENOENT.

- **`openat`:** The same.

- **`creat`, only on x86-64:** `open` to write, with `O_CREAT` and `O_TRUNC`.

- **`mkdir`, only on x86-64:** The same as `mkdirat`, from the current folder.

- **`mkdirat`:** All of it. In a root that can only be read it's EROFS, and EEXIST for what is there *(record: `makes_names`)*.

- **`mknod`, only on x86-64:** The same as `mknodat`, from the current folder.

- **`mknodat`:** Pipes with a name, devices, sockets' names and files, in the root and in a tree in memory *(record: `makes_special`)*. As in Docker, no device opens in a tree in memory but in `/dev`: EACCES. In `/dev` and in the root those open that are one of the five in `/dev`, and any other is ENXIO.

- **`rmdir`, only on x86-64:** The same as `unlinkat` with `AT_REMOVEDIR`. A folder on which something is mounted keeps its name: EBUSY.

- **`unlink`, only on x86-64:** The same as `unlinkat` without a flag.

- **`unlinkat`:** All of it, for the name of a file and with `AT_REMOVEDIR` for a folder. In a root that can only be read it's EROFS *(record: `makes_names`)*. A file that somebody has open stays until they close it.

- **`symlink`, only on x86-64:** The same as `symlinkat`, from the current folder.

- **`symlinkat`:** All of it. In a root that can only be read it's EROFS *(record: `makes_links`)*.

- **`link`, only on x86-64:** The same as `linkat` without a flag.

- **`linkat`:** All of it, in a tree in memory. Each name counts as one of the tree's files, as on Linux *(record: `makes_links`)*.

- **`rename`, only on x86-64:** The same as `renameat`, from the current folder.

- **`renameat`:** All of it, in a tree in memory. In a container's root it's EROFS for now, also where that can be written *(record: `moves_names`)*.

- **`renameat2`:** With `RENAME_NOREPLACE`. `RENAME_EXCHANGE` and `RENAME_WHITEOUT` are EINVAL. Linux's tmpfs can do both, and a tree in memory can't yet (#5826).

- **`chmod`, only on x86-64:** All of it. In a root that can only be read it's EROFS.

- **`fchmod`:** The same. Of a pipe, an input or an output it's ENOSYS, and that is counted. On Linux it works.

- **`fchmodat`:** The same as `chmod`.

- **`fchmodat2`:** The same, and of a pipe as `fchmod`.

- **`chown`, only on x86-64:** All of it. In a root that can only be read it's EROFS. Every program is root, so it may give a file to anybody. A file no longer runs as its owner then, also if nothing else changes *(record: `changes_files`)*.

- **`lchown`, only on x86-64:** The same, for a link itself.

- **`fchown`:** The same. Of a pipe as `fchmod`.

- **`fchownat`:** The same, and of a pipe as `fchmod`.

- **`utime`, only on x86-64:** The same as `utimensat`, in whole seconds.

- **`utimes`, only on x86-64:** The same, in microseconds.

- **`futimesat`, only on x86-64:** The same, in microseconds, and from a folder.

- **`utimensat`:** All of it. In a root that can only be read it's EROFS, and of a pipe as `fchmod`. Years that are far away are under "Different for now".

- **`listxattr`:** There are no extended attributes, so the list is empty. The other calls for them are ENOSYS.

- **`llistxattr`:** The same.

- **`flistxattr`:** The same.

- **`sync`:** Nothing waits to be written anywhere, so there is nothing to do.

- **`lseek`:** All of it. A file has no holes: `SEEK_DATA` stays where it is, and `SEEK_HOLE` goes to the end. For a folder, only `SEEK_SET` and `SEEK_CUR`.

- **`pread64`:** All of it.

- **`pwrite64`:** A file in the container's root or in a tree in memory, also with `O_APPEND`, which sends it to the end *(record: `writes_files`)*. For a timerfd, a set, a pidfd and a file of `/proc` it's ENOSYS, and that is counted.

- **`truncate`:** All of it, in the container's root and in a tree in memory. A program that runs is ETXTBSY, before its length is looked at. Where nobody can make a file, such as in `/proc`, it's ENOSYS, and that is counted. In a root that can only be read it's EROFS *(record: `writes_files`)*.

- **`ftruncate`:** The same. For a file of `/proc` it's ENOSYS, and that is counted.

- **`fsync`:** Nothing waits to be written anywhere, so there is nothing to do for a file or a folder. A pipe or a device is EINVAL, as on Linux. For a file of `/proc` it's ENOSYS, and that is counted.

- **`fdatasync`:** The same.

- **`chdir`:** All of it.

- **`fchdir`:** All of it.

- **`getcwd`:** All of it.

- **`readlink`, only on x86-64:** All of it.

- **`readlinkat`:** All of it.

- **`write`:** To any descriptor that is open for writing. What one call writes into a file goes in as one piece, and `RLIMIT_FSIZE` holds: whoever goes behind it gets SIGXFSZ and EFBIG *(record: `writes_files`)*. An output is like a pipe, or like `/dev/null` if nobody wants it. With `O_NONBLOCK`, a `write` that would wait answers EAGAIN, or how much went in.

- **`writev`:** Like one `write` of all its pieces.

- **`close`:** All of it.

- **`close_range`:** All of it.

- **`dup`:** All of it.

- **`dup2`, only on x86-64:** All of it.

- **`dup3`:** All of it.

- **`fcntl`:** It duplicates, and reads and sets close-on-exec and the flags. `F_GETPIPE_SZ` and `F_SETPIPE_SZ` read and set the size of a pipe, from 4 KiB to 1 MiB. `F_SETOWN` and `F_GETOWN` say who gets SIGIO from an end of a pair of Unix sockets, and `O_ASYNC` switches it on *(records: `unix_pair_signs`, `unix_pair_owner`)*. ENOSYS for an owner that is a group or a thread, for the owner of any other file, for the size of an output that is a pipe, for `O_NOATIME` on a pipe and on `/dev/null`, for `O_ASYNC` on any pipe and on a stream of IPv4, for `O_DIRECT` on a pipe with a name, for locks, and for the other commands that Linux knows.

- **`stat`, only on x86-64:** All of it. "Different on purpose" has the few things that an image doesn't say.

- **`lstat`, only on x86-64:** The same.

- **`fstat`:** The same. An input or an output is a pipe that belongs to root, or the null device if there is none. The times of these are 1970, and so are those of a pipe from `pipe2`. On Linux a pipe has the time when it was made.

- **`newfstatat`:** The same. An unknown flag is always EINVAL, as Linux 6.12 has it. With an empty or null path, `AT_EMPTY_PATH` and a descriptor, Linux 7.0 doesn't look at unknown flags, and answers. `statx` is the same. For now carrick does as 6.12 ([#4936](https://github.com/carrick-sh/carrick/issues/4936)). But a null path with `AT_EMPTY_PATH` is an empty one, as Linux 7.0 has it. On 6.12 that is EFAULT for every number below 0, and so for the working folder ([#4936](https://github.com/carrick-sh/carrick/issues/4936)).

- **`statx`:** What `stat` says, whatever a program asks for. It never says when a file was made, which attributes it has, or on which mount it is, and its mask says so.

- **`access`, only on x86-64:** All of it. A file in a mount from which no program may run is EACCES for `X_OK`, whatever its mode says *(record: `never_runs`)*. In a root that can only be read no file or folder can be written, so that is EROFS. A device and a named pipe can, as on Linux. In Docker, a device that the container may not use is EPERM for `R_OK` and `W_OK`, and here it is 0.

- **`faccessat`:** The same.

- **`faccessat2`:** The same.

- **`statfs`:** All of it. A path leads where it does for `stat`. See "Different on purpose" for what an image calls itself.

- **`fstatfs`:** The same for a descriptor. A pipe is on the file system of all pipes, as on Linux, and so are an input and an output, unless they are the null device.

- **`getdents64`:** All of it. As many names as fit always come at once. Linux may stop between two names when a signal comes, and the next call goes on there.

- **`ioctl`:** `FIOCLEX`, `FIONCLEX`, `FIONBIO`, `FIOASYNC` of a pair of Unix sockets, and `FIONREAD` of a file, of a pipe and of the program's input. There are no terminals, so whatever is for them is ENOTTY, as is what Linux doesn't know. No two files share blocks, so `FICLONE` is EOPNOTSUPP, and `cp` then copies. ENOSYS for `FIONREAD` of an output, and for what Linux knows of some files and carrick doesn't: `FIGETBSZ`, `FIBMAP`, `FIOQSIZE`, `FIOASYNC` of anything else, the attributes, `FIEMAP`, copies that share their blocks, `FS_IOC_GETFSUUID`, the older names of `fallocate` (`FS_IOC_RESVSP` and four more), and freezing a file system.

- **`fadvise64`:** It takes any advice that Linux knows, and does nothing. All of an image is in memory.

- **`poll`, only on x86-64:** It looks at any list, and waits for any number of descriptors, also none, for as long as the call says. ENOSYS, if nothing is ready and one of them can't be waited for yet: an input that nobody asks for its bytes, or an output that doesn't have now what the call wants. As on Linux, a list may have as many entries as the limit for open files says, so 524,288 at most. If another thread closes a descriptor in the list, nobody wakes for that, and the next look says `POLLNVAL`.

- **`ppoll`:** The same. While it waits, the thread has the signal mask that the call brings. With a time of 0 it is EINTR if the mask lets a signal through that was waiting, and nothing is ready.

- **`select`, only on x86-64:** The same as `pselect6` without signals, but for the time: it is a `struct timeval`.

- **`pselect6`:** All of it, with the three sets, the time that is left, and the signals. It waits as `poll` does, and answers ENOSYS for the same few things that can't be waited for yet. A descriptor that is closed when the call begins is EBADF. If another thread closes one later, nobody wakes for that, and the next look puts it into every set that has asked for it, as on Linux. One thing is different on purpose: Linux ignores the bits behind the room that a process's table of descriptors has, and that room never shrinks. Here the room ends with the 64 descriptors in which the highest open one is. So a closed descriptor far above that one is ignored where Linux may say EBADF, if the process once had more of them open. select(2) says that it's ignored.

- **`eventfd`, only on x86-64:** The same as `eventfd2` without a flag.

- **`eventfd2`:** All of the number and its three flags, for `read`, `readv`, `write`, `writev`, `poll`, `ppoll`, `select`, `pselect6`, `dup`, `fcntl`, `lseek`, `pread64` and `close`. A `write` has to bring exactly 8 bytes, and more than that is EINVAL too, which eventfd(2) doesn't say. In a `writev` each piece is such a write of its own. ENOSYS, and counted, for what nobody has asked real Linux yet: `fstat`, `fstatfs`, `fadvise64` and `FIONREAD`.

- **`timerfd_create`:** `CLOCK_MONOTONIC` and `CLOCK_BOOTTIME`, which are one clock here, with both flags. The timer works with `read`, `readv`, `poll`, `ppoll`, `select`, `pselect6`, `dup`, `fcntl` and `close`, and a child has the same one. A `write` is EINVAL, and so is a `writev`, before anybody looks at its list. A `read` says how often its time has come since the last one, also if the interval is a nanosecond, and the clock wakes nobody for a timer that nobody reads. ENOSYS, and counted, for what isn't there yet: `CLOCK_REALTIME`, because no timer would hear that somebody has set that clock (#5692), and for what nobody has asked real Linux: `fstat`, `fstatfs`, `fadvise64`, `FIONREAD`, `lseek` and `pread64`. The two clocks whose name ends in `_ALARM` are EPERM, as timerfd_create(2) has it for a program without `CAP_WAKE_ALARM`.

- **`timerfd_settime`:** All of it, for these timers. `TFD_TIMER_CANCEL_ON_SET` is taken and does nothing, as for any clock that nobody can set. As on Linux, a bad address for the old setting is EFAULT, and the new one counts all the same *(record: `timerfd_create`)*.

- **`timerfd_gettime`:** All of it, for these timers.

- **`epoll_create`, only on x86-64:** The same as `epoll_create1` without a flag. Its size has to be above 0, and says nothing else.

- **`epoll_create1`:** All of it. What the other calls say of a set: `poll` and `ppoll` find it readable when something in it is ready, `read`, `readv`, `write` and `writev` answer EINVAL, and `dup`, `fcntl` and `close` do what they always do. ENOSYS, and counted, for what nobody has asked real Linux yet: `pread64`, `lseek`, `fstat`, `fstatfs`, `fadvise64` and `FIONREAD`, and for a `poll` that would have to wait for a set.

- **`epoll_ctl`:** Pipes and eventfds, with every flag: `EPOLLET`, `EPOLLONESHOT` and `EPOLLEXCLUSIVE` too, and `EPOLLWAKEUP` does nothing. ENOSYS, and counted, for a timerfd, a signalfd, a pidfd, another set, and the program's input and outputs. EPERM for a file, a folder and the null device, as on Linux. ENOSPC if the container has too many entries ("Limits"). An entry that wants both sides of an eventfd asks for one after the other. So if other threads read and write in between, one answer may name both sides although they were never there together, or neither. We haven't seen on Linux whether that can happen there.

- **`epoll_wait`, only on x86-64:** All of it. If its process stops meanwhile, the call answers EINTR once that goes on, and doesn't wait on as `poll` does *(record: `epollstopcont`)*. If the program has no memory where an event should go, the call says how many there were before, and EFAULT if there was none. That event is the first of the next call.

- **`epoll_pwait`:** The same. While it waits, the thread has the signal mask that the call brings. With a time of 0 it runs no handler, and that is so on Linux too.

- **`signalfd`, only on x86-64:** The same as `signalfd4` without a flag.

- **`signalfd4`:** All of it, for `read`, `readv`, `poll`, `ppoll`, `select`, `dup`, `fcntl` and `close`. Whoever reads or polls there gets the signals of its own thread and process, whoever has made the descriptor. What waits is read lowest number first, as `rt_sigtimedwait` takes it. A signal that is read into a place without memory is gone. A `write` is EINVAL. ENOSYS, and counted, for what nobody has asked real Linux yet: `fstat`, `fstatfs`, `fadvise64` and `FIONREAD`. A child's signal says 0 for its times, as in a handler.

- **`socket`:** Streams of IPv4, with both flags. They go from one program of a container to another one, by any address of 127.0.0.0/8. ESOCKTNOSUPPORT for the other types of IPv4, such as datagrams, and EAFNOSUPPORT for every other family, also for IPv6 and Unix sockets, of which there are only pairs. As on Linux, an unknown flag comes before that, and is EINVAL. So is a type that there isn't, if the family has a number below 46, which Linux could know. Without the feature `internet` there is no IPv4 either. `read`, `readv`, `write` and `writev` move its bytes, and `ioctl` has `FIONBIO` and `FIONREAD`. `poll`, `ppoll`, `select` and `pselect6` wait for a socket. `epoll_ctl`, `fstat`, `sendmsg` and `recvmsg` are ENOSYS, and counted.

- **`bind`:** An address of 127.0.0.0/8, or 0.0.0.0 for all of them, and a port or 0 for a free one. Who may have a port beside whom is as on Linux, also with `SO_REUSEADDR` *(record: `tcp_binds`)*. `connect` looks at the length of the address once it knows that the descriptor is open (EBADF), and before it asks whether that is a socket (ENOTSOCK). `bind` does so after both.

- **`listen`:** All of it.

- **`accept`:** All of it.

- **`accept4`:** All of it. An unknown flag comes after the question whether the descriptor is open (EBADF), and before the one whether it's a socket (ENOTSOCK).

- **`connect`:** To any address of 127.0.0.0/8, and to 0.0.0.0, which means 127.0.0.1. Any other address is ENETUNREACH. `AF_UNSPEC` is EAFNOSUPPORT: see "Different on purpose".

- **`getsockname`:** All of it.

- **`getpeername`:** All of it.

- **`setsockopt`:** `SO_REUSEADDR`, `SO_LINGER`, `SO_RCVTIMEO`, `SO_SNDTIMEO`, `SO_KEEPALIVE` and `TCP_NODELAY`. The last two are remembered, and nothing else comes of them: no byte waits for another one, and nobody gets lost between two programs of one machine. Any other option is ENOPROTOOPT, as if Linux didn't know it. One that Linux may know is counted, which is every number below 1000, also of the level `IPPROTO_IP`.

- **`getsockopt`:** The same six, and `SO_ERROR`, `SO_TYPE`, `SO_PROTOCOL`, `SO_DOMAIN` and `SO_ACCEPTCONN`. `SO_ERROR` tells an error once, and another call that tells it takes it away. So does one whose answer can't be written, but not one without a length *(record: `tcp_after_a_break`)*. Any other option is ENOPROTOOPT, as with `setsockopt`.

- **`sendto`:** For a stream, with `MSG_DONTWAIT` and `MSG_NOSIGNAL`. Any other flag is forgotten, as on Linux *(record: `tcp_messages`)*, but for `MSG_OOB`: see "Different on purpose". An address has to be there, and nobody looks at what it says.

- **`recvfrom`:** For a stream, with `MSG_DONTWAIT`, `MSG_PEEK`, `MSG_TRUNC`, `MSG_WAITALL` and `MSG_ERRQUEUE`. Any other flag is forgotten, as with `sendto`, but for `MSG_OOB`.

- **`shutdown`:** All of it. On a socket that still connects it ends the connect, whichever direction it names *(record: `tcp_sleepers`)*.

- **`socketpair`:** Streams of Unix, with both flags, and with the protocols 0 and 1. ESOCKTNOSUPPORT for the other types. Neither end has a name, and `getsockname` and `getpeername` say only the family *(record: `unix_pair_told`)*. Everything that works with a stream of IPv4 works with these too, and `sendmsg` and `recvmsg` besides.

- **`sendmsg`:** For a pair of Unix sockets, with the flags of `sendto`. Descriptors go with the bytes (`SCM_RIGHTS`), up to 253 in one message, and each file stays open on its way *(records: `unix_rights`, `unix_rights_full`)*. ETOOMANYREFS once more are on their way than the program may have open *(record: `unix_rights_many`)*. Linux counts all files that a user has on their way, and here it's all of the container. Up to 131,071 bytes may stand beside a message, and more is ENOBUFS *(record: `unix_beside`)*. That is what Linux has unless an administrator says otherwise (`net.core.optmem_max`). Anything else than descriptors there is EINVAL, and counted. For a stream of IPv4 it's ENOSYS, and counted.

- **`recvmsg`:** The same, with the flags of `recvfrom` and `MSG_CMSG_CLOEXEC`. A file that there is no room for is closed, and `MSG_CTRUNC` says so. That's also what happens if the program's place for its number isn't there. Without memory for the new numbers it's ENOMEM, and the message stays.

- **`brk`:** All of it.

- **`mmap`:** Memory of the program's own, memory that it shares with its children (`MAP_SHARED` with `MAP_ANONYMOUS`), and files, private or shared, at any place or a fixed one. A file in a tree in memory can be written that way too, if it's open for that *(record: `shared_writes`)*. ENOSYS with `MAP_DROPPABLE`, with `MAP_GROWSDOWN` for memory of the program's own, and with `MAP_32BIT`. `MAP_SYNC` with `MAP_SHARED_VALIDATE` is EOPNOTSUPP, and other kinds of mappings ignore it, as mmap(2) says. A file in a mount from which no program may run is EPERM with `PROT_EXEC`, and `mprotect` doesn't give that right later (EACCES) *(record: `never_runs`)*. On Linux some file systems, such as ext4, refuse it for those too. There are no large pages, so `MAP_HUGETLB` answers ENOMEM, and ENOSYS with `MAP_NORESERVE`.

- **`munmap`:** All of it.

- **`mprotect`:** All of it.

- **`mremap`:** All of it.

- **`madvise`:** `MADV_DONTNEED`, `MADV_DONTNEED_LOCKED` and `MADV_FREE` let pages go, and `MADV_DONTFORK` and `MADV_DOFORK` say what a child gets. Other advice that changes nothing for a program answers 0, as on Linux. ENOSYS for `MADV_WIPEONFORK`, `MADV_REMOVE`, `MADV_POPULATE_READ`, `MADV_POPULATE_WRITE` and `MADV_COLLAPSE`. EINVAL for the guard pages of Linux 6.13.

- **`msync`:** All of it. What a program writes to a shared mapping is in the file at once, and nothing else is left to do for any file that a program can write.

- **`mincore`:** All of it, and it brings no page. A page of shared memory is there as soon as anybody has touched it. A page of an image always is, because all of an image is in memory. On Linux it's there once somebody has read it. The same goes for a page behind the end of an image's file: here it's there, and on Linux 6.12 whoever could write the file hears that it isn't.

- **`getrandom`:** All of it. All the bytes always come at once. Linux may stop in the middle of a long one when a signal comes, and answers how many there are *(asked by hand, Linux 7.0 on x86-64: some 7.6 MB of 512 MiB after 20 ms, with `SA_RESTART` and without)*. Here the handler runs behind the whole call.

- **`arch_prctl`, only on x86-64:** Sets and reads the bases of FS and GS. ENOSYS for switching `CPUID` off, for asking which states of the CPU a program may use, and for the shadow stack's status. Any other code is EINVAL.

- **`prctl`:** What a process says about itself, and what it asks: the operations in the table below. EINVAL for every other one. Those that Linux knows are counted, and so is every number below 1000, because a later Linux may know it.

- **`rt_sigaction`:** Remembers what the program wants done with a signal, and gives it back. An ignored signal does nothing. Sent signals run their handlers (`SA_ONSTACK`, `SA_NODEFER`, `SA_RESETHAND` and `SA_RESTART` work); see "Different for now" for what still isn't there. If an action has no `SA_RESTORER`, its handler goes back to a page of the kernel's on arm64, and on x86-64 the program gets SIGSEGV, as on Linux. With `SIG_IGN` or `SA_NOCLDWAIT` for SIGCHLD, a child that ends leaves nothing to wait for. With `SA_NOCLDSTOP` no SIGCHLD comes when a child stops or goes on *(record: `stopmatrix-waits`)*.

- **`rt_sigprocmask`:** All of it.

- **`rt_sigsuspend`:** All of it. Only a handler ends it, and then it answers EINTR, with `SA_RESTART` too. The mask from before is back behind the handler.

- **`pause`, only on x86-64:** The same, without a mask.

- **`rt_sigpending`:** All of it for a whole set of 8 bytes. ENOSYS for less.

- **`rt_sigreturn`:** Copies the signal frame once, checks every field before changing anything, and restores registers, vector state, alternate stack and mask. A bad or unreadable frame sends SIGSEGV.

- **`kill`:** To one process, to the caller's group, to another group, or to everybody. A signal that stops a process does so, and SIGCONT makes it go on. While it stands, every other signal but SIGKILL waits. If the thread that gets SIGTSTP sleeps where only a kill cuts it short, no other thread takes it, and nobody stands before that sleep is over: in `vfork` *(record: `stop_short`)*, and while it waits for a folder's turn *(inferred: a program can't hold such a turn for a known time)*. Nobody is refused with EPERM, because every program is root.

- **`tkill`:** The same, for one thread. What waits for it is its own, and a deadly signal still ends the process.

- **`tgkill`:** The same.

- **`rt_sigtimedwait`:** All of it: sigwait(3), sigwaitinfo(2) and sigtimedwait(2) stand on it. It takes the lowest signal of its set, the thread's own before those of the process, and no handler hears of that one. EAGAIN once its time is over. With a time of 0 it only looks, and never says EINTR. If the place for the `siginfo_t` is bad, the answer is EFAULT and the signal is gone *(records: `rt_sigtimedwait`, `rt_sigtimedwait-sleeps`)*. A stop ends it with EINTR too, once the process goes on, and what came meanwhile is for the next call *(record: `waits_for_signals-stops`)*. It never gets SIGKILL or SIGSTOP, also if its set has them.

- **`rt_sigqueueinfo`:** A signal with a value, for a process: sigqueue(3) stands on it. 48 bytes of the `siginfo_t` arrive, the kernel writes the signal's number itself, and the rest is 0. If the rest isn't 0, the answer is E2BIG for a code that Linux doesn't know. Only to its own number may a thread say that the kernel has sent it, or `tkill`: EPERM for any other *(records: `rt_sigqueueinfo`, `rt_sigqueueinfo-queue`)*. Real-time signals wait in a queue, whoever sends them: the lowest first, and those of one number in the order in which they came. `RLIMIT_SIGPENDING` of the receiver says how many may wait, and one more is EAGAIN for `tkill` and for a value.

- **`rt_tgsigqueueinfo`:** The same for one thread of a process: pthread_sigqueue(3) stands on it *(record: `rt_sigqueueinfo`)*.

- **`sigaltstack`:** Remembers the alternate stack, runs `SA_ONSTACK` handlers on it, disarms on entry with `SS_AUTODISARM`, and restores `uc_stack` on `rt_sigreturn`.

- **`futex`:** Sleeps and wakes at a number (`FUTEX_WAIT`, `FUTEX_WAKE` and both with bits), moves sleepers to another one (`FUTEX_REQUEUE`, `FUTEX_CMP_REQUEUE`), and changes a number on the way (`FUTEX_WAKE_OP`). It works in one process and across shared memory. Two processes that run in one memory (`CLONE_VM`) also meet there with `FUTEX_PRIVATE_FLAG`, though futex(2) says that this flag is for one process *(record: `lent-wakes`)*. A sleeper that was moved and is then stopped (`SIGSTOP`, a debugger, `docker pause`) begins its call again when it goes on, and with the address that it was called with. So it's back at its first number, or hears EAGAIN if that has changed *(record: `futex_requeue-stopped`)*. Locks that know their owner (`FUTEX_LOCK_PI` and its family) are ENOSYS, and counted as unknown.

- **`set_robust_list`:** Each thread remembers its own list. When a thread leaves or calls `execve`, the kernel walks it (up to 2,048 entries and `pending`), marks owned locks `FUTEX_OWNER_DIED` while keeping `FUTEX_WAITERS`, wakes one non-private sleeper, marks PI entries without waking, and stops at the first fault without handling `pending`. See "Different on purpose" for what happens if memory runs out.

- **`get_robust_list`:** All of it, for every thread in the container. One that has ended has no list any more. EPERM for another process that leaves no core file (`PR_SET_DUMPABLE`), also when it has ended.

- **`prlimit64`:** It reads and sets the limits of every process in the container, also of one that has ended and that nobody has waited for. A new limit for open files holds. The one for the number of processes isn't for root on Linux either, and every program here is root. Most others are taken and change nothing: one for the stack is for the next program, and the rest have nothing to count yet. Those for the data (`RLIMIT_DATA`) and for all addresses (`RLIMIT_AS`) hold in `mmap`, `mprotect`, `mremap`, `brk` and `execve`, and count what Linux counts. ENOSYS for a CPU time below 2^32 seconds, because nothing would hold it. A hard limit never goes up (EPERM), not even for root.

- **`umask`:** All of it, for new files and folders.

- **`uname`:** All of it. See "Different on purpose" for what it says.

- **`getuid`:** All of it: 0, because every program is root. See "Different for now".

- **`geteuid`:** The same.

- **`getgid`:** The same.

- **`getegid`:** The same.

- **`getgroups`:** All of it. A program is in root's group and in no other: see "Different for now".

- **`setuid`:** Only to 0, and that changes nothing. ENOSYS for any other user. The number 2^32 - 1 is no user, and EINVAL.

- **`setgid`:** The same for the group.

- **`sched_setaffinity`:** For every thread and process that the caller can see, by its number. Everybody is root in its container, so nobody hears EPERM. Non-existent CPUs are ignored; an empty intersection with the machine's CPUs is EINVAL; short masks are zero-extended. When it returns, the thread has left each CPU that it may no longer be on. If it's in the middle of a call there, the caller waits until that call pauses or ends, as our kernel never takes a CPU away in the middle of one. The longest stretch without a pause that we know of is in `read`: it copies up to 1 MiB before others have a turn. A process that has ended keeps its CPUs, and takes others, until somebody has waited for it.

- **`sched_getaffinity`:** Returns the thread's own allowed CPU set (inherited on `fork`, `vfork`, and `clone`), at most 64 CPUs, always 8 bytes.

- **`getcpu`:** Returns the current CPU and node 0. Either pointer may be null.

- **`rseq`:** All of it, with a few differences: see below.

- **`sysinfo`:** How long the machine is up, how much memory it has, how much of that is free, and how many threads there are. The rest is 0: see "Different for now".

- **`getrusage`:** For the process and the thread: both times, the most memory that the process ever had, faults, and how often it has slept and given way. Those of its children count once somebody has waited for them. For what is always 0 see "Different for now".

- **`times`:** Own process CPU time and reaped children's CPU time in 10 ms ticks (`USER_HZ = 100`), with elapsed ticks from the machine's own monotonic clock (starting at 0 when the machine boots, whereas Linux starts `(2^32 / HZ) - 300 s` before boot). A `NULL` pointer returns the elapsed ticks alone; an unmapped or read-only pointer answers `EFAULT`.

- **`clock_gettime`:** Every clock. Those that say how long somebody has worked go by its number: any process of the container, also one that has ended until its parent has waited for it, and any living thread of the own process. For a first thread that has left see "Different for now". A coarse clock goes on every 4 ms, as on Debian, and shows until then what it was at that moment. The clocks for a device are EINVAL, because there is none.

- **`clock_getres`:** The same.

- **`gettimeofday`:** All of it. For the time zone it says 0 minutes west and no summer time. On Linux that is a setting of the machine, and usually the same.

- **`time`, only on x86-64:** All of it.

- **`nanosleep`:** All of it.

- **`clock_nanosleep`:** By the wall clock, the monotonic one, the one since the machine began, and by atomic time. By the raw clock, a coarse one or the one for a thread's work it's EOPNOTSUPP, as on Linux. By the clock of a process's work, or of another thread's, it's ENOSYS. The two alarm clocks are EPERM. Linux says so to whoever hasn't got `CAP_WAKE_ALARM`, as in Docker, if the machine has a clock that can wake it.

- **`alarm`, only on x86-64:** All of it. It sets the same timer as `setitimer` with `ITIMER_REAL`, as on Linux.

- **`getitimer`:** All of it.

- **`setitimer`:** `ITIMER_REAL`, and SIGALRM comes. The timer goes on through `execve`, and a child hasn't got it. One that comes again and again stands still once it has rung. It goes on once somebody takes the process's SIGALRM from where it waits: a handler, `rt_sigtimedwait`, a `read` of a signalfd *(record: `signalfd_alarm`)*, or a thread that lets it through although it's ignored. If it was ignored as it came, or `sigaction` has thrown it away, there is nothing to take, and the timer stands still. It goes on in its old beat, without the times that have gone by, as on Linux *(record: `getitimer_again`)*. One case is different, as far as we know: if another thread lets an ignored SIGALRM go by, because the one that held it back no longer takes it, the timer stands still. `ITIMER_VIRTUAL` and `ITIMER_PROF` go by the time that all threads of a process have worked, bring SIGVTALRM and SIGPROF, and never wait for a handler *(record: `itimer_prof_threads`)*. Such a signal is never early. It can be late by a millisecond on each CPU that runs the process, and the next one comes a millisecond after it at the earliest. All those that a shorter interval would have brought meanwhile are one. The timer still keeps its beat. The first one that a process sets can say ENOMEM: see "Different on purpose".

- **`restart_syscall`:** EINTR, which Linux says to whoever calls it without a reason.

- **`execve`:** Any thread may call it. All others are gone then, and the new program has the process's number. It goes the same way to a file as `open`. A folder, a file that nobody may run, or one in a mount from which no program may, is EACCES, and so is a script or a program whose interpreter is one. ENOEXEC for a file that couldn't be started either. An interpreter that is too short for a program is EIO, and one that is no program for this CPU ELIBBAD. A file that somebody has open to write is ETXTBSY. A program counts as running until its memory goes, also if it has unmapped its own code, and its interpreter only until the program has started *(record: `busy_parts`)*. Different for now: whoever has closed a file and still has it mapped to write doesn't count, because nobody can write through a mapping of a file yet. Up to five scripts can run each other. As many arguments fit as on Linux: a quarter of the stack limit, so 2 MiB if nobody has changed that.

- **`clone`:** What `fork` does, also glibc's `fork()`, also with another stack for the child, and with any signal that the child sends its parent when it ends, or none. The signal does what it would if `kill` had sent it. It's SIGCHLD again once the child or its parent has become another program. The number 0 is no signal, and neither is one above 64. Linux 6.12 and 7.0 take those too, and 7.3 refuses them. Beside that `CLONE_CHILD_SETTID`, `CLONE_PARENT_SETTID` and `CLONE_CHILD_CLEARTID`. `CLONE_VM` with `CLONE_VFORK` is `vfork`, on a stack of its own too: so do musl's `posix_spawn`, `system` and `popen` ask. With `CLONE_VM` alone both run in one memory, and the child has no other stack for its handlers *(records: `clone-lends`, `clone-stack`, `lent`, `lent-numbers`)*. With `CLONE_VFORK` alone the child has a copy, and its parent waits all the same *(record: `clone-vfork`)*. **With `CLONE_FS` both have one folder and one umask:** what one changes with `chdir`, `fchdir` or `umask`, the other has too, also after one of them has run another program, and as long as either lives. `CLONE_VM` alone shares neither of the two *(record: `clone-folder`)*. With `CLONE_VM` the 0 of `CLONE_CHILD_CLEARTID` is there when the child ends or runs another program, before a parent in `CLONE_VFORK` goes on *(record: `lent-zero`)*. **`CLONE_THREAD` makes a thread,** if it shares the memory, the actions, the folders and the descriptors, as `pthread_create` asks. All four flags for its number and `CLONE_SETTLS` work with it, and `CLONE_SETTLS` for a process too *(record: `lent-register`)*. `CLONE_PIDFD` gives a descriptor of the new process or thread, which goes where `CLONE_PARENT_SETTID` would write. So both together are EINVAL, and if nothing can be written there it's EFAULT, and nobody is made *(record: `clone-pidfd`)*. EINVAL for flags that Linux doesn't take together. ENOSYS for every other flag.

- **`clone3`:** What `clone` makes, with a record of 64 to 4,096 bytes, and only zeros behind the 88 that Linux 7.0 knows. glibc makes its threads with it, and starts programs. `CLONE_CLEAR_SIGHAND` works: whatever has a handler gets its default in the child, and what is ignored stays so. Its mistakes come in Linux's order *(records: `clone3`, `clone3-order`, `clone3-signals`)*. `CLONE_PIDFD` has a place of its own, and EINVAL if that is the one for the number too *(record: `clone3-pidfd`)*. `CLONE_INTO_CGROUP` is EBADF with any descriptor, because there are no cgroups that one could stand for. ENOSYS for a number of one's own choice (`set_tid`), for a new namespace, and for the flags that are ENOSYS in `clone`. Linux says EPERM to the first two if the caller has no rights.

- **`fork`, only on x86-64:** All of it. The child has a copy of the memory, the descriptors, the umask, the limits, and what its parent has said about signals.

- **`vfork`, only on x86-64:** All of it. The child is in its parent's memory, with copies of the rest as after `fork`. The parent sleeps until the child has become another program or has ended. If the child has made threads, its first one counts: once that has left, the parent goes on, though the others are still in its memory. A signal that ends the parent does so at once, and the child goes on. No memory for it is ENOMEM.

- **`wait4`:** For one child, for a group, or for any, with every option. With `WUNTRACED` it hears of a child that has stopped, and with `WCONTINUED` of one that goes on, each once *(records: `kill-stopped`, `wait4-signals`)*. An orphan brings such news along if nobody has asked for it *(record: `stop_heir`)*. With `__WNOTHREAD` a thread finds only the children that it has made itself. If a thread leaves, the oldest one that is left gets its children, and that one gets orphans too. After an `execve` the new program has all of them, and each sends it SIGCHLD when it ends, whatever the old program asked for *(record: `wait4_threads-older`)*. Without `__WNOTHREAD` a thread finds its own children first, then those of the threads made after it, and then those of the older ones, beginning with the oldest *(record: `wait4_threads-whose`)*. If a child ends and leaves an orphan that has ended already, each of two threads that sleep gets one of them *(record: `wait4_threads`)*. "Different on purpose" has more about a thread that leaves.

- **`waitid`:** The same, and for a child by its descriptor. With `PIDFD_NONBLOCK` it's EAGAIN while the child lives, and with `WNOHANG` it's 0 all the same. ECHILD if the descriptor stands for somebody else's child, or for a thread that isn't the first *(records: `pidfd_open`, `clone-pidfd`)*.

- **`pidfd_open`:** All of it, also for one thread (`PIDFD_THREAD`). A number of a thread that isn't the first is ENOENT without that flag, as on Linux 7.0. Linux 6.12 says EINVAL. The descriptor closes at an `execve`. `poll` says POLLIN once the process has ended, and POLLHUP too once nobody can wait for it any more. For a thread both come at once. After an `execve` by another thread, the descriptor of the first thread stands for the new program *(records: `pidfd_open`, `pidfd_wakes`, `pidfd_execs`, `first_thread-pidfd`)*. `read` and `write` are EINVAL. ENOSYS, and counted, for what nobody has asked Linux 7.0 yet: `pread64`, `lseek`, `fstat`, `fstatfs`, `fadvise64` and `FIONREAD`.

- **`pidfd_send_signal`:** To whoever the descriptor stands for, also with a `siginfo_t`. If that names another signal, it's EINVAL. Otherwise it has the rules of `rt_sigqueueinfo`. A signal never goes to somebody new with the same number: it's ESRCH *(records: `pidfd_open-signals`, `pidfd_execs`, `clone3pidfdsig`)*. ENOSYS, and counted, for the flags that say who gets it: `PIDFD_SIGNAL_THREAD`, `PIDFD_SIGNAL_THREAD_GROUP` and `PIDFD_SIGNAL_PROCESS_GROUP`.

- **`getpid`:** All of it.

- **`getppid`:** All of it.

- **`gettid`:** All of it.

- **`setpgid`:** All of it.

- **`getpgid`:** All of it.

- **`getpgrp`, only on x86-64:** All of it.

- **`setsid`:** All of it. There are no terminals yet that the new session could leave behind.

- **`getsid`:** All of it.

- **`sched_yield`:** All of it: the thread goes behind everybody who is ready.

- **`set_tid_address`:** All of it. As a thread ends, a 0 goes there and one who waits there goes on, if anybody else has its memory. The same happens if a thread becomes another program and another process still has the old memory. Where one may only read, the number stays, and only in shared memory does the sleeper go on *(record: `set_tid_address-unwritable`)*.

- **`exit`:** All of it. Only the caller ends, and the process with its last thread.

- **`exit_group`:** All of it.

**Every other call answers ENOSYS.**

**What `prctl` can do.** A child has what its parent has said, and so has the next program after `execve`, unless it
says otherwise here. That is as on Linux.

Three of them belong to the memory: `PR_SET_DUMPABLE`, `PR_SET_THP_DISABLE` and `PR_SET_MDWE`. So a parent and its child of
`vfork` have them together, until the child has become another program (Linux 6.12: `vforks`, `new_code`).

| Operation | What it does |
|---|---|
| `PR_SET_NAME` `PR_GET_NAME` | What the thread is called, at most 15 bytes. A new program has the last part of the path that somebody has run, and a script has its own, not its interpreter's. A child has its parent's |
| `PR_SET_DUMPABLE` `PR_GET_DUMPABLE` | Whether the process may leave a core file. After `execve` it may. A process that has ended keeps what it was at its end, whatever others in the same memory say after that (Linux 6.12: `vforks` with `others`). Nobody writes one yet |
| `PR_SET_NO_NEW_PRIVS` `PR_GET_NO_NEW_PRIVS` | No program gives the thread more rights, and there is no way back. It changes nothing yet, because no program gets rights from its file here |
| `PR_SET_CHILD_SUBREAPER` `PR_GET_CHILD_SUBREAPER` | Orphans from below come to this process, and not to process 1. A child doesn't have it, and the next program does |
| `PR_SET_PDEATHSIG` `PR_GET_PDEATHSIG` | The signal that the process gets when its parent ends. That is a thread: the one that made it, and once that has left, the oldest one that is left, each time *(record: `parent_leaves`)*. It also ends by another one's `execve`. Neither a child nor another thread has what this one has asked for, and the next program does |
| `PR_SET_KEEPCAPS` `PR_GET_KEEPCAPS` | Whether the thread keeps its capabilities as another user. It's forgotten after `execve`. Nothing goes by it, because nobody can become another user yet |
| `PR_GET_SECUREBITS` | The same as a bit. No other bit can be set |
| `PR_CAPBSET_READ` | Which capabilities a program may ever have: the 14 that Docker gives a container. Every program is root, and has all of them |
| `PR_CAP_AMBIENT` | The set is empty, and stays so. To raise one is EPERM, because no process can pass one on yet |
| `PR_SET_TIMERSLACK` `PR_GET_TIMERSLACK` | It remembers how late timers may come for this thread. They are always as exact as they can be |
| `PR_SET_TIMING` `PR_GET_TIMING` | Only 0, as on Linux |
| `PR_SET_THP_DISABLE` `PR_GET_THP_DISABLE` | It remembers whether the process wants no huge pages, and nothing goes by it. EINVAL for the flag that Linux has since 6.18, and that is counted |
| `PR_SET_MDWE` `PR_GET_MDWE` | No new code: memory that can be written can't be run, and none that wasn't code becomes it. EACCES from `mmap` and `mprotect`. There is no way back. With `PR_MDWE_NO_INHERIT` that is only for the memory that the process has: neither a child nor the next program has it. For `execve`, see "Different on purpose" |
| `PR_MCE_KILL` `PR_MCE_KILL_GET` | It remembers when the thread wants to hear of broken memory. It never hears of any. A call that is refused changes nothing. On Linux 6.12 it does if the time isn't one of the three, such as 3 or 2^32: that is EINVAL, and a thread that has said neither "early" nor "late" hears "late" from then on |
| `PR_SET_PTRACER` | EINVAL, as on Linux without the Yama security module (Ubuntu/GitHub's Linux with Yama returns 0 for `PR_SET_PTRACER_ANY`; `another` and `regroup` accept either) |

### What a handler does to a call that waits

A handler that runs ends the wait, and its action says what the program hears:

| Call | With `SA_RESTART` | Without |
|---|---|---|
| `read`, `readv` from a pipe or the program's input | It's made once more | EINTR |
| `write`, `writev` to a pipe or to an output | It's made once more | EINTR |
| `read` and `write` of an eventfd | It's made once more | EINTR |
| `read` of a timerfd | It's made once more | EINTR |
| `read` of a signalfd, for a signal that isn't in its set | It's made once more | EINTR |
| `wait4`, `waitid` | It's made once more | EINTR |
| `futex` that waits, without a time | It's made once more | EINTR |
| `futex` that waits, with a time | EINTR | EINTR |
| `accept`, `accept4`, `connect` *(record: `tcp_cut_short`)* | It's made once more | EINTR. What a `connect` has begun goes on |
| `poll`, `ppoll`, `select`, `pselect6` | EINTR | EINTR |
| `epoll_wait`, `epoll_pwait` | EINTR | EINTR |
| `rt_sigsuspend`, `pause` | EINTR | EINTR |
| `rt_sigtimedwait` | EINTR | EINTR |
| `nanosleep`, `clock_nanosleep` | EINTR | EINTR |

- If a part is done already, such as half of a `write`, the call answers how much that was, whatever the action says.
- What is ready wins: a child that has ended, or bytes that are there, come before the signal. The handler runs all the same, and the call keeps its answer.
- A `poll` that is ended writes its list back all the same, and it says that nothing was found. A `select` leaves its sets as they were.
- A stop isn't in the table, because it cuts nearly no call short: once the process goes on, the call waits on, unless a handler runs then *(record: `stopmatrix-waits`)*. `rt_sigtimedwait` answers EINTR, a `write` that is half done says how much went in *(record: `cut_short-part`)*, and `epoll_wait` has its own words above.
- The time of `nanosleep`, `clock_nanosleep`, `futex` and `poll` goes on while the process stands. If it's up by then, the call ends as soon as the process goes on. For `ppoll`, `select` and `pselect6` that time doesn't count *(record: `stopmatrix-clocks`)*.
- If several signals wait, the action of the first one that is taken decides. One for the thread itself comes before one for its process, then one of a mistake such as SIGSEGV, and then the lowest number.
- A signal without a handler that does nothing ends no wait. A sleep doesn't begin anew then.
- A sleep that was to last for so long says how much of it is left. One until a time says nothing.
- `fork`, `vfork` and `clone` never answer EINTR. If a signal has come to a whole group meanwhile, its handler runs first, and then the call is made once more. A parent that sleeps in `vfork` hears only what ends it.
- Every other call goes on until it's done, however long it takes, and only a signal that ends the process cuts it short. The handler runs behind it.

Real Linux has answered all of that: `cuts`, `cut_short`, `first_wait` and `stopmatrix` in `crates/carrick-ladder/programs`.

## Container images

`carrick-oci` pulls an image from a registry, keeps it, and packs its files into one, which a machine
can map. It also takes along what the image says about how to start its program, and that is
["How an image's program is started"](#how-an-images-program-is-started). The shells of
Debian and Alpine and their small programs are tested, on x86-64 and on a Mac with an M4. Many others
ask for something that is missing: ["Which programs start"](#which-programs-start) says more.

The files follow the
[specification of OCI images](https://github.com/opencontainers/image-spec/blob/v1.1.1/layer.md).
Debian 13 and Alpine 3.22, for both CPUs, have the same names, kinds, modes, owners, times,
sizes and bytes as under Docker 26.1.5. Few images have layers like the ones below, so few
will show a difference.

Docker itself has several ways to unpack a layer, and they don't agree. The first column is about
**containerd's store, which new installations use by default:** since Docker Engine 29.0.0
(but not with `userns-remap`), and since Docker Desktop 4.34.0. Its answers are from Docker
28.0.4 with that store switched on.

**Docker's older store, overlay2, has two ways of its own.** It unpacks each layer *alone*, or *over*
the older ones. The machine's kernel decides that: it's the second if overlays may rename
folders, as on Ubuntu on GitHub's machines, and `docker info` says "Native Overlay Diff: false"
then. "–" means that nobody has asked this way.

The same decides what a program hears that gives a folder of its image another name, in a container
whose root can be written: on those machines it gets one, and elsewhere `rename` says EXDEV, as Linux
6.12 on Debian does. Whoever moves files has to expect both, and `copyup` in the ladder accepts both.

A *mark* is the empty file `.wh.NAME`, with which a layer removes `NAME`. `.wh..wh..opq` is a
mark for all that the older layers have in a folder.

| A layer with | Docker with containerd's store | Docker with overlay2, each layer alone | Docker with overlay2, over the older ones | carrick | Why |
|---|---|---|---|---|---|
| **a mark that removes a folder, and a new folder of that name** | What the old folder had is still there | The same | The new folder has only what this layer and later ones put in | The new folder has only what this layer and later ones put in | The specification: a mark hides all from below |
| **a mark that empties the image's root** | Nothing goes | The same | – | Everything from below goes | The specification makes no exception |
| **a mark behind the file that it names** | Refuses the image | Refuses the image | The new file goes too | The new file stays, as when the mark comes first | The specification: a mark hides only what is in lower layers |
| **a mark behind the folder that it names** | – | Refuses the image | Refuses the image | The new folder stays, and has nothing from below | As for a file |
| **files in new folders, and `.wh..wh..opq` behind them** | All of them are there | The same | A folder that had the name of an older one is gone, with the new file in it | All of them are there | As for a file |
| **a file in a folder that the layer itself doesn't name** | The folder keeps its owner and mode | It becomes root's, with mode 755. So a private one is open to everybody | It keeps its owner and mode | It keeps its owner and mode | The layer says nothing about it |
| **folders that a layer doesn't name, and puts something into** | They were changed when Docker unpacked them | The same | – | The time stays, and a new folder is from 1 January 1970 | The same image always has the same files |
| **a device with the number 0:0** | It works as a mark, and the name goes | The same | – | It is a device | Only overlay2 uses it as a mark, and the specification doesn't know it |
| **a device in an archive from before POSIX and GNU** | The name goes: Docker reads the number 0:0, and that is a mark | – | – | Refuses the image | Such an archive has no place for the number, so nobody knows which device was meant |
| **one name twice** | The last one counts | Refuses the image | Refuses the image | The last one counts | It's the same as unpacking one after the other |
| **another name for a file of a lower layer** | Refuses the image | Refuses the image | Both names have the file | Both names have the file, also if this layer removes the first | The layer is a list of changes to what is there |
| **a mark for a file, and another name for it** | – | The new name is missing, and nobody hears of it | Refuses the image | The new name has the file | The mark is about the old name |
| **a file under a name that is a file in a lower layer** | A folder takes that file's place | The same | Refuses the image | A folder takes that file's place | The layer says that there is a folder |
| **a link to a folder that only a lower layer has, and files behind that link** | The files are in the folder where the link leads | Refuses the image | – | The files are in the folder where the link leads | The same as if the folder were in this layer |
| **a link to a folder that isn't there, and files behind that link** | – | Refuses the image | Refuses the image | The folder is there, with the files. If the link leads out of the image, it's inside the image all the same | As for a folder that no layer names |
| **more than 40 links on the way to a file, or links in a circle** | Follows 41 links, and refuses a circle | – | – | Refuses both if the links are the layer's own. If they are of a lower layer, a folder takes the place of the last one | No program on Linux gets past 40 |
| **`..` in a name** | Doesn't go further up than the root | The same | The same | Refuses the image | No tool that makes images writes these, and a guess might hide what somebody meant |
| **a file in a folder whose name begins with `.wh.`** | It is there | The same | – | Refuses the image | The specification keeps such names for marks |
| **a file in the place of the root** | Goes on without it | The same | – | Refuses the image | It can't be what somebody meant |
| **an owner with the number 2^32 - 1 or above** | It becomes root's | The same | – | Refuses the image | Nobody should become root by mistake |

**A file behind a link of a lower layer** is where Docker's ways differ most. Say `lib` is a link
to `usr/lib`, and a later layer brings `lib/x` without a word about `lib`:

| | What becomes of `lib` | Whose it is |
|---|---|---|
| **carrick** | A real folder with only `x`. `usr/lib` stays as it is | Its owner and mode are those of `usr/lib` |
| Docker with containerd's store | The same | The same |
| Docker with overlay2 that unpacks each layer alone | The same | Root's, with mode 755 |
| Docker with overlay2 that unpacks over the older layers, as on GitHub's Ubuntu | It stays a link, and `x` is in `usr/lib` | |

The specification says nothing about it. Carrick does what most authors of images see: an image
that breaks this way breaks on a new Docker too. The owner and the mode are containerd's, so
that a private folder's own mode isn't lost. Only the folder at the end of the link counts: if
that one is open to everybody and is in a private one, the new folder is open to everybody.
If the link led to no folder, the new one is root's, with mode 755.

Docker gave the same answers for our small images, but by containerd's code the owner and the
mode can differ if the link and its folder are in different layers, if the layer also empties the
folder that the link is in, or after more than 40 links. The same code says that a link to a
*private* file gives a folder of root's there too. Nobody has asked Docker about these four.

The same happens if a link of the layer's own leads there. Say the layer brings `m`, a link to
`lib`, and the file `m/x`. Then `lib` becomes a real folder too, and what was in `usr/lib` can't
be reached through `lib` or `m` any more. Docker with containerd's store does the same.

What else is refused, with an error that names the layer:

- **Layers packed with zstd.** Most images have gzip. This will come
  ([#4817](https://github.com/carrick-sh/carrick/issues/4817)).

- **Sparse files,** which leave out their holes. Docker refuses them too.

- **More than you allow.** An image that unpacks to more than 64 GiB, or whose names take more
  than 1 GiB, is refused, unless you say otherwise in `TreeLimits`. The work with the names
  counts there, and not only their memory. These limits are for whoever packs. If an image is
  packed already, only the size of its packed file counts: 16 GiB, or less if you say so.

### How an image's program is started

`Container::new(image)` takes this from the image, and you can change each field before
`launch()`:

| What | With carrick | With `docker run` |
|---|---|---|
| The program and its arguments | The image's entry point, and behind it the image's command. `command(...)` replaces only the second | The same |
| Its variables | `PATH`, `HOSTNAME`, then those of the image, then `HOME`. The image's own win over the first two, and `HOME` is only added if the image has none. What you add wins over all of them, and a name without a `=` takes a variable away | The same order, by the code of Docker 28.0.4 and runc 1.3.0. Debian 13 and Alpine 3.22 bring only `PATH`, and show it for the first two and the last. What you add with `-e` comes before what only the image has. `HOME` is always there |
| `HOSTNAME` | Always `carrick`, as `uname` says | The container's own name |
| `HOME` if nobody says another | Always `/root`, because only root can run a program. An empty `HOME=` counts as none | What `/etc/passwd` says of the user. An empty one counts as none too, by runc's code |
| The folder that it begins in | The image's, or `/`. If the image has no such folder, the program won't start | The same, but Docker makes a folder that is missing |
| Its user | **Only root.** If the image names another one, `launch()` refuses it, and says so. `as_root()` says that root is fine: then the program may do more in its container than the image's author had in mind | The image's |

An image can also name the signal that ends its program, folders that outlive the container, and ports.
Carrick doesn't look at these.

## Features that you can switch off

You can start a program without some of Linux. It then sees a Linux that was built
without that part: its calls answer ENOSYS, and nothing can switch it on again. Without
`file-locks`, the lock commands of `fcntl` answer EINVAL, as Linux does for any command
that it doesn't know. Without `pidfds`, `CLONE_PIDFD` in `clone` and `clone3` and `P_PIDFD`
in `waitid` are EINVAL too, like any flag or kind that nobody knows. Everything is on unless
you say otherwise:

```rust
let image = Image::pack("rootfs")?;
let hello = Container {
    features: carrick_linux::without(["internet", "ptrace"])?,
    ..Container::new(image).command(["/bin/hello"])
};
```

A feature that is on isn't there for that reason alone. Which of its calls work is in
the list above.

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
maps, and `carrick-oci` does the same with the images that it has pulled. Each program starts from
such a file. Docker mounts several files over each image, and carrick mounts only `/proc`, `/dev`, `/dev/shm`, and what an embedder asks for. So it puts these into the packed file, in place of what the image has there:

| Where | What is there | Under Docker |
|---|---|---|
| `/dev/null` | The null device. No program sees it there, because `/dev` is mounted over it | Docker mounts over it too |
| `/etc/hostname` | `carrick`, as `uname` says | The container's own name |
| `/etc/hosts` | `localhost`, and `carrick` with the address 127.0.1.1 | The container's name with its address in Docker's network |
| `/etc/resolv.conf` | Nothing | The host's name servers |
| `/dev`, `/etc`, `/proc`, `/sys`, `/tmp` | An empty folder, if the image has nothing there (`/proc` and `/dev` are then mounted over theirs at launch) | File systems of their own at `/dev`, `/proc` and `/sys` |

An image whose `/etc` or `/dev` is a link or a file can't be packed. Docker 26.1.5 starts one whose `/etc`
is a link, and puts a folder in its place that has only these files. So a program doesn't find what the
image meant to have there, and nobody says so.

If you pack a folder of the host with `Image::pack`, everything in it belongs to root, and files lose the
bits that run them as their owner or its group. Pipes, sockets and devices in the folder are an error.

A packed image may have 16 GiB, and all images of a machine together have no more than that. A machine keeps
each one until it ends, also if no program uses it any more, and one that is launched twice counts once.

**Nobody may change a packed file while a machine uses it, or make it shorter.** Programs can't: for everything in
the machine it can only be read. But whoever may write to the file on the host could. If its bytes change, every
program of that image may find the new ones, at any moment. If it gets shorter, the machine may break when somebody
reads what is gone, or the process that runs the machine may end with SIGBUS, with all its other machines. A Mac may
also go on with the old bytes, so that nobody notices at first. `Image::pack` and `Image::of` write a file that has no
name, so nobody else can open it. The store of `carrick-oci` keeps its packed files, and nobody may write to them, but
their owner can change that. For one that you keep yourself, see to it that only you can write to it. You may delete it
at any time, and so may the store's `clean_up`: a machine that has the file keeps it until it ends.

## Different on purpose

- **Addresses end at 47 bits, on every CPU.**
  Linux has 48 on arm64, and more on x86-64 too if the CPU has five levels of page tables. Here a program that is linked for a higher address doesn't start. A call with such an address answers EFAULT, and `arch_prctl` refuses it as a base with EPERM. The last page below 2^47 is refused too.
  *Why:* Programs have the same addresses on both CPUs. And no code may run right beside the end of the lower half, where some CPUs make mistakes.

- **The x86-64 CPU is always the same one.**
  `CPUID` describes an Intel CPU of the level x86-64-v3, on any host. AES, PCLMULQDQ, UMIP and a steady clock show if the host has them. Newer things are hidden, such as AVX-512.
  *Why:* Programs choose their code by it. So they choose the same on every host. And the kernel doesn't save the registers of AVX-512.

- **The arm64 CPU is always the same one.**
  `AT_HWCAP` and the ID registers say that it has floating point, vectors, AES with PMULL, SHA-1, SHA-256, CRC32 and the atomic instructions of LSE, on any host, and no more. `AT_HWCAP2` is 0. The registers for who made the CPU (`MIDR_EL1`) and for which one of them this is (`MPIDR_EL1`) say nothing. Linux tells of nearly all that the host's CPU has, and who made it. So `ID_AA64MMFR0_EL1` has FEAT_ECV on some machines there, more registers for the clock, and never here.
  *Why:* Programs choose their code by it. So they choose the same on every host. And the kernel doesn't keep what some of the other features need, such as the registers of SVE and the keys of pointer authentication.

- **Three numbers of the arm64 CPU come from the host.**
  `CTR_EL0` says how the caches are built, `DCZID_EL0` how much one `dc zva` clears, and `CNTFRQ_EL0` how fast the clock counts. They may differ from host to host, as they do on Linux. On a soft CPU the first two are always the same.
  *Why:* A program reads them from the CPU, and the kernel isn't asked. They have to be true: whoever writes new code cleans the caches by the first, and clears memory by the second.

- **What the arm64 CPU doesn't tell of may work.**
  The host's own CPU also runs instructions that it hasn't told of, if they need nothing from the kernel. A program that just tries one may get its answer on one host, and SIGILL on another.
  *Why:* A host's CPU can't be told to refuse them one by one.

- **An atomic instruction on an odd address may work.**
  One such as `ldadd` or `cas` whose address isn't a multiple of its size, but that stays within 16 aligned bytes, works on a host's CPU that has FEAT_LSE2. It ends the program with SIGBUS on any other, and always on a soft CPU. So does Linux, from CPU to CPU. Linux tells a program whether it works (`HWCAP_USCAT`), and here a program isn't told of it.
  *Why:* It's as with the entry above.

- **Threads that compute may get unequal shares of a CPU beside a very short sleep.**
  Some threads compute on one CPU, and another one there sleeps for a very short time, again and again. Each of those that compute gets on in every turn that it has, but one of them may get much less of the CPU than the others. Linux gives them about the same ([#5778](https://github.com/carrick-sh/carrick/issues/5778)).
  *Why:* Which share each one should get isn't decided yet. No call gives a wrong answer by it.

- **Addresses are the same in each run.**
  A program always finds its stack at the same address. One that can go anywhere is always 2^46 above the addresses in its file. On Linux it's somewhere else each time, and that makes a mistake in a program harder to misuse. **That protection is missing here** ([#4714](https://github.com/carrick-sh/carrick/issues/4714)).
  *Why:* A run that fails can be repeated exactly, and that is worth more while carrick is an experiment.

- **Nothing at the lowest addresses.**
  A program with a part there doesn't start. On Linux the limit is a setting. Debian has the same number, and root may go below it.
  *Why:* A null pointer must find nothing.

- **Few segments.**
  A program with more than the limit doesn't start. Linux 6.12 has the same limit, and newer ones take more.
  *Why:* Each part is compared with all the others, so a file with very many could keep the kernel busy.

- **`execve` looks at the whole file first.**
  If something in it is wrong, `execve` answers ENOEXEC and the old program goes on, and with a wrong interpreter it's ELIBBAD. For some mistakes Linux notices only when the old program is gone. Then it ends the process with SIGSEGV. And if a program with a wrong part names an interpreter that isn't there, it's ENOEXEC and not ENOENT.
  *Why:* Whoever asked hears what is wrong.

- **`execve` of a program that is too large for its limits.**
  If the process may not have so many addresses or so much data, `execve` answers ENOMEM and the old program goes on. On Linux the old one has gone by then, so SIGSEGV ends the process.
  *Why:* This is kinder than Linux on purpose. Whoever asked hears of it, and can do something else.

- **`execve` in a process that gets no new code** (`PR_SET_MDWE` with 1).
  If a part of the new program can be written and run, `execve` answers EACCES and the old program goes on. On Linux the old one has gone by then, so SIGSEGV ends the process.
  *Why:* The same.

- **The stack goes past the limit for addresses.**
  `RLIMIT_AS` counts as much of the stack as Linux does, so an `mmap` too many is refused at the same page, but for the few pages of the vDSO. On x86-64 a program has none here, and on arm64 it has one page of them, so it may have that much more of its own. And the stack itself can always grow to 8 MiB. On Linux it can't go past the limit, and the program gets SIGSEGV. If a program moves pages out of the stack with `mremap`, to a place that it names right below the stack, all of the stack may count.
  *Why:* The stack is one mapping of 8 MiB from the start. To refuse it a page, each touch of a new one would have to count all that the process has. And we tell such pages from the stack only by where they are.

- **The heap and the data in the program's file.**
  `RLIMIT_DATA` also says how long the heap may be. Linux adds the data that the program's file has to that, so if the two together are over the limit, `brk` does nothing there, even if the heap would shrink or only grow within its last page. Here only the heap counts for this, and only as long as it will be, so it can still do both if it's within the limit then. It can't get a page past the limit on either: all data counts for that.
  *Why:* A program that gives memory back can do no harm.

- **Whoever writes first is served first.**
  A `write` that waits for room holds up all later ones to the same output. Linux lets a shorter one go past if it fits into the pipe's last page.
  *Why:* Otherwise short lines could go past a long one for ever.

- **A `write` that runs into a bad address.**
  It counts whole pages from where the buffer begins: with 5,000 good bytes it answers 4,096. Linux does so if the pipe is empty, and may answer something else if it isn't.
  *Why:* On Linux it depends on how far the reader is, so no program can rely on it.

- **A `read` of the input that runs into a bad address.**
  It counts whole pages from where the buffer begins, and the rest stays for the next `read`. If less than one page is good, the answer is EFAULT and no byte is lost. On Linux it's the same for less than a page. After that it depends on how the bytes were written.
  *Why:* No program can know how they were written.

- **A pipe after a `write` that failed with EFAULT.**
  If a `write` into a pipe answered EFAULT, the pipe has no extra slot from that call: on an empty pipe `poll` and `ppoll` say that nothing is readable (and on a 4 KiB pipe the write end is still writable, `POLLOUT`), a later `write` into a 4 KiB pipe writes up to 4,096 bytes (or answers EFAULT if the buffer is bad), and `F_SETPIPE_SZ` to the pipe's current used pages succeeds. Linux 6.12 leaves an empty slot behind, so `poll` says readable (and `read` finds nothing), on a 4 KiB pipe `poll` omits `POLLOUT` and a later `write` answers EAGAIN (or `1` for 4,097 bytes), and `F_SETPIPE_SZ` to the current used pages answers EBUSY. Linux 7.0 answers as carrick does (`pipe_efault`), although `uname` says 6.12 here.
  *Why:* A failed `write` puts nothing into a pipe.

- **An answer whose end is in a bad address, on arm64.**
  The call answers EFAULT. What `wait4`, `clone`, `time`, `poll`, `get_robust_list`, `arch_prctl`, `FIONREAD`, `PR_GET_PDEATHSIG` and `PR_GET_CHILD_SUBREAPER` write is there whole or not at all, as on Linux, and so is each number of `gettimeofday`, `waitid` and `getgroups`. All else gets there byte by byte, as far as the good address goes, a set of signals too. So does Linux on x86-64. On arm64 some of the bytes that have a place are missing at most lengths.
  *Why:* Which ones is up to how its kernel copies, and nobody promises that. The program has the error, and no program is known that looks at the rest.

- **A child gets both ends of a new pipe, or neither.**
  On Linux a child that is forked while another thread calls `pipe2` can get one end without the other. That is rare: 1 of 204,796 did on Linux 7.0. Here none does.
  *Why:* Both files get their numbers in one step.

- **A thread makes another one while a third is in the middle of an `execve`.**
  Here the call does what it always does: there is a new thread, or the caller has to go before it hears an answer. Linux may answer EAGAIN for a moment (seen on 6.12 and 7.0, x86-64, and never without an `execve`). If that `execve` then fails, the caller is still there and has the error.
  *Why:* EAGAIN says that there are too many threads, and there aren't. `execve_crowd` and `stress` (N8) take either answer.

- **The signal at a parent's end** (`PR_SET_PDEATHSIG`).
  16 children get theirs at a time, and their parent's end comes after the last. So one can have its signal while another one has none yet, and is still the old parent's child. Linux shows that too now and then (6.12, x86-64), but there all of them come without a pause. Whoever has its signal finds that its parent has ended, and so does whoever waits for that parent or for such a child. Whoever ends meanwhile ends after the parent.
  *Why:* With thousands of children nobody else could do anything meanwhile.
  If only a thread of the parent leaves, those get the signal that this thread has as children by then *(record: `parent_leaves`)*, 16 at a time too. A child that asks for the signal in the middle of that may get it or not. On Linux it's the same if it asks at the moment when the thread ends, but there that moment is shorter. Whoever finds the thread's number gone has its signal, here as there *(record: `parent_leaves-number`)*, but for a child with more than 64 threads if two threads of its parent leave at the same moment. Then the number can go first, and the signals come a moment later. Linux never showed that in 400 rounds with one thread that left (7.0, x86-64). The other way round, a child with its signal may still find the thread for a moment, on Linux too (6.12, x86-64).
  If the whole process ends, a child gets the signal once. On Linux it's one for each thread that has it as its child on the way, and how many that are is open: 1 to 3 signals from a process with four threads (6.12, x86-64). Each thread of the child may ask for a signal of its own, and all of these come, here as there.
  The numbers of the process's other threads go before that. So a child can find one of them gone and have no signal yet. It always comes, as soon as the process has ended. On Linux it was always there, in 3,000 kills (7.0, x86-64).
  They come in the order of their numbers, and if two threads ask for the same one, it comes once. On Linux they come in the order of the threads, and a real-time signal that two of them ask for waits twice (6.12, x86-64). So if one thread asks for SIGTERM and a later one for SIGKILL, the process ends by SIGKILL here, and by SIGTERM there (6.12, x86-64).
  *Why:* A process may have thousands of threads. Like this it gets each signal once at most, and nobody has to go through all threads again for each of them. A number that goes too early has no reason but that nobody has mended it yet ([#5424](https://github.com/carrick-sh/carrick/issues/5424)): no program that we know looks for it.

- **A thread's children, once it has left.**
  The oldest thread that is left gets them. If that one sleeps in a wait with `__WNOTHREAD`, and one of them has ended already, it wakes and has it. On Linux it sleeps on until something else wakes it, although the same call made anew would find that child at once (6.12, x86-64).
  *Why:* No wait here sleeps beside what it waits for. A program that relies on the longer sleep would have to know that no other child ends.

- **An ended child right after a wait takes it.**
  Between the lock hold in which `wait4` or `waitid` takes an ended child and the next hold that frees its number, no wait finds the child and nobody new gets its number. From reading the code (`crates/carrick-guest-linux/src/family.rs`), `Found::Over` is still returned by `found_one` and counts as found for `kill` (so signal 0 answers 0 instead of ESRCH), and `belongs` still returns the child's group (so `getpgid` returns it). Ours shows this moment; whether Linux has one that a program can see, nobody has asked, because no test can make it happen for certain.
  *Why:* Freeing the number in the next hold keeps the wait's lock hold bounded, and the parent still frees it before exiting.

- **`kill` to a group or to everybody, past 64 processes or threads.**
  The walk gives back the family's lock every 64 process or thread visits, and goes on from the next number. If a process forks meanwhile and its child's number wraps back to 300 behind where `kill` has reached, before its parent gets the signal, that child never gets it.
  *Why:* No spinlock hold may run past 6,000 steps while other CPUs wait for the family's lock.

- **SIGCONT and a signal that stops, sent at the same time to a process with more than 64 threads.**
  Each takes the other kind back, 64 threads at a time. If the second one comes before the first is done, the second one wins, as on Linux, and the first is gone. But an older signal that the first one hadn't reached yet can go on waiting for a thread that holds it back, although on Linux it would be gone too. One after the other they do what Linux does *(record: `stops_and_conts`)*.
  *Why:* As above. The first can't tell an older signal from one that has come since.

- **A child that has ended comes into a group, and a thread sleeps in a wait for that group.**
  That takes a program with two threads, one of which calls `setpgid`. Here the sleeper wakes and has that child. On Linux it sleeps on until another child of the group ends, although a second call made at that moment would find the child at once, because a wait looks at all children first *(record: `moved_late`, Linux 7.0)*.
  *Why:* No wait here sleeps beside what it waits for. wait(2) says who is waited for, and doesn't promise the longer sleep.

- **An orphan that has stopped, and its new parent sleeps in a wait for that.**
  A child stops, or goes on after that, and its parent ends without having asked. A thread of whoever gets the child sleeps in `wait4` with `WUNTRACED` or `WCONTINUED` already. Here it wakes and has the news. On Linux it sleeps on until something else happens, such as the end of another child, although a second call made at that moment would find the news at once *(record: `stop_heir-sleeps`, Linux 7.0)*. Without a sleeper both say the same.
  *Why:* The kernel checks itself that nobody sleeps beside what they wait for. To do as Linux does it would need an exception there, and a sleeper that really was forgotten could hide behind that. wait(2) doesn't promise the longer sleep.

- **A signal with a handler, while a thread waits for a file and only a kill cuts that short.**
  If the signal is for the process and another thread lets it through, that one runs the handler at once. On Linux the signal waits for the thread that was
  to take it *(inferred: a parent in `vfork` waits the same way, and its signal waits for it, record: `vfork_signal_sibling`; here too)*.
  *Why:* Such a call can wait for a host that takes long, and a thread that could run the handler is there. kill(2) promises no program which thread it will be.

- **A thread begins `rt_sigsuspend` while a signal with a handler waits for its process,** and another thread is to take that one, but can't run a handler
  yet, such as a parent in `vfork`. If the thread lets the signal through, it runs the handler at once. On Linux it does so only if the call changes what
  it holds back *(records: `vfork_signal_sibling-late-changes` and `-late-opens`)*. If that stays the same, it sleeps on, and the parent runs the handler after
  its `vfork` *(record: `vfork_signal_sibling-late`)*. Whoever sleeps already as the signal comes sleeps on here too *(record: `vfork_signal_sibling`)*.
  *Why:* A thread that can take the signal takes it, sooner than on Linux. kill(2) promises no program which thread it will be.

- **Which thread gets a signal for the process,** if several could.
  Here it's always the one that was made first. On Linux it's so only at first, and later it begins with the thread that got the process's last signal *(record: `waits_for_signals-last`)*.
  *Why:* The kernel would have to keep that thread, and know what becomes of it if it ends. signal(7) says that the kernel chooses any thread, and sigtimedwait(2) that nobody knows which one gets it.

- **Two threads wait in `rt_sigtimedwait` for the same signal, and it comes once.**
  One gets it, and the other one sleeps on. On Linux that one wakes too and hears EINTR, though no handler has run *(record: `waits_at_the_door-woken`)*.
  *Why:* Nothing has cut its call short. Whoever calls again after EINTR sees no difference.

- **How many signals may wait** (`RLIMIT_SIGPENDING`).
  Each process counts what waits for it and its threads. Linux counts for all processes of a user together. Here only a real-time signal and one with a value count, and on Linux a SIGUSR1 from `kill` does too.
  *Why:* The limit is there to guard the kernel's memory, and other signals take none here. A program sees it only if it sets a low limit and sends both kinds, or to many processes.

- **`setitimer` without memory.**
  If the machine has none left, the first `ITIMER_VIRTUAL` or `ITIMER_PROF` of a process answers ENOMEM, and no timer is set. On Linux it always works.
  *Why:* Nearly no program sets one, and each process would need room for both.

- **A real-time signal that nobody has sent with a call.**
  A child's end may be one (`clone`), and a parent's end too (`PR_SET_PDEATHSIG`). Two of one number that come so, and that nobody has taken in between, are one. On Linux both wait.
  *Why:* A process that ends takes no memory for it. No program that we know asks for more than one.

- **A long `mmap` over old memory, or a long `mprotect`, that another thread sees.**
  It goes from the lowest page to the highest, and other threads go on meanwhile. So one of them can find a low page that is new, or closed, and after that a high one that is still as before. On Linux whoever finds the first waits until all of it has changed: on 6.12 no thread ever saw that, in 15,500 looks during an `mmap` of 1 GiB and 44,860 during an `mprotect`. An `munmap` is like that on Linux too, 650,881 times in 1.3 million looks.
  *Why:* Nobody waits for a whole gigabyte to touch a page. A program whose threads use memory while another one replaces it can't rely on either.

- **`uname` says that this is carrick.**
  Linux, release `6.12.0-carrick`, version `#1 SMP`, on the host `carrick`.
  *Why:* Programs compare the numbers with what they need, so they are those of a real Linux. And everybody can see that this isn't one.

- **A machine's clocks begin at its start.**
  `CLOCK_MONOTONIC` and `CLOCK_BOOTTIME` are 0 when the machine starts, and all its containers share them. Under Docker they count from the start of the host.
  *Why:* The machine is the computer that its programs run on, and that has just been switched on.

- **On x86-64 the clocks are as steady as the host's counter.**
  Carrick also runs on a host whose CPU doesn't promise that its counter is steady, and there a program may see time run at another speed, or go back when it comes to another CPU.
  *Why:* Many virtual machines don't show that promise, and work well. `CPUID` tells a program whether the host made it.

- **On x86-64 the counter of one CPU may be a little ahead of another's.**
  It is if the host's own are, and by as much: about 75 ticks, or 30 ns, on some virtual machines. A program that reads the counter itself (`rdtsc`) on two CPUs can then see it go back, as it can on that host without carrick. With `clock_gettime` nobody has seen that ([#5028](https://github.com/carrick-sh/carrick/issues/5028)).
  *Why:* Each CPU gets the host's counter with the same number added to it. Going into the kernel and out again takes longer than they differ by.

- **CPU time is the time that a thread has a CPU, to the tick.**
  What a CPU does between two threads counts for nobody. If the host takes the CPU away for a while, that counts for the thread that had it.
  *Why:* The first is the kernel's own work, and short. Of the second, nobody tells the machine.

- **The wall clock follows the host's, once a second.**
  If it's 1 to 100 ms off, it goes up to a tenth faster or slower for one second, so it doesn't go back unless the host pauses the clock thread for more than half a second between reading the counter and writing the new setting (in which case it can go back once by at most a tenth of what is over, at most 100 ms). If it's further off, somebody has set the host's clock or the host has slept, and it jumps, back too. When the wall clock moves ahead (by a jump or a faster correction), the host tells the kernel and sleepers waiting on a wall-clock time wake and re-check against the new setting; when it moves back, they re-check when their timer expires and sleep on until the new time. An embedder can give the machine another clock to follow, with `Builder::wall_clock`. The monotonic clock never goes by any of this. Nobody has tried yet what happens when a laptop sleeps.
  *Why:* On Linux a program such as `ntpd` corrects the clock, and says how: adjtimex(2). Here nobody in the machine can do that. How often it's looked at, the tenth, the 1 ms and the 100 ms are our own choice.

- **The raw monotonic clock is the monotonic one, and atomic time is the wall clock's.**
  On Linux somebody may correct the monotonic clock and not the raw one, and may have said how many leap seconds there were. Then atomic time is 37 s ahead.
  *Why:* No program can correct a clock here, and the host's corrections are only for the wall clock. A Linux where nobody has corrected one says the same.

- **A robust list at one of the last 4,095 addresses.**
  `get_robust_list` gives it back. Linux 6.12 takes that number for an error of its own.
  *Why:* No program can have a list there.

- **A robust list when memory runs out.**
  If walking a thread's robust list needs a page and the machine has none, the whole process ends with `SIGKILL` (`OutOfMemory`), including during `execve`. Whatever is there already is read and marked without any memory, also in a child that hasn't touched it since its `fork`. Only a mark on a private page that a `fork` has left with two programs needs a copy. A program that was refused memory reads its list without asking for more, and the walk continues past entries or locks that need memory so locks on already-mapped shared pages are still marked and woken.
  *Why:* Every waiter in private memory ends with the process, while waiters in other processes share a lock whose page is already mapped because this thread wrote to it to take the lock. Continuing without a separate kernel reserve keeps other processes from hanging.

- **How long a killed thread's end can take beside a `vfork` child.**
  While a leaving thread (or `execve` with its `Sole`) walks its robust list, each page access that needs a repair waits for any in-progress mapping or `fork` change on that address space without ending on its own kill. Across up to 2,048 entries (about 6,000 accesses), a `vfork` child that keeps starting long mapping changes can delay its killed parent for minutes, though never for ever. Stopping the machine kills the `vfork` child too, so the machine can still be stopped promptly.
  *Why:* Ending the wait on the leaving thread's own kill would leave shared robust locks unmarked and hang waiters in other processes; taking the change lock once per page avoids holding it across the whole walk.

- **`poll` at the last bytes of an input.**
  It says `POLLIN`, and `POLLHUP` only once they are read. Linux says both at once if nobody can write any more. So a `poll` that asks for no bytes would wait for an end that nobody hears of, and it answers ENOSYS.
  *Why:* Nobody asks the host for more before a program wants it. What nobody wants, somebody else may still read.

- **Who hears first of a pipe, if more than 64 lines of `poll` wait for it.**
  Up to 64 are told in the order in which they came. If there are more, and somebody comes while they are being told, that one may hear before some who were there first.
  *Why:* The kernel tells 64 at a time, and lets others go on in between. poll(2) promises no order.

- **`FIONREAD` before the first `read` of an input.**
  It says 0, although somebody may have written already. From then on the bytes are on their way, and the next time it counts them. `poll` with time 0 is the same. On Linux both know at once what is in a pipe.
  *Why:* Nobody asks the host for bytes before a program wants some.

- **How far `FIONREAD` counts an input.**
  While nobody reads, the number grows until more than 60 KiB are there. A pipe of Linux holds 64 KiB, and it counts all of that.
  *Why:* Whoever counts between small reads would otherwise make the host send a few bytes each time.

- **An input that breaks.**
  If the host can't read it any further, `read` answers EIO, each time. On Linux that depends on what the input is.
  *Why:* 0 would be the end, and half of a file would look like all of it.

- **An input is always a pipe.**
  `fstat` says so also if `Stdin::Inherit` leads to a file or a terminal. After an end there is never more, where a terminal goes on after Ctrl-D.
  *Why:* A container's input is one under Docker too, unless it has a terminal of its own. Those come with slice 7.

- **An output that somebody wants is a pipe.**
  `fstat` says so even if `Stdio::Inherit` leads to a file or a terminal. With `Stdio::Null` it's the null device.
  *Why:* A container's output is one under Docker too.

- **How many names a folder has.**
  2, and 1 for each folder in it, as on most file systems. In Docker, a folder that comes from more than one layer has 1.
  *Why:* Here nobody can tell how many layers there were.

- **The order of the names in a folder.**
  `getdents64` gives `.` and `..`, and then those of the image in the order of their bytes and new ones in the order in which they came. In Docker the order depends on the host's file system.
  *Why:* It's the same on every host, and in each run.

- **A list of a folder in memory in which names change.**
  Each file that nobody touches meanwhile comes exactly once. What is made after the list's first read comes only once it begins again, here and on Linux *(records: `list_places`, `list_and_change`)*. On Linux some of them come twice if another file takes the place of the one that comes next, or if that one goes *(records: `list_renamed-next`, `list_places-gone`)*.
  *Why:* Nobody can want the other.

- **A file of the image that somebody has open while somebody else changes it,** as soon as programs can write files (#5819).
  A mapping that is made through the old descriptor after that will show the new bytes, as `read` does. In Docker it shows the old ones, and `read` gives the new ones *(record: `copyup-mapped-later`)*. A mapping from before the change keeps the old pages, here too.
  *Why:* A file has one content.

- **Opening a file of the image for writing with a low `RLIMIT_FSIZE`,** as soon as programs can write files (#5819).
  It will just open. In Docker the open copies the file, and if that is longer than the limit allows, the program gets SIGXFSZ and the open says EFBIG *(record: `copyup-limited`)*.
  *Why:* The program writes nothing by that open. On no other file system does an open hear of this limit.

- **A file of the image that a program has open for reading, and that then loses its name,** as soon as programs can write files (#5819).
  `fstat` will say 0 links, and the file can be opened for writing through `/proc/self/fd/N`. In Docker `fstat` still says 1 link, and that open says EEXIST *(record: `copyup-nameless`)*.
  *Why:* It's the same as on a tmpfs, and the name has gone.

- **Changing a file of the image when there is no room left,** as soon as programs can write files (#5819).
  `chmod`, `rename`, `link` and a cut to nothing will copy none of the file's bytes, so they need no room for those. What they say in Docker on a full disk hasn't been asked.
  *Why:* None of them needs the old bytes.

- **When a file was read, and when it was changed.**
  Both are the time when it was written, as the image has it. In Docker they say when somebody unpacked the image.
  *Why:* An image has only that one. So a program finds the same in each run.

- **How much room a file takes.**
  Its size in whole pages. A folder has 4,096 bytes. In Docker both depend on the host's file system.
  *Why:* It's the same on every host.

- **What `statfs` says of an image.**
  Its kind is a number of our own, `0x63617272`. Its size is that of the packed image, and it counts all files, folders and links. In a container's root what its programs have written counts too, and what they could still write is free. If the root can only be read, nothing is free, and the flags say that nobody can write there. They always say that no reading changes a time. In Docker an image is an overlayfs, `0x794c7630`, as large as the host's disk, and `/dev` is a tmpfs of its own.
  *Why:* No kind of Linux's is like this one, and a program that goes by the kind could rely on something that isn't there. A number that it doesn't know tells it to rely on nothing. `tail -f` of Debian treats it as it treats overlayfs, and looks again and again *(Linux 6.12)*. `stat -f` prints the number.

- **How large a tree in memory without a limit is.**
  `statfs` says what is in it and what the container could still get. On Linux a tmpfs has half of the machine's memory as its limit, unless somebody gives it one.
  *Why:* Whoever mounts one here says whether it has a limit, and no number of ours goes in between.

- **Whoever is next at a pipe looks before it sleeps.**
  Some writes that wait at a full pipe go through where they would sleep on under Linux. And if somebody else has been faster, a waiting program stays the first in line. On Linux it usually goes to the back.
  *Why:* Nobody has to pass a wake on to the next one, so none can be lost.

- **A process ends, and a pipe has several of its numbers.**
  Its files close from the highest number down, as on Linux. One with several closes at its lowest number. On Linux it closes at its highest, before all that lie in between. A program can tell only if it hears the end of one pipe and then looks at another one without waiting.
  *Why:* Each number is closed once, and a file closes with the last of them.

- **New memory comes in groups.**
  The first touch of a page brings at most 63 more behind it, as many as already lie right before it. They count as used, so `sysinfo` says that less is free than a program has touched, and `mincore` says of them that they are in memory. The few free pages that each CPU keeps for itself count as used too, together less than a thirtieth of the memory (#5401). Before anybody is refused memory, all of them that nobody has used go back. They also go when the program forks. Linux may bring 2 MiB at once, and splits them if memory gets short.
  *Why:* A program that goes through new memory has a fault for each group, and not for each page. On a Mac that was most of the time that it took.

- **When a write through a mapping gives the file a new time.**
  The first write to each page does, as on a tmpfs of Linux. Two others don't. One is a write to a page that the program has only read there before, and the other is one more write to the same page. So it is on a tmpfs too. But a container's root says a new time for both *(asked on Linux 6.12, on ext4)*. A program that compares times, such as `make`, can take such a file for older than it is.
  *Why:* To notice them, each page that was read first would cost one more fault.

- **Two alike mappings side by side.**
  They are always one. Linux leaves some of them two, depending on what the program has touched, and in which order. Two of one file are alike only if both come from one open file, here as on Linux. But if the file is one of the image, Linux joins them only once their rights have changed *(record: `opened_twice`)*. That matters only for more memory than the machine has: one such mapping can't be opened with `mprotect`, and `fork` answers ENOMEM. The other way round, `mremap` moves both in one call, or makes them longer. Linux answers EFAULT if they are still two, as they often are after one of them has moved.
  *Why:* Linux keeps something of its own for each, and there is nothing like that here.

- **`MAP_HUGETLB` with a second mistake.**
  Both sides refuse these three, each with another answer *(Linux 6.12)*. An offset whose end doesn't fit into 64 bits is EOVERFLOW on Linux, and nothing changes. carrick says ENOMEM, or EINVAL if the offset is inside a large page, and what was at a fixed place is gone. With `MAP_SHARED_VALIDATE` it's the other way round: Linux says ENOMEM or EINVAL by the same rule, and what was at a fixed place is gone, while carrick says EINVAL and leaves it. A hint below 2 MiB is EPERM on Linux, and carrick doesn't mind the hint.
  *Why:* No program gets a large page either way. `mmap` makes the same checks in the same order for each kind of page, and a second order would only be there for calls that are wrong twice.

- **A mapping that a program has only read, and may no longer write to.**
  It still counts as memory that the program may want to write to, as if it had written there. Linux does the same if the read used a large page. Otherwise it stops counting the mapping. A program can tell in two cases. *A part of a mapping that could only be read:* if a program makes it writable, only reads there and takes the right away again, it stays a mapping of its own here. So one `mremap` over all of it answers EFAULT, unless it stays in its place and gets no longer. On Linux the two are one again, and it works. *A mapping longer than all memory,* for example two neighbours that were made writable one by one and have become one: here `mprotect` can always make it writable again, but `fork` answers ENOMEM. On Linux `fork` works, and `mprotect` may answer ENOMEM. No memory is set aside for it: a later write can still find none.
  *Why:* A page that a read has brought can be written to at once, so the kernel doesn't hear of the first write. And on Linux the answer depends on `transparent_hugepage`, on what the program asked for with `madvise`, and on the place that was read. Here it's always the same.

- **Advice for a part of a mapping.**
  `MADV_RANDOM`, `MADV_SEQUENTIAL`, `MADV_MERGEABLE`, `MADV_HUGEPAGE`, `MADV_NOHUGEPAGE` and `MADV_DONTDUMP` answer 0 and do nothing. On Linux each of them cuts the mapping there, and one `mremap` over all of it answers EFAULT then. Here it works.
  *Why:* There is nothing to remember of such advice.

- **`MADV_FREE`.**
  What was in the pages is gone at once. Linux may keep it until it needs the memory, and if the program writes to such a page before that, the rest of the page is still there.
  *Why:* madvise(2) lets the kernel choose the moment, so no program can rely on it.

- **An `mremap` to a new place that fails.**
  Nothing has changed. Linux finds some mistakes late: when what should move isn't all in one mapping (EFAULT), when the new place is too low (EPERM), or when shared memory is to get a second place that begins where the first one does (EFAULT). By then it may have made room at the new place, and cut off the pages that are to go.
  *Why:* Whoever hears of a mistake still has what it had.

- **Two mistakes of `mremap`.**
  As on Linux 7.0. With `MREMAP_DONTUNMAP`, two lengths are the same if they are as many whole pages, so 4,096 bytes can move to 4,095. Linux 6.12 answers EINVAL. And private memory with an old length of 0 is always EINVAL. Linux 6.12 answers EFAULT if `MREMAP_FIXED` names the place where it already is.
  *Why:* We follow the newest Linux.

- **A hint for `mremap` that is too low.**
  With `MREMAP_DONTUNMAP` and no `MREMAP_FIXED`, a new place below the lowest that a program may have answers EPERM, as Linux does on x86-64. On arm64, Linux picks another place.
  *Why:* Programs hear the same on both CPUs.

- **The 1 MiB below the stack.**
  For `mmap` it counts as mapped, so `MAP_FIXED_NOREPLACE` there answers EEXIST. On Linux that works, and only a place that the kernel picks is never so close. `mprotect` and `mremap` find nothing there, as on Linux.
  *Why:* A stack that grows too long must find nothing.

- **A hole in the stack.**
  It stays a hole, and a touch there is SIGSEGV. A program can make one with `munmap`, or in a child with `MADV_DONTFORK`. On Linux the stack above it grows down over the hole at the touch, and the program finds zeros.
  *Why:* The stack has all its addresses from the start, so it never grows into anything.

- **The pipe of an output can be smaller than on Linux.**
  If the machine's free memory is in small pieces, a program waits for its reader sooner.
  *Why:* A program shouldn't fail to start because of that.

- **A path with 21 to 40 links.**
  It always opens. Linux opens it too, but now and then it says ELOOP, also if nobody changes anything there: 22 to 51 times in 400,000 with 21 and with 30 links, on Linux 6.12. With 20 links it never did. More than 40 are ELOOP on both.
  *Why:* A program shouldn't fail by chance.

- **`rt_sigreturn` checks the whole frame before changing anything.**
  If a forged selector, a `rip` that is in neither half of the addresses, `pstate`, `fpstate`, or arm64 extension record is rejected, the signal mask, alternate stack, and registers stay untouched before SIGSEGV is sent, and a non-canonical `rsp` on x86-64 is left to fault when used rather than sending SIGBUS in `rt_sigreturn`. Linux may update the mask before failing and sends SIGBUS for a non-canonical `rsp`.
  *Why:* No untrusted value from user memory may partially change thread state or reach the kernel.

- **`AT_MINSIGSTKSZ` follows carrick's fixed CPU model.**
  It is 1,488 bytes on x86-64 (from the guest CPU's 832-byte AVX `XSAVE` state, regardless of host AVX-512) and 4,720 bytes on arm64 (matching Linux 7.0 without SVE).
  *Why:* Signal frames have the same layout and size on every host of the same CPU.

- **`EPOLLEXCLUSIVE` wakes every thread that waits.**
  It's taken with all its rules, and then something new wakes whoever waits for a set with such an entry. Linux wakes at least one of them, and mostly not all. Whoever finds nothing left goes on waiting, so a program sees no difference but in time.
  *Why:* epoll_ctl(2) promises one or more. Waking one alone is built once a measurement asks for it.

- **`max_user_watches` counts for a container, and not for a user.**
  *Why:* The kernel counts what a container has, and no user has anything of its own.

- **With `EPOLLET` for a set in a set, only something new in line is news.** *(A set in a set isn't there yet: [#5693](https://github.com/carrick-sh/carrick/issues/5693).)*
  An outer set watches an inner one with `EPOLLET`, and the inner one has told of a pipe. If somebody writes to that pipe again before its bytes are taken, Linux tells of it at the outer set once more. Here it doesn't. **So a program that leaves something in the inner set, and then waits at the outer one for more, can wait there for ever although something new has come.** A program that takes from the inner set, and from what it names, until there is nothing hears of everything, as on Linux. An `EPOLL_CTL_MOD` in the inner set does the same as on Linux too: it's news at the outer one only if the inner one has the thing in its line again because of it *(record: `epoll_line-untaken`, and `epoll_line-news` for all the rest)*.
  *Why:* epoll(7) asks for that with `EPOLLET`: take until the answer is EAGAIN. And each write to something that nobody has taken yet would cost more. If a program needs it, it's built then: `SLICE5.md`, 5.7.

- **Writing to a program that runs, in a root that can only be read.**
  Opening it for that is EROFS. Linux says ETXTBSY, also if nothing on that root can be written *(record: `readonly-running`)*.
  *Why:* Such a root is the image alone, without a layer of its container. So there is no place for a note that somebody runs the file. Nothing is written either way, and only the error differs.

## Different for now

Nobody has chosen these for good. Don't rely on them.

- **`close_range` over several pipes.**
  The lowest number closes first. On Linux it's the highest, as at the end of a process. A program can tell only if it hears the end of one pipe and then looks at another one without waiting.

- **How much all pipes hold together.**
  Only the machine's memory and the number of open files are a limit. A pipe takes memory for what is in it, up to 1 MiB. Linux has a limit for each user, and then makes pipes smaller. So one program can use up the memory of the others.

- **A long call that changes memory makes others wait for that memory.**
  A program gives its CPU away in the middle of a long call, such as a `fork` of a program with much memory, an `munmap`, `mmap` or `mprotect` of more than 2 MiB, or a `close_range` or an `execve` that comes across more than 128 open descriptors. Whoever wants to change the same memory meanwhile, or needs a page of it that a `fork` or an `mprotect` is about to change, waits until that call is done, and is the next one after it. Linux gives each of them a turn.

- **Code from a pipe.**
  An `mmap` that wants to run what a pipe has says ENODEV, because a pipe has no pages. So does Linux 6.12. Linux 7.0 says EPERM. carrick will answer as the newest Linux does, once that has been asked about everything ([#4936](https://github.com/carrick-sh/carrick/issues/4936)).

- **A wrong path when no number is free.**
  `open` and `openat` say what is wrong with the path itself: an address with nothing at it, no name at all, or a name that is too long. So does Linux 6.12. Linux 7.0 says EMFILE. carrick will answer as the newest Linux does, once that has been asked about everything ([#4936](https://github.com/carrick-sh/carrick/issues/4936)).

- **No memory left.**
  One memory ends then, with every program that has it. On Linux too, the parent is killed with its child of `vfork` *(asked by hand, Linux 6.12 on x86-64 with a memory limit)*. It's the largest memory of the container that uses the most, and of two of one size the newer one. Shared memory counts once for the container whose program made it, and in the size of each memory that has touched it. So ending the largest memory may bring little back, and then the next one is chosen. Linux chooses by rules of its own, which nobody has asked it for, so it may be another one there. Process 1 of a container is like any other, and the container ends with it. If all programs of some memory have been killed already, that memory is waited for, and nobody else ends.
  If the first program of a launch ends that way, you get `How::OutOfMemory`. If it's a child, its parent sees that SIGKILL ended it, and you hear nothing. A program that is still being loaded may be chosen too. Then the launch says that there was no memory.
  A `fork`, an `execve`, an `mmap` or a pipe that finds no memory answers ENOMEM, and nobody ends for it. If a call has already come too far to be undone, it waits, as a touch does.
  What a program uses is what it has touched, with its page tables and what the kernel keeps for it, such as the data in its pipes. A page that several memories share counts for each of them. Small records of the kernel, such as those of open files, count for nobody, and neither does the page that shows a container the time. If they are what fills the memory, one program ends after the other until there is enough.
  *Why:* The one that asks for the last page often uses the least, and says nothing about who has the memory.

- **A signal with a handler.**
  Sent signals run their handlers on both CPUs (following Linux on each: x86-64 resets vectors and `DF`/`TF` on entry and refuses alternate-stack spills below `ss_sp` with SIGSEGV, while arm64 Linux 7.0 keeps `v0`–`v31`, `fpcr`, `fpsr` and `NZCV` unchanged and writes spills below `ss_sp` unless the page is unwritable, and reports `SEGV_ACCERR` rather than `SI_KERNEL` on bad `rt_sigreturn`). A handler for SIGCHLD runs when a child ends, and hears which one and how; the two times in its `siginfo_t` are 0. A handler for a program's own mistake runs too, and finds the CPU's own words for it in its context, as on Linux *(record: `faults`, `faults-instructions`, `after_a_fault`)*.

- **How far an arm64 CPU has come in the page tables.**
  After a mistake about memory, the two lowest bits of the syndrome in a handler's context say that. For a page of the program's own the number can be another one than on Linux. There it isn't the same each time either: in one run of a program, Linux 7.0 said 0, 1 and 3 for the same kind of mistake.
  *Why:* On carrick it's the level at which carrick's own tables end. It depends on which tables a kernel has filled by then, and each does that in its own time.

- **What a child has used that has stopped or goes on.**
  `wait4` and `waitid` have the news, and every number in the `rusage` is 0. The man page promises what the child has used so far. Once it has ended, all of it is there.

- **What a call writes as its process stands.**
  A sleep and a `ppoll` write how much time is left at each stop, and the numbers are the same as on Linux *(record: `stopmatrix-clocks`, `stopmatrix-edges`)*. But they write once the process goes on, and Linux writes before it stands. Only another process that shares that memory can see it, and only while the stop lasts.
  *Why:* So a call writes in one place, whether a stop or a handler has ended its wait.

- **The last word of a thread that is killed** can be missing.
  Its word becomes 0 as it ends, as on Linux. But if the CPU doesn't have the page yet, somebody who has been killed doesn't wait for it. That can only show in memory that another process has too, because a kill ends all threads.
  *Why:* The page may come from a host that never answers, and a killed program has to end.

- **A core file.**
  There never is one, and the parent isn't told of one. Linux writes one for some signals if the limit for it is above 0. At the start it's 0.

- **Time slices, priorities, and subset affinity.**
  Every thread has equal priority (`nice` and `sched_setscheduler` aren't there yet). When another thread waits for a CPU, the running thread gets a 3 ms time slice (our choice, `SLICE` in `carrick-kernel/src/sched.rs`) before going behind those that wait. A thread that has its CPU to itself sets no alarm and pays at most one leftover alarm after company leaves. A thread restricted to a subset of CPUs (e.g. 2 of 4) waits in one allowed CPU's line (preferring a sleeper or shortest line), and other allowed CPUs peek at its front before sleeping or at slice end; behind a strictly bound thread it may wait a few slices before an idle allowed CPU takes it, and is never lost.

- **Another limit for the stack.**
  A program can set one with `prlimit64`, and its stack stays 8 MiB long, also that of a program that it starts. Only how many arguments `execve` takes goes by the limit. On Linux the stack does too.

- **How much a program may lock.**
  `mmap` with `MAP_LOCKED` answers EAGAIN if one call wants more than `RLIMIT_MEMLOCK`. Linux adds up all calls. No page is ever taken away here, locked or not.

- **`mremap` over several mappings.**
  With `MREMAP_FIXED` and the same length it answers EFAULT, as Linux 6.12 does. Linux 7.0 moves them all.

- **What else `mremap` answers as Linux 6.12 does.**
  Linux 7.0 has changed four answers. *Nothing is at the old place, and the new place or the new length is wrong too:* EFAULT here, EINVAL there. *A new length that is more than any program can have:* ENOMEM or EFAULT here, EINVAL there. *An old length like that:* it works here if the new one is the same, and is EINVAL there. *A limit on addresses or data:* what is at the new place makes room first here, and Linux 7.0 still counts it, so it answers ENOMEM sooner.

- **How many mappings a program may have.**
  Only the machine's memory is a limit. On Linux it's 65,530 unless an administrator says otherwise (`max_map_count`), and `mmap` answers ENOMEM then. So one program that maps without end can use up the memory of the others.

- **How many owners a page may have.**
  A page counts its owners up to a limit, and so does a list of pages that a parent and its children have together. One more is refused, as if there were no memory: a touch ends the program, and a call says that there is none. No record says what Linux does then.

- **How much CPU time a process may use.**
  A limit below 2^32 seconds is ENOSYS, and counted. `RLIMIT_CPU` left slice 5 because no program that it has to run asks for it ([#5692](https://github.com/carrick-sh/carrick/issues/5692)), though what rings when a process has worked for so long is there. Linux takes it, and ends the process when the time is up.

- **Every program is root, and stays root.**
  `setuid` and `setgid` to anybody else answer ENOSYS, and are counted. So a server that wants to give its rights away hears that it still has them. On Linux it becomes another user.

- **Every program is only in root's group.**
  Docker also reads the image's `/etc/group`, and puts root into each group that names it. In Debian's image that is none, so `getgroups` says the same. In Alpine's image there are ten more, such as `bin` and `wheel`. A program can't tell by what it may do, because root may do it anyway.

- **A socket can't forget its peer.**
  On Linux a `connect` to an address of the family `AF_UNSPEC` takes a stream back to what it was before *(record: `tcp_forgets`)*. Here it's EAFNOSUPPORT, and nothing changes. No program that we know asks for it, and it would end a connection in the middle of other threads' calls.

- **No socket meets itself.**
  A stream that is bound to a port and connects to that same port is ECONNREFUSED here, as with any other port at which nobody listens. By RFC 9293 both ends may open at once, and so a socket can be connected to itself. On Linux it can *(record: `tcp_next_connect`)*.

- **A `connect` hears only of its own connection.**
  A thread waits in `connect`, another one calls that off with `shutdown`, and has connected the socket to somebody else before the first one runs again. That one hears EPIPE here. On Linux it hears 0, which is the other connection's answer *(record: `tcp_next_connect`)*. It never asked for that one, and what it sends next would go to the wrong place.

- **No stream waits at an address of many machines.**
  Linux lets a stream `bind` to an address of a group, such as 224.0.0.1, and to 255.255.255.255, and then `listen` there, although no client can ever come *(record: `tcp_to_many`)*. Here it's EADDRNOTAVAIL.

- **A time limit of a socket** comes back from `getsockopt` as it was set. Linux counts it in its own ticks and rounds up, and how long those are depends on how it was built: with 250 in a second, 50 milliseconds come back as 52. A limit of 292 years or more is none here, and nobody has asked Linux from where on that is so there.

- **The time limit of a socket counts from the beginning of the call** here, with all that the call does. On Linux only the time counts in which the call waits. A `send` with a limit of half a second was held for 0.9 seconds in the middle of its copying, and after that it still waited its whole half second for room (Linux 6.12). Here it comes back at once then, with what it had sent. A program only sees that if copying takes as long as its limit, as on a very slow CPU, and it has to expect a part of its bytes anyway.

- **A linger of less than no seconds** comes back from `getsockopt` as it was set. Linux gives another number then, which depends on how it was built.

- **When the port of a refused client is free.**
  A client that doesn't wait stands at a full queue, and the listener closes. The client hears that as on Linux. But its port is free only once a call has told the program, or once the socket is closed. If nobody has listened from the beginning, the port is free at once *(record: `tcp_refused`)*.

- **No urgent data.**
  `sendto` with `MSG_OOB` is EOPNOTSUPP, and `recvfrom` with it is EINVAL, as if none had come.

- **A look doesn't wait for all of it.**
  `recvfrom` with `MSG_PEEK` and `MSG_WAITALL` shows what is there, and waits only if that is nothing. recv(2) says that Linux waits until as much is there as the program has asked for.

- **A `shutdown` that is refused changes nothing.**
  On Linux one that is refused on a socket whose connect an earlier `shutdown` has ended changes what `poll` says there, from 28 to 8221 *(seen on Linux 6.12 and 7.0)*.

- **No Unix sockets but pairs.**
  A C library asks a Unix socket for a name service before it reads `/etc/passwd` or `/etc/group`. In Docker it gets the socket, and hears that nobody listens (ENOENT from `connect`). Here it doesn't get one (EAFNOSUPPORT). It goes on to the files either way, so `id` prints the same.

- **An end of a pair that is on its way through another pair.**
  A program can pass descriptors through a pair, as on Linux. Two things are ETOOMANYREFS, and Linux lets both in *(record: `unix_ring`)*: to send an end that has other ends on their way to it, and to send an end to one that is on its way itself. Otherwise two ends could keep each other open for ever, after every program has closed them. Linux looks for such rings and clears them away. nginx sends neither, but browsers and systemd do. Slice 7 decides whether carrick clears rings away too.

- **SIGIO for room, at an end of a pair of Unix sockets.**
  It comes once a third of the room is free again after there was less. Linux also waits for some of it to be read, but sends the signal only if a write has found no room before *(record: `unix_pair_signs`)*. So a program that has filled more than two thirds of the room, and none of whose writes had to wait, hears one signal more here. By signal(7) a program may get SIGIO at any time, and looks what there is.

- **How many small pieces fit into a pair of Unix sockets.**
  Linux counts each piece with what it needs beside its bytes, so small ones fill the room early: after 278 single bytes, or 44 pages, the next write finds none *(record: `unix_pair_room`)*. Here only the bytes count, and 2.5 MiB fit, as for a connection of IPv4. So 2,621,440 single bytes go in before a writer has to wait. A program that hears a SIGIO for each of them has to get through more signals before its writer stops. How much fits is no promise on Linux either: it goes by a setting of the machine, and by what a program sets with `SO_SNDBUF`.

- **What `getrusage` says of faults, of memory, of switches and of files.**
  It says of each fault that nobody had to read a file for it (`ru_minflt`), and `ru_majflt` is always 0, because nobody counts which touch had to ask the host. Linux tells the two apart. The first touch of a page may bring more pages with it, so the number is another one than on Linux. A page that the kernel has to bring in the middle of a call, for a program's buffer, is no fault here. A forked child begins with as much memory as its parent has at that moment. But it has none of its copies yet, and each counts when it's made, as does what the child takes itself. `ru_maxrss` is the higher of the two numbers. On Linux the child has it all from the start, so what it takes comes on top. What a process still does after its files are closed, such as leaving its children to somebody else, is in nobody's time. Linux counts that too: a process that had 3,000 children took about 9 ms for its end, and its parent heard of them. Here the number has to be there before the process leaves its parent, and that leaving is what takes the time. Its clock stands still from there on, so it never shows more than the parent hears. A thread that moves another one with `sched_setaffinity` may have to wait until that one has left its CPU. Each such wait is a switch of its own accord (`ru_nvcsw`). Linux counts them so too, but waits less often: of 1,000 moves on Linux 7.0, between 50 and 71 were counted. `ru_inblock` and `ru_oublock` are 0: a machine has no block device of its own.

- **The clock of a first thread that has left with `pthread_exit`.**
  The others of its process may still ask for it by its number, because that number stays taken. Linux goes on to show the time that it had at the end, and here it's EINVAL (#5353).

- **What `sysinfo` says when several containers share a machine.**
  It speaks of the whole machine, and so does Linux's in a container. So each container hears of all the memory and of everybody's processes, and what the others take is missing from what is free. The memory is what the machine was given, without what its kernel needs from the start. The load, the shared memory and the buffers are always 0, because nobody counts them yet, and there is no swap. Each thread counts, as on Linux. Linux also counts a process that has ended until its parent has waited for it, and nobody here does.

- **`rseq`.**
  glibc asks for it at the start of each program and of each thread. Where a container has it switched off, glibc goes on without it. These differ:

  - *A broken sequence ends the program at once with SIGSEGV,* also if the program has a handler for that, or a signal was about to be delivered. A sequence is broken if it can't be read, if it goes on where the signature is missing or no program can be, or if the record itself has gone. That is a mistake in the program, nobody can say where it should go on, and it mustn't go round for ever. Linux ends the program too, but its handler for SIGSEGV often runs once before that. If it's a signal that finds the sequence, Linux 7.0 even runs both handlers and lets the program go on *(record: `rseq-otherwise`)*.
  - *The numbers are written after a move to another CPU,* and not each time that the thread gets a CPU. So if the program itself has written something else there, Linux corrects it sooner *(record: `rseq-otherwise`)*. Whoever else registers the same place in the same memory does that too, such as another thread, or a child of `CLONE_VM` without `CLONE_VFORK`: its number stays in the first one's record until that one moves to another CPU. To look for that would take one more access to the program's memory for each thread that gets a CPU, and hardly any program shares a record. A thread that waits in `vfork` has its own number again at once, as on Linux.
  - *A record whose memory has gone, or may only be read, is noticed later too.* Linux finds out at the next loss of the CPU, wherever the thread is then, and ends the program. Here that comes with the next move, the next loss of the CPU in the program's own code, or the next handler.
  - *`mm_cid` is the CPU's number.* Linux keeps it as small as it can. Two threads that run at the same time never have the same one here either.
  - *There is no flag for more time in the middle of something.* Linux 7.0 has one, and here it's EINVAL.
  - *The auxiliary vector says nothing about it,* so a C library registers 32 bytes. And there is no `membarrier`, with which one thread can send back others.

  Where Linux 6.12 and 7.0 differ, carrick does as 7.0 does, although `uname` says 6.12. 6.12 takes a record longer than 32 bytes at any multiple of 32, and 7.0 only at a multiple of 64. 6.12 ends a program whose sequence has another version than 0, has flags, or goes over the end of the user half. 7.0 looks at none of these. 6.12 answers EFAULT to a program that gives up a record and may only read it, and 7.0 ends it with SIGSEGV. 6.12 ends a sequence whose thread has lost its CPU in a call. 7.0 lets it go on, and only ends one whose thread was in its own code. A page fault counts as its own code, also if the thread sleeps until somebody has fetched the page.

- **How many processes there may be.**
  The machine's memory is a limit. There are also 4,194,303 process numbers: `fork` answers EAGAIN when all are taken, also by children that nobody has waited for. And each process that runs needs a stack in the kernel. There are 32,704 places for those, for all containers of a machine together. Without one `fork` answers ENOMEM. Linux has settings for how many processes there may be, and Docker can set a limit for each container. Here nobody can. So one program that forks without end can use up the memory of the others.

- **Two parts of a program in one page.**
  It doesn't start, with `StartError::SharedPage`, and `execve` answers ENOEXEC. Linux runs it, and gives the page the rights of the last part. The same goes for an interpreter that can't go anywhere else, and lies on the program.

- **Where an interpreter goes.**
  One that can go anywhere is put close below the stack, at an address that all of its parts are content with. Linux doesn't always keep an alignment above 4 KiB. And if the lowest address in its file isn't 0, Linux 6.12 leaves it there.

- **Files that say something odd.**
  A program doesn't start if one of its parts goes on behind the end of the file, if it has no part at all or begins outside the user half, if its header doesn't say 64-bit and little-endian, or if it can go anywhere and has addresses above 46 bits all the same. The same goes for one whose interpreter can go anywhere, and starts so far behind its own beginning that this is outside the user half. You get `StartError::BadProgram`, and from `execve` ENOEXEC. Linux runs some of these. The other way round, Linux on x86-64 (6.12 and 7.0) kills a program that can go anywhere if its first part has nothing in the file, and carrick runs it.

- **A full disk.**
  With `Stdio::Inherit` into a file, a `write` succeeds before the bytes are on the disk. If that fails, a later `write` answers EIO, whatever the reason was. If there is no later one, the program never hears of it. On Linux the `write` itself answers ENOSPC.

- **Code that may only be executed.**
  A program can read it. On Linux that is a fault, if the CPU can tell the two apart.

- **Old ways into the kernel on x86-64.**
  `int 0x80`, a jump to 32-bit code, and a call into the vsyscall page each end the program with SIGSEGV. Linux takes all three.

- **More that `CPUID` hides.**
  RDRAND, RDTSCP, the CPU's name and the sizes of its caches, on every host ([#4715](https://github.com/carrick-sh/carrick/issues/4715)).

- **`int1` and `int 4` on x86-64.**
  Both are left from debuggers and old compilers. After `int1` a handler for SIGTRAP hears the code 2, as after a single step. Linux says 1. `int 4` ends in SIGSEGV as on Linux, but the context has trap 13 and an error code instead of trap 4 and 0. Our CPU layer can't tell them from their neighbours, and no program that we know asks. *(Asked by hand on Linux 6.12. There is no record.)*

- **`sgdt`, `sidt`, `sldt`, `str` and `smsw` on x86-64.**
  If `CPUID` shows UMIP, they end the program with SIGSEGV. Linux gives made-up answers.

- **What a program can ask about its start.**
  The auxiliary vector has nothing about `rseq`, no vDSO, and on x86-64 no `AT_HWCAP2`.

- **`poll` on an output that nobody reads.**
  If it's full, `poll` says that it can be written. Linux doesn't. Both say `POLLERR`, and no `write` waits.

- **`getrandom` into a bad address on arm64.**
  The program gets every byte before the bad address. Linux may stop a few bytes earlier.

- **What is in `/dev`.**
  `null`, `zero`, `full`, `random`, `urandom`, and `shm`, which is a tree in memory of 64 MiB as in Docker. Docker also has `tty`, `pts` with `ptmx`, `mqueue`, and the links `fd`, `stdin`, `stdout`, `stderr` and `core`. `/dev` belongs to the container and hides what the image has there, as in Docker. An embedder's own mount on `/dev` hides these too. Docker puts them into it.

- **The devices in `/dev` that are only memory.**
  `mmap` of `/dev/zero` is ENODEV. Linux has pages of zeros for it. `/dev/random` can't be put into an `epoll` set, which is ENOSYS, and all its own commands for `ioctl` are EINVAL, such as the one that says how good its numbers are. What a program writes there is read and dropped. Linux mixes it into its random numbers.

- **Almost all files are on one file system.**
  Only `/proc`, `/dev`, `/dev/shm`, and what an embedder mounts, are devices of their own; everything else has the root's device. In Docker `/sys`, `/etc/hosts` and a few more are mounts of their own, each with its own device too, and a program may write in some of them also if the root is read-only.

- **Trees in memory over an image.**
  An embedder can mount them (`Container::mount`), as `docker run --tmpfs` does, and `stat`, `statfs`, `getdents64` and each walk find them. Programs make files and folders there, and write to them. A folder that isn't there is made, as in Docker. In a root that can only be read it has to be in the image, or in another such tree. The new one has the rights 1777, as in Docker, and any other mount those of the folder that it covers.

- **When something was last read.**
  `utimensat` and its kin set that time, and nothing else moves it. On Linux a read, a listing and a walk through a link move it, by the usual mount option only if it isn't newer than the last write or change, or is older than a day (#5913).

- **Extended attributes.**
  An image loses them when it's packed. So files have none, and a file with capabilities of its own runs without them.

- **A file that runs as its owner or its group.**
  The bits for that do nothing: whoever runs the file stays root, and `AT_SECURE` is 0. On Linux it gets the file's owner or group (`AT_EUID`, `AT_EGID`), and if that is another one than before, `AT_SECURE` is 1. In Debian `chage` is such a file.

- **A link with several names.**
  `Image::pack` makes a link out of each name. So each has another inode, and says that it has one name. Files keep all their names.

- **Files from after April 2262, or before September 1677.**
  They have the last time, or the first one, that a packed image can hold. So has a file to which a program gives such a time. On Linux it goes by the file system: one in memory keeps any time.

- **Rights and owners in `/proc`.**
  Nobody can change them: EPERM. Linux takes a `chmod`, `chown` or `utimensat` of most files there, and the file forgets it sooner or later.

- **A `read` that stops early.**
  It does at a hole in its memory, or if a signal ends its process while it copies more than 1 MiB. If another process reads through the same descriptor meanwhile, the bytes behind that place are passed over, and neither gets them. The other one can also hear that the file has ended while there are bytes left. On Linux it reads them. If it seeks meanwhile to just where this read would have ended, the next read still begins where this one stopped.

- **Links in a folder like `/tmp`.**
  Every link is followed. Many distributions set `fs.protected_symlinks`: if a folder is sticky and everybody may write there, Linux then follows a link in it only if it belongs to the caller or to the folder's owner. That is from proc_sys_fs(5), and nobody has asked Linux.

- **A new file that somebody runs at once.**
  If that happens right after `open` with `O_CREAT` has made it and before `open` is over, its maker hears ETXTBSY, and the file stays there, empty. Nobody has asked Linux what it does then.

- **A damaged image.**
  Whatever leads into the damage answers EIO, also where Linux never does. If something is behind a file's end in its last page, a program that maps the file sees zeros there.

- **One file for output and errors, opened twice.**
  With `Stdio::Inherit` and `>f 2>f`, all of both is in the file, in order. On Linux one overwrites the other.

- **Sleeps by the wall clock (`CLOCK_REALTIME` with `TIMER_ABSTIME` or `FUTEX_CLOCK_REALTIME`).**
  The host checks its wall clock once a second and leads offsets up to 100 ms in at 10% (jumping at once for larger ones). A sleeper is woken whenever the clock moves ahead, and never wakes early; if the host's clock jumps while the thread is asleep, it normally wakes within 1 second (until the next host check), plus another 1 second for each check whose round-trip span exceeds 200 ms and is skipped, plus whatever time a slow `Builder::wall_clock` callback itself takes.

- **`/proc/<pid>/stat` and `/proc/<pid>/task/<tid>/stat`.**
  All 52 fields of `proc_pid_stat(5)` are formatted. Real values are reported for `pid` (field 1), `comm` (field 2, in parentheses, verbatim including spaces and `)`), `state` (field 3: `R`, `S`, `D`, `T` or `Z`; `D` is a sleep that no signal ends, such as a parent's in `vfork` *(record: `proc_asleep`)*), `ppid` (field 4), `pgrp` (field 5), `session` (field 6), `priority` (field 18: `20`), and `num_threads` (field 20). The remaining fields are reported as `0`, because nobody has filled them in yet. Some of that a program hears elsewhere: times, faults and memory from `getrusage`, and the sets of signals from `status` below. They are `tty_nr` (7), `tpgid` (8 — without a terminal Linux reports `-1`, here `0`), `flags` (9), `minflt` (10), `cminflt` (11), `majflt` (12), `cmajflt` (13), `utime` (14), `stime` (15), `cutime` (16), `cstime` (17), `nice` (19), `itrealvalue` (21), `starttime` (22), `vsize` (23), `rss` (24), `rsslim` (25), `startcode` (26), `endcode` (27), `startstack` (28), `kstkesp` (29), `kstkeip` (30), `signal` (31), `blocked` (32), `sigignore` (33), `sigcatch` (34), `wchan` (35), `nswap` (36), `cnswap` (37), `exit_signal` (38), `processor` (39), `rt_priority` (40), `policy` (41), `delayacct_blkio_ticks` (42), `guest_time` (43), `cguest_time` (44), `start_data` (45), `end_data` (46), `start_brk` (47), `arg_start` (48), `arg_end` (49), `env_start` (50), `env_end` (51), and `exit_code` (52). Entries under `/proc` report a fixed timestamp (`2001-09-09T01:46:40Z`, instead of the current time) and `st_nlink = 2` on folders (instead of counting subdirectories). Mounting on or inside a folder whose key carries a birth (such as `/proc/<pid>`) is refused: on Linux such a mount goes together with the process; fixed folders without a birth are unaffected. `stat("..")` and `open("..", O_PATH)` from `/proc/T/task/U` after `T` has exited (or `/proc/P/task/T` after `P` has exited) return `ESRCH` here (matching `chdir("..")` and `open("..", O_DIRECTORY)`), whereas Linux 7.0 returns `0`.

- **`/proc/<pid>/syscall` and `/proc/<pid>/task/<tid>/syscall`.**
  Reports mode `0o100400` and size `0`. For a thread currently waiting in a system call (or for a thread reading its own `/proc/self/syscall`), formats `<nr> 0x<a0> 0x<a1> 0x<a2> 0x<a3> 0x<a4> 0x<a5> 0x<sp> 0x<pc>\n` from the thread's saved user registers; for a thread waiting outside a system call (such as a page fault or stop), formats `-1 0x<sp> 0x<pc>\n`; for a running thread, formats `running\n`; for a zombie, formats `-1 0x0 0x0\n`. A thread that a stop signal has stopped in the middle of a call shows that call on x86-64, and `-1 0x<sp> 0x<pc>` on arm64, as Linux 7.0 does on each. By the time when its parent hears of the stop it never says `running`. Who may read another process's file goes by the same rule as `get_robust_list`: as root, `open` succeeds and `read` returns `EPERM` when access is denied; a user who isn't root gets `EACCES` on `open` instead (later, with users).

- **`/proc/<pid>/exe` and `/proc/self/exe`.**
  Reports a symlink (`0o120777`, size `0`) to the resolved canonical path of the running ELF executable (inherited across `fork`, shared under `CLONE_VM`, updated on `execve`, and cleared when a process ends so `lstat` succeeds while `readlink`/`stat`/`open` return `ENOENT`). Following the link (`stat`, `open`, `execve`) resolves that stored path name rather than keeping a handle to the original file, so it opens whatever currently has that name; this is accurate while container images are read-only, and will need to keep the file itself once files can be renamed, removed, or mounted over (slice 6). If the canonical path exceeds 4,096 bytes, `execve` still succeeds and reading the link returns `ENAMETOOLONG`. Once a process's first thread has ended while sibling threads still live, reading `/proc/<pid>/exe` returns `ENOENT` (or `EACCES` for an undumpable process from another process). Who may read another process's link goes by the same rule as `get_robust_list` and `/proc/<pid>/syscall`, returning `EACCES` on `readlink`/`stat`/`open` (including for an undumpable zombie). `/proc/<pid>/task/<tid>/exe` is not exposed yet. Nobody has recorded a renamed or removed executable yet because our test containers run with a read-only root until writable filesystems arrive in slice 6.

- **`mounts` and `mountinfo` below `/proc/<pid>` and `/proc/<pid>/task/<tid>`, and the link `/proc/mounts`.**
  They list all that is mounted in the container, in the order in which it was mounted, as on Linux *(record: `shows_mounts`)*. These things differ:
  - The image's kind and source are both `carrick`, for the reason that `statfs` has. In Docker they are `overlay`.
  - The source of a tree in memory is `tmpfs`. Docker writes `shm` for `/dev/shm`.
  - The last field says only `ro` or `rw`. Linux adds options such as `size=65536k`.
  - `/proc` is `rw` and nothing else, as `statfs` has it. No program runs from there all the same. In Docker it is `nosuid,nodev,noexec,relatime` too, and a part of it is mounted once more, read-only.
  - A mount inside a tree in memory keeps the path that it had at the container's start, also if a folder on the way has another name now.
  - A process that has ended and that nobody has waited for still has both lists. On Linux opening one is then EINVAL *(Linux 6.12)*.

  `poll` says nothing of a change, because none can happen yet: there is no `mount`.

- **`/proc/<pid>/status` and `/proc/<pid>/task/<tid>/status`.**
  Reports mode `0o100444` and size `0`, emitting only the lines currently read by tests and probes: `Name` (escaping `\n` as `\n` and `\` as `\\`, leaving all other bytes verbatim as on Linux), `State` (`R (running)`, `S (sleeping)`, `D (disk sleep)`, `T (stopped)`, `Z (zombie)`), `Tgid`, `Pid`, `PPid`, `Threads`, `SigPnd`, `ShdPnd`, `SigBlk`, `SigIgn`, and `SigCgt`. Every other line of `proc_pid_status(5)` (`Uid`/`Gid`, `Vm*`, `Cap*`, `Cpus_allowed`, `Seccomp`, etc.) is omitted until its subsystem exists. A zombie process or exited leader keeps `ShdPnd`, `SigBlk`, `SigIgn`, and `SigCgt`, while `SigPnd` is `0` (matching Linux 7.0; Linux 6.12 keeps `SigPnd`, recorded in `proc_status-linux-6.12.json`). While a thread sleeps in `rt_sigtimedwait(2)`, `SigBlk` leaves out the signals that it waits for, as on Linux *(record: `proc_status-sigtimedwait`)*.

- **`/proc/<pid>/comm` and `/proc/<pid>/task/<tid>/comm`.**
  Reports mode `0o100644` and size `0`. Reading returns `<name>\n` (matching `PR_GET_NAME`). Writing is allowed only for threads of the caller's own process (another process gets `EINVAL`), copies up to 15 bytes verbatim without stripping a trailing `\n` (matching Linux 7.0's `proc_comm` record), and returns the full requested write length.

## Missing, and often wanted

- **More of files.** A program can make files and folders in its root, write them, cut them, remove them, and change their rights,
  owners and times. Of `/proc` it can only write `/proc/<pid>/comm` and `/proc/<pid>/task/<tid>/comm` of its own process.
  In a container's root there are no second names yet (`link` says EPERM, as on a file system without them), no other names (`rename`) and no `O_TMPFILE`.
  Only `/proc/self`, `/proc/mounts`, `/proc/<pid>/mounts`, `/proc/<pid>/mountinfo`, both again below
  `/proc/<pid>/task/<tid>`, `/proc/<pid>/exe`, `/proc/<pid>/stat`, `/proc/<pid>/status`, `/proc/<pid>/comm`,
  `/proc/<pid>/syscall`, `/proc/<pid>/task`, `/proc/<pid>/task/<tid>/stat`,
  `/proc/<pid>/task/<tid>/status`, `/proc/<pid>/task/<tid>/comm`, and `/proc/<pid>/task/<tid>/syscall`
  exist
  under `/proc`.

- **Shared memory with a name.** A program shares memory only with its children. There is no
  `memfd_create` and no System V shared memory. `/dev/shm` is there, and `shm_open` makes a file in it, but `ftruncate` is ENOSYS, so the file stays empty.

- **Mutexes that lend their owner a priority** (`PTHREAD_PRIO_INHERIT`). They need `FUTEX_LOCK_PI`, which isn't
  there. glibc's `pthread_mutex_init` says "not supported" then.

- **Go programs.** Don't rely on them. Go's runtime ends itself if it can't put an eventfd into an `epoll` set. That is there now, and nobody
  has tried a Go program here since.

- **`pthread_cancel`.** Don't rely on it: nobody has tried it here. What it needs is there only in part. A C library
  sends the thread a signal of its own, 32 or 33 (signal(7)). Such a signal reaches that one thread, can have a
  handler, and ends the waits in the table under "What a handler does to a call that waits".
  The handler hears who has sent it, `SI_TKILL` and the program's own number, as on Linux *(record: `who_sent`)*.

- **Signals.** A program can catch the signals that others send, hold them back and ignore them.
  Its handler hears who has sent it. If that is whoever started the container (`Running::ask`), it's process 0 and user 0,
  as with `docker kill` on Linux 6.12 (x86-64, by hand). They stop a process and let it go on. What is missing: a core
  file, and how long a child has run, which is 0 in the `siginfo_t` of its SIGCHLD.

- **Time.** A program can ask what time it is and how long it has worked, and it can sleep. The
  timers of `alarm` and `setitimer` send it signals, and a `timerfd` is read. None of them goes by the wall clock yet,
  and there is no `timer_create`.

- **The network, and terminals.**
