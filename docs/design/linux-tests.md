# The old carrick's Linux programs, and when carrick next must run them

**carrick runs Linux programs in a virtual machine of their own.** The old carrick is on the branch `old`. *carrick next* is the new one, written from the start on the branch `main`. It is built in steps, and `DESIGN.md` calls them *slices*. Each slice can run more programs than the one before.

The old carrick has 564 small programs in `conformance-probes/`. Each tries one thing that Linux does, such as a fork or a signal, and prints what it saw. We take them along, because they already know where Linux is surprising. **This page says which slice each program belongs to.** A slice is finished when all its programs print the same on carrick next as on real Linux.

## How many there are

| Slice | What it brings | Programs |
|---|---|---:|
| **2** | Children: a program forks, and waits for its children. Memory, pipes | 40 |
| **3** | Programs from an image: `execve`, and files that nobody can change | 25 |
| **4** | Threads, futexes and clocks | 32 |
| **5** | Signals, job control, timers, `poll` and `epoll` | 122 |
| **6** | Files that a program can change | 103 |
| **7** | Terminals, Unix sockets, and installing packages | 63 |
| **8** | The network | 30 |
| **later** | Nothing that a slice brings is enough | 149 |

Slice 1 only writes and exits, and every one of these programs does more than that before its `main` begins.

| What we do with it | | Programs |
|---|---|---:|
| **keep** | It gives the same answer every time on real Linux, so it can judge carrick as it is | 474 |
| **change** | It doesn't, or it fails there. Somebody has to change it before it can judge anything | 43 |
| **leave** | It stays behind: a benchmark, a test of the old carrick's inside, a copy of another program, or one that is written anew | 47 |

## How a program gets its slice

A tool, `sort_probes`, runs it on real Linux under `strace`, which writes down every system call. `DESIGN.md` section 7 says which slice brings each call, and which slice brings each file under `/proc`, `/sys` and `/dev`. A program belongs to the last slice that it needs something from. The tool stops at a call or a file that it doesn't know.

A trace doesn't show everything. For example, no call is made for what a program does only on arm64. So a person can write a note, in `crates/carrick-ladder/native/linux-tests-notes.json`, and the note decides. If it puts a program into an earlier slice than the trace does, it must say why.

The programs are those of `old` at `0dca8939e7953138c677a1158e94aedd2b339d7f`. Before a slice takes its list from here, this says which have changed since:

```text
git fetch origin old
cargo run -p carrick-ladder --bin sort_probes -- --compare-with origin/old
```

## Programs that slice 2 must pass (31)

`bigallocfree`, `bigread`, `brkheapgrow`, `budget_two_proc`, `clonestack`, `ctrel0` (arm64 only, change it first), `dsrconstantpool`, `dupclosestdin`, `execpermitchurn`, `exitstatus127`, `fcntlstdio`, `forkaltstack`, `forkcow`, `forkfpregs` (arm64 only, change it first), `forkheapalloc`, `forkhighva`, `forksnapshot`, `mailboxregs` (arm64 only), `mmapanonreuse`, `mmapcage`, `mmaprecl`, `mmapreuse`, `mmapzerofill`, `nativex18` (arm64 only), `nofiledefault`, `pagetablegrow`, `pidnsroot`, `pipeszcrossend`, `rlimitroundtrip`, `syscallregpreserve` (arm64 only), `waitexitstorm`

## Programs that slice 3 must pass (19)

`accessx`, `closedstdio`, `devnullseek`, `etchostnamefile`, `execfatalstatus`, `execvenonutf8`, `forkserial`, `hugepage`, `mapfixed`, `mapfixedfork`, `mmaptrimprotect`, `mmapv8align` (arm64 only, change it first), `mremapgrow`, `openempty`, `recursionguard`, `rlimitasdata`, `rlimitnofile`, `rosharedbus`, `selfhostnameresolve`

## Programs that slice 4 must pass (25)

`altstacktid`, `clockgetres`, `clonefsumask`, `execpipe`, `exitgroupmainthreads`, `exitgroupthreads`, `forkexecpthread`, `forkfpreclaim`, `forkstackstorm`, `futexdeadline`, `futexrealtime`, `manythreads`, `mtidlesleep` (change it first), `pidnsinitreap`, `pidnsorphanreap`, `procladder_mixed`, `reparenttoinit`, `sharedanonfutexfork`, `stackgrowmain`, `threadbarrier`, `threadrecycle`, `threadspawn`, `tlsswitch` (arm64 only, change it first), `vforkexecthread`, `vforkvmshare`

## Programs that slice 5 must pass (122)

`abortdeath`, `alarmretval`, `blockingpipewrite`, `brkbeyondbreak` (arm64 only), `bsd_signal_xlate`, `childrusage`, `childsubreaper`, `clone3exithandled`, `clone3pidfdsig`, `clone3signalflight`, `cloneexithandled`, `cloneexitsig`, `epollclosenodel`, `epolletblockedhup`, `epolletchildhup`, `epolletmanyhup`, `epolletpipeeof`, `epollexclusive`, `epollforkeventfd`, `epollinmemwake`, `epollstaledel`, `epollstopcont`, `epollzoneclose`, `epollzoneeintr`, `epollzonepingpong`, `epollzonesigmask`, `epollzonetimeout`, `epollzonetrigger`, `eventfdsignalmatrix`, `execsig`, `execvereset`, `faultaddr`, `forkchildkernelcow`, `forkcowwaitoutput`, `forkexecstorm`, `forkprotectexec`, `forksigwalk`, `forksleepfork`, `futexcheckpointexit`, `futexforkrequeue`, `futexforkwakegroups`, `futexwaiterstates`, `itimer`, `itimerprofidle`, `killchld`, `killfault`, `killgroup`, `killreap`, `killrt`, `killtarget`, `maskfork`, `mprotectexec`, `mremapshrink`, `mtforkcorrupt`, `mtsigrelease`, `nanosleeprem`, `nativebrk` (arm64 only), `nxwritableimage` (arm64 only), `pauseeintr`, `pauseinterrupt2`, `pendingunblock`, `pidnsinitsig`, `pidnswait`, `pipelargewrite`, `pollevent`, `ppollunblock`, `preemptsigstorm`, `procladder`, `procladder_mt`, `proclife`, `procselfstatleader`, `procsignalmask`, `procsignalmulti`, `procstat`, `procstatstate`, `ringclockchild`, `roprotect`, `rtsigqueueinfo`, `rtsigqueueinfoxthread`, `rtsigtimedwaitsiginfo`, `saresethand`, `schedaffinitysibling`, `schedaffinitythreads`, `selectnfds`, `selecttimeout`, `selfraise`, `setpgidparentgroup`, `shmnestedfork`, `sigactionresetinfo`, `sigbadstack`, `sigchld`, `siginfo`, `signalexit`, `signalfd4`, `signalfdread`, `signalcalls`, `sigpairrace`, `sigpipewrite`, `sigqueueusr1`, `sigreenter`, `sigstopjobcontrol`, `sigsuspendxthread`, `sigtimedwaitintr`, `sigunblockpending`, `sigwaitalarm`, `sigwaitblock`, `sigwaitmatrix`, `sigwaitthread`, `tgsigqueue`, `threadstatstate`, `timeclock`, `timeschildren`, `tlbibroadcast`, `vforkpid`, `waitidcputime`, `waitidspec`, `waitrestart`, `waitsiblingsigchld`, `windowcoherence` (change it first), `xprocsigign`, `xsignal`, `xthreadsig`

## Programs that slice 6 must pass (103)

`aliassize`, `archiveflagmatrix`, `chmodfollowsymlink`, `clonefilesexec`, `clonefileshare`, `cluster10errno`, `copyrangeflags`, `coredumpbit`, `dentrycache` (change it first), `dirops`, `dirrenamecache`, `fallocatebig`, `fchmoddir`, `fdio`, `fdstat`, `fgetflcreate`, `fifoepolleof`, `fifoforkeof`, `fifonode`, `fifoopenmatrix`, `fileaccessmode`, `flocklock`, `forkfault`, `forkfiletable`, `forkreadexitcow`, `forkshared`, `fsescapeguard`, `fsetfl`, `fsmeta`, `fstatatflags`, `futexghost`, `futexpingpong`, `futexshare`, `futexsharedalias`, `futexsharedto`, `futexwakecount`, `hostreadunmap`, `iovecedge`, `lchownsymlink`, `legacyfs`, `linkatflag`, `ltpcheckpoint`, `ltpcheckpointexec`, `lutimesym`, `lxattr`, `mem`, `memfdcreate`, `memfdsharedcoherence`, `memflagmatrix`, `memmap`, `mincoreedge`, `mkdirsetgid`, `mknoddevnode`, `mmapdevzero`, `mmapexecshared`, `mmapfile`, `mmapfileforkwriteback`, `mmapfileshare_mt`, `mmapmunmap`, `mmapprivatefiletrack`, `mmapprivfile`, `mremapfixedshared`, `mremapmove`, `mremapsharedshrink`, `msyncalign`, `namei_escape`, `nativeprefixwrite` (change it first), `oappendroundtrip`, `odirectory`, `opathfd`, `openbrokensymlinkcreate`, `openeloop`, `openexcldir`, `otmpfileforkexec`, `overlaysymlink`, `patherrno`, `pathflagmatrix` (change it first), `pathnonutf8`, `pipeextra`, `preadspecial`, `preadvwronly`, `protnonesyscall`, `readpasteof`, `readwronly`, `roreadwrite`, `seekholedata`, `seekholemap`, `sendfilebadf`, `shmlinkat`, `siglongjmpaltstack`, `splicepipe`, `statfdino`, `symlinkfollow`, `symlinkmknod`, `syncfilerange`, `telemetrymap`, `tmpfileatime`, `tmpfilewrite`, `unicodenorm`, `unlinkatbindmount`, `vfs_mount_rw`, `writeseek`, `zerolenio`

## Programs that slice 7 must pass (63)

`acceptsock`, `bindunixnode`, `chmodsetgid`, `credtransition`, `dirdac`, `epollpwait`, `epollzonemixed`, `execfailsurvive`, `execfromthread`, `execsocket`, `execthreads`, `fcntlgetlk`, `fcntllock`, `fcntlofdlock`, `fdsemantics`, `fdstatus`, `fexecveprobe`, `forksplicestage`, `fsx`, `kernelidentity`, `killuidperm`, `linkstat`, `mlock2`, `mmapcluster` (change it first), `mmsgmatrix`, `nicepriority`, `openat2resolve`, `pidfdprocdir`, `ppollsig`, `procexeidentity`, `procid`, `procladder_epollmgr`, `procpeerdir`, `procselfdir`, `procselffdfail`, `procselfpid`, `procstatussig`, `proctaskchild`, `pselecteintr`, `ptyexitrescue`, `ptyfionbio`, `ptyfionread`, `ptyflagmatrix` (change it first), `ptyforkreopen`, `ptyisig`, `ptyjobcontrol`, `ptypair`, `recvmsgtrunc`, `rlimitnproc`, `scmrightsfds`, `setfsid`, `setgroupsroundtrip`, `setidthreadchurn`, `sotimeo`, `splicematrix`, `sysinfo`, `termiosbits`, `termiosflow`, `threadcommname`, `threadstatuscount`, `ttyencoding`, `waitidsiuid`, `writevpartial`

## Programs that slice 8 must pass (30)

`connrefused`, `epolloutrearm`, `epolloutxthread`, `epollpri`, `expectcontinue`, `getsocknameval`, `icmp`, `inzonetcp` (change it first), `inzonetcpclose`, `inzonetcpoob`, `ipv6recvhoplimit`, `ipv6sendhoplimit`, `loopbacksubnet`, `mcastjoingroup`, `mock_network_socket`, `netflagmatrix`, `netpoll`, `pipemass`, `ppollwaitset` (change it first), `recverrqueue`, `sockbufreuseport`, `socketcredmore`, `socketpartialsend` (change it first), `sockoptdomainproto`, `splicenetpoll`, `spliceunixpoll`, `streamdestmatrix`, `udpconnectunspec`, `udplitesock`, `udpreuseaddr`

## Programs that need another container, or somebody outside (22)

An exit of `-11` means that signal 11 ended the program, and `-999` that we stopped it after ten seconds.

| Program | Slice | Exit | Needs | |
|---|---|---|---|---|
| `bridge_compose_client` | later | `[-11]` | network, peer container (bridge_compose_server), compose DNS | Aborts (-11 as PID 1) standalone because it needs bridge eth0, compose DNS, and a peer bridge_compose_server container. |
| `bridge_compose_server` | later | `[-11]` | bridge eth0 IPv4, peer container (bridge_compose_client) | Aborts (-11 as PID 1) standalone because it needs a non-loopback bridge eth0 IPv4 address and a bridge_compose_client peer. |
| `bridge_dns_epoll_wake` | later | `[0]` | network, multi-thread, embedded bridge DNS (172.31.0.1:53) | Exits 0 standalone but reports false on four readiness/reply checks because it needs the embedded DNS gateway at 172.31.0.1:53. |
| `bridge_loopback_isolation` | later | `[-11]` | network, multi-thread, bridge eth0 IPv4 | Aborts (-11 as PID 1) standalone because it needs a non-loopback bridge eth0 IPv4 address to test loopback isolation. |
| `bridge_net_identity` | later | `[-11]` | bridge eth0 IPv4, rtnetlink | Aborts (-11 as PID 1) standalone because it needs a bridge eth0 IPv4 address, rtnetlink state, and runtime-managed /etc/hosts and resolv.conf. |
| `bridge_publish_tcp` | later | `[-999]` | network, host harness, published TCP port (8080) | Times out waiting on 0.0.0.0:8080 for the host-side harness to connect through a published TCP port. |
| `bridge_reuse_sockopts` | later | `[-11]` | bridge eth0 IPv4 | Aborts (-11 as PID 1) standalone because it needs a non-loopback bridge eth0 IPv4 address. |
| `bridge_tcp_nonblocking_refused` | later | `[-11]` | bridge eth0 IPv4 | Aborts (-11 as PID 1) standalone because it needs a non-loopback bridge eth0 IPv4 address. |
| `bridge_tcp_peer` | later | `[-11]` | network, multi-thread, bridge eth0 IPv4 | Aborts (-11 as PID 1) standalone because it needs a non-loopback bridge eth0 IPv4 address to connect back to itself. |
| `bridge_udp_connected_unreachable` | later | `[-11]` | bridge eth0 IPv4 | Aborts (-11 as PID 1) standalone because it needs a non-loopback bridge eth0 IPv4 address. |
| `bridge_udp_peer` | later | `[-11]` | bridge eth0 IPv4 | Aborts (-11 as PID 1) standalone because it needs a non-loopback bridge eth0 IPv4 address to send a datagram back to itself. |
| `bridge_udp_sendto_unreachable` | later | `[-11]` | bridge eth0 IPv4 | Aborts (-11 as PID 1) standalone because it needs a non-loopback bridge eth0 IPv4 address. |
| `container_gate` | later | `[7]` | PID 1, /gate bind mount, CLI args (<role> <mode>), peer container | Exits 7 (alpha) repeatably as PID 1 standalone (getpid=1, hostname=carrick), but fails checks because it expects a shared /gate bind mount, distinct hostname, role/mode arguments, and a peer container. |
| `host_gateway_client` | later | `[-11]` | host gateway DNS/route, host harness | Aborts (-11 as PID 1) standalone because it needs the runtime's bridge host-gateway DNS/route and a host-side listener. |
| `multi_network_client` | later | `[-11]` | peer container (multi_network_server), multi-network compose harness | Aborts (-11 as PID 1) standalone because it needs multi-network Compose attachments and a peer multi_network_server container. |
| `multi_network_dns_client` | later | `[-11]` | embedded bridge DNS (172.31.0.1:53) | Aborts (-11 as PID 1) standalone because it sends raw UDP queries to the embedded bridge DNS responder. |
| `multi_network_server` | later | `[-999]` | network, multi-thread, peer container (multi_network_client), multi-network compose harness | Times out listening on wildcard TCP waiting for a multi_network_client peer across bridge attachments. |
| `sidecar_loopback_client` | later | `[-11]` | network, peer container (sidecar_loopback_server), shared network namespace | Aborts (-11 as PID 1) standalone because it expects to share a loopback network namespace with a running sidecar_loopback_server container. |
| `sidecar_loopback_isolated_client` | later | `[0]` | network, peer container (sidecar_loopback_server) | Exits 0 standalone only because no peer sidecar_loopback_server exists; it is the negative half of the shared-loopback pair. |
| `sidecar_loopback_server` | later | `[-999]` | network, peer container (sidecar_loopback_client) | Times out listening on 127.0.0.1:5432 waiting for a sidecar_loopback_client peer. |
| `udp_published_client` | later | `[-11]` | peer container (udp_published_server), published UDP port | Aborts (-11 as PID 1) standalone because it needs a udp_published_server peer and a published bridge UDP port. |
| `udp_published_server` | later | `[-999]` | network, peer container (udp_published_client), published UDP port | Times out waiting for UDP datagrams from an external udp_published_client peer. |

## Programs that fail or never end on real Linux (10)

An exit of `-11` means that signal 11 ended the program, and `-999` that we stopped it after ten seconds.

| Program | Slice | Exit | Needs | |
|---|---|---|---|---|
| `clockcoarsevdso` | later | `[1]` | dynamic libc (vDSO) | Deferred to later because no slice in DESIGN.md 7 builds a vDSO; exits 1 on x86-64 under musl and glibc because it looks up arm64 vDSO names (__kernel_clock_gettime and __kernel_clock_getres). |
| `clockcoherence` | later | `[1]` | dynamic libc (vDSO) | Deferred to later because no slice in DESIGN.md 7 builds a vDSO; exits 1 on x86-64 under musl and glibc because it looks up the arm64 vDSO name __kernel_clock_gettime. |
| `dentrycache` | 6 | `[-11]` | — | Panics on File::create("/usr/lib/carrick_probe_file") with ReadOnlyFilesystem (errno 30) on the read-only rootfs; as PID 1, panic=abort suppresses SIGABRT, falls through to SIGSEGV (-11), and loops under strace until the 20 s limit. |
| `fanotifyondir` | later | `[-11]` | — | Calls fanotify_init(2), which needs CAP_SYS_ADMIN, which root in a container doesn't have, and fails with EPERM (errno 1); as PID 1, panic=abort suppresses SIGABRT, falls through to SIGSEGV (-11), and loops under strace until the 20 s limit. |
| `lifecycleflagmatrix` | later | `[-999]` | multi-thread | Uses ptrace (already later) alongside prctl(PR_SET_NAME/PR_SET_PDEATHSIG) and obsolete query_module; as PID 1 it times out (rc=[-999]) after printing pidfd_open_reaped_esrch=true. |
| `mtidlesleep` | 4 | `[-999]` | multi-thread | Uses dual-thread nanosleep (slice 4) for 20 s to witness old-carrick HVF MT VM lease rebuilds, exceeding the 10 s runner timeout. |
| `nativeprefixwrite` | 6 | `[1]` | — | Opens four destination files under /out/ expecting a harness bind mount; without /out, open returns ENOENT (errno 2) and it exits 1. |
| `pathflagmatrix` | 6 | `[-11]` | — | Prints all 64 checks (ending with utimensat_dangling_symlink_follow_enoent=true), closes fds 3 and 4, then dies with SIGSEGV (si_addr=NULL, exit -11) in teardown (its Statx struct is 240 bytes, 16 bytes short of Linux's 256-byte struct statx); strace hits the 20 s limit on the repeated SIGSEGV as PID 1. |
| `ppollwaitset` | 8 | `[-999]` | network, multi-thread | Highest call is AF_INET socket (slice 8); times out under the 10 s limit because case (b) runs 50 x 200 ms sleeps, case (d) waits 4 s, and case (g) joins a 2.5 s watchdog. |
| `socketpartialsend` | 8 | `[-999]` | network, multi-thread | Passes on real Linux (rc=0, all three booleans true) in 14.17 s, exceeding the 10 s runner timeout while sending 1 MiB in 16 KiB MSG_MORE chunks over a 4 KiB-SO_SNDBUF loopback socket. |

## What nobody has checked

- **Nothing here ran on arm64.** These have code of their own for it that nobody has read, so they may need a later slice there: `clockgetres`, `cloneexitsig`, `cluster10errno`, `coredumpfile`, `fanotifyondir`, `faultaddr`, `fcntllock`, `fcntlpipesz`, `fdsemantics`, `fdstat`, `forkexecstorm`, `forkfpreclaim`, `forkprotectexec`, `futexcheckpointexit`, `futexshare`, `futexsharedalias`, `futexwakecount`, `legacyfs`, `lifecycleflagmatrix`, `linkstat`, `mcastjoingroup`, `mlock2`, `mprotectexec`, `mqnotifycrossproc`, `msgctlstat`, `newmountapi`, `odirectory`, `otmpfileforkexec`, `pipeblockedge`, `preadv2flags`, `ptyfionbio`, `ptyfionread`, `rtsigqueueinfo`, `schedprio`, `seccompenforce`, `siglongjmpaltstack`, `sigprofvdso`, `sigsuspendxthread`, `sigwaitmatrix`, `sotimeo`, `syncfilerange`, `sysinfo`, `sysvsemstat`, `termiosbits`, `tgsigqueue`, `timeschildren`, `tmpfilewrite`, `ttyencoding`, `unlinkatbindmount`, `vdsosymbols`, `vforkpid`, `waitidcputime`, `waitidspec`.
- **These don't build on x86-64,** so they were never traced. Their slices rest on notes alone: `ctrel0`, `forkfpregs`, `inzonetcp`, `mmapv8align`, `ptracepoketext`, `tlsswitch`, `windowcoherence`.

## How they were measured

| | |
|---|---|
| Machine | `x86_64`, Linux `6.12.115+deb13.1-cloud-amd64`, paging 4-level (2^47); cpu la57=false; address sizes: 48 bits physical, 48 bits virtual |
| Built as | `x86_64-unknown-linux-musl`, static. Those that look for a vDSO were also built as `x86_64-unknown-linux-gnu` |
| Runs | 20: 10 one after the other, then 10 at once. An answer counts as the same only if all of them agree |
| In each run | The program is process 1 of a container of its own (Docker), and is root there with Docker's usual capabilities. No seccomp or AppArmor filter. Records are asked for in another way since 2026-12-28: only a program whose answer depends on the container has one (`crates/carrick-ladder/src/directly.rs`) |
| Input | `/dev/null` |
| Limits | `core=0:-1`, `cpu=-1`, `data=-1`, `fsize=-1`, `locks=-1`, `memlock=8388608`, `msgqueue=819200`, `nice=0`, `nofile=1024:524288`, `nproc=-1`, `rss=-1`, `rtprio=0`, `rttime=-1`, `sigpending=65536`, `stack=8388608:-1` |
| Files | A read-only root folder that root owns, with the programs, `/bin/sh`, `/bin/true`, `/bin/sleep` and a few files in `/etc`. `/tmp`, `/work` and `/dev/shm` are empty and writable, and `/work` is the working folder |
| Network | Only loopback. The host is called `carrick` |
| The trace | One more run in a user namespace, with a copy of the program that can't find the vDSO. So reading a clock is a call that `strace` sees |

The numbers and answers are in `crates/carrick-ladder/native/linux-tests.json`, one line for each program. The tool writes that file and this page.

## All programs

Every program also makes the calls with which a static program in Rust begins, and they aren't in the table: `arch_prctl`, `brk`, `execve`, `exit`, `exit_group`, `mmap`, `mprotect`, `munmap`, `poll`, `rt_sigaction`, `rt_sigprocmask`, `set_tid_address`, `sigaltstack`, `write`.

| Program | Slice | Its calls | Its files | Same every time? | With glibc and a vDSO | Needs | Do | Why |
|---|---|---|---|---|---|---|---|---|
| `abortdeath` | 5 | `fork`, `getpid`, `kill`, `rt_sigreturn`, `tkill`, `wait4` | — | yes, exit [0] | — | — | keep | Covered on main by `abort`, `abort-threads` (`abort.rs`), `kills` (`kills.rs`), and `kill-default` (`kill.rs`). |
| `acceptsock` | 7 | `accept`, `close`, `mkdir`, `open`, `unlink` | — | yes, exit [0] | — | — | keep | Calls accept(2) on an O_PATH fd with no socket call; accept enters in slice 7. |
| `accessx` | 3 | `access`, `faccessat`, `faccessat2` | — | yes, exit [0] | — | — | keep | — |
| `accounting` | later | `close`, `fcntl`, `fstat`, `getrusage`, `open`, `read`, `times` | `/proc/<pid>/statm`, `/proc/<pid>/status` | yes, exit [0] | — | — | keep | — |
| `adjtimexmodel` | later | `adjtimex`, `clock_adjtime` | — | yes, exit [0] | — | — | keep | — |
| `adjtimexstate` | later | `adjtimex`, `clock_adjtime` | — | yes, exit [0] | — | — | keep | — |
| `alarmretval` | 5 | `setitimer` | — | yes, exit [0] | — | — | keep | Brought in by #5738 (`alarmretval`, `std-slice5-timers`, `Due::AlreadyIn(Slice(5))`). |
| `aliassize` | 6 | `close`, `ftruncate`, `msync`, `open`, `pread64` | — | yes, exit [0] | — | — | keep | Brought in by #5843 (`aliassize`, `std-slice6-files`, `Due::With(Slice(6))`). |
| `altstacktid` | 4 | `clone`, `futex` | — | yes, exit [0] | — | multi-thread | keep | — |
| `archiveflagmatrix` | 6 | `close`, `fchmodat2`, `fcntl`, `fgetxattr`, `flistxattr`, `fremovexattr`, `fsetxattr`, `fstat`, `fstatfs`, `getdents64`, `getpid`, `linkat`, `lseek`, `lsetxattr`, `lstat`, `mkdir`, `mknod`, `mknodat`, `open`, `openat`, `statfs`, `symlink`, `unlinkat`, `utimensat` | — | yes, exit [0] | — | — | keep | — |
| `bigallocfree` | 2 | — | — | yes, exit [0] | — | — | keep | — |
| `bigread` | 2 | `close`, `fork`, `pipe`, `read`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `bindunixnode` | 7 | `access`, `bind`, `chmod`, `close`, `socket`, `stat`, `unlink` | — | yes, exit [0] | — | — | keep | — |
| `blockingpipewrite` | 5 | `clock_gettime`, `close`, `pipe`, `rt_sigreturn`, `setitimer` | — | yes, exit [0] | — | — | keep | — |
| `bridge_compose_client` | later | `bind`, `clock_gettime`, `close`, `fcntl`, `gettid`, `open`, `read`, `sendto`, `socket`, `tkill` | — | yes, exit [-11] | — | network, peer container (bridge_compose_server), compose DNS | change | Aborts (-11 as PID 1) standalone because it needs bridge eth0, compose DNS, and a peer bridge_compose_server container. |
| `bridge_compose_server` | later | `close`, `gettid`, `recvfrom`, `sendto`, `socket`, `tkill` | — | yes, exit [-11] | — | bridge eth0 IPv4, peer container (bridge_compose_client) | change | Aborts (-11 as PID 1) standalone because it needs a non-loopback bridge eth0 IPv4 address and a bridge_compose_client peer. |
| `bridge_dns_epoll_wake` | later | `clock_nanosleep`, `clone`, `close`, `epoll_create1`, `epoll_ctl`, `epoll_pwait`, `fcntl`, `fstat`, `futex`, `gettid`, `open`, `read`, `sendto`, `socket` | — | yes, exit [0] | — | network, multi-thread, embedded bridge DNS (172.31.0.1:53) | change | Exits 0 standalone but reports false on four readiness/reply checks because it needs the embedded DNS gateway at 172.31.0.1:53. |
| `bridge_loopback_isolation` | later | `accept4`, `bind`, `clone`, `close`, `connect`, `fcntl`, `futex`, `gettid`, `listen`, `recvfrom`, `sendto`, `setsockopt`, `socket`, `tkill` | — | yes, exit [-11] | — | network, multi-thread, bridge eth0 IPv4 | change | Aborts (-11 as PID 1) standalone because it needs a non-loopback bridge eth0 IPv4 address to test loopback isolation. |
| `bridge_net_identity` | later | `close`, `gettid`, `recvfrom`, `sendto`, `socket`, `tkill` | — | yes, exit [-11] | — | bridge eth0 IPv4, rtnetlink | change | Aborts (-11 as PID 1) standalone because it needs a bridge eth0 IPv4 address, rtnetlink state, and runtime-managed /etc/hosts and resolv.conf. |
| `bridge_publish_tcp` | later | `accept4`, `bind`, `listen`, `setsockopt`, `socket` | — | yes, exit [-999] | — | network, host harness, published TCP port (8080) | change | Times out waiting on 0.0.0.0:8080 for the host-side harness to connect through a published TCP port. |
| `bridge_reuse_sockopts` | later | `close`, `gettid`, `recvfrom`, `sendto`, `socket`, `tkill` | — | yes, exit [-11] | — | bridge eth0 IPv4 | change | Aborts (-11 as PID 1) standalone because it needs a non-loopback bridge eth0 IPv4 address. |
| `bridge_tcp_nonblocking_refused` | later | `close`, `gettid`, `recvfrom`, `sendto`, `socket`, `tkill` | — | yes, exit [-11] | — | bridge eth0 IPv4 | change | Aborts (-11 as PID 1) standalone because it needs a non-loopback bridge eth0 IPv4 address. |
| `bridge_tcp_peer` | later | `accept4`, `bind`, `clone`, `close`, `gettid`, `listen`, `recvfrom`, `sendto`, `setsockopt`, `socket`, `tkill` | — | yes, exit [-11] | — | network, multi-thread, bridge eth0 IPv4 | change | Aborts (-11 as PID 1) standalone because it needs a non-loopback bridge eth0 IPv4 address to connect back to itself. |
| `bridge_udp_connected_unreachable` | later | `close`, `gettid`, `recvfrom`, `sendto`, `socket`, `tkill` | — | yes, exit [-11] | — | bridge eth0 IPv4 | change | Aborts (-11 as PID 1) standalone because it needs a non-loopback bridge eth0 IPv4 address. |
| `bridge_udp_peer` | later | `close`, `gettid`, `recvfrom`, `sendto`, `socket`, `tkill` | — | yes, exit [-11] | — | bridge eth0 IPv4 | change | Aborts (-11 as PID 1) standalone because it needs a non-loopback bridge eth0 IPv4 address to send a datagram back to itself. |
| `bridge_udp_sendto_unreachable` | later | `close`, `gettid`, `recvfrom`, `sendto`, `socket`, `tkill` | — | yes, exit [-11] | — | bridge eth0 IPv4 | change | Aborts (-11 as PID 1) standalone because it needs a non-loopback bridge eth0 IPv4 address. |
| `brkbeyondbreak` | 5 | — | — | yes, exit [0] | — | aarch64 | keep | Arm64 code read: on x86-64 prints requires aarch64; on arm64 catches SIGSEGV/SIGBUS/SIGILL in a handler and returns, sleeps, and execves itself (slice 5). |
| `brkheapgrow` | 2 | — | — | yes, exit [0] | — | — | keep | — |
| `bsd_signal_xlate` | 5 | `close`, `fork`, `kill`, `pipe`, `read`, `rt_sigreturn`, `rt_sigsuspend`, `setitimer`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `budget_two_proc` | 2 | `fork`, `getpid`, `getppid`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `cachestatpages` | later | `cachestat`, `close`, `mkdir`, `open`, `unlink` | — | yes, exit [0] | — | — | keep | — |
| `capbsetisolation` | later | `close`, `fcntl`, `fork`, `fstat`, `open`, `pipe`, `prctl`, `read`, `wait4` | `/proc/<pid>/status` | yes, exit [0] | — | — | keep | — |
| `carrierwindowaccess` | 2 | — | — | yes, exit [0] | — | aarch64 | leave | old carrick internal (carrier window) |
| `childrusage` | 5 | `clock_gettime`, `fork`, `getrusage`, `setitimer`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `childsubreaper` | 5 | `clock_gettime`, `close`, `fork`, `getpid`, `getppid`, `pipe`, `prctl`, `read`, `rt_sigreturn`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `chmodfollowsymlink` | 6 | `chmod`, `mkdir`, `rmdir`, `stat`, `symlink`, `unlink` | — | yes, exit [0] | — | — | keep | — |
| `chmodsetgid` | 7 | `chmod`, `chown`, `fchmodat2`, `mkdir`, `setresgid`, `setresuid`, `stat` | — | yes, exit [0] | — | — | keep | — |
| `clockcoarsevdso` | later | — | — | yes, exit [1] | yes, exit [1] | dynamic libc (vDSO) | change | Deferred to later because no slice in DESIGN.md 7 builds a vDSO; exits 1 on x86-64 under musl and glibc because it looks up arm64 vDSO names (__kernel_clock_gettime and __kernel_clock_getres). |
| `clockcoherence` | later | — | — | yes, exit [1] | yes, exit [1] | dynamic libc (vDSO) | change | Deferred to later because no slice in DESIGN.md 7 builds a vDSO; exits 1 on x86-64 under musl and glibc because it looks up the arm64 vDSO name __kernel_clock_gettime. |
| `clockgetres` | 4 | `clock_getres` | — | yes, exit [0] | yes, exit [0] | dynamic libc (vDSO) | keep | — |
| `clocknanosleepcpu` | 4 | `clock_nanosleep` | — | yes, exit [0] | — | — | leave | Written anew from the manual pages: `clock_nanosleep` in `crates/carrick-ladder/programs`. |
| `clocksettimevdso` | later | `clock_gettime`, `clock_settime`, `fork`, `wait4` | — | yes, exit [0] | yes, exit [0] | dynamic libc (vDSO) | keep | — |
| `clone3args` | 4 | `clone3`, `wait4` | — | yes, exit [0] | — | multi-thread | leave | Written anew from the manual pages: `clone3` in `crates/carrick-ladder/programs`. |
| `clone3exithandled` | 5 | `clone3`, `nanosleep`, `rt_sigreturn`, `wait4` | — | yes, exit [0] | — | — | keep | Brought in by #5716 (`clone3exithandled`, `std-slice5-rest`, `Due::AlreadyIn(Slice(5))`). |
| `clone3pidfdsig` | 5 | `clone3`, `close`, `pidfd_send_signal`, `pipe`, `read`, `rt_sigreturn`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `clone3signalflight` | 5 | `clone3`, `close`, `nanosleep`, `pidfd_send_signal`, `pipe`, `read`, `rt_sigreturn`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `clonebasic` | 4 | `clone`, `wait4` | — | yes, exit [0] | — | multi-thread | leave | Written anew from the manual pages: `clone` in `crates/carrick-ladder/programs`. |
| `cloneexithandled` | 5 | `clone`, `nanosleep`, `rt_sigreturn`, `wait4` | — | yes, exit [0] | — | — | keep | Brought in by #5716 (`cloneexithandled`, `std-slice5-rest`, `Due::AlreadyIn(Slice(5))`). |
| `cloneexitsig` | 5 | `clone`, `rt_sigtimedwait`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `clonefilesexec` | 6 | `clock_gettime`, `clone`, `close`, `fcntl`, `mkdir`, `open`, `pipe`, `read`, `unlink`, `wait4` | — | yes, exit [0] | — | — | keep | Brought in by #5856 (`clonefilesexec`, `std-slice6-files-4`, `Due::With(Slice(6))`). |
| `clonefileshare` | 6 | `clock_gettime`, `clone`, `close`, `fcntl`, `mkdir`, `open`, `pipe`, `read`, `unlink`, `wait4` | — | yes, exit [0] | — | — | keep | Brought in by #5856 (`clonefileshare`, `std-slice6-files-3`, `Due::With(Slice(6))`). |
| `clonefsumask` | 4 | `clone`, `fork`, `futex`, `gettid`, `umask`, `wait4` | — | yes, exit [0] | — | multi-thread | keep | — |
| `clonestack` | 2 | `clone`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `closedstdio` | 3 | `close`, `dup`, `fcntl`, `fstat`, `ioctl`, `lseek`, `open`, `read` | `/dev/null` | yes, exit [0] | — | — | keep | — |
| `cluster10errno` | 6 | `close`, `fadvise64`, `fcntl`, `fdatasync`, `ftruncate`, `getpid`, `open`, `pidfd_open`, `pipe` | `/dev/null` | yes, exit [0] | — | — | keep | Brought in by #5843 (`cluster10errno`, `std-slice6-files`, `Due::With(Slice(6))`). |
| `connrefused` | 8 | `bind`, `close`, `connect`, `fcntl`, `getsockname`, `getsockopt`, `select`, `socket` | — | yes, exit [0] | — | network | keep | — |
| `container_gate` | later | `close`, `fcntl`, `fork`, `fstat`, `getdents64`, `getpid`, `kill`, `open`, `pause`, `pipe`, `prctl`, `read`, `stat`, `uname`, `wait4` | `/proc`, `/proc/<pid>/comm`, `/proc/<pid>/status` | yes, exit [7] | — | PID 1, /gate bind mount, CLI args (<role> <mode>), peer container | change | Exits 7 (alpha) repeatably as PID 1 standalone (getpid=1, hostname=carrick), but fails checks because it expects a shared /gate bind mount, distinct hostname, role/mode arguments, and a peer container. |
| `copyrangeflags` | 6 | `close`, `copy_file_range`, `getpid`, `lseek`, `mkdir`, `open`, `pread64`, `setitimer`, `unlink` | — | yes, exit [0] | — | — | keep | — |
| `coredumpbit` | 6 | `chdir`, `clock_gettime`, `clock_nanosleep`, `close`, `fcntl`, `fork`, `fstat`, `getdents64`, `getpid`, `lstat`, `mkdir`, `open`, `openat`, `pipe2`, `prctl`, `prlimit64`, `read`, `restart_syscall`, `tkill`, `unlinkat`, `wait4` | — | yes, exit [0] | — | — | keep | Highest calls are mkdir and unlinkat (slice 6); prctl(PR_SET_DUMPABLE) enters with prctl in slice 3. |
| `coredumpfile` | later | `chdir`, `close`, `fcntl`, `fork`, `fstat`, `getdents64`, `getpid`, `lstat`, `mkdir`, `open`, `prlimit64`, `read`, `stat`, `wait4` | `/proc/sys/kernel/core_pattern` | yes, exit [0] | — | — | keep | — |
| `cpucount` | later | `close`, `fcntl`, `fstat`, `getcpu`, `open`, `read`, `sched_getaffinity`, `sched_setaffinity` | `/proc/cpuinfo`, `/proc/stat`, `/sys/devices/system/cpu/online` | yes, exit [0] | — | — | keep | Asks getcpu, sched_getaffinity and sched_setaffinity (slice 4), and compares them with /proc/cpuinfo and /proc/stat, which no slice brings. |
| `credtransition` | 7 | `getresuid`, `setresuid`, `setreuid`, `setuid` | — | yes, exit [0] | — | — | keep | — |
| `ctrel0` | 2 | — | — | doesn't build | — | aarch64 | change | Arm64 code read: reads CTR_EL0/DCZID_EL0 via mrs, runs DC ZVA/CVAU/IC IVAU, no extra syscalls beyond startup (slice 2); build fails on x86-64. |
| `dentrycache` | 6 | `chmod`, `close`, `fallocate`, `fchmod`, `fchown`, `fcntl`, `ftruncate`, `getdents64`, `gettid`, `link`, `lseek`, `lstat`, `mkdir`, `open`, `pwrite64`, `readlink`, `rename`, `rmdir`, `stat`, `symlink`, `tkill`, `truncate`, `unlink`, `utimensat`, `writev` | — | yes, exit [-11] | — | — | change | Panics on File::create("/usr/lib/carrick_probe_file") with ReadOnlyFilesystem (errno 30) on the read-only rootfs; as PID 1, panic=abort suppresses SIGABRT, falls through to SIGSEGV (-11), and loops under strace until the 20 s limit. |
| `devnullseek` | 3 | `close`, `lseek`, `open` | `/dev/null` | yes, exit [0] | — | — | keep | — |
| `dirdac` | 7 | `chmod`, `mkdir`, `rmdir`, `setuid`, `symlink` | — | yes, exit [0] | — | — | keep | — |
| `dirfdnotdir` | 3 | `newfstatat` | — | yes, exit [0] | — | — | leave | Written anew from the manual pages: `newfstatat` in `crates/carrick-ladder/programs`. |
| `dirops` | 6 | `chdir`, `close`, `fcntl`, `fstat`, `getdents64`, `linkat`, `lstat`, `mkdir`, `open`, `read`, `readlink`, `rename`, `rmdir`, `stat`, `symlink`, `unlink` | — | yes, exit [0] | — | — | keep | — |
| `dirrenamecache` | 6 | `close`, `mkdir`, `newfstatat`, `open`, `read`, `rename`, `rmdir`, `unlink` | — | yes, exit [0] | — | — | keep | — |
| `dnotify` | later | `chdir`, `chmod`, `clock_gettime`, `close`, `fcntl`, `fork`, `getpid`, `mkdir`, `open`, `rename`, `rt_sigpending`, `rt_sigreturn`, `rt_sigtimedwait`, `wait4` | — | yes, exit [0] | — | — | keep | Requires fcntl(F_NOTIFY/F_SETSIG) directory notification, which is outside slices 2-7 (alongside inotify in later). |
| `dsrconstantpool` | 2 | `getpid` | — | yes, exit [0] | — | — | keep | Arm64 code read: places an svc #0 word as literal data behind a branch in .text on both arm64 and x86-64; calls only getpid beyond startup (slice 2). |
| `dupclosestdin` | 2 | `close`, `dup`, `pipe` | — | yes, exit [0] | — | — | keep | — |
| `epollclosenodel` | 5 | `close`, `epoll_create1`, `epoll_ctl`, `eventfd2` | — | yes, exit [0] | — | — | keep | — |
| `epollcluster` | later | `bind`, `clock_gettime`, `clock_nanosleep`, `clone`, `close`, `dup`, `epoll_create1`, `epoll_ctl`, `epoll_pwait`, `epoll_pwait2`, `eventfd2`, `fcntl`, `futex`, `gettid`, `pipe`, `ppoll`, `read`, `recvfrom`, `sendto`, `socket`, `socketpair` | — | yes, exit [0] | — | multi-thread | keep | — |
| `epolletblockedhup` | 5 | `clock_nanosleep`, `clone`, `close`, `epoll_create1`, `epoll_ctl`, `epoll_pwait`, `fcntl`, `gettid`, `pipe`, `read` | — | yes, exit [0] | — | multi-thread | keep | — |
| `epolletchildhup` | 5 | `close`, `epoll_create1`, `epoll_ctl`, `epoll_pwait`, `fcntl`, `fork`, `nanosleep`, `pipe`, `read`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `epolletmanyhup` | 5 | `close`, `epoll_create1`, `epoll_ctl`, `epoll_pwait`, `fcntl`, `fork`, `nanosleep`, `pipe`, `read`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `epolletpipeeof` | 5 | `close`, `epoll_create1`, `epoll_ctl`, `epoll_pwait`, `fcntl`, `pipe`, `read` | — | yes, exit [0] | — | — | keep | — |
| `epollexclusive` | 5 | `close`, `epoll_create1`, `epoll_ctl`, `epoll_pwait`, `pipe`, `read`, `rt_sigreturn`, `setitimer` | — | yes, exit [0] | — | — | keep | Covered by `epoll` (`epoll.rs`, `EPOLL_CLOEXEC`, `EEXIST`, `EPOLLEXCLUSIVE`), `epoll_changes` (`epoll_changes.rs`, `events=0` + `MOD`, `EPOLLONESHOT`, `EPOLLET`), `epoll_line` (`epoll_line.rs`, `EPOLLET` and `EPOLLONESHOT`), `epoll-signals` (`epoll.rs`), and `cut_short` (`cut_short.rs`). |
| `epollforkeventfd` | 5 | `close`, `epoll_create1`, `epoll_ctl`, `epoll_pwait`, `eventfd2`, `fork`, `read`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `epollinmemwake` | 5 | `clock_gettime`, `clock_nanosleep`, `clone`, `close`, `epoll_create1`, `epoll_ctl`, `epoll_pwait`, `eventfd2`, `futex`, `getpid`, `gettid`, `read`, `rt_sigreturn`, `tgkill` | — | yes, exit [0] | — | multi-thread | keep | — |
| `epolloutrearm` | 8 | `accept4`, `bind`, `clock_nanosleep`, `clone`, `close`, `connect`, `epoll_create1`, `epoll_ctl`, `epoll_pwait`, `fcntl`, `futex`, `getsockname`, `gettid`, `listen`, `read`, `setitimer`, `setsockopt`, `socket` | — | yes, exit [0] | — | network, multi-thread | keep | — |
| `epolloutxthread` | 8 | `accept4`, `bind`, `clock_gettime`, `clock_nanosleep`, `clone`, `close`, `connect`, `epoll_create1`, `epoll_ctl`, `epoll_pwait`, `fcntl`, `futex`, `getpid`, `getsockname`, `gettid`, `listen`, `read`, `rt_sigreturn`, `setsockopt`, `socket`, `tgkill` | — | yes, exit [0] | — | network, multi-thread | keep | — |
| `epollpri` | 8 | `accept`, `bind`, `close`, `connect`, `epoll_create1`, `epoll_ctl`, `epoll_pwait`, `getsockname`, `listen`, `recvfrom`, `sendto`, `socket` | — | yes, exit [0] | — | network | keep | — |
| `epollpwait` | 7 | `close`, `epoll_create1`, `epoll_ctl`, `epoll_pwait`, `fork`, `getpid`, `kill`, `nanosleep`, `rt_sigreturn`, `socketpair`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `epollstaledel` | 5 | `close`, `epoll_create1`, `epoll_ctl`, `epoll_pwait`, `pipe` | — | yes, exit [0] | — | — | keep | — |
| `epollstopcont` | 5 | `clock_gettime`, `clone`, `close`, `epoll_create1`, `epoll_ctl`, `epoll_pwait`, `fork`, `futex`, `getpid`, `gettid`, `kill`, `nanosleep`, `pipe`, `read`, `restart_syscall`, `wait4` | — | yes, exit [0] | — | multi-thread | keep | — |
| `epollzoneclose` | 5 | `close`, `dup`, `epoll_create1`, `epoll_ctl`, `epoll_pwait`, `eventfd2`, `pipe` | — | yes, exit [0] | — | — | keep | — |
| `epollzoneeintr` | 5 | `clock_nanosleep`, `clone`, `close`, `epoll_create1`, `epoll_ctl`, `epoll_pwait`, `eventfd2`, `fork`, `futex`, `getpid`, `gettid`, `kill`, `nanosleep`, `rt_sigreturn`, `tgkill`, `wait4` | — | yes, exit [0] | — | multi-thread | keep | — |
| `epollzonemixed` | 7 | `clock_nanosleep`, `clone`, `close`, `epoll_create1`, `epoll_ctl`, `epoll_pwait`, `eventfd2`, `futex`, `gettid`, `pipe`, `read`, `socketpair` | — | yes, exit [0] | — | multi-thread | keep | — |
| `epollzonepingpong` | 5 | `clone`, `close`, `epoll_create1`, `epoll_ctl`, `epoll_pwait`, `eventfd2`, `fork`, `futex`, `gettid`, `pipe`, `read`, `wait4` | — | yes, exit [0] | — | multi-thread | keep | — |
| `epollzonesigmask` | 5 | `close`, `epoll_create1`, `epoll_ctl`, `epoll_pwait`, `eventfd2`, `fork`, `getpid`, `kill`, `nanosleep`, `rt_sigreturn`, `tkill`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `epollzonetimeout` | 5 | `clock_gettime`, `clock_nanosleep`, `clone`, `close`, `epoll_create1`, `epoll_ctl`, `epoll_pwait`, `eventfd2`, `futex`, `gettid`, `read`, `setitimer` | — | yes, exit [0] | — | multi-thread | keep | — |
| `epollzonetrigger` | 5 | `close`, `epoll_create1`, `epoll_ctl`, `epoll_pwait`, `eventfd2`, `pipe2`, `read` | — | yes, exit [0] | — | — | keep | — |
| `etchostnamefile` | 3 | `close`, `fcntl`, `fstat`, `open`, `read`, `uname` | — | yes, exit [0] | — | — | keep | — |
| `eventfdsignalmatrix` | 5 | `close`, `eventfd2`, `fcntl`, `read`, `rt_sigpending`, `rt_sigtimedwait`, `setitimer`, `signalfd4`, `tkill` | — | yes, exit [0] | — | — | keep | — |
| `eventwaitmatrix` | later | `clock_adjtime`, `clock_settime`, `close`, `epoll_create1`, `epoll_ctl`, `epoll_pwait`, `fcntl`, `futex`, `getpid`, `mq_open`, `mq_timedreceive`, `mq_timedsend`, `mq_unlink`, `pipe2`, `ppoll`, `pselect6`, `read`, `select`, `timer_delete`, `timer_getoverrun`, `timer_gettime`, `timer_settime`, `timerfd_create`, `timerfd_gettime`, `timerfd_settime` | — | yes, exit [0] | — | — | keep | — |
| `execfailsurvive` | 7 | `chmod`, `clock_gettime`, `close`, `fcntl`, `fork`, `fstat`, `mremap`, `nanosleep`, `open`, `pipe2`, `pread64`, `read`, `readlink`, `restart_syscall`, `symlink`, `unlink`, `wait4` | `/proc/<pid>/cmdline`, `/proc/<pid>/exe` | yes, exit [0] | — | — | keep | — |
| `execfatalstatus` | 3 | `access`, `close`, `fork`, `fstat`, `newfstatat`, `openat`, `pread64`, `prlimit64`, `read`, `rseq`, `set_robust_list`, `wait4` | — | yes, exit [0] | — | — | keep | It starts a program with glibc, which asks for rseq once and goes on without it. |
| `execfromthread` | 7 | `clock_gettime`, `clock_nanosleep`, `clone`, `close`, `fcntl`, `fstat`, `futex`, `getpid`, `gettid`, `open`, `read`, `sched_yield` | `/proc/<pid>/status` | yes, exit [0] | — | multi-thread | keep | — |
| `execpermitchurn` | 2 | `fork`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `execpipe` | 4 | `clock_gettime`, `close`, `dup2`, `fcntl`, `fork`, `nanosleep`, `pipe2`, `read`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `execsig` | 5 | — | — | yes, exit [0] | — | — | keep | — |
| `execsocket` | 7 | `clock_gettime`, `close`, `dup2`, `fcntl`, `fork`, `nanosleep`, `read`, `restart_syscall`, `socketpair`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `execthreads` | 7 | `clock_gettime`, `clone`, `close`, `fcntl`, `fstat`, `open`, `read`, `sched_yield` | `/proc/<pid>/status` | yes, exit [0] | — | multi-thread | keep | — |
| `execvenonutf8` | 3 | `fork`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `execvereset` | 5 | `rt_sigpending`, `tkill` | — | yes, exit [0] | — | — | keep | — |
| `exitgroupmainthreads` | 4 | `clock_nanosleep`, `clone`, `gettid` | — | yes, exit [0] | — | multi-thread | keep | — |
| `exitgroupthreads` | 4 | `clock_nanosleep`, `clone`, `fork`, `gettid`, `wait4` | — | yes, exit [0] | — | multi-thread | keep | — |
| `exitstatus127` | 2 | `fork`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `expectcontinue` | 8 | `accept4`, `bind`, `clock_gettime`, `clock_nanosleep`, `clone`, `close`, `connect`, `epoll_create1`, `epoll_ctl`, `epoll_pwait`, `fcntl`, `futex`, `getsockname`, `gettid`, `listen`, `read`, `setsockopt`, `socket` | — | yes, exit [0] | — | network, multi-thread | keep | — |
| `fallocatebig` | 6 | `close`, `fallocate`, `mkdir`, `open` | — | yes, exit [0] | — | — | keep | Brought in by #5843 (`fallocatebig`, `std-slice6-files`, `Due::With(Slice(6))`). |
| `fanotifyondir` | later | `chdir`, `close`, `fanotify_init`, `gettid`, `mkdir`, `open`, `rmdir`, `symlink`, `tkill`, `unlink` | — | yes, exit [-11] | — | — | change | Calls fanotify_init(2), which needs CAP_SYS_ADMIN, which root in a container doesn't have, and fails with EPERM (errno 1); as PID 1, panic=abort suppresses SIGABRT, falls through to SIGSEGV (-11), and loops under strace until the 20 s limit. |
| `faultaddr` | 5 | — | — | yes, exit [0] | — | — | keep | — |
| `fchmoddir` | 6 | `close`, `fchmod`, `fstat`, `mkdir`, `open` | — | yes, exit [0] | — | — | keep | Brought in by #5843 (`fchmoddir`, `std-slice6-files`, `Due::With(Slice(6))`). |
| `fcntlgetlk` | 7 | `close`, `fcntl`, `mkdir`, `open`, `unlink` | — | yes, exit [0] | — | — | keep | — |
| `fcntllease` | later | `close`, `fcntl`, `open` | — | yes, exit [0] | — | — | keep | Requires fcntl(F_SETLEASE/F_GETLEASE) file leases, which are outside slices 2-7's fd/pipe and record-lock scope. |
| `fcntllock` | 7 | `clock_gettime`, `close`, `dup`, `fcntl`, `fork`, `ftruncate`, `mkdir`, `open`, `pipe`, `read`, `unlink`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `fcntlofdlock` | 7 | `close`, `fcntl`, `ftruncate`, `mkdir`, `open` | — | yes, exit [0] | — | — | keep | — |
| `fcntlowner` | later | `fcntl`, `getpid`, `pipe` | — | yes, exit [0] | — | — | keep | Requires fcntl(F_SETOWN/F_GETOWN/F_SETOWN_EX/F_GETOWN_EX/F_SETSIG/F_GETSIG) async signal ownership, outside slices 2-7. |
| `fcntlpipesz` | later | `close`, `fcntl`, `open`, `pipe`, `setuid` | — | yes, exit [0] | — | — | keep | Tests pipe sizes (slice 2) and setuid (slice 7), but also requires fcntl(F_NOTIFY) directory notification, which is later. |
| `fcntlstdio` | 2 | `fcntl` | — | yes, exit [0] | — | — | keep | — |
| `fdceiling` | later | `clock_gettime`, `clone`, `close`, `close_range`, `fcntl`, `fork`, `fstat`, `kill`, `nanosleep`, `open`, `pipe`, `pipe2`, `prctl`, `prlimit64`, `read`, `rt_sigreturn`, `setitimer`, `wait4` | `/dev/null` | yes, exit [0] | — | — | keep | — |
| `fdio` | 6 | `close`, `dup`, `fcntl`, `fstat`, `ftruncate`, `lseek`, `open`, `pipe`, `pread64`, `pwrite64`, `read`, `readv`, `writev` | — | yes, exit [0] | — | — | keep | Brought in by #5843 (`fdio`, `std-slice6-files`, `Due::With(Slice(6))`). |
| `fdsemantics` | 7 | `clock_nanosleep`, `close`, `fcntl`, `fork`, `fstat`, `ftruncate`, `getpid`, `memfd_create`, `open`, `pidfd_open`, `pipe`, `read`, `restart_syscall`, `setitimer`, `wait4`, `waitid` | `/proc/<pid>/fd/<n>` | yes, exit [0] | — | — | keep | Uses fcntl(F_ADD_SEALS/F_GET_SEALS) for memfd sealing, which pairs with memfd_create in slice 6, and opens /proc/self/fd/<n> (slice 7). |
| `fdstat` | 6 | `close`, `fstat`, `fsync`, `open`, `stat`, `statx`, `unlink`, `utimensat` | — | yes, exit [0] | — | — | keep | Brought in by #5843 (`fdstat`, `std-slice6-files`, `Due::With(Slice(6))`). |
| `fdstatus` | 7 | `close`, `fcntl`, `pipe2`, `socketpair` | — | yes, exit [0] | — | — | keep | — |
| `fexecveprobe` | 7 | `access`, `chdir`, `close`, `execveat`, `fork`, `fstat`, `getcwd`, `getegid`, `geteuid`, `getgid`, `getpid`, `getppid`, `getrandom`, `getuid`, `newfstatat`, `open`, `openat`, `pread64`, `prlimit64`, `read`, `rseq`, `set_robust_list`, `wait4` | `/proc/<pid>/exe` | yes, exit [0] | — | — | keep | — |
| `fgetflcreate` | 6 | `close`, `fcntl`, `open`, `unlink` | — | yes, exit [0] | — | — | keep | Brought in by #5843 (`fgetflcreate`, `std-slice6-files`, `Due::With(Slice(6))`). |
| `fifoepolleof` | 6 | `close`, `epoll_create1`, `epoll_ctl`, `epoll_pwait`, `mknod`, `open`, `read`, `unlink` | — | yes, exit [0] | — | — | keep | — |
| `fifoforkeof` | 6 | `close`, `epoll_create1`, `epoll_ctl`, `epoll_pwait`, `fork`, `mknod`, `open`, `read`, `unlink`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `fifonode` | 6 | `close`, `mkdir`, `mknod`, `open`, `read`, `select`, `stat`, `umask`, `unlink` | — | yes, exit [0] | — | — | keep | — |
| `fifoopenmatrix` | 6 | `clock_gettime`, `clock_nanosleep`, `close`, `fcntl`, `fork`, `kill`, `mkdir`, `mknod`, `open`, `pipe`, `read`, `rt_sigreturn`, `setitimer`, `umask`, `unlink`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `fileaccessmode` | 6 | `close`, `fcntl`, `fork`, `open`, `pread64`, `pwrite64`, `read`, `unlink`, `wait4` | — | yes, exit [0] | — | — | keep | Brought in by #5843 (`fileaccessmode`, `std-slice6-files`, `Due::With(Slice(6))`). |
| `flocklock` | 6 | `clock_gettime`, `clock_nanosleep`, `clone`, `close`, `flock`, `futex`, `gettid`, `open`, `pipe`, `read`, `unlink` | — | yes, exit [0] | — | multi-thread | keep | — |
| `forkaltstack` | 2 | `close`, `fork`, `pipe`, `read`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `forkchildkernelcow` | 5 | `clock_gettime`, `fork`, `gettid`, `pipe`, `read`, `rt_sigreturn`, `tkill`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `forkcow` | 2 | `fork`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `forkcowwaitoutput` | 5 | `close`, `fork`, `nanosleep`, `pipe`, `read`, `wait4`, `waitid` | — | yes, exit [0] | — | — | keep | Asks `wait4` for the processor time of an ended child. The owner moved that to slice 5 on 2026-12-27. |
| `forkexecpthread` | 4 | `clone`, `fork`, `futex`, `wait4` | — | yes, exit [0] | — | multi-thread | keep | — |
| `forkexecstorm` | 5 | `access`, `clock_gettime`, `clone`, `close`, `fork`, `fstat`, `futex`, `getpgid`, `getpid`, `gettid`, `kill`, `nanosleep`, `newfstatat`, `openat`, `pipe`, `prctl`, `pread64`, `prlimit64`, `read`, `restart_syscall`, `rseq`, `set_robust_list`, `setpgid`, `wait4`, `waitid` | — | yes, exit [0] | — | multi-thread | keep | — |
| `forkfault` | 6 | `fork`, `ftruncate`, `open`, `rt_sigreturn`, `wait4` | — | yes, exit [0] | — | — | keep | Brought in by #5843 (`forkfault`, `std-slice6-files`, `Due::With(Slice(6))`). |
| `forkfiletable` | 6 | `clock_gettime`, `close`, `dup2`, `fcntl`, `fork`, `lseek`, `mkdir`, `open`, `pipe`, `read`, `unlink`, `wait4` | — | yes, exit [0] | — | — | keep | Brought in by #5843 (`forkfiletable`, `std-slice6-files`, `Due::With(Slice(6))`). |
| `forkfpreclaim` | 4 | `clock_gettime`, `clock_nanosleep`, `clone`, `fork`, `futex`, `gettid`, `sched_yield`, `wait4` | — | yes, exit [0] | — | multi-thread | keep | — |
| `forkfpregs` | 2 | — | — | doesn't build | — | aarch64 | change | Arm64 code read: raw clone (SIGCHLD, svc #0), pipe, write, read, wait4 checking V0/V20 across fork (slice 2); build fails on x86-64. |
| `forkheapalloc` | 2 | `fork`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `forkhighva` | 2 | `fork`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `forkprotectexec` | 5 | `fork`, `prlimit64`, `rt_sigreturn`, `setitimer`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `forkreadexitcow` | 6 | `close`, `fork`, `lseek`, `open`, `read`, `unlink`, `wait4` | — | yes, exit [0] | — | — | keep | Brought in by #5843 (`forkreadexitcow`, `std-slice6-files`, `Due::With(Slice(6))`). |
| `forkserial` | 3 | `clock_gettime`, `fork`, `sched_yield`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `forkshared` | 6 | `clock_gettime`, `fork`, `ftruncate`, `mkdir`, `open`, `wait4` | — | yes, exit [0] | — | — | keep | Brought in by #5843 (`forkshared`, `std-slice6-files`, `Due::With(Slice(6))`). |
| `forksigwalk` | 5 | `fork`, `getppid`, `kill`, `rt_sigreturn`, `wait4` | — | yes, exit [0] | — | — | keep | Brought in by #5767 (`forksigwalk`, `std-slice5-more`, `Due::AlreadyIn(Slice(5))`). |
| `forksleepfork` | 5 | `clone`, `fork`, `nanosleep`, `setitimer`, `wait4` | — | yes, exit [0] | — | multi-thread | keep | — |
| `forksnapshot` | 2 | `close`, `fork`, `pipe`, `read`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `forksplicestage` | 7 | `clock_gettime`, `close`, `fork`, `pipe`, `pipe2`, `read`, `socketpair`, `splice`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `forkstackstorm` | 4 | `clock_gettime`, `clone`, `fork`, `futex`, `gettid`, `sched_yield`, `wait4` | — | yes, exit [0] | — | multi-thread | keep | — |
| `fsescapeguard` | 6 | `open`, `symlink`, `unlink` | — | yes, exit [0] | — | — | keep | — |
| `fsetfl` | 6 | `close`, `fcntl`, `mkdir`, `open` | — | yes, exit [0] | — | — | keep | Brought in by #5843 (`fsetfl`, `std-slice6-files`, `Due::With(Slice(6))`). |
| `fsmeta` | 6 | `access`, `chdir`, `chmod`, `close`, `fcntl`, `getcwd`, `lstat`, `mkdir`, `open`, `readlink`, `rename`, `stat`, `symlink`, `unlink` | — | yes, exit [0] | — | — | keep | — |
| `fstatatflags` | 6 | `close`, `mkdir`, `newfstatat`, `open`, `stat` | — | yes, exit [0] | — | — | keep | Brought in by #5843 (`fstatatflags`, `std-slice6-files`, `Due::With(Slice(6))`). |
| `fsx` | 7 | `chdir`, `close`, `faccessat2`, `fadvise64`, `fallocate`, `fdatasync`, `fstat`, `fstatfs`, `fsync`, `getcwd`, `getxattr`, `listxattr`, `mknod`, `mknodat`, `open`, `readlinkat`, `removexattr`, `setxattr`, `stat`, `statfs`, `sync`, `syncfs`, `utimensat` | `/proc/<pid>/exe` | yes, exit [0] | — | — | keep | — |
| `futexcheckpointexit` | 5 | `close`, `fork`, `futex`, `kill`, `nanosleep`, `pipe`, `read`, `restart_syscall`, `rt_sigreturn`, `rt_sigsuspend`, `wait4` | — | yes, exit [0] | — | — | keep | Brought in by #5631 (`futexcheckpointexit`, `crates/carrick-ladder/programs/futexcheckpointexit.rs`, `Due::AlreadyIn(Slice(5))`). |
| `futexdeadline` | 4 | `clock_gettime`, `futex` | — | yes, exit [0] | — | — | keep | — |
| `futexextra` | 4 | `clock_gettime`, `clock_nanosleep`, `clone`, `futex`, `gettid` | — | yes, exit [0] | — | multi-thread | leave | Written anew from the manual pages: `futex` in `crates/carrick-ladder/programs`. |
| `futexforkrequeue` | 5 | `clock_gettime`, `clock_nanosleep`, `close`, `fork`, `futex`, `pipe`, `read`, `wait4` | — | yes, exit [0] | — | — | keep | Brought in by #5767 (`futexforkrequeue`, `std-slice5-more`, `Due::AlreadyIn(Slice(5))`). |
| `futexforkwakegroups` | 5 | `clock_gettime`, `clock_nanosleep`, `clone`, `close`, `fcntl`, `fork`, `fstat`, `futex`, `getdents64`, `getpid`, `open`, `read`, `wait4` | `/proc/<pid>/stat`, `/proc/<pid>/task`, `/proc/<pid>/task/<tid>/stat` | yes, exit [0] | — | multi-thread | keep | Brought in by #5716 (`futexforkwakegroups`, `std-slice5-rest`, `Due::AlreadyIn(Slice(5))`). |
| `futexghost` | 6 | `close`, `fork`, `ftruncate`, `futex`, `mkdir`, `open`, `unlink`, `wait4` | — | yes, exit [0] | — | — | keep | Brought in by #5855 (`futexghost`, `std-slice6-files-2`, `Due::With(Slice(6))`). |
| `futexpilock` | later | `futex`, `gettid` | — | yes, exit [0] | — | — | keep | Locks with FUTEX_LOCK_PI, FUTEX_TRYLOCK_PI and FUTEX_UNLOCK_PI. core.md refuses priority-inheritance futexes until after the first proof, so no slice brings them. The tool can't tell, because it doesn't look at which operation a futex call asks for. |
| `futexpingpong` | 6 | `fork`, `ftruncate`, `futex`, `mkdir`, `open`, `wait4` | — | yes, exit [0] | — | — | keep | Brought in by #5855 (`futexpingpong`, `std-slice6-files-2`, `Due::With(Slice(6))`). |
| `futexprivatewakeexact` | 4 | `clock_gettime`, `clock_nanosleep`, `clone`, `futex`, `gettid` | — | yes, exit [0] | — | multi-thread | leave | Written anew from the manual pages: `futex` in `crates/carrick-ladder/programs`. |
| `futexrealtime` | 4 | `clock_gettime`, `futex` | — | yes, exit [0] | yes, exit [0] | dynamic libc (vDSO) | keep | — |
| `futexrequeue` | 4 | `clock_gettime`, `clock_nanosleep`, `clone`, `futex`, `gettid` | — | yes, exit [0] | — | multi-thread | leave | Written anew from the manual pages: `futex` in `crates/carrick-ladder/programs`. |
| `futexshare` | 6 | `clock_gettime`, `clock_nanosleep`, `close`, `fork`, `ftruncate`, `futex`, `mkdir`, `open`, `pipe`, `read`, `unlink`, `wait4` | — | yes, exit [0] | — | — | keep | Brought in by #5856 (`futexshare`, `std-slice6-files-3`, `Due::With(Slice(6))`). |
| `futexsharedalias` | 6 | `clock_gettime`, `clock_nanosleep`, `close`, `fork`, `ftruncate`, `futex`, `getpid`, `mkdir`, `open`, `pipe`, `read`, `restart_syscall`, `unlink`, `wait4` | — | yes, exit [0] | — | — | keep | Brought in by #5856 (`futexsharedalias`, `std-slice6-files-3`, `Due::With(Slice(6))`). |
| `futexsharedto` | 6 | `clock_gettime`, `ftruncate`, `futex`, `mkdir`, `open` | — | yes, exit [0] | — | — | keep | Brought in by #5855 (`futexsharedto`, `std-slice6-files-2`, `Due::With(Slice(6))`). |
| `futexwaiterstates` | 5 | `clock_gettime`, `clock_nanosleep`, `clone`, `close`, `fcntl`, `fstat`, `futex`, `getpid`, `gettid`, `open`, `read` | `/proc/<pid>/task/<tid>/stat` | yes, exit [0] | — | multi-thread | keep | Brought in by #5716 (`futexwaiterstates`, `std-slice5-rest`, `Due::AlreadyIn(Slice(5))`). |
| `futexwakecount` | 6 | `clock_gettime`, `clock_nanosleep`, `close`, `fork`, `ftruncate`, `futex`, `getpid`, `mkdir`, `open`, `restart_syscall`, `unlink`, `wait4` | — | yes, exit [0] | — | — | keep | Brought in by #5856 (`futexwakecount`, `std-slice6-files-3`, `Due::With(Slice(6))`). |
| `futexwakeexact` | 4 | `fork`, `futex`, `nanosleep`, `wait4` | — | yes, exit [0] | — | — | leave | Written anew from the manual pages: `futex` in `crates/carrick-ladder/programs`. |
| `getrandomflags` | 2 | `getrandom` | — | yes, exit [0] | — | — | leave | Written anew from the manual pages: `getrandom` in `crates/carrick-ladder/programs`. |
| `getrandomvdso` | later | — | — | yes, exit [0] | yes, exit [0] | dynamic libc (vDSO) | keep | No slice in DESIGN.md 7 builds a vDSO; on x86-64 looks for an arm64 name and reports absent. |
| `getrandomvdsofork` | later | — | — | yes, exit [0] | yes, exit [0] | dynamic libc (vDSO) | keep | No slice in DESIGN.md 7 builds a vDSO; on x86-64 looks for an arm64 name and reports absent. |
| `getrandomvdsoloop` | later | — | — | yes, exit [0] | yes, exit [0] | dynamic libc (vDSO) | keep | No slice in DESIGN.md 7 builds a vDSO; on x86-64 looks for an arm64 name and reports absent. |
| `getsocknameval` | 8 | `close`, `getpeername`, `getsockname`, `socket`, `socketpair` | — | yes, exit [0] | — | network | keep | — |
| `host_gateway_client` | later | `gettid`, `tkill` | — | yes, exit [-11] | — | host gateway DNS/route, host harness | change | Aborts (-11 as PID 1) standalone because it needs the runtime's bridge host-gateway DNS/route and a host-side listener. |
| `hostreadunmap` | 6 | `clock_gettime`, `clock_nanosleep`, `clone`, `close`, `fork`, `futex`, `gettid`, `lseek`, `open`, `pread64`, `pwritev`, `restart_syscall`, `unlink`, `wait4` | — | yes, exit [0] | — | multi-thread | keep | Brought in by #5856 (`hostreadunmap`, `std-slice6-files-4`, `Due::With(Slice(6))`). |
| `hugepage` | 3 | `madvise` | — | yes, exit [0] | — | — | keep | — |
| `icmp` | 8 | `socket` | — | yes, exit [0] | — | network | keep | — |
| `inotifymatrix` | later | `close`, `fcntl`, `fstat`, `getdents64`, `getpid`, `inotify_add_watch`, `inotify_init1`, `inotify_rm_watch`, `ioctl`, `lstat`, `mkdir`, `open`, `openat`, `read`, `setitimer`, `unlink`, `unlinkat` | — | yes, exit [0] | — | — | keep | — |
| `inotifyqueue` | later | `close`, `getpid`, `inotify_add_watch`, `inotify_init1`, `inotify_rm_watch`, `ioctl`, `mkdir`, `open`, `read`, `setitimer` | — | yes, exit [0] | — | — | keep | — |
| `inotifywakethread` | later | `clock_nanosleep`, `clone`, `close`, `fcntl`, `futex`, `getpid`, `gettid`, `inotify_add_watch`, `inotify_init1`, `lseek`, `mkdir`, `open`, `read`, `rmdir`, `unlink` | — | yes, exit [0] | — | multi-thread | keep | — |
| `inotifywrite` | later | `close`, `getpid`, `inotify_add_watch`, `inotify_init1`, `open`, `read`, `unlink` | — | yes, exit [0] | — | — | keep | — |
| `inzonetcp` | 8 | — | — | doesn't build | — | — | change | AF_INET TCP and epoll probe (slice 8); fails to compile on x86-64 musl due to E0793 unaligned ref into packed epoll_event. |
| `inzonetcpclose` | 8 | `accept4`, `bind`, `close`, `connect`, `getsockname`, `getsockopt`, `listen`, `recvfrom`, `sendto`, `setsockopt`, `shutdown`, `socket` | — | yes, exit [0] | — | network | keep | — |
| `inzonetcpoob` | 8 | `accept4`, `bind`, `close`, `connect`, `fcntl`, `getsockname`, `getsockopt`, `ioctl`, `listen`, `recvfrom`, `sendto`, `setsockopt`, `socket` | — | yes, exit [0] | — | network | keep | Uses AF_INET TCP plus ioctl(SIOCATMARK) urgent-data mark, which belongs with AF_INET sockets in slice 8. |
| `ioctlcluster` | later | `close`, `ioctl`, `open`, `read` | `/dev/null`, `/dev/ptmx`, `/dev/pts/<n>`, `/dev/random`, `/proc/sys/kernel/random/entropy_avail` | yes, exit [0] | — | — | keep | Compares RNDGETENTCNT with /proc/sys/kernel/random/entropy_avail, which no slice brings. Without that its highest call is a terminal ioctl (slice 7). FICLONE only checks for EBADF and EXDEV. |
| `iopriovhangup` | later | `ioprio_get`, `ioprio_set` | — | yes, exit [0] | — | — | keep | Tests ioprio_set/ioprio_get (no I/O scheduler in slices 1-8), so deferred to later. |
| `iouring` | later | `bind`, `close`, `fork`, `io_uring_enter`, `io_uring_setup`, `listen`, `mkdir`, `nanosleep`, `open`, `socket`, `socketpair`, `unlink`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `iouringenterflag` | later | `close`, `io_uring_enter`, `io_uring_setup` | — | yes, exit [0] | — | — | keep | — |
| `iouringsqpoll` | later | `close`, `io_uring_setup` | — | yes, exit [0] | — | — | keep | — |
| `iovecedge` | 6 | `close`, `mkdir`, `open`, `unlink`, `writev` | — | yes, exit [0] | — | — | keep | Brought in by #5843 (`iovecedge`, `std-slice6-files`, `Due::With(Slice(6))`). |
| `ipv6recvhoplimit` | 8 | `bind`, `close`, `getsockname`, `recvmsg`, `sendto`, `setsockopt`, `socket` | — | yes, exit [0] | — | network | keep | — |
| `ipv6sendhoplimit` | 8 | `bind`, `close`, `getsockname`, `recvmsg`, `sendmsg`, `setsockopt`, `socket` | — | yes, exit [0] | — | network | keep | — |
| `itimer` | 5 | `clock_gettime`, `fork`, `getitimer`, `rt_sigreturn`, `setitimer`, `wait4` | — | yes, exit [0] | — | — | keep | Brought in by #5743 (`itimer`, `std-slice5-itimer`, `Due::AlreadyIn(Slice(5))`). |
| `itimerprofidle` | 5 | `nanosleep`, `setitimer` | — | yes, exit [0] | — | — | keep | — |
| `kernelidentity` | 7 | `clock_gettime`, `clone`, `close`, `fcntl`, `fork`, `fstat`, `getpgid`, `getpid`, `getppid`, `getsid`, `gettid`, `kill`, `open`, `pipe`, `prctl`, `read`, `rt_sigreturn`, `sched_yield`, `setpgid`, `setsid`, `setuid`, `tgkill`, `wait4` | `/proc/<pid>/stat` | yes, exit [0] | — | multi-thread | keep | Signals its own process group (child calls kill(0, SIGTERM) and kill(0, SIGTSTP)), so it must run with setsid; runs cleanly as PID 1, PGID 1, SID 1 (64 lines, rc=[0]); highest call is setuid (slice 7) alongside prctl(PR_SET_NAME) (slice 3). |
| `keydeny` | later | `add_key`, `keyctl`, `request_key` | — | no, exit [0]: add_key_ret, keyctl_get_keyring_id_errno, keyctl_join_ret | — | — | change | output varies across 20 isolated runs: ["add_key_ret", "keyctl_get_keyring_id_errno", "keyctl_join_ret"] |
| `killchld` | 5 | `fork`, `getppid`, `kill`, `nanosleep`, `pipe`, `read`, `rt_sigreturn`, `wait4` | — | yes, exit [0] | — | — | keep | Brought in by #5630 (`killchld`, `crates/carrick-ladder/programs/killchld.rs`, `Due::AlreadyIn(Slice(5))`). |
| `killfault` | 5 | `fork`, `kill`, `nanosleep`, `pipe`, `read`, `restart_syscall`, `wait4` | — | yes, exit [0] | — | — | keep | Brought in by #5631 (`killfault`, `crates/carrick-ladder/programs/killfault.rs`, `Due::AlreadyIn(Slice(5))`). |
| `killgroup` | 5 | `fork`, `kill`, `nanosleep`, `pause`, `pipe`, `read`, `rt_sigreturn`, `setitimer`, `setpgid`, `wait4` | — | yes, exit [0] | — | — | keep | Signals its own process group (kill(0, SIGUSR1) to reach a forked child in pause()), so it must run in its own session (setsid). Covered on main by `kill-groups` (`kill.rs`). |
| `killreap` | 5 | `fork`, `kill`, `nanosleep`, `pause`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `killrt` | 5 | `fork`, `getpid`, `getuid`, `nanosleep`, `pipe`, `read`, `rt_sigqueueinfo`, `rt_sigreturn`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `killtarget` | 5 | `getpgid`, `getpid`, `kill`, `rt_sigreturn`, `setpgid`, `tgkill`, `tkill` | — | yes, exit [0] | — | — | keep | Calls kill(-pgid, SIGUSR1) and kill(0, SIGUSR1) on its own process group, so it must run with setsid; as PID 1/SID 1, pgid is 1, so kill(-1, SIGUSR1) is broadcast (not -pgid) and returns ESRCH. Covered on main by `kill-groups` (`kill.rs`) and `tkill` (`tkill.rs`). |
| `killuidperm` | 7 | `clock_gettime`, `fork`, `kill`, `nanosleep`, `setreuid`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `lchownsymlink` | 6 | `close`, `lchown`, `lstat`, `open`, `stat`, `symlink`, `unlink` | — | yes, exit [0] | — | — | keep | — |
| `legacyaio` | later | `close`, `io_cancel`, `io_destroy`, `io_getevents`, `io_setup`, `io_submit`, `mkdir`, `open`, `read` | `/proc/sys/fs/aio-max-nr` | yes, exit [0] | — | — | keep | — |
| `legacyfs` | 6 | `access`, `chmod`, `chown`, `close`, `getgid`, `getuid`, `link`, `mkdir`, `mknod`, `open`, `readlink`, `rename`, `rmdir`, `stat`, `symlink`, `unlink` | — | yes, exit [0] | — | — | keep | — |
| `lifecycleflagmatrix` | later | `clock_gettime`, `clone`, `clone3`, `close`, `fcntl`, `fork`, `futex`, `getpid`, `getppid`, `lseek`, `nanosleep`, `open`, `pidfd_open`, `pidfd_send_signal`, `pipe`, `pselect6`, `query_module`, `read`, `restart_syscall`, `rt_sigpending`, `tkill`, `unlink`, `wait4`, `waitid` | — | yes, exit [-999] | — | multi-thread | change | Uses ptrace (already later) alongside prctl(PR_SET_NAME/PR_SET_PDEATHSIG) and obsolete query_module; as PID 1 it times out (rc=[-999]) after printing pidfd_open_reaped_esrch=true. |
| `linkatflag` | 6 | `close`, `linkat`, `mkdir`, `open`, `symlinkat`, `unlink` | — | yes, exit [0] | — | — | keep | — |
| `linkstat` | 7 | `close`, `eventfd2`, `fstat`, `lstat`, `open`, `pipe`, `readlinkat`, `socketpair`, `stat`, `statx`, `symlinkat`, `unlink` | `/proc/<pid>/exe` | yes, exit [0] | — | — | keep | — |
| `linuxsysinfo` | 3 | `sysinfo` | — | yes, exit [0] | — | — | leave | Written anew from the manual pages: `sysinfo` in `crates/carrick-ladder/programs`. |
| `loopbacksubnet` | 8 | `accept`, `bind`, `close`, `connect`, `getsockname`, `listen`, `recvfrom`, `sendto`, `socket` | — | yes, exit [0] | — | network | keep | — |
| `ltpcheckpoint` | 6 | `access`, `chmod`, `clock_gettime`, `close`, `fork`, `ftruncate`, `futex`, `getpid`, `open`, `unlink`, `wait4` | `/dev/shm`, `/dev/shm/<name>` | yes, exit [0] | — | — | keep | Brought in by #5856 (`ltpcheckpoint`, `std-slice6-files-4`, `Due::With(Slice(6))`). |
| `ltpcheckpointexec` | 6 | `chmod`, `close`, `fork`, `ftruncate`, `futex`, `getpid`, `open`, `unlink`, `wait4` | `/dev/shm/<name>` | yes, exit [0] | — | — | keep | Brought in by #5856 (`ltpcheckpointexec`, `std-slice6-files-4`, `Due::With(Slice(6))`). |
| `lutimesym` | 6 | `close`, `lstat`, `open`, `stat`, `symlink`, `unlink`, `utimensat` | — | yes, exit [0] | — | — | keep | — |
| `lxattr` | 6 | `close`, `lgetxattr`, `llistxattr`, `lremovexattr`, `lsetxattr`, `mkdir`, `open` | — | yes, exit [0] | — | — | keep | — |
| `mailboxregs` | 2 | — | — | yes, exit [0] | — | aarch64 | keep | Arm64 code read: no-op on x86-64 (skipped_non_aarch64=true); on arm64 checks x1-x30 and sp across raw getppid svc #0 (slice 2). |
| `manythreads` | 4 | `clone`, `futex`, `gettid` | — | yes, exit [0] | — | multi-thread | keep | — |
| `mapfixed` | 3 | `close`, `fork`, `pipe`, `read`, `wait4` | — | yes, exit [0] | — | — | keep | Calls mmap(NULL, 4096, ..., MAP_SHARED\|MAP_ANONYMOUS); Mapped::Shared enters in slice 3 (SLICES.md). |
| `mapfixedfork` | 3 | `fork`, `pipe`, `read`, `wait4` | — | yes, exit [0] | — | — | keep | Calls mmap(NULL, 4096, ..., MAP_SHARED\|MAP_ANONYMOUS); Mapped::Shared enters in slice 3 (SLICES.md). |
| `maskfork` | 5 | `close`, `fork`, `pipe`, `read`, `rt_sigpending`, `tkill`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `mcastjoingroup` | 8 | `close`, `setsockopt`, `socket` | — | yes, exit [0] | — | network | keep | — |
| `mem` | 6 | `close`, `ftruncate`, `madvise`, `mlock`, `mremap`, `msync`, `munlock`, `open` | — | yes, exit [0] | — | — | keep | — |
| `memfdcreate` | 6 | `close`, `memfd_create` | — | yes, exit [0] | — | — | keep | Brought in by #5855 (`memfdcreate`, `std-slice6-files-2`, `Due::With(Slice(6))`). |
| `memfdsealmatrix` | later | `close`, `dup`, `fcntl`, `ftruncate`, `memfd_create`, `pread64`, `pwrite64`, `setitimer` | — | yes, exit [0] | — | — | keep | Left slice 6 (owner, 31 December 2026): memfd sealing (F_ADD_SEALS/F_GET_SEALS) is deferred (#5825). |
| `memfdsecret` | later | `close`, `fcntl`, `fstat`, `ftruncate`, `lseek`, `memfd_secret`, `open`, `read`, `readlink` | `/proc/<pid>/fd/<n>`, `/proc/<pid>/mem` | yes, exit [0] | — | — | keep | — |
| `memfdsharedcoherence` | 6 | `close`, `dup`, `fork`, `ftruncate`, `memfd_create`, `msync`, `pread64`, `pwrite64`, `setitimer`, `wait4` | — | yes, exit [0] | — | — | keep | Brought in by #5856 (`memfdsharedcoherence`, `std-slice6-files-3`, `Due::With(Slice(6))`). |
| `memflagmatrix` | 6 | `clock_gettime`, `close`, `fork`, `madvise`, `mincore`, `mremap`, `nanosleep`, `pipe`, `read`, `restart_syscall`, `wait4` | — | yes, exit [0] | — | — | keep | Brought in by #5856 (`memflagmatrix`, `std-slice6-files-4`, `Due::With(Slice(6))`). |
| `memmap` | 6 | `close`, `ftruncate`, `mremap`, `msync`, `open`, `pread64`, `pwrite64` | — | yes, exit [0] | — | — | keep | Brought in by #5843 (`memmap`, `std-slice6-files`, `Due::With(Slice(6))`). |
| `mincoreedge` | 6 | `mincore` | — | yes, exit [0] | — | — | keep | Brought in by #5855 (`mincoreedge`, `std-slice6-files-2`, `Due::With(Slice(6))`). |
| `mkdirsetgid` | 6 | `chmod`, `chown`, `mkdir`, `rmdir`, `stat` | — | yes, exit [0] | — | — | keep | Brought in by #5855 (`mkdirsetgid`, `std-slice6-files-2`, `Due::With(Slice(6))`). |
| `mknoddevnode` | 6 | `mkdir`, `mknod`, `stat` | — | yes, exit [0] | — | — | keep | — |
| `mlock2` | 7 | `close`, `fcntl`, `fstat`, `mincore`, `mlock2`, `munlock`, `open`, `read` | `/proc/<pid>/status` | yes, exit [0] | — | — | keep | — |
| `mmapanonreuse` | 2 | — | — | yes, exit [0] | — | — | keep | — |
| `mmapcage` | 2 | — | — | yes, exit [0] | — | — | keep | — |
| `mmapcluster` | 7 | `close`, `fcntl`, `fork`, `fstat`, `ftruncate`, `mkdir`, `open`, `pipe2`, `read`, `rt_sigreturn`, `wait4` | `/proc/<pid>/maps`, `/proc/<pid>/pagemap` | yes, exit [0] | — | — | change | One line asks whether /proc/self/pagemap opens, and no slice brings that file. The rest needs /proc/self/maps (slice 7). |
| `mmapdevzero` | 6 | `close`, `open` | `/dev/zero` | yes, exit [0] | — | — | keep | Brought in by #5855 (`mmapdevzero`, `std-slice6-files-2`, `Due::With(Slice(6))`). |
| `mmapexecshared` | 6 | `close`, `open` | — | yes, exit [0] | — | — | keep | Brought in by #5855 (`mmapexecshared`, `std-slice6-files-2`, `Due::With(Slice(6))`). |
| `mmapfile` | 6 | `ftruncate`, `mkdir`, `msync`, `open` | — | yes, exit [0] | — | — | keep | Brought in by #5843 (`mmapfile`, `std-slice6-files`, `Due::With(Slice(6))`). |
| `mmapfileforkwriteback` | 6 | `close`, `fork`, `ftruncate`, `mkdir`, `open`, `pread64`, `unlink`, `wait4` | — | yes, exit [0] | — | — | keep | Brought in by #5855 (`mmapfileforkwriteback`, `std-slice6-files-2`, `Due::With(Slice(6))`). |
| `mmapfileshare_mt` | 6 | `clone`, `futex`, `gettid`, `mkdir`, `open`, `pwrite64` | — | yes, exit [0] | — | multi-thread | keep | Brought in by #5856 (`mmapfileshare_mt`, `std-slice6-files-3`, `Due::With(Slice(6))`). |
| `mmapmunmap` | 6 | `close`, `ftruncate`, `mkdir`, `open` | — | yes, exit [0] | — | — | keep | Brought in by #5855 (`mmapmunmap`, `std-slice6-files-2`, `Due::With(Slice(6))`). |
| `mmapprivatefiletrack` | 6 | `close`, `fcntl`, `ftruncate`, `getpid`, `memfd_create`, `open`, `pread64`, `pwrite64`, `setitimer`, `unlink` | — | yes, exit [0] | — | — | keep | Brought in by #5856 (`mmapprivatefiletrack`, `std-slice6-files-3`, `Due::With(Slice(6))`). |
| `mmapprivfile` | 6 | `close`, `fork`, `ftruncate`, `mkdir`, `open`, `pread64`, `pwrite64`, `rt_sigreturn`, `unlink`, `wait4` | — | yes, exit [0] | — | — | keep | Brought in by #5843 (`mmapprivfile`, `std-slice6-files`, `Due::With(Slice(6))`). |
| `mmaprecl` | 2 | — | — | yes, exit [0] | — | — | keep | — |
| `mmapreuse` | 2 | — | — | yes, exit [0] | — | — | keep | — |
| `mmaptrimprotect` | 3 | `fork`, `madvise`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `mmapv8align` | 3 | — | — | doesn't build | — | aarch64 | change | Arm64 code read: raw svc #0 probe for mmap alignment and MADV_DONTFORK (madvise enters in slice 3); build fails on x86-64. The one in crates/carrick-ladder calls through libc, and runs on both. |
| `mmapzerofill` | 2 | — | — | yes, exit [0] | — | — | keep | — |
| `mmsgmatrix` | 7 | `close`, `recvmmsg`, `sendmmsg`, `setitimer`, `socketpair` | — | yes, exit [0] | — | — | keep | — |
| `mock_network_socket` | 8 | `close`, `dup`, `epoll_create1`, `epoll_ctl`, `epoll_pwait`, `fcntl`, `read`, `select`, `sendto`, `shutdown`, `socket`, `socketpair` | — | yes, exit [0] | — | network | keep | — |
| `mprotectexec` | 5 | `fork`, `rt_sigreturn`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `mqnotifycrossproc` | later | `clock_gettime`, `clone`, `close`, `fork`, `geteuid`, `getpgid`, `getpid`, `getuid`, `kill`, `mq_notify`, `mq_open`, `mq_unlink`, `nanosleep`, `pipe2`, `read`, `recvfrom`, `restart_syscall`, `rt_sigtimedwait`, `setpgid`, `setresuid`, `socket`, `wait4` | — | yes, exit [0] | — | multi-thread | keep | — |
| `mqueue` | later | `clock_gettime`, `close`, `mq_getsetattr`, `mq_open`, `mq_timedreceive`, `mq_timedsend`, `mq_unlink` | — | yes, exit [0] | — | — | keep | — |
| `mqueueworkerprogress` | later | `clock_gettime`, `clone`, `close`, `futex`, `getpid`, `gettid`, `mq_open`, `mq_timedreceive`, `mq_timedsend`, `mq_unlink`, `sched_yield` | — | yes, exit [0] | — | multi-thread | keep | — |
| `mremapfixedshared` | 6 | `close`, `ftruncate`, `mremap`, `msync`, `open`, `pread64`, `pwrite64`, `unlink` | — | yes, exit [0] | — | — | keep | Brought in by #5855 (`mremapfixedshared`, `std-slice6-files-2`, `Due::With(Slice(6))`). |
| `mremapgrow` | 3 | `mremap` | — | yes, exit [0] | — | — | keep | — |
| `mremapmove` | 6 | `mincore`, `mremap` | — | yes, exit [0] | — | — | keep | Brought in by #5855 (`mremapmove`, `std-slice6-files-2`, `Due::With(Slice(6))`). |
| `mremapsharedshrink` | 6 | `close`, `mremap`, `open` | — | yes, exit [0] | — | — | keep | Brought in by #5855 (`mremapsharedshrink`, `std-slice6-files-2`, `Due::With(Slice(6))`). |
| `mremapshrink` | 5 | `fork`, `mremap`, `rt_sigreturn`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `msgctlstat` | later | `msgctl`, `msgget` | — | yes, exit [0] | — | — | keep | — |
| `msgoverflow` | later | `msgctl`, `msgget`, `msgsnd` | — | yes, exit [0] | — | — | keep | — |
| `msyncalign` | 6 | `msync` | — | yes, exit [0] | — | — | keep | Brought in by #5855 (`msyncalign`, `std-slice6-files-2`, `Due::With(Slice(6))`). |
| `mtforkcorrupt` | 5 | `clone`, `fork`, `futex`, `nanosleep`, `pipe`, `setitimer`, `wait4` | — | yes, exit [0] | — | multi-thread | keep | — |
| `mtidlesleep` | 4 | `clone`, `gettid`, `nanosleep` | — | yes, exit [-999] | — | multi-thread | change | Uses dual-thread nanosleep (slice 4) for 20 s to witness old-carrick HVF MT VM lease rebuilds, exceeding the 10 s runner timeout. |
| `mtsigrelease` | 5 | `clone`, `fork`, `gettid`, `kill`, `nanosleep`, `pause`, `rt_sigtimedwait`, `wait4` | — | yes, exit [0] | — | multi-thread | keep | — |
| `multi_network_client` | later | `gettid`, `tkill` | — | yes, exit [-11] | — | peer container (multi_network_server), multi-network compose harness | change | Aborts (-11 as PID 1) standalone because it needs multi-network Compose attachments and a peer multi_network_server container. |
| `multi_network_dns_client` | later | `gettid`, `tkill` | — | yes, exit [-11] | — | embedded bridge DNS (172.31.0.1:53) | change | Aborts (-11 as PID 1) standalone because it sends raw UDP queries to the embedded bridge DNS responder. |
| `multi_network_server` | later | `accept4`, `bind`, `clone`, `futex`, `gettid`, `listen`, `setsockopt`, `socket` | — | yes, exit [-999] | — | network, multi-thread, peer container (multi_network_client), multi-network compose harness | change | Times out listening on wildcard TCP waiting for a multi_network_client peer across bridge attachments. |
| `namei_escape` | 6 | `close`, `lstat`, `mkdir`, `open`, `rmdir`, `stat`, `symlink`, `unlink` | — | yes, exit [0] | — | — | keep | — |
| `nanosleeprem` | 5 | `nanosleep`, `rt_sigreturn`, `setitimer` | — | yes, exit [0] | — | — | keep | — |
| `nativebrk` | 5 | — | — | yes, exit [0] | — | aarch64 | keep | Arm64 code read: on x86-64 prints requires aarch64; on arm64 catches SIGTRAP in a handler and returns (slice 5). |
| `nativeetexecfork` | 2 | — | — | doesn't build | — | aarch64 | leave | Old carrick internal (biased DSR low-address ET_EXEC across fork, AArch64 adr inline asm); build fails on x86-64. |
| `nativeprefixwrite` | 6 | `open` | — | yes, exit [1] | — | — | change | Opens four destination files under /out/ expecting a harness bind mount; without /out, open returns ENOENT (errno 2) and it exits 1. |
| `nativex18` | 2 | — | — | yes, exit [0] | — | aarch64 | keep | Arm64 code read: no-op on x86-64 (aarch64_x18_not_applicable=true); on arm64 uses MAP_PRIVATE anonymous mmap and mprotect to check x18 (slice 2). |
| `net` | later | `accept`, `bind`, `close`, `connect`, `fcntl`, `getsockname`, `getsockopt`, `listen`, `read`, `setsockopt`, `socket`, `socketpair`, `unlink` | — | yes, exit [0] | — | network | keep | — |
| `netflagmatrix` | 8 | `accept`, `accept4`, `bind`, `close`, `connect`, `epoll_create1`, `epoll_ctl`, `epoll_pwait`, `fcntl`, `getpid`, `getsockopt`, `listen`, `open`, `pipe`, `read`, `recvfrom`, `sendto`, `setsockopt`, `shutdown`, `socket`, `socketpair`, `unlink` | — | yes, exit [0] | — | network | keep | — |
| `netifmcast` | later | `close`, `fcntl`, `fstat`, `ioctl`, `open`, `read`, `recvfrom`, `sendto`, `socket` | `/proc/net/igmp6` | yes, exit [0] | — | — | keep | Opens AF_NETLINK (already later) alongside SIOCGIFINDEX and SIOCGIFNAME interface queries. |
| `netlink_route` | later | `clock_gettime`, `close`, `recvfrom`, `sendto`, `socket` | — | yes, exit [0] | — | — | keep | — |
| `netpoll` | 8 | `accept4`, `bind`, `clock_gettime`, `clone`, `close`, `connect`, `epoll_create1`, `epoll_ctl`, `epoll_pwait`, `fcntl`, `futex`, `getsockname`, `gettid`, `listen`, `read`, `setsockopt`, `socket` | — | yes, exit [0] | — | network, multi-thread | keep | — |
| `newmountapi` | later | `fsconfig`, `fsmount`, `fsopen`, `fspick`, `listmount`, `mount_setattr`, `move_mount`, `open_tree`, `statmount` | — | yes, exit [0] | — | — | keep | — |
| `nicepriority` | 7 | `fork`, `getpriority`, `setpriority`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `nofiledefault` | 2 | `prlimit64` | — | yes, exit [0] | — | — | keep | — |
| `nsfsioctl` | later | `access`, `close`, `fork`, `fstat`, `ioctl`, `lstat`, `open`, `pipe`, `read`, `readlink`, `wait4` | `/proc/<pid>/ns/<name>` | yes, exit [0] | — | — | keep | Uses NS_GET_* ioctls on /proc/self/ns/*; namespace calls (unshare/setns) are in later. |
| `nxwritableimage` | 5 | — | — | yes, exit [0] | — | aarch64 | keep | Arm64 code read: on x86-64 prints requires aarch64; on arm64 catches SIGSEGV/SIGBUS/SIGILL in a handler and returns, sleeps, and execves itself (slice 5). |
| `oappendroundtrip` | 6 | `close`, `fcntl`, `lseek`, `mkdir`, `open`, `read` | — | yes, exit [0] | — | — | keep | Brought in by #5843 (`oappendroundtrip`, `std-slice6-files`, `Due::With(Slice(6))`). |
| `odirectory` | 6 | `close`, `mkdir`, `open` | — | yes, exit [0] | — | — | keep | Brought in by #5855 (`odirectory`, `std-slice6-files-2`, `Due::With(Slice(6))`). |
| `oomscoreadj` | later | `access`, `clock_gettime`, `close`, `fcntl`, `fork`, `fstat`, `kill`, `lseek`, `open`, `pause`, `pipe`, `read`, `wait4` | `/proc/<pid>/oom_score_adj` | yes, exit [0] | — | — | keep | — |
| `opathfd` | 6 | `close`, `fchmod`, `fchown`, `fgetxattr`, `fstat`, `mkdir`, `open`, `read` | — | yes, exit [0] | — | — | keep | — |
| `openat2resolve` | 7 | `close`, `mkdir`, `open`, `openat2`, `symlink`, `unlink` | `/proc/<pid>/fd/<n>`, `/proc/<pid>/status` | yes, exit [0] | — | — | keep | — |
| `openat2valid` | later | `close`, `openat2` | — | yes, exit [0] | — | — | keep | Left slice 6 (owner, 31 December 2026): openat2 is deferred (#5824). |
| `openbrokensymlinkcreate` | 6 | `close`, `lstat`, `mkdir`, `open`, `stat`, `symlink`, `unlink` | — | yes, exit [0] | — | — | keep | — |
| `openeloop` | 6 | `open`, `symlink`, `unlink` | — | yes, exit [0] | — | — | keep | — |
| `openempty` | 3 | `close`, `open`, `openat` | `/dev/null` | yes, exit [0] | — | — | keep | — |
| `openexcldir` | 6 | `mkdir`, `open`, `rmdir` | — | yes, exit [0] | — | — | keep | Brought in by #5855 (`openexcldir`, `std-slice6-files-2`, `Due::With(Slice(6))`). |
| `otmpfileforkexec` | 6 | `close`, `fork`, `lseek`, `open`, `read`, `wait4` | — | yes, exit [0] | — | — | keep | Brought in by #5856 (`otmpfileforkexec`, `std-slice6-files-3`, `Due::With(Slice(6))`). |
| `overlaysymlink` | 6 | `access`, `close`, `fork`, `fstat`, `getcwd`, `getegid`, `geteuid`, `getgid`, `getpid`, `getppid`, `getrandom`, `getuid`, `lstat`, `mkdir`, `newfstatat`, `open`, `openat`, `pread64`, `prlimit64`, `read`, `rmdir`, `rseq`, `set_robust_list`, `stat`, `symlink`, `unlink`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `packetv3state` | later | `bind`, `close`, `dup`, `getsockopt`, `ioctl`, `sendto`, `setsockopt`, `socket` | — | yes, exit [0] | — | — | keep | Opens AF_PACKET (already later) alongside SIOCGIFINDEX interface query. |
| `pagetablegrow` | 2 | — | — | yes, exit [0] | — | — | keep | — |
| `patherrno` | 6 | `mkdirat`, `newfstatat` | — | yes, exit [0] | — | — | keep | Brought in by #5855 (`patherrno`, `std-slice6-files-2`, `Due::With(Slice(6))`). |
| `pathflagmatrix` | 6 | `close`, `faccessat2`, `fchownat`, `fstat`, `getpid`, `lstat`, `mkdir`, `newfstatat`, `open`, `openat2`, `renameat2`, `rt_sigreturn`, `stat`, `statx`, `symlink`, `unlink`, `unlinkat`, `utimensat` | — | yes, exit [-11] | — | — | change | Prints all 64 checks (ending with utimensat_dangling_symlink_follow_enoent=true), closes fds 3 and 4, then dies with SIGSEGV (si_addr=NULL, exit -11) in teardown (its Statx struct is 240 bytes, 16 bytes short of Linux's 256-byte struct statx); strace hits the 20 s limit on the repeated SIGSEGV as PID 1. |
| `pathnonutf8` | 6 | `access`, `close`, `fstat`, `getdents64`, `open`, `read`, `stat`, `unlink` | — | yes, exit [0] | — | — | keep | Brought in by #5856 (`pathnonutf8`, `std-slice6-files-3`, `Due::With(Slice(6))`). |
| `pauseeintr` | 5 | `pause`, `rt_sigpending`, `rt_sigreturn`, `rt_sigsuspend`, `setitimer`, `tkill` | — | yes, exit [0] | — | — | keep | Covered on main on x86-64 (`pause` is x86-64 only) by `rt_sigsuspend-pause` (`rt_sigsuspend.rs`) and `cuts-pause` (`cuts.rs`). |
| `pauseinterrupt2` | 5 | `clock_gettime`, `clock_nanosleep`, `close`, `fcntl`, `fork`, `fstat`, `kill`, `open`, `pause`, `read`, `restart_syscall`, `rt_sigreturn`, `setitimer`, `wait4` | `/proc/<pid>/stat` | yes, exit [0] | — | — | keep | Covered on main on x86-64 (`pause` is x86-64 only) by `rt_sigsuspend-pause` (`rt_sigsuspend.rs`) and `cuts-pause` (`cuts.rs`). |
| `pendingunblock` | 5 | `rt_sigreturn`, `tkill` | — | yes, exit [0] | — | — | keep | — |
| `perf_arena_churn` | 3 | `clock_gettime` | — | no, exit [0]: arena_churn_us, arena_pool_us, arena_untouched_us | — | — | leave | benchmark (perf_*) |
| `perf_direct_compute` | later | `clock_gettime`, `close`, `fcntl`, `fstat`, `lseek`, `open`, `read`, `sched_getaffinity`, `stat` | `/proc/<pid>/cgroup`, `/sys/fs/cgroup/<group>/cgroup.controllers`, `/sys/fs/cgroup/<group>/cpu.max` | no, exit [0]: direct_compute_total_us | — | — | leave | benchmark (perf_*) |
| `perf_disk_meta` | later | `clock_gettime`, `close`, `fcntl`, `fstat`, `lseek`, `mkdir`, `open`, `read`, `sched_getaffinity`, `stat` | `/proc/<pid>/cgroup`, `/sys/fs/cgroup/<group>/cgroup.controllers`, `/sys/fs/cgroup/<group>/cpu.max` | no, exit [0]: stat_min_us, stat_p50_us, stat_p95_us | — | — | leave | benchmark (perf_*) |
| `perf_disk_vol` | later | `clock_gettime`, `close`, `fcntl`, `fstat`, `fsync`, `lseek`, `open`, `read`, `sched_getaffinity`, `stat`, `unlink` | `/proc/<pid>/cgroup`, `/sys/fs/cgroup/<group>/cgroup.controllers`, `/sys/fs/cgroup/<group>/cpu.max` | no, exit [0]: disk_vol_read_mbps, disk_vol_write_mbps | — | — | leave | benchmark (perf_*) |
| `perf_dsr_gateway` | 3 | `clock_gettime`, `getpid` | — | no, exit [0]: gateway_scalar_min_us, gateway_scalar_p50_us, gateway_scalar_p95_us, gateway_simd_min_us, gateway_simd_p50_us, gateway_simd_p95_us | — | — | leave | Benchmark (leave): getpid in 20,000 batches, and reads the clock around them. |
| `perf_dsr_indirect` | 2 | — | — | yes, exit [0] | — | — | leave | benchmark (perf_*) |
| `perf_epoll_pipe_loop` | later | `clock_gettime`, `clone`, `close`, `epoll_create1`, `epoll_ctl`, `epoll_pwait`, `fcntl`, `fstat`, `futex`, `gettid`, `lseek`, `open`, `pipe`, `read`, `sched_getaffinity`, `stat` | `/proc/<pid>/cgroup`, `/sys/fs/cgroup/<group>/cgroup.controllers`, `/sys/fs/cgroup/<group>/cpu.max` | no, exit [0]: epoll_pipe_loop_min_us, epoll_pipe_loop_p50_us, epoll_pipe_loop_p95_us | — | multi-thread | leave | benchmark (perf_*) |
| `perf_fork` | later | `clock_gettime`, `close`, `fcntl`, `fork`, `fstat`, `lseek`, `open`, `read`, `sched_getaffinity`, `stat`, `wait4` | `/proc/<pid>/cgroup`, `/sys/fs/cgroup/<group>/cgroup.controllers`, `/sys/fs/cgroup/<group>/cpu.max` | no, exit [0]: fork_min_us, fork_p50_us, fork_p95_us | — | — | leave | benchmark (perf_*) |
| `perf_fork_exec` | later | `clock_gettime`, `close`, `fcntl`, `fork`, `fstat`, `lseek`, `open`, `read`, `readlink`, `sched_getaffinity`, `stat`, `wait4` | `/proc/<pid>/cgroup`, `/proc/<pid>/exe`, `/sys/fs/cgroup/<group>/cgroup.controllers`, `/sys/fs/cgroup/<group>/cpu.max` | no, exit [0]: fork_exec_min_us, fork_exec_p50_us, fork_exec_p95_us, impact_window_ns | — | — | leave | benchmark (perf_*) |
| `perf_fork_mmap_snapshot` | later | `clock_gettime`, `close`, `fcntl`, `fork`, `fstat`, `lseek`, `open`, `read`, `sched_getaffinity`, `stat`, `wait4` | `/proc/<pid>/cgroup`, `/sys/fs/cgroup/<group>/cgroup.controllers`, `/sys/fs/cgroup/<group>/cpu.max` | no, exit [0]: fork_mmap_snapshot_p50_us, fork_mmap_snapshot_total_us | — | — | leave | benchmark (perf_*) |
| `perf_fork_scale` | later | `clock_gettime`, `close`, `fcntl`, `fork`, `fstat`, `lseek`, `open`, `read`, `sched_getaffinity`, `stat`, `wait4` | `/proc/<pid>/cgroup`, `/sys/fs/cgroup/<group>/cgroup.controllers`, `/sys/fs/cgroup/<group>/cpu.max` | no, exit [0]: fork_min_us, fork_p50_us, fork_p95_us | — | — | leave | benchmark (perf_*) |
| `perf_forkstorm` | 2 | — | — | yes, exit [1] | — | — | leave | benchmark (perf_*) |
| `perf_futex_pingpong` | later | `clock_gettime`, `clone`, `close`, `fcntl`, `fstat`, `futex`, `gettid`, `lseek`, `open`, `read`, `sched_getaffinity`, `stat` | `/proc/<pid>/cgroup`, `/sys/fs/cgroup/<group>/cgroup.controllers`, `/sys/fs/cgroup/<group>/cpu.max` | no, exit [0]: futex_pingpong_min_us, futex_pingpong_p50_us, futex_pingpong_p95_us | — | multi-thread | leave | benchmark (perf_*) |
| `perf_inotify09_scale` | later | `clock_gettime`, `clone`, `futex`, `getpid`, `gettid`, `inotify_add_watch`, `inotify_init1`, `inotify_rm_watch`, `lseek`, `open`, `setitimer` | — | yes, exit [-999] | — | multi-thread | leave | Benchmark (leave); uses inotify_init1/add_watch/rm_watch, which are in later. |
| `perf_large_meta` | later | `access`, `clock_gettime`, `close`, `fcntl`, `fstat`, `ftruncate`, `getpid`, `lseek`, `lstat`, `open`, `read`, `sched_getaffinity`, `stat`, `unlink` | `/proc/<pid>/cgroup`, `/sys/fs/cgroup/<group>/cgroup.controllers`, `/sys/fs/cgroup/<group>/cpu.max` | no, exit [0]: large_meta_p50_us, large_meta_total_us | — | — | leave | benchmark (perf_*) |
| `perf_mmap_churn` | later | `clock_gettime`, `close`, `fcntl`, `fstat`, `lseek`, `open`, `read`, `sched_getaffinity`, `stat` | `/proc/<pid>/cgroup`, `/sys/fs/cgroup/<group>/cgroup.controllers`, `/sys/fs/cgroup/<group>/cpu.max` | no, exit [0]: mmap_churn_total_us | — | — | leave | benchmark (perf_*) |
| `perf_namespace_scale` | later | `gettid`, `setitimer`, `tkill` | — | yes, exit [-11] | — | — | leave | Benchmark (leave); expects 3 CLI arguments (assert_eq!(args.len(), 4)), panics as PID 1 (-11 after SIGABRT suppression), and loops under strace until the 20 s limit. |
| `perf_net_tcp_rr` | later | `accept4`, `bind`, `clock_gettime`, `clone`, `close`, `connect`, `fcntl`, `fstat`, `futex`, `getsockname`, `gettid`, `listen`, `lseek`, `open`, `read`, `recvfrom`, `sched_getaffinity`, `sendto`, `setsockopt`, `socket`, `stat` | `/proc/<pid>/cgroup`, `/sys/fs/cgroup/<group>/cgroup.controllers`, `/sys/fs/cgroup/<group>/cpu.max` | no, exit [0]: tcp_rr_min_us, tcp_rr_p50_us, tcp_rr_p95_us | — | network, multi-thread | leave | benchmark (perf_*) |
| `perf_net_tcp_stream` | later | `accept4`, `bind`, `clock_gettime`, `clone`, `close`, `connect`, `fcntl`, `fstat`, `futex`, `getsockname`, `gettid`, `listen`, `lseek`, `open`, `read`, `recvfrom`, `sched_getaffinity`, `sendto`, `setsockopt`, `socket`, `stat` | `/proc/<pid>/cgroup`, `/sys/fs/cgroup/<group>/cgroup.controllers`, `/sys/fs/cgroup/<group>/cpu.max` | no, exit [0]: bytes, secs, tcp_stream_mbps | — | network, multi-thread | leave | benchmark (perf_*) |
| `perf_net_xclient` | later | `close`, `connect`, `gettid`, `socket`, `tkill` | — | yes, exit [-11] | — | network, peer server (perf_net_xserver) | leave | Benchmark (leave); TCP echo client expecting perf_net_xserver, panics as PID 1 (-11) when no server listens and loops under strace until the 20 s limit. |
| `perf_net_xserver` | later | `accept4`, `bind`, `listen`, `setsockopt`, `socket` | — | yes, exit [-999] | — | network, peer client (perf_net_xclient) | leave | Benchmark (leave); TCP echo server that times out waiting for perf_net_xclient. |
| `perf_overlay_small_updates` | later | `clock_gettime`, `close`, `fcntl`, `fstat`, `ftruncate`, `getpid`, `lseek`, `open`, `read`, `sched_getaffinity`, `stat`, `unlink` | `/proc/<pid>/cgroup`, `/sys/fs/cgroup/<group>/cgroup.controllers`, `/sys/fs/cgroup/<group>/cpu.max` | no, exit [0]: overlay_small_updates_p50_us, overlay_small_updates_total_us | — | — | leave | benchmark (perf_*) |
| `perf_preadv_burst` | later | `clock_gettime`, `close`, `fcntl`, `fstat`, `getpid`, `lseek`, `open`, `preadv`, `read`, `sched_getaffinity`, `stat`, `unlink` | `/proc/<pid>/cgroup`, `/sys/fs/cgroup/<group>/cgroup.controllers`, `/sys/fs/cgroup/<group>/cpu.max` | yes, exit [0] | — | — | leave | benchmark (perf_*) |
| `perf_pwritev_burst` | later | `clock_gettime`, `close`, `fcntl`, `fstat`, `getpid`, `lseek`, `open`, `pwritev`, `read`, `sched_getaffinity`, `stat`, `unlink` | `/proc/<pid>/cgroup`, `/sys/fs/cgroup/<group>/cgroup.controllers`, `/sys/fs/cgroup/<group>/cpu.max` | yes, exit [0] | — | — | leave | benchmark (perf_*) |
| `perf_shared_anon_churn` | later | `clock_gettime`, `close`, `fcntl`, `fstat`, `lseek`, `open`, `read`, `sched_getaffinity`, `stat` | `/proc/<pid>/cgroup`, `/sys/fs/cgroup/<group>/cgroup.controllers`, `/sys/fs/cgroup/<group>/cpu.max` | no, exit [0]: shared_anon_churn_total_us | — | — | leave | benchmark (perf_*) |
| `perf_stdio_burst` | later | `clock_gettime`, `close`, `fcntl`, `fstat`, `lseek`, `open`, `read`, `sched_getaffinity`, `stat` | `/proc/<pid>/cgroup`, `/sys/fs/cgroup/<group>/cgroup.controllers`, `/sys/fs/cgroup/<group>/cpu.max` | yes, exit [0] | — | — | leave | benchmark (perf_*) |
| `perf_trap_floor` | later | `clock_gettime`, `close`, `fcntl`, `fstat`, `getpid`, `gettid`, `lseek`, `open`, `read`, `sched_getaffinity`, `stat` | `/proc/<pid>/cgroup`, `/sys/fs/cgroup/<group>/cgroup.controllers`, `/sys/fs/cgroup/<group>/cpu.max` | no, exit [0]: empty_batch_p50_us, empty_batch_p95_us, empty_batch_trimmed_mean_us, empty_p50_us, empty_trimmed_mean_us, gettid_batch_min_us, gettid_batch_p50_us, gettid_batch_p95_us, gettid_batch_trimmed_mean_us, gettid_min_us, gettid_p50_us, gettid_p95_us, gettid_trimmed_mean_us, invalid_seek_batch_min_us, invalid_seek_batch_p50_us, invalid_seek_batch_p95_us, invalid_seek_batch_trimmed_mean_us, raw_clock_batch_min_us, raw_clock_batch_p50_us, raw_clock_batch_p95_us, raw_clock_batch_trimmed_mean_us, trap_batch_min_us, trap_batch_p50_us, trap_batch_p95_us, trap_batch_trimmed_mean_us, trap_min_us, trap_p50_us, trap_p95_us, trap_trimmed_mean_us | — | — | leave | benchmark (perf_*) |
| `perf_wait_pipe_pingpong` | later | `clock_gettime`, `clone`, `close`, `fcntl`, `fstat`, `futex`, `gettid`, `lseek`, `open`, `pipe`, `read`, `sched_getaffinity`, `stat` | `/proc/<pid>/cgroup`, `/sys/fs/cgroup/<group>/cgroup.controllers`, `/sys/fs/cgroup/<group>/cpu.max` | no, exit [0]: wait_pipe_pingpong_min_us, wait_pipe_pingpong_p50_us, wait_pipe_pingpong_p95_us | — | multi-thread | leave | benchmark (perf_*) |
| `perf_writev_burst` | later | `clock_gettime`, `close`, `fcntl`, `fstat`, `lseek`, `open`, `read`, `sched_getaffinity`, `stat`, `writev` | `/proc/<pid>/cgroup`, `/sys/fs/cgroup/<group>/cgroup.controllers`, `/sys/fs/cgroup/<group>/cpu.max` | yes, exit [0] | — | — | leave | benchmark (perf_*) |
| `pidfdprocdir` | 7 | `clock_gettime`, `close`, `getpid`, `open`, `pidfd_send_signal`, `rt_sigreturn` | `/proc/<pid>` | yes, exit [0] | — | — | keep | — |
| `pidnsinitreap` | 4 | `close`, `fork`, `getppid`, `nanosleep`, `pipe`, `read`, `wait4` | — | yes, exit [0] | — | — | keep | Calls libc::nanosleep (slice 4) in its poll loop while waiting for getppid()==1 whenever the grandchild runs before its parent exits; skipped only when the parent exits first. |
| `pidnsinitsig` | 5 | `getpid`, `kill`, `nanosleep`, `rt_sigreturn` | — | yes, exit [0] | — | — | keep | — |
| `pidnsorphanreap` | 4 | `fork`, `nanosleep`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `pidnsroot` | 2 | `close`, `fork`, `getpid`, `getppid`, `pipe`, `read`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `pidnswait` | 5 | `fork`, `kill`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `pidtaskdomain` | later | `access`, `close`, `fcntl`, `fork`, `fstat`, `getdents64`, `getpid`, `getppid`, `gettid`, `open`, `pipe`, `read`, `readlink`, `stat`, `wait4` | `/proc`, `/proc/<pid>`, `/proc/<pid>/oom_score_adj`, `/proc/<pid>/status` | yes, exit [0] | — | — | keep | — |
| `pipeblockedge` | later | `close`, `fanotify_init`, `fanotify_mark`, `fcntl`, `fork`, `getpid`, `inotify_add_watch`, `inotify_init1`, `lseek`, `mkdir`, `nanosleep`, `open`, `pipe`, `preadv2`, `pwritev2`, `read`, `rmdir`, `setitimer`, `unlink`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `pipeextra` | 6 | `close`, `fcntl`, `ioctl`, `pipe`, `pipe2`, `pread64`, `pwrite64`, `read`, `rt_sigreturn` | — | yes, exit [0] | — | — | keep | Brought in by #5856 (`pipeextra`, `std-slice6-files-3`, `Due::With(Slice(6))`). |
| `pipelargewrite` | 5 | `clock_gettime`, `clock_nanosleep`, `clone`, `close`, `fork`, `futex`, `gettid`, `mremap`, `pipe`, `read`, `wait4`, `writev` | — | yes, exit [0] | — | multi-thread | keep | — |
| `pipemass` | 8 | `close`, `open`, `pipe`, `prlimit64`, `read`, `socket`, `unlink` | — | yes, exit [0] | — | network | keep | Highest call is AF_INET socket (slice 8); strace hit the 20 s limit tracing the bulk pipe and socket run. |
| `pipeszcrossend` | 2 | `close`, `fcntl`, `pipe` | — | yes, exit [0] | — | — | keep | — |
| `pollevent` | 5 | `clock_gettime`, `clock_nanosleep`, `clone`, `close`, `epoll_create1`, `epoll_ctl`, `epoll_pwait`, `eventfd2`, `fcntl`, `futex`, `gettid`, `pipe`, `pipe2`, `ppoll`, `pselect6`, `read`, `select`, `timerfd_create`, `timerfd_settime` | — | yes, exit [0] | — | multi-thread | keep | — |
| `posixtimers` | later | `clock_gettime`, `nanosleep`, `rt_sigreturn`, `timer_create`, `timer_delete`, `timer_getoverrun`, `timer_gettime`, `timer_settime` | — | yes, exit [0] | — | — | keep | — |
| `ppid` | 2 | `close`, `fork`, `getpid`, `getppid`, `pipe`, `read`, `wait4` | — | yes, exit [0] | — | — | leave | Written anew from the manual pages: `getppid` in `crates/carrick-ladder/programs`. |
| `ppollsig` | 7 | `close`, `fork`, `getpid`, `kill`, `nanosleep`, `ppoll`, `rt_sigreturn`, `socketpair`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `ppollunblock` | 5 | `pipe`, `ppoll`, `rt_sigreturn`, `tkill` | — | yes, exit [0] | — | — | keep | — |
| `ppollwaitset` | 8 | `clock_gettime`, `clock_nanosleep`, `clone`, `close`, `eventfd2`, `futex`, `getpid`, `gettid`, `kill`, `pipe`, `ppoll`, `rt_sigreturn`, `sched_yield`, `setitimer`, `socket`, `socketpair`, `timerfd_create` | — | yes, exit [-999] | — | network, multi-thread | change | Highest call is AF_INET socket (slice 8); times out under the 10 s limit because case (b) runs 50 x 200 ms sleeps, case (d) waits 4 s, and case (g) joins a 2.5 s watchdog. |
| `prctldumpable` | 3 | `prctl` | — | yes, exit [0] | — | — | leave | Written anew from the manual pages: `prctl` in `crates/carrick-ladder/programs`. |
| `prctlerrors` | later | `capget`, `capset`, `prctl` | — | yes, exit [0] | — | — | keep | Tests prctl(PR_SET_SECCOMP/PR_CAPBSET_DROP/PR_CAP_AMBIENT), which are already later. |
| `prctlnnp` | later | `prctl` | — | yes, exit [0] | — | — | keep | Tests prctl(PR_SET_NO_NEW_PRIVS), which is already later. |
| `preadspecial` | 6 | `close`, `open`, `pipe`, `pread64`, `readv` | — | yes, exit [0] | — | — | keep | Brought in by #5855 (`preadspecial`, `std-slice6-files-2`, `Due::With(Slice(6))`). |
| `preadv2flags` | later | `close`, `open`, `preadv2`, `unlink` | — | yes, exit [0] | — | — | keep | Left slice 6 (owner, 31 December 2026): preadv2/pwritev2 flags are deferred (#5823). |
| `preadvwronly` | 6 | `close`, `mkdir`, `open`, `preadv` | — | yes, exit [0] | — | — | keep | Brought in by #5843 (`preadvwronly`, `std-slice6-files`, `Due::With(Slice(6))`). |
| `preemptsigstorm` | 5 | `clock_gettime`, `clone`, `close`, `futex`, `getpid`, `gettid`, `nanosleep`, `openat`, `restart_syscall`, `rt_sigreturn`, `sched_yield`, `setitimer`, `tgkill` | `/dev/null` | yes, exit [0] | — | multi-thread | keep | — |
| `probeinit` | 3 | `access` | — | yes, exit [0] | — | — | leave | A helper of the old carrick's test runner. It starts /tmp/p, and without that it only says that there is none. |
| `procconfigloop` | later | `open` | `/proc/config.gz` | yes, exit [0] | — | — | keep | — |
| `processvmsparse` | later | `close`, `fork`, `kill`, `pause`, `pipe`, `process_vm_readv`, `read`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `procexeidentity` | 7 | `access`, `chmod`, `clock_gettime`, `close`, `copy_file_range`, `execveat`, `fchmod`, `fcntl`, `fork`, `fstat`, `getpid`, `link`, `lseek`, `mkdir`, `nanosleep`, `open`, `pread64`, `readlink`, `readv`, `rename`, `restart_syscall`, `rmdir`, `sendfile`, `unlink`, `wait4` | `/proc/<pid>/exe`, `/proc/<pid>/fd/<n>` | yes, exit [0] | — | — | keep | — |
| `procid` | 7 | `getegid`, `geteuid`, `getgid`, `getgroups`, `getpid`, `getppid`, `getpriority`, `getuid`, `prctl`, `prlimit64`, `sched_getaffinity`, `sched_yield`, `sysinfo`, `umask`, `uname` | — | yes, exit [0] | — | — | keep | Highest calls are getgroups and getpriority (slice 7); prctl(PR_GET_DUMPABLE) enters in slice 3. |
| `procladder` | 5 | `fork`, `kill`, `pause`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `procladder_epollmgr` | 7 | `accept`, `bind`, `clone`, `close`, `connect`, `epoll_create1`, `epoll_ctl`, `epoll_pwait`, `fork`, `gettid`, `listen`, `nanosleep`, `pause`, `pipe`, `read`, `socket`, `socketpair`, `unlink`, `wait4` | — | yes, exit [0] | — | multi-thread | keep | — |
| `procladder_mixed` | 4 | `clone`, `close`, `fork`, `gettid`, `nanosleep`, `pipe`, `read`, `wait4` | — | yes, exit [0] | — | multi-thread | keep | — |
| `procladder_mt` | 5 | `clone`, `fork`, `gettid`, `kill`, `nanosleep`, `pause`, `rt_sigtimedwait`, `wait4` | — | yes, exit [0] | — | multi-thread | keep | — |
| `proclife` | 5 | `fork`, `getpgid`, `getpid`, `getsid`, `kill`, `nanosleep`, `setpgid`, `setsid`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `procpeerdir` | 7 | `access`, `close`, `fcntl`, `fork`, `getdents64`, `getpid`, `kill`, `nanosleep`, `open`, `stat`, `wait4` | `/proc`, `/proc/<pid>`, `/proc/<pid>/stat`, `/proc/<pid>/task` | yes, exit [0] | — | — | keep | — |
| `procpeermem` | later | `close`, `fork`, `getpid`, `kill`, `lseek`, `nanosleep`, `open`, `pipe`, `read`, `wait4` | `/proc/<pid>/mem` | yes, exit [0] | — | — | keep | — |
| `procprctlview` | later | `close`, `fcntl`, `fork`, `fstat`, `open`, `pipe`, `prctl`, `read`, `wait4` | `/proc/<pid>/comm`, `/proc/<pid>/timerslack_ns` | yes, exit [0] | — | — | keep | Reads and writes /proc/self/timerslack_ns, which no slice brings. prctl(PR_SET_NAME/PR_GET_TIMERSLACK) enters in slice 3, and /proc/self/comm in slice 7. |
| `procselfdir` | 7 | `access`, `close`, `open` | `/proc/<pid>`, `/proc/<pid>/status` | yes, exit [0] | — | — | keep | — |
| `procselffdfail` | 7 | `clock_gettime`, `clock_nanosleep`, `close`, `fcntl`, `fork`, `getdents64`, `getpid`, `open`, `wait4` | `/proc/<pid>/fd` | yes, exit [0] | — | — | keep | — |
| `procselfpid` | 7 | `close`, `fcntl`, `fstat`, `getpid`, `gettid`, `open`, `read` | `/proc/<pid>/status` | yes, exit [0] | — | — | keep | — |
| `procselfstatleader` | 5 | `clock_gettime`, `clone`, `close`, `fcntl`, `fstat`, `futex`, `gettid`, `open`, `read` | `/proc/<pid>/stat` | yes, exit [0] | — | multi-thread | keep | Brought in by #5630 (`procselfstatleader`, `crates/carrick-ladder/programs/procselfstatleader.rs`, `Due::AlreadyIn(Slice(5))`). |
| `procsignalmask` | 5 | `clock_gettime`, `clock_nanosleep`, `clone`, `futex`, `getpid`, `gettid`, `kill`, `pipe`, `read`, `rt_sigreturn` | — | yes, exit [0] | — | multi-thread | keep | — |
| `procsignalmulti` | 5 | `clock_gettime`, `clock_nanosleep`, `clone`, `futex`, `getpid`, `gettid`, `kill`, `rt_sigreturn` | — | yes, exit [0] | — | multi-thread | keep | — |
| `procstat` | 5 | `clock_gettime`, `close`, `fcntl`, `fork`, `fstat`, `kill`, `open`, `pause`, `read`, `wait4` | `/proc/<pid>/stat` | yes, exit [0] | — | — | keep | Covered on main by `proc_stat` (`proc_stat.rs`). |
| `procstatstate` | 5 | `clock_gettime`, `close`, `fcntl`, `fork`, `fstat`, `futex`, `open`, `read`, `wait4` | `/proc/<pid>/stat` | yes, exit [0] | — | — | keep | — |
| `procstatussig` | 7 | `close`, `fcntl`, `fstat`, `lseek`, `open`, `read` | `/proc/<pid>/status` | yes, exit [0] | — | — | keep | — |
| `proctaskchild` | 7 | `clone`, `close`, `fcntl`, `fork`, `fstat`, `getdents64`, `getpid`, `gettid`, `nanosleep`, `open`, `pipe`, `read`, `wait4` | `/proc/<pid>/task`, `/proc/<pid>/task/<tid>/status` | yes, exit [0] | — | multi-thread | keep | — |
| `protnonesyscall` | 6 | `open`, `read` | `/dev/zero` | yes, exit [0] | — | — | keep | Brought in by #5856 (`protnonesyscall`, `std-slice6-files-3`, `Due::With(Slice(6))`). |
| `pselecteintr` | 7 | `rt_sigreturn`, `select`, `setitimer`, `socketpair` | — | yes, exit [0] | — | — | keep | — |
| `ptraceattach` | later | `fork`, `getpid`, `prctl`, `ptrace`, `wait4` | — | yes, exit [0] | — | — | keep | Uses ptrace, which no slice brings. It passes, because root in a container has no CAP_SYS_PTRACE. |
| `ptraceinvaliderrno` | later | `fork`, `kill`, `nanosleep`, `ptrace`, `restart_syscall`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `ptracekillcont` | later | `fork`, `kill`, `ptrace`, `setitimer`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `ptracepoketext` | later | — | — | doesn't build | — | aarch64 | change | Uses ptrace (later) and fails to link on x86-64 because carrick_ptrace_text_target is only defined under #[cfg(target_arch = "aarch64")]. |
| `ptracesequence` | later | `fork`, `nanosleep`, `ptrace`, `restart_syscall`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `ptracesigdeath` | later | `fork`, `kill`, `nanosleep`, `ptrace`, `restart_syscall`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `ptracesignalstop` | later | `fork`, `kill`, `nanosleep`, `ptrace`, `restart_syscall`, `setitimer`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `ptracestop` | later | `fork`, `kill`, `ptrace`, `setitimer`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `ptracetraceme` | later | `fork`, `kill`, `nanosleep`, `ptrace`, `restart_syscall`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `ptyexitrescue` | 7 | `close`, `dup2`, `fork`, `ioctl`, `open`, `read`, `setitimer`, `wait4` | `/dev/ptmx`, `/dev/pts/<n>` | yes, exit [0] | — | — | keep | — |
| `ptyfionbio` | 7 | `close`, `fcntl`, `ioctl`, `open` | `/dev/ptmx` | yes, exit [0] | — | — | keep | — |
| `ptyfionread` | 7 | `close`, `ioctl`, `open`, `read` | `/dev/ptmx`, `/dev/pts/<n>` | yes, exit [0] | — | — | keep | — |
| `ptyflagmatrix` | 7 | `close`, `fcntl`, `getpgid`, `ioctl`, `open`, `pipe`, `read`, `readv`, `socket` | `/dev/ptmx`, `/dev/pts/<n>` | no, exit [0]: fionread_master_after_slave_write_avail | — | — | change | output varies across 20 isolated runs: ["fionread_master_after_slave_write_avail"] |
| `ptyforkreopen` | 7 | `close`, `fork`, `ioctl`, `open`, `read`, `wait4` | `/dev/ptmx`, `/dev/pts/<n>` | yes, exit [0] | — | — | keep | — |
| `ptyisig` | 7 | `close`, `fork`, `getpgid`, `ioctl`, `open`, `pipe`, `read`, `rt_sigreturn`, `setsid`, `wait4` | `/dev/ptmx`, `/dev/pts/<n>` | yes, exit [0] | — | — | keep | — |
| `ptyjobcontrol` | 7 | `clock_gettime`, `close`, `dup2`, `fcntl`, `fork`, `getpid`, `ioctl`, `kill`, `open`, `pidfd_open`, `pipe2`, `prctl`, `read`, `restart_syscall`, `setitimer`, `setpgid`, `setsid`, `wait4`, `waitid` | `/dev/ptmx`, `/dev/pts/<n>` | yes, exit [0] | — | — | keep | — |
| `ptypair` | 7 | `close`, `ioctl`, `open`, `read` | `/dev/ptmx`, `/dev/pts/<n>` | yes, exit [0] | — | — | keep | — |
| `readpasteof` | 6 | `close`, `lseek`, `mkdir`, `open`, `read` | — | yes, exit [0] | — | — | keep | Brought in by #5855 (`readpasteof`, `std-slice6-files-2`, `Due::With(Slice(6))`). |
| `readwronly` | 6 | `close`, `mkdir`, `open`, `read` | — | yes, exit [0] | — | — | keep | Brought in by #5855 (`readwronly`, `std-slice6-files-2`, `Due::With(Slice(6))`). |
| `recursionguard` | 3 | `fork`, `mremap`, `prlimit64`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `recverrqueue` | 8 | `close`, `recvfrom`, `socket` | — | yes, exit [0] | — | network | keep | — |
| `recvmsgtrunc` | 7 | `close`, `recvmsg`, `sendto`, `socketpair` | — | yes, exit [0] | — | — | keep | — |
| `renameexchange` | later | `close`, `mkdir`, `open`, `read`, `renameat2` | — | yes, exit [0] | — | — | keep | Left slice 6 (owner, 31 December 2026): RENAME_EXCHANGE is deferred (#5826). |
| `reparenttoinit` | 4 | `clock_gettime`, `close`, `fork`, `getppid`, `nanosleep`, `pipe`, `read`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `ringclockchild` | 5 | `clock_gettime`, `fork`, `gettimeofday`, `setitimer`, `times`, `wait4` | — | yes, exit [0] | yes, exit [0] | dynamic libc (vDSO) | keep | Highest calls are setitimer and times (slice 5); gettimeofday pairs with clock_gettime in slice 3. |
| `rlimitasdata` | 3 | `fork`, `mremap`, `prlimit64`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `rlimitnofile` | 3 | `close`, `open`, `prlimit64` | `/dev/null` | yes, exit [0] | — | — | keep | — |
| `rlimitnproc` | 7 | `prlimit64`, `setresuid` | — | no, exit [0]: fork_a_ok, fork_c_after_reap_ok, reap_a_ok, reap_c_ok | — | — | keep | Linux counts a user's processes on the whole machine, so two runs at the same time disturb each other: four at once gave five different answers in 20 runs. By itself it said the same 20 times out of 20. Never run it beside itself. |
| `rlimitresource` | 2 | `prlimit64` | — | yes, exit [0] | — | — | leave | Written anew from the manual pages: `prlimit64` in `crates/carrick-ladder/programs`. |
| `rlimitroundtrip` | 2 | `prlimit64` | — | yes, exit [0] | — | — | keep | — |
| `robustlist` | 2 | `get_robust_list`, `set_robust_list` | — | yes, exit [0] | — | — | leave | Written anew from the manual pages: `robust_list` in `crates/carrick-ladder/programs`. |
| `roprotect` | 5 | `rt_sigreturn` | — | yes, exit [0] | — | — | keep | — |
| `roreadwrite` | 6 | `open`, `read` | `/dev/zero` | yes, exit [0] | — | — | keep | Brought in by #5856 (`roreadwrite`, `std-slice6-files-3`, `Due::With(Slice(6))`). |
| `rosharedbus` | 3 | `close`, `fork`, `open`, `pipe`, `read`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `rtsigqueueinfo` | 5 | `clock_gettime`, `getpid`, `rt_sigqueueinfo`, `rt_sigreturn` | — | yes, exit [0] | — | — | keep | Covered on main by `rt_sigqueueinfo` and `rt_sigqueueinfo-queue` (`rt_sigqueueinfo.rs`). |
| `rtsigqueueinfoxthread` | 5 | `clock_gettime`, `clock_nanosleep`, `clone`, `futex`, `gettid`, `rt_sigqueueinfo`, `rt_sigreturn` | — | yes, exit [0] | — | multi-thread | keep | Covered on main by `rt_sigqueueinfo` (`rt_sigqueueinfo.rs`, second thread tells its own process) and `told_with_signals` (`told_with_signals.rs`, `rt_sigqueueinfo` to a non-leader tid). |
| `rtsigtimedwaitsiginfo` | 5 | `getpid`, `getuid`, `rt_sigqueueinfo`, `rt_sigtimedwait` | — | yes, exit [0] | — | — | keep | — |
| `saresethand` | 5 | `rt_sigreturn`, `tkill` | — | yes, exit [0] | — | — | keep | — |
| `schedaffinitysibling` | 5 | `clock_gettime`, `clone`, `futex`, `getpid`, `gettid`, `sched_getaffinity`, `sched_setaffinity` | — | yes, exit [0] | — | multi-thread | keep | Chooses the CPUs of another thread. The owner moved that to slice 5 on 2026-12-27. |
| `schedaffinitythreads` | 5 | `clock_gettime`, `clone`, `futex`, `gettid`, `sched_getaffinity`, `sched_setaffinity` | — | yes, exit [0] | — | multi-thread | keep | Chooses the CPUs of another thread. The owner moved that to slice 5 on 2026-12-27. |
| `schedgetattr` | later | `sched_getattr` | — | yes, exit [0] | — | — | keep | — |
| `schedparam` | later | `sched_get_priority_max`, `sched_get_priority_min`, `sched_getparam`, `sched_getscheduler`, `sched_rr_get_interval` | — | yes, exit [0] | — | — | keep | — |
| `schedprio` | later | `getpriority`, `sched_getparam`, `sched_getscheduler`, `sched_setparam`, `sched_setscheduler`, `setpriority` | — | yes, exit [0] | — | — | keep | — |
| `schedthread` | later | `clock_nanosleep`, `clone`, `futex`, `gettid`, `sched_getparam`, `sched_getscheduler` | — | yes, exit [0] | — | multi-thread | keep | — |
| `scmrightsfds` | 7 | `close`, `lseek`, `open`, `read`, `recvmsg`, `sendmsg`, `socketpair`, `unlink` | — | yes, exit [0] | — | — | keep | — |
| `seccompenforce` | later | `fork`, `getpid`, `prctl`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `seccompexec` | later | `close`, `fork`, `getppid`, `pipe`, `prctl`, `read`, `wait4` | — | yes, exit [0] | — | — | keep | Tests prctl(PR_SET_SECCOMP) and PR_SET_NO_NEW_PRIVS, which are already later. |
| `seekholedata` | 6 | `open`, `unlink` | — | yes, exit [0] | — | — | keep | Brought in by #5855 (`seekholedata`, `std-slice6-files-2`, `Due::With(Slice(6))`). |
| `seekholemap` | 6 | `close`, `fsync`, `ftruncate`, `lseek`, `mkdir`, `open`, `pipe`, `pwrite64`, `unlink` | — | yes, exit [0] | — | — | keep | Brought in by #5856 (`seekholemap`, `std-slice6-files-3`, `Due::With(Slice(6))`). |
| `selectnfds` | 5 | `pselect6` | — | yes, exit [0] | — | — | keep | Covered on main by `select` and `select-old` (`select.rs`). |
| `selecttimeout` | 5 | `clock_gettime`, `close`, `pipe`, `pselect6`, `rt_sigpending`, `rt_sigreturn`, `select`, `setitimer` | — | yes, exit [0] | — | — | keep | Covered on main by `select`, `select-old`, and `select-signals` (`select.rs`). |
| `selfhostnameresolve` | 3 | `close`, `fcntl`, `open`, `read`, `uname` | — | yes, exit [0] | — | — | keep | — |
| `selfraise` | 5 | `rt_sigreturn`, `tkill` | — | yes, exit [0] | — | — | keep | — |
| `semctlrange` | later | `semctl`, `semget` | — | yes, exit [0] | — | — | keep | — |
| `semgetnsems` | later | `semctl`, `semget` | — | yes, exit [0] | — | — | keep | — |
| `semtimedop` | later | `semctl`, `semget`, `semtimedop` | — | yes, exit [0] | — | — | keep | — |
| `sendfilebadf` | 6 | `close`, `mkdir`, `open`, `sendfile`, `unlink` | — | yes, exit [0] | — | — | keep | — |
| `setfsid` | 7 | `setfsgid`, `setfsuid` | — | yes, exit [0] | — | — | keep | — |
| `setgroupsroundtrip` | 7 | `getgroups`, `setgroups` | — | yes, exit [0] | — | — | keep | — |
| `setidthreadchurn` | 7 | `clock_gettime`, `clone`, `futex`, `gettid`, `rt_sigreturn`, `sched_yield`, `setresgid`, `tkill` | — | yes, exit [0] | — | multi-thread | keep | — |
| `setpgidparentgroup` | 5 | `fork`, `getpgid`, `setpgid`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `shared_buffer_mmap` | later | `clock_nanosleep`, `close`, `fork`, `ftruncate`, `futex`, `getpid`, `mkdir`, `open`, `stat`, `unlink`, `wait4` | `/dev/carrick/shm` | yes, exit [0] | — | — | keep | — |
| `sharedanonfutexfork` | 4 | `clock_gettime`, `clock_nanosleep`, `fork`, `futex`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `shmlinkat` | 6 | `close`, `fcntl`, `linkat`, `open`, `stat`, `unlink` | `/dev/shm/<name>` | yes, exit [0] | — | — | keep | — |
| `shmnestedfork` | 5 | `fork`, `getpid`, `kill`, `nanosleep`, `rt_sigreturn`, `rt_sigtimedwait`, `wait4` | — | yes, exit [0] | — | — | keep | Brought in by #5716 (`shmnestedfork`, `std-slice5-rest`, `Due::AlreadyIn(Slice(5))`). |
| `shmrdonly` | later | `close`, `fork`, `pipe`, `read`, `shmat`, `shmctl`, `shmget`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `sidecar_loopback_client` | later | `clock_nanosleep`, `close`, `connect`, `gettid`, `socket`, `tkill` | — | yes, exit [-11] | — | network, peer container (sidecar_loopback_server), shared network namespace | change | Aborts (-11 as PID 1) standalone because it expects to share a loopback network namespace with a running sidecar_loopback_server container. |
| `sidecar_loopback_isolated_client` | later | `clock_gettime`, `close`, `connect`, `getsockopt`, `ioctl`, `socket` | — | yes, exit [0] | — | network, peer container (sidecar_loopback_server) | change | Exits 0 standalone only because no peer sidecar_loopback_server exists; it is the negative half of the shared-loopback pair. |
| `sidecar_loopback_server` | later | `accept4`, `bind`, `listen`, `setsockopt`, `socket` | — | yes, exit [-999] | — | network, peer container (sidecar_loopback_client) | change | Times out listening on 127.0.0.1:5432 waiting for a sidecar_loopback_client peer. |
| `sigactionresetinfo` | 5 | `getpid`, `kill`, `rt_sigreturn` | — | yes, exit [0] | — | — | keep | Covered on main by `rt_sigaction-handler` (`rt_sigaction.rs`) and `frames` (`frames.rs`). |
| `sigbadstack` | 5 | `fork`, `tkill`, `wait4` | — | yes, exit [0] | — | — | keep | Covered on main by `sigframe` (`sigframe.rs`) and `sigaltstack-handler` (`sigaltstack.rs`). |
| `sigchld` | 5 | `clock_gettime`, `fork`, `rt_sigreturn`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `siginfo` | 5 | `getpid`, `getuid`, `kill`, `rt_sigreturn` | — | yes, exit [0] | — | — | keep | — |
| `siglongjmpaltstack` | 6 | `clock_gettime`, `close`, `fork`, `ftruncate`, `open`, `pipe`, `rt_sigreturn`, `setitimer`, `tkill`, `unlink`, `wait4` | — | yes, exit [0] | — | — | keep | Brought in by #5856 (`siglongjmpaltstack`, `std-slice6-files-4`, `Due::With(Slice(6))`). |
| `signalexit` | 5 | `fork`, `kill`, `nanosleep`, `pause`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `signalfd4` | 5 | `close`, `fcntl`, `signalfd4` | — | yes, exit [0] | — | — | keep | — |
| `signalfdread` | 5 | `close`, `read`, `signalfd4`, `tkill` | — | yes, exit [0] | — | — | keep | — |
| `signalcalls` | 5 | `getpid`, `kill`, `rt_sigpending`, `rt_sigreturn`, `rt_sigtimedwait`, `tkill` | — | yes, exit [0] | — | — | keep | The old carrick calls it `signals`. Slice 2 has a new one with that name. |
| `sigpairrace` | 5 | `fork`, `getpid`, `kill`, `nanosleep`, `pipe`, `read`, `rt_sigreturn`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `sigpipewrite` | 5 | `close`, `pipe`, `rt_sigreturn` | — | yes, exit [0] | — | — | keep | Covered on main by `sigpipe` and `sigpipe-threads` (`sigpipe.rs`). |
| `sigprofvdso` | later | `clock_gettime`, `clock_nanosleep`, `clone`, `futex`, `gettid`, `rt_sigreturn`, `setitimer`, `timer_create`, `timer_delete`, `timer_settime` | — | yes, exit [0] | no, exit [0]: sigprof_pc_in_text | dynamic libc (vDSO), multi-thread | keep | — |
| `sigqueueusr1` | 5 | `close`, `fork`, `getpid`, `getuid`, `nanosleep`, `pipe`, `read`, `rt_sigqueueinfo`, `rt_sigreturn`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `sigreenter` | 5 | `rt_sigreturn`, `tkill` | — | yes, exit [0] | — | — | keep | — |
| `sigstopjobcontrol` | 5 | `clock_gettime`, `clock_nanosleep`, `fork`, `kill`, `restart_syscall`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `sigsuspendxthread` | 5 | `clock_gettime`, `clock_nanosleep`, `clone`, `futex`, `getpid`, `gettid`, `rt_sigreturn`, `rt_sigsuspend`, `tgkill` | — | yes, exit [0] | — | multi-thread | keep | — |
| `sigtimedwaitintr` | 5 | `fork`, `getpid`, `kill`, `nanosleep`, `rt_sigreturn`, `rt_sigtimedwait`, `wait4` | — | yes, exit [0] | — | — | keep | Brought in by #5738 (`sigtimedwaitintr`, `std-slice5-timers`, `Due::AlreadyIn(Slice(5))`). |
| `sigunblockpending` | 5 | `fcntl`, `pipe`, `read`, `rt_sigreturn`, `tkill` | — | yes, exit [0] | — | — | keep | — |
| `sigwaitalarm` | 5 | `clock_gettime`, `fork`, `nanosleep`, `restart_syscall`, `rt_sigtimedwait`, `setitimer`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `sigwaitblock` | 5 | `clone`, `close`, `fork`, `futex`, `getpid`, `kill`, `nanosleep`, `pipe`, `read`, `rt_sigtimedwait`, `tkill`, `wait4` | — | yes, exit [0] | — | multi-thread | keep | Covered on main by `rt_sigtimedwait`, `rt_sigtimedwait-sleeps`, and `rt_sigtimedwait-open` (`rt_sigtimedwait.rs`). |
| `sigwaitmatrix` | 5 | `getpid`, `gettid`, `rt_sigpending`, `rt_sigqueueinfo`, `rt_sigreturn`, `rt_sigsuspend`, `rt_sigtimedwait`, `rt_tgsigqueueinfo`, `tkill` | — | yes, exit [0] | — | — | keep | — |
| `sigwaitthread` | 5 | `clock_nanosleep`, `clone`, `futex`, `getpid`, `gettid`, `kill`, `rt_sigtimedwait` | — | yes, exit [0] | — | multi-thread | keep | — |
| `sockbufreuseport` | 8 | `close`, `getsockopt`, `setsockopt`, `socket` | — | yes, exit [0] | — | network | keep | — |
| `socketcredmore` | 8 | `accept`, `bind`, `close`, `connect`, `fork`, `getegid`, `geteuid`, `getpid`, `getsockname`, `getsockopt`, `listen`, `pipe`, `prlimit64`, `read`, `recvfrom`, `sendto`, `setitimer`, `setsockopt`, `socket`, `socketpair`, `unlink`, `wait4` | — | yes, exit [0] | — | network | keep | — |
| `socketpartialsend` | 8 | `accept4`, `bind`, `clone`, `close`, `connect`, `fcntl`, `futex`, `getsockname`, `gettid`, `listen`, `recvfrom`, `sendmsg`, `sendto`, `setsockopt`, `socket` | — | yes, exit [-999] | — | network, multi-thread | change | Passes on real Linux (rc=0, all three booleans true) in 14.17 s, exceeding the 10 s runner timeout while sending 1 MiB in 16 KiB MSG_MORE chunks over a 4 KiB-SO_SNDBUF loopback socket. |
| `sockoptdomainproto` | 8 | `close`, `getsockopt`, `socket` | — | yes, exit [0] | — | network | keep | — |
| `sotimeo` | 7 | `close`, `recvfrom`, `sendto`, `setitimer`, `setsockopt`, `socketpair` | — | yes, exit [0] | — | — | keep | — |
| `spawnflagmatrix` | later | `clock_gettime`, `close`, `close_range`, `dup`, `dup2`, `dup3`, `fcntl`, `fork`, `fstat`, `getdents64`, `getpid`, `lstat`, `mkdir`, `nanosleep`, `open`, `openat`, `pipe2`, `prctl`, `read`, `readlink`, `restart_syscall`, `socket`, `unlinkat`, `wait4`, `waitid` | `/proc/<pid>/exe` | yes, exit [0] | — | — | keep | Tests prctl(PR_SET_NO_NEW_PRIVS), which is already later. |
| `splicematrix` | 7 | `close`, `fcntl`, `getpid`, `lseek`, `open`, `pipe2`, `read`, `socketpair`, `splice`, `tee`, `unlink`, `vmsplice` | — | yes, exit [0] | — | — | keep | — |
| `splicenetpoll` | 8 | `accept4`, `bind`, `clock_gettime`, `clock_nanosleep`, `clone`, `close`, `connect`, `epoll_create1`, `epoll_ctl`, `epoll_pwait`, `fcntl`, `futex`, `getsockname`, `gettid`, `listen`, `pipe2`, `read`, `setsockopt`, `socket`, `splice` | — | yes, exit [0] | — | network, multi-thread | keep | — |
| `splicepipe` | 6 | `close`, `lseek`, `open`, `pipe`, `read`, `splice` | — | yes, exit [0] | — | — | keep | — |
| `splicepipeempty` | later | `close`, `fork`, `nanosleep`, `open`, `pipe`, `pread64`, `splice`, `vmsplice`, `wait4` | — | yes, exit [0] | — | — | keep | Left slice 6 (owner, 31 December 2026): splice empty-pipe edge cases are deferred (#5822). |
| `spliceunixpoll` | 8 | `accept4`, `bind`, `clock_gettime`, `clock_nanosleep`, `clone`, `close`, `connect`, `epoll_create1`, `epoll_ctl`, `epoll_pwait`, `fcntl`, `futex`, `getpid`, `getsockname`, `gettid`, `listen`, `pipe2`, `read`, `setsockopt`, `socket`, `splice`, `unlink` | — | yes, exit [0] | — | network, multi-thread | keep | — |
| `stackgrowmain` | 4 | `clone`, `futex`, `gettid`, `prlimit64` | — | yes, exit [0] | — | multi-thread | keep | — |
| `statfdino` | 6 | `close`, `fstat`, `fsync`, `lstat`, `mkdir`, `open`, `rmdir`, `stat`, `symlink`, `unlink` | — | yes, exit [0] | — | — | keep | — |
| `statfslifetime` | later | `close`, `dup`, `fstatfs`, `memfd_create`, `memfd_secret`, `mknod`, `open`, `openat`, `pipe`, `recvmsg`, `sendmsg`, `socket`, `socketpair`, `statfs`, `unlink` | `/proc/<pid>/fd/<n>`, `/proc/version` | yes, exit [0] | — | — | keep | — |
| `streamdestmatrix` | 8 | `accept4`, `bind`, `clock_gettime`, `close`, `connect`, `getpeername`, `getsockname`, `getsockopt`, `listen`, `recvfrom`, `sendto`, `socket`, `socketpair` | — | yes, exit [0] | — | network | keep | — |
| `symlinkfollow` | 6 | `chmod`, `close`, `fstat`, `lstat`, `mknod`, `open`, `stat`, `symlink`, `umask`, `unlink` | — | yes, exit [0] | — | — | keep | — |
| `symlinkmknod` | 6 | `lstat`, `mkdir`, `mknod`, `rmdir`, `stat`, `symlink`, `umask`, `unlink` | — | yes, exit [0] | — | — | keep | — |
| `syncfilerange` | 6 | `close`, `mkdir`, `open`, `pipe`, `sync_file_range`, `unlink` | — | yes, exit [0] | — | — | keep | — |
| `syscallregpreserve` | 2 | — | — | yes, exit [0] | — | aarch64 | keep | Arm64 code read: no-op on x86-64 (aarch64_syscall_reg_probe_skipped=true); on arm64 checks x10/x12/x16/x18/nzcv/d0 across raw getpid svc #0 (slice 2). |
| `sysinfo` | 7 | `capget`, `getcpu`, `getpid`, `getpriority`, `getrandom`, `gettid`, `prctl`, `prlimit64`, `sched_getaffinity`, `sched_yield`, `sysinfo`, `umask`, `uname` | — | yes, exit [0] | — | — | keep | Highest calls are capget and getpriority (slice 7); prctl(PR_SET_NAME/PR_GET_NAME) is slice 3 and getcpu is slice 4. |
| `syslogstate` | later | `close`, `fcntl`, `fstat`, `open`, `read`, `setresuid`, `syslog` | `/proc/<pid>/status` | yes, exit [0] | — | — | keep | — |
| `sysvmsg` | later | `close`, `fcntl`, `fork`, `fstat`, `msgctl`, `msgget`, `msgrcv`, `msgsnd`, `open`, `read`, `wait4` | `/proc/sysvipc/msg` | yes, exit [0] | — | — | keep | — |
| `sysvmsgselect` | later | `msgctl`, `msgget`, `msgrcv`, `msgsnd`, `setitimer` | — | yes, exit [0] | — | — | keep | — |
| `sysvmsgwake` | later | `fork`, `msgctl`, `msgget`, `msgrcv`, `msgsnd`, `nanosleep`, `setitimer`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `sysvsem` | later | `clock_gettime`, `clock_nanosleep`, `clone`, `close`, `fcntl`, `fork`, `fstat`, `futex`, `gettid`, `kill`, `nanosleep`, `open`, `pipe`, `read`, `restart_syscall`, `rt_sigreturn`, `semctl`, `semget`, `semop`, `semtimedop`, `setuid`, `wait4` | `/proc/<pid>/stat`, `/proc/sysvipc/sem` | yes, exit [0] | — | multi-thread | keep | — |
| `sysvsemstat` | later | `getegid`, `geteuid`, `semctl`, `semget` | — | no, exit [0]: sem_nsems | — | — | change | output varies across 20 isolated runs: ["sem_nsems"] |
| `sysvshm` | later | `fork`, `remap_file_pages`, `rt_sigreturn`, `shmat`, `shmctl`, `shmdt`, `shmget`, `wait4` | — | yes, exit [0] | — | — | keep | Uses shmget/shmat/shmdt/shmctl (already later) alongside remap_file_pages. |
| `telemetrymap` | 6 | `clone`, `fstat`, `futex`, `gettid`, `mkdir`, `open`, `pread64`, `pwrite64` | — | yes, exit [0] | — | multi-thread | keep | Brought in by #5856 (`telemetrymap`, `std-slice6-files-3`, `Due::With(Slice(6))`). |
| `termiosbits` | 7 | `close`, `ioctl`, `open` | `/dev/ptmx`, `/dev/pts/<n>` | yes, exit [0] | — | — | keep | — |
| `termiosflow` | 7 | `close`, `ioctl`, `open`, `pipe` | `/dev/ptmx`, `/dev/pts/<n>` | yes, exit [0] | — | — | keep | — |
| `tgsigqueue` | 5 | `clock_gettime`, `getpid`, `gettid`, `rt_sigreturn`, `rt_tgsigqueueinfo` | — | yes, exit [0] | — | — | keep | Covered on main by `rt_sigqueueinfo` and `rt_sigqueueinfo-queue` (`rt_sigqueueinfo.rs`). |
| `threadbarrier` | 4 | `clone`, `futex` | — | yes, exit [0] | — | multi-thread | keep | — |
| `threadcommname` | 7 | `clock_nanosleep`, `clone`, `close`, `fcntl`, `fstat`, `futex`, `gettid`, `lseek`, `open`, `prctl`, `read` | `/proc/<pid>/task/<tid>/comm` | yes, exit [0] | — | multi-thread | keep | — |
| `threadrecycle` | 4 | `clone`, `futex` | — | yes, exit [0] | — | multi-thread | keep | — |
| `threadspawn` | 4 | `clone`, `futex`, `nanosleep` | — | yes, exit [0] | — | multi-thread | keep | — |
| `threadstatstate` | 5 | `clock_gettime`, `clock_nanosleep`, `clone`, `close`, `fcntl`, `fstat`, `futex`, `getpid`, `gettid`, `open`, `read` | `/proc/<pid>/stat`, `/proc/<pid>/task/<tid>/stat` | yes, exit [0] | — | multi-thread | keep | Covered on main by `proc_stat-threads` (`proc_stat.rs`). |
| `threadstatuscount` | 7 | `clock_nanosleep`, `clone`, `close`, `fcntl`, `fstat`, `futex`, `gettid`, `lseek`, `open`, `read` | `/proc/<pid>/status` | yes, exit [0] | — | multi-thread | keep | — |
| `timeclock` | 5 | `clock_getres`, `clock_gettime`, `clock_nanosleep`, `getrusage`, `nanosleep`, `times` | — | yes, exit [0] | — | — | keep | — |
| `timeextra` | later | `adjtimex`, `clock_getres`, `clock_gettime`, `clock_settime`, `times` | — | yes, exit [0] | — | — | keep | — |
| `timersettimeabs` | later | `clock_gettime`, `rt_sigreturn`, `timer_create`, `timer_delete`, `timer_settime` | — | yes, exit [0] | — | — | keep | — |
| `timeschildren` | 5 | `clock_gettime`, `fork`, `getpid`, `getrusage`, `times`, `wait4` | — | yes, exit [0] | yes, exit [0] | dynamic libc (vDSO) | keep | Highest call is times (slice 5) alongside getrusage (slice 4) and fork/wait4 (slice 2); strace hit the 20 s limit tracing its child CPU loop. |
| `tlbibroadcast` | 5 | `clone`, `futex` | — | yes, exit [0] | — | multi-thread | keep | — |
| `tlsswitch` | 4 | — | — | doesn't build | — | aarch64 | change | AArch64-only probe spawning threads (slice 4) and reading TPIDR_EL0 via mrs; build fails on x86-64. |
| `tmpfileatime` | 6 | `clock_gettime`, `clone`, `close`, `fcntl`, `fstat`, `futex`, `getdents64`, `gettid`, `lseek`, `memfd_create`, `mkdir`, `open`, `read`, `rmdir`, `stat`, `unlink`, `utimensat` | — | yes, exit [0] | — | multi-thread | keep | Brought in by #5856 (`tmpfileatime`, `std-slice6-files-3`, `Due::With(Slice(6))`). |
| `tmpfilewrite` | 6 | `clone`, `close`, `futex`, `gettid`, `lseek`, `open`, `read` | — | yes, exit [0] | — | multi-thread | keep | Brought in by #5856 (`tmpfilewrite`, `std-slice6-files-3`, `Due::With(Slice(6))`). |
| `traceexecstop` | later | `fork`, `kill`, `nanosleep`, `ptrace`, `restart_syscall`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `tty0state` | later | `dup`, `ioctl`, `open` | `/dev/tty0` | yes, exit [0] | — | — | keep | Opens /dev/tty0, the console of a machine, which no slice brings. ioctl(-1, 0xbeef1ead, 0) only checks for EBADF. |
| `ttyencoding` | 7 | `close`, `ioctl`, `open`, `pipe` | `/dev/ptmx`, `/dev/pts/<n>` | yes, exit [0] | — | — | keep | — |
| `udp_published_client` | later | `gettid`, `tkill` | — | yes, exit [-11] | — | peer container (udp_published_server), published UDP port | change | Aborts (-11 as PID 1) standalone because it needs a udp_published_server peer and a published bridge UDP port. |
| `udp_published_server` | later | `bind`, `gettid`, `recvfrom`, `setsockopt`, `socket`, `tkill` | — | yes, exit [-999] | — | network, peer container (udp_published_client), published UDP port | change | Times out waiting for UDP datagrams from an external udp_published_client peer. |
| `udpconnectunspec` | 8 | `close`, `connect`, `getpeername`, `socket` | — | yes, exit [0] | — | network | keep | — |
| `udplitesock` | 8 | `bind`, `close`, `getsockname`, `recvfrom`, `sendto`, `socket` | — | yes, exit [0] | — | network | keep | — |
| `udpreuseaddr` | 8 | `bind`, `close`, `setsockopt`, `socket` | — | yes, exit [0] | — | network | keep | — |
| `uffdpolicy` | later | `userfaultfd` | — | yes, exit [0] | — | — | keep | — |
| `unicodenorm` | 6 | `close`, `fcntl`, `getdents64`, `lstat`, `mkdir`, `open`, `rmdir`, `stat`, `umask`, `unlink` | — | yes, exit [0] | — | — | keep | Brought in by #5856 (`unicodenorm`, `std-slice6-files-3`, `Due::With(Slice(6))`). |
| `unlinkatbindmount` | 6 | `access`, `close`, `mkdir`, `open`, `unlink`, `unlinkat` | `/dev/shm`, `/dev/shm/<name>` | yes, exit [0] | — | — | keep | Brought in by #5856 (`unlinkatbindmount`, `std-slice6-files-3`, `Due::With(Slice(6))`). |
| `usernsisolation` | later | `close`, `fcntl`, `fork`, `fstat`, `open`, `read`, `unshare`, `wait4` | `/proc/<pid>/gid_map`, `/proc/<pid>/setgroups`, `/proc/<pid>/uid_map` | yes, exit [0] | — | — | keep | — |
| `usernsmap` | later | `close`, `fcntl`, `fstat`, `open`, `read` | `/proc/<pid>/gid_map`, `/proc/<pid>/setgroups`, `/proc/<pid>/status`, `/proc/<pid>/uid_map` | yes, exit [0] | — | — | keep | — |
| `usernswrite` | later | `close`, `fcntl`, `fstat`, `open`, `read` | `/proc/<pid>/gid_map`, `/proc/<pid>/uid_map` | yes, exit [0] | — | — | keep | — |
| `vdsogtod` | later | — | — | yes, exit [0] | yes, exit [0] | dynamic libc (vDSO) | keep | No slice in DESIGN.md 7 builds a vDSO; without one it reports gettimeofday_resolved=false. |
| `vdsosymbols` | later | — | — | yes, exit [0] | yes, exit [0] | dynamic libc (vDSO) | keep | No slice in DESIGN.md 7 builds a vDSO; checks whether a vDSO is present and what symbols it exports. |
| `vforkexecthread` | 4 | `clock_nanosleep`, `clone`, `futex`, `gettid`, `nanosleep`, `wait4` | — | yes, exit [0] | — | multi-thread | keep | — |
| `vforkpid` | 5 | `clone`, `getpid`, `kill`, `rt_sigreturn`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `vforkvmshare` | 4 | `clone`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `vfs_mount_rw` | 6 | `close`, `fcntl`, `fstat`, `getdents64`, `link`, `lseek`, `open`, `read`, `rename`, `unlink` | `/dev`, `/dev/shm/<name>` | yes, exit [0] | — | — | keep | — |
| `vmsplicepipe` | later | `close`, `pipe`, `read`, `vmsplice` | — | yes, exit [0] | — | — | keep | Left slice 6 (owner, 31 December 2026): vmsplice is deferred (#5822). |
| `waitexitstorm` | 2 | `fork`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `waitidcputime` | 5 | `clock_nanosleep`, `fork`, `getrusage`, `restart_syscall`, `wait4`, `waitid` | — | yes, exit [0] | — | — | keep | Asks for the processor time of an ended child. The owner moved that to slice 5 on 2026-12-27. |
| `waitidsiuid` | 7 | `clock_gettime`, `close`, `fork`, `geteuid`, `getuid`, `pipe2`, `read`, `setresuid`, `waitid` | — | yes, exit [0] | — | — | keep | — |
| `waitidspec` | 5 | `fork`, `kill`, `nanosleep`, `pause`, `waitid` | — | yes, exit [0] | — | — | keep | Brought in by #5716 (`waitidspec`, `std-slice5-rest`, `Due::AlreadyIn(Slice(5))`). |
| `waitpgid` | 2 | `wait4` | — | yes, exit [0] | — | — | leave | Written anew from the manual pages: `wait4` in `crates/carrick-ladder/programs`. |
| `waitrestart` | 5 | `close`, `fork`, `pipe`, `read`, `rt_sigreturn`, `setitimer`, `wait4` | — | yes, exit [0] | — | — | keep | Covered on main by `cut_short` (`cut_short.rs`) and `handler_helps` (`handler_helps.rs`). |
| `waitsiblingsigchld` | 5 | `fork`, `nanosleep`, `rt_sigreturn`, `wait4` | — | yes, exit [0] | — | — | keep | Brought in by #5631 (`waitsiblingsigchld`, `crates/carrick-ladder/programs/waitsiblingsigchld.rs`, `Due::AlreadyIn(Slice(5))`). |
| `windowcoherence` | 5 | — | — | doesn't build | — | — | change | Installs SIGSEGV/SIGBUS sigaction handlers alongside pthread_create and madvise (slice 5); fails to compile on x86-64 due to mcontext_t.pc. |
| `writeseek` | 6 | `close`, `fstat`, `getpid`, `lseek`, `open`, `prlimit64`, `read`, `unlink` | — | yes, exit [0] | — | — | keep | Brought in by #5856 (`writeseek`, `std-slice6-files-3`, `Due::With(Slice(6))`). |
| `writevpartial` | 7 | `close`, `fcntl`, `socketpair`, `writev` | — | yes, exit [0] | — | — | keep | — |
| `xprocsigign` | 5 | `clock_nanosleep`, `fork`, `getpid`, `kill`, `restart_syscall`, `wait4` | — | yes, exit [0] | — | — | keep | — |
| `xsignal` | 5 | `close`, `fork`, `getppid`, `kill`, `nanosleep`, `pipe`, `read`, `restart_syscall`, `rt_sigreturn`, `wait4` | — | yes, exit [0] | — | — | keep | Covered on main by `who_sent` (`who_sent.rs`, child sends `SIGUSR1` to parent) and `cuts-masks` (`cuts.rs`). |
| `xthreadsig` | 5 | `clone`, `futex`, `nanosleep`, `rt_sigreturn`, `tkill` | — | yes, exit [0] | — | multi-thread | keep | — |
| `zerolenio` | 6 | `close`, `mkdir`, `open`, `pread64`, `pwrite64`, `pwritev`, `unlink` | — | yes, exit [0] | — | — | keep | Brought in by #5855 (`zerolenio`, `std-slice6-files-2`, `Due::With(Slice(6))`). |
