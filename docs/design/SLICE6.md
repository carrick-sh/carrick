# Building slice 6: files that can be written

**The plan for slice 6** (#5819). The rules for every piece are in `SLICES.md`. "D4.11" is section 4.11 of `DESIGN.md`. How the trees work inside is the plan on #5439, and this page doesn't repeat it: it says what is built, in which order, and when a piece is done.

**What it stands on.** `main` at `e4bd2654fc` (31 December 2026). Slices 3, 4 and 5 are there, but for the last landings of slice 5.

**How far to trust a statement:**

| Mark | What it means |
|---|---|
| *(code)* | Read in the code at that commit |
| *(record)* | A program of the ladder asks it, and its record from real Linux is in the tree or in an open pull request |
| *(asked once)* | Asked by hand in Docker, on Linux 6.12 on x86-64. **No record yet, and nobody has asked arm64.** Section 7 has them |
| *(traced)* | Seen in a trace of a program on real Linux |
| *(inferred)* | Concluded, and nobody has tried it |

No signature of a piece that isn't built has been compiled. 6.1 does that.

## 1. What will work

**A container has a root that its programs can change.** They make, write, rename and delete files, also those that came with the image, and the image itself never changes. An embedder can mount a tree in memory over any path, and always says its limit, or that there is none.

**The demonstration is a shell session on a distribution's image.** It gives the same output as in Docker, on KVM and on a Mac:

- BusyBox `sh` with pipelines, here-documents and redirections into files,
- `dash`, coreutils, `find`, `sort` with temporary files, and `tar`, which also change, rename and delete files that come from the image.

It has no terminal (slice 7) and no network (slice 8).

**Not in this slice:** shared host folders (slice 9), an embedder's own file system, trees on a disk, names and data that are written back later, and terminals. D4.11 says what this slice mustn't rule out for them.

## 2. What is new

1. **One interface for every tree.** Today a `Node` is one of two things, and several places ask which *(code)*. After 6.1 nobody outside `carrick-files` may ask, and a test refuses it.
2. **Names that change.** Until now a name that was found stayed. Now an open meets a remove, a list meets a rename, and two folders can move into each other.
3. **Files that change their length.** Until now a page of a file was right for ever. Now a cut takes pages away that programs have mapped. This is the largest change to code that is there.
4. **Memory that belongs to no program.** Ending a program frees none of its files. So a write that finds no memory hears "no space left", and all files in memory together take at most 7/8 of the machine's (owner, 31 December 2026).
5. **A tree over a tree.** A container's root is memory over its image, and the first write copies a file up.

## 3. The pieces

### 3.1 The table

What has landed stands on #5819, not here.

| Piece | What | Needs landed first |
|---|---|---|
| **6.0** | The yardstick: records of the slice's programs, on a tmpfs and on Docker's root | – |
| **6.1** | The trait `Tree`, with images and made-up trees behind it | – |
| **6.2** | Names in memory: make, find, list, open, remove, rename | 6.1, and its model |
| **6.3** | Data in memory: length, read, write, cut, limit, mappings | 6.1, and its models |
| **6.4** | Mounts at the launch, `/dev` and `/dev/shm`, and Linux's calls on a tmpfs | 6.2, 6.3 |
| **6.5** | Second names: Linux's `rename`, `link` and `symlink` with their relatives | 6.4 |
| **6.6** | A container's root: memory over an image | 6.4; its renames need 6.5 |
| **6.7** | Files that are more than bytes: pipes with a name, device nodes, `flock`, extended attributes | 6.4 |
| **6.8** | Data from file to file: `sendfile`, `splice`, `copy_file_range`, and the small rest | 6.4 |
| **6.9** | The shell session | 6.6, 6.7, 6.8 |
| **6.10** | The stress with files, the exact counts, and Docker | 6.6 |

**The longest chain** is 6.1, 6.3, 6.4, 6.5, 6.6, 6.9. So 6.2 and 6.3 are built side by side, and so are 6.7 and 6.8 beside 6.5 and 6.6. The session needs all of them: `cat`, `cp` and `install` call `copy_file_range`, and `ls -l` and `cp` list extended attributes *(traced, Debian)*. The scenarios of 6.10 are written while the kernel can't run them yet, because real Linux can.

**Files.** No two pieces that are in progress together edit the same file:

| Piece | Where |
|---|---|
| **6.1** | `carrick-files`; the places in `carrick-guest-linux` that ask for the kind: `attributes.rs`, `open.rs`, `file_systems.rs`, `node.rs` |
| **6.2** | `carrick-files`, a module of its own for names |
| **6.3** | `carrick-mem`, and one module in `carrick-files` that joins a file to its object |
| **6.4** | `carrick-linux` (the builder and the launch), `carrick-guest-linux` |
| **6.5, 6.8** | `carrick-guest-linux`, each with files of its own |
| **6.7** | `carrick-guest-linux`; the image's format in `carrick-files` and in what packs an image; the core, if the wait of a pipe with a name needs something there. Its plan says so before it begins, because 6.6 is in `carrick-files` too |
| **6.6** | `carrick-files`, a module of its own for layers |

6.4 gives every call of this slice its arm in `door.rs`, so that the pieces after it needn't edit that file.

### 3.2 Which programs run after which piece

Sorted by the calls and files that they ask for *(traced)*. A program can still need something that no trace shows, and then it moves.

| Piece | Programs |
|---|---|
| **6.4** | `aliassize`, `clonefilesexec`, `clonefileshare`, `cluster10errno`, `coredumpbit`, `fallocatebig`, `fchmoddir`, `fdio`, `fdstat`, `fgetflcreate`, `fileaccessmode`, `forkfault`, `forkfiletable`, `forkreadexitcow`, `forkshared`, `fsetfl`, `fstatatflags`, `futexghost`, `futexpingpong`, `futexshare`, `futexsharedalias`, `futexsharedto`, `futexwakecount`, `hostreadunmap`, `iovecedge`, `ltpcheckpoint`, `ltpcheckpointexec`, `memfdcreate`, `memfdsharedcoherence`, `memflagmatrix`, `memmap`, `mincoreedge`, `mkdirsetgid`, `mmapdevzero`, `mmapexecshared`, `mmapfile`, `mmapfileforkwriteback`, `mmapfileshare_mt`, `mmapmunmap`, `mmapprivatefiletrack`, `mmapprivfile`, `mremapfixedshared`, `mremapmove`, `mremapsharedshrink`, `msyncalign`, `nativeprefixwrite`, `oappendroundtrip`, `odirectory`, `openexcldir`, `otmpfileforkexec`, `patherrno`, `pathnonutf8`, `pipeextra`, `preadspecial`, `preadvwronly`, `protnonesyscall`, `readpasteof`, `readwronly`, `roreadwrite`, `seekholedata`, `seekholemap`, `siglongjmpaltstack`, `telemetrymap`, `tmpfileatime`, `tmpfilewrite`, `unicodenorm`, `unlinkatbindmount`, `writeseek`, `zerolenio` |
| **6.5** | `chmodfollowsymlink`, `dentrycache`, `dirops`, `dirrenamecache`, `fsescapeguard`, `fsmeta`, `lchownsymlink`, `linkatflag`, `lutimesym`, `namei_escape`, `openbrokensymlinkcreate`, `openeloop`, `overlaysymlink`, `shmlinkat`, `statfdino`, `vfs_mount_rw` |
| **6.7** | `fifoepolleof`, `fifoforkeof`, `fifonode`, `fifoopenmatrix`, `flocklock`, `legacyfs`, `lxattr`, `mknoddevnode`, `symlinkfollow`, `symlinkmknod` |
| **6.8** | `archiveflagmatrix`, `copyrangeflags`, `mem`, `opathfd`, `pathflagmatrix`, `sendfilebadf`, `splicepipe`, `syncfilerange` |

**All of them run twice:** on a tmpfs, and on a container's root. 6.6 does that for the programs of 6.4 and 6.5. Those of 6.7 and 6.8 run on both trees with their own piece, or with 6.6 if that lands later. The answers may differ only where Linux's do.

Six programs have left the slice (owner, 31 December 2026), each with an issue: `vmsplicepipe` and `splicepipeempty` (#5822), `preadv2flags` (#5823), `openat2valid` (#5824), `memfdsealmatrix` (#5825), `renameexchange` (#5826).

### 3.3 The rule for what isn't written yet

As in the slices before: an unwritten case of a call answers ENOSYS and counts as `UnknownCall`. No program of the list and no program of the session may cause one, and the runner checks that. **What a tree can't do is something else:** then the program gets what Linux says on a file system that can't, and `Can` decides it.

---

### 6.0 The yardstick

- Each program of 3.2 is written in the ladder's way, with facts that say `Due::With(Slice(6))`, and gets its records from both CPUs.
- It runs on a tmpfs, and in a root that can be written. For the second, a case says in its facts that it writes there, and why (#5813). Such a case never runs without Docker.
- Three need a change first: `dentrycache` and `pathflagmatrix` end in a crash on real Linux, and `nativeprefixwrite` wants a folder from its harness.
- New programs ask what section 7 lists.

**Done when** every program of the list has its records, and the table of section 7 is empty or says why not.

### 6.1 The trait

One trait `Tree` with the halves of D4.11, `Can` and `custody`. New against D4.11, from the plan on #5439:

- **The look.** A personality gets one look inside each hold that opens or changes a name. It sees what is there now, and may refuse. It takes no memory, never waits, and hears which entry it is by a number that a rename keeps.
- **A place in each record** for something of a personality's, so that nobody keeps a map by file number.
- **`make` opens what is there already,** in the same hold.
- **A node counts who uses the file,** so that a file without a name lives until its last user goes.

**Done when** images and made-up trees are behind it, trees that can't be written say "read-only", slice 3's exact counts are what they were, and D4.11 says that the upper half of a layer keeps its marks in memory. *Planted:* somebody outside `carrick-files` asks for the kind.

### 6.2 Names in memory

One short lock for all names of a tree. Each change is one hold, a rename between two folders too. A folder that gets another folder above it goes through a sleeping turn first, so that no two can move into each other.

**Before the code:** the hold of a rename, counted with the largest folder and names that differ only at their end, is at most 6,000 steps. And a loom model of a rename beside a look-up, a list and a remove, and of two folders that move into each other.

**Done when**, with a toy personality, 2,000 rounds of make, rename and remove leave exactly as much as 1,000; a list shows each name that stays exactly once, whatever comes and goes; memory may be missing at each place; and the end of a whole tree goes in portions. *Planted:* a rename in two holds; no turn for folders; the look before the hold; a removed folder takes a name; "it's there" and the open are two holds.

### 6.3 Data in memory

The length and the pages of a file have one owner, its `MemObject`. Reads, writes, mappings and cuts all look there. A page of a file that can be cut stands in no memory's own list, only in its page table.

**Before the code:** two loom models, one of a cut beside a touch, a fork, a new mapping and the end of the last one; the other of a private copy, a cut and a fork, after which the file grows again. And a trial that pages can stand only in the page table, which is the first commit. If the trial fails, the plan is changed first, and somebody else reads it.

**Done when** two threads that write lines at the end lose none; a cut takes away what others have mapped, and a file that grows again shows zeros; a full tree says how much was written, then "no room", and has room again after a file has gone; a kill ends a long write between two pages; and data is copied once.

**Two more things belong to it:**

- **All files in memory together take at most 7/8 of the machine's memory** (owner, 31 December 2026). Done when two trees without a limit fill it together, the write hears "no space left", and a program can still start. *Planted:* each tree has the 7/8 for itself.
- **A page of such a file may be run as a program,** also right after it was written. Its new bytes are published to the instructions of every CPU before the page may run, as `carrick-mem` does it for a copied page. *Planted:* they aren't. On arm64 a program shows it.

**No hole is made in the middle of a file.** No program of the list asks for one: they only keep room *(their source)*. So `Can` says that a tree in memory can't, and `docs/linux.md` says it too, because a tmpfs can.

*Planted for the rest:* the length grows before the bytes are in; a cut that forgets the mappings; the turn goes back before the flush; a fork that doesn't ask at its end; a copy that comes back; the rest of the old last page isn't cleared; a page that isn't counted.

### 6.4 Mounts at the launch, and Linux's calls on a tmpfs

- **The builder gets `mount`.** An embedder says the path and the limit, or that there is none. Nothing leaves it open.
- **Linux's part mounts `/dev` and `/dev/shm` itself,** each with a limit. `/dev/zero`, `/dev/full` and `/dev/urandom` come beside `/dev/null`.
- **The calls:** `open` with `O_CREAT`, `O_EXCL`, `O_TRUNC`, `O_APPEND` and `O_TMPFILE`; `unlink`, `mkdir`, `rmdir`, `truncate`, `pwrite64` and `pwritev`, `preadv`, `fallocate`, `msync`, `fsync`, `fadvise64`, `memfd_create`, and what changes rights, owner and times, each with its relatives.
- **A file of `memfd_create` is in no mount.** It has no limit of its own, counts for the container, and falls under the 7/8.
- **`statfs` tells the truth,** also without a limit: then it says what the container can still get. Linux says 0 there, and `apt` refuses to download. A difference on purpose, for `docs/linux.md` (owner, 31 December 2026).
- **`execve` of a file in a tree in memory,** which a program may have written a moment ago. *Planted:* it runs the bytes of before.
- A program file that is running can't be opened for writing, and one that is open for writing can't be run.
- `poll` finds a plain file always ready (left over from slice 5).

**Done when** the programs of 6.4 in 3.2 agree with their records on a tmpfs, with no `UnknownCall`. *Planted:* `O_EXCL` that opens what is there; `O_APPEND` that takes the end before its turn; `statfs` without a limit that says 0; a mount without its limit.

### 6.5 Second names

`rename`, `link` and `symlink` with their relatives. A file ends with its last name and its last user. `RENAME_NOREPLACE` is here, and `RENAME_EXCHANGE` isn't (#5826).

**Done when** its programs agree with their records on a tmpfs. *Planted:* a rename that replaces and lets go of the open file; a link that counts for the name and not for the file; a folder put below itself.

### 6.6 A container's root

A tree of its own kind: memory above, any tree below. It holds only what differs.

- **The first open for writing copies a file up,** one copy at a time for each file, and the others wait. If the limit ends it, nothing has changed. The steps are below.
- **The file's number stays,** and whoever had it open reads the new bytes *(record, #5813)*.
- **A folder from the image may get another name.** Docker allows it on some machines and says EXDEV on others *(record, #5813)*.
- **What earlier slices left for it:** each container has its own name and its own `/etc/hostname`, `/etc/hosts` and `/etc/resolv.conf`; and a working folder that isn't there is made, as Docker does.
- **It counts for the container,** and has no limit unless somebody sets one.

**Done when** the programs of 6.4 and 6.5 agree with their records from Docker's root, `copyup` too; an image is the same, byte for byte, after a run; and two containers of one image don't see each other's changes. *Planted:* a folder that was removed and made again shows the image's names; two threads that write first, and one copy is lost; a write that goes into the image; a copy that isn't counted.

**How a file of the image gets bytes of its own.** This comes before its code. The code is in `carrick-files/src/first_open.rs`, and the model in `carrick-files/tests/model/a_first_write.rs` runs it.

**The copy comes with the open for writing,** as on Linux, and not with the first write. So whoever has a descriptor that may write has the file's own bytes. A write, `ftruncate`, `fallocate` and a mapping through it never take the turn and never copy. A mapping finds the right bytes by one look.

*Who goes this way:*

| | Copies |
|---|---|
| `open` with `O_WRONLY` or `O_RDWR`, also with `O_CREAT` that finds the file, and also of `/proc/self/fd/N`, whatever that one may do | the whole file |
| `open` with `O_TRUNC`, also with `O_RDONLY`; `truncate` by a path | only what stays: with `O_TRUNC`, nothing |
| `open` only for reading, `O_RDONLY` with `O_CREAT`, `O_PATH`, access mode 3, `access` with `W_OK` | nothing *(asked once)* |
| an open or a `truncate` that is refused: EMFILE, EACCES, EEXIST, ENOTDIR, ETXTBSY, EROFS, EINVAL for a length | nothing *(asked once, but for EROFS)* |
| a device, a pipe with a name, a folder, a link | never: only files have bytes |
| `chmod`, `chown`, `utimes`, `link`, `rename` | no bytes. Linux copies them here too: section 7 |

So the order of an open is: its flags and the path's text, the descriptor's number, the walk, all checks, the memory for the open file's record, and then the copy. **Only the copy itself can fail there, and nothing after it.** Otherwise an open with `O_TRUNC` would say ENOMEM, and the file would be empty. An open may now hear ENOSPC, ENOMEM and EIO, and a kill ends it. A file that is made in the layer has its own bytes, none yet, from the hold on that makes it. So it never goes this way.

1. *Kept first.* The open keeps the file, and has nobody's turn then. If `O_CREAT` finds the file, the folder's turn has ended before. The folder's turn and the copy's are at one level (`NameL`), so nobody can have both: that doesn't compile. From here on the file's name may go. The open still has the file, and copies it.
2. *A short look.* Whoever finds that the file has bytes of its own is done, and never takes the turn.
3. *The turn.* It's a lock of a kind that we have (`Mutex`, at `NameL`): in order, and a kill ends the wait. Whoever has to copy brings one, and a hold puts it into the file's record or finds the one that is there. In the turn they look once more. So whoever has waited copies nothing again.
4. *The copy.* First comes **all that step 5 needs memory for**. Then they copy page by page into an object that nobody else knows, and take the room of each page as it comes. So a copy that fails in the middle has had some room for a moment, and somebody else may hear meanwhile that there is none. A write does the same. No short lock is held for that. After each page they pause and look for a kill. A page of the image may have to come from the host, and a kill ends that wait too.
5. *One hold of the tree's lock (`TreeL`) puts the finished object in.* With that the file has its bytes and its length. Nobody can see one without the other. The turn leaves the record in the same hold: whoever still has it finds the bytes in step 3. **The hold writes back nothing that somebody has read before it.** Who may open the file, its times and its names may have changed during the copy, and they stay as they are then.
6. *The turn is over.* Only then does anybody ask for the turn at the length (`SizeL`), which belongs to the new object. From there on all is as in a tree in memory.

- **The times:** the clock is asked in the hold of step 5. A cut sets both. An open without one sets only the time of the last change, and only if the layer has changed nothing about the file before. **That is asked in this hold too:** a `chmod` may come during the copy. After a `chmod`, a `link` or a `rename` the open changes no time, and neither does a second open *(asked once)*.
- **Who owns the length:** as long as the file has no bytes of its own, nobody changes its length without the turn of step 3. Once it has some, `SizeL` is the owner.
- **A cut copies only what stays,** and a cut to nothing copies nothing. If it ends inside of a page, that page is copied up to there, and the rest of it is zeros. So is what lies behind the end of the file in its last page: nobody copies that from the image.
- **A cut's look** comes in a hold of the object that is still private, just before step 5. What it sees can't change in between, because of the rule about the length. It says that nobody has *this object* mapped. Mappings of the image's pages stay the image's, and nobody counts those. If the look refuses, all goes as if step 4 had failed.
- **If step 4 fails,** step 5 never comes. That may be for lack of room or of a frame, because the host can't read a page, or by a kill. The half copy and its room go, the turn is over, the file is as in the image, and whoever wanted to open it hears why, no longer keeps it, and their number is free. The next one gets the turn and tries for itself.
- **Whoever reads, looks, maps or closes waits for nobody here.** A read finds out once where the bytes are. A descriptor that was opened for reading before the copy finds the new bytes at its next read *(record: `copyup`)*.
- **A mapping finds the file's own bytes if it has some, and the image's pages otherwise.** It looks once, when it's made. So it agrees with every write, if somebody had opened the file for writing before *(asked once)*. One from before that keeps the image's pages *(record: `copyup`)*.
- **The last one who closes the file** leaves its own bytes there as long as the file has a name, also if nobody has written a byte. Without a name they go in that same hold.
- **What a hold takes out goes after it:** an old turn, the bytes of a file without a name.
- **Whoever writes, cuts or maps for writing has asked for the file's own bytes before.** The tree says so in a method of its own without a body, so no tree can leave it out. A file without its own bytes there is a fault of the kernel, and stops it. So every way to a descriptor that may write goes through one place in the code. A test takes each line of the table above, and writes then or hears EBADF.

*Open until a program's root is a layer:* `write`, `truncate` and `ftruncate` are built, but they have only met a tree in memory, and a mapping for writing isn't built yet. No program's root is a layer before commit 8. So the test of the table comes with commit 8. **Until then no program has gone through any of these:**
- `O_WRONLY` and `O_RDWR` of a file of the image, the same with `O_CREAT` that finds it, and through `/proc/self/fd/N`
- `O_TRUNC` of a file of the image, with `O_RDONLY` too, and `truncate` by a path
- what copies nothing: `O_RDONLY`, `O_RDONLY` with `O_CREAT`, `O_PATH`, access mode 3, and `access` with `W_OK`
- the refusals: EMFILE, EACCES, EEXIST, ENOTDIR, ETXTBSY, EROFS, and EINVAL for a length
- a device, a pipe with a name, a folder and a link in the image
- `chmod`, `chown`, `utimes`, `link` and `rename` of a file of the image

What the tree does for them has its tests and its model in `carrick-files`. Of the calls, only one thing is tested, on a tree in memory: an open with `O_TRUNC` that hears ENOMEM leaves the file as it was.

*Planted:* an open for writing that doesn't copy; a refused open that copies; the open file's record comes last, and there is no memory for it; step 5 sets the time though a `chmod` has come during the copy; a mapping that takes the image's pages though the file has its own bytes; the turn goes before the bytes come; step 5 writes back what was read before; whoever has waited copies again; a half copy stays with its room; the last user takes the bytes along; and those of the sketch from before.

*Four mistakes of the sketch can't happen in the code,* so nobody plants them:
- A failed copy keeps the turn. The turn is a lock that only a closure has, and it's back when that ends, however it ends.
- The copy is put in too early. Whoever copies gives the finished object back, and only then does step 5 have something to put in.
- The bytes come before the length. The file's length is asked of its bytes, and the record has none of its own beside them.
- A refused open keeps the file. What keeps it belongs to the open, and goes with it, however it ends.

**How a name moves in a container's root.** This comes before its code too. The steps run as a sketch in `carrick-files/tests/model/layers.rs`, and its meetings are in `a_folder_over_another.rs` and `a_file_is_kept.rs` beside it. The code goes to the layer's other names, in `carrick-files/src/over.rs`, which comes with #5948. The scenarios run that then.

*Nothing new waits, wakes or locks.* There are the same two as in a tree in memory (`names.rs`): a sleeping turn for folders that move, in order, with a wait that a kill ends, and one short lock for all names of the layer. The layer owns both, and the image owns nothing that changes.

*The order of the locks:* the turn is at `NameL` (10), the names' lock at `TreeL` (53), and the last one is at `ObjectL` (60), for what a removed folder leaves. Nobody asks for the turn under the names' lock: that doesn't compile. What the image says of a file is asked before both, at `PositionL` (8), and that may wait for the host. In the names' lock only what `Frozen` has is asked: how many names a folder has, and what is above it. Those answers come from the image's list of names, which is in memory. They get no token (`At`), so they can neither lock nor wait.

1. *Before any hold* the image says what it has by both names, and what it says of both folders. That never changes, so nobody has to ask again. Then comes all memory, as if everything had to be written down: see below.
2. *One hold of the names' lock does all of it.* Both folders are there (if not, ENOENT). The old name leads somewhere. If that's a folder and the turn isn't theirs, the hold ends here, and nobody has looked. What has the new name now is found. The personality looks, once. **If both names lead to the same file, that's all:** nothing changes, and the program hears 0. Then a folder that has names, in the image or in the layer, isn't replaced. What had the new name loses it, the old name goes, and the new one leads to the same entry and the same file. The times of both folders and of what has moved are set. So are the folders' links: a folder that moves takes one from the folder that it leaves and gives one to the other, and a folder that is replaced takes one too.
3. *A folder goes through the turn first.* In it they climb from the target to the top, a few folders in each hold: if the one that moves is on the way, it would be below itself. What is above a folder that the layer knows nothing of, the image says, and it has that in memory: the host is never asked there. Between two holds they pause and look for a kill. Then comes step 2. While somebody has the turn no folder gets another one above it, so what the climb has seen stays right. One that was removed meanwhile is ENOENT in step 2.

- **No byte is copied, and nothing below a folder is touched.** A folder of the image keeps its number, and the image's names are found by that. Only where it is and what it's called is the layer's from then on. So `..` and `getcwd` ask the layer first.
- **The old name of an image stays as "gone",** and the new name of a folder or a file is the layer's. **If something gets back to where the image has it, its entry stays and covers the image's name,** as the entry of any other file there does. Nobody takes it out. So the next removal turns it into "gone" in its place and needs no memory, also one that somebody has prepared for later by a name of the layer's own. Only its place in a list is another one: at the end.
- **A name that was taken over counts once:** it's one of the layer's, and covers one of the image's. A folder's names are the layer's and those of the image that nothing covers. "Gone" covers one too, and is no name.
- **Whoever has open what moves** keeps the same record, notes and bytes. The entry's number stays too, so a look by it finds the new place, and a removal that somebody has prepared for later takes the new name away.
- **The place in a list:** a name that was there and gets another file keeps its place, also one in the image's half. One that was gone, or is new, comes to the end. Otherwise whoever lists the folder meanwhile could find a file twice, or miss a name that was there all the time. The code has only the second half of that today, so an entry has to say which place it has: the image's, or a mark of its own.
- **A rename over the only name of an open file** leaves its bytes and its record alone, with 0 links, in the hold. The last one who has it open takes both out of the maps in a hold of their own, at a drain point, and frees them after it. If nobody has it open, the rename takes them out in its own hold, and frees them after that.
- **A last name goes without memory.** A file of the image that has moved is removed by a name that the image knows nothing of, and perhaps at a drain point. So what "this one has gone" needs has to be there by then, and for a folder also what its end needs. **This room belongs to the name, and not to the record:** whoever gives a file of the image a name of the layer's own brings it, and puts it into the file's record if there is none yet. Only a rename and a second name do that. A record comes in many more ways, such as a write, a change of rights, or something new in a folder, and none of those has to know of this. As long as a file has only names of the image, each removal brings its own room, as today. `check()` asks for it in each test: **whoever has a name of the layer's own has a record of the layer's own,** and one for a file of the image has that room.
- **Room in the hold:** measured with names of 250 bytes, and scaled up to the largest folder, a name that goes is at most 1,146 steps and one that comes 1,158. A rename over another name is two of the first kind and one of the second, with one look: about 3,500 of 6,000. That's a sum of parts, and nobody has counted a rename yet. That test comes first, before the calls use it. **If it says more than 6,000,** the records of the two folders above come in a hold before. The caller names these folders, so they can't become others, and a record that says the same as the image changes nothing. If a folder has gone meanwhile, that is ENOENT as always. So the test counts both: the hold with these records to make, and the one without. Whoever renames doesn't keep what is replaced: that would put another record into the hold instead, and for a folder more than one. If it isn't enough, the design comes back here, and the limit stays.
- **What counts for the container:** each record, each "gone", and the room that waits with them.

*Who hears what:* without memory ENOMEM, and nothing has changed. A kill in the turn or in the climb, and nothing has changed. To swap two names isn't in this slice (#5826). On Docker's root a folder of the image says EXDEV on some machines and moves on others. Here it always moves, and `docs/linux.md` says so.

*What can go wrong, and who notices.* These are planted in the sketch already, and go over to the code: two folders move into each other without the turn; the climb stops at the image, or goes up where the image has the folder; the hold doesn't ask whether the old folder, or the new one, is still there; a folder is replaced though the image or the layer has names in it; a name that was gone gets its old place, and one that was taken a new one; who waits and who comes have two records after a rename; a file that was replaced is still found. New with the code:
- A rename is two holds. Somebody finds neither name.
- A folder in which something was made is renamed, and the room for its end doesn't come, because it has a record already. Then its last name goes at a drain point, without memory.
- The entry goes as a file comes back to where the image has it. *Test:* there and back, and then a removal for later while there is no memory.
- Two names of one file: a rename from one to the other takes the old one away.
- A folder moves, and the links of the folders above stay as they were. The same if it replaces another one.
- A name that was taken over counts as one of the layer's, and doesn't cover the image's: an empty folder can't be removed.
- The entry gets a new number: a removal for later takes nothing away. *Model:* a rename beside such a removal.
- The rename doesn't count as a change, so an open for writing in the middle of a copy brings its time. *Model:* a rename in the middle of a copy.
- The climb goes on after a kill.
- A "gone" counts twice, or not at all, once something has moved back: the folder can't be removed, or goes with a name in it.

*Left out here:* second names (`link`) have their own piece before this one. It's the first that brings the room for a last name. Letters that count as the same aren't in a layer yet.

### 6.7 Files that are more than bytes

Pipes with a name use the pipe that is there. An `open` that waits for the other end is a wait like any other and has its place in slice 5's table of waits. `flock` belongs to the open file and ends with it. Extended attributes also come from the image, so its format gets a new version.

**A new wait has a plan that somebody else reads, and a model, before its code.** That goes for the `open` of a pipe with a name, and for `flock`.

**Done when** its programs agree with their records, on both trees. *Planted:* an `open` that misses the end which has come and gone; a lock that stays after its last descriptor.

### 6.8 Data from file to file

`sendfile`, `splice` and `copy_file_range`, `sync_file_range`, `mlock` and `munlock`, as far as the programs of the list ask. The bytes are copied once at most, and one call has a limit of steps for each hold.

**Done when** its programs agree with their records, on both trees. *Planted:* a short copy that says it was whole; a call that moves the file's position though it was given a place.

### 6.9 The shell session

A script and its output from Docker are in the tree, as the sessions of the earlier slices are. **It is run on real Linux and traced first,** so that a call that nobody has thought of is known before 6.6 is done.

The two scripts are `debian-writes` and `alpine-writes` in `src/images/theirs.rs`. They were traced in Docker on Linux 6.12, with everything that their programs ask for:

- **Four calls had no place in the kernel yet:** `copy_file_range` (`cat`, `cp`, `mv` and `install` of Debian), `sendfile` (`cat`, `cp`, `tar` and `zcat` of Alpine), and `fsetxattr` and `fgetxattr` (Debian's `sed -i`, and `install` for the first). All four are in 6.8 or 6.7.
- **Three files under `/proc` aren't there yet:** `/proc/filesystems` (nine of Debian's programs, 42 times, to learn whether there is SELinux), `/proc/self/maps` (`grep`, `cmp` and `diff`), and `/proc/self/fd` (`xargs`). Alpine opens nothing under `/proc`. The first is this slice's. The others stay in slice 7 if the output is the same without them, which the first run in carrick shows.

**Done when** the output is the same as Docker's on KVM and on a Mac, on both kinds of CPU, with no `UnknownCall`.

### 6.10 Under load

- **New scenarios for the stress,** each with the list of results that Linux may give: names that come and go beside a list; two folders that move into each other; a cut beside a touch and beside a fork; writers at the end of one file; the first write to one file of the image from several processes; a full tree beside programs that write; a program that is written, run and replaced.
- **The exact counts:** no call on a file in memory asks the host; bytes are copied once; a look-up on an image costs what it did.
- **Docker once more,** with programs that make many small files, read and write a large one, and unpack an archive.

**Done when** the last points of section 8 hold.

## 4. What must be decided or measured first

| # | Question | Who, and when |
|---|---|---|
| 1 | Is the hold of a rename at most 6,000 steps in the worst case? | 6.2, before its code. If not, the order of the names changes |
| 2 | Can pages stand in the page table only? | 6.3, its first commit |
| 3 | Is the walk over all memories short enough for a cut, with 1,000 programs? | 6.3 measures. If not, each object keeps a list of its mappings |
| 4 | How large may a node be? | 6.1 measures the stack |
| 5 | Is one lock for all names of a tree too narrow for a build on many CPUs? | 6.10, by a trace. Nothing is done before that |
| 6 | `pathflagmatrix` also asks for `openat2`, which has left the slice. Is that part cut out, or is a small `openat2` built? | 6.0, with the change that the program needs anyway |
| 7 | Which files under `/proc` does the session read that aren't there, such as `/proc/<pid>/fd`? | 6.9's trace, done: `/proc/filesystems`, `/proc/self/maps` and `/proc/self/fd`. Only the first is built here, if the output doesn't need the others |

## 5. Where two CPUs meet

**The order of the locks,** from the outside to the inside. `TreeL` is new, and the others are there:

| Lock | What for |
|---|---|
| `PositionL` | the place in an open file, for `read`, `write` and `lseek` |
| `NameL`, sleeps | "a folder moves": one at a time in a tree |
| `SizeL`, sleeps | who may change this file's length now, first come, first served |
| `StreamL`, sleeps | the turn of a pipe or of a connection's half. Bytes go between it and a file with the file's turn first |
| `ChangeL`, sleeps | a memory's list, for the walk of a cut |
| `LayoutL` | where things are mapped in a memory. A touch has it when it asks the file (rule 2) |
| `TreeL`, short | all names of one tree |
| `ObjectL`, short | a file's times, rights and count of names |
| `PagesL`, short | a file's length and pages |

**The rules that hold it together:**

1. A touch of a page takes neither `NameL` nor `SizeL`. So a program may write from memory that is a mapping of the same file.
2. A touch asks the file in the same hold in which the entry goes in. A cut sets the length first and walks after it. So one of the two sees the other.
3. A fork puts the child on the list of all memories before it asks each file for its length, and asks before it lets go of its parent.
4. Frames go back only when no CPU can still reach them by an old entry.
5. Whoever has a turn at `SizeL` waits for only three things: memory, a change of a memory's list that is under way (`ChangeL`), such as a long fork, and a pipe's turn (`StreamL`), whose holder asks for no file. It never sleeps until a pipe has room or bytes: for that it gives both turns back first. Never for a program, nor, in this slice, for the host. **Whoever has `ChangeL` never asks for `SizeL`,** so there is no circle.
6. Whoever waits for a file to be copied up does so before it asks for its turn at `SizeL`. In that turn they take only the locks of the new object, which nobody else knows yet, and the short one of the tree.
7. No memory is asked for in a short hold. It comes before, and what a hold takes out is freed after it.

**Whoever waits, and who wakes:** the next one at `NameL` and `SizeL` is woken by the one who goes. A writer that waits for a file to be copied up is woken when the copy is whole, or has failed. An `open` of a pipe with a name is woken by the other end, or by a signal. Nothing here polls.

## 6. Where I'm least sure

1. **Pages without a place in a memory's own list** (6.3). Fork, `mremap`, the end of a program and the count of its memory all know that list today.
2. **A private copy beside a cut and a fork.** Three things that each are right alone. Hence a model of its own.
3. **The first write to a file of the image that others have mapped.** Linux leaves them the old bytes. A mapping made later with an old descriptor sees the new bytes with us and the old ones there: a difference on purpose.
4. **How much the trait costs** for an image, which answers thousands of look-ups for each program that starts.
5. **What the session asks for.** Its trace comes early for that reason.
6. **Memory that is full of files.** 7/8 is a limit for all containers together, so a container may find no room though it has written little. Whoever wants to be sure sets limits.

## 7. What Linux hasn't been asked

**Asked once by hand.** A piece may not rely on one before it has its record from both CPUs:

| Statement | For | Who asks |
|---|---|---|
| A read sees half of a write that goes on beside it, at 100 bytes as at 64 KiB | 6.3 | nobody yet. A program can only allow it, and not demand it |
| A cut takes private copies away, also in an older child, and zeros come if the file grows again | 6.3 | #5809 |
| A full tmpfs gives a short write, then ENOSPC; a touch of a hole is SIGBUS, for a read too; `read` of the hole gives zeros | 6.3, 6.4 | #5809 |
| tmpfs without a limit says 0 in `statfs` | 6.4 | 6.0 |
| A byte that a mapping writes behind the end of a file, which then grows: it stays on a tmpfs, and is gone on Docker's root *(the second half has a record, #5813)*. We always clear it, a difference on purpose | 6.3 | 6.0 |
| The open for writing copies a file of the image, and sets only the time of its last change. A refused open, `O_PATH`, access mode 3 and `access` change nothing, and neither does an open after a `chmod`, `link` or `rename` | 6.6 | `copyup`, a new part |
| A file of the image is open for writing. Every mapping that is made from then on agrees with what is written, also a private one that nobody has touched, and also if the writer had closed it and somebody else writes later. The only exception is a descriptor from before the first open | 6.6 | `copyup`, a new part |
| With `RLIMIT_FSIZE` below the file's length, an open for writing that has to copy is EFBIG, with SIGXFSZ. An open with `O_TRUNC` isn't. Ours would say nothing, a difference on purpose: the program writes nothing by that open, and hears nothing of the kind on any other file system | 6.6 | `copyup`, a new part |
| A file of the image is open for reading and loses its name. `fstat` still says 1 link, and opening `/proc/self/fd/N` for writing is EEXIST. Ours would say 0 links, and open it, as on a tmpfs: a difference on purpose | 6.6 | `copyup`, a new part |

**Never asked, on any Linux:**

- What a list of a folder shows of names that a rename moves meanwhile, on a tmpfs and on Docker's root.
- What a cut does to a private copy of the very page in which the file now ends.
- What `flock` says after a fork in which the child lets go first, as a thread waits for the lock.
- What a program hears whose working folder has been removed, for each call that takes a path.
- What Docker's root says when it is full in the middle of a copy up. There `chmod`, `link`, `rename` and a cut to nothing need room, except that the cut copies no bytes. Here none of the four copies any.
- What a reader finds who goes from page to page in one `read`, beside a cut of a file that has its own bytes.

## 8. The end of the slice

The list of #5819, which the owner has closed (31 December 2026). The slice closes when

- one interface serves every tree, and nobody outside `carrick-files` asks which one it is,
- the slice's programs agree with their records on a tmpfs and on a container's root, with an `UnknownCall` count of 0,
- the shell session has Docker's output, on KVM and on a Mac,
- files are in the stress, which runs 30 minutes on KVM and on a Mac with no failure unexplained, and each new lock has a model,
- every byte is counted, and 2,000 rounds leave nothing behind,
- everything is compared with Docker, whatever takes more than four times as long has an issue with its number, and the exact counts hold,
- each planted mistake is found by the test that it names, no `todo!` names a piece of this slice, `docs/linux.md` says what differs, and the Mac is green on the last commit.

What turns up on the way gets an issue of its own, unless it stops one of these.

**Stop and decide first** if a touch of a page needs a sleeping lock; if a cut needs memory; if a hold can't be kept under 6,000 steps; if somebody outside `carrick-files` must know the kind of a tree; or if a failure of the stress has no explanation.

**What it leaves for the next ones:** slice 7 gets rights for everybody who isn't root, and terminals. Slice 8 gets sockets as files, and `apt` over the network. Slice 9 gets trees that wait for the host: the claim on a name across an answer, and an end that is told while a thread waits for a host that never answers (`SLICES.md`), which nothing in this slice does.
