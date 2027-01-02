The ones of slice 6.5, about names and links (`chmodfollowsymlink`, `dirops`, `dirrenamecache`, `fsescapeguard`, `fsmeta`, `lchownsymlink`, `linkatflag`, `lutimesym`, `namei_escape`, `openbrokensymlinkcreate`, `openeloop`, `overlaysymlink`, `shmlinkat`, `statfdino`, `vfs_mount_rw`), live in `../../std-slice6-files-5.x86_64.tar.xz` and `../../std-slice6-files-5.aarch64.tar.xz`. Besides the same changes:

- **`fsescapeguard` also goes above the root,** by its own path and by links, and has to find the image's file there. What it asked for before is there only on a Mac.
- **`fsmeta` asks for the rights of a file of its own.** The image's may lie on a root where nobody can write. It no longer prints how large the image's file is.
- **`linkatflag` says whose new name it was,** the link's or the target's, and also links an open file without a name.
- **`namei_escape` also asks for a file with `/`, `/.` or `/..` behind it,** and for 40 and 41 links in a row.
- **`overlaysymlink` starts `/bin/true`, not a shell,** because a shell makes many calls that the program doesn't notice.
- **`vfs_mount_rw` needs a root on which it may write.** It also asks for a name that is taken in the other file system.
- **More is asked:** `dirops` counts a folder's links, `lchownsymlink` also changes only one of the two owners, `lutimesym` also sets the target's times through the link, `openbrokensymlinkcreate` also opens without `O_CREAT` and with `O_EXCL`, and `openeloop` also takes a link to itself.
