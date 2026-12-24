"""Lists the files of a container, from what `docker export` writes to its output. `lists.sh` makes all lists here.

    docker export CONTAINER | python3 -I list.py [FOLDER]

With a FOLDER it lists only what is in there, as if that were the root. It doesn't use carrick's own reader, because the
list is there to judge that one. A line for each name, sorted folder by folder:

    KIND MODE USER:GROUP SECONDS WHAT EXTENDED NAME

KIND is `f`, `d`, `l`, `c`, `b`, `p`, or `=` for one more name of a file that has a line already. WHAT is the size and the
SHA-256 of a file, where a link leads, the number of a device, or the file's first name. EXTENDED is the capability of
a program, in hex. A `-` means that there is nothing to say.
"""
import hashlib
import sys
import tarfile


def plain(text):
    raw = text.encode("utf-8", "surrogateescape")
    return "".join(chr(b) if 0x20 < b < 0x7F and b != 0x5C else f"\\x{b:02x}" for b in raw)


KINDS = {tarfile.DIRTYPE: "d", tarfile.SYMTYPE: "l", tarfile.CHRTYPE: "c", tarfile.BLKTYPE: "b", tarfile.FIFOTYPE: "p"}
inside = sys.argv[1] + "/" if len(sys.argv) > 1 else ""
names, files = {}, {}
archive = tarfile.open(fileobj=sys.stdin.buffer, mode="r|")
for one in archive:
    name = one.name.strip("/")
    if one.islnk():
        names[name] = names[one.linkname.strip("/")]
        continue
    if one.isreg():
        digest = hashlib.file_digest(archive.extractfile(one), "sha256").hexdigest()
        kind, what = "f", f"{one.size},{digest}"
    else:
        kind, what = KINDS[one.type], "-"
        if one.issym():
            what = plain(one.linkname)
        elif one.isdev() and not one.isfifo():
            what = f"{one.devmajor},{one.devminor}"
    extended = one.pax_headers.get("SCHILY.xattr.security.capability", "")
    extended = extended.encode("utf-8", "surrogateescape").hex() or "-"
    names[name] = name
    files[name] = (kind, f"{one.mode:o} {one.uid}:{one.gid} {int(one.mtime)}", what, extended)

first = {}
names = {name.removeprefix(inside): file for name, file in names.items() if name.startswith(inside)}
for name in sorted(names, key=lambda it: [part.encode("utf-8", "surrogateescape") for part in it.split("/")]):
    kind, about, what, extended = files[names[name]]
    if names[name] in first:
        kind, what = "=", plain(first[names[name]])
    first.setdefault(names[name], name)
    print(kind, about, what, extended, plain(name))
