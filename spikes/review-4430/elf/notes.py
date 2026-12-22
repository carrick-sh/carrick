"""Every note that `show` finds, `readelf -n` finds too."""
import collections, os, re, subprocess, sys
files = [os.path.join(d, n) for top in sys.argv[2:] for d, _, ns in os.walk(top) for n in ns]
files = [f for f in files if os.path.isfile(f) and not os.path.islink(f) and open(f, "rb").read(4) == b"\x7fELF"]
out = subprocess.run([sys.argv[1]], input="\n".join(files), capture_output=True, text=True).stdout
mine, cur, bad, n = {}, None, 0, 0
for l in out.splitlines():
    if l[0] == "F": cur = mine[l[2:]] = collections.Counter()
    elif l[0] == "N": o, size, _ = l[2:].rsplit(" ", 2); cur[(o, int(size, 16))] += 1
for f, c in mine.items():
    t = subprocess.run(["readelf", "-nW", f], capture_output=True, text=True, errors="replace", env={"LC_ALL": "C", "PATH": os.environ["PATH"]}).stdout
    theirs = collections.Counter((o, int(s, 16)) for o, s in re.findall(r"^  (\S*)\s+0x([0-9a-f]{8})\s", t, re.M))
    n += sum(c.values())
    # GNU's property note is in two segments of the program, NOTE and PROPERTY, and in one section.
    if set(c) - set(theirs): bad += 1; print(f, set(c) - set(theirs))
print(len(mine), "files,", n, "notes,", bad, "files with one that readelf doesn't have")
