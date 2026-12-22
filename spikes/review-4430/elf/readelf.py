"""Compares `show` with `readelf` on every ELF file under the given directories."""
import os, re, subprocess, sys
from concurrent.futures import ThreadPoolExecutor
files = []
for top in sys.argv[2:]:
    for d, _, names in os.walk(top):
        for n in names:
            p = os.path.join(d, n)
            try:
                if os.path.islink(p) or not os.path.isfile(p) or "\n" in p: continue
                with open(p, "rb") as f:
                    if f.read(4) == b"\x7fELF": files.append(p)
            except OSError: pass
ours = subprocess.run([sys.argv[1]], input="\n".join(files), capture_output=True, text=True, check=True).stdout
mine, cur = {}, None
for line in ours.splitlines():
    if line.startswith("F "): cur = mine[line[2:]] = []
    else: cur.append(line)
def theirs(p):
    env = dict(os.environ, LC_ALL="C")
    out = subprocess.run(["readelf", "-hlnW", p], capture_output=True, text=True, errors="replace", env=env).stdout
    if "ELF64" not in out: return ["E NotElf64"]
    g = lambda r: re.search(r, out).group(1)
    r = ["H %s %s %s %s %s" % (g(r"Entry point address:\s+0x(\w+)"), g(r"Start of program headers:\s+(\d+)"), g(r"Start of section headers:\s+(\d+)"),
        g(r"Size of program headers:\s+(\d+)"), g(r"Number of program headers:\s+(\d+)"))]
    for m in re.finditer(r"^  \S+(?: \S+)?\s+0x(\w+) 0x(\w+) 0x(\w+) 0x(\w+) 0x(\w+) (.{3}) 0x(\w+)$|^  \S+\s+0x(\w+) 0x(\w+) 0x(\w+) 0x(\w+) 0x(\w+) (.{3}) 0$", out, re.M):
        v = [x for x in m.groups() if x is not None]
        flags = 4 * ("R" in v[5]) + 2 * ("W" in v[5]) + ("E" in v[5])
        r.append("S " + " ".join("%x" % int(x, 16) for x in v[:5]) + " %x %x" % (flags, int(v[6], 16) if len(v) > 6 else 0))
    return r
bad = err = segs = 0
with ThreadPoolExecutor(3) as pool:
    for p, t in zip(files, pool.map(theirs, files)):
        o = mine[p]
        e = o and o[0].startswith("E")
        err += bool(e)
        if e: o = ["E NotElf64"] if o[0] == "E NotElf64" else o
        o2 = [x for x in o if not x.startswith("N")]
        segs += sum(x[0] == "S" for x in o2)
        if o2 != t:
            bad += 1
            if bad < 6: print(p, [x for x in zip(o2, t) if x[0] != x[1]][:3], len(o2), len(t))
print(len(files), "files,", err, "refused,", segs, "segments,", sum(x[0] == "N" for o in mine.values() for x in o), "notes,", bad, "differ")
