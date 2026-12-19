#!/usr/bin/env python3
# sym.py <elf> <ring file>: symbolize a block ring, outermost non-inlined
# function plus the innermost name, collapsing consecutive repeats.
import subprocess, sys
elf, ring = sys.argv[1], sys.argv[2]
addrs = [l.strip() for l in open(ring) if l.strip()]
uniq = sorted(set(addrs))
out = subprocess.run(['addr2line', '-f', '-C', '-i', '-e', elf, '-a'] + uniq,
                     capture_output=True, text=True).stdout.splitlines()
names = {}
cur = None
chain = []
i = 0
while i < len(out):
    line = out[i]
    if line.startswith('0x'):
        if cur is not None:
            names[cur] = chain
        cur = hex(int(line, 16)); chain = []
        i += 1
        continue
    fn = line; loc = out[i + 1] if i + 1 < len(out) else ''
    chain.append((fn, loc.split('/')[-1]))
    i += 2
if cur is not None:
    names[cur] = chain
prev = None
count = 0
def short(s, n=70):
    return s if len(s) <= n else s[:n] + '..'
for a in addrs:
    a = hex(int(a, 16))
    ch = names.get(a, [('?', '')])
    if int(a, 16) < 0x800000000000:
        label = 'USER ' + a
    else:
        outer = ch[-1]
        inner = ch[0]
        label = f'{short(outer[0])} [{outer[1]}] <- {short(inner[0], 50)}'
    if label == prev:
        count += 1
        continue
    if prev is not None:
        print(f'{count:4d} {prev}')
    prev, count = label, 1
print(f'{count:4d} {prev}')
