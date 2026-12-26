"""names.py KERNEL TRACE: which function of the kernel each guest_rip is in. The kernel file is linked where it runs."""
import subprocess,sys,re,bisect,collections
nm=subprocess.run(["nm","-n","-C",sys.argv[1]],capture_output=True,text=True).stdout
syms=[(int(l.split(None,2)[0],16),l.split(None,2)[2]) for l in nm.splitlines() if len(l.split(None,2))==3 and l.split(None,2)[1] in "tTwW"]
at=[a for a,_ in syms]
by=collections.Counter(); rips=collections.Counter(); prog=0
for l in open(sys.argv[2]):
    m=re.match(r"@kernel\[(-?\d+|0x[0-9a-f]+)\]: (\d+)",l)
    if m:
        a=int(m[1],0)%2**64; n=int(m[2]); i=bisect.bisect_right(at,a)-1
        name=syms[i][1] if i>=0 else "?"
        by[name]+=n; rips[(name,a-at[i])]+=n
    elif l.startswith("@program["): prog+=int(l.split(": ")[1])
    elif not l.startswith("@kernel"): print(l.rstrip())
all_=sum(by.values())+prog
print("samples",all_); print(f"{prog/all_:6.1%}  the program")
for n,c in by.most_common(22): print(f"{c/all_:6.1%}  {n[:170]}")
print("the hottest places")
for (n,o),c in rips.most_common(14): print(f"{c/all_:6.1%}  +{o:#x} {n[:120]}")
