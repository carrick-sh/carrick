import subprocess,sys,re,bisect,collections
nm=subprocess.run(["nm","-n","-C",sys.argv[1]],capture_output=True,text=True).stdout
syms=[(int(l.split(None,2)[0],16),l.split(None,2)[2]) for l in nm.splitlines() if len(l.split(None,2))==3 and l.split(None,2)[1] in "tTwW"]
at=[a for a,_ in syms]; by=collections.Counter(); prog=0
for l in open(sys.argv[2]):
    m=re.match(r"@kernel\[(-?\d+|0x[0-9a-f]+)\]: (\d+)",l)
    if m:
        a=int(m[1],0)%2**64; i=bisect.bisect_right(at,a)-1; by[syms[i][1] if i>=0 else "?"]+=int(m[2])
    elif l.startswith("@program["): prog+=int(l.split(": ")[1])
n=sum(by.values())+prog
print("samples",n); print(f"{prog/n:6.1%} the program")
for f,c in by.most_common(16): print(f"{c/n:6.1%} {f[:140]}")
