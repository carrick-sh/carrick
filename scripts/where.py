# where.py KERNEL TRACE...: how many samples are in each function of the kernel
import re,sys,subprocess,bisect,collections
syms=[]
for l in subprocess.run(['nm','-C',sys.argv[1]],capture_output=True,text=True).stdout.splitlines():
    p=l.split(' ',2)
    if len(p)==3 and p[1] in 'tTwW': syms.append((int(p[0],16),re.sub(r'::h[0-9a-f]{16}$','',p[2])))
syms.sort(); at=[a for a,_ in syms]; n=collections.Counter()
for l in (l for name in sys.argv[2:] for l in open(name)):
    m=re.match(r'@at\[(-?\d+)\]: (\d+)',l)
    if m:
        a=int(m[1])%2**64; i=bisect.bisect(at,a)-1
        n[syms[i][1] if a>=2**63 and i>=0 else 'the program']+=int(m[2])
t=sum(n.values()); print(t,'samples')
for k,v in n.most_common(80): print(f'{100*v/t:6.2f}% {v:7} {k[:110]}')
