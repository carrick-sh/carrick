import subprocess,sys,os,re,concurrent.futures as cf,collections,json
prof,runs,lanes=sys.argv[1],int(sys.argv[2]),int(sys.argv[3])
W='/var/lib/carrick-conductor/wt-tmp'; D=W+'/target/debug/deps/'
B={'kernel':D+'kernel-864a0a8b82b3f612','line':D+'line-afdd19af33098ef3','memory':D+'memory-2c723d783c4f16d1'}
env=dict(os.environ,HOLDPROF=prof,CARGO_MANIFEST_DIR=W+'/crates/carrick-ladder')
jobs=[]
for k,b in B.items():
    l=subprocess.run([b,'--list'],cwd=W+'/crates/carrick-ladder',env=env,capture_output=True,text=True).stdout
    t=[x[:-6] for x in l.splitlines() if x.endswith(': test')]
    # build the kernel once, first
    if t: subprocess.run([b,'--exact',t[0]],cwd=W+'/crates/carrick-ladder',env=env,capture_output=True)
    jobs+=[(k,x,i) for x in t for i in range(runs)]
def one(j):
    k,t,i=j
    p=subprocess.run([B[k],'--exact',t,'--nocapture','--include-ignored'],cwd=W+'/crates/carrick-ladder',env=env,capture_output=True,text=True,errors='replace',timeout=200)
    out=p.stdout+p.stderr; r=[]
    # the longest list of each machine in the test
    for m in re.finditer(r'HOLDS ([^"(]*)',out):
        r.append([(a,int(b),int(c),int(d)) for a,b,c,d in re.findall(r'(\S+?:\d+) (\d+) (\d+) (\d+);',m[1].replace('\\n',' '))])
    return j,r,p.returncode,out[-300:]
best=collections.defaultdict(dict); none=[]
with cf.ThreadPoolExecutor(lanes) as ex:
    for (k,t,i),rs,code,tail in ex.map(one,sorted(jobs,key=lambda j:j[2])):
        if not rs: none.append((k,t,code,tail)); continue
        got={}
        for r in rs:
            for s,m,a,n in r: got[s]=max(got.get(s,(0,0,0)),(m,a,n))
        for s,v in got.items(): best[(k,t,s)][i]=v
json.dump([[*k,v] for k,v in best.items()],open(f'/tmp/holds/{prof}.json','w'))
print(prof,'without a list:',sorted({(a,b,c) for a,b,c,_ in none}))
G=4.2
# the lowest of the maxima over the runs that show the site, only if at least 3 of the runs show it
rows=[]
for (k,t,s),v in best.items():
    if len(v)*2>runs:
        m=sorted(x[0] for x in v.values()); rows.append((m[0]/G/1000,m[-1]/G/1000,s,k,t,sorted(x[1] for x in v.values())[0]/G,max(x[2] for x in v.values())))
site={}
for r in sorted(rows,reverse=True): site.setdefault(r[2],[]).append(r)
for s,l in sorted(site.items(),key=lambda x:-x[1][0][0])[:30]:
    lo,hi,_,k,t,avg,n=l[0]
    print(f'{s:18} {lo:9.2f} us (worst {hi:9.2f}) avg {avg:8.0f} ns n={n:8} {k}::{t}  [{len(l)} tests]')
