import re,sys,collections
T=collections.defaultdict(dict)
for l in open(sys.argv[1]):
    m=re.match(r"@(\w+)\[(\d+)\]: (\d+)",l)
    if m: T[m[1]][int(m[2])]=int(m[3])
c=["program","waits","kernel","npf","npf_out_us","halted_us"]; print("  ms ",*[f"{x:>10}" for x in c])
for b in range(max(max(T[x],default=0) for x in c)+1): print(f"{b*50:5}",*[f"{T[x].get(b,0):10}" for x in c])
print("cpu threads that waited",list(T["who"].values()))
