import sys,time
t0=time.time(); last=t0
for l in sys.stdin:
    n=time.time(); print(f"{n-last:.3f} {l.strip()}"); last=n
print(f"{time.time()-t0:.3f} TOTAL")
