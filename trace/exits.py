# exits.py FILE: a table of what exits.bt wrote.
import re,sys
T={}
for l in open(sys.argv[1]):
    m=re.match(r"@(\w+)\[(\d+)\]: (\d+)$",l)
    if m: T.setdefault(m[1],{})[int(m[2])]=int(m[3])
N={0x60:"host interrupt",0x78:"asleep (HLT)",0x7c:"MSR",0x72:"CPUID",0x77:"PAUSE",0x7b:"I/O",0x8d:"XSETBV"}
fr={4:"fault on RAM"}
rows=[(fr.get(k,"fault on the image" if k>4 else "fault low"),n,T["fault_us"][k]) for k,n in T.get("fault_n",{}).items()]
rows+=[(N.get(k,hex(k)),n,T["exit_us"][k]) for k,n in T["exit_n"].items()]
for w,n,us in sorted(rows,key=lambda r:-r[2]): print(f"{w:20}{n:8} times {us/1000:9.1f} ms {us/n:8.1f} us each")
