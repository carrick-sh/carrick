import re,subprocess,sys
od,elf=sys.argv[1],sys.argv[2]; pat=re.compile(sys.argv[3])
txt=subprocess.run([od,'-d','--no-show-raw-insn','-C',elf],capture_output=True,text=True).stdout
raw=subprocess.run([od,'-d','--no-show-raw-insn',elf],capture_output=True,text=True).stdout
def frames(t):
    out={};cur=None;a=None
    for l in t.splitlines():
        m=re.match(r'^([0-9a-f]+) <(.*)>:$',l)
        if m: cur=(m[1],m[2]); out[cur]=0; continue
        if not cur: continue
        m=re.search(r'\bsub\s+sp, sp, #(0x[0-9a-f]+|\d+)(, lsl #12)?',l)
        if m: v=int(m[1],0)*(4096 if m[2] else 1); out[cur]+=v
        m=re.search(r'\bstp\s.*\[sp, #-(0x[0-9a-f]+|\d+)\]!',l)
        if m: out[cur]+=int(m[1],0)
    return out
f=frames(raw)
for (a,n),v in sorted(f.items(),key=lambda x:-x[1]):
    if pat.search(n): print(v,n[:230])
