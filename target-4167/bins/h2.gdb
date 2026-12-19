set pagination off
set print pretty off
thread 3
frame 11
set $p = (0x7fc1621f9ad0 as *const carrick_vmm_soft::carrier::SoftRunner)
print (*$p).trace.blocks
print (*$p).trace.recent.head
x/512gx (*$p).trace.recent.buf.inner.ptr.pointer.pointer
print self.trace.recent.head
x/512gx self.trace.recent.buf.inner.ptr.pointer.pointer
