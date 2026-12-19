set pagination off
set print pretty off
thread 2
frame 1
print self.trace.blocks
print self.trace.recent.head
print self.trace.recent.buf.inner.ptr.pointer.pointer
x/512gx self.trace.recent.buf.inner.ptr.pointer.pointer
thread 3
frame 11
print self.trace.recent.head
x/512gx self.trace.recent.buf.inner.ptr.pointer.pointer
