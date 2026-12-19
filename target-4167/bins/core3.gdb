set pagination off
set print pretty off
set print elements 600
set print repeats 1000
thread 3
frame function carrick_vmm_soft::carrier::SoftRunner::run
print self.trace.blocks
print self.trace.launches
print/x self.trace.recent
print/x self.trace.deliveries
print/x self.trace.last_exit
thread 2
frame function carrick_vmm_soft::carrier::SoftRunner::run
print self.trace.blocks
print self.trace.launches
print/x self.trace.recent
print/x self.trace.deliveries
print/x self.trace.last_exit
