set pagination off
set print pretty off
set print elements 300
thread 3
frame 5
print *pending._ref__deadline_tsc
thread 2
frame 5
print self.irr
print self.kick_flag
print self.wait_lock
print self.timer_deliveries
print *pending._ref__deadline_tsc
thread 3
bt full 12
