set pagination off
set print pretty off
info threads
thread apply all bt
thread apply all -- frame function carrick_softcpu_x86::machine::wait_for_apic_event
thread apply all -- info args
thread apply all -- info locals
