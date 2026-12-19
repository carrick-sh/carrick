set pagination off
set print pretty off
set print elements 8
thread 3
frame function soft_siblings::run_production_c_fixture_diag_on
print (*(0x7fc2dad83000 as *const carrick_sched_core::ZoneTables<carrick_sched_core::x86_context::ParkedContextWords>)).counters
print (*(0x7fc2dad83000 as *const carrick_sched_core::ZoneTables<carrick_sched_core::x86_context::ParkedContextWords>)).slots[0]
print (*(0x7fc2dad83000 as *const carrick_sched_core::ZoneTables<carrick_sched_core::x86_context::ParkedContextWords>)).slots[1]
print (*(0x7fc2dad83000 as *const carrick_sched_core::ZoneTables<carrick_sched_core::x86_context::ParkedContextWords>)).record_map
print (*(0x7fc2dad83000 as *const carrick_sched_core::ZoneTables<carrick_sched_core::x86_context::ParkedContextWords>)).entry_map
print (*(0x7fc2dad83000 as *const carrick_sched_core::ZoneTables<carrick_sched_core::x86_context::ParkedContextWords>)).queued_map
print (*(0x7fc2dad83000 as *const carrick_sched_core::ZoneTables<carrick_sched_core::x86_context::ParkedContextWords>)).idle_map
set pagination off
set print pretty off
set print elements 40
thread 3
frame function soft_siblings::run_production_c_fixture_diag_on
set $z = (0x7fc2dad83000 as *const carrick_sched_core::ZoneTables<carrick_sched_core::x86_context::ParkedContextWords>)
print (*$z).records[1]
print (*$z).records[2]
print (*$z).held_map
set pagination off
set print pretty off
set print elements 40
thread 3
frame function soft_siblings::run_production_c_fixture_diag_on
set $z = (0x7fc2dad83000 as *const carrick_sched_core::ZoneTables<carrick_sched_core::x86_context::ParkedContextWords>)
print (*$z).completion_handbacks
print (*$z).completion_consumer
print (*$z).records[2].wake
print (*$z).records[2].object
print (*$z).records[2].host_wanted
print (*$z).records[2].cancelled
print (*$z).counters.host_claims
print (*$z).online_cpus
