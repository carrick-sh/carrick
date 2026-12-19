set pagination off
set print pretty off
set print elements 8
thread 3
frame function soft_siblings::run_production_c_fixture_diag_on
print (*(0x7f64fc817000 as *const carrick_sched_core::ZoneTables<carrick_sched_core::x86_context::ParkedContextWords>)).counters
print (*(0x7f64fc817000 as *const carrick_sched_core::ZoneTables<carrick_sched_core::x86_context::ParkedContextWords>)).slots[0]
print (*(0x7f64fc817000 as *const carrick_sched_core::ZoneTables<carrick_sched_core::x86_context::ParkedContextWords>)).slots[1]
print (*(0x7f64fc817000 as *const carrick_sched_core::ZoneTables<carrick_sched_core::x86_context::ParkedContextWords>)).record_map
print (*(0x7f64fc817000 as *const carrick_sched_core::ZoneTables<carrick_sched_core::x86_context::ParkedContextWords>)).entry_map
print (*(0x7f64fc817000 as *const carrick_sched_core::ZoneTables<carrick_sched_core::x86_context::ParkedContextWords>)).queued_map
print (*(0x7f64fc817000 as *const carrick_sched_core::ZoneTables<carrick_sched_core::x86_context::ParkedContextWords>)).idle_map
