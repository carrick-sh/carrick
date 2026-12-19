set pagination off
set print pretty off
set print elements 40
thread 3
frame function soft_siblings::run_production_c_fixture_diag_on
set $z = (0x7f64fc817000 as *const carrick_sched_core::ZoneTables<carrick_sched_core::x86_context::ParkedContextWords>)
print (*$z).records[1]
print (*$z).records[2]
print (*$z).held_map
print (*$z).buckets[861]
