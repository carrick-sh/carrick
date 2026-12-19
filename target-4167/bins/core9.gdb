set pagination off
set print pretty off
set print elements 40
thread 3
frame function soft_siblings::run_production_c_fixture_diag_on
set $z = (0x7f64fc817000 as *const carrick_sched_core::ZoneTables<carrick_sched_core::x86_context::ParkedContextWords>)
print (*$z).completion_handbacks
print (*$z).completion_consumer
print (*$z).records[2].wake
print (*$z).records[2].object
print (*$z).records[2].host_wanted
print (*$z).records[2].cancelled
print (*$z).counters.host_claims
print (*$z).online_cpus
