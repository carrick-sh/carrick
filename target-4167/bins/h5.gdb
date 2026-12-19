set pagination off
set print pretty off
set print elements 40
thread 3
frame function soft_siblings::run_production_c_fixture_diag_on
set $z = (0x7fc2dad83000 as *const carrick_sched_core::ZoneTables<carrick_sched_core::x86_context::ParkedContextWords>)
print (*$z).records[1].handback
print (*$z).records[1].wake
print (*$z).records[1].object
print (*$z).records[1].first_entry
print (*$z).records[1].context
print (*$z).records[3].claim
print (*$z).records[3].tid
print (*$z).records[3].mm
print (*$z).records[3].handback
print (*$z).records[3].first_entry
print (*$z).records[3].context
print (*$z).counters
