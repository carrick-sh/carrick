#!/bin/bash
# retire.sh <pr>: the five retired-test declarations of PR 1
cd /var/lib/carrick-conductor/repo/.github/retired-tests; pr=$1
r(){ old=carrick_el1_linux::$1::$2; new=carrick_el1_linux::$1::$3; f=$(echo "$old" | sed 's/::/--/g').toml
 printf 'test = "%s"\nreason = "%s"\nreplaced_by = "%s"\npr = %s\n' "$old" "$4" "$new" "$pr" > $f; echo $f; }
r ipc::tests native_pipe_ready_without_hardware_progress_returns_prefix native_pipe_refusal_inside_the_hold_returns_prefix "#4374: a preparation no longer answers ready for a copy that runs later; the copy runs inside the hold. A refusal inside the hold, after some bytes were delivered, still returns exactly that prefix."
r ipc::tests::serial_host native_pipe_zero_progress_ready_refusal_is_bounded native_pipe_refusal_inside_the_hold_fails_closed "#4374: the rule that one preparation may retry the copy once is gone, because a sibling's fork can refuse it again. What still fails the run is a refusal inside the hold that made the page writable."
r ipc::tests::serial_host native_copyout_host_yield_clears_the_ready_progress_guard native_copyout_host_yield_delivers_through_a_fresh_hold "#4374: the per-offset ready guard is gone. The same run (a prefix, a Busy owner, a host yield) now delivers the rest under a new hold."
r mm_portal::tests copyin_mapping_change_retains_selected_owner_retry_and_redispatches_once copyin_mapping_change_cannot_split_a_held_preparation_and_a_held_root_wakes_it_once "#4374: selection and use share one editor hold, so a mapping change can no longer land between them. The replacement shows the change refused during the hold, and one wake for a waiter on a held root."
r native_process_runtime::host_test_support owner_copyout_never_prepares_under_an_ipc_object_lock owner_copyout_takes_its_hold_before_the_ipc_object_lock "#4374: the owner delivers output under its hold instead of preparing the page first. The lock order it protects is the same: the memory hold comes before the object lock."
