#!/usr/sbin/dtrace -qs
/*
 * hvf-adapter-site-census.d — which arm of each HVF-only adapter site runs
 * (#3956, program #3948 L7a).
 *
 * WHAT: counts `hvf-adapter-site` by site and outcome, beside the guest
 * lifecycle phases and the kick probes that give each count its context. Run
 * it once per scenario (fork, vfork, exec, COW, file-backed first touch, and a
 * no-fork control) so every count belongs to one workload. An arm that stays
 * at zero across every scenario is a deletion candidate for L7b; an arm that
 * fires needs a shared owner before L7b removes it.
 *
 * Sites (crates/carrick-observability/src/probes.rs `HvfAdapterSiteEvent`):
 *   1 host COW            crates/carrick-vmm-hvf/src/trap/cow_engine.rs
 *                         `resolve_frame_cow_fault`
 *   2 native backing      crates/carrick-vmm-hvf/src/metadata_grant/native_service.rs
 *                         `supply_backing`
 *   3 signal-pump re-kick crates/carrick-vmm-hvf/src/vcpu_kick.rs, the 1 ms
 *                         retry timeout in `spawn_signal_pump_inner`
 *
 * Provider ABI:
 *   hvf-adapter-site:        arg0 site, arg1 outcome, arg2/arg3 detail.
 *   hvpatch-guest-lifecycle: arg0 phase (0 root, 1 fork, 2 exec, 3 thread
 *                            start, 4 thread exit, 5 process exit, 6 exec begin).
 *   vcpu-kick:               arg0 vCPU, arg1 valid, arg2 hv_vcpus_exit rc.
 *   vcpu-canceled:           arg0 vCPU, arg1 PC, arg2 EL, arg3 resumed.
 *   kick-rearm-irq:          arg1 where (1 vector, 2 EL1 image, 3 clock stub,
 *                            4 idle-entry EL0).
 *
 * Every line, aggregations included, starts with `HVFSITE1|` and labels each
 * column; END prints them, so they appear only when the script exits by
 * itself. It exits two seconds after the root guest process's exit lifecycle event
 * (`ended_by=guest-exit`, `complete=1`), or when the root CLI exits
 * (`ended_by=cli-exit`, `complete=1`). A `tick-1s` counter bounds it at 45 s
 * (`ended_by=tick-bound`, `complete=0`), inside `carrick trace`'s 60 s linger
 * after the traced child. Round 2 on m4 showed `proc:::exit` on `$target`
 * alone never fired. The summary line counts DTrace errors; a census with
 * errors > 0 or complete=0 is not evidence. Read libdtrace's drop report
 * beside it.
 *
 * PERTURBATION: low. Each probe here fires once per COW fault, backing supply,
 * kick or lifecycle edge; no syscall provider is enabled.
 *
 * Usage (signed binary, carrick-m4):
 *   CARRICK_RUN_ID=l7a-census-fork target/release/carrick trace \
 *     --script scripts/dtrace/hvf-adapter-site-census.d \
 *     --trace-out target/l7a/census-fork.txt -- run ubuntu:24.04 /bin/sh -c '...'
 */

#pragma D option quiet
#pragma D option switchrate=10hz
#pragma D option bufsize=8m
#pragma D option aggsize=4m

dtrace:::BEGIN
{
	started = timestamp;
	secs = 0;
	errors = 0;
	sites = 0;
	complete = 0;
	guest_exited = 0;
	root_pid = 0;
	guest_exit_secs = 0;
	ended_by = "running";
	printf("HVFSITE1|header|version=1\n");
}

carrick*:::hvf-adapter-site
/pid == $target || progenyof($target)/
{
	this->site = (uint32_t)arg0;
	this->outcome = (uint32_t)arg1;
	this->label =
	    this->outcome == 1 ? "host-cow:pool-refilled" :
	    this->outcome == 2 ? "host-cow:resolved" :
	    this->outcome == 3 ? "host-cow:unresolved" :
	    this->outcome == 4 ? "host-cow:not-write-fault" :
	    this->outcome == 10 ? "backing:root-supply" :
	    this->outcome == 11 ? "backing:refused" :
	    this->outcome == 12 ? "backing:absent-source" :
	    this->outcome == 13 ? "backing:file-read" :
	    this->outcome == 14 ? "backing:file-empty" :
	    this->outcome == 15 ? "backing:anonymous-staged" :
	    this->outcome == 20 ? "pump:rekick-timeout" :
	    "unknown";
	@site[this->site, this->outcome, this->label] = count();
	sites++;
}

carrick*:::hvf-adapter-site
/(pid == $target || progenyof($target)) && (uint32_t)arg1 == 20/
{
	/* Re-kick detail: arg2 host retry still owed, arg3 kernel retry owed. */
	@rekick[(uint64_t)arg2, (uint64_t)arg3] = count();
}

carrick*:::hvpatch-guest-lifecycle
/pid == $target || progenyof($target)/
{
	this->phase = (uint32_t)arg0;
	@lifecycle[this->phase,
	    this->phase == 0 ? "root" :
	    this->phase == 1 ? "fork" :
	    this->phase == 2 ? "exec" :
	    this->phase == 3 ? "thread-start" :
	    this->phase == 4 ? "thread-exit" :
	    this->phase == 5 ? "process-exit" :
	    this->phase == 6 ? "exec-begin" : "unknown"] = count();
}

carrick*:::hvpatch-guest-lifecycle
/(pid == $target || progenyof($target)) && (uint32_t)arg0 == 0 && root_pid == 0/
{
	/* arg1 is the guest pid; phase 0 is the root's birth. */
	root_pid = (int32_t)arg1;
}

carrick*:::hvpatch-guest-lifecycle
/(pid == $target || progenyof($target)) && (uint32_t)arg0 == 5 &&
 root_pid != 0 && (int32_t)arg1 == root_pid && !guest_exited/
{
	/* The root guest process exited: the workload is over. */
	guest_exited = 1;
	guest_exit_secs = secs;
}

carrick*:::vcpu-kick
/pid == $target || progenyof($target)/
{
	@kick[(int32_t)arg1, (int32_t)arg2] = count();
}

carrick*:::vcpu-canceled
/pid == $target || progenyof($target)/
{
	@canceled[(uint32_t)arg2, (int32_t)arg3] = count();
}

carrick*:::kick-rearm-irq
/pid == $target || progenyof($target)/
{
	@rearm[(uint32_t)arg1] = count();
}

proc:::exit
/pid == $target/
{
	complete = 1;
	ended_by = "cli-exit";
	exit(0);
}

tick-1s
{
	secs++;
}

tick-1s
/guest_exited && secs >= guest_exit_secs + 2/
{
	complete = 1;
	ended_by = "guest-exit";
	exit(0);
}

tick-1s
/!complete && secs >= 45/
{
	ended_by = "tick-bound";
	exit(0);
}

dtrace:::ERROR
{
	errors++;
	printf("HVFSITE1|error|fault=%d|addr=%llx\n", arg4, arg5);
}

dtrace:::END
{
	printf("HVFSITE1|summary|complete=%d|ended_by=%s|site_events=%d|errors=%d|elapsed_ms=%d\n",
	    complete, ended_by, sites, errors, (timestamp - started) / 1000000);
	printa("HVFSITE1|site|site=%u|outcome=%u|label=%s|count=%@d\n", @site);
	printa("HVFSITE1|lifecycle|phase=%u|label=%s|count=%@d\n", @lifecycle);
	printa("HVFSITE1|rekick|host_owed=%llu|kernel_owed=%llu|count=%@d\n", @rekick);
	printa("HVFSITE1|kick|valid=%d|rc=%d|count=%@d\n", @kick);
	printa("HVFSITE1|canceled|el=%u|resumed=%d|count=%@d\n", @canceled);
	printa("HVFSITE1|rearm|where=%u|count=%@d\n", @rearm);
	printf("HVFSITE1|end\n");
}
