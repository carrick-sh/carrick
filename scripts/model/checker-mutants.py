#!/usr/bin/env python3
"""Checker mutant map for carrick-model (H0, #3181).

Usage: scripts/model/checker-mutants.py <worktree> <outdir> <target dir> [only-name ...]
Each mutant is a list of exact, unique (file, old, new) replacements. The
summary line per mutant records the cargo exit status, the test counts and
the failing tests: a mutant is killed when the KAT the map names fails.
"""
import os, re, subprocess, sys

wt, out, target = sys.argv[1:4]
only = set(sys.argv[4:])
os.makedirs(out, exist_ok=True)
os.environ["CARGO_TARGET_DIR"] = target
L = "crates/carrick-model/src/ledger.rs"
E = "crates/carrick-model/src/explore.rs"

M = [
  ("m01-no-check-wakes-after-step", "a_park_on_a_stale_observation_is_a_lost_wakeup_while_a_spectator_runs",
   [(E, "    next_ledger.check_wakes().map_err(with_class)?;\n", "    let _ = next_ledger.check_wakes();\n")]),
  ("m02-park-stamps-current-epoch", "a_split_send_whose_send_never_comes_is_a_lost_wake_at_the_end",
   [(L, "                        epoch: observed,\n", "                        epoch: self.epoch(wait),\n")]),
  ("m03-check-wakes-skips-moved-epoch", "an_advance_without_a_wake_is_a_lost_wakeup_while_a_spectator_runs",
   [(L, "if park.woken.is_none() && now != park.epoch {", "if false && park.woken.is_none() && now != park.epoch {")]),
  ("m04-stranded-only-at-quiescence", "an_enrol_with_no_reprobe_is_a_lost_wakeup_while_a_spectator_runs",
   [(E, "    if truncated == 0\n", "    if false && truncated == 0\n")]),
  ("m06-no-probe-rerun", "an_unreported_production_change_is_a_lost_wakeup_while_a_consumer_runs",
   [(E, "    probe_parked(protocol, &next, &next_ledger, &next_parked).map_err(with_class)?;",
        "    let _ = probe_parked(protocol, &next, &next_ledger, &next_parked);")]),
  ("m07-rerun-only-on-declared-waits", "a_waker_that_wakes_the_wrong_wait_is_a_lost_wakeup",
   [(E, "    probe_parked(protocol, &next, &next_ledger, &next_parked).map_err(with_class)?;",
        "    let declared: ParkedOps<P::Op> = next_parked.iter().copied().filter(|&(a, _)| next_ledger.parked(a).is_some_and(|p| kind.effects().touches(p.wait))).collect();\n    probe_parked(protocol, &next, &next_ledger, &declared).map_err(with_class)?;")]),
  ("m08-rerun-first-parked-actor-only", "a_wake_one_where_wake_all_was_needed_is_a_lost_wakeup",
   [(E, "    for &(actor, op) in parked {", "    for &(actor, op) in parked.iter().take(1) {")]),
  ("m09-check-wakes-newer-only", "a_park_on_a_future_epoch_is_refused",
   [(L, "if park.woken.is_none() && now != park.epoch {", "if park.woken.is_none() && now > park.epoch {")]),
  ("m10-eager-park-check-restored", "a_park_at_the_older_observation_inside_a_split_send_is_woken_by_the_send",
   [(L, "                if !state_unchanged || !advanced.is_empty() {",
        "                if self.epoch(wait) != observed {\n                    return Err((InvariantId::I1, String::from(\"eager\")));\n                }\n                if !state_unchanged || !advanced.is_empty() {")]),
  ("m11-wake-latched-for-later-parks", "a_wake_sent_before_the_park_does_not_wake_a_later_park",
   [(L, "                        epoch: observed,\n                        woken: None,",
        "                        epoch: observed,\n                        woken: (self.epoch(wait) != observed).then_some(Waker { actor: BETWEEN_STEPS, kind: OpKind::Begin }),")]),
  ("m12-rerun-probes-woken-actors", "a_wake_all_with_three_waiters_and_one_item_reparks_two",
   [(E, "        if park.woken.is_some()\n            || ledger.epoch(park.wait) != park.epoch\n",
        "        if ledger.epoch(park.wait) != park.epoch\n")]),
  ("m13-repark-after-wake-is-polling", "a_publication_that_helps_another_waiter_is_not_a_heartbeat",
   [(L, "                if !state_unchanged || !advanced.is_empty() {",
        "                if before.parked(actor).is_some_and(|p| p.woken.is_some()) {\n                    return Err((InvariantId::I4, String::from(\"repark\")));\n                }\n                if !state_unchanged || !advanced.is_empty() {")]),
  ("m14-close-wake-not-counted", "a_close_wakes_every_waiter_and_each_answers_end_of_file",
   [(L, "                            .find(|(_, park)| park.wait == wait && park.woken.is_none())",
        "                            .find(|(_, park)| park.wait == wait)")]),
  ("m15-rerun-ignores-in-flight-finish", "a_waiter_whose_kick_is_an_in_flight_finish_is_not_lost",
   [(E, "    if protocol.actor(peer) == actor\n", "    if true || protocol.actor(peer) == actor\n")]),
  ("m17-rerun-counts-broken", "a_parked_op_whose_rerun_is_broken_is_left_to_its_step",
   [(E, "Ok(Ok(Class::NotNow(_))) | Ok(Ok(Class::Broken)) | Ok(Err(_)) | Err(_) => continue,", "Ok(Ok(Class::NotNow(_))) | Ok(Err(_)) | Err(_) => continue,")]),
  ("m17b-rerun-skips-no-corruption-check", "a_waiter_parked_before_a_corruption_owes_no_one_a_wake",
   [(E, "Ok(Ok(Class::NotNow(_))) | Ok(Ok(Class::Broken)) | Ok(Err(_)) | Err(_) => continue,", "Ok(Ok(Class::NotNow(_))) | Ok(Err(_)) | Err(_) => continue,"),
    (E, "            || ledger\n                .corruptions()\n                .any(|object| protocol.reads(state, op, object))\n", "")]),
  ("m18-rerun-not-unwind-caught", "a_parked_op_whose_rerun_panics_is_caught",
   [(E, "        let rerun = catch_unwind(AssertUnwindSafe(|| {\n            protocol.step(&mut probe_state, op, &mut probe_ledger)\n        }));",
        "        let rerun: Result<_, ()> = Ok(protocol.step(&mut probe_state, op, &mut probe_ledger));")]),
  ("m26-declined-never-judged", "a_blocking_declined_with_no_finish_is_still_a_refusal",
   [(E, "    if class == Class::Answer(Answer::Declined) && !protocol.nonblocking(op) {", "    if false && class == Class::Answer(Answer::Declined) && !protocol.nonblocking(op) {")]),
  ("m20-drain-runs-commits", "a_settled_answer_that_only_a_new_commit_would_change_is_not_a_false_refusal",
   [(E, "!matches!(protocol.kind(peer), OpKind::Finish(_))", "!matches!(protocol.kind(peer), OpKind::Finish(_) | OpKind::Commit(_))")]),
  ("m21-no-heartbeat-check", "a_publication_that_changes_nothing_is_a_heartbeat",
   [(L, "        if class == Class::Done\n            && state_unchanged", "        if false\n            && state_unchanged")]),
  ("m23-rerun-any-older-revision", "a_revision_jump_funds_one_rerun_not_one_per_skipped_revision",
   [(L, "                if observed != 0\n", "                if false && observed != 0\n")]),
  ("m24-own-advance-pays", "a_rerun_paid_by_the_actors_own_publication_is_self_funded",
   [(L, "advancer != Advancer::Actor(actor) && revision > observed", "revision > observed")]),
  ("m25-park-after-close-allowed", "a_waiter_woken_by_the_close_that_parks_again_is_refused",
   [(L, "                if self.closed.contains(&wait) {", "                if false && self.closed.contains(&wait) {")]),
  ("m27-corruption-read-need-not-break", "a_corrupted_object_answered_as_anything_but_broken_is_refused",
   [(L, "        if reads_corruption && !broken {", "        if false && reads_corruption && !broken {")]),
  ("m28-broken-without-corruption-allowed", "contention_answered_as_broken_stays_fatal_contention",
   [(L, "        if broken && !reads_corruption {", "        if false && broken && !reads_corruption {")]),
  ("m30-truncation-not-counted", "a_truncated_exploration_does_not_report_a_liveness_verdict",
   [(E, "            truncated += 1;\n", "")]),
  ("m31-always-truncated", "a_closed_exploration_reports_a_liveness_verdict",
   [(E, "        self.truncated == 0\n", "        false\n")]),
  ("m32-liveness-judged-when-no-violation", "two_actors_that_publish_and_rerun_forever_are_never_certified_live",
   [(E, "        self.truncated == 0\n", "        true\n")]),
  ("m33-first-declared-publication-omitted", "shut_publishing_w1_and_silently_advancing_w2_fails",
   [(L, "Effect::Publish(wait) if !advanced.contains(&wait) => {", "Effect::Publish(wait) if false && !advanced.contains(&wait) => {")]),
  ("m34-not-now-may-change-state", "",
   [(L, "                if !state_unchanged || !advanced.is_empty() {", "                if !advanced.is_empty() {")]),
  ("m35-rerun-skips-disabled-ops", "a_silent_change_with_the_parked_op_disabled_is_a_lost_wakeup",
   [(E, "        let mut probe_state = state.clone();\n", "        let mut en = Vec::new();\n        protocol.enabled(state, &mut en);\n        if !en.contains(&op) {\n            continue;\n        }\n        let mut probe_state = state.clone();\n")]),
  ("m36-kick-trusts-declaration", "a_finish_that_never_wakes_does_not_excuse_a_lost_wake",
   [(E, "    let mut kick_state = state.clone();\n", "    if true {\n        return true;\n    }\n    let mut kick_state = state.clone();\n")]),
  ("m37-notnow-same-wait-only", "a_fresh_probe_of_another_wait_is_not_a_lost_wakeup",
   [(E, "Ok(Ok(Class::NotNow(_))) | Ok(Ok(Class::Broken))", "Ok(Ok(Class::NotNow(e))) if e.wait == park.wait => continue,\n            Ok(Ok(Class::Broken))")]),
  ("m38-stranded-unwoken-only", "a_woken_waiter_whose_op_is_never_enabled_again_is_stranded",
   [(E, ".filter(|&at| clean(at) && nodes[at].1.parked(actor).is_none())", ".filter(|&at| clean(at) && nodes[at].1.parked(actor).is_none_or(|p| p.woken.is_some()))")]),
  ("m39-future-park-accepted", "a_bare_wake_cannot_hide_a_park_on_a_future_epoch",
   [(L, "                if observed > now {", "                if false && observed > now {")]),
  ("m40-bare-wake-needs-no-publication", "a_bare_wake_with_no_publication_is_polling",
   [(L, "        if self.stepping.is_none() && !self.unsent.contains(&wait) && self.violation.is_none() {", "        if false && self.stepping.is_none() && !self.unsent.contains(&wait) && self.violation.is_none() {")]),
  ("m41-advance-owes-no-send", "a_bare_wake_between_steps_is_legal_and_satisfies_check_wakes",
   [(L, "        self.unsent.insert(wait);\n", "")]),
  ("m19-heartbeat-ignores-state-change", "a_publication_that_helps_another_waiter_is_not_a_heartbeat",
   [(L, "        if class == Class::Done\n            && state_unchanged", "        if class == Class::Done\n            && true")]),
  ("m29-rerun-verdict-preempts-step-verdict", "contention_answered_as_broken_stays_fatal_contention",
   [(E, "    next_ledger.account(facts, ledger).map_err(with_class)?;\n",
        "    probe_parked(protocol, &next, &next_ledger, &repark(parked, actor, op, class, &next_ledger)).map_err(with_class)?;\n    next_ledger.account(facts, ledger).map_err(with_class)?;\n")]),
  ("m42-ended-world-frees-waiters", "a_stranded_waiter_is_not_excused_by_a_reachable_corruption",
   [(E, "    !ledger.ended() && ledger.corruptions().next().is_none()\n", "    let _ = ledger;\n    true\n"),
    (E, ".filter(|&at| clean(at) && nodes[at].1.parked(actor).is_none())", ".filter(|&at| nodes[at].1.ended() || nodes[at].1.parked(actor).is_none())")]),
  ("m42b-corrupted-world-frees-waiters", "a_recovery_reachable_only_through_a_corruption_frees_no_waiter",
   [(E, "    !ledger.ended() && ledger.corruptions().next().is_none()\n", "    !ledger.ended()\n")]),
  ("m43-fair-cycles-unchecked", "a_kick_withdrawn_before_it_runs_is_a_lost_wakeup",
   [(E, "    if let Some(starving) = starved(protocol, &nodes, &successors) {", "    if let Some(starving) = None::<Starving<P::Op>> {")]),
  ("m43b-fair-if-a-kick-is-ever-enabled", "two_alternating_kicks_neither_continuously_enabled_starve_the_scan",
   [(E, "                throughout.retain(|&op| successors[at].iter().any(|&(_, o)| o == op));", "                throughout.extend(successors[at].iter().map(|&(_, o)| o));")]),
  ("m43d-fairness-counts-unclean-edges", "an_always_enabled_corruption_does_not_make_a_starving_cycle_unfair",
   [(E, "                    .filter(|&&(to, _)| clean(&nodes[to].1))\n", "                    .filter(|&&(to, _)| to == to || clean(&nodes[to].1))\n")]),
  ("m43c-fair-cycle-ignores-the-condition", "a_fair_cycle_on_which_the_condition_never_holds_starves_no_one",
   [(E, "                .filter(|&&at| would_answer(protocol, &nodes[at], actor))", "                .filter(|&&at| at == entry || would_answer(protocol, &nodes[at], actor))")]),
]

# Deferred survivors (stated limits, not in the map): m05-observation-issued-at-enrol
# (V1, #3242: KAT 4 is ignored) and m22-heartbeat-compares-whole-state (the
# current heartbeat rule is this mutant; the projection is #3243).
# Equivalent: m09 (no park can hold a future epoch).

def sh(cmd, **kw):
    return subprocess.run(cmd, cwd=wt, shell=True, capture_output=True, text=True, **kw)

summary = open(os.path.join(out, "summary.txt"), "w")
if sh("git diff --quiet").returncode != 0:
    summary.write("dirty worktree\n"); sys.exit(2)
summary.write("head %s\n" % sh("git rev-parse --short HEAD").stdout.strip())

def run(name, claim):
    log = os.path.join(out, name + ".log")
    r = sh("cargo test -p carrick-model --all-targets > %s 2>&1" % log)
    text = open(log).read()
    res = (re.findall(r"^test result:.*$", text, re.M) or ["no result"])[0]
    failed = re.findall(r"^test (\S+) \.\.\. FAILED$", text, re.M)
    cerr = len(re.findall(r"^error(\[E\d+\])?: (could not compile|aborting|cannot find|mismatched)|^error\[E", text, re.M))
    short = [f.split("::")[-1] for f in failed]
    verdict = "baseline" if not claim and name == "baseline" else (
        "KILLED-BY-CLAIM" if claim and claim in short else ("KILLED-OTHER" if failed or cerr else "SURVIVED"))
    if cerr:
        verdict = "COMPILE-ERROR"
    summary.write("%s %s rc=%d %s claim=%s failed: %s\n" % (name, verdict, r.returncode, res, claim or "-", " ".join(short)))
    summary.flush()

run("baseline", "")
for name, claim, edits in M:
    if only and name not in only:
        continue
    ok = True
    for f, old, new in edits:
        p = os.path.join(wt, f); s = open(p).read()
        if s.count(old) != 1:
            summary.write("%s NOT-APPLIED (%s: %d matches)\n" % (name, f, s.count(old))); ok = False; break
        open(p, "w").write(s.replace(old, new))
    if ok:
        run(name, claim)
    sh("git checkout -- crates/carrick-model")
summary.write("DONE\n")
