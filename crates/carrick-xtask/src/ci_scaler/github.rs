//! GitHub REST access through the director-authenticated `gh` CLI, shared by
//! the Willow and cloudmac controllers. Output is parsed, never logged.
use super::*;
use serde_json::{Value, json};

#[derive(Clone)]
pub(super) struct QueuedJob {
    pub key: JobKey,
    pub event: String,
    pub sha: String,
}

pub(crate) struct Github;
impl Github {
    pub(crate) fn request(
        &self,
        method: &str,
        endpoint: &str,
        body: Option<Value>,
        paginate: bool,
    ) -> Result<Value, ScalerError> {
        Self::request_command(Command::new("gh"), method, endpoint, body, paginate)
    }
    fn request_command(
        mut cmd: Command,
        method: &str,
        endpoint: &str,
        body: Option<Value>,
        paginate: bool,
    ) -> Result<Value, ScalerError> {
        cmd.args(["api", "--method", method, endpoint]);
        if paginate {
            cmd.args(["--paginate", "--slurp"]);
        }
        let input = if let Some(body) = body {
            cmd.args(["--input", "-"]);
            serde_json::to_vec(&body)?
        } else {
            vec![]
        };
        // One body classifier for every `gh api` failure: 404 is Gone; a
        // ref create on an existing name is a held claim (#1597); other
        // 422s stay ordinary failures. Transport failures are classified
        // underneath as `Transient` and only idempotent GETs retry them.
        let mut invoke = || {
            execute_with_failure(&mut cmd, &input, GH_CALL_TIMEOUT, |bytes| {
                let body: Value = serde_json::from_slice(bytes).ok()?;
                if body["status"] == "404" || body["status"] == 404 {
                    return Some(ScalerError::GithubGone);
                }
                ((body["status"] == "422" || body["status"] == 422)
                    && body["message"] == "Reference already exists")
                    .then_some(ScalerError::GithubConflict)
            })
        };
        let output = if method == "GET" {
            retry_transport(invoke)
        } else {
            invoke()
        }?;
        if method == "DELETE"
            || (method == "POST" && endpoint.ends_with("/cancel") && output.is_empty())
        {
            return Ok(Value::Null);
        }
        Ok(serde_json::from_slice(&output)?)
    }
    /// Runs of one workflow file only: demand never lists every run.
    pub(super) fn workflow_runs(
        &self,
        admission: &Admission,
        status: &str,
    ) -> Result<Vec<Value>, ScalerError> {
        let data = self.request(
            "GET",
            &format!(
                "repos/{REPOSITORY}/actions/workflows/{}/runs?status={status}&per_page=100",
                admission.workflow_file()
            ),
            None,
            true,
        )?;
        pages(&data, "workflow_runs")
    }
    pub(super) fn jobs(&self, run: &Value) -> Result<Vec<Value>, ScalerError> {
        let id = run["id"].as_u64().ok_or(ScalerError::External("run id"))?;
        let attempt = run["run_attempt"]
            .as_u64()
            .ok_or(ScalerError::External("run attempt"))?;
        let data = self.request(
            "GET",
            &format!("repos/{REPOSITORY}/actions/runs/{id}/attempts/{attempt}/jobs?per_page=100"),
            None,
            true,
        )?;
        pages(&data, "jobs")
    }
    pub(super) fn coalesced_demand(
        &self,
        ledger: &mut impl assignment::Refusals,
        path: &Path,
        labels: &[&str],
        supersede_gate: Option<crate::ci_receipt::Lane>,
    ) -> Result<Vec<JobKey>, ScalerError> {
        let demand = self.queued_demand(&Admission::Standing, labels)?;
        let mut push_runs: Option<Option<Vec<Value>>> = None;
        let mut records: Option<Option<tempfile::TempDir>> = None;
        let mut cache = std::collections::BTreeMap::new();
        assignment::coalesce_demand(
            ledger,
            demand,
            path,
            |job| {
                let Some(lane) = supersede_gate else {
                    return true;
                };
                self.before_is_judged(lane, job, &mut push_runs, &mut records, &mut cache)
            },
            |entry| {
                Self::cancel_superseded_with(entry, |method, endpoint, body, paginate| {
                    self.request(method, endpoint, body, paginate)
                })
            },
        )
    }

    fn before_is_judged(
        &self,
        lane: crate::ci_receipt::Lane,
        job: &QueuedJob,
        push_runs: &mut Option<Option<Vec<Value>>>,
        records: &mut Option<Option<tempfile::TempDir>>,
        cache: &mut std::collections::BTreeMap<String, bool>,
    ) -> bool {
        let runs = push_runs.get_or_insert_with(|| {
            let endpoint = format!(
                "repos/{REPOSITORY}/actions/workflows/{}/runs?event=push&branch=main&per_page=100",
                Admission::Standing.workflow_file()
            );
            match self.request("GET", &endpoint, None, false) {
                Ok(data) => match data["workflow_runs"].as_array() {
                    Some(runs) => Some(runs.clone()),
                    None => {
                        eprintln!(
                            "main push run listing missing workflow_runs; protecting queued pushes from supersession"
                        );
                        None
                    }
                },
                Err(error) => {
                    eprintln!(
                        "could not list main push runs before supersession; protecting queued pushes: {error}"
                    );
                    None
                }
            }
        });
        let Some(runs) = runs.as_deref() else {
            return false;
        };
        let dir = records.get_or_insert_with(|| match tempfile::tempdir() {
            Ok(dir) => Some(dir),
            Err(error) => {
                eprintln!(
                    "could not create tempdir for gate-record lookup; protecting queued pushes: {error}"
                );
                None
            }
        });
        let Some(dir) = dir.as_ref() else {
            return false;
        };
        Self::before_has_judged_record(
            lane,
            job,
            runs,
            |method, endpoint, body, paginate| self.request(method, endpoint, body, paginate),
            |run, name| crate::ci_receipt::download_gate_record(run, name, &dir.path().join(name)),
            cache,
        )
    }

    fn before_has_judged_record(
        lane: crate::ci_receipt::Lane,
        job: &QueuedJob,
        push_runs: &[Value],
        mut request: impl FnMut(&str, &str, Option<Value>, bool) -> Result<Value, ScalerError>,
        mut fetch: impl FnMut(
            u64,
            &str,
        )
            -> Result<crate::ci_receipt::GateRecord, crate::ci_receipt::ReceiptError>,
        cache: &mut std::collections::BTreeMap<String, bool>,
    ) -> bool {
        let Some(prev) = push_runs
            .iter()
            .filter(|run| {
                Admission::Standing.identifies_run(run)
                    && run["event"] == "push"
                    && run["head_branch"] == "main"
                    && run["id"].as_u64().is_some_and(|id| id < job.key.run.0)
            })
            .max_by_key(|run| run["id"].as_u64().unwrap_or(0))
        else {
            return false;
        };
        let Some(before_sha) = prev["head_sha"].as_str() else {
            return false;
        };
        if before_sha == job.sha {
            return false;
        }
        if let Some(judged) = cache.get(before_sha) {
            return *judged;
        }
        let endpoint = format!(
            "repos/{REPOSITORY}/actions/workflows/{}/runs?head_sha={before_sha}&per_page=100",
            Admission::Standing.workflow_file()
        );
        let judged: Result<bool, ScalerError> = (|| {
            let listing = request("GET", &endpoint, None, false)?;
            let runs = listing["workflow_runs"]
                .as_array()
                .ok_or(ScalerError::External("workflow_runs"))?;
            let mut pairs = Vec::new();
            for run in runs
                .iter()
                .filter(|run| crate::ci_receipt::trusted_baseline_run(run, before_sha))
            {
                let Some(id) = run["id"].as_u64() else {
                    continue;
                };
                let artifacts = request(
                    "GET",
                    &format!("repos/{REPOSITORY}/actions/runs/{id}/artifacts?per_page=100"),
                    None,
                    false,
                )?;
                pairs.push((run.clone(), artifacts));
            }
            match crate::ci_receipt::judged_decision(&pairs, lane, before_sha, &mut fetch) {
                Ok(crate::ci_receipt::Judged::Found { .. }) => Ok(true),
                Ok(crate::ci_receipt::Judged::Pending | crate::ci_receipt::Judged::Missing) => {
                    Ok(false)
                }
                Err(error) => {
                    eprintln!(
                        "could not verify judged gate record for before {before_sha}; not superseding run {}: {error}",
                        job.key.run.0
                    );
                    Ok(false)
                }
            }
        })();
        let result = match judged {
            Ok(value) => value,
            Err(error) => {
                eprintln!(
                    "could not query judged gate record for before {before_sha}; not superseding run {}: {error}",
                    job.key.run.0
                );
                false
            }
        };
        cache.insert(before_sha.to_owned(), result);
        result
    }
    fn queued_demand(
        &self,
        admission: &Admission,
        labels: &[&str],
    ) -> Result<Vec<QueuedJob>, ScalerError> {
        let mut runs = Vec::new();
        for status in ["queued", "in_progress"] {
            runs.extend(self.workflow_runs(admission, status)?);
        }
        Self::queued_jobs(admission, labels, &runs, |run| self.jobs(run))
    }
    fn queued_jobs(
        admission: &Admission,
        labels: &[&str],
        runs: &[Value],
        mut jobs: impl FnMut(&Value) -> Result<Vec<Value>, ScalerError>,
    ) -> Result<Vec<QueuedJob>, ScalerError> {
        let mut demand = Vec::new();
        for run in runs {
            if !admission.identifies_run(run) {
                continue;
            }
            let pending = (|| -> Result<Vec<QueuedJob>, ScalerError> {
                let run_jobs = jobs(run)?;
                let mut candidates = Vec::new();
                for job in run_jobs {
                    let job_labels: Vec<&str> = job["labels"]
                        .as_array()
                        .ok_or(ScalerError::External("job labels"))?
                        .iter()
                        .filter_map(Value::as_str)
                        .collect();
                    if job["status"] != "queued"
                        || job["runner_id"].as_u64().unwrap_or_default() != 0
                        || !labels_match(labels, &job_labels)
                    {
                        continue;
                    }
                    candidates.push(QueuedJob {
                        key: JobKey {
                            run: RunId(run["id"].as_u64().ok_or(ScalerError::External("run id"))?),
                            attempt: run["run_attempt"]
                                .as_u64()
                                .and_then(|n| u32::try_from(n).ok())
                                .ok_or(ScalerError::External("attempt"))?,
                            job: JobId(job["id"].as_u64().ok_or(ScalerError::External("job id"))?),
                        },
                        event: run["event"]
                            .as_str()
                            .ok_or(ScalerError::External("run event"))?
                            .into(),
                        sha: run["head_sha"]
                            .as_str()
                            .ok_or(ScalerError::External("run SHA"))?
                            .into(),
                    });
                }
                Ok(candidates)
            })();
            demand.extend(pending?);
        }
        demand.sort_by_key(|job| job.key.job.0);
        demand.dedup_by_key(|job| job.key.job.0);
        Ok(demand)
    }
    fn cancel_superseded_with(
        entry: &assignment::SupersededPush,
        mut request: impl FnMut(&str, &str, Option<Value>, bool) -> Result<Value, ScalerError>,
    ) -> Result<assignment::CancellationOutcome, ScalerError> {
        use assignment::CancellationOutcome::{Cancelled, Deferred, NotCancelled};
        let result = (|| {
            let run = request(
                "GET",
                &format!("repos/{REPOSITORY}/actions/runs/{}", entry.key.run.0),
                None,
                false,
            )?;
            if !Admission::Standing.identifies_run(&run)
                || run["event"] != "push"
                || run["id"].as_u64() != Some(entry.key.run.0)
                || run["head_sha"] != entry.sha
            {
                return Ok(NotCancelled);
            }
            if run["status"] == "completed" {
                return Ok(assignment::CancellationOutcome::Completed);
            }
            let attempt = run["run_attempt"]
                .as_u64()
                .ok_or(ScalerError::External("run attempt"))?;
            if attempt > u64::from(entry.key.attempt) {
                return Ok(assignment::CancellationOutcome::Completed);
            }
            if attempt < u64::from(entry.key.attempt) {
                return Ok(Deferred);
            }
            if !matches!(
                run["status"].as_str(),
                Some("queued" | "waiting" | "in_progress")
            ) {
                return Ok(Deferred);
            }
            if entry.outcome == Some(Cancelled) {
                return Ok(Cancelled);
            }
            let data = request(
                "GET",
                &format!(
                    "repos/{REPOSITORY}/actions/runs/{}/attempts/{}/jobs?per_page=100",
                    entry.key.run.0, entry.key.attempt
                ),
                None,
                true,
            )?;
            let jobs = pages(&data, "jobs")?;
            if !jobs.iter().any(|job| {
                job["id"].as_u64() == Some(entry.key.job.0)
                    && matches!(job["status"].as_str(), Some("queued" | "waiting"))
            }) {
                return Ok(NotCancelled);
            }
            // A queued KVM job may share a run with an already running HVF job,
            // and vice versa.
            for job in &jobs {
                if job["status"] == "in_progress" {
                    return Ok(Deferred);
                }
                let Some(labels) = job["labels"].as_array() else {
                    return Ok(NotCancelled);
                };
                let hardware = labels.iter().any(|label| label == "self-hosted");
                if hardware
                    && job["status"] != "completed"
                    && !matches!(job["status"].as_str(), Some("queued" | "waiting"))
                {
                    return Ok(Deferred);
                }
            }
            request(
                "POST",
                &format!("repos/{REPOSITORY}/actions/runs/{}/cancel", entry.key.run.0),
                None,
                false,
            )?;
            Ok(Cancelled)
        })();
        match result {
            Err(ScalerError::GithubGone) => Ok(assignment::CancellationOutcome::Gone),
            result => result,
        }
    }
    /// Mint one-use JIT material for `name`. The returned encoded config is
    /// the only GitHub-derived secret a runner host ever receives.
    pub(super) fn generate_jit(
        &self,
        name: &str,
        group: u64,
        labels: &[&str],
    ) -> Result<(RunnerId, String), ScalerError> {
        let config = self.request(
            "POST",
            &format!("repos/{REPOSITORY}/actions/runners/generate-jitconfig"),
            Some(
                json!({"name":name,"runner_group_id":group,"labels":labels,"work_folder":"_work"}),
            ),
            false,
        )?;
        let id = RunnerId(
            config["runner"]["id"]
                .as_u64()
                .ok_or(ScalerError::External("JIT runner ID"))?,
        );
        let jit = config["encoded_jit_config"]
            .as_str()
            .ok_or(ScalerError::External("JIT config"))?
            .to_owned();
        Ok((id, jit))
    }
    /// Re-read admission and attempt immediately before minting a runner.
    /// The hook's policy is bound to this exact run and SHA.
    pub(super) fn vet(&self, admission: &Admission, key: JobKey) -> Result<JobPolicy, ScalerError> {
        Self::vet_inner(admission, key, |method, endpoint, body, paginate| {
            self.request(method, endpoint, body, paginate)
        })
    }

    /// An actual assignment is re-vetted as standing KVM work; no other run
    /// is admitted on a clone.
    pub(super) fn vet_assignment(&self, key: JobKey) -> Result<JobPolicy, ScalerError> {
        self.vet(&Admission::Standing, key)
    }

    fn vet_inner(
        admission: &Admission,
        key: JobKey,
        mut request: impl FnMut(&str, &str, Option<Value>, bool) -> Result<Value, ScalerError>,
    ) -> Result<JobPolicy, ScalerError> {
        let run = request(
            "GET",
            &format!("repos/{REPOSITORY}/actions/runs/{}", key.run.0),
            None,
            false,
        )?;
        // Both queued demand and the final pre-clone/reassignment vet re-read
        // the run from the API; a successful PR-supplied step is insufficient.
        if !admission.identifies_run(&run)
            || run["id"].as_u64() != Some(key.run.0)
            || run["run_attempt"].as_u64() != Some(u64::from(key.attempt))
        {
            return Err(ScalerError::Guard("reserved run is no longer admitted"));
        }
        let sha = run["head_sha"]
            .as_str()
            .ok_or(ScalerError::External("run head SHA"))?
            .to_ascii_lowercase();
        Ok(match admission {
            Admission::Standing => JobPolicy::Bound(RunBinding {
                run: key.run,
                attempt: key.attempt,
                sha,
            }),
        })
    }
    pub(super) fn job(&self, id: JobId) -> Result<Value, ScalerError> {
        self.request(
            "GET",
            &format!("repos/{REPOSITORY}/actions/jobs/{}", id.0),
            None,
            false,
        )
    }
    pub(super) fn assignment(
        &self,
        row: &mut impl RunnerRegistration,
    ) -> Result<Assignment, ScalerError> {
        Self::assignment_inner(row, |method, endpoint, body, paginate| {
            self.request(method, endpoint, body, paginate)
        })
    }
    fn assignment_inner(
        row: &mut impl RunnerRegistration,
        mut request: impl FnMut(&str, &str, Option<Value>, bool) -> Result<Value, ScalerError>,
    ) -> Result<Assignment, ScalerError> {
        let assignment = (|| -> Result<Assignment, ScalerError> {
            if row.runner().is_none() {
                let data = request(
                    "GET",
                    &format!("repos/{REPOSITORY}/actions/runners?per_page=100"),
                    None,
                    true,
                )?;
                let recovered = recover_registration(&*row, &pages(&data, "runners")?)?;
                row.set_runner(recovered);
            }
            let Some(runner) = row.runner() else {
                return Ok(Assignment::Unassigned);
            };
            // Completion of the reserved or recorded job is only a candidate
            // for reclamation; actual running work is checked below.
            let job = request(
                "GET",
                &format!(
                    "repos/{REPOSITORY}/actions/jobs/{}",
                    row.assigned().unwrap_or(row.key().job).0
                ),
                None,
                false,
            )?;
            if runner.0 != 0 && job["runner_id"].as_u64() == Some(runner.0) {
                row.set_assigned(JobId(
                    job["id"]
                        .as_u64()
                        .ok_or(ScalerError::External("assigned id"))?,
                ));
                return Ok(if job["status"] == "completed" {
                    Assignment::Completed
                } else {
                    Assignment::Busy
                });
            }
            let runners = request(
                "GET",
                &format!("repos/{REPOSITORY}/actions/runners?per_page=100"),
                None,
                true,
            )?;
            for registered in pages(&runners, "runners")? {
                if registered["id"].as_u64() == Some(runner.0) {
                    return Ok(if registered["busy"] == true {
                        Assignment::Busy
                    } else if registered["busy"] == false {
                        Assignment::Unassigned
                    } else {
                        Assignment::Unknown
                    });
                }
            }
            // Registration gone and the reserved job never ran on it: the runner
            // ended (rejected, killed or exited). The caller confirms the runner
            // process is gone before destroying anything.
            Ok(Assignment::Unknown)
        })()?;
        if matches!(assignment, Assignment::Busy | Assignment::Completed)
            || now()?.saturating_sub(row.created()) < UNASSIGNED_DRAIN_SECS
        {
            return Ok(assignment);
        }
        // Only pay for repository-wide evidence when the cheap checks would
        // permit reclamation; known busy runners need no additional queries.
        // A reservation is demand provenance, not an assignment. Check all
        // active repository workflows: shared labels can send this runner B
        // while its reserved A remains queued, and registration busy may lag.
        // Failure to obtain this evidence defers reclamation via the caller.
        for status in ["in_progress", "queued", "waiting"] {
            let runs = request(
                "GET",
                &format!("repos/{REPOSITORY}/actions/runs?status={status}&per_page=100"),
                None,
                true,
            )?;
            for run in pages(&runs, "workflow_runs")? {
                let id = run["id"].as_u64().ok_or(ScalerError::External("run id"))?;
                let attempt = run["run_attempt"]
                    .as_u64()
                    .ok_or(ScalerError::External("run attempt"))?;
                let jobs = request(
                    "GET",
                    &format!(
                        "repos/{REPOSITORY}/actions/runs/{id}/attempts/{attempt}/jobs?per_page=100"
                    ),
                    None,
                    true,
                )?;
                for job in pages(&jobs, "jobs")? {
                    if job["status"] != "completed"
                        && (job["runner_name"].as_str() == Some(row.name())
                            || row.runner().is_some_and(|runner| {
                                runner.0 != 0 && job["runner_id"].as_u64() == Some(runner.0)
                            }))
                    {
                        // Only the assignment service may authenticate and persist
                        // B's policy. This observation only withholds reclamation.
                        return Ok(Assignment::Busy);
                    }
                }
            }
        }
        Ok(assignment)
    }
    pub(super) fn registration_exists(&self, row: &Record) -> Result<bool, ScalerError> {
        let runners = self.request(
            "GET",
            &format!("repos/{REPOSITORY}/actions/runners?per_page=100"),
            None,
            true,
        )?;
        let Ok(runners) = pages(&runners, "runners") else {
            return Ok(true);
        };
        if runners
            .iter()
            .any(|runner| runner["name"].as_str().is_none() || runner["id"].as_u64().is_none())
        {
            return Ok(true);
        }
        // Duplicate or malformed registration evidence is unresolved, never
        // authority to close this row or to stop unrelated admission.
        Ok(!matches!(recover_registration(row, &runners), Ok(None)))
    }

    pub(super) fn remove_runner(&self, row: &impl RunnerRegistration) -> Result<(), ScalerError> {
        let runners = self.request(
            "GET",
            &format!("repos/{REPOSITORY}/actions/runners?per_page=100"),
            None,
            true,
        )?;
        let runners = pages(&runners, "runners")?;
        let Some(id) = row.runner().or(recover_registration(row, &runners)?) else {
            return Ok(());
        };
        if let Some(runner) = runners.into_iter().find(|r| r["id"].as_u64() == Some(id.0)) {
            if runner["name"] != row.name() || runner["busy"] != false {
                return Err(ScalerError::Guard(
                    "runner identity changed or still busy; defer removal",
                ));
            }
            self.request(
                "DELETE",
                &format!("repos/{REPOSITORY}/actions/runners/{}", id.0),
                None,
                false,
            )?;
        }
        Ok(())
    }
}

pub(super) fn recover_registration(
    row: &impl RunnerRegistration,
    runners: &[Value],
) -> Result<Option<RunnerId>, ScalerError> {
    let matches: Vec<&Value> = runners.iter().filter(|r| r["name"] == row.name()).collect();
    match matches.as_slice() {
        [] => Ok(None),
        [runner] => Ok(Some(RunnerId(
            runner["id"]
                .as_u64()
                .ok_or(ScalerError::External("recovered runner ID"))?,
        ))),
        _ => Err(ScalerError::Guard(
            "duplicate registration identity; quarantine",
        )),
    }
}
fn pages(data: &Value, field: &str) -> Result<Vec<Value>, ScalerError> {
    let mut result = Vec::new();
    for page in data
        .as_array()
        .ok_or(ScalerError::External("API pagination"))?
    {
        result.extend(
            page[field]
                .as_array()
                .ok_or(ScalerError::External("API page"))?
                .iter()
                .cloned(),
        );
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn ci_scaler_zero_runner_never_owns_unassigned_job() {
        use super::super::mac::MacLedger;
        let mut row = MacLedger::default()
            .reserve(
                JobKey {
                    run: RunId(10),
                    attempt: 1,
                    job: JobId(11),
                },
                100,
            )
            .unwrap();
        row.runner = Some(RunnerId(0));
        let assignment = Github::assignment_inner(&mut row, |_, endpoint, _, _| {
            Ok(if endpoint.contains("/actions/jobs/") {
                json!({"id":11,"runner_id":0,"status":"queued"})
            } else if endpoint.contains("/actions/runners?") {
                json!([{"runners":[{"id":0,"busy":false}]}])
            } else if endpoint.contains("/actions/runs?") {
                json!([{"workflow_runs":[{"id":20,"run_attempt":1}]}])
            } else {
                json!([{"jobs":[{"id":21,"runner_id":0,"status":"queued"}]}])
            })
        })
        .unwrap();
        assert_eq!(assignment, Assignment::Unassigned);
    }

    #[test]
    fn ci_scaler_non_running_rollup_still_owns_diverted_job() {
        use super::super::mac::MacLedger;
        for status in ["queued", "waiting"] {
            for job_status in ["queued", "in_progress"] {
                let mut row = MacLedger::default()
                    .reserve(
                        JobKey {
                            run: RunId(10),
                            attempt: 1,
                            job: JobId(11),
                        },
                        100,
                    )
                    .unwrap();
                row.runner = Some(RunnerId(7));
                let assignment = Github::assignment_inner(&mut row, |_, endpoint, _, _| {
                    Ok(if endpoint.contains("/actions/runs?") {
                        if endpoint.contains("status=in_progress") {
                            json!([{"workflow_runs":[]}])
                        } else {
                            json!([{"workflow_runs":[{"id":20,"run_attempt":1,"status":status}]}])
                        }
                    } else if endpoint.contains("/attempts/1/jobs?") {
                        json!([{"jobs":[{"id":21,"runner_id":7,"status":job_status}]}])
                    } else if endpoint.contains("/actions/jobs/") {
                        json!({"id":11,"runner_id":0,"status":"queued"})
                    } else {
                        json!([{"runners":[{"id":7,"busy":false}]}])
                    })
                })
                .unwrap();
                assert_eq!(assignment, Assignment::Busy, "{status}/{job_status}");
            }
        }
    }

    #[test]
    fn ci_scaler_assignment_request_budget_young_and_completed() {
        use super::super::mac::MacLedger;
        // Demand's documented budget is workflow-scoped (github.rs workflow_runs).
        // Normal polling must use only the reserved job and registration: no N+1 scan.
        for (young, completed, budget) in [(true, false, 2), (false, true, 1)] {
            let mut row = MacLedger::default()
                .reserve(
                    JobKey {
                        run: RunId(10),
                        attempt: 1,
                        job: JobId(11),
                    },
                    if young { now().unwrap() } else { 100 },
                )
                .unwrap();
            row.runner = Some(RunnerId(7));
            let mut calls = 0;
            Github::assignment_inner(&mut row, |_, endpoint, _, _| {
                calls += 1;
                Ok(if endpoint.contains("/actions/jobs/") {
                    json!({"id":11,"runner_id":if completed {7} else {0},
                        "status":if completed {"completed"} else {"queued"}})
                } else if endpoint.contains("/actions/runners?") {
                    json!([{"runners":[{"id":7,"busy":false}]}])
                } else {
                    json!([{"workflow_runs":[]}])
                })
            })
            .unwrap();
            assert_eq!(calls, budget, "young={young} completed={completed}");
        }
    }

    #[test]
    fn ci_scaler_reclaim_checks_actual_running_job_before_idle_registration() {
        use super::super::mac::{MacLedger, MacState, MacStep, mac_step};
        for busy in [true, false] {
            let mut row = MacLedger::default()
                .reserve(
                    JobKey {
                        run: RunId(10),
                        attempt: 1,
                        job: JobId(11),
                    },
                    100,
                )
                .unwrap();
            row.runner = Some(RunnerId(7));
            row.state = MacState::Launched;
            let name = row.name.clone();
            let assignment = Github::assignment_inner(&mut row, |_, endpoint, _, _| {
                Ok(if endpoint.contains("/actions/runs?") {
                    json!([{"workflow_runs":[{"id":20,"run_attempt":1}]}])
                } else if endpoint.contains("/attempts/1/jobs?") {
                    json!([{"jobs":[{"id":21,"runner_name":name,"runner_id":7,
                        "status":if busy {"in_progress"} else {"completed"}}]}])
                } else if endpoint.contains("/actions/jobs/") {
                    json!({"id":11,"runner_id":0,"status":"queued"})
                } else if endpoint.contains("/actions/runners?") {
                    // Registration may lag the job assignment.
                    json!([{"runners":[{"id":7,"name":name,"busy":false}]}])
                } else {
                    panic!("unexpected endpoint: {endpoint}")
                })
            })
            .unwrap();
            assert_eq!(
                mac_step(&row, assignment, false, 2000),
                if busy { MacStep::Wait } else { MacStep::Drain }
            );
        }
    }

    #[test]
    fn reservations_and_assignments_accept_main_push_and_dispatch_only() {
        let key = JobKey {
            run: RunId(1),
            attempt: 1,
            job: JobId(2),
        };
        for (event, branch, admitted) in [
            ("push", "main", true),
            ("schedule", "main", true),
            ("schedule", "work/x", false),
            ("workflow_dispatch", "main", true),
            ("merge_group", "gh-readonly-queue/main/pr-1-abc", false),
            ("pull_request", "main", false),
            ("workflow_dispatch", "work/x", false),
        ] {
            let run = json!({"id":1,"run_attempt":1,"event":event,
                "head_sha":"a".repeat(40),"head_branch":branch,
                "path":KERNEL_RUNTIME_WORKFLOW,
                "repository":{"full_name":REPOSITORY},
                "head_repository":{"full_name":REPOSITORY},
                "actor":{"login":"tjfontaine"},
                "triggering_actor":{"login":"tjfontaine"}});
            let result = Github::vet_inner(&Admission::Standing, key, |method, endpoint, _, _| {
                assert_eq!(method, "GET");
                assert!(endpoint.ends_with("/runs/1"), "{endpoint}");
                Ok(run.clone())
            });
            assert_eq!(result.is_ok(), admitted, "{event} {branch}");
            if let Ok(policy) = result {
                assert!(
                    policy
                        .authorize(&JobContext {
                            repository: REPOSITORY.into(),
                            actor: "tjfontaine".into(),
                            triggering_actor: "tjfontaine".into(),
                            event: event.into(),
                            workflow_ref: format!(
                                "{REPOSITORY}/{KERNEL_RUNTIME_WORKFLOW}@refs/heads/{branch}"
                            ),
                            git_ref: format!("refs/heads/{branch}"),
                            sha: "a".repeat(40),
                            run_id: 1,
                            run_attempt: 1,
                        })
                        .is_ok()
                );
            }
        }
    }
    fn push_run(n: u64) -> Value {
        json!({"id":n,"run_attempt":1,"event":"push","status":"in_progress",
            "head_sha":format!("{n:040x}"),"head_branch":"main","path":KERNEL_RUNTIME_WORKFLOW,
            "repository":{"full_name":REPOSITORY},"head_repository":{"full_name":REPOSITORY}})
    }
    fn hardware_job(n: u64, labels: &[&str], status: &str) -> Value {
        json!({"id":n,"name":"hardware","labels":labels,"status":status,
            "started_at":if status=="queued" {Value::Null} else {json!("2026-10-18T00:00:00Z")},
            "conclusion":Value::Null})
    }
    #[test]
    fn three_queued_pushes_cancel_two_with_durable_reason_and_running_push_is_untouched() {
        use super::super::assignment::{CancellationOutcome, coalesce_demand};
        for labels in [&HVF_LABELS[..], &LABELS[..]] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("ledger.json");
            let mut ledger = Ledger::default();
            let runs: Vec<_> = (1..=4).map(push_run).collect();
            let demand = Github::queued_jobs(&Admission::Standing, labels, &runs, |run| {
                let n = run["id"].as_u64().unwrap();
                Ok(vec![hardware_job(
                    n,
                    labels,
                    if n == 4 { "in_progress" } else { "queued" },
                )])
            })
            .unwrap();
            let mut cancelled = Vec::new();
            let ordered = coalesce_demand(
                &mut ledger,
                demand.clone(),
                &path,
                |_| true,
                |entry| {
                    // Intent and its cause must reach disk before any GitHub mutation.
                    let durable: Value =
                        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
                    assert!(
                        durable["superseded"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .any(|r| r["key"]["run"] == entry.key.run.0
                                && r["reason"] == entry.reason)
                    );
                    assert_eq!(entry.reason, format!("superseded by {:040x}", 3));
                    Github::cancel_superseded_with(entry, |method, endpoint, _, _| {
                        if method == "GET" && endpoint.ends_with("/jobs?per_page=100") {
                            return Ok(
                                json!([{"jobs":[hardware_job(entry.key.run.0,labels,"queued")]}]),
                            );
                        }
                        if method == "GET" {
                            return Ok(push_run(entry.key.run.0));
                        }
                        assert_eq!(method, "POST");
                        assert!(endpoint.ends_with("/cancel"));
                        cancelled.push(entry.key.run.0);
                        Ok(Value::Null)
                    })
                },
            )
            .unwrap();
            assert_eq!(ordered.iter().map(|k| k.run.0).collect::<Vec<_>>(), vec![3]);
            assert_eq!(cancelled, vec![1, 2]);
            assert!(!cancelled.contains(&4));
            let durable = Ledger::load(&path).unwrap().superseded;
            assert!(
                durable
                    .iter()
                    .all(|entry| entry.outcome == Some(CancellationOutcome::Cancelled))
            );
            assert_eq!(
                coalesce_demand(
                    &mut ledger,
                    demand,
                    &path,
                    |_| true,
                    |entry| {
                        Github::cancel_superseded_with(entry, |method, _, _, _| {
                            assert_eq!(
                                method, "GET",
                                "do not repeat an accepted cancellation POST"
                            );
                            Ok(push_run(entry.key.run.0))
                        })
                    },
                )
                .unwrap(),
                ordered
            );
        }
    }
    #[test]
    fn coalescing_rechecks_started_hardware_in_both_lanes_and_never_cancels_dispatch() {
        use super::super::assignment::{CancellationOutcome, SupersededPush};
        let entry = SupersededPush {
            key: JobKey {
                run: RunId(1),
                attempt: 1,
                job: JobId(1),
            },
            sha: format!("{:040x}", 1),
            reason: format!("superseded by {:040x}", 3),
            outcome: None,
            created: now().unwrap(),
        };
        for started in [
            hardware_job(1, &HVF_LABELS, "in_progress"),
            hardware_job(2, &LABELS, "in_progress"),
            json!({"id":3,"name":"Signed fixtures","labels":["ubuntu-latest"],"status":"in_progress","started_at":"now"}),
        ] {
            let result = Github::cancel_superseded_with(&entry, |method, endpoint, _, _| {
                assert_eq!(
                    method, "GET",
                    "running jobs must never receive cancellation"
                );
                if endpoint.ends_with("/jobs?per_page=100") {
                    Ok(json!([{"jobs":[hardware_job(1,&HVF_LABELS,"queued"),started]}]))
                } else {
                    Ok(push_run(1))
                }
            })
            .unwrap();
            assert_eq!(result, CancellationOutcome::Deferred);
        }
        let result = Github::cancel_superseded_with(&entry, |method, _, _, _| {
            assert_eq!(method, "GET");
            let mut dispatch = push_run(1);
            dispatch["event"] = "workflow_dispatch".into();
            dispatch["actor"] = json!({"login":"tjfontaine"});
            dispatch["triggering_actor"] = json!({"login":"tjfontaine"});
            Ok(dispatch)
        })
        .unwrap();
        assert_eq!(result, CancellationOutcome::NotCancelled);
    }
    #[test]
    fn cancel_error_does_not_block_newest_admission_and_is_retried_after_restart() {
        use super::super::assignment::{CancellationOutcome, coalesce_demand};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ledger.json");
        let mut ledger = Ledger::default();
        let demand = (1..=3)
            .map(|n| QueuedJob {
                key: JobKey {
                    run: RunId(n),
                    attempt: 1,
                    job: JobId(n),
                },
                event: "push".into(),
                sha: format!("{n:040x}"),
            })
            .collect::<Vec<_>>();
        let ordered = coalesce_demand(
            &mut ledger,
            demand.clone(),
            &path,
            |_| true,
            |_| Err(ScalerError::External("Actions unavailable")),
        )
        .unwrap();
        let admitted = assignment::admit_demand(&mut ledger, &path, ordered, Ok)
            .unwrap()
            .unwrap();
        assert_eq!(admitted.run, RunId(3));
        assert!(ledger.reserve(admitted, &[], 100, Concurrency::ONE).is_ok());
        let pending: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(
            pending["superseded"][0]["reason"],
            format!("superseded by {:040x}", 3)
        );
        assert!(
            pending["superseded"]
                .as_array()
                .unwrap()
                .iter()
                .all(|entry| entry["outcome"] == "Deferred")
        );
        let mut checked = Vec::new();
        let mut ledger = Ledger::load(&path).unwrap();
        let selected = coalesce_demand(
            &mut ledger,
            demand,
            &path,
            |_| true,
            |entry| {
                checked.push(entry.key.run.0);
                Ok(if entry.key.run.0 == 1 {
                    CancellationOutcome::NotCancelled
                } else {
                    CancellationOutcome::Cancelled
                })
            },
        )
        .unwrap();
        assert_eq!(checked, vec![1, 2]);
        assert_eq!(
            selected.iter().map(|k| k.run.0).collect::<Vec<_>>(),
            vec![3]
        );
    }
    #[test]
    fn completed_opposite_lane_does_not_strand_superseded_queued_hardware() {
        use super::super::assignment::{CancellationOutcome, SupersededPush};
        let entry = SupersededPush {
            key: JobKey {
                run: RunId(1),
                attempt: 1,
                job: JobId(1),
            },
            sha: format!("{:040x}", 1),
            reason: format!("superseded by {:040x}", 3),
            outcome: None,
            created: now().unwrap(),
        };
        for (target, other) in [
            (&HVF_LABELS[..], &LABELS[..]),
            (&LABELS[..], &HVF_LABELS[..]),
        ] {
            let mut posted = false;
            let result = Github::cancel_superseded_with(&entry, |method, endpoint, _, _| {
                if method == "GET" && endpoint.ends_with("/jobs?per_page=100") {
                    let mut finished = hardware_job(2, other, "completed");
                    finished["conclusion"] = "success".into();
                    Ok(json!([{"jobs":[hardware_job(1,target,"queued"),finished]}]))
                } else if method == "GET" {
                    Ok(push_run(1))
                } else {
                    assert_eq!(method, "POST");
                    posted = true;
                    Ok(Value::Null)
                }
            })
            .unwrap();
            assert_eq!(result, CancellationOutcome::Cancelled);
            assert!(posted);
        }
    }
    #[test]
    fn observed_running_lane_defers_cleanup_across_restart_until_it_finishes() {
        use super::super::assignment::{CancellationOutcome, coalesce_demand};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ledger.json");
        let demand = [1, 3].map(|n| QueuedJob {
            key: JobKey {
                run: RunId(n),
                attempt: 1,
                job: JobId(n),
            },
            event: "push".into(),
            sha: format!("{n:040x}"),
        });
        let mut checks = 0;
        let mut posts = 0;
        for round in 0..2 {
            let mut ledger = Ledger::load(&path).unwrap();
            let ordered = coalesce_demand(
                &mut ledger,
                demand.to_vec(),
                &path,
                |_| true,
                |entry| {
                checks += 1;
                Github::cancel_superseded_with(entry, |method, endpoint, _, _| {
                    if method == "GET" && endpoint.ends_with("/jobs?per_page=100") {
                        Ok(json!([{"jobs":[hardware_job(1,&LABELS,"queued"),
                            hardware_job(2,&HVF_LABELS,if round==0 {"in_progress"} else {"completed"})]}]))
                    } else if method == "GET" {
                        Ok(push_run(1))
                    } else {
                        assert_eq!(round,1,"never cancel observed running work");
                        assert_eq!(method,"POST");
                        posts += 1;
                        Ok(Value::Null)
                    }
                })
            }).unwrap();
            assert_eq!(
                ordered.iter().map(|key| key.run.0).collect::<Vec<_>>(),
                vec![3]
            );
        }
        assert_eq!(
            checks, 2,
            "deferred cleanup must survive restart and be rechecked"
        );
        assert_eq!(posts, 1);
        assert_eq!(
            Ledger::load(&path).unwrap().superseded[0].outcome,
            Some(CancellationOutcome::Cancelled)
        );
    }
    fn cleanup_entry() -> assignment::SupersededPush {
        assignment::SupersededPush {
            key: JobKey {
                run: RunId(1),
                attempt: 1,
                job: JobId(1),
            },
            sha: format!("{:040x}", 1),
            reason: format!("superseded by {:040x}", 3),
            outcome: None,
            created: now().unwrap(),
        }
    }
    #[test]
    fn queued_or_waiting_job_with_started_at_populated_is_cancelled_by_status() {
        for status in ["queued", "waiting"] {
            let mut posted = false;
            let outcome =
                Github::cancel_superseded_with(&cleanup_entry(), |method, endpoint, _, _| {
                    if method == "GET" && endpoint.ends_with("/jobs?per_page=100") {
                        let mut job = hardware_job(1, &HVF_LABELS, status);
                        job["started_at"] = "2026-10-18T00:00:00Z".into();
                        Ok(json!([{"jobs":[job]}]))
                    } else if method == "GET" {
                        Ok(push_run(1))
                    } else {
                        assert_eq!(method, "POST");
                        posted = true;
                        Ok(Value::Null)
                    }
                })
                .unwrap();
            assert_eq!(outcome, assignment::CancellationOutcome::Cancelled);
            assert!(posted, "status={status} must permit cancellation");
        }
    }
    #[test]
    fn serial_host_github_422_on_an_existing_ref_alone_is_a_claim_conflict() {
        // #1597: the cross-host claim relies on exactly this response shape,
        // which `gh api` printed verbatim for a duplicate `POST /git/refs`
        // in a live probe (2026-11-04). Any other 422 stays a plain failure.
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let gh = dir.path().join("gh");
        for (body, conflict) in [
            (
                r#"{"message":"Reference already exists","documentation_url":"https://docs.github.com/rest/git/refs#create-a-reference","status":"422"}"#,
                true,
            ),
            (r#"{"message":"Validation Failed","status":"422"}"#, false),
            (
                r#"{"message":"Reference already exists","status":"409"}"#,
                false,
            ),
        ] {
            crate::lock_file::tests::write_test_executable(
                &gh,
                format!("#!/bin/sh\nprintf '%s' '{body}'\nexit 1\n"),
                std::fs::Permissions::from_mode(0o755),
            );
            let result = Github::request_command(
                Command::new(&gh),
                "POST",
                "repos/carrick-sh/carrick/git/refs",
                Some(json!({"ref": "refs/ci-claims/job/1-1-1/g0", "sha": "0".repeat(40)})),
                false,
            );
            assert_eq!(
                matches!(result, Err(ScalerError::GithubConflict)),
                conflict,
                "{body}: {result:?}"
            );
            assert!(result.is_err());
        }
    }
    #[test]
    fn serial_host_github_404_settles_cleanup_as_gone_without_leaking_response_body() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let gh = dir.path().join("gh");
        for status in ["404", "403"] {
            crate::lock_file::tests::write_test_executable(
                &gh,
                format!(
                    "#!/bin/sh\nprintf '%s' '{{\"message\":\"sensitive-body\",\"status\":\"{status}\"}}'\nexit 1\n"
                ),
                std::fs::Permissions::from_mode(0o755),
            );
            let decision = Github::cancel_superseded_with(
                &cleanup_entry(),
                |method, endpoint, body, paginate| {
                    Github::request_command(Command::new(&gh), method, endpoint, body, paginate)
                },
            );
            if status == "404" {
                assert!(decision.is_ok(), "{decision:?}");
                assert_eq!(
                    serde_json::to_value(decision.unwrap()).unwrap(),
                    json!("Gone")
                );
            } else {
                let error = decision.unwrap_err().to_string();
                assert!(!error.contains("sensitive-body"), "{error}");
            }
        }
    }
    #[test]
    fn completed_or_cancelled_run_is_pruned_after_an_accepted_cancel_request() {
        for conclusion in ["success", "cancelled"] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("ledger");
            let mut entry = cleanup_entry();
            entry.outcome = Some(assignment::CancellationOutcome::Cancelled);
            let mut ledger = Ledger {
                superseded: vec![entry],
                ..Ledger::default()
            };
            let mut queries = 0;
            assignment::coalesce_demand(
                &mut ledger,
                vec![],
                &path,
                |_| true,
                |entry| {
                    Github::cancel_superseded_with(entry, |method, _, _, _| {
                        assert_eq!(method, "GET");
                        queries += 1;
                        let mut run = push_run(1);
                        run["status"] = "completed".into();
                        run["conclusion"] = conclusion.into();
                        Ok(run)
                    })
                },
            )
            .unwrap();
            assert_eq!(queries, 1);
            assert!(ledger.superseded.is_empty());
        }
    }
    #[test]
    fn unknown_or_older_attempt_metadata_cannot_retire_live_supersession() {
        for attempt in [Value::Null, json!(0)] {
            let outcome = Github::cancel_superseded_with(&cleanup_entry(), |method, _, _, _| {
                assert_eq!(method, "GET");
                let mut run = push_run(1);
                run["run_attempt"] = attempt.clone();
                Ok(run)
            });
            assert!(
                !matches!(outcome, Ok(assignment::CancellationOutcome::Completed)),
                "{outcome:?}"
            );
        }
    }

    #[test]
    fn before_has_judged_record_checks_preceding_push_and_accepts_owner_seed_or_bootstrap() {
        use crate::ci_receipt::{GateRecord, Lane, RecordOrigin, artifact_name, gate_record_name};
        let prev = push_run(10);
        let prev_sha = prev["head_sha"].as_str().unwrap().to_owned();
        let job = QueuedJob {
            key: JobKey {
                run: RunId(20),
                attempt: 1,
                job: JobId(21),
            },
            event: "push".into(),
            sha: format!("{:040x}", 20),
        };
        let receipt = artifact_name(Lane::Kvm, &prev_sha, 1);
        let record_name = gate_record_name(Lane::Kvm, &prev_sha, 1);
        let mk_record = |origin| GateRecord {
            lane: Lane::Kvm,
            candidate: prev_sha.clone(),
            receipt: receipt.clone(),
            origin,
            unresolved: Default::default(),
        };

        // No preceding push run -> false (fail safe).
        assert!(!Github::before_has_judged_record(
            Lane::Kvm,
            &job,
            &[],
            |_, _, _, _| panic!("no API call without predecessor"),
            |_, _| panic!("no download without predecessor"),
            &mut Default::default(),
        ));

        // Predecessor has receipt only (no gate record) -> false.
        assert!(!Github::before_has_judged_record(
            Lane::Kvm,
            &job,
            std::slice::from_ref(&prev),
            |_, endpoint, _, _| {
                if endpoint.contains("head_sha=") {
                    Ok(json!({"workflow_runs": [prev]}))
                } else {
                    Ok(json!({"artifacts": [{"name": receipt, "expired": false}]}))
                }
            },
            |_, _| panic!("no gate record to download"),
            &mut Default::default(),
        ));

        // Predecessor has matching gate record (bootstrap counts as judged) -> true.
        for origin in [RecordOrigin::Gate, RecordOrigin::Bootstrap] {
            let mut cache = Default::default();
            assert!(Github::before_has_judged_record(
                Lane::Kvm,
                &job,
                std::slice::from_ref(&prev),
                |_, endpoint, _, _| {
                    if endpoint.contains("head_sha=") {
                        Ok(json!({"workflow_runs": [prev]}))
                    } else {
                        Ok(json!({"artifacts": [
                            {"name": receipt, "expired": false},
                            {"name": record_name, "expired": false}
                        ]}))
                    }
                },
                |run, name| {
                    assert_eq!((run, name), (10, record_name.as_str()));
                    Ok(mk_record(origin))
                },
                &mut cache,
            ));
            assert_eq!(cache.get(&prev_sha), Some(&true));
        }

        // Unjudged push run whose SHA was later seeded by an owner dispatch -> true.
        let mut seed_run = push_run(15);
        seed_run["event"] = "workflow_dispatch".into();
        seed_run["head_sha"] = prev_sha.clone().into();
        seed_run["actor"] = json!({"login": "tjfontaine"});
        seed_run["triggering_actor"] = json!({"login": "tjfontaine"});
        assert!(Github::before_has_judged_record(
            Lane::Kvm,
            &job,
            std::slice::from_ref(&prev),
            |_, endpoint, _, _| {
                if endpoint.contains("head_sha=") {
                    Ok(json!({"workflow_runs": [prev, seed_run]}))
                } else if endpoint.contains("/runs/10/artifacts") {
                    Ok(json!({"artifacts": [{"name": receipt, "expired": false}]}))
                } else {
                    Ok(json!({"artifacts": [
                        {"name": receipt, "expired": false},
                        {"name": record_name, "expired": false}
                    ]}))
                }
            },
            |run, _| {
                assert_eq!(run, 15);
                Ok(mk_record(RecordOrigin::Seed))
            },
            &mut Default::default(),
        ));

        // API error while checking before -> false (fail safe).
        assert!(!Github::before_has_judged_record(
            Lane::Kvm,
            &job,
            std::slice::from_ref(&prev),
            |_, _, _, _| Err(ScalerError::External("boom")),
            |_, _| panic!("no download on API error"),
            &mut Default::default(),
        ));
    }

    #[test]
    fn before_has_judged_record_fails_safe_when_gate_record_download_times_out() {
        use crate::ci_receipt::{
            GateRecord, Lane, RecordOrigin, artifact_name, download_gate_record_command,
            gate_record_name,
        };
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let prev = push_run(10);
        let prev_sha = prev["head_sha"].as_str().unwrap().to_owned();
        let job = QueuedJob {
            key: JobKey {
                run: RunId(20),
                attempt: 1,
                job: JobId(21),
            },
            event: "push".into(),
            sha: format!("{:040x}", 20),
        };
        let receipt = artifact_name(Lane::Kvm, &prev_sha, 1);
        let record_name = gate_record_name(Lane::Kvm, &prev_sha, 1);
        let record = GateRecord {
            lane: Lane::Kvm,
            candidate: prev_sha.clone(),
            receipt: receipt.clone(),
            origin: RecordOrigin::Gate,
            unresolved: Default::default(),
        };
        let record_json = serde_json::to_string(&record).unwrap();
        let gh = dir.path().join("gh");
        crate::lock_file::tests::write_test_executable(
            &gh,
            format!(
                "#!/bin/sh\ndir=\"\"\nwhile [ \"$#\" -gt 0 ]; do\n  if [ \"$1\" = \"--dir\" ]; then dir=\"$2\"; shift 2; else shift; fi\ndone\nsleep 5\nprintf '%s\\n' '{record_json}' > \"$dir/gate-record.json\"\n"
            ),
            std::fs::Permissions::from_mode(0o755),
        );
        let record_dir = dir.path().join(&record_name);
        let mut download_error = None;
        let mut cache = Default::default();
        let judged = Github::before_has_judged_record(
            Lane::Kvm,
            &job,
            std::slice::from_ref(&prev),
            |_, endpoint, _, _| {
                if endpoint.contains("head_sha=") {
                    Ok(json!({"workflow_runs": [prev]}))
                } else {
                    Ok(json!({"artifacts": [
                        {"name": receipt, "expired": false},
                        {"name": record_name, "expired": false}
                    ]}))
                }
            },
            |run, name| {
                let result = download_gate_record_command(
                    Command::new(&gh),
                    run,
                    name,
                    &record_dir,
                    Duration::from_millis(100),
                );
                if let Err(err) = &result {
                    download_error = Some(err.to_string());
                }
                result
            },
            &mut cache,
        );
        assert!(!judged, "stalled gate-record download must not supersede");
        assert_eq!(cache.get(&prev_sha), Some(&false));
        assert_eq!(GH_CALL_TIMEOUT, Duration::from_secs(60));
        let err = download_error.expect("stalled download must time out");
        assert!(err.contains("Timeout"), "{err}");
        assert!(!record_dir.join("gate-record.json").exists());
    }
}
