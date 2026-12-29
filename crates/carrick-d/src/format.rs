//! Text (dtrace-like, plus full provenance) and fixed-form JSON rendering for [`RunOutput`].
use crate::engine::{
    AggKey, KeyPart, LostSummary, RunOutput, escape_guest_text, i64_to_u64_wrapping,
};
use std::cmp::Ordering;

impl RunOutput {
    /// Formats ONLY the `printf` and aggregation body in exact `dtrace -q` layout (for
    /// byte-for-byte comparison with real `dtrace` records).
    pub fn to_dtrace_text(&self) -> String {
        let mut out = String::new();
        for p in &self.prints {
            out.push_str(p);
        }

        // DTrace always prints a blank line separating `printf` output from aggregations
        // (which is also the trailing empty line when no aggregations are printed).
        out.push('\n');

        for table in &self.tables {
            if !table.rows.is_empty() {
                let mut rows: Vec<(&AggKey, u64)> =
                    table.rows.iter().map(|(k, &v)| (k, v)).collect();
                rows.sort_by(|(ka, va), (kb, vb)| {
                    va.cmp(vb).then_with(|| cmp_agg_key_dtrace(ka, kb))
                });
                for (key, count) in rows {
                    format_agg_row(&mut out, key, count);
                }
            }
        }
        out
    }

    /// Formats the full run output as human-readable text, including provenance (samples,
    /// capture duration, asked/reached rate, 5% shortfall warning, kernel id), empty-answer
    /// explanation, errors, drops, lost samples, cut stacks, and truncation/timeout notices.
    pub fn to_text(&self) -> String {
        let mut out = self.to_dtrace_text();

        if let Some(reason) = &self.empty_reason {
            out.push_str(&format!("empty: {reason}\n"));
        }

        for table in &self.tables {
            if table.dropped > 0 {
                out.push_str(&format!(
                    "dropped {} updates in {} (table limit {})\n",
                    table.dropped, table.name, self.max_table_rows.0
                ));
            }
        }

        for err in &self.errors {
            out.push_str(&format!("error: {err}\n"));
        }

        if let Some(warn) = &self.rate_shortfall {
            out.push_str(&format!("warning: {warn}\n"));
        }

        if self.lost.total > 0 {
            if self.lost.has_unknown_count() {
                out.push_str(&format!(
                    "lost {} known samples + unknown count (cpu_late={}, cpu_not_running={}, cpu_refused={}, moved={}, list_changed={}, too_many_threads={})\n",
                    self.lost.known_total,
                    self.lost.cpu_late,
                    self.lost.cpu_not_running,
                    self.lost.cpu_refused,
                    self.lost.moved,
                    self.lost.list_changed,
                    self.lost.too_many_threads
                ));
            } else {
                let denom = self.samples.total.saturating_add(self.lost.known_total);
                let pct_tenths = if denom == 0 {
                    0
                } else {
                    u128::from(u64::try_from(self.lost.known_total).unwrap_or(0))
                        .saturating_mul(1000)
                        .checked_div(u128::from(u64::try_from(denom).unwrap_or(1)))
                        .unwrap_or(0)
                };
                let whole = pct_tenths.checked_div(10).unwrap_or(0);
                let frac = pct_tenths.checked_rem(10).unwrap_or(0);
                out.push_str(&format!(
                    "lost {} samples ({whole}.{frac}% of {denom}: cpu_late={}, cpu_not_running={}, cpu_refused={}, moved={})\n",
                    self.lost.known_total,
                    self.lost.cpu_late,
                    self.lost.cpu_not_running,
                    self.lost.cpu_refused,
                    self.lost.moved
                ));
            }
        }

        if self.cut_stacks > 0 {
            out.push_str(&format!(
                "cut stacks: {} of {} samples\n",
                self.cut_stacks, self.samples.total
            ));
        }

        if !self.stripped_frames.is_empty() {
            out.push_str(&format!(
                "stripped leading frames: {}\n",
                self.stripped_frames.join(", ")
            ));
        }

        if self.output_truncated {
            out.push_str("printf output truncated at byte limit\n");
        }

        if self.timed_out {
            let secs = self
                .timeout
                .as_nanos()
                .checked_div(1_000_000_000)
                .unwrap_or(0);
            out.push_str(&format!("ended after {secs}s limit (no exit)\n"));
        }

        let duration_str = self.duration.map_or_else(
            || "unknown (bounds not in Looks)".to_owned(),
            |d| d.to_string(),
        );
        let asked_str = self
            .asked_rate
            .map_or_else(|| "unknown".to_owned(), |r| r.to_string());
        let reached_str = self
            .reached_rate
            .map_or_else(|| "unknown".to_owned(), |r| r.to_string());
        out.push_str(&format!(
            "basis: samples={} (profile={}, waits={}, ready={}, lock_waits={}), duration={}, asked_rate={}, reached_rate={}, kernel={}\n",
            self.samples.total,
            self.samples.profile,
            self.samples.waits,
            self.samples.ready,
            self.samples.lock_waits,
            duration_str,
            asked_str,
            reached_str,
            self.kernel
        ));

        out
    }

    /// Formats the run output as deterministic, fixed-schema JSON (`schema: 3`) with full
    /// provenance.
    pub fn to_json(&self) -> String {
        let mut out = String::from("{\"schema\":3,\"kernel\":");
        push_json_str(&mut out, &self.kernel.to_string());
        out.push_str(&format!(
            ",\"samples\":{{\"total\":{},\"profile\":{},\"waits\":{},\"ready\":{},\"lock_waits\":{},\"custom\":{}}},\"duration_ns\":",
            self.samples.total,
            self.samples.profile,
            self.samples.waits,
            self.samples.ready,
            self.samples.lock_waits,
            self.samples.custom
        ));
        match self.duration {
            Some(d) => out.push_str(&d.as_nanos().to_string()),
            None => out.push_str("null"),
        }
        out.push_str(",\"asked_rate_hz\":");
        match self.asked_rate {
            Some(r) => out.push_str(&r.get().to_string()),
            None => out.push_str("null"),
        }
        out.push_str(",\"reached_rate_hz\":");
        match self.reached_rate {
            Some(r) => out.push_str(&r.get().to_string()),
            None => out.push_str("null"),
        }
        out.push_str(",\"rate_shortfall\":");
        match &self.rate_shortfall {
            Some(w) => push_json_str(&mut out, w),
            None => out.push_str("null"),
        }
        out.push_str(",\"empty_reason\":");
        match &self.empty_reason {
            Some(r) => push_json_str(&mut out, r),
            None => out.push_str("null"),
        }
        out.push_str(&format!(
            ",\"cut_stacks\":{},\"output_truncated\":{},\"exit_code\":",
            self.cut_stacks, self.output_truncated
        ));
        match self.exit_code {
            Some(c) => out.push_str(&c.to_string()),
            None => out.push_str("null"),
        }
        out.push_str(&format!(",\"timed_out\":{},\"prints\":[", self.timed_out));
        for (i, p) in self.prints.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            push_json_str(&mut out, p);
        }
        out.push_str("],\"errors\":[");
        for (i, e) in self.errors.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            push_json_str(&mut out, e);
        }
        out.push_str("],\"tables\":[");
        for (ti, table) in self.tables.iter().enumerate() {
            if ti > 0 {
                out.push(',');
            }
            out.push_str("{\"name\":");
            push_json_str(&mut out, &table.name.0);
            out.push_str(&format!(",\"dropped\":{},\"rows\":[", table.dropped));
            let mut rows: Vec<(&AggKey, u64)> = table.rows.iter().map(|(k, &v)| (k, v)).collect();
            rows.sort_by(|(ka, va), (kb, vb)| va.cmp(vb).then_with(|| cmp_agg_key_dtrace(ka, kb)));
            for (ri, (key, count)) in rows.iter().enumerate() {
                if ri > 0 {
                    out.push(',');
                }
                out.push_str("{\"key\":");
                push_json_key(&mut out, key);
                out.push_str(&format!(",\"count\":{count}}}"));
            }
            out.push_str("]}");
        }
        out.push_str("],\"stripped_frames\":[");
        for (i, f) in self.stripped_frames.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            push_json_str(&mut out, f);
        }
        out.push_str("],\"lost\":");
        push_json_lost(&mut out, &self.lost);
        out.push('}');
        out
    }
}

fn push_json_lost(out: &mut String, lost: &LostSummary) {
    out.push_str(&format!(
        "{{\"total\":{},\"known_total\":{},\"has_unknown_count\":{},\"cpu_late\":{},\"cpu_not_running\":{},\"cpu_refused\":{},\"moved\":{},\"list_changed\":{},\"too_many_threads\":{}}}",
        lost.total,
        lost.known_total,
        lost.has_unknown_count(),
        lost.cpu_late,
        lost.cpu_not_running,
        lost.cpu_refused,
        lost.moved,
        lost.list_changed,
        lost.too_many_threads
    ));
}

fn cmp_agg_key_dtrace(a: &AggKey, b: &AggKey) -> Ordering {
    for (ka, kb) in a.0.iter().zip(b.0.iter()) {
        let ord = match (ka, kb) {
            (KeyPart::Int(x), KeyPart::Int(y)) => {
                i64_to_u64_wrapping(*x).cmp(&i64_to_u64_wrapping(*y))
            }
            (KeyPart::Uint(x), KeyPart::Uint(y)) => x.cmp(y),
            _ => ka.cmp(kb),
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    a.0.len().cmp(&b.0.len())
}

fn format_agg_row(out: &mut String, key: &AggKey, count: u64) {
    let has_stack = key.0.iter().any(|p| matches!(p, KeyPart::Stack(_)));
    if has_stack {
        for part in &key.0 {
            match part {
                KeyPart::Stack(frames) => {
                    if frames.is_empty() {
                        out.push_str("              <empty>\n");
                    } else {
                        for frame in frames {
                            out.push_str(&format!("              {}\n", escape_guest_text(frame)));
                        }
                    }
                }
                KeyPart::Int(n) => out.push_str(&format!(" {n:>8}\n")),
                KeyPart::Uint(u) => out.push_str(&format!(" {u:>8}\n")),
                KeyPart::Idle => out.push_str("  <idle>\n"),
                KeyPart::Str(s) => out.push_str(&format!("  {}\n", escape_guest_text(s))),
            }
        }
        out.push_str(&format!(" {count:>16}\n"));
        return;
    }

    for part in &key.0 {
        match part {
            KeyPart::Int(n) => out.push_str(&format!(" {n:>8}")),
            KeyPart::Uint(u) => out.push_str(&format!(" {u:>8}")),
            KeyPart::Idle => out.push_str(&format!("  {:<50}", "<idle>")),
            KeyPart::Str(s) => {
                let escaped = escape_guest_text(s);
                out.push_str(&format!("  {escaped:<50}"));
            }
            KeyPart::Stack(_) => {}
        }
    }
    out.push_str(&format!(" {count:>16}\n"));
}

fn push_json_key(out: &mut String, key: &AggKey) {
    out.push('[');
    for (i, part) in key.0.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        match part {
            KeyPart::Int(n) => out.push_str(&n.to_string()),
            KeyPart::Uint(u) => out.push_str(&u.to_string()),
            KeyPart::Idle => push_json_str(out, "<idle>"),
            KeyPart::Str(s) => push_json_str(out, s),
            KeyPart::Stack(frames) => {
                out.push('[');
                for (fi, f) in frames.iter().enumerate() {
                    if fi > 0 {
                        out.push(',');
                    }
                    push_json_str(out, f);
                }
                out.push(']');
            }
        }
    }
    out.push(']');
}

fn push_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                out.push_str(&format!("\\u{:04x}", u32::from(c)));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}
