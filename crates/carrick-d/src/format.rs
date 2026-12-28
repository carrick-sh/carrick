//! Text (dtrace-like, plus provenance) and fixed-form JSON rendering for [`RunOutput`] and
//! [`DiffOutput`].
use crate::diff::{DiffOutput, Direction, RunSummary};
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

    /// Formats the full run output as human-readable text, including provenance (samples, duration,
    /// rate, kernel id), errors, drops, lost samples, cut stacks, and truncation/timeout notices.
    pub fn to_text(&self) -> String {
        let mut out = self.to_dtrace_text();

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

        if self.lost.total > 0 {
            let denom = self.samples.total.saturating_add(self.lost.total);
            let pct_tenths = if denom == 0 {
                0
            } else {
                u128::from(u64::try_from(self.lost.total).unwrap_or(0))
                    .saturating_mul(1000)
                    .checked_div(u128::from(u64::try_from(denom).unwrap_or(1)))
                    .unwrap_or(0)
            };
            let whole = pct_tenths.checked_div(10).unwrap_or(0);
            let frac = pct_tenths.checked_rem(10).unwrap_or(0);
            out.push_str(&format!(
                "lost {} samples ({whole}.{frac}% of {denom}: cpu_late={}, cpu_not_running={}, cpu_refused={}, moved={}, list_changed={}, too_many_threads={})\n",
                self.lost.total,
                self.lost.cpu_late,
                self.lost.cpu_not_running,
                self.lost.cpu_refused,
                self.lost.moved,
                self.lost.list_changed,
                self.lost.too_many_threads
            ));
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

        let rate_str = self
            .sampled_rate
            .map_or_else(|| "unknown".to_owned(), |r| r.to_string());
        out.push_str(&format!(
            "basis: samples={} (profile={}, waits={}, ready={}), duration={}, rate={}, kernel={}\n",
            self.samples.total,
            self.samples.profile,
            self.samples.waits,
            self.samples.ready,
            self.duration,
            rate_str,
            self.kernel
        ));

        out
    }

    /// Formats the run output as deterministic, fixed-schema JSON (`schema: 2`) with full
    /// provenance.
    pub fn to_json(&self) -> String {
        let mut out = String::from("{\"schema\":2,\"kernel\":");
        push_json_str(&mut out, &self.kernel.to_string());
        out.push_str(&format!(
            ",\"samples\":{{\"total\":{},\"profile\":{},\"waits\":{},\"ready\":{},\"custom\":{}}},\"duration_ns\":{},\"sampled_rate_hz\":",
            self.samples.total,
            self.samples.profile,
            self.samples.waits,
            self.samples.ready,
            self.samples.custom,
            self.duration.as_nanos()
        ));
        match self.sampled_rate {
            Some(r) => out.push_str(&r.get().to_string()),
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

impl DiffOutput {
    /// Formats a before-against-after comparison as human-readable text with full provenance for
    /// both runs and explicit "smaller than the noise" labels.
    pub fn to_text(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("noise rule: {}\n", self.noise_rule));
        push_summary_line(&mut out, "before", &self.before);
        push_summary_line(&mut out, "after", &self.after);

        for table in &self.tables {
            out.push_str(&format!(
                "{} (before {}/{}, after {}/{})\n",
                table.name,
                table.before_total,
                table.before_denominator,
                table.after_total,
                table.after_denominator
            ));
            for row in &table.rows {
                let (tag, note) = match row.direction {
                    Direction::Grew => ("+", ""),
                    Direction::Shrank => ("-", ""),
                    Direction::Noise => ("~", " [smaller than the noise]"),
                    Direction::Same => ("=", ""),
                };
                let key_text = format_key_inline(&row.key);
                out.push_str(&format!(
                    "  [{tag}] {key_text}: {} -> {} ({:+}, {} -> {}, {}){note}\n",
                    row.before_count,
                    row.after_count,
                    row.delta_count,
                    row.before_share,
                    row.after_share,
                    row.delta_share
                ));
            }
            if table.before_dropped > 0 || table.after_dropped > 0 {
                out.push_str(&format!(
                    "  dropped updates in {}: before={}, after={}\n",
                    table.name, table.before_dropped, table.after_dropped
                ));
            }
        }
        if self.before.lost.total > 0 || self.after.lost.total > 0 {
            out.push_str(&format!(
                "lost samples: before={} (late={}), after={} (late={})\n",
                self.before.lost.total,
                self.before.lost.cpu_late,
                self.after.lost.total,
                self.after.lost.cpu_late
            ));
        }
        if self.before.cut_stacks > 0 || self.after.cut_stacks > 0 {
            out.push_str(&format!(
                "cut stacks: before={}, after={}\n",
                self.before.cut_stacks, self.after.cut_stacks
            ));
        }
        if !self.before.errors.is_empty() || !self.after.errors.is_empty() {
            out.push_str(&format!(
                "errors: before={}, after={}\n",
                self.before.errors.len(),
                self.after.errors.len()
            ));
        }
        if self.before.timed_out || self.after.timed_out {
            out.push_str(&format!(
                "timed out: before={}, after={}\n",
                self.before.timed_out, self.after.timed_out
            ));
        }
        out
    }

    /// Formats a before-against-after comparison as deterministic, fixed-schema JSON (`schema: 2`).
    pub fn to_json(&self) -> String {
        let mut out = String::from("{\"schema\":2,\"noise_rule\":");
        push_json_str(&mut out, self.noise_rule);
        out.push_str(",\"before\":");
        push_json_summary(&mut out, &self.before);
        out.push_str(",\"after\":");
        push_json_summary(&mut out, &self.after);
        out.push_str(",\"tables\":[");
        for (ti, table) in self.tables.iter().enumerate() {
            if ti > 0 {
                out.push(',');
            }
            out.push_str("{\"name\":");
            push_json_str(&mut out, &table.name.0);
            out.push_str(&format!(
                ",\"before_denominator\":{},\"after_denominator\":{},\"before_total\":{},\"after_total\":{},\"before_dropped\":{},\"after_dropped\":{},\"rows\":[",
                table.before_denominator,
                table.after_denominator,
                table.before_total,
                table.after_total,
                table.before_dropped,
                table.after_dropped
            ));
            for (ri, row) in table.rows.iter().enumerate() {
                if ri > 0 {
                    out.push(',');
                }
                let dir = match row.direction {
                    Direction::Grew => "grew",
                    Direction::Shrank => "shrank",
                    Direction::Noise => "smaller than the noise",
                    Direction::Same => "same",
                };
                out.push_str("{\"key\":");
                push_json_key(&mut out, &row.key);
                out.push_str(&format!(
                    ",\"before_count\":{},\"after_count\":{},\"delta_count\":{},\"before_bps\":{},\"after_bps\":{},\"delta_bps\":{},\"direction\":\"{dir}\"}}",
                    row.before_count,
                    row.after_count,
                    row.delta_count,
                    row.before_share.0,
                    row.after_share.0,
                    row.delta_share.0
                ));
            }
            out.push_str("]}");
        }
        out.push_str("]}");
        out
    }
}

fn push_summary_line(out: &mut String, label: &str, s: &RunSummary) {
    let rate_str = s
        .sampled_rate
        .map_or_else(|| "unknown".to_owned(), |r| r.to_string());
    out.push_str(&format!(
        "{label}: samples={}, duration={}, rate={}, lost={}, cut_stacks={}, errors={}, kernel={}\n",
        s.samples.total,
        s.duration,
        rate_str,
        s.lost.total,
        s.cut_stacks,
        s.errors.len(),
        s.kernel
    ));
}

fn push_json_summary(out: &mut String, s: &RunSummary) {
    out.push_str("{\"kernel\":");
    push_json_str(out, &s.kernel.to_string());
    out.push_str(&format!(
        ",\"samples\":{{\"total\":{},\"profile\":{},\"waits\":{},\"ready\":{},\"custom\":{}}},\"duration_ns\":{},\"sampled_rate_hz\":",
        s.samples.total,
        s.samples.profile,
        s.samples.waits,
        s.samples.ready,
        s.samples.custom,
        s.duration.as_nanos()
    ));
    match s.sampled_rate {
        Some(r) => out.push_str(&r.get().to_string()),
        None => out.push_str("null"),
    }
    out.push_str(&format!(
        ",\"cut_stacks\":{},\"timed_out\":{},\"output_truncated\":{},\"lost\":",
        s.cut_stacks, s.timed_out, s.output_truncated
    ));
    push_json_lost(out, &s.lost);
    out.push_str(",\"errors\":[");
    for (i, e) in s.errors.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_json_str(out, e);
    }
    out.push_str("],\"prints\":[");
    for (i, p) in s.prints.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_json_str(out, p);
    }
    out.push_str("]}");
}

fn push_json_lost(out: &mut String, lost: &LostSummary) {
    out.push_str(&format!(
        "{{\"total\":{},\"cpu_late\":{},\"cpu_not_running\":{},\"cpu_refused\":{},\"moved\":{},\"list_changed\":{},\"too_many_threads\":{}}}",
        lost.total,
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
            KeyPart::Str(s) => {
                let escaped = escape_guest_text(s);
                out.push_str(&format!("  {escaped:<50}"));
            }
            KeyPart::Stack(_) => {}
        }
    }
    out.push_str(&format!(" {count:>16}\n"));
}

fn format_key_inline(key: &AggKey) -> String {
    if key.0.is_empty() {
        return "<scalar>".to_owned();
    }
    let parts: Vec<String> = key
        .0
        .iter()
        .map(|part| match part {
            KeyPart::Int(n) => n.to_string(),
            KeyPart::Uint(u) => u.to_string(),
            KeyPart::Str(s) => escape_guest_text(s),
            KeyPart::Stack(frames) => {
                if frames.is_empty() {
                    "<empty>".to_owned()
                } else {
                    frames
                        .iter()
                        .map(|f| escape_guest_text(f))
                        .collect::<Vec<_>>()
                        .join(" <- ")
                }
            }
        })
        .collect();
    parts.join(", ")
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
