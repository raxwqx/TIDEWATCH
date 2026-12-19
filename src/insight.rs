use std::collections::BTreeMap;

use chrono::{Duration, NaiveDateTime};
use serde::Serialize;

use crate::detection::{DetectionRule, RuleCondition, detect, grouping_key};
use crate::model::{EventKind, LogEvent, Severity};
use crate::parser::ParseStats;
use crate::report::CountEntry;

/// Tide Gauge output: what almost fired, and which tuning changes would have
/// produced additional alerts.
#[derive(Debug, Clone, Serialize)]
pub struct SensitivityReport {
    pub rules: Vec<RuleSensitivity>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RuleSensitivity {
    pub rule_id: String,
    pub name: String,
    pub severity: Severity,
    pub condition: &'static str,
    pub threshold: usize,
    pub window_seconds: i64,
    pub group_by: &'static str,
    pub baseline_alerts: usize,
    pub near_misses: Vec<NearMiss>,
    pub counterfactuals: Vec<Counterfactual>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NearMiss {
    /// Grouping pivot value (for example a source IP, username, or `ip|user`).
    pub group: String,
    /// Highest event count observed inside a configured window. For sequence
    /// rules this is the highest number of failures before a success event.
    pub observed_peak: usize,
    /// How many more matching events were needed to reach the rule threshold.
    pub shortfall: usize,
    /// Lowering the threshold to this value would have fired under the
    /// current window, when at least one matching event was in-window.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_threshold_to_alert: Option<usize>,
    /// Minimum window length (seconds) that would include enough matching
    /// events to reach the threshold, if enough events exist.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_window_seconds: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Counterfactual {
    /// Human-readable rule change, such as `threshold 8 -> 7`.
    pub change: String,
    /// Total alerts for the modified rule.
    pub alerts: usize,
    /// Alerts gained compared with the rule's baseline alert count.
    pub additional_alerts: usize,
}

impl SensitivityReport {
    pub fn from_events(events: &[LogEvent], rules: &[DetectionRule], top: usize) -> Self {
        let top = top.max(1);
        let analyzed = rules
            .iter()
            .filter(|rule| rule.enabled)
            .map(|rule| {
                let baseline_alerts = detect(events, std::slice::from_ref(rule)).len();
                let mut near_misses = match rule.condition {
                    RuleCondition::Threshold => threshold_near_misses(events, rule),
                    RuleCondition::FailureThenSuccess => sequence_near_misses(events, rule),
                };
                sort_near_misses(&mut near_misses);
                near_misses.truncate(top);
                let counterfactuals =
                    build_counterfactuals(events, rule, baseline_alerts, &near_misses);
                RuleSensitivity {
                    rule_id: rule.id.clone(),
                    name: rule.name.clone(),
                    severity: rule.severity,
                    condition: rule.condition.as_str(),
                    threshold: rule.threshold,
                    window_seconds: rule.window_seconds,
                    group_by: rule.group_by.as_str(),
                    baseline_alerts,
                    near_misses,
                    counterfactuals,
                }
            })
            .collect();
        Self { rules: analyzed }
    }
}

fn group_events<'a>(
    events: &'a [LogEvent],
    rule: &DetectionRule,
) -> BTreeMap<String, Vec<&'a LogEvent>> {
    let include_success = rule.condition == RuleCondition::FailureThenSuccess;
    let mut groups: BTreeMap<String, Vec<&'a LogEvent>> = BTreeMap::new();
    for event in events {
        let matches_failure = rule.event_kinds.contains(&event.kind);
        let matches_success = include_success && rule.success_event_kinds.contains(&event.kind);
        if !matches_failure && !matches_success {
            continue;
        }
        if let Some(key) = grouping_key(event, rule.group_by) {
            groups.entry(key).or_default().push(event);
        }
    }
    groups
}

fn threshold_near_misses(events: &[LogEvent], rule: &DetectionRule) -> Vec<NearMiss> {
    if rule.threshold <= 1 {
        return Vec::new();
    }
    let window = Duration::seconds(rule.window_seconds);
    let mut near_misses = Vec::new();

    for (group, group_events) in group_events(events, rule) {
        let mut times: Vec<NaiveDateTime> = group_events
            .iter()
            .filter_map(|event| event.timestamp)
            .collect();
        if times.is_empty() {
            continue;
        }
        times.sort_unstable();

        let mut left = 0usize;
        let mut peak = 0usize;
        for right in 0..times.len() {
            while left < right && times[right] - times[left] > window {
                left += 1;
            }
            peak = peak.max(right - left + 1);
        }
        if peak >= rule.threshold {
            continue;
        }

        let min_window_seconds = if times.len() >= rule.threshold {
            (0..=times.len() - rule.threshold)
                .map(|start| (times[start + rule.threshold - 1] - times[start]).num_seconds())
                .min()
        } else {
            None
        };

        near_misses.push(NearMiss {
            group,
            observed_peak: peak,
            shortfall: rule.threshold - peak,
            min_threshold_to_alert: Some(peak),
            min_window_seconds,
        });
    }
    near_misses
}

fn sequence_near_misses(events: &[LogEvent], rule: &DetectionRule) -> Vec<NearMiss> {
    let window = Duration::seconds(rule.window_seconds);
    let threshold = rule.threshold.max(1);
    let mut near_misses = Vec::new();

    for (group, mut group_events) in group_events(events, rule) {
        group_events.sort_by_key(|event| event.timestamp);
        let mut best_peak = 0usize;
        let mut fired = false;
        let mut min_window_seconds: Option<i64> = None;

        for (success_index, success) in group_events.iter().enumerate() {
            if !rule.success_event_kinds.contains(&success.kind) {
                continue;
            }
            let Some(success_time) = success.timestamp else {
                continue;
            };

            let mut in_window = 0usize;
            let mut prior_times: Vec<NaiveDateTime> = Vec::new();
            for prior in &group_events[..success_index] {
                if !rule.event_kinds.contains(&prior.kind) {
                    continue;
                }
                let Some(prior_time) = prior.timestamp else {
                    continue;
                };
                if prior_time > success_time {
                    continue;
                }
                prior_times.push(prior_time);
                if success_time - prior_time <= window {
                    in_window += 1;
                }
            }

            best_peak = best_peak.max(in_window);
            if in_window >= threshold {
                fired = true;
            }
            if prior_times.len() >= threshold {
                let needed = success_time - prior_times[prior_times.len() - threshold];
                let needed_seconds = needed.num_seconds();
                min_window_seconds = Some(
                    min_window_seconds
                        .map_or(needed_seconds, |current| current.min(needed_seconds)),
                );
            }
        }

        if fired || (best_peak == 0 && min_window_seconds.is_none()) {
            continue;
        }
        near_misses.push(NearMiss {
            group,
            observed_peak: best_peak,
            shortfall: threshold - best_peak,
            min_threshold_to_alert: (best_peak > 0).then_some(best_peak),
            min_window_seconds,
        });
    }
    near_misses
}

fn sort_near_misses(near_misses: &mut [NearMiss]) {
    near_misses.sort_by(|left, right| {
        left.shortfall
            .cmp(&right.shortfall)
            .then_with(|| right.observed_peak.cmp(&left.observed_peak))
            .then_with(|| {
                left.min_window_seconds
                    .unwrap_or(i64::MAX)
                    .cmp(&right.min_window_seconds.unwrap_or(i64::MAX))
            })
            .then_with(|| left.group.cmp(&right.group))
    });
}

fn build_counterfactuals(
    events: &[LogEvent],
    rule: &DetectionRule,
    baseline: usize,
    near_misses: &[NearMiss],
) -> Vec<Counterfactual> {
    let mut variants: Vec<(String, DetectionRule)> = Vec::new();

    if rule.threshold > 1 {
        let mut targets = vec![rule.threshold - 1, (rule.threshold / 2).max(1), 1];
        targets.extend(
            near_misses
                .iter()
                .filter_map(|near_miss| near_miss.min_threshold_to_alert)
                .filter(|target| *target > 0 && *target < rule.threshold),
        );
        targets.sort_unstable_by(|left, right| right.cmp(left));
        targets.dedup();
        for target in targets {
            let mut variant = rule.clone();
            variant.threshold = target;
            variants.push((format!("threshold {} -> {target}", rule.threshold), variant));
        }
    }

    let window_matters = rule.window_seconds > 0
        && (rule.condition == RuleCondition::FailureThenSuccess || rule.threshold > 1);
    if window_matters {
        for percent in [25i64, 50, 100] {
            let bump = ((rule.window_seconds * percent + 99) / 100).max(1);
            let target = rule.window_seconds.saturating_add(bump);
            if target <= rule.window_seconds {
                continue;
            }
            let mut variant = rule.clone();
            variant.window_seconds = target;
            variants.push((
                format!(
                    "window_seconds {} -> {target} (+{percent}%)",
                    rule.window_seconds
                ),
                variant,
            ));
        }
    }

    let mut counterfactuals = Vec::new();
    for (change, variant) in variants {
        let alerts = detect(events, std::slice::from_ref(&variant)).len();
        if alerts > baseline {
            counterfactuals.push(Counterfactual {
                change,
                alerts,
                additional_alerts: alerts - baseline,
            });
        }
    }
    counterfactuals
}

/// Fog Bank output: what the parsed stream can and cannot tell an analyst about
/// coverage, timestamps, and ordering.
#[derive(Debug, Clone, Serialize)]
pub struct BlindSpotReport {
    /// Weighted 0-100 structural visibility score (parser, timestamps, order).
    pub visibility_score: u8,
    pub events_total: usize,
    pub classified_events: usize,
    pub unclassified_events: usize,
    pub malformed_json_lines: usize,
    pub events_with_timestamp: usize,
    pub events_without_timestamp: usize,
    pub events_without_host: usize,
    pub events_without_program: usize,
    pub events_without_user: usize,
    pub events_without_source_ip: usize,
    pub out_of_order_events: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_backward_seconds: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub largest_gap: Option<TimeGap>,
    pub top_unclassified_programs: Vec<CountEntry>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TimeGap {
    pub start: NaiveDateTime,
    pub end: NaiveDateTime,
    pub seconds: i64,
}

impl BlindSpotReport {
    pub fn from_events(events: &[LogEvent], stats: &ParseStats, top: usize) -> Self {
        let top = top.max(1);
        let events_total = events.len();
        let mut timestamps: Vec<NaiveDateTime> = Vec::new();
        let mut events_without_timestamp = 0usize;
        let mut events_without_host = 0usize;
        let mut events_without_program = 0usize;
        let mut events_without_user = 0usize;
        let mut events_without_source_ip = 0usize;
        let mut out_of_order_events = 0usize;
        let mut max_backward_seconds: Option<i64> = None;
        let mut unclassified_programs: BTreeMap<String, usize> = BTreeMap::new();
        let mut previous_timestamp: Option<NaiveDateTime> = None;

        for event in events {
            if let Some(timestamp) = event.timestamp {
                timestamps.push(timestamp);
                if let Some(previous) = previous_timestamp {
                    if timestamp < previous {
                        out_of_order_events += 1;
                        let backward = (previous - timestamp).num_seconds();
                        max_backward_seconds = Some(
                            max_backward_seconds.map_or(backward, |current| current.max(backward)),
                        );
                    }
                }
                previous_timestamp = Some(timestamp);
            } else {
                events_without_timestamp += 1;
            }
            if event.host.as_deref().is_none_or(str::is_empty) {
                events_without_host += 1;
            }
            if event.program.as_deref().is_none_or(str::is_empty) {
                events_without_program += 1;
            }
            if event.user.as_deref().is_none_or(str::is_empty) {
                events_without_user += 1;
            }
            if event.source_ip.is_none() {
                events_without_source_ip += 1;
            }
            if event.kind == EventKind::Other {
                let program = event
                    .program
                    .as_deref()
                    .filter(|program| !program.trim().is_empty())
                    .unwrap_or("(unknown)");
                *unclassified_programs.entry(program.to_owned()).or_insert(0) += 1;
            }
        }

        timestamps.sort_unstable();
        let mut largest_gap: Option<TimeGap> = None;
        for pair in timestamps.windows(2) {
            let seconds = (pair[1] - pair[0]).num_seconds();
            if largest_gap.as_ref().is_none_or(|gap| seconds > gap.seconds) {
                largest_gap = Some(TimeGap {
                    start: pair[0],
                    end: pair[1],
                    seconds,
                });
            }
        }

        let classified_events = stats.classified_events.min(events_total);
        let unclassified_events = stats.unclassified_events.min(events_total);
        let visibility_score = if events_total == 0 {
            0
        } else {
            let total = events_total as u64;
            let with_timestamp = timestamps.len() as u64;
            let coherent = with_timestamp.saturating_sub(out_of_order_events as u64);
            let weighted = 50 * classified_events as u64 + 30 * with_timestamp + 20 * coherent;
            (weighted / total).min(100) as u8
        };

        Self {
            visibility_score,
            events_total,
            classified_events,
            unclassified_events,
            malformed_json_lines: stats.malformed_json_lines,
            events_with_timestamp: timestamps.len(),
            events_without_timestamp,
            events_without_host,
            events_without_program,
            events_without_user,
            events_without_source_ip,
            out_of_order_events,
            max_backward_seconds,
            largest_gap,
            top_unclassified_programs: top_counts(unclassified_programs, top),
        }
    }
}

fn top_counts(counts: BTreeMap<String, usize>, top: usize) -> Vec<CountEntry> {
    let mut entries: Vec<CountEntry> = counts
        .into_iter()
        .map(|(value, count)| CountEntry { value, count })
        .collect();
    entries.sort_by(|left, right| {
        right
            .count
            .cmp(&left.count)
            .then_with(|| left.value.cmp(&right.value))
    });
    entries.truncate(top);
    entries
}

#[cfg(test)]
mod tests {
    use chrono::{Duration, NaiveDate};

    use super::{BlindSpotReport, SensitivityReport};
    use crate::detection::{DetectionRule, GroupBy, RuleCondition};
    use crate::model::{EventKind, LogEvent, Severity};
    use crate::parser::{InputFormat, parse_input};

    fn event(index: usize, kind: EventKind, offset: i64) -> LogEvent {
        let start = NaiveDate::from_ymd_opt(2026, 10, 9)
            .unwrap()
            .and_hms_opt(19, 0, 0)
            .unwrap();
        LogEvent {
            line_number: index,
            timestamp: Some(start + Duration::seconds(offset)),
            host: Some("lab".to_owned()),
            program: Some("sshd".to_owned()),
            pid: Some(1),
            kind,
            user: Some("analyst".to_owned()),
            source_ip: Some("203.0.113.77".parse().unwrap()),
            command: None,
            message: "test".to_owned(),
        }
    }

    fn threshold_rule(threshold: usize, window_seconds: i64) -> DetectionRule {
        DetectionRule {
            id: "TEST-T".to_owned(),
            name: "Threshold test".to_owned(),
            description: "Test rule.".to_owned(),
            severity: Severity::High,
            condition: RuleCondition::Threshold,
            event_kinds: vec![EventKind::SshAuthFailure],
            success_event_kinds: Vec::new(),
            threshold,
            window_seconds,
            group_by: GroupBy::SourceIp,
            mitre: Vec::new(),
            enabled: true,
        }
    }

    fn sequence_rule(threshold: usize, window_seconds: i64) -> DetectionRule {
        DetectionRule {
            id: "TEST-S".to_owned(),
            name: "Sequence test".to_owned(),
            description: "Test rule.".to_owned(),
            severity: Severity::Critical,
            condition: RuleCondition::FailureThenSuccess,
            event_kinds: vec![EventKind::SshAuthFailure],
            success_event_kinds: vec![EventKind::SshAuthSuccess],
            threshold,
            window_seconds,
            group_by: GroupBy::SourceIp,
            mitre: Vec::new(),
            enabled: true,
        }
    }

    #[test]
    fn threshold_near_miss_reports_peak_and_counterfactuals() {
        let offsets = [0, 50, 100, 150, 200, 250, 300, 340];
        let events: Vec<LogEvent> = offsets
            .iter()
            .enumerate()
            .map(|(index, offset)| event(index + 1, EventKind::SshAuthFailure, *offset))
            .collect();
        let report = SensitivityReport::from_events(&events, &[threshold_rule(8, 300)], 5);
        assert_eq!(report.rules.len(), 1);
        let rule = &report.rules[0];
        assert_eq!(rule.baseline_alerts, 0);
        assert_eq!(rule.near_misses.len(), 1);
        let near = &rule.near_misses[0];
        assert_eq!(near.observed_peak, 7);
        assert_eq!(near.shortfall, 1);
        assert_eq!(near.min_threshold_to_alert, Some(7));
        assert_eq!(near.min_window_seconds, Some(340));

        let changes: Vec<&str> = rule
            .counterfactuals
            .iter()
            .map(|item| item.change.as_str())
            .collect();
        assert!(changes.contains(&"threshold 8 -> 7"));
        assert!(changes.contains(&"window_seconds 300 -> 375 (+25%)"));
        assert!(rule.counterfactuals.iter().all(|item| item.alerts == 1
            && item.additional_alerts == 1
            && item.change != "threshold 8 -> 8"));
    }

    #[test]
    fn fired_threshold_group_is_not_a_near_miss() {
        let events: Vec<LogEvent> = (0..8)
            .map(|index| event(index + 1, EventKind::SshAuthFailure, index as i64))
            .collect();
        let report = SensitivityReport::from_events(&events, &[threshold_rule(8, 300)], 5);
        assert_eq!(report.rules[0].baseline_alerts, 1);
        assert!(report.rules[0].near_misses.is_empty());
        assert!(report.rules[0].counterfactuals.is_empty());
    }

    #[test]
    fn sequence_near_miss_finds_window_needed_for_prior_failures() {
        let mut events: Vec<LogEvent> = [0, 10, 50]
            .iter()
            .enumerate()
            .map(|(index, offset)| event(index + 1, EventKind::SshAuthFailure, *offset))
            .collect();
        events.push(event(4, EventKind::SshAuthSuccess, 120));
        let report = SensitivityReport::from_events(&events, &[sequence_rule(3, 60)], 5);
        let rule = &report.rules[0];
        assert_eq!(rule.baseline_alerts, 0);
        assert_eq!(rule.near_misses.len(), 1);
        let near = &rule.near_misses[0];
        assert_eq!(near.observed_peak, 0);
        assert_eq!(near.shortfall, 3);
        assert_eq!(near.min_threshold_to_alert, None);
        assert_eq!(near.min_window_seconds, Some(120));
        assert!(
            rule.counterfactuals
                .iter()
                .any(|item| item.change == "window_seconds 60 -> 120 (+100%)"
                    && item.additional_alerts == 1)
        );
    }

    #[test]
    fn sequence_near_miss_with_partial_failures_lowers_threshold() {
        let mut events: Vec<LogEvent> = [80, 90]
            .iter()
            .enumerate()
            .map(|(index, offset)| event(index + 1, EventKind::SshAuthFailure, *offset))
            .collect();
        events.push(event(3, EventKind::SshAuthSuccess, 120));
        let report = SensitivityReport::from_events(&events, &[sequence_rule(3, 60)], 5);
        let near = &report.rules[0].near_misses[0];
        assert_eq!(near.observed_peak, 2);
        assert_eq!(near.shortfall, 1);
        assert_eq!(near.min_threshold_to_alert, Some(2));
        assert_eq!(near.min_window_seconds, None);
        assert!(
            report.rules[0]
                .counterfactuals
                .iter()
                .any(|item| item.change == "threshold 3 -> 2" && item.additional_alerts == 1)
        );
    }

    #[test]
    fn blind_spot_audit_counts_gaps_order_and_missing_fields() {
        let input = concat!(
            "Oct  9 19:01:01 lab sshd[1]: Failed password for analyst from 203.0.113.12 port 50101 ssh2\n",
            "Oct  9 19:00:00 lab custom[2]: unexpected line\n",
            "Oct  9 19:02:01 lab sshd[3]: Accepted password for analyst from 203.0.113.12 port 50102 ssh2\n"
        );
        let parsed = parse_input(input, InputFormat::Authlog);
        let report = BlindSpotReport::from_events(&parsed.events, &parsed.stats, 5);

        assert_eq!(report.events_total, 3);
        assert_eq!(report.classified_events, 2);
        assert_eq!(report.unclassified_events, 1);
        assert_eq!(report.events_with_timestamp, 3);
        assert_eq!(report.events_without_user, 1);
        assert_eq!(report.events_without_source_ip, 1);
        assert_eq!(report.out_of_order_events, 1);
        assert_eq!(report.max_backward_seconds, Some(61));
        assert_eq!(report.largest_gap.as_ref().map(|gap| gap.seconds), Some(61));
        assert_eq!(report.top_unclassified_programs[0].value, "custom");
        assert_eq!(report.visibility_score, 76);
    }

    #[test]
    fn blind_spot_audit_handles_empty_input() {
        let parsed = parse_input("", InputFormat::Auto);
        let report = BlindSpotReport::from_events(&parsed.events, &parsed.stats, 5);
        assert_eq!(report.events_total, 0);
        assert_eq!(report.visibility_score, 0);
        assert!(report.largest_gap.is_none());
    }
}
