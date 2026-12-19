use std::io::Write;
use std::process::{Command, Output, Stdio};

const SAMPLE: &str = concat!(
    "Oct  9 19:01:01 lab sshd[10]: Failed password for analyst from 203.0.113.12 port 50101 ssh2\n",
    "Oct  9 19:01:05 lab sshd[11]: Accepted password for analyst from 203.0.113.12 port 50102 ssh2\n"
);

fn run(args: &[&str], input: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_tidewatch"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("launch tidewatch binary");
    let mut stdin = child.stdin.take().expect("stdin pipe");
    if let Err(error) = stdin.write_all(input.as_bytes()) {
        // Clap can reject arguments and exit before reading stdin. That is a
        // valid outcome for argument-validation tests, so only broken pipes are
        // tolerated here.
        assert_eq!(
            error.kind(),
            std::io::ErrorKind::BrokenPipe,
            "write input failed: {error}"
        );
    }
    drop(stdin);
    child.wait_with_output().expect("collect output")
}

#[test]
fn cli_prints_json_report_from_stdin() {
    let output = run(&["--format", "authlog", "--output-format", "json"], SAMPLE);
    assert!(output.status.success());
    let json: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("valid JSON output");
    assert_eq!(json["tool"], "TIDEWATCH");
    assert_eq!(json["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(json["schema_version"], "3");
    assert_eq!(json["summary"]["events_emitted"], 2);
    assert!(json.get("event_summary").is_none());
}

#[test]
fn cli_summary_adds_event_overview_to_text_and_json() {
    let text = run(&["--format", "authlog", "--summary", "--top", "1"], SAMPLE);
    assert!(text.status.success());
    let text = String::from_utf8(text.stdout).expect("utf-8 text output");
    assert!(text.contains("Event overview"));
    assert!(text.contains("Event kinds: ssh_auth_failure=1, ssh_auth_success=1"));

    let json_output = run(
        &[
            "--format",
            "authlog",
            "--summary",
            "--top",
            "1",
            "--output-format",
            "json",
        ],
        SAMPLE,
    );
    let json: serde_json::Value =
        serde_json::from_slice(&json_output.stdout).expect("valid JSON output");
    let summary = &json["event_summary"];
    assert_eq!(summary["events_total"], 2);
    assert_eq!(summary["events_with_timestamp"], 2);
    assert_eq!(summary["by_kind"]["ssh_auth_failure"], 1);
    assert_eq!(summary["top_source_ips"].as_array().unwrap().len(), 1);
    assert_eq!(summary["top_source_ips"][0]["value"], "203.0.113.12");
    assert_eq!(summary["top_source_ips"][0]["count"], 2);
}

#[test]
fn cli_rejects_out_of_range_top_values() {
    let output = run(&["--format", "authlog", "--summary", "--top", "0"], SAMPLE);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("top must be between 1 and 100"));

    let output = run(
        &["--format", "authlog", "--summary", "--top", "101"],
        SAMPLE,
    );
    assert!(!output.status.success());
}

#[test]
fn cli_fail_on_malformed_returns_partial_report_and_status_two() {
    let malformed_input = concat!(
        "{not-json}\n",
        "{\"message\":\"Accepted password for bob from 203.0.113.9 port 22 ssh2\"}\n"
    );

    let without_flag = run(
        &["--format", "jsonl", "--output-format", "json"],
        malformed_input,
    );
    assert!(without_flag.status.success());

    let output = run(
        &[
            "--format",
            "jsonl",
            "--output-format",
            "json",
            "--fail-on-malformed",
        ],
        malformed_input,
    );
    assert_eq!(output.status.code(), Some(2));
    let json: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("valid partial JSON report");
    assert_eq!(json["summary"]["malformed_json_lines"], 1);
    assert_eq!(json["summary"]["events_emitted"], 2);
    assert_eq!(json["alerts"].as_array().unwrap().len(), 0);
}

const NEAR_MISS_SAMPLE: &str = concat!(
    "Oct  9 19:00:00 lab sshd[1]: Failed password for analyst from 203.0.113.50 port 50001 ssh2\n",
    "Oct  9 19:00:50 lab sshd[2]: Failed password for analyst from 203.0.113.50 port 50002 ssh2\n",
    "Oct  9 19:01:40 lab sshd[3]: Failed password for analyst from 203.0.113.50 port 50003 ssh2\n",
    "Oct  9 19:02:30 lab sshd[4]: Failed password for analyst from 203.0.113.50 port 50004 ssh2\n",
    "Oct  9 19:03:20 lab sshd[5]: Failed password for analyst from 203.0.113.50 port 50005 ssh2\n",
    "Oct  9 19:04:10 lab sshd[6]: Failed password for analyst from 203.0.113.50 port 50006 ssh2\n",
    "Oct  9 19:05:00 lab sshd[7]: Failed password for analyst from 203.0.113.50 port 50007 ssh2\n",
    "Oct  9 19:05:40 lab sshd[8]: Failed password for analyst from 203.0.113.50 port 50008 ssh2\n"
);

#[test]
fn cli_sensitivity_reports_near_misses_and_counterfactuals() {
    let json_output = run(
        &[
            "--format",
            "authlog",
            "--output-format",
            "json",
            "--sensitivity",
            "--top",
            "1",
        ],
        NEAR_MISS_SAMPLE,
    );
    assert!(json_output.status.success());
    let json: serde_json::Value =
        serde_json::from_slice(&json_output.stdout).expect("valid JSON output");
    assert_eq!(json["schema_version"], "3");
    assert!(json.get("event_summary").is_none());
    assert!(json.get("blind_spots").is_none());

    let rules = json["sensitivity"]["rules"]
        .as_array()
        .expect("sensitivity rules array");
    let ssh1 = rules
        .iter()
        .find(|rule| rule["rule_id"] == "SSH-001")
        .expect("SSH-001 sensitivity entry");
    assert_eq!(ssh1["condition"], "threshold");
    assert_eq!(ssh1["baseline_alerts"], 0);
    assert_eq!(ssh1["near_misses"].as_array().unwrap().len(), 1);
    let near = &ssh1["near_misses"][0];
    assert_eq!(near["group"], "203.0.113.50");
    assert_eq!(near["observed_peak"], 7);
    assert_eq!(near["shortfall"], 1);
    assert_eq!(near["min_threshold_to_alert"], 7);
    assert_eq!(near["min_window_seconds"], 340);
    let changes: Vec<&str> = ssh1["counterfactuals"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["change"].as_str().unwrap())
        .collect();
    assert!(changes.contains(&"threshold 8 -> 7"));
    assert!(changes.contains(&"window_seconds 300 -> 375 (+25%)"));

    let text_output = run(&["--format", "authlog", "--sensitivity"], NEAR_MISS_SAMPLE);
    assert!(text_output.status.success());
    let text = String::from_utf8(text_output.stdout).expect("utf-8 text output");
    assert!(text.contains("Tide Gauge (near-miss and counterfactual rule sensitivity)"));
    assert!(text.contains("group=203.0.113.50 | peak=7/8 | short_by=1"));
    assert!(text.contains("min_threshold=7 | min_window_seconds=340"));
    assert!(text.contains("threshold 8 -> 7 => 1 alerts (+1)"));
}

#[test]
fn cli_blind_spots_reports_visibility_audit() {
    let input = concat!(
        "Oct  9 19:01:01 lab sshd[1]: Failed password for analyst from 203.0.113.12 port 50101 ssh2\n",
        "Oct  9 19:00:00 lab custom[2]: unexpected line\n",
        "Oct  9 19:02:01 lab sshd[3]: Accepted password for analyst from 203.0.113.12 port 50102 ssh2\n"
    );
    let json_output = run(
        &[
            "--format",
            "authlog",
            "--output-format",
            "json",
            "--blind-spots",
        ],
        input,
    );
    assert!(json_output.status.success());
    let json: serde_json::Value =
        serde_json::from_slice(&json_output.stdout).expect("valid JSON output");
    let blind_spots = &json["blind_spots"];
    assert_eq!(blind_spots["visibility_score"], 76);
    assert_eq!(blind_spots["events_total"], 3);
    assert_eq!(blind_spots["classified_events"], 2);
    assert_eq!(blind_spots["unclassified_events"], 1);
    assert_eq!(blind_spots["events_without_user"], 1);
    assert_eq!(blind_spots["events_without_source_ip"], 1);
    assert_eq!(blind_spots["out_of_order_events"], 1);
    assert_eq!(blind_spots["max_backward_seconds"], 61);
    assert_eq!(blind_spots["largest_gap"]["seconds"], 61);
    assert_eq!(
        blind_spots["top_unclassified_programs"][0]["value"],
        "custom"
    );

    let text_output = run(&["--format", "authlog", "--blind-spots"], input);
    assert!(text_output.status.success());
    let text = String::from_utf8(text_output.stdout).expect("utf-8 text output");
    assert!(text.contains("Fog Bank (visibility and chronology audit)"));
    assert!(text.contains("Visibility score: 76/100"));
    assert!(text.contains("Unclassified by program: custom=1"));
}

#[test]
fn cli_year_controls_classic_syslog_timestamps_and_rejects_invalid_values() {
    let output = run(
        &[
            "--format",
            "authlog",
            "--year",
            "2024",
            "--summary",
            "--output-format",
            "json",
        ],
        SAMPLE,
    );
    assert!(output.status.success());
    let json: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("valid JSON output");
    assert_eq!(
        json["event_summary"]["first_timestamp"],
        "2024-10-09T19:01:01"
    );

    let invalid = run(&["--format", "authlog", "--year", "1969"], SAMPLE);
    assert!(!invalid.status.success());
    let stderr = String::from_utf8_lossy(&invalid.stderr);
    assert!(stderr.contains("year must be between 1970 and 9999"));
}

#[test]
fn cli_summarizes_iso_syslog_headers_in_utc() {
    let input = concat!(
        "2026-10-09T22:01:01+03:00 lab sshd[10]: Failed password for analyst from 203.0.113.12 port 50101 ssh2\n",
        "2026-10-09T22:01:05+03:00 lab sshd[11]: Accepted password for analyst from 203.0.113.12 port 50102 ssh2\n"
    );
    let output = run(&["--summary", "--output-format", "json"], input);
    assert!(output.status.success());
    let json: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("valid JSON output");
    assert_eq!(json["detected_input_format"], "authlog");
    assert_eq!(json["summary"]["events_emitted"], 2);
    assert_eq!(json["summary"]["classified_events"], 2);
    assert_eq!(
        json["event_summary"]["first_timestamp"],
        "2026-10-09T19:01:01"
    );
    assert_eq!(
        json["event_summary"]["last_timestamp"],
        "2026-10-09T19:01:05"
    );
    assert_eq!(json["event_summary"]["by_kind"]["ssh_auth_failure"], 1);
    assert_eq!(json["event_summary"]["by_kind"]["ssh_auth_success"], 1);
}
