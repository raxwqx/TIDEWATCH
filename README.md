# TIDEWATCH 🌊

**Offline Linux log threat hunting and incident triage, written in Rust.**

[![Rust](https://img.shields.io/badge/Rust-1.85%2B-58A6FF?logo=rust\&logoColor=white)](https://www.rust-lang.org/)
[![Platform](https://img.shields.io/badge/Platform-Linux-58A6FF?logo=linux\&logoColor=white)](https://www.linux.org/)
[![License](https://img.shields.io/badge/License-MIT-58A6FF?logo=opensourceinitiative\&logoColor=white)](LICENSE)
[![Rust CI](https://img.shields.io/github/actions/workflow/status/raxwqx/TIDEWATCH/ci.yml?label=Rust%20CI\&logo=githubactions\&logoColor=white\&color=58A6FF)](https://github.com/raxwqx/TIDEWATCH/actions/workflows/ci.yml)

**English** | [Türkçe](README.tr.md)

TIDEWATCH is a local-first command-line tool for analyzing Linux authentication and system logs. It parses classic authlog/syslog, ISO-8601-prefixed syslog, and JSON Lines (JSONL) records into normalized events, evaluates configurable TOML detection rules, correlates related activity over time, and produces evidence-backed findings in terminal or JSON format. Version 0.3.0 adds two analyst-focused views: **Tide Gauge** shows which detection rules almost fired and how tuning would change them, while **Fog Bank** audits parser visibility, missing fields, timestamp gaps, and ordering.

It is built for defensive security research, incident-response practice, and repeatable triage of logs you own or are authorized to examine.

> **Analyst note:** A detection is an investigative lead, not proof of compromise. Validate findings against surrounding telemetry, expected administration activity, and host policy.

## Contents

* [Why TIDEWATCH](https://github.com/raxwqx/TIDEWATCH#why-tidewatch)
* [Capabilities](https://github.com/raxwqx/TIDEWATCH#capabilities)
* [Detection coverage](https://github.com/raxwqx/TIDEWATCH#detection-coverage)
* [How it works](https://github.com/raxwqx/TIDEWATCH#how-it-works)
* [Requirements](https://github.com/raxwqx/TIDEWATCH#requirements)
* [Build and install](https://github.com/raxwqx/TIDEWATCH#build-and-install)
* [Quick start](https://github.com/raxwqx/TIDEWATCH#quick-start)
* [Command-line reference](https://github.com/raxwqx/TIDEWATCH#command-line-reference)
* [Input formats](https://github.com/raxwqx/TIDEWATCH#input-formats)
* [Detection rules](https://github.com/raxwqx/TIDEWATCH#detection-rules)
* [Event overview](https://github.com/raxwqx/TIDEWATCH#event-overview)
* [Tide Gauge: near-miss and counterfactual sensitivity](https://github.com/raxwqx/TIDEWATCH#tide-gauge-near-miss-and-counterfactual-sensitivity)
* [Fog Bank: visibility and chronology audit](https://github.com/raxwqx/TIDEWATCH#fog-bank-visibility-and-chronology-audit)
* [Reports and evidence](https://github.com/raxwqx/TIDEWATCH#reports-and-evidence)
* [Testing and development](https://github.com/raxwqx/TIDEWATCH#testing-and-development)
* [Architecture](https://github.com/raxwqx/TIDEWATCH#architecture)
* [Limitations](https://github.com/raxwqx/TIDEWATCH#limitations)
* [Responsible use and data handling](https://github.com/raxwqx/TIDEWATCH#responsible-use-and-data-handling)
* [Roadmap ideas](https://github.com/raxwqx/TIDEWATCH#roadmap-ideas)
* [License](https://github.com/raxwqx/TIDEWATCH#license)

## Why TIDEWATCH

Security logs are most useful when related events can be reviewed together. TIDEWATCH focuses on a small, transparent detection pipeline that makes it easy to see **what matched, which source lines support a finding, and which rule produced it**.

* **Offline by design:** reads local files or standard input; it does not contact remote hosts or upload log data.
* **Evidence-forward output:** findings retain source line numbers, event messages, optional timestamps, grouping pivots, and MITRE ATT&CK references where configured.
* **Configurable detections:** edit TOML rules instead of changing Rust code for every threshold adjustment.
* **Rule sensitivity, not just verdicts:** `--sensitivity` exposes near-miss groups and re-runs candidate threshold/window changes so tuning decisions are based on the actual parsed input.
* **Visibility honesty:** `--blind-spots` reports parser coverage, missing pivots, timestamp gaps, and out-of-order events instead of pretending every line was understood equally well.
* **Automation-friendly:** JSON reports and severity-based process exit codes support scripts and CI workflows.
* **Testable foundation:** parser and correlation logic are separated into modules with unit and CLI integration tests.

## Capabilities

| **Area**             | **Current capability**                                                                                                                         |
| -------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| Inputs               | Common Linux authlog/syslog text (classic BSD and ISO-8601-prefixed headers) and JSON Lines (JSONL)                                            |
| Normalization        | Event kind, timestamp where parseable, host, program, PID, user, source IP, command, message, and original line number                         |
| Detection            | Threshold windows and failure-then-success sequence correlation                                                                                |
| Rule grouping        | Source IP, username, or source-IP-and-username combination                                                                                     |
| Event overview       | Optional `--summary` with time range, kind counts, and top source-IP/user pivots, bounded by `--top`                                           |
| Rule sensitivity     | Optional `--sensitivity` (Tide Gauge): near-miss groups and counterfactual threshold/window tuning outcomes, bounded by `--top`                 |
| Visibility audit     | Optional `--blind-spots` (Fog Bank): visibility score, missing fields, out-of-order events, largest timestamp gap, and top unclassified programs |
| Time handling        | Offset-aware ISO-8601 normalized to UTC; `--year` override for classic syslog timestamps that omit a year                                      |
| Results              | Human-readable terminal report or structured JSON (schema version `3`)                                                                         |
| Workflow integration | Standard input, output files, and configurable severity exit threshold                                                                         |
| ATT&CK context       | Technique IDs attached to relevant bundled rules                                                                                               |

## Detection coverage

TIDEWATCH ships with starter rules in [`rules/default.toml`](https://github.com/raxwqx/TIDEWATCH/blob/main/rules/default.toml). Their thresholds are intentionally configurable and should be tuned to the environment.

| **Rule**      | **Severity** | **What it flags**                                            | **Default logic**                                                                          |
| ------------- | ------------ | ------------------------------------------------------------ | ------------------------------------------------------------------------------------------ |
| `SSH-001`     | High         | A burst of SSH authentication failures from one source       | 8 failures within 300 seconds, grouped by source IP                                        |
| `SSH-002`     | Critical     | SSH login success following repeated authentication failures | 5 failures followed by a configured success event within 600 seconds, grouped by source IP |
| `SSH-003`     | High         | A successful SSH login for root                              | Single matching event                                                                      |
| `SSH-004`     | Medium       | Repeated invalid SSH usernames from one source               | 5 invalid-user events within 300 seconds, grouped by source IP                             |
| `ACCOUNT-001` | Medium       | A local account-creation event                               | Single matching event, grouped by username                                                 |
| `PRIV-001`    | Medium       | A burst of logged sudo commands by one user                  | 10 events within 300 seconds, grouped by username                                          |

These rules identify review-worthy patterns, not confirmed attacks. Legitimate administrators, automation, test activity, and misconfigured clients can trigger similar findings.

## How it works

```text
Local log file or standard input
             |
             v
   Format selection and parsing
             |
             v
     Normalized event records
       /             \
      v               v
 Optional overview   Optional Fog Bank audit
 (--summary)         (--blind-spots)
             |
             v
    TOML rule loading/validation
             |
             v
  Threshold and sequence correlation
             |
             +--> Optional Tide Gauge sensitivity (--sensitivity)
             |
             v
     Evidence-backed findings
          /          \
         v            v
   Terminal text    JSON report
```

The pipeline is intentionally straightforward so individual stages can be tested and extended without tightly coupling them to command-line handling. Tide Gauge reuses the same detection engine for counterfactual re-evaluation, and Fog Bank reads the normalized stream plus parser statistics.

## Requirements

* Linux or another environment with a supported Rust toolchain.
* Rust 1.85 or newer, as declared in `Cargo.toml`.
* A readable log file or a stream piped to standard input.

## Build and install

Clone the repository and build the optimized binary:

```bash
git clone https://github.com/raxwqx/TIDEWATCH.git
cd TIDEWATCH
cargo build --release
```

The executable is written to `target/release/tidewatch`. You can run it from the repository directory or copy the binary to a directory in your `PATH`.

No daemon, privileged service, or network connection is required for normal file analysis. Reading protected system logs may require appropriate local permissions.

## Quick start

### 1. Analyze the included authentication-log fixture

```bash
cargo run --release -- --input examples/sample-auth.log
```

The sample is synthetic training data. It is safe to use for familiarizing yourself with the report format and bundled detections.

### 2. Save a JSON report

```bash
cargo run --release -- \
  --input examples/sample-auth.log \
  --output-format json \
  --output report.json
```

### 3. Analyze a JSONL fixture

```bash
cargo run --release -- \
  --input examples/sample-jsonl.jsonl \
  --format jsonl \
  --output-format json
```

### 4. Read logs from standard input

```bash
cat /var/log/auth.log | target/release/tidewatch --format authlog
```

You can also redirect a file directly with `--input /path/to/logfile`. Use only logs you are authorized to access.

### 5. Summarize the event stream before triaging alerts

```bash
target/release/tidewatch \
  --input examples/sample-auth.log \
  --summary \
  --top 5
```

`--summary` adds a compact overview of the input: the observed time range, timestamp coverage, event-kind counts, and the busiest source IPs and usernames. It works in both text and JSON reports.

### 6. Return a non-zero status when a severity threshold is met

```bash
target/release/tidewatch \
  --input examples/sample-auth.log \
  --fail-on-severity high
```

Exit codes:

| **Code** | **Meaning**                                                                                         |
| -------- | --------------------------------------------------------------------------------------------------- |
| `0`      | Analysis completed and no alert met the selected severity threshold, or no threshold was configured |
| `1`      | An execution or input error occurred                                                                |
| `2`      | At least one alert met or exceeded `--fail-on-severity`, or malformed JSONL was found with `--fail-on-malformed` |

For JSONL automation, `--fail-on-malformed` returns status `2` when malformed lines are present while still emitting the partial report. Malformed lines remain visible in the report as unclassified events.

```bash
target/release/tidewatch \
  --input events.jsonl \
  --format jsonl \
  --output-format json \
  --fail-on-malformed
```

### 7. See what almost fired and how tuning would change it (Tide Gauge)

```bash
target/release/tidewatch \
  --input examples/sample-auth.log \
  --sensitivity \
  --top 5
```

`--sensitivity` adds a rule-by-rule sensitivity view: near-miss groups that stayed below the threshold, plus counterfactual re-evaluations showing how many additional alerts a lower threshold or wider window would have produced. It never changes alerts or exit status. In JSON reports the same data is available in the `sensitivity` object.

### 8. Audit parser visibility and chronology (Fog Bank)

```bash
target/release/tidewatch \
  --input examples/sample-iso-syslog.log \
  --summary \
  --blind-spots
```

`--blind-spots` adds the visibility score, parser coverage, missing host/program/user/source-IP/timestamp counts, out-of-order events, the largest silent timestamp gap, and the busiest unclassified programs. In JSON reports the same data is available in the `blind_spots` object. It exposes what the parsed stream cannot tell you; it does not claim to detect lines that were never logged.

### 9. Pin classic syslog years or use ISO-8601 headers

Classic BSD syslog timestamps omit the year. Pin it explicitly when analyzing historical logs or crossing a New Year boundary:

```bash
target/release/tidewatch \
  --input /var/log/auth.log \
  --year 2024 \
  --summary
```

`--year` accepts `1970` through `9999` and applies only to classic syslog timestamps. ISO-8601-prefixed syslog lines already carry a year and an optional UTC offset; offsets are normalized to UTC. Try the included fixture:

```bash
target/release/tidewatch \
  --input examples/sample-iso-syslog.log \
  --summary
```

## Command-line reference

Run `tidewatch --help` or `cargo run -- --help` to view the CLI options.

| **Option**                      | **Default**     | **Description**                                                                                     |
| ------------------------------- | --------------- | --------------------------------------------------------------------------------------------------- |
| `-i, --input <PATH>`            | `-`             | Input file path; `-` reads standard input                                                                                       |
| `--format <FORMAT>`             | `auto`          | Parser selection: `auto`, `authlog`, or `jsonl`                                                                                 |
| `--year <YEAR>`                 | Current UTC year | Year (1970-9999) assigned to classic syslog timestamps that omit a year; ignored for ISO syslog and JSONL timestamps             |
| `--rules <PATH>`                | Bundled rules   | Load a custom TOML rules file                                                                                                   |
| `--output-format <FORMAT>`      | `text`          | Output as `text` or `json`                                                                                                      |
| `-o, --output <PATH>`           | Standard output | Write the report to a file instead of standard output                                                                           |
| `--fail-on-severity <SEVERITY>` | Disabled        | Exit with status `2` if any finding meets or exceeds `info`, `low`, `medium`, `high`, or `critical`                              |
| `--include-events`              | Disabled        | Include normalized events in JSON output; requires `--output-format json`                                                       |
| `--summary`                     | Disabled        | Add an event overview with time range, kind counts, and top pivots                                                              |
| `--top <N>`                     | `5`             | Number of entries per ranked list with `--summary`, `--sensitivity`, or `--blind-spots`; accepts 1-100                          |
| `--sensitivity`                 | Disabled        | Add Tide Gauge: near-miss groups and counterfactual threshold/window tuning outcomes                                            |
| `--blind-spots`                 | Disabled        | Add Fog Bank: visibility score, missing fields, timestamp gaps, ordering audit, and top unclassified programs                   |
| `--fail-on-malformed`           | Disabled        | Exit with status `2` when JSONL input contains malformed lines; the partial report is still emitted                             |

Example help command:

```bash
cargo run -- --help
```

## Input formats

### Linux authlog / syslog-style text

TIDEWATCH recognizes classic BSD syslog headers and ISO-8601-prefixed syslog headers, including common authentication messages such as:

```text
Oct  9 19:01:01 lab-host sshd[2101]: Failed password for analyst from 203.0.113.77 port 50101 ssh2
2026-10-09T22:01:01.250+03:00 lab-host sshd[2101]: Failed password for analyst from 203.0.113.77 port 50101 ssh2
```

The ISO form parses host, program, PID, timestamp, and message just like the classic form; an included UTC offset is normalized to UTC. A timestamp without an offset remains a naive timestamp. ISO syslog parsing targets the common `timestamp host program[pid]: message` layout, not the full RFC 5424 structured-data grammar.

Classification is based on supported message patterns. Messages the parser does not recognize remain visible as `other` events instead of being silently discarded. A leading UTF-8 BOM is stripped before auto-detection and parsing.

**Timestamp caveat:** classic syslog timestamps often omit both the year and timezone. TIDEWATCH assigns the current UTC year by default, or the year given with `--year <YYYY>` (1970-9999), and resolves it once per run. The original timezone cannot be inferred from the line alone. Take care when correlating events across hosts or year boundaries. `--year` does not affect ISO syslog or JSONL lines that already contain a year.

### JSON Lines (JSONL)

JSONL input contains one JSON object per line. The parser prefers a `message` field and also recognizes `MESSAGE`, `msg`, `event.message`, or `event.original`. Optional fields can include `timestamp`, `host`, `program`, `pid`, `user`, `source_ip`, `command`, and `event_type`.

Nested fields are supported alongside flat keys. Common mappings include `host.name`, `process.name`, `process.pid`, `process.command_line`, `user.name`, `source.ip`, `client.ip`, `event.kind`, and `event.action`. A literal key containing dots still takes precedence when present.

RFC 3339, ISO-like strings with numeric UTC offsets, naive ISO-like strings, and integer or fractional epoch timestamps are supported. Offset-aware timestamps are normalized to UTC; naive timestamps remain naive. `__REALTIME_TIMESTAMP` is treated as microseconds. A malformed JSON line is counted and retained as an unclassified event in the report rather than silently ignored. Use `--fail-on-malformed` when automation should treat any malformed line as a status `2` condition while keeping the partial report. A leading UTF-8 BOM is accepted.

See [`examples/sample-jsonl.jsonl`](https://github.com/raxwqx/TIDEWATCH/blob/main/examples/sample-jsonl.jsonl) for a fixture.

### ISO syslog fixture

[`examples/sample-iso-syslog.log`](https://github.com/raxwqx/TIDEWATCH/blob/main/examples/sample-iso-syslog.log) contains synthetic ISO-prefixed lines with a `+03:00` offset; their timestamps are normalized to UTC in reports. See [Fog Bank](#fog-bank-visibility-and-chronology-audit) for an audit example on this fixture.

## Detection rules

Bundled rules are defined in [`rules/default.toml`](https://github.com/raxwqx/TIDEWATCH/blob/main/rules/default.toml). A custom rules file can tune existing detections or add new combinations of supported event types.

Supported conditions:

* `threshold`: find a group of matching events that reaches `threshold` within `window_seconds`.
* `failure_then_success`: find the configured number of matching events followed by one of the configured success event kinds from the same group key within the time window.

Supported `group_by` values are `source_ip`, `user`, and `source_ip_user`. Time-window and sequence detections need parseable timestamps. Single-event rules can still work when timestamps are missing; if a group mixes timestamped and timestamp-less events, the alert prefers a timestamped event. Both correlation windows are inclusive at the boundary.

Rule files reject unknown fields. A typo such as `threshhold = 8` fails validation instead of being silently ignored, which makes custom rule review safer.

### Example custom rule

```toml
version = 1

[[rules]]
id = "CUSTOM-SSH-001"
name = "Repeated SSH failures from one source"
description = "Review repeated SSH authentication failures from a single source IP."
severity = "high"
condition = "threshold"
event_kinds = ["ssh_auth_failure"]
threshold = 6
window_seconds = 180
group_by = "source_ip"
mitre = ["T1110.001"]
enabled = true
```

Save the rule, for example as `my-rules.toml`, then run:

```bash
target/release/tidewatch \
  --input examples/sample-auth.log \
  --rules my-rules.toml
```

For `failure_then_success`, also set `success_event_kinds`, for example `["ssh_auth_success", "ssh_root_login"]`. The complete schema and correlation semantics are documented in [`docs/DETECTION_RULES.md`](https://github.com/raxwqx/TIDEWATCH/blob/main/docs/DETECTION_RULES.md).

### Rule behavior and tuning

* Rule IDs must be unique and non-empty; invalid rule configuration returns an error.
* Unknown rule fields are rejected so misspelled options cannot silently disable a detection.
* A threshold rule emits at most one alert for each rule/group key when its first qualifying time window is observed.
* Evidence contains the events used to reach the configured threshold or complete the sequence.
* ATT&CK references provide investigation context and do not prove that a technique was used.
* Tune thresholds against both positive and negative fixtures to understand noise and false positives. Use `--sensitivity` ([Tide Gauge](#tide-gauge-near-miss-and-counterfactual-sensitivity)) to inspect near-miss groups and counterfactual threshold/window changes on the actual input.

## Event overview

Pass `--summary` to add an analyst-facing overview of the normalized event stream. It is useful before reading individual alerts, especially when a log contains a lot of background activity.

```bash
target/release/tidewatch --input /var/log/auth.log --summary --top 5
```

The text report adds an `Event overview` block with:

* the first and last parseable timestamps and the observed duration,
* how many events have timestamps versus how many do not,
* counts for every normalized event kind,
* the busiest source IPs and usernames, limited by `--top`.

In JSON output the same data appears as an `event_summary` object, without requiring `--include-events`:

```json
{
  "event_summary": {
    "events_total": 18,
    "events_with_timestamp": 18,
    "events_without_timestamp": 0,
    "first_timestamp": "2026-10-09T19:01:01",
    "last_timestamp": "2026-10-09T19:03:08",
    "duration_seconds": 127,
    "by_kind": { "ssh_auth_failure": 8, "ssh_invalid_user": 5 },
    "top_source_ips": [{ "value": "203.0.113.77", "count": 14 }],
    "top_users": [{ "value": "analyst", "count": 2 }]
  }
}
```

`--top` accepts values from 1 to 100 and defaults to 5. Ties are ordered by value so output remains deterministic. The overview reflects only parsed events; it does not replace rule tuning or alert review. The same `--top` bound also limits near-miss groups per rule in [Tide Gauge](#tide-gauge-near-miss-and-counterfactual-sensitivity) and unclassified-program entries in [Fog Bank](#fog-bank-visibility-and-chronology-audit).

## Tide Gauge: near-miss and counterfactual sensitivity

`--sensitivity` adds a rule-tuning view that complements alerts. Standard detections answer “what fired?” Tide Gauge answers “what almost fired, and which single-parameter change would have produced more alerts?”

```bash
target/release/tidewatch --input examples/sample-auth.log --sensitivity --top 5
```

For every enabled rule the text report shows the baseline alert count, near-miss groups, and counterfactual outcomes. JSON reports expose the same data under `sensitivity`:

* **Near-miss groups (threshold rules):** groups that did not reach the threshold, ranked by shortfall, observed peak, and required window. `observed_peak` is the highest matching-event count in any configured window. Timestamped events are required for `threshold > 1`, matching detection behavior. `threshold = 1` rules have no near misses because a single grouped match already fires.
* **Near-miss groups (`failure_then_success` rules):** a success event with fewer than the threshold number of matching failures inside the configured lookback window. `observed_peak` is the highest in-window failure count before a success. A group can appear with `observed_peak: 0` when enough earlier failures exist that only a wider window would reach the threshold; in that case `min_threshold_to_alert` is omitted and `min_window_seconds` is set.
* **Tuning fields:** `shortfall` is the number of matching events missing inside the current logic; `min_threshold_to_alert` is the highest threshold that would fire the group under the current window (when a non-zero peak exists); `min_window_seconds` is the minimum window length that would include enough matching events, when enough events exist.
* **Counterfactuals:** the rule is cloned and re-run with candidate lower thresholds (`threshold - 1`, about half, `1`, and near-miss peaks) and wider windows (`+25%`, `+50%`, `+100%`). Only changes that produce additional alerts are listed. `alerts` is the modified rule's total; `additional_alerts` is the gain over baseline.

Counterfactuals are experiments on the supplied input, not universal recommendations. They cover only single-parameter changes, ignore alert interactions across rules, and only see events the parser recognized. Tune rules against positive and negative fixtures and review the resulting alerts. `--top` bounds the number of near-miss groups shown per rule (default 5, 1-100); counterfactual threshold candidates use those reported peaks.

Abbreviated JSON example:

```json
{
  "sensitivity": {
    "rules": [
      {
        "rule_id": "SSH-001",
        "condition": "threshold",
        "threshold": 8,
        "window_seconds": 300,
        "group_by": "source_ip",
        "baseline_alerts": 0,
        "near_misses": [
          {
            "group": "203.0.113.50",
            "observed_peak": 7,
            "shortfall": 1,
            "min_threshold_to_alert": 7,
            "min_window_seconds": 340
          }
        ],
        "counterfactuals": [
          { "change": "threshold 8 -> 7", "alerts": 1, "additional_alerts": 1 },
          { "change": "window_seconds 300 -> 375 (+25%)", "alerts": 1, "additional_alerts": 1 }
        ]
      }
    ]
  }
}
```

Actual rule objects also include `name` and `severity`. `--sensitivity` works in text and JSON reports, does not require `--include-events`, and never changes alerts or exit codes.

## Fog Bank: visibility and chronology audit

`--blind-spots` adds an observability audit of the parsed stream. It is meant to keep triage honest: a small alert count may reflect a clean host, or it may reflect lines the parser did not understand, timestamps that were missing, or clocks that disagree.

```bash
target/release/tidewatch \
  --input examples/sample-iso-syslog.log \
  --summary \
  --blind-spots
```

The text report adds a `Fog Bank` block; JSON reports expose the same data under `blind_spots`:

* `visibility_score` (0-100): weighted structural score calculated over parsed events as `floor((50 * classified + 30 * with_timestamp + 20 * coherent) / events_total)`, capped at 100, where `coherent = with_timestamp - out_of_order_events`. Empty input scores `0`. Missing host, program, user, or source IP fields are reported but not deducted because some legitimate event kinds do not carry them (for example, local account changes have no source IP).
* Parser coverage: `events_total`, `classified_events`, `unclassified_events`, and `malformed_json_lines`.
* Missing fields: counts for events without timestamp, host, program, user, and source IP.
* Chronology: `out_of_order_events` counts timestamped events that are earlier than the previous timestamped event in file order; `max_backward_seconds` is the largest backward jump. `largest_gap` is the largest interval between chronologically adjacent sorted timestamps (`start`, `end`, `seconds`), omitted when fewer than two timestamps exist.
* Parser blind spots: `top_unclassified_programs` lists the most frequent programs attached to `other` events, bounded by `--top`; `(unknown)` is used when no program name was parsed.

Abbreviated JSON example:

```json
{
  "blind_spots": {
    "visibility_score": 76,
    "events_total": 3,
    "classified_events": 2,
    "unclassified_events": 1,
    "malformed_json_lines": 0,
    "events_with_timestamp": 3,
    "events_without_timestamp": 0,
    "events_without_host": 0,
    "events_without_program": 0,
    "events_without_user": 1,
    "events_without_source_ip": 1,
    "out_of_order_events": 1,
    "max_backward_seconds": 61,
    "largest_gap": {
      "start": "2026-10-09T19:00:00",
      "end": "2026-10-09T19:01:01",
      "seconds": 61
    },
    "top_unclassified_programs": [{ "value": "custom", "count": 1 }]
  }
}
```

The score covers parse coverage, timestamp presence, and ordering only. It cannot know whether the source host logged every relevant action, whether a timestamp is truthful, or whether an unclassified line is malicious. Missing fields can be normal for an event type; out-of-order or gapped timestamps can come from multiple hosts, clock skew, or classic syslog year inference. Treat Fog Bank entries as review prompts, not verdicts. `--blind-spots` works in text and JSON reports, does not require `--include-events`, and never changes alerts or exit codes.

## Reports and evidence

Text output is designed for interactive triage. JSON output is intended for automation and further processing.

Reports provide a schema version and tool version, input format and parsing summary, alerts, severity totals, and evidence. JSON schema version `3` adds optional `sensitivity` (`--sensitivity`) and `blind_spots` (`--blind-spots`) objects alongside the optional `event_summary` object produced by `--summary` (introduced in schema version `2`). Optional sections are omitted unless requested. Each alert can include:

* Stable rule ID, title, severity, and analyst-oriented description.
* Observed event count and the available source-IP or user pivots.
* Correlation start and end times when available.
* MITRE ATT&CK technique references configured for the rule.
* Original line numbers, event kinds, timestamps where available, and source messages.

Pass `--include-events` along with `--output-format json` to include the normalized event stream in the JSON report.

**Handle reports as sensitive data.** Real logs may contain usernames, hostnames, IP addresses, command lines, and raw messages. Review and redact this information before publishing a report or attaching it to a public issue.

## Testing and development

Run the local quality checks from the repository root:

```bash
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test
```

To apply Rust formatting before checking again:

```bash
cargo fmt
```

GitHub Actions builds and tests the project on Ubuntu, Windows, and macOS for pushes and pull requests, and also runs formatting, Clippy, a release build, and example smoke tests. The smoke tests exercise `--summary`, `--sensitivity`, and `--blind-spots` on classic authlog and ISO syslog fixtures plus JSON output on the JSONL fixture. Local unit and CLI tests cover parser patterns, ISO offset normalization, `--year`, BOM handling, near-miss and counterfactual logic, the visibility audit, and exit behavior. When adding a parser pattern or rule, include representative positive and negative fixtures and tests for timestamp or missing-field edge cases where relevant.

## Architecture

The implementation is separated into focused Rust modules:

| **Module**  | **Responsibility**                                                                       |
| ----------- | ---------------------------------------------------------------------------------------- |
| `parser`    | Format selection, classic/ISO syslog and JSONL parsing, timestamp normalization, event classification, parser statistics |
| `model`     | Normalized events, severity levels, alerts, and evidence types                           |
| `detection` | TOML rule validation, grouping keys, threshold windows, and sequence correlation         |
| `insight`   | Tide Gauge near-miss/counterfactual analysis and Fog Bank visibility/chronology auditing |
| `report`    | Human-readable rendering, JSON report creation, and optional analysis sections           |
| `main`      | CLI arguments, file/stdin input, year override, report output, and exit codes            |

See [`docs/ARCHITECTURE.md`](https://github.com/raxwqx/TIDEWATCH/blob/main/docs/ARCHITECTURE.md) for the pipeline and design notes.

## Limitations

* TIDEWATCH is an offline triage helper, not a full SIEM, EDR, or automated incident-response platform.
* Current bundled detections focus on selected Linux authentication and account-management patterns; coverage is not exhaustive.
* Distribution-specific log formats and heavily customized syslog templates may require parser updates. ISO syslog parsing covers the common `timestamp host program[pid]: message` shape, not RFC 5424 structured data.
* Missing, inaccurate, or timezone-ambiguous timestamps reduce confidence in event ordering and correlation. Classic syslog lines have no timezone; `--year` only resolves the year.
* Some log fields can be absent or spoofable. A matching source IP or username is not sufficient attribution by itself.
* `--summary` counts describe the parsed event stream; messages the parser does not recognize remain `other` and can make a pivot look smaller than the raw log.
* Tide Gauge near-misses and counterfactuals only reflect parsed events and single-parameter rule changes. They are tuning hints, not evidence of missed attacks, statistical significance, or safe thresholds.
* Fog Bank's visibility score is a structural heuristic over the supplied stream. It cannot know what was never logged and does not judge whether a host is compromised or a log is truthful.
* Bundled thresholds are starter values, not universal policy. Legitimate activity can trigger alerts, and unsupported attack patterns may not be detected.
* The current tool analyzes supplied input; it does not collect logs continuously, monitor a host in real time, or take remediation actions.

## Responsible use and data handling

Use TIDEWATCH only on logs you own or are explicitly authorized to analyze. The project is intended for defensive investigation, security learning, and incident-triage workflows.

TIDEWATCH does not scan networks, open remote connections, or upload input logs. Keep source logs and reports protected under the same access and retention requirements as the system from which they came. Sensitivity output can contain group pivot values (IP addresses or usernames), and Fog Bank output can contain unclassified program names, timestamps, and missing-field counts even without `--include-events`; review before sharing.

For vulnerability reports about this project, consult [`SECURITY.md`](https://github.com/raxwqx/TIDEWATCH/blob/main/SECURITY.md).

## Roadmap ideas

Potential future work, subject to testing and design review:

* Broader, fixture-backed parsing for additional Linux audit, RFC 5424, and authentication log variants.
* More negative tests and regression fixtures for detection edge cases.
* Additional correlation primitives while keeping rule behavior deterministic and explainable.
* Richer Tide Gauge counterfactuals (combined threshold/window sweeps and per-group scoping) and optional historical sensitivity comparison.
* Optional HTML or timeline-oriented report output.

These are ideas, not capabilities in the current release.

## License

Released under the MIT License. See [`LICENSE`](https://github.com/raxwqx/TIDEWATCH/blob/main/LICENSE).
