# Architecture

TIDEWATCH separates ingestion, normalized event data, detection logic, and report rendering so each part can be extended and tested without coupling it to the command-line interface.

```text
File / stdin
    |
    v
Input format selection (authlog / ISO syslog / JSONL)
    |
    v
Parser + conservative event classification
    |
    v
Normalized LogEvent records
    |
    +--> Optional event overview (--summary)
    +--> Optional Fog Bank visibility audit (--blind-spots)
    |
    v
TOML rule validation
    |
    v
Threshold + sequence correlation engine
    |
    +--> Optional Tide Gauge sensitivity (--sensitivity)
    |
    v
Evidence-backed Alert records
    |
    +--> Terminal report
    +--> JSON report
```

## Modules

- `parser`: format selection, classic/ISO syslog and JSONL parsing, nested-field lookup, timestamp normalization, event classification, and parser statistics.
- `model`: serializable normalized event, severity, alert, and evidence types.
- `detection`: rule schema validation, group-key construction, windowed thresholds, and failure-then-success correlation.
- `insight`: Tide Gauge near-miss/counterfactual analysis and Fog Bank visibility/chronology auditing; it reuses the detection engine for counterfactuals so suggested changes match real rule behavior.
- `report`: stable JSON structure, optional analysis sections, human-readable rendering, and event-overview aggregation.
- `main`: argument validation, file/stdin I/O, year override, and process exit behavior.

## Design principles

1. **Offline-first:** no network client or upload path is implemented.
2. **Evidence over verdicts:** alerts include event lines and use investigative language rather than asserting compromise.
3. **Deterministic correlation:** groups and output order are stabilized to keep reports reviewable and tests repeatable, except for report generation time and year inference for classic syslog timestamps.
4. **Visible parsing gaps:** unsupported messages remain in the event stream as `other`; malformed JSONL is counted.
5. **Configurable detections:** thresholds and grouping keys are data-driven TOML, not hard-coded command-line switches.
6. **Explicit schemas:** unknown rule fields fail validation, and the JSON report carries a schema version so optional additions stay traceable.

## Timestamp handling

RFC 3339 timestamps, ISO-8601 timestamps with numeric offsets, and plain ISO-like timestamps without an offset are accepted by JSONL string fields and ISO-prefixed syslog headers. Offset-aware timestamps are normalized to UTC; plain naive timestamps remain naive because the source line carries no timezone. Classic BSD syslog timestamps are assigned either `--year` or the current UTC year; the year is resolved once per run so a single report does not mix years. `--year` does not affect ISO syslog or JSONL timestamps that already contain a year. Classic syslog timezones still cannot be inferred from the line; users should avoid treating cross-host ordering as authoritative without corroborating timestamps.

JSONL timestamps support RFC 3339 strings, plain ISO-like strings, integer epoch values, and fractional epoch values in numeric or string form. `__REALTIME_TIMESTAMP` is interpreted as microseconds; other timestamp fields are interpreted as seconds.

## Tide Gauge and Fog Bank

`--sensitivity` runs after detection. It does not alter alerts or exit status. Per enabled rule it computes grouped near misses from the same grouping keys as detection: peak in-window counts for threshold rules and qualifying failures before a success for sequence rules. Counterfactual entries are produced by cloning the rule with a lower threshold or a wider window and re-running the detection engine on the parsed events. The tool reports only changes that add alerts.

`--blind-spots` is computed from the normalized event stream and parser statistics. It counts unclassified events, missing fields, out-of-order timestamps in input order, and the largest gap between chronologically adjacent timestamps. The visibility score is a transparent weighted approximation: 50% classified coverage, 30% timestamp coverage, and 20% chronological coherence, floored per event; empty input scores 0. It describes the parsed stream, not whether a source logged every relevant action.

## Exit status

`0` means the analysis completed without a configured failure condition. `1` means an execution, input, or rule-loading error. `2` means an alert met `--fail-on-severity` or, when enabled, malformed JSONL was observed. A status `2` report is still written so automation can retain the partial analysis. `--sensitivity` and `--blind-spots` never change the exit status.
