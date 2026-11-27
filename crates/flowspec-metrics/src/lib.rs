//! Prometheus text exporter for the flowspec-agent control socket.
//!
//! The exporter polls the agent's NDJSON stats API (`{"op":"stats"}` — the
//! same protocol [`flowspec_ctl::client`] speaks) on a fixed interval and
//! serves the last snapshot as Prometheus text over a small hand-rolled HTTP
//! responder.
//!
//! The control protocol carries no agent start time, so "agent uptime" is the
//! time the agent has been continuously reachable from this exporter: the
//! clock starts on the first successful poll and resets whenever a poll fails
//! and a later one succeeds. An agent restart that fits between two
//! successful polls is indistinguishable and keeps the clock running.
//!
//! While the agent is down the last successful per-rule counters are still
//! served (they are cumulative and cannot move while the agent is away) next
//! to `flowspec_agent_up 0`, so scrape series do not churn on an outage.

use std::time::Duration;

use flowspec_common::proto::{ContainStatsJson, Response, RuleStatsJson};

/// One stats row reader: the counter a metric family reads out of a
/// [`RuleStatsJson`] row.
type RowCounter = fn(&RuleStatsJson) -> u64;

/// One counter family: the metric name, its help line and the counter it
/// reads out of a [`RuleStatsJson`] row.
const COUNTERS: [(&str, &str, RowCounter); 5] = [
    (
        "flowspec_rule_matched_packets",
        "Packets that matched the rule (RFC 8955 section 9 counting).",
        |s| s.matched,
    ),
    (
        "flowspec_rule_passed_packets",
        "Packets that were passed by the rule.",
        |s| s.passed,
    ),
    (
        "flowspec_rule_sampled_packets",
        "Packets selected by a traffic-action Sample bit.",
        |s| s.sampled,
    ),
    (
        "flowspec_rule_dropped_packets",
        "Packets dropped by the rule.",
        |s| s.dropped,
    ),
    (
        "flowspec_rule_marked_packets",
        "Packets whose DSCP was rewritten by the rule.",
        |s| s.marked,
    ),
];

/// Label value of the agent's aggregate stats row.
const GLOBAL_LABEL: &str = "global";

/// One containment counter reader: the counter a metric family reads out of
/// the stats reply's containment block.
type ContainCounter = fn(&ContainStatsJson) -> u64;

/// One containment counter family: the metric name, its help line and the
/// counter it reads out of the stats reply's containment block.
const CONTAIN_COUNTERS: [(&str, &str, ContainCounter); 3] = [
    (
        "flowspec_contain_capped_packets",
        "Packets the containment walk covered within the candidate cap.",
        |c| c.capped,
    ),
    (
        "flowspec_contain_fallback_packets",
        "Packets whose candidate set overflowed the cap and were walked by the shipped tier chain.",
        |c| c.fallbacks,
    ),
    (
        "flowspec_contain_candidate_total",
        "Sum of the candidate counts the capped containment walks evaluated.",
        |c| c.candidates,
    ),
];

/// Render the Prometheus text body for one snapshot.
///
/// `stats` is the last successful stats response (`None` before the first
/// one), `up` whether the latest poll succeeded and `uptime` how long the
/// agent has been continuously reachable (0 while down).
pub fn render(stats: Option<&Response>, up: bool, uptime: Duration) -> String {
    let mut out = String::new();
    push_gauge(
        &mut out,
        "flowspec_agent_up",
        "Whether the last poll of the agent's control socket succeeded.",
        u64::from(up),
    );
    push_gauge(
        &mut out,
        "flowspec_agent_uptime_seconds",
        "Seconds the agent has been continuously reachable from this exporter; the control protocol carries no agent start time, so the clock runs from the first successful poll and resets after any failed poll.",
        uptime.as_secs(),
    );
    let Some(stats) = stats else {
        return out;
    };
    let Some(per_rule) = &stats.stats else {
        return out;
    };
    // The global row is optional in the type but mandatory in a successful
    // stats reply; without it there is nothing honest to expose, so the rule
    // series are skipped and only up/uptime are served.
    let Some(global) = &stats.global else {
        return out;
    };
    for (name, help, read) in COUNTERS {
        out.push_str("# HELP ");
        out.push_str(name);
        out.push(' ');
        out.push_str(help);
        out.push_str("\n# TYPE ");
        out.push_str(name);
        out.push_str(" counter\n");
        for row in per_rule {
            push_counter(&mut out, name, &row.rule_id.to_string(), read(row));
        }
        push_counter(&mut out, name, GLOBAL_LABEL, read(global));
    }
    if let Some(contain) = &stats.contain {
        for (name, help, read) in CONTAIN_COUNTERS {
            out.push_str("# HELP ");
            out.push_str(name);
            out.push(' ');
            out.push_str(help);
            out.push_str("\n# TYPE ");
            out.push_str(name);
            out.push_str(" counter\n");
            out.push_str(name);
            out.push(' ');
            out.push_str(&read(contain).to_string());
            out.push('\n');
        }
    }
    out
}

fn push_gauge(out: &mut String, name: &str, help: &str, value: u64) {
    out.push_str("# HELP ");
    out.push_str(name);
    out.push(' ');
    out.push_str(help);
    out.push_str("\n# TYPE ");
    out.push_str(name);
    out.push_str(" gauge\n");
    out.push_str(name);
    out.push(' ');
    out.push_str(&value.to_string());
    out.push('\n');
}

fn push_counter(out: &mut String, name: &str, rule_id: &str, value: u64) {
    out.push_str(name);
    out.push_str("{rule_id=\"");
    out.push_str(rule_id);
    out.push_str("\"} ");
    out.push_str(&value.to_string());
    out.push('\n');
}

/// Build the HTTP/1.1 response bytes for one scrape request.
///
/// `GET /metrics` and `HEAD /metrics` serve the body (no body on HEAD);
/// anything else gets a 404. The connection is always closed after one
/// response, which keeps the hand-rolled responder free of keep-alive state.
pub fn http_response(method: &str, path: &str, body: &str) -> Vec<u8> {
    if method != "GET" && method != "HEAD" {
        return not_found();
    }
    if path != "/metrics" {
        return not_found();
    }
    let mut head = format!(
        "HTTP/1.1 200 OK\r\n\
         Content-Type: text/plain; version=0.0.4; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         \r\n",
        body.len()
    );
    if method == "GET" {
        head.push_str(body);
    }
    head.into_bytes()
}

fn not_found() -> Vec<u8> {
    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
}

/// Parse the request line (`METHOD SP PATH SP VERSION`) out of a request
/// head, returning `("", "")` when the head is not parseable.
pub fn request_line(head: &[u8]) -> (String, String) {
    let text = String::from_utf8_lossy(head);
    let mut parts = text.lines().next().unwrap_or("").split(' ');
    let method = parts.next().unwrap_or("").to_owned();
    let path = parts.next().unwrap_or("").to_owned();
    (method, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture_response() -> Response {
        // The fixture stats reply of the flowspecctl client tests, parsed the
        // same way the exporter parses it off the socket.
        serde_json::from_str(
            r#"{"ok":true,"stats":[{"rule_id":1,"matched":10,"passed":8,"sampled":2,"dropped":1,"marked":0},{"rule_id":12,"matched":0,"passed":0,"sampled":0,"dropped":0,"marked":0}],"global":{"rule_id":0,"matched":10,"passed":8,"sampled":2,"dropped":1,"marked":0},"contain":{"capped":9,"fallbacks":1,"candidates":120}}"#,
        )
        .expect("a response")
    }

    #[test]
    fn a_stats_response_renders_per_rule_and_global_counters() {
        let text = render(Some(&fixture_response()), true, Duration::from_secs(42));
        assert_eq!(
            text,
            "# HELP flowspec_agent_up Whether the last poll of the agent's control socket succeeded.\n\
             # TYPE flowspec_agent_up gauge\n\
             flowspec_agent_up 1\n\
             # HELP flowspec_agent_uptime_seconds Seconds the agent has been continuously reachable from this exporter; the control protocol carries no agent start time, so the clock runs from the first successful poll and resets after any failed poll.\n\
             # TYPE flowspec_agent_uptime_seconds gauge\n\
             flowspec_agent_uptime_seconds 42\n\
             # HELP flowspec_rule_matched_packets Packets that matched the rule (RFC 8955 section 9 counting).\n\
             # TYPE flowspec_rule_matched_packets counter\n\
             flowspec_rule_matched_packets{rule_id=\"1\"} 10\n\
             flowspec_rule_matched_packets{rule_id=\"12\"} 0\n\
             flowspec_rule_matched_packets{rule_id=\"global\"} 10\n\
             # HELP flowspec_rule_passed_packets Packets that were passed by the rule.\n\
             # TYPE flowspec_rule_passed_packets counter\n\
             flowspec_rule_passed_packets{rule_id=\"1\"} 8\n\
             flowspec_rule_passed_packets{rule_id=\"12\"} 0\n\
             flowspec_rule_passed_packets{rule_id=\"global\"} 8\n\
             # HELP flowspec_rule_sampled_packets Packets selected by a traffic-action Sample bit.\n\
             # TYPE flowspec_rule_sampled_packets counter\n\
             flowspec_rule_sampled_packets{rule_id=\"1\"} 2\n\
             flowspec_rule_sampled_packets{rule_id=\"12\"} 0\n\
             flowspec_rule_sampled_packets{rule_id=\"global\"} 2\n\
             # HELP flowspec_rule_dropped_packets Packets dropped by the rule.\n\
             # TYPE flowspec_rule_dropped_packets counter\n\
             flowspec_rule_dropped_packets{rule_id=\"1\"} 1\n\
             flowspec_rule_dropped_packets{rule_id=\"12\"} 0\n\
             flowspec_rule_dropped_packets{rule_id=\"global\"} 1\n\
             # HELP flowspec_rule_marked_packets Packets whose DSCP was rewritten by the rule.\n\
             # TYPE flowspec_rule_marked_packets counter\n\
             flowspec_rule_marked_packets{rule_id=\"1\"} 0\n\
             flowspec_rule_marked_packets{rule_id=\"12\"} 0\n\
             flowspec_rule_marked_packets{rule_id=\"global\"} 0\n\
             # HELP flowspec_contain_capped_packets Packets the containment walk covered within the candidate cap.\n\
             # TYPE flowspec_contain_capped_packets counter\n\
             flowspec_contain_capped_packets 9\n\
             # HELP flowspec_contain_fallback_packets Packets whose candidate set overflowed the cap and were walked by the shipped tier chain.\n\
             # TYPE flowspec_contain_fallback_packets counter\n\
             flowspec_contain_fallback_packets 1\n\
             # HELP flowspec_contain_candidate_total Sum of the candidate counts the capped containment walks evaluated.\n\
             # TYPE flowspec_contain_candidate_total counter\n\
             flowspec_contain_candidate_total 120\n"
        );
    }

    #[test]
    fn a_stats_reply_without_the_containment_counters_serves_no_containment_series() {
        let response: Response = serde_json::from_str(
            r#"{"ok":true,"stats":[],"global":{"rule_id":0,"matched":0,"passed":0,"sampled":0,"dropped":0,"marked":0}}"#,
        )
        .expect("a response");
        let text = render(Some(&response), true, Duration::ZERO);
        assert!(!text.contains("flowspec_contain_"), "{text}");
    }

    #[test]
    fn before_the_first_poll_only_up_and_uptime_are_served() {
        let text = render(None, false, Duration::ZERO);
        assert!(text.contains("flowspec_agent_up 0\n"));
        assert!(text.contains("flowspec_agent_uptime_seconds 0\n"));
        assert!(!text.contains("flowspec_rule_"), "{text}");
    }

    #[test]
    fn a_failed_poll_keeps_the_last_counters_next_to_up_zero() {
        let text = render(Some(&fixture_response()), false, Duration::ZERO);
        assert!(text.contains("flowspec_agent_up 0\n"));
        assert!(text.contains("flowspec_rule_matched_packets{rule_id=\"global\"} 10\n"));
    }

    #[test]
    fn a_stats_reply_without_global_counters_serves_no_rule_series() {
        let response: Response =
            serde_json::from_str(r#"{"ok":true,"stats":[]}"#).expect("a response");
        let text = render(Some(&response), true, Duration::ZERO);
        assert!(!text.contains("flowspec_rule_"), "{text}");
    }

    #[test]
    fn get_metrics_serves_the_body_and_head_serves_only_the_head() {
        let get = http_response("GET", "/metrics", "BODY\n");
        let text = String::from_utf8(get).unwrap();
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text}");
        assert!(text.contains("Content-Type: text/plain; version=0.0.4; charset=utf-8\r\n"));
        assert!(text.contains("Content-Length: 5\r\n"));
        assert!(text.ends_with("\r\n\r\nBODY\n"));

        let head = String::from_utf8(http_response("HEAD", "/metrics", "BODY\n")).unwrap();
        assert!(head.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(head.contains("Content-Length: 5\r\n"));
        assert!(!head.contains("BODY"));
    }

    #[test]
    fn other_methods_and_paths_get_a_404() {
        for (method, path) in [("POST", "/metrics"), ("GET", "/"), ("PUT", "/other")] {
            let response = http_response(method, path, "BODY\n");
            assert!(
                String::from_utf8(response)
                    .unwrap()
                    .starts_with("HTTP/1.1 404 Not Found\r\n"),
                "{method} {path}"
            );
        }
    }

    #[test]
    fn the_request_line_splits_method_and_path() {
        let (method, path) = request_line(b"GET /metrics HTTP/1.1\r\nHost: x\r\n\r\n");
        assert_eq!((method.as_str(), path.as_str()), ("GET", "/metrics"));
        // A head without a request line has no path; the method word still
        // shows up and http_response rejects it on the path.
        assert_eq!(
            request_line(b"garbage"),
            ("garbage".to_owned(), String::new())
        );
        assert_eq!(request_line(b""), (String::new(), String::new()));
    }
}
