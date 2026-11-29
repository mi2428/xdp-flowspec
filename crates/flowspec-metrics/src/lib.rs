//! Prometheus text exporter for the flowspec-agent control socket.
//!
//! The exporter polls the agent's NDJSON stats API (`{"op":"stats","vrf":…}` —
//! the same protocol [`flowspec_ctl::client`] speaks) on a fixed interval, once
//! per configured VRF instance, and serves the last snapshot as Prometheus text
//! over a small hand-rolled HTTP responder.
//!
//! The control protocol carries no agent start time, so "agent uptime" is the
//! time every configured instance has been continuously reachable from this
//! exporter: the clock starts on the first poll that reached all of them and
//! resets whenever one fails and a later poll succeeds again. An agent restart
//! that fits between two successful polls is indistinguishable and keeps the
//! clock running.
//!
//! While an instance is down its last successful per-rule counters are still
//! served (they are cumulative and cannot move while the agent is away) next to
//! `flowspec_agent_up 0` and `flowspec_vrf_up{vrf="…"} 0` for the instance that
//! is missing, so a scrape series does not churn on an outage and the
//! conjunction never hides which instance broke.
//!
//! Every rule and containment series carries the `vrf` label: rule ids are
//! instance-local, so `{rule_id="3"}` alone stops being unique as soon as two
//! instances exist.

use std::collections::BTreeMap;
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

/// Label value of an instance's aggregate stats row.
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

/// One VRF instance as the exporter last saw it.
pub struct VrfStats<'a> {
    /// The instance the series belong to.
    pub vrf: &'a str,
    /// Its last successful stats reply (None before the first one).
    pub stats: Option<&'a Response>,
    /// What the latest poll of this instance established.
    pub state: VrfState,
}

/// What the latest poll of one configured instance established.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VrfState {
    /// The agent answered its stats request.
    Up,
    /// The poll failed, or the request was refused for any reason other than
    /// `unknown_vrf`: the instance exists and is not answering.
    Down,
    /// The agent answered `unknown_vrf`: the inventory lists an instance this
    /// agent does not serve, which is a configuration gap, not an outage.
    NotProvided,
}

/// Render the Prometheus text body for one snapshot.
///
/// `vrfs` holds every configured instance in a fixed order, each with its last
/// successful stats reply (`None` before the first one) and what the latest
/// poll established; `uptime` is how long all of them have been continuously
/// reachable.
///
/// An instance the agent does not serve (`unknown_vrf`) is excluded from the
/// conjunction and gets no `flowspec_vrf_up` series: a table entry the agent
/// has not attached is a configuration gap, and letting it read as an outage
/// turned every staged migration red.
pub fn render(vrfs: &[VrfStats<'_>], uptime: Duration) -> String {
    let mut out = String::new();
    let provided: Vec<&VrfStats<'_>> = vrfs
        .iter()
        .filter(|vrf| vrf.state != VrfState::NotProvided)
        .collect();
    let up = !provided.is_empty() && provided.iter().all(|vrf| vrf.state == VrfState::Up);
    push_gauge(
        &mut out,
        "flowspec_agent_up",
        "Whether the last poll of every VRF instance this agent serves and the inventory lists succeeded.",
        u64::from(up),
    );
    push_gauge(
        &mut out,
        "flowspec_agent_uptime_seconds",
        "Seconds every configured VRF instance has been continuously reachable from this exporter; the control protocol carries no agent start time, so the clock runs from the first poll that reached all of them and resets after any failed poll.",
        uptime.as_secs(),
    );
    out.push_str(
        "# HELP flowspec_vrf_up Whether the last poll of this VRF instance's stats succeeded.\n\
         # TYPE flowspec_vrf_up gauge\n",
    );
    for vrf in vrfs {
        let value = match vrf.state {
            VrfState::Up => 1,
            VrfState::Down => 0,
            VrfState::NotProvided => continue,
        };
        out.push_str(&format!("flowspec_vrf_up{{vrf=\"{}\"}} {value}\n", vrf.vrf));
    }
    for (name, help, read) in COUNTERS {
        let mut family = String::new();
        for vrf in vrfs {
            let Some(stats) = vrf.stats else {
                continue;
            };
            // The global row is optional in the type but mandatory in a
            // successful stats reply; without it there is nothing honest to
            // expose, so this instance's rule series are skipped.
            let (Some(per_rule), Some(global)) = (&stats.stats, &stats.global) else {
                continue;
            };
            for row in per_rule {
                push_counter(
                    &mut family,
                    name,
                    vrf.vrf,
                    &row.rule_id.to_string(),
                    read(row),
                );
            }
            push_counter(&mut family, name, vrf.vrf, GLOBAL_LABEL, read(global));
        }
        // A family nobody has a sample for is not served at all: a scrape of
        // an agent that answered nothing stays as small as the answer.
        if !family.is_empty() {
            push_family(&mut out, name, help, "counter");
            out.push_str(&family);
        }
    }
    for (name, help, read) in CONTAIN_COUNTERS {
        let mut family = String::new();
        for vrf in vrfs {
            let Some(contain) = vrf.stats.and_then(|stats| stats.contain.as_ref()) else {
                continue;
            };
            family.push_str(&format!(
                "{name}{{vrf=\"{}\"}} {}\n",
                vrf.vrf,
                read(contain)
            ));
        }
        if !family.is_empty() {
            push_family(&mut out, name, help, "counter");
            out.push_str(&family);
        }
    }
    out
}

/// One FlowSpec the gobgpd adapter advertises but has not installed in the
/// data plane, as the adapter's state file reports it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnsatisfiedRule {
    /// The NLRI identity the adapter keys the rule by (its canonical hex).
    pub nlri: String,
    /// The adapter's reason for leaving it uninstalled, as of its last
    /// transition.
    pub reason: String,
}

/// Parse the adapter's state file: a JSON array of `{nlri, reason}` objects.
///
/// `None` when the bytes are not that shape, so the caller keeps serving what
/// it has instead of turning a truncated write into "everything is enforced".
pub fn parse_unsatisfied(bytes: &[u8]) -> Option<Vec<UnsatisfiedRule>> {
    let value: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let rows = value.as_array()?;
    Some(
        rows.iter()
            .filter_map(|row| {
                Some(UnsatisfiedRule {
                    nlri: row.get("nlri")?.as_str()?.to_owned(),
                    reason: row.get("reason")?.as_str()?.to_owned(),
                })
            })
            .collect(),
    )
}

/// One watched interface as the agent's hook watchdog last reported it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HookRow {
    /// The VRF instance the interface polices.
    pub vrf: String,
    /// The interface name the hooks are attached to.
    pub iface: String,
    /// Whether the hooks are attached (the interface still answers at the
    /// ifindex the startup attach bound).
    pub attached: bool,
}

/// Parse the agent's hook-state file: a JSON array of
/// `{vrf, iface, attached}` objects the watchdog rewrites atomically on
/// every tick.
///
/// `None` when the bytes are not that shape, so a scrape during the file's
/// first write (or from an agent with the watchdog disabled) serves no
/// series instead of a false "everything is enforced".
pub fn parse_hook_state(bytes: &[u8]) -> Option<Vec<HookRow>> {
    let value: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let rows = value.as_array()?;
    Some(
        rows.iter()
            .filter_map(|row| {
                Some(HookRow {
                    vrf: row.get("vrf")?.as_str()?.to_owned(),
                    iface: row.get("iface")?.as_str()?.to_owned(),
                    attached: row.get("attached")?.as_bool()?,
                })
            })
            .collect(),
    )
}

/// Render the agent's hook verdicts: one `flowspec_hooks_attached` series per
/// watched interface, 1 while the hooks are attached and 0 once the watchdog
/// proved the interface reindexed or gone (the kernel detached the hooks, so
/// `flowspec_agent_up` alone no longer means enforced).
pub fn render_hooks(rows: &[HookRow]) -> String {
    if rows.is_empty() {
        return String::new();
    }
    let mut out = String::new();
    push_family(
        &mut out,
        "flowspec_hooks_attached",
        "Whether the agent's XDP and TC hooks on this interface are attached and policing; 0 once the hook watchdog proved the interface reindexed or gone.",
        "gauge",
    );
    for row in rows {
        out.push_str(&format!(
            "flowspec_hooks_attached{{vrf=\"{}\",iface=\"{}\"}} {}\n",
            escape_label(&row.vrf),
            escape_label(&row.iface),
            u64::from(row.attached),
        ));
    }
    out
}

/// Render the adapter's unenforced set: how many advertised FlowSpecs are not
/// enforced, and how many per reason.
///
/// The reason is the adapter's own transition-time text, so the family carries
/// one series per distinct failure in play rather than one per rule; the NLRI
/// is not a label on purpose (it would be one series per rule on a scrape that
/// is meant to page on "a FlowSpec is not enforced").
pub fn render_unsatisfied(rules: &[UnsatisfiedRule]) -> String {
    if rules.is_empty() {
        return String::new();
    }
    let mut out = String::new();
    push_family(
        &mut out,
        "flowspec_unsatisfied_rules",
        "FlowSpec routes the adapter reconciles but has not installed in the data plane.",
        "gauge",
    );
    out.push_str(&format!("flowspec_unsatisfied_rules {}\n", rules.len()));
    let mut by_reason: BTreeMap<&str, u64> = BTreeMap::new();
    for rule in rules {
        *by_reason.entry(rule.reason.as_str()).or_default() += 1;
    }
    push_family(
        &mut out,
        "flowspec_unsatisfied",
        "Rules the adapter could not install, counted by the reason it recorded.",
        "gauge",
    );
    for (reason, count) in by_reason {
        out.push_str(&format!(
            "flowspec_unsatisfied{{reason=\"{}\"}} {count}\n",
            escape_label(reason)
        ));
    }
    out
}

fn escape_label(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

fn push_family(out: &mut String, name: &str, help: &str, kind: &str) {
    out.push_str("# HELP ");
    out.push_str(name);
    out.push(' ');
    out.push_str(help);
    out.push_str("\n# TYPE ");
    out.push_str(name);
    out.push(' ');
    out.push_str(kind);
    out.push('\n');
}

fn push_gauge(out: &mut String, name: &str, help: &str, value: u64) {
    push_family(out, name, help, "gauge");
    out.push_str(name);
    out.push(' ');
    out.push_str(&value.to_string());
    out.push('\n');
}

fn push_counter(out: &mut String, name: &str, vrf: &str, rule_id: &str, value: u64) {
    out.push_str(&format!(
        "{name}{{vrf=\"{vrf}\",rule_id=\"{rule_id}\"}} {value}\n"
    ));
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

    fn one<'a>(vrf: &'a str, stats: Option<&'a Response>, state: VrfState) -> Vec<VrfStats<'a>> {
        vec![VrfStats { vrf, stats, state }]
    }

    #[test]
    fn a_stats_response_renders_per_rule_and_global_counters_under_its_vrf() {
        let stats = fixture_response();
        let text = render(
            &one("default", Some(&stats), VrfState::Up),
            Duration::from_secs(42),
        );
        assert_eq!(
            text,
            "# HELP flowspec_agent_up Whether the last poll of every VRF instance this agent serves and the inventory lists succeeded.\n\
             # TYPE flowspec_agent_up gauge\n\
             flowspec_agent_up 1\n\
             # HELP flowspec_agent_uptime_seconds Seconds every configured VRF instance has been continuously reachable from this exporter; the control protocol carries no agent start time, so the clock runs from the first poll that reached all of them and resets after any failed poll.\n\
             # TYPE flowspec_agent_uptime_seconds gauge\n\
             flowspec_agent_uptime_seconds 42\n\
             # HELP flowspec_vrf_up Whether the last poll of this VRF instance's stats succeeded.\n\
             # TYPE flowspec_vrf_up gauge\n\
             flowspec_vrf_up{vrf=\"default\"} 1\n\
             # HELP flowspec_rule_matched_packets Packets that matched the rule (RFC 8955 section 9 counting).\n\
             # TYPE flowspec_rule_matched_packets counter\n\
             flowspec_rule_matched_packets{vrf=\"default\",rule_id=\"1\"} 10\n\
             flowspec_rule_matched_packets{vrf=\"default\",rule_id=\"12\"} 0\n\
             flowspec_rule_matched_packets{vrf=\"default\",rule_id=\"global\"} 10\n\
             # HELP flowspec_rule_passed_packets Packets that were passed by the rule.\n\
             # TYPE flowspec_rule_passed_packets counter\n\
             flowspec_rule_passed_packets{vrf=\"default\",rule_id=\"1\"} 8\n\
             flowspec_rule_passed_packets{vrf=\"default\",rule_id=\"12\"} 0\n\
             flowspec_rule_passed_packets{vrf=\"default\",rule_id=\"global\"} 8\n\
             # HELP flowspec_rule_sampled_packets Packets selected by a traffic-action Sample bit.\n\
             # TYPE flowspec_rule_sampled_packets counter\n\
             flowspec_rule_sampled_packets{vrf=\"default\",rule_id=\"1\"} 2\n\
             flowspec_rule_sampled_packets{vrf=\"default\",rule_id=\"12\"} 0\n\
             flowspec_rule_sampled_packets{vrf=\"default\",rule_id=\"global\"} 2\n\
             # HELP flowspec_rule_dropped_packets Packets dropped by the rule.\n\
             # TYPE flowspec_rule_dropped_packets counter\n\
             flowspec_rule_dropped_packets{vrf=\"default\",rule_id=\"1\"} 1\n\
             flowspec_rule_dropped_packets{vrf=\"default\",rule_id=\"12\"} 0\n\
             flowspec_rule_dropped_packets{vrf=\"default\",rule_id=\"global\"} 1\n\
             # HELP flowspec_rule_marked_packets Packets whose DSCP was rewritten by the rule.\n\
             # TYPE flowspec_rule_marked_packets counter\n\
             flowspec_rule_marked_packets{vrf=\"default\",rule_id=\"1\"} 0\n\
             flowspec_rule_marked_packets{vrf=\"default\",rule_id=\"12\"} 0\n\
             flowspec_rule_marked_packets{vrf=\"default\",rule_id=\"global\"} 0\n\
             # HELP flowspec_contain_capped_packets Packets the containment walk covered within the candidate cap.\n\
             # TYPE flowspec_contain_capped_packets counter\n\
             flowspec_contain_capped_packets{vrf=\"default\"} 9\n\
             # HELP flowspec_contain_fallback_packets Packets whose candidate set overflowed the cap and were walked by the shipped tier chain.\n\
             # TYPE flowspec_contain_fallback_packets counter\n\
             flowspec_contain_fallback_packets{vrf=\"default\"} 1\n\
             # HELP flowspec_contain_candidate_total Sum of the candidate counts the capped containment walks evaluated.\n\
             # TYPE flowspec_contain_candidate_total counter\n\
             flowspec_contain_candidate_total{vrf=\"default\"} 120\n"
        );
    }

    // One family header serves every instance, and the label keeps the same
    // instance-local rule id apart.
    #[test]
    fn two_instances_render_their_own_series_under_one_family_header() {
        let blue = fixture_response();
        let default = fixture_response();
        let vrfs = vec![
            VrfStats {
                vrf: "blue",
                stats: Some(&blue),
                state: VrfState::Up,
            },
            VrfStats {
                vrf: "default",
                stats: Some(&default),
                state: VrfState::Up,
            },
        ];
        let text = render(&vrfs, Duration::ZERO);
        assert_eq!(
            text.matches("# HELP flowspec_rule_matched_packets").count(),
            1,
            "the family is described once: {text}"
        );
        assert!(text.contains("flowspec_rule_matched_packets{vrf=\"blue\",rule_id=\"1\"} 10\n"));
        assert!(text.contains("flowspec_rule_matched_packets{vrf=\"default\",rule_id=\"1\"} 10\n"));
        assert!(text.contains("flowspec_vrf_up{vrf=\"blue\"} 1\n"));
        assert!(text.contains("flowspec_vrf_up{vrf=\"default\"} 1\n"));
        assert!(text.contains("flowspec_contain_fallback_packets{vrf=\"blue\"} 1\n"));
        assert!(text.contains("flowspec_contain_fallback_packets{vrf=\"default\"} 1\n"));
    }

    // The conjunction says whether the plane is enforcing, and the per-VRF
    // gauge says which instance broke.
    #[test]
    fn agent_up_is_the_conjunction_and_vrf_up_names_the_missing_instance() {
        let blue = fixture_response();
        let default = fixture_response();
        let vrfs = vec![
            VrfStats {
                vrf: "blue",
                stats: Some(&blue),
                state: VrfState::Up,
            },
            VrfStats {
                vrf: "default",
                stats: Some(&default),
                state: VrfState::Down,
            },
        ];
        let text = render(&vrfs, Duration::ZERO);
        assert!(text.contains("flowspec_agent_up 0\n"), "{text}");
        assert!(text.contains("flowspec_vrf_up{vrf=\"blue\"} 1\n"), "{text}");
        assert!(
            text.contains("flowspec_vrf_up{vrf=\"default\"} 0\n"),
            "{text}"
        );
        assert!(
            text.contains("flowspec_rule_matched_packets{vrf=\"default\",rule_id=\"1\"} 10\n"),
            "the last counters of a down instance stay served: {text}"
        );
    }

    #[test]
    fn a_stats_reply_without_the_containment_counters_serves_no_containment_series() {
        let response: Response = serde_json::from_str(
            r#"{"ok":true,"stats":[],"global":{"rule_id":0,"matched":0,"passed":0,"sampled":0,"dropped":0,"marked":0}}"#,
        )
        .expect("a response");
        let text = render(
            &one("default", Some(&response), VrfState::Up),
            Duration::ZERO,
        );
        assert!(!text.contains("flowspec_contain_"), "{text}");
    }

    // A table entry the agent never attached is a configuration gap: it must
    // not read as an outage of the plane the agent does serve.
    #[test]
    fn an_instance_the_agent_does_not_serve_is_excluded_from_the_conjunction() {
        let stats = fixture_response();
        let vrfs = vec![
            VrfStats {
                vrf: "default",
                stats: Some(&stats),
                state: VrfState::Up,
            },
            VrfStats {
                vrf: "blue",
                stats: None,
                state: VrfState::NotProvided,
            },
        ];
        let text = render(&vrfs, Duration::ZERO);
        assert!(text.contains("flowspec_agent_up 1\n"), "{text}");
        assert!(
            text.contains("flowspec_vrf_up{vrf=\"default\"} 1\n"),
            "{text}"
        );
        assert!(
            !text.contains("flowspec_vrf_up{vrf=\"blue\"}"),
            "a not-provided instance gets no up series: {text}"
        );
    }

    #[test]
    fn an_inventory_of_nothing_but_unserved_instances_reports_the_agent_down() {
        let text = render(&one("blue", None, VrfState::NotProvided), Duration::ZERO);
        assert!(text.contains("flowspec_agent_up 0\n"), "{text}");
    }

    #[test]
    fn before_the_first_poll_only_up_and_uptime_are_served() {
        let text = render(&one("default", None, VrfState::Down), Duration::ZERO);
        assert!(text.contains("flowspec_agent_up 0\n"));
        assert!(text.contains("flowspec_agent_uptime_seconds 0\n"));
        assert!(text.contains("flowspec_vrf_up{vrf=\"default\"} 0\n"));
        assert!(!text.contains("flowspec_rule_"), "{text}");
    }

    #[test]
    fn a_failed_poll_keeps_the_last_counters_next_to_up_zero() {
        let stats = fixture_response();
        let text = render(
            &one("default", Some(&stats), VrfState::Down),
            Duration::ZERO,
        );
        assert!(text.contains("flowspec_agent_up 0\n"));
        assert!(
            text.contains("flowspec_rule_matched_packets{vrf=\"default\",rule_id=\"global\"} 10\n")
        );
    }

    #[test]
    fn a_stats_reply_without_global_counters_serves_no_rule_series() {
        let response: Response =
            serde_json::from_str(r#"{"ok":true,"stats":[]}"#).expect("a response");
        let text = render(
            &one("default", Some(&response), VrfState::Up),
            Duration::ZERO,
        );
        assert!(!text.contains("flowspec_rule_"), "{text}");
    }

    #[test]
    fn an_empty_inventory_reports_the_agent_down() {
        let text = render(&[], Duration::ZERO);
        assert!(text.contains("flowspec_agent_up 0\n"), "{text}");
    }

    #[test]
    fn the_adapter_state_file_parses_into_the_unenforced_set() {
        let bytes = br#"[{"nlri":"060120c0a86402","reason":"vpn_rd_unmapped"},{"nlri":"060120c0a86403","reason":"vpn_rd_unmapped"}]"#;
        let rules = parse_unsatisfied(bytes).expect("the state file parses");
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[1].nlri, "060120c0a86403");
        assert_eq!(rules[0].reason, "vpn_rd_unmapped");
        assert_eq!(parse_unsatisfied(b""), None);
        assert_eq!(
            parse_unsatisfied(br#"{"nlri":"x"}"#),
            None,
            "the adapter writes an array, not one object"
        );
    }

    #[test]
    fn unsatisfied_renders_a_total_and_one_series_per_reason() {
        let rules = vec![
            UnsatisfiedRule {
                nlri: "a".to_owned(),
                reason: "vpn_rd_unmapped".to_owned(),
            },
            UnsatisfiedRule {
                nlri: "b".to_owned(),
                reason: "vpn_rd_unmapped".to_owned(),
            },
            UnsatisfiedRule {
                nlri: "c".to_owned(),
                reason: "the rule table is full".to_owned(),
            },
        ];
        let text = render_unsatisfied(&rules);
        assert!(text.contains("flowspec_unsatisfied_rules 3\n"), "{text}");
        assert!(
            text.contains("flowspec_unsatisfied{reason=\"vpn_rd_unmapped\"} 2\n"),
            "{text}"
        );
        assert!(
            text.contains("flowspec_unsatisfied{reason=\"the rule table is full\"} 1\n"),
            "{text}"
        );
        assert_eq!(render_unsatisfied(&[]), "");
    }

    #[test]
    fn a_quote_in_a_reason_is_escaped() {
        let text = render_unsatisfied(&[UnsatisfiedRule {
            nlri: "a".to_owned(),
            reason: "cannot \"x\"".to_owned(),
        }]);
        assert!(
            text.contains(r#"flowspec_unsatisfied{reason="cannot \"x\""} 1"#),
            "{text}"
        );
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

    #[test]
    fn the_agent_hook_state_file_parses_into_rows() {
        let rows = parse_hook_state(
            br#"[{"vrf":"default","iface":"fs-a","attached":true},{"vrf":"blue","iface":"fs-e","attached":false}]"#,
        )
        .expect("the state file parses");
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].vrf, "default");
        assert_eq!(rows[0].iface, "fs-a");
        assert!(rows[0].attached);
        assert_eq!(rows[1].vrf, "blue");
        assert!(!rows[1].attached);
        assert_eq!(parse_hook_state(b""), None);
        assert_eq!(
            parse_hook_state(br#"{"vrf":"default"}"#),
            None,
            "the agent writes an array, not one object"
        );
    }

    #[test]
    fn hooks_attached_renders_one_gauge_series_per_interface() {
        let rows = vec![
            HookRow {
                vrf: "default".to_owned(),
                iface: "fs-a".to_owned(),
                attached: true,
            },
            HookRow {
                vrf: "blue".to_owned(),
                iface: "fs-e".to_owned(),
                attached: false,
            },
        ];
        let text = render_hooks(&rows);
        assert!(
            text.contains("# TYPE flowspec_hooks_attached gauge\n"),
            "{text}"
        );
        assert!(
            text.contains("flowspec_hooks_attached{vrf=\"default\",iface=\"fs-a\"} 1\n"),
            "{text}"
        );
        assert!(
            text.contains("flowspec_hooks_attached{vrf=\"blue\",iface=\"fs-e\"} 0\n"),
            "{text}"
        );
        assert_eq!(text.matches("# HELP flowspec_hooks_attached").count(), 1);
    }

    #[test]
    fn no_hook_state_serves_no_hooks_family() {
        assert_eq!(render_hooks(&[]), "");
    }
}
