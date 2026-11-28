use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;

use anyhow::{bail, Context, Result};
use flowspec_common::proto::{Request, Response, RuleStatsJson};
use flowspec_common::vrf::DEFAULT_VRF;

#[derive(Debug)]
pub struct Output {
    pub ok: bool,
    pub stdout: String,
    pub stderr: String,
}

pub fn send(socket: &Path, request: &Request) -> Result<Response> {
    let mut stream = UnixStream::connect(socket)
        .with_context(|| format!("connecting to {}", socket.display()))?;
    let mut line = serde_json::to_vec(request).context("encoding the request")?;
    line.push(b'\n');
    stream.write_all(&line).context("writing the request")?;

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    if reader
        .read_line(&mut line)
        .context("reading the response")?
        == 0
    {
        bail!(
            "{} closed the connection without a response",
            socket.display()
        );
    }
    serde_json::from_str(line.trim_end()).context("decoding the response")
}

pub fn render(request: &Request, response: &Response) -> Result<Output> {
    if !response.ok {
        return Ok(Output {
            ok: false,
            stdout: String::new(),
            stderr: error_line(response),
        });
    }
    let mut warnings = String::new();
    let stdout = match request {
        Request::AddRule { .. } => {
            let rule_id = response
                .rule_id
                .context("the add_rule response carries no rule_id")?;
            // Rule ids are per instance, so the reply names the instance that
            // minted it; a 0.6.0 agent named none and only ever installed into
            // default or the RD's mapped instance, so the request's selector is
            // the honest fallback.
            let vrf = response
                .vrf
                .as_deref()
                .unwrap_or_else(|| vrf_label(request));
            format!("rule {rule_id} added in {vrf}\n")
        }
        Request::DelRule { .. } | Request::Flush { .. } => "ok\n".to_owned(),
        Request::Commit { .. } => {
            if let Some(skipped) = &response.skipped {
                for rule_id in skipped {
                    warnings.push_str(&format!(
                        "warning: rule {rule_id} stays staged: its redirect has no ifindex and the route-target table does not resolve it yet\n"
                    ));
                }
            }
            "ok\n".to_owned()
        }
        Request::Dump { .. } => render_dump(request, response)?,
        Request::Stats { .. } => render_stats(request, response)?,
    };
    Ok(Output {
        ok: true,
        stdout,
        stderr: warnings,
    })
}

/// The instance a reply is scoped to, as the request named it.
fn vrf_label(request: &Request) -> &str {
    request.vrf().unwrap_or(DEFAULT_VRF)
}

/// The instance a reply is scoped to, preferring the one the agent resolved
/// (an `rd`-scoped request names the RD, not the instance).
fn reply_vrf<'a>(request: &'a Request, response: &'a Response) -> &'a str {
    response
        .vrf
        .as_deref()
        .unwrap_or_else(|| vrf_label(request))
}

fn error_line(response: &Response) -> String {
    match (response.error.as_deref(), response.message.as_deref()) {
        (Some(error), Some(message)) => format!("error: {error}: {message}\n"),
        (Some(error), None) => format!("error: {error}\n"),
        (None, Some(message)) => format!("error: {message}\n"),
        (None, None) => "error: the agent reported failure without a reason\n".to_owned(),
    }
}

fn render_dump(request: &Request, response: &Response) -> Result<String> {
    let rules = response
        .rules
        .as_ref()
        .context("the dump response carries no rules")?;
    let rules = serde_json::to_string_pretty(rules).context("rendering the dumped rules")?;
    let mut out = format!(
        "vrf: {}\n",
        if request.all() {
            "all"
        } else {
            reply_vrf(request, response)
        }
    );
    // An all-instances dump has no single ACTIVE buffer; every row names its
    // own instance instead.
    if let Some(active) = response.active {
        out.push_str(&format!("active: {active}\n"));
    }
    out.push_str(&rules);
    out.push('\n');
    let staged = response.staged.as_deref().unwrap_or_default();
    if !staged.is_empty() {
        let pending = serde_json::to_string_pretty(staged).context("rendering the staged rules")?;
        out.push_str(&format!("staged:\n{pending}\n"));
    }
    Ok(out)
}

fn render_stats(request: &Request, response: &Response) -> Result<String> {
    let stats = response
        .stats
        .as_ref()
        .context("the stats response carries no per-rule counters")?;
    let global = response
        .global
        .as_ref()
        .context("the stats response carries no global counters")?;
    let mut rows = Vec::with_capacity(stats.len() + 1);
    for entry in stats {
        rows.push(stats_row(entry.rule_id.to_string(), entry, request.all()));
    }
    rows.push(stats_row("GLOBAL".to_owned(), global, request.all()));
    let mut out = format!(
        "vrf: {}\n{}",
        if request.all() {
            "all"
        } else {
            reply_vrf(request, response)
        },
        table(&rows, request.all())
    );
    // The containment counters are per instance; an all-instances read sums
    // them, and a 0.5.0 agent sends none.
    if let Some(contain) = &response.contain {
        out.push_str(&format!(
            "contain: capped={} fallbacks={} candidates={}\n",
            contain.capped, contain.fallbacks, contain.candidates
        ));
    }
    Ok(out)
}

const STAT_COLUMNS: [&str; 6] = [
    "rule_id", "matched", "passed", "sampled", "dropped", "marked",
];

/// One table row. An all-instances read leads with the instance, because a
/// rule id alone does not name a row across instances.
fn stats_row(label: String, stats: &RuleStatsJson, with_vrf: bool) -> Vec<String> {
    let mut row = Vec::with_capacity(STAT_COLUMNS.len() + 1);
    if with_vrf {
        row.push(if label == "GLOBAL" {
            "-".to_owned()
        } else {
            stats.vrf.clone()
        });
    }
    row.push(label);
    row.extend([
        stats.matched.to_string(),
        stats.passed.to_string(),
        stats.sampled.to_string(),
        stats.dropped.to_string(),
        stats.marked.to_string(),
    ]);
    row
}

fn table(rows: &[Vec<String>], with_vrf: bool) -> String {
    let mut header: Vec<String> = Vec::with_capacity(STAT_COLUMNS.len() + 1);
    if with_vrf {
        header.push("vrf".to_owned());
    }
    header.extend(STAT_COLUMNS.iter().map(|name| (*name).to_owned()));
    let mut widths = vec![0usize; header.len()];
    for row in std::iter::once(&header).chain(rows.iter()) {
        for (width, cell) in widths.iter_mut().zip(row) {
            *width = (*width).max(cell.len());
        }
    }
    let mut out = String::new();
    for row in std::iter::once(&header).chain(rows.iter()) {
        let line = row
            .iter()
            .zip(widths.iter())
            .map(|(cell, width)| {
                let width = *width;
                format!("{cell:>width$}")
            })
            .collect::<Vec<_>>()
            .join("  ");
        out.push_str(&line);
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(json: &str) -> Response {
        serde_json::from_str(json).expect("a response")
    }

    fn add_rule_request() -> Request {
        Request::AddRule {
            rule: flowspec_common::proto::RuleJson {
                components: Vec::new(),
                actions: Vec::new(),
                nlri_hex: Some("0118c00002".to_owned()),
                family: None,
                safi: None,
            },
            vrf: None,
            commit: false,
        }
    }

    fn dump() -> Request {
        Request::Dump {
            vrf: None,
            rd: None,
            all: false,
        }
    }

    fn dump_in(vrf: &str) -> Request {
        Request::Dump {
            vrf: Some(vrf.to_owned()),
            rd: None,
            all: false,
        }
    }

    fn dump_all() -> Request {
        Request::Dump {
            vrf: None,
            rd: None,
            all: true,
        }
    }

    fn stats_in(vrf: &str) -> Request {
        Request::Stats {
            vrf: Some(vrf.to_owned()),
            all: false,
        }
    }

    fn stats_all() -> Request {
        Request::Stats {
            vrf: None,
            all: true,
        }
    }

    #[test]
    fn an_added_rule_reports_its_id_and_the_instance_it_landed_in() {
        let output = render(&add_rule_request(), &response(r#"{"ok":true,"rule_id":3}"#)).unwrap();
        assert!(output.ok);
        assert_eq!(
            output.stdout, "rule 3 added in default\n",
            "a 0.6.0 agent names no instance, and its unscoped add lands in default"
        );
        assert_eq!(output.stderr, "");

        let routed = render(
            &add_rule_request(),
            &response(r#"{"ok":true,"rule_id":3,"vrf":"blue"}"#),
        )
        .unwrap();
        assert_eq!(
            routed.stdout, "rule 3 added in blue\n",
            "rule ids are per instance, so the reply names the instance"
        );
    }

    #[test]
    fn rule_management_replies_render_ok() {
        for request in [
            Request::DelRule {
                rule_id: 5,
                vrf: None,
                rd: None,
                force: false,
                commit: true,
            },
            Request::Flush {
                vrf: None,
                commit: true,
                all_staged: false,
            },
            Request::Commit {
                vrf: None,
                rd: None,
            },
        ] {
            let output = render(&request, &response(r#"{"ok":true}"#)).unwrap();
            assert!(output.ok, "{request:?}");
            assert_eq!(output.stdout, "ok\n", "{request:?}");
            assert_eq!(output.stderr, "", "{request:?}");
        }
    }

    // A commit that could not publish a staged rule answers ok and names what it
    // left behind, so "ok" can no longer mean "published everything".
    #[test]
    fn a_commit_names_the_rules_it_left_staged() {
        let output = render(
            &Request::Commit {
                vrf: None,
                rd: None,
            },
            &response(r#"{"ok":true,"skipped":[4]}"#),
        )
        .unwrap();
        assert!(output.ok);
        assert_eq!(output.stdout, "ok\n");
        assert!(
            output.stderr.contains("rule 4 stays staged"),
            "{}",
            output.stderr
        );
    }

    #[test]
    fn an_error_response_goes_to_stderr_with_exit_failure() {
        let output = render(
            &dump(),
            &response(
                r#"{"ok":false,"error":"invalid_rule","message":"unknown component type 99"}"#,
            ),
        )
        .unwrap();
        assert!(!output.ok);
        assert_eq!(output.stdout, "");
        assert_eq!(
            output.stderr,
            "error: invalid_rule: unknown component type 99\n"
        );
    }

    #[test]
    fn an_error_response_without_an_error_code_still_renders() {
        let output = render(&dump(), &response(r#"{"ok":false}"#)).unwrap();
        assert!(!output.ok);
        assert_eq!(
            output.stderr,
            "error: the agent reported failure without a reason\n"
        );
    }

    #[test]
    fn dump_pretty_prints_the_rules_and_active_flag() {
        let response = response(
            r#"{"ok":true,"rules":[{"rule_id":1,"components":[{"type":"dst-prefix","addr":"192.0.2.0","prefix_len":24}],"vrf":"default"}],"active":true}"#,
        );
        let output = render(&dump(), &response).unwrap();
        assert!(output.ok);
        assert_eq!(
            output.stdout,
            r#"vrf: default
active: true
[
  {
    "rule_id": 1,
    "components": [
      {
        "type": "dst-prefix",
        "addr": "192.0.2.0",
        "prefix_len": 24
      }
    ],
    "vrf": "default"
  }
]
"#
        );
    }

    #[test]
    fn an_empty_dump_prints_an_empty_array() {
        let response = response(r#"{"ok":true,"rules":[],"active":false}"#);
        let output = render(&dump(), &response).unwrap();
        assert_eq!(output.stdout, "vrf: default\nactive: false\n[]\n");
    }

    #[test]
    fn a_scoped_dump_names_the_instance_it_read() {
        let response = response(r#"{"ok":true,"rules":[],"active":true}"#);
        let output = render(&dump_in("blue"), &response).unwrap();
        assert_eq!(output.stdout, "vrf: blue\nactive: true\n[]\n");
    }

    // An rd-scoped dump names the RD in the request and the instance the agent
    // resolved it to in the reply, and an all-instances dump says `all` and drops
    // the single ACTIVE flag the instances may disagree on.
    #[test]
    fn an_rd_scoped_and_an_all_instances_dump_render_their_header() {
        let by_rd = Request::Dump {
            vrf: None,
            rd: Some("65000:1".to_owned()),
            all: false,
        };
        let output = render(
            &by_rd,
            &response(r#"{"ok":true,"vrf":"blue","rules":[],"active":true}"#),
        )
        .unwrap();
        assert_eq!(output.stdout, "vrf: blue\nactive: true\n[]\n");

        let output = render(
            &dump_all(),
            &response(
                r#"{"ok":true,"rules":[{"rule_id":1,"nlri_hex":"0118c00002","vrf":"blue"}],"staged":[]}"#,
            ),
        )
        .unwrap();
        assert!(output.stdout.starts_with("vrf: all\n"), "{}", output.stdout);
        assert!(
            !output.stdout.contains("active:"),
            "an all-instances dump has no single ACTIVE buffer: {}",
            output.stdout
        );
    }

    // A staged rule is printed under its own heading, which is the only place an
    // operator can see the id of a rule that is not published yet.
    #[test]
    fn a_staged_rule_is_printed_under_its_own_heading() {
        let output = render(
            &dump(),
            &response(
                r#"{"ok":true,"rules":[],"staged":[{"rule_id":4,"nlri_hex":"0118c00002","vrf":"default"}],"active":true}"#,
            ),
        )
        .unwrap();
        assert!(output.stdout.contains("\nstaged:\n"), "{}", output.stdout);
        assert!(
            output.stdout.contains("\"rule_id\": 4"),
            "{}",
            output.stdout
        );
    }

    // The staged section names the connection that staged each rule, so an
    // operator can tell whose pending work is whose (control F6).
    #[test]
    fn a_staged_rule_prints_the_connection_that_staged_it() {
        let output = render(
            &dump(),
            &response(
                r#"{"ok":true,"rules":[],"staged":[{"rule_id":4,"nlri_hex":"0118c00002","vrf":"default","staged_by":7}],"active":true}"#,
            ),
        )
        .unwrap();
        assert!(
            output.stdout.contains("\"staged_by\": 7"),
            "{}",
            output.stdout
        );
    }

    #[test]
    fn stats_render_a_table_with_a_global_row_and_the_containment_trailer() {
        let response = response(
            r#"{"ok":true,"stats":[{"rule_id":1,"matched":10,"passed":8,"sampled":2,"dropped":1,"marked":0},{"rule_id":12,"matched":0,"passed":0,"sampled":0,"dropped":0,"marked":0}],"global":{"rule_id":0,"matched":10,"passed":8,"sampled":2,"dropped":1,"marked":0},"contain":{"capped":9,"fallbacks":1,"candidates":120}}"#,
        );
        let output = render(&stats_in("blue"), &response).unwrap();
        assert!(output.ok);
        assert_eq!(
            output.stdout,
            "vrf: blue
rule_id  matched  passed  sampled  dropped  marked
      1       10       8        2        1       0
     12        0       0        0        0       0
 GLOBAL       10       8        2        1       0
contain: capped=9 fallbacks=1 candidates=120
"
        );
    }

    // An all-instances table leads with the instance, because a rule id alone
    // does not name a row across instances; the single-instance table keeps its
    // 0.5.0 columns so existing scripts read the same fields.
    #[test]
    fn an_all_instances_stats_table_leads_with_the_instance() {
        let response = response(
            r#"{"ok":true,"stats":[{"rule_id":1,"matched":10,"passed":8,"sampled":2,"dropped":1,"marked":0,"vrf":"blue"},{"rule_id":1,"matched":5,"passed":5,"sampled":0,"dropped":0,"marked":0,"vrf":"default"}],"global":{"rule_id":0,"matched":15,"passed":13,"sampled":2,"dropped":1,"marked":0}}"#,
        );
        let output = render(&stats_all(), &response).unwrap();
        assert!(output.ok);
        assert_eq!(
            output.stdout,
            "vrf: all
    vrf  rule_id  matched  passed  sampled  dropped  marked
   blue        1       10       8        2        1       0
default        1        5       5        0        0       0
      -   GLOBAL       15      13        2        1       0
"
        );
    }

    #[test]
    fn stats_without_containment_counters_stop_at_the_table() {
        let response = response(
            r#"{"ok":true,"stats":[],"global":{"rule_id":0,"matched":0,"passed":0,"sampled":0,"dropped":0,"marked":0}}"#,
        );
        let output = render(&stats_in("default"), &response).unwrap();
        assert!(!output.stdout.contains("contain:"), "{}", output.stdout);
    }

    #[test]
    fn an_add_reply_without_a_rule_id_is_an_error() {
        let err = render(&add_rule_request(), &response(r#"{"ok":true}"#)).unwrap_err();
        assert!(err.to_string().contains("rule_id"), "{err:#}");
    }

    #[test]
    fn a_dump_reply_without_rules_is_an_error() {
        let err = render(&dump(), &response(r#"{"ok":true,"active":true}"#)).unwrap_err();
        assert!(err.to_string().contains("rules"), "{err:#}");
    }

    #[test]
    fn a_stats_reply_without_global_counters_is_an_error() {
        let err = render(&stats_in("default"), &response(r#"{"ok":true,"stats":[]}"#)).unwrap_err();
        assert!(err.to_string().contains("global"), "{err:#}");
    }
}
