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
    let stdout = match request {
        Request::AddRule { .. } => {
            let rule_id = response
                .rule_id
                .context("the add_rule response carries no rule_id")?;
            format!("rule {rule_id} added\n")
        }
        Request::DelRule { .. } | Request::Flush { .. } | Request::Commit { .. } => {
            "ok\n".to_owned()
        }
        Request::Dump { .. } => render_dump(response, vrf_label(request))?,
        Request::Stats { .. } => render_stats(response, vrf_label(request))?,
    };
    Ok(Output {
        ok: true,
        stdout,
        stderr: String::new(),
    })
}

/// The instance a reply is scoped to, as the request named it.
fn vrf_label(request: &Request) -> &str {
    request.vrf().unwrap_or(DEFAULT_VRF)
}

fn error_line(response: &Response) -> String {
    match (response.error.as_deref(), response.message.as_deref()) {
        (Some(error), Some(message)) => format!("error: {error}: {message}\n"),
        (Some(error), None) => format!("error: {error}\n"),
        (None, Some(message)) => format!("error: {message}\n"),
        (None, None) => "error: the agent reported failure without a reason\n".to_owned(),
    }
}

fn render_dump(response: &Response, vrf: &str) -> Result<String> {
    let rules = response
        .rules
        .as_ref()
        .context("the dump response carries no rules")?;
    let active = response
        .active
        .context("the dump response carries no active flag")?;
    let rules = serde_json::to_string_pretty(rules).context("rendering the dumped rules")?;
    Ok(format!("vrf: {vrf}\nactive: {active}\n{rules}\n"))
}

fn render_stats(response: &Response, vrf: &str) -> Result<String> {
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
        rows.push(stats_row(entry.rule_id.to_string(), entry));
    }
    rows.push(stats_row("GLOBAL".to_owned(), global));
    let mut out = format!("vrf: {vrf}\n{}", table(&rows));
    // The containment counters are per instance; a 0.5.0 agent sends none.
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

fn stats_row(label: String, stats: &RuleStatsJson) -> Vec<String> {
    vec![
        label,
        stats.matched.to_string(),
        stats.passed.to_string(),
        stats.sampled.to_string(),
        stats.dropped.to_string(),
        stats.marked.to_string(),
    ]
}

fn table(rows: &[Vec<String>]) -> String {
    let header: Vec<String> = STAT_COLUMNS.iter().map(|name| (*name).to_owned()).collect();
    let mut widths = [0usize; STAT_COLUMNS.len()];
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
        Request::Dump { vrf: None }
    }

    fn dump_in(vrf: &str) -> Request {
        Request::Dump {
            vrf: Some(vrf.to_owned()),
        }
    }

    fn stats_in(vrf: &str) -> Request {
        Request::Stats {
            vrf: Some(vrf.to_owned()),
        }
    }

    #[test]
    fn an_added_rule_reports_its_id() {
        let output = render(&add_rule_request(), &response(r#"{"ok":true,"rule_id":3}"#)).unwrap();
        assert!(output.ok);
        assert_eq!(output.stdout, "rule 3 added\n");
        assert_eq!(output.stderr, "");
    }

    #[test]
    fn rule_management_replies_render_ok() {
        for request in [
            Request::DelRule {
                rule_id: 5,
                vrf: None,
                commit: true,
            },
            Request::Flush {
                vrf: None,
                commit: true,
            },
            Request::Commit { vrf: None },
        ] {
            let output = render(&request, &response(r#"{"ok":true}"#)).unwrap();
            assert!(output.ok, "{request:?}");
            assert_eq!(output.stdout, "ok\n", "{request:?}");
            assert_eq!(output.stderr, "", "{request:?}");
        }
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
