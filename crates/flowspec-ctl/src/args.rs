use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use flowspec_common::proto::{ActionJson, ComponentJson, Request, RuleJson};

pub const DEFAULT_SOCKET: &str = "/run/flowspec/agent.sock";

#[derive(Debug, Parser)]
#[command(
    name = "flowspecctl",
    version,
    about = "Control the flowspec agent over its unix socket"
)]
pub struct Args {
    /// Path of the agent's control socket.
    #[arg(long, global = true, value_name = "PATH", default_value = DEFAULT_SOCKET)]
    pub socket: PathBuf,
    /// VRF instance every request addresses; the `default` instance when
    /// omitted.
    #[arg(long, global = true, value_name = "NAME")]
    pub vrf: Option<String>,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Add a rule built from flowspec component and action JSON.
    Add {
        /// JSON array of flowspec components.
        #[arg(long = "match", value_name = "JSON")]
        match_components: String,
        /// JSON array of flowspec actions.
        #[arg(long = "action", value_name = "JSON")]
        actions: String,
        /// Address family; inferred from the components when omitted.
        #[arg(long, value_name = "FAMILY")]
        family: Option<Family>,
        /// Commit the rule to the data plane after adding it.
        #[arg(long)]
        commit: bool,
    },
    /// Add a rule from raw NLRI hex.
    AddNlri {
        /// Hex NLRI frame (outer length prefix included); a 0x prefix is accepted.
        #[arg(long, value_name = "HEX")]
        nlri: String,
        /// Address family of the NLRI; inferred by the agent when omitted.
        #[arg(long, value_name = "FAMILY")]
        family: Option<Family>,
        /// SAFI of the NLRI: 134 frames it behind a route distinguisher, which
        /// decides the VRF instance; 133 (the default) is the global table.
        #[arg(long, value_name = "SAFI")]
        safi: Option<u16>,
        /// JSON array of flowspec actions.
        #[arg(long = "action", value_name = "JSON")]
        actions: Option<String>,
        /// Commit the rule to the data plane after adding it.
        #[arg(long)]
        commit: bool,
    },
    /// Delete a rule by id; takes effect on the data plane right away.
    Del {
        #[arg(value_name = "RULE_ID")]
        rule_id: u32,
        /// Stage the removal and leave publishing to a later commit.
        #[arg(long)]
        stage: bool,
    },
    /// Remove every rule from the data plane right away.
    Flush {
        /// Stage the removal and leave publishing to a later commit.
        #[arg(long)]
        stage: bool,
    },
    /// Commit pending rules to the data plane.
    Commit,
    /// Print every rule in the agent's store.
    Dump,
    /// Print per-rule and global match counters.
    Stats,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum Family {
    Ipv4,
    Ipv6,
}

impl Family {
    fn name(self) -> &'static str {
        match self {
            Family::Ipv4 => "ipv4",
            Family::Ipv6 => "ipv6",
        }
    }
}

impl Args {
    pub fn request(&self) -> Result<Request> {
        let vrf = self.vrf.clone();
        match &self.command {
            Command::Add {
                match_components,
                actions,
                family,
                commit,
            } => Ok(Request::AddRule {
                rule: RuleJson {
                    components: parse_components(match_components)?,
                    actions: parse_actions(actions)?,
                    nlri_hex: None,
                    family: family.map(|family| family.name().to_owned()),
                    safi: None,
                },
                vrf,
                commit: *commit,
            }),
            Command::AddNlri {
                nlri,
                family,
                safi,
                actions,
                commit,
            } => Ok(Request::AddRule {
                rule: RuleJson {
                    components: Vec::new(),
                    actions: match actions {
                        Some(actions) => parse_actions(actions)?,
                        None => Vec::new(),
                    },
                    nlri_hex: Some(normalize_hex(nlri)),
                    family: family.map(|family| family.name().to_owned()),
                    safi: *safi,
                },
                vrf,
                commit: *commit,
            }),
            Command::Del { rule_id, stage } => Ok(Request::DelRule {
                rule_id: *rule_id,
                vrf,
                commit: !*stage,
            }),
            Command::Flush { stage } => Ok(Request::Flush {
                vrf,
                commit: !*stage,
            }),
            Command::Commit => Ok(Request::Commit { vrf }),
            Command::Dump => Ok(Request::Dump { vrf }),
            Command::Stats => Ok(Request::Stats { vrf }),
        }
    }
}

fn parse_components(raw: &str) -> Result<Vec<ComponentJson>> {
    serde_json::from_str(raw).context("--match must be a JSON array of components")
}

fn parse_actions(raw: &str) -> Result<Vec<ActionJson>> {
    serde_json::from_str(raw).context("--action must be a JSON array of actions")
}

fn normalize_hex(raw: &str) -> String {
    let compact: String = raw.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let digits = compact
        .strip_prefix("0x")
        .or_else(|| compact.strip_prefix("0X"))
        .unwrap_or(&compact);
    digits.to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(argv: &[&str]) -> Args {
        let mut full = vec!["flowspecctl"];
        full.extend_from_slice(argv);
        Args::try_parse_from(full).expect("the arguments parse")
    }

    fn request_json(argv: &[&str]) -> String {
        let request = parse(argv)
            .request()
            .expect("the arguments build a request");
        serde_json::to_string(&request).expect("the request serializes")
    }

    #[test]
    fn socket_defaults_to_the_run_path_and_can_be_overridden() {
        assert_eq!(parse(&["dump"]).socket, PathBuf::from(DEFAULT_SOCKET));
        assert_eq!(
            parse(&["--socket", "/tmp/agent.sock", "stats"]).socket,
            PathBuf::from("/tmp/agent.sock")
        );
    }

    #[test]
    fn add_builds_components_actions_and_commit() {
        let json = request_json(&[
            "add",
            "--match",
            r#"[{"type":"dst-prefix","addr":"192.0.2.0","prefix_len":24},{"type":"dst-port","pairs":[{"op":"eq","value":80},{"op":"eq","value":443}]}]"#,
            "--action",
            r#"[{"kind":"discard"},{"kind":"rate-limit","bytes_per_sec":125000.0}]"#,
            "--commit",
        ]);
        assert_eq!(
            json,
            r#"{"op":"add_rule","rule":{"components":[{"type":"dst-prefix","addr":"192.0.2.0","prefix_len":24},{"type":"dst-port","pairs":[{"op":"eq","value":80},{"op":"eq","value":443}]}],"actions":[{"kind":"discard"},{"kind":"rate-limit","bytes_per_sec":125000.0}]},"commit":true}"#
        );
    }

    #[test]
    fn add_without_commit_sends_commit_false() {
        let json = request_json(&[
            "add",
            "--match",
            "[]",
            "--action",
            r#"[{"kind":"mark","dscp":46}]"#,
        ]);
        assert_eq!(
            json,
            r#"{"op":"add_rule","rule":{"actions":[{"kind":"mark","dscp":46}]},"commit":false}"#
        );
    }

    #[test]
    fn add_rejects_a_non_array_match() {
        let args = parse(&[
            "add",
            "--match",
            r#"{"type":"dst-prefix"}"#,
            "--action",
            "[]",
        ]);
        let err = args.request().unwrap_err();
        assert!(
            err.to_string()
                .contains("--match must be a JSON array of components"),
            "{err:#}"
        );
    }

    #[test]
    fn add_rejects_a_non_array_action() {
        let args = parse(&["add", "--match", "[]", "--action", r#"{"kind":"discard"}"#]);
        let err = args.request().unwrap_err();
        assert!(
            err.to_string()
                .contains("--action must be a JSON array of actions"),
            "{err:#}"
        );
    }

    #[test]
    fn add_nlri_sends_the_raw_nlri_and_commit() {
        let json = request_json(&["add-nlri", "--nlri", "0118c00002", "--commit"]);
        assert_eq!(
            json,
            r#"{"op":"add_rule","rule":{"nlri_hex":"0118c00002"},"commit":true}"#
        );
    }

    #[test]
    fn add_nlri_normalizes_hex_and_carries_family_and_actions() {
        let json = request_json(&[
            "add-nlri",
            "--nlri",
            " 0x0118C0 0002 ",
            "--family",
            "ipv6",
            "--action",
            r#"[{"kind":"discard"}]"#,
        ]);
        assert_eq!(
            json,
            r#"{"op":"add_rule","rule":{"actions":[{"kind":"discard"}],"nlri_hex":"0118C00002","family":"ipv6"},"commit":false}"#
        );
    }

    #[test]
    fn add_nlri_rejects_an_unknown_family() {
        let err = Args::try_parse_from([
            "flowspecctl",
            "add-nlri",
            "--nlri",
            "0118c00002",
            "--family",
            "ipx",
        ])
        .unwrap_err();
        assert!(err.to_string().contains("invalid value 'ipx'"), "{err}");
    }

    #[test]
    fn rule_management_requests_serialize_exactly() {
        for (argv, want) in [
            // del/flush publish right away; --stage defers to a commit
            (
                vec!["del", "5"],
                r#"{"op":"del_rule","rule_id":5,"commit":true}"#,
            ),
            (
                vec!["del", "5", "--stage"],
                r#"{"op":"del_rule","rule_id":5,"commit":false}"#,
            ),
            (vec!["flush"], r#"{"op":"flush","commit":true}"#),
            (vec!["flush", "--stage"], r#"{"op":"flush","commit":false}"#),
            (vec!["commit"], r#"{"op":"commit"}"#),
            (vec!["dump"], r#"{"op":"dump"}"#),
            (vec!["stats"], r#"{"op":"stats"}"#),
        ] {
            assert_eq!(request_json(&argv), want, "{argv:?}");
        }
    }

    #[test]
    fn the_vrf_flag_scopes_every_request() {
        for (argv, want) in [
            (
                vec!["--vrf", "blue", "dump"],
                r#"{"op":"dump","vrf":"blue"}"#,
            ),
            (
                vec!["--vrf", "blue", "stats"],
                r#"{"op":"stats","vrf":"blue"}"#,
            ),
            (
                vec!["--vrf", "blue", "commit"],
                r#"{"op":"commit","vrf":"blue"}"#,
            ),
            (
                vec!["--vrf", "blue", "flush"],
                r#"{"op":"flush","vrf":"blue","commit":true}"#,
            ),
            (
                vec!["--vrf", "blue", "del", "5"],
                r#"{"op":"del_rule","rule_id":5,"vrf":"blue","commit":true}"#,
            ),
            (
                vec!["--vrf", "blue", "add", "--match", "[]", "--action", "[]"],
                r#"{"op":"add_rule","rule":{},"vrf":"blue","commit":false}"#,
            ),
        ] {
            assert_eq!(request_json(&argv), want, "{argv:?}");
        }
    }

    #[test]
    fn add_nlri_carries_the_safi_selector() {
        let json = request_json(&[
            "add-nlri",
            "--nlri",
            "100000fde8000000010118c00002038106",
            "--family",
            "ipv4",
            "--safi",
            "134",
            "--commit",
        ]);
        assert_eq!(
            json,
            r#"{"op":"add_rule","rule":{"nlri_hex":"100000fde8000000010118c00002038106","family":"ipv4","safi":134},"commit":true}"#
        );
    }

    #[test]
    fn del_rejects_a_non_numeric_rule_id() {
        let err = Args::try_parse_from(["flowspecctl", "del", "seven"]).unwrap_err();
        assert!(err.to_string().contains("invalid value"), "{err}");
    }
}
