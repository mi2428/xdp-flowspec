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
    /// Delete a rule by id; takes effect on the data plane right away. An id
    /// two instances answer to is refused: name `--vrf` or `--rd` instead of
    /// letting the agent guess.
    Del {
        #[arg(value_name = "RULE_ID")]
        rule_id: u32,
        /// Route distinguisher whose coverage to remove (a rule may enforce
        /// several); the agent resolves it to its instance.
        #[arg(long, value_name = "RD", conflicts_with = "force")]
        rd: Option<String>,
        /// Delete the rule even though it covers route distinguishers the VRF
        /// table still maps.
        #[arg(long)]
        force: bool,
        /// Stage the removal and leave publishing to a later commit.
        #[arg(long)]
        stage: bool,
    },
    /// Remove every rule from the data plane right away.
    Flush {
        /// Stage the removal and leave publishing to a later commit. Staging
        /// belongs to the connection that made it, and flowspecctl opens a
        /// fresh connection per request, so a staged flush has to span every
        /// connection (`--all-staged`): anything narrower discards nothing
        /// and still answers ok.
        #[arg(long, requires = "all_staged")]
        stage: bool,
        /// Discard every connection's staged rules; the only form a staged
        /// flush can take.
        #[arg(long, requires = "stage")]
        all_staged: bool,
    },
    /// Commit pending rules to the data plane.
    Commit {
        /// Route distinguisher whose instance to publish.
        #[arg(long, value_name = "RD")]
        rd: Option<String>,
    },
    /// Print every rule in the agent's store, with the rules still staged.
    Dump {
        /// Print every instance the agent serves.
        #[arg(long, conflicts_with = "rd")]
        all: bool,
        /// Route distinguisher whose instance to read.
        #[arg(long, value_name = "RD")]
        rd: Option<String>,
    },
    /// Print per-rule and global match counters.
    Stats {
        /// Print every instance the agent serves (the table gains a vrf
        /// column).
        #[arg(long)]
        all: bool,
    },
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
        // `--vrf` names an instance directly; `--rd` and `--all` are the two
        // other ways to name one, and combining them asks for two answers.
        let rd = match &self.command {
            Command::Del { rd, .. } | Command::Commit { rd } | Command::Dump { rd, .. } => {
                rd.clone()
            }
            Command::Add { .. }
            | Command::AddNlri { .. }
            | Command::Flush { .. }
            | Command::Stats { .. } => None,
        };
        let all = matches!(
            self.command,
            Command::Dump { all: true, .. } | Command::Stats { all: true, .. }
        );
        if vrf.is_some() && (rd.is_some() || all) {
            anyhow::bail!(
                "--vrf names the instance directly; drop it and use --rd or --all instead"
            );
        }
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
            Command::Del {
                rule_id,
                force,
                stage,
                ..
            } => Ok(Request::DelRule {
                rule_id: *rule_id,
                vrf,
                rd,
                force: *force,
                commit: !*stage,
            }),
            Command::Flush { stage, all_staged } => Ok(Request::Flush {
                vrf,
                commit: !*stage,
                all_staged: *all_staged,
            }),
            Command::Commit { .. } => Ok(Request::Commit { vrf, rd }),
            Command::Dump { all, .. } => Ok(Request::Dump { vrf, rd, all: *all }),
            Command::Stats { all } => Ok(Request::Stats { vrf, all: *all }),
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
            (
                vec!["flush", "--stage", "--all-staged"],
                r#"{"op":"flush","commit":false,"all_staged":true}"#,
            ),
            (vec!["commit"], r#"{"op":"commit"}"#),
            (vec!["dump"], r#"{"op":"dump"}"#),
            (vec!["stats"], r#"{"op":"stats"}"#),
        ] {
            assert_eq!(request_json(&argv), want, "{argv:?}");
        }
    }

    #[test]
    fn a_staged_flush_has_to_span_every_connection() {
        // A staged rule belongs to the connection that staged it, and every
        // flowspecctl run opens its own connection, so a connection-scoped
        // discard reaches nothing while still answering ok; clap refuses the
        // bare form and names the span the operator has to choose.
        let err = Args::try_parse_from(["flowspecctl", "flush", "--stage"]).unwrap_err();
        assert!(err.to_string().contains("--all-staged"), "{err}");
    }

    #[test]
    fn the_spanning_staged_flush_has_to_be_asked_for() {
        // A committing flush already spans every client's staging, so the flag
        // only means something with `--stage`; clap refuses it alone instead of
        // letting the operator believe a publish was scoped.
        let err = Args::try_parse_from(["flowspecctl", "flush", "--all-staged"]).unwrap_err();
        assert!(err.to_string().contains("--stage"), "{err}");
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

    #[test]
    fn the_instance_selectors_reach_the_request() {
        for (argv, want) in [
            (
                vec!["del", "5", "--rd", "65000:1"],
                r#"{"op":"del_rule","rule_id":5,"rd":"65000:1","commit":true}"#,
            ),
            (
                vec!["--vrf", "blue", "del", "5", "--force"],
                r#"{"op":"del_rule","rule_id":5,"vrf":"blue","force":true,"commit":true}"#,
            ),
            (
                vec!["commit", "--rd", "192.0.2.1:7"],
                r#"{"op":"commit","rd":"192.0.2.1:7"}"#,
            ),
            (
                vec!["dump", "--rd", "as4:65000:1"],
                r#"{"op":"dump","rd":"as4:65000:1"}"#,
            ),
            (vec!["dump", "--all"], r#"{"op":"dump","all":true}"#),
            (vec!["stats", "--all"], r#"{"op":"stats","all":true}"#),
        ] {
            assert_eq!(request_json(&argv), want, "{argv:?}");
        }
    }

    // `--all` and an instance selector are contradictory, and `--rd` already
    // names the coverage a delete may drop.
    #[test]
    fn contradictory_instance_selectors_are_refused() {
        for argv in [
            vec!["--vrf", "blue", "dump", "--all"],
            vec!["--vrf", "blue", "dump", "--rd", "65000:1"],
            vec!["--vrf", "blue", "commit", "--rd", "65000:1"],
            vec!["--vrf", "blue", "stats", "--all"],
            vec!["--vrf", "blue", "del", "5", "--rd", "65000:1"],
            vec!["del", "5", "--rd", "65000:1", "--force"],
            vec!["dump", "--all", "--rd", "65000:1"],
        ] {
            let mut full = vec!["flowspecctl"];
            full.extend_from_slice(&argv);
            let refused = Args::try_parse_from(&full)
                .map(|args| args.request())
                .map_or(true, |request| request.is_err());
            assert!(refused, "{argv:?} must be refused");
        }
    }
}
