use flowspec_common::fib::{
    FsActionSpec, FsRuleEntry, ACTION_MARKING, ACTION_RATE_BYTES, ACTION_RATE_PACKETS,
    ACTION_REDIRECT, ACTION_TRAFFIC_ACTION,
};
use flowspec_common::proto::ActionJson;
use flowspec_common::wire::{FsAction, RedirectTarget, TA_SAMPLE, TA_TERMINAL};

use crate::convert::{invalid, InvalidRule};

pub(crate) fn actions_from_json(actions: &[ActionJson]) -> Result<Vec<FsAction>, InvalidRule> {
    actions.iter().map(action_from_json).collect()
}

/// The redirect resolutions a rule's actions carry: `resolved` pairs go
/// straight into the REDIR map at commit, `pending` ids resolve through the
/// agent's route-target table at commit.
pub(crate) struct RedirectResolutions {
    pub(crate) resolved: Vec<(u32, u32)>,
    pub(crate) pending: Vec<u32>,
}

pub(crate) fn redirects_from_json(
    actions: &[ActionJson],
) -> Result<RedirectResolutions, InvalidRule> {
    let mut out = RedirectResolutions {
        resolved: Vec::new(),
        pending: Vec::new(),
    };
    for action in actions.iter().filter(|action| action.kind == "redirect") {
        let requested = action
            .redirect_id
            .ok_or_else(|| invalid("redirect needs redirect_id"))?;
        match action.ifindex {
            Some(ifindex) => {
                match out.resolved.iter().find(|(id, _)| *id == requested) {
                    Some((_, existing)) if *existing != ifindex => {
                        return Err(invalid(format!(
                            "redirect id {requested} resolves to both {existing} and {ifindex}"
                        )));
                    }
                    Some(_) => {}
                    None => {
                        out.resolved.push((requested, ifindex));
                        // an explicit pair is authoritative: a table-resolved
                        // entry for the same id would never be consulted
                        out.pending.retain(|id| *id != requested);
                    }
                }
            }
            None => {
                if !out.resolved.iter().any(|(id, _)| *id == requested)
                    && !out.pending.contains(&requested)
                {
                    out.pending.push(requested);
                }
            }
        }
    }
    Ok(out)
}

fn action_from_json(action: &ActionJson) -> Result<FsAction, InvalidRule> {
    match action.kind.as_str() {
        "discard" => Ok(FsAction::TrafficRate { bytes_per_sec: 0.0 }),
        "rate-limit" => {
            let bytes_per_sec = action
                .bytes_per_sec
                .ok_or_else(|| invalid("rate-limit needs bytes_per_sec"))?;
            // The data plane decodes the f32 rate to an integer budget: every
            // value below 1 B/s quantizes to zero, which it treats as
            // discard-all, and an infinite rate is the same in the other
            // direction. A discard must be asked for explicitly.
            if !bytes_per_sec.is_finite() || bytes_per_sec < 1.0 {
                return Err(invalid(
                    "rate-limit bytes_per_sec must be a finite rate of at least 1.0 B/s; use {\"kind\":\"discard\"} to drop all matching traffic",
                ));
            }
            Ok(FsAction::TrafficRate { bytes_per_sec })
        }
        "rate-limit-packets" => {
            let pps = action
                .pps
                .ok_or_else(|| invalid("rate-limit-packets needs pps"))?;
            if !pps.is_finite() || pps < 1.0 {
                return Err(invalid(
                    "rate-limit-packets pps must be a finite rate of at least 1.0 packet/s; use {\"kind\":\"discard\"} to drop all matching traffic",
                ));
            }
            Ok(FsAction::TrafficRatePackets { pps })
        }
        "traffic-action" => Ok(FsAction::TrafficAction {
            terminal: action.terminal.unwrap_or(false),
            sample: action.sample.unwrap_or(false),
        }),
        "redirect" => {
            let redirect_id = action
                .redirect_id
                .ok_or_else(|| invalid("redirect needs redirect_id"))?;
            // An action without ifindex is not rejected here: it resolves
            // through the agent's --redirect-table at commit, and a target
            // the table does not list skips its rule at that point.
            Ok(FsAction::Redirect(RedirectTarget::As2 {
                asn: 0,
                local: redirect_id,
            }))
        }
        "mark" => {
            let dscp = action.dscp.ok_or_else(|| invalid("mark needs dscp"))?;
            if dscp > 63 {
                return Err(invalid(format!("mark dscp {dscp} exceeds 63")));
            }
            Ok(FsAction::Marking { dscp })
        }
        other => Err(invalid(format!("unknown action kind {other:?}"))),
    }
}

pub(crate) fn actions_to_json(entry: &FsRuleEntry, redirects: &[(u32, u32)]) -> Vec<ActionJson> {
    entry
        .actions
        .iter()
        .take(usize::from(entry.action_count))
        .filter_map(|spec| action_to_json(spec, redirects))
        .collect()
}

fn action_to_json(spec: &FsActionSpec, redirects: &[(u32, u32)]) -> Option<ActionJson> {
    let action = match spec.kind {
        ACTION_RATE_BYTES => {
            if spec.rate == 0.0 {
                ActionJson { ..base("discard") }
            } else {
                ActionJson {
                    bytes_per_sec: Some(spec.rate),
                    ..base("rate-limit")
                }
            }
        }
        ACTION_RATE_PACKETS => ActionJson {
            pps: Some(spec.rate),
            ..base("rate-limit-packets")
        },
        ACTION_TRAFFIC_ACTION => ActionJson {
            terminal: Some(spec.flags & TA_TERMINAL != 0),
            sample: Some(spec.flags & TA_SAMPLE != 0),
            ..base("traffic-action")
        },
        ACTION_REDIRECT => ActionJson {
            redirect_id: Some(spec.redirect_id),
            ifindex: redirects
                .iter()
                .find(|(id, _)| *id == spec.redirect_id)
                .map(|(_, ifindex)| *ifindex),
            ..base("redirect")
        },
        ACTION_MARKING => ActionJson {
            dscp: Some(spec.dscp),
            ..base("mark")
        },
        _ => return None,
    };
    Some(action)
}

fn base(kind: &str) -> ActionJson {
    ActionJson {
        kind: kind.to_owned(),
        bytes_per_sec: None,
        pps: None,
        terminal: None,
        sample: None,
        redirect_id: None,
        ifindex: None,
        dscp: None,
    }
}
