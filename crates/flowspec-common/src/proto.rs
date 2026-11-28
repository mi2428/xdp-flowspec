//! Control-plane protocol types for the agent's unix-socket API
//! (newline-delimited JSON). These types are the shared contract between
//! flowspec-agent, flowspecctl and flowspec-gobgp.
//!
//! JSON shapes (request → response):
//!
//! ```text
//!   {"op":"add_rule","rule":{...},"commit":true}          → {"ok":true,"rule_id":3,"vrf":"blue"}
//!   {"op":"del_rule","rule_id":3,"vrf":"blue","rd":"65000:1","commit":true}
//!                                                          → {"ok":true,"vrf":"blue"}
//!   {"op":"flush","commit":true}                          → {"ok":true,"vrf":"default"}
//!   {"op":"commit"}                                        → {"ok":true,"skipped":[4]}
//!   {"op":"dump"}                                          → {"ok":true,"rules":[{...}],"staged":[...],"active":true}
//!   {"op":"dump","all":true}                              → {"ok":true,"rules":[{...,"vrf":"blue"}]}
//!   {"op":"stats"}                                         → {"ok":true,"stats":[...],"global":{...},"contain":{...}}
//!   error                                                  → {"ok":false,"error":"...","message":"..."}
//! ```
//!
//! del_rule/flush default to staging-only (commit:false) for backward
//! compatibility; send "commit":true (flowspecctl does by default) to publish
//! the change to the data plane immediately.
//!
//! Every request may name the VRF instance it addresses ("vrf": "blue");
//! absent means the instance named `default`. The selector is a request field
//! and never a rule field: on add_rule it names the target instance, on
//! del_rule/flush/commit/dump/stats it scopes the administrative operation.
//! A rule names its SAFI instead ("safi": 134, absent means 133): a SAFI-134
//! rule is scoped by its route distinguisher and must not carry `vrf` as
//! well.
//!
//! Three selectors refine that instance dimension:
//!
//! - `rd`: the route distinguisher whose instance the request addresses. The
//!   agent resolves it through the operator's VRF table, so a client that
//!   holds an RD but not the mapping (the BGP adapter) can still name the
//!   instance its VPN rule landed in. The text is `asn:assigned` (a 2-octet AS
//!   when `asn` fits one, else a 4-octet AS), `a.b.c.d:assigned` for the IPv4
//!   form, or one of the typed spellings `as2:asn:assigned`,
//!   `as4:asn:assigned`, `ipv4:addr:assigned`, which disambiguate the three
//!   RFC 4364 §4.2 types exactly.
//! - `all`: a dump/stats across every instance the agent serves. Each row then
//!   carries its own `vrf`, and the reply carries no single `active` flag.
//! - `force` (del_rule only): delete a rule even though it covers route
//!   distinguishers the VRF table still maps.
//!
//! A rule staged through a SAFI-134 NLRI records every route distinguisher
//! that resolves to it (`rds` in a dump row): two RDs mapped to one instance
//! and stating the same policy are one rule, so the dump has to say which RDs
//! that rule enforces. A `del_rule` that names an `rd` drops only that RD's
//! coverage and leaves the rule enforcing for the rest; one that names no RD
//! refuses (`rd_in_use`) to take down a rule whose other RDs the table still
//! maps unless it carries `force`. A del that names an RD the rule does not
//! enforce is refused with `rd_not_bound`: the rule still exists, so the
//! caller must retry, never report the withdrawal as done.
//!
//! A rule is either structured (components + actions) or raw NLRI hex with
//! optional actions. Structured component:
//!   {"type":"dst-prefix","addr":"192.0.2.0","prefix_len":24}
//!   {"type":"src-prefix","addr":"2001:db8::","prefix_len":32,"offset":16}
//!   {"type":"ip-protocol","op":"eq","value":6}
//!   {"type":"port","op":"gte","value":1024}          (matches src OR dst)
//!   {"type":"dst-port","op":"eq","value":443}
//!   {"type":"src-port","op":"neq","value":8080}
//!   {"type":"icmp-type","op":"eq","value":8}
//!   {"type":"icmp-code","op":"eq","value":0}
//!   {"type":"tcp-flags","op":"match","mask":2}       (op may be "match" or "not_match")
//!   {"type":"packet-length","op":"lte","value":1500}
//!   {"type":"dscp","op":"eq","value":46}
//!   {"type":"fragment","op":"match","mask":1}        (mask bits: DF=1,IsF=2,FF=4,LF=8)
//!   {"type":"flow-label","op":"eq","value":12345}
//! A component may carry several {op,value} pairs as "pairs":
//!   {"type":"dst-port","pairs":[{"op":"eq","value":80},{"op":"eq","value":443}]}
//!
//! Pair lists use the RFC 8955 §4.2.1 semantics. Pairs are ORed unless a pair
//! sets `"and":true`, which ANDs it with the previous pair (AND binds tighter
//! than OR). The AND bit is honoured only on a non-first pair: the first
//! operator octet MUST have it unset and it is treated as unset on decoding,
//! so `"and":true` on the first pair is IGNORED. A port range is therefore
//!   {"type":"port","pairs":[{"op":"gte","value":137},{"op":"lte","value":139,"and":true}]}
//! and encodes `04 03 89 45 8b` as in RFC 8955 §4.3.2.
//!
//! On bitmask components (`tcp-flags`, `fragment`) `"any":true` selects the
//! m=0 any-of semantics of RFC 8955 §4.2.1.2: the pair matches when ANY mask
//! bit is set in the data, instead of when all of them are. The RFC §4.3.3
//! "fragment { DF or FF }" example is
//!   {"type":"fragment","op":"match","any":true,"mask":5}
//! and encodes `0c 80 05`. Combining `"op":"not_match"` with `"any":true`
//! gives m=0 with negation ("none of the mask bits is set"). `"any"` is
//! ignored on numeric components.
//!
//! Structured action:
//!   {"kind":"discard"}                                (traffic-rate 0)
//!   {"kind":"rate-limit","bytes_per_sec":125000.0}
//!   {"kind":"rate-limit-packets","pps":100.5}
//!   {"kind":"traffic-action","terminal":true,"sample":false}
//!   {"kind":"redirect","redirect_id":7,"ifindex":5}
//!     redirect_id is the REDIR map key and ifindex the egress interface the
//!     agent programs into that map at commit; an explicit ifindex is
//!     authoritative and never consults the redirect table.
//!   {"kind":"redirect","redirect_id":7}
//!     without an ifindex the redirect resolves through the agent's
//!     --redirect-table at commit; a target with no table entry leaves the
//!     rule unpublished (skipped with a warning) until the table covers it.
//!   {"kind":"mark","dscp":46}
//! Numeric ops: "eq","gt","lt","gte","lte","neq","any".

use serde::{Deserialize, Serialize};

use crate::wire::Rd;

/// The canonical text a request or a dump row carries for `rd`. The type is
/// spelled explicitly, so the text an RD resolves through round-trips exactly
/// however its administrator value sits: a 4-octet AS below 65536 is still a
/// 4-octet AS when it comes back.
pub fn rd_text(rd: &Rd) -> String {
    match rd {
        Rd::As2 { asn, assigned } => format!("as2:{asn}:{assigned}"),
        Rd::As4 { asn, assigned } => format!("as4:{asn}:{assigned}"),
        Rd::Ipv4 { addr, assigned } => {
            format!("ipv4:{}:{assigned}", std::net::Ipv4Addr::from(*addr))
        }
    }
}

/// SAFI of a global FlowSpec rule (RFC 8955 §4), the 0.5.0 rule shape.
pub const SAFI_FLOW_SPEC: u16 = 133;

/// SAFI of an RD-scoped FlowSpec rule (RFC 8955 §8).
pub const SAFI_FLOW_SPEC_VPN: u16 = 134;

/// Comparison operator as spelled in the JSON API (`snake_case`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Op {
    /// Numeric "true": lt, gt and eq all set (RFC 8955 §4.2.1.1 Table 1).
    Any,
    /// Numeric equality (`==`).
    Eq,
    /// Numeric greater-than (`>`).
    Gt,
    /// Numeric less-than (`<`).
    Lt,
    /// Numeric greater-than-or-equal (`>=`).
    Gte,
    /// Numeric less-than-or-equal (`<=`).
    Lte,
    /// Numeric not-equal (`!=`).
    Neq,
    /// Bitmask all-of: `(data & mask) == mask`.
    Match,
    /// Bitmask all-of with the NOT bit. Also accepted as `not-match` for
    /// clients that used the dashed spelling.
    #[serde(alias = "not-match")]
    NotMatch,
}

impl Op {
    /// The operator octet flags for this op (len bits are left to the pair
    /// builder, e.g. [`crate::wire::Pair::numeric`]).
    pub fn to_byte(self) -> u8 {
        use crate::wire::*;
        match self {
            Op::Any => OP_LT | OP_GT | OP_EQ,
            Op::Eq => OP_EQ,
            Op::Gt => OP_GT,
            Op::Lt => OP_LT,
            Op::Gte => OP_GT | OP_EQ,
            Op::Lte => OP_LT | OP_EQ,
            Op::Neq => OP_LT | OP_GT,
            Op::Match => OP_MATCH,
            Op::NotMatch => OP_MATCH | OP_NOT,
        }
    }
}

/// One `{op, value}` (or `{op, mask}`) pair of a component's `pairs` list.
///
/// Unknown fields are rejected so a typo (for example a silently dropped
/// `"and"`) cannot change the rule's meaning.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairJson {
    /// Comparison operator; bitmask components accept only `match`/`not_match`.
    pub op: Op,
    /// Numeric operand. Omitted means "no value supplied": the agent rejects
    /// a numeric pair without a value rather than comparing against 0.
    /// Bitmask pairs carry their operand in [`PairJson::mask`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<u64>,
    /// Bitmask operand for tcp-flags / fragment components.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub mask: u64,
    /// AND bit (RFC 8955 §4.2.1): AND this pair with the previous pair instead
    /// of ORing it. Honoured only on a non-first pair; the first operator
    /// octet MUST have the AND bit unset and it is treated as unset on
    /// decoding, so `and: true` on the first pair is ignored.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub and: bool,
    /// Bitmask-only any-of mode (RFC 8955 §4.2.1.2): encode the pair with the
    /// m bit clear so it matches when ANY mask bit is set in the data. With
    /// `not_match` this becomes m=0 plus negation. Ignored on numeric
    /// components.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub any: bool,
}

fn is_zero(v: &u64) -> bool {
    *v == 0
}

/// One structured component: a prefix (`addr` + `prefix_len` [+ `offset`]) or
/// a list of operator pairs. Unknown fields are rejected to keep typos from
/// being silently ignored.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComponentJson {
    /// Component name: `dst-prefix`, `src-prefix`, `ip-protocol`, `port`,
    /// `dst-port`, `src-port`, `icmp-type`, `icmp-code`, `tcp-flags`,
    /// `packet-length`, `dscp`, `fragment` or `flow-label`.
    pub r#type: String,
    /// Prefix form: the IPv4/IPv6 address text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub addr: Option<String>,
    /// Prefix form: significant prefix bits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix_len: Option<u8>,
    /// Prefix form (IPv6 only): address bits skipped before matching
    /// (RFC 8956 §3.1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<u8>,
    /// Single-pair form: the operator.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub op: Option<Op>,
    /// Single-pair form: the numeric operand.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<u64>,
    /// Single-pair form: the bitmask operand.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mask: Option<u64>,
    /// Multi-pair form; see the module docs for `and`/`any` semantics.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pairs: Option<Vec<PairJson>>,
}

/// One structured traffic filtering action (RFC 8955 §7).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionJson {
    /// Action name: `discard`, `rate-limit`, `rate-limit-packets`,
    /// `traffic-action`, `redirect` or `mark`.
    pub kind: String,
    /// `rate-limit`: bytes per second.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes_per_sec: Option<f32>,
    /// `rate-limit-packets`: packets per second.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pps: Option<f32>,
    /// `traffic-action`: the Terminal bit (RFC 8955 §7.3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal: Option<bool>,
    /// `traffic-action`: the Sample bit (RFC 8955 §7.3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sample: Option<bool>,
    /// `redirect`: the REDIR map key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirect_id: Option<u32>,
    /// egress interface for the redirect action (REDIR map value)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ifindex: Option<u32>,
    /// `mark`: the DSCP to write (0..=63).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dscp: Option<u8>,
}

/// A rule as exchanged, staged and dumped by the agent.
///
/// No `deny_unknown_fields` here: [`DumpedRule`] flattens this struct into its
/// own object, and serde does not support `flatten` together with
/// `deny_unknown_fields`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RuleJson {
    /// Structured match components (empty for a raw-NLRI rule).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub components: Vec<ComponentJson>,
    /// Actions applied when the rule matches.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<ActionJson>,
    /// raw NLRI hex alternative (family inferred or given by "family")
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nlri_hex: Option<String>,
    /// `"ipv4"` or `"ipv6"`; optional when the rule's family is unambiguous.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family: Option<String>,
    /// SAFI of the rule: 134 means the NLRI is RD-framed (RFC 8955 §8) and the
    /// route distinguisher decides which VRF instance enforces it. Absent
    /// means 133, the global table.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub safi: Option<u16>,
}

impl RuleJson {
    /// The rule's SAFI, with an absent selector read as [`SAFI_FLOW_SPEC`].
    pub fn safi(&self) -> u16 {
        self.safi.unwrap_or(SAFI_FLOW_SPEC)
    }
}

/// One newline-delimited control request.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Request {
    /// Add or replace a rule (staged unless `commit`).
    AddRule {
        /// The rule to install.
        rule: RuleJson,
        /// Target instance; absent means `default`. A SAFI-134 rule resolves
        /// its instance from its route distinguisher instead and must not
        /// carry this.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        vrf: Option<String>,
        /// Publish the change to the data plane immediately.
        #[serde(default)]
        commit: bool,
    },
    /// Remove a rule by id (staged unless `commit`).
    DelRule {
        /// Id returned when the rule was added.
        rule_id: u32,
        /// Instance to remove it from; absent means `default` unless an `rd`
        /// names the instance instead.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        vrf: Option<String>,
        /// Route distinguisher whose coverage the removal addresses: the agent
        /// resolves it to its instance and drops that RD from a rule shared by
        /// several RDs instead of deleting the rule.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rd: Option<String>,
        /// Delete the rule even though it covers RDs the VRF table still maps.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        force: bool,
        /// publish the removal to the data plane right away
        #[serde(default)]
        commit: bool,
    },
    /// Remove every rule (staged unless `commit`).
    Flush {
        /// Instance to empty; absent means `default`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        vrf: Option<String>,
        /// publish the emptied rule set to the data plane right away
        #[serde(default)]
        commit: bool,
        /// Discard every connection's staged rules instead of only the ones
        /// this connection staged (the staged form's default scope).
        /// A committing flush spans every connection's staging either way.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        all_staged: bool,
    },
    /// Publish the staged rule set.
    Commit {
        /// Instance to publish; absent means `default` unless an `rd` names it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        vrf: Option<String>,
        /// Route distinguisher whose instance to publish.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rd: Option<String>,
    },
    /// Return the active rule set and the staged rules it does not hold yet.
    Dump {
        /// Instance to read; absent means `default` unless `all` or an `rd`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        vrf: Option<String>,
        /// Route distinguisher whose instance to read.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rd: Option<String>,
        /// Read every instance the agent serves.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        all: bool,
    },
    /// Return per-rule and global counters.
    Stats {
        /// Instance to read; absent means `default` unless `all`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        vrf: Option<String>,
        /// Read every instance the agent serves.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        all: bool,
    },
}

impl Request {
    /// The VRF instance this request scopes to (absent: `default`).
    pub fn vrf(&self) -> Option<&str> {
        match self {
            Self::AddRule { vrf, .. }
            | Self::DelRule { vrf, .. }
            | Self::Flush { vrf, .. }
            | Self::Commit { vrf, .. }
            | Self::Dump { vrf, .. }
            | Self::Stats { vrf, .. } => vrf.as_deref(),
        }
    }

    /// The route distinguisher whose instance this request addresses.
    pub fn rd(&self) -> Option<&str> {
        match self {
            Self::DelRule { rd, .. } | Self::Commit { rd, .. } | Self::Dump { rd, .. } => {
                rd.as_deref()
            }
            Self::AddRule { .. } | Self::Flush { .. } | Self::Stats { .. } => None,
        }
    }

    /// Whether this request asks every instance the agent serves.
    pub fn all(&self) -> bool {
        match self {
            Self::Dump { all, .. } | Self::Stats { all, .. } => *all,
            Self::AddRule { .. }
            | Self::DelRule { .. }
            | Self::Flush { .. }
            | Self::Commit { .. } => false,
        }
    }
}

/// One rule in a dump response: its id plus the flattened [`RuleJson`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DumpedRule {
    /// Id of the rule.
    pub rule_id: u32,
    /// The rule itself, flattened into the same JSON object.
    #[serde(flatten)]
    pub rule: RuleJson,
    /// The instance that holds the rule; rule ids are instance-local, so this
    /// is half of the rule's identity.
    #[serde(default = "default_vrf")]
    pub vrf: String,
    /// Every route distinguisher this rule enforces, in binding order; empty
    /// for a SAFI-133 rule. Two RDs mapped to one instance and stating the
    /// same policy are one rule, and `nlri_hex` is framed with the first RD, so
    /// this is the field that says the rule polices all of them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rds: Vec<String>,
    /// The control connection that staged the rule, as the agent numbered it.
    /// Present only on a row of the reply's `staged:` set, where it says whose
    /// pending work the rule is; a published row carries none, and so does a
    /// rule the startup reconcile adopted from the pinned maps.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staged_by: Option<u64>,
}

fn default_vrf() -> String {
    crate::vrf::DEFAULT_VRF.to_owned()
}

/// Per-rule (or global) counters reported by the data plane (RFC 8955 §9).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct RuleStatsJson {
    /// Id of the rule (0 for the global row).
    pub rule_id: u32,
    /// Packets that matched the rule.
    pub matched: u64,
    /// Packets that were passed by the rule.
    pub passed: u64,
    /// Packets selected by a traffic-action Sample bit.
    pub sampled: u64,
    /// Packets dropped by the rule.
    pub dropped: u64,
    /// Packets whose DSCP was rewritten by the rule.
    pub marked: u64,
    /// The instance the row belongs to; the agent fills it, and it is empty in
    /// the store's own snapshot because a store has no name.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub vrf: String,
}

/// The containment walk's counters (`.omo/study-050/candidate-e-design.md`
/// §3.5): how the data plane routed each packet between the capped candidate
/// walk and the shipped tier chain it falls back to when the candidates exceed
/// the cap.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainStatsJson {
    /// Packets the capped containment walk covered.
    pub capped: u64,
    /// Packets whose candidate set overflowed the cap: they were walked by the
    /// shipped tier chain instead.
    pub fallbacks: u64,
    /// Sum of the candidate counts of the capped walks (an always-suffix that
    /// grows toward the cap shows up here first).
    pub candidates: u64,
}

/// One response line; exactly one of the optional payloads is present for a
/// given request.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Response {
    /// Whether the request succeeded.
    pub ok: bool,
    /// `add_rule`: the id assigned to the rule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<u32>,
    /// The instance the reply is scoped to: the one the add landed in, the one
    /// an administrative request addressed, or the one an `rd` resolved to.
    /// Absent for an all-instances dump/stats and for a refusal that resolves
    /// no instance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vrf: Option<String>,
    /// `dump`: the active rule set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rules: Option<Vec<DumpedRule>>,
    /// `dump`: the staged rules the active set does not hold yet, so a pending
    /// add, or an add a commit skipped, is visible where its published sibling
    /// would be.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staged: Option<Vec<DumpedRule>>,
    /// `dump`: which double-buffered map is active. Absent for an
    /// all-instances dump, where the instances may disagree.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active: Option<bool>,
    /// `commit`: ids of staged rules the commit left unpublished (a pending
    /// redirect with no table entry), so a client can tell a full publication
    /// from a partial one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skipped: Option<Vec<u32>>,
    /// `stats`: one row per rule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stats: Option<Vec<RuleStatsJson>>,
    /// `stats`: the aggregate row.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub global: Option<RuleStatsJson>,
    /// `stats`: the containment walk's routing counters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contain: Option<ContainStatsJson>,
    /// Error code for a failed request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Human-readable detail for a failed request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

impl Response {
    /// Build a failure response with an error code and a human-readable
    /// message.
    pub fn err(error: &str, message: impl Into<String>) -> Response {
        Response {
            ok: false,
            error: Some(error.to_string()),
            message: Some(message.into()),
            ..Default::default()
        }
    }

    /// Build a success response carrying the id assigned to an added rule.
    pub fn ok_with_rule_id(rule_id: u32) -> Response {
        Response {
            ok: true,
            rule_id: Some(rule_id),
            ..Default::default()
        }
    }

    /// Name the instance this reply is scoped to.
    pub fn with_vrf(mut self, vrf: &str) -> Response {
        self.vrf = Some(vrf.to_owned());
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn add_rule_request_roundtrip() {
        let req = Request::AddRule {
            rule: RuleJson {
                components: vec![ComponentJson {
                    r#type: "dst-prefix".into(),
                    addr: Some("192.0.2.0".into()),
                    prefix_len: Some(24),
                    offset: None,
                    op: None,
                    value: None,
                    mask: None,
                    pairs: None,
                }],
                actions: vec![ActionJson {
                    kind: "discard".into(),
                    bytes_per_sec: None,
                    pps: None,
                    terminal: None,
                    sample: None,
                    redirect_id: None,
                    ifindex: None,
                    dscp: None,
                }],
                nlri_hex: None,
                family: None,
                safi: None,
            },
            vrf: None,
            commit: true,
        };
        let line = serde_json::to_string(&req).unwrap();
        let back: Request = serde_json::from_str(&line).unwrap();
        assert_eq!(back, req);
        assert!(line.contains("\"op\":\"add_rule\""));
        assert!(line.contains("\"commit\":true"));
        assert!(
            !line.contains("\"vrf\""),
            "an unscoped request keeps the 0.5.0 shape: {line}"
        );
    }

    #[test]
    fn response_err_shape() {
        let r = Response::err("invalid_rule", "unknown component type 99");
        let line = serde_json::to_string(&r).unwrap();
        assert_eq!(
            line,
            r#"{"ok":false,"error":"invalid_rule","message":"unknown component type 99"}"#
        );
        let back: Response = serde_json::from_str(&line).unwrap();
        assert_eq!(back, r);
    }

    #[test]
    fn response_ok_with_rule_id() {
        let r = Response::ok_with_rule_id(3);
        let line = serde_json::to_string(&r).unwrap();
        assert_eq!(line, r#"{"ok":true,"rule_id":3}"#);
        let back: Response = serde_json::from_str(&line).unwrap();
        assert_eq!(back, r);

        // The add reply names the instance the rule landed in: rule ids are
        // per instance, so the id alone does not identify the rule.
        let named = Response::ok_with_rule_id(3).with_vrf("blue");
        assert_eq!(
            serde_json::to_string(&named).unwrap(),
            r#"{"ok":true,"rule_id":3,"vrf":"blue"}"#
        );
    }

    #[test]
    fn minimal_requests_roundtrip() {
        for (line, want) in [
            (
                r#"{"op":"flush"}"#,
                Request::Flush {
                    vrf: None,
                    commit: false,
                    all_staged: false,
                },
            ),
            (
                r#"{"op":"commit"}"#,
                Request::Commit {
                    vrf: None,
                    rd: None,
                },
            ),
            (
                r#"{"op":"dump"}"#,
                Request::Dump {
                    vrf: None,
                    rd: None,
                    all: false,
                },
            ),
            (
                r#"{"op":"stats"}"#,
                Request::Stats {
                    vrf: None,
                    all: false,
                },
            ),
            (
                r#"{"op":"del_rule","rule_id":5}"#,
                Request::DelRule {
                    rule_id: 5,
                    vrf: None,
                    rd: None,
                    force: false,
                    commit: false,
                },
            ),
            (
                r#"{"op":"del_rule","rule_id":5,"commit":true}"#,
                Request::DelRule {
                    rule_id: 5,
                    vrf: None,
                    rd: None,
                    force: false,
                    commit: true,
                },
            ),
        ] {
            let back: Request = serde_json::from_str(line).unwrap();
            assert_eq!(back, want, "{}", line);
        }
    }

    // The VRF selector is a request field: it survives the JSON round trip,
    // rides on every variant, and an absent one reads as `None` so the agent
    // can tell "no instance named" from `"vrf":"default"`.
    #[test]
    fn the_vrf_selector_rides_on_every_request() {
        for (line, want) in [
            (
                r#"{"op":"flush","vrf":"blue","commit":true}"#,
                Request::Flush {
                    vrf: Some("blue".to_owned()),
                    commit: true,
                    all_staged: false,
                },
            ),
            (
                r#"{"op":"commit","vrf":"blue"}"#,
                Request::Commit {
                    vrf: Some("blue".to_owned()),
                    rd: None,
                },
            ),
            (
                r#"{"op":"dump","vrf":"blue"}"#,
                Request::Dump {
                    vrf: Some("blue".to_owned()),
                    rd: None,
                    all: false,
                },
            ),
            (
                r#"{"op":"stats","vrf":"blue"}"#,
                Request::Stats {
                    vrf: Some("blue".to_owned()),
                    all: false,
                },
            ),
            (
                r#"{"op":"del_rule","rule_id":5,"vrf":"blue","commit":false}"#,
                Request::DelRule {
                    rule_id: 5,
                    vrf: Some("blue".to_owned()),
                    rd: None,
                    force: false,
                    commit: false,
                },
            ),
        ] {
            let back: Request = serde_json::from_str(line).unwrap();
            assert_eq!(back, want, "{}", line);
            assert_eq!(back.vrf(), Some("blue"));
            assert_eq!(serde_json::to_string(&back).unwrap(), line);
        }
    }

    // The RD selector, the all-instances form and the force flag are the
    // instance dimension's three refinements; each keeps its JSON spelling and
    // is omitted when unset, so a 0.6.0 client's request still means the same
    // thing.
    #[test]
    fn the_rd_all_and_force_selectors_roundtrip() {
        for (line, want) in [
            (
                r#"{"op":"dump","rd":"65000:1"}"#,
                Request::Dump {
                    vrf: None,
                    rd: Some("65000:1".to_owned()),
                    all: false,
                },
            ),
            (
                r#"{"op":"dump","all":true}"#,
                Request::Dump {
                    vrf: None,
                    rd: None,
                    all: true,
                },
            ),
            (
                r#"{"op":"stats","all":true}"#,
                Request::Stats {
                    vrf: None,
                    all: true,
                },
            ),
            (
                r#"{"op":"commit","rd":"65000:1"}"#,
                Request::Commit {
                    vrf: None,
                    rd: Some("65000:1".to_owned()),
                },
            ),
            (
                r#"{"op":"del_rule","rule_id":7,"rd":"65000:1","force":true,"commit":true}"#,
                Request::DelRule {
                    rule_id: 7,
                    vrf: None,
                    rd: Some("65000:1".to_owned()),
                    force: true,
                    commit: true,
                },
            ),
        ] {
            let back: Request = serde_json::from_str(line).unwrap();
            assert_eq!(back, want, "{}", line);
            assert_eq!(serde_json::to_string(&back).unwrap(), line);
        }
        assert!(
            serde_json::from_str::<Request>(r#"{"op":"dump","all":true}"#)
                .unwrap()
                .all(),
            "an all-instances dump asks every instance"
        );
        assert_eq!(
            serde_json::from_str::<Request>(r#"{"op":"dump","rd":"9:1"}"#)
                .unwrap()
                .rd(),
            Some("9:1")
        );
        assert!(!serde_json::from_str::<Request>(r#"{"op":"flush"}"#)
            .unwrap()
            .all());
    }

    // A staged discard is scoped to the connection that asks; `all_staged` is
    // the spanning form an operator has to spell out, and an absent one keeps
    // the 0.6.0 meaning of every other flush.
    #[test]
    fn the_all_staged_span_roundtrips_and_defaults_to_the_asking_connection() {
        let spanning = r#"{"op":"flush","commit":false,"all_staged":true}"#;
        let back: Request = serde_json::from_str(spanning).unwrap();
        assert_eq!(
            back,
            Request::Flush {
                vrf: None,
                commit: false,
                all_staged: true,
            }
        );
        assert_eq!(serde_json::to_string(&back).unwrap(), spanning);

        let scoped: Request = serde_json::from_str(r#"{"op":"flush"}"#).unwrap();
        assert_eq!(
            scoped,
            Request::Flush {
                vrf: None,
                commit: false,
                all_staged: false,
            },
            "an unqualified flush keeps its 0.5.0 shape and means the narrow scope"
        );
    }

    // A dump row may cover several RDs (two RDs mapped to one instance state
    // one policy), and a stats row names its instance once the agent fills it.
    #[test]
    fn the_dump_coverage_and_the_stats_instance_ride_the_reply() {
        let dumped: DumpedRule = serde_json::from_str(
            r#"{"rule_id":3,"nlri_hex":"0118c00002","vrf":"blue","rds":["65000:1","65000:2"]}"#,
        )
        .unwrap();
        assert_eq!(dumped.rds, vec!["65000:1", "65000:2"]);
        assert_eq!(dumped.vrf, "blue");

        let plain: DumpedRule =
            serde_json::from_str(r#"{"rule_id":4,"nlri_hex":"0118c00003"}"#).unwrap();
        assert!(plain.rds.is_empty());
        assert!(!serde_json::to_string(&plain).unwrap().contains("rds"));

        // A staged row names the connection that staged it; a published row
        // and a 0.6.0 row carry no attribution.
        let staged: DumpedRule =
            serde_json::from_str(r#"{"rule_id":5,"nlri_hex":"0118c00004","staged_by":7}"#).unwrap();
        assert_eq!(staged.staged_by, Some(7));
        assert_eq!(
            serde_json::to_string(&staged).unwrap(),
            r#"{"rule_id":5,"nlri_hex":"0118c00004","vrf":"default","staged_by":7}"#
        );
        assert_eq!(plain.staged_by, None);
        assert!(!serde_json::to_string(&plain).unwrap().contains("staged_by"));

        let stats: RuleStatsJson =
            serde_json::from_str(r#"{"rule_id":1,"matched":0,"passed":0,"sampled":0,"dropped":0,"marked":0,"vrf":"blue"}"#)
                .unwrap();
        assert_eq!(stats.vrf, "blue");
        assert_eq!(RuleStatsJson::default().vrf, "", "the store has no name");

        let partial: Response = serde_json::from_str(r#"{"ok":true,"skipped":[4,5]}"#).unwrap();
        assert_eq!(partial.skipped, Some(vec![4, 5]));
    }

    // A SAFI-134 rule names it explicitly; an absent selector means 133, and a
    // dumped rule always carries the instance that holds it.
    #[test]
    fn the_safi_selector_and_the_dumped_vrf_default() {
        assert_eq!(
            serde_json::from_str::<RuleJson>(r#"{"nlri_hex":"100000fde800000001"}"#)
                .unwrap()
                .safi(),
            SAFI_FLOW_SPEC
        );
        let vpn: RuleJson =
            serde_json::from_str(r#"{"nlri_hex":"100000fde800000001","safi":134}"#).unwrap();
        assert_eq!(vpn.safi(), SAFI_FLOW_SPEC_VPN);

        let dumped: DumpedRule =
            serde_json::from_str(r#"{"rule_id":3,"nlri_hex":"0118c00002"}"#).unwrap();
        assert_eq!(
            dumped.vrf, "default",
            "a 0.5.0 dump row belongs to the default instance"
        );
        assert!(
            dumped.rds.is_empty(),
            "a shape without the coverage field is a SAFI-133 row"
        );
    }

    // The `and`/`any` flags and the optional value keep their JSON spelling
    // and are omitted when unset.
    #[test]
    fn pair_new_fields_roundtrip() {
        let range = PairJson {
            op: Op::Lte,
            value: Some(139),
            mask: 0,
            and: true,
            any: false,
        };
        let line = serde_json::to_string(&range).unwrap();
        assert_eq!(line, r#"{"op":"lte","value":139,"and":true}"#);
        assert_eq!(serde_json::from_str::<PairJson>(&line).unwrap(), range);

        let any_of = PairJson {
            op: Op::Match,
            value: None,
            mask: 5,
            and: false,
            any: true,
        };
        let line = serde_json::to_string(&any_of).unwrap();
        assert_eq!(line, r#"{"op":"match","mask":5,"any":true}"#);
        assert_eq!(serde_json::from_str::<PairJson>(&line).unwrap(), any_of);

        // a missing value stays distinguishable from value = 0
        let missing = serde_json::from_str::<PairJson>(r#"{"op":"eq"}"#).unwrap();
        assert_eq!(missing.value, None);
        let zero = serde_json::from_str::<PairJson>(r#"{"op":"eq","value":0}"#).unwrap();
        assert_eq!(zero.value, Some(0));
    }

    #[test]
    fn not_match_accepts_both_spellings() {
        for spelling in ["not_match", "not-match"] {
            let line = format!(r#"{{"op":"{spelling}","mask":2}}"#);
            let pair = serde_json::from_str::<PairJson>(&line).unwrap();
            assert_eq!(pair.op, Op::NotMatch, "{spelling}");
        }
        let pair = PairJson {
            op: Op::NotMatch,
            value: None,
            mask: 2,
            and: false,
            any: true,
        };
        assert_eq!(
            serde_json::to_string(&pair).unwrap(),
            r#"{"op":"not_match","mask":2,"any":true}"#
        );
    }

    // Unknown fields are rejected where an unknown field could silently
    // change a rule (component/pair/action). RuleJson cannot deny unknown
    // fields because DumpedRule flattens it; pin both sides of that trade-off.
    #[test]
    fn unknown_fields_are_rejected() {
        assert!(serde_json::from_str::<PairJson>(r#"{"op":"eq","value":6,"bogus":1}"#).is_err());
        assert!(
            serde_json::from_str::<ComponentJson>(r#"{"type":"port","bogus":1}"#).is_err(),
            "a silently dropped field would change the rule"
        );
        assert!(serde_json::from_str::<ActionJson>(r#"{"kind":"discard","bogus":1}"#).is_err());
        assert!(
            serde_json::from_str::<RuleJson>(r#"{"components":[],"bogus":1}"#).is_ok(),
            "RuleJson is flattened by DumpedRule, so it stays permissive"
        );
    }
}
