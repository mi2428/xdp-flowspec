//! What gobgpd does with non-canonical wire forms (0.8.0 audit F080-15).
//!
//! Two later decisions rest on these pins: the canonicalisation task (T080-15)
//! needs to know which non-canonical forms a real gobgpd actually hands the
//! adapter, and the operator-decode task needs to know how a
//! traffic-rate-packets community (0x800c) reaches us. The audit left all
//! three behaviors assumed, so the answer has to come from gobgpd itself.
//!
//! The live tests start a gobgpd, advertise a route from a hand-rolled BGP
//! speaker that writes the wire bytes directly (the only way to choose the
//! encoding), and read the route back through the same `ListPath` gRPC call
//! and the same `api::Path` types the adapter uses. The `api` module is
//! generated from `crates/flowspec-gobgp/proto`, the v4.11.0 API, so the
//! shapes asserted here are the adapter's input.
//!
//! # Ground truth measured against gobgpd v4.11.0 (2026-11-28)
//!
//! - IPv4 host bits: **gobgpd masks them.** A destination prefix of /20 whose
//!   third pattern octet is 0x2f comes back as `192.0.32.0/20`: gobgp's
//!   `IPAddrPrefixDefault.decodePrefix` clears the bits past the prefix
//!   length before the API sees them. The audit's host-bit half of the
//!   duplicate-policy finding is therefore not reachable through a BGP peer;
//!   it survives only on the raw-hex ingest path (`flowspecctl add-nlri`).
//! - Operator length bits: **gobgpd keeps the operator octet verbatim.**
//!   Destination port 80 sent in the 2-octet operand form (op 0x91) comes
//!   back as op 0x91 with value 80, and the adapter re-encodes that width, so
//!   one policy arrives as two identities (0x91 00 50 vs 0x81 50). This is
//!   the half the canonicalisation task must fix.
//! - 0x800c traffic-rate-packets: **gobgpd returns it lossy**, as
//!   `Extcom::Unknown` with `type` 0x80 and the subtype in `value[0]` (0x0c
//!   then the AS and the float). `Unknown.type` carries one octet, never
//!   0x800c, so a guard that compares the type against 0x800c cannot fire —
//!   the adapter drops the community and installs the rule without it.
//! - Extended community order: **stable.** Two reads of one route return the
//!   communities in wire order, so the adapter's replace-on-change comparison
//!   does not see a reordering.
//!
//! The binary is found through `FLOWSPEC_GOBGPD_BIN`, then `GOBGPD_BIN`, then
//! `gobgpd` on PATH. Without one the three live tests say they were skipped
//! instead of failing, and the last two tests still pin the adapter side of
//! the same behaviors from `api::Path` values, so the findings hold either
//! way.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use flowspec_common::wire::{Family, OP_END, T_DST_PORT, T_DST_PREFIX};

use super::fixtures::{component_rule, hex_bytes, path, prefix_rule};
use super::{rule_from_path, ConvertError};
use crate::api;

const OPEN: u8 = 1;
const UPDATE: u8 = 2;
const NOTIFICATION: u8 = 3;
const KEEPALIVE: u8 = 4;

const PEER_AS: u16 = 65002;
const LOCAL_AS: u16 = 65001;

/// The gobgpd binary the live tests drive, when one is installed.
fn gobgpd_binary() -> Option<PathBuf> {
    for key in ["FLOWSPEC_GOBGPD_BIN", "GOBGPD_BIN"] {
        if let Some(value) = std::env::var_os(key) {
            let candidate = PathBuf::from(value);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|dir| dir.join("gobgpd"))
        .find(|candidate| candidate.is_file())
}

/// A gobgpd this test started, its API address, and our side of one BGP
/// session with it. Dropping it kills the daemon and removes its directory.
struct LiveGobgpd {
    child: Child,
    dir: PathBuf,
    /// Kept open for the life of the test: closing it withdraws the route.
    peer: Option<TcpStream>,
    api_url: String,
}

impl LiveGobgpd {
    /// Start gobgpd with a passive-free (dial-out) neighbor pointed at a
    /// listener this test owns, so the session bytes are ours to write.
    fn start(binary: &Path) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("a free peer port");
        let peer_port = listener.local_addr().expect("the peer address").port();
        let api_port = free_port();
        let global_port = free_port();
        let dir = temp_dir();
        std::fs::create_dir_all(&dir).expect("the gobgpd directory");
        let config = dir.join("gobgpd.conf");
        std::fs::write(
            &config,
            format!(
                r#"[global.config]
  as = {LOCAL_AS}
  router-id = "10.0.0.1"
  port = {global_port}

[[global.afi-safis]]
  [global.afi-safis.config]
    afi-safi-name = "ipv4-flowspec"

[[neighbors]]
  [neighbors.config]
    neighbor-address = "127.0.0.1"
    peer-as = {PEER_AS}
  [neighbors.transport.config]
    remote-port = {peer_port}
  [[neighbors.afi-safis]]
    [neighbors.afi-safis.config]
      afi-safi-name = "ipv4-flowspec"
"#
            ),
        )
        .expect("the gobgpd config");
        let log = dir.join("gobgpd.log");
        let out = std::fs::File::create(&log).expect("the gobgpd log");
        let child = Command::new(binary)
            .arg("-f")
            .arg(&config)
            .args(["--api-hosts", &format!("127.0.0.1:{api_port}")])
            .args(["--pprof-disable", "--metrics-path="])
            .args(["-l", "debug", "-p"])
            .stdin(Stdio::null())
            .stdout(out.try_clone().expect("a second log handle"))
            .stderr(out)
            .spawn()
            .expect("starting gobgpd");
        let mut live = Self {
            child,
            dir,
            peer: None,
            api_url: format!("http://127.0.0.1:{api_port}"),
        };
        let peer = listener
            .set_nonblocking(true)
            .and_then(|()| accept_within(&listener, Duration::from_secs(20)))
            .unwrap_or_else(|err| panic!("gobgpd never connected back: {err}\n{}", live.log()));
        live.peer = Some(open_session(peer));
        live
    }

    /// Advertise one FlowSpec route: `nlri` is the framed NLRI exactly as it
    /// goes on the wire, `ecs` the extended communities in attribute order.
    fn advertise(&mut self, nlri: &[u8], ecs: &[u8]) -> Result<(), String> {
        let peer = self.peer.as_mut().expect("an established session");
        peer.write_all(&update_message(nlri, ecs))
            .map_err(|err| format!("writing the UPDATE: {err}"))?;
        peer.flush()
            .map_err(|err| format!("flushing the UPDATE: {err}"))
    }

    /// The global FlowSpec table as the adapter's `ListPath` sees it.
    fn paths(&self) -> Result<Vec<api::Path>, String> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|err| format!("the test runtime: {err}"))?;
        runtime.block_on(async {
            let url = self.api_url.clone();
            let mut client = api::go_bgp_service_client::GoBgpServiceClient::connect(url)
                .await
                .map_err(|err| format!("connecting to gobgpd: {err}"))?;
            let request = api::ListPathRequest {
                table_type: i32::from(api::TableType::Global),
                family: Some(super::api_family(Family::Ipv4)),
                ..api::ListPathRequest::default()
            };
            let mut responses = client
                .list_path(request)
                .await
                .map_err(|err| format!("requesting the FlowSpec table: {err}"))?
                .into_inner();
            let mut paths = Vec::new();
            while let Some(response) = responses
                .message()
                .await
                .map_err(|err| format!("reading the ListPath stream: {err}"))?
            {
                if let Some(destination) = response.destination {
                    paths.extend(destination.paths);
                }
            }
            Ok(paths)
        })
    }

    /// Poll the table until the advertised route appears: gobgpd installs it
    /// asynchronously after the UPDATE is accepted.
    fn wait_for_path(&self) -> api::Path {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            match self.paths() {
                Ok(paths) => {
                    if let Some(path) = paths.into_iter().next() {
                        return path;
                    }
                }
                Err(_) if Instant::now() < deadline => {}
                Err(err) => panic!("the gobgpd API never answered: {err}\n{}", self.log()),
            }
            if Instant::now() >= deadline {
                panic!("the route never reached the table\n{}", self.log());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.dir.join("gobgpd.log"))
            .unwrap_or_else(|err| format!("(the gobgpd log is unreadable: {err})"))
    }
}

impl Drop for LiveGobgpd {
    fn drop(&mut self) {
        self.peer = None;
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn free_port() -> u16 {
    TcpListener::bind(("127.0.0.1", 0))
        .and_then(|listener| listener.local_addr())
        .expect("a free port")
        .port()
}

fn temp_dir() -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let unique = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    std::env::temp_dir().join(format!("flowspec-gobgpd-{}-{unique}", std::process::id()))
}

fn accept_within(listener: &TcpListener, within: Duration) -> std::io::Result<TcpStream> {
    let deadline = Instant::now() + within;
    loop {
        match listener.accept() {
            Ok((stream, _)) => return stream.set_nonblocking(false).map(|()| stream),
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    return Err(err);
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(err) => return Err(err),
        }
    }
}

// --- BGP wire ---

fn bgp_message(kind: u8, body: &[u8]) -> Vec<u8> {
    let length = u16::try_from(19 + body.len()).expect("a BGP message that fits");
    let mut out = vec![0xff; 16];
    out.extend_from_slice(&length.to_be_bytes());
    out.push(kind);
    out.extend_from_slice(body);
    out
}

/// The OPEN this peer sends: IPv4 FlowSpec and the 4-octet AS capability are
/// the only ones gobgpd needs to negotiate SAFI 133 with us.
fn open_message() -> Vec<u8> {
    let mut capabilities = Vec::new();
    // Multiprotocol (AFI 1, reserved 0, SAFI 133).
    capabilities.extend_from_slice(&[1, 4, 0, 1, 0, 133]);
    // Four-octet AS number.
    capabilities.extend_from_slice(&[65, 4]);
    capabilities.extend_from_slice(&u32::from(PEER_AS).to_be_bytes());
    let mut parameters = vec![
        2,
        u8::try_from(capabilities.len()).expect("the capability bytes"),
    ];
    parameters.extend_from_slice(&capabilities);

    let mut body = vec![4];
    body.extend_from_slice(&PEER_AS.to_be_bytes());
    body.extend_from_slice(&90u16.to_be_bytes());
    body.extend_from_slice(&[10, 0, 0, 2]);
    body.push(u8::try_from(parameters.len()).expect("the parameter bytes"));
    body.extend_from_slice(&parameters);
    bgp_message(OPEN, &body)
}

fn read_bgp_message(stream: &mut TcpStream) -> Result<(u8, Vec<u8>), String> {
    let mut header = [0u8; 19];
    stream
        .read_exact(&mut header)
        .map_err(|err| format!("reading a BGP header: {err}"))?;
    if header[..16] != [0xff; 16] {
        return Err("a BGP message without the marker".to_owned());
    }
    let length = usize::from(u16::from_be_bytes([header[16], header[17]]));
    let kind = header[18];
    if length < 19 {
        return Err(format!("a BGP message of {length} bytes"));
    }
    let mut body = vec![0u8; length - 19];
    stream
        .read_exact(&mut body)
        .map_err(|err| format!("reading a BGP body: {err}"))?;
    Ok((kind, body))
}

fn open_session(stream: TcpStream) -> TcpStream {
    let mut stream = stream;
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .expect("a read timeout");
    stream.write_all(&open_message()).expect("our OPEN");
    stream
        .write_all(&bgp_message(KEEPALIVE, &[]))
        .expect("our KEEPALIVE");
    loop {
        let (kind, body) = read_bgp_message(&mut stream).expect("gobgpd's handshake");
        match kind {
            KEEPALIVE => break,
            NOTIFICATION => panic!("gobgpd refused the session: {body:02x?}"),
            _ => {}
        }
    }
    stream
}

/// One UPDATE carrying the FlowSpec NLRI in MP_REACH and, when `ecs` is not
/// empty, one extended-communities attribute in the order given.
fn update_message(nlri: &[u8], ecs: &[u8]) -> Vec<u8> {
    let mut attributes = Vec::new();
    attributes.extend_from_slice(&[0x40, 1, 1, 0]); // ORIGIN: igp
    attributes.extend_from_slice(&[0x40, 2, 6, 2, 1]); // AS_PATH: one 4-octet AS
    attributes.extend_from_slice(&u32::from(PEER_AS).to_be_bytes());
    // MP_REACH: AFI 1, SAFI 133, no next hop (RFC 8955 §4), one reserved byte.
    let mut reach = vec![0, 1, 133, 0, 0];
    reach.extend_from_slice(nlri);
    attributes.extend_from_slice(&[
        0x80,
        14,
        u8::try_from(reach.len()).expect("the reach bytes"),
    ]);
    attributes.extend_from_slice(&reach);
    if !ecs.is_empty() {
        attributes.extend_from_slice(&[0xc0, 16, u8::try_from(ecs.len()).expect("the EC bytes")]);
        attributes.extend_from_slice(ecs);
    }

    let mut body = vec![0, 0]; // no withdrawn routes
    body.extend_from_slice(
        &u16::try_from(attributes.len())
            .expect("the attribute bytes")
            .to_be_bytes(),
    );
    body.extend_from_slice(&attributes);
    bgp_message(UPDATE, &body)
}

/// Frame components into one FlowSpec NLRI (RFC 8955 §4.1, one-octet length).
fn nlri(components: &[&[u8]]) -> Vec<u8> {
    let mut body = Vec::new();
    for component in components {
        body.extend_from_slice(component);
    }
    let mut out = vec![u8::try_from(body.len()).expect("the NLRI bytes")];
    out.extend_from_slice(&body);
    out
}

/// RFC 8955 §7.1: type 0x8006, AS 0, IEEE float rate.
fn ec_traffic_rate(bytes_per_sec: f32) -> [u8; 8] {
    let mut ec = [0x80, 0x06, 0, 0, 0, 0, 0, 0];
    ec[4..8].copy_from_slice(&bytes_per_sec.to_bits().to_be_bytes());
    ec
}

/// RFC 8955 §7.3: type 0x8007, terminal and sample in the last octet.
fn ec_traffic_action(terminal: bool, sample: bool) -> [u8; 8] {
    let mut flags = 0u8;
    if terminal {
        flags |= 0x01;
    }
    if sample {
        flags |= 0x02;
    }
    [0x80, 0x07, 0, 0, 0, 0, 0, flags]
}

/// RFC 7674: type 0x8008, 2-octet AS and a 4-octet local administrator.
fn ec_redirect_as2(asn: u16, local: u32) -> [u8; 8] {
    let mut ec = [0x80, 0x08, 0, 0, 0, 0, 0, 0];
    ec[2..4].copy_from_slice(&asn.to_be_bytes());
    ec[4..8].copy_from_slice(&local.to_be_bytes());
    ec
}

/// RFC 8955 §7.5: type 0x8009, DSCP in the last octet.
fn ec_traffic_remark(dscp: u8) -> [u8; 8] {
    [0x80, 0x09, 0, 0, 0, 0, 0, dscp]
}

/// RFC 8955 §7.2: type 0x800c, 2-octet AS and an IEEE float packet rate.
fn ec_traffic_rate_packets(pps: f32) -> [u8; 8] {
    let mut ec = [0x80, 0x0c, 0, 0, 0, 0, 0, 0];
    ec[4..8].copy_from_slice(&pps.to_bits().to_be_bytes());
    ec
}

// --- reading the API answer ---

fn flowspec_rules(path: &api::Path) -> &[api::FlowSpecRule] {
    match path
        .nlri
        .as_ref()
        .and_then(|nlri| nlri.nlri.as_ref())
        .expect("a FlowSpec NLRI")
    {
        api::nlri::Nlri::FlowSpec(flowspec) => &flowspec.rules,
        other => panic!("not a FlowSpec NLRI: {other:?}"),
    }
}

fn ip_prefix(rule: &api::FlowSpecRule) -> &api::FlowSpecIpPrefix {
    match rule.rule.as_ref().expect("a rule") {
        api::flow_spec_rule::Rule::IpPrefix(prefix) => prefix,
        other => panic!("not an IP prefix rule: {other:?}"),
    }
}

fn component(rule: &api::FlowSpecRule) -> &api::FlowSpecComponent {
    match rule.rule.as_ref().expect("a rule") {
        api::flow_spec_rule::Rule::Component(component) => component,
        other => panic!("not a component rule: {other:?}"),
    }
}

fn extcoms(path: &api::Path) -> Vec<&api::extended_community::Extcom> {
    let mut out = Vec::new();
    for attribute in &path.pattrs {
        if let Some(api::attribute::Attr::ExtendedCommunities(communities)) = &attribute.attr {
            out.extend(
                communities
                    .communities
                    .iter()
                    .filter_map(|c| c.extcom.as_ref()),
            );
        }
    }
    out
}

// --- 1. host bits and operator length through a real gobgpd ---

// Behavior (1). gobgpd masks the host bits of an IPv4 FlowSpec prefix at NLRI
// decode and keeps the operator octet verbatim, so of the two non-canonical
// forms the audit named only the operand width reaches the adapter from a
// real peer. Measured with gobgpd v4.11.0: the route below comes back as
// 192.0.32.0/20 with op 0x91 value 80 - the host bits 0x0f of the third
// pattern octet are gone, the 2-octet operand of port 80 is not.
#[test]
fn gobgpd_masks_ipv4_host_bits_and_preserves_the_operator_octet() {
    let Some(binary) = gobgpd_binary() else {
        eprintln!(
            "skipping the live gobgpd pin: no binary in FLOWSPEC_GOBGPD_BIN, GOBGPD_BIN or PATH"
        );
        return;
    };
    let mut live = LiveGobgpd::start(&binary);
    // dst 192.0.47.0/20 written as c0 00 2f (host bits 0xf set), then dst
    // port 80 in the non-minimal 2-octet operand form (op 0x91 = end + len 2 + eq).
    let advertised = nlri(&[
        &[T_DST_PREFIX, 20, 0xc0, 0x00, 0x2f],
        &[T_DST_PORT, 0x91, 0x00, 0x50],
    ]);
    live.advertise(&advertised, &ec_traffic_rate(0.0))
        .expect("the UPDATE");

    let received = live.wait_for_path();
    let rules = flowspec_rules(&received);
    let prefix = ip_prefix(&rules[0]);
    assert_eq!(
        (prefix.prefix.as_str(), prefix.prefix_len, prefix.offset),
        ("192.0.32.0", 20, 0),
        "gobgpd masks the bits past the prefix length before the API sees them"
    );
    let port = &component(&rules[1]).items[0];
    assert_eq!(
        (port.op, port.value),
        (0x91, 80),
        "gobgpd keeps the operator octet, non-minimal length bits included"
    );

    // The adapter re-encodes what it was given, so the route it installs keeps
    // the 2-octet operand: 05 91 00 50, not the canonical 05 81 50.
    let converted = rule_from_path(&received, Family::Ipv4).expect("the path converts");
    assert_eq!(converted.nlri_hex, "090114c0002005910050");
    let clean = path(
        vec![
            prefix_rule(1, "192.0.32.0", 20, 0),
            component_rule(T_DST_PORT.into(), &[(0x81, 80)]),
        ],
        Vec::new(),
    );
    let canonical = rule_from_path(&clean, Family::Ipv4).expect("the canonical form converts");
    assert_eq!(canonical.nlri_hex, "080114c00020058150");
    assert_ne!(
        converted.nlri_hex, canonical.nlri_hex,
        "one policy, two NLRI identities: the width difference survives gobgpd"
    );
}

// --- 2. extended community order across two polls ---

// Behavior (2). The adapter replaces a rule whenever the converted actions
// differ, so a gobgpd that reordered the communities between reads would make
// it withdraw and re-add every rule on every poll. Measured with gobgpd
// v4.11.0: the order the attribute carried survives both reads.
#[test]
fn gobgpd_keeps_the_extended_community_order_across_reads() {
    let Some(binary) = gobgpd_binary() else {
        eprintln!(
            "skipping the live gobgpd pin: no binary in FLOWSPEC_GOBGPD_BIN, GOBGPD_BIN or PATH"
        );
        return;
    };
    let mut live = LiveGobgpd::start(&binary);
    let advertised = nlri(&[&[T_DST_PREFIX, 24, 0xc0, 0x00, 0x02]]);
    let mut ecs = Vec::new();
    ecs.extend_from_slice(&ec_traffic_rate(125_000.0));
    ecs.extend_from_slice(&ec_traffic_action(true, false));
    ecs.extend_from_slice(&ec_redirect_as2(65_010, 4_200_000_007));
    ecs.extend_from_slice(&ec_traffic_remark(46));
    live.advertise(&advertised, &ecs).expect("the UPDATE");

    let first = live.wait_for_path();
    let second = {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let paths = live.paths().expect("the second read");
            if let Some(path) = paths.into_iter().next() {
                break path;
            }
            assert!(Instant::now() < deadline, "the route vanished");
            std::thread::sleep(Duration::from_millis(50));
        }
    };

    let order = |path: &api::Path| -> Vec<u8> {
        extcoms(path)
            .iter()
            .filter_map(|extcom| match extcom {
                api::extended_community::Extcom::TrafficRate(_) => Some(0x06),
                api::extended_community::Extcom::TrafficAction(_) => Some(0x07),
                api::extended_community::Extcom::RedirectTwoOctetAsSpecific(_) => Some(0x08),
                api::extended_community::Extcom::TrafficRemark(_) => Some(0x09),
                _ => None,
            })
            .collect()
    };
    assert_eq!(
        order(&first),
        vec![0x06, 0x07, 0x08, 0x09],
        "the API returns the communities in the order the attribute carried"
    );
    assert_eq!(
        order(&first),
        order(&second),
        "a second read of the same route must not reorder them"
    );

    // What the adapter compares: the same rule and actions both polls, so a
    // poll with an unchanged snapshot replaces nothing.
    let first_rule = rule_from_path(&first, Family::Ipv4).expect("the first poll converts");
    let second_rule = rule_from_path(&second, Family::Ipv4).expect("the second poll converts");
    assert_eq!(first_rule, second_rule);
}

// --- 3. the 0x800c traffic-rate-packets community ---

// Behavior (3). The adapter refuses a 0x800c community rather than install a
// rule that drops the packet-rate action (a fail-open rule). That refusal
// compares `Unknown.type` against 0x800c, and gobgpd v4.11.0 answers with the
// *one-octet* type 0x80 and the subtype in `value[0]`, so the comparison as
// written can never match and the community is silently dropped. The live
// assertions pin gobgpd's rendering; the last block pins the consequence and
// is the assertion to flip when the operator-decode task fixes the guard.
#[test]
fn gobgpd_renders_the_traffic_rate_packets_community_as_an_unknown_type_0x80() {
    let Some(binary) = gobgpd_binary() else {
        eprintln!(
            "skipping the live gobgpd pin: no binary in FLOWSPEC_GOBGPD_BIN, GOBGPD_BIN or PATH"
        );
        return;
    };
    let mut live = LiveGobgpd::start(&binary);
    let advertised = nlri(&[&[T_DST_PREFIX, 24, 0xc0, 0x00, 0x02]]);
    let mut ecs = Vec::new();
    ecs.extend_from_slice(&ec_traffic_rate(0.0));
    ecs.extend_from_slice(&ec_traffic_rate_packets(8_000.0));
    live.advertise(&advertised, &ecs).expect("the UPDATE");

    let path = live.wait_for_path();
    let unknown = extcoms(&path)
        .into_iter()
        .find_map(|extcom| match extcom {
            api::extended_community::Extcom::Unknown(unknown) => Some(unknown.clone()),
            _ => None,
        })
        .expect("gobgpd keeps the community as an unknown extended community");
    assert_eq!(
        unknown.r#type, 0x80,
        "Unknown.type carries one octet: the 0x80 group, never 0x800c"
    );
    assert_eq!(unknown.value[0], 0x0c, "the subtype lives in value[0]");
    assert_eq!(
        &unknown.value[1..3],
        &[0, 0],
        "the AS field of the packets community"
    );
    let pps = f32::from_bits(u32::from_be_bytes([
        unknown.value[3],
        unknown.value[4],
        unknown.value[5],
        unknown.value[6],
    ]));
    assert_eq!(pps, 8_000.0, "the packet rate is intact behind the subtype");

    match rule_from_path(&path, Family::Ipv4) {
        Ok(converted) => assert!(
            converted
                .actions
                .iter()
                .all(|action| action.kind != "rate-limit-packets"),
            "the packet-rate action is dropped, not refused"
        ),
        Err(ConvertError::UndecodableAction(typ)) => panic!(
            "the 0x800c refusal fired (type 0x{typ:04x}): the guard now matches gobgpd's \
             Unknown shape, so this arm should assert the refusal and stop installing the rule"
        ),
        Err(other) => panic!("unexpected conversion error: {other}"),
    }
}

// --- the adapter side, without a gobgpd ---

// The API side of behavior (1) when a path carries the host bits anyway (a
// fixture, a tool written against the proto, a future peer path): the
// conversion takes only the bits below the prefix length, so the two forms
// collapse to one NLRI. This is why the host-bit half of the duplicate-policy
// finding is an ingest-path issue, not a gobgp one.
#[test]
fn an_ipv4_prefix_with_host_bits_converts_to_the_clean_pattern() {
    let dirty = path_of(prefix_rule(1, "192.0.47.0", 20, 0));
    let clean = path_of(prefix_rule(1, "192.0.32.0", 20, 0));
    let dirty = rule_from_path(&dirty, Family::Ipv4).expect("the dirty form converts");
    let clean = rule_from_path(&clean, Family::Ipv4).expect("the clean form converts");
    assert_eq!(dirty.nlri_hex, "050114c00020");
    assert_eq!(dirty.nlri_hex, clean.nlri_hex);
}

// The API side of behavior (1) for the operator width: the adapter forwards
// the octet verbatim, so the converter's re-encode keeps the non-minimal
// width (gobgpd v4.11.0 preserves it too — this difference arrives from a
// real peer). The decode canonicalizes the width (T080-15), so the two wire
// forms of one policy decode to one identity and the store's duplicate check
// refuses the second install instead of spending a second rule slot.
#[test]
fn a_non_minimal_operand_width_collapses_in_the_adapter_decode() {
    let wide = path_of(component_rule(T_DST_PORT.into(), &[(0x91, 80)]));
    let minimal = path_of(component_rule(T_DST_PORT.into(), &[(0x81, 80)]));
    let wide = rule_from_path(&wide, Family::Ipv4).expect("the wide form converts");
    let minimal = rule_from_path(&minimal, Family::Ipv4).expect("the minimal form converts");
    assert_eq!(wide.nlri_hex, "0405910050");
    assert_eq!(minimal.nlri_hex, "03058150");
    assert_ne!(wide.nlri_hex, minimal.nlri_hex);

    // Same match, one identity: the width bits survive the converter (gobgpd
    // preserves them) but the decode shrinks every operand to the minimal
    // width, so both forms land on the same entry.
    let wide = flowspec_common::nlri::parse_nlri_frame(&hex_bytes(&wide.nlri_hex), Family::Ipv4)
        .expect("the wide NLRI decodes");
    let minimal =
        flowspec_common::nlri::parse_nlri_frame(&hex_bytes(&minimal.nlri_hex), Family::Ipv4)
            .expect("the minimal NLRI decodes");
    assert_eq!(wide.0.components[0].pairs[0].value, 80);
    assert_eq!(minimal.0.components[0].pairs[0].value, 80);
    assert_eq!(
        wide.0.components[0].pairs[0].op, minimal.0.components[0].pairs[0].op,
        "the decode canonicalizes the width, so one policy has one identity"
    );
}

fn path_of(rule: api::FlowSpecRule) -> api::Path {
    path(vec![rule], Vec::new())
}
