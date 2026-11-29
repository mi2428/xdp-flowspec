mod udp;

use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::process::ExitCode;
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use clap::Parser;
use flowspec_qa::{
    build_encap_ipv4_udp_frame, build_ipv4_icmp_packet, build_ipv4_tcp_packet,
    build_ipv4_udp_fragments, build_ipv4_udp_packet, build_ipv6_icmp_packet,
    build_ipv6_tail_fragment, build_ipv6_tcp_packet, build_ipv6_udp_fragments,
    build_ipv6_udp_packet, build_ipv6_udp_packet_chain, build_ipv6_udp_packet_ext,
    icmp_type_after_ipv4, icmp_type_after_ipv6, packet_interval, reached_expect, tos_text, verdict,
    Cli, Command, ForgeSendArgs, FragMode, FragSendArgs, IcmpRecvArgs, IcmpSendArgs, Raw6SendArgs,
    RawSendArgs, RecvArgs, SendArgs, TcpSendArgs, FRAG6_ID_BASE, FRAG_ID_BASE, RAW_NOP_OPTIONS,
    RAW_SOURCE_PORT,
};

use crate::udp::{Datagram, IcmpReceiver, L2Socket, RawSocket, Receiver};

const MAX_DATAGRAM: usize = 65_536;
const PAYLOAD_BYTE: u8 = 0x5a;

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(&cli.command) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("flowspec-qa: {err:#}");
            ExitCode::FAILURE
        }
    }
}

fn run(command: &Command) -> Result<()> {
    match command {
        Command::Send(args) => send(args),
        Command::Recv(args) => recv(args),
        Command::RawSend(args) => raw_send(args),
        Command::IcmpSend(args) => icmp_send(args),
        Command::IcmpRecv(args) => icmp_recv(args),
        Command::TcpSend(args) => tcp_send(args),
        Command::FragSend(args) => frag_send(args),
        Command::Raw6Send(args) => raw6_send(args),
        Command::ForgeSend(args) => forge_send(args),
    }
}

/// Send `count` datagrams at `interval`, handing each index to `emit`.
fn paced(count: u64, interval: Duration, mut emit: impl FnMut(u64) -> Result<()>) -> Result<()> {
    let start = Instant::now();
    for index in 0..count {
        let due = interval.mul_f64(index as f64);
        let elapsed = start.elapsed();
        if due > elapsed {
            thread::sleep(due - elapsed);
        }
        emit(index)?;
    }
    Ok(())
}

fn raw_send(args: &RawSendArgs) -> Result<()> {
    let (src, dst) = match (args.bind, args.dst) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => (src, dst),
        _ => bail!("raw-send requires IPv4 source and destination addresses"),
    };
    if args.size == 0 {
        bail!("--size must be at least 1");
    }
    let interval = packet_interval(args.pps).map_err(|err| anyhow!(err))?;
    let payload = vec![PAYLOAD_BYTE; args.size];
    let packet = build_ipv4_udp_packet(
        src,
        dst,
        RAW_SOURCE_PORT,
        args.port,
        &RAW_NOP_OPTIONS,
        args.flags,
        &payload,
    )
    .map_err(|err| anyhow!(err))?;
    let socket = RawSocket::ipv4_hdrincl()?;
    paced(args.count, interval, |index| {
        socket
            .send_to(&packet, dst)
            .with_context(|| format!("sending raw datagram {index} to {dst}"))
    })?;
    println!(
        "RAWSEND count={} dst={dst} ihl=6 sport={} dport={} flags=0x{:02x}",
        args.count, RAW_SOURCE_PORT, args.port, args.flags
    );
    Ok(())
}

fn icmp_send(args: &IcmpSendArgs) -> Result<()> {
    match (args.bind, args.dst) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => icmp4_send(src, dst, args),
        (IpAddr::V6(src), IpAddr::V6(dst)) => icmp6_send(src, dst, args),
        _ => bail!("icmp-send requires a source and a destination of the same family"),
    }
}

fn icmp4_send(src: std::net::Ipv4Addr, dst: std::net::Ipv4Addr, args: &IcmpSendArgs) -> Result<()> {
    let interval = packet_interval(args.pps).map_err(|err| anyhow!(err))?;
    let payload = vec![PAYLOAD_BYTE; 16];
    let packet = build_ipv4_icmp_packet(src, dst, args.r#type, args.code, &payload)
        .map_err(|err| anyhow!(err))?;
    let socket = RawSocket::ipv4_hdrincl()?;
    paced(args.count, interval, |index| {
        socket
            .send_to(&packet, dst)
            .with_context(|| format!("sending ICMP datagram {index} to {dst}"))
    })?;
    println!(
        "ICMPSEND count={} dst={dst} type=0x{:02x} code=0x{:02x}",
        args.count, args.r#type, args.code
    );
    Ok(())
}

fn icmp6_send(src: std::net::Ipv6Addr, dst: std::net::Ipv6Addr, args: &IcmpSendArgs) -> Result<()> {
    let interval = packet_interval(args.pps).map_err(|err| anyhow!(err))?;
    let payload = vec![PAYLOAD_BYTE; 16];
    let packet = build_ipv6_icmp_packet(src, dst, args.r#type, args.code, &payload)
        .map_err(|err| anyhow!(err))?;
    let socket = RawSocket::ipv6_hdrincl()?;
    paced(args.count, interval, |index| {
        socket
            .send_to6(&packet, dst)
            .with_context(|| format!("sending ICMPv6 datagram {index} to {dst}"))
    })?;
    println!(
        "ICMPSEND6 count={} dst={dst} type=0x{:02x} code=0x{:02x}",
        args.count, args.r#type, args.code
    );
    Ok(())
}

fn icmp_recv(args: &IcmpRecvArgs) -> Result<()> {
    let timeout = Duration::try_from_secs_f64(args.timeout)
        .with_context(|| format!("--timeout {} is not a usable duration", args.timeout))?;
    if timeout.is_zero() {
        bail!("--timeout must be greater than zero");
    }
    let bind = args.bind;
    // The switch decides which raw socket to open; the family also decides how
    // an arriving datagram is attributed, because only the IPv4 socket hands
    // the IP header up in front of the ICMP header.
    let ipv6 = bind.is_ipv6();
    let receiver = match bind {
        IpAddr::V4(bind) => IcmpReceiver::bind(bind, timeout)?,
        IpAddr::V6(bind) => IcmpReceiver::bind6(bind, timeout)?,
    };
    let mut buffer = vec![0u8; MAX_DATAGRAM];
    let mut count = 0u64;
    let mut first_type: Option<u8> = None;
    loop {
        match receiver.recv(&mut buffer)? {
            None => break,
            Some(received) => {
                let datagram = &buffer[..received];
                let icmp_type = if ipv6 {
                    icmp_type_after_ipv6(datagram)
                } else {
                    icmp_type_after_ipv4(datagram)
                };
                if let Some(icmp_type) = icmp_type {
                    // A type filter keeps the count to the flow under test: the
                    // stack also passes up every other ICMP type it is handed
                    // (an ICMPv6 host receives neighbour discovery), and a
                    // zero-expectation leg must not read those as a leak.
                    if args.r#type.is_none_or(|want| want == icmp_type) {
                        count += 1;
                        if first_type.is_none() {
                            first_type = Some(icmp_type);
                        }
                    }
                }
                if reached_expect(count, Some(args.expect)) {
                    break;
                }
            }
        }
    }
    println!(
        "ICMPRECV count={count} type_first={}",
        first_type.map_or_else(|| "--".to_string(), |t| format!("0x{t:02x}"))
    );
    if !verdict(count, Some(args.expect)) {
        bail!("expected {} ICMP datagrams, received {count}", args.expect);
    }
    Ok(())
}

fn tcp_send(args: &TcpSendArgs) -> Result<()> {
    match (args.bind, args.dst) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => tcp4_send(src, dst, args),
        (IpAddr::V6(src), IpAddr::V6(dst)) => tcp6_send(src, dst, args),
        _ => bail!("tcp-send requires a source and a destination of the same family"),
    }
}

fn tcp4_send(src: std::net::Ipv4Addr, dst: std::net::Ipv4Addr, args: &TcpSendArgs) -> Result<()> {
    let interval = packet_interval(args.pps).map_err(|err| anyhow!(err))?;
    let payload = vec![PAYLOAD_BYTE; 16];
    let packet = build_ipv4_tcp_packet(src, dst, RAW_SOURCE_PORT, args.port, args.flags, &payload)
        .map_err(|err| anyhow!(err))?;
    let socket = RawSocket::ipv4_hdrincl()?;
    paced(args.count, interval, |index| {
        socket
            .send_to(&packet, dst)
            .with_context(|| format!("sending TCP datagram {index} to {dst}"))
    })?;
    println!(
        "TCPSEND count={} dst={dst} sport={} dport={} flags=0x{:02x}",
        args.count, RAW_SOURCE_PORT, args.port, args.flags
    );
    Ok(())
}

fn tcp6_send(src: std::net::Ipv6Addr, dst: std::net::Ipv6Addr, args: &TcpSendArgs) -> Result<()> {
    let interval = packet_interval(args.pps).map_err(|err| anyhow!(err))?;
    let payload = vec![PAYLOAD_BYTE; 16];
    let packet = build_ipv6_tcp_packet(src, dst, RAW_SOURCE_PORT, args.port, args.flags, &payload)
        .map_err(|err| anyhow!(err))?;
    let socket = RawSocket::ipv6_hdrincl()?;
    paced(args.count, interval, |index| {
        socket
            .send_to6(&packet, dst)
            .with_context(|| format!("sending TCPv6 datagram {index} to {dst}"))
    })?;
    println!(
        "TCPSEND6 count={} dst={dst} sport={} dport={} flags=0x{:02x}",
        args.count, RAW_SOURCE_PORT, args.port, args.flags
    );
    Ok(())
}

fn frag_send(args: &FragSendArgs) -> Result<()> {
    let interval = packet_interval(args.pps).map_err(|err| anyhow!(err))?;
    let (src, dst) = match (args.bind, args.dst) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => (src, dst),
        (IpAddr::V6(src), IpAddr::V6(dst)) => return frag6_send(src, dst, args, interval),
        _ => bail!("frag-send requires a source and a destination of the same family"),
    };
    let payload = vec![PAYLOAD_BYTE; 32];
    let socket = RawSocket::ipv4_hdrincl()?;
    if args.mode != FragMode::Pair {
        bail!("frag-send --mode tail is IPv6 only");
    }
    paced(args.count, interval, |index| {
        // The identification is unique per invocation, not per process: the
        // kernel's reassembly key is (src, dst, protocol, identification) and
        // never the ports, so a fragment that outlives its scenario (one half
        // of a pair dropped by a rule, the other half queued in the guest)
        // completes a later scenario's datagram and the receiver counts a
        // delivery the data plane dropped. The destination port strides the
        // base by 16 slots, so two invocations' identification ranges stay
        // disjoint for fragment counts up to 16 within one 4096-port block.
        let identification_base = FRAG_ID_BASE.wrapping_add(args.port << 4);
        let (first, second) = build_ipv4_udp_fragments(
            src,
            dst,
            RAW_SOURCE_PORT,
            args.port,
            identification_base.wrapping_add(index as u16),
            &payload,
        )
        .map_err(|err| anyhow!(err))
        .with_context(|| format!("building fragment pair {index}"))?;
        socket
            .send_to(&first, dst)
            .with_context(|| format!("sending fragment 1 of pair {index} to {dst}"))?;
        socket
            .send_to(&second, dst)
            .with_context(|| format!("sending fragment 2 of pair {index} to {dst}"))
    })?;
    println!(
        "FRAGSEND count={} pairs=2 dst={dst} sport={} dport={}",
        args.count, RAW_SOURCE_PORT, args.port
    );
    Ok(())
}

fn frag6_send(
    src: std::net::Ipv6Addr,
    dst: std::net::Ipv6Addr,
    args: &FragSendArgs,
    interval: Duration,
) -> Result<()> {
    let payload = vec![PAYLOAD_BYTE; 32];
    let socket = RawSocket::ipv6_hdrincl()?;
    let mut sent = 0u64;
    paced(args.count, interval, |index| {
        // The same per-invocation identification rule as the IPv4 sender: the
        // reassembly key ignores the ports, so the base strides the
        // destination port by 16 slots and no two invocations share an
        // identification (the 32-bit v6 field makes the disjointness total).
        let identification = FRAG6_ID_BASE
            .wrapping_add(u32::from(args.port) << 4)
            .wrapping_add(index as u32);
        match args.mode {
            FragMode::Pair => {
                let (first, second) = build_ipv6_udp_fragments(
                    src,
                    dst,
                    RAW_SOURCE_PORT,
                    args.port,
                    identification,
                    &payload,
                )
                .map_err(|err| anyhow!(err))
                .with_context(|| format!("building IPv6 fragment pair {index}"))?;
                socket
                    .send_to6(&first, dst)
                    .with_context(|| format!("sending IPv6 fragment 1 of pair {index} to {dst}"))?;
                sent += 1;
                socket
                    .send_to6(&second, dst)
                    .with_context(|| format!("sending IPv6 fragment 2 of pair {index} to {dst}"))?;
                sent += 1;
                Ok(())
            }
            FragMode::Tail => {
                let tail =
                    build_ipv6_tail_fragment(src, dst, args.inner_next, identification, &payload);
                socket
                    .send_to6(&tail, dst)
                    .with_context(|| format!("sending IPv6 non-first fragment {index} to {dst}"))?;
                sent += 1;
                Ok(())
            }
        }
    })?;
    println!(
        "FRAGSEND6 count={} fragments={sent} mode={:?} inner_next={} dst={dst} sport={} dport={}",
        args.count, args.mode, args.inner_next, RAW_SOURCE_PORT, args.port
    );
    Ok(())
}

fn raw6_send(args: &Raw6SendArgs) -> Result<()> {
    let (src, dst) = match (args.bind, args.dst) {
        (IpAddr::V6(src), IpAddr::V6(dst)) => (src, dst),
        _ => bail!("raw6-send requires IPv6 source and destination addresses"),
    };
    let interval = packet_interval(args.pps).map_err(|err| anyhow!(err))?;
    let payload = vec![PAYLOAD_BYTE; 24];
    let packet = match (args.ext_hdr, args.dst_chain) {
        (_, Some(chain)) => {
            build_ipv6_udp_packet_chain(src, dst, RAW_SOURCE_PORT, args.port, chain, &payload)
        }
        (true, None) => build_ipv6_udp_packet_ext(
            src,
            dst,
            RAW_SOURCE_PORT,
            args.port,
            args.flow_label,
            &payload,
        ),
        (false, None) => build_ipv6_udp_packet(
            src,
            dst,
            RAW_SOURCE_PORT,
            args.port,
            args.flow_label,
            &payload,
        ),
    }
    .map_err(|err| anyhow!(err))?;
    let socket = RawSocket::ipv6_hdrincl()?;
    paced(args.count, interval, |index| {
        socket
            .send_to6(&packet, dst)
            .with_context(|| format!("sending raw IPv6 datagram {index} to {dst}"))
    })?;
    println!(
        "RAW6SEND count={} dst={dst} sport={} dport={} flow_label=0x{:05x} ext_hdr={} dst_chain={}",
        args.count,
        RAW_SOURCE_PORT,
        args.port,
        args.flow_label,
        args.ext_hdr,
        args.dst_chain
            .map_or("none".to_owned(), |chain| chain.to_string())
    );
    Ok(())
}

fn forge_send(args: &ForgeSendArgs) -> Result<()> {
    if args.size == 0 {
        bail!("--size must be at least 1");
    }
    if let Some(cpu) = args.cpu {
        pin_to_cpu(cpu)?;
    }
    let interval = packet_interval(args.pps).map_err(|err| anyhow!(err))?;
    let payload = vec![PAYLOAD_BYTE; args.size];
    let frame = build_encap_ipv4_udp_frame(
        args.encap,
        args.bind,
        args.dst,
        RAW_SOURCE_PORT,
        args.port,
        &payload,
    )
    .map_err(|err| anyhow!(err))?;
    let socket = L2Socket::bind(&args.iface)?;
    let mut egress_dropped = 0u64;
    paced(args.count, interval, |index| {
        match socket.send(&frame) {
            Ok(()) => Ok(()),
            // A tc egress filter that returns SHOT consumes the frame before the
            // qdisc, and the kernel reports that consume to the AF_PACKET sender
            // as ENOBUFS (dev_queue_xmit returns NET_XMIT_DROP). That is exactly
            // the data-plane outcome a drop rule is meant to produce, not a send
            // failure, so the frame counts as delivered to the hook and the
            // caller's counter assertion decides whether it was classified.
            Err(err) if is_egress_drop(&err) => {
                egress_dropped += 1;
                Ok(())
            }
            Err(err) => {
                Err(err).with_context(|| format!("sending forged frame {index} on {}", args.iface))
            }
        }
    })?;
    println!(
        "FORGESEND count={} egress_dropped={egress_dropped} iface={} encap={:?} dst={} sport={} dport={}",
        args.count, args.iface, args.encap, args.dst, RAW_SOURCE_PORT, args.port
    );
    Ok(())
}

/// True when the send was consumed by a tc egress drop, which the kernel
/// surfaces as ENOBUFS on an AF_PACKET sender.
fn is_egress_drop(err: &anyhow::Error) -> bool {
    err.root_cause()
        .downcast_ref::<std::io::Error>()
        .and_then(std::io::Error::raw_os_error)
        == Some(libc::ENOBUFS)
}

/// Pins the calling thread to one guest CPU. The policer's token buckets are
/// per-CPU, and a sender the scheduler migrates between vCPUs grants a fresh
/// burst on every hop, so the modelled-window scenarios pin their traffic.
fn pin_to_cpu(cpu: usize) -> Result<()> {
    let mut set: libc::cpu_set_t = unsafe { std::mem::zeroed() };
    // SAFETY: `set` is a fully initialised cpu_set_t and CPU_SET's index is
    // bounds-checked by the caller against the runtime CPU count.
    unsafe {
        libc::CPU_ZERO(&mut set);
        if cpu >= libc::CPU_SETSIZE as usize {
            bail!("--cpu {cpu} exceeds the CPU_SETSIZE bound");
        }
        libc::CPU_SET(cpu, &mut set);
        let rc = libc::sched_setaffinity(0, std::mem::size_of_val(&set), &set);
        if rc != 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("pinning the sender to cpu {cpu}"));
        }
    }
    Ok(())
}

/// The measured window of a paced send: the wall time its loop ran and the
/// rate that window actually delivered. The `send` command prints this as its
/// `SENDCLOCK` line so a scenario divides its counter by the elapsed time it
/// measured instead of the nominal count/pps; a sub-millisecond send reports
/// one millisecond rather than dividing by zero.
fn send_clock(count: u64, elapsed: Duration) -> (u64, u64) {
    let elapsed_ms = u64::try_from(elapsed.as_millis())
        .unwrap_or(u64::MAX)
        .max(1);
    (elapsed_ms, count.saturating_mul(1000) / elapsed_ms)
}

fn send(args: &SendArgs) -> Result<()> {
    if args.size == 0 {
        bail!("--size must be at least 1");
    }
    if let Some(cpu) = args.cpu {
        pin_to_cpu(cpu)?;
    }
    let interval = packet_interval(args.pps).map_err(|err| anyhow!(err))?;
    let bind = args.bind.unwrap_or_else(|| udp::wildcard(args.dst));
    let socket = UdpSocket::bind(SocketAddr::new(bind, 0))
        .with_context(|| format!("binding the source address {bind}"))?;
    if let Some(tos) = args.tos {
        udp::set_tos(&socket, args.dst.is_ipv6(), tos)?;
    }
    let destination = SocketAddr::new(args.dst, args.port);
    let payload = vec![PAYLOAD_BYTE; args.size];
    let start = Instant::now();
    for index in 0..args.count {
        let due = interval.mul_f64(index as f64);
        let elapsed = start.elapsed();
        if due > elapsed {
            thread::sleep(due - elapsed);
        }
        socket
            .send_to(&payload, destination)
            .with_context(|| format!("sending datagram {index} to {destination}"))?;
    }
    let (elapsed_ms, achieved_pps) = send_clock(args.count, start.elapsed());
    println!(
        "SEND count={} dst={destination} size={} pps={}",
        args.count, args.size, args.pps
    );
    // The window the paced loop actually ran is the receipt's divisor: the
    // configured pps is only the target, and a sender that fell behind still
    // delivers every datagram and would otherwise inflate the measured rate.
    println!("SENDCLOCK elapsed_ms={elapsed_ms} achieved_pps={achieved_pps}");
    Ok(())
}

fn recv(args: &RecvArgs) -> Result<()> {
    let timeout = Duration::try_from_secs_f64(args.timeout)
        .with_context(|| format!("--timeout {} is not a usable duration", args.timeout))?;
    if timeout.is_zero() {
        bail!("--timeout must be greater than zero");
    }
    let bind = args.bind.unwrap_or(IpAddr::from([0, 0, 0, 0]));
    let receiver = Receiver::bind(bind, args.port, timeout)?;
    let mut buffer = vec![0u8; MAX_DATAGRAM];
    let mut count = 0u64;
    let mut first = None;
    let mut first_ifindex = None;
    let mut tos_set = false;
    loop {
        match receiver.recv(&mut buffer)? {
            Datagram::TimedOut => break,
            Datagram::Received { tos, ifindex } => {
                count += 1;
                tos_set |= tos.is_some();
                if first.is_none() {
                    first = Some(tos.unwrap_or(0));
                    first_ifindex = ifindex;
                }
                if reached_expect(count, args.expect) {
                    break;
                }
            }
        }
    }
    println!(
        "RECV count={count} tos_first={} tos_set={tos_set} in_ifindex={}",
        tos_text(first.unwrap_or(0)),
        first_ifindex.map_or_else(String::new, |index| index.to_string())
    );
    if !verdict(count, args.expect) {
        bail!(
            "expected {} datagrams, received {count}",
            args.expect.unwrap_or(0)
        );
    }
    Ok(())
}

#[cfg(test)]
mod pin_tests {
    use super::pin_to_cpu;

    #[test]
    fn pinning_to_cpu_zero_succeeds_on_a_running_host() {
        pin_to_cpu(0).expect("cpu 0 exists on any host");
    }

    #[test]
    fn pinning_beyond_cpusetsize_is_rejected() {
        // CPU_SETSIZE is 1024 in glibc and the musl the guest uses; a CPU
        // index at the bound must be refused, not silently mis-masked.
        assert!(pin_to_cpu(usize::MAX).is_err());
    }
}

#[cfg(test)]
mod send_clock_tests {
    use super::send_clock;
    use std::time::Duration;

    #[test]
    fn the_rate_divides_the_count_by_the_measured_window() {
        // The nominal 500,000 at 100,000 pps is 5 s; the measured window is
        // what the scenario divides by, so it must reproduce the rate here.
        assert_eq!(
            send_clock(500_000, Duration::from_millis(5_000)),
            (5_000, 100_000)
        );
    }

    #[test]
    fn a_sender_that_fell_behind_reports_the_rate_it_offered() {
        // A run that needs 10 s still delivers all 500,000 datagrams; the
        // receipt must say 50,000 pps, not the configured 100,000, or the
        // published walk rate would be inflated by 10 s / 5 s.
        assert_eq!(
            send_clock(500_000, Duration::from_millis(10_000)),
            (10_000, 50_000)
        );
    }

    #[test]
    fn a_sub_millisecond_window_does_not_divide_by_zero() {
        assert_eq!(send_clock(1, Duration::ZERO), (1, 1_000));
    }
}
