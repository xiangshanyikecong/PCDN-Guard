use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::time::{Duration, Instant};

use super::{etw, nic, procs, tables};

/// Everything one measurement window says about a single process. Rates are bytes/second.
#[derive(Debug, Default)]
pub struct ProcStat {
    pub pid: u32,
    /// Creation time of the process these numbers belong to; 0 when it could not be read.
    /// PIDs are recycled, so this is what stops one process's streak, throttle or block
    /// from landing on the unrelated process that inherits the number.
    pub created: u64,
    pub name: String,
    pub image: String,
    pub tcp_up: f64,
    pub tcp_down: f64,
    pub tcp_up_local: f64,
    pub tcp_est: usize,
    pub tcp_listen: usize,
    pub udp_socks: usize,
    pub opens: u64,
    pub closes: u64,
    /// Distinct UDP sockets held on non-loopback addresses. No kernel event names a UDP
    /// peer, so this is the observable stand-in for the fan-out signature of a P2P node:
    /// a player holds one or two, a CDN edge node holds dozens.
    pub udp_fanout: usize,
    pub tcp_peers: usize,
    /// Uplink the TCP channel could not account for, spread over UDP-heavy processes.
    pub udp_est_up: f64,
    /// The process was gone by the time the socket tables were read: its numbers are real
    /// but the name is not, so nothing may be persisted against this pid.
    pub gone: bool,
    /// The window's byte counters could not be tied to the process holding this pid now: either
    /// the pid was first observed in this window, or its creation stamp moved. Those bytes stay in
    /// the aggregate totals, where they keep the residual honest, and never in a row that an
    /// action could be taken from.
    pub unproven: bool,
    pub peers: Vec<(IpAddr, u16)>,
}

impl ProcStat {
    /// Best-effort total upload this process puts on the wire.
    pub fn up(&self) -> f64 {
        self.tcp_up + self.udp_est_up
    }
}

#[derive(Debug)]
pub struct Snapshot {
    pub secs: f64,
    pub uplink: String,
    pub nic_up: f64,
    pub nic_down: f64,
    pub tcp_up_total: f64,
    /// TCP bytes moved by a pid this window could not be tied to one process instance. They are
    /// inside `tcp_up_total` — dropping them there would hand the same traffic to the residual and
    /// then to whoever happens to hold a UDP socket.
    pub unproven_up: f64,
    /// NIC minus attributed TCP: QUIC/UDP, tunnel and frame overhead all hide here.
    pub unattributed_up: f64,
    pub procs: Vec<ProcStat>,
    pub etw_ok: bool,
    /// Why the kernel trace is not delivering byte counts, when it is not. A pump that never
    /// attached leaves the run measuring rates from NIC counters alone, and the operator has to
    /// be able to tell that apart from a quiet link.
    pub etw_err: Option<String>,
}

pub struct Sampler {
    session: etw::Session,
    last_nic: Vec<nic::Iface>,
    uplink: Option<u32>,
    gen: HashMap<u32, u64>,
    last: Instant,
}

/// Whether one window's byte counters may be charged to the process holding the pid right now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Attribution {
    /// The same creation stamp was observed when the counters started and when they ended.
    Verified,
    /// First sighting of the pid, a different stamp, or no readable stamp now: the traffic came
    /// from an identity this window cannot name.
    Unproven,
}

/// Classify every pid that produced traffic or flows this window.
///
/// `prev` is the stamp read at the end of the *previous* window — the closest observation of who
/// owned the pid when this window's bytes started — and `names` is the stamp read before the socket
/// tables. Both must exist and agree for the bytes to be enforceable evidence. A pid seen for the
/// first time is `Unproven` even though nothing contradicts it: a sender that exited and had its
/// pid reused before the first snapshot would otherwise donate its bytes to the replacement, and
/// the replacement's own stamp is exactly what the next window would then confirm.
pub fn attribution(
    pids: impl Iterator<Item = u32>,
    prev: &HashMap<u32, u64>,
    names: &HashMap<u32, procs::ProcInfo>,
) -> HashMap<u32, Attribution> {
    pids.map(|p| {
        let before = prev.get(&p).copied().unwrap_or(0);
        let now = names.get(&p).map(|i| i.created).unwrap_or(0);
        let verdict = if before != 0 && before == now {
            Attribution::Verified
        } else {
            Attribution::Unproven
        };
        (p, verdict)
    })
    .collect()
}

/// Split one window's byte counters into enforceable rows and the totals they came from.
///
/// Returns `(rows, tcp_up_total, unproven_up)`. The total covers *every* pid: dropping an
/// unproven process from it as well would make its traffic look like unattributed residual and
/// hand it to whichever process happens to hold idle UDP sockets — the misattribution the identity
/// check exists to stop, arriving by another route.
fn attribute(
    delta: &HashMap<u32, etw::PidBytes>,
    kind: &HashMap<u32, Attribution>,
    secs: f64,
) -> (Vec<ProcStat>, f64, f64) {
    let mut rows = Vec::new();
    let mut total = 0.0;
    let mut unproven = 0.0;
    for (pid, d) in delta {
        let bytes = d.up as f64 / secs;
        total += bytes;
        if kind.get(pid).copied() != Some(Attribution::Verified) {
            unproven += bytes;
            continue;
        }
        rows.push(ProcStat {
            pid: *pid,
            tcp_up: bytes,
            tcp_down: d.down as f64 / secs,
            tcp_up_local: d.up_local as f64 / secs,
            opens: d.opens,
            closes: d.closes,
            ..Default::default()
        });
    }
    (rows, total, unproven)
}

/// Whether a non-outbound TCP row is a *reachable* listener. A socket bound to loopback has no way
/// in from the wire, so counting it as a public open is six points of evidence the process never
/// offered — enough on its own to move a named uploader from throttle to block.
fn public_listener(local: IpAddr, state: u32) -> bool {
    state == tables::TCP_LISTEN && !local.is_loopback()
}

impl Sampler {
    /// Needs elevation: the kernel session that makes TCPIP publish byte counts is admin-only.
    /// A session that starts but cannot be read is an error for the same reason: every rate this
    /// sampler reports would come from NIC counters, and the caller has to know that.
    pub fn start() -> anyhow::Result<Self> {
        let mut session = etw::start("sampler", false)?;
        session.pump()?;
        let last_nic = nic::snapshot()?;
        let uplink = nic::primary_uplink(&last_nic);
        Ok(Self {
            session,
            last_nic,
            uplink,
            gen: HashMap::new(),
            last: Instant::now(),
        })
    }

    /// Block for `window`, then fold ETW byte counts, NIC deltas and the socket tables together.
    pub fn sample(&mut self, window: f64) -> Snapshot {
        std::thread::sleep(Duration::from_secs_f64(window));
        self.tick(window)
    }

    pub fn tick(&mut self, window: f64) -> Snapshot {
        let secs = self.last.elapsed().as_secs_f64().max(window * 0.5);
        self.last = Instant::now();

        let ifaces = nic::snapshot().unwrap_or_default();
        let mut up_delta: HashMap<u32, u64> = HashMap::new();
        let mut down_delta: HashMap<u32, u64> = HashMap::new();
        for x in &ifaces {
            let Some(prev) = self.last_nic.iter().find(|y| y.index == x.index) else {
                continue;
            };
            up_delta.insert(x.index, x.out_octets.saturating_sub(prev.out_octets));
            down_delta.insert(x.index, x.in_octets.saturating_sub(prev.in_octets));
        }
        // Re-evaluated every window, never cached: unplugging the cable, enabling a VPN or a
        // new filter binding changes which adapter is the uplink, and a stale index reports
        // zero uplink traffic forever while the counters keep moving elsewhere.
        self.uplink = nic::select_uplink(&ifaces, &up_delta);
        let nic_up = self
            .uplink
            .and_then(|i| up_delta.get(&i).copied())
            .unwrap_or(0) as f64
            / secs;
        let nic_down = self
            .uplink
            .and_then(|i| down_delta.get(&i).copied())
            .unwrap_or(0) as f64
            / secs;
        let uplink_name = ifaces
            .iter()
            .find(|x| self.uplink == Some(x.index))
            .map(|x| format!("{} {}", x.index, x.alias))
            .unwrap_or_else(|| "?".into());
        self.last_nic = ifaces;

        let delta = etw::take_delta();
        let flows = etw::take_flows();
        let conns = tables::all();
        let names = procs::snapshot();

        // A pid whose identity this window cannot name: its bytes belong to the aggregate, never
        // to a process an action could be taken against. The socket tables are read now, so their
        // rows do describe whoever holds the pid — but they must not absorb the UDP estimate
        // either, or a replacement inherits the residual its predecessor caused.
        let kind = attribution(
            delta
                .keys()
                .copied()
                .chain(flows.iter().map(|f| f.pid))
                .chain(conns.iter().map(|c| c.pid)),
            &self.gen,
            &names,
        );

        let mut stats: HashMap<u32, ProcStat> = HashMap::new();
        let (rows, tcp_up_total, unproven_up) = attribute(&delta, &kind, secs);
        for s in rows {
            stats.insert(s.pid, s);
        }
        let mut udp_socks: HashMap<u32, HashSet<String>> = HashMap::new();
        let mut tcp_peers: HashMap<u32, HashSet<String>> = HashMap::new();
        for c in &conns {
            let s = stats.entry(c.pid).or_default();
            s.pid = c.pid;
            match c.proto {
                tables::Proto::Udp => {
                    // The UDP endpoint table carries no remote column, so the old "is the
                    // peer off-host" test rejected every one of its rows and datagram traffic
                    // went unattributed. A socket bound to loopback cannot reach the wire;
                    // anything else — including a wildcard bind — can.
                    if c.local.is_loopback() {
                        continue;
                    }
                    s.udp_socks += 1;
                    udp_socks
                        .entry(c.pid)
                        .or_default()
                        .insert(format!("{}:{}", c.local, c.local_port));
                }
                tables::Proto::Tcp => {
                    let outbound = c
                        .remote
                        .is_some_and(|r| !r.is_unspecified() && !r.is_loopback());
                    if !outbound {
                        if public_listener(c.local, c.state) {
                            s.tcp_listen += 1;
                        }
                        continue;
                    }
                    if c.state == tables::TCP_ESTABLISHED {
                        s.tcp_est += 1;
                    }
                    if let Some(r) = c.remote {
                        tcp_peers
                            .entry(c.pid)
                            .or_default()
                            .insert(format!("{r}:{}", c.remote_port));
                    }
                }
            }
        }
        for f in &flows {
            if kind.get(&f.pid).copied() != Some(Attribution::Verified) {
                continue;
            }
            let Some(ip) = f.remote else { continue };
            if ip.is_loopback() {
                continue;
            }
            let s = stats.entry(f.pid).or_default();
            s.pid = f.pid;
            if s.peers.len() < 6 && !s.peers.contains(&(ip, f.remote_port)) {
                s.peers.push((ip, f.remote_port));
            }
        }
        for (pid, st) in stats.iter_mut() {
            st.udp_fanout = udp_socks.get(pid).map(|s| s.len()).unwrap_or(0);
            st.tcp_peers = tcp_peers.get(pid).map(|s| s.len()).unwrap_or(0);
            st.unproven = kind.get(pid).copied() != Some(Attribution::Verified);
            match names.get(pid) {
                Some(p) => {
                    st.name.clone_from(&p.name);
                    st.image.clone_from(&p.image);
                    st.created = p.created;
                }
                None => st.gone = true,
            }
        }

        let mut unattributed = (nic_up - tcp_up_total).max(0.0);
        // Only trust the residual when the uplink really carried the traffic we counted.
        let residual_sane = tcp_up_total <= nic_up * 1.25;
        if !residual_sane {
            unattributed = 0.0;
        }
        let weight: HashMap<u32, f64> = stats
            .iter()
            .filter(|(_, s)| s.udp_fanout > 0 && !s.unproven)
            .map(|(p, s)| (*p, s.udp_fanout as f64 + 0.25 * s.udp_socks as f64))
            .collect();
        let wsum: f64 = weight.values().sum();
        if wsum > 0.0 {
            for (pid, w) in weight {
                if let Some(s) = stats.get_mut(&pid) {
                    s.udp_est_up = unattributed * w / wsum;
                }
            }
        }

        let mut procs: Vec<ProcStat> = stats.into_values().collect();
        procs.sort_by(|a, b| {
            b.up()
                .partial_cmp(&a.up())
                .unwrap_or(std::cmp::Ordering::Equal)
        });

        // Whatever the kernel queue still holds for a pid this window could not name was written
        // by whoever owned it before the snapshot, not by the process whose stamp is in `names`.
        // Adopt the new stamp only after throwing those counts away, otherwise the replacement
        // opens its first verified window already carrying its predecessor's traffic.
        let ambiguous: Vec<u32> = kind
            .iter()
            .filter(|(_, a)| **a == Attribution::Unproven)
            .map(|(p, _)| *p)
            .collect();
        if !ambiguous.is_empty() {
            etw::forget_pids(&ambiguous);
        }

        self.gen = names
            .iter()
            .map(|(p, i)| (*p, i.created))
            .filter(|(_, c)| *c != 0)
            .collect();

        Snapshot {
            secs,
            uplink: uplink_name,
            nic_up,
            nic_down,
            tcp_up_total,
            unproven_up,
            unattributed_up: unattributed,
            procs,
            etw_ok: !delta.is_empty() || tcp_up_total > 0.0,
            etw_err: etw::pump_error(),
        }
    }
}

impl Drop for Sampler {
    fn drop(&mut self) {
        self.session.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn iface(index: u32, alias: &str, out: u64) -> nic::Iface {
        nic::Iface {
            index,
            alias: alias.into(),
            description: String::new(),
            if_type: 6,
            oper_up: true,
            in_octets: 0,
            out_octets: out,
            tx_link_bps: 1_000_000_000,
            flags: 1 << 5,
        }
    }

    fn pid_bytes(up: u64, down: u64) -> etw::PidBytes {
        etw::PidBytes {
            up,
            down,
            ..Default::default()
        }
    }

    fn proc(pid: u32, created: u64) -> procs::ProcInfo {
        procs::ProcInfo {
            pid,
            created,
            ..Default::default()
        }
    }

    /// The first window a pid appears in has nothing to compare its stamp against, and a sender
    /// that exited just before the snapshot leaves its bytes on whatever process inherited the
    /// number. Those bytes are counted, never charged.
    #[test]
    fn a_first_sighting_is_not_evidence() {
        let prev: HashMap<u32, u64> = HashMap::new();
        let mut names: HashMap<u32, procs::ProcInfo> = HashMap::new();
        names.insert(42, proc(42, 0x0200));
        let got = attribution([42u32].into_iter(), &prev, &names);
        assert_eq!(got[&42], Attribution::Unproven);
    }

    #[test]
    fn the_same_instance_across_the_window_is_verified() {
        let prev: HashMap<u32, u64> = [(42, 0x0190u64), (43, 0x0191), (44, 0x0192)].into();
        let mut names: HashMap<u32, procs::ProcInfo> = HashMap::new();
        names.insert(42, proc(42, 0x0190));
        names.insert(43, proc(43, 0x0200));
        // 44 is gone: the bytes are real, the identity that produced them is not.
        let got = attribution([42, 43, 44, 45].into_iter(), &prev, &names);
        assert_eq!(got[&42], Attribution::Verified);
        assert_eq!(got[&43], Attribution::Unproven, "the pid changed hands");
        assert_eq!(got[&44], Attribution::Unproven, "the owner exited");
        assert_eq!(got[&45], Attribution::Unproven, "never seen before");
    }

    /// A process we cannot open has no readable stamp, and an unknown stamp cannot confirm the
    /// window it is compared against — keeping its bytes out of the aggregate would instead make
    /// them look like unattributed UDP.
    #[test]
    fn an_unreadable_stamp_is_not_a_confirmation() {
        let prev: HashMap<u32, u64> = [(7, 0x0190u64), (8, 0)].into();
        let mut names: HashMap<u32, procs::ProcInfo> = HashMap::new();
        names.insert(7, proc(7, 0));
        names.insert(8, proc(8, 0));
        let got = attribution([7u32, 8].into_iter(), &prev, &names);
        assert_eq!(got[&7], Attribution::Unproven);
        assert_eq!(got[&8], Attribution::Unproven);
    }

    #[test]
    fn unproven_bytes_stay_in_the_total_that_feeds_the_residual() {
        let delta: HashMap<u32, etw::PidBytes> = [
            (42u32, pid_bytes(8_000_000, 0)),
            (43, pid_bytes(2_000_000, 0)),
        ]
        .into();
        let kind: HashMap<u32, Attribution> =
            [(42, Attribution::Verified), (43, Attribution::Unproven)].into();
        let (rows, total, unproven) = attribute(&delta, &kind, 2.0);
        assert_eq!(
            total, 5_000_000.0,
            "a dropped pid becomes fake UDP residual"
        );
        assert_eq!(unproven, 1_000_000.0);
        assert_eq!(
            rows.iter().map(|r| r.pid).collect::<Vec<_>>(),
            vec![42],
            "an unproven pid got an enforceable row"
        );
        assert_eq!(rows[0].tcp_up, 4_000_000.0);
    }

    #[test]
    fn a_loopback_listener_is_not_a_public_socket() {
        assert!(public_listener(
            IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            tables::TCP_LISTEN
        ));
        assert!(public_listener(
            "192.168.1.20".parse().unwrap(),
            tables::TCP_LISTEN
        ));
        assert!(!public_listener(
            IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            tables::TCP_LISTEN
        ));
        assert!(!public_listener(
            "192.168.1.20".parse().unwrap(),
            tables::TCP_ESTABLISHED
        ));
        // IPv6 loopback is the same case: nothing outside this host can reach it.
        assert!(!public_listener(
            IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
            tables::TCP_LISTEN
        ));
    }

    #[test]
    fn uplink_selection_follows_the_route_not_the_history() {
        let ifaces = vec![
            iface(2, "Ethernet", 9_000_000_000_000),
            iface(3, "Wi-Fi", 10),
        ];
        let mut up = HashMap::new();
        up.insert(3, 5_000u64);
        up.insert(2, 0);
        assert_eq!(nic::select_uplink_on(&ifaces, &up, &[3]), Some(3));
        assert_eq!(nic::select_uplink_on(&ifaces, &up, &[]), Some(3));
    }
}
