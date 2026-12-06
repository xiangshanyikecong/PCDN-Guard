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
    pub sends: u64,
    pub recvs: u64,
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
    /// NIC minus attributed TCP: QUIC/UDP, tunnel and frame overhead all hide here.
    pub unattributed_up: f64,
    pub procs: Vec<ProcStat>,
    pub etw_ok: bool,
}

pub struct Sampler {
    session: etw::Session,
    last_nic: Vec<nic::Iface>,
    uplink: Option<u32>,
    gen: HashMap<u32, u64>,
    last: Instant,
}

/// Pids whose owner changed hands during the window. A `0` creation time on either side means
/// "unknown", which must not be read as "recycled" — otherwise a process we cannot open
/// loses every byte it moved.
fn recycled(
    pids: impl Iterator<Item = u32>,
    prev: &HashMap<u32, u64>,
    names: &HashMap<u32, procs::ProcInfo>,
) -> HashSet<u32> {
    pids.filter(
        |p| match (prev.get(p).copied().unwrap_or(0), names.get(p)) {
            // Unknown on either side: keep the numbers rather than inventing a recycling.
            (0, _) | (_, None) => false,
            (_, Some(cur)) if cur.created == 0 => false,
            (before, Some(cur)) => before != cur.created,
        },
    )
    .collect()
}

impl Sampler {
    /// Needs elevation: the kernel session that makes TCPIP publish byte counts is admin-only.
    pub fn start() -> anyhow::Result<Self> {
        let mut session = etw::start("sampler", false)?;
        session.pump();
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

        // A pid whose creation time moved during the window was recycled: the bytes counted
        // before the swap belong to a process that no longer exists, and blaming the new
        // owner fabricates a streak it cannot undo.
        let swapped = recycled(
            delta.keys().copied().chain(flows.iter().map(|f| f.pid)),
            &self.gen,
            &names,
        );

        let mut stats: HashMap<u32, ProcStat> = HashMap::new();
        for (pid, d) in &delta {
            if swapped.contains(pid) {
                continue;
            }
            let e = stats.entry(*pid).or_default();
            e.pid = *pid;
            e.tcp_up = d.up as f64 / secs;
            e.tcp_down = d.down as f64 / secs;
            e.tcp_up_local = d.up_local as f64 / secs;
            e.sends = d.sends;
            e.recvs = d.recvs;
            e.opens = d.opens;
            e.closes = d.closes;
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
                        if c.state == tables::TCP_LISTEN {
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
            if swapped.contains(&f.pid) {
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
            match names.get(pid) {
                Some(p) => {
                    st.name.clone_from(&p.name);
                    st.image.clone_from(&p.image);
                    st.created = p.created;
                }
                None => st.gone = true,
            }
        }

        let tcp_up_total: f64 = stats.values().map(|s| s.tcp_up).sum();
        let mut unattributed = (nic_up - tcp_up_total).max(0.0);
        // Only trust the residual when the uplink really carried the traffic we counted.
        let residual_sane = tcp_up_total <= nic_up * 1.25;
        if !residual_sane {
            unattributed = 0.0;
        }
        let weight: HashMap<u32, f64> = stats
            .iter()
            .filter(|(_, s)| s.udp_fanout > 0)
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
            unattributed_up: unattributed,
            procs,
            etw_ok: !delta.is_empty() || tcp_up_total > 0.0,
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

    #[test]
    fn a_recycled_pid_loses_the_window_it_survived() {
        let prev: HashMap<u32, u64> = [(42, 0x0190u64), (43, 0x0191)].into_iter().collect();
        let mut names: HashMap<u32, procs::ProcInfo> = HashMap::new();
        names.insert(
            42,
            procs::ProcInfo {
                pid: 42,
                created: 0x0200,
                ..Default::default()
            },
        );
        names.insert(
            43,
            procs::ProcInfo {
                pid: 43,
                created: 0x0191,
                ..Default::default()
            },
        );
        names.insert(
            44,
            procs::ProcInfo {
                pid: 44,
                created: 0x0300,
                ..Default::default()
            },
        );
        let got = recycled([42, 43, 44, 45].into_iter(), &prev, &names);
        // 42 changed hands; 43 is the same process; 44 was never seen before, so its first
        // window is trusted; 45 vanished, which is churn rather than recycling.
        assert_eq!(got, [42u32].into_iter().collect::<HashSet<u32>>());
    }

    #[test]
    fn a_vanished_process_keeps_its_bytes() {
        let prev: HashMap<u32, u64> = [(7, 0x0190u64)].into_iter().collect();
        let names: HashMap<u32, procs::ProcInfo> = HashMap::new();
        assert!(recycled([7u32].into_iter(), &prev, &names).is_empty());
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
