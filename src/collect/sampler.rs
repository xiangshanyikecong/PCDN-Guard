use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::time::{Duration, Instant};

use super::{etw, nic, procs, tables};

/// Everything one measurement window says about a single process. Rates are bytes/second.
#[derive(Debug, Default)]
pub struct ProcStat {
    pub pid: u32,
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
    /// Distinct non-local peers seen in the UDP table: the fan-out signature of a P2P client.
    pub udp_peers: usize,
    pub tcp_peers: usize,
    /// Uplink the TCP channel could not account for, spread over UDP-heavy processes.
    pub udp_est_up: f64,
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
    pub flows: Vec<etw::Flow>,
    pub etw_ok: bool,
}

pub struct Sampler {
    session: etw::Session,
    last_nic: Vec<nic::Iface>,
    uplink: Option<usize>,
    last: Instant,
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
        if self.uplink.is_none() {
            self.uplink = nic::primary_uplink(&ifaces);
        }
        let (mut nic_up, mut nic_down) = (0.0f64, 0.0f64);
        for x in &ifaces {
            let Some(prev) = self.last_nic.iter().find(|y| y.index == x.index) else {
                continue;
            };
            if self.uplink == Some(x.index as usize) {
                nic_up = x.out_octets.saturating_sub(prev.out_octets) as f64 / secs;
                nic_down = x.in_octets.saturating_sub(prev.in_octets) as f64 / secs;
            }
        }
        let uplink_name = ifaces
            .iter()
            .find(|x| self.uplink == Some(x.index as usize))
            .map(|x| format!("{} {}", x.index, x.alias))
            .unwrap_or_else(|| "?".into());
        self.last_nic = ifaces;

        let delta = etw::take_delta();
        let flows = etw::take_flows();
        let conns = tables::all();
        let names = procs::snapshot();

        let mut stats: HashMap<u32, ProcStat> = HashMap::new();
        for (pid, d) in &delta {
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
        let mut udp_peers: HashMap<u32, HashSet<String>> = HashMap::new();
        let mut tcp_peers: HashMap<u32, HashSet<String>> = HashMap::new();
        for c in &conns {
            let s = stats.entry(c.pid).or_default();
            s.pid = c.pid;
            let outbound = c
                .remote
                .is_some_and(|r| !r.is_unspecified() && !r.is_loopback());
            if !outbound {
                if c.proto == tables::Proto::Tcp && c.state == tables::TCP_LISTEN {
                    s.tcp_listen += 1;
                }
                continue;
            }
            let key = match (c.remote, c.remote_port) {
                (Some(r), p) => format!("{r}:{p}"),
                (None, _) => String::new(),
            };
            match c.proto {
                tables::Proto::Udp => {
                    s.udp_socks += 1;
                    udp_peers.entry(c.pid).or_default().insert(key);
                }
                tables::Proto::Tcp => {
                    if c.state == tables::TCP_ESTABLISHED {
                        s.tcp_est += 1;
                    }
                    tcp_peers.entry(c.pid).or_default().insert(key);
                }
            }
        }
        for f in &flows {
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
            st.udp_peers = udp_peers.get(pid).map(|s| s.len()).unwrap_or(0);
            st.tcp_peers = tcp_peers.get(pid).map(|s| s.len()).unwrap_or(0);
            if let Some(p) = names.get(pid) {
                st.name.clone_from(&p.name);
                st.image.clone_from(&p.image);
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
            .filter(|(_, s)| s.udp_peers > 0)
            .map(|(p, s)| (*p, s.udp_peers as f64 + 0.25 * s.udp_socks as f64))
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
        procs.sort_by(|a, b| b.up().partial_cmp(&a.up()).unwrap_or(std::cmp::Ordering::Equal));

        Snapshot {
            secs,
            uplink: uplink_name,
            nic_up,
            nic_down,
            tcp_up_total,
            unattributed_up: unattributed,
            procs,
            flows,
            etw_ok: !delta.is_empty() || tcp_up_total > 0.0,
        }
    }
}

impl Drop for Sampler {
    fn drop(&mut self) {
        self.session.stop();
    }
}
