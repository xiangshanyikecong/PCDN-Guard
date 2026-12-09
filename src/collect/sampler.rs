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
    /// Whether `nic_up` is a delta this window actually measured. A primary adapter with no previous
    /// reading — one that just appeared, was renumbered, or whose counters the window could not read
    /// — leaves `nic_up` at zero, and a display that prints it says "the uplink is idle" about a link
    /// that was never sampled. Report it apart from a measured zero.
    pub nic_up_measured: bool,
    pub nic_down: f64,
    pub tcp_up_total: f64,
    /// TCP bytes moved by a pid this window could not be tied to one process instance, including
    /// the carried-over discards this window was able to credit. They are inside `tcp_up_total` —
    /// dropping them there would hand the same traffic to the residual and then to whoever happens
    /// to hold a UDP socket.
    pub unproven_up: f64,
    /// What this window's uplink did not attribute to a named pid, in bytes/second: QUIC/UDP, tunnel
    /// and frame overhead all hide here. `None` is not a quiet link — it is this window refusing to
    /// bound its own subtraction, because an adapter arrived or left mid-window and what it moved is
    /// unknown. A caller that reports zero for that says "nothing unexplained" about a window that
    /// could not explain anything.
    pub unattributed_up: Option<f64>,
    pub procs: Vec<ProcStat>,
    /// Whether the kernel reader was alive for this window — not whether it had anything to say. An
    /// alive reader on a UDP-only machine reports no TCP events at all, and its residual is the whole
    /// case; a dead one makes every figure in this snapshot an apportionment of one NIC counter.
    pub etw_ok: bool,
    /// Why the kernel trace is not delivering byte counts, when it is not. A pump that never
    /// attached leaves the run measuring rates from NIC counters alone, and the operator has to
    /// be able to tell that apart from a quiet link.
    pub etw_err: Option<String>,
}

impl Snapshot {
    /// Whether this window's uplink counter is a denominator at all: the subtraction behind
    /// [`Snapshot::unattributed_up`] was bounded, so a zero in it is a measurement rather than a
    /// refusal. Share scoring divides by `nic_up`, and a window whose other adapters could not be
    /// sized has no answer to give either way.
    ///
    /// A method, not a field, because it is the residual's own shape: a hand-built snapshot cannot
    /// state a bound and deny it in the next field.
    pub fn uplink_ok(&self) -> bool {
        self.unattributed_up.is_some()
    }

    /// The primary uplink rate as a claim about the wire: `None` when the counter was not read this
    /// window, so a renderer shows an unavailable figure instead of the idle link that `nic_up`
    /// defaults to. Kept separate from [`Self::uplink_ok`], which is about the *other* adapters being
    /// sizeable — a window can bound its residual and still have no baseline for the primary.
    pub fn nic_up_rate(&self) -> Option<f64> {
        self.nic_up_measured.then_some(self.nic_up)
    }

    /// Whether this window has no usable TCP attribution.
    ///
    /// Two independent sources can say so and either one is enough: the sampler's own reading of the
    /// reader thread, and the failure that thread reported when it stopped delivering. A window whose
    /// TCP delta was merely empty is not blind — a node that uploads only over UDP is precisely the
    /// case this tool is run for, and its reader is alive and silent.
    pub fn tcp_blind(&self) -> bool {
        !self.etw_ok || self.etw_err.is_some()
    }
}

pub struct Sampler {
    session: etw::Session,
    last_nic: Vec<nic::Iface>,
    uplink: Option<u32>,
    /// Creation stamp per pid, as of the last time that pid's queued events were drained. Only a pid
    /// with an entry here can be charged for a window's bytes.
    gen: HashMap<u32, u64>,
    /// A stamp seen but not yet drained under: the pid changed hands (or appeared) recently, and the
    /// window in between is spent throwing whatever the kernel still had queued for the old owner.
    staged: HashMap<u32, u64>,
    /// TCP upload bytes dropped from a pid whose identity could not be proven. The carry assumes they
    /// went on the wire after that window's NIC snapshot, so the next window's delta contains them
    /// and they must be credited back into the aggregate or the residual grows by exactly the traffic
    /// TCP did name. The assumption is one-directional and the credit is never exact, and no adapter
    /// is recorded with them: which counter they landed in is not something `forget_pids` says, and
    /// the previous window's uplink is a guess about traffic that may not be these bytes' at all.
    /// What a carry cannot do is make a window's residual look measured — see [`carry_credit`] and
    /// [`residual`], which withhold it instead.
    discarded_up: u64,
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
/// Returns `(rows, tcp_up_total, unproven_up)`. The total covers *every* pid, plus `carried_up`:
/// the upload bytes a previous window purged from a pid it could not prove, already vetted by
/// `carry_credit` as belonging to this window's NIC counter. Dropping an unproven process from the
/// total as well would make its traffic look like unattributed residual and hand it to whichever
/// process happens to hold idle UDP sockets — the misattribution the identity check exists to stop,
/// arriving by another route.
fn attribute(
    delta: &HashMap<u32, etw::PidBytes>,
    kind: &HashMap<u32, Attribution>,
    secs: f64,
    carried_up: u64,
) -> (Vec<ProcStat>, f64, f64) {
    let mut rows = Vec::new();
    let carried = carried_up as f64 / secs;
    let mut total = carried;
    let mut unproven = carried;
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

/// Bytes a previous window's purge may add to this window's TCP aggregate, or `None` when the
/// window's residual cannot be trusted at all.
///
/// `forget_pids` answers with a count and no identity: the purge runs after this window read its
/// counters, so the bytes it threw away may already be inside that read, may land in the next
/// window's, and may have left through an adapter other than the one being read. The uplink the
/// *previous* window selected proves none of that — it was chosen from traffic that may not be
/// these bytes' — so no adapter is claimed here and a carry is placed by size alone.
///
/// What a carry can never do is certify the denominator. A purge bigger than everything this window
/// counted cannot be subtracted from it, and clamping one to the window's total asserts that the
/// whole delta was TCP this window never measured: the residual comes out of the subtraction already
/// at zero, which is the answer the check exists to find, and 125% of the wire is exactly the number
/// the share test in `score` accepts. So an oversized carry leaves the residual unavailable. A window
/// that never read this adapter's counter is the same failure at the other end: `None` there means
/// there is no total to compare the carry against.
fn carry_credit(carried: u64, nic_up_bytes: Option<u64>) -> Option<u64> {
    if carried == 0 {
        // Nothing to associate, so nothing can be mis-associated.
        return Some(0);
    }
    (carried <= nic_up_bytes?).then_some(carried)
}

/// Upload this window counted on an adapter other than the one it is reading.
///
/// The trace names processes and never interfaces, so every subtraction from the NIC side is
/// host-wide traffic against one adapter's counter. Where the machine had somewhere else for its
/// upload to go, that subtraction has an error bar the size of the difference — see [`residual`].
/// Mirrored bindings and tunnels are skipped for the same reason the uplink choice skips them: their
/// bytes are this adapter's bytes, counted twice.
/// Returns `None` when some other uplink's window cannot be measured at all: an adapter that came up
/// between the two snapshots has no previous counter to subtract, and one that has left the table —
/// unplugged, disabled, uninstalled — has no final counter either. That is the window a VPN or a
/// dongle steals the TCP the subtraction is about to blame on UDP, and the honest answer is an
/// unbounded error bar rather than a zero one.
///
/// `now` is the adapter table this window read and `prior` the one the last window read. Eligibility
/// is judged on both, and on the gap between them: an adapter that carried traffic and then went down
/// inside the window still moved bytes that never touched the counter being read, and one the last
/// window never listed has no reading for the part of the window before it appeared.
fn other_uplink_bytes(
    now: &[nic::Iface],
    prior: &[nic::Iface],
    up_delta: &HashMap<u32, u64>,
    uplink: Option<u32>,
) -> Option<u64> {
    let mut sum = 0u64;
    for i in now.iter().filter(|i| Some(i.index) != uplink) {
        if !carried_traffic(i, prior) {
            continue;
        }
        // A row that is missing is not a row that measured nothing, and the difference is what the
        // caller is told: `?` here is the unbounded case, not an error.
        sum += *up_delta.get(&i.index)?;
    }
    // An adapter that has left the table entirely cannot be measured either way: no final counter, so
    // no delta. It is exactly the somewhere-else the bar exists to bound.
    for p in prior.iter().filter(|p| Some(p.index) != uplink) {
        if p.counts_as_uplink() && !now.iter().any(|i| i.index == p.index) {
            return None;
        }
    }
    Some(sum)
}

/// Whether this adapter could have carried the window's traffic: up at the end of it, up at the
/// start, or new enough that neither end is known. A link that dropped mid-window is not a link that
/// was idle for the whole of it, and a link the previous window never saw is only known to be down at
/// the moment this one read the table — its earlier half has no reading behind it at all.
fn carried_traffic(i: &nic::Iface, prior: &[nic::Iface]) -> bool {
    // A mirrored binding, a tunnel and loopback move nothing the read adapter did not already count,
    // so no amount of churn in their OperStatus makes them somewhere else for this window's bytes.
    let shaped = !i.is_filter_binding() && !i.is_tunnel() && !i.is_loopback();
    shaped
        && (i.counts_as_uplink()
            || prior
                .iter()
                .any(|p| p.index == i.index && p.counts_as_uplink())
            || !prior.iter().any(|p| p.index == i.index))
}

/// What this window may report as unattributed upload, plus whether its uplink counter may be divided
/// by at all: `None` means the subtraction proved nothing, `Some(0)` means it proved the gap is zero.
///
/// `gap` is the UDP estimate: one adapter's delta minus the host's named TCP. The bytes that could
/// have gone out through a *different* adapter are the error bar on it — at most `elsewhere_up`, and
/// at most the TCP total that is being moved. While that bar is inside the gap, relocating the bytes
/// cannot change the answer; once it exceeds the gap, the "residual" is another adapter's traffic
/// wearing this counter's bytes, and it is the figure a UDP cut is decided from. A carry that does
/// not fit the window voids the subtraction too ([`carry_credit`]), and so does an error bar that
/// cannot be bounded at all: no gap is attributable when the window cannot say what the other
/// adapters moved.
///
/// The two answers are separate because a caller needs them separately. A zeroed residual from a void
/// window and a genuinely quiet one look identical as a number, and the score reads both: one is a
/// window with no UDP, the other is a window whose uplink is not a denominator. The same rule covers
/// the missing end of the subtraction: `nic_up` is `None` when this window has no previous reading for
/// the adapter it selected, and that is a void window too, not a quiet one.
fn residual(
    credit: Option<u64>,
    nic_up: Option<f64>,
    tcp_up_total: f64,
    elsewhere_up: Option<f64>,
) -> Option<f64> {
    // No counter, no gap: an adapter that arrived or was renamed mid-window has a rate in the display
    // and no delta behind it, and subtracting host-wide TCP from that invented zero reports a measured
    // quiet link. A delta of zero *is* a measurement, so `Some(0.0)` still answers below. An
    // aggregate that exceeds the wire leaves no gap to report, which is the same answer the separate
    // 125% sanity test reaches by a longer route.
    let gap = (nic_up? - tcp_up_total).max(0.0);
    // A carry that does not fit the window says nothing about what the counter is made of.
    credit?;
    match elsewhere_up {
        // Nothing bounds what the other adapters moved, so none of this adapter's gap is theirs to
        // explain away: the subtraction proves nothing this window.
        None => None,
        Some(bar) if bar.min(tcp_up_total) > gap => None,
        Some(_) => Some(gap),
    }
}
/// Whether a non-outbound TCP row is a *reachable* listener. A socket bound to loopback has no way
/// in from the wire, so counting it as a public open is six points of evidence the process never
/// offered — enough on its own to move a named uploader from throttle to block.
fn public_listener(local: IpAddr, state: u32) -> bool {
    state == tables::TCP_LISTEN && !local.is_loopback()
}

/// The identity baseline for the next window, and every pid whose queued bytes have to go first.
///
/// `gen` says who owned a pid the last time its event queue was drained, which is the only thing a
/// window's byte counters may be charged against. So a stamp may be adopted at the end of a window
/// only if that window's purge covered the pid — otherwise the generation advances past bytes nobody
/// drained, and the successor opens its first verified window already carrying its predecessor's
/// traffic. That is the same-pid, two-stamp error the identity check exists to stop, delayed by one
/// window, and it arrives through two doors: a pid that produced traffic while changing hands, and a
/// pid that changed hands quietly between the drain and the process snapshot. The second door is why
/// this walks `names` and not just the classified pids.
///
/// A newly adopted stamp is therefore confirmed twice: staged on the window that discovers it,
/// believed from the window after the purge that followed. One window of latency on a process that
/// just started is cheap; a block aimed at an innocent pid is not.
fn advance_baseline(
    names: &HashMap<u32, procs::ProcInfo>,
    gen: &HashMap<u32, u64>,
    staged: &HashMap<u32, u64>,
    kind: &HashMap<u32, Attribution>,
) -> (Vec<u32>, HashMap<u32, u64>, HashMap<u32, u64>) {
    let mut purge: HashSet<u32> = kind
        .iter()
        .filter(|(_, a)| **a == Attribution::Unproven)
        .map(|(p, _)| *p)
        .collect();
    let mut next_gen = HashMap::new();
    let mut next_staged = HashMap::new();
    for (pid, info) in names {
        let now = info.created;
        if now == 0 {
            // No readable stamp: nothing to remember. Any traffic under this pid is already in
            // `purge`, because `attribution` cannot confirm an identity it cannot read.
            continue;
        }
        if gen.get(pid).copied() == Some(now) {
            // Still the instance the queue was last drained for, so nothing has piled up since.
            next_gen.insert(*pid, now);
            continue;
        }
        purge.insert(*pid);
        if staged.get(pid).copied() == Some(now) {
            next_gen.insert(*pid, now);
        } else {
            next_staged.insert(*pid, now);
        }
    }
    let mut purge: Vec<u32> = purge.into_iter().collect();
    purge.sort_unstable();
    (purge, next_gen, next_staged)
}

/// Apportion the uplink TCP could not account for over the processes holding bound UDP sockets.
///
/// Every socket-holder stays in the denominator, including one whose identity this window could not
/// prove. Dropping its weight redistributes its share onto the *proven* processes, which is the
/// misattribution the identity check exists to prevent arriving as a bigger number in someone else's
/// row — and `CutUdp` is gated on that number. Its own share stays unassigned instead.
fn spread_residual(stats: &mut HashMap<u32, ProcStat>, unattributed: f64) {
    let weight: Vec<(u32, f64)> = stats
        .iter()
        .filter(|(_, s)| s.udp_fanout > 0)
        .map(|(p, s)| (*p, s.udp_fanout as f64 + 0.25 * s.udp_socks as f64))
        .collect();
    let wsum: f64 = weight.iter().map(|(_, w)| w).sum();
    if wsum <= 0.0 {
        return;
    }
    for (pid, w) in weight {
        let Some(s) = stats.get_mut(&pid) else {
            continue;
        };
        if s.unproven {
            continue;
        }
        s.udp_est_up = unattributed * w / wsum;
    }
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
            staged: HashMap::new(),
            discarded_up: 0,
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
        // `Option`, not zero-for-the-missing-case: an adapter this window has no previous reading for
        // did not move nothing, it simply was not measured. The rate still reads as a quiet uplink,
        // because that is the only number a display can show, but the residual refuses to subtract from
        // it — see the `nic_up` argument of [`residual`].
        let nic_up_bytes = self.uplink.and_then(|i| up_delta.get(&i).copied());
        let nic_up = nic_up_bytes.unwrap_or(0) as f64 / secs;
        // Counted on an adapter this window is *not* reading. The subtraction below is host-wide TCP
        // against one counter, so this is how much of that TCP may not be in it. The previous table is
        // part of the question: an adapter that went down inside the window carried traffic that the
        // one being read never saw.
        let other_up_bytes = other_uplink_bytes(&ifaces, &self.last_nic, &up_delta, self.uplink);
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
        // The bytes a previous window had to throw away are credited into this window's aggregate by
        // size alone: `forget_pids` names no adapter, and an uplink chosen from other traffic is not
        // evidence about these bytes. What the carry can never buy is a residual this window is
        // allowed to report — a purge bigger than everything the counter moved makes the estimate
        // unavailable rather than clamped (see `carry_credit`).
        let owed = std::mem::take(&mut self.discarded_up);
        let credit = carry_credit(owed, nic_up_bytes);
        let (rows, tcp_up_total, unproven_up) = attribute(&delta, &kind, secs, credit.unwrap_or(0));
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

        let other_up = other_up_bytes.map(|b| b as f64 / secs);
        let unattributed = residual(
            credit,
            nic_up_bytes.map(|b| b as f64 / secs),
            tcp_up_total,
            other_up,
        );
        // A void window apportions nothing. The number itself stays `None` in the snapshot: the rates
        // below are the split this window *can* name, and the residual is what it refused to bound.
        spread_residual(&mut stats, unattributed.unwrap_or(0.0));

        let mut procs: Vec<ProcStat> = stats.into_values().collect();
        procs.sort_by(|a, b| {
            b.up()
                .partial_cmp(&a.up())
                .unwrap_or(std::cmp::Ordering::Equal)
        });

        // Whatever the kernel queue still holds for a pid this window could not name was written
        // by whoever owned it before the snapshot, not by the process whose stamp is in `names`.
        // The generation may only move to that new stamp once the stale counts are gone, and the
        // window that follows them is still the predecessor's: hence stage, purge, believe.
        let (purge, gen, staged) = advance_baseline(&names, &self.gen, &self.staged, &kind);
        let lost = etw::forget_pids(&purge);
        if lost > 0 {
            // Carried, but not placed: these are the bytes of a pid this window could not name, so
            // the aggregate must keep them or they reappear as somebody else's UDP. The adapter that
            // will count them is not knowable from here — the send completed after this window read
            // its counters — so the next window decides what the carry may prove (`carry_credit`).
            self.discarded_up += lost;
        }
        self.gen = gen;
        self.staged = staged;

        Snapshot {
            secs,
            uplink: uplink_name,
            nic_up,
            nic_up_measured: nic_up_bytes.is_some(),
            nic_down,
            tcp_up_total,
            unproven_up,
            unattributed_up: unattributed,
            procs,
            // The reader's own state, not the window's traffic: an empty delta on a live reader is a
            // machine that is not sending TCP, which is when the residual matters most.
            etw_ok: self.session.attached(),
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

    fn down_iface(index: u32, alias: &str, out: u64) -> nic::Iface {
        nic::Iface {
            oper_up: false,
            ..iface(index, alias, out)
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
        let (rows, total, unproven) = attribute(&delta, &kind, 2.0, 0);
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

    /// A carry is placed by size, never by a claim about the adapter that will count it: a purge
    /// larger than everything the window measured cannot be subtracted from it, and clamping one to
    /// the window's total certifies the whole delta as TCP the window never measured.
    #[test]
    fn a_carry_that_does_not_fit_the_window_voids_its_residual() {
        // The carry fits: it is credited into the aggregate whole.
        assert_eq!(carry_credit(6_000_000, Some(8_000_000)), Some(6_000_000));
        // Exactly the window's own traffic is still inside the window.
        assert_eq!(carry_credit(8_000_000, Some(8_000_000)), Some(8_000_000));
        // Bigger than the window: the residual is unavailable, not capped at 125% of the wire.
        assert_eq!(carry_credit(20_000_000, Some(3_000_000)), None);
        // A window with no carry runs normally, whatever the counters did.
        assert_eq!(carry_credit(0, Some(0)), Some(0));
        assert_eq!(carry_credit(0, Some(9_000_000)), Some(0));
        // A carry with no counter to sit inside cannot be proven to fit.
        assert_eq!(carry_credit(1, None), None);
    }

    /// The UDP estimate is one adapter's delta minus the host's named TCP. Bytes that may have left
    /// through another adapter are the error bar on that subtraction: small ones cannot change the
    /// answer, big ones turn another adapter's traffic into this window's "residual" — and a residual
    /// is what a UDP cut is decided from.
    #[test]
    fn a_residual_the_other_adapter_could_explain_is_no_evidence_at_all() {
        // 6 MB/s on the read adapter, 1 MB/s named TCP: the 5 MB/s gap stands on its own.
        assert_eq!(residual(Some(0), Some(6e6), 1e6, Some(0.0)), Some(5e6));
        // Background chatter elsewhere cannot relocate a gap of this size.
        assert_eq!(residual(Some(0), Some(6e6), 1e6, Some(200e3)), Some(5e6));
        // The reviewer's split: 6 MB/s on the read adapter is all unexplained, but the 5 MB/s of TCP
        // could have gone out through the *other* one, and then this window carried no UDP at all.
        assert_eq!(residual(Some(0), Some(6e6), 5e6, Some(5e6)), None);
        // Past the point where the bar is the gap, the gap belongs to the other adapter's story.
        assert_eq!(residual(Some(0), Some(6e6), 4e6, Some(2.5e6)), None);
        // Exactly as large as the gap is still an answer this window may give.
        assert_eq!(residual(Some(0), Some(6e6), 4e6, Some(2e6)), Some(2e6));
        // A TCP total bigger than the wire leaves no gap, however quiet everywhere else was: that is a
        // measured zero, and the score's own 125% test is what refuses the denominator after it.
        assert_eq!(residual(Some(0), Some(4e6), 9e6, Some(0.0)), Some(0.0));
        // A counter that read zero bytes is a measurement too, and a measured zero must not be
        // reportable as a refusal: the two are the difference between a quiet link and a blind one.
        assert_eq!(residual(Some(0), Some(0.0), 0.0, Some(0.0)), Some(0.0));
        // An unplaceable carry voids the subtraction whatever the traffic looked like.
        assert_eq!(residual(None, Some(6e6), 1e6, Some(0.0)), None);
        // An adapter this window has no counter for is the same void: a bar of unknown size bounds
        // nothing, and the gap is what a UDP cut would be decided from.
        assert_eq!(residual(Some(0), Some(6e6), 1e6, None), None);
        assert_eq!(residual(Some(0), Some(6e6), 0.0, None), None);
        // And the primary counter itself: no previous reading means no delta to subtract from, so the
        // window has no denominator. Substituting zero here would print a residual of zero and let the
        // score treat the uplink as fully explained.
        assert_eq!(residual(Some(0), None, 1e6, Some(0.0)), None);
        assert_eq!(residual(Some(0), None, 0.0, Some(0.0)), None);
    }

    /// The doubt is only counted where it could actually have gone: a mirrored binding, a tunnel, an
    /// adapter that is down, and the one being read are not somewhere else for traffic to leave.
    #[test]
    fn other_upload_is_counted_only_over_adapters_that_can_carry_it() {
        let binding = nic::Iface {
            flags: 1 << 1,
            ..iface(9, "wfp", 5_000)
        };
        let loopback = nic::Iface {
            if_type: 24,
            ..iface(10, "lo", 9_000)
        };
        let tunnel = nic::Iface {
            if_type: 131,
            ..iface(11, "tun", 7_000)
        };
        let down = down_iface(12, "eth2", 8_000);
        let ifaces = vec![
            iface(7, "eth0", 5_000),
            iface(8, "wlan0", 4_000),
            binding,
            loopback,
            tunnel,
            down,
        ];
        let up: HashMap<u32, u64> = ifaces.iter().map(|i| (i.index, i.out_octets)).collect();
        // The same table one window earlier, so nothing here is disqualified for being unmeasurable
        // rather than for being unable to carry.
        let prior = ifaces.clone();
        assert_eq!(
            other_uplink_bytes(&ifaces, &prior, &up, Some(7)),
            Some(4_000)
        );
        assert_eq!(
            other_uplink_bytes(&ifaces, &prior, &up, Some(8)),
            Some(5_000)
        );
        // Nothing selected yet: every adapter that could carry is still "somewhere else".
        assert_eq!(other_uplink_bytes(&ifaces, &prior, &up, None), Some(9_000));
        // An adapter with no counter row is not an idle one: it may have come up between the two
        // snapshots, and this window has no bound at all on what it moved.
        let quiet: HashMap<u32, u64> = [(7u32, 5_000u64)].into();
        assert_eq!(other_uplink_bytes(&ifaces, &prior, &quiet, Some(7)), None);
        // A row of zero is the measured answer, and it is a bounded one.
        let idle: HashMap<u32, u64> = [(7u32, 5_000u64), (8u32, 0u64)].into();
        assert_eq!(other_uplink_bytes(&ifaces, &prior, &idle, Some(7)), Some(0));
    }

    /// An adapter is somewhere-else for the whole window, not only for the moment the snapshot was read.
    #[test]
    fn an_adapter_that_went_down_midwindow_still_bounds_the_residual() {
        let now = vec![iface(7, "eth0", 5_000), down_iface(12, "eth2", 8_000)];
        let prior = vec![iface(7, "eth0", 4_000), iface(12, "eth2", 0)];
        let delta: HashMap<u32, u64> = [(7u32, 1_000u64), (12, 8_000)].into();
        // Read against a table that never listed the link, there is no counter of theirs to subtract:
        // the bar is unknown, not zero, and an unknown bar bounds nothing.
        let blind: HashMap<u32, u64> = [(7u32, 1_000u64)].into();
        assert_eq!(
            other_uplink_bytes(&now, &[iface(7, "eth0", 4_000)], &blind, Some(7)),
            None,
            "a link the previous window never saw is not a link that was idle"
        );
        // With the previous window's table it is the same counter read that says 8 kB left that way.
        assert_eq!(
            other_uplink_bytes(&now, &prior, &delta, Some(7)),
            Some(8_000)
        );
        // And that bound is the one the judge needs: the gap here is 1 kB of a 4 kB TCP total, so an
        // 8 kB error bar from the fallen link reaches past it and the window stops being an answer.
        assert_eq!(
            residual(Some(0), Some(5_000.0), 4_000.0, Some(0.0)),
            Some(1_000.0)
        );
        assert_eq!(
            residual(Some(0), Some(5_000.0), 4_000.0, Some(8_000.0)),
            None
        );
    }

    /// An adapter that leaves the table while it is up takes the bound with it.
    #[test]
    fn an_adapter_that_vanished_leaves_no_bound_at_all() {
        let read = iface(7, "eth0", 5_000);
        let prior = vec![iface(7, "eth0", 4_000), iface(12, "eth2", 0)];
        let delta: HashMap<u32, u64> = [(7u32, 1_000u64)].into();
        assert_eq!(
            other_uplink_bytes(&[iface(7, "eth0", 5_000)], &prior, &delta, Some(7)),
            None,
            "eth2 was carrying at the start of the window and has no final counter now"
        );
        // One that was already down and then disappeared had nothing to carry, so the table beside it
        // still bounds the window.
        let prior = vec![iface(7, "eth0", 4_000), down_iface(12, "eth2", 0)];
        assert_eq!(
            other_uplink_bytes(&[read], &prior, &delta, Some(7)),
            Some(0)
        );
    }

    /// Purging a pid throws away bytes the *next* window's NIC counter still contains.
    /// They have to be credited back into that window's aggregate, or the residual grows by exactly
    /// the traffic TCP did name and gets shared out over whoever holds a bound socket.
    #[test]
    fn bytes_discarded_last_window_stay_in_this_windows_aggregate() {
        let delta: HashMap<u32, etw::PidBytes> = [(42u32, pid_bytes(2_000_000, 0))].into();
        let kind: HashMap<u32, Attribution> = [(42, Attribution::Verified)].into();
        let (rows, total, unproven) = attribute(&delta, &kind, 2.0, 6_000_000);
        assert_eq!(total, 4_000_000.0, "the carried bytes left the TCP total");
        assert_eq!(
            unproven, 3_000_000.0,
            "the carried bytes were charged to a process instead of the window"
        );
        assert_eq!(rows.len(), 1, "discarded bytes reached an enforceable row");
        // The residual the judge reads: 8 MB/s on the wire, 4 MB/s named by TCP, so the half that
        // was carried over is not sitting in the unattributed side any more. Asked of `residual`
        // rather than subtracted inline — an inline copy re-derives the assertion instead of testing
        // the function the decision reads, which is how the old clamping bug stayed green.
        assert_eq!(
            residual(Some(6_000_000), Some(8_000_000.0), total, Some(0.0)),
            Some(4_000_000.0)
        );
    }

    /// An unproven process is still the one holding the sockets that produced the
    /// residual's shape. Removing its weight from the denominator donates its share to a stable
    /// process, and that inflated estimate is what clears the `CutUdp` gate.
    #[test]
    fn an_unproven_socket_holder_keeps_its_own_share_of_the_residual() {
        let mut stats: HashMap<u32, ProcStat> = [
            (
                7u32,
                ProcStat {
                    pid: 7,
                    udp_fanout: 96,
                    unproven: true,
                    ..Default::default()
                },
            ),
            (
                8u32,
                ProcStat {
                    pid: 8,
                    udp_fanout: 24,
                    ..Default::default()
                },
            ),
        ]
        .into();
        spread_residual(&mut stats, 8_000_000.0);
        assert_eq!(
            stats[&7].udp_est_up, 0.0,
            "an unproven process was handed the estimate"
        );
        // 24 of 120 weight, not 24 of 24: the node's own 6.4 MB/s stays unassigned.
        assert_eq!(
            stats[&8].udp_est_up, 1_600_000.0,
            "the unproven process's share was transferred to a stable one"
        );
    }

    /// A pid that holds no UDP weight of its own must not dilute the rows that do, and a window with
    /// no socket-holder at all distributes nothing.
    #[test]
    fn only_bound_sockets_weigh_in_the_residual_split() {
        let mut stats: HashMap<u32, ProcStat> = [
            (
                7u32,
                ProcStat {
                    pid: 7,
                    udp_fanout: 0,
                    udp_socks: 40,
                    ..Default::default()
                },
            ),
            (
                8u32,
                ProcStat {
                    pid: 8,
                    udp_fanout: 8,
                    udp_socks: 8,
                    ..Default::default()
                },
            ),
        ]
        .into();
        spread_residual(&mut stats, 4_000_000.0);
        assert_eq!(stats[&7].udp_est_up, 0.0);
        assert_eq!(stats[&8].udp_est_up, 4_000_000.0);
        let mut idle: HashMap<u32, ProcStat> = [(
            9u32,
            ProcStat {
                pid: 9,
                tcp_up: 1_000_000.0,
                ..Default::default()
            },
        )]
        .into();
        spread_residual(&mut idle, 4_000_000.0);
        assert_eq!(
            idle[&9].udp_est_up, 0.0,
            "no UDP weight and still an estimate"
        );
    }

    /// Round-3 findings 4 and 6: the generation may only move to a new stamp once that pid's queued events
    /// were drained under it. Adopting the stamp of an identity we have never drained for lets the
    /// bytes the kernel is still holding for the *predecessor* be verified as the successor's.
    #[test]
    fn a_purged_pid_does_not_advance_its_generation() {
        let names: HashMap<u32, procs::ProcInfo> =
            [(42u32, proc(42, 0x0200)), (43, proc(43, 0x0190))].into();
        let gen: HashMap<u32, u64> = [(42, 0x0190u64), (43, 0x0190)].into();
        let staged: HashMap<u32, u64> = HashMap::new();
        let kind: HashMap<u32, Attribution> = [
            (42, Attribution::Unproven),
            (43, Attribution::Verified),
            // A pid with traffic that is already gone: nothing in `names` to carry it forward.
            (44, Attribution::Unproven),
        ]
        .into();
        let (purge, next_gen, next_staged) = advance_baseline(&names, &gen, &staged, &kind);
        assert_eq!(
            purge,
            vec![42, 44],
            "the pid that changed hands was not drained before its stamp moved"
        );
        assert_eq!(
            next_gen.get(&42).copied(),
            None,
            "the successor was believed on the strength of one sighting"
        );
        assert_eq!(next_staged.get(&42).copied(), Some(0x0200));
        assert_eq!(next_gen.get(&43).copied(), Some(0x0190));
        assert_eq!(next_staged.get(&43).copied(), None);
        assert_eq!(next_gen.get(&44).copied(), None);
    }

    /// The successor's first *verified* window is the one after the purge that followed the sighting,
    /// so a late event for the predecessor can only ever land in a window nobody charges to anyone.
    #[test]
    fn a_staged_identity_is_believed_only_after_a_full_window_over_it() {
        let names: HashMap<u32, procs::ProcInfo> = [(42u32, proc(42, 0x0200))].into();
        let gen: HashMap<u32, u64> = HashMap::new();
        let staged: HashMap<u32, u64> = HashMap::new();

        // Window 1: first sighting, and it is already sending.
        let kind: HashMap<u32, Attribution> = [(42, Attribution::Unproven)].into();
        let (purge, gen, staged) = advance_baseline(&names, &gen, &staged, &kind);
        assert_eq!(purge, vec![42]);
        assert_eq!(staged.get(&42).copied(), Some(0x0200));

        // Window 2: still unproven, because the baseline above never covered this window's bytes.
        let (purge, gen, staged) = advance_baseline(&names, &gen, &staged, &kind);
        assert_eq!(
            purge,
            vec![42],
            "the second window's queue survived the change"
        );
        assert_eq!(staged, HashMap::new());
        assert_eq!(gen.get(&42).copied(), Some(0x0200));

        // Window 3: the queue was drained twice under this stamp, so its bytes are evidence.
        let kind = [(42, Attribution::Verified)].into();
        let (purge, gen, staged) = advance_baseline(&names, &gen, &staged, &kind);
        assert!(purge.is_empty(), "a verified pid's counts were thrown away");
        assert_eq!(gen.get(&42).copied(), Some(0x0200));
        assert!(staged.is_empty());
    }

    /// The quiet door: a pid can change hands between the drain and the process snapshot
    /// without producing a single classified event. Nothing marks it in `kind`, so the old code let
    /// the new owner's stamp be adopted straight away.
    #[test]
    fn a_pid_that_changed_hands_silently_is_drained_too() {
        let names: HashMap<u32, procs::ProcInfo> =
            [(60u32, proc(60, 0x0300)), (61, proc(61, 0x0190))].into();
        let gen: HashMap<u32, u64> = [(60, 0x0190u64), (61, 0x0190)].into();
        let staged: HashMap<u32, u64> = HashMap::new();
        let kind: HashMap<u32, Attribution> = HashMap::new();
        let (purge, next_gen, next_staged) = advance_baseline(&names, &gen, &staged, &kind);
        assert_eq!(
            purge,
            vec![60],
            "a recycled pid kept the predecessor's queued bytes"
        );
        assert_eq!(next_gen.get(&60).copied(), None);
        assert_eq!(next_staged.get(&60).copied(), Some(0x0300));
        // The untouched neighbour keeps its baseline and is not purged for being idle.
        assert_eq!(next_gen.get(&61).copied(), Some(0x0190));
        assert_eq!(next_staged.get(&61).copied(), None);
    }

    /// A process we cannot open contributes no identity, and holding on to the last stamp we did
    /// read for it would let a successor be verified against a process it is not.
    #[test]
    fn an_unreadable_stamp_leaves_no_baseline_behind() {
        let names: HashMap<u32, procs::ProcInfo> = [(70u32, proc(70, 0))].into();
        let gen: HashMap<u32, u64> = [(70, 0x0190u64)].into();
        let staged: HashMap<u32, u64> = HashMap::new();
        let kind: HashMap<u32, Attribution> = [(70, Attribution::Unproven)].into();
        let (purge, next_gen, next_staged) = advance_baseline(&names, &gen, &staged, &kind);
        assert_eq!(purge, vec![70]);
        assert!(next_gen.is_empty() && next_staged.is_empty());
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

    /// Findings 0 and 2, on the collector's side of the line: what blinds a window is the reader's
    /// state, never the size of its TCP delta. A node that uploads only over UDP leaves an empty
    /// delta on a healthy reader, and reading that emptiness as a dead one caps the case under
    /// `Suspect` — `hard-block` then never cuts the datagrams that are the whole reason it runs. A
    /// reader that delivered a few records and then died is blind on the strength of its own report,
    /// whatever the liveness bit still says.
    #[test]
    fn only_the_reader_decides_whether_a_window_is_blind() {
        // 3.8 MB/s on the uplink and nothing named by TCP: the quiet-link window from the finding.
        let window = |etw_ok: bool, etw_err: Option<&str>| Snapshot {
            secs: 2.0,
            uplink: "2 Ethernet".into(),
            nic_up: 3_800_000.0,
            nic_up_measured: true,
            nic_down: 0.0,
            tcp_up_total: 0.0,
            unproven_up: 0.0,
            unattributed_up: Some(3_800_000.0),
            procs: Vec::new(),
            etw_ok,
            etw_err: etw_err.map(str::to_string),
        };
        assert!(
            !window(true, None).tcp_blind(),
            "a healthy reader with no TCP events was called blind"
        );
        assert!(
            window(false, None).tcp_blind(),
            "a reader that never attached produced a measured window"
        );
        assert!(
            window(true, Some("ProcessTrace: the trace is not running")).tcp_blind(),
            "a pump that failed mid-window was still believed"
        );
        assert!(
            window(false, Some("OpenTraceW: access denied")).tcp_blind(),
            "neither source of blindness was believed"
        );
    }
}
