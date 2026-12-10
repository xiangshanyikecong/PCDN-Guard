use std::env;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

const CHUNK: usize = 256 * 1024;

/// Synthetic bandwidth-revenue node client, self-hosted so a run needs no third-party
/// endpoint: `push` writes to a TCP peer as fast as it will take it, `sink` drains and
/// counts. Both halves report their own byte totals, which makes the guard's up/down
/// attribution checkable against ground truth instead of a guess.
///
/// `flood` is the datagram half of the same picture: connected UDP sockets to distinct peer
/// ports, which is what the sampler counts as fan-out and what a TCP-only measurement cannot see.
/// `probe` then asks, one syscall at a time, which of the five paths a datagram cut actually
/// closed — the point of the cut is that four of them stay open.
///
/// The process name matches the built-in `node-by-name` rule, so it walks the same
/// detect -> throttle -> block path a real node client would.
fn main() {
    let a: Vec<String> = env::args().collect();
    let role = a.get(1).map(|s| s.as_str()).unwrap_or("push");
    let at = |i: usize, d: &str| a.get(i).cloned().unwrap_or_else(|| d.into());
    let num = |i: usize, d: u64| a.get(i).and_then(|s| s.parse().ok()).unwrap_or(d);

    match role {
        "sink" => sink(&at(2, "0.0.0.0:18080")),
        "push" => push(
            &at(2, "127.0.0.1:18080"),
            num(3, 60),
            num(4, 4) as usize,
            num(5, 0) as usize,
        ),
        "flood" => {
            let peers = num(4, 40) as usize;
            let base = num(6, 21_000);
            // `flood` sends to base + pid jitter (mod 60) + peer index, all inside a u16. Checked
            // here rather than at the socket, where an oversized base would wrap to some other
            // port and the run would measure a path nobody asked about.
            if base + 60 + peers as u64 > u16::MAX as u64 {
                eprintln!("flood: base {base} + 60 + {peers} peers is past port 65535");
                return;
            }
            flood(
                &at(2, &gateway()),
                num(3, 60),
                peers,
                num(5, 0) as usize,
                base as u16,
            )
        }
        "probe" => probe(&at(2, &gateway())),
        // The default span is `flood`'s own: base 21000, plus the 0–59 pid jitter, plus 40 peers,
        // ends at 21098. A sink on any other range counts silence and reports it as a cut.
        "usink" => {
            let span = num(4, 100);
            let port = bind_port(&at(2, "0.0.0.0:21000"));
            // The *last* socket in the span has to fit, not one past it: `--usink 65535 1` names a
            // real port. The whole range has to survive the `u16` conversion *before* it: a span of
            // 65536 ends inside 65535 from port 0 yet casts to zero sockets, and a span near
            // `u64::MAX` overflows the summed end — debug panics, release wraps past the check.
            if !usink_range_ok(port, span) {
                eprintln!("usink: needs 1..=65535 consecutive ports ending by 65535 (asked for {port}+{span})");
                return;
            }
            usink(&at(2, "0.0.0.0:21000"), num(3, 30), span as u16)
        }
        "lan" => println!("{}", gateway()),
        other => {
            eprintln!(
                "unknown role {other}\n  sink  <bind>\n  push  <dst> [secs] [conns] [kbps]\n  \
                 flood <dst-ip> [secs] [peers] [kbps] [base-port = 21000]\n  probe <dst-ip>\n  \
                 usink <bind = 0.0.0.0:21000> [secs] [ports = 100]\n  lan\n  \
                 (flood's peers land on base..base+60+peers, so usink's defaults cover them)"
            );
        }
    }
}

/// The LAN address of this machine, so a datagram has somewhere to go that is not loopback — the
/// sampler deliberately ignores loopback peers, and so does the exemption in `wfp::block_udp`.
fn gateway() -> String {
    let s = match UdpSocket::bind("0.0.0.0:0") {
        Ok(s) => s,
        Err(_) => return "127.0.0.1".into(),
    };
    // No packet leaves: connecting a UDP socket only programs the route table.
    if s.connect(("223.5.5.5", 53)).is_err() {
        return "127.0.0.1".into();
    }
    match s.local_addr() {
        Ok(x) if !x.ip().is_loopback() => x.ip().to_string(),
        _ => "127.0.0.1".into(),
    }
}

/// The port half of a `host:port` bind string, kept wide enough to notice an oversized one.
/// `usink` opens `span` consecutive ports starting here, so it is the *sum* that has to fit a u16;
/// a parse that quietly fell back to the default would move the whole receiver range instead of
/// failing.
fn bind_port(bind: &str) -> u64 {
    match bind.rsplit_once(':') {
        Some((_, p)) => p.parse().unwrap_or(21_000),
        None => 21_000,
    }
}

/// Whether `usink` can open `span` consecutive sockets from `port` and still hand the span to the
/// receiver as a `u16`. Checked addition only: `port + span - 1` in plain u64 overflows for a
/// span near `u64::MAX`, which panics a debug build and lets a release build wrap past the range
/// test, and a representable-but-huge span (65536) casts down to zero open sockets.
fn usink_range_ok(port: u64, span: u64) -> bool {
    span >= 1
        && span <= u16::MAX as u64
        && matches!(port.checked_add(span - 1), Some(last) if last <= u16::MAX as u64)
}

fn report(stop: &Instant, sent: &AtomicU64) {
    let mut last = 0u64;
    let mut t = Instant::now();
    while Instant::now() < *stop {
        thread::sleep(Duration::from_millis(900));
        let now = sent.load(Ordering::Relaxed);
        let dt = t.elapsed().as_secs_f64().max(0.001);
        t = Instant::now();
        eprintln!(
            "  {:.1} MiB/s  ({:.0} MiB total)",
            (now - last) as f64 / dt / (1 << 20) as f64,
            now as f64 / (1 << 20) as f64
        );
        last = now;
    }
}

fn sink(bind: &str) {
    let ls = match TcpListener::bind(bind) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("bind {bind}: {e}");
            return;
        }
    };
    eprintln!("sink listening on {bind}");
    let drained = Arc::new(AtomicU64::new(0));
    let stop = Instant::now() + Duration::from_secs(3600);
    let rep = drained.clone();
    let h = thread::spawn(move || report(&stop, &rep));
    let live = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    loop {
        let (mut s, peer) = match ls.accept() {
            Ok(x) => x,
            Err(_) => break,
        };
        eprintln!("  + {peer}");
        let (d, live) = (drained.clone(), live.clone());
        live.fetch_add(1, Ordering::Relaxed);
        thread::spawn(move || {
            let mut b = [0u8; CHUNK];
            loop {
                match s.read(&mut b) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        d.fetch_add(n as u64, Ordering::Relaxed);
                    }
                }
            }
            live.fetch_sub(1, Ordering::Relaxed);
        });
    }
    let _ = h;
}

fn push(dst: &str, secs: u64, conns: usize, kbps: usize) {
    let dst = dst.to_string();
    let body = vec![0xA5u8; CHUNK];
    let sent = Arc::new(AtomicU64::new(0));
    let fails = Arc::new(AtomicU64::new(0));
    let done = Arc::new(AtomicBool::new(false));
    let stop = Instant::now() + Duration::from_secs(secs);
    eprintln!("pushing to {dst} on {conns} connection(s) for {secs}s");

    for _ in 0..conns {
        let (dst, body, sent, done, fails) = (
            dst.clone(),
            body.clone(),
            sent.clone(),
            done.clone(),
            fails.clone(),
        );
        thread::spawn(move || {
            while !done.load(Ordering::Relaxed) {
                let mut s = match TcpStream::connect(&dst) {
                    Ok(s) => s,
                    Err(_) => {
                        fails.fetch_add(1, Ordering::Relaxed);
                        thread::sleep(Duration::from_millis(150));
                        continue;
                    }
                };
                let at = Instant::now();
                let mut n = 0u64;
                while !done.load(Ordering::Relaxed) {
                    if s.write_all(&body).is_err() {
                        break;
                    }
                    sent.fetch_add(CHUNK as u64, Ordering::Relaxed);
                    n += CHUNK as u64;
                    // Peer cycling is what a node client does, and what makes an ALE-layer
                    // block visible: filters are evaluated at connect time, so a client that
                    // never reconnects would keep streaming through an established socket.
                    if n >= 6 << 20 {
                        break;
                    }
                    if kbps > 0 {
                        // Kilobits, so the byte count is scaled by 8 before the microseconds — the
                        // same conversion `flood` uses. At `n * 1000 / kbps` this half paced eight
                        // times faster than the rate the operator asked for.
                        let want = Duration::from_micros(n * 8_000 / kbps as u64);
                        // One reading of the clock: `elapsed()` grows between the test and the
                        // subtraction, and a window that closes in that gap makes `want - spent`
                        // underflow, which panics a debug build over a 40-byte sleep.
                        let spent = at.elapsed();
                        if want > spent {
                            thread::sleep(want - spent);
                        }
                    }
                }
                if n == 0 {
                    thread::sleep(Duration::from_millis(120));
                }
            }
        });
    }

    report(&stop, &sent);
    done.store(true, Ordering::Relaxed);
    thread::sleep(Duration::from_millis(400));
    eprintln!(
        "done: {:.0} MiB written, {} connect failures",
        sent.load(Ordering::Relaxed) as f64 / (1 << 20) as f64,
        fails.load(Ordering::Relaxed)
    );
}

/// Datagram fan-out: one connected socket per peer, so the UDP table really shows N distinct
/// remote endpoints. This is the traffic the TCP channel cannot attribute — it arrives as NIC
/// bytes with no kernel send record — and it is the whole payload of a P2P upload node.
fn flood(dst: &str, secs: u64, peers: usize, kbps: usize, base: u16) {
    let dst = dst.to_string();
    let sent = Arc::new(AtomicU64::new(0));
    let fails = Arc::new(AtomicU64::new(0));
    let errs = Arc::new(AtomicU64::new(0));
    let done = Arc::new(AtomicBool::new(false));
    let stop = Instant::now() + Duration::from_secs(secs);
    eprintln!("flooding {dst} on {peers} udp peer(s) for {secs}s");

    for i in 0..peers {
        let (dst, sent, done, fails, errs) = (
            dst.clone(),
            sent.clone(),
            done.clone(),
            fails.clone(),
            errs.clone(),
        );
        thread::spawn(move || {
            let body = vec![0x5Au8; 1200];
            // Fresh ports per run: an already-authorized datagram path is not re-classified, so a
            // recycled port would show traffic flowing through a filter that is really blocking.
            // Summed in u32 for the same reason `usink` does it: three u16s added together wrap.
            let wide = base as u32 + (std::process::id() % 60) + i as u32;
            let Ok(port) = u16::try_from(wide) else {
                eprintln!("  peer {i}: port {wide} is past 65535, this worker sends nothing");
                return;
            };
            while !done.load(Ordering::Relaxed) {
                let at = Instant::now();
                let s = match UdpSocket::bind("0.0.0.0:0").and_then(|s| {
                    s.connect((dst.as_str(), port))?;
                    Ok(s)
                }) {
                    Ok(s) => s,
                    Err(e) => {
                        // 10013 (WSAEACCES) is the filter engine saying no; that is the success
                        // condition of a cut, so it is counted apart from ordinary failures.
                        if is_blocked(&e) {
                            errs.fetch_add(1, Ordering::Relaxed);
                        }
                        fails.fetch_add(1, Ordering::Relaxed);
                        thread::sleep(Duration::from_millis(200));
                        continue;
                    }
                };
                let mut n = 0u64;
                while !done.load(Ordering::Relaxed) {
                    match s.send(&body) {
                        Ok(k) => {
                            sent.fetch_add(k as u64, Ordering::Relaxed);
                            n += k as u64;
                        }
                        Err(e) => {
                            if is_blocked(&e) {
                                errs.fetch_add(1, Ordering::Relaxed);
                            }
                            fails.fetch_add(1, Ordering::Relaxed);
                            break;
                        }
                    }
                    if kbps > 0 {
                        let want = Duration::from_micros(n * 8_000 / kbps as u64);
                        let spent = at.elapsed();
                        if want > spent {
                            thread::sleep(want - spent);
                        }
                    }
                    if n >= 4 << 20 {
                        break;
                    }
                }
            }
        });
    }

    let mut last_errs = 0u64;
    let mut sent0 = 0u64;
    let mut t = Instant::now();
    while Instant::now() < stop {
        thread::sleep(Duration::from_millis(900));
        let now = sent.load(Ordering::Relaxed);
        let e = errs.load(Ordering::Relaxed);
        let dt = t.elapsed().as_secs_f64().max(0.001);
        t = Instant::now();
        eprintln!(
            "  {:.1} MiB/s  ({:.0} MiB total, +{} blocked)",
            (now - sent0) as f64 / dt / (1 << 20) as f64,
            now as f64 / (1 << 20) as f64,
            e - last_errs
        );
        sent0 = now;
        last_errs = e;
    }
    done.store(true, Ordering::Relaxed);
    thread::sleep(Duration::from_millis(400));
    eprintln!(
        "done: {:.0} MiB sent, {} blocked writes, {} failures",
        sent.load(Ordering::Relaxed) as f64 / (1 << 20) as f64,
        errs.load(Ordering::Relaxed),
        fails.load(Ordering::Relaxed)
    );
}

/// WSAEACCES: the one error a WFP block produces. An ICMP port-unreachable (10054) means the
/// datagram *left*, which is the opposite result, so the two must not be lumped together.
fn is_blocked(e: &std::io::Error) -> bool {
    matches!(e.raw_os_error(), Some(10013) | Some(10061))
}

/// Count datagrams that actually arrive. This exists because an ALE-layer cut drops silently:
/// `send` keeps returning Ok and the simulator keeps reporting full throughput, while the wire is
/// empty. Only a receiver can say whether a datagram path is open, so `flood` points at this and
/// the throughput claim is checked on the far side instead of the calling side.
///
/// It listens across a port span because `flood` spreads its peers over consecutive ports and
/// jitters the base by process id; one socket per port, all counting into the same total.
///
/// Run it under a *different* image name from the sender — a cut by app also filters that app's
/// inbound accept path, so the sink must not be the blocked process or it measures its own block.
fn usink(bind: &str, secs: u64, span: u16) {
    let (addr, port) = match bind.rsplit_once(':') {
        Some((a, p)) => (a.to_string(), p.parse::<u16>().unwrap_or(21_000)),
        None => (bind.to_string(), 21_000),
    };
    let bytes = Arc::new(AtomicU64::new(0));
    let pkts = Arc::new(AtomicU64::new(0));
    let live = Arc::new(AtomicBool::new(true));
    let mut open = 0usize;
    let mut refused = 0u64;
    let mut names: Vec<String> = Vec::new();
    let mut shown = 0u64;
    for i in 0..span {
        let (bytes, pkts, live) = (bytes.clone(), pkts.clone(), live.clone());
        // Widened before adding: `port + i` on two u16s wraps past 65535 (and panics in a debug
        // build), which would bind the tail of the span back onto the low ports it opened already.
        let Ok(p) = u16::try_from(port as u32 + i as u32) else {
            eprintln!("  {addr}:{port}+{i} is past port 65535, stopping the span here");
            break;
        };
        if let Ok(s) = UdpSocket::bind((addr.as_str(), p)) {
            open += 1;
            let _ = s.set_read_timeout(Some(Duration::from_millis(250)));
            thread::spawn(move || {
                let mut b = [0u8; 2048];
                while live.load(Ordering::Relaxed) {
                    if let Ok(n) = s.recv(&mut b) {
                        bytes.fetch_add(n as u64, Ordering::Relaxed);
                        pkts.fetch_add(1, Ordering::Relaxed);
                    }
                }
            });
        } else {
            refused += 1;
            if shown < 6 {
                shown += 1;
                names.push(p.to_string());
            }
        }
    }
    if open == 0 {
        // Silence from a sink that never opened looks exactly like a successful cut to whoever is
        // reading the guard's panel, so say what happened and stop rather than measure nothing.
        eprintln!("usink: 0 of {span} socket(s) bound — nothing was measured");
        return;
    }
    if refused > 0 {
        // A partial span still measures, but every port that did not open is one the sender can
        // keep using, and a silent list reads as a cut across the whole range.
        let tail = if refused > names.len() as u64 {
            " …"
        } else {
            ""
        };
        eprintln!(
            "  {open}/{span} bound; refused {refused}: {}{tail}",
            names.join(", ")
        );
    }
    eprintln!("udp sink on {addr}:{port}+{span} ({open} sockets) for {secs}s");
    let stop = Instant::now() + Duration::from_secs(secs);
    let mut shown = 0u64;
    let mut last = Instant::now();
    while Instant::now() < stop {
        thread::sleep(Duration::from_millis(900));
        let now = bytes.load(Ordering::Relaxed);
        let dt = last.elapsed().as_secs_f64().max(0.001);
        last = Instant::now();
        eprintln!(
            "  {:.1} KiB/s  ({:.0} MiB total)",
            (now - shown) as f64 / dt / 1024.0,
            now as f64 / (1 << 20) as f64
        );
        shown = now;
    }
    live.store(false, Ordering::Relaxed);
    eprintln!(
        "sink total: {} datagrams, {:.2} MiB",
        pkts.load(Ordering::Relaxed),
        bytes.load(Ordering::Relaxed) as f64 / (1 << 20) as f64
    );
}

/// Ask each path separately whether it still works. Run this while a datagram cut is installed:
/// four of the five must survive, and only the peer path may die. If DNS answers after a cut, the
/// exemptions in `wfp::block_udp` held; if it does not, the cut is a block wearing a different hat.
fn probe(dst: &str) {
    eprintln!("probing against {dst}");
    let line = |name: &str, r: std::io::Result<usize>, want: &str| match r {
        Ok(n) => eprintln!("  {name:<22} OK      ({n} {want})"),
        Err(e) => eprintln!(
            "  {name:<22} BLOCKED ({}) {}",
            e.raw_os_error()
                .map(|c| c.to_string())
                .unwrap_or_else(|| "n/a".into()),
            e
        ),
    };

    // 1. Resolution. A blocked app that cannot do this stops working entirely, which is the
    //    failure mode the four-ALE-layer app block was measured to cause.
    let dns = ("www.baidu.com", 443u16)
        .to_socket_addrs()
        .map(|i| i.count());
    line("getaddrinfo", dns, "records");

    // 2. DNS to a public resolver: UDP, but on port 53, which the cut exempts on purpose. This
    //    waits for an *answer*, not just a successful send — an ALE cut drops silently, so the
    //    sending side reports OK on a path that carries nothing. A resolver reply is the proof.
    let r = UdpSocket::bind("0.0.0.0:0").and_then(|s| {
        s.connect(("223.5.5.5", 53))?;
        let _ = s.set_read_timeout(Some(Duration::from_millis(1500)));
        // A real query for www.baidu.com/A, so a resolver that only answers well-formed packets counts.
        let q: &[u8] = &[
            0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, //
            3, b'w', b'w', b'w', 5, b'b', b'a', b'i', b'd', b'u', 3, b'c', b'o', b'm', 0, //
            0, 1, 0, 1,
        ];
        s.send(q)?;
        let mut b = [0u8; 512];
        s.recv(&mut b)
    });
    line("udp/53 resolver", r, "bytes of reply");

    // 3. The peer path: UDP off-port 53. This is the one the cut is supposed to close. A fresh
    //    port every run, because a destination this machine already talked to has an authorized
    //    flow in the stack's cache, and ALE layers only speak when a path is *created*. A send
    //    that returns Ok says only that the buffer accepted the bytes; whether they left is what
    //    `usink` measures, because that is the question this probe cannot answer alone.
    let peer = 21000 + (std::process::id() % 900) as u16;
    eprintln!("  peer port {peer}");
    let r = UdpSocket::bind("0.0.0.0:0").and_then(|s| {
        s.connect((dst, peer))?;
        s.send(&[0u8; 1200])
    });
    line("udp peer path", r, "bytes accepted");

    // 4. Loopback datagram: exempt by address, because local control channels live here.
    let r = UdpSocket::bind("127.0.0.1:0").and_then(|s| {
        s.connect(("127.0.0.1", 20002))
            .and_then(|_| s.send(&[7u8; 32]))
    });
    line("udp loopback", r, "bytes");

    // 5. TCP, the transport playback and the control plane use. A datagram cut leaves it alone.
    //    Self-hosted against this machine's own LAN address, so the answer does not depend on what
    //    the router runs — and the listener is non-blocking, because a `blocking accept` waiting
    //    for a connection that a cut never makes is how this probe used to hang.
    let ip = gateway().parse().unwrap_or(std::net::Ipv4Addr::LOCALHOST);
    let a = std::net::SocketAddr::new(ip.into(), 20105);
    let ls = TcpListener::bind(("0.0.0.0", 20105)).ok();
    if let Some(l) = &ls {
        let _ = l.set_nonblocking(true);
    }
    let r = TcpStream::connect_timeout(&a, Duration::from_millis(900))
        .and_then(|mut s| s.write(&[0x10]));
    line("tcp connect", r, "bytes");
    if let Some(l) = ls {
        let stop = Instant::now() + Duration::from_millis(400);
        while Instant::now() < stop {
            if let Ok((mut s, _)) = l.accept() {
                let _ = s.write(&[0x11]);
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::usink_range_ok;

    /// The end-of-range test runs on checked arithmetic and in
    /// u16 terms *before* the conversion, so neither a span that casts down to zero sockets nor one
    /// whose sum overflows can reach the receiver. `65535 + 1` is the boundary that stays valid.
    #[test]
    fn usink_ranges_are_rejected_before_the_u16_conversion() {
        // 39: representable as u64, zero sockets after `span as u16`.
        assert!(!usink_range_ok(0, 65536));
        assert!(!usink_range_ok(21_000, 65_536));
        assert!(!usink_range_ok(21_000, u64::MAX));
        // 40: the sums that used to panic a debug build and wrap past the check in a release one.
        assert!(!usink_range_ok(u64::MAX, u64::MAX));
        assert!(!usink_range_ok(u64::MAX, 2));
        // Out of the port range, or nothing to open.
        assert!(!usink_range_ok(65_536, 1));
        assert!(!usink_range_ok(65_535, 2));
        assert!(!usink_range_ok(21_000, 0));
        // The boundaries that stay valid.
        assert!(usink_range_ok(65_535, 1));
        assert!(usink_range_ok(60_000, 1));
        assert!(usink_range_ok(21_000, 100));
        assert!(usink_range_ok(1, 65_535));
    }
}
