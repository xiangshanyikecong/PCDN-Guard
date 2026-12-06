// First, so `t!` and `ts!` are in textual scope for every module below.
#[macro_use]
mod i18n;

mod collect;
mod config;
mod enforce;
mod guard;
mod gui;
mod rules;
mod score;
mod win;

use std::collections::HashMap;
use std::net::{IpAddr, ToSocketAddrs};
use std::path::PathBuf;

use clap::{Parser, Subcommand};

use collect::nic;
use collect::procs;
use collect::sampler::Sampler;
use config::Config;
use enforce::hosts;
use i18n::Lang;
use rules::{Kind, Registry};
use score::{Action, Judge, Mode};
use win::{human_mbps, human_rate, pad};

#[derive(Parser)]
#[command(name = "pcdn-guard", version, about = "Detect and stop PCDN clients from eating your upload")]
struct Cli {
    /// Panel and log language, overriding "language" in the config file
    #[arg(long, global = true, value_enum)]
    lang: Option<Lang>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Show per-interface throughput so you can confirm the uplink baseline
    Nic {
        #[arg(long, default_value_t = 3.0)]
        seconds: f64,
    },
    /// Show the socket inventory grouped by process
    Conns {
        #[arg(long)]
        pid: Option<u32>,
    },
    /// Rank processes by uplink use and explain why each one looks like PCDN
    Top {
        /// Measurement window in seconds
        #[arg(long, default_value_t = 3.0)]
        interval: f64,
        /// Windows to report; 0 keeps reporting until Ctrl-C
        #[arg(long, default_value_t = 1)]
        windows: u32,
        /// Hide processes below this upload rate
        #[arg(long, default_value_t = 8.0)]
        min_kbps: f64,
        /// How far we are allowed to go
        #[arg(long, value_enum, default_value_t = Mode::Observe)]
        mode: Mode,
        /// JSON registry merged over the built-in rules
        #[arg(long)]
        rules: Option<PathBuf>,
    },
    /// Full evidence chain for one process
    Explain {
        /// Process id or executable name
        target: String,
        #[arg(long, default_value_t = 3.0)]
        interval: f64,
        #[arg(long, default_value_t = 4)]
        windows: u32,
        #[arg(long)]
        rules: Option<PathBuf>,
    },
    /// Install a persistent block: WFP for a process or address, hosts for an endpoint (needs admin)
    Block {
        #[arg(long)]
        pid: Option<u32>,
        #[arg(long)]
        name: Option<String>,
        /// Full image path, for an executable that is not running yet
        #[arg(long)]
        image: Option<PathBuf>,
        #[arg(long)]
        ip: Option<IpAddr>,
        #[arg(long)]
        domain: Option<String>,
        /// Pin today's DNS answers in WFP only; skip the durable hosts entry
        #[arg(long)]
        no_hosts: bool,
        #[arg(long)]
        port: Option<u16>,
        /// 6 = TCP, 17 = UDP
        #[arg(long)]
        proto: Option<u8>,
        /// For a process: cut only its datagram path, so TCP, DNS and its control plane survive
        #[arg(long)]
        udp: bool,
        #[arg(long)]
        rules: Option<PathBuf>,
    },
    /// Soft-limit a process by its CPU instead of cutting its network (needs admin)
    Throttle {
        #[arg(long)]
        pid: Option<u32>,
        #[arg(long)]
        name: Option<String>,
        /// Lift the limit again
        #[arg(long)]
        off: bool,
    },
    /// Kill-switch: remove every filter this tool installed and release its throttles
    UnblockAll,
    /// Lift the block for one process image, one sinkholed address, or one sinkholed endpoint
    Unblock {
        #[arg(long)]
        image: Option<PathBuf>,
        /// Running process name; resolves to its image path
        #[arg(long)]
        name: Option<String>,
        /// Take a domain out of the hosts sinkhole
        #[arg(long)]
        domain: Option<String>,
        /// Remove the WFP rule for one address, or for one address and port together
        #[arg(long)]
        ip: Option<IpAddr>,
        /// Narrow an address rule to the one installed with the same port
        #[arg(long)]
        port: Option<u16>,
    },
    /// Keep watching and enforce the configured tier
    Guard {
        #[arg(long)]
        config: Option<PathBuf>,
        /// Override the configured mode for this run
        #[arg(long, value_enum)]
        mode: Option<Mode>,
        #[arg(long)]
        interval: Option<f64>,
        /// Stop after N windows; 0 runs until Ctrl-C
        #[arg(long, default_value_t = 0)]
        windows: u32,
        /// Report decisions without touching anything
        #[arg(long)]
        dry_run: bool,
    },
    /// Open the live panel: same engine as `guard`, in a window
    Gui {
        #[arg(long)]
        config: Option<PathBuf>,
        /// Override the configured mode for this run
        #[arg(long, value_enum)]
        mode: Option<Mode>,
        #[arg(long)]
        interval: Option<f64>,
        /// Report decisions without touching anything
        #[arg(long)]
        dry_run: bool,
    },
    /// Show the effective configuration; --init writes a template
    Config {
        #[arg(long)]
        init: bool,
        #[arg(long)]
        path: Option<PathBuf>,
    },
    /// What the guard can currently see and touch
    Status {
        #[arg(long)]
        rules: Option<PathBuf>,
        /// Machine-readable capability report
        #[arg(long)]
        json: bool,
    },
    /// Dump raw TCP/IP ETW events for payload forensics (needs admin)
    Probe {
        #[arg(long, default_value_t = 5.0)]
        seconds: f64,
        #[arg(long, default_value_t = 40)]
        dump: usize,
    },
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    // A captured run (`guard | Tee-Object log.txt`) is decoded by the shell's output codepage,
    // while we write UTF-8. See `win::setup_console` for why that is the one case that breaks.
    let _console = win::setup_console();
    // Set before anything prints; a config-driven command re-applies the file's own value,
    // which is what the panel's language switch writes back.
    if let Some(l) = cli.lang {
        i18n::set(l);
    }
    let lang = cli.lang;
    match cli.cmd {
        Cmd::Nic { seconds } => nic_cmd(seconds),
        Cmd::Conns { pid } => conns_cmd(pid),
        Cmd::Top {
            interval,
            windows,
            min_kbps,
            mode,
            rules,
        } => top_cmd(interval, windows, min_kbps, mode, rules),
        Cmd::Explain {
            target,
            interval,
            windows,
            rules,
        } => explain_cmd(&target, interval, windows, rules),
        Cmd::Block {
            pid,
            name,
            image,
            ip,
            domain,
            no_hosts,
            port,
            proto,
            udp,
            rules,
        } => block_cmd(pid, name, image, ip, domain, no_hosts, port, proto, udp, rules),
        Cmd::Throttle { pid, name, off } => throttle_cmd(pid, name, off),
        Cmd::UnblockAll => unblock_all_cmd(),
        Cmd::Unblock { image, name, domain, ip, port } => {
            unblock_cmd(image, name, domain, ip, port)
        }
        Cmd::Guard {
            config,
            mode,
            interval,
            windows,
            dry_run,
        } => guard_cmd(config, mode, interval, windows, dry_run, lang),
        Cmd::Gui { config, mode, interval, dry_run } => {
            gui::run(load_config(config, mode, interval, lang)?, dry_run)
        }
        Cmd::Config { init, path } => config_cmd(init, path),
        Cmd::Status { rules, json } => status_cmd(rules, json),
        Cmd::Probe { seconds, dump } => probe_cmd(seconds, dump),
    }
}

fn nic_cmd(seconds: f64) -> anyhow::Result<()> {
    let a = nic::snapshot()?;
    std::thread::sleep(std::time::Duration::from_secs_f64(seconds));
    let b = nic::snapshot()?;
    let primary = nic::primary_uplink(&b);

    println!(
        "{:<34} {:>5} {:>11} {:>11} {:>9} {}",
        "interface", "type", "down", "up", "rate", "mark"
    );
    for x in b.iter() {
        let prev = a.iter().find(|y| y.index == x.index);
        let (di, doi) = match prev {
            Some(p) => (
                x.in_octets.saturating_sub(p.in_octets),
                x.out_octets.saturating_sub(p.out_octets),
            ),
            None => (0, 0),
        };
        if di == 0 && doi == 0 && x.is_loopback() {
            continue;
        }
        let mark = if primary == Some(x.index as usize) { "*UPLINK" } else { "" };
        println!(
            "{:<34} {:>5} {:>11} {:>11} {:>9} {}",
            pad(&format!("{} {}", x.index, win::trunc(&x.alias, 32)), 40),
            x.if_type,
            human_rate(di as f64 / seconds),
            human_rate(doi as f64 / seconds),
            human_mbps(doi as f64 / seconds),
            mark
        );
    }
    Ok(())
}

fn conns_cmd(only_pid: Option<u32>) -> anyhow::Result<()> {
    use collect::tables::{self, Proto, TCP_ESTABLISHED};
    let conns = tables::all();
    let procs = procs::snapshot();
    let mut by_pid: HashMap<u32, Vec<&tables::Conn>> = HashMap::new();
    for c in &conns {
        by_pid.entry(c.pid).or_default().push(c);
    }
    let mut pids: Vec<u32> = by_pid.keys().copied().collect();
    pids.sort_by_key(|p| std::cmp::Reverse(by_pid[p].len()));

    println!(
        "{:>7}  {:<24} {:>5} {:>5} {:>6}  {}",
        "pid", "process", "tcp", "est", "udp", "peers"
    );
    for pid in pids {
        if only_pid.is_some_and(|w| pid != w) {
            continue;
        }
        let list = &by_pid[&pid];
        let tcp = list.iter().filter(|c| c.proto == Proto::Tcp).count();
        let est = list
            .iter()
            .filter(|c| c.proto == Proto::Tcp && c.state == TCP_ESTABLISHED)
            .count();
        let udp = list.iter().filter(|c| c.proto == Proto::Udp).count();
        let peers: Vec<String> = list
            .iter()
            .filter_map(|c| c.remote)
            .filter(|ip| !ip.is_unspecified() && !ip.is_loopback())
            .take(3)
            .map(|ip| ip.to_string())
            .collect();
        println!(
            "{:>7}  {:<24} {:>5} {:>5} {:>6}  {}",
            pid,
            pad(&procs::name_of(&procs, pid), 24),
            tcp,
            est,
            udp,
            peers.join(", ")
        );
    }
    if let Some(want) = only_pid {
        println!();
        for c in by_pid.get(&want).into_iter().flatten() {
            println!(
                "  {} {:>15}:{:<6} -> {:<20} state={}",
                c.proto.as_str(),
                ipstr(c.local),
                c.local_port,
                match c.remote {
                    Some(r) => format!("{}:{}", ipstr(r), c.remote_port),
                    None => "-".to_string(),
                },
                c.state
            );
        }
    }
    Ok(())
}

fn ipstr(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v) => v.to_string(),
        IpAddr::V6(v) => format!("[{v}]"),
    }
}

fn registry(path: Option<PathBuf>) -> std::sync::Arc<Registry> {
    let reg = match path {
        Some(p) => match Registry::builtin().with_file(&p) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("[rules] {p:?}: {e} — using built-ins");
                Registry::builtin()
            }
        },
        None => Registry::builtin(),
    };
    std::sync::Arc::new(reg)
}

fn top_cmd(interval: f64, windows: u32, min_kbps: f64, mode: Mode, rules: Option<PathBuf>) -> anyhow::Result<()> {
    let reg = registry(rules);
    let mut sampler = Sampler::start()?;
    let mut judge = Judge::new(reg.clone());
    println!(
        "mode={} window={interval}s  (Ctrl-C to stop)",
        mode.as_str()
    );
    let mut n = 0u32;
    loop {
        let snap = sampler.sample(interval);
        n += 1;
        let verdicts = judge.evaluate(&snap, mode);
        println!(
            "\n[{}] uplink {} · up {} ({}) · down {} · tcp-attributed {} · unattributed {}",
            n,
            snap.uplink,
            human_rate(snap.nic_up),
            human_mbps(snap.nic_up),
            human_rate(snap.nic_down),
            human_rate(snap.tcp_up_total),
            human_rate(snap.unattributed_up),
        );
        println!(
            "{} {:<22} {:>10} {:>10} {:>7} {:>6} {:>6} {:>6} {:>6} {:<8} {:<8} {}",
            pad("pid", 7),
            "process",
            "up",
            "down",
            "tcp-up",
            "udp~",
            "peers",
            "churn",
            "score",
            "level",
            "action",
            "rule"
        );
        let mut shown = 0usize;
        for (p, v) in &verdicts {
            let up = p.up();
            if up * 8.0 / 1000.0 < min_kbps && v.rule.is_none() {
                continue;
            }
            shown += 1;
            println!(
                "{} {:<22} {:>10} {:>10} {:>7} {:>6} {:>6} {:>6.0} {:>6} {:<8} {:<8} {}",
                pad(&p.pid.to_string(), 7),
                win::trunc(&p.name, 22),
                human_rate(up),
                human_rate(p.tcp_down),
                human_rate(p.tcp_up),
                human_rate(p.udp_est_up),
                p.udp_peers,
                (p.opens + p.closes) as f64 / snap.secs.max(0.5),
                v.score,
                v.level.as_str(),
                v.action.as_str(),
                v.rule.clone().unwrap_or_default()
            );
        }
        if shown == 0 {
            println!("  (nothing above {:.0} kbps)", min_kbps);
        }
        let acting: Vec<String> = verdicts
            .iter()
            .filter(|(_, v)| v.action != Action::None)
            .map(|(p, v)| format!("{}:{}", win::trunc(&p.name, 18), v.action.as_str()))
            .collect();
        if !acting.is_empty() {
            println!("  in mode {}: {}", mode.as_str(), acting.join(" "));
        }
        if !snap.etw_ok {
            println!("  note: no TCP byte events this window — UDP is all we can infer.");
        }
        if windows != 0 && n >= windows {
            break;
        }
    }
    Ok(())
}

fn explain_cmd(target: &str, interval: f64, windows: u32, rules: Option<PathBuf>) -> anyhow::Result<()> {
    let reg = registry(rules);
    let mut sampler = Sampler::start()?;
    let mut judge = Judge::new(reg.clone());
    let mut last = None;
    for _ in 0..windows.max(1) {
        let snap = sampler.sample(interval);
        let verdicts = judge.evaluate(&snap, Mode::Observe);
        let hit = verdicts.into_iter().find(|(p, _)| {
            p.pid.to_string() == target || p.name.eq_ignore_ascii_case(target)
                || p.name.to_lowercase().contains(&target.to_lowercase())
        });
        match hit {
            Some((p, v)) => last = Some((p.pid, snap.secs, v)),
            None => continue,
        }
    }
    let Some((pid, secs, v)) = last else {
        println!("no traffic attributed to {target} in {windows} window(s)");
        return Ok(());
    };
    let image = procs::image_path(pid).unwrap_or_default();
    println!("pid {pid}  {image}");
    println!("assessment: {} (score {}) → {}", v.level.as_str(), v.score, v.action.as_str());
    println!("recommended tier: {}", v.tier);
    println!("evidence:");
    for e in &v.evidence {
        println!("  {e}");
    }
    println!("(rates averaged over {secs:.1}s)");
    Ok(())
}

fn block_cmd(
    pid: Option<u32>,
    name: Option<String>,
    image: Option<PathBuf>,
    ip: Option<IpAddr>,
    domain: Option<String>,
    no_hosts: bool,
    port: Option<u16>,
    proto: Option<u8>,
    udp: bool,
    rules: Option<PathBuf>,
) -> anyhow::Result<()> {
    let reg = registry(rules);
    if let Some(d) = domain {
        return block_domain(&d, no_hosts, port, proto);
    }
    let guard = enforce::wfp::Guard::open()?;
    if let Some(ip) = ip {
        let n = guard.block_remote(ip, port, proto)?;
        println!("blocked {ip} — {n} filter(s)");
        return Ok(());
    }
    // `--udp` is the narrower cut: the peer path is datagrams, and a video client that runs P2P
    // in its own process still needs TCP for playback and for DNS. See `wfp::block_udp` for the
    // exemptions that keep a blocked app from failing its own `getaddrinfo`.
    if let Some(img) = image {
        let img = img.to_string_lossy().to_string();
        let n = if udp { guard.block_udp(&img)? } else { guard.block_app(&img)? };
        println!(
            "{} {img} — {n} filter(s); undo with `pcdn-guard unblock --image \"{img}\"`",
            if udp { "cut udp for" } else { "blocked" }
        );
        return Ok(());
    }
    let images = match (pid, name) {
        (Some(p), _) => vec![(p, procs::image_path(p))],
        (None, Some(n)) => {
            let snaps = procs::snapshot();
            let mut v = Vec::new();
            for info in snaps.values().filter(|i| {
                i.name.eq_ignore_ascii_case(&n)
                    || i.name.to_lowercase() == n.to_lowercase()
                    || i.name.to_lowercase().contains(&n.to_lowercase())
            }) {
                v.push((info.pid, Some(info.image.clone())));
            }
            v
        }
        (None, None) => anyhow::bail!("block needs --pid, --name, --image, --ip or --domain"),
    };
    if images.is_empty() {
        anyhow::bail!("no running process matches");
    }
    let mut total = 0usize;
    for (p, image) in images {
        let Some(image) = image else {
            eprintln!("[block] pid {p}: image path unavailable (run as admin)");
            continue;
        };
        let cut = if udp {
            guard.block_udp(&image)
        } else {
            guard.block_app(&image)
        };
        match cut {
            Ok(n) => {
                total += n;
                let verb = if udp { "cut udp for" } else { "blocked" };
                match reg.match_proc(&p.to_string(), &image) {
                    Some(x) => println!("{verb} {image} — {n} filter(s) (rule {})", x.id),
                    None => println!("{verb} {image} — {n} filter(s)"),
                }
            }
            Err(e) => eprintln!("[block] {image}: {e}"),
        }
    }    if total == 0 {
        anyhow::bail!("nothing blocked");
    }
    println!("filters are persistent: they survive reboot. Undo with `pcdn-guard unblock-all`.");
    Ok(())
}

fn resolve(d: &str) -> anyhow::Result<Vec<IpAddr>> {
    let mut out = Vec::new();
    for a in (d, 443u16).to_socket_addrs()? {
        if !out.contains(&a.ip()) {
            out.push(a.ip());
        }
    }
    Ok(out)
}

/// An address worth pinning in WFP: not us, and not a fake-IP pool's placeholder. A TUN proxy
/// in fake-IP mode answers every lookup from 198.18.0.0/15 or 100.64.0.0/10, so the answer is
/// this hostname only until the pool recycles it — pinning it blocks the next tenant instead.
fn pinnable(a: IpAddr) -> bool {
    let IpAddr::V4(v) = a else { return !a.is_loopback() && !a.is_unspecified() };
    let o = v.octets();
    let local = a.is_loopback() || a.is_unspecified();
    let pool = (o[0] == 198 && o[1] == 18) || (o[0] == 198 && o[1] == 19) || (o[0] == 100 && (o[1] & 0xc0) == 64);
    !local && !pool
}

/// One endpoint: hosts gets the durable cut, WFP gets the addresses already in use. The peers
/// of a live session hold established sockets, and ALE filters only speak at connect time, so
/// without the sinkhole the upload continues until the client redials.
fn block_domain(d: &str, no_hosts: bool, port: Option<u16>, proto: Option<u8>) -> anyhow::Result<()> {
    let d = d.trim().to_lowercase();
    let mut out: Vec<String> = Vec::new();
    // A suffix cannot go in hosts; the apex can, and for these vendors the apex *is* the peer
    // domain. Offer it instead of silently writing nothing and reporting success.
    let (write, suffix) = match d.strip_prefix("*.") {
        Some(rest) if hosts::valid(rest) => (rest.to_string(), Some(d.clone())),
        _ => (d.clone(), None),
    };
    if !no_hosts && !hosts::valid(&write) {
        anyhow::bail!("{d} is not a hostname; nothing was changed");
    }
    if no_hosts {
        out.push("hosts: skipped (--no-hosts), so this expires with the DNS answer".into());
    } else {
        let file = hosts::path().unwrap_or_default();
        let r = hosts::apply(&file, &[write.clone()])?;
        if let Some(w) = &suffix {
            out.push(format!(
                "hosts: {w} is a suffix, which hosts cannot express — sinkholed the apex {write} instead"
            ));
        }
        match r.added.first() {
            Some(_) => out.push(format!("hosts: {write} -> {} in {}", hosts::SINK4, file.display())),
            None => out.push(format!("hosts: {write} already sinkholed in {}", file.display())),
        }
        if let Some(b) = &r.backup {
            out.push(format!("hosts: original kept at {}", b.display()));
        }
        for x in &r.refused {
            out.push(format!("hosts: refused {x}"));
        }
    }
    let d = write;
    match enforce::wfp::Guard::open() {
        Err(e) => out.push(format!("wfp: no live-address pin ({e})")),
        Ok(g) => {
            let addrs = resolve(&d).unwrap_or_default();
            let real: Vec<IpAddr> = addrs.iter().copied().filter(|a| pinnable(*a)).collect();
            if real.is_empty() {
                out.push(format!(
                    "wfp: nothing pinned — {}",
                    if addrs.is_empty() {
                        "no answer to pin"
                    } else {
                        "the answer is a proxy placeholder or this host"
                    }
                ));
            } else {
                let mut n = 0usize;
                for a in &real {
                    n += guard_filter(&g, *a, port, proto);
                }
                out.push(format!("wfp: pinned {} live address(es), {n} filter(s)", real.len()));
            }
        }
    }
    println!("{}", out.join("\n"));
    println!("undo with `pcdn-guard unblock --domain {d}` or `unblock-all`");
    Ok(())
}

fn guard_filter(g: &enforce::wfp::Guard, a: IpAddr, port: Option<u16>, proto: Option<u8>) -> usize {
    match g.block_remote(a, port, proto) {
        Ok(n) => n,
        Err(e) => {
            eprintln!("[block] {a}: {e}");
            0
        }
    }
}

fn throttle_cmd(pid: Option<u32>, name: Option<String>, off: bool) -> anyhow::Result<()> {
    let mut pids: Vec<u32> = Vec::new();
    if let Some(p) = pid {
        pids.push(p);
    }
    if let Some(n) = name {
        for info in procs::snapshot().values().filter(|i| i.name.eq_ignore_ascii_case(&n)) {
            pids.push(info.pid);
        }
    }
    if pids.is_empty() {
        anyhow::bail!("throttle needs --pid or a running --name");
    }
    pids.sort_unstable();
    pids.dedup();
    let (recorded, _) = guard::load_state().unwrap_or_default();
    let mut done: Vec<(u32, u32)> = Vec::new();
    let mut ok = 0usize;
    for p in &pids {
        // Releasing must know what the class was before we changed it; the record from the
        // guard (or from this command) is the only place that says so.
        let orig = if off {
            recorded.iter().find(|(x, _)| x == p).map(|(_, o)| *o).unwrap_or(0)
        } else {
            enforce::throttle::priority(*p).unwrap_or(0)
        };
        match enforce::throttle::set(*p, !off, orig) {
            Ok(()) => {
                ok += 1;
                if !off {
                    done.push((*p, orig));
                }
            }
            Err(e) => eprintln!("[throttle] pid {p}: {e}"),
        }
    }
    println!(
        "{} {ok}/{} pid(s): {}",
        if off { "released" } else { "throttled" },
        pids.len(),
        pids.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(",")
    );
    for p in &pids {
        match enforce::throttle::priority(*p) {
            Some(v) => println!("  pid {p}: priority is now {}", pri_name(v)),
            None => println!("  pid {p}: priority unreadable (gone or protected)"),
        }
    }
    if !off {
        if !done.is_empty() {
            guard::record_throttled(&done);
        }
        println!("priority drops to IDLE and the process stops claiming the machine; a bandwidth cap needs the tunnel shaper");
    } else if ok > 0 {
        guard::forget_throttled(&pids);
    }
    Ok(())
}

/// `GetPriorityClass` returns the creation-flag bits; name the ones that matter.
fn pri_name(v: u32) -> &'static str {
    match v {
        0x0040 => "IDLE",
        0x0020 => "NORMAL",
        0x0080 => "HIGH",
        0x0100 => "REALTIME",
        0x4000 => "BELOW_NORMAL",
        0x8000 => "ABOVE_NORMAL",
        0 => "unknown",
        _ => "other",
    }
}

fn unblock_all_cmd() -> anyhow::Result<()> {
    let mut out = Vec::new();
    match enforce::wfp::Guard::open() {
        Ok(g) => out.push(format!("removed {} filter(s)", g.unblock_all()?)),
        Err(e) => out.push(format!("wfp: not touched ({e})")),
    }
    if let Some(f) = hosts::path() {
        match hosts::clear(&f) {
            Ok(0) if !hosts::is_ours(&f) => out.push(format!("hosts: {} is untouched", f.display())),
            Ok(0) => out.push("hosts: our region was already empty".into()),
            Ok(n) => out.push(format!("hosts: removed {n} sinkholed endpoint(s) from {}", f.display())),
            Err(e) => out.push(format!("hosts: {e}")),
        }
    }
    let (pids, blocked) = guard::load_state().unwrap_or_default();
    let (done, errs) = enforce::throttle::release_all(&pids);
    out.push(format!("released {done} throttled process(es)"));
    for e in errs.iter().take(3) {
        out.push(format!("  {e}"));
    }
    if !blocked.is_empty() {
        out.push(format!("had blocked: {}", blocked.join(", ")));
    }
    if let Some(p) = Config::state_path() {
        let _ = std::fs::remove_file(p);
    }
    println!("{}", out.join("\n"));
    Ok(())
}

fn unblock_cmd(
    image: Option<PathBuf>,
    name: Option<String>,
    domain: Option<String>,
    ip: Option<IpAddr>,
    port: Option<u16>,
) -> anyhow::Result<()> {
    if let Some(d) = domain {
        let d = d.trim().trim_start_matches("*.").to_lowercase();
        let file = hosts::path().unwrap_or_default();
        let n = hosts::remove(&file, &[d.clone()])?;
        println!(
            "hosts: {} {d} from {}",
            if n == 0 { "no entry for" } else { "removed" },
            file.display()
        );
        return Ok(());
    }
    let guard = enforce::wfp::Guard::open()?;
    if let Some(a) = ip {
        // An endpoint rule is named by address and, when installed with `--port`, by port too. The
        // operator lifting it rarely remembers the port, so both spellings are tried: a rule is
        // identified by its name rather than a handle, which is what lets one process undo the work
        // of another.
        let mut n = guard.unblock_remote(a, None)?;
        if let Some(p) = port {
            n += guard.unblock_remote(a, Some(p))?;
        }
        println!(
            "{} {a} — {n} filter(s) removed",
            if n > 0 { "unblocked" } else { "nothing installed for" }
        );
        return Ok(());
    }
    let mut images: Vec<String> = Vec::new();
    if let Some(i) = image {
        images.push(i.to_string_lossy().to_string());
    }
    if let Some(n) = name {
        for info in procs::snapshot().values().filter(|i| i.name.eq_ignore_ascii_case(&n)) {
            if !info.image.is_empty() && !images.contains(&info.image) {
                images.push(info.image.clone());
            }
        }
    }
    if images.is_empty() {
        anyhow::bail!("unblock needs --image, a running --name, --ip or --domain");
    }
    for i in &images {
        // A datagram cut and a full block are different filter families with different names, so
        // one `unblock` has to try both: the operator cannot remember which rung was applied.
        match (guard.unblock_app(i), guard.unblock_udp(i)) {
            (Ok(a), Ok(b)) if a + b > 0 => {
                println!("unblocked {i} — {a} full filter(s), {b} udp filter(s) removed")
            }
            (Ok(_), Ok(_)) => println!("no block installed for {i}"),
            (Err(e), _) | (_, Err(e)) => eprintln!("[unblock] {i}: {e}"),
        }
    }
    Ok(())
}

fn load_config(
    path: Option<PathBuf>,
    mode: Option<Mode>,
    interval: Option<f64>,
    lang: Option<Lang>,
) -> anyhow::Result<Config> {
    let mut cfg = match path {
        // An explicit --config that cannot be read is the user's problem, not a first run.
        Some(p) => Config::load(&p)?,
        None => match Config::default_path() {
            Some(p) if p.exists() => Config::load(&p)?,
            _ => Config::default(),
        },
    };
    if let Some(m) = mode {
        cfg.mode = m;
    }
    if let Some(i) = interval {
        anyhow::ensure!(i >= 1.0, "window must be >= 1s: PCDN clients burst, short windows misread them");
        cfg.interval_secs = i;
    }
    // `--lang` wins over the file, and the file is what the panel writes back, so a saved
    // config reproduces the run it came from.
    if let Some(l) = lang {
        cfg.language = l;
    }
    cfg.apply_language();
    Ok(cfg)
}

fn guard_cmd(
    config: Option<PathBuf>,
    mode: Option<Mode>,
    interval: Option<f64>,
    windows: u32,
    dry_run: bool,
    lang: Option<Lang>,
) -> anyhow::Result<()> {
    guard::run(load_config(config, mode, interval, lang)?, windows, dry_run)
}

fn config_cmd(init: bool, path: Option<PathBuf>) -> anyhow::Result<()> {
    let p = match path.or_else(Config::default_path) {
        Some(p) => p,
        None => anyhow::bail!("no config path: pass --path or set LOCALAPPDATA"),
    };
    if init {
        if p.exists() {
            anyhow::bail!("{} already exists — refusing to overwrite", p.display());
        }
        if let Some(d) = p.parent() {
            std::fs::create_dir_all(d)?;
        }
        std::fs::write(&p, config::SAMPLE)?;
        println!("wrote {}", p.display());
        println!("set \"mode\": \"soft-limit\" or \"hard-block\" when you are ready; hard-block needs admin");
        return Ok(());
    }
    match Config::load(&p) {
        Ok(c) => println!("{}", serde_json::to_string_pretty(&c)?),
        Err(e) => {
            println!("{}: {e}", p.display());
            println!("running with defaults:");
            println!("{}", serde_json::to_string_pretty(&Config::default())?);
        }
    }
    Ok(())
}

/// `status --json`: what the guard can see and touch right now, for a dashboard or a support
/// report. A tray or service front end reads this instead of parsing console text.
#[derive(serde::Serialize)]
struct StatusReport {
    elevated: bool,
    etw: &'static str,
    etw_error: Option<String>,
    procs_moving_bytes: usize,
    uplink_mbps: f64,
    attributed_mbps: f64,
    unattributed_mbps: f64,
    rules: usize,
    vendor_rules: usize,
    vendor_domains: usize,
    meeting_floor: usize,
    wfp: &'static str,
    wfp_error: Option<String>,
    filters: Vec<FilterReport>,
    hosts_path: Option<String>,
    hosts_region: bool,
    hosts_entries: Vec<String>,
    hosts_backup: Option<String>,
    throttled: Vec<ThrottleReport>,
    blocked_images: Vec<String>,
}

#[derive(serde::Serialize)]
struct FilterReport {
    name: String,
    key: String,
    layer: &'static str,
}

#[derive(serde::Serialize)]
struct ThrottleReport {
    pid: u32,
    name: String,
    was: &'static str,
    running: bool,
}

fn status_cmd(rules: Option<PathBuf>, json: bool) -> anyhow::Result<()> {
    let reg = registry(rules);
    let hosts_file = hosts::path();
    let hosts_text = hosts_file.as_ref().and_then(|f| std::fs::read(f).ok());
    let sinkholed: Vec<String> = hosts_text.as_deref().map(hosts::domains).unwrap_or_default();
    let hosts_backup = hosts_file
        .as_ref()
        .map(|f| f.with_file_name("hosts.pcdn-guard.bak"))
        .filter(|b| b.exists());
    let vendor_domains: Vec<String> = reg
        .rules
        .iter()
        .filter(|r| r.kind == Kind::VendorNet)
        .flat_map(|r| r.domains.clone())
        .collect();

    let elevated = nic::snapshot().is_ok();
    let mut etw = "unavailable";
    let mut etw_error: Option<String> = None;
    let mut moving = 0usize;
    let (mut nic_up, mut tcp_up, mut unattr) = (0.0f64, 0.0f64, 0.0f64);
    match Sampler::start() {
        Ok(mut s) => {
            let snap = s.sample(2.0);
            etw = "ok";
            moving = snap.procs.len();
            (nic_up, tcp_up, unattr) = (snap.nic_up, snap.tcp_up_total, snap.unattributed_up);
        }
        Err(e) => etw_error = Some(e.to_string()),
    }
    let mut wfp_error: Option<String> = None;
    let filters = match enforce::wfp::Guard::open() {
        Ok(g) => match g.list() {
            Ok(f) => f
                .iter()
                .map(|x| FilterReport {
                    name: x.name.clone(),
                    key: hexkey(&x.key),
                    layer: layer_of(&x.layer),
                })
                .collect(),
            Err(e) => {
                wfp_error = Some(format!("engine ok, list failed: {e}"));
                Vec::new()
            }
        },
        Err(e) => {
            wfp_error = Some(e.to_string());
            Vec::new()
        }
    };
    let wfp = if wfp_error.is_none() { "ok" } else { "unavailable" };
    let (pids, blocked) = guard::load_state().unwrap_or_default();
    let alive = procs::snapshot();
    let throttled: Vec<ThrottleReport> = pids
        .iter()
        .map(|(p, orig)| ThrottleReport {
            pid: *p,
            name: win::trunc(&procs::name_of(&alive, *p), 24),
            was: pri_name(*orig),
            running: alive.contains_key(p),
        })
        .collect();

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&StatusReport{
                elevated,
                etw,
                etw_error,
                procs_moving_bytes: moving,
                uplink_mbps: nic_up * 8.0 / 1e6,
                attributed_mbps: tcp_up * 8.0 / 1e6,
                unattributed_mbps: unattr * 8.0 / 1e6,
                rules: reg.rules.len(),
                vendor_rules: reg.rules.iter().filter(|r| r.kind == Kind::VendorNet).count(),
                vendor_domains: vendor_domains.len(),
                meeting_floor: config::MEETING.len() + config::MEETING_PATHS.len(),
                wfp,
                wfp_error,
                filters,
                hosts_path: hosts_file.as_ref().map(|p| p.to_string_lossy().into_owned()),
                hosts_region: hosts_text.as_deref().is_some_and(|t| hosts::is_ours_bytes(t)),
                hosts_entries: sinkholed,
                hosts_backup: hosts_backup.map(|b| b.to_string_lossy().into_owned()),
                throttled,
                blocked_images: blocked,
            })?
        );
        return Ok(());
    }

    println!(
        "rules: {} ({} vendor-net, {} helper), {} vendor endpoint(s) known",
        reg.rules.len(),
        reg.rules.iter().filter(|r| r.kind == Kind::VendorNet).count(),
        reg.rules.iter().filter(|r| r.kind != Kind::VendorNet).count(),
        vendor_domains.len()
    );
    println!(
        "never auto-actioned: {} system process name(s), {} conferencing name(s), {} install path(s)",
        config::CRITICAL.len(),
        config::MEETING.len(),
        config::MEETING_PATHS.len()
    );
    println!("interface counters: {}", if elevated { "ok" } else { "unavailable (needs admin)" });
    match etw {
        "ok" => println!(
            "etw tcp attribution: ok ({moving} processes moved bytes in 2.0s, uplink {})",
            human_mbps(nic_up)
        ),
        _ => println!("etw tcp attribution: unavailable — {}", etw_error.unwrap_or_default()),
    }
    println!(
        "  attributed {} · unattributed {} — UDP/QUIC is not covered by the TCP/IP provider",
        human_rate(tcp_up),
        human_rate(unattr)
    );
    println!(
        "wfp: {}{}",
        if wfp == "ok" { "engine ok" } else { "unavailable" },
        if wfp == "ok" { format!(", {} active filter(s)", filters.len()) } else { format!(" — {}", wfp_error.unwrap_or_default()) }
    );
    for x in filters.iter().take(20) {
        println!("  {}  {} [{}]", x.name, x.key, x.layer);
    }
    match &hosts_file {
        Some(f) => {
            let ours = hosts_text.as_deref().is_some_and(|t| hosts::is_ours_bytes(t));
            println!(
                "hosts: {} — {} endpoint(s){}",
                f.display(),
                sinkholed.len(),
                if ours { " (our region present)" } else { "" }
            );
            for d in sinkholed.iter().take(20) {
                println!("  sinkholed {d}");
            }
            match &hosts_backup {
                Some(b) => println!("  original: {}", b.display()),
                None => println!("  original: no backup yet (first write makes one)"),
            }
        }
        None => println!("hosts: no %SystemRoot% — endpoint blocking unavailable"),
    }
    let live: Vec<&ThrottleReport> = throttled.iter().filter(|t| t.running).collect();
    println!(
        "soft limits: {} of {} recorded pid(s) still running{}",
        live.len(),
        throttled.len(),
        if live.is_empty() {
            String::new()
        } else {
            format!(" ({})", live.iter().map(|t| format!("{}:{}(was {})", t.pid, t.name, t.was)).collect::<Vec<_>>().join(", "))
        }
    );
    if !blocked.is_empty() {
        println!("  recorded blocked image(s): {}", blocked.join(", "));
    }
    Ok(())
}

/// Shorten a layer GUID to what it means, so `status` reads as a policy list.
fn layer_of(g: &windows::core::GUID) -> &'static str {
    use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
        FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
    };
    if *g == FWPM_LAYER_ALE_AUTH_CONNECT_V4 {
        "connect-v4"
    } else if *g == FWPM_LAYER_ALE_AUTH_CONNECT_V6 {
        "connect-v6"
    } else if *g == FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4 {
        "accept-v4"
    } else if *g == FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6 {
        "accept-v6"
    } else {
        "other-layer"
    }
}

fn hexkey(g: &windows::core::GUID) -> String {
    let s = format!("{g:?}");
    s.trim_start_matches('{').trim_end_matches('}').to_string()
}

fn probe_cmd(seconds: f64, dump: usize) -> anyhow::Result<()> {
    let mut s = collect::etw::start("probe", true)?;
    s.pump();
    println!("capturing {seconds}s from the TCP/IP provider …");
    std::thread::sleep(std::time::Duration::from_secs_f64(seconds));
    let raw = collect::etw::take_raw();
    let mut by_op: HashMap<u8, (u64, usize)> = HashMap::new();
    let mut byte_op: HashMap<u8, u64> = HashMap::new();
    for e in &raw {
        let x = by_op.entry(e.opcode).or_insert((0, e.data.len()));
        x.0 += 1;
        // u32 byte count at offset 4 of every data event; the only way to learn on a given
        // build which opcode is the send and which is the receive.
        if e.data.len() >= 8 {
            *byte_op.entry(e.opcode).or_insert(0) +=
                u32::from_le_bytes(e.data[4..8].try_into().unwrap()) as u64;
        }
    }
    println!("{} event(s)", raw.len());
    let mut ops: Vec<u8> = by_op.keys().copied().collect();
    ops.sort();
    println!("{:>6} {:>8} {:>6} {:>12}  {}", "op", "count", "len", "bytes", "sample");
    for op in ops {
        let (c, l) = by_op[&op];
        let sample = raw.iter().find(|e| e.opcode == op).map(|e| hex(&e.data)).unwrap_or_default();
        println!(
            "{:>6} {:>8} {:>6} {:>12}  {}",
            op,
            c,
            l,
            human(*byte_op.get(&op).unwrap_or(&0)),
            sample
        );
    }
    for e in raw.iter().take(dump) {
        println!("  op={:<3} {}", e.opcode, hex(&e.data));
    }
    Ok(())
}

fn human(b: u64) -> String {
    if b >= 1 << 20 {
        format!("{:.1}Mi", b as f64 / (1 << 20) as f64)
    } else if b >= 1 << 10 {
        format!("{:.1}Ki", b as f64 / (1 << 10) as f64)
    } else {
        format!("{b}B")
    }
}

fn hex(b: &[u8]) -> String {
    b.iter()
        .map(|x| format!("{x:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}
